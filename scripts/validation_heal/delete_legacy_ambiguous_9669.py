#!/usr/bin/env python3
"""Real RustFS execution and contract verification for rustfs/rustfs#9669."""

from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
import copy
from datetime import datetime, timezone
import hashlib
import hmac
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote
import uuid

try:
    from ..sts_root_regression import stop_process
except ImportError:
    _SCRIPTS_DIR = Path(__file__).resolve().parents[1]
    if str(_SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(_SCRIPTS_DIR))
    from sts_root_regression import stop_process


HOST = "127.0.0.1"
REGION = "us-east-1"
BUCKET = "rv-heal-9669"
OBJECT = "nested/deleted-with-legacy-bkp.bin"
LEGACY_AMBIGUITY_SUPPRESSION_WINDOW_SECONDS = 15 * 60
MRF_LIST_PATH = "/rustfs/admin/v4/heal/mrf/responsibilities"
MRF_ACTIONS_PATH = "/rustfs/admin/v4/heal/mrf/responsibilities/actions"
MRF_CLUSTER_PATH = "/rustfs/admin/v4/heal/mrf/cluster"


def _is_canonical_nonzero_uuid(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        return False
    return str(parsed) == value and parsed.int != 0


def _pick_field(mapping: dict, camel: str, snake: str, *, required: bool = True):
    if camel in mapping:
        return mapping[camel]
    if snake in mapping:
        return mapping[snake]
    if required:
        raise AssertionError(f"Missing required field {camel!r}/{snake!r}")
    return None


def _require_non_bool_int(value: object, name: str) -> int:
    if type(value) is not int:
        raise AssertionError(f"{name} must be an int, got {value!r}")
    return value


def _normalize_version(value: object) -> str:
    if value in (None, "", "None", "null", "00000000-0000-0000-0000-000000000000"):
        return "null"
    if isinstance(value, str) and value.startswith('Some("') and value.endswith('")'):
        return value[6:-2]
    if isinstance(value, str):
        return value
    raise AssertionError(f"Invalid version_id representation: {value!r}")


def _event_timestamp_seconds(event: dict) -> float:
    ts = event.get("ts_seconds")
    if isinstance(ts, (int, float)) and not isinstance(ts, bool):
        return float(ts)
    raw = event.get("timestamp")
    if isinstance(raw, str) and raw:
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError as exc:
            raise AssertionError(f"Invalid ISO timestamp on log event: {raw!r}") from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    raise AssertionError(f"Log event missing timestamp/ts_seconds: {event!r}")


def parse_rustfs_log_events(log_source: Path | str) -> list[dict]:
    """Parse RustFS JSON/NDJSON tracing log lines into normalized event dicts."""
    text = log_source.read_text(encoding="utf-8", errors="replace") if isinstance(log_source, Path) else log_source
    events: list[dict] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            raw = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if not isinstance(raw, dict):
            continue
        fields = raw.get("fields")
        merged = {**raw, **fields} if isinstance(fields, dict) else dict(raw)
        events.append(merged)
    return events


def inspect_9669_disk_trees(
    disk_roots: list[Path],
    bucket: str = BUCKET,
    obj: str = OBJECT,
    *,
    head_http_status: int = 404,
    head_error_code: str = "ObjectNotFound",
) -> dict:
    """Inspect real drive directories on disk for live xl.meta, TxA receipts, and TxB backups."""
    drives = []
    for idx, root in enumerate(disk_roots):
        obj_dir = root / bucket / obj
        live_xl_meta = (obj_dir / "xl.meta").exists()
        tx_a = None
        tx_b = None
        if obj_dir.is_dir():
            for child in sorted(obj_dir.iterdir(), key=lambda p: p.name):
                if not child.is_dir():
                    continue
                finished_marker = child / "delete-commit-finished"
                receipt_file = child / "delete-quorum-committed"
                if not receipt_file.is_file():
                    receipt_file = child / "delete-quorum-committed.json"
                backup_file = child / "xl.meta.bkp"
                if finished_marker.exists() or receipt_file.exists():
                    receipt_data = {}
                    if receipt_file.is_file():
                        receipt_data = json.loads(receipt_file.read_text(encoding="utf-8"))
                    is_finished = finished_marker.exists() or bool(receipt_data.get("finished"))
                    tx_a = {
                        "transaction_id": child.name,
                        "state": "CommitFinished" if is_finished else "QuorumCommitted",
                        "current_digest": None if not live_xl_meta else "present",
                        "journal": receipt_data.get("journal", {"committed": True}),
                        "receipt_sha256": hashlib.sha256(receipt_file.read_bytes()).hexdigest()
                        if receipt_file.is_file()
                        else None,
                    }
                elif backup_file.is_file():
                    raw_bkp = backup_file.read_bytes()
                    tx_b = {
                        "transaction_id": child.name,
                        "state": "LegacyAmbiguous",
                        "journal": None,
                        "backup_present": True,
                        "backup_sha256": hashlib.sha256(raw_bkp).hexdigest(),
                        "backup_size": len(raw_bkp),
                    }
        drives.append(
            {
                "disk": idx,
                "live_xl_meta_present": live_xl_meta,
                "tx_a": tx_a,
                "tx_b": tx_b
                or {
                    "transaction_id": None,
                    "state": "Absent",
                    "journal": None,
                    "backup_present": False,
                    "backup_sha256": None,
                    "backup_size": 0,
                },
            }
        )
    ambiguous = [d["disk"] for d in drives if d["tx_b"]["state"] == "LegacyAmbiguous"]
    return {
        "bucket": bucket,
        "object": obj,
        "head_http_status": head_http_status,
        "head_error_code": head_error_code,
        "drive_count": len(disk_roots),
        "ambiguous_drive": ambiguous[0] if len(ambiguous) == 1 else None,
        "drives": drives,
    }


def validate_9669_on_disk_preservation(
    before: dict,
    after: dict,
    *,
    require_tx_a: bool = True,
) -> None:
    """Assert 0/N live xl.meta, preserved 1/N LegacyAmbiguous TxB, and preserved TxA receipts."""
    for label, state in (("before", before), ("after", after)):
        if state.get("head_http_status") != 404 or state.get("head_error_code") != "ObjectNotFound":
            raise AssertionError(f"{label}: expected 404 ObjectNotFound for deleted key")
        drives = state.get("drives", [])
        n = state.get("drive_count")
        if not isinstance(drives, list) or len(drives) != n or n < 2:
            raise AssertionError(f"{label}: invalid drive inventory")
        ambiguous = []
        for entry in drives:
            if entry.get("live_xl_meta_present") is not False:
                raise AssertionError(f"{label}: drive {entry.get('disk')} unexpectedly has live xl.meta")
            tx_a = entry.get("tx_a")
            if require_tx_a:
                if not isinstance(tx_a, dict) or tx_a.get("state") != "CommitFinished" or tx_a.get("current_digest") is not None:
                    raise AssertionError(f"{label}: drive {entry.get('disk')} lost TxA CommitFinished receipt")
            tx_b = entry.get("tx_b") or {}
            if tx_b.get("state") == "LegacyAmbiguous":
                if tx_b.get("journal") is not None:
                    raise AssertionError(f"{label}: TxB LegacyAmbiguous must be unjournaled")
                if not tx_b.get("backup_present") or not tx_b.get("backup_sha256") or tx_b.get("backup_size", 0) <= 0:
                    raise AssertionError(f"{label}: TxB LegacyAmbiguous backup was dropped or truncated")
                ambiguous.append(entry["disk"])
            elif tx_b.get("state") == "Absent":
                if tx_b.get("backup_present"):
                    raise AssertionError(f"{label}: Absent drive unexpectedly holds backup")
            else:
                raise AssertionError(f"{label}: unexpected TxB state {tx_b.get('state')!r}")
        if len(ambiguous) != 1:
            raise AssertionError(f"{label}: expected exactly 1 LegacyAmbiguous drive, got {ambiguous}")

    before_amb = next(d for d in before["drives"] if d["tx_b"]["state"] == "LegacyAmbiguous")
    after_amb = next(d for d in after["drives"] if d["tx_b"]["state"] == "LegacyAmbiguous")
    if (after_amb["disk"], after_amb["tx_b"]["backup_sha256"], after_amb["tx_b"]["backup_size"]) != (
        before_amb["disk"],
        before_amb["tx_b"]["backup_sha256"],
        before_amb["tx_b"]["backup_size"],
    ):
        raise AssertionError("TxB LegacyAmbiguous xl.meta.bkp was modified or auto-discarded")
    for b_drv, a_drv in zip(before["drives"], after["drives"]):
        if a_drv.get("tx_a") != b_drv.get("tx_a"):
            raise AssertionError(f"TxA receipt on drive {b_drv['disk']} mutated")


def validate_exact_key_delete_recovery_result(result: dict, *, bucket: str = BUCKET, obj: str = OBJECT) -> None:
    """Validate exact-key recover_delete_transactions_at_incarnation outcome and FailureReason::Blocked backoff."""
    if result.get("bucket") != bucket or result.get("object") != obj:
        raise AssertionError("Delete recovery result identity mismatch")
    if result.get("error") != "DeleteRecoveryLegacyAmbiguous":
        raise AssertionError(f"Expected DeleteRecoveryLegacyAmbiguous, got {result.get('error')!r}")
    if result.get("blocked") != 1 or result.get("failed", 0) != 0:
        raise AssertionError(f"Expected blocked=1 and failed=0 on first pass, got {result!r}")
    if result.get("immediate_retry_blocked", 0) != 0:
        raise AssertionError("DeleteRecoveryLegacyAmbiguous must back off instead of re-inspecting immediately")
    if result.get("independent_key_settled") is not True:
        raise AssertionError("Blocked legacy ambiguity key must not delay independent keys")


def validate_heal_storage_repair_op_logs(
    events: list[dict],
    *,
    bucket: str = BUCKET,
    obj: str = OBJECT,
    version_id: object = None,
    operation: str | None = None,
    expected_attempts: int = 2,
    window_seconds: int = LEGACY_AMBIGUITY_SUPPRESSION_WINDOW_SECONDS,
) -> None:
    """Validate keyed heal_storage_repair_op ERROR logs and 15-minute suppression in chronological order."""
    wanted_version = _normalize_version(version_id)
    matching = [
        ev
        for ev in events
        if ev.get("target") == "rustfs::heal::storage"
        and ev.get("event") == "heal_storage_repair_op"
        and (operation is None or ev.get("operation") == operation)
        and ev.get("bucket") == bucket
        and ev.get("object") == obj
    ]
    if len(matching) < expected_attempts:
        raise AssertionError(
            f"Expected at least {expected_attempts} heal_storage_repair_op events, got {len(matching)}"
        )

    # Sort chronologically instead of assuming pre-sorted log capture.
    matching_sorted = sorted(matching, key=_event_timestamp_seconds)

    first_error_ts_by_scope: dict[tuple, float] = {}
    error_count_by_scope: dict[tuple, int] = {}

    for ev in matching_sorted:
        if ev.get("result") != "failed":
            raise AssertionError(f"Legacy ambiguity storage repair must report result='failed', got {ev.get('result')!r}")
        if ev.get("bucket") != bucket or ev.get("object") != obj:
            raise AssertionError("heal_storage_repair_op missing or mismatched bucket/object")
        if "version_id" not in ev or _normalize_version(ev["version_id"]) != wanted_version:
            raise AssertionError(f"heal_storage_repair_op missing or mismatched version_id: {ev.get('version_id')!r}")
        err_text = str(ev.get("error", ""))
        if (
            "delete recovery found an ambiguous legacy residue" not in err_text
            and "DeleteRecoveryLegacyAmbiguous" not in err_text
        ):
            raise AssertionError(
                f"heal_storage_repair_op missing DeleteRecoveryLegacyAmbiguous error: {ev.get('error')!r}"
            )

        # RustFS heal_storage_repair_op logs emit `operation`, `bucket`, `object`,
        # and `version_id` (not `pool`/`set`). MRF replay (`heal_mrf_object_at_incarnation`,
        # scoped to pool/set) and foreground Admin heals (`recover_delete_transactions` /
        # `heal_object_at_incarnation` / `heal_object_with_receipt`, unscoped) therefore
        # occupy distinct suppression scopes keyed by operation.
        scope_key = (
            ev.get("operation"),
            ev.get("bucket"),
            ev.get("object"),
            wanted_version,
            ev.get("pool"),
            ev.get("set"),
        )
        ts = _event_timestamp_seconds(ev)
        level = str(ev.get("level", "")).upper()
        if level not in ("ERROR", "DEBUG"):
            raise AssertionError(f"Unexpected log level {level!r} on heal_storage_repair_op")

        first_ts = first_error_ts_by_scope.get(scope_key)
        if first_ts is None:
            if level != "ERROR":
                raise AssertionError("First DeleteRecoveryLegacyAmbiguous failure must emit ERROR")
            first_error_ts_by_scope[scope_key] = ts
            error_count_by_scope[scope_key] = 1
        elif ts - first_ts < window_seconds:
            if level != "DEBUG":
                raise AssertionError(
                    f"Repeated failure within {window_seconds}s window must be suppressed to DEBUG, got {level!r}"
                )
        else:
            if level != "ERROR":
                raise AssertionError("Failure after suppression window expiry must emit ERROR again")
            first_error_ts_by_scope[scope_key] = ts
            error_count_by_scope[scope_key] += 1

    if not error_count_by_scope:
        raise AssertionError("No keyed heal_storage_repair_op ERROR observed")


def validate_mrf_parked_listing_and_quiescence(
    listing_snapshot: dict,
    timeline: list[dict],
    *,
    bucket: str = BUCKET,
    obj: str = OBJECT,
    version_id: object = None,
    pool_index: int = 0,
    set_index: int = 0,
    incarnation_id: str | None = None,
) -> dict:
    """Validate MRF responsibility parked in blocked_delete_legacy_ambiguous, heldCount, and quiescence."""
    rows = listing_snapshot.get("responsibilities")
    if not isinstance(rows, list):
        raise AssertionError("MRF responsibility listing missing 'responsibilities' array")
    wanted_version = _normalize_version(version_id)
    matches = [
        row
        for row in rows
        if row.get("bucket") == bucket
        and row.get("object") == obj
        and row.get("status") == "blocked_delete_legacy_ambiguous"
    ]
    if len(matches) != 1:
        raise AssertionError(
            f"Expected exactly 1 blocked_delete_legacy_ambiguous row, got {len(matches)}: {rows}"
        )

    held_count = _require_non_bool_int(_pick_field(listing_snapshot, "heldCount", "held_count"), "heldCount")
    parked_in_snapshot = sum(
        1
        for row in rows
        if row.get("status")
        in {
            "held_unverified_legacy",
            "blocked_delete_generation_conflict",
            "blocked_delete_legacy_ambiguous",
        }
    )
    if held_count < parked_in_snapshot or held_count < 1:
        raise AssertionError(f"heldCount ({held_count}) inconsistent with parked responsibilities ({parked_in_snapshot})")

    row = matches[0]
    rid = _pick_field(row, "responsibilityId", "responsibility_id")
    if not _is_canonical_nonzero_uuid(rid):
        raise AssertionError(f"Invalid responsibilityId: {rid!r}")
    if "versionId" not in row and "version_id" not in row:
        raise AssertionError("MRF responsibility row must expose versionId/version_id field")
    row_ver = _pick_field(row, "versionId", "version_id", required=False)
    if _normalize_version(row_ver) != wanted_version:
        raise AssertionError(f"Version mismatch: {row_ver!r} != {wanted_version!r}")
    if _pick_field(row, "poolIndex", "pool_index") != pool_index:
        raise AssertionError("poolIndex mismatch")
    if _pick_field(row, "setIndex", "set_index") != set_index:
        raise AssertionError("setIndex mismatch")
    row_inc = _pick_field(row, "bucketIncarnationId", "bucket_incarnation_id")
    if not _is_canonical_nonzero_uuid(row_inc) or (incarnation_id is not None and row_inc != incarnation_id):
        raise AssertionError(f"bucketIncarnationId mismatch: {row_inc!r}")
    held_since = _require_non_bool_int(_pick_field(row, "heldSinceMs", "held_since_ms"), "heldSinceMs")
    if held_since <= 0:
        raise AssertionError(f"heldSinceMs must be a positive integer, got {held_since!r}")
    if row.get("accepted") is not None:
        raise AssertionError("blocked_delete_legacy_ambiguous responsibility cannot carry operator acceptance")

    if not timeline:
        raise AssertionError("Missing post-park MRF quiescence timeline")
    for sample in timeline:
        if sample.get("queue_length", 0) != 0 or sample.get("active_tasks", 0) != 0:
            raise AssertionError(f"Parked responsibility re-dispatched into queue/active tasks: {sample}")
        if "failed_tasks" in sample and sample.get("failed_tasks") != 1:
            raise AssertionError(f"Parked responsibility kept failing in loop: {sample}")
    return row


def validate_risk_acceptance_rejection(response: dict, listing_row_after: dict) -> None:
    """Assert operator risk acceptance is rejected on blocked_delete_legacy_ambiguous."""
    status_code = response.get("httpStatus")
    if type(status_code) is not int or status_code < 400 or status_code >= 500:
        raise AssertionError(f"Expected 4xx rejection for acceptUnverifiedRisk, got {status_code!r}")
    body = str(response.get("body", ""))
    if "ambiguous delete residue requires inspection and recheck" not in body:
        raise AssertionError(f"Unexpected risk-acceptance rejection message: {body!r}")
    if listing_row_after.get("status") != "blocked_delete_legacy_ambiguous":
        raise AssertionError(f"Status mutated after rejected risk acceptance: {listing_row_after.get('status')!r}")
    if listing_row_after.get("accepted") is not None:
        raise AssertionError("Rejected risk acceptance must not populate accepted field")


def validate_recheck_convergence(
    recheck_response: dict,
    listing_after: dict,
    disk_after: dict,
    responsibility_id: str,
    *,
    expected_held_count: int = 0,
) -> None:
    """Assert operator cleanup + recheck settles, clears heldCount, and retires responsibility."""
    if recheck_response.get("httpStatus") not in (200, 204) or recheck_response.get("error") is not None:
        raise AssertionError(f"Recheck failed after residue resolution: {recheck_response}")
    held_count = _require_non_bool_int(_pick_field(listing_after, "heldCount", "held_count"), "heldCount")
    if held_count != expected_held_count:
        raise AssertionError(f"Expected heldCount={expected_held_count} after recheck, got {held_count}")
    remaining = [
        row
        for row in listing_after.get("responsibilities", [])
        if _pick_field(row, "responsibilityId", "responsibility_id") == responsibility_id
    ]
    if remaining:
        raise AssertionError(f"Responsibility did not retire after residue removal + recheck: {remaining}")
    if any(d.get("live_xl_meta_present") for d in disk_after.get("drives", [])):
        raise AssertionError("Resolving ambiguous residue must not resurrect live xl.meta")
    if any(d.get("tx_b", {}).get("backup_present") for d in disk_after.get("drives", [])):
        raise AssertionError("Resolved disk state still has TxB backup")


def validate_scheduler_blocked_event(
    events: list[dict],
    *,
    bucket: str = BUCKET,
    obj: str = OBJECT,
    version_id: object = None,
) -> None:
    """Validate heal scheduler emits state='blocked_delete_legacy_ambiguous' with object identity.

    Because `storage.rs` and `scheduler.rs` share the 15-minute `log_legacy_ambiguity`
    suppression gate, `heal_scheduler_state` is normally emitted at `DEBUG` (`error_count == 0`)
    when storage already emitted the `ERROR` for the same scope, or at most one `ERROR`
    (`error_count <= 1`) when invoked without a prior storage `ERROR`.
    """
    wanted_version = _normalize_version(version_id)
    scheduler_events = [
        ev
        for ev in events
        if ev.get("target") == "rustfs::heal::manager"
        and ev.get("event") == "heal_scheduler_state"
        and ev.get("bucket") == bucket
        and ev.get("object") == obj
    ]
    if not scheduler_events:
        raise AssertionError("Missing heal_scheduler_state log event")
    error_count = 0
    for ev in scheduler_events:
        if ev.get("state") != "blocked_delete_legacy_ambiguous":
            raise AssertionError(f"Expected state='blocked_delete_legacy_ambiguous', got {ev.get('state')!r}")
        if ev.get("bucket") != bucket or ev.get("object") != obj:
            raise AssertionError("Scheduler event missing or mismatched bucket/object")
        if "version_id" not in ev or _normalize_version(ev["version_id"]) != wanted_version:
            raise AssertionError(f"Scheduler event missing or mismatched version_id: {ev.get('version_id')!r}")
        level = str(ev.get("level", "")).upper()
        if level == "ERROR":
            error_count += 1
        elif level != "DEBUG":
            raise AssertionError(f"Unexpected scheduler log level {level!r}")
    if error_count > 1:
        raise AssertionError(f"Expected at most 1 ERROR heal_scheduler_state within suppression window, got {error_count}")


# ---------------------------------------------------------------------------
# Real Local RustFS Binary Harness
# ---------------------------------------------------------------------------


def _sigv4_headers(
    host_port: str,
    access_key: str,
    secret_key: str,
    method: str,
    path: str,
    query: list[tuple[str, str]] | tuple[tuple[str, str], ...] = (),
    body: bytes = b"",
    content_type: str | None = None,
) -> dict[str, str]:
    amz_date = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    date_stamp = amz_date[:8]
    payload_hash = hashlib.sha256(body).hexdigest()
    headers = {
        "host": host_port,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if content_type:
        headers["content-type"] = content_type
    elif body:
        headers["content-type"] = "application/json"
    signed_names = sorted(headers)
    signed_headers = ";".join(signed_names)
    canonical_headers = "".join(f"{name}:{headers[name]}\n" for name in signed_names)
    canonical_query = "&".join(
        f"{quote(str(k), safe='-_.~')}={quote(str(v), safe='-_.~')}" for k, v in sorted(query)
    )
    canonical_request = "\n".join([method, path, canonical_query, canonical_headers, signed_headers, payload_hash])
    scope = f"{date_stamp}/{REGION}/s3/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )
    signing_key = ("AWS4" + secret_key).encode("utf-8")
    for part in (date_stamp, REGION, "s3", "aws4_request"):
        signing_key = hmac.new(signing_key, part.encode("utf-8"), hashlib.sha256).digest()
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    headers["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
    return headers


def _signed_request(
    port: int,
    access_key: str,
    secret_key: str,
    method: str,
    path: str,
    *,
    query: list[tuple[str, str]] | tuple[tuple[str, str], ...] = (),
    body: bytes = b"",
    content_type: str | None = None,
) -> tuple[int, bytes]:
    headers = _sigv4_headers(
        f"{HOST}:{port}", access_key, secret_key, method, path, query=query, body=body, content_type=content_type
    )
    target = path if not query else path + "?" + "&".join(
        f"{quote(str(k), safe='-_.~')}={quote(str(v), safe='-_.~')}" for k, v in sorted(query)
    )
    with closing(HTTPConnection(HOST, port, timeout=20)) as conn:
        conn.request(method, target, body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read()


@contextmanager
def _four_disk_rustfs(
    binary: Path,
    access_key: str,
    secret_key: str,
    root: Path,
    *,
    log_name: str = "server.log",
):
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        port = listener.getsockname()[1]
    volumes = []
    for idx in range(4):
        disk = root / f"disk-{idx}"
        disk.mkdir(parents=True, exist_ok=True)
        volumes.append(str(disk))
    (root / "logs").mkdir(exist_ok=True)
    log_filter = (
        "info,rustfs::heal::manager=debug,rustfs::heal::task=debug,"
        "rustfs::heal::storage=debug,rustfs::heal::mrf=debug"
    )
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "NO_PROXY": "*",
        "no_proxy": "*",
        "RUSTFS_UNSAFE_BYPASS_DISK_CHECK": "true",
        "RUSTFS_CONSOLE_ENABLE": "false",
        "RUSTFS_CONSOLE_ADDRESS": f"{HOST}:0",
        "RUSTFS_OBS_LOG_DIRECTORY": str(root / "logs"),
        "RUSTFS_OBS_LOG_STDOUT_ENABLED": "true",
        "RUSTFS_OBS_USE_STDOUT": "true",
        "RUSTFS_OBS_LOGGER_LEVEL": log_filter,
        "RUST_LOG": log_filter,
        "RUSTFS_HEAL_ENABLED": "true",
        "RUSTFS_HEAL_MRF_ENABLE": "true",
        "RUSTFS_SCANNER_ENABLED": "false",
        "RUSTFS_SHARD_INTEGRITY_WRITE": "false",
        "RUSTFS_PUT_RENAME_EARLY_ACK_ENABLE": "false",
    }
    cmd = [
        str(binary.resolve()),
        "--address",
        f"{HOST}:{port}",
        "--access-key",
        access_key,
        "--secret-key",
        secret_key,
        "--region",
        REGION,
        *volumes,
    ]
    with (root / log_name).open("wb") as log:
        process = subprocess.Popen(
            cmd, env=env, cwd=root, start_new_session=True, stdin=subprocess.DEVNULL, stdout=log, stderr=log
        )
    try:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"RustFS exited during startup ({process.returncode})")
            try:
                with closing(HTTPConnection(HOST, port, timeout=1)) as conn:
                    conn.request("GET", "/health/ready")
                    if conn.getresponse().status == 200:
                        break
            except OSError:
                pass
            time.sleep(0.2)
        else:
            raise RuntimeError("RustFS readiness deadline expired")
        yield port, [Path(v) for v in volumes]
    finally:
        stop_process(process)


def _cluster_active_responsibility_count(payload: dict) -> int:
    nodes = payload.get("nodes")
    if isinstance(nodes, list):
        return sum(
            int(node.get("reply", {}).get("summary", {}).get("activeResponsibilityCount", 0))
            for node in nodes
            if isinstance(node, dict) and isinstance(node.get("reply"), dict)
        )
    return int(payload.get("summary", {}).get("activeResponsibilityCount", 0))


def _collect_all_log_events(root: Path, *, log_name: str = "server.log") -> list[dict]:
    """Read RustFS JSON events from one canonical sink without duplicating stdout + file sinks."""
    stdout_log = root / log_name
    if stdout_log.is_file():
        events = parse_rustfs_log_events(stdout_log)
        if events:
            return events
    events = []
    logs_dir = root / "logs"
    if logs_dir.is_dir():
        for path in sorted(logs_dir.rglob("*")):
            if path.is_file():
                events.extend(parse_rustfs_log_events(path))
    return events


def exercise_local_rustfs(binary: Path) -> dict:
    """Execute full #9669 black-box + on-disk + log contract against a real 4-disk RustFS binary."""
    access_key = f"rustfs9669-{secrets.token_hex(4)}"
    secret_key = f"secret9669-{secrets.token_hex(12)}"
    with tempfile.TemporaryDirectory(prefix="rustfs-9669-") as directory:
        root = Path(directory)
        with _four_disk_rustfs(binary, access_key, secret_key, root, log_name="server-setup.log") as (port, disks):
            status, body = _signed_request(port, access_key, secret_key, "PUT", f"/{BUCKET}")
            if status != 200:
                raise AssertionError(f"CreateBucket failed with HTTP {status}: {body.decode('utf-8', 'replace')}")

            # Block disk-3 bucket path so PUT records a real durable MRF partial-write intent.
            blocked_bucket = disks[3] / BUCKET
            held_bucket = disks[3] / f".fixture-{BUCKET}"
            blocked_bucket.rename(held_bucket)
            blocked_bucket.touch()

            status, body = _signed_request(
                port,
                access_key,
                secret_key,
                "PUT",
                f"/{BUCKET}/{OBJECT}",
                body=b"older-generation-payload-9669",
                content_type="application/octet-stream",
            )
            if status != 200:
                raise AssertionError(f"Degraded PutObject failed with HTTP {status}: {body.decode('utf-8', 'replace')}")

            # Wait for durable MRF active responsibility before deleting the object.
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                st, raw = _signed_request(port, access_key, secret_key, "GET", MRF_CLUSTER_PATH)
                if st == 200 and _cluster_active_responsibility_count(json.loads(raw.decode("utf-8"))) >= 1:
                    break
                time.sleep(0.2)
            else:
                raise AssertionError("MRF did not record active partial-write responsibility")

            # Wait >1s and PUT a newer object to obtain genuine strictly newer xl.meta bytes for TxB.
            time.sleep(1.5)
            status, _ = _signed_request(
                port,
                access_key,
                secret_key,
                "PUT",
                f"/{BUCKET}/newer-src",
                body=b"newer-generation-payload-9669",
                content_type="application/octet-stream",
            )
            if status != 200:
                raise AssertionError(f"PutObject newer-src failed: HTTP {status}")
            newer_xl_meta = (disks[0] / BUCKET / "newer-src" / "xl.meta").read_bytes()
            _signed_request(port, access_key, secret_key, "DELETE", f"/{BUCKET}/newer-src")

            # Delete the target object (0/4 live xl.meta) and seed unjournaled TxB xl.meta.bkp on disk 0.
            status, body = _signed_request(port, access_key, secret_key, "DELETE", f"/{BUCKET}/{OBJECT}")
            if status not in (200, 204):
                raise AssertionError(f"DeleteObject failed: HTTP {status}: {body.decode('utf-8', 'replace')}")
            tx_b_dir = disks[0] / BUCKET / OBJECT / str(uuid.uuid4())
            tx_b_dir.mkdir(parents=True, exist_ok=True)
            (tx_b_dir / "xl.meta.bkp").write_bytes(newer_xl_meta)

            blocked_bucket.unlink()
            held_bucket.rename(blocked_bucket)

        before_restart_disk = inspect_9669_disk_trees(disks, BUCKET, OBJECT)
        # Degraded DELETE ran with disks[3] blocked, so disks[0..2] must hold committed TxA
        # receipts (`delete-quorum-committed`) while disks[3] has not yet received TxA.
        online_tx_a_ids = set()
        for idx in range(3):
            tx_a = before_restart_disk["drives"][idx].get("tx_a")
            if (
                not isinstance(tx_a, dict)
                or tx_a.get("state") not in ("QuorumCommitted", "CommitFinished")
                or not tx_a.get("receipt_sha256")
            ):
                raise AssertionError(f"Expected committed TxA receipt on online drive {idx} before restart, got {tx_a!r}")
            online_tx_a_ids.add(tx_a["transaction_id"])
        if len(online_tx_a_ids) != 1:
            raise AssertionError(f"Expected a single shared TxA transaction across disks[0..2], got {online_tx_a_ids!r}")
        expected_tx_a_id = next(iter(online_tx_a_ids))
        if before_restart_disk["drives"][3].get("tx_a") is not None:
            raise AssertionError(
                f"Blocked drive 3 should not hold TxA before restart, got {before_restart_disk['drives'][3].get('tx_a')!r}"
            )

        # Restart RustFS to force durable MRF replay against the 0/4 live xl.meta + 1/4 TxB state.
        with _four_disk_rustfs(binary, access_key, secret_key, root, log_name="server-replay.log") as (port, disks):
            status, _ = _signed_request(port, access_key, secret_key, "HEAD", f"/{BUCKET}/{OBJECT}")
            if status != 404:
                raise AssertionError(f"Expected 404 HEAD for deleted object, got HTTP {status}")

            parked_snapshot = None
            parked_row = None
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline:
                st, raw = _signed_request(port, access_key, secret_key, "GET", MRF_LIST_PATH)
                if st == 200:
                    snap = json.loads(raw.decode("utf-8"))
                    rows = [
                        r
                        for r in snap.get("responsibilities", [])
                        if r.get("bucket") == BUCKET and r.get("object") == OBJECT and r.get("status") == "blocked_delete_legacy_ambiguous"
                    ]
                    if rows:
                        parked_snapshot = snap
                        parked_row = rows[0]
                        break
                time.sleep(0.25)
            if parked_snapshot is None or parked_row is None:
                raise AssertionError("MRF responsibility did not park as blocked_delete_legacy_ambiguous")

            # Verify TxB xl.meta.bkp and 0/4 live xl.meta survived MRF replay, and that TxA
            # converged to CommitFinished across all 4/4 drives (disks[0..2] + returning disks[3]),
            # then snapshot the post-park steady state before Admin heal.
            parked_disk = inspect_9669_disk_trees(disks, BUCKET, OBJECT)
            if any(d["live_xl_meta_present"] for d in parked_disk["drives"]):
                raise AssertionError("MRF replay resurrected live xl.meta on at least one drive")
            before_amb = next(d for d in before_restart_disk["drives"] if d["tx_b"]["state"] == "LegacyAmbiguous")
            parked_amb = next(
                (d for d in parked_disk["drives"] if d["tx_b"]["state"] == "LegacyAmbiguous"),
                None,
            )
            if parked_amb is None or (
                parked_amb["disk"],
                parked_amb["tx_b"]["backup_sha256"],
                parked_amb["tx_b"]["backup_size"],
            ) != (
                before_amb["disk"],
                before_amb["tx_b"]["backup_sha256"],
                before_amb["tx_b"]["backup_size"],
            ):
                raise AssertionError("TxB LegacyAmbiguous xl.meta.bkp was modified or dropped during MRF replay")
            for idx, p_drv in enumerate(parked_disk["drives"]):
                tx_a = p_drv.get("tx_a")
                if (
                    not isinstance(tx_a, dict)
                    or tx_a.get("transaction_id") != expected_tx_a_id
                    or tx_a.get("state") != "CommitFinished"
                    or not tx_a.get("receipt_sha256")
                ):
                    raise AssertionError(
                        f"Expected TxA {expected_tx_a_id} in CommitFinished on drive {idx} after MRF park, got {tx_a!r}"
                    )

            # Verify quiescence across backoff ticks.
            timeline = []
            for _ in range(3):
                _, raw_cluster = _signed_request(port, access_key, secret_key, "GET", MRF_CLUSTER_PATH)
                active_count = _cluster_active_responsibility_count(json.loads(raw_cluster.decode("utf-8")))
                timeline.append(
                    {
                        "queue_length": active_count,
                        "active_tasks": active_count,
                    }
                )
                time.sleep(1.0)
            validate_mrf_parked_listing_and_quiescence(
                parked_snapshot,
                timeline,
                bucket=BUCKET,
                obj=OBJECT,
                version_id=None,
                pool_index=0,
                set_index=0,
                incarnation_id=parked_row["bucketIncarnationId"],
            )

            # Reject acceptUnverifiedRisk.
            risk_payload = json.dumps(
                {
                    "action": "acceptUnverifiedRisk",
                    "responsibilityId": parked_row["responsibilityId"],
                    "expectedBucketIncarnationId": parked_row["bucketIncarnationId"],
                    "acknowledgeUnverifiedDataRisk": True,
                    "acknowledgeUnknownSourceIncarnation": False,
                    "acknowledgeBucketIncarnationMismatch": False,
                    "reason": "9669 regression verifies risk acceptance refusal",
                    "reference": "ISSUE-9669",
                    "requestId": str(uuid.uuid4()),
                }
            ).encode("utf-8")
            risk_status, risk_body = _signed_request(
                port, access_key, secret_key, "POST", MRF_ACTIONS_PATH, body=risk_payload
            )
            _, raw_after_risk = _signed_request(port, access_key, secret_key, "GET", MRF_LIST_PATH)
            after_risk_row = next(
                r for r in json.loads(raw_after_risk.decode("utf-8"))["responsibilities"]
                if r["responsibilityId"] == parked_row["responsibilityId"]
            )
            validate_risk_acceptance_rejection(
                {"httpStatus": risk_status, "body": risk_body.decode("utf-8", "replace")},
                after_risk_row,
            )

            # Trigger explicit Admin v3 object heal twice within 15-min suppression window.
            heal_body = json.dumps({"recursive": False, "dryRun": False, "remove": False, "recreate": False, "scanMode": 0}).encode("utf-8")
            for attempt in range(1, 3):
                h_status, h_raw = _signed_request(
                    port, access_key, secret_key, "POST", f"/rustfs/admin/v3/heal/{BUCKET}/{OBJECT}", body=heal_body
                )
                if h_status != 200:
                    raise AssertionError(f"Admin heal trigger {attempt} failed: HTTP {h_status}")
                token = json.loads(h_raw.decode("utf-8"))["clientToken"]
                poll_deadline = time.monotonic() + 20
                while time.monotonic() < poll_deadline:
                    p_status, p_raw = _signed_request(
                        port,
                        access_key,
                        secret_key,
                        "POST",
                        f"/rustfs/admin/v3/heal/{BUCKET}/{OBJECT}",
                        query=[("clientToken", token)],
                    )
                    if p_status == 200 and json.loads(p_raw.decode("utf-8")).get("summary") in ("finished", "stopped"):
                        break
                    time.sleep(0.2)
                else:
                    raise AssertionError(f"Admin v3 object heal attempt {attempt} timed out before finishing")

            after_disk = inspect_9669_disk_trees(disks, BUCKET, OBJECT)
            validate_9669_on_disk_preservation(parked_disk, after_disk, require_tx_a=True)

            events = _collect_all_log_events(root, log_name="server-replay.log")
            validate_heal_storage_repair_op_logs(
                events,
                bucket=BUCKET,
                obj=OBJECT,
                version_id=None,
                operation="heal_mrf_object_at_incarnation",
                expected_attempts=1,
            )
            validate_heal_storage_repair_op_logs(
                events,
                bucket=BUCKET,
                obj=OBJECT,
                version_id=None,
                operation="recover_delete_transactions",
                expected_attempts=2,
            )
            validate_scheduler_blocked_event(events, bucket=BUCKET, obj=OBJECT, version_id=None)

            # Resolve residue on disk and verify recheck convergence.
            for child in (disks[0] / BUCKET / OBJECT).iterdir():
                if child.is_dir() and (child / "xl.meta.bkp").exists():
                    for item in child.iterdir():
                        item.unlink()
                    child.rmdir()
            recheck_payload = json.dumps(
                {
                    "action": "recheck",
                    "responsibilityId": parked_row["responsibilityId"],
                    "expectedBucketIncarnationId": parked_row["bucketIncarnationId"],
                }
            ).encode("utf-8")
            rec_status, rec_body = _signed_request(
                port, access_key, secret_key, "POST", MRF_ACTIONS_PATH, body=recheck_payload
            )
            listing_after = None
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                _, raw_list = _signed_request(port, access_key, secret_key, "GET", MRF_LIST_PATH)
                snap_after = json.loads(raw_list.decode("utf-8"))
                if snap_after.get("heldCount") == 0 and not any(
                    r.get("responsibilityId") == parked_row["responsibilityId"]
                    for r in snap_after.get("responsibilities", [])
                ):
                    listing_after = snap_after
                    break
                time.sleep(0.25)
            if listing_after is None:
                raise AssertionError("MRF responsibility did not converge after residue removal + recheck")

            final_disk = inspect_9669_disk_trees(disks, BUCKET, OBJECT)
            validate_recheck_convergence(
                {"httpStatus": rec_status, "error": None if rec_status in (200, 204) else rec_body.decode("utf-8", "replace")},
                listing_after,
                final_disk,
                parked_row["responsibilityId"],
            )
            return copy.deepcopy(
                {
                    "case_id": "heal.delete-legacy-ambiguous-9669",
                    "responsibility_id": parked_row["responsibilityId"],
                    "bucket_incarnation_id": parked_row["bucketIncarnationId"],
                    "converged": True,
                }
            )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustfs-bin", required=True, type=Path)
    args = parser.parse_args()
    result = exercise_local_rustfs(args.rustfs_bin)
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
