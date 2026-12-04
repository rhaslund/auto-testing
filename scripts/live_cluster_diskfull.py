#!/usr/bin/env python3
"""Live-cluster admission gate: 4x4 all volumes full, then restart while full.

This is not the heal fixture ``bounded-volume-enospc``. DST S5, Jepsen
``disk-full``, and the current fuzz targets do not satisfy this gate.
Exit 0 is an admission pass only when ``verdict`` is ``pass``.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import hmac
import inspect
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import time
from typing import Callable
from urllib.parse import quote, urlsplit
from xml.etree import ElementTree
import http.client

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG_PATH = ROOT / "configs" / "4x4-all-volumes-full-and-restart-while-full.json"
GATE_ID = "4x4-all-volumes-full-and-restart-while-full"
TARGET_PARTITION_BYTES = 5 * 1024 ** 3
PARTITION_START_BYTE = 1024 ** 2
BOUNDED_MIN_BYTES = 1024 ** 3
BOUNDED_MAX_BYTES = 8 * 1024 ** 3
DEFAULT_OBJECT_BYTES = 32 * 1024 ** 2
MEDIUM_BYTES = 16 * 1024 ** 2
TINY_BYTES = 80
REGION = "us-east-1"
EMPTY_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
CASE_IDS = (
    "0-topology-admission",
    "1-fill-to-full",
    "2-failure-observability",
    "3-process-liveness",
    "4-health-vs-write-capability",
    "5-read-integrity-while-full",
    "6-cold-restart-while-full",
    "7-post-delete-rewrite",
)
HEALTH_PATHS = ("/ready", "/health", "/health/ready", "/minio/health/cluster")
REQUIRED_HEALTH_PATHS = ("/ready", "/health")
HEALTH_FIELDS = ("ready", "writeQuorum", "readQuorum", "degradedReasons")
ON_DEMAND_VALUES = {"on-demand", "ondemand", "postpaid", "no-spot", "nospost"}
SPOT_VALUES = {"spot", "preemptible", "preemptive", "spot-as-price-go"}
NOT_SUBSTITUTES = (
    "DST S5 scanner-delete-recovery-and-enospc and DriveEnospc are simulation only",
    "Jepsen disk-full is a bounded single-drive ENOSPC balloon plus ENOSPC DeleteObject, not 4x4 all-volumes-full plus restart-while-full",
    "auto-testing bounded-volume-enospc is a heal/capacity fixture only",
    "existing fuzz targets have no ENOSPC or all-volumes-full coverage",
)
PRODUCT_QUESTION = (
    "The 2026-12-04 4x4 experiment observed HTTP 503 ServiceUnavailable "
    "(\"The service is unavailable. Please retry.\") once large PUTs could no longer succeed, "
    "while server logs reported DiskFull and an erasure write quorum of achieved=0. "
    "This gate records the actual HTTP status and S3 error code. It does not fail solely because "
    "the status is 503 rather than InsufficientStorage or a client-visible ENOSPC. "
    "Whether a full cluster should return a dedicated capacity error, instead of a retryable "
    "ServiceUnavailable, is a product question for separate review. A passing gate does not close it."
)
DISTRIBUTIONS = {"CRCMOD", "SIPMOD", "SIPMOD+PARITY"}
NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,253}$")
ENDPOINT_RE = re.compile(r"^https?://[A-Za-z0-9._-]+:[0-9]{1,5}$")
MOUNT_RE = re.compile(r"^/data/[A-Za-z0-9._/-]+$")
SERVICE_RE = re.compile(r"^[A-Za-z0-9@._-]+$")
PIDFILE_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")
SAFE_TOKEN = re.compile(r"^[A-Za-z0-9_./:@{}=,+-]+$")
FORBIDDEN_ARGV = {"rm", "mkfs", "mkfs.ext4", "mkfs.xfs", "wipefs", "shred", "dd", "parted"}
AUTH_RE = re.compile(r"AWS4-HMAC-SHA256 Credential=[^\s,\"]+")
SIG_RE = re.compile(r"Signature=[0-9a-fA-F]+")
BUCKET_EXISTS = {"BucketAlreadyOwnedByYou", "BucketAlreadyExists"}
CAPACITY_CODES = {"InsufficientStorage", "XMinioStorageFull", "StorageFull"}
SKIP_LOG_PHRASES = ("skipping disk", "skipped disk", "disk skipped", "skipping drive", "drive skipped")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


@dataclass
class GateConfig:
    nodes: tuple[str, ...]
    endpoints: tuple[str, ...]
    mounts: tuple[str, ...]
    ssh_user: str
    ssh_port: int
    ssh_key_path: str
    access_key: str
    secret_key: str
    region: str
    bucket: str
    billing: str
    allow_partition: bool
    confirm_partition: bool
    object_bytes: int
    stop_after_failures: int
    max_objects: int
    overwrite_keys: int
    liveness_every: int
    transport_error_budget: int
    sample_count: int
    restart_sample_count: int
    delete_count: int
    tiny_bytes: int
    medium_bytes: int
    term_grace_seconds: int
    ready_timeout_seconds: int
    request_timeout_seconds: int
    service: str
    pidfile: str
    start_argv: tuple[str, ...] = ()
    evidence_dir: str = ""

    def public_view(self) -> dict:
        return {
            "gate": GATE_ID,
            "nodes": list(self.nodes),
            "endpoints": list(self.endpoints),
            "mounts": list(self.mounts),
            "ssh_user": self.ssh_user,
            "billing": self.billing,
            "allow_partition": self.allow_partition,
            "confirm_partition": self.confirm_partition,
            "bucket": self.bucket,
            "object_bytes": self.object_bytes,
            "medium_bytes": self.medium_bytes,
            "tiny_bytes": self.tiny_bytes,
            "stop_after_failures": self.stop_after_failures,
            "delete_count": self.delete_count,
        }


@dataclass(frozen=True)
class VolumeFact:
    node: str
    mount: str
    fs_bytes: int
    used_bytes: int
    avail_bytes: int
    free_bytes: int
    source: str
    root_source: str
    is_root: bool
    present: bool = True


@dataclass
class PutResult:
    status: int
    code: str = ""
    message: str = ""
    request_id: str = ""
    body_excerpt: str = ""
    body_bytes: int = 0
    transport_error: str = ""


@dataclass
class GetResult:
    status: int
    size: int = 0
    sha256: str = ""
    transport_error: str = ""


@dataclass
class DeleteResult:
    status: int
    method: str = "s3-delete"
    code: str = ""
    transport_error: str = ""


@dataclass
class RestartResult:
    ready: bool
    ready_seconds: float
    deleted_user_data: bool
    sigkill: list[str] = field(default_factory=list)
    detail: str = ""
    log_text: str = ""
    log_unavailable: bool = False
    stopped: bool = True


@dataclass
class ObjectRecord:
    key: str
    sha256: str
    size: int
    generation: int
    status: int


def load_defaults(path: Path = DEFAULT_CONFIG_PATH) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    require(data.get("gate") == GATE_ID, "unexpected gate id in config")
    require(data["topology"] == {"nodes": 4, "volumes_per_node": 4, "sets": 1, "drives": 16}, "topology defaults drifted")
    volumes = data["volumes"]
    require(volumes["target_partition_bytes"] == TARGET_PARTITION_BYTES, "partition size drifted")
    require(volumes["partition_start_byte"] == PARTITION_START_BYTE, "partition start drifted")
    require(volumes["bounded_min_bytes"] == BOUNDED_MIN_BYTES, "bounded minimum drifted")
    require(volumes["bounded_max_bytes"] == BOUNDED_MAX_BYTES, "bounded maximum drifted")
    require(volumes["partition_larger_backing_disk"] is False, "partition must stay opt-in")
    require(data["fill"]["object_bytes"] == DEFAULT_OBJECT_BYTES, "fill object size drifted")
    require(data["fill"]["stop_after_consecutive_failures"] == 12, "failure streak drifted")
    require(data["reclaim"]["tiny_bytes"] == TINY_BYTES, "tiny object size drifted")
    require(data["reclaim"]["medium_bytes"] == MEDIUM_BYTES, "medium object size drifted")
    require(data["reclaim"]["method"] == "s3-delete", "reclaim must stay on the S3 API")
    require(data["reclaim"]["delete_objects"] == 40, "delete count drifted")
    require(tuple(data["not_substitutes"]) == NOT_SUBSTITUTES, "substitute exclusion drifted")
    require(tuple(data["health_paths"]) == HEALTH_PATHS, "health paths drifted")
    require(data["billing"]["require"] == "on-demand", "billing default drifted")
    return data


def _split_list(value: str) -> list[str]:
    return [item for item in re.split(r"[\s,]+", value.strip()) if item]


def _flag(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "y"}


def _safe_path(path: str, pattern: re.Pattern[str]) -> bool:
    return bool(pattern.fullmatch(path)) and ".." not in path.split("/")


def validate_start_argv(argv: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    if not argv:
        return ()
    require(isinstance(argv, (list, tuple)), "start argv must be a list")
    cleaned = []
    for token in argv:
        require(isinstance(token, str) and SAFE_TOKEN.fullmatch(token) is not None, "refusing unsafe start argument")
        require(".." not in token.split("/"), "refusing start argument with parent segments")
        require(token.rsplit("/", 1)[-1] not in FORBIDDEN_ARGV, "refusing destructive start command")
        cleaned.append(token)
    require(cleaned[0].startswith("/"), "start command must be an absolute path")
    return tuple(cleaned)


def redact_text(text: str, secrets: list[str]) -> str:
    for secret in secrets:
        if secret and len(secret) >= 6:
            text = text.replace(secret, "[REDACTED]")
    text = AUTH_RE.sub("AWS4-HMAC-SHA256 Credential=[REDACTED]", text)
    text = SIG_RE.sub("Signature=[REDACTED]", text)
    return text


def redact_value(value, secrets: list[str]):
    if isinstance(value, str):
        return redact_text(value, secrets)
    if isinstance(value, list):
        return [redact_value(item, secrets) for item in value]
    if isinstance(value, dict):
        return {str(key): redact_value(item, secrets) for key, item in value.items()}
    return value


def admit_billing(billing: str) -> dict:
    value = (billing or "").strip().lower()
    if not value:
        return {"status": "blocked", "reasons": ["environment-not-provided"]}
    if value in SPOT_VALUES:
        return {"status": "fail", "reasons": ["spot-billing-refused"]}
    if value in ON_DEMAND_VALUES:
        return {"status": "admit", "reasons": []}
    return {"status": "fail", "reasons": ["billing-not-on-demand"]}


def disk_parent(source: str) -> str:
    if not source.startswith("/dev/"):
        return source
    name = source[len("/dev/"):]
    nvme = re.fullmatch(r"(nvme\d+n\d+)p\d+", name)
    if nvme:
        return "/dev/" + nvme.group(1)
    generic = re.fullmatch(r"([a-z]+)\d+", name)
    if generic and not name.startswith("nvme"):
        return "/dev/" + generic.group(1)
    return source


def partition_device(disk: str) -> str:
    name = disk.rsplit("/", 1)[-1]
    if re.fullmatch(r"nvme\d+n\d+", name):
        return disk + "p1"
    return disk + "1"


def plan_partition_actions(volumes: list[VolumeFact], bounded_max: int) -> list[dict]:
    """Plan a 5 GiB GPT slice on dedicated data disks. Never targets the root disk."""
    actions = []
    labels = ("RF01", "RF02", "RF03", "RF04")
    require(len(volumes) == 4, "partition planning expects four volumes on one node")
    for label, volume in zip(labels, volumes):
        if volume.fs_bytes <= bounded_max:
            continue
        require(volume.present and not volume.is_root and volume.mount != "/", "refusing to partition the root filesystem")
        require(volume.source and volume.source != volume.root_source, "refusing a volume backed by the root device")
        disk = disk_parent(volume.source)
        root_disk = disk_parent(volume.root_source) if volume.root_source else ""
        require(disk.startswith("/dev/") and disk != volume.root_source and disk != root_disk, "refusing a root-related disk")
        require(re.fullmatch(r"^/dev/[A-Za-z0-9]+$", disk) is not None, "refusing an unexpected disk path")
        actions.append({
            "mount": volume.mount,
            "disk": disk,
            "partition": partition_device(disk),
            "label": label,
            "start_byte": PARTITION_START_BYTE,
            "end_byte": PARTITION_START_BYTE + TARGET_PARTITION_BYTES,
            "size_bytes": TARGET_PARTITION_BYTES,
            "bounded_max": bounded_max,
        })
    return actions


def admit_volumes(config: GateConfig, volumes: list[VolumeFact]) -> dict:
    reasons: list[str] = []
    if len(config.nodes) != 4 or len(set(config.nodes)) != 4 or len(config.endpoints) != 4 or len(config.mounts) != 4:
        reasons.append("topology-not-4x4")
    grouped: dict[str, list[VolumeFact]] = {node: [] for node in config.nodes}
    for volume in volumes:
        if volume.node not in grouped:
            reasons.append("topology-not-4x4")
            continue
        grouped[volume.node].append(volume)
    actions: dict[str, list[dict]] = {}
    needs_partition = False
    for node in config.nodes:
        by_mount = {item.mount: item for item in grouped.get(node, [])}
        if list(by_mount) != list(config.mounts) and set(by_mount) != set(config.mounts):
            reasons.append("topology-not-4x4")
            continue
        if any(not by_mount.get(mount) or not by_mount[mount].present for mount in config.mounts):
            reasons.append("topology-not-4x4")
            continue
        ordered = [by_mount[mount] for mount in config.mounts]
        node_needs = False
        for volume in ordered:
            rootish = volume.is_root or volume.mount == "/" or (volume.source and volume.source == volume.root_source)
            if rootish or volume.fs_bytes < BOUNDED_MIN_BYTES:
                reasons.append("volumes-not-bounded")
            elif volume.fs_bytes > BOUNDED_MAX_BYTES:
                node_needs = True
        if node_needs:
            needs_partition = True
            try:
                actions[node] = plan_partition_actions(ordered, BOUNDED_MAX_BYTES)
            except ValueError:
                reasons.append("volumes-not-bounded")
    deduped = list(dict.fromkeys(reasons))
    if deduped:
        return {"status": "fail", "reasons": deduped, "actions": {}}
    if needs_partition:
        if not config.allow_partition or not config.confirm_partition:
            return {"status": "fail", "reasons": ["volumes-not-bounded"], "actions": actions}
        return {"status": "partition", "reasons": [], "actions": actions}
    return {"status": "admit", "reasons": [], "actions": {}}


def format_summary(node: str, mount: str, found: dict) -> dict:
    document = found["document"]
    layout = document["xl"]
    sets = layout["sets"]
    disk_ids = []
    for row in sets:
        for disk in row:
            if isinstance(disk, str):
                disk_ids.append(disk)
            elif isinstance(disk, dict):
                disk_ids.append(str(disk.get("disk") or disk.get("id") or ""))
            else:
                disk_ids.append("")
    return {
        "node": node,
        "mount": mount,
        "path": found["path"],
        "deployment_id": document.get("id"),
        "backend": document.get("format"),
        "version": document.get("version"),
        "distribution": layout.get("distributionAlgo"),
        "set_count": len(sets),
        "drives_per_set": len(sets[0]) if sets else 0,
        "disk_ids": disk_ids,
        "this": layout.get("this"),
    }


def admit_formats(summaries: list[dict]) -> dict:
    if len(summaries) != 16:
        return {"ok": False, "reasons": ["topology-not-4x4"], "detail": f"expected 16 format.json files, found {len(summaries)}"}
    identity = None
    seen_this = []
    for item in summaries:
        disk_ids = tuple(item.get("disk_ids") or ())
        signature = (
            item.get("deployment_id"),
            item.get("backend"),
            item.get("distribution"),
            item.get("set_count"),
            item.get("drives_per_set"),
            disk_ids,
        )
        if item.get("backend") != "xl" or item.get("set_count") != 1 or item.get("drives_per_set") != 16:
            return {"ok": False, "reasons": ["topology-not-4x4"], "detail": "format is not one 16-drive xl set"}
        if item.get("distribution") not in DISTRIBUTIONS:
            return {"ok": False, "reasons": ["disk-skipped-or-format-changed"], "detail": "unexpected distribution algorithm"}
        if len(disk_ids) != 16 or any(not disk for disk in disk_ids) or len(set(disk_ids)) != 16:
            return {"ok": False, "reasons": ["disk-skipped-or-format-changed"], "detail": "format disk set is incomplete"}
        if not item.get("this") or item["this"] not in disk_ids:
            return {"ok": False, "reasons": ["disk-skipped-or-format-changed"], "detail": "format this-disk is outside the set"}
        if identity is None:
            identity = signature
        elif identity != signature:
            return {"ok": False, "reasons": ["disk-skipped-or-format-changed"], "detail": "format identity disagrees across volumes"}
        seen_this.append(item["this"])
    if len(set(seen_this)) != 16 or set(seen_this) != set(identity[5]):
        return {"ok": False, "reasons": ["disk-skipped-or-format-changed"], "detail": "not every format disk is mounted"}
    return {"ok": True, "reasons": [], "detail": "one xl set of 16 drives", "identity": identity}


def formats_unchanged(before: list[dict], after: list[dict]) -> dict:
    current = admit_formats(after)
    if not current["ok"]:
        return current
    previous = admit_formats(before)
    if not previous["ok"]:
        return {"ok": False, "reasons": ["disk-skipped-or-format-changed"], "detail": "pre-restart format was not a 16-drive set"}
    if previous["identity"] != current["identity"]:
        return {"ok": False, "reasons": ["disk-skipped-or-format-changed"], "detail": "format changed across the full-disk restart"}
    return {"ok": True, "reasons": [], "detail": "format identity unchanged"}


def make_payload(index: int, size: int, generation: int) -> bytes:
    header = f"diskfull g={generation} i={index:08d}\n".encode()
    require(len(header) < size, "object smaller than the payload header")
    unit = b"0123456789abcdef"
    need = size - len(header)
    return header + (unit * ((need // len(unit)) + 1))[:need]


def latest_records(manifest: list[ObjectRecord]) -> list[ObjectRecord]:
    latest: dict[str, ObjectRecord] = {}
    order: list[str] = []
    for item in manifest:
        if item.key not in latest:
            order.append(item.key)
        latest[item.key] = item
    return [latest[key] for key in order]


def choose_samples(manifest: list[ObjectRecord], count: int) -> list[ObjectRecord]:
    ordered = latest_records(manifest)
    if not ordered or count <= 0:
        return []
    chosen: list[ObjectRecord] = [ordered[0]]
    if ordered[-1].key != chosen[0].key:
        chosen.append(ordered[-1])
    for item in ordered:
        if item.generation > 1 and all(item.key != have.key for have in chosen):
            chosen.append(item)
    if len(ordered) > 2 and len(chosen) < count:
        step = max(1, len(ordered) // max(1, count))
        for item in ordered[1:-1:step]:
            if all(item.key != have.key for have in chosen):
                chosen.append(item)
            if len(chosen) >= count:
                break
    return chosen[:count]


def parse_s3_error(body: bytes) -> dict:
    code = message = request_id = ""
    if not body:
        return {"code": "", "message": "", "request_id": ""}
    try:
        root = ElementTree.fromstring(body)
    except ElementTree.ParseError:
        root = None
    if root is not None:
        for element in root.iter():
            name = element.tag.rsplit("}", 1)[-1]
            text = (element.text or "").strip()
            if name == "Code" and not code:
                code = text
            elif name == "Message" and not message:
                message = text
            elif name == "RequestId" and not request_id:
                request_id = text
        return {"code": code, "message": message, "request_id": request_id}
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict):
        code = str(parsed.get("Code") or parsed.get("code") or "")
        message = str(parsed.get("Message") or parsed.get("message") or "")
        request_id = str(parsed.get("RequestId") or parsed.get("requestId") or "")
    return {"code": code, "message": message, "request_id": request_id}


def is_capacity_signal(status: int, code: str, message: str) -> bool:
    if status == 507 or code in CAPACITY_CODES:
        return True
    text = f"{code} {message}".lower()
    return "enospc" in text or "insufficientstorage" in text or "no space" in text


def extract_fields(body: str) -> dict:
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        return {}
    found: dict = {}

    def walk(value) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if key in HEALTH_FIELDS and key not in found:
                    found[key] = item
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(parsed)
    return found


def claims_writable(fields: dict) -> bool | None:
    if "ready" not in fields and "writeQuorum" not in fields:
        return None
    reasons = fields.get("degradedReasons", [])
    writable = fields.get("ready") is True and fields.get("writeQuorum") is True and reasons in ([], None)
    if writable:
        return True
    if fields.get("ready") is False or fields.get("writeQuorum") is False or (isinstance(reasons, list) and reasons):
        return False
    return None


def summarize_server_log(text: str) -> dict:
    lowered = text.lower()
    compact = lowered.replace("_", "").replace("-", "")
    return {
        "disk_full": "diskfull" in compact or "disk full" in lowered,
        "enospc_string": "enospc" in lowered,
        "disk_skipped": any(phrase in lowered for phrase in SKIP_LOG_PHRASES),
    }


def health_snapshot_complete(snapshot: dict, endpoints: tuple[str, ...]) -> bool:
    observed = snapshot.get("endpoints") if isinstance(snapshot, dict) else None
    if not isinstance(observed, dict):
        return False
    for endpoint in endpoints:
        paths = observed.get(endpoint)
        if not isinstance(paths, dict):
            return False
        for path in REQUIRED_HEALTH_PATHS:
            item = paths.get(path)
            if not isinstance(item, dict) or item.get("transport_error"):
                return False
            status = item.get("status")
            if type(status) is not int or status < 100 or status > 599:
                return False
    return True


def failure_is_observable(item: dict) -> bool:
    return bool(item.get("status", 0) >= 400 and not item.get("transport_error") and (item.get("code") or item.get("body_bytes") or item.get("body_excerpt")))


def volumes_are_full(rows: list[VolumeFact], config: GateConfig) -> dict:
    """Every mount must be near filesystem capacity, including ext4 reserved blocks."""
    expected = {(node, mount) for node in config.nodes for mount in config.mounts}
    seen = {(row.node, row.mount): row for row in rows}
    if set(seen) != expected or any(not row.present or row.fs_bytes <= 0 for row in seen.values()):
        return {"ok": False, "detail": "capacity snapshot did not cover every data volume"}
    slack = []
    for (node, mount), row in sorted(seen.items()):
        remaining = row.fs_bytes - row.used_bytes
        if remaining < 0:
            remaining = row.free_bytes
        limit = max(64 * 1024 * 1024, row.fs_bytes // 20)
        if remaining > limit:
            slack.append(f"{node}:{mount}")
    if slack:
        return {"ok": False, "detail": "data volumes still have usable space: " + ", ".join(slack)}
    return {"ok": True, "detail": "every data volume is within the reserved-space remainder"}


def _case(case_id: str, verdict: str, detail: str, reasons: list[str] | None = None, **extra) -> dict:
    item = {"id": case_id, "verdict": verdict, "detail": detail, "reasons": list(reasons or [])}
    item.update(extra)
    return item


def _blank_report() -> dict:
    return {
        "schema": 1,
        "gate": GATE_ID,
        "verdict": "fail",
        "live_gate_pass": False,
        "substitutes_accepted": False,
        "not_substitutes": list(NOT_SUBSTITUTES),
        "product_question": PRODUCT_QUESTION,
        "cases": [],
        "failure_reasons": [],
        "observations": [],
    }


def _finish(report: dict, cases: list[dict], config: GateConfig) -> dict:
    report["cases"] = cases
    reasons: list[str] = []
    for case in cases:
        if case["verdict"] == "fail":
            reasons.extend(case["reasons"])
    report["failure_reasons"] = list(dict.fromkeys(reasons))
    if any(case["verdict"] == "fail" for case in cases):
        report["verdict"] = "fail"
    elif any(case["verdict"] == "blocked" for case in cases):
        report["verdict"] = "blocked"
    elif cases and all(case["verdict"] == "pass" for case in cases):
        report["verdict"] = "pass"
    else:
        report["verdict"] = "fail"
    report["live_gate_pass"] = report["verdict"] == "pass"
    report["substitutes_accepted"] = False
    return redact_value(report, [config.access_key, config.secret_key])


def _not_run(detail: str) -> list[dict]:
    return [_case(case_id, "not-run", detail) for case_id in CASE_IDS[1:]]


def run_gate(io, config: GateConfig, sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic) -> dict:
    """Run the seven live cases. ``sleep`` and ``clock`` are injectable."""
    del sleep  # wait_ready lives on the cluster object; kept for callers that pass a clock pair
    report = _blank_report()
    report["target"] = config.public_view()
    if config.stop_after_failures < 1 or config.max_objects < 1 or config.delete_count < 1 or config.object_bytes < 32 or config.ready_timeout_seconds < 1:
        cases = [_case("0-topology-admission", "fail", "failure streak and object sizes must be positive", ["invalid-gate-settings"])]
        cases.extend(_not_run("not run because the gate settings are invalid"))
        return _finish(report, cases, config)
    billing = admit_billing(config.billing)
    if billing["status"] != "admit":
        verdict = "blocked" if billing["status"] == "blocked" else "fail"
        cases = [_case("0-topology-admission", verdict, "billing is not attested on-demand", billing["reasons"])]
        cases.extend(_not_run("not run because billing admission failed"))
        return _finish(report, cases, config)

    inspection = io.inspect()
    decision = admit_volumes(config, inspection)
    report["admission"] = {"status": decision["status"], "reasons": decision["reasons"], "partition_nodes": sorted(decision["actions"])}
    if decision["status"] == "fail":
        cases = [_case("0-topology-admission", "fail", "cluster is not an admissible 4x4 bounded-volume target", decision["reasons"])]
        cases.extend(_not_run("not run because topology admission failed"))
        return _finish(report, cases, config)
    if decision["status"] == "partition":
        partitioned = io.partition(decision["actions"])
        report["partition"] = partitioned
        if not partitioned.get("ok"):
            cases = [_case("0-topology-admission", "fail", partitioned.get("detail") or "partition setup failed", ["volumes-not-bounded"])]
            cases.extend(_not_run("not run because partition setup failed"))
            return _finish(report, cases, config)
        inspection = io.inspect()
        decision = admit_volumes(config, inspection)
        if decision["status"] != "admit":
            cases = [_case("0-topology-admission", "fail", "volumes were still outside the bounded window after partition setup", ["volumes-not-bounded"])]
            cases.extend(_not_run("not run because the bounded volume was not created"))
            return _finish(report, cases, config)
        if not io.ensure_started():
            cases = [_case("0-topology-admission", "fail", "rustfs did not become ready on the new bounded volumes", ["process-not-running"])]
            cases.extend(_not_run("not run because the cluster did not start after partition setup"))
            return _finish(report, cases, config)

    if not io.all_alive():
        cases = [_case("0-topology-admission", "fail", "rustfs is not running on every node", ["process-not-running"])]
        cases.extend(_not_run("not run because the process was already down"))
        return _finish(report, cases, config)
    formats = io.formats()
    admitted = admit_formats(formats)
    report["format_before"] = [{key: item[key] for key in ("node", "mount", "deployment_id", "backend", "distribution", "set_count", "drives_per_set", "this")} for item in formats]
    if not admitted["ok"]:
        cases = [_case("0-topology-admission", "fail", admitted["detail"], admitted["reasons"])]
        cases.extend(_not_run("not run because format admission failed"))
        return _finish(report, cases, config)
    prepared = io.prepare()
    if prepared.status not in (200, 204) and not (prepared.status == 409 and prepared.code in BUCKET_EXISTS):
        cases = [_case("0-topology-admission", "pass", admitted["detail"])]
        cases.append(_case("1-fill-to-full", "fail", f"bucket prepare returned HTTP {prepared.status} {prepared.code}", ["bucket-not-ready"]))
        cases.extend(_case(case_id, "not-run", "not run because the bucket was not ready") for case_id in CASE_IDS[2:])
        return _finish(report, cases, config)

    cases = [_case("0-topology-admission", "pass", admitted["detail"])]
    fill = _fill(io, config)
    report["fill"] = fill["public"]
    cases.append(fill["case"])
    cases.append(fill["observability"])
    cases.append(fill["liveness"])
    if fill["crashed"]:
        cases.extend(_case(case_id, "not-run", "not run because the process exited during fill") for case_id in CASE_IDS[4:])
        return _finish(report, cases, config)
    if fill["case"]["verdict"] != "pass":
        cases.extend(_case(case_id, "not-run", "not run because the volumes were not filled") for case_id in CASE_IDS[4:])
        return _finish(report, cases, config)

    while_full_log = io.server_log("while-full")
    log_summary = summarize_server_log(while_full_log)
    report["observations"].append({"phase": "while-full-log", **log_summary})
    health = io.health()
    report["health_while_full"] = health
    cases.append(_health_case(health, config.endpoints, fill["public"]["failure_statuses"]))
    read_case, _ = _read_case("5-read-integrity-while-full", io, fill["manifest"], config.sample_count, "object-unreadable-while-full")
    cases.append(read_case)

    restart = io.restart()
    after_formats = io.formats()
    unchanged = formats_unchanged(formats, after_formats)
    restart_log = summarize_server_log(restart.log_text)
    restart_log["unavailable"] = bool(restart.log_unavailable)
    report["restart"] = {
        "ready": restart.ready,
        "ready_seconds": restart.ready_seconds,
        "deleted_user_data": restart.deleted_user_data,
        "sigkill": list(restart.sigkill),
        "detail": restart.detail,
        "log": restart_log,
        "format_unchanged": unchanged["ok"],
    }
    cases.append(_restart_case(io, restart, unchanged, restart_log, fill["manifest"], config))
    if restart.deleted_user_data or not restart.ready:
        cases.append(_case("7-post-delete-rewrite", "not-run", "not run because the full-disk restart did not preserve a ready cluster", ["rewrite-after-delete-failed"] if not restart.ready else ["data-deleted-before-restart"]))
        return _finish(report, cases, config)
    cases.append(_reclaim_case(io, fill["manifest"], config, clock))
    return _finish(report, cases, config)


def _fill(io, config: GateConfig) -> dict:
    manifest: list[ObjectRecord] = []
    failures: list[dict] = []
    terminal: list[dict] = []
    consecutive = 0
    transport = 0
    overwrote = False
    crashed = False
    last_success = None
    first_failure = None
    for index in range(config.max_objects):
        if index % max(1, config.liveness_every) == 0 and not io.all_alive():
            crashed = True
            break
        key = f"large/{index:06d}.bin"
        body = make_payload(index, config.object_bytes, 1)
        result = io.put(key, body)
        if result.status == 200 and not result.transport_error:
            digest = hashlib.sha256(body).hexdigest()
            record = ObjectRecord(key, digest, len(body), 1, 200)
            manifest.append(record)
            last_success = {"key": key, "sha256": digest, "size": len(body), "status": 200}
            consecutive = 0
            transport = 0
            terminal = []
            distinct = {item.key for item in manifest}
            if not overwrote and len(distinct) >= config.overwrite_keys:
                overwrote = True
                if _overwrite(io, config, manifest):
                    crashed = True
                    break
        elif result.status >= 400 and not result.transport_error:
            observed = _failure_view(result)
            failures.append(observed)
            terminal.append(observed)
            if first_failure is None:
                first_failure = observed
            consecutive += 1
            transport = 0
            if consecutive >= config.stop_after_failures:
                break
        else:
            transport += 1
            consecutive = 0
            terminal = []
            failures.append(_failure_view(result))
            if transport >= config.transport_error_budget:
                break
    if not crashed and not io.all_alive():
        crashed = True
    streak = list(terminal)
    observable = bool(streak) and len(streak) >= config.stop_after_failures and all(failure_is_observable(item) for item in streak)
    capacity = volumes_are_full(io.df(), config) if observable and not crashed else {"ok": False, "detail": "capacity was not checked"}
    filled = (not crashed) and len(manifest) > 0 and observable and bool(capacity.get("ok"))
    public = {
        "successful_objects": len({item.key for item in manifest}),
        "logical_bytes": sum(item.size for item in latest_records(manifest)),
        "consecutive_observable_failures": len(streak) if filled else consecutive,
        "failure_statuses": sorted({item["status"] for item in streak}),
        "failure_codes": sorted({item["code"] for item in streak if item["code"]}),
        "explicit_capacity_error": any(item["capacity_signal"] for item in streak),
        "last_success": last_success,
        "first_failure": first_failure,
        "terminal_failures": streak,
        "capacity": capacity,
        "overwrote_early_keys": overwrote and any(item.generation > 1 for item in manifest),
    }
    if crashed:
        fill_case = _case("1-fill-to-full", "fail", "rustfs exited while the volumes were being filled", ["process-exited-during-fill"])
        observe = _case("2-failure-observability", "not-run", "not run because the process exited", ["process-exited-during-fill"])
        liveness = _case("3-process-liveness", "fail", "process exited during fill", ["process-exited-during-fill"])
    elif filled:
        fill_case = _case("1-fill-to-full", "pass", f"large PUTs failed for {len(streak)} consecutive attempts after {public['successful_objects']} objects")
        codes = ", ".join(public["failure_codes"]) or "(none parsed)"
        observe = _case(
            "2-failure-observability",
            "pass",
            f"recorded HTTP {public['failure_statuses']} code {codes}",
            observed_statuses=public["failure_statuses"],
            observed_codes=public["failure_codes"],
            explicit_capacity_error=public["explicit_capacity_error"],
        )
        liveness = _case("3-process-liveness", "pass", "rustfs stayed up through fill on every node")
    elif observable and not capacity.get("ok"):
        fill_case = _case("1-fill-to-full", "fail", capacity.get("detail") or "volumes were not full", ["volumes-not-full"])
        codes = ", ".join(public["failure_codes"]) or "(none parsed)"
        observe = _case("2-failure-observability", "pass", f"recorded HTTP {public['failure_statuses']} code {codes}", observed_statuses=public["failure_statuses"], observed_codes=public["failure_codes"], explicit_capacity_error=public["explicit_capacity_error"])
        liveness = _case("3-process-liveness", "pass", "rustfs stayed up, but the volumes were not full")
    elif len(streak) >= config.stop_after_failures and not observable:
        fill_case = _case("1-fill-to-full", "fail", "the terminal failure streak had no captured body or S3 code", ["no-observable-client-error"])
        observe = _case("2-failure-observability", "fail", "a terminal failure had neither an S3 code nor a response body", ["no-observable-client-error"])
        liveness = _case("3-process-liveness", "pass", "rustfs stayed up, but the failure was not observable")
    elif not any(item["status"] >= 400 for item in failures):
        fill_case = _case("1-fill-to-full", "fail", "writes never failed with an observable HTTP status", ["no-observable-client-error", "fill-did-not-reach-full"])
        observe = _case("2-failure-observability", "fail", "no HTTP error status was captured", ["no-observable-client-error"])
        liveness = _case("3-process-liveness", "pass" if not crashed else "fail", "process still up" if not crashed else "process exited", [] if not crashed else ["process-exited-during-fill"])
    else:
        fill_case = _case("1-fill-to-full", "fail", "stopped before a full observable failure streak", ["fill-did-not-reach-full"])
        observe = _case("2-failure-observability", "fail", "failure streak was not long enough to treat the cluster as full", ["no-observable-client-error"])
        liveness = _case("3-process-liveness", "pass", "rustfs stayed up, but the fill did not reach a full failure streak")
    return {"manifest": manifest, "public": public, "case": fill_case, "observability": observe, "liveness": liveness, "crashed": crashed}


def _overwrite(io, config: GateConfig, manifest: list[ObjectRecord]) -> bool:
    """Rewrite the earliest keys so later reads must use the latest digest. Returns True if the process dies."""
    for index in range(config.overwrite_keys):
        if not io.all_alive():
            return True
        key = f"large/{index:06d}.bin"
        body = make_payload(index, config.object_bytes, 2)
        result = io.put(key, body)
        if result.status == 200 and not result.transport_error:
            manifest.append(ObjectRecord(key, hashlib.sha256(body).hexdigest(), len(body), 2, 200))
        elif result.status >= 400:
            return False
        else:
            return False
    return False


def _failure_view(result: PutResult) -> dict:
    return {
        "status": result.status,
        "code": result.code,
        "message": result.message,
        "request_id": result.request_id,
        "body_excerpt": result.body_excerpt[:400],
        "body_bytes": result.body_bytes,
        "transport_error": result.transport_error,
        "capacity_signal": is_capacity_signal(result.status, result.code, result.message),
    }


def _health_case(snapshot: dict, endpoints: tuple[str, ...], failure_statuses: list[int]) -> dict:
    if not health_snapshot_complete(snapshot, endpoints):
        return _case("4-health-vs-write-capability", "fail", "ready and health responses were not recorded on every endpoint", ["health-snapshot-missing"])
    opinions = []
    missing_fields = False
    for endpoint in endpoints:
        for path in REQUIRED_HEALTH_PATHS:
            fields = snapshot["endpoints"][endpoint][path].get("fields") or {}
            if not any(name in fields for name in ("ready", "writeQuorum", "degradedReasons")):
                missing_fields = True
            opinions.append(claims_writable(fields))
    claims = True in opinions
    observation = "health still claims the cluster is writable while large PUTs are failing" if claims and failure_statuses else "health snapshot recorded"
    if missing_fields:
        observation += "; one or more responses omitted ready, writeQuorum, or degradedReasons"
    return _case(
        "4-health-vs-write-capability",
        "pass",
        observation,
        health_claims_writable_while_puts_fail=bool(claims and failure_statuses),
        fields_missing=missing_fields,
    )


def _read_case(case_id: str, io, manifest: list[ObjectRecord], count: int, unread_reason: str) -> tuple[dict, list[dict]]:
    samples = choose_samples(manifest, count)
    checked = []
    if not samples:
        return _case(case_id, "fail", "no successful objects were available to read", [unread_reason]), checked
    for item in samples:
        result = io.get(item.key)
        ok = result.status == 200 and result.sha256 == item.sha256 and result.size == item.size and not result.transport_error
        checked.append({"key": item.key, "generation": item.generation, "status": result.status, "match": ok})
        if result.status != 200 or result.transport_error:
            return _case(case_id, "fail", f"{item.key} was not readable (HTTP {result.status})", [unread_reason]), checked
        if result.sha256 != item.sha256 or result.size != item.size:
            return _case(case_id, "fail", f"{item.key} did not match the latest successful PUT digest", ["sha-mismatch-against-latest-digest"]), checked
    return _case(case_id, "pass", f"{len(samples)} samples matched the latest digest"), checked


def _restart_case(io, restart: RestartResult, unchanged: dict, log_summary: dict, manifest: list[ObjectRecord], config: GateConfig) -> dict:
    if restart.deleted_user_data:
        return _case("6-cold-restart-while-full", "fail", "restart path deleted user data before start", ["data-deleted-before-restart"])
    if not restart.stopped:
        return _case("6-cold-restart-while-full", "fail", restart.detail or "rustfs was still running after stop", ["process-still-running-after-stop"])
    if not restart.ready:
        return _case("6-cold-restart-while-full", "fail", restart.detail or "cluster did not become ready while disks were still full", ["cluster-not-ready-after-full-restart"])
    if not unchanged["ok"]:
        return _case("6-cold-restart-while-full", "fail", unchanged["detail"], unchanged["reasons"] or ["disk-skipped-or-format-changed"])
    if restart.log_unavailable or log_summary.get("unavailable"):
        return _case("6-cold-restart-while-full", "fail", "the current restart log interval was not available", ["restart-log-unavailable"])
    if log_summary.get("disk_skipped"):
        return _case("6-cold-restart-while-full", "fail", "server log reported a skipped disk during restart", ["disk-skipped-or-format-changed"])
    if not io.all_alive():
        return _case("6-cold-restart-while-full", "fail", "a node process was down after restart", ["cluster-not-ready-after-full-restart"])
    read_case, _ = _read_case("6-cold-restart-while-full", io, manifest, config.restart_sample_count, "object-unreadable-while-full")
    if read_case["verdict"] != "pass":
        read_case["detail"] = "after restart: " + read_case["detail"]
        return read_case
    sigkill = f", SIGKILL on {', '.join(restart.sigkill)}" if restart.sigkill else ""
    return _case("6-cold-restart-while-full", "pass", f"ready in {restart.ready_seconds:.1f}s without deleting user data{sigkill}; samples matched the latest digest")


def _reclaim_case(io, manifest: list[ObjectRecord], config: GateConfig, clock: Callable[[], float]) -> dict:
    del clock
    victims = latest_records(manifest)[:config.delete_count]
    if len(victims) < config.delete_count:
        return _case("7-post-delete-rewrite", "fail", f"only {len(victims)} objects were available to delete", ["rewrite-after-delete-failed"])
    for item in victims:
        result = io.delete(item.key)
        if result.method != "s3-delete":
            return _case("7-post-delete-rewrite", "fail", f"reclaim used {result.method or 'an unknown method'}", ["filesystem-wipe-used"])
        if result.status not in (200, 204) or result.transport_error:
            return _case("7-post-delete-rewrite", "fail", f"S3 delete of {item.key} returned HTTP {result.status} {result.code}", ["rewrite-after-delete-failed"])
    space = io.df()
    avail_zero = bool(space) and all(item.avail_bytes == 0 for item in space)
    for name, size in (("post-free/small.bin", config.tiny_bytes), ("post-free/medium-16m.bin", config.medium_bytes)):
        body = make_payload(0, size, 1)
        digest = hashlib.sha256(body).hexdigest()
        put = io.put(name, body)
        if put.status != 200 or put.transport_error:
            return _case("7-post-delete-rewrite", "fail", f"PUT {name} returned HTTP {put.status} {put.code}", ["rewrite-after-delete-failed"], avail_still_zero=avail_zero)
        got = io.get(name)
        if got.status != 200 or got.sha256 != digest or got.size != size:
            return _case("7-post-delete-rewrite", "fail", f"GET {name} did not match the new digest", ["sha-mismatch-against-latest-digest"], avail_still_zero=avail_zero)
    detail = f"deleted {len(victims)} objects via S3, then tiny and {config.medium_bytes}-byte PUT/GET matched"
    if avail_zero:
        detail += "; df Avail remained 0"
    return _case("7-post-delete-rewrite", "pass", detail, avail_still_zero=avail_zero)


def missing_environment(env: dict) -> list[str]:
    required = {
        "RUSTFS_DISKFULL_NODES": env.get("RUSTFS_DISKFULL_NODES", ""),
        "RUSTFS_DISKFULL_ENDPOINTS": env.get("RUSTFS_DISKFULL_ENDPOINTS", ""),
        "RUSTFS_DISKFULL_SSH_USER": env.get("RUSTFS_DISKFULL_SSH_USER", ""),
        "RUSTFS_ACCESS_KEY": env.get("RUSTFS_ACCESS_KEY", ""),
        "RUSTFS_SECRET_KEY": env.get("RUSTFS_SECRET_KEY", ""),
        "RUSTFS_DISKFULL_BILLING": env.get("RUSTFS_DISKFULL_BILLING", ""),
    }
    return [name for name, value in required.items() if not str(value).strip()]


def resolve_invocation(env: dict, args: argparse.Namespace, defaults: dict | None = None) -> tuple[GateConfig | None, dict | None]:
    defaults = defaults or load_defaults()
    missing = missing_environment(env)
    billing = admit_billing(env.get("RUSTFS_DISKFULL_BILLING", ""))
    if missing:
        return None, _problem("blocked", "environment-not-provided", "live cluster environment is incomplete", missing)
    if billing["status"] != "admit":
        return None, _problem("fail" if billing["status"] == "fail" else "blocked", billing["reasons"][0], "billing mode is not on-demand", [])
    nodes = tuple(_split_list(env["RUSTFS_DISKFULL_NODES"]))
    endpoints = tuple(_split_list(env["RUSTFS_DISKFULL_ENDPOINTS"]))
    mounts = tuple(_split_list(env.get("RUSTFS_DISKFULL_MOUNTS", ""))) or tuple(defaults["volumes"]["mounts"])
    problems = []
    if len(nodes) != 4 or len(set(nodes)) != 4 or any(NODE_RE.fullmatch(node) is None for node in nodes):
        problems.append("topology-not-4x4")
    if len(endpoints) != 4 or len(set(endpoints)) != 4 or any(ENDPOINT_RE.fullmatch(item) is None for item in endpoints):
        problems.append("topology-not-4x4")
    if len(mounts) != 4 or len(set(mounts)) != 4 or any(not _safe_path(mount, MOUNT_RE) for mount in mounts):
        problems.append("topology-not-4x4")
    service = env.get("RUSTFS_DISKFULL_SERVICE", defaults["restart"]["service"])
    pidfile = env.get("RUSTFS_DISKFULL_PIDFILE", defaults["restart"]["pidfile"])
    if SERVICE_RE.fullmatch(service) is None or not _safe_path(pidfile, PIDFILE_RE):
        problems.append("topology-not-4x4")
    if problems:
        return None, _problem("fail", "topology-not-4x4", "the supplied target is not a 4-node endpoint set", [])
    start_raw = env.get("RUSTFS_DISKFULL_START_ARGV", "").strip()
    try:
        start_argv = validate_start_argv(json.loads(start_raw)) if start_raw else ()
    except (ValueError, json.JSONDecodeError) as exc:
        return None, _problem("fail", "topology-not-4x4", str(exc), [])
    key_path = env.get("RUSTFS_DISKFULL_SSH_KEY_PATH", "").strip()
    if key_path:
        mode = os.stat(key_path).st_mode if os.path.isfile(key_path) else None
        if mode is None or mode & 0o077:
            return None, _problem("fail", "environment-not-provided", "SSH key path is missing or broader than mode 0600", ["RUSTFS_DISKFULL_SSH_KEY_PATH"])
    allow = _flag(env.get("RUSTFS_DISKFULL_ALLOW_PARTITION")) or bool(getattr(args, "allow_partition", False))
    confirm = _flag(env.get("RUSTFS_DISKFULL_CONFIRM_PARTITION")) or bool(getattr(args, "yes", False))
    fill = defaults["fill"]
    reclaim = defaults["reclaim"]
    restart = defaults["restart"]
    bucket = env.get("RUSTFS_DISKFULL_BUCKET", "").strip() or f"rf-diskfull-{time.strftime('%Y%m%d%H%M%S', time.gmtime())}"
    if re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,62}", bucket) is None:
        return None, _problem("fail", "topology-not-4x4", "unsafe bucket name", [])
    try:
        ssh_port = int(env.get("RUSTFS_DISKFULL_SSH_PORT", "22"))
        object_bytes = int(env.get("RUSTFS_DISKFULL_OBJECT_BYTES", fill["object_bytes"]))
        stop_after = int(env.get("RUSTFS_DISKFULL_STOP_AFTER", fill["stop_after_consecutive_failures"]))
        max_objects = int(env.get("RUSTFS_DISKFULL_MAX_OBJECTS", fill["max_objects"]))
        delete_count = int(env.get("RUSTFS_DISKFULL_DELETE_COUNT", reclaim["delete_objects"]))
        ready_timeout = int(env.get("RUSTFS_DISKFULL_READY_TIMEOUT", restart["ready_timeout_seconds"]))
        request_timeout = int(env.get("RUSTFS_DISKFULL_REQUEST_TIMEOUT", "120"))
    except (TypeError, ValueError):
        return None, _problem("fail", "topology-not-4x4", "a numeric gate setting is not an integer", [])
    if stop_after < 1 or max_objects < 1 or delete_count < 1 or object_bytes < 32 or ready_timeout < 1:
        return None, _problem("fail", "invalid-gate-settings", "failure streak, object cap, delete count, object size, and ready timeout must be positive", [])
    config = GateConfig(
        nodes=nodes,
        endpoints=endpoints,
        mounts=mounts,
        ssh_user=env["RUSTFS_DISKFULL_SSH_USER"],
        ssh_port=ssh_port,
        ssh_key_path=key_path,
        access_key=env["RUSTFS_ACCESS_KEY"],
        secret_key=env["RUSTFS_SECRET_KEY"],
        region=env.get("RUSTFS_REGION", REGION),
        bucket=bucket,
        billing=env["RUSTFS_DISKFULL_BILLING"],
        allow_partition=allow,
        confirm_partition=confirm,
        object_bytes=object_bytes,
        stop_after_failures=stop_after,
        max_objects=max_objects,
        overwrite_keys=int(fill["overwrite_keys"]),
        liveness_every=int(fill["liveness_every"]),
        transport_error_budget=int(fill["transport_error_budget"]),
        sample_count=int(defaults["samples"]["while_full"]),
        restart_sample_count=int(defaults["samples"]["after_restart"]),
        delete_count=delete_count,
        tiny_bytes=int(reclaim["tiny_bytes"]),
        medium_bytes=int(reclaim["medium_bytes"]),
        term_grace_seconds=int(restart["term_grace_seconds"]),
        ready_timeout_seconds=ready_timeout,
        request_timeout_seconds=request_timeout,
        service=service,
        pidfile=pidfile,
        start_argv=start_argv,
        evidence_dir=str(getattr(args, "evidence_dir", "") or ""),
    )
    if not NODE_RE.fullmatch(config.ssh_user):
        return None, _problem("fail", "topology-not-4x4", "SSH user is not a single token", [])
    return config, None


def _problem(verdict: str, reason: str, detail: str, missing: list[str]) -> dict:
    report = _blank_report()
    report["verdict"] = verdict
    report["live_gate_pass"] = False
    report["failure_reasons"] = [reason]
    report["missing_environment"] = missing
    report["cases"] = [_case("0-topology-admission", "blocked" if verdict == "blocked" else "fail", detail, [reason])]
    report["cases"].extend(_not_run("not run because the live cluster was not admitted"))
    return report


def verdict_exit(verdict: str) -> int:
    if verdict == "pass":
        return 0
    if verdict == "blocked":
        return 2
    return 1


# --- remote node helpers (also shipped to the cluster by source) ---


def unescape_mount(value: str) -> str:
    return value.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")


def parse_mountinfo(text: str) -> list[dict]:
    rows = []
    for line in text.splitlines():
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        left_fields = left.split()
        right_fields = right.split()
        if len(left_fields) < 5 or len(right_fields) < 2:
            continue
        rows.append({
            "mount": unescape_mount(left_fields[4]),
            "fstype": right_fields[0],
            "source": unescape_mount(right_fields[1]),
        })
    return rows


def statvfs_bytes(path: str) -> tuple[int, int, int, int]:
    info = os.statvfs(path)
    total = int(info.f_blocks * info.f_frsize)
    used = int((info.f_blocks - info.f_bfree) * info.f_frsize)
    avail = int(info.f_bavail * info.f_frsize)
    free = int(info.f_bfree * info.f_frsize)
    return total, used, avail, free


def rustfs_pids(proc_root: str = "/proc") -> list[int]:
    found = []
    try:
        names = os.listdir(proc_root)
    except OSError:
        return []
    for name in names:
        if not name.isdigit():
            continue
        try:
            with open(os.path.join(proc_root, name, "comm"), encoding="utf-8") as handle:
                comm = handle.read().strip()
        except OSError:
            continue
        if comm == "rustfs":
            found.append(int(name))
    return found


def pidfile_pid(path: str) -> int | None:
    try:
        text = open(path, encoding="utf-8").read().strip()
    except OSError:
        return None
    if text.isdigit():
        return int(text)
    return None


def signal_pids(pids: list[int], grace: int, sleep: Callable[[float], None], kill: Callable[[int, int], None], is_alive: Callable[[int], bool]) -> dict:
    signaled = []
    for pid in pids:
        try:
            kill(pid, signal.SIGTERM)
            signaled.append(pid)
        except OSError:
            pass
    remaining = list(signaled)
    for _ in range(int(grace)):
        remaining = [pid for pid in remaining if is_alive(pid)]
        if not remaining:
            return {"signaled": signaled, "sigkill": []}
        sleep(1)
    killed = []
    for pid in remaining:
        try:
            kill(pid, signal.SIGKILL)
            killed.append(pid)
        except OSError:
            pass
    return {"signaled": signaled, "sigkill": killed}


def read_format_document(mount: str) -> dict:
    candidates = (
        os.path.join(mount, ".rustfs.sys", "format.json"),
        os.path.join(mount, "format.json"),
    )
    for path in candidates:
        if os.path.isfile(path):
            with open(path, "rb") as handle:
                data = handle.read(1024 * 1024 + 1)
            if len(data) > 1024 * 1024:
                raise ValueError("format.json too large at " + mount)
            return {"path": path, "document": json.loads(data)}
    raise ValueError("format.json missing under " + mount)


def sysfs_slaves(name: str) -> list[str] | None:
    block = "/sys/class/block/" + name
    if not os.path.isdir(block):
        return None
    slave_dir = block + "/slaves"
    try:
        if not os.path.isdir(slave_dir):
            return []
        return [item for item in os.listdir(slave_dir) if item not in {".", ".."}]
    except OSError:
        return None


def underlying_disks(source: str, realpath: Callable[[str], str], slaves: Callable[[str], list[str] | None]) -> set[str] | None:
    """Whole disks under a mount source. None means the ancestry could not be proved."""
    try:
        resolved = realpath(source)
    except OSError:
        return None
    name = resolved.rsplit("/", 1)[-1]
    if not name or "/" in name or name in {".", ".."}:
        return None
    seen: set[str] = set()
    stack = [name]
    disks: set[str] = set()
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        children = slaves(current)
        if children is None:
            return None
        if children:
            stack.extend(children)
            continue
        parent = disk_parent("/dev/" + current).rsplit("/", 1)[-1]
        disks.add(parent or current)
    return disks or None


def apply_partition_actions(actions: list[dict], live: dict, root_source: str, run: Callable[[list[str]], None], ancestors: Callable[[str], set[str] | None] | None = None) -> list[list[str]]:
    executed: list[list[str]] = []
    if ancestors is None:
        ancestors = lambda source: underlying_disks(source, os.path.realpath, sysfs_slaves)
    root_disk = disk_parent(root_source) if root_source else ""
    root_disks = ancestors(root_source) if root_source else set()
    if root_source and not root_disks:
        raise RuntimeError("cannot prove which physical disk backs the root filesystem")
    device_re = re.compile(r"^/dev/[A-Za-z0-9]+$")
    for action in actions:
        mount = action["mount"]
        disk = action["disk"]
        info = live.get(mount)
        if not isinstance(mount, str) or mount == "/" or ".." in mount.split("/") or not info or info.get("is_root"):
            raise RuntimeError("refusing unsafe mount")
        if not device_re.fullmatch(disk) or disk == root_source or disk == root_disk:
            raise RuntimeError("refusing root-related disk")
        if info.get("source") == root_source or disk_parent(str(info.get("source") or "")) == root_disk:
            raise RuntimeError("refusing a filesystem backed by the root disk")
        data_disks = ancestors(disk)
        source_disks = ancestors(str(info.get("source") or disk))
        if not data_disks or not source_disks or (root_disks and (data_disks & set(root_disks) or source_disks & set(root_disks))):
            raise RuntimeError("refusing a disk whose physical ancestry is shared with root or cannot be proved")
        if int(action["end_byte"]) - int(action["start_byte"]) != int(action["size_bytes"]):
            raise RuntimeError("partition size mismatch")
        if int(action["size_bytes"]) != 5368709120:
            raise RuntimeError("refusing a partition that is not 5 GiB")
        if not re.fullmatch(r"RF0[1-4]", str(action["label"])):
            raise RuntimeError("refusing an unexpected filesystem label")
        if int(info.get("fs_bytes") or 0) <= int(action["bounded_max"]):
            continue
        source = str(info.get("source") or "")
        if disk_parent(source) != disk and source != disk:
            raise RuntimeError("live disk does not match the partition plan")
        part = str(action["partition"])
        if not device_re.fullmatch(part) or part == root_source:
            raise RuntimeError("refusing the partition device")
        commands = (
            ["umount", mount],
            ["parted", "-s", disk, "mklabel", "gpt"],
            ["parted", "-s", disk, "unit", "B", "mkpart", "primary", f"{int(action['start_byte'])}B", f"{int(action['end_byte'])}B"],
            ["mkfs.ext4", "-F", "-L", str(action["label"]), part],
            ["mount", part, mount],
        )
        for argv in commands:
            run(argv)
            executed.append(list(argv))
    return executed


def remote_inspect(payload: dict) -> None:
    rows = parse_mountinfo(open("/proc/self/mountinfo", encoding="utf-8").read())
    by_mount = {row["mount"]: row for row in rows}
    root_source = by_mount.get("/", {}).get("source", "")
    volumes = []
    for mount in payload["mounts"]:
        row = by_mount.get(mount)
        if row is None:
            volumes.append({"mount": mount, "present": False, "fs_bytes": 0, "used_bytes": 0, "avail_bytes": 0, "free_bytes": 0, "source": "", "root_source": root_source, "is_root": False})
            continue
        total, used, avail, free = statvfs_bytes(mount)
        source = row["source"]
        volumes.append({
            "mount": mount,
            "present": True,
            "fs_bytes": total,
            "used_bytes": used,
            "avail_bytes": avail,
            "free_bytes": free,
            "source": source,
            "root_source": root_source,
            "is_root": mount == "/" or source == root_source,
        })
    print(json.dumps({"volumes": volumes, "alive": bool(rustfs_pids()), "pids": rustfs_pids()}))


def remote_processes(payload: dict) -> None:
    del payload
    pids = rustfs_pids()
    print(json.dumps({"alive": bool(pids), "pids": pids}))


def remote_formats(payload: dict) -> None:
    found = []
    errors = []
    for mount in payload["mounts"]:
        try:
            found.append(format_summary(payload["node"], mount, read_format_document(mount)))
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            errors.append({"mount": mount, "error": str(exc)})
    print(json.dumps({"formats": found, "errors": errors}))


def remote_stop(payload: dict) -> None:
    service = payload["service"]
    grace = max(1, int(payload["grace"]))
    since = time.time()
    systemd = False
    try:
        systemd = subprocess.run(["systemctl", "cat", service], capture_output=True, text=True, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        systemd = False
    if systemd:
        try:
            subprocess.run(["systemctl", "stop", service, "--timeout", str(grace)], capture_output=True, text=True, timeout=grace + 15)
        except subprocess.TimeoutExpired:
            pass
    before = rustfs_pids()
    result = signal_pids(before, grace, time.sleep, os.kill, lambda pid: pid in set(rustfs_pids()))
    if systemd:
        try:
            subprocess.run(["systemctl", "kill", service, "--kill-who=all", "--signal=SIGKILL"], capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            pass
    deadline = time.time() + 5
    survivors = rustfs_pids()
    while survivors and time.time() < deadline:
        time.sleep(0.2)
        survivors = rustfs_pids()
    stopped = not survivors
    print(json.dumps({
        "deleted_user_data": False,
        "stopped": stopped,
        "systemd": systemd,
        "pids": before,
        "survivors": survivors,
        "sigkill": result["sigkill"],
        "pidfile": pidfile_pid(payload["pidfile"]),
        "since": since,
    }))
    if not stopped:
        raise SystemExit(1)


def remote_start(payload: dict) -> None:
    service = payload["service"]
    argv = list(payload.get("start_argv") or [])
    systemd = False
    try:
        systemd = subprocess.run(["systemctl", "cat", service], capture_output=True).returncode == 0
    except OSError:
        systemd = False
    if systemd:
        completed = subprocess.run(["systemctl", "start", service], capture_output=True, text=True, timeout=30)
        print(json.dumps({"started": completed.returncode == 0, "mode": "systemd", "returncode": completed.returncode, "deleted_user_data": False, "log_path": "", "log_offset": 0}))
        return
    if argv:
        log_path = payload.get("log_path") or "/var/log/rustfs-diskfull-start.log"
        offset = os.path.getsize(log_path) if os.path.exists(log_path) else 0
        handle = open(log_path, "ab")
        proc = subprocess.Popen(argv, stdout=handle, stderr=handle, start_new_session=True)
        if payload.get("pidfile"):
            with open(payload["pidfile"], "w", encoding="utf-8") as out:
                out.write(str(proc.pid))
        print(json.dumps({"started": True, "mode": "argv", "pid": proc.pid, "deleted_user_data": False, "log_path": log_path, "log_offset": offset}))
        return
    print(json.dumps({"started": False, "mode": "unavailable", "deleted_user_data": False, "log_path": "", "log_offset": 0}))


def remote_partition(payload: dict) -> None:
    rows = parse_mountinfo(open("/proc/self/mountinfo", encoding="utf-8").read())
    by_mount = {row["mount"]: row for row in rows}
    root_source = by_mount.get("/", {}).get("source", "")
    live = {}
    for action in payload["actions"]:
        mount = action["mount"]
        row = by_mount.get(mount)
        if row is None:
            print(json.dumps({"ok": False, "error": "mount missing", "setup_reformatted": False}))
            raise SystemExit(1)
        total, _used, _avail, _free = statvfs_bytes(mount)
        live[mount] = {"source": row["source"], "fs_bytes": total, "is_root": mount == "/" or row["source"] == root_source}

    def run(argv: list[str]) -> None:
        completed = subprocess.run(argv, capture_output=True, text=True)
        if completed.returncode != 0:
            raise RuntimeError(argv[0] + " failed")

    try:
        executed = apply_partition_actions(payload["actions"], live, root_source, run)
    except (RuntimeError, OSError, KeyError, TypeError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc), "setup_reformatted": False}))
        raise SystemExit(1)
    print(json.dumps({"ok": True, "executed": executed, "setup_reformatted": bool(executed)}))


def remote_logs(payload: dict) -> None:
    service = payload["service"]
    text = ""
    available = False
    since = payload.get("since")
    if since is not None:
        try:
            completed = subprocess.run(["journalctl", "-u", service, "--since", "@" + str(int(float(since))), "--no-pager"], capture_output=True, text=True, timeout=20)
            if completed.returncode == 0:
                text += completed.stdout[-65536:]
                available = True
        except (OSError, subprocess.TimeoutExpired, ValueError):
            pass
    path = str(payload.get("log_path") or "")
    offset = int(payload.get("log_offset") or 0)
    if path and os.path.isfile(path):
        try:
            with open(path, "rb") as handle:
                handle.seek(max(0, offset))
                text += handle.read(65536).decode("utf-8", "replace")
            available = True
        except OSError:
            pass
    if payload.get("phase") == "while-full" and not available:
        try:
            completed = subprocess.run(["journalctl", "-u", service, "-n", "200", "--no-pager"], capture_output=True, text=True, timeout=20)
            if completed.returncode == 0:
                text = completed.stdout[-65536:]
                available = True
        except (OSError, subprocess.TimeoutExpired):
            pass
    print(json.dumps({"text": text, "available": available}))


REMOTE_MAINS = {
    "inspect": remote_inspect,
    "processes": remote_processes,
    "formats": remote_formats,
    "stop": remote_stop,
    "start": remote_start,
    "partition": remote_partition,
    "logs": remote_logs,
}
REMOTE_HELPERS = {
    "inspect": (unescape_mount, parse_mountinfo, statvfs_bytes, rustfs_pids),
    "processes": (rustfs_pids,),
    "formats": (read_format_document, format_summary),
    "stop": (rustfs_pids, pidfile_pid, signal_pids),
    "start": (),
    "partition": (unescape_mount, parse_mountinfo, statvfs_bytes, disk_parent, partition_device, sysfs_slaves, underlying_disks, apply_partition_actions),
    "logs": (),
}


def build_remote(kind: str, payload: dict) -> str:
    require(kind in REMOTE_MAINS, "unknown remote action")
    parts = [
        "from __future__ import annotations",
        "import json, os, signal, subprocess, time, sys, re",
        "",
    ]
    for helper in REMOTE_HELPERS[kind]:
        parts.append(inspect.getsource(helper))
        parts.append("")
    parts.append(inspect.getsource(REMOTE_MAINS[kind]))
    parts.append("")
    parts.append("PAYLOAD = json.loads(" + json.dumps(json.dumps(payload)) + ")")
    parts.append(REMOTE_MAINS[kind].__name__ + "(PAYLOAD)")
    parts.append("")
    return "\n".join(parts)


class SshClient:
    def __init__(self, config: GateConfig):
        self.config = config

    def run(self, node: str, kind: str, payload: dict, timeout: int = 60) -> dict:
        script = build_remote(kind, payload)
        command = [
            "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new",
            "-p", str(self.config.ssh_port),
        ]
        if self.config.ssh_key_path:
            command.extend(["-i", self.config.ssh_key_path, "-o", "IdentitiesOnly=yes"])
        command.extend([f"{self.config.ssh_user}@{node}", "python3", "-"])
        completed = subprocess.run(command, input=script, text=True, capture_output=True, timeout=timeout)
        parsed = _last_json(completed.stdout)
        if completed.returncode != 0 and not parsed:
            excerpt = redact_text((completed.stderr or "")[-400:], [self.config.access_key, self.config.secret_key])
            raise RuntimeError(f"ssh {node} {kind} failed: {excerpt}")
        if not isinstance(parsed, dict):
            raise RuntimeError(f"ssh {node} {kind} returned no JSON")
        return parsed


def _last_json(stdout: str) -> dict | None:
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(value, dict):
                return value
    return None


def canonical_query(params: list[tuple[str, str]] | tuple[tuple[str, str], ...] = ()) -> str:
    encoded = [(quote(str(key), safe="-_.~"), quote(str(value), safe="-_.~")) for key, value in params]
    encoded.sort()
    return "&".join(f"{key}={value}" for key, value in encoded)


def sigv4_headers(host_port: str, access_key: str, secret_key: str, method: str, path: str, region: str, body: bytes, now: str, query: tuple[tuple[str, str], ...] = (), content_type: str | None = None) -> dict[str, str]:
    payload_hash = hashlib.sha256(body).hexdigest()
    headers = {"host": host_port, "x-amz-content-sha256": payload_hash, "x-amz-date": now}
    if content_type:
        headers["content-type"] = content_type
    signed_names = sorted(headers)
    canonical_headers = "".join(f"{name}:{headers[name]}\n" for name in signed_names)
    canonical_request = "\n".join([method, path, canonical_query(query), canonical_headers, ";".join(signed_names), payload_hash])
    date_stamp = now[:8]
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join(["AWS4-HMAC-SHA256", now, scope, hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()])
    key = ("AWS4" + secret_key).encode("utf-8")
    for part in (date_stamp, region, "s3", "aws4_request"):
        key = hmac.new(key, part.encode("utf-8"), hashlib.sha256).digest()
    signature = hmac.new(key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    headers["Authorization"] = f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={';'.join(signed_names)}, Signature={signature}"
    return headers


class HttpS3:
    def __init__(self, config: GateConfig, now: Callable[[], str] | None = None):
        self.config = config
        self.now = now or (lambda: time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))

    def prepare(self) -> PutResult:
        return self.request("PUT", "/" + self.config.bucket, b"", self.config.endpoints[0])

    def put(self, key: str, body: bytes) -> PutResult:
        return self.request("PUT", self._object_path(key), body, self.config.endpoints[0], "application/octet-stream")

    def get(self, key: str) -> GetResult:
        status, payload, transport = self._open("GET", self._object_path(key), b"", self.config.endpoints[0])
        digest = hashlib.sha256(payload).hexdigest() if not transport else ""
        return GetResult(status=status, size=len(payload), sha256=digest, transport_error=transport)

    def delete(self, key: str) -> DeleteResult:
        result = self.request("DELETE", self._object_path(key), b"", self.config.endpoints[0])
        return DeleteResult(status=result.status, method="s3-delete", code=result.code, transport_error=result.transport_error)

    def health(self) -> dict:
        endpoints = {}
        for endpoint in self.config.endpoints:
            paths = {}
            for path in HEALTH_PATHS:
                status, payload, transport = self._open("GET", path, b"", endpoint, sign=False)
                text = payload[:4096].decode("utf-8", "replace")
                paths[path] = {"status": status, "fields": extract_fields(text), "body_excerpt": text[:400], "transport_error": transport}
            endpoints[endpoint] = paths
        return {"endpoints": endpoints}

    def probe_ready(self, deadline: float, clock: Callable[[], float]) -> bool:
        for endpoint in self.config.endpoints:
            ready = False
            for path in ("/ready", "/health/ready"):
                remaining = deadline - clock()
                if remaining <= 0:
                    return False
                status, _payload, transport = self._open("GET", path, b"", endpoint, sign=False, timeout=min(5, remaining))
                if status == 200 and not transport:
                    ready = True
                    break
            if not ready:
                return False
        return clock() <= deadline

    def request(self, method: str, path: str, body: bytes, endpoint: str, content_type: str | None = None) -> PutResult:
        status, payload, transport = self._open(method, path, body, endpoint, content_type=content_type, sign=True)
        parsed = parse_s3_error(payload)
        text = payload[:400].decode("utf-8", "replace")
        return PutResult(status=status, code=parsed["code"], message=parsed["message"], request_id=parsed["request_id"], body_excerpt=text, body_bytes=len(payload), transport_error=transport)

    def _object_path(self, key: str) -> str:
        return "/" + self.config.bucket + "/" + quote(key, safe="/-_.~")

    def _open(self, method: str, path: str, body: bytes, endpoint: str, content_type: str | None = None, sign: bool = True, timeout: float | None = None) -> tuple[int, bytes, str]:
        parts = urlsplit(endpoint)
        host = f"{parts.hostname}:{parts.port}"
        limit = self.config.request_timeout_seconds if timeout is None else timeout
        if limit <= 0:
            return 0, b"", "deadline"
        try:
            connection = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=limit) if parts.scheme == "https" else http.client.HTTPConnection(parts.hostname, parts.port, timeout=limit)
            headers = sigv4_headers(host, self.config.access_key, self.config.secret_key, method, path, self.config.region, body, self.now(), content_type=content_type) if sign else {}
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            payload = response.read()
            status = response.status
            connection.close()
            return status, payload, ""
        except (OSError, http.client.HTTPException) as exc:
            return 0, b"", exc.__class__.__name__


class LiveCluster:
    """SSH control plane plus one S3 data plane for a supplied 4x4 cluster."""

    def __init__(self, config: GateConfig, ssh: SshClient | None = None, s3: HttpS3 | None = None, sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic):
        self.config = config
        self.ssh = ssh or SshClient(config)
        self.s3 = s3 or HttpS3(config)
        self.sleep = sleep
        self.clock = clock

    def inspect(self) -> list[VolumeFact]:
        volumes = []
        for node in self.config.nodes:
            result = self.ssh.run(node, "inspect", {"mounts": list(self.config.mounts)})
            for item in result.get("volumes") or []:
                volumes.append(VolumeFact(
                    node=node,
                    mount=item["mount"],
                    fs_bytes=int(item["fs_bytes"]),
                    used_bytes=int(item["used_bytes"]),
                    avail_bytes=int(item["avail_bytes"]),
                    free_bytes=int(item["free_bytes"]),
                    source=item.get("source") or "",
                    root_source=item.get("root_source") or "",
                    is_root=bool(item.get("is_root")),
                    present=bool(item.get("present")),
                ))
        return volumes

    def all_alive(self) -> bool:
        return all(bool(self.ssh.run(node, "processes", {}).get("alive")) for node in self.config.nodes)

    def formats(self) -> list[dict]:
        found = []
        for node in self.config.nodes:
            result = self.ssh.run(node, "formats", {"node": node, "mounts": list(self.config.mounts)})
            if result.get("errors"):
                continue
            found.extend(result.get("formats") or [])
        return found

    def partition(self, actions: dict[str, list[dict]]) -> dict:
        executed = {}
        for node, plan in actions.items():
            if not plan:
                continue
            stopped = self.ssh.run(node, "stop", self._stop_payload(), timeout=self.config.term_grace_seconds + 40)
            if not stopped.get("stopped"):
                return {"ok": False, "detail": "rustfs was still running; partition was not started", "nodes": executed}
            result = self.ssh.run(node, "partition", {"actions": plan}, timeout=180)
            executed[node] = result
            if not result.get("ok"):
                return {
                    "ok": False,
                    "detail": (result.get("error") or "partition failed") + "; rustfs was stopped and was not restarted on a partial disk",
                    "nodes": executed,
                }
        return {"ok": True, "detail": "partitioned dedicated data disks to 5 GiB", "nodes": executed}

    def ensure_started(self) -> bool:
        for node in self.config.nodes:
            started = self.ssh.run(node, "start", self._start_payload())
            if started.get("deleted_user_data"):
                return False
            if not started.get("started"):
                return False
        ready, _seconds = self.wait_ready()
        return ready

    def prepare(self) -> PutResult:
        return self.s3.prepare()

    def put(self, key: str, body: bytes) -> PutResult:
        return self.s3.put(key, body)

    def get(self, key: str) -> GetResult:
        return self.s3.get(key)

    def delete(self, key: str) -> DeleteResult:
        return self.s3.delete(key)

    def health(self) -> dict:
        return self.s3.health()

    def df(self) -> list[VolumeFact]:
        return self.inspect()

    def server_log(self, phase: str) -> str:
        del phase
        chunks = []
        for node in self.config.nodes:
            try:
                result = self.ssh.run(node, "logs", {"service": self.config.service}, timeout=30)
            except (RuntimeError, subprocess.TimeoutExpired, OSError):
                continue
            chunks.append(str(result.get("text") or ""))
        return "\n".join(chunks)

    def restart(self) -> RestartResult:
        sigkill = []
        deleted = False
        stops = []
        for node in self.config.nodes:
            stopped = self.ssh.run(node, "stop", self._stop_payload(), timeout=self.config.term_grace_seconds + 40)
            deleted = deleted or bool(stopped.get("deleted_user_data"))
            sigkill.extend(f"{node}:{pid}" for pid in stopped.get("sigkill") or [])
            if not stopped.get("stopped"):
                return RestartResult(False, 0.0, deleted, sigkill, "rustfs was still running after stop", "", True, False)
            stops.append(stopped)
        started_ok = True
        starts = []
        for node in self.config.nodes:
            started = self.ssh.run(node, "start", self._start_payload())
            starts.append(started)
            deleted = deleted or bool(started.get("deleted_user_data"))
            started_ok = started_ok and bool(started.get("started", True))
        ready, seconds = self.wait_ready()
        chunks = []
        available = True
        for index, (stopped, started) in enumerate(zip(stops, starts)):
            try:
                result = self.ssh.run(self.config.nodes[index], "logs", {
                    "service": self.config.service,
                    "phase": "after-restart",
                    "since": stopped.get("since"),
                    "log_path": started.get("log_path") or "",
                    "log_offset": started.get("log_offset") or 0,
                }, timeout=30)
            except (RuntimeError, subprocess.TimeoutExpired, OSError):
                available = False
                continue
            chunks.append(str(result.get("text") or ""))
            available = available and bool(result.get("available"))
        detail = "ready" if ready else "ready timeout while volumes remained full"
        if not started_ok:
            detail = "start command did not report success"
        return RestartResult(ready and started_ok, seconds, deleted, sigkill, detail, "\n".join(chunks), not available, True)

    def wait_ready(self) -> tuple[bool, float]:
        started = self.clock()
        deadline = started + self.config.ready_timeout_seconds
        while True:
            now = self.clock()
            if now > deadline:
                return False, now - started
            try:
                if self.s3.probe_ready(deadline, self.clock):
                    elapsed = self.clock() - started
                    if elapsed > self.config.ready_timeout_seconds:
                        return False, elapsed
                    return True, elapsed
            except (OSError, RuntimeError, TypeError):
                pass
            if self.clock() >= deadline:
                return False, self.clock() - started
            self.sleep(min(1, max(0.0, deadline - self.clock())))

    def _stop_payload(self) -> dict:
        return {"service": self.config.service, "pidfile": self.config.pidfile, "grace": self.config.term_grace_seconds}

    def _start_payload(self) -> dict:
        return {"service": self.config.service, "pidfile": self.config.pidfile, "start_argv": list(self.config.start_argv)}


def write_report(directory: Path, report: dict) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / "report.json"
    target.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return target


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the 4x4 all-volumes-full live-cluster admission gate.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--evidence-dir", default="")
    parser.add_argument("--check-config", action="store_true", help="Validate the committed gate config. This is not a live pass.")
    parser.add_argument("--dry-run", action="store_true", help="Resolve the target and exit blocked. This is not a live pass.")
    parser.add_argument("--allow-partition", action="store_true", help="Allow partitioning dedicated data disks larger than 8 GiB down to 5 GiB.")
    parser.add_argument("--yes", action="store_true", help="Confirm destructive partition setup. Required with --allow-partition.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None, env: dict | None = None) -> int:
    args = parse_args(argv)
    defaults = load_defaults(args.config)
    if args.check_config:
        print(json.dumps({"gate": GATE_ID, "verdict": "config-ok", "live_gate_pass": False, "substitutes_accepted": False}))
        return 0
    current = os.environ if env is None else env
    config, problem = resolve_invocation(current, args, defaults)
    if args.evidence_dir:
        evidence = Path(args.evidence_dir)
    elif config and config.evidence_dir:
        evidence = Path(config.evidence_dir)
    else:
        evidence = Path("artifacts") / f"4x4-all-volumes-full-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
    if problem:
        path = write_report(evidence, problem)
        _emit(problem, path)
        return verdict_exit(problem["verdict"])
    assert config is not None
    if args.dry_run:
        report = _blank_report()
        report["verdict"] = "blocked"
        report["target"] = config.public_view()
        report["cases"] = [_case("0-topology-admission", "blocked", "dry-run does not satisfy the live gate", ["environment-not-provided"])]
        report["failure_reasons"] = ["environment-not-provided"]
        report = redact_value(report, [config.access_key, config.secret_key])
        path = write_report(evidence, report)
        _emit(report, path)
        return 2
    try:
        report = run_gate(LiveCluster(config), config)
    except Exception as exc:
        report = _blank_report()
        report["verdict"] = "fail"
        detail = redact_text(f"{exc.__class__.__name__}: {exc}", [config.access_key, config.secret_key])
        report["cases"] = [_case("0-topology-admission", "fail", detail, ["cluster-unreachable"])]
        report["failure_reasons"] = ["cluster-unreachable"]
        report = redact_value(report, [config.access_key, config.secret_key])
    path = write_report(evidence, report)
    _emit(report, path)
    return verdict_exit(report["verdict"])


def _emit(report: dict, path: Path) -> None:
    print(f"{GATE_ID} verdict={report['verdict']} live_gate_pass={str(report['live_gate_pass']).lower()} report={path}")


if __name__ == "__main__":
    raise SystemExit(main())
