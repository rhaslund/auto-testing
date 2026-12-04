"""Runner for the all-in-one six-responsibility RustFS Data Scanner validation suite."""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Mapping
from urllib import error, parse, request

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.validation_catalog import catalog_modules
from scripts.validation_replication.oracles import classify_site_group_state
from scripts.validation_scanner_usage.client import (
    Client,
    Evidence,
    ProbeError,
    run_command,
    sha256,
    utc_now,
)
from scripts.validation_scanner_all_in_one.journal import journal_lock_timeout
from scripts.validation_scanner_all_in_one.oracles import (
    ALL_IN_ONE_CASES,
    CASE_ASSERTIONS,
    SCANNER_WORK_SOURCES,
    correlate_scanner_deep_heal_journal,
    evaluate_case_oracles,
    normalize_scanner_source_counters,
    scanner_containment_failure,
    verify_inv5_certified_usage_ground_truth,
)
from scripts.validation_scanner_all_in_one.topology import (
    FleetLease,
    RESTART_CHECKPOINT_ENV,
    TopologySpec,
    build_topology,
    normalize_profile,
)

HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")


def load_catalog_case(catalog_path: Path, case_id: str) -> dict[str, Any]:
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    for module in catalog_modules(catalog):
        for case in module["cases"]:
            if case["id"] == case_id:
                return {**case, "_target_environments": module.get("target_environments", [])}
    raise ValueError(f"case not found in validation catalog: {case_id}")


def select_all_in_one_cases(spec: str) -> list[str]:
    text = (spec or "all").strip()
    if text == "all":
        return list(ALL_IN_ONE_CASES)
    chosen = [item.strip() for item in text.split(",") if item.strip()]
    if not chosen or len(chosen) != len(set(chosen)):
        raise ValueError(f"empty or duplicate case selection: {spec!r}")
    unknown = [item for item in chosen if item not in ALL_IN_ONE_CASES]
    if unknown:
        raise ValueError(f"unknown scanner all-in-one case(s): {', '.join(unknown)}")
    return chosen


def build_provenance(
    candidate_manifest_path: Path,
    *,
    testing_commit: str | None,
    rc_bin: str,
    binary_sha256: str | None = None,
    repo_root: Path = ROOT,
) -> dict[str, Any]:
    candidate = json.loads(candidate_manifest_path.read_text(encoding="utf-8"))
    package_url = candidate.get("package_url")
    package_sha256 = candidate.get("package_sha256")
    source_sha = candidate.get("source_sha")
    resolved_binary_sha = binary_sha256 or candidate.get("binary_sha256")

    if not isinstance(package_url, str) or not package_url:
        raise ProbeError("Candidate manifest requires package_url", "INFRA_ERROR")
    if not isinstance(package_sha256, str) or not HEX64.fullmatch(package_sha256):
        raise ProbeError("Candidate manifest requires 64-hex package_sha256", "INFRA_ERROR")
    if not isinstance(source_sha, str) or not HEX40.fullmatch(source_sha):
        raise ProbeError("Candidate manifest requires 40-hex source_sha", "INFRA_ERROR")
    if not isinstance(resolved_binary_sha, str) or not HEX64.fullmatch(resolved_binary_sha):
        raise ProbeError("Candidate manifest or --binary-sha256 requires 64-hex binary_sha256", "INFRA_ERROR")

    actual_commit = run_command(["git", "-C", str(repo_root), "rev-parse", "HEAD"], 15)["stdout"].strip()
    if testing_commit:
        if not HEX40.fullmatch(testing_commit):
            raise ProbeError("Invalid 40-hex --testing-commit", "INFRA_ERROR")
        if testing_commit != actual_commit:
            raise ProbeError("Testing commit does not match repository HEAD", "INFRA_ERROR")
    commit = testing_commit or actual_commit

    rc_resolved = shutil.which(rc_bin) or (rc_bin if Path(rc_bin).is_file() else None)
    if not rc_resolved:
        raise ProbeError(f"rc executable not found: {rc_bin}", "BLOCKED")
    rc_path = Path(rc_resolved).resolve()

    return {
        "candidate_url": package_url,
        "candidate_sha256": package_sha256,
        "binary_sha256": resolved_binary_sha,
        "source_commit": source_sha,
        "testing_commit": commit,
        "rc_path": str(rc_path),
        "rc_sha256": sha256(rc_path),
    }


def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        tmp = Path(handle.name)
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(tmp, path)


class LiveAllInOneDriver:
    """Live cluster orchestrator executing all six scanner responsibilities concurrently."""

    def __init__(
        self,
        topology: TopologySpec,
        evidence: Evidence,
        *,
        aws_bin: str = "aws",
        region: str = "us-east-1",
        request_timeout: float = 30.0,
        convergence_timeout: float = 300.0,
        poll_interval: float = 5.0,
        compliance_retention_seconds: float = 20.0,
        clock_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
        client_factory: Callable[[tuple[str, ...], tuple[str, ...]], Any] | None = None,
        ssh_runner: Callable[[str, str], dict[str, Any]] | None = None,
        lease_factory: Callable[[TopologySpec, Path], FleetLease] | None = None,
    ) -> None:
        self.topology = topology
        self.evidence = evidence
        self.aws_bin = aws_bin
        self.region = region
        self.request_timeout = request_timeout
        self.convergence_timeout = convergence_timeout
        self.poll_interval = poll_interval
        self.compliance_retention_seconds = compliance_retention_seconds
        self._clock_fn = clock_fn
        self._sleep_fn = sleep_fn
        self._client_factory = client_factory
        self._ssh_runner = ssh_runner
        self._lease_factory = lease_factory
        self.owned_site_a: set[str] = set()
        self.owned_site_b: set[str] = set()
        self._mirror_candidates: set[str] = set()
        self._retired_source_work = []
        self.owned_tier: set[str] = set()
        self.lock_timeout_503_count = 0
        self._configured_tier_name: str | None = None
        self._configured_remote_targets: list[tuple[str, str]] = []
        self._site_replication_cleanup_required = False
        self.last_cleanup: dict[str, Any] | None = None

    def _record_503_if_present(self, message: str) -> None:
        lower = message.lower()
        if (
            "http 503" in lower
            or "serviceunavailable" in lower
            or "slowdown" in lower
            or "lock_timeout" in lower
            or "namespace_lock_timeout" in lower
        ):
            self.lock_timeout_503_count += 1

    @staticmethod
    def _extract_epoch_cycle(snap: Mapping[str, Any]) -> dict[str, int]:
        epoch_raw = snap.get("leader_epoch")
        if epoch_raw is None:
            epoch_raw = snap.get("scanner_epoch")
        cycle_raw = snap.get("scanner_cycle")
        if cycle_raw is None:
            cycle_raw = snap.get("current_cycle")
        return {
            "leader_epoch": epoch_raw if isinstance(epoch_raw, int) and not isinstance(epoch_raw, bool) else 0,
            "scanner_cycle": cycle_raw if isinstance(cycle_raw, int) and not isinstance(cycle_raw, bool) else 0,
        }

    def _make_client(self, endpoints: tuple[str, ...], admin_endpoints: tuple[str, ...]) -> Any:
        if self._client_factory is not None:
            return self._client_factory(endpoints, admin_endpoints)
        return Client(
            list(endpoints),
            list(admin_endpoints),
            self.evidence,
            aws_bin=self.aws_bin,
            timeout=self.request_timeout,
            region=self.region,
        )

    def _s3_call(self, client: Any, operation: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        try:
            return client.s3(operation, *args, **kwargs)
        except ProbeError as exc:
            self._record_503_if_present(str(exc))
            raise

    def _admin_request(
        self,
        client: Any,
        method: str,
        path: str,
        *,
        query: str = "",
        payload: Any | None = None,
        endpoint_index: int = 0,
    ) -> Any:
        verb = method.upper()
        if hasattr(client, "admin_request"):
            try:
                return client.admin_request(
                    verb, path, query=query, payload=payload, endpoint_index=endpoint_index
                )
            except TypeError:
                return client.admin_request(verb, path, query=query, payload=payload)
            except ProbeError as exc:
                self._record_503_if_present(str(exc))
                raise

        if verb == "GET" and not query and payload is None:
            try:
                try:
                    return client.admin(path, endpoint_index=endpoint_index)
                except TypeError:
                    return client.admin(path)
            except ProbeError as exc:
                self._record_503_if_present(str(exc))
                raise

        if not hasattr(client, "admin_endpoints") or not hasattr(client, "http"):
            # Fallback for simplified mock clients implementing only admin(path).
            full_path = f"{path}?{query}" if query else path
            try:
                return client.admin(full_path)
            except ProbeError as exc:
                self._record_503_if_present(str(exc))
                raise

        body_bytes = b"" if payload is None else json.dumps(payload).encode("utf-8")
        canonical_query = ""
        if query:
            pairs = parse.parse_qsl(query, keep_blank_values=True)
            canonical_query = "&".join(
                f"{parse.quote(k, safe='-_.~')}={parse.quote(v, safe='-_.~')}"
                for k, v in sorted(pairs)
            )
        base_url = client.admin_endpoints[endpoint_index]
        url = base_url + path + (f"?{canonical_query}" if canonical_query else "")
        now = datetime.now(timezone.utc)
        stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        host = parse.urlsplit(base_url).netloc
        payload_hash = hashlib.sha256(body_bytes).hexdigest()
        headers: dict[str, str] = {
            "host": host,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": stamp,
        }
        if payload is not None:
            headers["content-type"] = "application/json"
        if getattr(client, "session", None):
            headers["x-amz-security-token"] = client.session
        signed = ";".join(sorted(headers))
        canonical = (
            f"{verb}\n{path}\n{canonical_query}\n"
            + "".join(f"{k}:{headers[k]}\n" for k in sorted(headers))
            + f"\n{signed}\n{payload_hash}"
        )
        scope = f"{day}/{client.region}/s3/aws4_request"
        string_to_sign = (
            f"AWS4-HMAC-SHA256\n{stamp}\n{scope}\n"
            + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        )
        signing_key = ("AWS4" + client.secret).encode("utf-8")
        for part in (day, client.region, "s3", "aws4_request"):
            signing_key = hmac.new(signing_key, part.encode("utf-8"), hashlib.sha256).digest()
        signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        headers["Authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={client.access}/{scope}, "
            f"SignedHeaders={signed}, Signature={signature}"
        )

        started = self._clock_fn()
        req = request.Request(
            url,
            data=(body_bytes if verb in {"PUT", "POST", "PATCH"} or body_bytes else None),
            headers=headers,
            method=verb,
        )
        try:
            try:
                response = client.http.open(req, timeout=client.timeout)
            except error.HTTPError as exc:
                response = exc
            with response:
                status = response.code
                raw = response.read(8 * 1024 * 1024 + 1)
                request_id = response.headers.get("x-amz-request-id")
        except OSError as exc:
            ev_name = client.evidence.save(
                f"admin-{verb.lower()}-error",
                {
                    "url": url,
                    "method": verb,
                    "collected_at": utc_now(),
                    "duration_seconds": self._clock_fn() - started,
                    "error": client._redact(str(exc)),
                },
            )
            raise ProbeError(f"Admin {verb} {path} failed or timed out; inspect {ev_name}") from exc

        if status == 503:
            self.lock_timeout_503_count += 1
        try:
            decoded = json.loads(raw) if raw.strip() else {}
        except ValueError:
            decoded = raw.decode("utf-8", errors="replace").strip()
        ev_name = client.evidence.save(
            f"admin-{verb.lower()}",
            {
                "url": url,
                "method": verb,
                "status": status,
                "request_id": request_id,
                "collected_at": utc_now(),
                "duration_seconds": self._clock_fn() - started,
                "response": json.loads(client._redact(json.dumps(decoded))),
            },
        )
        if status in (401, 403):
            raise ProbeError(f"Admin {verb} {path} credentials rejected", "BLOCKED")
        if status not in (200, 201, 204):
            raise ProbeError(f"Admin {verb} {path} returned HTTP {status}; inspect {ev_name}", "FAIL")
        return decoded

    def _credentials_for(self, client: Any) -> tuple[str, str]:
        ak = getattr(client, "access", None) or os.environ.get("RUSTFS_ACCESS_KEY") or os.environ.get("AWS_ACCESS_KEY_ID") or "rustfsadmin"
        sk = getattr(client, "secret", None) or os.environ.get("RUSTFS_SECRET_KEY") or os.environ.get("AWS_SECRET_ACCESS_KEY") or "rustfsadmin"
        return str(ak), str(sk)

    def _ensure_bucket(
        self,
        client: Any,
        bucket: str,
        *,
        owned_set: set[str],
        object_lock: bool = False,
        versioned: bool = True,
    ) -> None:
        create_args = ["create-bucket", "--bucket", bucket]
        if object_lock:
            create_args.append("--object-lock-enabled-for-bucket")
        self._s3_call(client, *create_args)
        owned_set.add(bucket)
        if versioned:
            self._s3_call(
                client,
                "put-bucket-versioning",
                "--bucket",
                bucket,
                "--versioning-configuration",
                '{"Status":"Enabled"}',
            )

    def _configure_warm_tier(self, site_a: Any, tier_name: str, tier_bucket: str) -> None:
        ak, sk = self._credentials_for(site_a)
        self._admin_request(
            site_a,
            "PUT",
            "/rustfs/admin/v3/tier",
            payload={
                "type": "rustfs",
                "rustfs": {
                    "name": tier_name,
                    "endpoint": self.topology.warm_tier.endpoints[0],
                    "accessKey": ak,
                    "secretKey": sk,
                    "bucket": tier_bucket,
                    "prefix": "",
                    "region": self.region,
                    "storageClass": "",
                },
            },
        )
        self._configured_tier_name = tier_name

    def _seed_existing_bucket_replica(self, site_a: Any, site_b: Any, src_bucket: str, dst_bucket: str) -> dict[str, Any]:
        sample = self._put_payload(site_a, src_bucket, "repl/before-rule.bin", 4096)
        version = sample["version_id"]
        if version == "null":
            raise ProbeError("Bucket replication sample has no source version", "FAIL")
        deadline = self._clock_fn() + self.convergence_timeout
        while True:
            origin = self._s3_call(
                site_a, "head-object", "--bucket", src_bucket, "--key", sample["key"], "--version-id", version
            )
            if origin.get("ReplicationStatus") == "COMPLETED":
                mirror_sha = self._get_payload_sha256(site_b, src_bucket, sample["key"], version)
                if mirror_sha == sample["sha256"]:
                    break
            if self._clock_fn() >= deadline:
                raise ProbeError("Site replication did not finish the sample version before bucket rule installation", "FAIL")
            self._sleep_fn(self.poll_interval)
        destination = self._s3_call(site_b, "list-object-versions", "--bucket", dst_bucket, "--prefix", sample["key"])
        if any(
            row.get("Key") == sample["key"]
            for group in ("Versions", "DeleteMarkers")
            for row in destination.get(group) or []
        ):
            raise ProbeError("Bucket replication sample already exists on the operator target before rule installation", "FAIL")
        self.evidence.save("preexisting-bucket-source", {
            "bucket": src_bucket, "key": sample["key"], "version_id": version, "site_mirror_sha256": mirror_sha,
            "source_replication_status": origin["ReplicationStatus"], "operator_target_bucket": dst_bucket,
            "operator_target_versions_before_rule": 0,
        })
        return sample

    def _configure_bucket_replication(self, site_a: Any, src_bucket: str, dst_bucket: str) -> str:
        ak, sk = self._credentials_for(site_a)
        parsed_b = parse.urlsplit(self.topology.site_b.endpoints[0])
        arn_resp = self._admin_request(
            site_a,
            "PUT",
            "/rustfs/admin/v3/set-remote-target",
            query=f"bucket={src_bucket}",
            payload={
                "endpoint": parsed_b.netloc,
                "credentials": {"accessKey": ak, "secretKey": sk},
                "targetbucket": dst_bucket,
                "secure": parsed_b.scheme == "https",
                "skipTlsVerify": False,
                "type": "replication",
            },
        )
        if isinstance(arn_resp, str) and arn_resp.strip():
            arn = arn_resp.strip()
        elif isinstance(arn_resp, Mapping) and isinstance(arn_resp.get("arn"), str):
            arn = arn_resp["arn"].strip()
        else:
            arn = ""
        if not arn.startswith("arn:"):
            raise ProbeError(f"set-remote-target returned no ARN for {src_bucket}")
        self._configured_remote_targets.append((src_bucket, arn))
        repl_cfg = json.dumps(
            {
                "Role": arn,
                "Rules": [
                    {
                        "ID": "aio-brepl-rule",
                        "Priority": 1,
                        "Status": "Enabled",
                        "DeleteMarkerReplication": {"Status": "Enabled"},
                        "ExistingObjectReplication": {"Status": "Enabled"},
                        "Destination": {"Bucket": arn},
                    }
                ],
            }
        )
        self._s3_call(
            site_a,
            "put-bucket-replication",
            "--bucket",
            src_bucket,
            "--replication-configuration",
            repl_cfg,
        )
        return arn

    def _site_group_state(self, site_a: Any) -> tuple[str, str]:
        peer = self.topology.site_b
        site_b = self._make_client(peer.endpoints, peer.admin_endpoints)
        info = {
            role: self._admin_request(client, "GET", "/rustfs/admin/v3/site-replication/info")
            for role, client in (("site-a", site_a), ("site-b", site_b))
        }
        return classify_site_group_state(info, (self.topology.site_a.endpoints[0], peer.endpoints[0]))

    def _configure_site_replication(self, site_a: Any) -> None:
        state, reason = self._site_group_state(site_a)
        if state != "disabled":
            raise ProbeError(f"Cannot claim the scanner site group ({state}): {reason}", "BLOCKED")
        # A lost response can follow a committed add on these two previously unconfigured sites.
        self._site_replication_cleanup_required = True
        ak, sk = self._credentials_for(site_a)
        self._admin_request(
            site_a,
            "PUT",
            "/rustfs/admin/v3/site-replication/add",
            query="replicateILMExpiry=false",
            payload=[
                {
                    "name": "site-a",
                    "endpoints": self.topology.site_a.endpoints[0],
                    "accessKey": ak,
                    "secretKey": sk,
                    "skipTlsVerify": False,
                    "caCertPem": "",
                },
                {
                    "name": "site-b",
                    "endpoints": self.topology.site_b.endpoints[0],
                    "accessKey": ak,
                    "secretKey": sk,
                    "skipTlsVerify": False,
                    "caCertPem": "",
                },
            ],
        )

    def _teardown_control_plane(self, site_a: Any) -> list[str]:
        errors: list[str] = []
        if self._site_replication_cleanup_required:
            try:
                state, reason = self._site_group_state(site_a)
                if state != "active":
                    raise ProbeError(f"Cannot identify the scanner site group ({state}): {reason}")
                try:
                    self._admin_request(site_a, "PUT", "/rustfs/admin/v3/site-replication/remove", payload={"all": True})
                except ProbeError:
                    # A remove can also commit before its response reaches the runner.
                    pass
                state, reason = self._site_group_state(site_a)
                if state != "disabled":
                    raise ProbeError(f"Scanner site group removal is unconfirmed ({state}): {reason}")
                self._site_replication_cleanup_required = False
            except ProbeError as exc:
                errors.append(f"site-replication cleanup failed: {exc}")

        for src_bucket, arn in list(self._configured_remote_targets):
            try:
                self._s3_call(site_a, "delete-bucket-replication", "--bucket", src_bucket)
            except Exception:  # noqa: BLE001
                pass
            try:
                self._admin_request(
                    site_a,
                    "DELETE",
                    "/rustfs/admin/v3/remove-remote-target",
                    query=f"bucket={src_bucket}&arn={arn}",
                )
            except ProbeError as exc:
                # Deleting the replication configuration can also unregister
                # the target. Confirm absence rather than trusting the error.
                try:
                    targets = self._admin_request(
                        site_a, "GET", "/rustfs/admin/v3/list-remote-targets", query=f"bucket={src_bucket}"
                    )
                except ProbeError as list_error:
                    errors.append(f"list-remote-targets ({src_bucket}) failed: {list_error}")
                    continue
                if not isinstance(targets, list) or any(
                    not isinstance(target, Mapping) or not isinstance(target.get("arn"), str)
                    or not target["arn"] or target["arn"] == arn for target in targets
                ):
                    errors.append(f"remove-remote-target ({src_bucket}) failed: {exc}")
                    continue
            self._configured_remote_targets.remove((src_bucket, arn))

        if self._configured_tier_name:
            for bkt in list(self.owned_site_a):
                try:
                    self._s3_call(site_a, "delete-bucket-lifecycle", "--bucket", bkt)
                except ProbeError as exc:
                    errors.append(f"delete lifecycle ({bkt}) failed: {exc}")
        return errors

    def _exec_ssh(self, node: str, remote_cmd: str, timeout: float = 30.0) -> dict[str, Any]:
        if self._ssh_runner is not None:
            return self._ssh_runner(node, remote_cmd)
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "StrictHostKeyChecking=accept-new",
            f"{self.topology.ssh_user}@{node}",
            remote_cmd,
        ]
        return run_command(cmd, timeout)

    def _ssh_json_journal(self, node: str, since_iso: str) -> list[dict[str, Any]]:
        collector = Path(__file__).with_name("journal.py").read_text(encoding="utf-8")
        completed = self._exec_ssh(node, shlex.join(["python3", "-c", collector, since_iso]))
        if completed.get("timed_out") or completed.get("exit_code") != 0:
            raise ProbeError(f"Could not read the RustFS journal on {node}", "INFRA_ERROR")
        events: list[dict[str, Any]] = []
        for line in completed.get("stdout", "").splitlines():
            try:
                record = json.loads(line)
                if not isinstance(record, dict) or not isinstance(record.get("MESSAGE"), str):
                    continue
                parsed = json.loads(record["MESSAGE"])
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                pid = record.get("_PID")
                parsed["journal_pid"] = int(pid) if isinstance(pid, str) and re.fullmatch(r"[1-9][0-9]{0,9}", pid) else None
                events.append(parsed)
        return events

    def _read_fleet_journal(self, started_at):
        nodes = self.topology.site_a.nodes
        with ThreadPoolExecutor(max_workers=len(nodes)) as pool:
            return dict(zip(nodes, pool.map(lambda node: self._ssh_json_journal(node, started_at), nodes)))

    def _wait_for_heal_journal(self, started_at, journal, repairable, damaged, deadline):
        while self._clock_fn() < deadline:
            sample = self._read_fleet_journal(started_at)
            remaining = deadline - self._clock_fn()
            if remaining < 0:
                break
            journal = sample
            if (not damaged or scanner_containment_failure(journal, damaged)) and correlate_scanner_deep_heal_journal(
                journal, [repairable]
            ).passed:
                break
            if remaining > 0:
                self._sleep_fn(min(self.poll_interval, remaining))
        return journal

    @staticmethod
    def _shard_command(drive_idx: int, bucket: str, key: str, action: str) -> str:
        relative = shlex.quote(f"{bucket}/{key}")
        return (
            f"for root in /data/rustfs{drive_idx} /data/disk{drive_idx} /tmp/rustfs-smoke/site-a/disk{drive_idx}; do "
            f"[ -d \"$root\"/{relative} ] || continue; set -- \"$root\"/{relative}/*/part.1; "
            f'[ "$#" -eq 1 ] && [ -f "$1" ] && [ -s "$1" ] || exit 1; f=$1; {action}; exit $?; done; exit 1'
        )

    def _inject_shard_bitrot(self, node: str, drive_idx: int, bucket: str, key: str) -> str | None:
        action = (
            "import hashlib,pathlib,sys; p=pathlib.Path(sys.argv[1]); data=bytearray(p.read_bytes()); "
            "before=hashlib.sha256(data).hexdigest(); data[min(64,len(data)//2)]^=255; p.write_bytes(data); "
            "assert hashlib.sha256(p.read_bytes()).hexdigest()!=before; print('FLIPPED',before)"
        )
        try:
            out = self._exec_ssh(node, self._shard_command(drive_idx, bucket, key, f'python3 -c {shlex.quote(action)} "$f"'))
            match = re.fullmatch(r"FLIPPED ([0-9a-f]{64})", str(out.get("stdout", "")).strip())
            return match[1] if match and out.get("exit_code") == 0 and not out.get("timed_out") else None
        except ProbeError:
            return None

    def _shard_sample(self, node: str, drive: int, bucket: str, key: str) -> tuple[str, str] | None:
        out = self._exec_ssh(node, self._shard_command(drive, bucket, key, 'sha256sum -- "$f"'))
        fields = out.get("stdout", "").strip().split(maxsplit=1)
        if out.get("exit_code") == 0 and not out.get("timed_out") and len(fields) == 2 and HEX64.fullmatch(fields[0]):
            path = Path(fields[1])
            if path.name == "part.1" and path.parent.name:
                return path.parent.name, fields[0]
        return None

    def _inject_unrecoverable_shards(self, bucket: str, key: str) -> tuple[int, str]:
        required = self.topology.parity_shards + 1
        site = self.topology.site_a
        drives = [(node, drive) for drive in range(1, site.disks_per_node + 1) for node in site.nodes]

        def read(drive):
            return self._shard_sample(*drive, bucket, key)

        def flip(drive):
            return self._inject_shard_bitrot(*drive, bucket, key)

        with ThreadPoolExecutor(max_workers=required) as pool:
            original = dict(zip(drives, pool.map(read, drives)))
            selected = [drive for drive in drives if original[drive] is not None][:required]
            if len(selected) != required:
                raise ProbeError(f"Found {len(selected)} physical shards for the {required}-shard fixture", "INFRA_ERROR")
            generations = {sample[0] for sample in original.values() if sample is not None}
            if len(generations) != 1:
                raise ProbeError("The selected object spans different data directories across drives", "INFRA_ERROR")
            flipped = list(pool.map(flip, selected))
            # The scanner can repair a shard while another SSH command is still flipping one.
            # Read every digest on both sides of a common boundary after all our writes finish.
            first = list(pool.map(read, selected))
            boundary = utc_now()
            second = list(pool.map(read, selected))
        shards = [{"node": drive[0], "drive": drive[1], "part": "part.1", "data_dir": original[drive][0],
                   "original": original[drive][1], "before_flip": before, "first_read": left[1] if left else None,
                   "second_read": right[1] if right else None, "first_data_dir": left[0] if left else None,
                   "second_data_dir": right[0] if right else None}
                  for drive, before, left, right in zip(selected, flipped, first, second)]
        self.evidence.save("unrecoverable-shard-window", {"bucket": bucket, "key": key, "boundary": boundary, "shards": shards})
        if any(s["first_data_dir"] != s["data_dir"] or s["second_data_dir"] != s["data_dir"]
               or s["before_flip"] != s["original"] or s["first_read"] in (None, s["original"])
               or s["second_read"] != s["first_read"] for s in shards):
            raise ProbeError(f"Could not observe {required} damaged shards across the same readback boundary", "INFRA_ERROR")
        return len(shards), boundary

    def _observe_shard_repair(self, node: str, drive_idx: int, bucket: str, key: str,
                              expected: str, stop: threading.Event) -> bool:
        deadline = time.monotonic() + self.convergence_timeout
        while not stop.is_set() and time.monotonic() < deadline:
            sample = self._shard_sample(node, drive_idx, bucket, key)
            if sample is not None and sample[1] == expected:
                return True
            stop.wait(max(0, min(0.5, deadline - time.monotonic())))
        return False

    def _verify_physical_shards_on_nodes(self, bucket: str, key: str) -> bool:
        total_drives = len(self.topology.site_a.nodes) * self.topology.site_a.disks_per_node
        observed_shards = 0
        corrupt_markers = 0
        script = (
            f"count=0; corrupt=0; "
            f"for i in $(seq 1 {self.topology.site_a.disks_per_node}); do "
            f"for root in /data/rustfs$i /data/disk$i /tmp/rustfs-smoke/site-a/disk$i; do "
            f"  [ -d \"$root/{bucket}/{key}\" ] || continue; "
            f"  c=$(find \"$root/{bucket}/{key}\" -type f -name 'part.1' -size +0c 2>/dev/null | wc -l); "
            f"  bad=$(find \"$root/{bucket}/{key}\" -type f -name '*.corrupt*' 2>/dev/null | wc -l); "
            f"  if [ \"$c\" -eq 1 ]; then count=$((count + 1)); fi; corrupt=$((corrupt + bad)); break; "
            f"done; done; "
            f"printf 'SHARDS=%d CORRUPT=%d\\n' \"$count\" \"$corrupt\""
        )
        for node in self.topology.site_a.nodes:
            try:
                out = self._exec_ssh(node, script)
            except ProbeError:
                return False
            if out.get("timed_out") or int(out.get("exit_code", 0)) != 0:
                return False
            text = str(out.get("stdout", ""))
            m_shards = re.search(r"SHARDS=(\d+)", text)
            m_corrupt = re.search(r"CORRUPT=(\d+)", text)
            if not m_shards:
                return False
            observed_shards += int(m_shards.group(1))
            if m_corrupt:
                corrupt_markers += int(m_corrupt.group(1))
        return corrupt_markers == 0 and observed_shards == total_drives

    def _scan_orphan_files_on_nodes(self, bucket_prefix: str) -> list[str]:
        orphans: list[str] = []
        script = (
            f"for root in /data/rustfs* /data/disk* /tmp/rustfs-smoke/site-a/disk* "
            f"/data/rustfs-rep2/disk* /tmp/rustfs-smoke/site-b/disk* "
            f"/data/rustfs-warm-tier/disk* /tmp/rustfs-smoke/warm-tier/disk*; do "
            f"  [ -d \"$root\" ] || continue; "
            f"  find \"$root\" -maxdepth 1 -mindepth 1 -name '{bucket_prefix}*' 2>/dev/null || true; "
            f"  if [ -d \"$root/.rustfs.sys/tmp\" ]; then "
            f"    find \"$root/.rustfs.sys/tmp\" -type f -name '*{bucket_prefix}*' 2>/dev/null || true; "
            f"  fi; "
            f"  if [ -d \"$root/.tmp\" ]; then "
            f"    find \"$root/.tmp\" -type f -name '*{bucket_prefix}*' 2>/dev/null || true; "
            f"  fi; "
            f"done"
        )
        all_nodes = tuple(dict.fromkeys((*self.topology.site_a.nodes, *self.topology.site_b.nodes, *self.topology.warm_tier.nodes)))
        for node in all_nodes:
            try:
                out = self._exec_ssh(node, script)
            except ProbeError as exc:
                orphans.append(f"{node}:ssh-orphan-scan-error:{exc}")
                continue
            if out.get("timed_out") or out.get("exit_code") != 0:
                orphans.append(f"{node}:ssh-orphan-scan-incomplete")
                continue
            for line in str(out.get("stdout", "")).splitlines():
                cleaned = line.strip()
                if cleaned:
                    orphans.append(f"{node}:{cleaned}")
        return orphans

    def _wait_site_a_ready(self, site_a: Any, endpoint_index: int, timeout: float = 60.0) -> None:
        deadline = self._clock_fn() + timeout
        last_err: Exception | None = None
        while True:
            try:
                self._admin_request(site_a, "GET", "/rustfs/admin/v3/scanner/status", endpoint_index=endpoint_index)
                return
            except Exception as exc:  # noqa: BLE001
                last_err = exc
                if self._clock_fn() >= deadline:
                    raise ProbeError(
                        f"Site A endpoint {endpoint_index} did not recover after restart within {timeout}s: {last_err}",
                        "INFRA_ERROR",
                        cleanup_status="FAIL",
                    )
                self._sleep_fn(max(0.1, min(1.0, self.poll_interval)))

    def _put_payload(
        self,
        client: Any,
        bucket: str,
        key: str,
        size: int,
        *,
        seed_key: str | None = None,
    ) -> dict[str, Any]:
        digest_seed = hashlib.sha256((seed_key or f"{bucket}/{key}").encode("utf-8")).digest()
        data = (digest_seed * ((size + 31) // 32))[:size]
        safe_tag = hashlib.sha1(f"{bucket}/{key}:{time.monotonic_ns()}".encode("utf-8")).hexdigest()[:12]
        payload_file = self.evidence.root / f"payload-{safe_tag}.bin"
        payload_file.write_bytes(data)
        try:
            resp = self._s3_call(client, "put-object", "--bucket", bucket, "--key", key, "--body", payload_file)
        finally:
            payload_file.unlink(missing_ok=True)
        return {
            "bucket": bucket,
            "key": key,
            "size": size,
            "sha256": hashlib.sha256(data).hexdigest(),
            "version_id": resp.get("VersionId") or "null",
        }

    def _get_payload_sha256(
        self, client: Any, bucket: str, key: str, version_id: str | None = None
    ) -> str | None:
        safe_tag = hashlib.sha1(f"get:{bucket}/{key}:{version_id}:{time.monotonic_ns()}".encode("utf-8")).hexdigest()[:12]
        out_path = self.evidence.root / f"download-{safe_tag}.bin"
        args: list[Any] = ["get-object", "--bucket", bucket, "--key", key]
        if version_id and version_id != "null":
            args.extend(["--version-id", version_id])
        args.append(out_path)
        try:
            resp = self._s3_call(client, *args)
            if out_path.is_file():
                return hashlib.sha256(out_path.read_bytes()).hexdigest()
            if isinstance(resp, Mapping) and isinstance(resp.get("sha256"), str):
                return str(resp["sha256"])
            return None
        except ProbeError:
            return None
        finally:
            out_path.unlink(missing_ok=True)

    def _cleanup_buckets(
        self,
        client: Any,
        buckets: set[str],
        *,
        compliance_wait_until_mono: float = 0.0,
    ) -> list[str]:
        remaining: list[str] = []
        for bucket in sorted(list(buckets)):
            try:
                listing = self._s3_call(client, "list-object-versions", "--bucket", bucket)
                for group in ("Versions", "DeleteMarkers"):
                    for row in listing.get(group, []) or []:
                        vid = row.get("VersionId")
                        base_args: list[str] = ["delete-object", "--bucket", bucket, "--key", row["Key"]]
                        if vid is not None:
                            base_args.extend(["--version-id", str(vid)])
                        try:
                            self._s3_call(client, *base_args)
                        except ProbeError:
                            try:
                                self._s3_call(client, *base_args, "--bypass-governance-retention")
                            except ProbeError:
                                if vid and vid != "null":
                                    try:
                                        self._s3_call(
                                            client,
                                            "put-object-legal-hold",
                                            "--bucket",
                                            bucket,
                                            "--key",
                                            row["Key"],
                                            "--version-id",
                                            str(vid),
                                            "--legal-hold",
                                            '{"Status":"OFF"}',
                                        )
                                    except ProbeError:
                                        pass
                                if compliance_wait_until_mono > self._clock_fn():
                                    wait_s = min(35.0, max(0.0, compliance_wait_until_mono - self._clock_fn()) + 1.0)
                                    if wait_s > 0:
                                        self._sleep_fn(wait_s)
                                try:
                                    self._s3_call(client, *base_args, "--bypass-governance-retention")
                                except ProbeError:
                                    self._s3_call(client, *base_args)
                # Fallback for unversioned tier buckets where list-object-versions may omit plain objects.
                try:
                    plain = self._s3_call(client, "list-objects-v2", "--bucket", bucket)
                    for obj in plain.get("Contents", []) or []:
                        self._s3_call(client, "delete-object", "--bucket", bucket, "--key", obj["Key"])
                except ProbeError:
                    pass
                self._s3_call(client, "delete-bucket", "--bucket", bucket)
                buckets.discard(bucket)
            except (ProbeError, OSError):
                remaining.append(bucket)
        return remaining

    def _finish_case(self, site_a, site_b, tier, lease, retain_until):
        errors = self._teardown_control_plane(site_a)
        remaining = []
        for client, owned in ((site_a, self.owned_site_a), (site_b, self.owned_site_b)):
            try:
                if self._mirror_candidates:
                    owned.update(self._listed_bucket_names(client) & self._mirror_candidates)
                remaining.extend(self._cleanup_buckets(client, owned, compliance_wait_until_mono=retain_until))
            except (OSError, ProbeError) as exc:
                errors.append(f"bucket cleanup: {type(exc).__name__}")
                remaining.extend(sorted(owned))
        if self._configured_tier_name and not remaining and not errors:
            try:
                self._admin_request(site_a, "DELETE", f"/rustfs/admin/v3/tier/{self._configured_tier_name}", query="force=true")
                self._configured_tier_name = None
            except ProbeError as exc:
                errors.append(f"tier remove ({self._configured_tier_name}) failed: {exc}")
        if self._configured_tier_name:
            remaining.extend(sorted(self.owned_tier))
        else:
            remaining.extend(self._cleanup_buckets(tier, self.owned_tier))
        orphans = self._scan_orphan_files_on_nodes(self.topology.buckets.prefix)
        clean = not (errors or remaining or orphans)
        released = False
        try:
            receipt = lease.finish("success" if clean else "failure")
            released = receipt.get("state") == "clean" and not lease.entered
        except (OSError, RuntimeError, ValueError) as exc:
            errors.append(f"lease finalization: {type(exc).__name__}")
        return {"status": "PASS" if clean and released else "FAIL", "lease_released": released,
                "remaining_owned_buckets": remaining, "control_plane_errors": errors, "orphan_files": orphans}

    def _listed_bucket_names(self, client: Any) -> set[str]:
        buckets = self._s3_call(client, "list-buckets").get("Buckets")
        if not isinstance(buckets, list) or any(not isinstance(b, Mapping) or not isinstance(b.get("Name"), str) for b in buckets):
            raise ProbeError("Incomplete S3 bucket inventory", "INFRA_ERROR")
        return {b["Name"] for b in buckets}

    def _list_object_versions_all(self, client: Any, bucket: str) -> dict[str, Any]:
        versions: list[dict[str, Any]] = []
        markers: list[dict[str, Any]] = []
        continuation: list[str] = []
        seen_tokens: set[tuple[str, str | None]] = set()
        for _ in range(10000):
            page = self._s3_call(
                client, "list-object-versions", "--bucket", bucket, "--no-paginate", *continuation
            )
            versions.extend(page.get("Versions") or [])
            markers.extend(page.get("DeleteMarkers") or [])
            if page.get("IsTruncated") is not True:
                return {"Versions": versions, "DeleteMarkers": markers, "IsTruncated": False}
            next_key = page.get("NextKeyMarker")
            next_vid = page.get("NextVersionIdMarker")
            token = (next_key, next_vid if isinstance(next_vid, str) and next_vid else None)
            if not isinstance(next_key, str) or not next_key or token in seen_tokens:
                raise ProbeError(
                    f"S3 list-object-versions pagination stalled or omitted NextKeyMarker for {bucket}",
                    "INFRA_ERROR",
                )
            seen_tokens.add(token)
            continuation = ["--key-marker", next_key]
            if token[1] is not None:
                continuation.extend(["--version-id-marker", token[1]])
        raise ProbeError(f"S3 list-object-versions exceeded bounded pagination limit for {bucket}", "INFRA_ERROR")

    def _site_a_inventory(self, site_a: Any):
        listings, identities, totals = {}, {}, {}
        for bucket in sorted(self.owned_site_a):
            listing = self._list_object_versions_all(site_a, bucket)
            listings[bucket] = listing
            versions = listing.get("Versions") or []
            markers = listing.get("DeleteMarkers") or []
            identities[bucket] = tuple(
                sorted((row["Key"], row["VersionId"], row.get("Size", 0), row.get("IsLatest", False)) for row in rows)
                for rows in (versions, markers)
            )
            totals[bucket] = {
                "count": len({row["Key"] for row in versions}),
                "size": sum(int(row["Size"]) for row in versions),
                "versions": len(versions),
                "markers": len(markers),
            }
        return listings, identities, totals

    def _wait_for_usage_inventory(self, site_a: Any, snapshots: list[dict[str, Any]],
                                  fence_cycle: int, fence_epoch: int | None, deadline: float):
        # ILM can create a marker after peer convergence, even while the foreground writer is idle.
        reason = "no time remained to collect a paired usage sample"
        while self._clock_fn() < deadline:
            _, before, truth = self._site_a_inventory(site_a)
            snap = self._admin_request(site_a, "GET", "/rustfs/admin/v3/datausageinfo")
            sample = {"endpoint_index": 0, "snapshot": snap}
            snapshots.append(sample)
            check = verify_inv5_certified_usage_ground_truth({"usage_convergence": {
                "fence_cycle": fence_cycle, "fence_epoch": fence_epoch,
                "snapshots": [sample], "ground_truth_buckets": truth,
            }})
            if check.passed:
                listings, after, totals = self._site_a_inventory(site_a)
                if self._clock_fn() > deadline:
                    reason = "deadline elapsed while reading the paired S3 inventory"
                    break
                if before == after:
                    return listings, totals
                reason = "S3 version inventory changed across the Admin sample"
            else:
                reason = "; ".join(check.violations)
            remaining = deadline - self._clock_fn()
            if remaining > 0:
                self._sleep_fn(min(self.poll_interval, remaining))
        raise ProbeError(f"INV-5 failed to converge: {reason}", "FAIL")

    def _rolling_restart_target(self, site_a: Any, restarted: set[int],
                                deadline: float) -> tuple[int, Mapping[str, Any], int, int]:
        count = len(self.topology.site_a.nodes)
        if count < 2 or count != len(self.topology.site_a.admin_endpoints):
            raise ProbeError("Rolling restart requires distinct leader and follower endpoints", "BLOCKED")
        while self._clock_fn() < deadline:
            states = [self._admin_request(site_a, "GET", "/rustfs/admin/v3/scanner/status", endpoint_index=i)
                      for i in range(count)]
            metrics = [state.get("metrics") or {} for state in states]
            roles = [m.get("leader_lock_held_by_this_process") for m in metrics]
            if all(type(role) is bool for role in roles) and roles.count(True) == 1:
                owner = roles.index(True)
                cycle = metrics[owner].get("current_cycle")
                # A restarted follower can become the only leader. Restart the leader first,
                # then choose a distinct current follower after the election.
                restart_leader = not restarted
                candidates = [i for i, role in enumerate(roles) if role == restart_leader and i not in restarted]
                if candidates and metrics[owner].get("current_cycle_active") is True and type(cycle) is int and cycle > 0:
                    index = candidates[0]
                    return index, states[index], owner, cycle
            remaining = deadline - self._clock_fn()
            if remaining > 0:
                self._sleep_fn(min(self.poll_interval, remaining))
        raise ProbeError("Could not identify a distinct rolling-restart target during an active scanner cycle", "FAIL")

    @staticmethod
    def _published_usage_identity(snapshot: Mapping[str, Any]) -> Mapping[str, Any]:
        # An observation can run ahead of the durable root that survives a restart.
        observational = snapshot.get("usage_snapshot_observational", False)
        if observational is False:
            return snapshot
        baseline = snapshot.get("usage_snapshot_authoritative_baseline")
        return baseline if observational is True and isinstance(baseline, Mapping) else {}

    def _wait_for_published_usage(self, site_a: Any, deadline: float) -> dict[str, Any]:
        while True:
            snapshot = self._admin_request(site_a, "GET", "/rustfs/admin/v3/datausageinfo")
            root = self._published_usage_identity(snapshot)
            if all(type(value) is int and value > 0 for value in (root.get("scanner_epoch"), root.get("scanner_cycle"))):
                return snapshot
            remaining = deadline - self._clock_fn()
            if remaining <= 0:
                raise ProbeError("No published Scanner epoch and cycle in Admin data usage", "FAIL")
            self._sleep_fn(min(self.poll_interval, remaining))

    def _restart_usage_fence(self, site_a: Any, previous: Mapping[str, Any], deadline: float) -> dict[str, Any]:
        prior = self._published_usage_identity(previous)
        old_epoch, old_cycle = prior.get("scanner_epoch"), prior.get("scanner_cycle")
        if not all(type(value) is int and value > 0 for value in (old_epoch, old_cycle)):
            raise ProbeError("Missing published scanner epoch and cycle before the rolling restart", "FAIL")
        while self._clock_fn() < deadline:
            snapshot = self._admin_request(site_a, "GET", "/rustfs/admin/v3/datausageinfo")
            published = self._published_usage_identity(snapshot)
            epoch, cycle = published.get("scanner_epoch"), published.get("scanner_cycle")
            if type(epoch) is int and type(cycle) is int:
                if epoch < old_epoch or cycle < old_cycle:
                    raise ProbeError("Scanner publication regressed across the rolling restart", "FAIL")
                if epoch > old_epoch and self._clock_fn() <= deadline:
                    return snapshot
            remaining = deadline - self._clock_fn()
            if remaining > 0:
                self._sleep_fn(min(self.poll_interval, remaining))
        raise ProbeError("No publication from a new scanner epoch after the rolling restart", "FAIL")

    def _fleet_scanner_status(self, site_a: Any) -> dict[str, Any]:
        path = "/rustfs/admin/v3/scanner/status"
        first = self._admin_request(site_a, "GET", path)
        if not isinstance(first.get("metrics"), Mapping):
            return first
        nodes = [first] + [
            self._admin_request(site_a, "GET", path, endpoint_index=i)
            for i in range(1, len(self.topology.site_a.admin_endpoints))
        ]
        sources = [normalize_scanner_source_counters(node) for node in nodes] + self._retired_source_work
        totals = {}
        for source in SCANNER_WORK_SOURCES:
            if all(sample[source]["present"] for sample in sources):
                totals[source] = {
                    field: sum(sample[source][field] for sample in sources)
                    for field in ("checked", "queued", "executed", "failed", "skipped", "missed")
                }
        usage = self._wait_for_published_usage(site_a, self._clock_fn() + self.convergence_timeout)
        root = self._published_usage_identity(usage)
        epoch, cycle = root["scanner_epoch"], root["scanner_cycle"]
        leader = next((node for node in nodes if node.get("metrics", {}).get("leader_lock_held_by_this_process")), first)
        return {**leader, "leader_epoch": epoch, "scanner_cycle": cycle, "fleet_source_work": totals,
                "source_work_endpoints": list(self.topology.site_a.admin_endpoints)}

    def run_case(self, case_id: str) -> dict[str, Any]:
        """Run one all-in-one case against live endpoints and return structured observations."""

        started_at = utc_now()
        self.lock_timeout_503_count = 0
        site_a = self._make_client(self.topology.site_a.endpoints, self.topology.site_a.admin_endpoints)
        site_b = self._make_client(self.topology.site_b.endpoints, self.topology.site_b.admin_endpoints)
        warm_tier = self._make_client(self.topology.warm_tier.endpoints, self.topology.warm_tier.admin_endpoints)

        lease = (
            self._lease_factory(self.topology, self.evidence.root / "fleet-lease.json")
            if self._lease_factory is not None
            else FleetLease(
                self.topology,
                suite="scanner-all-in-one",
                receipt_path=self.evidence.root / "fleet-lease.json",
            )
        )

        prev_handlers: dict[int, Any] = {}
        if threading.current_thread() is threading.main_thread():
            def _handle_termination(signum: int, _frame: Any) -> None:
                raise ProbeError(
                    f"Interrupted by signal {signum}; executing deterministic teardown",
                    "INFRA_ERROR",
                    cleanup_status="FAIL",
                )

            for sig in (signal.SIGTERM, signal.SIGINT):
                prev_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, _handle_termination)

        bplan = self.topology.buckets
        tier_name = f"WARM_{bplan.prefix.upper().replace('-', '_')}"
        self.last_cleanup = None
        comp_retain_until_mono = 0.0
        admitted = False
        monitor = ThreadPoolExecutor(max_workers=1)
        stop_monitor = threading.Event()

        try:
            lease.check()
            lease.enter()
            admitted = True

            status_before = self._fleet_scanner_status(site_a)
            epoch_trace: list[dict[str, int]] = [self._extract_epoch_cycle(status_before)]

            # 1. Create buckets across Site A, Site B, and Warm Tier, and register Warm Tier.
            planned = set(bplan.owned_site_a_buckets()) | set(bplan.owned_site_b_buckets())
            for client, names in ((site_a, planned), (site_b, planned), (warm_tier, set(bplan.owned_tier_buckets()))):
                if self._listed_bucket_names(client) & names:
                    raise ProbeError("A bucket for this Scanner run already exists", "BLOCKED")
            for bkt in bplan.owned_site_a_buckets():
                self._ensure_bucket(
                    site_a,
                    bkt,
                    owned_set=self.owned_site_a,
                    object_lock=(bkt == bplan.usage_ilm_bucket),
                    versioned=True,
                )
            for bkt in bplan.owned_site_b_buckets():
                self._ensure_bucket(site_b, bkt, owned_set=self.owned_site_b, versioned=True)
            for bkt in bplan.owned_tier_buckets():
                self._ensure_bucket(warm_tier, bkt, owned_set=self.owned_tier, versioned=False)

            self._configure_warm_tier(site_a, tier_name, bplan.warm_tier_bucket)

            # 2. Seed cold non-inline bitrot target on Site A and inject bounded 1-shard bitrot
            # BEFORE enabling replication and ILM transition so propagation strictly depends on heal (INV-1).
            cold_obj = self._put_payload(
                site_a,
                bplan.bitrot_heal_bucket,
                "cold/bitrot-target.bin",
                self.topology.non_inline_bytes,
                seed_key="cold/bitrot-target.bin",
            )
            if not self._verify_physical_shards_on_nodes(cold_obj["bucket"], cold_obj["key"]):
                raise ProbeError("Cold object has insufficient physical shards before injection", "FAIL")
            repair = None
            for node in self.topology.site_a.nodes:
                for d_idx in range(1, self.topology.site_a.disks_per_node + 1):
                    original = self._inject_shard_bitrot(node, d_idx, cold_obj["bucket"], cold_obj["key"])
                    if original:
                        # A successful tier transition retires the local parts. Observe the actual damaged drive while the workload runs.
                        repair = monitor.submit(self._observe_shard_repair, node, d_idx, cold_obj["bucket"], cold_obj["key"], original, stop_monitor)
                        repair_evidence = {"node": node, "drive": d_idx, "bucket": cold_obj["bucket"], "key": cold_obj["key"], "original_sha256": original}
                        break
                if repair is not None:
                    break
            if repair is None:
                raise ProbeError(
                    f"Failed to inject single-shard silent bitrot into {bplan.bitrot_heal_bucket}/cold",
                    "FAIL",
                    cleanup_status="FAIL",
                )

            # 3. Configure real ILM expiry + Warm Tier transition rules, Bucket Replication, and Site Replication.
            usage_ilm_cfg = json.dumps(
                {
                    "Rules": [
                        {
                            "ID": "aio-expire-short",
                            "Status": "Enabled",
                            "Filter": {"Prefix": "exp/"},
                            "Expiration": {"Days": 1},
                        },
                        {
                            "ID": "aio-transition-warm",
                            "Status": "Enabled",
                            "Filter": {"Prefix": "cold/"},
                            "Transitions": [{"Days": 1, "StorageClass": tier_name}],
                        },
                    ]
                }
            )
            self._s3_call(
                site_a,
                "put-bucket-lifecycle-configuration",
                "--bucket",
                bplan.usage_ilm_bucket,
                "--lifecycle-configuration",
                usage_ilm_cfg,
            )
            bitrot_ilm_cfg = json.dumps(
                {
                    "Rules": [
                        {
                            "ID": "aio-bitrot-transition-warm",
                            "Status": "Enabled",
                            "Filter": {"Prefix": "cold/"},
                            "Transitions": [{"Days": 1, "StorageClass": tier_name}],
                        }
                    ]
                }
            )
            self._s3_call(
                site_a,
                "put-bucket-lifecycle-configuration",
                "--bucket",
                bplan.bitrot_heal_bucket,
                "--lifecycle-configuration",
                bitrot_ilm_cfg,
            )

            self._mirror_candidates = self.owned_site_a | self.owned_site_b
            self._configure_site_replication(site_a)
            # Finish the site copy before enabling the independent bucket target. The foreground write and
            # initial site enrollment must not satisfy the existing-object bucket repair assertion.
            existing_replica = self._seed_existing_bucket_replica(
                site_a, site_b, bplan.bucket_repl_source, bplan.bucket_repl_target
            )
            self._configure_bucket_replication(site_a, bplan.bucket_repl_source, bplan.bucket_repl_target)

            # 4. Seed foreground traffic AND wide-bucket (>= 65 keys) to exercise wide-bucket quantum.
            fg_count = max(4, min(self.topology.seed_objects, 32))
            wide_count = max(65, min(self.topology.seed_objects, 128))
            with ThreadPoolExecutor(max_workers=4) as pool:
                futures = [
                    pool.submit(
                        self._put_payload,
                        site_a,
                        bplan.foreground_bucket,
                        f"fg/obj-{idx:05d}.bin",
                        4096,
                    )
                    for idx in range(fg_count)
                ]
                futures.extend(
                    pool.submit(
                        self._put_payload,
                        site_a,
                        bplan.wide_bucket,
                        f"wide/p{idx % 8:02d}/obj-{idx:05d}.bin",
                        1024,
                    )
                    for idx in range(wide_count)
                )
                for fut in futures:
                    fut.result()

            # Seed transitionable cold object in usage_ilm_bucket as well.
            self._put_payload(site_a, bplan.usage_ilm_bucket, "cold/usage-tier-0.bin", self.topology.non_inline_bytes)

            # 5. Seed ALL THREE WORM modes (COMPLIANCE, GOVERNANCE, LEGAL_HOLD) under exp/ prefix (INV-3).
            worm_comp = self._put_payload(site_a, bplan.usage_ilm_bucket, "exp/worm-comp.bin", 4096)
            retain_comp_dt = datetime.now(timezone.utc) + timedelta(seconds=max(5.0, self.compliance_retention_seconds))
            retain_comp_iso = retain_comp_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            comp_retain_until_mono = self._clock_fn() + max(0.0, self.compliance_retention_seconds)
            self._s3_call(
                site_a,
                "put-object-retention",
                "--bucket",
                bplan.usage_ilm_bucket,
                "--key",
                worm_comp["key"],
                "--version-id",
                worm_comp["version_id"],
                "--retention",
                json.dumps({"Mode": "COMPLIANCE", "RetainUntilDate": retain_comp_iso}),
            )
            comp_delete_rejected = False
            try:
                self._s3_call(
                    site_a,
                    "delete-object",
                    "--bucket",
                    bplan.usage_ilm_bucket,
                    "--key",
                    worm_comp["key"],
                    "--version-id",
                    worm_comp["version_id"],
                )
            except ProbeError:
                comp_delete_rejected = True
            comp_ret_resp = self._s3_call(
                site_a,
                "get-object-retention",
                "--bucket",
                bplan.usage_ilm_bucket,
                "--key",
                worm_comp["key"],
                "--version-id",
                worm_comp["version_id"],
            )
            comp_ret_mode = (comp_ret_resp.get("Retention") or {}).get("Mode")

            worm_gov = self._put_payload(site_a, bplan.usage_ilm_bucket, "exp/worm-gov.bin", 4096)
            self._s3_call(
                site_a,
                "put-object-retention",
                "--bucket",
                bplan.usage_ilm_bucket,
                "--key",
                worm_gov["key"],
                "--version-id",
                worm_gov["version_id"],
                "--retention",
                '{"Mode":"GOVERNANCE","RetainUntilDate":"2099-01-01T00:00:00Z"}',
            )
            gov_delete_rejected = False
            try:
                self._s3_call(
                    site_a,
                    "delete-object",
                    "--bucket",
                    bplan.usage_ilm_bucket,
                    "--key",
                    worm_gov["key"],
                    "--version-id",
                    worm_gov["version_id"],
                )
            except ProbeError:
                gov_delete_rejected = True

            worm_lh = self._put_payload(site_a, bplan.usage_ilm_bucket, "exp/worm-lh.bin", 4096)
            self._s3_call(
                site_a,
                "put-object-legal-hold",
                "--bucket",
                bplan.usage_ilm_bucket,
                "--key",
                worm_lh["key"],
                "--version-id",
                worm_lh["version_id"],
                "--legal-hold",
                '{"Status":"ON"}',
            )
            lh_delete_rejected = False
            try:
                self._s3_call(
                    site_a,
                    "delete-object",
                    "--bucket",
                    bplan.usage_ilm_bucket,
                    "--key",
                    worm_lh["key"],
                    "--version-id",
                    worm_lh["version_id"],
                )
            except ProbeError:
                lh_delete_rejected = True

            # 6. Seed deleted targets (INV-2), bucket-replicated delete marker on Site A ONLY (INV-4),
            # and site-replicated objects on Site A ONLY (INV-4).
            del_fg = self._put_payload(site_a, bplan.foreground_bucket, "fg/deleted-0.bin", 2048)
            self._s3_call(
                site_a,
                "delete-object",
                "--bucket",
                bplan.foreground_bucket,
                "--key",
                del_fg["key"],
                "--version-id",
                del_fg["version_id"],
            )
            repl_dm_key = "repl/deleted-marker-0.bin"
            repl_dm = self._put_payload(site_a, bplan.bucket_repl_source, repl_dm_key, 2048)
            self._s3_call(site_a, "delete-object", "--bucket", bplan.bucket_repl_source, "--key", repl_dm["key"])

            site_repl_writes = 2
            for s_idx in range(site_repl_writes):
                self._put_payload(site_a, bplan.site_repl_bucket, f"srepl/obj-{s_idx}.bin", 4096)

            # 7. Case-specific fault / race injections (INV-7 & rolling restart INV-6).
            unrec_obs: dict[str, Any] = {}
            if case_id == "scanner.all-in-one.cross-feature-races":
                unrec_obj = self._put_payload(
                    site_a,
                    bplan.bitrot_heal_bucket,
                    "unrecoverable/corrupt.bin",
                    self.topology.non_inline_bytes,
                )
                corrupted, boundary = self._inject_unrecoverable_shards(unrec_obj["bucket"], unrec_obj["key"])
                unrec_obs = {
                    "bucket": unrec_obj["bucket"],
                    "key": unrec_obj["key"],
                    "corrupted_shards": corrupted,
                    "corruption_boundary": boundary,
                    "parity_shards": self.topology.parity_shards,
                    "unrecoverable_object_count": 1,
                }

            restart_pids: dict[str, tuple[int, int]] = {}
            pre_restart_usage = None
            if case_id == "scanner.all-in-one.restart-and-recovery":
                restarted: set[int] = set()
                restart_deadline = self._clock_fn() + self.convergence_timeout
                pre_restart_usage = self._wait_for_published_usage(site_a, restart_deadline)
                for _ in range(2):
                    index, last, owner, active_cycle = self._rolling_restart_target(site_a, restarted, restart_deadline)
                    node = self.topology.site_a.nodes[index]
                    restart_out = self._exec_ssh(
                        node,
                        "set -eu; SUDO=''; [ \"$(id -u)\" -ne 0 ] && SUDO='sudo -n'; "
                        "old=$(systemctl show rustfs -p MainPID --value); $SUDO systemctl restart rustfs; "
                        "new=$(systemctl show rustfs -p MainPID --value); printf '%s %s\\n' \"$old\" \"$new\"",
                    )
                    if restart_out.get("timed_out") or int(restart_out.get("exit_code", 0)) != 0:
                        raise ProbeError(
                            f"Rolling restart failed on {node}: {restart_out.get('stderr', '')}",
                            "INFRA_ERROR",
                            cleanup_status="FAIL",
                        )
                    pids = restart_out.get("stdout", "").split()
                    if len(pids) != 2 or not all(re.fullmatch(r"[1-9][0-9]*", pid) for pid in pids) or pids[0] == pids[1]:
                        raise ProbeError(f"Rolling restart did not report distinct service PIDs on {node}", "INFRA_ERROR")
                    self._wait_site_a_ready(site_a, index)
                    restarted.add(index)
                    restart_pids[node] = (int(pids[0]), int(pids[1]))
                    self.evidence.save("rolling-restart-target", {"node": node, "leader": self.topology.site_a.nodes[owner],
                                      "cycle": active_cycle, "old_pid": int(pids[0]), "new_pid": int(pids[1])})
                    if isinstance(last.get("metrics"), Mapping):
                        self._retired_source_work.append(normalize_scanner_source_counters(last))
                    snap_mid = self._fleet_scanner_status(site_a)
                    epoch_trace.append(self._extract_epoch_cycle(snap_mid))

            # 8. Establish post-mutation / post-recovery usage fence and poll until fenced cycle & peer convergence complete.
            deadline = self._clock_fn() + self.convergence_timeout
            usage_fence = (self._restart_usage_fence(site_a, pre_restart_usage, deadline) if pre_restart_usage is not None
                           else self._admin_request(site_a, "GET", "/rustfs/admin/v3/datausageinfo"))
            publication = self._published_usage_identity(usage_fence) if pre_restart_usage is not None else usage_fence
            raw_fence_cycle = publication.get("scanner_cycle")
            fence_cycle = raw_fence_cycle if isinstance(raw_fence_cycle, int) and not isinstance(raw_fence_cycle, bool) else 0
            fence_epoch = publication.get("scanner_epoch")
            usage_snapshots = [{"endpoint_index": 0, "snapshot": usage_fence}]
            target_cycle = fence_cycle + (2 if unrec_obs else 1)
            work_before = normalize_scanner_source_counters(status_before)
            while self._clock_fn() < deadline:
                try:
                    snap = self._admin_request(site_a, "GET", "/rustfs/admin/v3/datausageinfo")
                    usage_snapshots.append({"endpoint_index": 0, "snapshot": snap})
                    obs_cycle = snap.get("scanner_cycle")
                    cycle_done = isinstance(obs_cycle, int) and not isinstance(obs_cycle, bool) and obs_cycle >= target_cycle
                except ProbeError:
                    cycle_done = False

                if cycle_done:
                    try:
                        b_brepl = self._s3_call(site_b, "list-object-versions", "--bucket", bplan.bucket_repl_target)
                        b_srepl = self._s3_call(site_b, "list-object-versions", "--bucket", bplan.site_repl_bucket)
                        dm_ready = any(
                            r.get("Key") == repl_dm_key for r in (b_brepl.get("DeleteMarkers") or [])
                        )
                        srepl_ready = len(b_srepl.get("Versions") or []) >= site_repl_writes
                        existing_ready = any(
                            row.get("Key") == existing_replica["key"] and row.get("VersionId") == existing_replica["version_id"]
                            for row in b_brepl.get("Versions", [])
                        )
                        if dm_ready and srepl_ready and existing_ready:
                            work_now = normalize_scanner_source_counters(self._fleet_scanner_status(site_a))
                            if all(
                                name in work_now and name in work_before
                                and work_now[name]["checked"] > work_before[name]["checked"]
                                and sum(work_now[name][field] - work_before[name][field] for field in ("queued", "executed")) > 0
                                for name in SCANNER_WORK_SOURCES
                            ):
                                break
                    except ProbeError:
                        pass
                self._sleep_fn(self.poll_interval)

            destination_sha = self._get_payload_sha256(
                site_b, bplan.bucket_repl_target, existing_replica["key"], existing_replica["version_id"]
            )
            self.evidence.save("preexisting-bucket-replica", {
                "key": existing_replica["key"], "version_id": existing_replica["version_id"],
                "source_sha256": existing_replica["sha256"], "destination_sha256": destination_sha,
            })
            if destination_sha != existing_replica["sha256"]:
                raise ProbeError("Bucket replication did not copy the version written before its rule was enabled", "FAIL")

            site_repl_status: Mapping[str, Any] = {}
            try:
                sr_resp = self._admin_request(
                    site_a,
                    "GET",
                    "/rustfs/admin/v3/site-replication/status",
                    query="buckets=true&metrics=true&peer-state=true",
                )
                if isinstance(sr_resp, Mapping):
                    site_repl_status = sr_resp
            except ProbeError:
                site_repl_status = {}

            journal_events = self._read_fleet_journal(started_at)

            self.owned_site_b.update(self._listed_bucket_names(site_b) & self._mirror_candidates)

            # 9. Collect post-recovery S3 ground-truth & real invariant verification data.
            site_a_inventories, ground_truth = self._wait_for_usage_inventory(
                site_a, usage_snapshots, fence_cycle, fence_epoch, deadline
            )

            site_b_inventories: dict[str, Any] = {}
            for bkt in sorted(self.owned_site_b):
                try:
                    site_b_inventories[bkt] = self._list_object_versions_all(site_b, bkt)
                except ProbeError:
                    pass

            repaired_sha = self._get_payload_sha256(
                site_a, cold_obj["bucket"], cold_obj["key"], cold_obj["version_id"]
            )
            physical_shards_intact = repair.result()
            self.evidence.save("physical-shard-repair", {**repair_evidence, "original_digest_observed_after_injection": physical_shards_intact})

            transitioned_to_tier = False
            warm_tier_sha: str | None = None
            try:
                head_cold = self._s3_call(
                    site_a,
                    "head-object",
                    "--bucket",
                    cold_obj["bucket"],
                    "--key",
                    cold_obj["key"],
                    "--version-id",
                    cold_obj["version_id"],
                )
                if str(head_cold.get("StorageClass") or "").upper() == tier_name:
                    transitioned_to_tier = True
                    warm_tier_sha = self._get_payload_sha256(
                        site_a, cold_obj["bucket"], cold_obj["key"], cold_obj["version_id"]
                    )
            except ProbeError:
                transitioned_to_tier = False

            replica_sha = self._get_payload_sha256(
                site_b, bplan.bitrot_heal_bucket, cold_obj["key"]
            )
            replicated_to_site_b = replica_sha is not None

            # Read back actual post-test WORM retention / LegalHold metadata and payload SHA-256s.
            comp_sha = self._get_payload_sha256(
                site_a, bplan.usage_ilm_bucket, worm_comp["key"], worm_comp["version_id"]
            )
            try:
                comp_ret_after = self._s3_call(
                    site_a,
                    "get-object-retention",
                    "--bucket",
                    bplan.usage_ilm_bucket,
                    "--key",
                    worm_comp["key"],
                    "--version-id",
                    worm_comp["version_id"],
                )
                observed_comp_mode = (comp_ret_after.get("Retention") or {}).get("Mode") or comp_ret_mode
            except ProbeError:
                observed_comp_mode = comp_ret_mode

            gov_sha = self._get_payload_sha256(
                site_a, bplan.usage_ilm_bucket, worm_gov["key"], worm_gov["version_id"]
            )
            gov_ret_after = self._s3_call(
                site_a,
                "get-object-retention",
                "--bucket",
                bplan.usage_ilm_bucket,
                "--key",
                worm_gov["key"],
                "--version-id",
                worm_gov["version_id"],
            )
            observed_gov_mode = (gov_ret_after.get("Retention") or {}).get("Mode")

            lh_sha = self._get_payload_sha256(
                site_a, bplan.usage_ilm_bucket, worm_lh["key"], worm_lh["version_id"]
            )
            lh_hold_after = self._s3_call(
                site_a,
                "get-object-legal-hold",
                "--bucket",
                bplan.usage_ilm_bucket,
                "--key",
                worm_lh["key"],
                "--version-id",
                worm_lh["version_id"],
            )
            observed_lh_status = (lh_hold_after.get("LegalHold") or {}).get("Status")

            b_dst_markers = {
                row["Key"]
                for row in (site_b_inventories.get(bplan.bucket_repl_target, {}).get("DeleteMarkers") or [])
            }
            a_site_vers = [
                f"{r['Key']}@{r['VersionId']}"
                for r in (site_a_inventories.get(bplan.site_repl_bucket, {}).get("Versions") or [])
            ]
            b_site_vers = [
                f"{r['Key']}@{r['VersionId']}"
                for r in (site_b_inventories.get(bplan.site_repl_bucket, {}).get("Versions") or [])
            ]

            journal_events = self._wait_for_heal_journal(started_at, journal_events, cold_obj, unrec_obs, deadline)
            # Include work observed by the last fault-journal poll in the final counters.
            status_after = self._fleet_scanner_status(site_a)
            epoch_trace.append(self._extract_epoch_cycle(status_after))

            before_sources = normalize_scanner_source_counters(status_before)
            after_sources = normalize_scanner_source_counters(status_after)
            queues_after = status_after.get("queues") or {}

            repl_failed_delta = max(
                0, after_sources["bucket_replication"]["failed"] - before_sources["bucket_replication"]["failed"]
            ) + max(
                0, after_sources["site_replication"]["failed"] - before_sources["site_replication"]["failed"]
            )
            sr_metrics = site_repl_status.get("Metrics") if isinstance(site_repl_status.get("Metrics"), Mapping) else {}
            sr_failed = int(sr_metrics.get("failedCount") or sr_metrics.get("failed") or 0)
            failed_queue_count_after = (
                int(queues_after.get("replication_failed", 0)) + repl_failed_delta + max(0, sr_failed)
            )

            bidirectional_loop_events = max(
                0,
                len(a_site_vers) - site_repl_writes,
                len(b_site_vers) - site_repl_writes,
            )
            for events in journal_events.values():
                for ev in events:
                    if journal_lock_timeout(json.dumps(ev)):
                        self.lock_timeout_503_count += 1
                    if ev.get("event") == "replication_loop_detected" or "replication_loop" in str(ev.get("message", "")).lower():
                        bidirectional_loop_events += 1

            last_usage_cycle = usage_snapshots[-1]["snapshot"].get("scanner_cycle") if usage_snapshots else 0
            final_cycle_num = last_usage_cycle if isinstance(last_usage_cycle, int) and not isinstance(last_usage_cycle, bool) else 0
            if unrec_obs:
                unrec_obs["observed_until"] = utc_now()
                unrec_obs.update(
                    {
                        "isolated_error_recorded": scanner_containment_failure(journal_events, unrec_obs),
                        "subsequent_cycles_completed": max(0, final_cycle_num - fence_cycle),
                        "mrf_retry_count": int(queues_after.get("mrf_depth", 0)),
                        "max_allowed_mrf_retries": 5,
                        "healthy_duties_unblocked": (
                            repaired_sha == cold_obj["sha256"] and len(b_site_vers) >= site_repl_writes
                        ),
                    }
                )

            self.last_cleanup = self._finish_case(site_a, site_b, warm_tier, lease, comp_retain_until_mono)

            bitrot_entry: dict[str, Any] = {
                "bucket": cold_obj["bucket"],
                "key": cold_obj["key"],
                "expected_sha256": cold_obj["sha256"],
                "site_a_repaired_sha256": repaired_sha,
                "physical_shards_intact": physical_shards_intact,
                "transitioned_to_tier": transitioned_to_tier,
                "replicated_to_site_b": replicated_to_site_b,
                "site_b_sha256": replica_sha,
            }
            if transitioned_to_tier:
                bitrot_entry["warm_tier_sha256"] = warm_tier_sha

            return {
                "case_id": case_id,
                "topology": self.topology.to_dict(),
                "scanner_status_before": status_before,
                "scanner_status_after": status_after,
                "leader_epoch_trace": epoch_trace,
                "require_checkpoint_resume": case_id == "scanner.all-in-one.restart-and-recovery",
                "rolling_restart": {
                    "pids": restart_pids,
                    "before_epoch": self._published_usage_identity(pre_restart_usage or {}).get("scanner_epoch"),
                    "after_epoch": fence_epoch,
                },
                "lock_timeout_503_count": self.lock_timeout_503_count,
                "usage_convergence": {
                    "fence_cycle": fence_cycle,
                    "fence_epoch": fence_epoch,
                    "snapshots": usage_snapshots,
                    "ground_truth_buckets": ground_truth,
                },
                "bitrot_propagated_objects": [bitrot_entry],
                "worm_objects": [
                    {
                        "bucket": bplan.usage_ilm_bucket,
                        "key": worm_comp["key"],
                        "version_id": worm_comp["version_id"],
                        "protection": "COMPLIANCE",
                        "retention_mode": observed_comp_mode,
                        "present_after_test": comp_sha is not None,
                        "expected_sha256": worm_comp["sha256"],
                        "observed_sha256": comp_sha,
                        "delete_attempt_rejected": comp_delete_rejected,
                    },
                    {
                        "bucket": bplan.usage_ilm_bucket,
                        "key": worm_gov["key"],
                        "version_id": worm_gov["version_id"],
                        "protection": "GOVERNANCE",
                        "retention_mode": observed_gov_mode,
                        "present_after_test": gov_sha is not None,
                        "expected_sha256": worm_gov["sha256"],
                        "observed_sha256": gov_sha,
                        "delete_attempt_rejected": gov_delete_rejected,
                    },
                    {
                        "bucket": bplan.usage_ilm_bucket,
                        "key": worm_lh["key"],
                        "version_id": worm_lh["version_id"],
                        "protection": "LEGAL_HOLD",
                        "legal_hold_status": observed_lh_status,
                        "present_after_test": lh_sha is not None,
                        "expected_sha256": worm_lh["sha256"],
                        "observed_sha256": lh_sha,
                        "delete_attempt_rejected": lh_delete_rejected,
                    },
                ],
                "deleted_targets": [
                    {
                        "bucket": bplan.foreground_bucket,
                        "key": del_fg["key"],
                        "version_id": del_fg["version_id"],
                        "sites": ["site_a"],
                    }
                ],
                "post_recovery_inventories": {
                    "site_a": site_a_inventories,
                    "site_b": site_b_inventories,
                },
                "ilm_replication": {
                    "pending_queue_count_after": int(queues_after.get("replication_depth", 0)),
                    "failed_queue_count_after": failed_queue_count_after,
                    "bidirectional_loop_events": bidirectional_loop_events,
                    "expected_replicated_delete_markers": [repl_dm_key],
                    "observed_replicated_delete_markers": sorted(b_dst_markers),
                    "site_a_final_versions": a_site_vers,
                    "site_b_final_versions": b_site_vers,
                },
                "unrecoverable_bitrot": unrec_obs,
                "journal": {
                    "events_by_node": journal_events,
                    "targets": [{"bucket": cold_obj["bucket"], "key": cold_obj["key"]}],
                },
                "cleanup": {
                    **self.last_cleanup,
                    "lingering_mrf_entries": int(queues_after.get("mrf_depth", 0)),
                },
            }
        finally:
            stop_monitor.set()
            monitor.shutdown(wait=True)
            for sig, prev in prev_handlers.items():
                try:
                    signal.signal(sig, prev)
                except Exception:  # noqa: BLE001
                    pass
            if admitted and self.last_cleanup is None:
                self.last_cleanup = self._finish_case(site_a, site_b, warm_tier, lease, comp_retain_until_mono)


def execute_case(
    case_id: str,
    artifacts_dir: Path,
    topology: TopologySpec,
    provenance: Mapping[str, Any],
    *,
    catalog_path: Path = ROOT / "validation-cases.json",
    observations: Mapping[str, Any] | None = None,
    executor: Callable[[str, TopologySpec, Evidence], Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute one canonical all-in-one case and emit a validation_report.py-compatible receipt."""

    artifacts_dir = Path(artifacts_dir)
    case_meta = load_catalog_case(catalog_path, case_id)
    catalog_assertions = list(case_meta["assertions"])
    expected_contract = [text for text, _ in CASE_ASSERTIONS[case_id]]
    if catalog_assertions != expected_contract:
        raise ValueError(
            f"catalog assertions drifted from CASE_ASSERTIONS for {case_id}"
        )

    evidence = Evidence(artifacts_dir / "evidence" / case_id)
    evidence.save("topology", topology.to_dict())

    result: dict[str, Any] = {
        "schema_version": 1,
        "case_id": case_id,
        "source_status": case_meta["source_status"],
        "profile": topology.profile,
        "migration_status": "unverified",
        "verdict": "RUNNING",
        "started_at": utc_now(),
        "cleanup_status": "PENDING",
        "provenance": dict(provenance),
        "assertions": [],
    }
    cases_dir = artifacts_dir / "cases"
    cases_dir.mkdir(parents=True, exist_ok=True)
    receipt_path = cases_dir / f"{case_id}.json"
    _atomic_write_json(receipt_path, result)

    prefix = f"evidence/{case_id}/"
    driver = None
    try:
        if observations is not None:
            collected = dict(observations)
        elif executor is not None:
            collected = dict(executor(case_id, topology, evidence))
        else:
            driver = LiveAllInOneDriver(topology, evidence)
            collected = driver.run_case(case_id)

        raw_obs_file = evidence.save("observations", collected)
        evaluation = evaluate_case_oracles(case_id, collected)
        eval_file = evidence.save("oracle-evaluation", evaluation)

        cleanup_block = collected.get("cleanup") or {}
        cleanup_status = "PASS" if (
            cleanup_block.get("status") == "PASS" and cleanup_block.get("lease_released") is True
            and not cleanup_block.get("remaining_owned_buckets") and not cleanup_block.get("orphan_files")
            and not cleanup_block.get("control_plane_errors")
        ) else "FAIL"
        cleanup_file = evidence.save("cleanup", {**cleanup_block, "status": cleanup_status})

        formatted_assertions: list[dict[str, Any]] = []
        for idx, item in enumerate(evaluation["assertions"], 1):
            inv_file = evidence.save(f"assertion-{idx:02d}", item)
            formatted_assertions.append(
                {
                    "assertion_id": item["assertion_id"],
                    "source_assertion": item["source_assertion"],
                    "status": item["status"],
                    "evidence": [prefix + inv_file, prefix + eval_file],
                    **({"violations": item["violations"]} if item["violations"] else {}),
                }
            )

        result["assertions"] = formatted_assertions
        result["cleanup_status"] = cleanup_status
        result["cleanup_evidence"] = prefix + cleanup_file
        result["evidence"] = [
            prefix + path.name for path in sorted(evidence.root.iterdir()) if path.is_file()
        ]
        result["observations_evidence"] = prefix + raw_obs_file

        if evaluation["passed"] and cleanup_status == "PASS":
            result["verdict"] = "PASS"
            result["migration_status"] = "verified"
        else:
            result["verdict"] = "FAIL"
            result["migration_status"] = "unverified"
            reasons = list(evaluation["violations"])
            if cleanup_status != "PASS":
                reasons.append("cleanup or fleet lease release failed")
            result["reason"] = "; ".join(dict.fromkeys(reasons)) or "oracle assertion failed"
    except ProbeError as exc:
        err_file = evidence.save("probe-error", {"verdict": exc.verdict, "reason": str(exc)})
        result["verdict"] = exc.verdict
        result["migration_status"] = "unverified"
        result["cleanup_status"] = exc.cleanup_status if exc.cleanup_status in {"PASS", "FAIL"} else "FAIL"
        result["reason"] = str(exc)
        result["evidence"] = [prefix + err_file]
    except Exception as exc:  # noqa: BLE001 - terminal receipts must capture unexpected failures
        err_file = evidence.save("runner-error", {"type": type(exc).__name__, "reason": str(exc)})
        result["verdict"] = "INFRA_ERROR"
        result["migration_status"] = "unverified"
        result["cleanup_status"] = "FAIL"
        result["reason"] = f"{type(exc).__name__}: {exc}"
        result["evidence"] = [prefix + err_file]
    finally:
        if driver is not None and driver.last_cleanup is not None and result["verdict"] != "PASS" and not any(
            name.endswith("-cleanup.json") for name in result.get("evidence", [])
        ):
            result["cleanup_status"] = driver.last_cleanup["status"]
            result.setdefault("evidence", []).append(prefix + evidence.save("cleanup", driver.last_cleanup))
        result["finished_at"] = utc_now()
        _atomic_write_json(receipt_path, result)

    return result


def render_markdown_report(results: list[dict[str, Any]]) -> str:
    """Render Markdown summary compatible with functional_chain_evidence.py verify-report."""

    lines = [
        "# RustFS Scanner All-in-One Validation Report",
        "",
        "| Case | Status | Assertions | Cleanup | Reason |",
        "| --- | --- | --- | --- | --- |",
    ]
    for res in results:
        status = res["verdict"]
        if status not in {"PASS", "FAIL", "SKIP", "UNSUPPORTED", "RUNNING"}:
            status = "FAIL"
        assertions = res.get("assertions") or []
        passed_count = sum(1 for item in assertions if item.get("status") == "PASS")
        reason = str(res.get("reason", "")).replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {res['case_id']} | {status} | {passed_count}/{len(assertions)} | "
            f"{res.get('cleanup_status', 'UNKNOWN')} | {reason} |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validation-case", help="Canonical scanner.all-in-one.* case ID")
    parser.add_argument("--cases", default="all", help="Comma-separated case IDs or 'all'")
    parser.add_argument("--candidate-manifest", type=Path, help="Candidate manifest JSON")
    parser.add_argument("--testing-commit", help="40-hex auto-testing commit SHA")
    parser.add_argument(
        "--validation-artifacts-dir",
        "--artifacts-dir",
        dest="artifacts_dir",
        type=Path,
        help="Fresh directory for case receipts and evidence",
    )
    parser.add_argument(
        "--profile",
        default=os.environ.get("RUSTFS_ALL_IN_ONE_PROFILE", "all-in-one-4x4-rep2-tier"),
        help="Topology profile: all-in-one-4x4-rep2-tier, smoke (smoke-single-4disk), or configured-endpoint",
    )
    parser.add_argument("--endpoint", action="append", default=[], help="Site A S3 endpoint(s)")
    parser.add_argument("--admin-endpoint", action="append", default=[], help="Site A Admin endpoint(s)")
    parser.add_argument("--site-b-endpoint", help="Site B replication peer endpoint")
    parser.add_argument("--tier-endpoint", help="Warm Tier remote endpoint")
    parser.add_argument("--nodes", help="Space- or comma-separated cluster nodes")
    parser.add_argument("--ssh-user", default=os.environ.get("RUSTFS_SSH_USER", "azureuser"))
    parser.add_argument("--rc-bin", default=os.environ.get("RUSTFS_RC_BIN", "rc"))
    parser.add_argument("--aws-bin", default="aws")
    parser.add_argument("--binary-sha256", help="Override candidate binary SHA-256")
    parser.add_argument("--catalog", type=Path, default=ROOT / "validation-cases.json")
    parser.add_argument(
        "--observations-file",
        type=Path,
        help="Pre-recorded JSON observations file (per-case map or single case object) for offline gate evaluation",
    )
    parser.add_argument("--dry-run", action="store_true", help="Validate topology and print execution plan")
    parser.add_argument("-y", "--yes", action="store_true", help="Accept non-interactive execution")
    args = parser.parse_args(argv)

    try:
        selected = select_all_in_one_cases(args.validation_case or args.cases)
        node_list: list[str] | None = None
        raw_nodes = args.nodes or os.environ.get("RUSTFS_NODES", "")
        if raw_nodes.strip():
            node_list = [tok for tok in re.split(r"[\s,]+", raw_nodes.strip()) if tok]

        site_a_eps = args.endpoint or (
            [os.environ["RUSTFS_API_ENDPOINT"]] if os.environ.get("RUSTFS_API_ENDPOINT") else None
        )
        site_a_admin = args.admin_endpoint or None
        topology = build_topology(
            normalize_profile(args.profile),
            extra_env=RESTART_CHECKPOINT_ENV if "scanner.all-in-one.restart-and-recovery" in selected else None,
            nodes=node_list,
            site_a_endpoints=site_a_eps,
            site_a_admin_endpoints=site_a_admin,
            site_b_endpoint=args.site_b_endpoint or os.environ.get("RUSTFS_SITE_B_ENDPOINT"),
            warm_tier_endpoint=args.tier_endpoint or os.environ.get("RUSTFS_WARM_TIER_ENDPOINT"),
            ssh_user=args.ssh_user,
        )

        if args.dry_run:
            print(
                json.dumps(
                    {
                        "cases": selected,
                        "topology": topology.to_dict(),
                        "invariants": [f"INV-{i}" for i in range(1, 9)],
                    },
                    indent=2,
                )
            )
            return 0

        if not args.artifacts_dir or not args.candidate_manifest:
            raise ProbeError(
                "--validation-artifacts-dir and --candidate-manifest are required unless --dry-run is set",
                "INFRA_ERROR",
            )
        if args.artifacts_dir.exists():
            raise ProbeError(
                f"Artifacts directory already exists: {args.artifacts_dir}",
                "INFRA_ERROR",
            )

        provenance = build_provenance(
            args.candidate_manifest,
            testing_commit=args.testing_commit,
            rc_bin=args.rc_bin,
            binary_sha256=args.binary_sha256,
        )

        preloaded: dict[str, Any] = {}
        if args.observations_file is not None:
            loaded = json.loads(args.observations_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and any(key in loaded for key in ALL_IN_ONE_CASES):
                preloaded = loaded
            elif isinstance(loaded, dict) and len(selected) == 1:
                preloaded = {selected[0]: loaded}
            else:
                raise ProbeError("Invalid --observations-file structure", "INFRA_ERROR")

        args.artifacts_dir.mkdir(parents=True)
        _atomic_write_json(
            args.artifacts_dir / "run-configuration.json",
            {
                "selected_cases": selected,
                "topology": topology.to_dict(),
                "provenance": provenance,
            },
        )

        results: list[dict[str, Any]] = []
        for case_id in selected:
            results.append(
                execute_case(
                    case_id,
                    args.artifacts_dir,
                    topology,
                    provenance,
                    catalog_path=args.catalog,
                    observations=preloaded.get(case_id),
                )
            )

        (args.artifacts_dir / "report.md").write_text(
            render_markdown_report(results), encoding="utf-8"
        )
        _atomic_write_json(
            args.artifacts_dir / "summary.json",
            {
                "verdicts": dict(Counter(res["verdict"] for res in results)),
                "results": results,
            },
        )
        return 0 if all(res["verdict"] == "PASS" for res in results) else 1
    except (OSError, ValueError, ProbeError) as exc:
        print(f"scanner all-in-one runner: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
