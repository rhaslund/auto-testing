#!/usr/bin/env python3
"""Verify bidirectional site replication convergence across a mid-flight network partition.

Scenario (`site-replication.warp-dual-write-partition`):
1. Pair two independent RustFS sites (e.g. two single-node 4-disk hosts) in
   bidirectional site replication and create a shared versioned bucket.
2. Isolate the run under unique per-run prefixes (`<prefix>/<run_id>`) and
   verify both prefixes start empty.
3. Start continuous `warp put` (1KiB objects, `--noclear --no-color`) against
   site1 for 10 minutes.
4. After 1 minute, sever network connectivity between site1 and site2 while
   keeping site1 writes running, and start `warp put` against site2 for
   5 minutes.
5. After 5 minutes of partition, restore network connectivity and wait for
   both `warp` workloads to complete with bounded timeouts and zero PUT errors.
6. Poll both sites until bidirectional replication converges and verify 100%
   exact key, size, and ETag manifest equality across all objects written in
   this run.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import subprocess
import tempfile
import time
from typing import Any, Callable, Iterator, Protocol, Sequence
from urllib.parse import urlparse

if __package__:
    from .multi_cluster_replication_chaos import (
        SigV4Client,
        normalize_etag,
        parse_xml_root,
        sha256_hex,
        sigv4_uri_encode,
        utc_now_iso,
    )
else:
    from multi_cluster_replication_chaos import (
        SigV4Client,
        normalize_etag,
        parse_xml_root,
        sha256_hex,
        sigv4_uri_encode,
        utc_now_iso,
    )

CASE_ID = "site-replication.warp-dual-write-partition"
_DURATION_TOKEN_RE = re.compile(r"(\d+(?:\.\d+)?)(ms|s|m|h)")
_WARP_ERROR_COUNT_RE = re.compile(r"\berrors?\s*[:=]\s*(\d+)\b", re.IGNORECASE)
_WARP_ERROR_LINE_RE = re.compile(
    r"(?:^|\s)(?:error|err|fatal)\s*[:=]|"
    r"\b(?:500|502|503|504)\b|"
    r"\b(?:SlowDown|InternalError|ServiceUnavailable|RequestTimeout)\b",
    re.IGNORECASE,
)


class SignalTerminated(BaseException):
    """Raised on SIGTERM/SIGINT so finally blocks restore firewall rules and reap children."""

    def __init__(self, signum: int) -> None:
        super().__init__(f"terminated by signal {signum}")
        self.signum = signum


@contextmanager
def install_termination_handlers() -> Iterator[None]:
    """Install SIGTERM and SIGINT handlers that unwind via SignalTerminated."""

    def _handler(signum: int, _frame: Any) -> None:
        raise SignalTerminated(signum)

    prev_term = signal.getsignal(signal.SIGTERM)
    prev_int = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGTERM, _handler)
    signal.signal(signal.SIGINT, _handler)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)


def parse_duration_sec(value: str) -> float:
    """Parse a warp/Go duration string (e.g. '10m', '1h30m', '45s', '500ms') to seconds."""
    text = value.strip()
    if not text:
        raise ValueError("duration must not be empty")
    try:
        seconds = float(text)
    except ValueError:
        pass
    else:
        if seconds < 0:
            raise ValueError(f"duration must be non-negative: {value!r}")
        return seconds

    pos = 0
    total = 0.0
    units = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0}
    for match in _DURATION_TOKEN_RE.finditer(text):
        if match.start() != pos:
            raise ValueError(f"invalid duration syntax: {value!r}")
        total += float(match.group(1)) * units[match.group(2)]
        pos = match.end()
    if pos != len(text) or pos == 0:
        raise ValueError(f"invalid duration syntax: {value!r}")
    return total


def parse_warp_output(output: str) -> dict[str, Any]:
    """Inspect warp stdout/stderr for reported error counts or error lines."""
    reported_errors = 0
    error_lines: list[str] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        matched_zero_counter = False
        counts = [int(m.group(1)) for m in _WARP_ERROR_COUNT_RE.finditer(line)]
        if counts:
            nonzero = sum(c for c in counts if c > 0)
            if nonzero > 0:
                reported_errors += nonzero
                error_lines.append(line)
                continue
            matched_zero_counter = True
        if not matched_zero_counter and _WARP_ERROR_LINE_RE.search(line):
            error_lines.append(line)

    effective_error_count = max(reported_errors, len(error_lines))
    return {
        "error_count": effective_error_count,
        "reported_errors": reported_errors,
        "error_lines_sample": error_lines[:10],
    }


@dataclass(frozen=True)
class ObjectEntry:
    key: str
    size: int
    etag: str


@dataclass(frozen=True)
class ManifestComparison:
    site1_total: int
    site2_total: int
    site1_prefix_on_site1: int
    site1_prefix_on_site2: int
    site2_prefix_on_site2: int
    site2_prefix_on_site1: int
    missing_on_site2_count: int
    missing_on_site1_count: int
    mismatched_count: int
    missing_on_site2_sample: list[str]
    missing_on_site1_sample: list[str]
    mismatched_sample: list[dict[str, Any]]
    site1_sha256: str
    site2_sha256: str
    exact_match: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "site1_total": self.site1_total,
            "site2_total": self.site2_total,
            "site1_prefix_on_site1": self.site1_prefix_on_site1,
            "site1_prefix_on_site2": self.site1_prefix_on_site2,
            "site2_prefix_on_site2": self.site2_prefix_on_site2,
            "site2_prefix_on_site1": self.site2_prefix_on_site1,
            "missing_on_site2_count": self.missing_on_site2_count,
            "missing_on_site1_count": self.missing_on_site1_count,
            "mismatched_count": self.mismatched_count,
            "missing_on_site2_sample": self.missing_on_site2_sample,
            "missing_on_site1_sample": self.missing_on_site1_sample,
            "mismatched_sample": self.mismatched_sample,
            "site1_sha256": self.site1_sha256,
            "site2_sha256": self.site2_sha256,
            "exact_match": self.exact_match,
        }


@dataclass(frozen=True)
class PartitionTestConfig:
    site1_endpoint: str
    site2_endpoint: str
    access_key: str
    secret_key: str
    bucket: str = "warp-partition-test"
    site1_name: str = "site1"
    site2_name: str = "site2"
    site1_prefix: str = "site1"
    site2_prefix: str = "site2"
    run_id: str = ""
    site1_warp_host: str = ""
    site2_warp_host: str = ""
    site1_ssh: str = ""
    site2_ssh: str = ""
    warp_bin: str = "warp"
    obj_size: str = "1KiB"
    concurrent: int = 4
    rps_limit: int = 50
    site1_duration: str = "10m"
    site2_duration: str = "5m"
    partition_delay_sec: float = 60.0
    partition_duration_sec: float = 300.0
    warp_wait_grace_sec: float = 120.0
    max_warp_errors: int = 0
    converge_timeout_sec: float = 3600.0
    poll_interval_sec: float = 30.0
    bucket_sync_timeout_sec: float = 60.0
    configure_site_replication: bool = False
    site1_benchdata: str = ""
    site2_benchdata: str = ""


class ProcessHandle(Protocol):
    def wait(self, timeout: float | None = None) -> int: ...
    def terminate(self) -> None: ...
    def read_output(self, max_bytes: int = 65536) -> str: ...
    def close(self) -> None: ...


class WarpRunner(Protocol):
    def start(self, label: str, cmd: Sequence[str]) -> ProcessHandle: ...


class PartitionController(Protocol):
    def partition(self) -> None: ...
    def restore(self) -> None: ...


class SubprocessHandle:
    """Wraps a Popen child whose stdout/stderr stream directly to a log file (no pipe deadlock)."""

    def __init__(self, proc: subprocess.Popen[bytes], log_path: Path, log_fh: Any, *, cleanup_log: bool) -> None:
        self._proc = proc
        self.log_path = log_path
        self._log_fh = log_fh
        self._cleanup_log = cleanup_log
        self._closed = False

    def wait(self, timeout: float | None = None) -> int:
        return self._proc.wait(timeout=timeout)

    def terminate(self) -> None:
        if self._proc.poll() is not None:
            return
        try:
            os.killpg(self._proc.pid, signal.SIGTERM)
        except OSError:
            try:
                self._proc.terminate()
            except OSError:
                return
        try:
            self._proc.wait(timeout=5.0)
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(self._proc.pid, signal.SIGKILL)
        except OSError:
            try:
                self._proc.kill()
            except OSError:
                return
        try:
            self._proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            pass

    def read_output(self, max_bytes: int = 65536) -> str:
        try:
            self._log_fh.flush()
        except OSError:
            pass
        try:
            data = self.log_path.read_bytes()
        except OSError:
            return ""
        if len(data) > max_bytes:
            data = data[-max_bytes:]
        return data.decode("utf-8", errors="replace")

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._log_fh.close()
        except OSError:
            pass
        if self._cleanup_log:
            try:
                self.log_path.unlink(missing_ok=True)
            except OSError:
                pass


class SubprocessWarpRunner:
    def __init__(self, log_dir: Path | None = None) -> None:
        self.log_dir = log_dir

    def start(self, label: str, cmd: Sequence[str]) -> ProcessHandle:
        if self.log_dir is not None:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            log_path = self.log_dir / f"warp-{label}-{secrets.token_hex(4)}.log"
            log_fh = log_path.open("wb")
            cleanup_log = False
        else:
            fd, raw_path = tempfile.mkstemp(prefix=f"warp-{label}-", suffix=".log")
            log_path = Path(raw_path)
            log_fh = os.fdopen(fd, "wb")
            cleanup_log = True

        try:
            proc = subprocess.Popen(
                list(cmd),
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        except Exception:
            log_fh.close()
            if cleanup_log:
                log_path.unlink(missing_ok=True)
            raise
        return SubprocessHandle(proc, log_path, log_fh, cleanup_log=cleanup_log)


class ShellPartitionController:
    def __init__(self, partition_cmd: str, restore_cmd: str) -> None:
        self.partition_cmd = partition_cmd
        self.restore_cmd = restore_cmd

    def _run(self, label: str, command: str) -> None:
        result = subprocess.run(
            ["bash", "-c", command],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"{label} command failed (rc={result.returncode}): {result.stderr.strip() or result.stdout.strip()}"
            )

    def partition(self) -> None:
        self._run("partition", self.partition_cmd)

    def restore(self) -> None:
        self._run("restore", self.restore_cmd)


def endpoint_hostport(endpoint: str) -> str:
    parsed = urlparse(endpoint)
    if parsed.netloc:
        return parsed.netloc
    return endpoint.removeprefix("http://").removeprefix("https://").rstrip("/")


def build_warp_put_command(
    *,
    warp_bin: str,
    host: str,
    access_key: str,
    secret_key: str,
    bucket: str,
    prefix: str,
    obj_size: str,
    concurrent: int,
    rps_limit: int,
    duration: str,
    benchdata: str = "",
    ssh_target: str = "",
) -> list[str]:
    cmd = [
        warp_bin,
        "put",
        "--no-color",
        f"--host={host}",
        f"--access-key={access_key}",
        f"--secret-key={secret_key}",
        f"--bucket={bucket}",
        f"--prefix={prefix}",
        f"--obj.size={obj_size}",
        f"--concurrent={concurrent}",
        f"--rps-limit={rps_limit}",
        f"--duration={duration}",
        "--noclear",
    ]
    if benchdata:
        cmd.append(f"--benchdata={benchdata}")
    if ssh_target:
        remote = " ".join(shlex.quote(arg) for arg in cmd)
        return [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            ssh_target,
            remote,
        ]
    return cmd


def list_objects_v2(client: SigV4Client, bucket: str, *, prefix: str = "") -> list[ObjectEntry]:
    entries: list[ObjectEntry] = []
    continuation_token = ""
    while True:
        params = ["list-type=2", "max-keys=1000"]
        if prefix:
            params.append(f"prefix={sigv4_uri_encode(prefix, encode_slash=True)}")
        if continuation_token:
            params.append(
                f"continuation-token={sigv4_uri_encode(continuation_token, encode_slash=True)}"
            )
        resp = client.request("GET", f"/{bucket}", query="&".join(params))
        if resp.status != 200:
            raise RuntimeError(
                f"ListObjectsV2 on {client.endpoint}/{bucket} returned HTTP {resp.status}: {resp.text()[:300]}"
            )
        root = parse_xml_root(resp.body)
        for item in root.findall("Contents"):
            key = item.findtext("Key") or ""
            if not key:
                continue
            size = int(item.findtext("Size") or "0")
            etag = normalize_etag(item.findtext("ETag"))
            entries.append(ObjectEntry(key=key, size=size, etag=etag))
        truncated = (root.findtext("IsTruncated") or "").lower() == "true"
        if not truncated:
            break
        continuation_token = root.findtext("NextContinuationToken") or ""
        if not continuation_token:
            break
    entries.sort(key=lambda row: row.key)
    return entries


def manifest_digest(entries: Sequence[ObjectEntry]) -> str:
    sorted_entries = sorted(entries, key=lambda row: row.key)
    payload = "".join(f"{e.key}\t{e.size}\t{e.etag}\n" for e in sorted_entries).encode("utf-8")
    return sha256_hex(payload)


def compare_manifests(
    site1_entries: Sequence[ObjectEntry],
    site2_entries: Sequence[ObjectEntry],
    *,
    site1_prefix: str,
    site2_prefix: str,
    sample_limit: int = 10,
) -> ManifestComparison:
    s1_map = {e.key: e for e in site1_entries}
    s2_map = {e.key: e for e in site2_entries}

    p1 = site1_prefix.rstrip("/") + "/"
    p2 = site2_prefix.rstrip("/") + "/"

    s1_p1 = sum(1 for k in s1_map if k.startswith(p1))
    s2_p1 = sum(1 for k in s2_map if k.startswith(p1))
    s2_p2 = sum(1 for k in s2_map if k.startswith(p2))
    s1_p2 = sum(1 for k in s1_map if k.startswith(p2))

    missing_on_s2 = sorted(k for k in s1_map if k not in s2_map)
    missing_on_s1 = sorted(k for k in s2_map if k not in s1_map)
    mismatched: list[dict[str, Any]] = []
    for key in sorted(s1_map.keys() & s2_map.keys()):
        e1 = s1_map[key]
        e2 = s2_map[key]
        if e1.size != e2.size or e1.etag != e2.etag:
            mismatched.append(
                {
                    "key": key,
                    "site1": {"size": e1.size, "etag": e1.etag},
                    "site2": {"size": e2.size, "etag": e2.etag},
                }
            )

    s1_sha = manifest_digest(site1_entries)
    s2_sha = manifest_digest(site2_entries)
    exact_match = (
        len(missing_on_s2) == 0
        and len(missing_on_s1) == 0
        and len(mismatched) == 0
        and s1_sha == s2_sha
        and s1_p1 > 0
        and s2_p2 > 0
    )

    return ManifestComparison(
        site1_total=len(s1_map),
        site2_total=len(s2_map),
        site1_prefix_on_site1=s1_p1,
        site1_prefix_on_site2=s2_p1,
        site2_prefix_on_site2=s2_p2,
        site2_prefix_on_site1=s1_p2,
        missing_on_site2_count=len(missing_on_s2),
        missing_on_site1_count=len(missing_on_s1),
        mismatched_count=len(mismatched),
        missing_on_site2_sample=missing_on_s2[:sample_limit],
        missing_on_site1_sample=missing_on_s1[:sample_limit],
        mismatched_sample=mismatched[:sample_limit],
        site1_sha256=s1_sha,
        site2_sha256=s2_sha,
        exact_match=exact_match,
    )


def _wait_for_bucket(
    client: SigV4Client,
    bucket: str,
    timeout_sec: float,
    *,
    sleep_fn: Callable[[float], None],
    monotonic_fn: Callable[[], float],
) -> None:
    deadline = monotonic_fn() + timeout_sec
    while True:
        resp = client.request("HEAD", f"/{bucket}")
        if resp.status == 200:
            return
        if monotonic_fn() >= deadline:
            raise AssertionError(
                f"bucket {bucket!r} did not replicate to {client.endpoint} within {timeout_sec}s "
                f"(last HTTP {resp.status})"
            )
        sleep_fn(1.0)


def _list_run_objects(
    client: SigV4Client,
    bucket: str,
    prefixes: Sequence[str],
) -> list[ObjectEntry]:
    combined: list[ObjectEntry] = []
    for prefix in prefixes:
        combined.extend(list_objects_v2(client, bucket, prefix=prefix.rstrip("/") + "/"))
    combined.sort(key=lambda row: row.key)
    return combined


def _wait_and_verify_warp(
    label: str,
    proc: ProcessHandle,
    *,
    timeout_sec: float,
    max_warp_errors: int,
) -> dict[str, Any]:
    try:
        rc = proc.wait(timeout=timeout_sec)
    except subprocess.TimeoutExpired as exc:
        proc.terminate()
        tail = proc.read_output(max_bytes=4096).strip()
        raise RuntimeError(
            f"{label} warp timed out after {timeout_sec:.1f}s; output tail:\n{tail}"
        ) from exc

    output = proc.read_output()
    parsed = parse_warp_output(output)
    if rc != 0:
        tail = output[-4096:].strip()
        raise RuntimeError(f"{label} warp exited with non-zero code {rc}; output tail:\n{tail}")
    if parsed["error_count"] > max_warp_errors:
        raise RuntimeError(
            f"{label} warp reported {parsed['error_count']} error(s) "
            f"(max allowed {max_warp_errors}): {parsed['error_lines_sample']}"
        )
    return {"exit_code": rc, **parsed}


def run_site_replication_warp_partition(
    config: PartitionTestConfig,
    *,
    site1_client: SigV4Client,
    site2_client: SigV4Client,
    runner: WarpRunner,
    partitioner: PartitionController,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    timeline: dict[str, str] = {"started_at": utc_now_iso()}

    run_id = config.run_id or f"run-{int(time.time())}-{secrets.token_hex(4)}"
    effective_site1_prefix = f"{config.site1_prefix.rstrip('/')}/{run_id}"
    effective_site2_prefix = f"{config.site2_prefix.rstrip('/')}/{run_id}"
    run_prefixes = (effective_site1_prefix, effective_site2_prefix)

    site1_wait_timeout = parse_duration_sec(config.site1_duration) + config.warp_wait_grace_sec
    site2_wait_timeout = parse_duration_sec(config.site2_duration) + config.warp_wait_grace_sec

    if not site1_client.check_live():
        raise RuntimeError(f"site1 endpoint is not healthy: {config.site1_endpoint}")
    if not site2_client.check_live():
        raise RuntimeError(f"site2 endpoint is not healthy: {config.site2_endpoint}")

    if config.configure_site_replication:
        site1_client.enable_site_replication(
            config.site1_name,
            config.site1_endpoint,
            config.site2_name,
            config.site2_endpoint,
            config.access_key,
            config.secret_key,
        )
        timeline["site_replication_configured_at"] = utc_now_iso()

    site1_client.ensure_versioned_bucket(config.bucket)
    _wait_for_bucket(
        site2_client,
        config.bucket,
        config.bucket_sync_timeout_sec,
        sleep_fn=sleep_fn,
        monotonic_fn=monotonic_fn,
    )
    timeline["bucket_ready_at"] = utc_now_iso()

    # Ensure isolated run prefixes start completely empty on both sites so pre-existing
    # objects in a reused bucket can never mask failed PUTs as a false PASS.
    for site_label, client in (("site1", site1_client), ("site2", site2_client)):
        preexisting = _list_run_objects(client, config.bucket, run_prefixes)
        if preexisting:
            raise RuntimeError(
                f"{site_label} already contains {len(preexisting)} object(s) under run prefixes "
                f"{run_prefixes}; refuse to run without clean prefix isolation"
            )

    site1_warp_host = config.site1_warp_host or (
        "127.0.0.1:9000" if config.site1_ssh else endpoint_hostport(config.site1_endpoint)
    )
    site2_warp_host = config.site2_warp_host or (
        "127.0.0.1:9000" if config.site2_ssh else endpoint_hostport(config.site2_endpoint)
    )

    site1_cmd = build_warp_put_command(
        warp_bin=config.warp_bin,
        host=site1_warp_host,
        access_key=config.access_key,
        secret_key=config.secret_key,
        bucket=config.bucket,
        prefix=effective_site1_prefix,
        obj_size=config.obj_size,
        concurrent=config.concurrent,
        rps_limit=config.rps_limit,
        duration=config.site1_duration,
        benchdata=config.site1_benchdata,
        ssh_target=config.site1_ssh,
    )
    site2_cmd = build_warp_put_command(
        warp_bin=config.warp_bin,
        host=site2_warp_host,
        access_key=config.access_key,
        secret_key=config.secret_key,
        bucket=config.bucket,
        prefix=effective_site2_prefix,
        obj_size=config.obj_size,
        concurrent=config.concurrent,
        rps_limit=config.rps_limit,
        duration=config.site2_duration,
        benchdata=config.site2_benchdata,
        ssh_target=config.site2_ssh,
    )

    partitioned = False
    restored = False
    site1_proc: ProcessHandle | None = None
    site2_proc: ProcessHandle | None = None
    warp_results: dict[str, Any] = {}

    try:
        site1_proc = runner.start("site1", site1_cmd)
        timeline["site1_warp_started_at"] = utc_now_iso()

        if config.partition_delay_sec > 0:
            sleep_fn(config.partition_delay_sec)

        partitioner.partition()
        partitioned = True
        timeline["partition_started_at"] = utc_now_iso()

        site2_proc = runner.start("site2", site2_cmd)
        timeline["site2_warp_started_at"] = utc_now_iso()

        if config.partition_duration_sec > 0:
            sleep_fn(config.partition_duration_sec)

        partitioner.restore()
        restored = True
        timeline["partition_restored_at"] = utc_now_iso()

        warp_results["site2"] = _wait_and_verify_warp(
            "site2",
            site2_proc,
            timeout_sec=site2_wait_timeout,
            max_warp_errors=config.max_warp_errors,
        )
        timeline["site2_warp_finished_at"] = utc_now_iso()

        warp_results["site1"] = _wait_and_verify_warp(
            "site1",
            site1_proc,
            timeout_sec=site1_wait_timeout,
            max_warp_errors=config.max_warp_errors,
        )
        timeline["site1_warp_finished_at"] = utc_now_iso()
    finally:
        restore_error: BaseException | None = None
        if partitioned and not restored:
            try:
                partitioner.restore()
                restored = True
                timeline["partition_restored_at"] = utc_now_iso()
            except BaseException as exc:
                restore_error = exc
        for proc in (site2_proc, site1_proc):
            if proc is not None:
                try:
                    proc.terminate()
                finally:
                    proc.close()
        if restore_error is not None:
            raise restore_error

    convergence_samples: list[dict[str, Any]] = []
    deadline = monotonic_fn() + config.converge_timeout_sec
    last_comparison: ManifestComparison | None = None

    while True:
        s1_entries = _list_run_objects(site1_client, config.bucket, run_prefixes)
        s2_entries = _list_run_objects(site2_client, config.bucket, run_prefixes)
        last_comparison = compare_manifests(
            s1_entries,
            s2_entries,
            site1_prefix=effective_site1_prefix,
            site2_prefix=effective_site2_prefix,
        )
        convergence_samples.append(
            {
                "timestamp": utc_now_iso(),
                "site1_total": last_comparison.site1_total,
                "site2_total": last_comparison.site2_total,
                "site1_prefix_on_site1": last_comparison.site1_prefix_on_site1,
                "site1_prefix_on_site2": last_comparison.site1_prefix_on_site2,
                "site2_prefix_on_site2": last_comparison.site2_prefix_on_site2,
                "site2_prefix_on_site1": last_comparison.site2_prefix_on_site1,
                "exact_match": last_comparison.exact_match,
            }
        )
        if last_comparison.exact_match:
            timeline["converged_at"] = utc_now_iso()
            break
        if monotonic_fn() >= deadline:
            break
        sleep_fn(config.poll_interval_sec)

    assert last_comparison is not None
    verdict = "PASS" if last_comparison.exact_match else "FAIL"
    return {
        "case_id": CASE_ID,
        "verdict": verdict,
        "run_id": run_id,
        "bucket": config.bucket,
        "site1_prefix": effective_site1_prefix,
        "site2_prefix": effective_site2_prefix,
        "site1_endpoint": config.site1_endpoint,
        "site2_endpoint": config.site2_endpoint,
        "timeline": timeline,
        "warp_results": warp_results,
        "comparison": last_comparison.to_dict(),
        "convergence_samples": convergence_samples,
    }


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site1-endpoint", required=True, help="Site 1 HTTP endpoint, e.g. http://10.128.16.1:9000")
    parser.add_argument("--site2-endpoint", required=True, help="Site 2 HTTP endpoint, e.g. http://10.128.16.2:9000")
    parser.add_argument("--access-key", default=os.environ.get("RUSTFS_ACCESS_KEY", "rustfsadmin"))
    parser.add_argument("--secret-key", default=os.environ.get("RUSTFS_SECRET_KEY", "rustfsadmin"))
    parser.add_argument("--bucket", default="warp-partition-test")
    parser.add_argument("--site1-name", default="site1")
    parser.add_argument("--site2-name", default="site2")
    parser.add_argument("--site1-prefix", default="site1")
    parser.add_argument("--site2-prefix", default="site2")
    parser.add_argument("--run-id", default="", help="Optional per-run isolation suffix (auto-generated when empty)")
    parser.add_argument("--site1-warp-host", default="", help="Override warp --host for site1 (defaults to 127.0.0.1:9000 when --site1-ssh is set)")
    parser.add_argument("--site2-warp-host", default="", help="Override warp --host for site2 (defaults to 127.0.0.1:9000 when --site2-ssh is set)")
    parser.add_argument("--site1-ssh", default="", help="Optional SSH target to run site1 warp remotely")
    parser.add_argument("--site2-ssh", default="", help="Optional SSH target to run site2 warp remotely")
    parser.add_argument("--warp-bin", default="warp")
    parser.add_argument("--obj-size", default="1KiB")
    parser.add_argument("--concurrent", type=int, default=4)
    parser.add_argument("--rps-limit", type=int, default=50)
    parser.add_argument("--site1-duration", default="10m")
    parser.add_argument("--site2-duration", default="5m")
    parser.add_argument("--partition-delay-sec", type=float, default=60.0)
    parser.add_argument("--partition-duration-sec", type=float, default=300.0)
    parser.add_argument("--warp-wait-grace-sec", type=float, default=120.0)
    parser.add_argument("--max-warp-errors", type=int, default=0)
    parser.add_argument("--converge-timeout-sec", type=float, default=3600.0)
    parser.add_argument("--poll-interval-sec", type=float, default=30.0)
    parser.add_argument("--configure-site-replication", action="store_true")
    parser.add_argument("--partition-cmd", required=True, help="Shell command that severs site1 <-> site2 connectivity")
    parser.add_argument("--restore-cmd", required=True, help="Shell command that restores site1 <-> site2 connectivity")
    parser.add_argument("--site1-benchdata", default="")
    parser.add_argument("--site2-benchdata", default="")
    parser.add_argument("--log-dir", type=Path, default=None, help="Directory to persist warp stdout/stderr logs")
    parser.add_argument("--output-json", type=Path, default=None)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    config = PartitionTestConfig(
        site1_endpoint=args.site1_endpoint,
        site2_endpoint=args.site2_endpoint,
        access_key=args.access_key,
        secret_key=args.secret_key,
        bucket=args.bucket,
        site1_name=args.site1_name,
        site2_name=args.site2_name,
        site1_prefix=args.site1_prefix,
        site2_prefix=args.site2_prefix,
        run_id=args.run_id,
        site1_warp_host=args.site1_warp_host,
        site2_warp_host=args.site2_warp_host,
        site1_ssh=args.site1_ssh,
        site2_ssh=args.site2_ssh,
        warp_bin=args.warp_bin,
        obj_size=args.obj_size,
        concurrent=args.concurrent,
        rps_limit=args.rps_limit,
        site1_duration=args.site1_duration,
        site2_duration=args.site2_duration,
        partition_delay_sec=args.partition_delay_sec,
        partition_duration_sec=args.partition_duration_sec,
        warp_wait_grace_sec=args.warp_wait_grace_sec,
        max_warp_errors=args.max_warp_errors,
        converge_timeout_sec=args.converge_timeout_sec,
        poll_interval_sec=args.poll_interval_sec,
        configure_site_replication=args.configure_site_replication,
        site1_benchdata=args.site1_benchdata,
        site2_benchdata=args.site2_benchdata,
    )
    site1_client = SigV4Client(config.site1_endpoint, config.access_key, config.secret_key)
    site2_client = SigV4Client(config.site2_endpoint, config.access_key, config.secret_key)
    with install_termination_handlers():
        result = run_site_replication_warp_partition(
            config,
            site1_client=site1_client,
            site2_client=site2_client,
            runner=SubprocessWarpRunner(log_dir=args.log_dir),
            partitioner=ShellPartitionController(args.partition_cmd, args.restore_cmd),
        )
    rendered = json.dumps(result, indent=2)
    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
