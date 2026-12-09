#!/usr/bin/env python3
"""128- and 256-node (up to 1,024-drive) parallel observability shutdown audit & degraded DeleteMarker heal gate.

Zero external pip dependencies (Python 3 stdlib + ``scripts/lib/s3_sigv4.py``).

Modes:
- `audit-logs`:
  Expands 1..256+ node lists, brace patterns (`b702-n{001...256}`), or built-in
  multi-pool `--topology-preset` layouts (`32x2_expand`, `128x4`, `64x2_expand`,
  `256x2`, `256x4`) and uses `ThreadPoolExecutor(max_workers=96)` by default to
  scan `journalctl -u rustfs` (via SSH), local log files, or OTLP JSONL exports
  in parallel across 128- and 256-node / 1,024-drive clusters.
  Asserts 0 occurrences of `.compression.json` lock acquisition timeouts or
  `NamespaceLockQuorumUnavailable` (`BUG-NEW-2`), and aggregates process FD and
  RSS memory min/max across all audited nodes.
- `degraded-delete-marker-heal`:
  Exercises pre/during/post degraded-node versioned `DeleteMarker` writes and
  rejoin heal verification (`#10106`) across multi-node endpoints (up to 256+
  nodes verified in parallel).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time
from typing import Any, Callable, Sequence
import urllib.parse

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.s3_sigv4 import (
    CaseFailed,
    SigV4Client,
    deterministic_bytes,
    expand_host_pattern,
    require_status,
    resolve_endpoints,
    sha256_hex,
    unique_bucket,
    xml_find_all,
    xml_find_text,
)


DEFAULT_MAX_WORKERS = 96

# Built-in 128- and 256-node (up to 1,024-drive) topology presets mapped to
# ordered (nodes_in_pool, drives_per_node) pool definitions.
TOPOLOGY_PRESETS: dict[str, tuple[tuple[int, int], ...]] = {
    "32x2_expand": ((32, 2), (32, 2), (64, 2)),
    "128x4": ((128, 4),),
    "64x2_expand": ((64, 2), (64, 2), (128, 2)),
    "256x2": ((256, 2),),
    "256x4": ((256, 4),),
}


@dataclass(frozen=True)
class PoolTopologySlice:
    """Single server pool slice inside an expanded multi-pool topology preset."""

    pool_index: int
    nodes_count: int
    drives_per_node: int
    total_drives: int
    nodes: tuple[str, ...]


@dataclass(frozen=True)
class MultipoolPresetExpansion:
    """Expanded node and drive layout for a named multi-pool topology preset."""

    preset: str
    topology: str
    host_prefix: str
    nodes_count: int
    total_drives: int
    pools: tuple[PoolTopologySlice, ...]
    hosts: tuple[str, ...]


def expand_multipool_preset(
    preset: str,
    *,
    host_prefix: str = "n",
    scheme: str | None = None,
    port: int | None = None,
) -> MultipoolPresetExpansion:
    """Expand a named 128- or 256-node cluster topology preset into host/endpoint targets."""
    pool_defs = TOPOLOGY_PRESETS.get(preset)
    if pool_defs is None:
        supported = ", ".join(TOPOLOGY_PRESETS)
        raise CaseFailed(f"unknown topology preset {preset!r}; expected one of: {supported}")
    prefix = host_prefix.strip()
    if not prefix:
        raise CaseFailed("host_prefix must be a non-empty string")

    total_nodes = sum(nodes_in_pool for nodes_in_pool, _ in pool_defs)
    width = max(3, len(str(total_nodes)))
    base_hosts = expand_host_pattern(f"{prefix}{{{1:0{width}d}...{total_nodes:0{width}d}}}")

    formatted_hosts: list[str] = []
    for raw_host in base_hosts:
        target = raw_host
        if scheme and "://" not in target:
            target = f"{scheme}://{target}"
        if port is not None and ":" not in target.split("://")[-1]:
            target = f"{target}:{port}"
        formatted_hosts.append(target)

    pools: list[PoolTopologySlice] = []
    offset = 0
    for idx, (nodes_in_pool, drives_per_node) in enumerate(pool_defs, start=1):
        pool_hosts = tuple(formatted_hosts[offset : offset + nodes_in_pool])
        offset += nodes_in_pool
        pools.append(
            PoolTopologySlice(
                pool_index=idx,
                nodes_count=nodes_in_pool,
                drives_per_node=drives_per_node,
                total_drives=nodes_in_pool * drives_per_node,
                nodes=pool_hosts,
            )
        )

    topology = "+".join(f"{n}x{d}" for n, d in pool_defs)
    total_drives = sum(p.total_drives for p in pools)
    return MultipoolPresetExpansion(
        preset=preset,
        topology=topology,
        host_prefix=prefix,
        nodes_count=total_nodes,
        total_drives=total_drives,
        pools=tuple(pools),
        hosts=tuple(formatted_hosts),
    )


_COMPRESSION_LOCK_RE = re.compile(
    r"(?i)(?:\.compression\.json.*lock acquisition timeout"
    r"|lock acquisition timeout.*\.compression\.json)"
)
_NAMESPACE_QUORUM_RE = re.compile(
    r"(?i)(?:NamespaceLockQuorumUnavailable|Namespace lock quorum unavailable.*\.compression\.json)"
)
_PANIC_OOM_RE = re.compile(
    r"(?i)(?:\bpanicked at\b|\bRUST_BACKTRACE\b|\boom-killer\b|\bOut of memory: Killed process\b)"
)
_RSS_MIB_RE = re.compile(r"rss_mib\s*=\s*([0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)
_VM_RSS_KB_RE = re.compile(r"VmRSS:\s*(\d+)\s*kB")
_OPEN_FDS_RE = re.compile(r"(?:open_fds|fd_count)\s*=\s*(\d+)", re.IGNORECASE)


@dataclass
class NodeLogClassification:
    node: str
    compression_lock_timeouts: int = 0
    namespace_lock_quorum_errors: int = 0
    panic_or_oom_count: int = 0
    open_fds: int | None = None
    rss_mib: float | None = None
    sample_matches: list[str] = field(default_factory=list)
    error: str | None = None


def classify_log_text(node: str, text: str) -> NodeLogClassification:
    """Classify a single node's journald / log / OTLP JSONL text for BUG-NEW-2 & sysinfo."""
    result = NodeLogClassification(node=node)
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # Handle OTLP JSONL records cleanly by inspecting rendered body/message + attributes if JSON.
        candidate_text = line
        if line.startswith("{"):
            try:
                obj = json.loads(line)
                body = obj.get("body") or obj.get("message") or obj.get("msg") or ""
                attrs = obj.get("attributes") or {}
                if isinstance(attrs, dict):
                    if result.open_fds is None and "open_fds" in attrs:
                        result.open_fds = int(attrs["open_fds"])
                    if result.rss_mib is None and "rss_mib" in attrs:
                        result.rss_mib = float(attrs["rss_mib"])
                if body:
                    candidate_text = f"{body} {line}"
            except json.JSONDecodeError:
                pass

        if _COMPRESSION_LOCK_RE.search(candidate_text):
            result.compression_lock_timeouts += 1
            if len(result.sample_matches) < 5:
                result.sample_matches.append(line[:240])
        if _NAMESPACE_QUORUM_RE.search(candidate_text):
            result.namespace_lock_quorum_errors += 1
            if len(result.sample_matches) < 5:
                result.sample_matches.append(line[:240])
        if _PANIC_OOM_RE.search(candidate_text):
            result.panic_or_oom_count += 1
            if len(result.sample_matches) < 5:
                result.sample_matches.append(line[:240])

        if result.rss_mib is None:
            m_rss = _RSS_MIB_RE.search(candidate_text)
            if m_rss:
                result.rss_mib = float(m_rss.group(1))
            else:
                m_kb = _VM_RSS_KB_RE.search(candidate_text)
                if m_kb:
                    result.rss_mib = round(int(m_kb.group(1)) / 1024.0, 2)
        if result.open_fds is None:
            m_fd = _OPEN_FDS_RE.search(candidate_text)
            if m_fd:
                result.open_fds = int(m_fd.group(1))
    return result


_JOURNALCTL_RC_PREFIX = "__OBS_AUDIT_JOURNALCTL_RC__="
_JOURNALCTL_RC_RE = re.compile(r"^__OBS_AUDIT_JOURNALCTL_RC__=(.+)$")


def _parse_host_target(target: str) -> tuple[str | None, int | None]:
    """Extract normalized (hostname, port) from URL, bare host, host:port, or IPv6 literal."""
    raw = target.strip()
    if not raw:
        return None, None
    if "://" not in raw:
        # Handle unbracketed IPv6 literals such as "::1" alongside "[::1]:9000" and "node1:9000".
        if raw.count(":") > 1 and not raw.startswith("["):
            normalized = f"http://[{raw}]"
        else:
            normalized = f"http://{raw}"
    else:
        normalized = raw
    try:
        parsed = urllib.parse.urlsplit(normalized)
        return parsed.hostname, parsed.port
    except ValueError:
        return None, None


def _extract_hostname(target: str) -> str | None:
    """Extract normalized hostname from a URL, bare host, host:port, or IPv6 target."""
    hostname, _ = _parse_host_target(target)
    return hostname


def _ssh_fetch_node_logs_and_sysinfo(
    host: str,
    *,
    ssh_user: str,
    ssh_port: int,
    unit: str,
    since: str | None,
    timeout: float,
) -> NodeLogClassification:
    """Fetch journalctl + rustfs FD/RSS metrics over SSH from a single storage node."""
    hostname = _extract_hostname(host)
    if not hostname:
        return NodeLogClassification(node=host, error=f"invalid node host: {host!r}")
    if not unit or not unit.strip():
        return NodeLogClassification(node=hostname, error="systemd unit must not be empty")

    quoted_unit = shlex.quote(unit)
    since_flag = f"--since {shlex.quote(since)}" if since else "-n 2000"
    remote_cmd = (
        f"journalctl -u {quoted_unit} --no-pager {since_flag}; "
        f'jrc=$?; printf "\\n{_JOURNALCTL_RC_PREFIX}%s\\n" "$jrc"; '
        "PID=$(pgrep -x rustfs | head -n1); "
        'if [ -n "$PID" ]; then '
        '  grep -E "^VmRSS:" "/proc/$PID/status" 2>/dev/null || true; '
        '  FD=$(ls -1 "/proc/$PID/fd" 2>/dev/null | wc -l); '
        '  echo "open_fds=${FD}"; '
        "fi"
    )
    cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={max(2, int(timeout))}",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-p",
        str(ssh_port),
        f"{ssh_user}@{hostname}",
        remote_cmd,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return NodeLogClassification(node=hostname, error=f"ssh failed: {exc}")

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()[:200]
        return NodeLogClassification(node=hostname, error=f"ssh exit {proc.returncode}: {detail}")

    jrc: int | None = None
    cleaned_lines: list[str] = []
    for line in proc.stdout.splitlines():
        m = _JOURNALCTL_RC_RE.match(line.strip())
        if m:
            try:
                jrc = int(m.group(1).strip())
            except ValueError:
                return NodeLogClassification(
                    node=hostname,
                    error=f"invalid journalctl exit marker {m.group(1)!r}",
                )
            continue
        cleaned_lines.append(line)

    if jrc is None:
        detail = proc.stderr.strip()[:200]
        return NodeLogClassification(
            node=hostname,
            error=f"journalctl exit marker missing{': ' + detail if detail else ''}",
        )
    if jrc != 0:
        detail = (proc.stderr or "\n".join(cleaned_lines)).strip()[:200]
        return NodeLogClassification(
            node=hostname,
            error=f"journalctl exit {jrc}{': ' + detail if detail else ''}",
        )

    return classify_log_text(hostname, "\n".join(cleaned_lines))


def audit_logs_parallel(
    nodes: Sequence[str],
    *,
    fetcher: Callable[[str], NodeLogClassification],
    max_workers: int | None = DEFAULT_MAX_WORKERS,
    fail_on_ssh_error: bool = True,
) -> dict[str, Any]:
    """Audit logs across 1..256+ nodes in parallel using ThreadPoolExecutor(max_workers=96 by default)."""
    if not nodes:
        raise CaseFailed("audit-logs requires at least one node or log input")
    effective_cap = DEFAULT_MAX_WORKERS if max_workers is None else max_workers
    if effective_cap < 1:
        raise CaseFailed(f"max_workers must be >= 1, got {effective_cap}")
    t0 = time.monotonic()
    workers = max(1, min(effective_cap, len(nodes)))
    results: list[NodeLogClassification] = []

    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {pool.submit(fetcher, node): node for node in nodes}
        for fut in as_completed(future_map):
            node = future_map[fut]
            try:
                results.append(fut.result())
            except Exception as exc:
                results.append(NodeLogClassification(node=node, error=str(exc)))

    results.sort(key=lambda item: item.node)
    total_comp_timeouts = sum(r.compression_lock_timeouts for r in results)
    total_quorum_errors = sum(r.namespace_lock_quorum_errors for r in results)
    total_panics = sum(r.panic_or_oom_count for r in results)
    ssh_errors = [r.node for r in results if r.error]

    fds = [r.open_fds for r in results if r.open_fds is not None]
    rss_vals = [r.rss_mib for r in results if r.rss_mib is not None]
    violations = [
        {
            "node": r.node,
            "compression_lock_timeouts": r.compression_lock_timeouts,
            "namespace_lock_quorum_errors": r.namespace_lock_quorum_errors,
            "panic_or_oom_count": r.panic_or_oom_count,
            "samples": r.sample_matches,
            "error": r.error,
        }
        for r in results
        if r.compression_lock_timeouts > 0
        or r.namespace_lock_quorum_errors > 0
        or r.panic_or_oom_count > 0
        or (fail_on_ssh_error and r.error is not None)
    ]

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    passed = (
        total_comp_timeouts == 0
        and total_quorum_errors == 0
        and total_panics == 0
        and (not fail_on_ssh_error or not ssh_errors)
    )
    return {
        "status": "PASS" if passed else "FAIL",
        "nodes_audited": len(results),
        "workers_used": workers,
        "elapsed_ms": elapsed_ms,
        "compression_lock_timeouts": total_comp_timeouts,
        "namespace_lock_quorum_errors": total_quorum_errors,
        "panic_or_oom_count": total_panics,
        "ssh_errors": ssh_errors,
        "fd_min": min(fds) if fds else None,
        "fd_max": max(fds) if fds else None,
        "rss_mib_min": round(min(rss_vals), 2) if rss_vals else None,
        "rss_mib_max": round(max(rss_vals), 2) if rss_vals else None,
        "violations": violations,
    }


def _load_otlp_jsonl_by_node(path: Path) -> dict[str, str]:
    """Partition an OTLP JSONL log archive by `host.name` / `service.instance.id` / `node`."""
    buckets: dict[str, list[str]] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        node = "otlp-all"
        if line.startswith("{"):
            try:
                obj = json.loads(line)
                res = obj.get("resource") or obj.get("attributes") or {}
                if isinstance(res, dict):
                    node = str(
                        res.get("host.name")
                        or res.get("node")
                        or res.get("service.instance.id")
                        or obj.get("node")
                        or "otlp-all"
                    )
            except json.JSONDecodeError:
                pass
        buckets.setdefault(node, []).append(line)
    return {k: "\n".join(v) for k, v in buckets.items()}


# ---------------------------------------------------------------------------
# Mode: degraded-delete-marker-heal (#10106)
# ---------------------------------------------------------------------------


def _run_hook_command(cmd_template: str, node: str, timeout: float = 60.0) -> None:
    rendered = cmd_template.replace("{node}", node)
    proc = subprocess.run(rendered, shell=True, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise CaseFailed(f"fault command failed for {node!r}: {proc.stderr.strip() or proc.stdout.strip()}")


def _cleanup_bucket(client: SigV4Client, bucket: str) -> None:
    try:
        vers = client.request("GET", f"/{bucket}", query={"versions": ""})
        if vers.status == 200 and vers.body:
            root = vers.xml()
            for tag in ("Version", "DeleteMarker"):
                for item in xml_find_all(root, tag):
                    k = xml_find_text(item, "Key")
                    vid = xml_find_text(item, "VersionId")
                    if k:
                        q = {"versionId": vid} if vid and vid != "null" else None
                        client.request("DELETE", f"/{bucket}/{k.lstrip('/')}", query=q)
        client.request("DELETE", f"/{bucket}")
    except Exception:
        pass


def run_degraded_delete_marker_heal(
    clients: Sequence[SigV4Client],
    *,
    fault_nodes: Sequence[str] = (),
    stop_cmd: str | None = None,
    start_cmd: str | None = None,
    rejoin_wait_secs: float = 20.0,
    max_workers: int | None = DEFAULT_MAX_WORKERS,
    fault_hook: Callable[[bool, Sequence[str]], None] | None = None,
) -> dict[str, Any]:
    """Verify versioned DeleteMarker durability and heal across node stop + rejoin (#10106)."""
    if not clients:
        raise CaseFailed("degraded-delete-marker-heal requires at least one S3 endpoint")
    effective_cap = DEFAULT_MAX_WORKERS if max_workers is None else max_workers
    if effective_cap < 1:
        raise CaseFailed(f"max_workers must be >= 1, got {effective_cap}")

    normalized_fault_nodes = [str(n).strip() for n in fault_nodes if str(n).strip()]
    has_cmd_fault = bool(normalized_fault_nodes and stop_cmd and stop_cmd.strip())
    if fault_hook is None and not has_cmd_fault:
        raise CaseFailed(
            "degraded-delete-marker-heal requires fault_hook or both --fault-nodes and --stop-cmd"
        )

    fault_set: set[str] = set()
    fault_hostports: set[tuple[str, int]] = set()
    for raw_node in normalized_fault_nodes:
        host, port = _parse_host_target(raw_node)
        if not host:
            raise CaseFailed(f"invalid fault node target: {raw_node!r}")
        fault_set.add(host)
        if port is not None:
            fault_hostports.add((host, port))

    healthy_clients = [c for c in clients if c.hostname not in fault_set]
    if not healthy_clients and fault_hostports:
        healthy_clients = [c for c in clients if (c.hostname, c.port) not in fault_hostports]
    if not healthy_clients:
        healthy_clients = [clients[0]]
    writer = healthy_clients[0]

    bucket = unique_bucket("dm-heal")
    require_status(writer.request("PUT", f"/{bucket}"), (200, 204), f"CreateBucket {bucket}")
    ver_xml = (
        b'<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        b"<Status>Enabled</Status></VersioningConfiguration>"
    )
    require_status(
        writer.request("PUT", f"/{bucket}", query={"versioning": ""}, headers={"Content-Type": "application/xml"}, body=ver_xml),
        (200, 204),
        "PutBucketVersioning Enabled",
    )

    try:
        v1_bytes = deterministic_bytes("dm-heal-v1", 2048)
        v2_bytes = deterministic_bytes("dm-heal-v2", 2048)
        keep_bytes = deterministic_bytes("dm-heal-keep", 1024)
        degraded_bytes = deterministic_bytes("dm-heal-degraded", 1536)

        p_v1 = writer.request("PUT", f"/{bucket}/target.bin", body=v1_bytes)
        require_status(p_v1, 200, "PUT target.bin v1")
        v1_id = p_v1.header("x-amz-version-id")
        if not v1_id or v1_id == "null":
            raise CaseFailed("PUT target.bin v1 did not return versionId")

        p_v2 = writer.request("PUT", f"/{bucket}/target.bin", body=v2_bytes)
        require_status(p_v2, 200, "PUT target.bin v2")
        v2_id = p_v2.header("x-amz-version-id")

        require_status(writer.request("PUT", f"/{bucket}/keep.bin", body=keep_bytes), 200, "PUT keep.bin")

        # Stop/isolate target fault node(s)
        stopped = False
        if fault_hook is not None:
            fault_hook(True, list(normalized_fault_nodes))
            stopped = True
        elif normalized_fault_nodes and stop_cmd and stop_cmd.strip():
            for node in normalized_fault_nodes:
                _run_hook_command(stop_cmd, node)
            stopped = True
        else:
            raise CaseFailed(
                "degraded-delete-marker-heal requires fault_hook or both --fault-nodes and --stop-cmd"
            )

        try:
            # During degraded state: write degraded object and create DeleteMarker on target.bin
            require_status(writer.request("PUT", f"/{bucket}/degraded.bin", body=degraded_bytes), 200, "degraded PUT degraded.bin")
            dm_resp = writer.request("DELETE", f"/{bucket}/target.bin")
            require_status(dm_resp, 204, "degraded DELETE target.bin (create DeleteMarker)")
            dm_id = dm_resp.header("x-amz-version-id")

            # Verify degraded reads before rejoin
            require_status(writer.request("GET", f"/{bucket}/target.bin"), 404, "degraded GET target.bin latest -> 404")
            get_v1_deg = writer.request("GET", f"/{bucket}/target.bin", query={"versionId": v1_id})
            require_status(get_v1_deg, 200, "degraded GET target.bin?versionId=v1")
            if get_v1_deg.body != v1_bytes:
                raise CaseFailed("degraded GET target.bin v1 body mismatch")
        finally:
            if stopped:
                if fault_hook is not None:
                    fault_hook(False, list(normalized_fault_nodes))
                elif start_cmd:
                    for node in normalized_fault_nodes:
                        _run_hook_command(start_cmd, node)

        # Wait for all endpoints to report ready after rejoin (bounded poll)
        if stopped and rejoin_wait_secs > 0:
            deadline = time.monotonic() + rejoin_wait_secs
            pending = list(clients)
            while pending and time.monotonic() < deadline:
                still_waiting: list[SigV4Client] = []
                for c in pending:
                    try:
                        h = c.request("GET", "/minio/health/live", sign=False, timeout=3.0)
                        if h.status not in (200, 204):
                            still_waiting.append(c)
                    except Exception:
                        still_waiting.append(c)
                pending = still_waiting
                if pending:
                    time.sleep(0.25)

        # Verify across ALL endpoints (up to 256+ nodes) in parallel
        def _verify_endpoint(c: SigV4Client) -> str:
            r_latest = c.request("GET", f"/{bucket}/target.bin")
            if r_latest.status != 404:
                raise CaseFailed(f"{c.endpoint} post-rejoin GET target.bin returned {r_latest.status}, expected 404")

            r_v1 = c.request("GET", f"/{bucket}/target.bin", query={"versionId": v1_id})
            require_status(r_v1, 200, f"{c.endpoint} post-rejoin GET target.bin?versionId={v1_id}")
            if sha256_hex(r_v1.body) != sha256_hex(v1_bytes):
                raise CaseFailed(f"{c.endpoint} post-rejoin target.bin v1 SHA-256 mismatch")

            r_deg = c.request("GET", f"/{bucket}/degraded.bin")
            require_status(r_deg, 200, f"{c.endpoint} post-rejoin GET degraded.bin")
            if sha256_hex(r_deg.body) != sha256_hex(degraded_bytes):
                raise CaseFailed(f"{c.endpoint} post-rejoin degraded.bin SHA-256 mismatch")

            lv = c.request("GET", f"/{bucket}", query={"versions": "", "prefix": "target.bin"})
            require_status(lv, 200, f"{c.endpoint} post-rejoin ListObjectVersions")
            lv_root = lv.xml()
            markers = [xml_find_text(m, "VersionId") for m in xml_find_all(lv_root, "DeleteMarker")]
            versions = [xml_find_text(v, "VersionId") for v in xml_find_all(lv_root, "Version")]
            if not markers or (dm_id and dm_id not in markers):
                raise CaseFailed(f"{c.endpoint} post-rejoin DeleteMarker missing: markers={markers}, expected {dm_id!r}")
            if v1_id not in versions or (v2_id and v2_id not in versions):
                raise CaseFailed(f"{c.endpoint} post-rejoin historical versions missing: {versions}")

            l2 = c.request("GET", f"/{bucket}", query={"list-type": "2"})
            require_status(l2, 200, f"{c.endpoint} post-rejoin ListObjectsV2")
            live_keys = sorted(k for k in (xml_find_text(item, "Key") for item in xml_find_all(l2.xml(), "Contents")) if k)
            if live_keys != ["degraded.bin", "keep.bin"]:
                raise CaseFailed(f"{c.endpoint} post-rejoin ListObjectsV2 got {live_keys}, expected ['degraded.bin', 'keep.bin']")
            return c.endpoint

        workers = max(1, min(effective_cap, len(clients)))
        verified_endpoints: list[str] = []
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(_verify_endpoint, c) for c in clients]
            for fut in as_completed(futs):
                verified_endpoints.append(fut.result())

        return {
            "status": "PASS",
            "bucket": bucket,
            "endpoints_verified": len(verified_endpoints),
            "fault_nodes": list(normalized_fault_nodes),
            "v1_id": v1_id,
            "delete_marker_id": dm_id,
        }
    finally:
        _cleanup_bucket(writer, bucket)


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="128- and 256-node (up to 1,024-drive) parallel observability shutdown & degraded DeleteMarker heal audit"
    )
    parser.add_argument("--mode", choices=("audit-logs", "degraded-delete-marker-heal"), required=True)
    parser.add_argument("--nodes", action="append", default=[], help="Comma-separated hostnames or brace patterns e.g. b702-n{001...256}")
    parser.add_argument("--endpoints", action="append", default=[], help="Comma-separated endpoint URLs")
    parser.add_argument("--host-pattern", action="append", default=[], help="Brace pattern e.g. http://b702-n{001...256}:9000")
    parser.add_argument(
        "--topology-preset",
        choices=tuple(TOPOLOGY_PRESETS.keys()),
        default=None,
        help="Built-in 128- or 256-node topology preset (32x2_expand, 128x4, 64x2_expand, 256x2, 256x4)",
    )
    parser.add_argument(
        "--host-prefix",
        default="n",
        help="Hostname prefix used with --topology-preset (e.g. b702-n -> b702-n001..b702-n256; default: n)",
    )
    parser.add_argument(
        "--preset-scheme",
        choices=("http", "https"),
        default="http",
        help="URL scheme used when expanding --topology-preset for S3 endpoint verification (default: http)",
    )
    parser.add_argument(
        "--preset-port",
        type=int,
        default=9000,
        help="S3 port used when expanding --topology-preset for S3 endpoint verification (default: 9000)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=DEFAULT_MAX_WORKERS,
        help=f"ThreadPoolExecutor max_workers (default {DEFAULT_MAX_WORKERS})",
    )
    # audit-logs options
    parser.add_argument("--ssh-user", default=os.environ.get("RUSTFS_SSH_USER", "root"))
    parser.add_argument("--ssh-port", type=int, default=int(os.environ.get("RUSTFS_SSH_PORT", "22")))
    parser.add_argument("--unit", default="rustfs")
    parser.add_argument("--since", default=None, help="journalctl --since filter e.g. '10 minutes ago'")
    parser.add_argument("--log-files", action="append", default=[], help="Local log files to audit instead of SSH")
    parser.add_argument("--otlp-jsonl", type=Path, default=None, help="Local OTLP JSONL log archive to audit")
    parser.add_argument("--allow-ssh-errors", action="store_true")
    # degraded-delete-marker-heal options
    parser.add_argument("--fault-nodes", action="append", default=[], help="Target node(s) to stop/rejoin during test")
    parser.add_argument("--stop-cmd", default=None, help="Shell command template with {node} placeholder to stop a node")
    parser.add_argument("--start-cmd", default=None, help="Shell command template with {node} placeholder to start a node")
    parser.add_argument("--rejoin-wait-secs", type=float, default=20.0)
    parser.add_argument("--access-key", default=os.environ.get("RUSTFS_ACCESS_KEY", "rustfsadmin"))
    parser.add_argument("--secret-key", default=os.environ.get("RUSTFS_SECRET_KEY", "rustfsadmin"))
    parser.add_argument("--region", default=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"))
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--insecure", action="store_true")
    parser.add_argument("--ca-file", default=None)
    parser.add_argument("--json-out", type=Path, default=None)
    return parser.parse_args(list(argv) if argv is not None else None)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.mode == "audit-logs":
            preset_spec = (
                expand_multipool_preset(args.topology_preset, host_prefix=args.host_prefix)
                if args.topology_preset
                else None
            )
            if args.otlp_jsonl is not None:
                by_node = _load_otlp_jsonl_by_node(args.otlp_jsonl)
                report = audit_logs_parallel(
                    sorted(by_node),
                    fetcher=lambda n: classify_log_text(n, by_node[n]),
                    max_workers=args.workers,
                )
            elif args.log_files:
                paths = [Path(p) for item in args.log_files for p in item.split(",") if p.strip()]
                report = audit_logs_parallel(
                    [str(p) for p in paths],
                    fetcher=lambda p: classify_log_text(p, Path(p).read_text(encoding="utf-8", errors="replace")),
                    max_workers=args.workers,
                )
            else:
                explicit_targets = resolve_endpoints(args.nodes, args.host_pattern or args.endpoints, default=None)
                preset_hosts = list(preset_spec.hosts) if preset_spec is not None else []
                targets = resolve_endpoints(explicit_targets, preset_hosts, default=None)
                if not targets:
                    raise CaseFailed(
                        "audit-logs requires --nodes, --host-pattern, --topology-preset, --log-files, or --otlp-jsonl"
                    )
                report = audit_logs_parallel(
                    targets,
                    fetcher=lambda host: _ssh_fetch_node_logs_and_sysinfo(
                        host,
                        ssh_user=args.ssh_user,
                        ssh_port=args.ssh_port,
                        unit=args.unit,
                        since=args.since,
                        timeout=args.timeout,
                    ),
                    max_workers=args.workers,
                    fail_on_ssh_error=not args.allow_ssh_errors,
                )
            if preset_spec is not None:
                report["topology_preset"] = preset_spec.preset
                report["topology"] = preset_spec.topology
                report["expected_drives"] = preset_spec.total_drives
            if args.json_out:
                args.json_out.parent.mkdir(parents=True, exist_ok=True)
                args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(report))
            return 0 if report["status"] == "PASS" else 1

        # mode == degraded-delete-marker-heal
        preset_spec = (
            expand_multipool_preset(
                args.topology_preset,
                host_prefix=args.host_prefix,
                scheme=args.preset_scheme,
                port=args.preset_port,
            )
            if args.topology_preset
            else None
        )
        preset_endpoints = list(preset_spec.hosts) if preset_spec is not None else []
        ep_urls = resolve_endpoints(
            args.endpoints,
            [*args.host_pattern, *preset_endpoints],
            default=os.environ.get("RUSTFS_ENDPOINT", "http://127.0.0.1:9000"),
        )
        clients = [
            SigV4Client(
                endpoint=u,
                access_key=args.access_key,
                secret_key=args.secret_key,
                region=args.region,
                timeout=args.timeout,
                insecure=args.insecure,
                ca_file=args.ca_file,
            )
            for u in ep_urls
        ]
        fault_nodes = resolve_endpoints(args.fault_nodes, default=None)
        report = run_degraded_delete_marker_heal(
            clients,
            fault_nodes=fault_nodes,
            stop_cmd=args.stop_cmd,
            start_cmd=args.start_cmd,
            rejoin_wait_secs=args.rejoin_wait_secs,
            max_workers=args.workers,
        )
        if preset_spec is not None:
            report["topology_preset"] = preset_spec.preset
            report["topology"] = preset_spec.topology
            report["expected_drives"] = preset_spec.total_drives
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report))
        return 0
    except CaseFailed as exc:
        err_report = {"status": "FAIL", "mode": args.mode, "error": str(exc)}
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(err_report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(err_report), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
