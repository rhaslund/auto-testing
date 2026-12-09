#!/usr/bin/env python3
"""Host-Level Crash Consistency & Media Fault Certification Runner (Gate 2).

Orchestrates three host-level storage reliability fault scenarios against RustFS:
  1. ``lazyfs-amnesia``: LazyFS FUSE unsynced page-cache power-loss amnesia
     check (verifies acknowledged S3 writes are durably fsynced before 200 OK).
  2. ``dm-dust-bad-sectors``: Linux Device-Mapper ``dm-dust`` localized
     bad-sector injection, degraded EC read integrity, and sector-remap heal.
  3. ``dm-delay-gray-failure``: Linux Device-Mapper ``dm-delay`` single-disk
     gray-failure tail-latency isolation and atomic ``linear`` restoration.

Supports ``--dry-run`` plan-generation mode (zero host mutations, writes
``crash-consistency-plan.json``, ``lazyfs.toml``, and ``DRY_RUN`` verdict) as
well as live execution on Linux hosts with root/dmsetup/LazyFS capabilities.

Emits standardized ``schema_version: 1`` ``gate_2_crash_fault`` verdict JSON
consumable by ``scripts/release_gate/cert_gate.py``.

Zero third-party dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.lib.s3_sigv4 import SigV4Client, deterministic_bytes, sha256_hex, unique_bucket  # noqa: E402

UTC = datetime.timezone.utc
SCHEMA_VERSION = 1
GATE_ID = "gate_2_crash_fault"
SUITE_NAME = "crash-consistency"
ALL_SCENARIOS: Tuple[str, ...] = (
    "lazyfs-amnesia",
    "dm-dust-bad-sectors",
    "dm-delay-gray-failure",
)

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_BLOCKED = 2


@dataclass(frozen=True)
class CommandResult:
    argv: Tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str


class SubprocessRunner:
    """Default production command runner."""

    def run(
        self,
        argv: Sequence[str],
        *,
        input_text: Optional[str] = None,
        timeout: float = 30.0,
        check: bool = True,
    ) -> CommandResult:
        cmd = tuple(str(x) for x in argv)
        completed = subprocess.run(
            cmd,
            input=input_text,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
            close_fds=True,
        )
        result = CommandResult(
            argv=cmd,
            returncode=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
        )
        if check and result.returncode != 0:
            raise RuntimeError(
                f"command failed (rc={result.returncode}): {' '.join(cmd)}: "
                f"{(result.stderr or result.stdout).strip()}"
            )
        return result


def utc_now_iso() -> str:
    return datetime.datetime.now(UTC).isoformat()


def percentile(samples: Sequence[float], pct: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(float(v) for v in samples)
    if len(ordered) == 1:
        return ordered[0]
    rank = (max(0.0, min(100.0, pct)) / 100.0) * (len(ordered) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return ordered[lo]
    w = rank - lo
    return ordered[lo] * (1.0 - w) + ordered[hi] * w


# ---------------------------------------------------------------------------
# Pure Fault Table & Config Generators (Testable Without Root/Linux)
# ---------------------------------------------------------------------------


def _validate_dm_geometry(backing_dev: str, sectors: int, start_sector: int = 0) -> None:
    if not backing_dev or not backing_dev.startswith("/dev/"):
        raise ValueError(f"backing_dev must be a /dev/* block device path, got {backing_dev!r}")
    if sectors <= 0:
        raise ValueError(f"sectors must be > 0, got {sectors}")
    if start_sector < 0:
        raise ValueError(f"start_sector must be >= 0, got {start_sector}")


def build_dm_linear_table(backing_dev: str, sectors: int, start_sector: int = 0) -> str:
    """Build a Device-Mapper linear pass-through table."""
    _validate_dm_geometry(backing_dev, sectors, start_sector)
    return f"0 {sectors} linear {backing_dev} {start_sector}"


def build_dm_dust_table(
    backing_dev: str,
    sectors: int,
    block_size: int = 512,
    start_sector: int = 0,
) -> str:
    """Build a Linux Device-Mapper `dm-dust` table for localized bad-sector injection."""
    _validate_dm_geometry(backing_dev, sectors, start_sector)
    if block_size not in (512, 4096):
        raise ValueError(f"dm-dust block_size must be 512 or 4096, got {block_size}")
    return f"0 {sectors} dust {backing_dev} {start_sector} {block_size}"


def build_dm_delay_table(
    backing_dev: str,
    sectors: int,
    read_delay_ms: int = 800,
    write_delay_ms: Optional[int] = None,
    start_sector: int = 0,
) -> str:
    """Build a Linux Device-Mapper `dm-delay` table for single-disk gray-failure latency."""
    _validate_dm_geometry(backing_dev, sectors, start_sector)
    w_ms = read_delay_ms if write_delay_ms is None else write_delay_ms
    if read_delay_ms < 0 or w_ms < 0:
        raise ValueError(f"delay_ms must be >= 0, got read={read_delay_ms}, write={w_ms}")
    return (
        f"0 {sectors} delay "
        f"{backing_dev} {start_sector} {int(read_delay_ms)} "
        f"{backing_dev} {start_sector} {int(w_ms)}"
    )


def build_dm_dust_commands(dm_name: str, bad_blocks: Sequence[int]) -> Dict[str, List[List[str]]]:
    """Build deterministic dmsetup message commands for dm-dust inject/verify/heal."""
    if not dm_name or any(ch.isspace() for ch in dm_name):
        raise ValueError(f"invalid dm_name: {dm_name!r}")
    if not bad_blocks or any(int(b) < 0 for b in bad_blocks):
        raise ValueError("bad_blocks must contain one or more non-negative block indices")
    inject = [["dmsetup", "message", dm_name, "0", "addbadblock", str(int(b))] for b in bad_blocks]
    inject.append(["dmsetup", "message", dm_name, "0", "enable"])
    verify = [["dmsetup", "message", dm_name, "0", "countbadblocks"]]
    heal = [
        ["dmsetup", "message", dm_name, "0", "disable"],
        ["dmsetup", "message", dm_name, "0", "clearbadblocks"],
    ]
    return {"inject": inject, "verify": verify, "heal": heal}


def build_lazyfs_config_toml(
    *,
    fifo_path: Path,
    root_dir: Path,
    mount_dir: Path,
    cache_size: str = "128MiB",
    block_size: int = 4096,
) -> str:
    """Render a LazyFS TOML configuration for unsynced page-cache power-loss testing."""
    if block_size not in (512, 4096, 8192):
        raise ValueError(f"unsupported LazyFS block_size: {block_size}")
    lines = [
        "[faults]",
        f'fifo_path = "{fifo_path}"',
        "",
        "[cache]",
        "apply_eviction = true",
        "",
        "[cache.simple]",
        f'custom_size = "{cache_size}"',
        f"blocks_per_page = {max(1, block_size // 512)}",
        "",
        "[filesystem]",
        f'root_dir = "{root_dir}"',
        f'mount_dir = "{mount_dir}"',
        f"block_size = {block_size}",
        "",
    ]
    return "\n".join(lines)


def build_execution_plan(
    *,
    scenarios: Sequence[str],
    endpoint: str,
    dm_name: str,
    backing_dev: str,
    sectors: int,
    bad_blocks: Sequence[int],
    delay_ms: int,
    max_degraded_p99_ms: float,
    lazyfs_root_dir: Path,
    lazyfs_mount_dir: Path,
    lazyfs_fifo_path: Path,
    inventory: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Generate a deterministic, non-destructive execution plan for Gate 2 scenarios."""
    linear_table = build_dm_linear_table(backing_dev, sectors)
    dust_table = build_dm_dust_table(backing_dev, sectors, block_size=512)
    delay_table = build_dm_delay_table(backing_dev, sectors, read_delay_ms=delay_ms, write_delay_ms=delay_ms)
    dust_cmds = build_dm_dust_commands(dm_name, bad_blocks)
    lazyfs_toml = build_lazyfs_config_toml(
        fifo_path=lazyfs_fifo_path,
        root_dir=lazyfs_root_dir,
        mount_dir=lazyfs_mount_dir,
    )

    scenario_plans: Dict[str, Dict[str, Any]] = {}
    if "lazyfs-amnesia" in scenarios:
        scenario_plans["lazyfs-amnesia"] = {
            "id": "lazyfs-amnesia",
            "name": "LazyFS unsynced page-cache power-loss amnesia check",
            "fifo_path": str(lazyfs_fifo_path),
            "fifo_command": "lazyfs::clear-cache",
            "root_dir": str(lazyfs_root_dir),
            "mount_dir": str(lazyfs_mount_dir),
            "lazyfs_toml": lazyfs_toml,
            "invariants": [
                "acknowledged_put_survives_clear_cache",
                "sha256_bit_for_bit_match",
                "zero_metadata_corruption",
            ],
        }
    if "dm-dust-bad-sectors" in scenarios:
        scenario_plans["dm-dust-bad-sectors"] = {
            "id": "dm-dust-bad-sectors",
            "name": "dm-dust localized bad-sector injection and EC heal verification",
            "dm_name": dm_name,
            "backing_dev": backing_dev,
            "sectors": sectors,
            "dust_table": dust_table,
            "linear_restore_table": linear_table,
            "bad_blocks": [int(b) for b in bad_blocks],
            "commands": dust_cmds,
            "invariants": [
                "degraded_ec_read_returns_exact_sha256",
                "post_heal_zero_bad_blocks",
                "linear_table_restored",
            ],
        }
    if "dm-delay-gray-failure" in scenarios:
        scenario_plans["dm-delay-gray-failure"] = {
            "id": "dm-delay-gray-failure",
            "name": "dm-delay single-disk gray-failure tail-latency isolation",
            "dm_name": dm_name,
            "backing_dev": backing_dev,
            "sectors": sectors,
            "delay_ms": delay_ms,
            "max_degraded_p99_ms": max_degraded_p99_ms,
            "delay_table": delay_table,
            "linear_restore_table": linear_table,
            "swap_sequence": [
                ["dmsetup", "suspend", dm_name],
                ["dmsetup", "load", dm_name],
                ["dmsetup", "resume", dm_name],
            ],
            "restore_sequence": [
                ["dmsetup", "suspend", "--noflush", dm_name],
                ["dmsetup", "load", dm_name],
                ["dmsetup", "resume", dm_name],
            ],
            "invariants": [
                "degraded_p99_within_threshold",
                "zero_s3_probe_errors",
                "linear_table_restored",
            ],
        }

    return {
        "schema_version": SCHEMA_VERSION,
        "gate_id": GATE_ID,
        "suite": SUITE_NAME,
        "generated_at_utc": utc_now_iso(),
        "endpoint": endpoint,
        "inventory_topology": inventory.get("topology") if isinstance(inventory, dict) else None,
        "selected_scenarios": list(scenarios),
        "scenarios": scenario_plans,
    }


# ---------------------------------------------------------------------------
# Host Capability Preflight
# ---------------------------------------------------------------------------


def preflight_capabilities(
    scenarios: Sequence[str],
    *,
    platform_name: Optional[str] = None,
    euid: Optional[int] = None,
    which_resolver: Optional[Callable[[str], Optional[str]]] = None,
    dm_control_path: Path = Path("/dev/mapper/control"),
    fuse_device_path: Path = Path("/dev/fuse"),
) -> Dict[str, Any]:
    """Verify host kernel/binary capabilities needed for live fault injection."""
    plat = platform_name if platform_name is not None else sys.platform
    uid = euid if euid is not None else (os.geteuid() if hasattr(os, "geteuid") else -1)
    which = which_resolver or shutil.which

    missing: List[str] = []
    if not plat.startswith("linux"):
        missing.append(f"linux_kernel_required(platform={plat})")

    needs_dm = any(s in ("dm-dust-bad-sectors", "dm-delay-gray-failure") for s in scenarios)
    needs_lazyfs = "lazyfs-amnesia" in scenarios

    if needs_dm:
        if uid != 0:
            missing.append(f"root_euid_required_for_dmsetup(euid={uid})")
        if not which("dmsetup"):
            missing.append("missing_binary:dmsetup")
        if not dm_control_path.exists():
            missing.append(f"missing_device:{dm_control_path}")

    if needs_lazyfs:
        if not which("lazyfs"):
            missing.append("missing_binary:lazyfs")
        if not fuse_device_path.exists():
            missing.append(f"missing_device:{fuse_device_path}")

    return {
        "passed": len(missing) == 0,
        "status": "READY" if not missing else "BLOCKED_CAPABILITY",
        "platform": plat,
        "euid": uid,
        "missing_capabilities": missing,
    }


# ---------------------------------------------------------------------------
# Live Scenario Orchestration
# ---------------------------------------------------------------------------


def _ensure_bucket(client: SigV4Client, bucket: str) -> None:
    resp = client.request("PUT", f"/{bucket}")
    if resp.status not in (200, 409):
        raise RuntimeError(f"CreateBucket {bucket} failed: HTTP {resp.status} {resp.text()[:200]}")


def _cleanup_bucket_best_effort(client: SigV4Client, bucket: str, keys: Sequence[str]) -> None:
    for key in keys:
        try:
            client.request("DELETE", f"/{bucket}/{key}")
        except Exception:
            pass
    try:
        client.request("DELETE", f"/{bucket}")
    except Exception:
        pass


def _swap_dm_table(
    runner: Any,
    dm_name: str,
    table: str,
    *,
    noflush: bool = False,
) -> None:
    suspend_cmd = ["dmsetup", "suspend"]
    if noflush:
        suspend_cmd.append("--noflush")
    suspend_cmd.append(dm_name)
    runner.run(suspend_cmd, timeout=20.0)
    try:
        runner.run(["dmsetup", "load", dm_name], input_text=table + "\n", timeout=20.0)
    finally:
        runner.run(["dmsetup", "resume", dm_name], timeout=20.0)


def verify_lazyfs_fifo(fifo_path: Path) -> None:
    """Fail closed unless fifo_path already exists and is a genuine POSIX FIFO."""
    try:
        st = os.stat(fifo_path)
    except FileNotFoundError as exc:
        raise RuntimeError(f"LAZYFS_FIFO_MISSING: FIFO does not exist at {fifo_path}") from exc
    except OSError as exc:
        raise RuntimeError(f"LAZYFS_FIFO_INVALID: cannot stat {fifo_path}: {exc}") from exc
    if not stat.S_ISFIFO(st.st_mode):
        raise RuntimeError(
            f"LAZYFS_FIFO_INVALID: {fifo_path} is not a FIFO named pipe (mode={oct(st.st_mode)})"
        )


def verify_lazyfs_mount(
    mount_dir: Path,
    *,
    proc_mounts_path: Path = Path("/proc/mounts"),
) -> None:
    """Fail closed unless mount_dir is an active FUSE/LazyFS mount in /proc/mounts."""
    if not proc_mounts_path.is_file():
        raise RuntimeError(
            f"LAZYFS_MOUNT_NOT_ACTIVE: mount table {proc_mounts_path} is unavailable for {mount_dir}"
        )
    target_paths = {str(mount_dir), str(mount_dir.resolve())}
    try:
        mount_lines = proc_mounts_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        raise RuntimeError(f"LAZYFS_MOUNT_NOT_ACTIVE: cannot read {proc_mounts_path}: {exc}") from exc

    for line in mount_lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        source, mnt_point, fs_type = parts[0], parts[1], parts[2]
        # Unescape octal spaces (\040) from /proc/mounts if present
        decoded_mnt = mnt_point.replace("\\040", " ")
        if decoded_mnt in target_paths:
            low_fs = fs_type.lower()
            low_src = source.lower()
            if "fuse" in low_fs or "lazyfs" in low_fs or "lazyfs" in low_src:
                return
            raise RuntimeError(
                f"LAZYFS_MOUNT_NOT_ACTIVE: {mount_dir} is mounted as {fs_type!r} ({source!r}), not LazyFS/FUSE"
            )
    raise RuntimeError(f"LAZYFS_MOUNT_NOT_ACTIVE: no active LazyFS/FUSE mount found at {mount_dir}")


def parse_dm_dust_badblock_count(output: str) -> int:
    """Parse dm-dust `countbadblocks` output (e.g. 'countbadblocks: 3 badblock(s) found')."""
    text = (output or "").strip()
    if not text:
        raise ValueError("DM_DUST_BADBLOCK_PARSE_ERROR: empty output from dmsetup countbadblocks")
    m = re.search(r"(\d+)\s+bad\s*block(?:\(s\)|s)?", text, flags=re.IGNORECASE)
    if m:
        return int(m.group(1))
    m = re.search(r"countbadblocks\s*[:=]\s*(\d+)", text, flags=re.IGNORECASE)
    if m:
        return int(m.group(1))
    if text.isdigit():
        return int(text)
    raise ValueError(f"DM_DUST_BADBLOCK_PARSE_ERROR: unparseable countbadblocks output: {text!r}")


def _write_lazyfs_fifo_nonblocking(fifo_path: Path, message: str) -> None:
    """Write command to an existing LazyFS FIFO without ever creating a regular file."""
    verify_lazyfs_fifo(fifo_path)
    payload = message.encode("utf-8")
    try:
        fd = os.open(str(fifo_path), os.O_WRONLY | os.O_NONBLOCK)
    except OSError as exc:
        raise RuntimeError(
            f"LAZYFS_FIFO_WRITE_FAILED: unable to open FIFO {fifo_path} non-blocking "
            f"(is lazyfs running and listening?): {exc}"
        ) from exc
    try:
        written = os.write(fd, payload)
        if written != len(payload):
            raise RuntimeError(
                f"LAZYFS_FIFO_WRITE_FAILED: short write to {fifo_path} ({written}/{len(payload)} bytes)"
            )
    finally:
        os.close(fd)


def run_lazyfs_amnesia_check(
    client: SigV4Client,
    *,
    fifo_path: Path,
    mount_dir: Optional[Path] = None,
    object_count: int = 8,
    payload_bytes: int = 65536,
    fifo_writer: Optional[Callable[[Path, str], None]] = None,
    fifo_checker: Optional[Callable[[Path], None]] = None,
    mount_checker: Optional[Callable[[Path], None]] = None,
) -> Dict[str, Any]:
    """Write acknowledged objects, trigger LazyFS cache amnesia, and verify SHA-256 survival."""
    effective_mount = mount_dir or (fifo_path.parent / "lazyfs-mount")
    check_mount = mount_checker if mount_checker is not None else verify_lazyfs_mount
    check_fifo = fifo_checker if fifo_checker is not None else verify_lazyfs_fifo

    # Fail closed BEFORE touching S3 if LazyFS mount or FIFO is missing/invalid.
    check_mount(effective_mount)
    check_fifo(fifo_path)

    bucket = unique_bucket("rustfs-lazyfs")
    _ensure_bucket(client, bucket)
    expected: Dict[str, str] = {}
    keys: List[str] = []
    try:
        for idx in range(object_count):
            key = f"amnesia/obj-{idx:03d}.bin"
            data = deterministic_bytes(f"lazyfs:{bucket}:{idx}", payload_bytes)
            put_resp = client.request("PUT", f"/{bucket}/{key}", body=data)
            if put_resp.status != 200:
                raise RuntimeError(f"PUT {key} failed before amnesia: HTTP {put_resp.status}")
            expected[key] = sha256_hex(data)
            keys.append(key)

        # Trigger LazyFS unsynced page-cache drop (power-loss amnesia).
        if fifo_writer is not None:
            fifo_writer(fifo_path, "lazyfs::clear-cache\n")
        else:
            _write_lazyfs_fifo_nonblocking(fifo_path, "lazyfs::clear-cache\n")

        mismatches: List[str] = []
        for key, exp_sha in expected.items():
            get_resp = client.request("GET", f"/{bucket}/{key}")
            if get_resp.status != 200:
                mismatches.append(f"{key}: GET status={get_resp.status}")
                continue
            got_sha = sha256_hex(get_resp.body)
            if got_sha != exp_sha:
                mismatches.append(f"{key}: sha256 mismatch ({got_sha[:12]} != {exp_sha[:12]})")

        passed = len(mismatches) == 0
        return {
            "id": "lazyfs-amnesia",
            "name": "LazyFS unsynced page-cache power-loss amnesia check",
            "status": "PASS" if passed else "FAIL",
            "detail": (
                f"{object_count}/{object_count} acknowledged objects survived LazyFS clear-cache bit-for-bit"
                if passed
                else f"amnesia verification failed: {'; '.join(mismatches[:5])}"
            ),
            "metrics": {
                "objects_checked": object_count,
                "mismatches": len(mismatches),
                "fifo_path": str(fifo_path),
                "mount_dir": str(effective_mount),
            },
        }
    finally:
        _cleanup_bucket_best_effort(client, bucket, keys)


def run_dm_dust_bad_sectors_check(
    client: SigV4Client,
    runner: Any,
    *,
    dm_name: str,
    backing_dev: str,
    sectors: int,
    bad_blocks: Sequence[int],
    heal_cmd: Optional[str] = None,
    object_count: int = 6,
    payload_bytes: int = 131072,
) -> Dict[str, Any]:
    """Inject localized bad sectors via dm-dust, verify degraded EC reads, heal, and restore linear."""
    bucket = unique_bucket("rustfs-dmdust")
    _ensure_bucket(client, bucket)
    expected: Dict[str, str] = {}
    keys: List[str] = []
    expected_bad_block_count = len({int(b) for b in bad_blocks})
    dust_table = build_dm_dust_table(backing_dev, sectors, block_size=512)
    linear_table = build_dm_linear_table(backing_dev, sectors)
    cmds = build_dm_dust_commands(dm_name, bad_blocks)
    swapped = False
    healed_in_main = False
    restore_errors: List[str] = []

    degraded_errors: List[str] = []
    post_heal_errors: List[str] = []
    count_errors: List[str] = []
    observed_after_inject: Optional[int] = None
    observed_after_heal: Optional[int] = None
    body_exc: Optional[Exception] = None

    try:
        for idx in range(object_count):
            key = f"dust/obj-{idx:03d}.bin"
            data = deterministic_bytes(f"dmdust:{bucket}:{idx}", payload_bytes)
            put_resp = client.request("PUT", f"/{bucket}/{key}", body=data)
            if put_resp.status != 200:
                raise RuntimeError(f"PUT {key} failed before dm-dust: HTTP {put_resp.status}")
            expected[key] = sha256_hex(data)
            keys.append(key)

        _swap_dm_table(runner, dm_name, dust_table, noflush=False)
        swapped = True
        for cmd in cmds["inject"]:
            runner.run(cmd, timeout=20.0)
        verify_res = runner.run(cmds["verify"][0], timeout=20.0, check=True)
        try:
            observed_after_inject = parse_dm_dust_badblock_count(verify_res.stdout or verify_res.stderr)
            if observed_after_inject != expected_bad_block_count:
                count_errors.append(
                    f"DM_DUST_BADBLOCK_COUNT_MISMATCH: expected {expected_bad_block_count} bad block(s) "
                    f"after inject, observed {observed_after_inject}"
                )
        except ValueError as exc:
            count_errors.append(str(exc))

        for key, exp_sha in expected.items():
            resp = client.request("GET", f"/{bucket}/{key}")
            if resp.status != 200 or sha256_hex(resp.body) != exp_sha:
                degraded_errors.append(f"{key}: degraded read failed (status={resp.status})")

        for cmd in cmds["heal"]:
            runner.run(cmd, timeout=20.0)
        healed_in_main = True

        post_clear_res = runner.run(cmds["verify"][0], timeout=20.0, check=True)
        try:
            observed_after_heal = parse_dm_dust_badblock_count(post_clear_res.stdout or post_clear_res.stderr)
            if observed_after_heal != 0:
                count_errors.append(
                    f"DM_DUST_RESIDUAL_BADBLOCKS: expected 0 bad blocks after clearbadblocks, "
                    f"observed {observed_after_heal}"
                )
        except ValueError as exc:
            count_errors.append(str(exc))

        if heal_cmd:
            runner.run(["bash", "-c", heal_cmd], timeout=120.0)

        for key, exp_sha in expected.items():
            resp = client.request("GET", f"/{bucket}/{key}")
            if resp.status != 200 or sha256_hex(resp.body) != exp_sha:
                post_heal_errors.append(f"{key}: post-heal read failed (status={resp.status})")
    except Exception as exc:
        body_exc = exc
    finally:
        if swapped:
            if not healed_in_main:
                for cmd in cmds["heal"]:
                    try:
                        runner.run(cmd, timeout=15.0, check=True)
                    except Exception as exc:
                        restore_errors.append(f"DM_HEAL_CLEANUP_FAILED({' '.join(cmd)}): {exc}")
            try:
                _swap_dm_table(runner, dm_name, linear_table, noflush=True)
            except Exception as exc:
                restore_errors.append(f"DM_RESTORE_FAILED({dm_name} -> linear): {exc}")
        _cleanup_bucket_best_effort(client, bucket, keys)

    if body_exc is not None:
        if restore_errors:
            raise RuntimeError(f"{body_exc}; {'; '.join(restore_errors)}") from body_exc
        raise body_exc

    all_errs = count_errors + degraded_errors + post_heal_errors + restore_errors
    passed = len(all_errs) == 0
    return {
        "id": "dm-dust-bad-sectors",
        "name": "dm-dust localized bad-sector injection and EC heal verification",
        "status": "PASS" if passed else "FAIL",
        "detail": (
            f"{object_count}/{object_count} EC objects intact during {expected_bad_block_count} bad block(s) and post-heal"
            if passed
            else "; ".join(all_errs[:5])
        ),
        "metrics": {
            "objects_checked": object_count,
            "injected_bad_blocks": expected_bad_block_count,
            "observed_bad_blocks_after_inject": observed_after_inject,
            "observed_bad_blocks_after_heal": observed_after_heal,
            "degraded_errors": len(degraded_errors),
            "post_heal_errors": len(post_heal_errors),
            "count_errors": len(count_errors),
            "restore_errors": len(restore_errors),
        },
    }


def run_dm_delay_gray_failure_check(
    client: SigV4Client,
    runner: Any,
    *,
    dm_name: str,
    backing_dev: str,
    sectors: int,
    delay_ms: int = 800,
    max_degraded_p99_ms: float = 2500.0,
    probe_requests: int = 16,
    concurrency: int = 4,
) -> Dict[str, Any]:
    """Inject single-disk dm-delay gray failure and verify tail-latency isolation."""
    bucket = unique_bucket("rustfs-dmdelay")
    _ensure_bucket(client, bucket)
    keys: List[str] = []
    delay_table = build_dm_delay_table(backing_dev, sectors, read_delay_ms=delay_ms, write_delay_ms=delay_ms)
    linear_table = build_dm_linear_table(backing_dev, sectors)
    swapped = False
    restore_errors: List[str] = []
    body_exc: Optional[Exception] = None

    base_p50 = 0.0
    base_p99 = 0.0
    deg_p50 = 0.0
    deg_p99 = 0.0
    base_errs: List[str] = []
    deg_errs: List[str] = []

    try:
        seed_key = "delay/probe-seed.bin"
        seed_data = deterministic_bytes(f"dmdelay:{bucket}", 65536)
        seed_sha = sha256_hex(seed_data)
        put_resp = client.request("PUT", f"/{bucket}/{seed_key}", body=seed_data)
        if put_resp.status != 200:
            raise RuntimeError(f"seed PUT failed: HTTP {put_resp.status}")
        keys.append(seed_key)

        def _probe_batch() -> Tuple[List[float], List[str]]:
            latencies: List[float] = []
            errs: List[str] = []

            def _one(_idx: int) -> Tuple[float, Optional[str]]:
                t0 = time.monotonic()
                r = client.request("GET", f"/{bucket}/{seed_key}")
                ms = (time.monotonic() - t0) * 1000.0
                if r.status != 200 or sha256_hex(r.body) != seed_sha:
                    return ms, f"status={r.status}"
                return ms, None

            with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
                futs = [pool.submit(_one, i) for i in range(probe_requests)]
                for fut in as_completed(futs):
                    ms, err = fut.result()
                    latencies.append(ms)
                    if err:
                        errs.append(err)
            return latencies, errs

        base_lat, base_errs = _probe_batch()
        _swap_dm_table(runner, dm_name, delay_table, noflush=False)
        swapped = True
        deg_lat, deg_errs = _probe_batch()

        base_p50 = round(percentile(base_lat, 50.0), 3)
        base_p99 = round(percentile(base_lat, 99.0), 3)
        deg_p50 = round(percentile(deg_lat, 50.0), 3)
        deg_p99 = round(percentile(deg_lat, 99.0), 3)
    except Exception as exc:
        body_exc = exc
    finally:
        if swapped:
            try:
                _swap_dm_table(runner, dm_name, linear_table, noflush=True)
            except Exception as exc:
                restore_errors.append(f"DM_RESTORE_FAILED({dm_name} -> linear): {exc}")
        _cleanup_bucket_best_effort(client, bucket, keys)

    if body_exc is not None:
        if restore_errors:
            raise RuntimeError(f"{body_exc}; {'; '.join(restore_errors)}") from body_exc
        raise body_exc

    passed = (
        len(base_errs) == 0
        and len(deg_errs) == 0
        and deg_p99 <= max_degraded_p99_ms
        and len(restore_errors) == 0
    )
    detail = (
        f"baseline P99={base_p99:.2f}ms, degraded({delay_ms}ms) P99={deg_p99:.2f}ms "
        f"(limit {max_degraded_p99_ms:.1f}ms), errors={len(deg_errs)}"
    )
    if restore_errors:
        detail = f"{detail}; {'; '.join(restore_errors)}"
    return {
        "id": "dm-delay-gray-failure",
        "name": "dm-delay single-disk gray-failure tail-latency isolation",
        "status": "PASS" if passed else "FAIL",
        "detail": detail,
        "metrics": {
            "delay_ms": delay_ms,
            "baseline_p50_ms": base_p50,
            "baseline_p99_ms": base_p99,
            "degraded_p50_ms": deg_p50,
            "degraded_p99_ms": deg_p99,
            "max_degraded_p99_ms": max_degraded_p99_ms,
            "baseline_errors": len(base_errs),
            "degraded_errors": len(deg_errs),
            "restore_errors": len(restore_errors),
        },
    }


def _load_optional_json(path: Optional[Path]) -> Optional[Dict[str, Any]]:
    if path is None:
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"JSON file must contain an object: {path}")
    return data


def render_markdown_report(verdict: Dict[str, Any]) -> str:
    lines = [
        f"# RustFS Gate 2 Crash Consistency & Media Fault Report — **{verdict['status']}**",
        "",
        f"- **Gate ID**: `{verdict['gate_id']}`",
        f"- **Mode**: `{verdict['mode']}`",
        f"- **Generated At (UTC)**: `{verdict['generated_at_utc']}`",
        f"- **Endpoint**: `{verdict.get('endpoint', '')}`",
        "",
        "## Scenario Results",
        "",
        "| Scenario ID | Name | Status | Detail |",
        "|---|---|---|---|",
    ]
    for chk in verdict.get("checks", []):
        detail = str(chk.get("detail", "")).replace("|", "\\|")
        lines.append(f"| `{chk['id']}` | {chk['name']} | **{chk['status']}** | {detail} |")
    if verdict.get("failure_reasons"):
        lines.extend(["", "## Failure Reasons", ""])
        for reason in verdict["failure_reasons"]:
            lines.append(f"- {reason}")
    lines.append("")
    return "\n".join(lines)


def execute_crash_consistency(
    *,
    scenarios: Sequence[str],
    endpoint: str,
    access_key: str,
    secret_key: str,
    output_dir: Path,
    dry_run: bool = False,
    dm_name: str = "rustfs-cert-drive0",
    backing_dev: str = "/dev/loop0",
    sectors: int = 1048576,
    bad_blocks: Sequence[int] = (64, 128, 256),
    delay_ms: int = 800,
    max_degraded_p99_ms: float = 2500.0,
    lazyfs_root_dir: Optional[Path] = None,
    lazyfs_mount_dir: Optional[Path] = None,
    lazyfs_fifo_path: Optional[Path] = None,
    heal_cmd: Optional[str] = None,
    candidate_manifest: Optional[Dict[str, Any]] = None,
    inventory: Optional[Dict[str, Any]] = None,
    runner: Optional[Any] = None,
    client: Optional[SigV4Client] = None,
    preflight_override: Optional[Dict[str, Any]] = None,
    fifo_writer: Optional[Callable[[Path, str], None]] = None,
    fifo_checker: Optional[Callable[[Path], None]] = None,
    mount_checker: Optional[Callable[[Path], None]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Run or dry-run Gate 2 crash-consistency scenarios and emit verdict artifacts."""
    output_dir.mkdir(parents=True, exist_ok=True)
    root_dir = lazyfs_root_dir or (output_dir / "lazyfs-root")
    mount_dir = lazyfs_mount_dir or (output_dir / "lazyfs-mount")
    fifo_path = lazyfs_fifo_path or (output_dir / "lazyfs-faults.fifo")

    plan = build_execution_plan(
        scenarios=scenarios,
        endpoint=endpoint,
        dm_name=dm_name,
        backing_dev=backing_dev,
        sectors=sectors,
        bad_blocks=bad_blocks,
        delay_ms=delay_ms,
        max_degraded_p99_ms=max_degraded_p99_ms,
        lazyfs_root_dir=root_dir,
        lazyfs_mount_dir=mount_dir,
        lazyfs_fifo_path=fifo_path,
        inventory=inventory,
    )
    plan_path = output_dir / "crash-consistency-plan.json"
    plan_path.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if "lazyfs-amnesia" in plan["scenarios"]:
        (output_dir / "lazyfs.toml").write_text(
            plan["scenarios"]["lazyfs-amnesia"]["lazyfs_toml"], encoding="utf-8"
        )

    candidate_block = None
    if candidate_manifest:
        candidate_block = {
            k: candidate_manifest[k]
            for k in ("version", "source_sha", "package_sha256", "binary_sha256")
            if k in candidate_manifest
        }

    if dry_run:
        checks = [
            {
                "id": sid,
                "name": plan["scenarios"][sid]["name"],
                "status": "DRY_RUN",
                "detail": "execution plan generated without host mutations",
            }
            for sid in scenarios
        ]
        verdict: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "gate_id": GATE_ID,
            "suite": SUITE_NAME,
            "mode": "dry-run",
            "dry_run": True,
            "status": "DRY_RUN",
            "overall_passed": False,
            "generated_at_utc": utc_now_iso(),
            "endpoint": endpoint,
            "candidate": candidate_block,
            "plan_path": str(plan_path),
            "summary": {"total": len(checks), "passed": 0, "failed": 0, "skipped": len(checks)},
            "checks": checks,
            "failure_reasons": [],
        }
        (output_dir / "crash-consistency-verdict.json").write_text(
            json.dumps(verdict, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (output_dir / "crash-consistency-report.md").write_text(
            render_markdown_report(verdict), encoding="utf-8"
        )
        return EXIT_OK, verdict

    preflight = preflight_override if preflight_override is not None else preflight_capabilities(scenarios)
    if not preflight["passed"]:
        verdict = {
            "schema_version": SCHEMA_VERSION,
            "gate_id": GATE_ID,
            "suite": SUITE_NAME,
            "mode": "live",
            "dry_run": False,
            "status": "BLOCKED_CAPABILITY",
            "overall_passed": False,
            "generated_at_utc": utc_now_iso(),
            "endpoint": endpoint,
            "candidate": candidate_block,
            "preflight": preflight,
            "plan_path": str(plan_path),
            "summary": {"total": len(scenarios), "passed": 0, "failed": 0, "skipped": len(scenarios)},
            "checks": [
                {
                    "id": sid,
                    "name": plan["scenarios"][sid]["name"],
                    "status": "BLOCKED_CAPABILITY",
                    "detail": ", ".join(preflight["missing_capabilities"]),
                }
                for sid in scenarios
            ],
            "failure_reasons": [
                "BLOCKED_CAPABILITY: " + ", ".join(preflight["missing_capabilities"])
            ],
        }
        (output_dir / "crash-consistency-verdict.json").write_text(
            json.dumps(verdict, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (output_dir / "crash-consistency-report.md").write_text(
            render_markdown_report(verdict), encoding="utf-8"
        )
        return EXIT_BLOCKED, verdict

    cmd_runner = runner or SubprocessRunner()
    s3_client = client or SigV4Client(endpoint=endpoint, access_key=access_key, secret_key=secret_key)

    checks = []
    failure_reasons: List[str] = []
    for sid in scenarios:
        try:
            if sid == "lazyfs-amnesia":
                res = run_lazyfs_amnesia_check(
                    s3_client,
                    fifo_path=fifo_path,
                    mount_dir=mount_dir,
                    fifo_writer=fifo_writer,
                    fifo_checker=fifo_checker,
                    mount_checker=mount_checker,
                )
            elif sid == "dm-dust-bad-sectors":
                res = run_dm_dust_bad_sectors_check(
                    s3_client,
                    cmd_runner,
                    dm_name=dm_name,
                    backing_dev=backing_dev,
                    sectors=sectors,
                    bad_blocks=bad_blocks,
                    heal_cmd=heal_cmd,
                )
            elif sid == "dm-delay-gray-failure":
                res = run_dm_delay_gray_failure_check(
                    s3_client,
                    cmd_runner,
                    dm_name=dm_name,
                    backing_dev=backing_dev,
                    sectors=sectors,
                    delay_ms=delay_ms,
                    max_degraded_p99_ms=max_degraded_p99_ms,
                )
            else:
                raise ValueError(f"unknown scenario: {sid}")
        except Exception as exc:
            res = {
                "id": sid,
                "name": plan["scenarios"][sid]["name"],
                "status": "FAIL",
                "detail": str(exc),
            }
        checks.append(res)
        if res["status"] != "PASS":
            failure_reasons.append(f"{sid}: {res['detail']}")

    passed_count = sum(1 for c in checks if c["status"] == "PASS")
    failed_count = len(checks) - passed_count
    overall_passed = failed_count == 0 and len(checks) > 0
    verdict = {
        "schema_version": SCHEMA_VERSION,
        "gate_id": GATE_ID,
        "suite": SUITE_NAME,
        "mode": "live",
        "dry_run": False,
        "status": "PASS" if overall_passed else "FAIL",
        "overall_passed": overall_passed,
        "generated_at_utc": utc_now_iso(),
        "endpoint": endpoint,
        "candidate": candidate_block,
        "preflight": preflight,
        "plan_path": str(plan_path),
        "summary": {
            "total": len(checks),
            "passed": passed_count,
            "failed": failed_count,
            "skipped": 0,
        },
        "checks": checks,
        "failure_reasons": failure_reasons,
    }
    (output_dir / "crash-consistency-verdict.json").write_text(
        json.dumps(verdict, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (output_dir / "crash-consistency-report.md").write_text(
        render_markdown_report(verdict), encoding="utf-8"
    )
    return (EXIT_OK if overall_passed else EXIT_FAIL), verdict


def _parse_scenarios(raw_list: Sequence[str]) -> List[str]:
    selected: List[str] = []
    for raw in raw_list:
        for tok in raw.split(","):
            item = tok.strip()
            if item:
                selected.append(item)
    if not selected or "all" in [s.lower() for s in selected]:
        return list(ALL_SCENARIOS)
    unknown = [s for s in selected if s not in ALL_SCENARIOS]
    if unknown:
        raise ValueError(f"unknown scenario(s): {', '.join(unknown)}; expected subset of {', '.join(ALL_SCENARIOS)}")
    return list(dict.fromkeys(selected))


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="RustFS Gate 2 Crash Consistency & Media Fault Certification Runner (LazyFS / dm-dust / dm-delay)"
    )
    p.add_argument("--endpoint", default=None, help="S3 endpoint URL (defaults to inventory endpoint or RUSTFS_ENDPOINT)")
    p.add_argument("--inventory", type=Path, default=None, help="Optional cluster-inventory.json from rustfs-spot")
    p.add_argument("--candidate-manifest", type=Path, default=None, help="Optional candidate provenance JSON")
    p.add_argument("--output-dir", type=Path, required=True, help="Output directory for plan, verdict, and report")
    p.add_argument(
        "--scenario",
        action="append",
        default=[],
        help="Scenario(s) to run: lazyfs-amnesia, dm-dust-bad-sectors, dm-delay-gray-failure, or all",
    )
    p.add_argument("--dm-name", default="rustfs-cert-drive0")
    p.add_argument("--backing-dev", default="/dev/loop0")
    p.add_argument("--sectors", type=int, default=1048576)
    p.add_argument("--bad-blocks", default="64,128,256", help="Comma-separated block indices for dm-dust")
    p.add_argument("--delay-ms", type=int, default=800, help="Read/write delay in ms for dm-delay")
    p.add_argument("--max-degraded-p99-ms", type=float, default=2500.0)
    p.add_argument("--lazyfs-root-dir", type=Path, default=None)
    p.add_argument("--lazyfs-mount-dir", type=Path, default=None)
    p.add_argument("--lazyfs-fifo", type=Path, default=None)
    p.add_argument("--heal-cmd", default=None)
    p.add_argument("--dry-run", action="store_true", help="Generate execution plan and LazyFS config without host mutations")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(list(argv) if argv is not None else None)
    try:
        scenarios = _parse_scenarios(args.scenario)
        bad_blocks = [int(tok.strip()) for tok in args.bad_blocks.split(",") if tok.strip()]
        candidate = _load_optional_json(args.candidate_manifest)
        inventory = _load_optional_json(args.inventory)
    except (OSError, ValueError) as exc:
        print(f"crash_consistency_runner: {exc}", file=sys.stderr)
        return 64

    endpoint = args.endpoint
    if not endpoint and inventory:
        endpoints = inventory.get("local_endpoints") or inventory.get("endpoints") or []
        if endpoints:
            endpoint = str(endpoints[0])
    if not endpoint:
        endpoint = os.environ.get("RUSTFS_ENDPOINT", "http://127.0.0.1:9000")

    access_key = os.environ.get("RUSTFS_ACCESS_KEY") or os.environ.get("AWS_ACCESS_KEY_ID") or "rustfsadmin"
    secret_key = os.environ.get("RUSTFS_SECRET_KEY") or os.environ.get("AWS_SECRET_ACCESS_KEY") or "rustfsadmin"

    rc, _ = execute_crash_consistency(
        scenarios=scenarios,
        endpoint=endpoint,
        access_key=access_key,
        secret_key=secret_key,
        output_dir=args.output_dir,
        dry_run=args.dry_run,
        dm_name=args.dm_name,
        backing_dev=args.backing_dev,
        sectors=args.sectors,
        bad_blocks=bad_blocks,
        delay_ms=args.delay_ms,
        max_degraded_p99_ms=args.max_degraded_p99_ms,
        lazyfs_root_dir=args.lazyfs_root_dir,
        lazyfs_mount_dir=args.lazyfs_mount_dir,
        lazyfs_fifo_path=args.lazyfs_fifo,
        heal_cmd=args.heal_cmd,
        candidate_manifest=candidate,
        inventory=inventory,
    )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
