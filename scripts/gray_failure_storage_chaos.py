#!/usr/bin/env python3
"""Linux block-layer gray-failure and fsyncgate chaos verifier for RustFS.

Unlike ``chmod 000`` (which only fails VFS path lookup with immediate EACCES),
dying NVMe/SAS drives in production stall block I/O for hundreds of milliseconds
to 10+ seconds (kernel D-state / gray failure), return intermittent EIO mid-fsync,
or silently corrupt underlying blocks without updating page cache.

This module provides:
  - ``DmBlockFaultDriver``: Pluggable Linux Device-Mapper (``dm-delay`` and
    ``dm-flakey``) fault driver backed by loop devices and XFS/ext4 mounts,
    supporting live atomic ``dmsetup suspend -> load -> resume`` table swaps
    without unmounting XFS, pre-armed out-of-process linear-restore watchdogs,
    and guaranteed reverse-order teardown on exception or signal.
  - ``GRAY-101``: Single slow drive tail-latency isolation (``dm-delay`` 800ms).
  - ``GRAY-102``: Severe 10s hung-drive Tokio blocking-pool starvation guard.
  - ``GRAY-103``: Fsyncgate / intermittent write EIO (``dm-flakey`` ``error_writes``
    or ``drop_writes``) + Admin v3 Deep Heal convergence & acknowledged-write audit.
  - ``GRAY-104``: Block-layer silent byte corruption + page-cache eviction +
    online HighwayHash bitrot reconstruction + Admin v3 physical shard repair.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timezone
import fcntl
import hashlib
import hmac
from http.client import HTTPConnection, HTTPSConnection
import json
import math
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Callable, Iterable, Protocol, Sequence
import urllib.parse
import xml.etree.ElementTree as ET

SECTOR_SIZE = 512
KIB = 1024
MIB = 1024 * 1024
ALL_GRAY_CASES: tuple[str, ...] = ("GRAY-101", "GRAY-102", "GRAY-103", "GRAY-104")
XL_META_MAGIC = b"XL2 "

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_BLOCKED_CAPABILITY = 2
EXIT_USAGE = 64

# Linux FS_IOC_FIEMAP constants (include/uapi/linux/fs.h & fiemap.h)
FS_IOC_FIEMAP = 0xC020660B
FIEMAP_EXTENT_LAST = 0x00000001
FIEMAP_EXTENT_UNKNOWN = 0x00000002
FIEMAP_EXTENT_DELALLOC = 0x00000004
FIEMAP_EXTENT_UNWRITTEN = 0x00000800


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def deterministic_bytes(seed: str, size: int) -> bytes:
    """Generate deterministic incompressible payload bytes for bitrot/EC probes."""
    buf = bytearray()
    block_idx = 0
    while len(buf) < size:
        digest = hashlib.sha256(f"rustfs-gray:{seed}:{block_idx}".encode("utf-8")).digest()
        buf.extend(digest)
        block_idx += 1
    return bytes(buf[:size])


def percentile(samples: Sequence[float], pct: float) -> float:
    """Compute nearest-rank / linear-interpolated percentile in milliseconds."""
    if not samples:
        return 0.0
    ordered = sorted(float(x) for x in samples)
    if len(ordered) == 1:
        return ordered[0]
    rank = (max(0.0, min(100.0, pct)) / 100.0) * (len(ordered) - 1)
    low = int(math.floor(rank))
    high = int(math.ceil(rank))
    if low == high:
        return ordered[low]
    weight = rank - low
    return ordered[low] * (1.0 - weight) + ordered[high] * weight


def default_ec_parity(drive_count: int) -> int:
    """Match RustFS default EC parity count for single-set drive counts."""
    if drive_count < 4:
        raise ValueError(f"EC gray-failure suite requires >= 4 drives, got {drive_count}")
    if drive_count <= 5:
        return 2
    if drive_count <= 7:
        return 3
    return 4


# ---------------------------------------------------------------------------
# Command execution & preflight capability model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CommandResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str


class CommandExecutionError(RuntimeError):
    def __init__(self, result: CommandResult, message: str | None = None) -> None:
        self.result = result
        detail = message or (
            f"command failed (rc={result.returncode}): {' '.join(result.argv)}: "
            f"{result.stderr.strip() or result.stdout.strip()}"
        )
        super().__init__(detail)


class CommandRunner(Protocol):
    def run(
        self,
        argv: Sequence[str],
        *,
        input_text: str | None = None,
        timeout: float = 30.0,
        check: bool = True,
    ) -> CommandResult: ...


class SubprocessCommandRunner:
    """Production command runner wrapping subprocess.run cleanly."""

    def run(
        self,
        argv: Sequence[str],
        *,
        input_text: str | None = None,
        timeout: float = 30.0,
        check: bool = True,
    ) -> CommandResult:
        cmd_tuple = tuple(str(part) for part in argv)
        completed = subprocess.run(
            cmd_tuple,
            input=input_text,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
            close_fds=True,
        )
        result = CommandResult(
            argv=cmd_tuple,
            returncode=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
        )
        if check and result.returncode != 0:
            raise CommandExecutionError(result)
        return result


@dataclass
class CapabilityPreflightResult:
    passed: bool
    status: str
    platform: str
    euid: int
    fs_type: str
    missing_capabilities: list[str]
    checked_commands: dict[str, str | None]
    dm_control_present: bool
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {
            "passed": self.passed,
            "status": self.status,
            "platform": self.platform,
            "euid": self.euid,
            "fs_type": self.fs_type,
            "missing_capabilities": list(self.missing_capabilities),
            "checked_commands": dict(self.checked_commands),
            "dm_control_present": self.dm_control_present,
            "detail": self.detail,
        }


class CapabilityBlockedError(RuntimeError):
    """Raised when Linux root / dmsetup / loop / XFS capabilities are unavailable."""

    def __init__(self, preflight: CapabilityPreflightResult) -> None:
        self.preflight = preflight
        super().__init__(preflight.detail)


# ---------------------------------------------------------------------------
# Linux Device-Mapper Block Fault Driver
# ---------------------------------------------------------------------------


@dataclass
class DmDriveHandle:
    index: int
    dm_name: str
    image_path: Path
    mount_path: Path
    data_path: Path
    sectors: int
    loop_dev: str | None = None
    dm_created: bool = False
    mounted: bool = False
    active_target: str = "uninitialized"
    active_table: str = ""

    @property
    def dm_path(self) -> str:
        return f"/dev/mapper/{self.dm_name}"


class DmBlockFaultDriver:
    """Manages 4..16 loop-backed XFS/ext4 devices wrapped in Device-Mapper targets.

    Supports live atomic ``dmsetup suspend -> dmsetup load -> dmsetup resume``
    table transitions between ``linear``, ``delay``, and ``flakey`` without
    unmounting the mounted filesystem.
    """

    def __init__(
        self,
        work_dir: Path,
        *,
        drive_count: int = 4,
        image_size_mib: int = 512,
        fs_type: str = "xfs",
        dm_prefix: str = "rustfs-gray",
        watchdog_timeout_sec: int = 900,
        runner: CommandRunner | None = None,
        platform_name: str | None = None,
        euid: int | None = None,
        which_resolver: Callable[[str], str | None] | None = None,
        dm_control_path: Path = Path("/dev/mapper/control"),
        cleanup_backing_files: bool = True,
    ) -> None:
        if drive_count < 4 or drive_count > 16:
            raise ValueError(f"drive_count must be between 4 and 16, got {drive_count}")
        if fs_type not in ("xfs", "ext4"):
            raise ValueError(f"fs_type must be 'xfs' or 'ext4', got {fs_type!r}")
        size_bytes = int(image_size_mib) * MIB
        if size_bytes < 64 * MIB or size_bytes % SECTOR_SIZE != 0:
            raise ValueError(
                f"image_size_mib must be >= 64 MiB and sector-aligned, got {image_size_mib}"
            )
        self.work_dir = Path(work_dir)
        self.drive_count = drive_count
        self.image_size_bytes = size_bytes
        self.default_sectors = size_bytes // SECTOR_SIZE
        self.fs_type = fs_type
        self.dm_prefix = dm_prefix
        self.watchdog_timeout_sec = max(30, int(watchdog_timeout_sec))
        self.runner: CommandRunner = runner or SubprocessCommandRunner()
        self.platform_name = platform_name if platform_name is not None else sys.platform
        self.euid = euid if euid is not None else os.geteuid()
        self.which_resolver = which_resolver or shutil.which
        self.dm_control_path = dm_control_path
        self.cleanup_backing_files = cleanup_backing_files

        self.drives: list[DmDriveHandle] = []
        self._watchdog_unit: str | None = None
        self._watchdog_proc: subprocess.Popen[bytes] | None = None
        self._before_umount_hooks: list[Callable[[], None]] = []
        self._page_cache_evict_hooks: list[Callable[[Path | None], None]] = []
        self._torn_down = False

    # -- Pure Device-Mapper sector table generators -------------------------

    @staticmethod
    def _validate_table_geometry(loop_dev: str, sectors: int, start_sector: int) -> None:
        if not loop_dev or not loop_dev.startswith("/dev/"):
            raise ValueError(f"loop_dev must be a /dev/* block device path, got {loop_dev!r}")
        if sectors <= 0:
            raise ValueError(f"sectors must be > 0, got {sectors}")
        if start_sector < 0:
            raise ValueError(f"start_sector must be >= 0, got {start_sector}")

    @classmethod
    def build_linear_table(
        cls, loop_dev: str, sectors: int, start_sector: int = 0
    ) -> str:
        cls._validate_table_geometry(loop_dev, sectors, start_sector)
        return f"0 {sectors} linear {loop_dev} {start_sector}"

    @classmethod
    def build_delay_table(
        cls,
        loop_dev: str,
        sectors: int,
        read_delay_ms: int,
        write_delay_ms: int | None = None,
        flush_delay_ms: int | None = None,
        start_sector: int = 0,
    ) -> str:
        cls._validate_table_geometry(loop_dev, sectors, start_sector)
        w_delay = read_delay_ms if write_delay_ms is None else write_delay_ms
        if read_delay_ms < 0 or w_delay < 0:
            raise ValueError(
                f"delay_ms values must be >= 0, got read={read_delay_ms}, write={w_delay}"
            )
        base = (
            f"0 {sectors} delay "
            f"{loop_dev} {start_sector} {int(read_delay_ms)} "
            f"{loop_dev} {start_sector} {int(w_delay)}"
        )
        if flush_delay_ms is not None:
            if flush_delay_ms < 0:
                raise ValueError(f"flush_delay_ms must be >= 0, got {flush_delay_ms}")
            return f"{base} {loop_dev} {start_sector} {int(flush_delay_ms)}"
        return base

    @classmethod
    def build_flakey_table(
        cls,
        loop_dev: str,
        sectors: int,
        up_interval_s: int,
        down_interval_s: int,
        feature: str = "error_writes",
        corrupt_spec: tuple[int, str, int, int] | None = None,
        start_sector: int = 0,
    ) -> str:
        cls._validate_table_geometry(loop_dev, sectors, start_sector)
        if up_interval_s < 0 or down_interval_s <= 0:
            raise ValueError(
                f"invalid flakey intervals up={up_interval_s}, down={down_interval_s}"
            )
        prefix = f"0 {sectors} flakey {loop_dev} {start_sector} {int(up_interval_s)} {int(down_interval_s)}"
        if feature in ("", "none"):
            return prefix
        if feature in ("error_writes", "drop_writes"):
            return f"{prefix} 1 {feature}"
        if feature == "corrupt_bio_byte":
            if corrupt_spec is None:
                raise ValueError("corrupt_spec=(nth_byte, direction, value, flags) required")
            nth_byte, direction, byte_value, flags = corrupt_spec
            if nth_byte <= 0:
                raise ValueError(f"nth_byte must be >= 1, got {nth_byte}")
            if direction not in ("r", "w"):
                raise ValueError(f"direction must be 'r' or 'w', got {direction!r}")
            if not (0 <= byte_value <= 255):
                raise ValueError(f"byte_value must be 0..255, got {byte_value}")
            if flags < 0:
                raise ValueError(f"flags must be >= 0, got {flags}")
            return f"{prefix} 5 corrupt_bio_byte {nth_byte} {direction} {byte_value} {flags}"
        raise ValueError(f"unsupported dm-flakey feature: {feature!r}")

    # -- Capability preflight -----------------------------------------------

    def preflight_capabilities(self) -> CapabilityPreflightResult:
        missing: list[str] = []
        mkfs_cmd = f"mkfs.{self.fs_type}"
        required_bins = ("losetup", "dmsetup", "mount", "umount", "blockdev", mkfs_cmd)
        checked: dict[str, str | None] = {}

        if not self.platform_name.startswith("linux"):
            missing.append(f"linux_kernel_required (detected platform={self.platform_name})")

        if self.euid != 0:
            missing.append(f"root_euid_required (detected euid={self.euid})")

        for cmd in required_bins:
            resolved = self.which_resolver(cmd)
            checked[cmd] = resolved
            if not resolved:
                missing.append(f"missing_binary:{cmd}")

        dm_control_ok = self.dm_control_path.exists()
        if not dm_control_ok:
            missing.append(f"missing_device_node:{self.dm_control_path}")

        if not missing:
            # Verify dmsetup can query the kernel device-mapper driver cleanly.
            probe = self.runner.run(["dmsetup", "version"], timeout=10.0, check=False)
            if probe.returncode != 0:
                missing.append(
                    f"dmsetup_driver_unavailable:{(probe.stderr or probe.stdout).strip()}"
                )
            # Best-effort kernel module load for dm-delay and dm-flakey.
            modprobe_bin = self.which_resolver("modprobe")
            if modprobe_bin:
                for mod_name in ("dm_delay", "dm_flakey"):
                    self.runner.run([modprobe_bin, mod_name], timeout=10.0, check=False)

        if missing:
            detail = (
                "Linux block-layer gray-failure suite requires root privileges, "
                "loop/device-mapper kernel support, and XFS/ext4 userland tools: "
                + ", ".join(missing)
            )
            return CapabilityPreflightResult(
                passed=False,
                status="BLOCKED_CAPABILITY",
                platform=self.platform_name,
                euid=self.euid,
                fs_type=self.fs_type,
                missing_capabilities=missing,
                checked_commands=checked,
                dm_control_present=dm_control_ok,
                detail=detail,
            )

        return CapabilityPreflightResult(
            passed=True,
            status="READY",
            platform=self.platform_name,
            euid=self.euid,
            fs_type=self.fs_type,
            missing_capabilities=[],
            checked_commands=checked,
            dm_control_present=True,
            detail="All Linux loop + dmsetup + filesystem capabilities verified.",
        )

    # -- Provisioning, Watchdog, Live Swaps, and Reverse Teardown -----------

    def register_before_umount(self, callback: Callable[[], None]) -> None:
        self._before_umount_hooks.append(callback)

    def register_page_cache_evict_hook(
        self, callback: Callable[[Path | None], None]
    ) -> None:
        self._page_cache_evict_hooks.append(callback)

    def provision(self) -> list[DmDriveHandle]:
        preflight = self.preflight_capabilities()
        if not preflight.passed:
            raise CapabilityBlockedError(preflight)

        self._torn_down = False
        images_dir = self.work_dir / "images"
        mounts_dir = self.work_dir / "mounts"
        images_dir.mkdir(parents=True, exist_ok=True)
        mounts_dir.mkdir(parents=True, exist_ok=True)

        try:
            for idx in range(self.drive_count):
                dm_name = f"{self.dm_prefix}-{idx}"
                img_path = images_dir / f"drive-{idx:02d}.img"
                mnt_path = mounts_dir / f"drive-{idx:02d}"
                data_path = mnt_path / "data"
                mnt_path.mkdir(parents=True, exist_ok=True)

                with img_path.open("wb") as fp:
                    fp.truncate(self.image_size_bytes)

                handle = DmDriveHandle(
                    index=idx,
                    dm_name=dm_name,
                    image_path=img_path,
                    mount_path=mnt_path,
                    data_path=data_path,
                    sectors=self.default_sectors,
                )
                self.drives.append(handle)

                lo_res = self.runner.run(["losetup", "--find", "--show", str(img_path)])
                loop_dev = lo_res.stdout.strip().splitlines()[-1].strip()
                handle.loop_dev = loop_dev

                sz_res = self.runner.run(["blockdev", "--getsz", loop_dev], check=False)
                if sz_res.returncode == 0 and sz_res.stdout.strip().isdigit():
                    handle.sectors = int(sz_res.stdout.strip())

                linear_table = self.build_linear_table(loop_dev, handle.sectors)
                self.runner.run(
                    ["dmsetup", "create", dm_name],
                    input_text=linear_table + "\n",
                )
                handle.dm_created = True
                handle.active_target = "linear"
                handle.active_table = linear_table

                if self.fs_type == "xfs":
                    self.runner.run(["mkfs.xfs", "-f", "-q", handle.dm_path], timeout=60.0)
                else:
                    self.runner.run(["mkfs.ext4", "-F", "-q", handle.dm_path], timeout=60.0)

                self.runner.run(
                    ["mount", "-t", self.fs_type, handle.dm_path, str(mnt_path)],
                    timeout=30.0,
                )
                handle.mounted = True
                data_path.mkdir(parents=True, exist_ok=True)

            self._arm_watchdog()
            return list(self.drives)
        except BaseException:
            self.teardown()
            raise

    def _write_watchdog_script(self) -> Path:
        script_path = self.work_dir / "restore-linear-watchdog.sh"
        lines = [
            "#!/bin/sh",
            "set -u",
        ]
        for drv in self.drives:
            if drv.loop_dev and drv.dm_created:
                tbl = self.build_linear_table(drv.loop_dev, drv.sectors)
                lines.append(
                    f"printf '%s\\n' '{tbl}' | dmsetup load '{drv.dm_name}' 2>/dev/null || true"
                )
                lines.append(f"dmsetup suspend --noflush '{drv.dm_name}' 2>/dev/null || true")
                lines.append(f"dmsetup resume '{drv.dm_name}' 2>/dev/null || true")
        script_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        script_path.chmod(0o700)
        return script_path

    def _arm_watchdog(self) -> None:
        script_path = self._write_watchdog_script()
        systemd_run = self.which_resolver("systemd-run")
        if systemd_run:
            unit = f"{self.dm_prefix}-wd-{os.getpid()}"
            res = self.runner.run(
                [
                    systemd_run,
                    f"--unit={unit}",
                    f"--on-active={self.watchdog_timeout_sec}s",
                    "/bin/sh",
                    str(script_path),
                ],
                timeout=10.0,
                check=False,
            )
            if res.returncode == 0:
                self._watchdog_unit = unit
                return

        # Fallback: detached POSIX shell timer when systemd is unavailable (e.g. containers)
        if isinstance(self.runner, SubprocessCommandRunner):
            self._watchdog_proc = subprocess.Popen(
                [
                    "/bin/sh",
                    "-c",
                    f"sleep {self.watchdog_timeout_sec} && /bin/sh '{script_path}'",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )

    def _disarm_watchdog(self) -> None:
        if self._watchdog_unit:
            systemctl = self.which_resolver("systemctl")
            if systemctl:
                self.runner.run(
                    [
                        systemctl,
                        "stop",
                        f"{self._watchdog_unit}.timer",
                        f"{self._watchdog_unit}.service",
                    ],
                    timeout=10.0,
                    check=False,
                )
            self._watchdog_unit = None

        if self._watchdog_proc is not None:
            proc = self._watchdog_proc
            self._watchdog_proc = None
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except OSError:
                    proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3.0)

    def swap_table(
        self,
        drive_index: int,
        target_kind: str,
        table: str,
        *,
        noflush: bool = False,
    ) -> None:
        """Atomically suspend -> load -> resume a live Device-Mapper target."""
        if not (0 <= drive_index < len(self.drives)):
            raise IndexError(f"drive_index {drive_index} out of range (0..{len(self.drives) - 1})")
        handle = self.drives[drive_index]
        if not handle.dm_created or not handle.loop_dev:
            raise RuntimeError(f"drive {drive_index} ({handle.dm_name}) is not active")

        suspend_cmd = ["dmsetup", "suspend"]
        if noflush:
            suspend_cmd.append("--noflush")
        suspend_cmd.append(handle.dm_name)

        self.runner.run(suspend_cmd, timeout=20.0)
        try:
            self.runner.run(
                ["dmsetup", "load", handle.dm_name],
                input_text=table + "\n",
                timeout=20.0,
            )
            handle.active_target = target_kind
            handle.active_table = table
        finally:
            # Always resume even if load failed so XFS never wedges suspended.
            self.runner.run(["dmsetup", "resume", handle.dm_name], timeout=20.0)

    def inject_delay(
        self,
        drive_index: int,
        read_delay_ms: int,
        write_delay_ms: int | None = None,
    ) -> str:
        handle = self.drives[drive_index]
        assert handle.loop_dev is not None
        table = self.build_delay_table(
            handle.loop_dev, handle.sectors, read_delay_ms, write_delay_ms
        )
        self.swap_table(drive_index, "delay", table, noflush=False)
        return table

    def inject_flakey(
        self,
        drive_index: int,
        *,
        up_interval_s: int = 2,
        down_interval_s: int = 3,
        feature: str = "error_writes",
        corrupt_spec: tuple[int, str, int, int] | None = None,
    ) -> str:
        handle = self.drives[drive_index]
        assert handle.loop_dev is not None
        table = self.build_flakey_table(
            handle.loop_dev,
            handle.sectors,
            up_interval_s,
            down_interval_s,
            feature=feature,
            corrupt_spec=corrupt_spec,
        )
        try:
            self.swap_table(drive_index, f"flakey:{feature}", table, noflush=False)
            return table
        except CommandExecutionError as exc:
            # Older kernels without error_writes support fall back to standard flakey EIO.
            if feature == "error_writes" and "unrecognised" in exc.result.stderr.lower():
                fallback = self.build_flakey_table(
                    handle.loop_dev,
                    handle.sectors,
                    up_interval_s,
                    down_interval_s,
                    feature="none",
                )
                self.swap_table(drive_index, "flakey:all", fallback, noflush=False)
                return fallback
            raise

    def restore_linear(self, drive_index: int) -> str:
        handle = self.drives[drive_index]
        assert handle.loop_dev is not None
        table = self.build_linear_table(handle.loop_dev, handle.sectors)
        self.swap_table(drive_index, "linear", table, noflush=True)
        return table

    def restore_all_linear(self) -> None:
        for idx, handle in enumerate(self.drives):
            if handle.dm_created and handle.loop_dev and handle.active_target != "linear":
                try:
                    self.restore_linear(idx)
                except Exception:
                    # Best-effort emergency restore during teardown; unmount guard follows.
                    pass

    @staticmethod
    def _fiemap_first_physical_offset(fd: int) -> int | None:
        """Query Linux FS_IOC_FIEMAP for the physical byte offset of logical offset 0."""
        # struct fiemap (32 bytes) + 1 struct fiemap_extent (56 bytes) = 88 bytes
        buf = bytearray(88)
        struct.pack_into("=QQLLLL", buf, 0, 0, 4096, 0, 0, 1, 0)
        try:
            fcntl.ioctl(fd, FS_IOC_FIEMAP, buf, True)
        except OSError:
            return None
        mapped_extents = struct.unpack_from("=L", buf, 20)[0]
        if mapped_extents < 1:
            return None
        logical, physical, length, flags = struct.unpack_from("=QQQ", buf, 32)[:3] + (
            struct.unpack_from("=L", buf, 32 + 40)[0],
        )
        bad_flags = FIEMAP_EXTENT_UNKNOWN | FIEMAP_EXTENT_DELALLOC | FIEMAP_EXTENT_UNWRITTEN
        if flags & bad_flags or length == 0:
            return None
        if logical != 0:
            return None
        return int(physical)

    def corrupt_backing_file_shard(
        self,
        drive_index: int,
        shard_path: Path,
        *,
        flip_bytes: int = 32,
    ) -> dict[str, object]:
        """Flip raw bytes of ``shard_path`` directly on the underlying loop image.

        Bypasses XFS VFS write path and evicts kernel page cache so the next read
        on ``shard_path`` pulls the silently corrupted sectors from the block layer.
        """
        handle = self.drives[drive_index]
        if not shard_path.is_file():
            raise FileNotFoundError(f"shard file does not exist: {shard_path}")

        if hasattr(os, "sync"):
            os.sync()

        original_bytes = shard_path.read_bytes()
        if len(original_bytes) < 256:
            raise ValueError(
                f"shard {shard_path} is too small ({len(original_bytes)}B) for safe block bitflip"
            )
        original_sha = sha256_hex(original_bytes)

        probe_offset = min(512, len(original_bytes) // 2)
        if probe_offset + 64 > len(original_bytes):
            probe_offset = 0
        signature = original_bytes[probe_offset : probe_offset + 64]

        physical_hit: int | None = None
        with shard_path.open("rb") as shard_fp:
            fiemap_phys = self._fiemap_first_physical_offset(shard_fp.fileno())
        if fiemap_phys is not None:
            candidate_pos = fiemap_phys + probe_offset
            with handle.image_path.open("rb") as img_fp:
                img_fp.seek(candidate_pos)
                if img_fp.read(64) == signature:
                    physical_hit = candidate_pos

        if physical_hit is None:
            # Scan backing image in 4 MiB chunks for the unique 64-byte shard signature.
            chunk_sz = 4 * MIB
            overlap = 64
            with handle.image_path.open("rb") as img_fp:
                pos = 0
                while True:
                    img_fp.seek(pos)
                    chunk = img_fp.read(chunk_sz + overlap)
                    if not chunk:
                        break
                    idx = chunk.find(signature)
                    if idx != -1:
                        physical_hit = pos + idx
                        break
                    if len(chunk) <= chunk_sz:
                        break
                    pos += chunk_sz

        if physical_hit is None:
            raise RuntimeError(
                f"could not locate physical extent of {shard_path} inside {handle.image_path}"
            )

        actual_flip_len = max(1, min(flip_bytes, 64))
        with handle.image_path.open("r+b") as img_fp:
            img_fp.seek(physical_hit)
            before_slice = img_fp.read(actual_flip_len)
            mutated_slice = bytes(b ^ 0xFF for b in before_slice)
            img_fp.seek(physical_hit)
            img_fp.write(mutated_slice)
            img_fp.flush()
            os.fsync(img_fp.fileno())

        self.evict_page_cache(shard_path)
        return {
            "drive_index": drive_index,
            "dm_name": handle.dm_name,
            "shard_path": str(shard_path),
            "image_path": str(handle.image_path),
            "physical_offset": physical_hit,
            "flipped_bytes": actual_flip_len,
            "original_shard_sha256": original_sha,
        }

    def evict_page_cache(self, target_file: Path | None = None) -> None:
        """Flush dirty buffers and evict clean page-cache pages on Linux."""
        if hasattr(os, "sync"):
            os.sync()
        if target_file is not None and target_file.is_file():
            if hasattr(os, "posix_fadvise") and hasattr(os, "POSIX_FADV_DONTNEED"):
                fd = os.open(target_file, os.O_RDONLY)
                try:
                    os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
                except OSError:
                    pass
                finally:
                    os.close(fd)
        drop_caches = Path("/proc/sys/vm/drop_caches")
        if self.platform_name.startswith("linux") and self.euid == 0 and drop_caches.exists():
            try:
                drop_caches.write_text("3\n", encoding="utf-8")
            except OSError:
                pass
        for hook in self._page_cache_evict_hooks:
            hook(target_file)

    def teardown(self) -> list[str]:
        """Restore linear tables and tear down mounts, dm targets, and loops in reverse order."""
        if self._torn_down:
            return []
        self._torn_down = True
        errors: list[str] = []

        for hook in reversed(self._before_umount_hooks):
            try:
                hook()
            except Exception as exc:
                errors.append(f"before_umount_hook: {exc}")

        # Always restore linear targets BEFORE umount so XFS log flush never hangs on faulted I/O.
        self.restore_all_linear()

        for handle in reversed(self.drives):
            if handle.mounted:
                unmounted = False
                for _ in range(3):
                    res = self.runner.run(
                        ["umount", str(handle.mount_path)], timeout=20.0, check=False
                    )
                    if res.returncode == 0:
                        unmounted = True
                        break
                    time.sleep(0.2)
                if not unmounted:
                    lazy = self.runner.run(
                        ["umount", "-l", str(handle.mount_path)], timeout=15.0, check=False
                    )
                    if lazy.returncode != 0:
                        errors.append(
                            f"umount failed for {handle.mount_path}: {lazy.stderr.strip()}"
                        )
                handle.mounted = False

            if handle.dm_created:
                res = self.runner.run(
                    ["dmsetup", "remove", "--retry", handle.dm_name],
                    timeout=20.0,
                    check=False,
                )
                if res.returncode != 0:
                    errors.append(
                        f"dmsetup remove failed for {handle.dm_name}: {res.stderr.strip()}"
                    )
                handle.dm_created = False
                handle.active_target = "removed"

            if handle.loop_dev:
                res = self.runner.run(
                    ["losetup", "-d", handle.loop_dev], timeout=15.0, check=False
                )
                if res.returncode != 0:
                    errors.append(
                        f"losetup -d failed for {handle.loop_dev}: {res.stderr.strip()}"
                    )
                handle.loop_dev = None

            if self.cleanup_backing_files and handle.image_path.exists():
                try:
                    handle.image_path.unlink()
                except OSError as exc:
                    errors.append(f"unlink failed for {handle.image_path}: {exc}")

        self._disarm_watchdog()
        return errors

    def __enter__(self) -> DmBlockFaultDriver:
        self.provision()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.teardown()


# ---------------------------------------------------------------------------
# Stdlib SigV4 S3 + Admin v3 Client
# ---------------------------------------------------------------------------


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _uri_encode(text: str, *, encode_slash: bool) -> str:
    safe = "-._~" + ("" if encode_slash else "/")
    return urllib.parse.quote(text, safe=safe)


def _canonical_query(query: str) -> str:
    if not query:
        return ""
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    encoded = sorted(
        (_uri_encode(k, encode_slash=True), _uri_encode(v, encode_slash=True))
        for k, v in pairs
    )
    return "&".join(f"{k}={v}" for k, v in encoded)


def build_sigv4_headers(
    method: str,
    host: str,
    path: str,
    query: str,
    extra_headers: dict[str, str] | None,
    payload_sha256: str,
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
    service: str = "s3",
    now: datetime | None = None,
) -> dict[str, str]:
    ts = now or datetime.now(timezone.utc)
    amz_date = ts.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = ts.strftime("%Y%m%d")
    headers: dict[str, str] = {
        "host": host,
        "x-amz-content-sha256": payload_sha256,
        "x-amz-date": amz_date,
    }
    if extra_headers:
        for k, v in extra_headers.items():
            headers[k.lower()] = str(v)

    sorted_names = sorted(headers.keys())
    signed_headers = ";".join(sorted_names)
    canonical_headers = "".join(
        f"{name}:{' '.join(headers[name].split())}\n" for name in sorted_names
    )
    canonical_request = "\n".join(
        [
            method.upper(),
            _uri_encode(path, encode_slash=False),
            _canonical_query(query),
            canonical_headers,
            signed_headers,
            payload_sha256,
        ]
    )
    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            sha256_hex(canonical_request.encode("utf-8")),
        ]
    )
    signing_key = _hmac_sha256(
        _hmac_sha256(
            _hmac_sha256(_hmac_sha256(f"AWS4{secret_key}".encode("utf-8"), date_stamp), region),
            service,
        ),
        "aws4_request",
    )
    signature = hmac.new(
        signing_key, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    headers["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return headers


@dataclass
class HttpResponseData:
    status: int
    headers: dict[str, str]
    body: bytes
    latency_ms: float


class ChaosTargetClient(Protocol):
    """Protocol implemented by live RustFS HTTP client and unit-test simulators."""

    def health_ready(self, timeout: float = 3.0) -> tuple[int, float]: ...

    def count_process_threads(self) -> int | None: ...

    def create_bucket(self, bucket: str) -> int: ...

    def put_object(self, bucket: str, key: str, data: bytes) -> HttpResponseData: ...

    def get_object(self, bucket: str, key: str) -> HttpResponseData: ...

    def delete_object(self, bucket: str, key: str) -> HttpResponseData: ...

    def multipart_put_object(
        self, bucket: str, key: str, parts: Sequence[bytes]
    ) -> HttpResponseData: ...

    def run_deep_heal(self, bucket: str, timeout_sec: float = 120.0) -> dict[str, object]: ...


class HttpS3ChaosClient:
    """Thread-safe stdlib HTTP/HTTPS S3 + RustFS Admin v3 client."""

    def __init__(
        self,
        endpoint: str,
        access_key: str,
        secret_key: str,
        *,
        region: str = "us-east-1",
        ca_bundle: Path | None = None,
        request_timeout: float = 30.0,
        server_pid: int | None = None,
    ) -> None:
        parsed = urllib.parse.urlsplit(endpoint)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"invalid S3 endpoint URL: {endpoint!r}")
        self.endpoint = endpoint.rstrip("/")
        self.scheme = parsed.scheme
        self.hostname = parsed.hostname
        self.port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.host_header = parsed.netloc
        self.access_key = access_key
        self.secret_key = secret_key
        self.region = region
        self.request_timeout = request_timeout
        self.server_pid = server_pid
        self.ssl_context: ssl.SSLContext | None = None
        if self.scheme == "https":
            ctx = ssl.create_default_context(
                cafile=str(ca_bundle) if ca_bundle is not None else None
            )
            self.ssl_context = ctx

    def _open_conn(self, timeout: float) -> HTTPConnection | HTTPSConnection:
        if self.scheme == "https":
            return HTTPSConnection(
                self.hostname, self.port, timeout=timeout, context=self.ssl_context
            )
        return HTTPConnection(self.hostname, self.port, timeout=timeout)

    def signed_request(
        self,
        method: str,
        path: str,
        *,
        query: str = "",
        body: bytes = b"",
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> HttpResponseData:
        payload_hash = sha256_hex(body)
        extra = dict(headers or {})
        extra["content-length"] = str(len(body))
        wire_headers = build_sigv4_headers(
            method,
            self.host_header,
            path,
            query,
            extra,
            payload_hash,
            self.access_key,
            self.secret_key,
            region=self.region,
        )
        encoded_path = _uri_encode(path, encode_slash=False)
        target = f"{encoded_path}?{_canonical_query(query)}" if query else encoded_path
        t0 = time.monotonic()
        with closing(self._open_conn(timeout or self.request_timeout)) as conn:
            conn.request(method.upper(), target, body=body, headers=wire_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            status = resp.status
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return HttpResponseData(
            status=status, headers=resp_headers, body=resp_body, latency_ms=elapsed_ms
        )

    def health_ready(self, timeout: float = 3.0) -> tuple[int, float]:
        t0 = time.monotonic()
        with closing(self._open_conn(timeout)) as conn:
            conn.request("GET", "/health/ready")
            resp = conn.getresponse()
            resp.read()
            status = resp.status
        return status, (time.monotonic() - t0) * 1000.0

    def count_process_threads(self) -> int | None:
        if self.server_pid is None:
            return None
        task_dir = Path(f"/proc/{self.server_pid}/task")
        if not task_dir.is_dir():
            return None
        try:
            return len(os.listdir(task_dir))
        except OSError:
            return None

    def create_bucket(self, bucket: str) -> int:
        resp = self.signed_request("PUT", f"/{bucket}")
        if resp.status not in (200, 409):
            raise RuntimeError(
                f"CreateBucket {bucket} failed with HTTP {resp.status}: {resp.body[:200]!r}"
            )
        return resp.status

    def put_object(self, bucket: str, key: str, data: bytes) -> HttpResponseData:
        return self.signed_request("PUT", f"/{bucket}/{key}", body=data)

    def get_object(self, bucket: str, key: str) -> HttpResponseData:
        return self.signed_request("GET", f"/{bucket}/{key}")

    def delete_object(self, bucket: str, key: str) -> HttpResponseData:
        return self.signed_request("DELETE", f"/{bucket}/{key}")

    def multipart_put_object(
        self, bucket: str, key: str, parts: Sequence[bytes]
    ) -> HttpResponseData:
        t0 = time.monotonic()
        init_resp = self.signed_request("POST", f"/{bucket}/{key}", query="uploads=")
        if init_resp.status != 200:
            return init_resp
        root = ET.fromstring(init_resp.body)
        upload_id = ""
        for elem in root.iter():
            if elem.tag.endswith("UploadId") and elem.text:
                upload_id = elem.text.strip()
                break
        if not upload_id:
            return HttpResponseData(500, init_resp.headers, b"missing UploadId", init_resp.latency_ms)

        etags: list[tuple[int, str]] = []
        for idx, part_bytes in enumerate(parts, start=1):
            p_resp = self.signed_request(
                "PUT",
                f"/{bucket}/{key}",
                query=f"partNumber={idx}&uploadId={urllib.parse.quote(upload_id, safe='')}",
                body=part_bytes,
            )
            if p_resp.status != 200:
                self.signed_request(
                    "DELETE",
                    f"/{bucket}/{key}",
                    query=f"uploadId={urllib.parse.quote(upload_id, safe='')}",
                )
                return p_resp
            etags.append((idx, p_resp.headers.get("etag", "")))

        xml_parts = ["<CompleteMultipartUpload>"]
        for p_num, etag in etags:
            xml_parts.append(
                f"<Part><PartNumber>{p_num}</PartNumber><ETag>{etag}</ETag></Part>"
            )
        xml_parts.append("</CompleteMultipartUpload>")
        comp_body = "".join(xml_parts).encode("utf-8")
        comp_resp = self.signed_request(
            "POST",
            f"/{bucket}/{key}",
            query=f"uploadId={urllib.parse.quote(upload_id, safe='')}",
            body=comp_body,
            headers={"content-type": "application/xml"},
        )
        total_ms = (time.monotonic() - t0) * 1000.0
        return HttpResponseData(comp_resp.status, comp_resp.headers, comp_resp.body, total_ms)

    def run_deep_heal(self, bucket: str, timeout_sec: float = 120.0) -> dict[str, object]:
        heal_opts = json.dumps(
            {
                "recursive": True,
                "scanMode": 2,
                "updateParity": True,
                "dryRun": False,
                "remove": False,
                "recreate": False,
            }
        ).encode("utf-8")
        start_resp = self.signed_request(
            "POST",
            f"/rustfs/admin/v3/heal/{bucket}",
            body=heal_opts,
            headers={"content-type": "application/json"},
        )
        if start_resp.status != 200:
            # Fallback to root heal endpoint if bucket-scoped start returns 404 on a build
            start_resp = self.signed_request(
                "POST",
                "/rustfs/admin/v3/heal/",
                body=heal_opts,
                headers={"content-type": "application/json"},
            )
        if start_resp.status != 200:
            raise RuntimeError(
                f"Admin v3 heal start failed (HTTP {start_resp.status}): "
                f"{start_resp.body.decode('utf-8', errors='replace')}"
            )
        payload = json.loads(start_resp.body.decode("utf-8") or "{}")
        token = str(payload.get("clientToken") or "")
        if not token:
            return {"summary": "finished", "objectsFailed": 0, "raw": payload}

        deadline = time.monotonic() + timeout_sec
        last_data: dict[str, object] = {}
        while time.monotonic() < deadline:
            poll_resp = self.signed_request(
                "POST",
                f"/rustfs/admin/v3/heal/{bucket}",
                query=f"clientToken={urllib.parse.quote(token, safe='')}",
            )
            if poll_resp.status == 404:
                poll_resp = self.signed_request(
                    "POST",
                    "/rustfs/admin/v3/heal/",
                    query=f"clientToken={urllib.parse.quote(token, safe='')}",
                )
            if poll_resp.status == 200 and poll_resp.body:
                last_data = json.loads(poll_resp.body.decode("utf-8"))
                summary = str(last_data.get("summary") or "running").lower()
                progress = last_data.get("progress")
                failed = 0
                healed = 0
                scanned = 0
                if isinstance(progress, dict):
                    failed = int(
                        progress.get("objectsFailed", progress.get("objects_failed", 0)) or 0
                    )
                    healed = int(
                        progress.get("objectsHealed", progress.get("objects_healed", 0)) or 0
                    )
                    scanned = int(
                        progress.get("objectsScanned", progress.get("objects_scanned", 0)) or 0
                    )
                if failed > 0 or any(
                    bad in summary for bad in ("fail", "error", "stopped", "cancel")
                ):
                    return {
                        "summary": summary,
                        "objectsFailed": failed,
                        "objectsHealed": healed,
                        "objectsScanned": scanned,
                        "raw": last_data,
                    }
                if summary in ("finished", "completed", "success", "done"):
                    return {
                        "summary": summary,
                        "objectsFailed": failed,
                        "objectsHealed": healed,
                        "objectsScanned": scanned,
                        "raw": last_data,
                    }
            time.sleep(0.5)
        raise TimeoutError(f"Admin v3 heal timed out after {timeout_sec}s (last={last_data})")


# ---------------------------------------------------------------------------
# Gray-Failure Case Suite (GRAY-101 .. GRAY-104)
# ---------------------------------------------------------------------------


@dataclass
class GraySuiteThresholds:
    workers: int = 16
    ops_per_phase: int = 32
    object_size_bytes: int = 64 * KIB
    bitrot_object_size_bytes: int = 1024 * KIB + 4096
    slow_drive_delay_ms: int = 800
    max_gray101_p99_ms: float = 2500.0
    max_gray101_p99_ratio: float = 12.0
    hung_drive_delay_ms: int = 10_000
    max_ready_latency_ms: float = 2000.0
    max_tokio_threads: int = 384
    max_recovery_p99_ms: float = 1200.0
    flakey_up_s: int = 2
    flakey_down_s: int = 3
    flakey_feature: str = "error_writes"


@dataclass
class GrayCaseResult:
    case_id: str
    title: str
    status: str
    duration_ms: float
    detail: str
    metrics: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "case_id": self.case_id,
            "title": self.title,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 2),
            "detail": self.detail,
            "metrics": self.metrics,
        }


def _run_concurrent_put_get_workload(
    client: ChaosTargetClient,
    bucket: str,
    prefix: str,
    *,
    workers: int,
    total_ops: int,
    payload_size: int,
) -> dict[str, object]:
    latencies_ms: list[float] = []
    errors_5xx = 0
    other_errors = 0
    corrupted_reads = 0
    lock = threading.Lock()
    t_start = time.monotonic()

    def worker_op(op_idx: int) -> None:
        nonlocal errors_5xx, other_errors, corrupted_reads
        key = f"{prefix}/obj-{op_idx:04d}.bin"
        expected = deterministic_bytes(f"{prefix}-{op_idx}", payload_size)
        expected_sha = sha256_hex(expected)
        try:
            put_r = client.put_object(bucket, key, expected)
        except Exception:
            with lock:
                other_errors += 1
            return

        with lock:
            latencies_ms.append(put_r.latency_ms)
            if put_r.status >= 500:
                errors_5xx += 1
                return
            if put_r.status != 200:
                other_errors += 1
                return

        try:
            get_r = client.get_object(bucket, key)
        except Exception:
            with lock:
                other_errors += 1
            return

        with lock:
            latencies_ms.append(get_r.latency_ms)
            if get_r.status >= 500:
                errors_5xx += 1
            elif get_r.status != 200:
                other_errors += 1
            elif sha256_hex(get_r.body) != expected_sha:
                corrupted_reads += 1

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [pool.submit(worker_op, i) for i in range(total_ops)]
        for fut in as_completed(futures):
            fut.result()

    elapsed_s = max(1e-6, time.monotonic() - t_start)
    return {
        "samples": len(latencies_ms),
        "p50_ms": round(percentile(latencies_ms, 50.0), 2),
        "p95_ms": round(percentile(latencies_ms, 95.0), 2),
        "p99_ms": round(percentile(latencies_ms, 99.0), 2),
        "throughput_ops_sec": round(len(latencies_ms) / elapsed_s, 2),
        "errors_5xx": errors_5xx,
        "other_errors": other_errors,
        "corrupted_reads": corrupted_reads,
    }


def scan_physical_xl_meta_health(
    drives: Sequence[DmDriveHandle],
    bucket: str,
    acked_keys: Iterable[str],
) -> dict[str, object]:
    """Audit mounted drives for torn/corrupt xl.meta, residue backups, and convergence."""
    corrupt_meta_files: list[str] = []
    stranded_backups: list[str] = []
    non_converged_keys: list[str] = []

    for drv in drives:
        bucket_root = drv.data_path / bucket
        if not bucket_root.exists():
            continue
        for path in bucket_root.rglob("*"):
            if path.name == "xl.meta.bkp" or path.name == "rustfs_inline_rb":
                stranded_backups.append(str(path))
            elif path.is_file() and path.name == "xl.meta":
                try:
                    raw = path.read_bytes()
                except OSError as exc:
                    corrupt_meta_files.append(f"{path}: {exc}")
                    continue
                if len(raw) < 8 or not raw.startswith(XL_META_MAGIC):
                    corrupt_meta_files.append(
                        f"{path}: invalid header/size (len={len(raw)}, head={raw[:4]!r})"
                    )

    for key in sorted(acked_keys):
        present_drives = 0
        shard_sizes: list[int] = []
        for drv in drives:
            obj_dir = drv.data_path / bucket / key
            meta_file = obj_dir / "xl.meta"
            if meta_file.is_file():
                present_drives += 1
                for part_file in obj_dir.rglob("part.1"):
                    if part_file.is_file():
                        shard_sizes.append(part_file.stat().st_size)
        if present_drives != len(drives):
            non_converged_keys.append(
                f"{key} (xl.meta on {present_drives}/{len(drives)} drives)"
            )
        elif shard_sizes and len(set(shard_sizes)) > 1:
            non_converged_keys.append(f"{key} (divergent shard sizes={shard_sizes})")

    return {
        "corrupt_xl_meta": corrupt_meta_files,
        "stranded_backups": stranded_backups,
        "non_converged_keys": non_converged_keys,
    }


class GrayFailureChaosSuite:
    """Executes GRAY-101..GRAY-104 against a provisioned DmBlockFaultDriver + RustFS."""

    def __init__(
        self,
        driver: DmBlockFaultDriver,
        client: ChaosTargetClient,
        *,
        thresholds: GraySuiteThresholds | None = None,
    ) -> None:
        self.driver = driver
        self.client = client
        self.thresholds = thresholds or GraySuiteThresholds()
        self.parity = default_ec_parity(driver.drive_count)

    def run_cases(
        self, selected_cases: Sequence[str] | None = None
    ) -> list[GrayCaseResult]:
        wanted = tuple(selected_cases) if selected_cases else ALL_GRAY_CASES
        dispatch: dict[str, Callable[[], GrayCaseResult]] = {
            "GRAY-101": self.run_gray_101,
            "GRAY-102": self.run_gray_102,
            "GRAY-103": self.run_gray_103,
            "GRAY-104": self.run_gray_104,
        }
        results: list[GrayCaseResult] = []
        for case_id in wanted:
            if case_id not in dispatch:
                raise ValueError(f"unknown gray-failure case ID: {case_id!r}")
            results.append(dispatch[case_id]())
        return results

    def run_gray_101(self) -> GrayCaseResult:
        """GRAY-101: Single Slow Drive Tail-Latency Isolation (dm-delay 800ms)."""
        title = "Single Slow Drive Tail-Latency Isolation (dm-delay 800ms)"
        t0 = time.monotonic()
        bucket = "gray-101-tail-latency"
        try:
            self.client.create_bucket(bucket)
            baseline = _run_concurrent_put_get_workload(
                self.client,
                bucket,
                "baseline",
                workers=self.thresholds.workers,
                total_ops=self.thresholds.ops_per_phase,
                payload_size=self.thresholds.object_size_bytes,
            )
            delay_table = self.driver.inject_delay(
                0,
                self.thresholds.slow_drive_delay_ms,
                self.thresholds.slow_drive_delay_ms,
            )
            try:
                gray = _run_concurrent_put_get_workload(
                    self.client,
                    bucket,
                    "gray-800ms",
                    workers=self.thresholds.workers,
                    total_ops=self.thresholds.ops_per_phase,
                    payload_size=self.thresholds.object_size_bytes,
                )
            finally:
                self.driver.restore_linear(0)

            base_p99 = max(float(baseline["p99_ms"]), 10.0)
            gray_p99 = float(gray["p99_ms"])
            degradation_ratio = round(gray_p99 / base_p99, 2)

            failures: list[str] = []
            if int(gray["errors_5xx"]) > 0 or int(gray["other_errors"]) > 0:
                failures.append(
                    f"unexpected S3 errors under slow drive "
                    f"(5xx={gray['errors_5xx']}, other={gray['other_errors']})"
                )
            if int(gray["corrupted_reads"]) > 0:
                failures.append(f"corrupted SHA-256 reads={gray['corrupted_reads']}")
            if gray_p99 > self.thresholds.max_gray101_p99_ms:
                failures.append(
                    f"P99 {gray_p99:.1f}ms breached SLA ceiling "
                    f"{self.thresholds.max_gray101_p99_ms:.1f}ms"
                )
            if (
                gray_p99 > 250.0
                and degradation_ratio > self.thresholds.max_gray101_p99_ratio
            ):
                failures.append(
                    f"P99 degradation ratio {degradation_ratio:.2f}x exceeded "
                    f"{self.thresholds.max_gray101_p99_ratio:.2f}x"
                )

            metrics: dict[str, object] = {
                "delay_table": delay_table,
                "baseline": baseline,
                "gray_fault": gray,
                "p99_degradation_ratio": degradation_ratio,
            }
            status = "FAIL" if failures else "PASS"
            detail = (
                "; ".join(failures)
                if failures
                else (
                    f"0 5xx, 0 corrupt reads; baseline P99={baseline['p99_ms']}ms -> "
                    f"gray P99={gray['p99_ms']}ms ({degradation_ratio}x)"
                )
            )
            return GrayCaseResult(
                "GRAY-101", title, status, (time.monotonic() - t0) * 1000.0, detail, metrics
            )
        except Exception as exc:
            self.driver.restore_all_linear()
            return GrayCaseResult(
                "GRAY-101",
                title,
                "FAIL",
                (time.monotonic() - t0) * 1000.0,
                f"exception: {exc}",
            )

    def run_gray_102(self) -> GrayCaseResult:
        """GRAY-102: Severe 10s Hung-Drive Tokio Blocking-Pool Starvation Guard."""
        title = "Severe 10s Hung-Drive Tokio Blocking-Pool Starvation Guard"
        t0 = time.monotonic()
        bucket = "gray-102-hung-drive"
        try:
            self.client.create_bucket(bucket)
            baseline_threads = self.client.count_process_threads()
            ready_status_pre, ready_ms_pre = self.client.health_ready()

            delay_table = self.driver.inject_delay(
                0,
                self.thresholds.hung_drive_delay_ms,
                self.thresholds.hung_drive_delay_ms,
            )
            ready_statuses: list[int] = [ready_status_pre]
            ready_latencies_ms: list[float] = [ready_ms_pre]
            thread_samples: list[int] = (
                [baseline_threads] if baseline_threads is not None else []
            )

            try:
                stop_probe = threading.Event()

                def health_sampler() -> None:
                    while not stop_probe.is_set():
                        try:
                            st, lat = self.client.health_ready(timeout=3.0)
                            ready_statuses.append(st)
                            ready_latencies_ms.append(lat)
                        except Exception:
                            ready_statuses.append(599)
                            ready_latencies_ms.append(3000.0)
                        th = self.client.count_process_threads()
                        if th is not None:
                            thread_samples.append(th)
                        stop_probe.wait(0.05)

                sampler_thread = threading.Thread(target=health_sampler, daemon=True)
                sampler_thread.start()
                try:
                    under_stall = _run_concurrent_put_get_workload(
                        self.client,
                        bucket,
                        "stall-10s",
                        workers=min(8, self.thresholds.workers),
                        total_ops=max(8, self.thresholds.ops_per_phase // 2),
                        payload_size=self.thresholds.object_size_bytes,
                    )
                    st_now, lat_now = self.client.health_ready(timeout=3.0)
                    ready_statuses.append(st_now)
                    ready_latencies_ms.append(lat_now)
                    th_now = self.client.count_process_threads()
                    if th_now is not None:
                        thread_samples.append(th_now)
                finally:
                    stop_probe.set()
                    sampler_thread.join(timeout=5.0)
            finally:
                self.driver.restore_linear(0)

            recovery = _run_concurrent_put_get_workload(
                self.client,
                bucket,
                "post-restore",
                workers=min(8, self.thresholds.workers),
                total_ops=8,
                payload_size=self.thresholds.object_size_bytes,
            )

            max_ready_ms = max(ready_latencies_ms) if ready_latencies_ms else 0.0
            peak_threads = max(thread_samples) if thread_samples else 0
            bad_ready = [code for code in ready_statuses if code != 200]

            failures: list[str] = []
            if bad_ready:
                failures.append(f"/health/ready returned non-200 statuses: {bad_ready}")
            if max_ready_ms > self.thresholds.max_ready_latency_ms:
                failures.append(
                    f"/health/ready latency {max_ready_ms:.1f}ms exceeded "
                    f"{self.thresholds.max_ready_latency_ms:.1f}ms (Tokio reactor starved)"
                )
            if thread_samples and peak_threads > self.thresholds.max_tokio_threads:
                failures.append(
                    f"/proc/<pid>/task thread count {peak_threads} exceeded "
                    f"bound {self.thresholds.max_tokio_threads}"
                )
            if int(under_stall["errors_5xx"]) > 0 or int(under_stall["corrupted_reads"]) > 0:
                failures.append(
                    f"stall workload failed (5xx={under_stall['errors_5xx']}, "
                    f"corrupt={under_stall['corrupted_reads']})"
                )
            if (
                int(recovery["errors_5xx"]) > 0
                or float(recovery["p99_ms"]) > self.thresholds.max_recovery_p99_ms
            ):
                failures.append(
                    f"post-restore recovery degraded (P99={recovery['p99_ms']}ms, "
                    f"5xx={recovery['errors_5xx']})"
                )

            metrics = {
                "delay_table": delay_table,
                "baseline_threads": baseline_threads,
                "peak_threads": peak_threads if thread_samples else None,
                "max_ready_latency_ms": round(max_ready_ms, 2),
                "under_stall": under_stall,
                "recovery": recovery,
            }
            status = "FAIL" if failures else "PASS"
            detail = (
                "; ".join(failures)
                if failures
                else (
                    f"/health/ready max={max_ready_ms:.1f}ms, peak_threads="
                    f"{peak_threads if thread_samples else 'n/a'}, "
                    f"recovery P99={recovery['p99_ms']}ms"
                )
            )
            return GrayCaseResult(
                "GRAY-102", title, status, (time.monotonic() - t0) * 1000.0, detail, metrics
            )
        except Exception as exc:
            self.driver.restore_all_linear()
            return GrayCaseResult(
                "GRAY-102",
                title,
                "FAIL",
                (time.monotonic() - t0) * 1000.0,
                f"exception: {exc}",
            )

    def run_gray_103(self) -> GrayCaseResult:
        """GRAY-103: Fsyncgate / Intermittent Write EIO (dm-flakey) + Admin Heal."""
        title = "Fsyncgate Intermittent Write EIO (dm-flakey) + Admin v3 Heal"
        t0 = time.monotonic()
        bucket = "gray-103-fsyncgate"
        try:
            self.client.create_bucket(bucket)
            # Fault up to (write_quorum_tolerance) drives; for 4 drives EC:2 write quorum is 3 -> 1 drive;
            # for 8..16 drives EC:4 write quorum allows faulting 2 drives concurrently.
            fault_drive_count = 1 if self.driver.drive_count < 8 else min(2, self.parity - 1)
            flakey_tables: list[str] = []
            for d_idx in range(fault_drive_count):
                tbl = self.driver.inject_flakey(
                    d_idx,
                    up_interval_s=self.thresholds.flakey_up_s,
                    down_interval_s=self.thresholds.flakey_down_s,
                    feature=self.thresholds.flakey_feature,
                )
                flakey_tables.append(tbl)

            acked_writes: dict[str, str] = {}
            acked_deletes: set[str] = set()
            unacked_write_rejections = 0
            lock = threading.Lock()

            try:
                def fsyncgate_worker(idx: int) -> None:
                    nonlocal unacked_write_rejections
                    if idx % 4 == 3:
                        # Multipart upload path
                        mp_key = f"mp/item-{idx:03d}.bin"
                        p1 = deterministic_bytes(f"mp1-{idx}", 5 * MIB)
                        p2 = deterministic_bytes(f"mp2-{idx}", 64 * KIB)
                        resp = self.client.multipart_put_object(bucket, mp_key, [p1, p2])
                        with lock:
                            if resp.status == 200:
                                acked_writes[mp_key] = sha256_hex(p1 + p2)
                            else:
                                unacked_write_rejections += 1
                    elif idx % 3 == 2:
                        # Put then Delete lifecycle
                        del_key = f"del/item-{idx:03d}.bin"
                        payload = deterministic_bytes(f"del-{idx}", self.thresholds.object_size_bytes)
                        p_resp = self.client.put_object(bucket, del_key, payload)
                        if p_resp.status == 200:
                            d_resp = self.client.delete_object(bucket, del_key)
                            with lock:
                                if d_resp.status in (200, 204):
                                    acked_deletes.add(del_key)
                                else:
                                    acked_writes[del_key] = sha256_hex(payload)
                        else:
                            with lock:
                                unacked_write_rejections += 1
                    else:
                        put_key = f"put/item-{idx:03d}.bin"
                        payload = deterministic_bytes(f"put-{idx}", self.thresholds.object_size_bytes)
                        resp = self.client.put_object(bucket, put_key, payload)
                        with lock:
                            if resp.status == 200:
                                acked_writes[put_key] = sha256_hex(payload)
                            else:
                                unacked_write_rejections += 1

                with ThreadPoolExecutor(max_workers=min(12, self.thresholds.workers)) as pool:
                    futs = [pool.submit(fsyncgate_worker, i) for i in range(20)]
                    for fut in as_completed(futs):
                        fut.result()
            finally:
                for d_idx in range(fault_drive_count):
                    self.driver.restore_linear(d_idx)

            heal_report = self.client.run_deep_heal(bucket)

            lost_or_corrupt_acked: list[str] = []
            for key, expected_sha in sorted(acked_writes.items()):
                got = self.client.get_object(bucket, key)
                if got.status != 200:
                    lost_or_corrupt_acked.append(f"{key}: HTTP {got.status} (lost acked write!)")
                elif sha256_hex(got.body) != expected_sha:
                    lost_or_corrupt_acked.append(f"{key}: SHA-256 mismatch")

            resurrected_deletes: list[str] = []
            for del_key in sorted(acked_deletes):
                got = self.client.get_object(bucket, del_key)
                if got.status != 404:
                    resurrected_deletes.append(f"{del_key}: expected 404, got {got.status}")

            phys_audit = scan_physical_xl_meta_health(
                self.driver.drives, bucket, acked_writes.keys()
            )

            failures: list[str] = []
            if not acked_writes:
                failures.append("zero writes succeeded during GRAY-103 workload")
            if int(heal_report.get("objectsFailed", 0) or 0) > 0:
                failures.append(f"Admin v3 heal reported failed objects: {heal_report}")
            if lost_or_corrupt_acked:
                failures.append(
                    f"acknowledged write durability violated: {lost_or_corrupt_acked[:5]}"
                )
            if resurrected_deletes:
                failures.append(f"deleted objects resurrected: {resurrected_deletes[:5]}")
            if phys_audit["corrupt_xl_meta"]:
                failures.append(f"torn/corrupt xl.meta files: {phys_audit['corrupt_xl_meta'][:3]}")
            if phys_audit["stranded_backups"]:
                failures.append(f"stranded heal backup residue: {phys_audit['stranded_backups'][:3]}")
            if phys_audit["non_converged_keys"]:
                failures.append(
                    f"physical shards failed to converge across drives: "
                    f"{phys_audit['non_converged_keys'][:3]}"
                )

            metrics = {
                "flakey_tables": flakey_tables,
                "faulted_drives": fault_drive_count,
                "acknowledged_writes": len(acked_writes),
                "acknowledged_deletes": len(acked_deletes),
                "unacked_write_rejections": unacked_write_rejections,
                "heal_report": heal_report,
                "physical_audit": phys_audit,
            }
            status = "FAIL" if failures else "PASS"
            detail = (
                "; ".join(failures)
                if failures
                else (
                    f"{len(acked_writes)} acked writes & {len(acked_deletes)} deletes "
                    f"100% intact; 0 torn xl.meta; physical shards converged"
                )
            )
            return GrayCaseResult(
                "GRAY-103", title, status, (time.monotonic() - t0) * 1000.0, detail, metrics
            )
        except Exception as exc:
            self.driver.restore_all_linear()
            return GrayCaseResult(
                "GRAY-103",
                title,
                "FAIL",
                (time.monotonic() - t0) * 1000.0,
                f"exception: {exc}",
            )

    def run_gray_104(self) -> GrayCaseResult:
        """GRAY-104: Silent Block-Layer Byte Corruption + Page-Cache Flush + Online Heal."""
        title = "Block-Layer Silent Byte Corruption + HighwayHash Read Reconstruction + Heal"
        t0 = time.monotonic()
        bucket = "gray-104-silent-bitrot"
        try:
            self.client.create_bucket(bucket)
            # Write drive_count objects so hash placement guarantees drive 0 holds both
            # data shards (exercising read-path reconstruction) and parity shards.
            object_count = min(8, max(4, self.driver.drive_count))
            expected_objects: dict[str, str] = {}
            for idx in range(object_count):
                key = f"bitrot/stripe-{idx:02d}.bin"
                payload = deterministic_bytes(
                    f"gray104-{idx}", self.thresholds.bitrot_object_size_bytes
                )
                resp = self.client.put_object(bucket, key, payload)
                if resp.status != 200:
                    raise RuntimeError(f"seed PutObject {key} failed with HTTP {resp.status}")
                expected_objects[key] = sha256_hex(payload)

            corrupted_shards: list[dict[str, object]] = []
            drive0 = self.driver.drives[0]
            for key in sorted(expected_objects):
                obj_dir = drive0.data_path / bucket / key
                parts = sorted(obj_dir.rglob("part.1"))
                if not parts:
                    raise RuntimeError(
                        f"expected external shard part.1 under {obj_dir} for >1MiB object"
                    )
                shard_file = parts[0]
                receipt = self.driver.corrupt_backing_file_shard(0, shard_file, flip_bytes=32)
                post_flip_sha = sha256_hex(shard_file.read_bytes())
                receipt["corrupted_shard_sha256"] = post_flip_sha
                corrupted_shards.append(receipt)

            failures: list[str] = []
            for rec in corrupted_shards:
                if rec["corrupted_shard_sha256"] == rec["original_shard_sha256"]:
                    failures.append(
                        f"backing-file corruption did not surface after page-cache flush: "
                        f"{rec['shard_path']}"
                    )

            # Verify online S3 GET transparently detects bitrot via HighwayHash and reconstructs.
            read_mismatches: list[str] = []
            for key, exp_sha in sorted(expected_objects.items()):
                got = self.client.get_object(bucket, key)
                if got.status != 200:
                    read_mismatches.append(f"{key}: HTTP {got.status}")
                elif sha256_hex(got.body) != exp_sha:
                    read_mismatches.append(f"{key}: silent bitrot leaked to S3 GET!")
            if read_mismatches:
                failures.append(f"online GET reconstruction failed: {read_mismatches}")

            # Trigger Admin v3 Deep Heal and verify physical repair on drive 0.
            heal_report = self.client.run_deep_heal(bucket)
            if int(heal_report.get("objectsFailed", 0) or 0) > 0:
                failures.append(f"Admin v3 deep heal reported failures: {heal_report}")

            unrepaired_shards: list[str] = []
            for rec in corrupted_shards:
                shard_path = Path(str(rec["shard_path"]))
                self.driver.evict_page_cache(shard_path)
                repaired_sha = sha256_hex(shard_path.read_bytes())
                rec["repaired_shard_sha256"] = repaired_sha
                if repaired_sha != rec["original_shard_sha256"]:
                    unrepaired_shards.append(str(shard_path))
            if unrepaired_shards:
                failures.append(
                    f"Admin heal did not physically repair corrupted shards: {unrepaired_shards}"
                )

            # Also expose canonical dm-flakey corrupt_bio_byte table proof in metrics.
            sample_corrupt_table = (
                DmBlockFaultDriver.build_flakey_table(
                    drive0.loop_dev or "/dev/loop0",
                    drive0.sectors,
                    0,
                    1,
                    feature="corrupt_bio_byte",
                    corrupt_spec=(512, "r", 255, 0),
                )
            )

            metrics = {
                "corrupted_shard_count": len(corrupted_shards),
                "corrupted_shards": corrupted_shards,
                "flakey_corrupt_bio_table_template": sample_corrupt_table,
                "heal_report": heal_report,
            }
            status = "FAIL" if failures else "PASS"
            detail = (
                "; ".join(failures)
                if failures
                else (
                    f"{len(corrupted_shards)} raw block-corrupted shards detected via "
                    f"HighwayHash on GET and physically repaired on disk by Deep Heal"
                )
            )
            return GrayCaseResult(
                "GRAY-104", title, status, (time.monotonic() - t0) * 1000.0, detail, metrics
            )
        except Exception as exc:
            return GrayCaseResult(
                "GRAY-104",
                title,
                "FAIL",
                (time.monotonic() - t0) * 1000.0,
                f"exception: {exc}",
            )


# ---------------------------------------------------------------------------
# Local RustFS lifecycle over mounted dm-delay/dm-flakey drives + Reporting
# ---------------------------------------------------------------------------


def _allocate_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def start_rustfs_on_dm_drives(
    rustfs_bin: Path,
    drives: Sequence[DmDriveHandle],
    work_dir: Path,
    *,
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
    startup_timeout_sec: float = 60.0,
) -> tuple[subprocess.Popen[bytes], str]:
    port = _allocate_free_port("127.0.0.1")
    logs_dir = work_dir / "rustfs-logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    volumes = " ".join(str(d.data_path) for d in drives)
    env = {
        **os.environ,
        "RUSTFS_ADDRESS": f"127.0.0.1:{port}",
        "RUSTFS_VOLUMES": volumes,
        "RUSTFS_ACCESS_KEY": access_key,
        "RUSTFS_SECRET_KEY": secret_key,
        "RUSTFS_REGION": region,
        "RUSTFS_CONSOLE_ENABLE": "false",
        "RUSTFS_HEAL_AUTO_HEAL_ENABLE": "false",
        "RUSTFS_UNSAFE_BYPASS_DISK_CHECK": "true",
        "RUSTFS_OBS_LOG_DIRECTORY": str(logs_dir),
        "RUSTFS_OBS_LOGGER_LEVEL": "warn",
    }
    stdout_log = work_dir / "rustfs-server.log"
    log_fp = stdout_log.open("ab")
    try:
        proc = subprocess.Popen(
            [str(rustfs_bin.resolve())],
            env=env,
            cwd=str(work_dir),
            stdin=subprocess.DEVNULL,
            stdout=log_fp,
            stderr=log_fp,
            start_new_session=True,
            close_fds=True,
        )
    finally:
        log_fp.close()

    endpoint = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + startup_timeout_sec
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(
                f"RustFS exited prematurely during startup (rc={proc.returncode})"
            )
        try:
            with closing(HTTPConnection("127.0.0.1", port, timeout=1.5)) as conn:
                conn.request("GET", "/health/ready")
                resp = conn.getresponse()
                resp.read()
                if resp.status == 200:
                    return proc, endpoint
        except OSError:
            pass
        time.sleep(0.25)

    stop_rustfs_process(proc)
    raise TimeoutError(f"RustFS failed to pass /health/ready within {startup_timeout_sec}s")


def stop_rustfs_process(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        proc.terminate()
    try:
        proc.wait(timeout=15.0)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        proc.wait(timeout=5.0)


def write_verdict_and_report(
    verdict_payload: dict[str, object],
    output_json: Path,
    output_md: Path,
) -> None:
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_md.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(
        json.dumps(verdict_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    preflight = verdict_payload.get("capability_preflight")
    preflight_dict = preflight if isinstance(preflight, dict) else {}
    cases = verdict_payload.get("cases")
    case_list = cases if isinstance(cases, list) else []

    lines = [
        "# RustFS Linux Block-Layer Gray-Failure & Fsyncgate Chaos Report",
        "",
        f"- **Verdict**: `{verdict_payload.get('verdict')}`",
        f"- **Overall Passed**: `{verdict_payload.get('overall_passed')}`",
        f"- **Generated At (UTC)**: `{verdict_payload.get('generated_at')}`",
        f"- **Drive Count**: `{verdict_payload.get('drive_count')}`",
        f"- **Filesystem**: `{verdict_payload.get('fs_type')}`",
        f"- **Capability Preflight**: `{preflight_dict.get('status', 'UNKNOWN')}`",
        "",
    ]

    if preflight_dict.get("status") == "BLOCKED_CAPABILITY":
        lines.extend(
            [
                "## Capability Gate Blocked (Fail-Closed)",
                "",
                f"- **Detail**: {preflight_dict.get('detail', '')}",
                f"- **Missing Capabilities**: `{', '.join(preflight_dict.get('missing_capabilities') or [])}`",
                "",
            ]
        )

    if case_list:
        lines.extend(
            [
                "## Gray-Failure Chaos Cases",
                "",
                "| Case ID | Title | Status | Duration (ms) | Detail |",
                "| --- | --- | --- | ---: | --- |",
            ]
        )
        for item in case_list:
            if isinstance(item, dict):
                detail = str(item.get("detail") or "").replace("|", "\\|")
                lines.append(
                    f"| `{item.get('case_id')}` | {item.get('title')} | "
                    f"`{item.get('status')}` | {float(item.get('duration_ms', 0.0)):.1f} | {detail} |"
                )
        lines.append("")

    output_md.write_text("\n".join(lines), encoding="utf-8")


def parse_case_selection(raw_cases: str) -> list[str]:
    if not raw_cases or raw_cases.strip().lower() == "all":
        return list(ALL_GRAY_CASES)
    chosen = [part.strip().upper() for part in raw_cases.split(",") if part.strip()]
    if not chosen:
        return list(ALL_GRAY_CASES)
    for cid in chosen:
        if cid not in ALL_GRAY_CASES:
            raise ValueError(
                f"unsupported case ID {cid!r}; expected 'all' or subset of {ALL_GRAY_CASES}"
            )
    return chosen


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="RustFS Linux block-layer gray-failure & fsyncgate chaos suite."
    )
    parser.add_argument(
        "--mode",
        choices=("run", "preflight"),
        default="run",
        help="Run full gray-failure chaos suite or capability preflight only.",
    )
    parser.add_argument(
        "--rustfs-bin",
        type=Path,
        default=None,
        help="Path to rustfs binary to launch over dmsetup-mounted XFS drives.",
    )
    parser.add_argument(
        "--endpoint",
        default="",
        help="Existing RustFS endpoint if already mounted on the dmsetup drives.",
    )
    parser.add_argument("--server-pid", type=int, default=None, help="RustFS PID for /proc/<pid>/task check.")
    parser.add_argument("--drives", type=int, default=4, help="Drive count (4..16, default: 4).")
    parser.add_argument("--image-size-mib", type=int, default=512, help="Per-drive sparse image size in MiB.")
    parser.add_argument("--fs-type", choices=("xfs", "ext4"), default="xfs", help="Filesystem type.")
    parser.add_argument("--dm-prefix", default="rustfs-gray", help="Device-mapper target name prefix.")
    parser.add_argument("--cases", default="all", help="all or comma-separated GRAY-101..GRAY-104.")
    parser.add_argument("--access-key", default=os.environ.get("RUSTFS_ACCESS_KEY", "rustfsadmin"))
    parser.add_argument("--secret-key", default=os.environ.get("RUSTFS_SECRET_KEY", "rustfsadmin"))
    parser.add_argument("--region", default=os.environ.get("RUSTFS_REGION", "us-east-1"))
    parser.add_argument("--work-dir", type=Path, default=None, help="Working directory for loop images and mounts.")
    parser.add_argument("--results-dir", type=Path, required=True, help="Output directory for verdict JSON and report MD.")
    parser.add_argument("--keep-work-dir", action="store_true", help="Retain temp workspace after teardown.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
        selected_cases = parse_case_selection(args.cases)
    except (SystemExit, ValueError) as exc:
        if isinstance(exc, SystemExit):
            return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
        sys.stderr.write(f"argument error: {exc}\n")
        return EXIT_USAGE

    results_dir: Path = args.results_dir
    output_json = results_dir / "gray-failure-verdict.json"
    output_md = results_dir / "gray-failure-report.md"

    owned_tmp: tempfile.TemporaryDirectory[str] | None = None
    if args.work_dir is not None:
        work_dir = args.work_dir
        work_dir.mkdir(parents=True, exist_ok=True)
    else:
        if args.keep_work_dir:
            work_dir = Path(tempfile.mkdtemp(prefix="rustfs-gray-chaos."))
        else:
            owned_tmp = tempfile.TemporaryDirectory(prefix="rustfs-gray-chaos.")
            work_dir = Path(owned_tmp.name)

    try:
        driver = DmBlockFaultDriver(
            work_dir,
            drive_count=args.drives,
            image_size_mib=args.image_size_mib,
            fs_type=args.fs_type,
            dm_prefix=args.dm_prefix,
            cleanup_backing_files=not args.keep_work_dir,
        )
        preflight = driver.preflight_capabilities()
        if args.mode == "preflight" or not preflight.passed:
            verdict = "READY" if preflight.passed else "BLOCKED_CAPABILITY"
            exit_code = EXIT_OK if (args.mode == "preflight" and preflight.passed) else EXIT_BLOCKED_CAPABILITY
            payload: dict[str, object] = {
                "generated_at": utc_now_iso(),
                "verdict": verdict,
                "overall_passed": False if not preflight.passed else (args.mode == "preflight"),
                "exit_code": exit_code,
                "drive_count": args.drives,
                "fs_type": args.fs_type,
                "selected_cases": selected_cases,
                "capability_preflight": preflight.to_dict(),
                "cases": [],
            }
            write_verdict_and_report(payload, output_json, output_md)
            if not preflight.passed:
                sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
            return exit_code

        if args.rustfs_bin is None and not args.endpoint:
            sys.stderr.write("Either --rustfs-bin or --endpoint is required for --mode run\n")
            return EXIT_USAGE
        if args.rustfs_bin is not None and not args.rustfs_bin.is_file():
            sys.stderr.write(f"--rustfs-bin not found: {args.rustfs_bin}\n")
            return EXIT_USAGE

        rustfs_proc: subprocess.Popen[bytes] | None = None
        teardown_errors: list[str] = []
        case_results: list[GrayCaseResult] = []
        active_endpoint = args.endpoint

        try:
            drives = driver.provision()
            if args.rustfs_bin is not None:
                rustfs_proc, active_endpoint = start_rustfs_on_dm_drives(
                    args.rustfs_bin,
                    drives,
                    work_dir,
                    access_key=args.access_key,
                    secret_key=args.secret_key,
                    region=args.region,
                )
                driver.register_before_umount(lambda: stop_rustfs_process(rustfs_proc))

            pid = rustfs_proc.pid if rustfs_proc is not None else args.server_pid
            client = HttpS3ChaosClient(
                active_endpoint,
                args.access_key,
                args.secret_key,
                region=args.region,
                server_pid=pid,
            )
            suite = GrayFailureChaosSuite(driver, client)
            case_results = suite.run_cases(selected_cases)
        finally:
            stop_rustfs_process(rustfs_proc)
            teardown_errors = driver.teardown()

        all_cases_ok = bool(case_results) and all(c.status == "PASS" for c in case_results)
        overall_passed = all_cases_ok and not teardown_errors
        final_verdict = "PASS" if overall_passed else "FAIL"
        final_code = EXIT_OK if overall_passed else EXIT_FAIL
        payload = {
            "generated_at": utc_now_iso(),
            "verdict": final_verdict,
            "overall_passed": overall_passed,
            "exit_code": final_code,
            "endpoint": active_endpoint,
            "drive_count": args.drives,
            "fs_type": args.fs_type,
            "selected_cases": selected_cases,
            "capability_preflight": preflight.to_dict(),
            "teardown_errors": teardown_errors,
            "cases": [c.to_dict() for c in case_results],
        }
        write_verdict_and_report(payload, output_json, output_md)
        return final_code
    finally:
        if owned_tmp is not None:
            owned_tmp.cleanup()


if __name__ == "__main__":
    sys.exit(main())
