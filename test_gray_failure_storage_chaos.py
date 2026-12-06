#!/usr/bin/env python3
"""Unit tests for Linux block-layer gray-failure and fsyncgate chaos suite."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Sequence

REPO_ROOT = Path(__file__).resolve().parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import gray_failure_storage_chaos as gfc  # noqa: E402


class FakeLinuxDmRunner:
    """Deterministic fake command runner simulating losetup, dmsetup, mkfs, and mount."""

    def __init__(
        self,
        *,
        sectors_per_loop: int = 131072,
        fail_on_call: tuple[str, str] | None = None,
        reject_error_writes_once: bool = False,
    ) -> None:
        self.sectors_per_loop = sectors_per_loop
        self.fail_on_call = fail_on_call
        self.reject_error_writes_once = reject_error_writes_once
        self.history: list[tuple[tuple[str, ...], str | None]] = []
        self._loop_counter = 0
        self._lock = threading.Lock()

    def run(
        self,
        argv: Sequence[str],
        *,
        input_text: str | None = None,
        timeout: float = 30.0,
        check: bool = True,
    ) -> gfc.CommandResult:
        del timeout
        cmd = tuple(str(x) for x in argv)
        with self._lock:
            self.history.append((cmd, input_text))
            if self.fail_on_call is not None:
                op_prefix, match_arg = self.fail_on_call
                if cmd[0] == op_prefix and any(match_arg in token for token in cmd):
                    res = gfc.CommandResult(cmd, 1, "", f"simulated failure on {cmd}")
                    if check:
                        raise gfc.CommandExecutionError(res)
                    return res

            if (
                self.reject_error_writes_once
                and cmd[:2] == ("dmsetup", "load")
                and input_text is not None
                and "error_writes" in input_text
            ):
                self.reject_error_writes_once = False
                res = gfc.CommandResult(
                    cmd, 1, "", "device-mapper: reload ioctl failed: unrecognised flag error_writes"
                )
                if check:
                    raise gfc.CommandExecutionError(res)
                return res

            if cmd[:3] == ("losetup", "--find", "--show"):
                dev = f"/dev/loop{self._loop_counter}"
                self._loop_counter += 1
                return gfc.CommandResult(cmd, 0, f"{dev}\n", "")

            if cmd[:2] == ("blockdev", "--getsz"):
                return gfc.CommandResult(cmd, 0, f"{self.sectors_per_loop}\n", "")

            return gfc.CommandResult(cmd, 0, "", "")


class FakeEcClusterSimulator:
    """In-memory + physical-shard simulator implementing ChaosTargetClient."""

    def __init__(
        self,
        driver: gfc.DmBlockFaultDriver,
        *,
        p99_under_delay_ms: float = 42.0,
        inject_5xx_under_delay: bool = False,
        corrupt_read_under_delay: bool = False,
        ready_latency_under_stall_ms: float = 12.0,
        threads_under_stall: int = 48,
        drop_one_acked_write: bool = False,
        leave_torn_xl_meta: bool = False,
        pass_through_bitrot_on_get: bool = False,
        skip_physical_heal: bool = False,
    ) -> None:
        self.driver = driver
        self.p99_under_delay_ms = p99_under_delay_ms
        self.inject_5xx_under_delay = inject_5xx_under_delay
        self.corrupt_read_under_delay = corrupt_read_under_delay
        self.ready_latency_under_stall_ms = ready_latency_under_stall_ms
        self.threads_under_stall = threads_under_stall
        self.drop_one_acked_write = drop_one_acked_write
        self.leave_torn_xl_meta = leave_torn_xl_meta
        self.pass_through_bitrot_on_get = pass_through_bitrot_on_get
        self.skip_physical_heal = skip_physical_heal

        self._lock = threading.Lock()
        self._buckets: dict[str, dict[str, bytes]] = {}
        self._healthy_shard_snapshots: dict[Path, bytes] = {}
        self._part_backing_offsets: dict[Path, int] = {}
        self._next_backing_slot = 1
        self._dropped_acked_key: str | None = None
        self.driver.register_page_cache_evict_hook(self._on_page_cache_evicted)

    def _on_page_cache_evicted(self, target_file: Path | None) -> None:
        if target_file is None or not self.driver.drives:
            return
        with self._lock:
            offset = self._part_backing_offsets.get(target_file)
        drv0 = self.driver.drives[0]
        if offset is not None and target_file.is_file() and drv0.image_path.exists():
            cur_len = target_file.stat().st_size
            with drv0.image_path.open("rb") as img_fp:
                img_fp.seek(offset)
                disk_bytes = img_fp.read(cur_len)
            target_file.write_bytes(disk_bytes)

    def _drive0_delayed(self) -> bool:
        return bool(self.driver.drives) and self.driver.drives[0].active_target == "delay"

    def _any_flakey(self) -> set[int]:
        return {
            d.index
            for d in self.driver.drives
            if d.active_target.startswith("flakey")
        }

    def health_ready(self, timeout: float = 3.0) -> tuple[int, float]:
        del timeout
        if self._drive0_delayed():
            return 200, self.ready_latency_under_stall_ms
        return 200, 1.5

    def count_process_threads(self) -> int | None:
        if self._drive0_delayed():
            return self.threads_under_stall
        return 24

    def create_bucket(self, bucket: str) -> int:
        with self._lock:
            self._buckets.setdefault(bucket, {})
        for drv in self.driver.drives:
            (drv.data_path / bucket).mkdir(parents=True, exist_ok=True)
        return 200

    def _write_physical_shards(
        self, bucket: str, key: str, data: bytes, skip_drives: set[int]
    ) -> None:
        meta_bytes = gfc.XL_META_MAGIC + b"\x02\x00\x00\x00" + gfc.sha256_hex(data).encode("ascii")
        for drv in self.driver.drives:
            if drv.index in skip_drives:
                continue
            obj_dir = drv.data_path / bucket / key
            part_dir = obj_dir / "data-gen-0"
            part_dir.mkdir(parents=True, exist_ok=True)
            meta_path = obj_dir / "xl.meta"
            meta_path.write_bytes(meta_bytes)
            part_path = part_dir / "part.1"
            # Write deterministic shard bytes >= 1 KiB and embed in backing image for GRAY-104.
            shard_payload = (
                hashlib.sha256(f"shard:{drv.index}:{key}".encode("utf-8")).digest() * 32
                + data[: min(len(data), 2048)]
            )
            part_path.write_bytes(shard_payload)
            with self._lock:
                self._healthy_shard_snapshots[part_path] = shard_payload
            if drv.index == 0 and drv.image_path.exists() and len(data) >= 512 * 1024:
                with self._lock:
                    offset = self._part_backing_offsets.get(part_path)
                    if offset is None:
                        offset = self._next_backing_slot * 65536
                        self._next_backing_slot += 1
                        self._part_backing_offsets[part_path] = offset
                with drv.image_path.open("r+b") as img_fp:
                    img_fp.seek(offset)
                    img_fp.write(shard_payload)

    def _remove_physical_shards(self, bucket: str, key: str) -> None:
        for drv in self.driver.drives:
            obj_dir = drv.data_path / bucket / key
            if obj_dir.exists():
                for child in sorted(obj_dir.rglob("*"), reverse=True):
                    if child.is_file():
                        child.unlink()
                    elif child.is_dir():
                        child.rmdir()
                obj_dir.rmdir()

    def put_object(self, bucket: str, key: str, data: bytes) -> gfc.HttpResponseData:
        if self._drive0_delayed():
            if self.inject_5xx_under_delay:
                return gfc.HttpResponseData(503, {}, b"SlowDown", self.p99_under_delay_ms)
            lat = self.p99_under_delay_ms
        else:
            lat = 4.0

        flakey_set = self._any_flakey()
        with self._lock:
            self._buckets.setdefault(bucket, {})[key] = data
            if flakey_set and self.drop_one_acked_write and self._dropped_acked_key is None:
                self._dropped_acked_key = key

        self._write_physical_shards(bucket, key, data, skip_drives=flakey_set)
        return gfc.HttpResponseData(200, {"etag": f'"{gfc.sha256_hex(data)[:32]}"'}, b"", lat)

    def get_object(self, bucket: str, key: str) -> gfc.HttpResponseData:
        lat = self.p99_under_delay_ms if self._drive0_delayed() else 3.0
        with self._lock:
            if key == self._dropped_acked_key:
                return gfc.HttpResponseData(404, {}, b"NoSuchKey", lat)
            store = self._buckets.get(bucket, {})
            if key not in store:
                return gfc.HttpResponseData(404, {}, b"NoSuchKey", lat)
            payload = store[key]

        if self._drive0_delayed() and self.corrupt_read_under_delay:
            return gfc.HttpResponseData(200, {}, b"corrupted-payload", lat)

        drv0 = self.driver.drives[0]
        part0 = drv0.data_path / bucket / key / "data-gen-0" / "part.1"
        if part0.is_file() and self.pass_through_bitrot_on_get:
            disk_bytes = part0.read_bytes()
            if disk_bytes != self._healthy_shard_snapshots.get(part0):
                return gfc.HttpResponseData(200, {}, disk_bytes, lat)

        return gfc.HttpResponseData(200, {}, payload, lat)

    def delete_object(self, bucket: str, key: str) -> gfc.HttpResponseData:
        with self._lock:
            self._buckets.get(bucket, {}).pop(key, None)
        self._remove_physical_shards(bucket, key)
        return gfc.HttpResponseData(204, {}, b"", 2.5)

    def multipart_put_object(
        self, bucket: str, key: str, parts: Sequence[bytes]
    ) -> gfc.HttpResponseData:
        joined = b"".join(parts)
        return self.put_object(bucket, key, joined)

    def run_deep_heal(self, bucket: str, timeout_sec: float = 120.0) -> dict[str, object]:
        del timeout_sec
        if self.skip_physical_heal:
            return {"summary": "finished", "objectsFailed": 0, "objectsHealed": 0}

        with self._lock:
            live_items = dict(self._buckets.get(bucket, {}))
            dropped = self._dropped_acked_key

        healed = 0
        for key, data in live_items.items():
            if key == dropped:
                continue
            self._write_physical_shards(bucket, key, data, skip_drives=set())
            healed += 1

        if self.leave_torn_xl_meta and self.driver.drives:
            torn_dir = self.driver.drives[0].data_path / bucket / "torn-meta-orphan"
            torn_dir.mkdir(parents=True, exist_ok=True)
            (torn_dir / "xl.meta").write_bytes(b"TORN")

        return {
            "summary": "finished",
            "objectsFailed": 0,
            "objectsHealed": healed,
            "objectsScanned": len(live_items),
        }


import hashlib  # noqa: E402


def _make_ready_driver(
    work_dir: Path,
    *,
    drive_count: int = 4,
    runner: FakeLinuxDmRunner | None = None,
) -> tuple[gfc.DmBlockFaultDriver, FakeLinuxDmRunner]:
    fake_runner = runner or FakeLinuxDmRunner()
    dm_ctrl = work_dir / "fake-dm-control"
    dm_ctrl.write_bytes(b"")
    driver = gfc.DmBlockFaultDriver(
        work_dir,
        drive_count=drive_count,
        image_size_mib=64,
        fs_type="xfs",
        dm_prefix="rustfs-gray-unit",
        runner=fake_runner,
        platform_name="linux",
        euid=0,
        which_resolver=lambda cmd: f"/sbin/{cmd}",
        dm_control_path=dm_ctrl,
    )
    return driver, fake_runner


class DmTableAndLifecycleTests(unittest.TestCase):
    def test_exact_sector_table_builders(self) -> None:
        sectors = (512 * gfc.MIB) // gfc.SECTOR_SIZE  # 1,048,576 sectors
        self.assertEqual(
            gfc.DmBlockFaultDriver.build_linear_table("/dev/loop0", sectors),
            "0 1048576 linear /dev/loop0 0",
        )
        self.assertEqual(
            gfc.DmBlockFaultDriver.build_delay_table("/dev/loop0", sectors, 800, 800),
            "0 1048576 delay /dev/loop0 0 800 /dev/loop0 0 800",
        )
        self.assertEqual(
            gfc.DmBlockFaultDriver.build_delay_table(
                "/dev/loop3", sectors, 250, 800, flush_delay_ms=1200
            ),
            "0 1048576 delay /dev/loop3 0 250 /dev/loop3 0 800 /dev/loop3 0 1200",
        )
        self.assertEqual(
            gfc.DmBlockFaultDriver.build_flakey_table(
                "/dev/loop1", sectors, 2, 3, feature="error_writes"
            ),
            "0 1048576 flakey /dev/loop1 0 2 3 1 error_writes",
        )
        self.assertEqual(
            gfc.DmBlockFaultDriver.build_flakey_table(
                "/dev/loop1", sectors, 2, 3, feature="drop_writes"
            ),
            "0 1048576 flakey /dev/loop1 0 2 3 1 drop_writes",
        )
        self.assertEqual(
            gfc.DmBlockFaultDriver.build_flakey_table(
                "/dev/loop2",
                sectors,
                0,
                1,
                feature="corrupt_bio_byte",
                corrupt_spec=(512, "r", 255, 0),
            ),
            "0 1048576 flakey /dev/loop2 0 0 1 5 corrupt_bio_byte 512 r 255 0",
        )

    def test_invalid_table_arguments_rejected(self) -> None:
        with self.assertRaises(ValueError):
            gfc.DmBlockFaultDriver.build_linear_table("loop0", 1024)
        with self.assertRaises(ValueError):
            gfc.DmBlockFaultDriver.build_delay_table("/dev/loop0", 1024, -5)
        with self.assertRaises(ValueError):
            gfc.DmBlockFaultDriver.build_flakey_table("/dev/loop0", 1024, 2, 0)
        with self.assertRaises(ValueError):
            gfc.DmBlockFaultDriver.build_flakey_table(
                "/dev/loop0", 1024, 0, 1, feature="corrupt_bio_byte", corrupt_spec=None
            )

    def test_atomic_suspend_load_resume_and_fallback_when_load_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            driver, runner = _make_ready_driver(
                Path(tmp),
                drive_count=4,
                runner=FakeLinuxDmRunner(reject_error_writes_once=True),
            )
            with driver:
                # 1. Inject delay and verify suspend -> load -> resume sequence.
                runner.history.clear()
                tbl = driver.inject_delay(0, 800, 800)
                self.assertEqual(tbl, "0 131072 delay /dev/loop0 0 800 /dev/loop0 0 800")
                cmds = [item[0] for item in runner.history]
                self.assertEqual(
                    cmds,
                    [
                        ("dmsetup", "suspend", "rustfs-gray-unit-0"),
                        ("dmsetup", "load", "rustfs-gray-unit-0"),
                        ("dmsetup", "resume", "rustfs-gray-unit-0"),
                    ],
                )

                # 2. If error_writes is rejected on load, resume MUST still fire before fallback!
                runner.history.clear()
                flakey_tbl = driver.inject_flakey(1, up_interval_s=2, down_interval_s=3)
                self.assertEqual(flakey_tbl, "0 131072 flakey /dev/loop1 0 2 3")
                flakey_cmds = [item[0] for item in runner.history]
                self.assertEqual(
                    flakey_cmds,
                    [
                        ("dmsetup", "suspend", "rustfs-gray-unit-1"),
                        ("dmsetup", "load", "rustfs-gray-unit-1"),
                        ("dmsetup", "resume", "rustfs-gray-unit-1"),
                        ("dmsetup", "suspend", "rustfs-gray-unit-1"),
                        ("dmsetup", "load", "rustfs-gray-unit-1"),
                        ("dmsetup", "resume", "rustfs-gray-unit-1"),
                    ],
                )

                # 3. Restore linear uses --noflush so hung targets never stall suspend.
                runner.history.clear()
                driver.restore_linear(0)
                restore_cmds = [item[0] for item in runner.history]
                self.assertEqual(
                    restore_cmds[0],
                    ("dmsetup", "suspend", "--noflush", "rustfs-gray-unit-0"),
                )

    def test_reverse_order_teardown_on_mid_provision_exception(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Fail mount on drive-02 after drives 0 and 1 are completely mounted and drive 2 has loop+dm.
            bad_runner = FakeLinuxDmRunner(fail_on_call=("mount", "drive-02"))
            driver, _ = _make_ready_driver(Path(tmp), drive_count=4, runner=bad_runner)
            with self.assertRaises(gfc.CommandExecutionError):
                driver.provision()

            cmds = [c[0] for c in bad_runner.history]
            umounts = [c[1] for c in cmds if c[0] == "umount"]
            dm_removes = [c[3] for c in cmds if c[:3] == ("dmsetup", "remove", "--retry")]
            lo_detaches = [c[2] for c in cmds if c[:2] == ("losetup", "-d")]

            # Drives 0 and 1 were mounted -> unmounted in strict reverse order: drive-01 then drive-00.
            self.assertEqual(len(umounts), 2)
            self.assertTrue(umounts[0].endswith("drive-01"))
            self.assertTrue(umounts[1].endswith("drive-00"))

            # Drives 0, 1, and 2 had dm targets created -> removed in strict reverse order: 2, 1, 0.
            self.assertEqual(
                dm_removes,
                ["rustfs-gray-unit-2", "rustfs-gray-unit-1", "rustfs-gray-unit-0"],
            )
            # Loop devices 2, 1, 0 detached in strict reverse order.
            self.assertEqual(lo_detaches, ["/dev/loop2", "/dev/loop1", "/dev/loop0"])

    def test_16_drive_provisioning_and_watchdog_script(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            driver, runner = _make_ready_driver(work, drive_count=16)
            with driver as drv:
                self.assertEqual(len(drv.drives), 16)
                wd_script = work / "restore-linear-watchdog.sh"
                self.assertTrue(wd_script.is_file())
                content = wd_script.read_text(encoding="utf-8")
                self.assertIn("rustfs-gray-unit-0", content)
                self.assertIn("rustfs-gray-unit-15", content)
                systemd_calls = [c[0] for c in runner.history if c[0][0].endswith("systemd-run")]
                self.assertEqual(len(systemd_calls), 1)
            stop_calls = [c[0] for c in runner.history if c[0][0].endswith("systemctl")]
            self.assertEqual(len(stop_calls), 1)


class BlockedCapabilityTests(unittest.TestCase):
    def test_unprivileged_user_fails_closed_with_blocked_capability(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            dm_ctrl = work / "dm-control"
            dm_ctrl.write_bytes(b"")
            driver = gfc.DmBlockFaultDriver(
                work,
                drive_count=4,
                image_size_mib=64,
                runner=FakeLinuxDmRunner(),
                platform_name="linux",
                euid=1000,
                which_resolver=lambda cmd: f"/sbin/{cmd}",
                dm_control_path=dm_ctrl,
            )
            preflight = driver.preflight_capabilities()
            self.assertFalse(preflight.passed)
            self.assertEqual(preflight.status, "BLOCKED_CAPABILITY")
            self.assertTrue(
                any("root_euid_required" in item for item in preflight.missing_capabilities)
            )
            with self.assertRaises(gfc.CapabilityBlockedError):
                driver.provision()

    def test_cli_and_shell_runner_never_fake_pass_when_unprivileged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res_dir = Path(tmp) / "results"
            # Test shell runner end-to-end if non-root or non-Linux (e.g. macOS CI / unprivileged Linux).
            if not sys.platform.startswith("linux") or gfc.os.geteuid() != 0:
                script = REPO_ROOT / "rustfs-gray-failure-test.sh"
                completed = subprocess.run(
                    [str(script), "--drives", "4", "--results-dir", str(res_dir)],
                    capture_output=True,
                    text=True,
                    check=False,
                    close_fds=True,
                )
                self.assertEqual(completed.returncode, gfc.EXIT_BLOCKED_CAPABILITY)
                verdict_file = res_dir / "gray-failure-verdict.json"
                report_file = res_dir / "gray-failure-report.md"
                self.assertTrue(verdict_file.is_file())
                self.assertTrue(report_file.is_file())
                verdict = json.loads(verdict_file.read_text(encoding="utf-8"))
                self.assertEqual(verdict["verdict"], "BLOCKED_CAPABILITY")
                self.assertFalse(verdict["overall_passed"])


class GrayFailureCasesBehaviorTests(unittest.TestCase):
    def _fast_thresholds(self) -> gfc.GraySuiteThresholds:
        return gfc.GraySuiteThresholds(
            workers=4,
            ops_per_phase=8,
            object_size_bytes=4096,
            bitrot_object_size_bytes=512 * 1024 + 1024,
            max_gray101_p99_ms=250.0,
            max_gray101_p99_ratio=10.0,
            max_ready_latency_ms=500.0,
            max_tokio_threads=128,
            max_recovery_p99_ms=200.0,
        )

    def test_all_four_cases_pass_on_resilient_cluster(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            driver, _ = _make_ready_driver(Path(tmp), drive_count=4)
            with driver:
                sim = FakeEcClusterSimulator(driver, p99_under_delay_ms=45.0)
                suite = gfc.GrayFailureChaosSuite(
                    driver, sim, thresholds=self._fast_thresholds()
                )
                results = suite.run_cases()
                self.assertEqual([r.case_id for r in results], list(gfc.ALL_GRAY_CASES))
                for res in results:
                    self.assertEqual(res.status, "PASS", msg=f"{res.case_id} failed: {res.detail}")

    def test_gray_101_detects_p99_sla_breach_and_5xx(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            driver, _ = _make_ready_driver(Path(tmp), drive_count=4)
            with driver:
                sim_slow = FakeEcClusterSimulator(driver, p99_under_delay_ms=950.0)
                suite = gfc.GrayFailureChaosSuite(
                    driver, sim_slow, thresholds=self._fast_thresholds()
                )
                res_sla = suite.run_gray_101()
                self.assertEqual(res_sla.status, "FAIL")
                self.assertIn("breached SLA ceiling", res_sla.detail)
                # Drive 0 must always be restored back to linear even on case failure.
                self.assertEqual(driver.drives[0].active_target, "linear")

                sim_5xx = FakeEcClusterSimulator(driver, inject_5xx_under_delay=True)
                res_5xx = gfc.GrayFailureChaosSuite(
                    driver, sim_5xx, thresholds=self._fast_thresholds()
                ).run_gray_101()
                self.assertEqual(res_5xx.status, "FAIL")
                self.assertIn("5xx=", res_5xx.detail)

    def test_gray_102_detects_tokio_blocking_pool_starvation_and_ready_stall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            driver, _ = _make_ready_driver(Path(tmp), drive_count=4)
            with driver:
                sim_starved = FakeEcClusterSimulator(
                    driver,
                    ready_latency_under_stall_ms=1500.0,
                    threads_under_stall=512,
                )
                suite = gfc.GrayFailureChaosSuite(
                    driver, sim_starved, thresholds=self._fast_thresholds()
                )
                res = suite.run_gray_102()
                self.assertEqual(res.status, "FAIL")
                self.assertIn("Tokio reactor starved", res.detail)
                self.assertIn("thread count 512 exceeded bound 128", res.detail)
                self.assertEqual(driver.drives[0].active_target, "linear")

    def test_gray_103_detects_fsyncgate_acknowledged_write_loss_and_torn_xl_meta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            driver, _ = _make_ready_driver(Path(tmp), drive_count=4)
            with driver:
                sim_loss = FakeEcClusterSimulator(driver, drop_one_acked_write=True)
                res_loss = gfc.GrayFailureChaosSuite(
                    driver, sim_loss, thresholds=self._fast_thresholds()
                ).run_gray_103()
                self.assertEqual(res_loss.status, "FAIL")
                self.assertIn("acknowledged write durability violated", res_loss.detail)

                sim_torn = FakeEcClusterSimulator(driver, leave_torn_xl_meta=True)
                res_torn = gfc.GrayFailureChaosSuite(
                    driver, sim_torn, thresholds=self._fast_thresholds()
                ).run_gray_103()
                self.assertEqual(res_torn.status, "FAIL")
                self.assertIn("torn/corrupt xl.meta", res_torn.detail)

    def test_gray_104_detects_silent_bitrot_leak_and_unrepaired_shard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            driver, _ = _make_ready_driver(Path(tmp), drive_count=4)
            with driver:
                sim_leak = FakeEcClusterSimulator(
                    driver, pass_through_bitrot_on_get=True
                )
                res_leak = gfc.GrayFailureChaosSuite(
                    driver, sim_leak, thresholds=self._fast_thresholds()
                ).run_gray_104()
                self.assertEqual(res_leak.status, "FAIL")
                self.assertIn("online GET reconstruction failed", res_leak.detail)

                sim_unhealed = FakeEcClusterSimulator(driver, skip_physical_heal=True)
                res_unhealed = gfc.GrayFailureChaosSuite(
                    driver, sim_unhealed, thresholds=self._fast_thresholds()
                ).run_gray_104()
                self.assertEqual(res_unhealed.status, "FAIL")
                self.assertIn("did not physically repair corrupted shards", res_unhealed.detail)

    def test_sigv4_header_builder_deterministic_signature(self) -> None:
        fixed_now = datetime(2026, 11, 29, 1, 30, 0, tzinfo=timezone.utc)
        headers = gfc.build_sigv4_headers(
            "PUT",
            "127.0.0.1:9000",
            "/gray-bucket/a b+c.bin",
            "partNumber=1&uploadId=abc",
            {"content-type": "application/octet-stream"},
            gfc.sha256_hex(b"hello"),
            "rustfsadmin",
            "rustfsadmin",
            now=fixed_now,
        )
        self.assertIn("AWS4-HMAC-SHA256 Credential=rustfsadmin/20261129/us-east-1/s3/aws4_request", headers["authorization"])
        self.assertEqual(headers["x-amz-date"], "20261129T013000Z")


if __name__ == "__main__":
    unittest.main()
