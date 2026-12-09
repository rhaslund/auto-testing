#!/usr/bin/env python3
"""Unit tests for Gate 2 crash consistency & media fault certification runner."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest

from scripts.lib.s3_sigv4 import SigV4Client
from scripts.release_gate import cert_gate, crash_consistency_runner as ccr


class RecordingRunner:
    def __init__(
        self,
        *,
        countbadblocks_outputs: list[str] | None = None,
        fail_linear_restore: bool = False,
    ):
        self.commands: list[tuple[tuple[str, ...], str | None]] = []
        self.bad_blocks: set[int] = set()
        self.countbadblocks_outputs = list(countbadblocks_outputs) if countbadblocks_outputs is not None else None
        self.fail_linear_restore = fail_linear_restore

    def run(self, argv, *, input_text=None, timeout=30.0, check=True):
        cmd = tuple(str(x) for x in argv)
        self.commands.append((cmd, input_text))
        if self.fail_linear_restore and cmd[:2] == ("dmsetup", "load") and input_text and " linear " in input_text:
            raise RuntimeError("simulated dmsetup linear restore failure")
        if len(cmd) >= 5 and cmd[0] == "dmsetup" and cmd[1] == "message":
            action = cmd[4]
            if action == "addbadblock" and len(cmd) >= 6:
                self.bad_blocks.add(int(cmd[5]))
            elif action == "clearbadblocks":
                self.bad_blocks.clear()
            elif action == "countbadblocks":
                if self.countbadblocks_outputs is not None:
                    out = self.countbadblocks_outputs.pop(0) if self.countbadblocks_outputs else ""
                else:
                    out = f"countbadblocks: {len(self.bad_blocks)} badblock(s) found\n"
                return ccr.CommandResult(argv=cmd, returncode=0, stdout=out, stderr="")
        return ccr.CommandResult(argv=cmd, returncode=0, stdout="", stderr="")


class InMemoryS3Server:
    """Minimal loopback HTTP server for exercising crash consistency S3 probes."""

    def __init__(self, *, corrupt_after_clear: bool = False, extra_get_delay_sec: float = 0.0):
        self.buckets: set[str] = set()
        self.objects: dict[tuple[str, str], bytes] = {}
        self.corrupt_after_clear = corrupt_after_clear
        self.extra_get_delay_sec = extra_get_delay_sec
        self.lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def trigger_amnesia(self) -> None:
        if self.corrupt_after_clear:
            with self.lock:
                for k in list(self.objects.keys()):
                    self.objects[k] = b"corrupted-unsynced-bytes"

    def start(self) -> str:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def _split(self):
                path = self.path.split("?", 1)[0].lstrip("/")
                if "/" not in path:
                    return path, ""
                b, k = path.split("/", 1)
                return b, k

            def do_PUT(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                bucket, key = self._split()
                with parent.lock:
                    if not key:
                        parent.buckets.add(bucket)
                    else:
                        parent.objects[(bucket, key)] = body
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                if parent.extra_get_delay_sec > 0:
                    time.sleep(parent.extra_get_delay_sec)
                bucket, key = self._split()
                with parent.lock:
                    data = parent.objects.get((bucket, key))
                if data is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_DELETE(self):
                bucket, key = self._split()
                with parent.lock:
                    if key:
                        parent.objects.pop((bucket, key), None)
                    else:
                        parent.buckets.discard(bucket)
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


class CrashConsistencyRunnerTests(unittest.TestCase):
    def test_pure_table_and_lazyfs_config_builders(self):
        self.assertEqual(ccr.build_dm_linear_table("/dev/loop0", 1024), "0 1024 linear /dev/loop0 0")
        self.assertEqual(ccr.build_dm_dust_table("/dev/loop0", 1024, 512), "0 1024 dust /dev/loop0 0 512")
        self.assertEqual(
            ccr.build_dm_delay_table("/dev/loop0", 1024, 800, 900),
            "0 1024 delay /dev/loop0 0 800 /dev/loop0 0 900",
        )
        cmds = ccr.build_dm_dust_commands("rustfs-d0", [10, 20])
        self.assertEqual(cmds["inject"][0], ["dmsetup", "message", "rustfs-d0", "0", "addbadblock", "10"])
        self.assertEqual(cmds["inject"][-1], ["dmsetup", "message", "rustfs-d0", "0", "enable"])
        self.assertEqual(cmds["heal"][-1], ["dmsetup", "message", "rustfs-d0", "0", "clearbadblocks"])

        toml_text = ccr.build_lazyfs_config_toml(
            fifo_path=Path("/tmp/faults.fifo"),
            root_dir=Path("/tmp/root"),
            mount_dir=Path("/tmp/mnt"),
        )
        self.assertIn('fifo_path = "/tmp/faults.fifo"', toml_text)
        self.assertIn("apply_eviction = true", toml_text)

        with self.assertRaises(ValueError):
            ccr.build_dm_dust_table("/dev/loop0", 1024, block_size=1024)
        with self.assertRaises(ValueError):
            ccr.build_dm_delay_table("not-a-dev", 1024, 500)

    def test_dry_run_emits_plan_lazyfs_toml_and_dry_run_gate2_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "out"
            cand = root / "candidate.json"
            cand.write_text(
                json.dumps(
                    {
                        "version": "1.0.0-rc.1",
                        "source_sha": "1" * 40,
                        "package_sha256": "2" * 64,
                    }
                ),
                encoding="utf-8",
            )
            inv = root / "cluster-inventory.json"
            inv.write_text(
                json.dumps({"topology": "4x4", "local_endpoints": ["http://127.0.0.1:19001"]}),
                encoding="utf-8",
            )
            rc = ccr.main(
                [
                    "--inventory",
                    str(inv),
                    "--candidate-manifest",
                    str(cand),
                    "--output-dir",
                    str(out),
                    "--dry-run",
                ]
            )
            self.assertEqual(rc, 0)
            plan = json.loads((out / "crash-consistency-plan.json").read_text(encoding="utf-8"))
            self.assertEqual(plan["endpoint"], "http://127.0.0.1:19001")
            self.assertEqual(plan["inventory_topology"], "4x4")
            self.assertEqual(set(plan["scenarios"].keys()), set(ccr.ALL_SCENARIOS))
            self.assertTrue((out / "lazyfs.toml").is_file())
            verdict = json.loads((out / "crash-consistency-verdict.json").read_text(encoding="utf-8"))
            self.assertEqual(verdict["schema_version"], 1)
            self.assertEqual(verdict["gate_id"], "gate_2_crash_fault")
            self.assertEqual(verdict["status"], "DRY_RUN")
            self.assertTrue(verdict["dry_run"])

    def test_capability_preflight_blocks_on_non_linux_or_non_root(self):
        preflight = ccr.preflight_capabilities(
            ccr.ALL_SCENARIOS,
            platform_name="darwin",
            euid=501,
            which_resolver=lambda _name: None,
            dm_control_path=Path("/nonexistent/control"),
            fuse_device_path=Path("/nonexistent/fuse"),
        )
        self.assertFalse(preflight["passed"])
        self.assertEqual(preflight["status"], "BLOCKED_CAPABILITY")
        self.assertTrue(any("linux_kernel_required" in m for m in preflight["missing_capabilities"]))
        self.assertTrue(any("missing_binary:dmsetup" in m for m in preflight["missing_capabilities"]))
        self.assertTrue(any("missing_binary:lazyfs" in m for m in preflight["missing_capabilities"]))

        with tempfile.TemporaryDirectory() as tmp:
            rc, verdict = ccr.execute_crash_consistency(
                scenarios=ccr.ALL_SCENARIOS,
                endpoint="http://127.0.0.1:9000",
                access_key="k",
                secret_key="s",
                output_dir=Path(tmp),
                dry_run=False,
                preflight_override=preflight,
            )
            self.assertEqual(rc, 2)
            self.assertEqual(verdict["status"], "BLOCKED_CAPABILITY")

    def test_live_all_three_scenarios_pass_and_cert_gate_accepts_verdict(self):
        srv = InMemoryS3Server()
        endpoint = srv.start()
        self.addCleanup(srv.stop)
        cmd_runner = RecordingRunner()
        fifo_messages: list[str] = []

        def fake_fifo(_path: Path, msg: str) -> None:
            fifo_messages.append(msg)
            srv.trigger_amnesia()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "crash"
            cand = {
                "version": "1.0.0-rc.1",
                "source_sha": "a" * 40,
                "package_sha256": "b" * 64,
            }
            rc, verdict = ccr.execute_crash_consistency(
                scenarios=ccr.ALL_SCENARIOS,
                endpoint=endpoint,
                access_key="rustfsadmin",
                secret_key="rustfsadmin",
                output_dir=out,
                dry_run=False,
                candidate_manifest=cand,
                runner=cmd_runner,
                client=SigV4Client(endpoint=endpoint, access_key="rustfsadmin", secret_key="rustfsadmin"),
                preflight_override={"passed": True, "status": "READY", "missing_capabilities": []},
                fifo_writer=fake_fifo,
                fifo_checker=lambda _p: None,
                mount_checker=lambda _p: None,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(verdict["status"], "PASS")
            self.assertEqual(verdict["summary"]["passed"], 3)
            self.assertEqual(fifo_messages, ["lazyfs::clear-cache\n"])
            # Ensure dmsetup linear table restoration ran for both dm-dust and dm-delay.
            loaded_tables = [inp.strip() for cmd, inp in cmd_runner.commands if cmd[:2] == ("dmsetup", "load") and inp]
            self.assertTrue(any(" dust " in t for t in loaded_tables))
            self.assertTrue(any(" delay " in t for t in loaded_tables))
            self.assertGreaterEqual(sum(1 for t in loaded_tables if " linear " in t), 2)

            # Verify direct ingestion by cert_gate.py!
            cert_out = root / "cert"
            agg = cert_gate.evaluate_certification(
                profile="custom",
                required_gates_override=["gate_2_crash_fault"],
                candidate_manifest=cand,
                evidence_dirs=[out],
                require_provenance=True,
            )
            self.assertTrue(agg["overall_passed"])
            self.assertEqual(agg["gates"]["gate_2_crash_fault"]["status"], "PASS")
            self.assertEqual(agg["gates"]["gate_2_crash_fault"]["provenance_status"], "VERIFIED")
            self.assertFalse(cert_out.exists())

    def test_lazyfs_amnesia_detects_unsynced_data_corruption(self):
        srv = InMemoryS3Server(corrupt_after_clear=True)
        endpoint = srv.start()
        self.addCleanup(srv.stop)

        with tempfile.TemporaryDirectory() as tmp:
            rc, verdict = ccr.execute_crash_consistency(
                scenarios=["lazyfs-amnesia"],
                endpoint=endpoint,
                access_key="rustfsadmin",
                secret_key="rustfsadmin",
                output_dir=Path(tmp),
                dry_run=False,
                preflight_override={"passed": True, "status": "READY", "missing_capabilities": []},
                fifo_writer=lambda _p, _m: srv.trigger_amnesia(),
                fifo_checker=lambda _p: None,
                mount_checker=lambda _p: None,
            )
            self.assertEqual(rc, 1)
            self.assertEqual(verdict["status"], "FAIL")
            self.assertIn("sha256 mismatch", verdict["checks"][0]["detail"])

    def test_dm_delay_fails_when_degraded_p99_exceeds_threshold_and_still_restores_linear(self):
        srv = InMemoryS3Server(extra_get_delay_sec=0.05)
        endpoint = srv.start()
        self.addCleanup(srv.stop)
        cmd_runner = RecordingRunner()

        with tempfile.TemporaryDirectory() as tmp:
            rc, verdict = ccr.execute_crash_consistency(
                scenarios=["dm-delay-gray-failure"],
                endpoint=endpoint,
                access_key="rustfsadmin",
                secret_key="rustfsadmin",
                output_dir=Path(tmp),
                dry_run=False,
                max_degraded_p99_ms=10.0,
                runner=cmd_runner,
                preflight_override={"passed": True, "status": "READY", "missing_capabilities": []},
            )
            self.assertEqual(rc, 1)
            self.assertEqual(verdict["status"], "FAIL")
            loaded_tables = [inp.strip() for cmd, inp in cmd_runner.commands if cmd[:2] == ("dmsetup", "load") and inp]
            self.assertTrue(loaded_tables[-1].startswith("0 1048576 linear "))

    def test_lazyfs_fails_closed_when_fifo_missing_regular_file_or_unmounted(self):
        srv = InMemoryS3Server()
        endpoint = srv.start()
        self.addCleanup(srv.stop)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mnt = root / "lazyfs-mount"
            mnt.mkdir()
            mounts_file = root / "proc-mounts"
            mounts_file.write_text(f"lazyfs {mnt.resolve()} fuse.lazyfs rw,nosuid 0 0\n", encoding="utf-8")

            # 1. Missing FIFO must fail closed and NEVER create a regular file!
            missing_fifo = root / "does-not-exist.fifo"
            rc, verdict = ccr.execute_crash_consistency(
                scenarios=["lazyfs-amnesia"],
                endpoint=endpoint,
                access_key="rustfsadmin",
                secret_key="rustfsadmin",
                output_dir=root / "out-missing",
                lazyfs_mount_dir=mnt,
                lazyfs_fifo_path=missing_fifo,
                preflight_override={"passed": True, "status": "READY", "missing_capabilities": []},
                mount_checker=lambda p: ccr.verify_lazyfs_mount(p, proc_mounts_path=mounts_file),
            )
            self.assertEqual(rc, 1)
            self.assertIn("LAZYFS_FIFO_MISSING", verdict["checks"][0]["detail"])
            self.assertFalse(missing_fifo.exists())

            # 2. Regular file at FIFO path must fail closed!
            regular_file = root / "fake.fifo"
            regular_file.write_text("not a pipe", encoding="utf-8")
            rc2, verdict2 = ccr.execute_crash_consistency(
                scenarios=["lazyfs-amnesia"],
                endpoint=endpoint,
                access_key="rustfsadmin",
                secret_key="rustfsadmin",
                output_dir=root / "out-regular",
                lazyfs_mount_dir=mnt,
                lazyfs_fifo_path=regular_file,
                preflight_override={"passed": True, "status": "READY", "missing_capabilities": []},
                mount_checker=lambda p: ccr.verify_lazyfs_mount(p, proc_mounts_path=mounts_file),
            )
            self.assertEqual(rc2, 1)
            self.assertIn("LAZYFS_FIFO_INVALID", verdict2["checks"][0]["detail"])

            # 3. Unmounted mount_dir must fail closed!
            empty_mounts = root / "empty-mounts"
            empty_mounts.write_text("/dev/sda1 / ext4 rw 0 0\n", encoding="utf-8")
            real_fifo = root / "real.fifo"
            os.mkfifo(real_fifo)
            rc3, verdict3 = ccr.execute_crash_consistency(
                scenarios=["lazyfs-amnesia"],
                endpoint=endpoint,
                access_key="rustfsadmin",
                secret_key="rustfsadmin",
                output_dir=root / "out-unmounted",
                lazyfs_mount_dir=mnt,
                lazyfs_fifo_path=real_fifo,
                preflight_override={"passed": True, "status": "READY", "missing_capabilities": []},
                mount_checker=lambda p: ccr.verify_lazyfs_mount(p, proc_mounts_path=empty_mounts),
            )
            self.assertEqual(rc3, 1)
            self.assertIn("LAZYFS_MOUNT_NOT_ACTIVE", verdict3["checks"][0]["detail"])

            # 4. Real POSIX FIFO with active listener + active FUSE mount passes cleanly!
            received: list[bytes] = []
            ready_evt = threading.Event()

            def fifo_reader():
                fd = os.open(str(real_fifo), os.O_RDONLY | os.O_NONBLOCK)
                ready_evt.set()
                try:
                    deadline = time.monotonic() + 5.0
                    while time.monotonic() < deadline:
                        try:
                            chunk = os.read(fd, 4096)
                            if chunk:
                                received.append(chunk)
                                break
                        except BlockingIOError:
                            pass
                        time.sleep(0.01)
                finally:
                    os.close(fd)

            reader_thread = threading.Thread(target=fifo_reader, daemon=True)
            reader_thread.start()
            self.assertTrue(ready_evt.wait(timeout=3.0))

            rc4, verdict4 = ccr.execute_crash_consistency(
                scenarios=["lazyfs-amnesia"],
                endpoint=endpoint,
                access_key="rustfsadmin",
                secret_key="rustfsadmin",
                output_dir=root / "out-real",
                lazyfs_mount_dir=mnt,
                lazyfs_fifo_path=real_fifo,
                preflight_override={"passed": True, "status": "READY", "missing_capabilities": []},
                mount_checker=lambda p: ccr.verify_lazyfs_mount(p, proc_mounts_path=mounts_file),
            )
            reader_thread.join(timeout=3.0)
            self.assertEqual(rc4, 0)
            self.assertEqual(verdict4["status"], "PASS")
            self.assertEqual(b"".join(received), b"lazyfs::clear-cache\n")

    def test_dm_dust_fails_on_unexpected_countbadblocks_output(self):
        srv = InMemoryS3Server()
        endpoint = srv.start()
        self.addCleanup(srv.stop)

        # Case A: countbadblocks reports 0 after adding 3 bad blocks -> FAIL
        runner_mismatch = RecordingRunner(
            countbadblocks_outputs=["countbadblocks: 0 badblock(s) found\n", "countbadblocks: 0 badblock(s) found\n"]
        )
        with tempfile.TemporaryDirectory() as tmp:
            rc, verdict = ccr.execute_crash_consistency(
                scenarios=["dm-dust-bad-sectors"],
                endpoint=endpoint,
                access_key="rustfsadmin",
                secret_key="rustfsadmin",
                output_dir=Path(tmp),
                bad_blocks=(64, 128, 256),
                runner=runner_mismatch,
                preflight_override={"passed": True, "status": "READY", "missing_capabilities": []},
            )
            self.assertEqual(rc, 1)
            self.assertIn("DM_DUST_BADBLOCK_COUNT_MISMATCH", verdict["checks"][0]["detail"])

        # Case B: residual bad blocks remain after clearbadblocks -> FAIL
        runner_residual = RecordingRunner(
            countbadblocks_outputs=["countbadblocks: 3 badblock(s) found\n", "countbadblocks: 1 badblock(s) found\n"]
        )
        with tempfile.TemporaryDirectory() as tmp:
            rc2, verdict2 = ccr.execute_crash_consistency(
                scenarios=["dm-dust-bad-sectors"],
                endpoint=endpoint,
                access_key="rustfsadmin",
                secret_key="rustfsadmin",
                output_dir=Path(tmp),
                bad_blocks=(64, 128, 256),
                runner=runner_residual,
                preflight_override={"passed": True, "status": "READY", "missing_capabilities": []},
            )
            self.assertEqual(rc2, 1)
            self.assertIn("DM_DUST_RESIDUAL_BADBLOCKS", verdict2["checks"][0]["detail"])

        # Case C: unparseable countbadblocks output -> FAIL
        runner_garbage = RecordingRunner(countbadblocks_outputs=["unexpected-kernel-msg\n", "0\n"])
        with tempfile.TemporaryDirectory() as tmp:
            rc3, verdict3 = ccr.execute_crash_consistency(
                scenarios=["dm-dust-bad-sectors"],
                endpoint=endpoint,
                access_key="rustfsadmin",
                secret_key="rustfsadmin",
                output_dir=Path(tmp),
                bad_blocks=(64, 128, 256),
                runner=runner_garbage,
                preflight_override={"passed": True, "status": "READY", "missing_capabilities": []},
            )
            self.assertEqual(rc3, 1)
            self.assertIn("DM_DUST_BADBLOCK_PARSE_ERROR", verdict3["checks"][0]["detail"])

    def test_dm_restore_failure_never_swallowed_for_dust_and_delay(self):
        srv = InMemoryS3Server()
        endpoint = srv.start()
        self.addCleanup(srv.stop)

        for scenario in ("dm-dust-bad-sectors", "dm-delay-gray-failure"):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as tmp:
                cmd_runner = RecordingRunner(fail_linear_restore=True)
                rc, verdict = ccr.execute_crash_consistency(
                    scenarios=[scenario],
                    endpoint=endpoint,
                    access_key="rustfsadmin",
                    secret_key="rustfsadmin",
                    output_dir=Path(tmp),
                    runner=cmd_runner,
                    preflight_override={"passed": True, "status": "READY", "missing_capabilities": []},
                )
                self.assertEqual(rc, 1)
                self.assertEqual(verdict["status"], "FAIL")
                self.assertIn("DM_RESTORE_FAILED", verdict["checks"][0]["detail"])
                self.assertGreaterEqual(verdict["checks"][0]["metrics"]["restore_errors"], 1)


if __name__ == "__main__":
    unittest.main()
