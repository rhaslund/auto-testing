"""Contract tests for the 4x4 all-volumes-full live admission gate."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from scripts.live_cluster_diskfull import (
    BOUNDED_MAX_BYTES,
    CASE_IDS,
    GATE_ID,
    HEALTH_PATHS,
    MEDIUM_BYTES,
    NOT_SUBSTITUTES,
    TARGET_PARTITION_BYTES,
    TINY_BYTES,
    DeleteResult,
    GateConfig,
    GetResult,
    HttpS3,
    LiveCluster,
    PutResult,
    RestartResult,
    VolumeFact,
    admit_billing,
    admit_formats,
    admit_volumes,
    apply_partition_actions,
    build_remote,
    choose_samples,
    claims_writable,
    disk_parent,
    extract_fields,
    formats_unchanged,
    latest_records,
    load_defaults,
    main,
    make_payload,
    parse_mountinfo,
    parse_s3_error,
    plan_partition_actions,
    redact_value,
    resolve_invocation,
    run_gate,
    rustfs_pids,
    signal_pids,
    summarize_server_log,
    validate_start_argv,
)
from scripts.live_cluster_diskfull import ObjectRecord


ROOT = Path(__file__).resolve().parent
NODES = ("n0", "n1", "n2", "n3")
MOUNTS = ("/data/disk01", "/data/disk02", "/data/disk03", "/data/disk04")
ENDPOINTS = tuple(f"http://10.0.0.{index}:9000" for index in range(1, 5))
SECRET = "super-secret-value-do-not-leak"
ACCESS = "example-access-key"


def config(**overrides) -> GateConfig:
    values = dict(
        nodes=NODES,
        endpoints=ENDPOINTS,
        mounts=MOUNTS,
        ssh_user="ubuntu",
        ssh_port=22,
        ssh_key_path="",
        access_key=ACCESS,
        secret_key=SECRET,
        region="us-east-1",
        bucket="rf-diskfull-test",
        billing="on-demand",
        allow_partition=False,
        confirm_partition=False,
        object_bytes=64,
        stop_after_failures=3,
        max_objects=30,
        overwrite_keys=3,
        liveness_every=1,
        transport_error_budget=4,
        sample_count=4,
        restart_sample_count=4,
        delete_count=2,
        tiny_bytes=40,
        medium_bytes=64,
        term_grace_seconds=10,
        ready_timeout_seconds=180,
        request_timeout_seconds=5,
        service="rustfs",
        pidfile="/var/run/rustfs.pid",
        start_argv=(),
    )
    values.update(overrides)
    return GateConfig(**values)


def disk_ids() -> list[str]:
    return [f"33333333-3333-4333-8333-{index:012d}" for index in range(16)]


def format_rows(deployment: str = "9298b122-b34b-44dd-9076-5131f080153a") -> list[dict]:
    ids = disk_ids()
    rows = []
    for node_index, node in enumerate(NODES):
        for mount_index, mount in enumerate(MOUNTS):
            rows.append({
                "node": node,
                "mount": mount,
                "path": mount + "/.rustfs.sys/format.json",
                "deployment_id": deployment,
                "backend": "xl",
                "version": "1",
                "distribution": "SIPMOD+PARITY",
                "set_count": 1,
                "drives_per_set": 16,
                "disk_ids": list(ids),
                "this": ids[node_index * 4 + mount_index],
            })
    return rows


def volumes(fs_bytes: int, *, rootish: bool = False, avail: int = 4096) -> list[VolumeFact]:
    rows = []
    for node in NODES:
        for index, mount in enumerate(MOUNTS):
            source = "/dev/vda1" if rootish else f"/dev/vd{chr(ord('b') + index)}1"
            rows.append(VolumeFact(
                node=node,
                mount=mount,
                fs_bytes=fs_bytes,
                used_bytes=8192,
                avail_bytes=avail,
                free_bytes=avail,
                source=source,
                root_source="/dev/vda1",
                is_root=rootish,
                present=True,
            ))
    return rows


class Cluster:
    def __init__(self, fs_bytes: int = 5196382208):
        self.fs = fs_bytes
        self.alive = True
        self.calls: list[str] = []
        self.objects: dict[str, bytes] = {}
        self.history: dict[str, list[bytes]] = {}
        self.large_puts = 0
        self.fail_after = 8
        self.failure = PutResult(
            status=503,
            code="ServiceUnavailable",
            message="The service is unavailable. Please retry.",
            request_id="9cd72561-d21e-42b1-a3a3-ae1b8e52af06",
            body_excerpt=f"<Error><Code>ServiceUnavailable</Code><Message>{SECRET}</Message></Error>",
            body_bytes=80,
        )
        self.format_state = format_rows()
        self.restart_ready = True
        self.delete_on_restart = False
        self.restart_log = ""
        self.logs = {"while-full": "DiskFull erasure write quorum dominant-error=http_503", "after-restart": "rpc 500 during stagger"}
        self.return_first = False
        self.delete_method = "s3-delete"
        self.avail_zero = True
        self.free_bytes = 16 * 1024 * 1024
        self.log_unavailable = False
        self.crash_after = 0
        self.puts = 0

    def inspect(self) -> list[VolumeFact]:
        self.calls.append("inspect")
        return volumes(self.fs)

    def all_alive(self) -> bool:
        return self.alive

    def formats(self) -> list[dict]:
        return list(self.format_state)

    def partition(self, actions: dict) -> dict:
        self.calls.append("partition")
        self.fs = 5196382208
        return {"ok": True, "detail": "partitioned", "actions": {node: len(plan) for node, plan in actions.items()}}

    def ensure_started(self) -> bool:
        self.calls.append("ensure-started")
        self.alive = True
        return True

    def prepare(self) -> PutResult:
        return PutResult(status=200)

    def put(self, key: str, body: bytes) -> PutResult:
        self.puts += 1
        if self.crash_after and self.puts >= self.crash_after:
            self.alive = False
            return PutResult(status=0, transport_error="ConnectionReset")
        if key.startswith("large/"):
            if self.large_puts >= self.fail_after:
                return self.failure
            self.large_puts += 1
        self.history.setdefault(key, []).append(body)
        self.objects[key] = body
        return PutResult(status=200)

    def get(self, key: str) -> GetResult:
        if key not in self.objects and not (self.return_first and key in self.history):
            return GetResult(status=404, transport_error="")
        body = self.history[key][0] if self.return_first else self.objects[key]
        return GetResult(status=200, size=len(body), sha256=hashlib.sha256(body).hexdigest())

    def delete(self, key: str) -> DeleteResult:
        self.calls.append("delete:" + self.delete_method)
        if self.delete_method != "s3-delete":
            return DeleteResult(status=200, method=self.delete_method)
        self.objects.pop(key, None)
        return DeleteResult(status=204, method="s3-delete")

    def health(self) -> dict:
        fields = {"ready": True, "writeQuorum": True, "readQuorum": True, "degradedReasons": []}
        return {"endpoints": {endpoint: {path: {"status": 200, "fields": dict(fields), "body_excerpt": "{}"} for path in HEALTH_PATHS} for endpoint in ENDPOINTS}}

    def restart(self) -> RestartResult:
        self.calls.append("restart")
        if self.delete_on_restart:
            self.objects.clear()
        text = self.restart_log or self.logs.get("after-restart", "")
        detail = "ready" if self.restart_ready else "timeout"
        return RestartResult(self.restart_ready, 3.0, self.delete_on_restart, ["n0:11"], detail, text, self.log_unavailable, True)

    def df(self) -> list[VolumeFact]:
        free = 0 if self.avail_zero else self.free_bytes
        used = max(0, self.fs - free)
        rows = []
        for node in NODES:
            for index, mount in enumerate(MOUNTS):
                rows.append(VolumeFact(node, mount, self.fs, used, 0, free, f"/dev/vd{chr(ord('b') + index)}1", "/dev/vda1", False, True))
        return rows

    def server_log(self, phase: str) -> str:
        return self.logs.get(phase, "")


def case(report: dict, case_id: str) -> dict:
    found = [item for item in report["cases"] if item["id"] == case_id]
    if len(found) != 1:
        raise AssertionError(f"{case_id} appeared {len(found)} times")
    return found[0]


class DecisionTests(unittest.TestCase):
    def test_config_and_docs_keep_the_gate_identity(self):
        defaults = load_defaults()
        self.assertEqual(defaults["gate"], GATE_ID)
        self.assertEqual(defaults["reclaim"]["medium_bytes"], MEDIUM_BYTES)
        self.assertEqual(defaults["reclaim"]["tiny_bytes"], TINY_BYTES)
        self.assertEqual(defaults["volumes"]["target_partition_bytes"], TARGET_PARTITION_BYTES)
        self.assertFalse(defaults["volumes"]["partition_larger_backing_disk"])
        self.assertEqual(tuple(defaults["not_substitutes"]), NOT_SUBSTITUTES)
        document = (ROOT / "docs/4x4-all-volumes-full-and-restart-while-full.md").read_text(encoding="utf-8")
        for heading in (
            "## 1. Background",
            "## 2. Approach / handling plan",
            "## 3. Test cases",
            "## 4. Gate / admission requirements",
            "## 5. Test objectives",
            "## 6. Failure situations",
        ):
            self.assertIn(heading, document)
        self.assertIn("bounded-volume-enospc", document)
        self.assertIn("scanner-delete-recovery-and-enospc", document)
        self.assertIn("DriveEnospc", document)
        self.assertIn("disk-full", document)
        source = (ROOT / "scripts/live_cluster_diskfull.py").read_text(encoding="utf-8")
        self.assertNotIn("validation_heal", source)
        self.assertNotIn("bounded_volume", source)

    def test_billing_and_topology_admission(self):
        self.assertEqual(admit_billing("")["status"], "blocked")
        self.assertEqual(admit_billing("spot")["reasons"], ["spot-billing-refused"])
        self.assertEqual(admit_billing("preemptible")["reasons"], ["spot-billing-refused"])
        self.assertEqual(admit_billing("on-demand")["status"], "admit")
        self.assertEqual(admit_billing("PostPaid")["status"], "admit")
        bounded = admit_volumes(config(), volumes(5196382208))
        self.assertEqual(bounded["status"], "admit")
        oversized = admit_volumes(config(), volumes(20 * 1024 ** 3))
        self.assertEqual(oversized["status"], "fail")
        self.assertIn("volumes-not-bounded", oversized["reasons"])
        allowed = admit_volumes(config(allow_partition=True, confirm_partition=True), volumes(20 * 1024 ** 3))
        self.assertEqual(allowed["status"], "partition")
        self.assertEqual(sum(len(plan) for plan in allowed["actions"].values()), 16)
        root = admit_volumes(config(allow_partition=True, confirm_partition=True), volumes(20 * 1024 ** 3, rootish=True))
        self.assertEqual(root["status"], "fail")
        self.assertIn("volumes-not-bounded", root["reasons"])
        short = admit_volumes(config(nodes=("n0", "n1", "n2")), volumes(5196382208))
        self.assertIn("topology-not-4x4", short["reasons"])

    def test_partition_plan_is_five_gib_and_refuses_root(self):
        planned = plan_partition_actions(volumes(20 * 1024 ** 3)[:4], BOUNDED_MAX_BYTES)
        self.assertEqual(len(planned), 4)
        self.assertEqual({item["size_bytes"] for item in planned}, {TARGET_PARTITION_BYTES})
        self.assertEqual(planned[0]["end_byte"] - planned[0]["start_byte"], TARGET_PARTITION_BYTES)
        self.assertEqual(disk_parent("/dev/nvme0n1p1"), "/dev/nvme0n1")
        self.assertEqual(disk_parent("/dev/vdb1"), "/dev/vdb")
        with self.assertRaises(ValueError):
            plan_partition_actions(volumes(20 * 1024 ** 3, rootish=True)[:4], BOUNDED_MAX_BYTES)
        executed: list[list[str]] = []
        live = {"/data/disk01": {"source": "/dev/vdb1", "fs_bytes": 20 * 1024 ** 3, "is_root": False}}

        def ancestors(source: str) -> set[str]:
            return {"vda"} if "vda" in source else {"vdb"}

        apply_partition_actions(planned[:1], live, "/dev/vda1", executed.append, ancestors)
        self.assertEqual(executed[0], ["umount", "/data/disk01"])
        self.assertIn(["mkfs.ext4", "-F", "-L", "RF01", "/dev/vdb1"], executed)
        with self.assertRaises(RuntimeError):
            apply_partition_actions(planned[:1], {"/data/disk01": {"source": "/dev/vda1", "fs_bytes": 20 * 1024 ** 3, "is_root": True}}, "/dev/vda1", executed.append, ancestors)
        shared = dict(planned[0])
        shared.update(disk="/dev/sda", partition="/dev/sda1", mount="/data/disk01")
        mapper_live = {"/data/disk01": {"source": "/dev/sda3", "fs_bytes": 20 * 1024 ** 3, "is_root": False}}

        def shared_ancestors(_source: str) -> set[str]:
            return {"sda"}

        with self.assertRaises(RuntimeError):
            apply_partition_actions([shared], mapper_live, "/dev/mapper/vg-root", executed.append, shared_ancestors)
        from scripts.live_cluster_diskfull import underlying_disks
        disks = underlying_disks("/dev/mapper/vg-root", lambda source: "/dev/dm-0" if "mapper" in source else source, lambda name: ["sda2"] if name == "dm-0" else [])
        self.assertEqual(disks, {"sda"})
        self.assertIsNone(underlying_disks("/dev/sda3", lambda source: source, lambda _name: None))

    def test_format_identity_and_latest_digest(self):
        admitted = admit_formats(format_rows())
        self.assertTrue(admitted["ok"])
        changed = format_rows("ffffffff-ffff-4fff-8fff-ffffffffffff")
        self.assertFalse(formats_unchanged(format_rows(), changed)["ok"])
        self.assertIn("disk-skipped-or-format-changed", formats_unchanged(format_rows(), changed)["reasons"])
        first = ObjectRecord("large/000000.bin", "a" * 64, 64, 1, 200)
        second = ObjectRecord("large/000000.bin", "b" * 64, 64, 2, 200)
        other = ObjectRecord("large/000001.bin", "c" * 64, 64, 1, 200)
        latest = latest_records([first, other, second])
        self.assertEqual(latest[0].sha256, "b" * 64)
        samples = choose_samples([first, other, second], 3)
        self.assertIn(second.sha256, {item.sha256 for item in samples})
        self.assertNotIn(first.sha256, {item.sha256 for item in samples})

    def test_error_parser_health_and_log_summary(self):
        parsed = parse_s3_error(
            b"<Error><Code>ServiceUnavailable</Code><Message>The service is unavailable. Please retry.</Message><RequestId>9cd72561-d21e-42b1-a3a3-ae1b8e52af06</RequestId></Error>"
        )
        self.assertEqual(parsed["code"], "ServiceUnavailable")
        self.assertEqual(parsed["request_id"], "9cd72561-d21e-42b1-a3a3-ae1b8e52af06")
        fields = extract_fields('{"ready": true, "writeQuorum": true, "degradedReasons": []}')
        self.assertTrue(claims_writable(fields))
        summary = summarize_server_log("DiskFull and skipping disk")
        self.assertTrue(summary["disk_full"])
        self.assertTrue(summary["disk_skipped"])
        self.assertFalse(summarize_server_log("rpc 500")["enospc_string"])

    def test_stop_script_does_not_delete_or_format(self):
        stop = build_remote("stop", {"service": "rustfs", "pidfile": "/var/run/rustfs.pid", "grace": 10})
        compile(stop, "stop.py", "exec")
        self.assertNotIn("mkfs", stop)
        self.assertNotIn("pkill", stop)
        self.assertNotIn("wipefs", stop)
        self.assertNotIn("os.remove", stop)
        self.assertIn("SIGTERM", stop)
        self.assertIn("SIGKILL", stop)
        self.assertIn("--timeout", stop)
        self.assertIn('"stopped": stopped', stop)
        self.assertIn('"deleted_user_data": False', stop)
        partition = build_remote("partition", {"actions": []})
        compile(partition, "partition.py", "exec")
        self.assertIn("mkfs.ext4", partition)
        for kind in ("inspect", "processes", "formats", "start", "logs"):
            compile(build_remote(kind, {"mounts": list(MOUNTS), "node": "n0", "service": "rustfs", "pidfile": "/var/run/rustfs.pid", "grace": 1, "start_argv": []}), f"{kind}.py", "exec")
        with self.assertRaises(ValueError):
            validate_start_argv(["/bin/rm", "-rf", "/data"])
        validate_start_argv(["/usr/local/bin/rustfs", "server", "http://n0:9000/data/disk{01...04}"])

    def test_signal_and_mount_helpers(self):
        killed = []

        def kill(pid: int, sig: int) -> None:
            killed.append((pid, sig))

        alive = {7}

        def is_alive(pid: int) -> bool:
            return pid in alive

        def sleep(_seconds: float) -> None:
            alive.clear()

        quiet = signal_pids([7], 3, sleep, kill, is_alive)
        self.assertEqual(quiet["sigkill"], [])
        self.assertEqual(killed[0][0], 7)
        forced = signal_pids([9], 2, lambda _seconds: None, kill, lambda _pid: True)
        self.assertEqual(forced["sigkill"], [9])
        rows = parse_mountinfo("36 35 98:0 / / rw - ext4 /dev/vda1 rw\n37 36 99:0 / /data/disk01 rw - ext4 /dev/vdb1 rw\n")
        self.assertEqual(rows[1]["mount"], "/data/disk01")
        self.assertEqual(rows[1]["source"], "/dev/vdb1")
        with tempfile.TemporaryDirectory() as directory:
            proc = Path(directory) / "4242"
            proc.mkdir()
            (proc / "comm").write_text("rustfs\n", encoding="utf-8")
            self.assertEqual(rustfs_pids(directory), [4242])

    def test_happy_path_records_503_health_mismatch_and_latest_sha(self):
        cluster = Cluster()
        report = run_gate(cluster, config())
        self.assertEqual(report["verdict"], "pass", report["failure_reasons"])
        self.assertTrue(report["live_gate_pass"])
        self.assertFalse(report["substitutes_accepted"])
        self.assertEqual([item["id"] for item in report["cases"]], list(CASE_IDS))
        self.assertEqual(case(report, "2-failure-observability")["observed_statuses"], [503])
        self.assertEqual(case(report, "2-failure-observability")["observed_codes"], ["ServiceUnavailable"])
        self.assertFalse(case(report, "2-failure-observability")["explicit_capacity_error"])
        self.assertTrue(case(report, "4-health-vs-write-capability")["health_claims_writable_while_puts_fail"])
        self.assertTrue(case(report, "7-post-delete-rewrite")["avail_still_zero"])
        self.assertNotIn(SECRET, json.dumps(report))
        self.assertNotIn("partition", cluster.calls)
        self.assertTrue(any(item.startswith("delete:s3-delete") for item in cluster.calls))

    def test_failure_modes(self):
        crashed = Cluster()
        crashed.crash_after = 2
        report = run_gate(crashed, config())
        self.assertEqual(report["verdict"], "fail")
        self.assertIn("process-exited-during-fill", report["failure_reasons"])
        self.assertEqual(case(report, "6-cold-restart-while-full")["verdict"], "not-run")

        stale = Cluster()
        stale.return_first = True
        report = run_gate(stale, config())
        self.assertIn("sha-mismatch-against-latest-digest", report["failure_reasons"])

        blind = Cluster()
        blind.health = lambda: {"endpoints": {}}
        report = run_gate(blind, config())
        self.assertIn("health-snapshot-missing", report["failure_reasons"])

        down = Cluster()
        down.restart_ready = False
        report = run_gate(down, config())
        self.assertIn("cluster-not-ready-after-full-restart", report["failure_reasons"])

        wiped = Cluster()
        wiped.delete_on_restart = True
        report = run_gate(wiped, config())
        self.assertIn("data-deleted-before-restart", report["failure_reasons"])

        skipped = Cluster()
        skipped.restart_log = "skipping disk /dev/vdb1"
        report = run_gate(skipped, config())
        self.assertIn("disk-skipped-or-format-changed", report["failure_reasons"])

        changed = Cluster()
        original = changed.restart

        def restart_and_change() -> RestartResult:
            changed.format_state = format_rows("ffffffff-ffff-4fff-8fff-ffffffffffff")
            return original()

        changed.restart = restart_and_change
        report = run_gate(changed, config())
        self.assertIn("disk-skipped-or-format-changed", report["failure_reasons"])

        raw = Cluster()
        raw.delete_method = "filesystem-wipe"
        report = run_gate(raw, config())
        self.assertIn("filesystem-wipe-used", report["failure_reasons"])

        explicit = Cluster()
        explicit.failure = PutResult(status=507, code="InsufficientStorage", message="no space", body_bytes=8, body_excerpt="InsufficientStorage")
        report = run_gate(explicit, config())
        self.assertEqual(report["verdict"], "pass", report["failure_reasons"])
        self.assertTrue(case(report, "2-failure-observability")["explicit_capacity_error"])

        roomy = Cluster()
        roomy.avail_zero = False
        roomy.free_bytes = roomy.fs // 2
        report = run_gate(roomy, config())
        self.assertIn("volumes-not-full", report["failure_reasons"])
        self.assertNotIn("restart", roomy.calls)

        flaky = Cluster()

        def alternating(key: str, body: bytes) -> PutResult:
            if key.startswith("large/") and flaky.puts % 2 == 0:
                flaky.puts += 1
                return PutResult(status=503, code="ServiceUnavailable", message="retry", body_bytes=4, body_excerpt="503")
            flaky.puts += 1
            flaky.history.setdefault(key, []).append(body)
            flaky.objects[key] = body
            return PutResult(status=200)

        flaky.put = alternating
        report = run_gate(flaky, config())
        self.assertIn("fill-did-not-reach-full", report["failure_reasons"])
        self.assertNotEqual(report["verdict"], "pass")

        empty = Cluster()
        empty.failure = PutResult(status=503)
        report = run_gate(empty, config())
        self.assertIn("no-observable-client-error", report["failure_reasons"])

        timed = Cluster()

        def timed_out() -> dict:
            snap = Cluster.health(timed)
            for paths in snap["endpoints"].values():
                for path in ("/ready", "/health"):
                    paths[path]["status"] = 0
                    paths[path]["transport_error"] = "timeout"
            return snap

        timed.health = timed_out
        report = run_gate(timed, config())
        self.assertIn("health-snapshot-missing", report["failure_reasons"])

        missing_log = Cluster()
        missing_log.log_unavailable = True
        missing_log.restart_log = ""
        missing_log.logs["after-restart"] = ""
        report = run_gate(missing_log, config())
        self.assertIn("restart-log-unavailable", report["failure_reasons"])

        report = run_gate(Cluster(), config(stop_after_failures=0))
        self.assertIn("invalid-gate-settings", report["failure_reasons"])

        spot = Cluster()
        report = run_gate(spot, config(billing="spot"))
        self.assertEqual(report["verdict"], "fail")
        self.assertEqual(spot.calls, [])
        self.assertIn("spot-billing-refused", report["failure_reasons"])

        oversized = Cluster(fs_bytes=20 * 1024 ** 3)
        report = run_gate(oversized, config())
        self.assertIn("volumes-not-bounded", report["failure_reasons"])
        self.assertNotIn("partition", oversized.calls)

        partitioned = Cluster(fs_bytes=20 * 1024 ** 3)
        report = run_gate(partitioned, config(allow_partition=True, confirm_partition=True))
        self.assertEqual(report["verdict"], "pass", report["failure_reasons"])
        self.assertIn("partition", partitioned.calls)


class InvocationTests(unittest.TestCase):
    def environment(self, **overrides) -> dict:
        env = {
            "RUSTFS_DISKFULL_NODES": "n0 n1 n2 n3",
            "RUSTFS_DISKFULL_ENDPOINTS": "http://10.0.0.1:9000,http://10.0.0.2:9000 http://10.0.0.3:9000 http://10.0.0.4:9000",
            "RUSTFS_DISKFULL_SSH_USER": "ubuntu",
            "RUSTFS_ACCESS_KEY": ACCESS,
            "RUSTFS_SECRET_KEY": SECRET,
            "RUSTFS_DISKFULL_BILLING": "on-demand",
            "RUSTFS_DISKFULL_BUCKET": "rf-diskfull-test",
        }
        env.update(overrides)
        return env

    def test_missing_environment_is_blocked_and_redacted(self):
        args = type("Args", (), {"allow_partition": False, "yes": False, "evidence_dir": ""})()
        resolved, problem = resolve_invocation({"RUSTFS_ACCESS_KEY": ACCESS, "RUSTFS_SECRET_KEY": SECRET}, args)
        self.assertIsNone(resolved)
        self.assertEqual(problem["verdict"], "blocked")
        self.assertIn("environment-not-provided", problem["failure_reasons"])
        self.assertFalse(problem["live_gate_pass"])
        self.assertNotIn(SECRET, json.dumps(problem))
        _resolved, spot = resolve_invocation(self.environment(RUSTFS_DISKFULL_BILLING="spot"), args)
        self.assertEqual(spot["verdict"], "fail")
        self.assertIn("spot-billing-refused", spot["failure_reasons"])
        _resolved, short = resolve_invocation(self.environment(RUSTFS_DISKFULL_NODES="n0 n1"), args)
        self.assertIn("topology-not-4x4", short["failure_reasons"])

    def test_cli_check_and_dry_run_are_not_passes(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(main(["--check-config"]), 0)
            code = main(["--dry-run", "--evidence-dir", directory], env=self.environment())
            self.assertEqual(code, 2)
            report = json.loads((Path(directory) / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["verdict"], "blocked")
            self.assertFalse(report["live_gate_pass"])
            self.assertNotIn(SECRET, json.dumps(report))
            blocked = main(["--evidence-dir", directory], env={"RUSTFS_SECRET_KEY": SECRET})
            self.assertEqual(blocked, 2)

    def test_ssh_key_must_be_private(self):
        args = type("Args", (), {"allow_partition": False, "yes": False, "evidence_dir": ""})()
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / "id"
            key.write_text("not-a-real-key\n", encoding="utf-8")
            os.chmod(key, 0o644)
            _resolved, loose = resolve_invocation(self.environment(RUSTFS_DISKFULL_SSH_KEY_PATH=str(key)), args)
            self.assertEqual(loose["verdict"], "fail")
            os.chmod(key, 0o600)
            resolved, problem = resolve_invocation(self.environment(RUSTFS_DISKFULL_SSH_KEY_PATH=str(key)), args)
            self.assertIsNone(problem)
            self.assertEqual(resolved.ssh_key_path, str(key))
            self.assertNotIn(SECRET, json.dumps(resolved.public_view()))

    def test_redaction_removes_credentials(self):
        cleaned = redact_value({"note": f"Authorization leaked {SECRET}", "sig": "Signature=abcdef"}, [SECRET])
        self.assertNotIn(SECRET, json.dumps(cleaned))
        self.assertIn("[REDACTED]", cleaned["note"])


class HttpGateTests(unittest.TestCase):
    def test_real_client_observes_503_and_keeps_the_latest_object(self):
        state = {"objects": {}, "large_puts": 0, "auth": False, "hash_ok": False}

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                path = urlsplit(self.path).path
                if path in HEALTH_PATHS:
                    body = json.dumps({"ready": True, "writeQuorum": True, "readQuorum": True, "degradedReasons": []}).encode()
                    self._send(200, body)
                    return
                key = unquote(path.split("/", 2)[-1])
                body = state["objects"].get(key)
                if body is None:
                    self._send(404, b"<Error><Code>NoSuchKey</Code><Message>missing</Message></Error>")
                    return
                self._send(200, body)

            def do_PUT(self):
                length = int(self.headers.get("Content-Length") or "0")
                body = self.rfile.read(length)
                path = urlsplit(self.path).path
                if self.headers.get("Authorization", "").startswith("AWS4-HMAC-SHA256"):
                    state["auth"] = True
                if self.headers.get("x-amz-content-sha256") == hashlib.sha256(body).hexdigest():
                    state["hash_ok"] = True
                if path.strip("/").count("/") == 0:
                    self._send(200, b"")
                    return
                key = unquote(path.split("/", 2)[-1])
                if key.startswith("large/") and len(body) >= 64:
                    if state["large_puts"] >= 8:
                        self._send(503, b"<Error><Code>ServiceUnavailable</Code><Message>The service is unavailable. Please retry.</Message><RequestId>req-http</RequestId></Error>")
                        return
                    state["large_puts"] += 1
                state["objects"][key] = body
                self._send(200, b"")

            def do_DELETE(self):
                key = unquote(urlsplit(self.path).path.split("/", 2)[-1])
                state["objects"].pop(key, None)
                self._send(204, b"")

            def _send(self, status: int, body: bytes) -> None:
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format: str, *_args) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            endpoint = f"http://127.0.0.1:{port}"
            gate = config(endpoints=(endpoint, endpoint, endpoint, endpoint), request_timeout_seconds=5)
            http = HttpS3(gate, now=lambda: "20261204T120000Z")
            cluster = Cluster()
            cluster.prepare = http.prepare
            cluster.put = http.put
            cluster.get = http.get
            cluster.delete = http.delete
            cluster.health = http.health
            report = run_gate(cluster, gate)
            self.assertEqual(report["verdict"], "pass", report["failure_reasons"])
            self.assertEqual(case(report, "2-failure-observability")["observed_codes"], ["ServiceUnavailable"])
            self.assertTrue(case(report, "4-health-vs-write-capability")["health_claims_writable_while_puts_fail"])
            self.assertTrue(state["auth"])
            self.assertTrue(state["hash_ok"])
            self.assertNotIn(SECRET, json.dumps(report))
            ready, _elapsed = LiveCluster(gate, s3=http, sleep=lambda _seconds: None, clock=lambda: 0.0).wait_ready()
            self.assertTrue(ready)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
