#!/usr/bin/env python3

import unittest
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import Mock, create_autospec, patch

from scripts.validation_pool.case_plan import POOL_CASE_IDS, pool_harness_scored_cases
from scripts.validation_pool.pool_helpers import active_endpoint_indices, active_fixture_bytes, active_rebalance_fixture_bytes

sys.path.insert(0, str(Path(__file__).parent / "scripts/validation_pool"))
from pool_behavior import PoolHarness
from pool_status import (
    PoolStatusError,
    decommission_active,
    gate_contention_journal_records,
    rebalance_complete,
)


class PoolContractTest(unittest.TestCase):
    def test_expansion_hook_seeds_checks_and_removes_its_own_probe(self) -> None:
        script = (Path(__file__).parent / "scripts/validation_pool/run_case.sh").read_text()
        hook = script[script.index("check_marker() {"):script.index("\nhook_json() {")]
        harness = r'''
set -eu
check_marker() { :; }
cleanup_runtime() { :; }
die() { echo "$*" >&2; exit 1; }
seed_pool_probe_objects() {
    printf '%s\n' "$PROBE_MANIFEST_FILE" > "$TRACE/manifest"
    printf '%s\n' "$PROBE_BUCKET" > "$TRACE/bucket"
    printf 'probe-01.bin\t7\tdigest\n' > "$PROBE_MANIFEST_FILE"
}
step5_expand_pool2() {
    [ -s "$PROBE_MANIFEST_FILE" ] || exit 37
    [ "$MODE" != corrupt ] || exit 38
    touch "$TRACE/verified"
}
admin_api() {
    [ "$1" = DELETE ] && [ -f "$TRACE/verified" ] || exit 39
    printf '%s\n' "$2" >> "$TRACE/deleted"
}
admin_api_code() { if [ "$MODE" = cleanup-error ]; then echo 503; else echo 204; fi; }
'''
        for mode in ("healthy", "corrupt", "cleanup-error"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                result = subprocess.run(
                    ["bash", "-c", hook + harness + "\npool_hook topology --layout expanded"],
                    env={**os.environ, "TRACE": temp, "TMPDIR": temp, "MODE": mode,
                         "POOL_VALIDATION_RUN_ID": "pool.status-unit", "PROBE_BUCKET": "preexisting",
                         "PROBE_MANIFEST_FILE": str(root / "preexisting.tsv")},
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode == 0, mode == "healthy", result.stderr)
                self.assertTrue((root / "manifest").exists(), "the hook must seed before expanding")
                manifest = Path((root / "manifest").read_text().strip())
                self.assertNotEqual(manifest, root / "preexisting.tsv")
                self.assertFalse(manifest.exists())
                bucket = (root / "bucket").read_text().strip()
                self.assertNotEqual(bucket, "preexisting")
                if mode == "healthy":
                    self.assertEqual((root / "deleted").read_text().splitlines(), [f"/{bucket}/probe-01.bin", f"/{bucket}"])
                elif mode == "corrupt":
                    self.assertFalse((root / "deleted").exists())
                else:
                    self.assertEqual((root / "deleted").read_text().splitlines(), [f"/{bucket}/probe-01.bin"])

    def test_environment_hooks_handle_missing_service_and_file_logs(self) -> None:
        script = (Path(__file__).parent / "scripts/validation_pool/run_case.sh").read_text()
        self.assertIn("is not installed; stop skipped", script)
        self.assertIn("/var/log/rustfs/*.log", script)
        self.assertIn("--rawfile output0", script)
        self.assertIn("--rawfile output1", script)
        self.assertNotIn('--arg output0 "${output0}"', script)
        self.assertNotIn("2>/dev/null || true", script)
        self.assertIn("__RUSTFS_LOG_TAIL_TRUNCATED__", script)
        self.assertIn("no decommission logs collected", script)

    def test_json_hook_keeps_stderr_separate(self) -> None:
        harness = PoolHarness.__new__(PoolHarness)
        harness.events = Mock()
        harness.secrets = []
        with tempfile.TemporaryDirectory() as temp:
            harness.evidence_dir = Path(temp)
            harness.case_dir = harness.evidence_dir / "cases"
            harness.case_dir.mkdir()
            command = json.dumps([
                sys.executable,
                "-c",
                "import json,sys; print(json.dumps({'ok': True})); print('journal warning', file=sys.stderr)",
            ])
            reference = harness.hook("pool.decommission", "journal", command, separate_stderr=True)
            self.assertEqual(
                json.loads((harness.evidence_dir / reference).read_text(encoding="utf-8")),
                {"ok": True},
            )
            stderr_logs = list(harness.case_dir.rglob("journal.stderr.log"))
            self.assertEqual(1, len(stderr_logs))
            self.assertIn("journal warning", stderr_logs[0].read_text(encoding="utf-8"))

    def test_catalog_drives_case_selection(self) -> None:
        self.assertEqual(16, len(POOL_CASE_IDS))
        self.assertEqual(("pool.status",), pool_harness_scored_cases(["pool.status"]))
        self.assertEqual(
            ("pool.hot-reload-expand", "pool.hot-reload-decommission", "pool.hot-reload-negative-guards"),
            pool_harness_scored_cases([
                "pool.hot-reload-expand",
                "pool.hot-reload-decommission",
                "pool.hot-reload-negative-guards",
            ]),
        )
        with self.assertRaises(ValueError):
            pool_harness_scored_cases(["pool.missing"])

    def test_two_node_layout_and_active_fixture_size(self) -> None:
        self.assertEqual((0,), active_endpoint_indices(2, "initial"))
        self.assertEqual((0, 1), active_endpoint_indices(2, "expanded"))
        self.assertEqual((1,), active_endpoint_indices(2, "retired"))
        self.assertEqual(32 * 1024 * 1024, active_fixture_bytes(1024))
        self.assertEqual(128 * 1024 * 1024, active_rebalance_fixture_bytes(1024))


class GateContentionReasonTests(unittest.TestCase):
    SINCE = "2026-12-07T12:00:00Z"

    @staticmethod
    def record(error: str, timestamp: str = "2026-12-07T12:00:01Z") -> str:
        return json.dumps({
            "timestamp": timestamp,
            "event": "decommission_entry",
            "state": "entry_deferred",
            "message": "Decommission entry deferred after exhausting its attempts on target capacity contention",
            "error": error,
        })

    def journal(self, *lines: str) -> dict:
        return {"mode": "decommission-journal", "since": self.SINCE, "nodes": {"node-1": "\n".join(lines)}}

    @staticmethod
    def status(capacity_reason: str) -> dict:
        return {"pools": [{
            "id": 0,
            "cmdline": "pool-0",
            "status": "running",
            "poolStatus": "decommissioning",
            "decommissionInfo": {
                "complete": False,
                "failed": False,
                "canceled": False,
                "queued": False,
                "waitingReason": "capacity",
                "capacityBlockedReason": capacity_reason,
            },
        }]}

    def test_gate_contention_names_the_gate(self) -> None:
        records = gate_contention_journal_records(
            self.journal(self.record("decommission_capacity_gate_busy: target pool 1 capacity mutation gate is busy")),
            since=self.SINCE,
            node_count=1,
        )
        self.assertEqual(1, len(records))
        self.assertEqual("node-1", records[0]["node"])

    def test_low_free_space_wording_is_rejected(self) -> None:
        stale = (
            "decommission_capacity_blocked: Storage reached its minimum free drive threshold.: "
            "target pool 1 target capacity mutation gate is busy"
        )
        with self.assertRaisesRegex(PoolStatusError, "low free space"):
            gate_contention_journal_records(self.journal(self.record(stale)), since=self.SINCE, node_count=1)
        with self.assertRaisesRegex(PoolStatusError, "low free space"):
            decommission_active(self.status(stale), 0, require_progress=False)

    def test_unidentified_gate_contention_is_rejected(self) -> None:
        with self.assertRaisesRegex(PoolStatusError, "does not identify"):
            gate_contention_journal_records(
                self.journal(self.record("target pool 1 capacity mutation gate is busy")),
                since=self.SINCE,
                node_count=1,
            )

    def test_records_before_the_collection_window_are_ignored(self) -> None:
        with self.assertRaisesRegex(PoolStatusError, "missing fresh gate-contention evidence"):
            gate_contention_journal_records(
                self.journal(
                    json.dumps({"timestamp": self.SINCE, "event": "decommission_state", "state": "routine_started"}),
                    self.record(
                        "decommission_capacity_gate_busy: target pool 1 capacity mutation gate is busy",
                        timestamp="2026-12-07T11:59:59Z",
                    ),
                ),
                since=self.SINCE,
                node_count=1,
            )

    def test_truncated_tail_without_pre_window_records_is_rejected(self) -> None:
        with self.assertRaisesRegex(PoolStatusError, "truncated within the collection window"):
            gate_contention_journal_records(
                self.journal(
                    self.record("decommission_capacity_gate_busy: target pool 1 capacity mutation gate is busy"),
                    "__RUSTFS_LOG_TAIL_TRUNCATED__",
                ),
                since=self.SINCE,
                node_count=1,
            )

    def test_truncated_tail_with_pre_window_records_is_accepted(self) -> None:
        records = gate_contention_journal_records(
            self.journal(
                json.dumps({"timestamp": "2026-12-07T11:59:59Z", "event": "decommission_state", "state": "old"}),
                "__RUSTFS_LOG_TAIL_TRUNCATED__",
                self.record("decommission_capacity_gate_busy: target pool 1 capacity mutation gate is busy"),
            ),
            since=self.SINCE,
            node_count=1,
        )
        self.assertEqual(1, len(records))

    def test_truncated_tail_starting_at_the_window_is_accepted(self) -> None:
        records = gate_contention_journal_records(
            self.journal(
                json.dumps({"timestamp": self.SINCE, "event": "decommission_state", "state": "start"}),
                "__RUSTFS_LOG_TAIL_TRUNCATED__",
                self.record("decommission_capacity_gate_busy: target pool 1 capacity mutation gate is busy"),
            ),
            since=self.SINCE,
            node_count=1,
        )
        self.assertEqual(1, len(records))

    def test_missing_contention_is_rejected(self) -> None:
        with self.assertRaisesRegex(PoolStatusError, "missing fresh gate-contention evidence"):
            gate_contention_journal_records(
                self.journal(json.dumps({"timestamp": self.SINCE, "event": "decommission_state", "state": "routine_started"})),
                since=self.SINCE,
                node_count=1,
            )

    def test_empty_journal_is_rejected(self) -> None:
        with self.assertRaisesRegex(PoolStatusError, "no fresh decommission records"):
            gate_contention_journal_records(self.journal(), since=self.SINCE, node_count=1)

    def test_non_json_journal_is_rejected(self) -> None:
        with self.assertRaisesRegex(PoolStatusError, "no fresh decommission records"):
            gate_contention_journal_records(
                self.journal("plain log line without a structured record"),
                since=self.SINCE,
                node_count=1,
            )

    def test_journal_without_fresh_decommission_events_is_rejected(self) -> None:
        with self.assertRaisesRegex(PoolStatusError, "no fresh decommission records"):
            gate_contention_journal_records(
                self.journal(json.dumps({"timestamp": self.SINCE, "event": "startup", "state": "ready"})),
                since=self.SINCE,
                node_count=1,
            )

    def test_fixed_pause_reason_is_accepted(self) -> None:
        fixed = "decommission_capacity_gate_busy: target pool 1 capacity mutation gate is busy"
        self.assertTrue(decommission_active(self.status(fixed), 0, require_progress=False))


class DecommissionContentionCaseTests(unittest.TestCase):
    def test_case_scopes_both_concurrency_knobs_and_validates_the_journal(self) -> None:
        harness = PoolHarness.__new__(PoolHarness)
        harness.args = SimpleNamespace(diagnostic_hook='["journal-hook"]', node_endpoint=("http://node-1",))
        harness.events = Mock()
        harness.save_json = Mock()
        harness.start_decommission = Mock()
        harness.wait_decommission = Mock()
        harness.census = Mock()
        harness.assert_inventory = Mock()
        observed: dict[str, object] = {}

        def seed(case_id: str) -> list[tuple[str, list]]:
            observed["entry_concurrency"] = os.environ.get("RUSTFS_DECOMMISSION_ENTRY_CONCURRENCY")
            observed["bucket_concurrency"] = os.environ.get("RUSTFS_DECOMMISSION_BUCKET_CONCURRENCY")
            return [("bucket", [])]

        def retire(case_id: str) -> Mock:
            observed["retire_entry_concurrency"] = os.environ.get("RUSTFS_DECOMMISSION_ENTRY_CONCURRENCY")
            observed["retire_bucket_concurrency"] = os.environ.get("RUSTFS_DECOMMISSION_BUCKET_CONCURRENCY")
            return Mock()

        harness.seed_decommission_contention_buckets = Mock(side_effect=seed)
        harness.retire_decommissioned_pool = Mock(side_effect=retire)
        since = "2026-12-07T12:00:00Z"
        with tempfile.TemporaryDirectory() as temp:
            harness.evidence_dir = Path(temp)
            journal_lines = [
                json.dumps({"timestamp": since, "event": "decommission_state", "state": "routine_started"}),
                json.dumps({
                    "timestamp": since,
                    "event": "decommission_entry",
                    "state": "entry_deferred",
                    "error": "decommission_capacity_gate_busy: target pool 1 capacity mutation gate is busy",
                }),
            ]
            (harness.evidence_dir / "journal.json").write_text(json.dumps({
                "mode": "decommission-journal",
                "since": since,
                "nodes": {"node-1": "\n".join(journal_lines)},
            }), encoding="utf-8")
            harness.hook = Mock(return_value="journal.json")
            prior_entry = os.environ.get("RUSTFS_DECOMMISSION_ENTRY_CONCURRENCY")
            prior_bucket = os.environ.get("RUSTFS_DECOMMISSION_BUCKET_CONCURRENCY")
            os.environ["RUSTFS_DECOMMISSION_ENTRY_CONCURRENCY"] = "7"
            os.environ["RUSTFS_DECOMMISSION_BUCKET_CONCURRENCY"] = "3"
            try:
                with patch("pool_behavior.utc_now", return_value=since):
                    harness.case_decommission("pool.decommission")
                self.assertEqual("7", os.environ["RUSTFS_DECOMMISSION_ENTRY_CONCURRENCY"])
                self.assertEqual("3", os.environ["RUSTFS_DECOMMISSION_BUCKET_CONCURRENCY"])
            finally:
                if prior_entry is None:
                    os.environ.pop("RUSTFS_DECOMMISSION_ENTRY_CONCURRENCY", None)
                else:
                    os.environ["RUSTFS_DECOMMISSION_ENTRY_CONCURRENCY"] = prior_entry
                if prior_bucket is None:
                    os.environ.pop("RUSTFS_DECOMMISSION_BUCKET_CONCURRENCY", None)
                else:
                    os.environ["RUSTFS_DECOMMISSION_BUCKET_CONCURRENCY"] = prior_bucket
        self.assertEqual("64", observed["entry_concurrency"])
        self.assertEqual("8", observed["bucket_concurrency"])
        self.assertEqual("7", observed["retire_entry_concurrency"])
        self.assertEqual("3", observed["retire_bucket_concurrency"])
        self.assertEqual(
            ("--phase", "decommission-complete", "--since", since),
            harness.hook.call_args.args[3],
        )
        saved = harness.save_json.call_args.args
        self.assertEqual("decommission-gate-contention.json", saved[1])
        self.assertEqual(1, saved[2]["buckets"])
        self.assertEqual(1, len(saved[2]["records"]))

    def test_case_requires_the_journal_hook(self) -> None:
        harness = PoolHarness.__new__(PoolHarness)
        harness.args = SimpleNamespace(diagnostic_hook=None, node_endpoint=("http://node-1",))
        with self.assertRaisesRegex(RuntimeError, "journal hook"):
            harness.case_decommission("pool.decommission")


class RebalanceWindowTests(unittest.TestCase):
    def document(self, status="Started", objects=0):
        return {"id": "operation-1", "pools": [{"id": 0, "status": status, "used": 0.5,
                "cleanupWarnings": {"count": 0}, "progress": {"objects": objects}}]}

    def harness(self, document):
        harness = PoolHarness.__new__(PoolHarness)
        harness.args = SimpleNamespace(endpoint="http://test.invalid", active_timeout=1, timeout=1, fixture_bytes=1024,
                                       fixture_objects=128, active_rebalance_fixture_bytes=128 * 1024**2)
        harness.signed_request = Mock(return_value=(200, {}, json.dumps(document).encode()))
        harness.save_json = Mock()
        harness.rebalance_status = Mock(return_value=document)
        harness.rebalance_fixture_size = Mock(return_value=128 * 1024**2)
        def wait_once(case, description, probe, **kwargs):
            matched, value = probe()
            if not matched:
                raise AssertionError("predicate did not match")
            return value
        harness.wait_until = wait_once
        return harness

    def test_started_with_progress_enters_active_window(self):
        document = self.document(objects=10)
        harness = self.harness(document)
        self.assertEqual(harness.wait_rebalance("case", "operation-1", "active"), document)

    def test_unpublished_progress_does_not_satisfy_the_source_oracle(self):
        harness = self.harness(self.document())
        with self.assertRaisesRegex(AssertionError, "predicate did not match"):
            harness.wait_rebalance("case", "operation-1", "active")

    def test_completed_does_not_replace_active_window(self):
        harness = self.harness(self.document("Completed", 10))
        with self.assertRaisesRegex(AssertionError, "completed before"):
            harness.wait_rebalance("case", "operation-1", "active")
        self.assertTrue(harness.save_json.called)

    def test_completion_during_parity_checks_fails_the_window(self):
        harness = self.harness(self.document(objects=10))
        harness.rebalance_status.return_value = self.document("Completed", 10)
        with self.assertRaisesRegex(AssertionError, "parity checks"):
            harness.wait_rebalance("case", "operation-1", "active")

    def test_final_completion_still_requires_migration_progress(self):
        self.assertFalse(rebalance_complete(self.document("Completed"), "operation-1"))
        self.assertTrue(rebalance_complete(self.document("Completed", 10), "operation-1"))

    def test_live_io_cannot_pass_when_operation_completed_during_io(self):
        harness = self.harness(self.document("Completed", 10))
        harness.seed_and_expand = Mock(return_value=("bucket", []))
        harness.start_rebalance = Mock(return_value="operation-1")
        harness.wait_rebalance = Mock()
        harness.exercise_live_io = Mock(return_value=[])
        harness.assert_inventory = Mock()
        with self.assertRaisesRegex(AssertionError, "did not remain active"):
            harness.case_rebalance_live_io("case")
        self.assertEqual(harness.wait_rebalance.call_count, 1)
        harness.assert_inventory.assert_not_called()

    def test_large_rebalance_fixture_has_a_capacity_admission_check(self):
        harness = self.harness(self.document())
        harness.admin_json = Mock(return_value={"disks": [
            {"state": "ok", "totalspace": 20 * 1024**3, "usedspace": 1024**3} for _ in range(4)
        ]})
        self.assertEqual(PoolHarness.rebalance_fixture_size(harness, "case"), 128 * 1024**2)
        harness.admin_json.return_value = {"disks": [
            {"state": "ok", "totalspace": 1024**3, "usedspace": 0} for _ in range(4)
        ]}
        with self.assertRaisesRegex(RuntimeError, "ENVIRONMENT-CAPACITY"):
            PoolHarness.rebalance_fixture_size(harness, "case")


class HotReloadPoolCaseTests(unittest.TestCase):
    def make_harness(self) -> PoolHarness:
        harness = PoolHarness.__new__(PoolHarness)
        harness.args = SimpleNamespace(
            endpoint="http://test.invalid",
            access_key="root-key",
            secret_key="root-secret",
            region="us-east-1",
            fixture_bytes=1024,
            topology_hook="topology-hook",
            timeout=1,
            poll_interval=0,
        )
        harness.secrets = {"root-key", "root-secret"}
        harness.client = Mock()
        harness.save_json = Mock()
        harness.created_buckets = set()
        harness.events = Mock()
        harness.hook = Mock()
        harness.pool_snapshot = Mock()
        harness.bucket_name = Mock(return_value="hot-reload-bucket")
        harness.put_inventory = create_autospec(
            harness.put_inventory, side_effect=lambda *args, **kwargs: [kwargs.get("prefix", "baseline")]
        )
        harness.seed_and_expand = Mock(return_value=("hot-reload-bucket", [("obj-1", "sha-1")]))
        harness.assert_inventory = Mock()
        harness.start_decommission = Mock()
        harness.wait_decommission = Mock()
        return harness

    def test_hot_reload_expand_asserts_pid_preservation_and_generation_advance(self) -> None:
        harness = self.make_harness()
        harness.admin_json = Mock(return_value={"processPid": 4242, "topologyGeneration": 1})
        harness.admin_post_json = Mock(side_effect=[
            (200, {"active": True, "configLocked": True}),
            (200, {"valid": True, "canExitMaintenance": True}),
            (200, {"ready": False, "readyForHotReload": False}),
            (200, {"ready": True, "readyForHotReload": True}),
            (200, {"reloaded": True, "zeroDowntime": True, "processPid": 4242, "newGeneration": 2, "previousPoolCount": 1, "newPoolCount": 2}),
        ])
        harness.case_hot_reload_expand("pool.hot-reload-expand")
        self.assertEqual(harness.assert_inventory.call_count, 2)
        harness.client.create_bucket.assert_called_once_with(Bucket="hot-reload-bucket")
        self.assertEqual(harness.created_buckets, {"hot-reload-bucket"})
        self.assertEqual(harness.assert_inventory.call_args.args[3], ["baseline", "maintenance"])
        harness.hook.assert_called_once_with(
            "pool.hot-reload-expand", "prepare-expanded-pool", "topology-hook",
            ("--layout", "prepare-expand"),
        )
        harness.pool_snapshot.assert_called_once_with("pool.hot-reload-expand", "after-hot-reload", 2)


        # PID change must fail the zero-downtime contract.
        harness.admin_post_json = Mock(side_effect=[
            (200, {"active": True, "configLocked": True}),
            (200, {"valid": True, "canExitMaintenance": True}),
            (200, {"ready": True, "readyForHotReload": True}),
            (200, {"reloaded": True, "zeroDowntime": True, "processPid": 9999, "newGeneration": 2, "previousPoolCount": 1, "newPoolCount": 2}),
        ])
        with self.assertRaisesRegex(AssertionError, "changed process PID"):
            harness.case_hot_reload_expand("pool.hot-reload-expand")

    def test_hot_reload_decommission_uses_the_surviving_peer(self) -> None:
        harness = self.make_harness()
        endpoints = ["http://node1", "http://node2", "http://node3", "http://node4"]
        harness.args.node_endpoint = endpoints
        harness.initial_endpoint = endpoints[0]
        harness.node_clients = {ep: Mock() for ep in endpoints}
        harness.s3_client = Mock(side_effect=harness.node_clients.__getitem__)
        harness.rc_configured = False
        pools = ["https://node{1...2}:9000/data{1...4}", "https://node{3...4}:9000/data{1...4}"]
        harness.admin_json = Mock(side_effect=[
            {"processPid": 4242, "topologyGeneration": 2, "activeVolumes": pools},
            {"processPid": 4242, "active": False, "topologyGeneration": 3, "activeVolumes": pools[1:]},
        ])
        harness.admin_post_json = Mock(side_effect=[
            (200, {"active": True, "configLocked": True}),
            (200, {"valid": True, "canExitMaintenance": True}),
            (200, {"ready": True, "readyForHotReload": True}),
            (200, {"reloaded": True, "zeroDowntime": True, "processPid": 4242, "newGeneration": 3, "previousPoolCount": 2, "newPoolCount": 1}),
        ])
        harness.case_hot_reload_decommission("pool.hot-reload-decommission")
        self.assertEqual(harness.args.endpoint, endpoints[2])
        self.assertIs(harness.assert_inventory.call_args.args[1], harness.node_clients[endpoints[2]])
        self.assertTrue(all(c.kwargs.get("endpoint") == endpoints[2] for c in harness.admin_json.call_args_list))
        self.assertTrue(all(c.kwargs.get("endpoint") == endpoints[2] for c in harness.admin_post_json.call_args_list))
        self.assertEqual(harness.admin_json.call_count, 2)
        self.assertEqual(harness.pool_snapshot.call_args.args[-1], 1)

    def test_negative_guards_exercise_the_rejections_before_and_after_apply(self) -> None:
        case_id = "pool.hot-reload-negative-guards"
        pools = ["https://node{1...2}:9000/d{1...4}", "https://node{3...4}:9000/d{1...4}"]
        status = {"processPid": 4242, "topologyGeneration": 2, "activeVolumes": pools}
        candidates = {
            "bad-syntax": ({"mode": "expand", "volumesSpec": '"unterminated-quote'}, "unclosed quote"),
            "duplicate-endpoint": ({"mode": "expand", "volumes": [*pools, pools[-1]]}, "duplicate endpoint"),
            "undrained-remove": ({"mode": "decommission", "volumes": pools[:-1]}, "pool has not been decommissioned"),
        }

        def execute(wrong_reason: bool) -> None:
            harness = self.make_harness()
            harness.admin_json = Mock(side_effect=[
                {**status, "active": False, "configLocked": False},
                {**status, "active": True, "configLocked": True},
                {**status, "active": False, "configLocked": False},
            ])
            checked = set()

            def reply(case, name, path, payload, *, expected_status=200):
                if path in ("pools/config/check", "pools/preflight"):
                    prefix = "config-check-" if path.endswith("check") else "preflight-"
                    key = name.removeprefix(prefix)
                    candidate, reason = candidates[key]
                    self.assertEqual(payload, candidate)
                    checked.add((key, path))
                    if wrong_reason and key == "undrained-remove":
                        reason = "no local storage endpoints"
                    if path.endswith("check"):
                        return 200, {"valid": False, "canExitMaintenance": False, "errors": [reason]}
                    return 200, {"ready": False, "readyForHotReload": False, "errors": [reason]}
                if path == "pools/maintenance/enter":
                    return 200, {"active": True, "configLocked": True}
                if path == "rebalance/start":
                    return 409, {"raw": "<Error><Code>OperationAborted</Code><Message>maintenance active</Message></Error>"}
                self.assertEqual(path, "pools/maintenance/exit")
                if payload.get("apply"):
                    self.assertEqual(payload, {**candidates["duplicate-endpoint"][0], "apply": True})
                    self.assertEqual(expected_status, 412)
                    checked.add(("apply", path))
                    return 412, {"raw": "<Error><Code>PreconditionFailed</Code></Error>"}
                self.assertEqual(payload, {"apply": False})
                return 200, {"aborted": True, "reloaded": False, "newGeneration": 2}

            harness.admin_post_json = Mock(side_effect=reply)
            harness.case_hot_reload_negative_guards(case_id)
            self.assertEqual(checked, {(k, p) for k in candidates for p in ("pools/config/check", "pools/preflight")} | {("apply", "pools/maintenance/exit")})
            self.assertEqual(harness.admin_json.call_count, 3)
            harness.assert_inventory.assert_called_once()

        execute(False)
        with self.assertRaisesRegex(AssertionError, "undrained-remove"):
            execute(True)


class MultiPoolBulkDeleteContentionTests(unittest.TestCase):
    def make_fake_cluster(self, *, fail_coalesce: bool = False, keep_v1: bool = False):
        import io
        import threading

        class FakeMultiPoolS3:
            def __init__(self) -> None:
                self.lock = threading.RLock()
                self.versioned = False
                self.counter = 0
                self.versions: dict[str, list[tuple[str, bytes, bool]]] = {}

            def put_bucket_versioning(self, *, Bucket: str, VersioningConfiguration: dict) -> dict:
                with self.lock:
                    self.versioned = VersioningConfiguration["Status"] == "Enabled"
                return {}

            def put_object(self, *, Bucket: str, Key: str, Body: bytes) -> dict:
                with self.lock:
                    self.counter += 1
                    vid = f"v{self.counter}" if self.versioned else "null"
                    rows = self.versions.setdefault(Key, [])
                    if vid == "null":
                        rows[:] = [row for row in rows if row[0] != "null"]
                    rows.append((vid, Body, False))
                    return {"VersionId": vid} if self.versioned else {}

            def get_object(self, *, Bucket: str, Key: str, VersionId: str | None = None) -> dict:
                with self.lock:
                    rows = self.versions.get(Key, [])
                    if VersionId is not None:
                        rows = [row for row in rows if row[0] == VersionId]
                    if not rows or rows[-1][2]:
                        raise AssertionError(f"missing object {Key}@{VersionId}")
                    return {"Body": io.BytesIO(rows[-1][1])}

            def list_objects_v2(self, *, Bucket: str, Prefix: str = "") -> dict:
                with self.lock:
                    contents = [
                        {"Key": key}
                        for key, rows in sorted(self.versions.items())
                        if key.startswith(Prefix) and rows and not rows[-1][2]
                    ]
                    return {"Contents": contents, "IsTruncated": False}

            def list_object_versions(self, *, Bucket: str, Prefix: str = "") -> dict:
                with self.lock:
                    versions, markers = [], []
                    for key, rows in sorted(self.versions.items()):
                        if key.startswith(Prefix):
                            for vid, _, is_marker in rows:
                                (markers if is_marker else versions).append({"Key": key, "VersionId": vid})
                    return {"Versions": versions, "DeleteMarkers": markers, "IsTruncated": False}

            def delete_objects(self, *, Bucket: str, Delete: dict) -> dict:
                with self.lock:
                    deleted = []
                    marker_by_key: dict[str, str] = {}
                    for obj in Delete["Objects"]:
                        key = obj["Key"]
                        ack = dict(obj)
                        if "VersionId" in obj:
                            if not keep_v1:
                                self.versions[key] = [r for r in self.versions.get(key, []) if r[0] != obj["VersionId"]]
                        elif not self.versioned:
                            self.versions[key] = []
                        else:
                            if key in marker_by_key and not fail_coalesce:
                                mid = marker_by_key[key]
                            else:
                                self.counter += 1
                                mid = f"m{self.counter}"
                                self.versions.setdefault(key, []).append((mid, b"", True))
                                marker_by_key.setdefault(key, mid)
                            ack.update(DeleteMarker=True, DeleteMarkerVersionId=mid)
                        deleted.append(ack)
                    return {"Deleted": deleted, "Errors": []}

        return FakeMultiPoolS3()

    def make_harness(self, fake) -> PoolHarness:
        harness = PoolHarness.__new__(PoolHarness)
        harness.args = SimpleNamespace(fixture_objects=16)
        harness.client = fake
        harness.node_clients = {"http://node1": fake, "http://node2": fake}
        harness.seed_and_expand = Mock(return_value=("pool-bulk-bucket", []))
        harness.pool_snapshot = Mock()
        harness.save_json = Mock(return_value="multi-pool-bulk-delete-contention.json")
        return harness

    def test_multi_pool_bulk_delete_contention_exercises_all_three_paths(self) -> None:
        from pool_behavior import select_pool_cases
        self.assertEqual(
            ("pool.multi-pool-bulk-delete-contention",),
            select_pool_cases(["pool.multi-pool-bulk-delete-contention"]),
        )
        harness = self.make_harness(self.make_fake_cluster())
        harness.case_multi_pool_bulk_delete_contention("pool.multi-pool-bulk-delete-contention")
        harness.pool_snapshot.assert_called_once_with(
            "pool.multi-pool-bulk-delete-contention", "multi-pool-bulk-delete-ready", 2
        )
        evidence = harness.save_json.call_args.args[2]
        self.assertEqual(evidence["batchCount"], 16)
        self.assertEqual(evidence["explicitVersionsDeleted"], 16)
        self.assertEqual(evidence["duplicateSlots"], 16)
        self.assertTrue(evidence["coalescedMarkerVersionId"].startswith("m"))

    def test_multi_pool_bulk_delete_rejects_uncoalesced_markers_and_surviving_v1(self) -> None:
        with self.assertRaisesRegex(AssertionError, "coalesce"):
            self.make_harness(self.make_fake_cluster(fail_coalesce=True)).case_multi_pool_bulk_delete_contention(
                "pool.multi-pool-bulk-delete-contention"
            )
        with self.assertRaisesRegex(AssertionError, "left v1 entries"):
            self.make_harness(self.make_fake_cluster(keep_v1=True)).case_multi_pool_bulk_delete_contention(
                "pool.multi-pool-bulk-delete-contention"
            )


if __name__ == "__main__":
    unittest.main()
