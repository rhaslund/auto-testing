from pathlib import Path
import tempfile
import unittest

from scripts.s3_delete_recovery_discovery import (
    deferred_source_violations,
    discovery_complete_record,
    log_text,
    reset_logs,
    wait_for_discovery,
)


class DeleteRecoveryDiscoveryLogTests(unittest.TestCase):
    def test_nonzero_deferred_source_in_delete_recovery_line_fails(self):
        line = ('{"level":"WARN","message":"Delete recovery discovery retry state changed",'
                '"target":"rustfs_ecstore::store::delete_recovery_runtime",'
                '"deferred_sources":1,"pending_keys":0}')
        violations = deferred_source_violations(line)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0]["deferred_sources"], 1)

    def test_zero_deferred_source_passes(self):
        line = ('{"level":"WARN","target":"rustfs_ecstore::store::delete_recovery_runtime",'
                '"deferred_sources":0}')
        self.assertEqual(deferred_source_violations(line), [])

    def test_text_form_and_spaced_delete_recovery_name_are_detected(self):
        line = "delete recovery discovery retry state changed deferred_sources: 2"
        violations = deferred_source_violations(line)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0]["deferred_sources"], 2)

    def test_unrelated_deferred_source_counter_is_ignored(self):
        line = '{"target":"another_runtime","deferred_sources":3}'
        self.assertEqual(deferred_source_violations(line), [])

    def test_clean_delete_recovery_log_passes(self):
        text = "\n".join([
            '{"target":"rustfs_ecstore::store::delete_recovery_runtime","state":"idle"}',
            '{"level":"INFO","message":"startup"}',
        ])
        self.assertEqual(deferred_source_violations(text), [])

    def test_obs_log_directory_is_scanned(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "logs").mkdir()
            (root / "logs" / "rustfs.log").write_text(
                '{"target":"rustfs_ecstore::store::delete_recovery_runtime","deferred_sources":1}',
                encoding="utf-8",
            )
            self.assertEqual(len(deferred_source_violations(log_text(root))), 1)

    def test_discovery_complete_record_parses_counters(self):
        line = ('{"level":"INFO","target":"rustfs_ecstore::store::delete_recovery_runtime",'
                '"event":"delete_recovery_status","state":"discovery_complete",'
                '"deferred_sources":0,"pending_keys":0,"completed_scans":1}')
        record = discovery_complete_record(line)
        self.assertIsNotNone(record)
        self.assertEqual(record["deferred_sources"], 0)
        self.assertEqual(record["pending_keys"], 0)
        self.assertEqual(record["completed_scans"], 1)

    def test_discovery_complete_record_requires_all_counters(self):
        line = ('{"target":"rustfs_ecstore::store::delete_recovery_runtime",'
                '"state":"discovery_complete","deferred_sources":0,"pending_keys":0}')
        self.assertIsNone(discovery_complete_record(line))

    def test_wait_for_discovery_returns_completion(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "server.log").write_text(
                '{"target":"rustfs_ecstore::store::delete_recovery_runtime",'
                '"state":"discovery_complete","deferred_sources":0,"pending_keys":0,"completed_scans":1}',
                encoding="utf-8",
            )
            record = wait_for_discovery(root, 0.5)
            self.assertEqual(record["deferred_sources"], 0)
            self.assertEqual(record["completed_scans"], 1)

    def test_wait_for_discovery_fails_without_completion(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "server.log").write_text('{"level":"INFO","message":"startup"}', encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "did not complete a clean full sweep"):
                wait_for_discovery(root, 0.05)

    def test_wait_for_discovery_fails_without_a_completed_scan(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "server.log").write_text(
                '{"target":"rustfs_ecstore::store::delete_recovery_runtime",'
                '"state":"discovery_complete","deferred_sources":0,"pending_keys":0,"completed_scans":0}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(RuntimeError, "without scanning a source"):
                wait_for_discovery(root, 0.5)

    def test_wait_for_discovery_fails_on_violation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "server.log").write_text(
                '{"target":"rustfs_ecstore::store::delete_recovery_runtime",'
                '"deferred_sources":1,"pending_keys":0}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(RuntimeError, "deferred sources"):
                wait_for_discovery(root, 0.5)

    def test_reset_logs_truncates_server_and_obs_logs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "server.log").write_text("old server log", encoding="utf-8")
            (root / "logs").mkdir()
            (root / "logs" / "rustfs.log").write_text("old obs log", encoding="utf-8")
            reset_logs(root)
            self.assertEqual((root / "server.log").read_text(encoding="utf-8"), "")
            self.assertEqual((root / "logs" / "rustfs.log").read_text(encoding="utf-8"), "")


if __name__ == "__main__":
    unittest.main()
