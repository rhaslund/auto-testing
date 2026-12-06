from pathlib import Path
import tempfile
import unittest

from scripts.s3_delete_recovery_discovery import deferred_source_violations, log_text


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


if __name__ == "__main__":
    unittest.main()
