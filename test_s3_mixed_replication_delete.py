import os
from pathlib import Path
import unittest
from unittest.mock import Mock

from scripts.s3_mixed_replication_delete import exercise, replica_state


class MixedReplicationDeleteTests(unittest.TestCase):
    def test_checks_the_returned_version_and_latest_marker(self):
        client = Mock()
        client.get_object.return_value = {"version_id": "v1", "body": b"old"}
        version = {"key": "k", "version_id": "v1", "is_latest": False}
        marker = {"key": "k", "version_id": "m1", "is_latest": True}
        client.list_object_versions.return_value = {"versions": [version], "delete_markers": [marker]}

        def state():
            return replica_state(client, "bucket", "k", "v1", "m1", b"old")

        self.assertTrue(state()["converged"])
        client.get_object.assert_called_with("bucket", "k", version_id="v1")
        marker["is_latest"] = False
        self.assertFalse(state()["converged"])
        marker["is_latest"] = True
        marker["version_id"] = "different-marker"
        self.assertFalse(state()["converged"])
        marker["version_id"] = "m1"
        client.get_object.return_value["body"] = b"other"
        self.assertFalse(state()["converged"])

    @unittest.skipUnless(os.environ.get("RUSTFS_BIN"), "set RUSTFS_BIN to run three local RustFS sites")
    def test_mixed_targets_on_three_sites(self):
        result = exercise(Path(os.environ["RUSTFS_BIN"]))
        self.assertEqual(set(result["replicas"]), {"source", "site-peer", "bucket-target"})
        self.assertTrue(all(row["converged"] for row in result["replicas"].values()))


if __name__ == "__main__":
    unittest.main()
