import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from rustfs_spot.protocol import protocol_report, run_protocol


class ProtocolTests(unittest.TestCase):
    def test_rejects_non_loopback_target_before_contacting_it(self):
        with tempfile.TemporaryDirectory() as temp, patch("rustfs_spot.protocol.bounded") as process:
            destination = Path(temp) / "protocol"
            with self.assertRaisesRegex(ValueError, "dedicated RustFS endpoint"):
                run_protocol("s3chaos", "http://192.0.2.1:9000", "access", "secret", destination, int)
            process.assert_not_called()
            self.assertFalse(destination.exists())

    def test_requires_both_cases_and_successful_cleanup(self):
        with tempfile.TemporaryDirectory() as temp:
            data = Path(temp)
            artifacts = data / "runs/example/artifacts"
            artifacts.mkdir(parents=True)
            cases = [{"caseId": name, "outcome": "passed", "cleanupSucceeded": True}
                     for name in ("compat-object-put-get-delete", "compat-bucket-list-create-delete")]
            summary = artifacts / "protocol-suite-summary.json"
            cleanup = artifacts / "cleanup-report.json"
            summary.write_text(json.dumps({"status": "passed", "caseResults": cases}))
            cleanup.write_text(json.dumps({"succeeded": True, "leftovers": []}))
            self.assertTrue(protocol_report(data)["cleanup_verified"])
            cleanup.write_text(json.dumps({"succeeded": False, "leftovers": ["bucket"]}))
            with self.assertRaisesRegex(ValueError, "cleanup failed"):
                protocol_report(data)
            cleanup.write_text(json.dumps({"succeeded": True, "leftovers": []}))
            cases[1]["outcome"] = "capability-skipped"
            summary.write_text(json.dumps({"status": "passed", "caseResults": cases}))
            with self.assertRaisesRegex(ValueError, "suite or its cleanup failed"):
                protocol_report(data)
