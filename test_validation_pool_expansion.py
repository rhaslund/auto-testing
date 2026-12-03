"""Regression checks for the expansion gate's independent release observations."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts.validation_pool import expansion_gate as gate


class ExpansionGateTests(unittest.TestCase):
    def test_required_matrix_blocks_incomplete_and_placeholder_evidence(self):
        expected = gate.expected_cases(gate.PROFILES)
        self.assertEqual(len(expected), 36)
        minimum = {
            "local-zero-based-two", "local-two", "distributed-2x1", "distributed-3x1",
            "1x1-ec0-startup", "1x4-ec2-hot-console", "2x2-ec2-hot-staged",
            "3x2-ec2-cold", "3x2-ec2-equivalence",
            "reject-single-to-multi-in-place-cold", "reject-parity-hot", "reject-stripe-cold",
        }
        self.assertLessEqual(minimum, expected)
        complete = {name: {"pass": True} for name in expected}
        self.assertTrue(gate.gate_passes(complete, gate.PROFILES))
        complete.pop("3x2-ec2-cold")
        self.assertFalse(gate.gate_passes(complete, gate.PROFILES))
        complete["3x2-ec2-cold"] = {"pass": "success"}
        self.assertFalse(gate.gate_passes(complete, gate.PROFILES))

    def test_stripe_profiles_keep_independent_pool_membership(self):
        two_by_two, three_by_two = gate.PROFILES[2:]
        self.assertEqual(two_by_two.width, 4)
        self.assertEqual(two_by_two.parity, 2)
        self.assertEqual(three_by_two.width, 6)
        self.assertEqual(three_by_two.parity, 2)
        self.assertEqual(three_by_two.pool(0), "http://node{1...3}:9000/data/rustfs{1...2}")
        self.assertEqual(three_by_two.pool(1), "http://node{4...6}:9000/data/rustfs{1...2}")
        stripe_before, stripe_after = gate.NEGATIVE_EXPANSIONS["stripe"]
        self.assertEqual((stripe_before.width, stripe_after.width), (8, 4))
        self.assertEqual((stripe_before.parity, stripe_after.parity), (2, 2))
        parity_before, parity_after = gate.NEGATIVE_EXPANSIONS["parity"]
        self.assertEqual((parity_before.width, parity_after.width), (6, 6))
        self.assertEqual((parity_before.parity, parity_after.parity), (2, 3))

    def test_expanded_runtime_does_not_satisfy_stale_boot_config(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = gate.Fixture(root, root / "binary", "image", root, (1, 2), False)
            for node in fixture.nodes:
                fixture.config(node).parent.mkdir(parents=True)
            profile = gate.Profile(1, 4, 2)
            target = f"{profile.pool(0)} {profile.pool(1)}"
            fixture.stage((1,), profile.pool(0), 4, 2)
            fixture.stage((2,), target, 4, 2)
            with self.assertRaisesRegex(AssertionError, "node1 durable boot volumes"):
                fixture.require_boot((1, 2), target, profile)
            fixture.stage((1,), target, 4, 1)
            with self.assertRaisesRegex(AssertionError, "node1 boot standard EC"):
                fixture.require_boot((1, 2), target, profile)
            fixture.stage((1,), target, 4, 2)
            self.assertEqual(len(fixture.require_boot((1, 2), target, profile)), 2)

    def test_staged_and_inline_apply_send_their_own_config_sources(self):
        for explicit in (None, "http://node{1...2}:9000/data/rustfs{1...2}"):
            with self.subTest(explicit=explicit), tempfile.TemporaryDirectory() as directory:
                cluster = Mock(evidence=Path(directory))
                cluster.admin_ok.side_effect = [
                    {"active": True, "configLocked": True},
                    {"valid": True, "canExitMaintenance": True},
                    {"readyForHotReload": True},
                    {"reloaded": True, "zeroDowntime": True, "previousGeneration": 1, "newGeneration": 2},
                ]
                prepare = Mock()
                clock = {}
                gate.hot_apply(cluster, 1, "expand", explicit, prepare, clock)
                prepare.assert_called_once_with()
                self.assertLessEqual(clock["begin"], clock["end"])
                for call in cluster.admin_ok.call_args_list[1:]:
                    payload = call.args[-1]
                    if explicit is None:
                        self.assertNotIn("volumesSpec", payload)
                    else:
                        self.assertEqual(payload["volumesSpec"], explicit)

    def test_parity_fields_and_unrelated_failure_are_not_rejection_evidence(self):
        reply = {"activePools": [{"parityDrives": 2}], "errors": ["Joining peer timed out"]}
        self.assertIsNone(gate.PARITY_REJECTION.search(gate.diagnostic_messages(reply)))
        reply = {"configCheck": {"errors": ["STANDARD parity mismatch: EC:3 versus EC:2"]}}
        self.assertIsNotNone(gate.PARITY_REJECTION.search(gate.diagnostic_messages(reply)))

    def test_unexpected_positive_readiness_is_a_startup_gate_failure(self):
        instance = Mock()
        instance.ready.return_value = True
        with self.assertRaisesRegex(AssertionError, "reached S3 readiness"):
            gate.startup_rejected(instance, "two disks", (1,))

    def test_unverified_package_cannot_reach_container_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            candidate = root / "candidate.json"
            evidence = root / "evidence"
            candidate.write_text(json.dumps({
                "package_url": "https://example.invalid/candidate.deb",
                "package_sha256": hashlib.sha256(b"candidate").hexdigest(),
                "source_sha": "1" * 40,
            }))

            def command(*arguments, **_options):
                if arguments[0] == "git":
                    return "2" * 40
                if arguments[0] == "curl":
                    output = arguments[arguments.index("--output") + 1]
                    Path(output).write_bytes(b"other bytes")
                    return ""
                self.fail(f"Unverified package reached {arguments[0]}")

            with patch.object(gate, "run", side_effect=command), patch(
                "sys.argv",
                ["gate", "--candidate-manifest", str(candidate), "--evidence-dir", str(evidence)],
            ):
                self.assertEqual(gate.main(), 1)
            result = json.loads((evidence / "result.json").read_text())
            self.assertFalse(result["pass"])
            self.assertIn("does not match", result["error"])


if __name__ == "__main__":
    unittest.main()
