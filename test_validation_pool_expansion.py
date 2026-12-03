"""Regression checks for the expansion gate's independent release observations."""

import hashlib
import inspect
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from scripts.validation_pool import expansion_gate as gate


class ExpansionGateTests(unittest.TestCase):
    def test_required_matrix_blocks_incomplete_and_placeholder_evidence(self):
        expected = gate.expected_cases(gate.PROFILES)
        self.assertEqual(len(expected), 45)
        minimum = {
            "1x2-ec1-zero-based-startup", "1x2-ec1-startup", "1x3-ec1-startup",
            "1x2-ec1-hot", "1x2-ec1-cold", "1x2-ec1-equivalence",
            "2x1-ec1-startup", "3x1-ec1-startup", "1x1-ec0-startup",
            "1x4-ec0-startup", "1x4-ec1-startup", "1x4-ec2-hot-console",
            "3x2-ec3-cold", "3x2-ec3-equivalence", "2x4-ec2-equivalence",
            "reject-standalone-append-cold", "reject-standalone-to-erasure-in-place-cold",
            "reject-peer-parity-mismatch-hot", "reject-incompatible-parity-for-narrower-pool-cold",
        }
        self.assertLessEqual(minimum, expected)
        self.assertNotIn("1x1-ec0-hot", expected)
        self.assertNotIn("3x2-ec2-cold", expected)
        complete = {name: {"pass": True} for name in expected}
        self.assertTrue(gate.gate_passes(complete, gate.PROFILES))
        complete.pop("3x2-ec3-cold")
        self.assertFalse(gate.gate_passes(complete, gate.PROFILES))
        complete["3x2-ec3-cold"] = {"pass": "success"}
        self.assertFalse(gate.gate_passes(complete, gate.PROFILES))

    def test_standard_parity_defaults_include_two_and_three_drive_erasure_sets(self):
        actual = [gate.default_standard_parity(width) for width in range(1, 17)]
        self.assertEqual(actual, [0, 1, 1, 2, 2, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4])
        self.assertEqual(gate.Profile(1, 2, 1, 0).startup(), "/data/rustfs{0...1}")
        self.assertEqual(gate.Profile(1, 2, 1).startup(), "/data/rustfs{1...2}")
        self.assertEqual(gate.Profile(3, 1, 1).startup(), "http://node{1...3}:9000/data/rustfs1")
        self.assertEqual(gate.modes_for(gate.Profile(1, 2, 1)), ("hot", "cold"))
        self.assertEqual(gate.modes_for(gate.Profile(1, 1, 0)), ())

    def test_stripe_profiles_keep_independent_pool_membership(self):
        three_by_two = gate.Profile(3, 2, 3)
        self.assertEqual(three_by_two.pool(0), "http://node{1...3}:9000/data/rustfs{1...2}")
        self.assertEqual(three_by_two.pool(1), "http://node{4...6}:9000/data/rustfs{1...2}")
        stripe_before = gate.Profile(2, 4, 2)
        stripe_after = gate.ADDITIONS[stripe_before]
        self.assertEqual((stripe_before.width, stripe_after.width), (8, 4))
        self.assertEqual((stripe_before.parity, stripe_after.parity), (2, 2))
        incompatible = gate.NEGATIVE_EXPANSIONS["incompatible-parity-for-narrower-pool"]
        self.assertEqual([(pool.width, pool.parity) for pool in incompatible], [(8, 4), (4, 4)])
        parity_before, parity_after = gate.NEGATIVE_EXPANSIONS["peer-parity-mismatch"]
        self.assertEqual((parity_before.width, parity_after.width), (6, 6))
        self.assertEqual((parity_before.parity, parity_after.parity), (2, 3))

    def test_storageinfo_reads_backend_inside_info_envelope(self):
        base, added = gate.Profile(2, 4, 2), gate.Profile(1, 4, 2)
        volumes = f"{base.pool(0)} {added.volumes(3)}"
        document = {
            "activePoolCount": 2,
            "activeVolumes": volumes.split(),
            "activePools": [
                {"setCount": 1, "drivesPerSet": width, "parityDrives": 2, "endpointCount": width}
                for width in (8, 4)
            ],
        }
        backend = {"DrivesPerSet": [8, 4], "StandardSCParities": [2, 2]}
        enveloped = {"info": {"backend": backend}, "backend": {"DrivesPerSet": [1], "StandardSCParity": 0}}
        with tempfile.TemporaryDirectory() as directory:
            cluster = Mock(evidence=Path(directory))
            cluster.admin_ok.side_effect = [document, enveloped]
            gate.geometry(cluster, (1,), (base, added), "expanded", volumes)
            saved = json.loads((Path(directory) / "expanded-admin.json").read_text())
            self.assertEqual(saved["1"]["backend"], backend)
            cluster.admin_ok.side_effect = [document, {"info": {"disks": []}}]
            with self.assertRaisesRegex(AssertionError, "no backend"):
                gate.geometry(cluster, (1,), (base, added), "expanded", volumes)
            cluster.admin_ok.side_effect = [document, {"backend": backend}]
            gate.geometry(cluster, (1,), (base, added), "bare", volumes)

    def test_placement_probe_stops_on_new_pool_and_deletes_every_object(self):
        indexes = iter((0, 0, 1))
        written, deleted = [], []

        class Client:
            def put_object(self, **kwargs):
                written.append(kwargs["Key"])

            def delete_object(self, **kwargs):
                deleted.append(kwargs["Key"])

        with tempfile.TemporaryDirectory() as directory:
            cluster = Mock(evidence=Path(directory))
            client = Client()
            cluster.s3.return_value = type("Session", (), {
                "__enter__": lambda _self: client, "__exit__": lambda _self, *_args: False,
            })()
            cluster.disk_roots.return_value = []
            with patch.object(gate, "capture_pools", return_value=[]), patch.object(
                gate, "capture_object", side_effect=lambda *_args, **_kwargs: {"poolIndex": next(indexes)}
            ):
                self.assertIsNone(gate.probe_new_pool_placement(cluster, 3, (("new-pool",),), 1, limit=8))
            evidence = json.loads((Path(directory) / "placement-probe.json").read_text())
        self.assertEqual(written, ["placement/000", "placement/001", "placement/002"])
        self.assertEqual(deleted, written)
        self.assertEqual([row["poolIndex"] for row in evidence["attempts"]], [0, 0, 1])
        self.assertTrue(evidence["placed"])

    def test_placement_probe_rejects_a_series_that_never_reaches_the_new_pool(self):
        class Client:
            def put_object(self, **_kwargs):
                return None

            def delete_object(self, **_kwargs):
                return None

        with tempfile.TemporaryDirectory() as directory:
            cluster = Mock(evidence=Path(directory))
            client = Client()
            cluster.s3.return_value = type("Session", (), {
                "__enter__": lambda _self: client, "__exit__": lambda _self, *_args: False,
            })()
            cluster.disk_roots.return_value = []
            with patch.object(gate, "capture_pools", return_value=[]), patch.object(
                gate, "capture_object", return_value={"poolIndex": 0}
            ), self.assertRaisesRegex(AssertionError, "pool 1"):
                gate.probe_new_pool_placement(cluster, 2, (("original",),), 1, limit=4)
            evidence = json.loads((Path(directory) / "placement-probe.json").read_text())
        self.assertEqual(len(evidence["attempts"]), 4)
        self.assertFalse(evidence["placed"])

    def test_cutover_between_successful_calls_still_covers(self):
        self.assertTrue(gate.cutover_covered([(1.0, 1.01), (1.03, 1.04)], 1.015, 1.025))
        self.assertTrue(gate.cutover_covered([(1.0, 1.2)], 1.05, 1.1))
        self.assertFalse(gate.cutover_covered([(1.0, 1.01)], 2.0, 2.1))
        self.assertFalse(gate.cutover_covered([(2.0, 2.1)], 1.0, 1.1))
        self.assertFalse(gate.cutover_covered([], 1.0, 1.1))
        self.assertNotIn("wait(0.02)", inspect.getsource(gate.live_io))

    def test_live_io_accepts_cutover_without_an_idle_gap(self):
        payload = b"live-bytes"

        class Body:
            def read(self):
                return payload

            def close(self):
                return None

        class Client:
            def get_object(self, **_kwargs):
                return {"Body": Body()}

            def put_object(self, **_kwargs):
                return {}

        with tempfile.TemporaryDirectory() as directory:
            cluster = Mock(evidence=Path(directory))
            cluster.s3.return_value = type("Session", (), {
                "__enter__": lambda _self: Client(), "__exit__": lambda _self, *_args: False,
            })()
            with gate.live_io(cluster, (1, 2), "before/00", hashlib.sha256(payload).hexdigest()) as window:
                window["begin"] = time.monotonic()
                time.sleep(0.05)
                window["end"] = time.monotonic()
            traffic = json.loads((Path(directory) / "hot-traffic.json").read_text())
        self.assertEqual(set(traffic["nodes"]), {"1", "2"})
        self.assertTrue(all(
            gate.cutover_covered(samples, traffic["cutover"]["begin"], traffic["cutover"]["end"])
            for samples in traffic["nodes"].values()
        ))

    def test_geometry_accepts_heterogeneous_pool_width_but_not_wrong_membership(self):
        base, added = gate.Profile(2, 4, 2), gate.Profile(1, 4, 2)
        volumes = f"{base.pool(0)} {added.volumes(3)}"
        document = {
            "activePoolCount": 2,
            "activeVolumes": volumes.split(),
            "activePools": [
                {"setCount": 1, "drivesPerSet": width, "parityDrives": 2, "endpointCount": width}
                for width in (8, 4)
            ],
        }
        storage = {"backend": {"DrivesPerSet": [8, 4], "StandardSCParities": [2, 2]}}
        with tempfile.TemporaryDirectory() as directory:
            cluster = Mock(evidence=Path(directory))
            cluster.admin_ok.side_effect = [document, storage]
            gate.geometry(cluster, (1,), (base, added), "expanded", volumes)
            cluster.admin_ok.side_effect = [document, storage]
            with self.assertRaisesRegex(AssertionError, "drives|observed"):
                gate.geometry(cluster, (1,), (base, base), "expanded", volumes)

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
                fixture.require_boot((1, 2), target, (profile,), 2)
            fixture.stage((1,), target, 4, 1)
            with self.assertRaisesRegex(AssertionError, "node1 boot standard EC"):
                fixture.require_boot((1, 2), target, (profile,), 2)
            fixture.stage((1,), target, 4, 2)
            self.assertEqual(len(fixture.require_boot((1, 2), target, (profile,), 2)), 2)

    def test_heterogeneous_boot_requires_no_global_width_override(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = gate.Fixture(root, root / "binary", "image", root, (1,), False)
            fixture.config(1).parent.mkdir(parents=True)
            base, added = gate.Profile(2, 4, 2), gate.Profile(1, 4, 2)
            target = f"{base.pool(0)} {added.volumes(3)}"
            fixture.stage((1,), target, 8, 2)
            with self.assertRaisesRegex(AssertionError, "stripe override"):
                fixture.require_boot((1,), target, (base, added), 2)
            fixture.stage((1,), target, parity=2)
            self.assertTrue(fixture.require_boot((1,), target, (base, added), 2))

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

    def test_pool_nodes_mount_the_runner_or_sdk_trust_bundle_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            system_bundle, sdk_bundle = root / "system.pem", root / "sdk.pem"
            system_bundle.touch()
            sdk_bundle.touch()
            fixture = gate.Fixture(root, root / "rustfs", "image", root, (1, 2), False)
            for system, expected in ((str(system_bundle), system_bundle), (None, sdk_bundle)):
                with self.subTest(system=system), patch("ssl.get_default_verify_paths", return_value=Mock(cafile=system)), patch(
                    "botocore.httpsession.get_cert_path", return_value=str(sdk_bundle)
                ), patch.object(gate, "run") as invoke:
                    fixture.start_new((1, 2))
                    mounts = [
                        flag for flag in invoke.call_args_list[0].args
                        if isinstance(flag, str) and "target=/etc/ssl/certs/ca-certificates.crt" in flag
                    ]
                    self.assertEqual(mounts, [f"type=bind,source={expected.resolve()},target=/etc/ssl/certs/ca-certificates.crt,readonly"])
                    self.assertIn(mounts[0], invoke.call_args_list[1].args)

    def test_s3_fixture_closes_a_real_boto3_client_when_a_case_fails(self):
        fixture = Mock(secret="test-only", credentials=gate.Credentials("fixture", "test-only"))
        fixture.endpoint.return_value = "http://127.0.0.1:9"
        with patch("botocore.client.BaseClient.close", autospec=True) as close:
            with self.assertRaisesRegex(ValueError, "case failed"):
                with gate.Fixture.s3(fixture, 1) as client:
                    self.assertEqual(client.meta.service_model.service_name, "s3")
                    raise ValueError("case failed")
            close.assert_called_once_with(client)

    def test_readiness_waits_for_an_http_listener_after_docker_publishes_its_port(self):
        instance = Mock()
        instance.state.return_value = {"Running": True}
        instance.request.side_effect = [ConnectionResetError(), (503, ""), (200, "")]
        self.assertFalse(gate.Fixture.ready(instance, 1))
        self.assertFalse(gate.Fixture.ready(instance, 1))
        self.assertTrue(gate.Fixture.ready(instance, 1))

    def test_readiness_handles_a_container_exiting_during_port_lookup(self):
        instance = Mock()
        instance.endpoint.side_effect = RuntimeError("docker port failed")
        instance.state.side_effect = [{"Running": True}, {"Running": False}]
        self.assertFalse(gate.Fixture.ready(instance, 1))
        instance.state.side_effect = [{"Running": True}, {"Running": True}]
        with self.assertRaisesRegex(RuntimeError, "docker port failed"):
            gate.Fixture.ready(instance, 1)
        instance.request.assert_not_called()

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
            self.assertEqual(result["parityPolicyCommit"], gate.admission_policy_commit)


if __name__ == "__main__":
    unittest.main()
