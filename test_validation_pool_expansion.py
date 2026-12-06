"""Regression and contract checks for the RustFS pool expansion gate."""

from contextlib import contextmanager
import hashlib
import inspect
import json
from pathlib import Path
import stat
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError

from scripts.validation_pool import expansion_gate as gate
from test_validation_pool_expansion_regressions import (  # noqa: F401
    PoolExpansionRSIRegressionTests,
)


def _client_error(status_code: int, code: str = "NotFound") -> ClientError:
    return ClientError(
        {"Error": {"Code": code, "Message": code}, "ResponseMetadata": {"HTTPStatusCode": status_code}},
        "HeadObject",
    )


class ExpansionGateTests(unittest.TestCase):
    def test_required_matrix_blocks_incomplete_and_placeholder_evidence(self):
        expected = gate.expected_cases(gate.PROFILES)
        self.assertEqual(len(gate.REQUIRED_MATRIX_SCENARIOS), 8)
        # All 8 required topologies x (hot + cold) = 16 scenarios + equivalence
        required_topologies = (
            "4x4-to-4x4",
            "4x4-to-4x4-to-4x4",
            "4x2-to-4x2",
            "4x2-to-4x2-to-4x2",
            "3x2-to-3x2",
            "3x2-to-3x2-to-3x2",
            "3x2-to-3x2-to-3x2-to-3x2",
            "4x4-to-4x8",
        )
        for name in required_topologies:
            self.assertIn(f"{name}-hot", expected)
            self.assertIn(f"{name}-cold", expected)
            self.assertIn(f"{name}-equivalence", expected)

        minimum = {
            "1x1-ec0-startup", "1x2-ec1-zero-based-startup", "1x2-ec1-startup",
            "1x3-ec1-startup", "1x4-ec0-startup", "1x4-ec1-startup", "1x4-ec2-startup",
            "2x1-ec1-startup", "2x2-ec2-startup", "3x1-ec1-startup", "4x2-ec4-startup",
            "4x4-ec4-startup", "4x8-ec4-startup",
            # Flipped to positive: 1x1 + 1x1
            "1x1-to-1x1-hot", "1x1-to-1x1-cold", "1x1-to-1x1-equivalence",
            # Direct API, Console, and file-staged hot expansion
            "1x4-to-1x4-hot", "1x4-to-1x4-hot-direct", "1x4-to-1x4-hot-console",
            "1x4-to-1x4-cold", "1x4-to-1x4-equivalence",
            "1x4-to-2x2-hot", "1x4-to-2x2-hot-direct", "1x4-to-2x2-cold", "1x4-to-2x2-equivalence",
            "4x4-to-4x8-hot-direct",
            # Flipped to negative: 2x4-ec2 (W=8) + 1x4-ec2 (W=4)
            "reject-mixed-stripe-width-ec2-hot", "reject-mixed-stripe-width-ec2-cold",
            "reject-mixed-stripe-width-ec4-hot", "reject-mixed-stripe-width-ec4-cold",
            # Same-width different-EC (both staged and inline)
            "reject-peer-parity-mismatch-3x2-hot-staged",
            "reject-peer-parity-mismatch-3x2-hot-inline",
            "reject-peer-parity-mismatch-3x2-cold",
            "reject-peer-parity-mismatch-1x4-hot-staged",
            "reject-peer-parity-mismatch-1x4-hot-inline",
            "reject-peer-parity-mismatch-1x4-cold",
            # Standalone -> erasure rejections
            "reject-standalone-to-erasure-hot", "reject-standalone-to-erasure-cold",
            "reject-standalone-to-erasure-in-place-hot", "reject-standalone-to-erasure-in-place-cold",
            # Config persistence & node drift rejections
            "reject-stale-config-file-staged-hot-staged",
            "reject-readonly-config-direct-submit-hot-inline",
            "reject-node-ec-drift-same-volumes-hot-staged",
            "reject-node-ec-drift-same-volumes-hot-inline",
            "reject-node-ec-drift-same-volumes-cold",
            "reject-node-width-drift-same-volumes-hot-staged",
            "reject-node-width-drift-same-volumes-hot-inline",
            "reject-node-width-drift-same-volumes-cold",
        }
        self.assertLessEqual(minimum, expected)
        # 1x1 + 1x1 is positive, NOT negative; 2x4 + 1x4 is negative, NOT positive.
        self.assertNotIn("reject-standalone-append-cold", expected)
        self.assertNotIn("reject-standalone-append-hot", expected)
        self.assertNotIn("2x4-ec2-hot", expected)
        self.assertNotIn("2x4-ec2-cold", expected)

        complete = {name: {"pass": True} for name in expected}
        self.assertTrue(gate.gate_passes(complete, gate.PROFILES))
        complete.pop("4x4-to-4x8-cold")
        self.assertFalse(gate.gate_passes(complete, gate.PROFILES))
        complete["4x4-to-4x8-cold"] = {"pass": "success"}
        self.assertFalse(gate.gate_passes(complete, gate.PROFILES))

    def test_pool_spec_multi_set_stripe_width_and_scenario_invariants(self):
        pool_4x8 = gate.PoolSpec(4, 8, 4, set_count=2)
        self.assertEqual(pool_4x8.total_drives, 32)
        self.assertEqual(pool_4x8.set_count, 2)
        self.assertEqual(pool_4x8.drives_per_set, 16)
        self.assertEqual(pool_4x8.stripe_width, 16)
        self.assertEqual(pool_4x8.width, 16)
        self.assertEqual(pool_4x8.name, "4x8-ec4")
        self.assertEqual(pool_4x8.volumes(5), "http://node{5...8}:9000/data/rustfs{1...8}")
        self.assertTrue(pool_4x8.tolerates_single_node_read_loss())

        with self.assertRaisesRegex(AssertionError, "evenly divisible"):
            gate.PoolSpec(4, 4, 4, set_count=3)

        # Positive ExpansionScenario enforces strict uniform W and M by construction.
        with self.assertRaisesRegex(AssertionError, "uniform stripe width W"):
            gate.ExpansionScenario("bad-width", "2x4->+1x4", (gate.PoolSpec(2, 4, 2), gate.PoolSpec(1, 4, 2)))
        with self.assertRaisesRegex(AssertionError, "uniform effective EC parity M"):
            gate.ExpansionScenario("bad-parity", "3x2->+3x2", (gate.PoolSpec(3, 2, 2), gate.PoolSpec(3, 2, 3)))

        scenario_4x8 = gate.SCENARIOS_BY_NAME["4x4-to-4x8"]
        self.assertEqual(scenario_4x8.total_nodes, 8)
        self.assertEqual(scenario_4x8.node_drives()[1], (1, 2, 3, 4))
        self.assertEqual(scenario_4x8.node_drives()[5], (1, 2, 3, 4, 5, 6, 7, 8))

        mixed_ec2 = gate.NEGATIVE_EXPANSIONS["mixed-stripe-width-ec2"]
        self.assertEqual((mixed_ec2.existing.stripe_width, mixed_ec2.joining.stripe_width), (8, 4))
        self.assertEqual((mixed_ec2.existing.parity, mixed_ec2.joining.parity), (2, 2))
        self.assertIs(mixed_ec2.diagnostic, gate.GEOMETRY_REJECTION)

    def test_standard_parity_defaults_include_two_and_three_drive_erasure_sets(self):
        actual = [gate.default_standard_parity(width) for width in range(1, 17)]
        self.assertEqual(actual, [0, 1, 1, 2, 2, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4])
        self.assertEqual(gate.Profile(1, 2, 1, 0).startup(), "/data/rustfs{0...1}")
        self.assertEqual(gate.Profile(1, 2, 1).startup(), "/data/rustfs{1...2}")
        self.assertEqual(gate.Profile(3, 1, 1).startup(), "http://node{1...3}:9000/data/rustfs1")
        self.assertEqual(gate.Profile(1, 1, 0).startup(), "/data/rustfs1")
        self.assertEqual(gate.Profile(1, 1, 0).pool(0), "http://node1:9000/data/rustfs{1...1}")

    def test_geometry_and_storageinfo_support_multi_set_uniform_width_and_single_disk(self):
        base, added = gate.PoolSpec(4, 4, 4, set_count=1), gate.PoolSpec(4, 8, 4, set_count=2)
        volumes = f"{base.volumes(1)} {added.volumes(5)}"
        document = {
            "activePoolCount": 2,
            "activeVolumes": volumes.split(),
            "activePools": [
                {"setCount": 1, "drivesPerSet": 16, "parityDrives": 4, "endpointCount": 16},
                {"setCount": 2, "drivesPerSet": 16, "parityDrives": 4, "endpointCount": 32},
            ],
        }
        backend = {"DrivesPerSet": [16, 16], "StandardSCParities": [4, 4]}
        enveloped = {"info": {"backend": backend}, "backend": {"DrivesPerSet": [1], "StandardSCParity": 0}}
        with tempfile.TemporaryDirectory() as directory:
            cluster = Mock(evidence=Path(directory))
            cluster.admin_ok.side_effect = [document, enveloped]
            gate.geometry(cluster, (1,), (base, added), "expanded", volumes)
            saved = json.loads((Path(directory) / "expanded-admin.json").read_text())
            self.assertEqual(saved["1"]["backend"], backend)

            # Wrong setCount must fail.
            bad_doc = {**document, "activePools": [
                {"setCount": 1, "drivesPerSet": 16, "parityDrives": 4, "endpointCount": 16},
                {"setCount": 1, "drivesPerSet": 32, "parityDrives": 4, "endpointCount": 32},
            ]}
            cluster.admin_ok.side_effect = [bad_doc, enveloped]
            with self.assertRaisesRegex(AssertionError, "observed"):
                gate.geometry(cluster, (1,), (base, added), "bad-sets", volumes)

            # Missing backend must fail.
            cluster.admin_ok.side_effect = [document, {"info": {"disks": []}}]
            with self.assertRaisesRegex(AssertionError, "no backend"):
                gate.geometry(cluster, (1,), (base, added), "no-backend", volumes)

            # Bare storageinfo is accepted.
            cluster.admin_ok.side_effect = [document, {"backend": backend}]
            gate.geometry(cluster, (1,), (base, added), "bare", volumes)

            # Single-disk 1x1 + 1x1 (width=1, parity=0) works with parity=0 or omitted StandardSCParity.
            single = gate.PoolSpec(1, 1, 0)
            single_vols = f"{single.volumes(1)} {single.volumes(2)}"
            single_doc = {
                "activePoolCount": 2,
                "activeVolumes": single_vols.split(),
                "activePools": [
                    {"setCount": 1, "drivesPerSet": 1, "parityDrives": 0, "endpointCount": 1},
                    {"setCount": 1, "drivesPerSet": 1, "parityDrives": 0, "endpointCount": 1},
                ],
            }
            for storage in (
                {"info": {"backend": {"DrivesPerSet": [1, 1], "StandardSCParity": 0}}},
                {"info": {"backend": {"DrivesPerSet": [1, 1]}}},
            ):
                cluster.admin_ok.side_effect = [single_doc, storage]
                gate.geometry(cluster, (1,), (single, single), "single-disk", single_vols)

    def test_collect_disk_evidence_accepts_multi_set_and_rejects_wrong_set_count(self):
        pool0 = gate.PoolSpec(4, 4, 4, set_count=1)
        pool1 = gate.PoolSpec(4, 8, 4, set_count=2)
        formats_ok = [
            {"setCount": 1, "drivesPerSet": 16, "disks": [{}] * 16},
            {"setCount": 2, "drivesPerSet": 16, "disks": [{}] * 32},
        ]
        formats_bad = [
            {"setCount": 1, "drivesPerSet": 16, "disks": [{}] * 16},
            {"setCount": 1, "drivesPerSet": 32, "disks": [{}] * 32},
        ]
        with tempfile.TemporaryDirectory() as directory:
            cluster = Mock(evidence=Path(directory))
            cluster.disk_roots.return_value = [[], []]
            with patch.object(gate, "capture_pools", return_value=formats_ok), patch.object(
                gate, "capture_object", return_value={"poolIndex": 1, "setIndex": 1}
            ):
                got_formats, got_objects = gate.collect_disk_evidence(
                    cluster, ((1, pool0), (5, pool1)), {"before/00": "a", "post-offline/00": "b"}, "multi", None
                )
            self.assertEqual(got_formats, formats_ok)
            self.assertEqual(set(got_objects), {"before/00", "post-offline/00"})

            with patch.object(gate, "capture_pools", return_value=formats_bad):
                with self.assertRaisesRegex(AssertionError, "physical format geometry"):
                    gate.collect_disk_evidence(cluster, ((1, pool0), (5, pool1)), {}, "bad", None)

    def test_require_boot_validates_uniform_stripe_width_not_total_drives(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = gate.Fixture(root, root / "binary", "image", root, (1, 2), False)
            for node in fixture.nodes:
                fixture.config(node).parent.mkdir(parents=True)

            # 4x4 (1x16) + 4x8 (2x16): uniform stripe width W=16 even though total drives differ (16 vs 32).
            pool0 = gate.PoolSpec(4, 4, 4, set_count=1)
            pool1 = gate.PoolSpec(4, 8, 4, set_count=2)
            target = f"{pool0.volumes(1)} {pool1.volumes(5)}"
            fixture.stage((1, 2), target, width=16, parity=4)
            self.assertEqual(len(fixture.require_boot((1, 2), target, (pool0, pool1), 4)), 2)

            fixture.stage((1, 2), target, width=None, parity=4)
            self.assertEqual(len(fixture.require_boot((1, 2), target, (pool0, pool1), 4)), 2)

            # Total drive count 32 is NOT a valid stripe width override when W=16.
            fixture.stage((1,), target, width=32, parity=4)
            with self.assertRaisesRegex(AssertionError, "uniform stripe width W=16"):
                fixture.require_boot((1, 2), target, (pool0, pool1), 4)

            # Stale volumes on node 1 must fail.
            fixture.stage((1,), pool0.volumes(1), width=16, parity=4)
            with self.assertRaisesRegex(AssertionError, "node1 durable boot volumes"):
                fixture.require_boot((1, 2), target, (pool0, pool1), 4)

            # Wrong parity on node 1 must fail.
            fixture.stage((1,), target, width=16, parity=2)
            with self.assertRaisesRegex(AssertionError, "node1 boot standard EC"):
                fixture.require_boot((1, 2), target, (pool0, pool1), 4)

            # Heterogeneous node/drive counts with uniform W=4 (1x4 + 2x2).
            p_1x4, p_2x2 = gate.PoolSpec(1, 4, 2), gate.PoolSpec(2, 2, 2)
            target_w4 = f"{p_1x4.volumes(1)} {p_2x2.volumes(2)}"
            fixture.stage((1, 2), target_w4, width=4, parity=2)
            self.assertEqual(len(fixture.require_boot((1, 2), target_w4, (p_1x4, p_2x2), 2)), 2)

            # Mixed stripe widths (W=8 vs W=4) are rejected by require_boot.
            with self.assertRaisesRegex(AssertionError, "uniform stripe width W"):
                fixture.require_boot((1,), target_w4, (gate.PoolSpec(2, 4, 2), gate.PoolSpec(1, 4, 2)), 2)

    def test_dynamic_per_node_drive_provisioning_and_readonly_config_mount(self):
        scenario = gate.SCENARIOS_BY_NAME["4x4-to-4x8"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / "evidence"
            evidence.mkdir()
            sandbox = root / "sandbox"
            sandbox.mkdir()
            fixture = gate.Fixture(
                sandbox, root / "binary", "image", evidence,
                range(1, scenario.total_nodes + 1), False,
                node_drives=scenario.node_drives(),
                readonly_config_nodes=(2,),
            )
            fixture.drives = Mock()
            fixture.drives.attach.side_effect = lambda path: {"drive": str(path.relative_to(sandbox))}
            docker_calls = []

            def fake_run(*argv, **_kwargs):
                docker_calls.append(argv)
                return ""

            with patch.object(gate, "run", side_effect=fake_run):
                fixture.provision()
                fixture.start_new((1, 2))

            drives = json.loads((evidence / "drives.json").read_text())
            # 4 nodes x 4 drives + 4 nodes x 8 drives = 48 dynamically provisioned drives
            self.assertEqual(len(drives), 48)
            node1_drives = sorted(d["drive"] for d in drives if d["drive"].startswith("node1/"))
            node5_drives = sorted(d["drive"] for d in drives if d["drive"].startswith("node5/"))
            self.assertEqual(node1_drives, [f"node1/data/rustfs{i}" for i in range(1, 5)])
            self.assertEqual(node5_drives, [f"node5/data/rustfs{i}" for i in range(1, 9)])

            # Verify node2 config mount is readonly while node1 config mount is writable.
            run_calls = [argv for argv in docker_calls if argv[:2] == ("docker", "run")]
            self.assertEqual(len(run_calls), 2)
            node1_mounts = [run_calls[0][i + 1] for i, arg in enumerate(run_calls[0]) if arg == "--mount"]
            node2_mounts = [run_calls[1][i + 1] for i, arg in enumerate(run_calls[1]) if arg == "--mount"]
            self.assertTrue(any("target=/etc/rustfs-gate" in m and ",readonly" not in m for m in node1_mounts))
            self.assertTrue(any("target=/etc/rustfs-gate,readonly" in m for m in node2_mounts))

    def test_hot_direct_and_console_do_not_prestage_existing_and_require_boot_before_restart(self):
        scenario = gate.SCENARIOS_BY_NAME["1x4-to-1x4"]
        for mode in ("hot", "hot-direct", "hot-console"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                events = []
                staged_calls = []

                cluster = Mock(evidence=root)
                cluster.credentials = Mock(access_key="ak")
                cluster.secret = "sk"
                cluster.endpoint.return_value = "http://127.0.0.1:9001"
                cluster.state.return_value = {"Running": False}
                cluster.processes.side_effect = lambda nodes: {n: (100 + n, "t0") for n in nodes}
                cluster.config_state.side_effect = lambda nodes: {n: {"values": {}} for n in nodes}

                def fake_stage(nodes, volumes, width=None, parity=None):
                    staged_calls.append((tuple(nodes), volumes))
                    events.append(("stage", tuple(nodes), volumes))

                def fake_require_boot(nodes, volumes, profiles, explicit_parity=None):
                    events.append(("require_boot", tuple(nodes), volumes))
                    return {n: {"values": {"RUSTFS_VOLUMES": volumes}} for n in nodes}

                cluster.stage.side_effect = fake_stage
                cluster.require_boot.side_effect = fake_require_boot
                cluster.s3.return_value = type("Session", (), {
                    "__enter__": lambda _s: Mock(), "__exit__": lambda _s, *_a: False,
                })()
                cluster.disk_roots.return_value = [[("node2:/data/rustfs1", root)]]
                (root / ".rustfs.sys").mkdir(exist_ok=True)
                (root / ".rustfs.sys" / "format.json").write_text("{}", encoding="utf-8")

                hot_candidates = []

                def fake_hot_apply(_cluster, _coord, apply_mode, candidate, prepare, traffic=None, label=None):
                    hot_candidates.append((apply_mode, candidate))
                    events.append(("hot_apply_begin", apply_mode, candidate))
                    prepare()
                    if traffic is not None:
                        traffic["begin"] = 1.0
                        traffic["end"] = 1.1
                    events.append(("hot_apply_end", apply_mode))
                    if apply_mode == "expand":
                        return {
                            "reloaded": True, "zeroDowntime": True,
                            "previousGeneration": 1, "newGeneration": 2,
                            "previousPoolCount": 1, "newPoolCount": 2,
                        }
                    return {
                        "reloaded": True, "zeroDowntime": True,
                        "previousGeneration": 2, "newGeneration": 3,
                        "previousPoolCount": 2, "newPoolCount": 1,
                    }

                console_calls = []

                def fake_console(_url, _ak, _sk, target_volumes, prepare, **kwargs):
                    console_calls.append((target_volumes, kwargs))
                    events.append(("console_begin", target_volumes))
                    prepare()
                    events.append(("console_end", target_volumes))
                    return {
                        "reloaded": True, "zeroDowntime": True,
                        "previousGeneration": 1, "newGeneration": 2,
                        "previousPoolCount": 1, "newPoolCount": 2,
                        "cutoverStartedMonotonic": 1.0, "cutoverFinishedMonotonic": 1.1,
                    }

                @contextmanager
                def fake_live_io(*_args, **_kwargs):
                    yield {}

                disk_1 = [{"poolIndex": 0, "backend": "xl", "distributionAlgorithm": "SIPMOD+PARITY", "sets": [["a"]]}]
                disk_2 = [
                    {"poolIndex": 0, "backend": "xl", "distributionAlgorithm": "SIPMOD+PARITY", "sets": [["a"]]},
                    {"poolIndex": 1, "backend": "xl", "distributionAlgorithm": "SIPMOD+PARITY", "sets": [["b"]]},
                ]
                disk_retired = [{"poolIndex": 0, "backend": "xl", "distributionAlgorithm": "SIPMOD+PARITY", "sets": [["b"]]}]
                disk_seq = iter([
                    (disk_1, {}),
                    (disk_2, {}),
                    (disk_2, {}),
                    (disk_2, {"before/00": {"poolIndex": 1}}),
                    (disk_retired, {}),
                ])

                with patch.object(gate, "put_fixtures", return_value={"before/00": "sha"}), \
                     patch.object(gate, "seed_history", return_value={"versions/0": {"versions": {"v1": "h1"}, "marker": None, "latest": "v1"}}), \
                     patch.object(gate, "verify_objects"), \
                     patch.object(gate, "verify_history"), \
                     patch.object(gate, "geometry"), \
                     patch.object(gate, "collect_disk_evidence", side_effect=lambda *_a, **_k: next(disk_seq)), \
                     patch.object(gate, "probe_new_pool_placement"), \
                     patch.object(gate, "live_io", side_effect=fake_live_io), \
                     patch.object(gate, "hot_apply", side_effect=fake_hot_apply), \
                     patch.object(gate, "apply_via_console", side_effect=fake_console), \
                     patch.object(gate, "rolling_restart_from_boot", side_effect=lambda *_a, **_k: (events.append(("rolling_restart",)), {1: (201, "t1"), 2: (202, "t1")})[1]), \
                     patch.object(gate, "restart_from_boot", side_effect=lambda *_a, **_k: events.append(("full_restart",))), \
                     patch.object(gate, "run_post_expand_rsi_regressions", side_effect=lambda *_a, **_k: events.append(("rsi_regressions",))), \
                     patch.object(gate, "run_rebalance", side_effect=lambda *_a, **_k: events.append(("rebalance",))), \
                     patch.object(gate, "drain"), \
                     patch.object(gate, "verify_post_offline", return_value=disk_retired):
                    gate.positive_trial(cluster, scenario, mode, None)

                target_volumes = "http://node1:9000/data/rustfs{1...4} http://node2:9000/data/rustfs{1...4}"
                # Check whether existing node (1,) was pre-staged for expansion.
                staged_node1_target = [c for c in staged_calls if 1 in c[0] and c[1] == target_volumes]
                if mode == "hot":
                    self.assertEqual(len(staged_node1_target), 1)
                    self.assertEqual(hot_candidates[0], ("expand", None))
                    self.assertEqual(hot_candidates[1], ("decommission", None))
                elif mode == "hot-direct":
                    self.assertEqual(staged_node1_target, [])
                    self.assertEqual(hot_candidates[0], ("expand", target_volumes))
                    self.assertEqual(hot_candidates[1], ("decommission", "http://node2:9000/data/rustfs{1...4}"))
                else:
                    self.assertEqual(staged_node1_target, [])
                    self.assertEqual(len(console_calls), 1)
                    self.assertEqual(console_calls[0][1]["initial_pools"], ((1, 4, 2),))
                    self.assertEqual(console_calls[0][1]["expanded_pools"], ((1, 4, 2), (1, 4, 2)))
                    self.assertIn("198.51.100.99", console_calls[0][1]["invalid_volumes"])

                # Verify require_boot for (1, 2) ran IMMEDIATELY after expand cutover and BEFORE rolling_restart!
                idx_expand_boot = next(
                    i for i, ev in enumerate(events) if ev[0] == "require_boot" and ev[1] == (1, 2)
                )
                idx_rolling = next(i for i, ev in enumerate(events) if ev[0] == "rolling_restart")
                idx_expand_end = next(
                    i for i, ev in enumerate(events) if ev[0] in ("hot_apply_end", "console_end")
                )
                idx_rsi = next(i for i, ev in enumerate(events) if ev[0] == "rsi_regressions")
                idx_rebalance = next(i for i, ev in enumerate(events) if ev[0] == "rebalance")
                self.assertLess(idx_expand_end, idx_expand_boot)
                self.assertLess(idx_expand_boot, idx_rolling)
                self.assertLess(idx_rolling, idx_rsi)
                self.assertLess(idx_rsi, idx_rebalance)

    def test_rolling_restart_from_boot_verifies_pid_replacement_and_uninterrupted_reads(self):
        pool0 = gate.PoolSpec(4, 4, 4)
        pool1 = gate.PoolSpec(4, 8, 4, set_count=2)
        nodes = (1, 2, 3, 4, 5, 6, 7, 8)
        allocs = ((1, pool0), (5, pool1))
        volumes = f"{pool0.volumes(1)} {pool1.volumes(5)}"
        pids = {n: (100 + n, "2026-01-01T00:00:00Z") for n in nodes}
        before = dict(pids)
        stopped_now = set()
        read_checks_while_stopped = []

        with tempfile.TemporaryDirectory() as directory:
            cluster = Mock(evidence=Path(directory))
            cluster.require_boot.return_value = {"boot": "snap"}
            cluster.config_state.return_value = {"boot": "snap"}

            def fake_stop(target_nodes):
                stopped_now.update(target_nodes)

            def fake_start(target_nodes):
                for n in target_nodes:
                    stopped_now.discard(n)
                    pids[n] = (pids[n][0] + 1000, "2026-01-01T00:05:00Z")

            cluster.stop.side_effect = fake_stop
            cluster.start.side_effect = fake_start
            cluster.processes.side_effect = lambda ns: {n: pids[n] for n in ns}

            def fake_verify_objects(_cluster, check_nodes, _corpus):
                if stopped_now:
                    read_checks_while_stopped.append((set(stopped_now), tuple(check_nodes)))

            with patch.object(gate, "verify_objects", side_effect=fake_verify_objects), \
                 patch.object(gate, "verify_history"), \
                 patch.object(gate, "geometry"):
                after = gate.rolling_restart_from_boot(
                    cluster, nodes, (pool0, pool1), allocs, volumes, None,
                    before, {"before/00": "sha"}, {}, "expanded-2-pools",
                )

            self.assertEqual(len(read_checks_while_stopped), 8)
            for stopped_set, checked_nodes in read_checks_while_stopped:
                self.assertEqual(len(stopped_set), 1)
                self.assertNotIn(next(iter(stopped_set)), checked_nodes)
            self.assertTrue(all(after[n] != before[n] for n in nodes))
            evidence = json.loads((Path(directory) / "expanded-2-pools-rolling-restart-processes.json").read_text())
            self.assertEqual(len(evidence["steps"]), 8)
            self.assertTrue(all(step["checkedUninterruptedAvailability"] for step in evidence["steps"]))

    def test_run_rebalance_checks_conflicts_and_completes(self):
        with tempfile.TemporaryDirectory() as directory:
            cluster = Mock(evidence=Path(directory))
            cluster.admin_ok.side_effect = [
                {"active": True, "configLocked": True},
                {"active": False},
                {
                    "id": "reb-1",
                    "pools": [
                        {"id": 0, "status": "Completed", "used": 0.4, "cleanupWarnings": {"count": 0},
                         "progress": {"objects": 4, "bytes": 4096}},
                        {"id": 1, "status": "None", "used": 0.4, "cleanupWarnings": {"count": 0}},
                    ],
                },
            ]
            cluster.admin.side_effect = [
                (409, {"error": "cannot start rebalance while maintenance mode is active"}),
                (200, {"aborted": True}),
                (200, {"id": "reb-1"}),
                (409, {"error": "rebalance is already active"}),
            ]
            expanded_disk = [{"poolIndex": 0}, {"poolIndex": 1}]
            with patch.object(gate, "verify_objects") as verify_obj, \
                 patch.object(gate, "verify_history") as verify_hist, \
                 patch.object(gate, "collect_disk_evidence", return_value=(expanded_disk, {})):
                status = gate.run_rebalance(
                    cluster, 2, (1, 2), (), {"before/00": "sha"}, {}, expanded_disk, None
                )
            self.assertEqual(status["id"], "reb-1")
            verify_obj.assert_called_once()
            verify_hist.assert_called_once()
            conflict = json.loads((Path(directory) / "expand-during-rebalance-conflict.json").read_text())
            self.assertTrue(conflict["rejected"])

            # If maintenance/enter returns 200 while rebalance is still active, run_rebalance MUST fail.
            cluster.admin_ok.side_effect = [
                {"active": True, "configLocked": True},
                {"active": False},
                {
                    "id": "reb-2",
                    "pools": [
                        {"id": 0, "status": "Started", "used": 0.5, "cleanupWarnings": {"count": 0},
                         "progress": {"objects": 1, "bytes": 1024}},
                    ],
                },
            ]
            cluster.admin.side_effect = [
                (409, {"error": "maintenance active"}),
                (200, {"aborted": True}),
                (200, {"id": "reb-2"}),
                (200, {"active": True, "configLocked": True}),
                (200, {"aborted": True}),
            ]
            with self.assertRaisesRegex(AssertionError, "while rebalance reb-2 was still active"):
                gate.run_rebalance(cluster, 2, (1, 2), (), {}, {}, expanded_disk, None)

    def test_drain_checks_expand_during_decommission_conflict(self):
        complete_doc = [{
            "id": 0, "cmdline": "http://node1:9000/data/rustfs{1...4}",
            "status": "complete", "poolStatus": "decommissioned",
            "decommissionInfo": {
                "complete": True, "failed": False, "canceled": False, "queued": False,
                "objectsDecommissioned": 4, "bytesDecommissioned": 4096,
                "objectsDecommissionedFailed": 0, "bytesDecommissionedFailed": 0,
                "queuedBuckets": [], "decommissionedBuckets": ["expansion-fixtures"],
            },
        }]
        with tempfile.TemporaryDirectory() as directory:
            cluster = Mock(evidence=Path(directory))
            cluster.admin.side_effect = [
                (200, {"started": True}),
                (409, {"error": "decommission in progress"}),
            ]
            cluster.admin_json_ok.return_value = complete_doc
            gate.drain(cluster, 2)
            evidence = json.loads((Path(directory) / "expand-during-decommission-conflict.json").read_text())
            self.assertTrue(evidence["rejected"])

            # If maintenance/enter succeeds while decommission is still running, drain MUST fail.
            running_doc = [{
                "id": 0, "cmdline": "http://node1:9000/data/rustfs{1...4}",
                "status": "running", "poolStatus": "decommissioning",
                "decommissionInfo": {
                    "complete": False, "failed": False, "canceled": False, "queued": False,
                    "objectsDecommissioned": 1, "bytesDecommissioned": 1024,
                    "objectsDecommissionedFailed": 0, "bytesDecommissionedFailed": 0,
                    "queuedBuckets": [], "decommissionedBuckets": [],
                },
            }]
            cluster.admin.side_effect = [
                (200, {"started": True}),
                (200, {"active": True}),
                (200, {"aborted": True}),
            ]
            cluster.admin_json_ok.return_value = running_doc
            with self.assertRaisesRegex(AssertionError, "while decommission of pool 0 was still active"):
                gate.drain(cluster, 2)

    def test_verify_post_offline_checks_pool_ids_new_writes_versions_and_bucket_roundtrip(self):
        buckets = {}
        version_seq = iter(("v-new-1", "v-new-2", "dm-new-1"))

        class Body:
            def __init__(self, data: bytes):
                self._data = data

            def read(self):
                return self._data

            def close(self):
                return None

        class S3Client:
            def create_bucket(self, Bucket):
                buckets[Bucket] = {}

            def put_object(self, Bucket, Key, Body):
                buckets.setdefault(Bucket, {})[Key] = Body
                if Bucket == gate.VERSION_BUCKET:
                    return {"VersionId": next(version_seq)}
                return {}

            def get_object(self, Bucket, Key):
                return {"Body": Body(buckets[Bucket][Key])}

            def delete_object(self, Bucket, Key):
                if Bucket == gate.VERSION_BUCKET:
                    return {"VersionId": next(version_seq), "DeleteMarker": True}
                buckets[Bucket].pop(Key, None)
                return {}

            def head_object(self, Bucket, Key):
                if Key not in buckets.get(Bucket, {}):
                    raise _client_error(404)
                return {}

            def delete_bucket(self, Bucket):
                buckets.pop(Bucket, None)
                return {}

            def head_bucket(self, Bucket):
                if Bucket not in buckets:
                    raise _client_error(404)
                return {}

        with tempfile.TemporaryDirectory() as directory:
            cluster = Mock(evidence=Path(directory))
            cluster.admin_json_ok.return_value = [
                {
                    "id": 0,
                    "cmdline": "http://node2:9000/data/rustfs{1...4}",
                    "status": "active",
                    "decommissionStatus": "",
                    "rebalanceStatus": "",
                    "lastUpdate": "2026-12-03T00:00:00Z",
                    "totalSize": 1000,
                    "currentSize": 700,
                    "usedSize": 300,
                    "used": 0.3,
                },
            ]
            cluster.s3.return_value = type("Session", (), {
                "__enter__": lambda _s: S3Client(), "__exit__": lambda _s, *_a: False,
            })()
            corpus = {"before/00": "sha0"}
            history = {"versions/0": {"versions": {"v0": "h0"}, "marker": None, "latest": "v0"}}
            with patch.object(gate, "put_fixtures", return_value={"post-offline/00": "sha-post"}), \
                 patch.object(gate, "verify_objects") as verify_obj, \
                 patch.object(gate, "verify_history") as verify_hist, \
                 patch.object(gate, "collect_disk_evidence", return_value=([{"poolIndex": 0}], {})):
                disk = gate.verify_post_offline(
                    cluster, (2,), (gate.PoolSpec(1, 4, 2),), ((2, gate.PoolSpec(1, 4, 2)),),
                    corpus, history, None,
                )
            self.assertEqual(disk, [{"poolIndex": 0}])
            self.assertIn("post-offline/00", corpus)
            self.assertIn("versions/post-offline", history)
            self.assertIsNotNone(history["versions/post-offline"]["marker"])
            self.assertNotIn("post-offline-roundtrip", buckets)
            self.assertEqual(verify_obj.call_count, 2)
            self.assertEqual(verify_hist.call_count, 2)
            summary = json.loads((Path(directory) / "post-offline-verification.json").read_text())
            self.assertEqual(summary["poolIds"], [0])
            self.assertEqual(summary["newObjects"], ["post-offline/00"])

    def test_begin_negative_covers_stale_readonly_and_same_volumes_drift(self):
        # 1. Stale config in file-staged mode: node1 updated, node2 left stale, volumesSpec omitted.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sb = root / "sb"
            sb.mkdir()
            fixture = gate.Fixture(sb, root / "bin", "img", root, (1, 2, 3, 4), False)
            for node in fixture.nodes:
                fixture.config(node).parent.mkdir(parents=True)
            fixture.start_new = Mock()
            fixture.wait_ready = Mock()
            fixture.processes = Mock(return_value={1: (10, "t"), 2: (20, "t")})
            fixture.s3 = Mock(return_value=type("S", (), {"__enter__": lambda _s: Mock(), "__exit__": lambda _s, *_a: False})())
            fixture.disk_roots = Mock(return_value=[])
            runtime = {"topologyGeneration": 1, "activeVolumes": ["http://node{1...2}:9000/data/rustfs{1...2}"], "active": False}
            fixture.admin_ok = Mock(side_effect=[runtime, {"active": True, "configLocked": True}, runtime])
            requests_seen = []

            def fake_admin(_node, _method, path, body=None):
                requests_seen.append((path, body))
                if path == "/pools/config/check":
                    return 200, {"valid": False, "errors": ["node2 startup.env volumes mismatch (stale config)"]}
                if path == "/pools/preflight":
                    return 200, {"readyForHotReload": False, "errors": ["peer config mismatch on node2"]}
                if path == "/pools/maintenance/exit" and body and body.get("apply"):
                    return 412, {"error": "peer startup.env is stale"}
                return 200, {"aborted": True}

            fixture.admin = Mock(side_effect=fake_admin)
            with patch.object(gate, "put_fixtures", return_value={"before/00": "sha"}), \
                 patch.object(gate, "verify_objects"), \
                 patch.object(gate, "geometry"), \
                 patch.object(gate, "capture_pools", return_value=[{"poolIndex": 0}]):
                gate.begin_negative(fixture, "stale-config-file-staged", "hot-staged")

            for path, body in requests_seen:
                if path in ("/pools/config/check", "/pools/preflight"):
                    self.assertNotIn("volumesSpec", body)

        # 2. Read-only config in direct submit mode: existing nodes untouched, volumesSpec sent, rejected on EROFS.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sb = root / "sb"
            sb.mkdir()
            fixture = gate.Fixture(
                sb, root / "bin", "img", root, (1, 2, 3, 4), False, readonly_config_nodes=(2,)
            )
            for node in fixture.nodes:
                fixture.config(node).parent.mkdir(parents=True)
            fixture.start_new = Mock()
            fixture.wait_ready = Mock()
            fixture.processes = Mock(return_value={1: (10, "t"), 2: (20, "t")})
            fixture.s3 = Mock(return_value=type("S", (), {"__enter__": lambda _s: Mock(), "__exit__": lambda _s, *_a: False})())
            fixture.disk_roots = Mock(return_value=[])
            runtime = {"topologyGeneration": 1, "activeVolumes": ["http://node{1...2}:9000/data/rustfs{1...2}"], "active": False}
            fixture.admin_ok = Mock(side_effect=[runtime, {"active": True, "configLocked": True}, runtime])
            ro_requests = []

            def fake_ro_admin(_node, _method, path, body=None):
                ro_requests.append((path, body))
                if path == "/pools/config/check":
                    return 200, {"valid": True, "canExitMaintenance": True}
                if path == "/pools/preflight":
                    return 200, {"readyForHotReload": False, "errors": ["node2 startup.env is read-only (EROFS)"]}
                if path == "/pools/maintenance/exit" and body and body.get("apply"):
                    return 412, {"error": "cannot persist startup.env: read-only file system"}
                return 200, {"aborted": True}

            fixture.admin = Mock(side_effect=fake_ro_admin)
            with patch.object(gate, "put_fixtures", return_value={"before/00": "sha"}), \
                 patch.object(gate, "verify_objects"), \
                 patch.object(gate, "geometry"), \
                 patch.object(gate, "capture_pools", return_value=[{"poolIndex": 0}]):
                gate.begin_negative(fixture, "readonly-config-direct-submit", "hot-inline")

            for path, body in ro_requests:
                if path in ("/pools/config/check", "/pools/preflight"):
                    self.assertIn("volumesSpec", body)

        # 3. Node EC drift with IDENTICAL RUSTFS_VOLUMES in cold mode.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sb = root / "sb"
            sb.mkdir()
            fixture = gate.Fixture(sb, root / "bin", "img", root, (1, 2, 3, 4), False)
            for node in fixture.nodes:
                fixture.config(node).parent.mkdir(parents=True)
            fixture.start_new = Mock()
            fixture.start = Mock()
            fixture.stop = Mock()
            fixture.wait_ready = Mock()
            fixture.processes = Mock(return_value={1: (10, "t"), 2: (20, "t")})
            fixture.s3 = Mock(return_value=type("S", (), {"__enter__": lambda _s: Mock(), "__exit__": lambda _s, *_a: False})())
            fixture.disk_roots = Mock(return_value=[])
            observed_cold_configs = {}

            def capture_on_reject(_cluster, _label, nodes, _diag):
                observed_cold_configs.update(fixture.config_state(nodes))

            with patch.object(gate, "put_fixtures", return_value={"before/00": "sha"}), \
                 patch.object(gate, "verify_objects"), \
                 patch.object(gate, "geometry"), \
                 patch.object(gate, "capture_pools", return_value=[{"poolIndex": 0}]), \
                 patch.object(gate, "startup_rejected", side_effect=capture_on_reject):
                gate.begin_negative(fixture, "node-ec-drift-same-volumes", "cold")

            volumes_set = {state["values"]["RUSTFS_VOLUMES"] for state in observed_cold_configs.values()}
            self.assertEqual(len(volumes_set), 1)
            self.assertEqual(observed_cold_configs[1]["values"]["RUSTFS_STORAGE_CLASS_STANDARD"], "EC:2")
            self.assertEqual(observed_cold_configs[3]["values"]["RUSTFS_STORAGE_CLASS_STANDARD"], "EC:2")
            self.assertEqual(observed_cold_configs[4]["values"]["RUSTFS_STORAGE_CLASS_STANDARD"], "EC:1")

        # 4. Node width drift with IDENTICAL RUSTFS_VOLUMES and IDENTICAL EC in cold mode.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sb = root / "sb"
            sb.mkdir()
            fixture = gate.Fixture(sb, root / "bin", "img", root, (1, 2, 3, 4), False)
            for node in fixture.nodes:
                fixture.config(node).parent.mkdir(parents=True)
            fixture.start_new = Mock()
            fixture.start = Mock()
            fixture.stop = Mock()
            fixture.wait_ready = Mock()
            fixture.processes = Mock(return_value={1: (10, "t"), 2: (20, "t")})
            fixture.s3 = Mock(return_value=type("S", (), {"__enter__": lambda _s: Mock(), "__exit__": lambda _s, *_a: False})())
            fixture.disk_roots = Mock(return_value=[])
            observed_width_configs = {}

            def capture_width_reject(_cluster, _label, nodes, _diag):
                observed_width_configs.update(fixture.config_state(nodes))

            with patch.object(gate, "put_fixtures", return_value={"before/00": "sha"}), \
                 patch.object(gate, "verify_objects"), \
                 patch.object(gate, "geometry"), \
                 patch.object(gate, "capture_pools", return_value=[{"poolIndex": 0}]), \
                 patch.object(gate, "startup_rejected", side_effect=capture_width_reject):
                gate.begin_negative(fixture, "node-width-drift-same-volumes", "cold")

            self.assertEqual(len({s["values"]["RUSTFS_VOLUMES"] for s in observed_width_configs.values()}), 1)
            self.assertEqual({s["values"]["RUSTFS_STORAGE_CLASS_STANDARD"] for s in observed_width_configs.values()}, {"EC:2"})
            self.assertEqual(observed_width_configs[1]["values"]["RUSTFS_ERASURE_SET_DRIVE_COUNT"], "8")
            self.assertEqual(observed_width_configs[3]["values"]["RUSTFS_ERASURE_SET_DRIVE_COUNT"], "8")
            self.assertEqual(observed_width_configs[4]["values"]["RUSTFS_ERASURE_SET_DRIVE_COUNT"], "4")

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

    def test_diagnostic_patterns_reject_unrelated_failures_and_match_real_errors(self):
        reply = {"activePools": [{"parityDrives": 2}], "errors": ["Joining peer timed out"]}
        self.assertIsNone(gate.PARITY_REJECTION.search(gate.diagnostic_messages(reply)))
        self.assertIsNone(gate.GEOMETRY_REJECTION.search(gate.diagnostic_messages(reply)))
        self.assertIsNone(gate.CONFIG_PERSIST_REJECTION.search(gate.diagnostic_messages(reply)))

        self.assertIsNotNone(gate.PARITY_REJECTION.search(
            gate.diagnostic_messages({"configCheck": {"errors": ["STANDARD parity mismatch: EC:3 versus EC:2"]}})
        ))
        self.assertIsNotNone(gate.GEOMETRY_REJECTION.search(
            gate.diagnostic_messages({"errors": ["stripe width mismatch: new pool drivesPerSet=4 != active W=8"]})
        ))
        self.assertIsNotNone(gate.CONFIG_PERSIST_REJECTION.search(
            gate.diagnostic_messages({"error": "failed to persist startup.env: Read-only file system (EROFS)"})
        ))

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

    def test_scenario_filter_and_local_binary_never_qualify_candidate(self):
        sel_display = gate.resolve_selection(None, ["4x4->+4x8"])
        self.assertFalse(sel_display.is_complete)
        self.assertEqual(
            gate.expected_cases(sel_display),
            {"4x4-to-4x8-hot", "4x4-to-4x8-hot-direct", "4x4-to-4x8-cold", "4x4-to-4x8-equivalence"},
        )

        sel_single_mode = gate.resolve_selection(None, ["1x1-to-1x1-hot"])
        self.assertEqual(gate.expected_cases(sel_single_mode), {"1x1-to-1x1-hot"})

        sel_req = gate.resolve_selection(None, ["required-matrix"])
        self.assertEqual(len(sel_req.scenario_modes), 8)
        self.assertFalse(sel_req.is_complete)

        sel_neg = gate.resolve_selection(None, ["reject-mixed-stripe-width-ec2"])
        self.assertEqual(
            gate.expected_cases(sel_neg),
            {"reject-mixed-stripe-width-ec2-hot", "reject-mixed-stripe-width-ec2-cold"},
        )

        with self.assertRaisesRegex(ValueError, "Unknown scenario selector"):
            gate.resolve_selection(None, ["nonexistent-topology"])

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "rustfs"
            binary.write_bytes(b"#!/bin/sh\necho ok\n")
            binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
            inspector = root / "heal-meta-inspect"
            inspector.write_bytes(b"inspector")
            evidence = root / "evidence"

            def fake_run(*arguments, **_options):
                if arguments[0] == "git":
                    return "2" * 40
                if arguments[:2] == ("docker", "pull"):
                    return ""
                if arguments[:3] == ("docker", "image", "inspect"):
                    return "sha256:" + "a" * 64
                if arguments[:2] == ("docker", "run"):
                    return "rustfs 1.0.0\ngit commit : " + "1" * 40
                return ""

            def fake_run_gate(_binary, _image, _evidence, selection, _inspector):
                return {name: {"pass": True} for name in gate.expected_cases(selection)}

            with patch.object(gate, "run", side_effect=fake_run), \
                 patch.object(gate, "run_gate", side_effect=fake_run_gate), \
                 patch(
                     "sys.argv",
                     [
                         "gate", "--binary", str(binary),
                         "--inspector", str(inspector),
                         "--evidence-dir", str(evidence),
                     ],
                 ):
                self.assertEqual(gate.main(), 0)
            result = json.loads((evidence / "result.json").read_text())
            self.assertTrue(result["pass"])
            self.assertTrue(result["completeMatrix"])
            # Local --binary MUST NEVER set qualifiesCandidate=true, even on full matrix with inspector.
            self.assertFalse(result["qualifiesCandidate"])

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

    def test_live_io_tolerates_cutover_write_fence_503_and_rejects_other_client_errors(self):
        payload = b"live-bytes"
        digest = hashlib.sha256(payload).hexdigest()

        class Body:
            def read(self):
                return payload

            def close(self):
                return None

        put_calls = 0

        class FencedClient:
            def get_object(self, **_kwargs):
                return {"Body": Body()}

            def put_object(self, **_kwargs):
                nonlocal put_calls
                put_calls += 1
                if put_calls in (2, 3):
                    raise ClientError(
                        {
                            "Error": {
                                "Code": "ServiceUnavailable",
                                "Message": "pool topology cutover: write traffic is fenced",
                            },
                            "ResponseMetadata": {"HTTPStatusCode": 503},
                        },
                        "PutObject",
                    )
                return {}

        with tempfile.TemporaryDirectory() as directory:
            cluster = Mock(evidence=Path(directory))
            cluster.s3.return_value = type("Session", (), {
                "__enter__": lambda _s: FencedClient(), "__exit__": lambda _s, *_a: False,
            })()
            with gate.live_io(cluster, (1,), "before/00", digest, label="fenced") as window:
                window["begin"] = time.monotonic()
                time.sleep(0.15)
                window["end"] = time.monotonic()
            traffic = json.loads((Path(directory) / "fenced.json").read_text())
            self.assertGreaterEqual(len(traffic["fencedWrites"]["1"]), 1)

        broken_calls = 0

        class BrokenClient:
            def get_object(self, **_kwargs):
                return {"Body": Body()}

            def put_object(self, **_kwargs):
                nonlocal broken_calls
                broken_calls += 1
                if broken_calls >= 2:
                    raise ClientError(
                        {"Error": {"Code": "InternalError", "Message": "unexpected"}, "ResponseMetadata": {"HTTPStatusCode": 500}},
                        "PutObject",
                    )
                return {}

        with tempfile.TemporaryDirectory() as directory:
            cluster = Mock(evidence=Path(directory))
            cluster.s3.return_value = type("Session", (), {
                "__enter__": lambda _s: BrokenClient(), "__exit__": lambda _s, *_a: False,
            })()
            with self.assertRaises(ClientError):
                with gate.live_io(cluster, (1,), "before/00", digest, label="broken") as window:
                    window["begin"] = time.monotonic()
                    time.sleep(0.05)
                    window["end"] = time.monotonic()

    def test_fixture_start_new_raises_nofile_ulimit_and_put_fixtures_exceeds_w16_inline_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = root / "ca.pem"
            bundle.touch()
            fixture = gate.Fixture(root, root / "rustfs", "image", root, (1,), False)
            with patch("ssl.get_default_verify_paths", return_value=Mock(cafile=str(bundle))), \
                 patch.object(gate, "run") as invoke:
                fixture.start_new((1,))
            args = invoke.call_args.args
            ulimit_idx = args.index("--ulimit")
            self.assertEqual(args[ulimit_idx + 1], "nofile=65536:65536")

        recorded_sizes = []

        class SizeClient:
            def put_object(self, Bucket, Key, Body):
                recorded_sizes.append(len(Body))
                return {}

        cluster = Mock()
        cluster.s3.return_value = type("Session", (), {
            "__enter__": lambda _s: SizeClient(), "__exit__": lambda _s, *_a: False,
        })()
        gate.put_fixtures(cluster, 1, "before", 2)
        self.assertEqual(len(recorded_sizes), 2)
        # Must exceed DEFAULT_INLINE_BLOCK (128 KiB) * 16 = 2 MiB for W=16 external shards.
        self.assertTrue(all(size > 2 * 1024 * 1024 for size in recorded_sizes))


if __name__ == "__main__":
    unittest.main()
