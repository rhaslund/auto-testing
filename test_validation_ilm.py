#!/usr/bin/env python3

import json
import tempfile
import unittest
from pathlib import Path

from scripts.select_validation_cases import select_validation_cases
from scripts.validation_ilm.case_plan import (
    ILM_CASE_IDS,
    IMMEDIATE_TRANSITION_CASE,
    SCANNER_SKIP_TRANSITIONED_CASE,
    WORM_EXPIRATION_CASE,
    ilm_harness_scored_cases,
)
from scripts.validation_ilm.oracles import (
    evaluate_scanner_skip_already_transitioned,
    extract_lifecycle_counters,
    require_exact_version_ids,
    require_scanner_disabled,
    require_single_latest_marker,
    scanner_node_configuration_matches,
    verify_lifecycle_reevaluation,
    verify_transitioned_skip_cycles,
    verify_usage_converged,
    version_inventory,
)
from scripts.validation_ilm.verify_result import verify


class IlmContractTest(unittest.TestCase):
    @staticmethod
    def scanner_node(
        *,
        leader: bool,
        available: bool,
        effective_interval: int,
        enabled: bool = True,
        cycle_value: int = 2,
        cycle_source: str = "env",
        partial_reason: str | None = None,
        current_cycle: int = 0,
    ) -> dict:
        return {
            "enabled": enabled,
            "runtime_config": {
                "cycle_interval_seconds": {"value": cycle_value, "source": cycle_source},
                "start_delay_seconds": {"value": 0, "source": "env"},
            },
            "cycle_schedule": {
                "execution_role": "leader" if leader else "follower",
                "effective_interval_available": available,
                "effective_interval_seconds": effective_interval,
            },
            "metrics": {
                "leader_lock_held_by_this_process": leader,
                "last_cycle_partial_reason": partial_reason,
                "current_cycle": current_cycle,
            },
        }

    def test_scanner_configuration_accepts_follower_zero_effective_interval(self) -> None:
        follower = self.scanner_node(leader=False, available=False, effective_interval=0)
        self.assertTrue(scanner_node_configuration_matches(follower, 2))

    def test_scanner_configuration_checks_leader_effective_interval(self) -> None:
        leader = self.scanner_node(leader=True, available=True, effective_interval=2)
        self.assertTrue(scanner_node_configuration_matches(leader, 2))
        leader["cycle_schedule"]["effective_interval_seconds"] = 5
        self.assertFalse(scanner_node_configuration_matches(leader, 2))

    def test_scanner_configuration_accepts_unknown_partial_reason(self) -> None:
        node = self.scanner_node(
            leader=True, available=True, effective_interval=2, partial_reason="unknown"
        )
        self.assertTrue(scanner_node_configuration_matches(node, 2))
        node["metrics"]["last_cycle_partial_reason"] = "objects"
        self.assertFalse(scanner_node_configuration_matches(node, 2))

    def test_scanner_configuration_rejects_invalid_runtime(self) -> None:
        disabled = self.scanner_node(
            leader=True, available=True, effective_interval=2, enabled=False
        )
        self.assertFalse(scanner_node_configuration_matches(disabled, 2))
        wrong_source = self.scanner_node(
            leader=False, available=False, effective_interval=0, cycle_source="config"
        )
        self.assertFalse(scanner_node_configuration_matches(wrong_source, 2))
        partial = self.scanner_node(
            leader=True, available=True, effective_interval=2, partial_reason="truncated"
        )
        self.assertFalse(scanner_node_configuration_matches(partial, 2))

    def test_immediate_transition_requires_all_source_scanners_disabled(self) -> None:
        disabled = {"status": {"data": {"enabled": False}}}
        require_scanner_disabled({"nodes": [disabled, disabled]})
        for second in ({"status": {"data": {"enabled": True}}}, {"error": "offline"}, {"status": {}}):
            with self.subTest(second=second), self.assertRaisesRegex(RuntimeError, "every source scanner"):
                require_scanner_disabled({"nodes": [disabled, second]})
        with self.assertRaises(RuntimeError):
            require_scanner_disabled({"nodes": []})

    def test_version_inventory_rejects_extra_versions_and_markers(self) -> None:
        response = {
            "Versions": [
                {"Key": "object", "VersionId": "v2", "IsLatest": True, "Size": 2},
                {"Key": "object", "VersionId": "v1", "IsLatest": False, "Size": 1},
            ],
            "DeleteMarkers": [
                {"Key": "object", "VersionId": "m1", "IsLatest": False},
            ],
        }
        inventory = version_inventory(response, "object")
        self.assertEqual([item["versionId"] for item in inventory["versions"]], ["v2", "v1"])
        with self.assertRaisesRegex(AssertionError, "differs"):
            require_exact_version_ids(inventory, {"v2"})
        with self.assertRaisesRegex(AssertionError, "one latest"):
            require_single_latest_marker(inventory)

    def test_version_inventory_requires_one_latest_marker(self) -> None:
        inventory = version_inventory(
            {"DeleteMarkers": [{"Key": "object", "VersionId": "m1", "IsLatest": True}]},
            "object",
        )
        self.assertEqual(require_single_latest_marker(inventory), "m1")
        require_exact_version_ids(inventory, set(), {"m1"})

    def test_version_inventory_rejects_truncated_listing(self) -> None:
        with self.assertRaisesRegex(AssertionError, "truncated"):
            version_inventory({"IsTruncated": True}, "object")

    def test_catalog_drives_case_selection(self) -> None:
        self.assertEqual(15, len(ILM_CASE_IDS))
        self.assertEqual(("ilm.configuration-roundtrip",), ilm_harness_scored_cases(["ilm.configuration-roundtrip"]))
        with self.assertRaises(ValueError):
            ilm_harness_scored_cases(["missing.case"])

    def test_ilm_regressions_require_explicit_selection_and_isolate_scanner_mode(self) -> None:
        catalog_path = Path(__file__).with_name("validation-cases.json")
        catalog = json.loads(catalog_path.read_text())
        cases = (WORM_EXPIRATION_CASE, IMMEDIATE_TRANSITION_CASE, SCANNER_SKIP_TRANSITIONED_CASE)
        self.assertEqual([(case, "ilm-regressions") for case in cases],
                         select_validation_cases(catalog, module="ilm-regressions"))
        self.assertTrue(set(cases).isdisjoint(case for case, _ in select_validation_cases(catalog)))
        self.assertEqual(ILM_CASE_IDS, ilm_harness_scored_cases(None))
        for case in cases:
            self.assertEqual((case,), ilm_harness_scored_cases([case]))
        with self.assertRaisesRegex(ValueError, "isolated scanner-disabled run"):
            ilm_harness_scored_cases((WORM_EXPIRATION_CASE, IMMEDIATE_TRANSITION_CASE))

    def test_result_requires_selected_case_evidence_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            case_id = "ilm.configuration-roundtrip"
            (root / "proof.json").write_text("{}", encoding="utf-8")
            result = {"status": {"state": "pass", "cases": [{
                "id": case_id, "state": "pass", "evidence": ["proof.json"],
            }]}}
            manifest = {"executionPlan": {"scoredCases": [case_id]},
                        "cleanupOutcome": {"state": "pass"}, "preservedBuckets": []}
            (root / "result.json").write_text(json.dumps(result), encoding="utf-8")
            (root / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            verify(case_id, root)
            result["status"]["cases"][0]["evidence"] = ["../outside.json"]
            (root / "result.json").write_text(json.dumps(result), encoding="utf-8")
            with self.assertRaises(OSError):
                verify(case_id, root)
            result["status"]["cases"][0]["evidence"] = ["proof.json"]
            (root / "result.json").write_text(json.dumps(result), encoding="utf-8")
            manifest["preservedBuckets"] = ["leftover"]
            (root / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "cleanup"):
                verify(case_id, root)

    @staticmethod
    def _scanner_cluster_with_lifecycle(
        *,
        cycle: int,
        checked: int,
        skipped: int,
        follower_checked: int = 0,
        follower_skipped: int = 0,
    ) -> dict:
        return {
            "nodes": [
                {
                    "endpoint": "http://node1:9000",
                    "status": {
                        "data": {
                            "metrics": {
                                "leader_lock_held_by_this_process": True,
                                "current_cycle": cycle,
                                "source_work": [
                                    {
                                        "source": "lifecycle",
                                        "checked": checked,
                                        "queued": 0,
                                        "executed": 0,
                                        "failed": 0,
                                        "skipped": skipped,
                                        "missed": 0,
                                    }
                                ],
                            }
                        }
                    },
                },
                {
                    "endpoint": "http://node2:9000",
                    "status": {
                        "data": {
                            "metrics": {
                                "leader_lock_held_by_this_process": False,
                                "current_cycle": cycle,
                                "source_work": [
                                    {
                                        "source": "lifecycle",
                                        "checked": follower_checked,
                                        "queued": 0,
                                        "executed": 0,
                                        "failed": 0,
                                        "skipped": follower_skipped,
                                        "missed": 0,
                                    }
                                ],
                            }
                        }
                    },
                },
            ]
        }

    @staticmethod
    def _usage_snapshot(
        *,
        cycle: int,
        bucket: str = "ilm-skip-bucket",
        objects_count: int = 2,
        size: int = 8192,
        complete: bool = True,
        converged: bool = True,
        state: str = "certified",
    ) -> dict:
        return {
            "scanner_cycle": cycle,
            "usage_snapshot_complete": complete,
            "usage_snapshot_converged": converged,
            "buckets_usage": {
                bucket: {
                    "objects_count": objects_count,
                    "size": size,
                    "usage_value_state": state,
                }
            },
        }

    def test_scanner_skip_already_transitioned_passes_when_skipped_grows_and_reevaluates(self) -> None:
        bucket = "ilm-skip-bucket"
        steady_before = self._scanner_cluster_with_lifecycle(cycle=10, checked=4, skipped=2, follower_skipped=1)
        steady_after = self._scanner_cluster_with_lifecycle(cycle=12, checked=4, skipped=6, follower_skipped=3)
        usage_before = self._usage_snapshot(cycle=10, bucket=bucket)
        usage_after = self._usage_snapshot(cycle=12, bucket=bucket)
        restore_after = self._scanner_cluster_with_lifecycle(cycle=13, checked=6, skipped=7, follower_skipped=3)
        expiry_after = self._scanner_cluster_with_lifecycle(cycle=14, checked=8, skipped=7, follower_skipped=3)

        summary = evaluate_scanner_skip_already_transitioned(
            {
                "steady_before": steady_before,
                "steady_after": steady_after,
                "usage_before": usage_before,
                "usage_after": usage_after,
                "bucket": bucket,
                "expected_objects": 2,
                "expected_bytes": 8192,
                "reevaluation": {
                    "restore": {"before": steady_after, "after": restore_after},
                    "expiration_rule": {"before": restore_after, "after": expiry_after},
                },
            }
        )
        self.assertEqual(summary["steady"]["cycle_delta"], 2)
        self.assertEqual(summary["steady"]["checked_delta"], 0)
        self.assertEqual(summary["steady"]["skipped_delta"], 6)
        self.assertTrue(summary["steady"]["usage"]["converged"])
        self.assertEqual(summary["reevaluation"]["restore"]["checked_delta"], 2)
        self.assertEqual(summary["reevaluation"]["expiration_rule"]["checked_delta"], 2)

    def test_scanner_skip_already_transitioned_rejects_regression_snapshots(self) -> None:
        bucket = "ilm-skip-bucket"
        steady_before = self._scanner_cluster_with_lifecycle(cycle=10, checked=4, skipped=2)
        steady_after = self._scanner_cluster_with_lifecycle(cycle=12, checked=4, skipped=6)
        usage_before = self._usage_snapshot(cycle=10, bucket=bucket)
        usage_after = self._usage_snapshot(cycle=12, bucket=bucket)

        # Regression 1: already-transitioned objects needlessly re-evaluated (checked_delta > 0).
        with self.assertRaisesRegex(AssertionError, "re-evaluated unnecessarily"):
            verify_transitioned_skip_cycles(
                steady_before,
                self._scanner_cluster_with_lifecycle(cycle=12, checked=8, skipped=6),
                usage_before=usage_before,
                usage_after=usage_after,
                bucket=bucket,
                expected_objects=2,
                expected_bytes=8192,
            )

        # Regression 2: skipped counter did not increase across consecutive cycles.
        with self.assertRaisesRegex(AssertionError, "lifecycle.skipped did not increase"):
            verify_transitioned_skip_cycles(
                steady_before,
                self._scanner_cluster_with_lifecycle(cycle=12, checked=4, skipped=2),
                usage_before=usage_before,
                usage_after=usage_after,
                bucket=bucket,
                expected_objects=2,
                expected_bytes=8192,
            )

        # Regression 3: consecutive scanner cycles did not advance.
        with self.assertRaisesRegex(AssertionError, "did not advance"):
            verify_transitioned_skip_cycles(
                steady_before,
                self._scanner_cluster_with_lifecycle(cycle=10, checked=4, skipped=6),
                usage_before=usage_before,
                usage_after=usage_after,
                bucket=bucket,
                expected_objects=2,
                expected_bytes=8192,
            )

        # Regression 4: usage snapshot failed to converge or miscounted bucket totals.
        for bad_usage in (
            self._usage_snapshot(cycle=12, bucket=bucket, converged=False),
            self._usage_snapshot(cycle=12, bucket=bucket, complete=False),
            self._usage_snapshot(cycle=12, bucket=bucket, size=4096),
            self._usage_snapshot(cycle=12, bucket=bucket, state="observed"),
        ):
            with self.subTest(bad_usage=bad_usage), self.assertRaises(AssertionError):
                verify_transitioned_skip_cycles(
                    steady_before,
                    steady_after,
                    usage_before=usage_before,
                    usage_after=bad_usage,
                    bucket=bucket,
                    expected_objects=2,
                    expected_bytes=8192,
                )

        # Regression 5: adding an expiration rule or initiating restore fails to trigger re-evaluation.
        for trigger in ("expiration_rule", "restore"):
            with self.subTest(trigger=trigger), self.assertRaisesRegex(AssertionError, "did not trigger lifecycle re-evaluation"):
                verify_lifecycle_reevaluation(
                    steady_after,
                    self._scanner_cluster_with_lifecycle(cycle=13, checked=4, skipped=8),
                    trigger=trigger,
                )

        # Regression 6: missing lifecycle counters fails closed.
        with self.assertRaisesRegex(AssertionError, "lifecycle source counters"):
            extract_lifecycle_counters({"nodes": [{"status": {"data": {"metrics": {"source_work": []}}}}]})

        # Regression 7: verify_usage_converged rejects non-converged snapshots directly.
        with self.assertRaisesRegex(AssertionError, "has not converged"):
            verify_usage_converged(self._usage_snapshot(cycle=12, converged=False), bucket, 2, 8192)


if __name__ == "__main__":
    unittest.main()
