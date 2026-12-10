"""Tests for the version resolver and the integrity oracle's failure behavior."""

from contextlib import nullcontext
import hashlib
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from scripts import resolve_upgrade_expansion as resolver
from scripts.validation_pool import upgrade_admin_admission
from scripts.validation_pool.upgrade_admin_admission import (
    ADMIN_ADMISSION_CASE, INTEGRITY_BUCKET, LEGACY_DECOMMISSION_CASE, MIGRATED_KEY, SOURCE_KEY, AdminAdmission,
)
from scripts.validation_pool.upgrade_expansion import (
    CASES, DEFAULT_CASES, FROZEN_TIER_ADD_SOURCE, FULL_CASES, RC_CASES, UBUNTU_26_04_FIXTURE, Artifact, Plan,
    attempt_rebalance_delete, candidate_qualification, exercise_multipart_fence, frozen_tier_add_failure,
    retry_rebalance_delete, rolling_delete, run_attempt, tier_candidate_compatibility, verify_aborted_upload,
)
from scripts.validation_pool.upgrade_features import Features, REPL_BUCKET, TIER_BUCKET, inject_before_expansion
from scripts.validation_pool.upgrade_integrity import (
    Ledger, METADATA, MPU_ABORT_KEY, MPU_KEY, NIL_UUID, Object, PendingUpload, TAGS, VERSIONED, Version,
    create_fixture_bucket, delete_noncurrent_version, delete_with_marker, local_object_reads, overwrite_version,
    verify_object, verify_versions, wait_fixture_write_quorum,
)
from scripts.validation_pool.upgrade_tier_capture import client_state, issue_tier_add
from scripts.validation_pool.upgrade_tier_transactions import (
    ALL_NODES, INTENT_SCHEMA, TierCapture, canonical_json, matches_etag, require_interrupted_client,
)

ROOT = Path(__file__).resolve().parent
EXAMPLE = ROOT / "examples/beta11-to-main-nightly.json"


class PlanTests(unittest.TestCase):
    def test_default_covers_both_expansion_modes_and_both_movement_choices(self):
        plan = Plan.load(EXAMPLE, None)
        self.assertEqual(plan.cases, DEFAULT_CASES)
        self.assertEqual(plan.scenario.total_nodes, 8)
        self.assertEqual(plan.fixture_image, "ubuntu:24.04")

    @patch.object(resolver, "version")
    def test_staged_runtime_is_pinned_in_the_shared_plan(self, version):
        example = json.loads(EXAMPLE.read_text())
        version.side_effect = lambda selector, directory, role: example[role]
        with TemporaryDirectory() as directory:
            output = Path(directory) / "resolved"
            resolver.main([
                "--from-version", "1.0.0-beta.11", "--to-version", "validation:10:1",
                "--coverage", "core", "--output-dir", str(output), "--fixture-runtime", "ubuntu-26.04",
            ])
            self.assertEqual(Plan.load(output / "plan.json", None).fixture_image, UBUNTU_26_04_FIXTURE)
            path = output / "plan.json"
            document = json.loads(path.read_text())
            document["fixture_image"] = "ubuntu:latest"
            path.write_text(json.dumps(document))
            with self.assertRaisesRegex(AssertionError, "Unsupported upgrade fixture image"):
                Plan.load(path, None)

    def test_rejects_an_unknown_case_and_repeat_selection(self):
        for cases in (["unknown"], ["hot-no-rebalance", "hot-no-rebalance"]):
            with self.subTest(cases=cases), self.assertRaisesRegex(AssertionError, "case names"):
                Plan.load(EXAMPLE, cases)

    def test_requires_an_explicit_cli_for_feature_cases(self):
        with self.assertRaisesRegex(AssertionError, "rc artifact"):
            Plan.load(EXAMPLE, ["tier-hot-rebalance"])

    @patch.object(resolver, "release")
    @patch.object(resolver, "version")
    def test_resolver_can_rerun_one_case_with_the_full_fixture_settings(self, version, release):
        example = json.loads(EXAMPLE.read_text())
        version.side_effect = lambda selector, directory, role: example[role]
        release.return_value = {"version": resolver.CLI_VERSION}
        with TemporaryDirectory() as directory:
            output = Path(directory) / "resolved"
            resolver.main([
                "--from-version", "1.0.0-beta.11", "--to-version", "validation:10:1",
                "--coverage", "full", "--case", "scanner-hot-rebalance", "--output-dir", str(output),
                "--fixture-runtime", "ubuntu-26.04",
            ])
            plan = json.loads((output / "plan.json").read_text())
        self.assertEqual(plan["cases"], ["scanner-hot-rebalance"])
        self.assertEqual((plan["source"], plan["target"]), (example["source"], example["target"]))
        self.assertEqual(plan["fixture_image"], UBUNTU_26_04_FIXTURE)
        self.assertEqual(plan["rc"], release.return_value)

    @patch.object(resolver, "release")
    @patch.object(resolver, "version")
    def test_legacy_management_is_a_separate_configurable_case(self, version, release):
        example = json.loads(EXAMPLE.read_text())
        version.side_effect = lambda selector, directory, role: example[role]
        release.return_value = {"version": resolver.CLI_VERSION}
        with TemporaryDirectory() as directory:
            for coverage in ("full", ADMIN_ADMISSION_CASE):
                output = Path(directory) / coverage
                resolver.main([
                    "--from-version", "1.0.0-beta.11", "--to-version", "nightly",
                    "--output-dir", str(output), "--coverage", coverage,
                ])
            full = json.loads((Path(directory) / "full/plan.json").read_text())
            companion = json.loads((Path(directory) / f"{ADMIN_ADMISSION_CASE}/plan.json").read_text())
        self.assertEqual(full["cases"], list(FULL_CASES))
        self.assertEqual(full["rc"], release.return_value)
        self.assertTrue({ADMIN_ADMISSION_CASE, LEGACY_DECOMMISSION_CASE}.isdisjoint(full["cases"]))
        self.assertEqual(companion["cases"], [ADMIN_ADMISSION_CASE, LEGACY_DECOMMISSION_CASE])
        self.assertEqual(companion["contexts"], ["original"])
        self.assertTrue({ADMIN_ADMISSION_CASE, LEGACY_DECOMMISSION_CASE}.isdisjoint(RC_CASES))
        release.assert_called_once()

    def test_each_feature_has_an_independent_no_rebalance_case(self):
        for prefix in ("ilm-hot", "tier-hot", "replication-cold"):
            with self.subTest(prefix=prefix):
                self.assertEqual(CASES[f"{prefix}-rebalance"][2], "complete")
                self.assertEqual(CASES[f"{prefix}-no-rebalance"][2], "none")
                if not prefix.startswith("ilm"):
                    self.assertIn(f"{prefix}-no-rebalance", RC_CASES)

    def test_diagnostic_only_context_must_apply_to_every_selected_case(self):
        document = json.loads(EXAMPLE.read_text())
        document["contexts"] = ["scanner-after-upgrade"]
        with TemporaryDirectory() as directory:
            path = Path(directory) / "plan.json"
            path.write_text(json.dumps(document))
            self.assertEqual(Plan.load(path, ["scanner-cold"]).contexts, ("scanner-after-upgrade",))
            with self.assertRaisesRegex(AssertionError, "context must apply"):
                Plan.load(path, ["rolling-upgrade"])

    def test_replication_contexts_are_opt_in_and_require_the_matching_case(self):
        default_contexts = Plan.load(EXAMPLE, None).contexts
        document = json.loads(EXAMPLE.read_text())
        document["rc"] = document["target"]
        with TemporaryDirectory() as directory:
            path = Path(directory) / "plan.json"
            for context in ("replication-restart-without-scanner", "replication-marker-only"):
                with self.subTest(context=context):
                    self.assertNotIn(context, default_contexts)
                    document["contexts"] = [context]
                    path.write_text(json.dumps(document))
                    plan = Plan.load(path, ["replication-cold-no-rebalance"])
                    self.assertEqual(plan.contexts, (context,))
                    with self.assertRaisesRegex(AssertionError, "context must apply"):
                        Plan.load(path, ["replication-cold-rebalance"])

    @patch("scripts.validation_pool.upgrade_expansion.run_case")
    def test_failed_phase_remains_failed_after_multipart_completion(self, run_case):
        def completed(*args, phases, **kwargs):
            phases.update({
                "current": "multipart-completion",
                "rebalance": {"pass": False, "error": "incarnation unavailable"},
                "multipart-completion": {"pass": True},
            })
            return {"nodeCount": 8}

        run_case.side_effect = completed
        result = run_attempt(None, "cold-rebalance", None, None, None, None, None, None, {}, "original")
        self.assertFalse(result["pass"])
        self.assertTrue(result["phases"]["multipart-completion"]["pass"])
        self.assertIn("incarnation unavailable", result["error"])

    def test_rejects_the_mutable_nightly_package_alias(self):
        with TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "nightly.json").write_text(json.dumps({
                "source_ref": "main", "source_sha": "b" * 40, "build_run_id": 23,
                "build_run_attempt": 1, "package_sha256": "a" * 64,
                "package_url": "https://dl.rustfs.com/rustfs-nightly-latest.deb",
            }))
            with self.assertRaisesRegex(AssertionError, "not bound"):
                Artifact.parse({"nightly_manifest": "nightly.json"}, path)

    @patch.object(resolver, "resolve")
    @patch.object(resolver, "api")
    def test_nightly_selects_scheduled_main_artifact_once(self, api, resolve):
        api.return_value = {"workflow_runs": [
            {"id": 2, "run_attempt": 1, "event": "workflow_dispatch"},
            {"id": 1, "run_attempt": 2, "event": "schedule"},
        ]}
        resolve.return_value = {"manifest": {"source_ref": "main", "source_sha": "a" * 40}}
        with TemporaryDirectory() as directory:
            result = resolver.version("nightly", Path(directory), "target")
            manifest = json.loads((Path(directory) / result["nightly_manifest"]).read_text())
        self.assertEqual(manifest["source_sha"], "a" * 40)
        resolve.assert_called_once_with(1, 2)

    @patch.object(resolver, "resolve")
    @patch.object(resolver, "release")
    def test_validation_target_pins_the_same_package_in_the_shared_plan(self, release, resolve):
        digest = "a" * 64
        source_sha = "b" * 40
        url = f"https://dl.rustfs.com/artifacts/rustfs/packages/validation/runs/23/2/{digest}/rustfs.deb"
        release.return_value = json.loads(EXAMPLE.read_text())["source"]
        resolve.return_value = {"manifest": {
            "channel": "validation", "package_sha256": digest, "package_url": url, "source_sha": source_sha,
        }}
        with TemporaryDirectory() as directory:
            output = Path(directory) / "resolved-upgrade"
            resolver.main([
                "--from-version", "1.0.0-beta.11", "--to-version", "validation:23:2",
                "--output-dir", str(output), "--coverage", "core",
            ])
            artifact = Plan.load(output / "plan.json", None).target
        self.assertEqual((artifact.location, artifact.sha256, artifact.source_sha), (url, digest, source_sha))
        self.assertEqual(artifact.format, "deb")
        resolve.assert_called_once_with(23, 2, allow_validation=True)

    @patch.object(resolver, "resolve")
    def test_validation_selector_requires_an_explicit_target_attempt(self, resolve):
        for selector, role in (("validation:23", "target"), ("validation:23:2", "source")):
            with self.subTest(selector=selector, role=role), self.assertRaises(ValueError):
                resolver.version(selector, ROOT, role)
        resolve.assert_not_called()

    @patch.object(resolver, "resolve", return_value={"manifest": {"source_ref": "main"}})
    def test_validation_selector_rejects_a_nightly_build(self, resolve):
        with self.assertRaisesRegex(ValueError, "not a validation package"):
            resolver.version("validation:23:2", ROOT, "target")
        resolve.assert_called_once_with(23, 2, allow_validation=True)


class AdminAdmissionTests(unittest.TestCase):
    def test_decommission_rejection_keeps_old_pool_and_checks_all_readbacks(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = Mock(node_drives={1: (1,), 2: (1,)}, evidence=root)
            cluster.data.side_effect = lambda node: root / f"node{node}"
            cluster.admin.return_value = (500, {"message": "missing bucket incarnation"})
            for bucket in (VERSIONED, INTEGRITY_BUCKET):
                metadata = cluster.data(1) / "rustfs1/.rustfs.sys/buckets" / bucket / ".metadata.bin/xl.meta"
                metadata.parent.mkdir(parents=True)
                metadata.write_bytes(b"source fixture")
            ledger = Mock(uploads={})
            admission = AdminAdmission(cluster, (1,), ledger, 1, case=LEGACY_DECOMMISSION_CASE)
            phases = {}
            nodes = (1, 2)
            with (
                patch.object(upgrade_admin_admission, "complete_upload"),
                patch.object(upgrade_admin_admission, "capture_pools"),
                patch.object(upgrade_admin_admission, "capture_object", return_value={"poolIndex": 0}),
                patch.object(upgrade_admin_admission, "wait_fixture_write_quorum"),
            ):
                result = admission.run_decommission(nodes, [None, None], ["source", "destination"], phases)

            self.assertFalse(phases["decommission-move"]["pass"])
            self.assertIn("HTTP 500", phases["decommission-move"]["error"])
            self.assertEqual(result["poolCount"], 2)
            cluster.stage.assert_not_called()
            cluster.start.assert_called_once_with(nodes)
            self.assertEqual(
                [record.args[1:3] for record in ledger.record_checkpoint.call_args_list],
                [(nodes, "decommission-before"), (nodes, "decommission-after"), (nodes, "decommission-restart")],
            )

    def test_completed_job_with_a_failed_item_cannot_claim_a_migrated_object(self):
        identity = "0547eb4b-afce-4bc8-a023-fd7905956fff"
        job = "697cd6f7-c253-4f58-b4d0-522a7ed3562c"
        expected = Object.from_bytes(b"legacy object")
        ledger = Ledger(plain={INTEGRITY_BUCKET: {SOURCE_KEY: expected}})
        with TemporaryDirectory() as directory:
            cluster = Mock(node_drives={1: (1,)})
            cluster.data.return_value = Path(directory)
            admission = AdminAdmission(cluster, (1,), ledger, 1)
            with (
                patch.object(admission, "require_incarnation", return_value=identity),
                patch.object(admission, "json", side_effect=[
                    {"new_writes_enabled_here": True},
                    {"state": "paused", "bucket_incarnation": identity, "id": job},
                    {},
                    {"state": "complete", "results": [{"state": "conflict"}]},
                ]),
                self.assertRaisesRegex(AssertionError, "did not complete its only item"),
            ):
                admission.migrate()
        self.assertNotIn(MIGRATED_KEY, ledger.plain[INTEGRITY_BUCKET])


class FrozenTierTests(unittest.TestCase):
    def test_interruption_capture_uses_the_tier_add_put_route(self):
        cluster = Mock(credentials=Credentials("fixture-access", "fixture-secret"), secret="fixture-secret")
        connection = Mock()

        issue_tier_add(cluster, connection, "http://127.0.0.1:9000")

        args, kwargs = connection.request.call_args
        self.assertEqual(args, ("PUT", "/rustfs/admin/v3/tier"))
        self.assertIn("Authorization", kwargs["headers"])

    def test_frozen_tier_add_exception_requires_exact_artifact_and_peer_failure(self):
        commit, checksum = FROZEN_TIER_ADD_SOURCE
        artifact = Artifact("/fixture", checksum, "zip", source_sha=commit)
        prepare = ("HTTP 500: <Code>TierAddFailed</Code> Remote tier mutation prepare failed: Lock acquisition timeout "
                   "for resource .rustfs.sys/tier/mutation-intents/records/a/b/fixture.json@latest")
        commit_replay = ("HTTP 500: <Code>TierAddFailed</Code> Remote tier mutation commit failed: "
                         "Remote tier mutation committed replay failed: tier mutation peer store error: Precondition failed")
        self.assertEqual(frozen_tier_add_failure(artifact, prepare), "prepare-lock-timeout")
        self.assertEqual(frozen_tier_add_failure(artifact, commit_replay), "commit-replay-precondition")
        self.assertIsNone(frozen_tier_add_failure(artifact, "HTTP 500: <Code>TierAddFailed</Code> Access denied"))
        self.assertIsNone(frozen_tier_add_failure(Artifact("/fixture", "a" * 64, "zip", source_sha=commit), prepare))

    def test_recovery_of_frozen_tier_add_never_erases_other_original_failures(self):
        commit, checksum = FROZEN_TIER_ADD_SOURCE
        name = "tier-hot-no-rebalance"
        plan = Mock(cases=[name], contexts=["original", "tier-after-upgrade"],
                    source=Artifact("/fixture", checksum, "zip", source_sha=commit))
        original = {
            "pass": False,
            "phases": {"tier-activation-source": {"pass": False, "error": (
                "HTTP 500: <Code>TierAddFailed</Code> Remote tier mutation prepare failed: Lock acquisition timeout "
                "for resource .rustfs.sys/tier/mutation-intents/records/a/b/fixture.json@latest"
            )}},
            "continuations": {},
        }
        tier = {"candidateCompatibility": {"status": "passed"}}
        self.assertEqual(candidate_qualification(plan, {name: original}, tier)["status"], "not-verified")
        original["continuations"]["tier-after-upgrade"] = {"pass": True}
        self.assertEqual(candidate_qualification(plan, {name: original}, tier)["status"], "passed")
        self.assertFalse(original["pass"])
        tier["candidateCompatibility"]["status"] = "not-verified"
        self.assertEqual(candidate_qualification(plan, {name: original}, tier)["status"], "not-verified")
        original["phases"]["full-restart"] = {"pass": False, "error": "object digest mismatch"}
        self.assertEqual(candidate_qualification(plan, {name: original}, tier)["status"], "failed")

    def test_tier_candidate_requires_both_real_transaction_outcomes(self):
        report = {"historicalTransition": {"status": "passed"}}
        self.assertEqual(tier_candidate_compatibility(report, history_required=True), {
            "status": "not-verified",
            "checks": {"prepared": "not-verified", "committed": "not-verified", "historicalTransition": "passed"},
        })
        for committed, result in (("not-verified", "not-verified"), ("failed", "failed"), ("passed", "passed")):
            with self.subTest(committed=committed):
                report["transactionRecovery"] = {"prepared": {"status": "passed"}, "committed": {"status": committed}}
                self.assertEqual(tier_candidate_compatibility(report, history_required=True)["status"], result)
        del report["historicalTransition"]
        self.assertEqual(tier_candidate_compatibility(report, history_required=True)["status"], "not-verified")

    def test_live_tier_client_evidence_detects_http_reply_and_rejects_early_disconnect(self):
        client = Mock()
        client.sock.recv.side_effect = [BlockingIOError(), b"HTTP/1.1 500 Internal Server Error", ConnectionResetError()]
        in_flight, acknowledged, closed = [client_state(client) for _ in range(3)]
        self.assertEqual(in_flight, {"received": False, "connectionOpen": True})
        self.assertEqual(acknowledged, {"received": True, "connectionOpen": True, "status": 500})
        self.assertEqual(closed, {"received": False, "connectionOpen": False})
        mutation = UUID("c65e7a33-eeac-4e33-8f56-88af6d390dc2")
        receipt = {"state": "committed", "observedOnMedia": {"mutationId": mutation.hex}, "sentAtUnixNs": 1,
                   "cutAtUnixNs": 2, "clientBeforeStop": in_flight, "clientAfterStop": in_flight, "clientAfterKill": closed}
        require_interrupted_client(receipt, "committed", mutation, 2)
        for invalid in (acknowledged, closed):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(AssertionError, "interrupted before acknowledging"):
                require_interrupted_client(receipt | {"clientAfterStop": invalid}, "committed", mutation, 2)

    def test_warm_mapping_retains_exact_source_and_remote_version_ids(self):
        history = b"historical-content"
        current = b"current-content"
        ledger = Ledger(versions={TIER_BUCKET: [
            Version("old/transitioned", "source-history", False, Object.from_bytes(history)),
            Version("old/transitioned", "source-current", True, Object.from_bytes(current)),
        ]})
        warm = Mock()
        warm.get_paginator.return_value.paginate.return_value = [
            {"Contents": [{"Key": "remote-2"}]}, {"Contents": [{"Key": "remote-1"}]},
        ]
        bodies = {"remote-1": history, "remote-2": current}
        warm.get_object.side_effect = lambda *, Bucket, Key: {"Body": BytesIO(bodies[Key]), "VersionId": Key + "-version"}
        features = Features("tier-history", None, 2, {})
        with TemporaryDirectory() as directory:
            cluster = Mock(evidence=Path(directory))
            cluster.s3.return_value = nullcontext(warm)
            mapped = features.historical_tier_mapping(cluster, ledger, "source")
            self.assertEqual([(row["sourceVersionId"], row["remoteVersionId"]) for row in mapped], [
                ("source-history", "remote-1-version"), ("source-current", "remote-2-version"),
            ])
            bodies["remote-2"] = history
            with self.assertRaisesRegex(AssertionError, "exactly one matching warm object"):
                features.historical_tier_mapping(cluster, ledger, "candidate")

    def test_replay_capture_requires_both_original_record_payloads_for_same_mutation(self):
        now = time.time_ns()
        observed = "a" * 64
        intent = {
            "mutation_id": "c65e7a33-eeac-4e33-8f56-88af6d390dc2", "revision": 1, "kind": "add", "state": "prepared",
            "old_config_etag": "a" * 32, "candidate_digest": [3] * 32,
            "affected_targets": [{"tier_name": "WARM", "new_backend_identity": {"endpoint": "http://node5:9000"}}],
            "expires_at_unix_nanos": now + 900_000_000_000,
        }

        def envelope(record):
            return canonical_json({
                "schema": INTENT_SCHEMA,
                "content_sha256": hashlib.sha256(canonical_json(record)).hexdigest(),
                "intent": record,
            })

        with TemporaryDirectory() as directory:
            root = Path(directory)
            in_flight = {"received": False, "connectionOpen": True}
            (root / "capture.json").write_text(json.dumps({
                "schema": 1, "observedBinaries": dict.fromkeys(map(str, ALL_NODES), observed),
                "capturedAtUnixNs": now,
                "controlVersions": ["7db725fe-a11d-4d3f-a6d6-207d04da48de", "b22ac855-0ecf-4738-84b8-d6da4ee9ccae"],
                "interruption": {"state": "prepared", "observedOnMedia": {"mutationId": intent["mutation_id"].replace("-", "")},
                                 "sentAtUnixNs": now - 1, "cutAtUnixNs": now, "clientBeforeStop": in_flight,
                                 "clientAfterStop": in_flight, "clientAfterKill": {"received": False, "connectionOpen": False}},
            }), encoding="utf-8")
            (root / "coordinator.json").write_bytes(envelope(intent))
            peer = root / "peer.json"
            peer.write_bytes(envelope(intent))
            prepared = TierCapture.load(root, "prepared", observed)
            self.assertNotEqual(prepared.peer_etag, prepared.terminal_peer_etag)
            self.assertFalse(matches_etag(dict.fromkeys(range(8), prepared.peer_etag), prepared.peer_etag))
            self.assertTrue(matches_etag(dict.fromkeys(range(9), prepared.peer_etag), prepared.peer_etag))

            peer.write_bytes(envelope(intent).replace(b'"prepared"', b'"aborted"'))
            with self.assertRaisesRegex(AssertionError, "checksummed on-disk object"):
                TierCapture.load(root, "prepared", observed)
            peer.write_bytes(envelope({**intent, "candidate_digest": [4] * 32}))
            with self.assertRaisesRegex(AssertionError, "different mutations"):
                TierCapture.load(root, "prepared", observed)


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.data = b"data-" * 20
        self.item = Object.from_bytes(self.data)
        self.s3 = Mock()
        self.s3.head_object.return_value = {
            "ContentLength": len(self.data), "Metadata": METADATA, "ContentType": "application/octet-stream",
        }
        self.s3.get_object_tagging.return_value = {"TagSet": TAGS}

    def test_explicit_version_checked_by_full_and_range_get(self):
        self.s3.get_object.side_effect = [
            {"Body": BytesIO(self.data)},
            {"Body": BytesIO(self.data[1:64]), "ContentRange": "bytes 1-63/100",
             "ResponseMetadata": {"HTTPStatusCode": 206}},
        ]
        verify_object(self.s3, "bucket", "key", self.item, "version")
        self.assertEqual(self.s3.get_object.call_count, 2)
        for call in self.s3.get_object.call_args_list:
            self.assertEqual(call.kwargs["VersionId"], "version")

    def test_same_length_corruption_fails_full_get(self):
        self.s3.head_object.return_value["Metadata"] = {}
        self.s3.get_object.return_value = {"Body": BytesIO(b"x" * len(self.data))}
        with self.assertRaisesRegex(AssertionError, "full GET differs"):
            verify_object(self.s3, "bucket", "key", self.item)

    def test_replica_reports_extra_crc32_and_missing_tags_after_payload_checks(self):
        self.s3.head_object.return_value["Metadata"] = METADATA | {"crc32": "test-value"}
        self.s3.get_object.side_effect = lambda **kwargs: (
            {"Body": BytesIO(self.data[1:64]), "ContentRange": "bytes 1-63/100",
             "ResponseMetadata": {"HTTPStatusCode": 206}} if "Range" in kwargs else {"Body": BytesIO(self.data)}
        )
        self.s3.get_object_tagging.return_value = {"TagSet": []}
        observed = []
        verify_object(self.s3, "bucket", "key", self.item, "version", replica_properties=observed)
        self.assertEqual(observed, [
            {"key": "key", "versionId": "version", "property": "metadata", "metadataKeys": ["crc32", "fixture"],
             "fixtureValueMatches": True, "contentTypeMatches": True},
            {"key": "key", "versionId": "version", "property": "tags", "tagKeys": []},
        ])
        self.s3.get_object_tagging.assert_called_once()
        with self.assertRaisesRegex(AssertionError, "metadata differs"):
            verify_object(self.s3, "bucket", "key", self.item, "version")

    def test_duplicate_version_across_pages_fails_before_readback(self):
        row = {"Key": "key", "VersionId": "id", "IsLatest": True, "Size": len(self.data)}
        self.s3.get_paginator.return_value.paginate.return_value = [{"Versions": [row]}, {"Versions": [row]}]
        with self.assertRaisesRegex(AssertionError, "inventory differs"):
            verify_versions(self.s3, "bucket", [Version("key", "id", True, self.item)])
        self.s3.get_object.assert_not_called()

    def test_rejected_delete_does_not_discard_a_successful_overwrite(self):
        ledger = Ledger(versions={"bucket": [
            Version("key", "first", False, self.item), Version("key", "current", True, self.item),
        ]})
        self.s3.put_object.return_value = {"VersionId": "new"}
        self.s3.delete_object.side_effect = ClientError({
            "Error": {"Code": "ServiceUnavailable"}, "ResponseMetadata": {"HTTPStatusCode": 503},
        }, "DeleteObject")
        overwrite_version(self.s3, ledger, "bucket", "key")
        with self.assertRaises(ClientError):
            delete_noncurrent_version(self.s3, ledger, "bucket", "key", "first")
        self.assertEqual([(row.version_id, row.latest) for row in ledger.versions["bucket"]],
                         [("first", False), ("current", False), ("new", True)])

    def test_legacy_null_alias_still_requires_exact_version_readback(self):
        version = {"Key": "key", "VersionId": NIL_UUID, "IsLatest": True, "Size": len(self.data)}
        self.s3.get_paginator.return_value.paginate.side_effect = [
            [{"Versions": [version]}], [{"Contents": [{"Key": "key", "Size": len(self.data)}]}],
        ]
        with patch("scripts.validation_pool.upgrade_integrity.verify_object") as verify:
            result = verify_versions(self.s3, "bucket", [Version("key", "null", True, self.item)])
        self.assertEqual(result, {"key": NIL_UUID})
        self.assertEqual([call.args[4:] for call in verify.call_args_list], [("null",), (NIL_UUID,), ()])

    def test_rc5_tag_selector_preserves_literal_null_body_reads(self):
        version = {"Key": "key", "VersionId": "null", "IsLatest": False, "Size": len(self.data)}
        current = {**version, "VersionId": "version", "IsLatest": True}
        self.s3.get_paginator.return_value.paginate.side_effect = [
            [{"Versions": [version, current]}], [{"Contents": [{"Key": "key", "Size": len(self.data)}]}],
        ]
        self.s3.get_object.side_effect = [
            response
            for _ in range(3)
            for response in (
                {"Body": BytesIO(self.data)},
                {"Body": BytesIO(self.data[1:64]), "ContentRange": "bytes 1-63/100",
                 "ResponseMetadata": {"HTTPStatusCode": 206}},
            )
        ]
        versions = [Version("key", "null", False, self.item), Version("key", "version", True, self.item)]
        verify_versions(self.s3, "bucket", versions, null_tags_use_nil=True)
        self.assertEqual([call.kwargs.get("VersionId") for call in self.s3.get_object.call_args_list],
                         ["null", "null", "version", "version", None, None])
        self.assertEqual([call.kwargs.get("VersionId") for call in self.s3.head_object.call_args_list],
                         ["null", "version", None])
        self.assertEqual([call.kwargs.get("VersionId") for call in self.s3.get_object_tagging.call_args_list],
                         [NIL_UUID, "version", None])

    def test_tag_selector_alias_is_limited_to_designated_nodes(self):
        old, upgraded = Mock(), Mock()
        cluster = Mock()
        cluster.s3.side_effect = [nullcontext(old), nullcontext(upgraded)]
        with TemporaryDirectory() as directory:
            cluster.evidence = Path(directory)
            with patch.object(Ledger, "verify_endpoint", return_value=2) as verify:
                Ledger().checkpoint(cluster, (1, 2), "mixed", null_tag_alias_nodes={1})
            report = json.loads((cluster.evidence / "mixed-integrity.json").read_text())
        self.assertEqual([call.kwargs["null_tags_use_nil"] for call in verify.call_args_list], [True, False])
        self.assertEqual(report["1"]["nullTaggingVersionSelector"], NIL_UUID)
        self.assertNotIn("nullTaggingVersionSelector", report["2"])

    def test_checkpoint_preserves_evidence_and_probes_every_node_on_failure(self):
        first, second = Mock(), Mock()
        cluster = Mock()
        cluster.s3.side_effect = [nullcontext(first), nullcontext(second)]
        with TemporaryDirectory() as directory:
            cluster.evidence = Path(directory)
            with patch.object(Ledger, "verify_endpoint", side_effect=[ValueError("corruption"), 9]):
                with self.assertRaisesRegex(AssertionError, "integrity failed"):
                    Ledger().checkpoint(cluster, (1, 2), "upgrade")
            report = json.loads((cluster.evidence / "upgrade-integrity.json").read_text())
        self.assertEqual(report, {"1": {"error": "corruption"}, "2": {"verifiedObjectsAndVersions": 9}})

    @patch("scripts.validation_pool.upgrade_features.pool.run")
    def test_scanner_read_failure_keeps_the_original_result_and_continues_after_restart(self, run):
        nodes = (1, 2, 3, 4)
        cluster = Mock()
        cluster.name.return_value = "scanner-owner"
        cluster.admin_ok.side_effect = [{"enabled": True, "metrics": {"current_cycle_active": True}}, {}]
        phases = {}
        with TemporaryDirectory() as directory:
            cluster.evidence = Path(directory)
            with patch.object(Ledger, "checkpoint", side_effect=[AssertionError("first read returned HTTP 503"), None]) as reads:
                fault = inject_before_expansion(cluster, nodes, "scanner-hot-rebalance", Ledger(), 1, phases)
        run.assert_called_once_with("docker", "kill", "scanner-owner")
        cluster.start.assert_called_once_with((1,))
        cluster.wait_ready.assert_called_once_with(nodes)
        self.assertEqual([call.args[-2:] for call in reads.call_args_list], [((2, 3, 4), "scanner-owner-down"), (nodes, "scanner-owner-restarted")])
        self.assertEqual((fault.kind, fault.node), ("scanner", 1))
        self.assertEqual(phases["scanner-owner-down"], {"pass": False, "error": "first read returned HTTP 503"})
        self.assertTrue(phases["scanner-owner-restarted"]["pass"])

    def test_checkpoint_keeps_full_reading_after_a_head_503(self):
        cluster = Mock()
        cluster.s3.return_value = nullcontext(self.s3)
        self.s3.get_paginator.return_value.paginate.return_value = [
            {"Contents": [{"Key": "a", "Size": 1}, {"Key": "b", "Size": 1}]},
        ]
        self.s3.get_object.side_effect = [{"Body": BytesIO(b"a")}, {"Body": BytesIO(b"b")}]
        self.s3.head_object.side_effect = [ClientError({
            "Error": {"Code": "ServiceUnavailable"},
            "ResponseMetadata": {"HTTPStatusCode": 503, "RequestId": "first-head"},
        }, "HeadObject"), {"ContentLength": 1, "Metadata": METADATA, "ContentType": "application/octet-stream"}]
        ledger = Ledger(plain={"bucket": {"a": Object.from_bytes(b"a"), "b": Object.from_bytes(b"b")}})
        with TemporaryDirectory() as directory:
            cluster.evidence = Path(directory)
            with self.assertRaisesRegex(AssertionError, "integrity failed"):
                ledger.checkpoint(cluster, (1,), "upgrade")
            receipt = json.loads((cluster.evidence / "upgrade-integrity.json").read_text())["1"]
        self.assertEqual([call.kwargs["Key"] for call in self.s3.get_object.call_args_list], ["a", "b"])
        self.assertEqual(receipt["verifiedObjectsAndVersions"], 1)
        failure, = receipt["failures"]
        self.assertEqual((failure["key"], failure["operation"], failure["status"], failure["requestId"]),
                         ("a", "HeadObject", 503, "first-head"))

    def test_checkpoint_reads_all_known_versions_after_an_inventory_error(self):
        cluster = Mock()
        cluster.s3.return_value = nullcontext(self.s3)
        self.s3.get_bucket_versioning.return_value = {"Status": "Enabled"}
        self.s3.get_paginator.return_value.paginate.side_effect = [ClientError({
            "Error": {"Code": "ServiceUnavailable"}, "ResponseMetadata": {"HTTPStatusCode": 503, "RequestId": "list"},
        }, "ListObjectVersions"), [{"Contents": [{"Key": "item", "Size": 1}]}]]
        self.s3.get_object.side_effect = [{"Body": BytesIO(value)} for value in (b"x", b"y", b"y")]
        self.s3.head_object.return_value["ContentLength"] = 1
        ledger = Ledger(versions={"bucket": [
            Version("item", "first", False, Object.from_bytes(b"x")),
            Version("item", "second", True, Object.from_bytes(b"y")),
        ]}, versioning={"bucket": "Enabled"})
        with TemporaryDirectory() as directory:
            cluster.evidence = Path(directory)
            with self.assertRaisesRegex(AssertionError, "integrity failed"):
                ledger.checkpoint(cluster, (1,), "upgrade")
            receipt = json.loads((cluster.evidence / "upgrade-integrity.json").read_text())["1"]
        self.assertEqual([call.kwargs.get("VersionId") for call in self.s3.get_object.call_args_list],
                         ["first", "second", None])
        self.assertEqual(receipt["verifiedObjectsAndVersions"], 2)
        failure, = receipt["failures"]
        self.assertEqual((failure["check"], failure["requestId"]), ("version-inventory", "list"))

    def test_checkpoint_retains_object_readback_when_pending_upload_is_missing(self):
        cluster = Mock()
        cluster.s3.return_value = nullcontext(self.s3)
        self.s3.list_parts.side_effect = ClientError({
            "Error": {"Code": "NoSuchUpload"}, "ResponseMetadata": {"HTTPStatusCode": 404},
        }, "ListParts")
        with TemporaryDirectory() as directory:
            cluster.evidence = Path(directory)
            with patch.object(Ledger, "verify_endpoint", return_value=12):
                with self.assertRaisesRegex(AssertionError, "NoSuchUpload"):
                    Ledger(uploads={MPU_KEY: PendingUpload("pending", [])}).checkpoint(cluster, (1,), "owner-down")
            receipt = json.loads((cluster.evidence / "owner-down-integrity.json").read_text())["1"]
            self.assertEqual(receipt["verifiedObjectsAndVersions"], 12)
            self.assertIn("NoSuchUpload", receipt["error"])

    def test_protocol_rejection_is_accepted_only_while_versions_are_mixed(self):
        cluster = Mock()
        cluster.s3.return_value = nullcontext(self.s3)
        self.s3.delete_object.side_effect = ClientError({
            "Error": {"Code": "ServiceUnavailable", "Message": "A participant lacks this protocol version"},
            "ResponseMetadata": {"HTTPStatusCode": 503},
        }, "DeleteObject")
        self.assertEqual(rolling_delete(cluster, 1, "retained", mixed=True)["status"], 503)
        with self.assertRaises(ClientError):
            rolling_delete(cluster, 1, "retained", mixed=False)

    def test_rebalance_503_delete_retries_the_exact_version_after_inventory_check(self):
        old = Version("key", "old", False, self.item)
        current = Version("key", "current", True, self.item)
        ledger = Ledger(versions={VERSIONED: [old, current]})
        self.s3.delete_object.side_effect = [
            ClientError({"ResponseMetadata": {"HTTPStatusCode": 503}, "Error": {"Code": "SlowDown"}}, "DeleteObject"),
            {"ResponseMetadata": {"HTTPStatusCode": 204}, "VersionId": "old"},
        ]
        self.s3.get_paginator.return_value.paginate.return_value = [{"Versions": [
            {"Key": row.key, "VersionId": row.version_id, "IsLatest": row.latest, "Size": row.data.size}
            for row in (old, current)
        ]}]
        attempts = []
        self.assertFalse(attempt_rebalance_delete(self.s3, ledger, delete_noncurrent_version, ("key", "old"),
                                                  "active-rebalance", attempts))
        self.assertEqual(ledger.versions[VERSIONED], [old, current])
        retry_rebalance_delete(self.s3, ledger, delete_noncurrent_version, ("key", "old"), attempts, 0)
        self.assertEqual(ledger.versions[VERSIONED], [current])
        self.assertEqual([(row["stage"], row["status"]) for row in attempts],
                         [("active-rebalance", 503), ("after-rebalance", 204)])
        self.assertTrue(all(call.kwargs["VersionId"] == "old" for call in self.s3.delete_object.call_args_list))

    def test_marker_is_not_replayed_if_inventory_shows_a_commit_after_503(self):
        ledger = Ledger(versions={VERSIONED: [Version("key", "current", True, self.item)]})
        self.s3.get_paginator.return_value.paginate.return_value = [{
            "Versions": [{"Key": "key", "VersionId": "current", "IsLatest": False, "Size": self.item.size}],
            "DeleteMarkers": [{"Key": "key", "VersionId": "committed", "IsLatest": True}],
        }]
        with self.assertRaisesRegex(AssertionError, "inventory differs"):
            retry_rebalance_delete(self.s3, ledger, delete_with_marker, ("key",), [], 0)
        self.s3.delete_object.assert_not_called()

    def test_local_read_header_is_signed_only_for_the_scoped_get_and_head(self):
        request = AWSRequest(method="GET", url="https://test.invalid/bucket/key")
        with self.assertRaisesRegex(RuntimeError, "test"):
            with local_object_reads(self.s3):
                registrations = self.s3.meta.events.register.call_args_list
                self.assertEqual([call.args[0] for call in registrations],
                                 ["before-sign.s3.HeadObject", "before-sign.s3.GetObject"])
                registrations[1].args[1](request)
                self.assertEqual(request.headers["x-rustfs-source-proxy-request"], "false")
                raise RuntimeError("test")
        self.assertEqual(self.s3.meta.events.unregister.call_args_list, registrations)

    def test_source_proxy_failure_preserves_local_and_target_checks(self):
        phases = {}
        features = Features("replication-cold-no-rebalance", None, 5, phases)
        ledger = Ledger(versions={REPL_BUCKET: [Version("key", "marker", True, None)]})
        cluster = Mock()
        cluster.s3.return_value = nullcontext(self.s3)
        missing = ClientError({"ResponseMetadata": {"HTTPStatusCode": 404}, "Error": {"Code": "NoSuchKey"}}, "read")
        self.s3.head_object.side_effect = [missing, missing]
        self.s3.get_object.side_effect = [missing, {"ResponseMetadata": {"HTTPStatusCode": 200}, "Body": BytesIO(self.data)}]
        with TemporaryDirectory() as directory:
            cluster.evidence = Path(directory)
            with patch.object(features, "check_replica") as target:
                features.checkpoint(cluster, (1,), ledger, "restart", 0)
                target.assert_called_once_with(cluster, ledger, "restart", 0)
            receipt = json.loads((cluster.evidence / "restart-replication-proxy-reads.json").read_text())["1"][0]
        self.assertTrue(phases["replication-local-reads-restart"]["pass"])
        self.assertFalse(phases["replication-proxy-reads-restart"]["pass"])
        self.assertTrue(phases["replication-target-convergence-restart"]["pass"])
        self.assertEqual(receipt["GetObject"]["sha256"], self.item.sha256)

    def test_purged_replica_versions_are_checked_independently_of_inventory(self):
        phases = {}
        features = Features("replication-cold-no-rebalance", None, 5, phases)
        features.replica_purged_versions = ["removed-version"]
        ledger = Ledger(versions={REPL_BUCKET: []})
        cluster = Mock()
        cluster.s3.return_value = nullcontext(self.s3)
        missing = ClientError(
            {"ResponseMetadata": {"HTTPStatusCode": 404}, "Error": {"Code": "NoSuchVersion"}}, "read"
        )
        self.s3.head_object.side_effect = [missing, missing]
        self.s3.get_object.side_effect = [missing, {"ResponseMetadata": {"HTTPStatusCode": 200}, "Body": BytesIO(self.data)}]
        self.s3.get_object_tagging.side_effect = [
            missing, {"ResponseMetadata": {"HTTPStatusCode": 200}, "TagSet": TAGS},
        ]
        with TemporaryDirectory() as directory:
            cluster.evidence = Path(directory)
            with patch.object(features, "check_replica") as target:
                features.checkpoint(cluster, (1,), ledger, "restart", 0)
                target.assert_called_once_with(cluster, ledger, "restart", 0)
            receipt = json.loads((cluster.evidence / "restart-replication-proxy-reads.json").read_text())["1"][0]
        self.assertTrue(phases["replication-local-reads-restart"]["pass"])
        self.assertFalse(phases["replication-proxy-reads-restart"]["pass"])
        self.assertTrue(phases["replication-target-convergence-restart"]["pass"])
        self.assertEqual(receipt["purgedVersionId"], "removed-version")
        self.assertEqual(receipt["GetObject"]["sha256"], self.item.sha256)
        self.assertEqual(receipt["GetObjectTagging"]["tags"], TAGS)
        self.assertEqual(self.s3.get_object.call_args.kwargs["VersionId"], "removed-version")

    def test_write_readiness_retains_first_503_and_accepts_an_old_probe_route(self):
        cluster = Mock()
        cluster.endpoint.side_effect = lambda node: f"http://node{node}:9000"
        cluster.request.side_effect = [(503, ""), (404, ""), (200, ""), (404, "")]
        cluster.s3.return_value = nullcontext(self.s3)
        with TemporaryDirectory() as directory:
            cluster.evidence = Path(directory)

            def poll(_label, probe):
                self.assertFalse(probe())
                self.assertTrue(probe())

            with patch("scripts.validation_pool.upgrade_integrity.wait_for", side_effect=poll):
                wait_fixture_write_quorum(cluster, (1, 2), "source")
            receipt = json.loads((cluster.evidence / "source-write-readiness.json").read_text())
        self.assertEqual(receipt["probe"], "/minio/health/cluster")
        self.assertEqual(receipt["nodes"]["1"]["first"], {"status": 503})
        self.assertEqual(receipt["nodes"]["1"]["last"], {"status": 200})
        self.assertTrue(receipt["nodes"]["2"]["probeUnsupported"])
        self.assertEqual(receipt["dataPlaneNodes"]["2"]["last"], {"status": 200})

    def test_write_readiness_waits_for_startup_gate_after_healthy_probes(self):
        cluster = Mock()
        cluster.request.return_value = (200, "")
        cluster.s3.return_value = nullcontext(self.s3)
        self.s3.list_buckets.side_effect = [
            ClientError({"ResponseMetadata": {"HTTPStatusCode": 503, "HTTPHeaders": {
                "x-amz-request-id": "startup-probe", "x-rustfs-readiness-pending": "startup_finalization",
                "retry-after": "5",
            }}, "Error": {"Code": "503"}}, "ListBuckets"),
            {},
        ]
        with TemporaryDirectory() as directory:
            cluster.evidence = Path(directory)

            def poll(_label, probe):
                self.assertFalse(probe())
                self.assertTrue(probe())

            with patch("scripts.validation_pool.upgrade_integrity.wait_for", side_effect=poll):
                wait_fixture_write_quorum(cluster, (1,), "source")
            receipt = json.loads((cluster.evidence / "source-write-readiness.json").read_text())
        self.assertEqual(receipt["nodes"]["1"]["first"], {"status": 200})
        self.assertEqual(receipt["dataPlaneProbe"], "ListBuckets")
        self.assertEqual(receipt["dataPlaneNodes"]["1"]["first"], {
            "status": 503, "code": "503", "readinessPending": "startup_finalization",
            "requestId": "startup-probe", "retryAfter": "5",
        })
        self.assertEqual(receipt["dataPlaneNodes"]["1"]["last"], {"status": 200})

    def test_create_bucket_503_records_the_result_before_retrying(self):
        phases = {}
        self.s3.create_bucket.side_effect = ClientError(
            {"ResponseMetadata": {"HTTPStatusCode": 503, "HTTPHeaders": {
                "x-amz-request-id": "create-request", "x-rustfs-readiness-pending": "startup_finalization",
                "retry-after": "5", "content-type": "text/plain; charset=utf-8",
            }}, "Error": {"Code": "ServiceUnavailable"}}, "CreateBucket"
        )
        self.s3.head_bucket.return_value = {"ResponseMetadata": {"HTTPStatusCode": 200}}
        create_fixture_bucket(self.s3, "fixture", phases, node=4)
        self.s3.create_bucket.assert_called_once_with(Bucket="fixture")
        self.assertFalse(phases["fixture-create-bucket"]["pass"])
        receipt = phases["fixture-create-bucket"]["failures"][0]
        self.assertEqual((receipt["node"], receipt["requestId"], receipt["headBucketStatus"]), (4, "create-request", 200))
        self.assertEqual((receipt["readinessPending"], receipt["retryAfter"], receipt["contentType"]),
                         ("startup_finalization", "5", "text/plain; charset=utf-8"))
        self.assertIn("at", receipt)

    def test_multipart_fence_preserves_both_uploads_and_verifies_abort_separately(self):
        phases = {}
        part = {"PartNumber": 1, "ETag": '"part"', "Size": 5 * 1024 * 1024}
        ledger = Ledger(uploads={
            MPU_KEY: PendingUpload("keep-id", [part]),
            MPU_ABORT_KEY: PendingUpload("abort-id", [part]),
        })
        cluster = Mock()
        cluster.s3.return_value = nullcontext(self.s3)
        self.s3.list_parts.return_value = {"Parts": [part]}
        self.s3.get_paginator.return_value.paginate.return_value = [
            {"Uploads": [{"Key": MPU_KEY, "UploadId": "keep-id"}]},
            {"Uploads": [{"Key": MPU_ABORT_KEY, "UploadId": "abort-id"}]},
        ]
        fence = ClientError(
            {"ResponseMetadata": {"HTTPStatusCode": 503, "RequestId": "fence"},
             "Error": {"Code": "SlowDown"}}, "Multipart"
        )
        for action in ("upload_part", "upload_part_copy", "complete_multipart_upload", "abort_multipart_upload"):
            getattr(self.s3, action).side_effect = fence
        with TemporaryDirectory() as directory:
            cluster.evidence = Path(directory)
            with patch("scripts.validation_pool.upgrade_expansion.rebalance_active", return_value=True):
                abort_id = exercise_multipart_fence(cluster, (1,), ledger, Mock(), "move", phases)
            receipt = json.loads((cluster.evidence / "rebalance-multipart-fence.json").read_text())
        self.assertEqual(set(ledger.uploads), {MPU_KEY, MPU_ABORT_KEY})
        self.assertTrue(phases["rebalance-multipart-mutations"]["pass"])
        self.assertEqual({entry["status"] for entry in receipt["calls"].values()}, {503})
        self.assertEqual(receipt["operationId"], "move")
        self.s3.get_paginator.assert_called_once_with("list_multipart_uploads")
        self.assertEqual(receipt["uploadListings"]["1"], [[MPU_KEY, "keep-id"], [MPU_ABORT_KEY, "abort-id"]])
        self.s3.abort_multipart_upload.side_effect = None
        missing_upload = ClientError({"Error": {"Code": "NoSuchUpload"}}, "ListParts")
        missing_key = ClientError({"ResponseMetadata": {"HTTPStatusCode": 404}}, "HeadObject")
        self.s3.list_parts.side_effect = [{"Parts": [part]}, missing_upload]
        self.s3.head_object.side_effect = missing_key
        self.s3.get_object.side_effect = missing_key
        verify_aborted_upload(cluster, (1,), ledger, abort_id)
        self.assertEqual(ledger.aborted_uploads, {MPU_ABORT_KEY: "abort-id"})
        self.assertEqual(set(ledger.uploads), {MPU_KEY})

    def test_target_inventory_failure_retains_exact_version_readbacks(self):
        features = Features("replication-cold-no-rebalance", None, 5, {})
        ledger = Ledger(versions={REPL_BUCKET: [Version("key", "version", True, self.item)]})
        cluster = Mock()
        cluster.s3.return_value = nullcontext(self.s3)
        self.s3.get_paginator.return_value.paginate.return_value = [{}]
        self.s3.get_object.side_effect = [
            {"Body": BytesIO(self.data)}, {"Body": BytesIO(self.data[1:64]), "ContentRange": "bytes 1-63/100",
                                         "ResponseMetadata": {"HTTPStatusCode": 206}},
        ]
        with TemporaryDirectory() as directory:
            cluster.evidence = Path(directory)
            with self.assertRaisesRegex(AssertionError, "Timed out"):
                features.check_replica(cluster, ledger, "target", 0)
            receipt = json.loads((cluster.evidence / "target-replication-unconverged-payloads.json").read_text())
        self.assertEqual(receipt["objects"][0]["sha256"], self.item.sha256)
        self.assertEqual(self.s3.get_object.call_count, 2)

    def test_feature_client_joins_the_servers_network(self):
        with TemporaryDirectory() as directory:
            cluster = Mock(sandbox=Path(directory), network="fixture-network", image="fixture-image", secret="secret")
            with patch("scripts.validation_pool.upgrade_features.subprocess.run") as run:
                run.return_value = Mock(returncode=0, stdout="", stderr="")
                Features("tier-hot-rebalance", Path("/test/rc"), 9, {})._cli(cluster, "alias", "set", "source", "http://node1:9000")
        command = run.call_args.args[0]
        self.assertEqual(command[command.index("--network") + 1], "fixture-network")
        self.assertIn("http://node1:9000", command)
