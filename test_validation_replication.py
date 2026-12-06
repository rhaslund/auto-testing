#!/usr/bin/env python3

import importlib
import json
import sys
import tempfile
import types
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from scripts.validation_replication.case_plan import (
    BUCKET_CASE_IDS, SITE_CASE_IDS, SITE_GROUP_ACTIVE_CASE_IDS,
)
from scripts.validation_replication.verify_result import verify
from scripts.validation_replication.oracles import require_version_ids, version_inventory


@contextmanager
def replication_behavior():
    directory = str(Path(__file__).resolve().parent / "scripts/validation_replication")
    with mock.patch.object(sys, "path", [directory, *sys.path]), mock.patch.dict(sys.modules):
        for name in ("case_plan", "oracles", "rc_binary", "replication_metrics",
                     "scripts.validation_replication.replication_behavior"):
            sys.modules.pop(name, None)
        yield importlib.import_module("scripts.validation_replication.replication_behavior")


class ReplicationContractTest(unittest.TestCase):
    def test_catalog_and_fixture_selection(self) -> None:
        self.assertEqual(18, len(BUCKET_CASE_IDS))
        self.assertEqual(20, len(SITE_CASE_IDS))
        self.assertEqual(16, len(SITE_GROUP_ACTIVE_CASE_IDS))
        self.assertNotIn("site-replication.unconfigured-info", SITE_GROUP_ACTIVE_CASE_IDS)
        self.assertIn("site-replication.bucket-create", SITE_GROUP_ACTIVE_CASE_IDS)

    def test_pass_requires_case_fixture_and_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            case_id = "site-replication.bucket-create"
            (root / "proof.json").write_text("{}", encoding="utf-8")
            result = {"status": {"state": "pass", "cases": [{
                "id": case_id, "state": "pass", "evidence": ["proof.json"],
            }]}}
            manifest = {"executionPlan": {"scoredCases": [case_id]},
                        "isolationOutcome": {"state": "pass", "trackedBuckets": []},
                        "fixtureOutcomes": [{"state": "pass"}]}
            (root / "result.json").write_text(json.dumps(result), encoding="utf-8")
            (root / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            verify(case_id, root)
            manifest["fixtureOutcomes"][0]["state"] = "infra_error"
            (root / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "fixture"):
                verify(case_id, root)

    def test_version_inventory_filters_one_key_and_preserves_marker_state(self) -> None:
        response = {
            "Versions": [
                {"Key": "object.txt", "VersionId": "v2", "IsLatest": True, "Size": 2},
                {"Key": "other.txt", "VersionId": "other"},
                {"Key": "object.txt", "VersionId": "v1", "IsLatest": False, "Size": 1},
            ],
            "DeleteMarkers": [
                {"Key": "object.txt", "VersionId": "m1", "IsLatest": False},
                {"Key": "other.txt", "VersionId": "m-other"},
            ],
        }
        self.assertEqual(
            ["v1", "v2"],
            [item["versionId"] for item in version_inventory(response, key="object.txt")["versions"]],
        )
        self.assertEqual(
            ["m1"],
            [item["versionId"] for item in version_inventory(response, key="object.txt")["deleteMarkers"]],
        )

    def test_version_inventory_rejects_extra_versions_and_markers(self) -> None:
        response = {
            "Versions": [{"Key": "object.txt", "VersionId": "v1"}],
            "DeleteMarkers": [{"Key": "object.txt", "VersionId": "m1"}],
        }
        require_version_ids(
            response,
            key="object.txt",
            versions=["v1"],
            delete_markers=["m1"],
        )
        with self.assertRaisesRegex(AssertionError, "version inventory mismatch"):
            require_version_ids(response, key="object.txt", versions=["v1", "v2"])
        with self.assertRaisesRegex(AssertionError, "version inventory mismatch"):
            require_version_ids(response, key="object.txt", versions=["v1"])

    def test_version_inventory_rejects_truncated_listing(self) -> None:
        with self.assertRaisesRegex(AssertionError, "truncated"):
            version_inventory({"IsTruncated": True}, key="object.txt")

    def test_cleanup_observes_empty_inventory_after_last_version_delete(self) -> None:
        with replication_behavior() as rb:
            harness = rb.ReplicationHarness.__new__(rb.ReplicationHarness)
            client = mock.Mock()
            client.list_multipart_uploads.return_value = {"Uploads": [], "IsTruncated": False}
            versions = mock.Mock()
            versions.paginate.side_effect = [
                [{"Versions": [{"Key": "object", "VersionId": "v1"}]}], [{}],
            ]
            objects = mock.Mock()
            objects.paginate.return_value = [{}]
            client.get_paginator.side_effect = {
                "list_object_versions": versions, "list_objects_v2": objects,
            }.__getitem__
            client.delete_objects.return_value = {}
            with mock.patch.object(rb.time, "monotonic", side_effect=[0, 0, 31, 31]):
                self.assertTrue(harness.cleanup_bucket_contents(client, "source"))
            client.delete_objects.assert_called_once_with(
                Bucket="source", Delete={"Objects": [{"Key": "object", "VersionId": "v1"}], "Quiet": True},
            )
            self.assertEqual(versions.paginate.call_count, 2)
            self.assertEqual(objects.paginate.call_count, 2)

    def test_cleanup_does_not_treat_truncated_upload_listing_as_empty(self) -> None:
        with replication_behavior() as rb:
            harness = rb.ReplicationHarness.__new__(rb.ReplicationHarness)
            client = mock.Mock()
            client.list_multipart_uploads.return_value = {"Uploads": [], "IsTruncated": True}
            client.get_paginator.return_value.paginate.return_value = [{}]
            with mock.patch.object(rb.time, "monotonic", side_effect=[0, 0, 31, 31]), \
                 self.assertRaises(rb.BucketCleanupResidual) as failure:
                harness.cleanup_bucket_contents(client, "source")
            self.assertTrue(failure.exception.inventory["multipartUploadsTruncated"])

    def test_cleanup_rejects_residual_or_incomplete_final_inventory(self) -> None:
        empty = {"multipartUploads": [], "multipartUploadsTruncated": False,
                 "versions": 0, "deleteMarkers": 0, "objects": 0}
        with replication_behavior() as rb:
            harness = rb.ReplicationHarness.__new__(rb.ReplicationHarness)
            for key, value in (("multipartUploads", [{"key": "unfinished"}]), ("multipartUploadsTruncated", True),
                               ("versions", 1), ("deleteMarkers", 1), ("objects", 1),
                               ("multipartUploads", None), ("versions", None), ("objects", None)):
                with self.subTest(key=key, value=value):
                    inventory = dict(empty)
                    if value is None:
                        del inventory[key]
                    else:
                        inventory[key] = value
                    harness.inspect_bucket_cleanup_inventory = mock.Mock(return_value=inventory)
                    with mock.patch.object(rb.time, "monotonic", side_effect=[0, 31]), \
                         self.assertRaises(rb.BucketCleanupResidual) as failure:
                        harness.cleanup_bucket_contents(mock.Mock(), "source")
                    self.assertEqual(failure.exception.inventory, inventory)

    def test_site_resync_fails_when_state_is_failed(self) -> None:
        with replication_behavior() as rb:

            for states in (["failed"], ["running", "failed"]):
                with self.subTest(states=states):
                    behavior = rb.ReplicationHarness.__new__(rb.ReplicationHarness)
                    behavior.site_a = types.SimpleNamespace(endpoint="http://site-a:9000")
                    behavior.site_b = types.SimpleNamespace(endpoint="http://site-b:9000")
                    behavior.site_info = lambda _site: {"sites": []}
                    behavior.site_peer = lambda _info, _ep: {"name": "site-b"}
                    behavior.save_json = lambda _cid, name, _data: name
                    idx = {"n": 0}

                    def fake_admin(_site, _method, _path, query="", payload=None):
                        if query == "operation=start":
                            return 200, {}, json.dumps({"id": "op-1"}).encode()
                        if query == "operation=cancel":
                            return 200, {}, json.dumps({"id": "op-1", "state": "cancelling"}).encode()
                        state = states[min(idx["n"], len(states) - 1)]
                        idx["n"] += 1
                        return 200, {}, json.dumps({"id": "op-1", "state": state}).encode()

                    behavior.admin_request = fake_admin
                    behavior.wait_until = lambda _cid, _label, probe, **_kw: probe()[1]
                    with self.assertRaisesRegex(AssertionError, "failed"):
                        behavior.case_site_resync("site-replication.resync")


if __name__ == "__main__":
    unittest.main()
