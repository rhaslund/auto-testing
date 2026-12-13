#!/usr/bin/env python3
"""Mutation tests for the bulk-delete campaign, without a RustFS environment."""
from collections import Counter
import io
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch
import xml.etree.ElementTree as ET

from scripts import s3_bulk_delete_regressions as probe


class S3Error(Exception):
    def __init__(self, code, status=503):
        self.response = {"Error": {"Code": code}, "ResponseMetadata": {
            "HTTPStatusCode": status, "RequestId": "failed-request", "RetryAttempts": 0}}


class VersionedS3:
    def __init__(self, mutation=None):
        self.mutation = mutation
        self.status = "off"
        self.versions = {}
        self.calls = []
        self.counter = 0
        self.deleted_bucket = False
        self.cleanup_failures = 0
        self.after_delete = False
        self.lock = threading.RLock()
        self.load_counts = Counter()
        self.bulk_entered = threading.Event()
        self.load_active = 0
        self.observed_overlap = False

    def load_request(self):
        thread = threading.current_thread()
        if thread is threading.main_thread() or thread.name.startswith("s3-baseline"):
            return
        with self.lock:
            worker = threading.get_ident()
            self.load_counts[worker] += 1
            warmed = self.load_counts[worker] > 1
        # A successful fixture supplies real post-warmup operations held open
        # until delete_objects enters, rather than relying on scheduler luck.
        if warmed:
            with self.lock:
                self.load_active += 1
            try:
                if not self.bulk_entered.wait(2):
                    raise S3Error("FixtureDeleteNotStarted", 500)
                if self.mutation == "overlap-503":
                    raise S3Error("ServiceUnavailable")
                if self.mutation == "slow-overlap-get":
                    time.sleep(0.05)
            finally:
                with self.lock:
                    self.load_active -= 1

    def append(self, key, body, marker=False):
        self.counter += 1
        if key.endswith("/"):
            version = "null"
        else:
            version = f"v{self.counter}" if self.status == "on" else "null"
        rows = self.versions.setdefault(key, [])
        if version == "null":
            if self.mutation == "duplicate-null-entry":
                rows[:] = [row for row in rows if not (row[0] == "null" and row[2] == marker)]
            else:
                rows[:] = [row for row in rows if row[0] != "null"]
        rows.append((version, body, marker))
        return version

    def create_bucket(self, **kwargs):
        self.calls.append(("create", kwargs))
        return {}

    def put_bucket_versioning(self, **kwargs):
        self.status = "on" if kwargs["VersioningConfiguration"]["Status"] == "Enabled" else "suspended"
        self.calls.append(("versioning", self.status))
        return {}

    def put_object(self, **kwargs):
        self.load_request()
        with self.lock:
            self.calls.append(("put", kwargs["Key"]))
            version = self.append(kwargs["Key"], kwargs["Body"])
            if self.mutation == "lost-seed" and kwargs["Key"] == "target/0000":
                self.versions[kwargs["Key"]] = []
            return {} if self.status == "off" else {"VersionId": version}

    def get_object(self, **kwargs):
        self.load_request()
        with self.lock:
            rows = self.versions.get(kwargs["Key"], [])
            if "VersionId" in kwargs:
                rows = [row for row in rows if row[0] == kwargs["VersionId"]]
            if not rows or rows[-1][2]:
                raise S3Error("NoSuchKey", 404)
            body = rows[-1][1]
            if self.mutation == "corrupt" and kwargs["Key"] == probe.CONTROL:
                body = b"torn-payload"
            if self.after_delete and kwargs["Key"] == probe.CONTROL and self.mutation in ("read-timeout", "incomplete-read"):
                from botocore.exceptions import IncompleteReadError, ReadTimeoutError
                error = (ReadTimeoutError(endpoint_url="http://node.invalid") if self.mutation == "read-timeout"
                         else IncompleteReadError(actual_bytes=1, expected_bytes=len(body)))
                self.mutation = None
                stream = io.BytesIO(body)
                stream.read = Mock(side_effect=error)
                return {"Body": stream}
            return {"Body": io.BytesIO(body)}

    def head_object(self, **kwargs):
        with self.lock:
            rows = self.versions.get(kwargs["Key"], [])
            if "VersionId" in kwargs:
                rows = [row for row in rows if row[0] == kwargs["VersionId"]]
            if not rows or rows[-1][2]:
                raise S3Error("404", 404)
            return {"ContentLength": len(rows[-1][1])}

    def list_objects_v2(self, **kwargs):
        with self.lock:
            rows = [{"Key": key} for key, versions in sorted(self.versions.items())
                    if key.startswith(kwargs.get("Prefix", "")) and versions and not versions[-1][2]]
            if self.mutation == "hidden-residue" and self.after_delete and kwargs.get("Prefix") == "target/":
                rows = []
            return {"Contents": rows, "IsTruncated": False}

    def list_object_versions(self, **kwargs):
        with self.lock:
            result = {"Versions": [], "DeleteMarkers": [], "IsTruncated": False}
            for key, rows in self.versions.items():
                if key.startswith(kwargs.get("Prefix", "")):
                    for version, _, marker in rows:
                        result["DeleteMarkers" if marker else "Versions"].append({"Key": key, "VersionId": version})
            return result

    def delete_object(self, *, Bucket, Key, VersionId=None):
        self.calls.append(("single-delete", {"Key": Key, "VersionId": VersionId}))
        if self.mutation == "cleanup-single-denied":
            raise S3Error("AccessDenied", 403)
        with self.lock:
            if VersionId is None:
                if self.status == "off":
                    self.versions[Key] = []
                    return {}
                marker = self.append(Key, b"", marker=True)
                return {"DeleteMarker": True, "VersionId": marker}
            self.versions[Key] = [row for row in self.versions.get(Key, []) if row[0] != VersionId]
            return {}

    def delete_objects(self, **kwargs):
        objects = kwargs["Delete"]["Objects"]
        all_explicit = all("VersionId" in obj for obj in objects)
        is_cleanup = all_explicit and (self.after_delete or any(obj["Key"] == probe.CONTROL for obj in objects))
        if not is_cleanup:
            with self.lock:
                self.observed_overlap |= self.load_active > 0
            self.bulk_entered.set()
        with self.lock:
            self.calls.append(("delete", objects))
            self.after_delete |= not is_cleanup
            if is_cleanup and self.mutation in ("cleanup-response-lost", "cleanup-single-denied"):
                first = objects[0]
                self.versions[first["Key"]] = [row for row in self.versions[first["Key"]]
                                               if row[0] != first["VersionId"]]
                self.calls.append(("deleted-before-timeout", first))
                raise probe.RequestFailure("ReadTimeoutError")
            if not is_cleanup and self.mutation == "http503":
                self.mutation = None
                raise S3Error("ServiceUnavailable")
            if not is_cleanup and self.mutation == "interrupt":
                raise KeyboardInterrupt()
            failed = self.mutation in ("object-error", "incomplete-object-error") and not is_cleanup
            if is_cleanup and self.mutation in ("cleanup-retry", "cleanup-blocked"):
                failed = self.mutation == "cleanup-blocked" or self.cleanup_failures == 0
                self.cleanup_failures += 1
            response = {"Deleted": [], "Errors": [], "ResponseMetadata": {
                "HTTPStatusCode": 200, "RequestId": "bulk-request", "RetryAttempts": 0}}
            marker_versions = {}
            for index, obj in enumerate(objects):
                key = obj["Key"]
                row_explicit = "VersionId" in obj
                if failed and (is_cleanup or index == 0):
                    code = "AccessDenied" if self.mutation == "cleanup-blocked" else "ServiceUnavailable"
                    response["Errors"].append({**obj, "Code": code})
                    continue
                acknowledged = dict(obj)
                if row_explicit:
                    self.versions[key] = [row for row in self.versions.get(key, []) if row[0] != obj["VersionId"]]
                    if self.mutation == "wrong-row-version-id" and not is_cleanup:
                        acknowledged.pop("VersionId", None)
                elif self.mutation in ("residue", "hidden-residue") and index == 0:
                    pass
                elif key.endswith("/"):
                    self.versions[key] = [row for row in self.versions.get(key, []) if row[0] != "null"]
                elif self.status == "off" or self.mutation == "lost-history":
                    self.versions[key] = []
                else:
                    if key in marker_versions and self.mutation == "phantom-marker-ids" and self.status == "on":
                        marker_version = f"uncommitted-{index}"
                    elif key in marker_versions and self.mutation == "distinct-marker-ids":
                        marker_version = self.append(key, b"", marker=True)
                    elif key in marker_versions:
                        marker_version = marker_versions[key]
                    else:
                        marker_version = self.append(key, b"", marker=True)
                    marker_versions.setdefault(key, marker_version)
                    if self.mutation != "missing-marker-fields":
                        acknowledged.update(DeleteMarker=True, DeleteMarkerVersionId=marker_version)
                response["Deleted"].append(acknowledged)
            if not is_cleanup and self.mutation in ("missing-ack", "incomplete-object-error"):
                response["Deleted"].pop()
            return response

    def list_multipart_uploads(self, **kwargs):
        return {"Uploads": []}

    def delete_bucket(self, **kwargs):
        assert not any(self.versions.values())
        self.deleted_bucket = True
        return {}


class BulkDeleteTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def run_probe(self, case_id="S3C-213", mode="off", mutation=None, count=3):
        fake = VersionedS3(mutation)
        directory = self.root / f"{case_id}-{mode}-{mutation}"
        result = probe.run_case(case_id, mode, count, ["http://node1.invalid", "http://node2.invalid"],
                                directory, workers=2, factory=lambda _: fake)
        events = [json.loads(line) for line in (directory / "s3-events.jsonl").read_text().splitlines()]
        return result, fake, events

    def test_all_groups_and_version_states_execute_and_remove_versions_and_markers(self):
        for case_id in probe.GROUPS:
            for mode in probe.MODES:
                with self.subTest(case_id=case_id, mode=mode):
                    result, fake, events = self.run_probe(case_id, mode)
                    self.assertEqual(result["verdict"], "PASS", result)
                    self.assertEqual(result["cleanup"], "PASS")
                    self.assertEqual(result["remaining_versions"], 0)
                    self.assertTrue(fake.deleted_bucket)
                    self.assertTrue(any(row.get("kind") == "operation_time" and row["phase"] == "delete" for row in events))
                    if case_id == "S3C-1307":
                        self.assertEqual(result["recovery"], "PASS")
                    if case_id in ("S3C-1306", "S3C-1307"):
                        self.assertTrue(fake.observed_overlap)
                        self.assertGreater(result["load_overlap"]["successful_requests"], 0)
                        overlapping = [row for row in events if row.get("kind") == "load_overlap" and row["success"]]
                        self.assertTrue(overlapping)
                        interval = result["load_overlap"]
                        for row in overlapping:
                            self.assertLess(row["started_monotonic"], interval["delete_finished_monotonic"])
                            self.assertGreater(row["finished_monotonic"], interval["delete_started_monotonic"])
                            self.assertGreater(row["overlap_seconds"], 0)
                    if case_id == "S3C-214":
                        batches = [row for operation, row in fake.calls if operation == "delete"]
                        self.assertEqual(Counter(row["Key"] for row in batches[0])["target/0000"], 16)
                        self.assertEqual(result["requested_entries"], 20)

    def test_duplicate_cases_reject_all_phantom_marker_receipts_after_a_successful_delete(self):
        for case_id in ("S3C-214", "S3C-1307"):
            with self.subTest(case_id=case_id):
                result, _, _ = self.run_probe(case_id, "on", "phantom-marker-ids")
                self.assertEqual(result["verdict"], "FAIL", result)
                self.assertEqual(result["error_code"], "UnlistedDeleteMarkerVersion")
                self.assertEqual(result["delete_error_entries"], 0)
                self.assertEqual(result["cleanup"], "PASS")
                for view in result["duplicate_marker_views"]:
                    self.assertEqual(view["receipt_count"], 16)
                    self.assertEqual(len(view["listed_marker_ids"]), 1)
                    self.assertEqual(len(view["unlisted_marker_ids"]), 15)

    def test_duplicate_receipts_may_share_one_committed_marker_but_must_include_metadata(self):
        result, _, _ = self.run_probe("S3C-214", "on", "coalesced-marker-ids")
        self.assertEqual(result["verdict"], "PASS", result)
        for view in result["duplicate_marker_views"]:
            self.assertEqual(view["receipt_count"], 16)
            self.assertEqual(view["reported_marker_ids"], view["listed_marker_ids"])
            self.assertEqual(len(view["listed_marker_ids"]), 1)
        missing, _, _ = self.run_probe("S3C-214", "on", "missing-marker-fields")
        self.assertEqual(missing["verdict"], "FAIL", missing)
        self.assertEqual(missing["error_code"], "InvalidDeleteMarkerReceipt")

    def test_duplicate_marker_lookup_requires_the_exact_key_and_marker_type(self):
        key = "target/hot"
        session = Mock()
        session.call.return_value = {
            "IsTruncated": False,
            "Versions": [{"Key": key, "VersionId": "receipt"}],
            "DeleteMarkers": [{"Key": key + "-sibling", "VersionId": "receipt"}],
        }
        receipts = [{"Key": key, "DeleteMarker": True, "DeleteMarkerVersionId": "receipt"}]
        view = probe.duplicate_marker_view(session, "bucket", key, receipts, "on")
        self.assertEqual(view["outcome"], "missing")
        self.assertEqual(view["unlisted_marker_ids"], ["receipt"])

    def test_concurrent_suspended_put_can_replace_the_null_marker_but_not_remove_the_null_slot(self):
        key = "target/hot"
        session = Mock()
        session.call.return_value = {"IsTruncated": False, "Versions": [{"Key": key, "VersionId": "null"}]}
        receipts = [{"Key": key, "DeleteMarker": True, "DeleteMarkerVersionId": "null"}] * 16
        view = probe.duplicate_marker_view(session, "bucket", key, receipts, "suspended")
        self.assertEqual(view["outcome"], "missing")
        view = probe.duplicate_marker_view(session, "bucket", key, receipts, "suspended", allow_null_replacement=True)
        self.assertEqual(view["outcome"], "null_data_after_overlap")
        self.assertEqual(view["unlisted_marker_ids"], ["null"])
        session.call.return_value = {"IsTruncated": False, "Versions": [{"Key": key, "VersionId": "history"}]}
        view = probe.duplicate_marker_view(session, "bucket", key, receipts, "suspended", allow_null_replacement=True)
        self.assertEqual(view["outcome"], "missing")

    def test_http200_object_error_is_a_failure_even_when_cleanup_succeeds(self):
        result, fake, _ = self.run_probe(mutation="object-error")
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["http_503_responses"], 0)
        self.assertEqual(result["service_unavailable_entries"], 1)
        self.assertEqual(result["delete_error_entries"], 1)
        self.assertEqual(result["failure_phase"], "delete")
        self.assertEqual(result["cleanup"], "PASS")
        self.assertTrue(fake.deleted_bucket)

    def test_http503_is_one_response_and_is_not_expanded_into_object_errors(self):
        result, _, events = self.run_probe(mutation="http503")
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["failure_phase"], "delete")
        self.assertEqual(result["http_503_responses"], 1)
        self.assertEqual(result["service_unavailable_entries"], 0)
        response = next(row for row in events if row.get("http_status") == 503)
        self.assertEqual(response["request_id"], "failed-request")
        self.assertEqual(response["sdk_retries"], 0)
        self.assertEqual(result["cleanup"], "PASS")

    def test_incomplete_mixed_response_keeps_per_object_error_evidence(self):
        result, _, events = self.run_probe(mutation="incomplete-object-error")
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["error_code"], "IncompleteDeleteResponse")
        self.assertEqual(result["service_unavailable_entries"], 1)
        self.assertEqual(result["http_503_responses"], 0)
        response = next(row for row in events if row.get("kind") == "delete_response" and row["phase"] == "delete")
        self.assertEqual(response["errors"], [{"Key": "target/0000", "Code": "ServiceUnavailable"}])
        self.assertEqual(response["deleted"], [{"Key": "target/0001"}])
        self.assertFalse(response["complete"])
        self.assertEqual(result["cleanup"], "PASS")

    def test_load_client_is_reused_until_its_read_timeout_exceeds_remaining_budget(self):
        factory = Mock(side_effect=lambda remaining: Mock(put_object=Mock(return_value={})))
        with patch.object(probe.time, "monotonic", return_value=0) as clock:
            requests = probe.Requests("http://node.invalid", self.root / "reuse-events", 30, "load", factory)
            for instant in (0, 1, 19, 20):
                clock.return_value = instant
                requests.call("put_object", Bucket="owned", Key="hot", Body=b"payload")
            self.assertEqual(factory.call_count, 1)
            original = requests.s3
            clock.return_value = 21
            requests.call("put_object", Bucket="owned", Key="hot", Body=b"payload")
            self.assertIsNot(requests.s3, original)
            self.assertEqual(factory.call_args.args, (9,))

    def test_loaded_case_with_only_warmup_cannot_pass(self):
        worker = probe.load_worker
        def warmup_only(*args):
            arguments = list(args)
            arguments[7] = 1
            return worker(*arguments)
        for case_id in ("S3C-1306", "S3C-1307"):
            with self.subTest(case_id=case_id), patch.object(probe, "load_worker", warmup_only):
                result, fake, _ = self.run_probe(case_id=case_id)
                self.assertEqual(result["verdict"], "FAIL")
                self.assertEqual(result["error_code"], "LoadNotActive")
                self.assertFalse(fake.observed_overlap)
                self.assertEqual(result["load_overlap"]["successful_requests"], 0)
                self.assertTrue(all(row["successes"] == 1 and row["post_warmup_requests"] == 0 for row in result["load"]))
                self.assertEqual(result["cleanup"], "PASS")

    def test_completed_post_warmup_requests_cannot_substitute_for_overlap(self):
        # Reproduce a scheduling gap before the actual delete invocation:
        # every load request has already returned when deletion begins.
        original = probe.LoadWindow.begin_delete
        def after_workers(window, deadline):
            with window.condition:
                finished = window.condition.wait_for(lambda: window.finished_workers == window.workers, timeout=2)
            self.assertTrue(finished)
            original(window, deadline)
        worker = probe.load_worker
        def two_rounds(*args):
            arguments = list(args)
            arguments[7] = 2
            return worker(*arguments)
        for case_id in ("S3C-1306", "S3C-1307"):
            with self.subTest(case_id=case_id), patch.object(probe, "load_worker", two_rounds), \
                    patch.object(probe.LoadWindow, "begin_delete", after_workers), \
                    patch.object(VersionedS3, "load_request", lambda _self: None):
                result, _, _ = self.run_probe(case_id=case_id)
                self.assertEqual(result["verdict"], "FAIL")
                self.assertEqual(result["load_overlap"]["successful_requests"], 0)
                self.assertTrue(all(row["post_warmup_requests"] == 1 for row in result["load"]))
                self.assertEqual(result["cleanup"], "PASS")

    def test_failed_overlapping_requests_are_counted_and_fail_the_case(self):
        result, _, events = self.run_probe(case_id="S3C-1307", mode="on", mutation="overlap-503")
        self.assertEqual(result["primary_verdict"], "FAIL")
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["error_code"], "AllOverlappingLoadRequestsFailed")
        overlap = result["load_overlap"]
        failed_overlaps = [row for row in events if row.get("kind") == "load_overlap" and not row["success"]]
        self.assertGreater(len(failed_overlaps), 0)
        self.assertEqual(overlap["overlapping_requests"], len(failed_overlaps))
        self.assertEqual(overlap["successful_requests"], 0)
        self.assertGreaterEqual(result["http_503_by_phase"].get("load", 0), len(failed_overlaps))
        self.assertIn({"phase": "load", "error_code": "LoadRequestFailed"}, result["failures"])
        self.assertEqual(result["delete_observation"]["logical_outcome"], "acknowledged")
        self.assertEqual(result["recovery"], "PASS")
        self.assertEqual(result["cleanup"], "PASS")

    def test_recorded_overlap_uses_intersection_not_total_request_duration(self):
        for started, finished, expected in ((1, 4, 2), (3, 6, 2), (0, 1, 0), (5, 7, 0)):
            with self.subTest(started=started, finished=finished):
                window = probe.LoadWindow(1)
                window.started, window.finished = 2, 5
                with patch.object(probe.time, "monotonic", return_value=started):
                    entered = window.begin_request(0)
                with patch.object(probe.time, "monotonic", return_value=finished):
                    overlap = window.finish_request(0, entered, True)
                self.assertEqual(overlap["overlap_seconds"] if overlap else 0, expected)

    def test_stream_remains_active_until_body_is_consumed_and_closed(self):
        fake = VersionedS3()
        fake.put_object(Key=probe.CONTROL, Body=probe.PAYLOAD)
        window = probe.LoadWindow(1)
        requests = probe.Requests("http://node.invalid", self.root / "stream-events", 30, "load", lambda _: fake)
        requests.window, requests.worker = window, 0
        body = io.BytesIO(probe.PAYLOAD)
        read = body.read
        def during_read(size):
            self.assertIn(0, window.active)
            window.begin_delete(time.monotonic() + 1)
            window.finish_delete()
            return read(size)
        body.read = during_read
        with patch.object(fake, "get_object", return_value={"Body": body}):
            probe.read_exact(requests, "owned", probe.CONTROL, probe.PAYLOAD)
        self.assertTrue(body.closed)
        self.assertFalse(window.active)
        self.assertEqual(window.results[0]["overlapping_successes"], 1)

    def test_overlap_diagnostic_failure_still_closes_the_stream(self):
        body = io.BytesIO(probe.PAYLOAD)
        requests = probe.Requests("http://node.invalid", self.root / "close-events", 30, "load")
        with patch.object(requests, "call", return_value={"Body": body}), \
                patch.object(requests, "finish_read", side_effect=OSError("fixture evidence failure")):
            with self.assertRaises(OSError):
                probe.read_exact(requests, "owned", probe.CONTROL, probe.PAYLOAD)
        self.assertTrue(body.closed)

    def test_recovery_failure_does_not_change_a_passed_primary_verdict(self):
        original = probe.Requests.call
        def fail_recovery(requests, operation, **arguments):
            if requests.phase == "recovery" and operation == "put_object":
                raise probe.RequestFailure("RecoveryFixtureFailure")
            return original(requests, operation, **arguments)
        with patch.object(probe.Requests, "call", fail_recovery):
            result, _, _ = self.run_probe(case_id="S3C-1307")
        self.assertEqual(result["primary_verdict"], "PASS")
        self.assertEqual(result["recovery"], "FAIL")
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["failure_phase"], "recovery")
        self.assertEqual(result["cleanup"], "PASS")

    def test_streamed_verification_failures_still_run_same_key_recovery(self):
        for mutation, code in (("read-timeout", "ReadTimeoutError"), ("incomplete-read", "IncompleteReadError")):
            with self.subTest(mutation=mutation):
                result, _, events = self.run_probe(case_id="S3C-1307", mutation=mutation)
                self.assertEqual(result["failure_phase"], "verify")
                self.assertEqual(result["error_code"], code)
                self.assertEqual(result["primary_verdict"], "FAIL")
                self.assertEqual(result["verdict"], "FAIL")
                self.assertEqual(result["recovery"], "PASS")
                self.assertTrue(any(row.get("kind") == "s3_request" and row["phase"] == "recovery" for row in events))
                self.assertEqual(result["cleanup"], "PASS")

    def test_real_s3_responses_keep_entry_counts_and_disable_transport_retries(self):
        calls = []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                body = ET.fromstring(self.rfile.read(int(self.headers["Content-Length"])))
                keys = [row.text for row in body.iter() if row.tag.rsplit("}", 1)[-1] == "Key"]
                calls.append(keys)
                if server.top_level_failure:
                    result = ET.Element("Error")
                    ET.SubElement(result, "Code").text = "ServiceUnavailable"
                else:
                    result = ET.Element("DeleteResult", xmlns="http://s3.amazonaws.com/doc/2006-03-01/")
                    for index, key in enumerate(keys):
                        row = ET.SubElement(result, "Error" if index == 0 else "Deleted")
                        ET.SubElement(row, "Key").text = key
                        if index == 0:
                            ET.SubElement(row, "Code").text = "ServiceUnavailable"
                response = ET.tostring(result)
                self.send_response(503 if server.top_level_failure else 200)
                self.send_header("Content-Type", "application/xml")
                self.send_header("x-amz-request-id", "real-http200")
                self.send_header("Content-Length", str(len(response)))
                self.end_headers()
                self.wfile.write(response)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.top_level_failure = False
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with patch.dict(os.environ, {"RUSTFS_ACCESS_KEY": "test-access", "RUSTFS_SECRET_KEY": "test-secret",
                                         "RUSTFS_SESSION_TOKEN": ""}):
                session = probe.Requests(f"http://127.0.0.1:{server.server_port}", self.root / "http-events", 30, "delete")
                errors = probe.delete_once(session, "owned-bucket", [{"Key": "duplicate"},
                                                                   {"Key": "duplicate"}, {"Key": "cold"}])
                server.top_level_failure = True
                failed_session = probe.Requests(f"http://127.0.0.1:{server.server_port}", self.root / "http503-events", 30, "delete")
                with self.assertRaises(probe.RequestFailure) as failure:
                    probe.delete_once(failed_session, "owned-bucket", [{"Key": "cold"}])
                self.assertEqual(failure.exception.code, "ServiceUnavailable")
                self.assertEqual(failed_session.http_503, 1)
            self.assertEqual(errors, [{"Key": "duplicate", "Code": "ServiceUnavailable"}])
            self.assertEqual(calls, [["duplicate", "duplicate", "cold"], ["cold"]])
            self.assertEqual(session.http_503, 0)
            records = [json.loads(line) for line in (self.root / "http-events").read_text().splitlines()]
            request = next(row for row in records if row["kind"] == "s3_request")
            self.assertEqual(request["request_id"], "real-http200")
            self.assertEqual(request["sdk_retries"], 0)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_missing_acknowledgment_residue_corruption_and_lost_history_fail(self):
        for mutation in ("missing-ack", "residue", "hidden-residue", "corrupt", "lost-history"):
            with self.subTest(mutation=mutation):
                result, _, _ = self.run_probe(mode="on", mutation=mutation)
                self.assertEqual(result["verdict"], "FAIL")
                self.assertEqual(result["cleanup"], "PASS")

    def test_verify_budget_is_shared_across_endpoints(self):
        clock = [0.0]
        original = probe.Requests.call
        def consuming_call(requests, operation, **arguments):
            response = original(requests, operation, **arguments)
            if requests.phase == "verify" and requests.endpoint == "http://node1.invalid" and operation == "get_object":
                clock[0] = 61.0
            return response
        with patch.object(probe.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(probe.Requests, "call", consuming_call):
            result, _, events = self.run_probe()
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["failure_phase"], "verify")
        self.assertEqual(result["error_code"], "PhaseDeadlineExceeded")
        self.assertFalse(any(row.get("kind") == "s3_request" and row.get("phase") == "verify"
                             and row.get("endpoint") == "http://node2.invalid" for row in events))
        self.assertEqual(result["cleanup"], "PASS")

    def test_cleanup_retry_preserves_first_error_and_cannot_turn_case_green(self):
        result, _, _ = self.run_probe(mutation="cleanup-retry")
        self.assertEqual(result["primary_verdict"], "PASS")
        self.assertEqual(result["cleanup"], "PASS")
        self.assertTrue(result["cleanup_had_errors"])
        self.assertEqual(result["verdict"], "FAIL")
        self.assertGreater(result["cleanup_error_entries"], 0)

    def test_cleanup_timeout_reconciles_remaining_versions_and_keeps_failure(self):
        result, fake, _ = self.run_probe(mode="on", mutation="cleanup-response-lost")
        self.assertEqual(result["primary_verdict"], "PASS")
        self.assertEqual(result["cleanup"], "PASS")
        self.assertEqual(result["verdict"], "FAIL")
        self.assertTrue(result["cleanup_had_errors"])
        self.assertEqual(result["cleanup_bulk_error_code"], "ReadTimeoutError")
        self.assertTrue(fake.deleted_bucket)
        submitted, = [value for name, value in fake.calls if name == "deleted-before-timeout"]
        removed = [value for name, value in fake.calls if name == "single-delete"]
        self.assertTrue(removed)
        self.assertNotIn(submitted, removed)
        self.assertEqual(result["remaining_versions"], 0)

    def test_cleanup_timeout_limits_fallback_to_submitted_version_ids(self):
        fake = VersionedS3()
        fake.status = "on"
        first = fake.append("same", b"keep")
        marker = fake.append("same", b"", marker=True)
        other = fake.append("other", b"keep")
        requests = probe.Requests("http://node.invalid", self.root / "events", 30, "cleanup", lambda _: fake)
        probe.cleanup_timed_out_versions(requests, "owned", [{"Key": "same", "VersionId": marker}])
        self.assertEqual(fake.versions, {"same": [(first, b"keep", False)], "other": [(other, b"keep", False)]})
        self.assertEqual([value for name, value in fake.calls if name == "single-delete"],
                         [{"Key": "same", "VersionId": marker}])

    def test_cleanup_failed_single_delete_preserves_both_errors(self):
        result, fake, _ = self.run_probe(mode="on", mutation="cleanup-single-denied")
        self.assertEqual(result["cleanup"], "FAIL")
        self.assertEqual(result["verdict"], "FAIL")
        self.assertFalse(fake.deleted_bucket)
        self.assertEqual(result["cleanup_error_code"], "AccessDenied")
        self.assertEqual(result["cleanup_bulk_error_code"], "ReadTimeoutError")

    def test_unrecoverable_cleanup_keeps_bucket_and_fails(self):
        result, fake, _ = self.run_probe(mutation="cleanup-blocked")
        self.assertEqual(result["cleanup"], "FAIL")
        self.assertEqual(result["verdict"], "FAIL")
        self.assertFalse(fake.deleted_bucket)
        self.assertEqual(result["cleanup_error_code"], "CleanupDeleteFailed")

    def test_interrupt_saves_primary_failure_and_runs_cleanup(self):
        result, fake, _ = self.run_probe(mutation="interrupt")
        self.assertTrue(result["interrupted"])
        self.assertEqual(result["failure_phase"], "delete")
        self.assertEqual(result["verdict"], "FAIL")
        self.assertTrue(fake.deleted_bucket)

    def test_failed_get_load_is_not_mistaken_for_successful_warmup(self):
        result, fake, _ = self.run_probe(case_id="S3C-1306", mutation="corrupt")
        self.assertEqual(result["failure_phase"], "load-start")
        self.assertEqual(result["error_code"], "LoadNotReady")
        self.assertEqual(result["verdict"], "FAIL")
        self.assertFalse(any(operation == "delete" and "VersionId" not in rows[0]
                             for operation, rows in fake.calls if operation == "delete"))

    def test_expired_phase_never_dispatches_a_request(self):
        fake = VersionedS3()
        requests = probe.Requests("http://node.invalid", self.root / "events", -1, "delete", lambda _: fake)
        with self.assertRaises(probe.RequestFailure) as error:
            requests.call("put_object", Bucket="owned", Key="key", Body=b"data")
        self.assertEqual(error.exception.code, "PhaseDeadlineExceeded")
        self.assertEqual(fake.calls, [])

    def test_missing_seed_cannot_make_an_idempotent_delete_look_like_a_regression_pass(self):
        result, fake, _ = self.run_probe(mutation="lost-seed")
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["failure_phase"], "prepare")
        self.assertEqual(result["error_code"], "SeedInventoryMismatch")
        self.assertFalse(fake.after_delete)

    def test_empty_or_repeated_pagination_is_rejected(self):
        for rows in ([], [{"Key": "same", "VersionId": "v1"}]):
            requests = probe.Requests("http://node.invalid", self.root / "events", 30, "cleanup")
            with patch.object(requests, "call", return_value={"Versions": rows, "IsTruncated": True,
                                                              "NextKeyMarker": "same", "NextVersionIdMarker": "v1"}):
                with self.assertRaises(probe.RequestFailure):
                    probe.listed(requests, "owned", versions=True)

    def test_unowned_receipt_cannot_trigger_cleanup(self):
        fake = VersionedS3()
        state = self.root / "state.json"
        state.write_text(json.dumps({"created": False, "bucket": "other", "endpoint": "http://node.invalid"}))
        requests = probe.Requests("http://node.invalid", self.root / "events", 30, "cleanup", lambda _: fake)
        with self.assertRaises((probe.RequestFailure, ValueError)):
            probe.cleanup_bucket(requests, state, {})
        self.assertEqual(fake.calls, [])

    def test_failed_hotspot_delete_still_checks_recovery_and_preserves_failure(self):
        result, fake, _ = self.run_probe(case_id="S3C-1307", mode="on", mutation="http503")
        self.assertEqual(result["failure_phase"], "delete")
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["recovery"], "PASS")
        self.assertTrue(fake.deleted_bucket)

    def test_resumed_cleanup_keeps_previous_failure_history(self):
        fake = VersionedS3()
        requests = probe.Requests("http://node.invalid", self.root / "events", 30, "cleanup", lambda _: fake)
        state = self.root / "state.json"
        receipt = probe.prepare(requests, state, "test")
        receipt.update(cleanup="FAIL", cleanup_had_errors=True, cleanup_error_entries=7)
        probe.save(state, receipt)
        result = {}
        probe.cleanup_bucket(requests, state, result)
        self.assertEqual(result["cleanup"], "PASS")
        self.assertTrue(result["cleanup_had_errors"])
        self.assertEqual(result["cleanup_error_entries"], 7)

    def test_cli_records_every_unrun_case_after_failed_cleanup(self):
        old_handler = signal.getsignal(signal.SIGTERM)
        self.addCleanup(signal.signal, signal.SIGTERM, old_handler)
        directory = self.root / "cli"
        with patch.dict(os.environ, {"RUSTFS_ACCESS_KEY": "test-access", "RUSTFS_SECRET_KEY": "test-secret"}), \
                patch.object(probe, "run_case", return_value={"verdict": "FAIL", "cleanup": "FAIL"}) as runner:
            self.assertEqual(probe.main(["--endpoint", "http://node.invalid", "--result-dir", str(directory)]), 1)
        document = json.loads((directory / "summary.json").read_text())
        self.assertEqual(document["expected_cases"], 24)
        self.assertEqual(len(document["results"]), 24)
        self.assertEqual(sum(row["verdict"] == "NOT_RUN" for row in document["results"]), 23)
        self.assertEqual(runner.call_count, 1)
        self.assertIn("NOT_RUN", (directory / "summary.md").read_text())

    def test_cli_forwards_selected_profile_key_shape_and_version_mode(self):
        self.addCleanup(signal.signal, signal.SIGTERM, signal.getsignal(signal.SIGTERM))
        directory = self.root / "profile"
        with patch.dict(os.environ, {"RUSTFS_ACCESS_KEY": "key", "RUSTFS_SECRET_KEY": "secret"}), \
                patch.object(probe, "run_case", return_value={"verdict": "PASS", "cleanup": "PASS"}) as runner:
            code = probe.main(["--endpoint", "http://node.invalid", "--result-dir", str(directory),
                               "--case", "S3C-213", "--mode", "off", "--batch-sizes", "128",
                               "--profile", "client-10s", "--key-shape", "long-deep", "--key-bytes", "512",
                               "--observation-budget", "90"])
        self.assertEqual(code, 0)
        runner.assert_called_once()
        self.assertEqual(runner.call_args.args[:3], ("S3C-213", "off", 128))
        self.assertEqual(runner.call_args.kwargs["profile"], "client-10s")
        self.assertEqual(runner.call_args.kwargs["key_shape"], "long-deep")
        self.assertEqual(runner.call_args.kwargs["key_bytes"], 512)
        self.assertEqual(runner.call_args.kwargs["observation_budget"], 90)

    def test_cli_s3c1307_runs_each_explicit_size_and_records_observed_counts(self):
        self.addCleanup(signal.signal, signal.SIGTERM, signal.getsignal(signal.SIGTERM))
        directory = self.root / "write-sizes"
        fixtures = []
        run_case = probe.run_case

        def run_with_fixture(*args, **kwargs):
            fake = VersionedS3()
            fixtures.append(fake)
            return run_case(*args, **kwargs, factory=lambda _: fake)

        with patch.object(probe, "credentials"), patch.object(probe, "run_case", side_effect=run_with_fixture), \
                patch("sys.stdout", new_callable=io.StringIO):
            code = probe.main(["--endpoint", "http://node1.invalid", "--endpoint", "http://node2.invalid",
                               "--case", "S3C-1307", "--mode", "on", "--batch-sizes", "32,7",
                               "--workers", "2", "--result-dir", str(directory)])
        self.assertEqual(code, 0)
        summary = json.loads((directory / "summary.json").read_text())
        self.assertEqual(summary["requested_batch_sizes"], [32, 7])
        self.assertEqual([row["batch_size"] for row in summary["planned_cases"]], [32, 7])
        self.assertEqual(len(summary["results"]), 2)
        self.assertEqual(len(fixtures), 2)
        for count, row, fake in zip([32, 7], summary["results"], fixtures):
            self.assertTrue((directory / f"S3C-1307-on-{count}" / "result.json").exists())
            self.assertEqual(row["batch_size"], count)
            self.assertEqual(row["distinct_keys"], count)
            self.assertEqual([view["visible"] for view in row["seed_inventory"]["views"]], [count, count])
            first_delete = next(batch for operation, batch in fake.calls if operation == "delete")
            keys = Counter(item["Key"] for item in first_delete)
            self.assertEqual(len(keys), count)
            self.assertEqual(keys["target/0000"], 16)
            self.assertEqual(row["requested_entries"], len(first_delete))
            self.assertEqual(len(first_delete), count + 15)

    def test_cli_keeps_defaults_and_fixed_counts_in_multi_group_runs(self):
        self.addCleanup(signal.signal, signal.SIGTERM, signal.getsignal(signal.SIGTERM))
        for name, selection, requested, expected in [
            ("defaults", ["--case", "S3C-1307"], None, [("S3C-1307", 128)]),
            ("mixed", ["--batch-sizes", "32,1000"], [32, 1000],
             [("S3C-213", 32), ("S3C-213", 1000), ("S3C-214", 32), ("S3C-1306", 1000), ("S3C-1307", 128)]),
        ]:
            with self.subTest(selection=selection):
                directory = self.root / name
                with patch.object(probe, "credentials"), patch.object(probe, "run_case", return_value={
                        "verdict": "PASS", "cleanup": "PASS"}) as runner, \
                        patch("sys.stdout", new_callable=io.StringIO), patch("sys.stderr", new_callable=io.StringIO) as stderr:
                    code = probe.main(["--endpoint", "http://node.invalid", "--mode", "on",
                                       "--result-dir", str(directory), *selection])
                self.assertEqual(code, 0)
                self.assertEqual([(call.args[0], call.args[2]) for call in runner.call_args_list], expected)
                summary = json.loads((directory / "summary.json").read_text())
                self.assertEqual(summary["requested_batch_sizes"], requested)
                self.assertEqual([(row["case_id"], row["batch_size"]) for row in summary["planned_cases"]], expected)
                self.assertEqual("S3C-1307 (128)" in stderr.getvalue(), bool(requested))

    def test_cli_rejects_s3c1307_sizes_that_cannot_fit_one_delete_request(self):
        directory = self.root / "too-many-entries"
        with patch.object(probe, "run_case") as runner, patch("sys.stderr", new_callable=io.StringIO) as stderr:
            with self.assertRaises(SystemExit) as error:
                probe.main(["--endpoint", "http://node.invalid", "--result-dir", str(directory),
                            "--case", "S3C-1307", "--batch-sizes", "32,986"])
        self.assertEqual(error.exception.code, 2)
        self.assertIn("at most 985 distinct keys", stderr.getvalue())
        runner.assert_not_called()
        self.assertFalse(directory.exists())
        self.assertEqual(probe.plan(["S3C-1307"], [985], ["on"]), [("S3C-1307", "on", 985)])

    def test_invalid_options_do_not_create_artifacts_or_contact_a_server(self):
        invalid = [["--endpoint", "http://user:secret@node.invalid"],
                   ["--endpoint", "ftp://node.invalid"], ["--endpoint", "http://node.invalid", "--workers", "0"],
                   ["--endpoint", "http://node.invalid", "--batch-sizes", "1001"],
                   ["--endpoint", "http://node.invalid", "--observation-budget", "0"],
                   ["--endpoint", "http://node.invalid", "--mode", "on", "--mode", "on"],
                   ["--endpoint", "http://node.invalid", "--case", "S3C-1307", "--key-shape", "long-deep"],
                   ["--endpoint", "http://node.invalid", "--key-bytes", "512"],
                   ["--endpoint", "http://node.invalid", "--case", "S3C-213", "--key-shape", "short-shallow", "--key-bytes", "128"],
                   ["--endpoint", "http://node.invalid", "--case", "S3C-213", "--key-shape", "long-shallow", "--key-bytes", "127"],
                   ["--endpoint", "http://node.invalid", "--case", "S3C-213", "--key-shape", "long-deep", "--key-bytes", "1025"]]
        with patch.object(probe, "run_case") as runner:
            for options in invalid:
                with self.subTest(options=options), self.assertRaises(SystemExit) as error:
                    probe.main(options + ["--result-dir", str(self.root / "invalid")])
                self.assertEqual(error.exception.code, 2)
            runner.assert_not_called()
        self.assertFalse((self.root / "invalid").exists())

    def test_explicit_credentials_do_not_mix_with_ambient_aws_credentials_or_tokens(self):
        with patch.dict(os.environ, {"RUSTFS_ACCESS_KEY": "explicit", "RUSTFS_SECRET_KEY": "explicit-secret",
                                     "AWS_SESSION_TOKEN": "ambient-token"}, clear=True):
            self.assertEqual(probe.credentials(), ("explicit", "explicit-secret", None))
        with patch.dict(os.environ, {"RUSTFS_ACCESS_KEY": "partial", "AWS_ACCESS_KEY_ID": "ambient",
                                     "AWS_SECRET_ACCESS_KEY": "ambient-secret"}, clear=True):
            with self.assertRaises(probe.RequestFailure):
                probe.credentials()

    def test_full_s3_suite_selects_new_cases_without_deploying_in_dry_run(self):
        script = Path(__file__).with_name("rustfs-s3-compat-test.sh")
        result = subprocess.run(["bash", str(script), "--topology", "single-single", "--dry-run", "-y",
                                 "--cases", ",".join(probe.GROUPS)],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for case_id in probe.GROUPS:
            self.assertIn(f"[DRY-RUN] {case_id} ", result.stdout)

    def test_topology_wrapper_uses_configured_nodes_and_keeps_credentials_out_of_arguments(self):
        script = Path(__file__).with_name("rustfs-s3-compat-test.sh")
        command = r'''
source "$RUNNER"
ENDPOINT=http://primary.invalid:9000
NODES=(configured-a configured-b configured-c configured-d)
CURRENT_TOPOLOGY=multi-multi
S3_BULK_RESULTS_DIR="$RESULT_ROOT"
S3_BULK_PROFILE="client-10s"
S3_BULK_KEY_SHAPE="long-deep"
S3_BULK_KEY_BYTES="512"
ACCESS_KEY=test-access
SECRET_KEY=must-not-appear-in-arguments
python3() { printf '%s\n' "$@" > "$CALL_LOG"; }
test_s3c213
'''
        result = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=10,
            env={**os.environ, "RUNNER": str(script), "RESULT_ROOT": str(self.root / "wrapper"),
                 "CALL_LOG": str(self.root / "call-log")})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        arguments = (self.root / "call-log").read_text()
        self.assertIn("--profile\nclient-10s\n", arguments)
        self.assertIn("--key-shape\nlong-deep\n", arguments)
        self.assertIn("--key-bytes\n512\n", arguments)
        self.assertIn("http://primary.invalid:9000", arguments)
        for node in ("configured-b", "configured-c", "configured-d"):
            self.assertIn(f"http://{node}:9000", arguments)
        self.assertNotIn("must-not-appear-in-arguments", arguments)

    def test_delete_once_verifies_per_row_key_and_version_id_in_mixed_batches(self):
        fake = VersionedS3()
        fake.status = "on"
        v1 = fake.append("target/0000", probe.V1_PAYLOAD)
        fake.append("target/0000", probe.V2_PAYLOAD)
        session = probe.Requests("http://node.invalid", self.root / "mixed-ok", 30, "delete", lambda _: fake)
        batch = [{"Key": "target/0000"}, {"Key": "target/0000", "VersionId": v1}]
        self.assertEqual(probe.delete_once(session, "owned", batch), [])
        self.assertEqual(len(session.delete_acknowledgments), 2)
        self.assertTrue(any(row.get("VersionId") == v1 for row in session.delete_acknowledgments))
        self.assertTrue(any(row.get("VersionId") is None and row.get("DeleteMarker") is True
                            for row in session.delete_acknowledgments))

        bad = VersionedS3("wrong-row-version-id")
        bad.status = "on"
        bad_v1 = bad.append("target/0000", probe.V1_PAYLOAD)
        bad_session = probe.Requests("http://node.invalid", self.root / "mixed-bad", 30, "delete", lambda _: bad)
        with self.assertRaises(probe.RequestFailure) as err:
            probe.delete_once(bad_session, "owned", [{"Key": "target/0000"}, {"Key": "target/0000", "VersionId": bad_v1}])
        self.assertEqual(err.exception.code, "IncompleteDeleteResponse")

    def test_s3c215_mixed_duplicate_and_explicit_version_enforces_single_marker_and_v2_integrity(self):
        for mode in ("on", "suspended"):
            with self.subTest(mode=mode):
                result, fake, _ = self.run_probe("S3C-215", mode, count=4)
                self.assertEqual(result["verdict"], "PASS", result)
                self.assertEqual(result["delete_error_entries"], 0)
                self.assertEqual(result["requested_entries"], probe.REPEATED_KEY_ENTRIES + 1 + 3)
                for view in result["duplicate_marker_views"]:
                    self.assertEqual(view["receipt_count"], probe.REPEATED_KEY_ENTRIES)
                    self.assertEqual(len(view["reported_marker_ids"]), 1)
                    self.assertEqual(view["outcome"], "listed")
                self.assertTrue(fake.deleted_bucket)
        # Distinct markers across 16 duplicate slots must fail S3C-215.
        distinct, _, _ = self.run_probe("S3C-215", "on", "distinct-marker-ids", count=4)
        self.assertEqual(distinct["verdict"], "FAIL", distinct)
        self.assertEqual(distinct["error_code"], "MultipleDeleteMarkersCreated")
        self.assertEqual(distinct["cleanup"], "PASS")

    def test_s3c216_dir_and_null_version_both_orders_preserves_children(self):
        for mode in probe.MODES:
            with self.subTest(mode=mode):
                result, fake, _ = self.run_probe("S3C-216", mode)
                self.assertEqual(result["verdict"], "PASS", result)
                self.assertEqual(result["delete_error_entries"], 0)
                orders = result["dir_null_orders"]
                self.assertEqual(len(orders["versionless_first"]["deleted"]), 2)
                self.assertEqual(orders["versionless_first"]["errors"], [])
                self.assertEqual(len(orders["null_first"]["deleted"]), 2)
                self.assertEqual(orders["null_first"]["errors"], [])
                self.assertTrue(fake.deleted_bucket)
        bad, _, _ = self.run_probe("S3C-216", "on", "wrong-row-version-id")
        self.assertEqual(bad["verdict"], "FAIL", bad)
        self.assertEqual(bad["error_code"], "IncompleteDeleteResponse")
        self.assertEqual(bad["cleanup"], "PASS")

    def test_s3c1307_accepts_mixed_case_and_with_dir_and_s3c1308_runs_client_10s(self):
        for shape in ("mixed-case", "with-dir"):
            with self.subTest(shape=shape):
                fake = VersionedS3()
                result = probe.run_case("S3C-1307", "on", 4, ["http://node1.invalid", "http://node2.invalid"],
                                        self.root / f"1307-{shape}", workers=2, factory=lambda _: fake, key_shape=shape)
                self.assertEqual(result["verdict"], "PASS", result)
                self.assertEqual(result["key_shape"], shape)
                self.assertEqual(result["recovery"], "PASS")
                self.assertEqual(result["cleanup"], "PASS")
        fake_1308 = VersionedS3()
        res_1308 = probe.run_case("S3C-1308", "on", 4, ["http://node1.invalid", "http://node2.invalid"],
                                  self.root / "1308-default", workers=2, factory=lambda _: fake_1308)
        self.assertEqual(res_1308["verdict"], "PASS", res_1308)
        self.assertEqual(res_1308["profile"], "client-10s")
        self.assertEqual(res_1308["delete_observation"]["read_timeout_seconds"], 10)
        seeded = [key for op, key in fake_1308.calls if op == "put" and key.startswith("target/")]
        self.assertIn("target/dir/", seeded)
        self.assertTrue(any("Upper" in key for key in seeded))
        # CLI accepts mixed-case and with-dir for S3C-1307 while rejecting long-deep.
        self.addCleanup(signal.signal, signal.SIGTERM, signal.getsignal(signal.SIGTERM))
        for shape in ("mixed-case", "with-dir"):
            with patch.object(probe, "credentials"), \
                    patch.object(probe, "run_case", return_value={"verdict": "PASS", "cleanup": "PASS"}) as runner, \
                    patch("sys.stdout", new_callable=io.StringIO):
                code = probe.main(["--endpoint", "http://node.invalid", "--result-dir", str(self.root / f"cli-{shape}"),
                                   "--case", "S3C-1307", "--mode", "on", "--key-shape", shape])
            self.assertEqual(code, 0)
            self.assertEqual(runner.call_args.kwargs["key_shape"], shape)

    def test_s3c1309_tail_window_contention_and_per_group_upfront_barrier(self):
        keys_128 = probe.make_keys(128, "short")
        self.assertEqual(probe.select_tail_keys(keys_128, keys_128[0]), keys_128[112:128])
        keys_985 = probe.make_keys(985, "short")
        self.assertEqual(probe.select_tail_keys(keys_985, keys_985[0]), keys_985[950:985])

        # LoadWindow.begin_delete enforces the upfront barrier across ALL target groups.
        window = probe.LoadWindow(2, worker_groups=["hot", "tail"])
        window.begin_request(0)
        window.finish_worker(1)
        with self.assertRaises(probe.RequestFailure) as err:
            window.begin_delete(time.monotonic() + 1)
        self.assertEqual(err.exception.code, "LoadNotActive")

        # S3C-1309 exercises both hot and tail groups and records per-group overlap.
        fake = VersionedS3()
        result = probe.run_case("S3C-1309", "on", 8, ["http://node1.invalid", "http://node2.invalid"],
                                self.root / "1309-run", workers=4, factory=lambda _: fake)
        self.assertEqual(result["verdict"], "PASS", result)
        self.assertEqual(result["put_targets"], "hot-and-tail")
        by_group = result["load_overlap"]["by_target_group"]
        self.assertEqual(set(by_group), {"hot", "tail"})
        self.assertGreater(by_group["hot"]["successful_requests"], 0)
        self.assertGreater(by_group["tail"]["successful_requests"], 0)
        self.assertEqual(result["sub_verdicts"]["overlapping_puts"], "PASS")
        self.assertEqual(result["recovery"], "PASS")
        self.assertEqual(result["cleanup"], "PASS")

    def test_s3c1310_suspended_null_marker_under_v2_enforces_single_null_and_v2_integrity(self):
        result, fake, _ = self.run_probe("S3C-1310", "suspended", count=4)
        self.assertEqual(result["verdict"], "PASS", result)
        self.assertEqual(result["mode"], "suspended")
        self.assertEqual(result["sub_verdicts"]["delete_latency"], "PASS")
        self.assertEqual(result["sub_verdicts"]["overlapping_puts"], "PASS")
        self.assertEqual(result["sub_verdicts"]["pre_restart_inventory"], "PASS")
        self.assertEqual(result["sub_verdicts"]["cleanup"], "PASS")
        for view in result["duplicate_marker_views"]:
            self.assertEqual(view["receipt_count"], probe.REPEATED_KEY_ENTRIES)
            self.assertEqual(view["reported_marker_ids"], ["null"])
            self.assertIn(view["outcome"], ("listed", "null_data_after_overlap"))
        self.assertTrue(fake.deleted_bucket)

        # Duplicate null entries across Versions + DeleteMarkers must fail S3C-1310.
        dup_null, _, _ = self.run_probe("S3C-1310", "suspended", "duplicate-null-entry", count=4)
        self.assertEqual(dup_null["verdict"], "FAIL", dup_null)
        self.assertEqual(dup_null["error_code"], "DuplicateNullVersionEntry")
        self.assertEqual(dup_null["cleanup"], "PASS")

    def test_s3c1311_explicit_version_get_p99_isolation_measures_and_enforces_bounds(self):
        fake = VersionedS3()
        result = probe.run_case("S3C-1311", "on", 8, ["http://node1.invalid", "http://node2.invalid"],
                                self.root / "1311-pass", workers=4, factory=lambda _: fake)
        self.assertEqual(result["verdict"], "PASS", result)
        self.assertEqual(result["delete_error_entries"], 0)
        iso = result["get_latency_isolation"]
        self.assertGreater(iso["baseline"]["count"], 0)
        self.assertGreater(iso["overlapped"]["count"], 0)
        self.assertIsNotNone(iso["baseline"]["p50_ms"])
        self.assertIsNotNone(iso["baseline"]["p95_ms"])
        self.assertIsNotNone(iso["baseline"]["p99_ms"])
        self.assertIsNotNone(iso["overlapped"]["p99_ms"])
        self.assertIsNotNone(iso["p99_ratio"])
        self.assertTrue(fake.deleted_bucket)

        # Exceeding P99 bound must fail S3C-1311 cleanly while completing cleanup.
        slow = VersionedS3("slow-overlap-get")
        failed = probe.run_case("S3C-1311", "on", 4, ["http://node1.invalid", "http://node2.invalid"],
                                self.root / "1311-slow", workers=2, factory=lambda _: slow,
                                max_get_p99_ms=20.0, max_get_p99_ratio=2.0)
        self.assertEqual(failed["verdict"], "FAIL", failed)
        self.assertEqual(failed["error_code"], "GetP99IsolationExceeded")
        self.assertEqual(failed["cleanup"], "PASS")

    def test_restart_hook_re_verifies_cross_endpoint_inventory_and_emits_sub_verdicts(self):
        restarted = []
        fake = VersionedS3()
        result = probe.run_case(
            "S3C-1307", "on", 4, ["http://node1.invalid", "http://node2.invalid"],
            self.root / "restart-pass", workers=2, factory=lambda _: fake,
            restart_hook=lambda: restarted.append("restarted"),
        )
        self.assertEqual(result["verdict"], "PASS", result)
        self.assertEqual(restarted, ["restarted"])
        self.assertEqual(result["sub_verdicts"], {
            "delete_latency": "PASS",
            "overlapping_puts": "PASS",
            "pre_restart_inventory": "PASS",
            "post_restart_inventory": "PASS",
            "cleanup": "PASS",
        })
        self.assertEqual(result["post_restart_inventory"]["verdict"], "PASS")
        self.assertTrue(result["restart_hook"]["executed"])

        # Corrupting CONTROL during restart must fail post_restart_inventory.
        corrupt_fake = VersionedS3()
        def corrupt_on_restart():
            corrupt_fake.mutation = "corrupt"
        bad = probe.run_case(
            "S3C-1307", "on", 4, ["http://node1.invalid", "http://node2.invalid"],
            self.root / "restart-corrupt", workers=2, factory=lambda _: corrupt_fake,
            restart_hook=corrupt_on_restart,
        )
        self.assertEqual(bad["verdict"], "FAIL", bad)
        self.assertEqual(bad["sub_verdicts"]["pre_restart_inventory"], "PASS")
        self.assertEqual(bad["sub_verdicts"]["post_restart_inventory"], "FAIL")
        self.assertEqual(bad["cleanup"], "PASS")

        # Non-zero shell restart hook fails post_restart_inventory with RestartHookFailed.
        hook_fail_fake = VersionedS3()
        hook_fail = probe.run_case(
            "S3C-214", "on", 3, ["http://node1.invalid"],
            self.root / "restart-hook-fail", workers=2, factory=lambda _: hook_fail_fake,
            restart_hook="exit 7",
        )
        self.assertEqual(hook_fail["verdict"], "FAIL", hook_fail)
        self.assertEqual(hook_fail["sub_verdicts"]["post_restart_inventory"], "FAIL")
        self.assertEqual(hook_fail["post_restart_inventory"]["error_code"], "RestartHookFailed")
        self.assertEqual(hook_fail["cleanup"], "PASS")

    def test_issue_9991_proportional_bulk_delete_lock_windowing_bounds_and_order(self):
        # rustfs/rustfs#9991 Round-4: proportional 32..96-key lock windows for healthy
        # single-pool and multi-pool DeleteObjects batches.
        self.assertEqual(probe.compute_bulk_delete_lock_window_size(16, pool_count=2), 16)
        self.assertEqual(probe.compute_bulk_delete_lock_window_size(128, pool_count=1, writer_concurrency=4), 32)
        self.assertEqual(probe.compute_bulk_delete_lock_window_size(256, pool_count=2, writer_concurrency=4), 64)
        self.assertEqual(probe.compute_bulk_delete_lock_window_size(1000, pool_count=3, writer_concurrency=4), 96)
        self.assertEqual(probe.compute_bulk_delete_lock_window_size(1000, pool_count=4, writer_concurrency=64), 32)

        for pool_count in (1, 2, 3, 4):
            for batch_size in (32, 33, 64, 96, 97, 100, 128, 256, 500, 1000):
                with self.subTest(pool_count=pool_count, batch_size=batch_size):
                    objects = [{"Key": f"target/{idx:04d}"} for idx in range(batch_size)]
                    windows = probe.partition_bulk_delete_lock_windows(
                        objects, pool_count=pool_count, writer_concurrency=8,
                    )
                    sizes = [len(window) for window in windows]
                    self.assertTrue(all(32 <= size <= 96 for size in sizes), sizes)
                    self.assertEqual([entry for window in windows for entry in window], objects)

        for bad_count in (0, 1001, -1):
            with self.assertRaises(probe.RequestFailure):
                probe.compute_bulk_delete_lock_window_size(bad_count, pool_count=2)

    def test_issue_9991_concurrent_writers_post_expansion_zero_http_503_gate(self):
        # Healthy concurrent PutObject writers + DeleteObjects across multi-pool endpoints
        # must record zero HTTP 503 and zero ServiceUnavailable entry errors.
        fake = VersionedS3()
        ok = probe.run_case(
            "S3C-1309", "on", 32,
            ["http://pool0-node1.invalid", "http://pool1-node1.invalid"],
            self.root / "9991-zero-503-ok", workers=4, factory=lambda _: fake,
        )
        summary = probe.verify_zero_http_503_result(ok)
        self.assertEqual(summary["verdict"], "PASS")
        self.assertEqual(summary["http_503_responses"], 0)
        self.assertEqual(summary["service_unavailable_entries"], 0)
        self.assertEqual(summary["load_workers"], 4)

        # Injected HTTP 503 on either DeleteObjects or concurrent PutObject writers must fail loudly.
        for mutation, expected_code in (("http503", "UnexpectedHttp503UnderBulkDelete"), ("overlap-503", "ConcurrentWriterHttp503")):
            with self.subTest(mutation=mutation):
                bad_fake = VersionedS3(mutation)
                bad = probe.run_case(
                    "S3C-1307", "on", 16,
                    ["http://pool0-node1.invalid", "http://pool1-node1.invalid"],
                    self.root / f"9991-{mutation}", workers=2, factory=lambda _: bad_fake,
                )
                with self.assertRaises(probe.RequestFailure) as err:
                    probe.verify_zero_http_503_result(bad)
                self.assertEqual(err.exception.code, expected_code)


if __name__ == "__main__":
    unittest.main()
