#!/usr/bin/env python3
"""Run bounded bulk-delete regressions on an already deployed S3 cluster.

The caller owns the environment lock. Only fresh, receipt-owned buckets are used.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import datetime
import hashlib
import itertools
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit

try:
    from .performance_s3 import Session, RequestFailure, RETRYABLE, abort_uploads, prepare, read_state, save
    from .s3_bulk_delete_keys import KEY_SHAPES, long_key_bytes, make_keys
except ImportError:
    from performance_s3 import Session, RequestFailure, RETRYABLE, abort_uploads, prepare, read_state, save
    from s3_bulk_delete_keys import KEY_SHAPES, long_key_bytes, make_keys

GROUPS = {
    "S3C-213": "batch",
    "S3C-214": "duplicates",
    "S3C-215": "mixed-duplicate-explicit",
    "S3C-216": "dir-null-orders",
    "S3C-1306": "get-load",
    "S3C-1307": "put-delete",
    "S3C-1308": "charset-dir-fallback",
    "S3C-1309": "tail-window-contention",
    "S3C-1310": "suspended-null-under-v2",
    "S3C-1311": "explicit-delete-get-p99",
}
DEFAULT_GROUPS = ("S3C-213", "S3C-214", "S3C-1306", "S3C-1307")
PUT_LOAD_CASES = ("S3C-1307", "S3C-1308", "S3C-1309", "S3C-1310")
GET_LOAD_CASES = ("S3C-1306", "S3C-1311")
PUT_TARGET_MODES = ("hot", "tail", "hot-and-tail")
EXTENDED_KEY_SHAPE_WRITE_CASES = ("S3C-1307", "S3C-1308", "S3C-1309")
MODES = ("off", "on", "suspended")
DELETE_OBJECTS_LIMIT = 1000
MIN_LOCK_WINDOW_KEYS = 32
MAX_LOCK_WINDOW_KEYS = 96
REPEATED_KEY_ENTRIES = 16
DEFAULT_BATCH_SIZES = {
    "S3C-213": (1, 32, 128, 500, DELETE_OBJECTS_LIMIT),
    "S3C-214": (32,),
    "S3C-215": (32,),
    "S3C-216": (2,),
    "S3C-1306": (DELETE_OBJECTS_LIMIT,),
    "S3C-1307": (128,),
    "S3C-1308": (128,),
    "S3C-1309": (128,),
    "S3C-1310": (128,),
    "S3C-1311": (DELETE_OBJECTS_LIMIT,),
}
PAYLOAD = (b"bulk-delete-regression\n" * 8192)[:131072]
V1_PAYLOAD = (b"bulk-delete-v1-payload\n" * 8192)[:131072]
V2_PAYLOAD = (b"bulk-delete-v2-payload\n" * 8192)[:131072]
CONTROL = "control/immutable"
WARMUP_KEY = "warmup/probe"
P99_RATIO_FLOOR_MS = 25.0


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def require(ok, code):
    if not ok:
        raise RequestFailure(code)


def compute_bulk_delete_lock_window_size(batch_size, *, pool_count=1, writer_concurrency=1):
    """Compute a proportional bulk-delete lock-window size in [32, 96] keys (rustfs/rustfs#9991)."""
    require(type(batch_size) is int and 1 <= batch_size <= DELETE_OBJECTS_LIMIT, "InvalidDeleteBatchSize")
    require(type(pool_count) is int and pool_count >= 1, "InvalidPoolCount")
    require(type(writer_concurrency) is int and writer_concurrency >= 1, "InvalidWriterConcurrency")
    if batch_size <= MIN_LOCK_WINDOW_KEYS:
        return batch_size
    pool_scaled = min(MAX_LOCK_WINDOW_KEYS, MIN_LOCK_WINDOW_KEYS * pool_count)
    if writer_concurrency > 16:
        scaled = max(MIN_LOCK_WINDOW_KEYS, (pool_scaled * 16) // writer_concurrency)
    else:
        scaled = pool_scaled
    return max(MIN_LOCK_WINDOW_KEYS, min(MAX_LOCK_WINDOW_KEYS, batch_size, scaled))


def partition_bulk_delete_lock_windows(objects, *, pool_count=1, writer_concurrency=1):
    """Partition a DeleteObjects batch into proportional 32..96-key lock windows (rustfs/rustfs#9991)."""
    require(isinstance(objects, (list, tuple)) and 0 < len(objects) <= DELETE_OBJECTS_LIMIT, "InvalidDeleteBatchSize")
    window_size = compute_bulk_delete_lock_window_size(
        len(objects),
        pool_count=pool_count,
        writer_concurrency=writer_concurrency,
    )
    windows = [list(objects[idx: idx + window_size]) for idx in range(0, len(objects), window_size)]
    if len(objects) >= MIN_LOCK_WINDOW_KEYS and len(windows) >= 2 and len(windows[-1]) < MIN_LOCK_WINDOW_KEYS:
        combined = windows[-2] + windows[-1]
        if len(combined) <= MAX_LOCK_WINDOW_KEYS:
            windows[-2:] = [combined]
        else:
            midpoint = (len(combined) + 1) // 2
            windows[-2:] = [combined[:midpoint], combined[midpoint:]]
    return windows


def verify_zero_http_503_result(result):
    """Assert zero HTTP 503 / ServiceUnavailable failures across bulk delete and concurrent writers."""
    require(isinstance(result, dict), "InvalidBulkDeleteResult")
    for worker_row in result.get("load", ()):
        codes = worker_row.get("error_codes", ())
        require(
            worker_row.get("failures", 0) == 0
            and not any("ServiceUnavailable" in str(code) or "503" in str(code) for code in codes),
            "ConcurrentWriterHttp503",
        )
    require(result.get("http_503_responses", 0) == 0, "UnexpectedHttp503UnderBulkDelete")
    require(result.get("service_unavailable_entries", 0) == 0, "UnexpectedServiceUnavailableEntry")
    require(result.get("verdict") == "PASS", result.get("error_code") or "BulkDeleteRegressionFailed")
    return {
        "verdict": result["verdict"],
        "http_503_responses": result.get("http_503_responses", 0),
        "service_unavailable_entries": result.get("service_unavailable_entries", 0),
        "load_workers": len(result.get("load", ())),
    }


def credentials():
    explicit = bool(os.environ.get("RUSTFS_ACCESS_KEY") or os.environ.get("RUSTFS_SECRET_KEY"))
    access = os.environ.get("RUSTFS_ACCESS_KEY" if explicit else "AWS_ACCESS_KEY_ID")
    secret = os.environ.get("RUSTFS_SECRET_KEY" if explicit else "AWS_SECRET_ACCESS_KEY")
    require(access and secret, "MissingS3Credentials")
    token = os.environ.get("RUSTFS_SESSION_TOKEN" if explicit else "AWS_SESSION_TOKEN") or None
    return access, secret, token


class Requests(Session):
    read_timeout = 10

    def __init__(self, endpoint, events, budget, phase, factory=None, *, read_timeout=None):
        super().__init__(endpoint, events, budget, factory)
        if read_timeout is not None:
            self.read_timeout = read_timeout
        self.phase = phase
        self.window = None
        self.worker = None
        self.pending_read = None
        self.delete_http_status = None
        self.delete_entries = None
        self.delete_acknowledgments = []

    def record_response(self, operation, response, code=None):
        if operation == "delete_objects":
            metadata = response.get("ResponseMetadata")
            self.delete_http_status = metadata.get("HTTPStatusCode") if isinstance(metadata, dict) else None
        super().record_response(operation, response, code)

    def client(self, remaining):
        import boto3
        from botocore.config import Config
        access, secret, token = credentials()
        return boto3.client(
            "s3", endpoint_url=self.endpoint,
            region_name=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"),
            aws_access_key_id=access, aws_secret_access_key=secret, aws_session_token=token,
            config=Config(s3={"addressing_style": "path"}, proxies={},
                          connect_timeout=min(3, remaining), read_timeout=min(self.read_timeout, remaining),
                          retries={"total_max_attempts": 1}),
        )

    def emit(self, **record):
        super().emit(phase=self.phase, **record)

    def invoke(self, operation, **arguments):
        # Measure SDK calls after client construction and before response
        # logging. A streamed GET stays active until read_exact consumes it.
        if self.phase == "delete" and operation == "delete_objects":
            if self.window:
                self.window.begin_delete(self.deadline)
            self.delete_started_at = now()
            started = time.monotonic()
            try:
                return super().invoke(operation, **arguments)
            finally:
                self.delete_finished_monotonic = time.monotonic()
                self.delete_finished_at = now()
                self.delete_seconds = self.delete_finished_monotonic - started
                if self.window:
                    self.window.finish_delete()
        if self.window is None:
            return super().invoke(operation, **arguments)
        started = self.window.begin_request(self.worker)
        try:
            response = super().invoke(operation, **arguments)
        except BaseException:
            self.finish_load_request(started, False)
            raise
        if operation == "get_object":
            self.pending_read = started
        else:
            self.finish_load_request(started, True)
        return response

    def finish_load_request(self, started, success):
        overlap = self.window.finish_request(self.worker, started, success)
        if overlap is not None:
            self.emit(kind="load_overlap", worker=self.worker, success=success, **overlap)

    def finish_read(self, success):
        if self.pending_read is not None:
            started, self.pending_read = self.pending_read, None
            self.finish_load_request(started, success)

    def call(self, operation, **arguments):
        started = time.monotonic()
        code = None
        try:
            require(started < self.deadline, "PhaseDeadlineExceeded")
            return super().call(operation, **arguments)
        except RequestFailure as exc:
            code = exc.code
            raise
        finally:
            self.emit(kind="operation_time", operation=operation,
                      seconds=round(time.monotonic() - started, 6), error_code=code)


def delete_once(session, bucket, objects):
    require(0 < len(objects) <= DELETE_OBJECTS_LIMIT, "InvalidDeleteBatchSize")
    response = session.call("delete_objects", Bucket=bucket,
                            Delete={"Objects": objects, "Quiet": False})
    deleted, errors = response.get("Deleted", []), response.get("Errors", [])
    require(isinstance(deleted, list) and isinstance(errors, list), "InvalidDeleteResponse")
    rows = deleted + errors
    require(all(isinstance(row, dict) and isinstance(row.get("Key"), str) for row in rows)
            and all(isinstance(row.get("Code"), str) for row in errors), "InvalidDeleteResponse")
    # Count request entries by exact (Key, VersionId) tuple, preserving duplicates
    # and distinguishing versionless rows from explicit-version rows in mixed batches.
    identity = lambda row: (row["Key"], row.get("VersionId"))
    complete = Counter(map(identity, rows)) == Counter(map(identity, objects))
    retained = [{k: row[k] for k in ("Key", "VersionId", "Code") if k in row} for row in errors]
    acknowledgments = [{k: row[k] for k in ("Key", "VersionId", "DeleteMarker", "DeleteMarkerVersionId") if k in row}
                       for row in deleted]
    session.delete_acknowledgments = acknowledgments
    session.delete_entries = {"deleted_count": len(deleted), "error_count": len(errors), "complete": complete}
    session.emit(kind="delete_response", requested_entries=len(objects),
                 distinct_keys=len({obj["Key"] for obj in objects}), errors=retained,
                 deleted=acknowledgments, complete=complete)
    require(complete, "IncompleteDeleteResponse")
    return retained


def listed(session, bucket, versions=False, prefix="", stats=None, *, distinguish_markers=False):
    result, seen, objects_seen, pagination = [], set(), set(), {}
    while True:
        operation = "list_object_versions" if versions else "list_objects_v2"
        response = session.call(operation, Bucket=bucket, Prefix=prefix, MaxKeys=1000, **pagination)
        if stats is not None:
            stats["pages"] += 1
        rows = []
        for field in (("Versions", "DeleteMarkers") if versions else ("Contents",)):
            page = response.get(field, [])
            require(isinstance(page, list) and all(isinstance(row, dict)
                    and isinstance(row.get("Key"), str)
                    and (not versions or isinstance(row.get("VersionId"), str) and row["VersionId"])
                    for row in page), "InvalidListResponse")
            for row in page:
                entry = {"Key": row["Key"]}
                if versions:
                    entry["VersionId"] = row["VersionId"]
                    if distinguish_markers:
                        entry["DeleteMarker"] = field == "DeleteMarkers"
                rows.append(entry)
        identities = [(row["Key"], row.get("VersionId"), row.get("DeleteMarker"))
                      if distinguish_markers else (row["Key"], row.get("VersionId")) for row in rows]
        require(len(set(identities)) == len(identities) and not objects_seen.intersection(identities),
                "DuplicateListEntry")
        objects_seen.update(identities)
        result.extend(rows)
        if not response.get("IsTruncated"):
            return result
        if versions:
            marker = response.get("NextKeyMarker")
            pagination = {"KeyMarker": marker}
            if response.get("NextVersionIdMarker"):
                pagination["VersionIdMarker"] = response["NextVersionIdMarker"]
        else:
            marker = response.get("NextContinuationToken")
            pagination = {"ContinuationToken": marker}
        token = tuple(sorted(pagination.items()))
        require(rows and isinstance(marker, str) and marker and token not in seen, "InvalidListPagination")
        seen.add(token)


def duplicate_marker_view(session, bucket, key, acknowledgments, mode, allow_null_replacement=False,
                          *, require_single_marker=False):
    receipts = [row for row in acknowledgments if row["Key"] == key and row.get("VersionId") is None]
    require(receipts, "MissingDeleteMarkerReceipt")
    reported = set()
    for receipt in receipts:
        marker_id = receipt.get("DeleteMarkerVersionId")
        require(receipt.get("DeleteMarker") is True and isinstance(marker_id, str) and marker_id
                and (marker_id == "null") == (mode == "suspended"), "InvalidDeleteMarkerReceipt")
        reported.add(marker_id)
    if require_single_marker:
        require(len(reported) == 1, "MultipleDeleteMarkersCreated")
    versions = listed(session, bucket, versions=True, prefix=key, distinguish_markers=True)
    markers = {row["VersionId"] for row in versions if row["Key"] == key and row["DeleteMarker"]}
    missing = reported - markers
    outcome = "listed" if not missing else "missing"
    if missing == {"null"} and allow_null_replacement and any(
            row["Key"] == key and row["VersionId"] == "null" and not row["DeleteMarker"] for row in versions):
        # A concurrent PUT can occupy the same null-version slot. The final
        # data version is consistent with replacement, without proving that
        # the marker was ever visible to this observer.
        outcome = "null_data_after_overlap"
    return {"endpoint": session.endpoint, "outcome": outcome, "receipt_count": len(receipts),
            "reported_marker_ids": sorted(reported), "listed_marker_ids": sorted(markers),
            "unlisted_marker_ids": sorted(missing)}


def read_exact(session, bucket, key, payload, version=None):
    arguments = {"Bucket": bucket, "Key": key}
    if version is not None:
        arguments["VersionId"] = version
    response = session.call("get_object", **arguments)
    body, success = None, False
    try:
        body = response["Body"]
        actual = body.read(len(payload) + 1)
        require(actual == payload, "ReadIntegrityMismatch")
        success = True
    finally:
        try:
            session.finish_read(success)
        finally:
            if body is not None:
                body.close()
    session.emit(kind="read_integrity", key=key, version_id=version,
                 sha256=hashlib.sha256(actual).hexdigest())


def absent(session, bucket, key, version=None):
    arguments = {"Bucket": bucket, "Key": key}
    if version is not None:
        arguments["VersionId"] = version
    try:
        session.call("head_object", **arguments)
    except RequestFailure as exc:
        if exc.code in ("404", "NoSuchKey", "NoSuchVersion", "NotFound"):
            return
        raise
    raise RequestFailure("DeletedKeyStillReadable")


def cleanup_timed_out_versions(session, bucket, pending):
    # A lost response can follow a partial commit. Only retry still-listed
    # versions from this cleanup batch, including exact delete-marker IDs.
    submitted = {(obj["Key"], obj["VersionId"]) for obj in pending}
    for obj in listed(session, bucket, versions=True):
        if (obj["Key"], obj["VersionId"]) in submitted:
            session.call("delete_object", Bucket=bucket, **obj)


def cleanup_bucket(session, state, result, delete_session=None):
    receipt = read_state(state)
    require(receipt.get("created") is True and receipt.get("endpoint") == session.endpoint,
            "UnownedCleanupReceipt")
    bucket = receipt["bucket"]
    receipt.update(cleanup="FAIL", cleanup_in_progress=True,
                   cleanup_error_entries=receipt.get("cleanup_error_entries", 0),
                   cleanup_had_errors=receipt.get("cleanup_had_errors", False))
    save(state, receipt)
    try:
        abort_uploads(session, bucket)
        raw_objects = listed(session, bucket, versions=True, distinguish_markers=True)
        seen_pairs = set()
        objects = []
        for row in raw_objects:
            pair = (row["Key"], row["VersionId"])
            if pair not in seen_pairs:
                seen_pairs.add(pair)
                objects.append({"Key": row["Key"], "VersionId": row["VersionId"]})
        for offset in range(0, len(objects), 1000):
            pending = objects[offset:offset + 1000]
            for attempt in range(3):
                try:
                    errors = delete_once(delete_session or session, bucket, pending)
                except RequestFailure as exc:
                    if exc.code not in {"ReadTimeoutError", "RequestTimeout"}:
                        raise
                    receipt.update(cleanup_had_errors=True, cleanup_bulk_error_code=exc.code,
                                   cleanup_error_code=exc.code)
                    save(state, receipt)
                    cleanup_timed_out_versions(session, bucket, pending)
                    break
                receipt["cleanup_error_entries"] += len(errors)
                receipt["cleanup_had_errors"] |= bool(errors)
                save(state, receipt)
                if not errors:
                    break
                if any(row["Code"] not in RETRYABLE for row in errors) or attempt == 2:
                    raise RequestFailure("CleanupDeleteFailed")
                pending = [{key: row[key] for key in ("Key", "VersionId")} for row in errors]
            else:
                raise RequestFailure("CleanupDeleteFailed")
        remaining = listed(session, bucket, versions=True)
        visible = listed(session, bucket)
        receipt.update(remaining_versions=len(remaining), remaining_objects=len(visible))
        require(not remaining and not visible, "CleanupResidue")
        session.call("delete_bucket", Bucket=bucket)
        receipt["cleanup"] = "PASS"
    except Exception as exc:
        receipt.update(cleanup_had_errors=True, cleanup_error_code=getattr(exc, "code", type(exc).__name__))
    finally:
        receipt["cleanup_in_progress"] = False
        save(state, receipt)
        result.update({key: receipt[key] for key in ("cleanup", "cleanup_had_errors", "cleanup_error_entries")})
        for field in ("cleanup_error_code", "cleanup_bulk_error_code"):
            if field in receipt:
                result[field] = receipt[field]
        result["remaining_versions"] = receipt.get("remaining_versions")
        result["remaining_objects"] = receipt.get("remaining_objects")


class LoadWindow:
    """Measure client operation overlap, excluding warmup and scheduling gaps."""

    def __init__(self, workers, worker_groups=None):
        self.condition = threading.Condition()
        self.workers = workers
        if worker_groups is None:
            self.worker_group = {index: "default" for index in range(workers)}
        elif isinstance(worker_groups, dict):
            self.worker_group = dict(worker_groups)
        else:
            self.worker_group = {index: group for index, group in enumerate(worker_groups)}
        require(len(self.worker_group) == workers, "InvalidWorkerGroups")
        self.groups = sorted(set(self.worker_group.values()))
        self.group_sizes = Counter(self.worker_group.values())
        self.active = set()
        self.finished_workers = 0
        self.finished_by_group = Counter()
        self.started = None
        self.finished = None
        self.overlapping_latencies_ms = []
        self.results = [{"post_warmup_requests": 0, "overlapping_requests": 0,
                         "overlapping_successes": 0, "target_group": self.worker_group[index]}
                        for index in range(workers)]

    def _all_groups_active(self):
        if not self.groups:
            return False
        active_groups = {self.worker_group[worker] for worker in self.active}
        return all(group in active_groups for group in self.groups)

    def _any_group_exhausted(self):
        return any(self.finished_by_group[group] >= self.group_sizes[group] for group in self.groups)

    def begin_request(self, worker):
        with self.condition:
            started = time.monotonic()
            self.active.add(worker)
            self.results[worker]["post_warmup_requests"] += 1
            self.condition.notify_all()
            return started

    def finish_request(self, worker, started, success):
        finished = time.monotonic()
        with self.condition:
            self.active.remove(worker)
            if self.started is None:
                return None
            overlap = min(finished, self.finished if self.finished is not None else finished) - max(started, self.started)
            if overlap > 0:
                span = {"started_monotonic": started, "finished_monotonic": finished, "overlap_seconds": overlap}
                self.results[worker]["overlapping_requests"] += 1
                self.results[worker]["overlapping_successes"] += int(success)
                if success:
                    self.overlapping_latencies_ms.append(round((finished - started) * 1000.0, 3))
                self.results[worker].setdefault("first_overlap", {**span, "success": success})
                return span
        return None

    def finish_worker(self, worker=None):
        with self.condition:
            self.finished_workers += 1
            if worker is not None and worker in self.worker_group:
                self.finished_by_group[self.worker_group[worker]] += 1
            elif len(self.groups) == 1:
                self.finished_by_group[self.groups[0]] = self.finished_workers
            self.condition.notify_all()

    def begin_delete(self, deadline):
        with self.condition:
            self.condition.wait_for(
                lambda: self._all_groups_active() or self._any_group_exhausted(),
                timeout=max(0, deadline - time.monotonic()),
            )
            require(self._all_groups_active() and time.monotonic() < deadline, "LoadNotActive")
            self.started = time.monotonic()

    def finish_delete(self):
        with self.condition:
            self.finished = time.monotonic()


def load_worker(session, bucket, key, write, stop, ready, release, rounds, window, worker, *, warmup_key=None):
    result = {"successes": 0, "failures": 0, "first_success": False,
              "started_at": now(), "error_codes": []}
    target_keys = (key,) if isinstance(key, str) else tuple(key)
    try:
        for index in itertools.count() if rounds is None else range(rounds):
            if stop.is_set() or time.monotonic() >= session.deadline:
                break
            try:
                if index:
                    session.window, session.worker = window, worker
                active_key = warmup_key if (index == 0 and warmup_key is not None) else target_keys[(worker + index) % len(target_keys)]
                if write:
                    session.call("put_object", Bucket=bucket, Key=active_key, Body=PAYLOAD)
                else:
                    read_exact(session, bucket, active_key, PAYLOAD)
                result["successes"] += 1
                result["first_success"] = True
                ready.set()
                if index == 0:
                    release.wait(max(0, session.deadline - time.monotonic()))
            except Exception as exc:
                result["failures"] += 1
                if len(result["error_codes"]) < 5:
                    result["error_codes"].append(getattr(exc, "code", type(exc).__name__))
                break
            finally:
                # Covers malformed responses or diagnostics failures before
                # read_exact can close a successfully opened response body.
                session.finish_read(False)
            # Start post-warmup activity immediately after release. A warmup
            # success does not establish that any load overlapped the delete.
            if index:
                stop.wait(0.01)
    finally:
        result["finished_at"] = now()
        result.update(window.results[worker])
        window.finish_worker(worker)
    return result


def select_tail_keys(keys, hot_key):
    candidates = [key for key in keys if key != hot_key and not key.endswith("/")]
    if not candidates:
        return [hot_key]
    if len(keys) >= 985:
        return [key for key in keys[950:985] if key != hot_key and not key.endswith("/")] or candidates[-35:]
    if len(keys) >= 128:
        return [key for key in keys[112:128] if key != hot_key and not key.endswith("/")] or candidates[-16:]
    tail_count = max(1, min(len(candidates), len(keys) // 4))
    return candidates[-tail_count:]


def case_keys(case_id, count, key_shape, key_bytes):
    if case_id == "S3C-216":
        return ["target/dir/", "target/dir/child", "target/dir2/", "target/dir2/child"]
    if case_id == "S3C-1308" and key_shape == "short":
        if count == 0:
            return []
        if count == 1:
            return ["target/dir/"]
        return ["target/dir/", "target/dir/Upper0001", *(f"target/Upper{index:04d}" for index in range(2, count))]
    return make_keys(count, key_shape, key_bytes)


def percentile(ordered, pct):
    require(bool(ordered), "NoLatencySamples")
    if len(ordered) == 1:
        return round(ordered[0], 3)
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    weight = rank - low
    return round(ordered[low] * (1.0 - weight) + ordered[high] * weight, 3)


def latency_summary(samples_ms):
    ordered = sorted(samples_ms)
    if not ordered:
        return {"count": 0, "p50_ms": None, "p95_ms": None, "p99_ms": None, "max_ms": None}
    return {
        "count": len(ordered),
        "p50_ms": percentile(ordered, 50),
        "p95_ms": percentile(ordered, 95),
        "p99_ms": percentile(ordered, 99),
        "max_ms": round(ordered[-1], 3),
    }


def run_restart_hook(restart_hook, bucket, case_id, endpoints):
    started = time.monotonic()
    if callable(restart_hook):
        restart_hook()
        return {"executed": True, "returncode": 0, "seconds": round(time.monotonic() - started, 3)}
    env = {
        **os.environ,
        "RUSTFS_TEST_BUCKET": bucket,
        "RUSTFS_TEST_CASE": case_id,
        "RUSTFS_TEST_ENDPOINTS": ",".join(endpoints),
    }
    completed = subprocess.run(restart_hook, shell=True, env=env, capture_output=True, text=True, check=False)
    summary = {"executed": True, "returncode": completed.returncode,
               "seconds": round(time.monotonic() - started, 3)}
    if completed.returncode != 0:
        summary["stderr"] = (completed.stderr or "")[-1000:]
        raise RequestFailure("RestartHookFailed")
    return summary


def check_at_most_one_null_entry(versions, keys):
    null_counts = Counter(row["Key"] for row in versions if row.get("VersionId") == "null")
    offenders = {key: count for key, count in null_counts.items() if key in keys and count > 1}
    require(not offenders, "DuplicateNullVersionEntry")
    return {key: null_counts.get(key, 0) for key in keys if null_counts.get(key, 0) > 0}


def target_view(session, bucket, expected=None, sdk_finished=None):
    """Measure one complete recursive LIST of target/, separately from mutation time."""
    started = time.monotonic()
    view = {"endpoint": session.endpoint, "started_at": now(), "pages": 0}
    try:
        keys = [row["Key"] for row in listed(session, bucket, prefix="target/", stats=view)]
        view.update(visible=len(keys), first_key=keys[0] if keys else None, last_key=keys[-1] if keys else None)
        if expected is not None:
            view["matches_manifest"] = set(keys) == expected
    except RequestFailure as exc:
        view["error_code"] = exc.code
    finally:
        finished = time.monotonic()
        view.update(finished_at=now(), seconds=round(finished - started, 6))
        if sdk_finished is not None:
            view.update(start_after_sdk_seconds=round(started - sdk_finished, 6),
                        end_after_sdk_seconds=round(finished - sdk_finished, 6))
    return view


def run_case(case_id, mode, count, endpoints, directory, workers=32, factory=None,
             prepare_budget=300, request_budget=60, load_budget=30, cleanup_budget=180, *,
             profile="compatibility", key_shape="short", observation_budget=180, key_bytes=None,
             put_targets="hot", restart_hook=None, max_get_p99_ratio=5.0, max_get_p99_ms=500.0):
    require(profile in ("compatibility", "client-10s") and 0 < observation_budget < float("inf"), "InvalidObservationProfile")
    require(put_targets in PUT_TARGET_MODES, "InvalidPutTargets")
    effective_profile = "client-10s" if case_id in ("S3C-1308", "S3C-1311") else profile
    effective_mode = "suspended" if case_id == "S3C-1310" else mode
    effective_put_targets = "hot-and-tail" if (case_id == "S3C-1309" and put_targets == "hot") else put_targets
    keys = case_keys(case_id, count, key_shape, key_bytes)
    require(bool(keys), "InvalidDeleteBatchSize")
    non_dir_keys = [key for key in keys if not key.endswith("/")]
    hot_key = non_dir_keys[0] if non_dir_keys else keys[0]
    tail_keys = select_tail_keys(keys, hot_key) if case_id in PUT_LOAD_CASES else []
    observed = case_id in ("S3C-213", "S3C-1306")
    extended = observed and effective_profile == "compatibility"
    write_loaded = case_id in PUT_LOAD_CASES
    read_loaded = case_id in GET_LOAD_CASES
    loaded = write_loaded or read_loaded
    directory.mkdir(parents=True, exist_ok=False)
    case_started = time.monotonic()
    state, events = directory / "bucket.s3.json", directory / "s3-events.jsonl"
    result = {
        "case_id": case_id,
        "mode": effective_mode,
        "batch_size": count,
        "endpoints": endpoints,
        "verdict": "RUNNING",
        "recovery": "NOT_RUN",
        "cleanup": "NOT_RUN",
        "started_at": now(),
        "phases": [],
        "profile": effective_profile,
        "key_shape": key_shape,
        "key_bytes": len(keys[0].encode("utf-8")),
        "put_targets": effective_put_targets if write_loaded else None,
        "observation_budget_seconds": observation_budget,
        "key_shape_stats": {
            "min_utf8_bytes": min(len(key.encode()) for key in keys),
            "max_utf8_bytes": max(len(key.encode()) for key in keys),
            "min_components": min(key.count("/") + 1 for key in keys),
            "max_components": max(key.count("/") + 1 for key in keys),
        },
        "physical_completion": "not_measured",
        "sub_verdicts": {
            "delete_latency": "NOT_RUN",
            "overlapping_puts": "NOT_RUN",
            "pre_restart_inventory": "NOT_RUN",
            "post_restart_inventory": "NOT_RUN",
            "cleanup": "NOT_RUN",
        },
    }
    save(directory / "result.json", result)
    phase, phase_started = "prepare", time.monotonic()
    stop, release = threading.Event(), threading.Event()
    worker_groups = None
    if write_loaded:
        if effective_put_targets == "hot-and-tail":
            require(workers >= 2, "InvalidArguments")
            hot_workers = workers // 2
            worker_groups = ["hot" if index < hot_workers else "tail" for index in range(workers)]
        else:
            worker_groups = [effective_put_targets] * workers
    window = LoadWindow(workers, worker_groups=worker_groups)
    futures, pool = [], None
    deadlines = {}
    def session(endpoint, phase_name, budget, read_timeout=None):
        requests = Requests(endpoint, events, budget, phase_name, factory, read_timeout=read_timeout)
        requests.deadline = deadlines.setdefault(phase_name, requests.deadline)
        return requests
    def transition(name):
        nonlocal phase, phase_started
        result["phases"].append({"phase": phase, "seconds": round(time.monotonic() - phase_started, 3)})
        phase, phase_started = name, time.monotonic()
    def endpoint_views(phase_name, budget, deadline=None):
        def read(endpoint):
            check = session(endpoint, phase_name, budget)
            if deadline is not None:
                check.deadline = min(check.deadline, deadline)
            return target_view(check, bucket, sdk_finished=getattr(deletion, "delete_finished_monotonic", None))
        with ThreadPoolExecutor(max_workers=len(endpoints)) as readers:
            return list(readers.map(read, endpoints))
    def failed(exc, failure_phase):
        if failure_phase != "recovery":
            result["primary_verdict"] = "FAIL"
        result.setdefault("failure_phase", failure_phase)
        result.setdefault("error_code", getattr(exc, "code", type(exc).__name__))
        result.setdefault("failures", []).append({"phase": failure_phase,
            "error_code": getattr(exc, "code", type(exc).__name__)})
    try:
        setup = session(endpoints[0], phase, prepare_budget)
        bucket = prepare(setup, state, "s3-bulk-regression")["bucket"]
        result["bucket"] = bucket
        history = {}
        seeded_versions = {}
        mixed_v1 = None
        mixed_v2 = None
        suspended_v2_keys = {}
        if case_id == "S3C-1310":
            # Build [older null DeleteMarker -> newer UUID v2 -> Suspended] before overlapping PUTs.
            setup.call("put_bucket_versioning", Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
            setup.call("put_bucket_versioning", Bucket=bucket, VersioningConfiguration={"Status": "Suspended"})
            v2_targets = [hot_key]
            if len(non_dir_keys) >= 2:
                v2_targets.append(non_dir_keys[1])
            for key in v2_targets:
                setup.call("delete_object", Bucket=bucket, Key=key)
            setup.call("put_bucket_versioning", Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
            for key in v2_targets:
                response = setup.call("put_object", Bucket=bucket, Key=key, Body=V2_PAYLOAD)
                require(response.get("VersionId") not in (None, "", "null"), "MissingHistoricalVersion")
                suspended_v2_keys[key] = response["VersionId"]
                history[key] = (response["VersionId"], V2_PAYLOAD)
            if len(non_dir_keys) >= 3 and non_dir_keys[-1] not in history:
                response = setup.call("put_object", Bucket=bucket, Key=non_dir_keys[-1], Body=PAYLOAD)
                require(response.get("VersionId") not in (None, "", "null"), "MissingHistoricalVersion")
                history[non_dir_keys[-1]] = (response["VersionId"], PAYLOAD)
            setup.call("put_bucket_versioning", Bucket=bucket, VersioningConfiguration={"Status": "Suspended"})
            for key in keys + [CONTROL, WARMUP_KEY]:
                if key in suspended_v2_keys:
                    continue
                body = b"" if key.endswith("/") else PAYLOAD
                setup.call("put_object", Bucket=bucket, Key=key, Body=body)
        elif case_id == "S3C-215":
            if effective_mode != "off":
                setup.call("put_bucket_versioning", Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
                first = setup.call("put_object", Bucket=bucket, Key=hot_key, Body=V1_PAYLOAD)
                second = setup.call("put_object", Bucket=bucket, Key=hot_key, Body=V2_PAYLOAD)
                mixed_v1 = first.get("VersionId")
                mixed_v2 = second.get("VersionId")
                require(mixed_v1 not in (None, "", "null") and mixed_v2 not in (None, "", "null")
                        and mixed_v1 != mixed_v2, "MissingHistoricalVersion")
                history[hot_key] = (mixed_v2, V2_PAYLOAD)
                if effective_mode == "suspended":
                    if len(non_dir_keys) >= 2 and non_dir_keys[-1] != hot_key:
                        hist = setup.call("put_object", Bucket=bucket, Key=non_dir_keys[-1], Body=PAYLOAD)
                        require(hist.get("VersionId") not in (None, "", "null"), "MissingHistoricalVersion")
                        history[non_dir_keys[-1]] = (hist["VersionId"], PAYLOAD)
                    setup.call("put_bucket_versioning", Bucket=bucket, VersioningConfiguration={"Status": "Suspended"})
            else:
                setup.call("put_object", Bucket=bucket, Key=hot_key, Body=V1_PAYLOAD)
                mixed_v1 = "null"
            for key in keys + [CONTROL]:
                if key == hot_key:
                    continue
                body = b"" if key.endswith("/") else PAYLOAD
                response = setup.call("put_object", Bucket=bucket, Key=key, Body=body)
                if effective_mode == "on" and key == non_dir_keys[-1] and key != hot_key:
                    require(response.get("VersionId") not in (None, "", "null"), "MissingHistoricalVersion")
                    history[key] = (response["VersionId"], PAYLOAD)
        else:
            if effective_mode != "off":
                setup.call("put_bucket_versioning", Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
            history_candidates = ()
            if non_dir_keys and case_id not in ("S3C-216", "S3C-1311"):
                history_candidates = tuple(dict.fromkeys((non_dir_keys[0], non_dir_keys[-1])))
            if effective_mode == "suspended":
                for key in history_candidates:
                    response = setup.call("put_object", Bucket=bucket, Key=key, Body=PAYLOAD)
                    require(response.get("VersionId") not in (None, "", "null"), "MissingHistoricalVersion")
                    history[key] = (response["VersionId"], PAYLOAD)
                setup.call("put_bucket_versioning", Bucket=bucket, VersioningConfiguration={"Status": "Suspended"})
            for key in keys + [CONTROL]:
                body = b"" if key.endswith("/") else PAYLOAD
                response = setup.call("put_object", Bucket=bucket, Key=key, Body=body)
                if case_id == "S3C-1311" and key in keys:
                    version_id = response.get("VersionId") if effective_mode != "off" else "null"
                    if not version_id:
                        version_id = "null"
                    seeded_versions[key] = version_id
                if effective_mode == "on" and key in history_candidates:
                    require(response.get("VersionId") not in (None, "", "null"), "MissingHistoricalVersion")
                    history[key] = (response["VersionId"], PAYLOAD)
        inventory_started = time.monotonic()
        inventory = result["seed_inventory"] = {"prefix": "target/", "started_at": now(), "views": []}
        manifest = set(keys)
        try:
            for endpoint in endpoints:
                view = target_view(session(endpoint, phase, prepare_budget), bucket, manifest)
                inventory["views"].append(view)
                if "error_code" in view:
                    raise RequestFailure(view["error_code"])
                require(view["matches_manifest"], "SeedInventoryMismatch")
        finally:
            inventory.update(finished_at=now(), seconds=round(time.monotonic() - inventory_started, 6))
        baseline_samples_ms = []
        if case_id == "S3C-1311":
            transition("baseline-load")
            baseline_rounds = max(2, min(8, count))
            baseline_deadline = time.monotonic() + min(2.0, max(0.5, load_budget / 4))
            def baseline_worker(index):
                endpoint = endpoints[index % len(endpoints)]
                reader = session(endpoint, "baseline-load", load_budget)
                local_samples = []
                for step in range(baseline_rounds):
                    if step > 0 and time.monotonic() >= baseline_deadline:
                        break
                    started_get = time.monotonic()
                    read_exact(reader, bucket, CONTROL, PAYLOAD)
                    local_samples.append(round((time.monotonic() - started_get) * 1000.0, 3))
                return local_samples
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="s3-baseline") as baseline_pool:
                for sample_batch in baseline_pool.map(baseline_worker, range(workers)):
                    baseline_samples_ms.extend(sample_batch)
        if case_id == "S3C-216":
            objects = [{"Key": "target/dir/"}, {"Key": "target/dir/", "VersionId": "null"}]
            second_dir_batch = [{"Key": "target/dir2/", "VersionId": "null"}, {"Key": "target/dir2/"}]
        elif case_id == "S3C-215":
            objects = ([{"Key": hot_key}] * REPEATED_KEY_ENTRIES
                       + [{"Key": hot_key, "VersionId": mixed_v1}]
                       + [{"Key": key} for key in keys if key != hot_key])
        elif case_id == "S3C-1311":
            objects = [{"Key": key, "VersionId": seeded_versions[key]} for key in keys]
        elif case_id in ("S3C-214", *PUT_LOAD_CASES):
            objects = [{"Key": hot_key}] * REPEATED_KEY_ENTRIES + [{"Key": key} for key in keys if key != hot_key]
            if case_id == "S3C-214":
                objects += [{"Key": "already-absent"}] * 2
        else:
            objects = [{"Key": key} for key in keys]
        put_target_keys = set()
        if write_loaded:
            if effective_put_targets in ("hot", "hot-and-tail"):
                put_target_keys.add(hot_key)
            if effective_put_targets in ("tail", "hot-and-tail"):
                put_target_keys.update(tail_keys)
        if loaded:
            transition("load-start")
            pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="s3-load")
            ready = []
            for index in range(workers):
                event = threading.Event()
                ready.append(event)
                endpoint = endpoints[index % len(endpoints)]
                worker_budget = load_budget + observation_budget if extended else load_budget
                if write_loaded:
                    group = window.worker_group[index]
                    target = hot_key if group == "hot" else tuple(tail_keys)
                    rounds = 32
                else:
                    target = CONTROL
                    rounds = None if extended else 4096
                worker_kwargs = {"warmup_key": WARMUP_KEY} if case_id == "S3C-1310" else {}
                futures.append(pool.submit(load_worker, session(endpoint, "load", worker_budget), bucket,
                                           target, write_loaded, stop, event, release,
                                           rounds, window, index, **worker_kwargs))
            deadline = time.monotonic() + min(10, load_budget)
            for event, future in zip(ready, futures):
                while not event.is_set() and not future.done() and time.monotonic() < deadline:
                    event.wait(min(0.01, max(0, deadline - time.monotonic())))
            require(all(event.is_set() and not future.done() for event, future in zip(ready, futures)),
                    "LoadNotReady")
        transition("delete")
        delete_read_timeout = observation_budget if extended else (10 if effective_profile == "client-10s" else None)
        deletion = session(endpoints[0], phase, observation_budget if extended else request_budget,
                           read_timeout=delete_read_timeout)
        if loaded:
            deletion.window = window
        distinct_count = 2 if case_id == "S3C-216" else len(keys)
        result.update(primary_verdict="PASS", requested_entries=len(objects), distinct_keys=distinct_count)
        release.set()
        delete_start = time.monotonic()
        observation = result["delete_observation"] = {
            "started_at": now(), "endpoint": endpoints[0], "read_timeout_seconds": deletion.read_timeout,
            "reference_timeout_seconds": 10, "sdk_response": "not_received", "logical_outcome": "unknown"}
        dir_null_orders = None
        try:
            errors = delete_once(deletion, bucket, objects)
            if case_id == "S3C-216":
                first_ack = list(deletion.delete_acknowledgments)
                first_entries = dict(deletion.delete_entries)
                second_errors = delete_once(deletion, bucket, second_dir_batch)
                second_ack = list(deletion.delete_acknowledgments)
                second_entries = dict(deletion.delete_entries)
                dir_null_orders = result["dir_null_orders"] = {
                    "versionless_first": {"deleted": first_ack, "errors": errors, "entries": first_entries},
                    "null_first": {"deleted": second_ack, "errors": second_errors, "entries": second_entries},
                }
                require(len(first_ack) == 2 and not errors and len(second_ack) == 2 and not second_errors,
                        "DeleteObjectErrors")
                errors = errors + second_errors
            observation.update(sdk_response="complete", logical_outcome="entry_errors" if errors else "acknowledged")
            result.update(delete_error_entries=len(errors), delete_errors=errors)
            if errors:
                failed(RequestFailure("DeleteObjectErrors"), phase)
        except RequestFailure as exc:
            observation["error_code"] = exc.code
            if not hasattr(deletion, "delete_started_at"):
                observation["sdk_response"] = "not_sent"
            elif deletion.delete_http_status is not None and deletion.delete_http_status >= 300:
                observation.update(sdk_response="http_error", logical_outcome="request_error")
            elif deletion.delete_entries is not None or exc.code in ("InvalidS3Response", "InvalidDeleteResponse", "IncompleteDeleteResponse"):
                observation["sdk_response"] = "incomplete"
            failed(exc, phase)
        finally:
            elapsed = getattr(deletion, "delete_seconds", None)
            observation.update(finished_at=now(), sdk_started_at=getattr(deletion, "delete_started_at", None),
                               sdk_finished_at=getattr(deletion, "delete_finished_at", None),
                               seconds=round(elapsed, 6) if elapsed is not None else None,
                               exceeded_reference_timeout=elapsed > 10 if elapsed is not None else None,
                               http_status=deletion.delete_http_status, entries=deletion.delete_entries)
        if effective_profile == "client-10s" and observation["logical_outcome"] == "acknowledged" and observation["exceeded_reference_timeout"]:
            failed(RequestFailure("DeleteLatencyExceeded"), phase)
        delete_ok = (observation["logical_outcome"] == "acknowledged"
                     and not (effective_profile == "client-10s" and observation["exceeded_reference_timeout"]))
        result["sub_verdicts"]["delete_latency"] = "PASS" if delete_ok else "FAIL"
        stop.set()
        if observed:
            transition("verify")
            # Capture the first post-response view before joining outstanding load requests.
            first_views = endpoint_views("first_visibility", request_budget)
            visibility = result["visibility_observation"] = {"prefix": "target/", "rounds": [first_views],
                                                              "first_all_absent_at": None}
        if pool:
            pool.shutdown(wait=True)
            pool = None
        result["load"] = [future.result() for future in futures]
        if loaded:
            by_group = {}
            for group in window.groups:
                members = [row for row in result["load"] if row.get("target_group") == group]
                by_group[group] = {
                    "overlapping_requests": sum(row["overlapping_requests"] for row in members),
                    "successful_requests": sum(row["overlapping_successes"] for row in members),
                    "successful_workers": sum(row["overlapping_successes"] > 0 for row in members),
                }
            result["load_overlap"] = {
                "delete_started_monotonic": window.started, "delete_finished_monotonic": window.finished,
                "overlapping_requests": sum(row["overlapping_requests"] for row in result["load"]),
                "successful_requests": sum(row["overlapping_successes"] for row in result["load"]),
                "successful_workers": sum(row["overlapping_successes"] > 0 for row in result["load"]),
                "by_target_group": by_group,
            }
            load_ok = True
            if not result["load_overlap"]["overlapping_requests"]:
                failed(RequestFailure("LoadDidNotOverlapDelete"), "load")
                load_ok = False
            elif not result["load_overlap"]["successful_requests"]:
                failed(RequestFailure("AllOverlappingLoadRequestsFailed"), "load")
                load_ok = False
            elif any(stats["overlapping_requests"] == 0 or stats["successful_requests"] == 0
                     for stats in by_group.values()):
                failed(RequestFailure("TargetGroupDidNotOverlapDelete"), "load")
                load_ok = False
            if any(row["failures"] or not row["first_success"] for row in result["load"]):
                failed(RequestFailure("LoadRequestFailed"), "load")
                load_ok = False
            if write_loaded:
                result["sub_verdicts"]["overlapping_puts"] = "PASS" if load_ok else "FAIL"
        elif any(row["failures"] or not row["first_success"] for row in result["load"]):
            failed(RequestFailure("LoadRequestFailed"), "load")
        if case_id == "S3C-1311":
            baseline_stats = latency_summary(baseline_samples_ms)
            overlapped_stats = latency_summary(window.overlapping_latencies_ms)
            p99_ratio = None
            if baseline_stats["p99_ms"] is not None and overlapped_stats["p99_ms"] is not None:
                p99_ratio = round(overlapped_stats["p99_ms"] / max(baseline_stats["p99_ms"], 1e-6), 4)
            result["get_latency_isolation"] = {
                "baseline": baseline_stats,
                "overlapped": overlapped_stats,
                "p99_ratio": p99_ratio,
                "max_p99_ratio": max_get_p99_ratio,
                "max_p99_ms": max_get_p99_ms,
            }
            if overlapped_stats["p99_ms"] is not None:
                exceeded_abs = overlapped_stats["p99_ms"] > max_get_p99_ms
                exceeded_ratio = (overlapped_stats["p99_ms"] > P99_RATIO_FLOOR_MS
                                  and p99_ratio is not None and p99_ratio > max_get_p99_ratio)
                if exceeded_abs or exceeded_ratio:
                    failed(RequestFailure("GetP99IsolationExceeded"), "load")
        if not observed:
            transition("verify")

        def run_inventory_verification(verify_phase, record_marker_key, *, post_timeout_settled=True):
            hot_views = []
            marker_views = None
            if (effective_mode != "off"
                    and case_id in ("S3C-214", "S3C-215", *PUT_LOAD_CASES)
                    and observation["logical_outcome"] == "acknowledged"):
                marker_views = result[record_marker_key] = []
            allow_null_replacement = (
                effective_mode == "suspended"
                and case_id in PUT_LOAD_CASES
                and result.get("load_overlap", {}).get("successful_requests", 0) > 0
            )
            require_single = case_id in ("S3C-215", "S3C-1310")
            verify_absence = post_timeout_settled
            if observed and verify_phase == "verify":
                observation_deadline = delete_start + observation_budget
                views = first_views
                while True:
                    view_error = next((view["error_code"] for view in views if "error_code" in view), None)
                    if view_error:
                        raise RequestFailure(view_error)
                    if all(view["visible"] == 0 for view in views):
                        visibility["first_all_absent_at"] = max(view["finished_at"] for view in views)
                        verify_absence = True
                        break
                    if observation["sdk_response"] == "complete":
                        raise RequestFailure("DeleteResidue")
                    verify_absence = False
                    # Give the original 10-second client a bounded, read-only view of a late completion.
                    # A missing reply remains unresolved even if every endpoint later lists an empty prefix.
                    remaining = observation_deadline - time.monotonic()
                    if effective_profile != "client-10s" or observation["sdk_response"] != "not_received" or remaining <= 0:
                        break
                    time.sleep(min(1, remaining))
                    if time.monotonic() >= observation_deadline:
                        break
                    views = endpoint_views("observe", observation_budget, observation_deadline)
                    visibility["rounds"].append(views)
            endpoint_snapshots = []
            version_sets = []
            visible_sets = []
            for endpoint in endpoints:
                check = session(endpoint, verify_phase, request_budget)
                if marker_views is not None:
                    marker_views.append(duplicate_marker_view(
                        check, bucket, hot_key, deletion.delete_acknowledgments,
                        effective_mode, allow_null_replacement, require_single_marker=require_single,
                    ))
                if case_id == "S3C-216":
                    remaining_rows = listed(check, bucket, prefix="target/")
                    visible_keys = sorted(row["Key"] for row in remaining_rows)
                    require(visible_keys == ["target/dir/child", "target/dir2/child"], "DeleteResidue")
                    absent(check, bucket, "target/dir/")
                    absent(check, bucket, "target/dir2/")
                    read_exact(check, bucket, "target/dir/child", PAYLOAD)
                    read_exact(check, bucket, "target/dir2/child", PAYLOAD)
                    visible_sets.append(tuple(visible_keys))
                elif write_loaded:
                    remaining_rows = listed(check, bucket, prefix="target/")
                    visible_keys = sorted(row["Key"] for row in remaining_rows)
                    require(all(key in put_target_keys for key in visible_keys), "UnrelatedKeysNotDeleted")
                    hot_views.append(tuple(visible_keys))
                    visible_sets.append(tuple(visible_keys))
                    for key in visible_keys:
                        read_exact(check, bucket, key, PAYLOAD)
                elif case_id == "S3C-1311":
                    remaining_rows = listed(check, bucket, prefix="target/")
                    visible_keys = sorted(row["Key"] for row in remaining_rows)
                    if effective_mode == "off":
                        require(not visible_keys, "DeleteResidue")
                    visible_sets.append(tuple(visible_keys))
                    ver_rows = listed(check, bucket, versions=True, prefix="target/", distinguish_markers=True)
                    surviving = {(row["Key"], row["VersionId"]) for row in ver_rows}
                    deleted_pairs = {(key, vid) for key, vid in seeded_versions.items()}
                    require(not surviving.intersection(deleted_pairs), "DeleteResidue")
                    version_sets.append(frozenset((row["Key"], row["VersionId"], row["DeleteMarker"]) for row in ver_rows))
                elif not observed or verify_phase != "verify":
                    remaining_rows = listed(check, bucket, prefix="target/")
                    require(not remaining_rows, "DeleteResidue")
                    visible_sets.append(())
                if case_id == "S3C-215" and effective_mode != "off":
                    absent(check, bucket, hot_key, version=mixed_v1)
                    read_exact(check, bucket, hot_key, V2_PAYLOAD, version=mixed_v2)
                if case_id == "S3C-1310":
                    ver_rows = listed(check, bucket, versions=True, prefix="target/", distinguish_markers=True)
                    check_at_most_one_null_entry(ver_rows, set(keys))
                    version_sets.append(frozenset((row["Key"], row["VersionId"], row["DeleteMarker"]) for row in ver_rows))
                elif verify_phase == "post-restart-verify" and case_id != "S3C-1311":
                    ver_rows = listed(check, bucket, versions=True, prefix="target/", distinguish_markers=True)
                    version_sets.append(frozenset((row["Key"], row["VersionId"], row["DeleteMarker"]) for row in ver_rows))
                samples = [key for key in keys if key not in put_target_keys] if write_loaded else (
                    [] if case_id in ("S3C-216", "S3C-1311") else keys
                )
                if verify_absence and samples:
                    for key in dict.fromkeys(samples[:1] + samples[-1:]):
                        absent(check, bucket, key)
                read_exact(check, bucket, CONTROL, PAYLOAD)
                for key, (version, expected_body) in history.items():
                    read_exact(check, bucket, key, expected_body, version)
                endpoint_snapshots.append({"endpoint": endpoint,
                                           "visible_count": len(visible_sets[-1]) if visible_sets else 0})
            if marker_views is not None:
                require(all(view["outcome"] != "missing" for view in marker_views), "UnlistedDeleteMarkerVersion")
            require(len(set(hot_views)) <= 1, "ReplicaViewMismatch")
            if len(version_sets) > 1:
                require(len(set(version_sets)) == 1, "ReplicaVersionInventoryMismatch")
            return endpoint_snapshots

        post_timeout_settled = True
        if write_loaded and observation["sdk_response"] == "not_received":
            # Reconcile server inventory across all endpoints after a write-load timeout
            # while keeping the overall verdict FAIL.
            reconcile_deadline = delete_start + min(observation_budget, request_budget)
            reconcile_rounds = []
            settled = False
            settled_at = None
            while True:
                round_views = []
                for endpoint in endpoints:
                    obs_session = session(endpoint, "post-timeout-observe", request_budget)
                    vis_rows = listed(obs_session, bucket, prefix="target/")
                    ver_rows = listed(obs_session, bucket, versions=True, prefix="target/", distinguish_markers=True)
                    vis_keys = sorted(row["Key"] for row in vis_rows)
                    unrelated = [key for key in vis_keys if key not in put_target_keys]
                    round_views.append({
                        "endpoint": endpoint,
                        "visible_keys": vis_keys,
                        "unrelated_visible_count": len(unrelated),
                        "versions_count": sum(not row["DeleteMarker"] for row in ver_rows),
                        "delete_markers_count": sum(row["DeleteMarker"] for row in ver_rows),
                        "version_signature": sorted((row["Key"], row["VersionId"], row["DeleteMarker"]) for row in ver_rows),
                    })
                reconcile_rounds.append([
                    {k: v for k, v in item.items() if k != "version_signature"} for item in round_views
                ])
                all_unrelated_gone = all(item["unrelated_visible_count"] == 0 for item in round_views)
                views_agree = len({tuple(item["visible_keys"]) for item in round_views}) <= 1
                versions_agree = len({tuple(item["version_signature"]) for item in round_views}) <= 1
                if all_unrelated_gone and views_agree and versions_agree:
                    settled = True
                    settled_at = now()
                    break
                remaining = reconcile_deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(1, remaining))
                if time.monotonic() >= reconcile_deadline:
                    break
            result["post_timeout_reconciliation"] = {
                "rounds": reconcile_rounds,
                "settled": settled,
                "settled_at": settled_at,
                "final_inventory": reconcile_rounds[-1] if reconcile_rounds else [],
            }
            post_timeout_settled = settled

        try:
            run_inventory_verification(phase, "duplicate_marker_views", post_timeout_settled=post_timeout_settled)
            result["sub_verdicts"]["pre_restart_inventory"] = "PASS" if post_timeout_settled else "FAIL"
        except Exception as exc:
            result["sub_verdicts"]["pre_restart_inventory"] = "FAIL"
            failed(exc, phase)

        if restart_hook is not None:
            transition("post-restart-verify")
            try:
                result["restart_hook"] = run_restart_hook(restart_hook, bucket, case_id, endpoints)
                snapshots = run_inventory_verification(
                    "post-restart-verify", "post_restart_duplicate_marker_views",
                    post_timeout_settled=post_timeout_settled,
                )
                result["post_restart_inventory"] = {"endpoints": snapshots, "verdict": "PASS"}
                result["sub_verdicts"]["post_restart_inventory"] = "PASS"
            except Exception as exc:
                result["post_restart_inventory"] = {"verdict": "FAIL",
                                                    "error_code": getattr(exc, "code", type(exc).__name__)}
                result["sub_verdicts"]["post_restart_inventory"] = "FAIL"
                failed(exc, "post-restart-verify")

        if write_loaded:
            transition("recovery")
            result["recovery"] = "FAIL"
            # A fresh same-key PUT/DELETE after all writers join detects leaked ownership.
            recover = session(endpoints[0], phase, request_budget)
            sentinel = b"after-contention-sentinel"
            recovery_targets = [hot_key]
            if effective_put_targets in ("tail", "hot-and-tail") and tail_keys and tail_keys[0] != hot_key:
                recovery_targets.append(tail_keys[0])
            for target_key in recovery_targets:
                recover.call("put_object", Bucket=bucket, Key=target_key, Body=sentinel)
                for endpoint in endpoints:
                    read_exact(session(endpoint, phase, request_budget), bucket, target_key, sentinel)
                require(not delete_once(recover, bucket, [{"Key": target_key}]), "RecoveryDeleteFailed")
            cold = listed(recover, bucket, prefix="target/")
            if cold:
                require(not delete_once(recover, bucket, cold), "RecoveryDeleteFailed")
            for endpoint in endpoints:
                check = session(endpoint, phase, request_budget)
                require(not listed(check, bucket, prefix="target/"), "RecoveryResidue")
                for target_key in recovery_targets:
                    absent(check, bucket, target_key)
            result["recovery"] = "PASS"
        result["verdict"] = result["primary_verdict"]
    except BaseException as exc:
        failed(exc, phase)
        result["verdict"] = "FAIL"
        if isinstance(exc, KeyboardInterrupt):
            result["interrupted"] = True
    finally:
        stop.set()
        release.set()
        if pool:
            pool.shutdown(wait=True)
            result["load"] = [future.result() for future in futures]
        transition("cleanup")
        # Save the primary verdict before recovery can change or fail anything.
        save(directory / "result.json", result)
        if state.exists():
            try:
                cleanup = session(endpoints[0], phase, cleanup_budget)
                cleanup_delete = session(endpoints[0], phase, cleanup_budget,
                                         read_timeout=min(cleanup_budget, observation_budget)) if observed else None
                cleanup_bucket(cleanup, state, result, cleanup_delete)
            except BaseException as exc:
                result.update(cleanup="FAIL", cleanup_error_code=getattr(exc, "code", type(exc).__name__))
        cleanup_ok = result["cleanup"] == "PASS" and not result.get("cleanup_had_errors")
        result["sub_verdicts"]["cleanup"] = "PASS" if cleanup_ok else ("NOT_RUN" if result["cleanup"] == "NOT_RUN" else "FAIL")
        if not cleanup_ok:
            result["verdict"] = "FAIL"
        result["phases"].append({"phase": phase, "seconds": round(time.monotonic() - phase_started, 3)})
        records = [json.loads(line) for line in events.read_text().splitlines()] if events.exists() else []
        result["http_503_responses"] = sum(row.get("kind") == "s3_request" and row.get("http_status") == 503
                                            for row in records)
        result["service_unavailable_entries"] = sum(row["Code"] == "ServiceUnavailable"
            for record in records if record.get("kind") == "delete_response" for row in record["errors"])
        result["phase_seconds"] = {row["phase"]: row["seconds"] for row in result["phases"]}
        result["http_503_by_phase"] = dict(Counter(row["phase"] for row in records
            if row.get("kind") == "s3_request" and row.get("http_status") == 503))
        result["duration_seconds"] = round(time.monotonic() - case_started, 3)
        result["finished_at"] = now()
        save(directory / "result.json", result)
    return result


def default_modes_for(case_id):
    if case_id == "S3C-1310":
        return ("suspended",)
    if case_id == "S3C-215":
        return ("on", "suspended")
    return MODES


def plan(groups, sizes=None, modes=None):
    counts = DEFAULT_BATCH_SIZES.copy()
    if sizes is not None:
        if len(groups) == 1 and groups[0] in PUT_LOAD_CASES:
            case_id = groups[0]
            limit = DELETE_OBJECTS_LIMIT - REPEATED_KEY_ENTRIES + 1
            require(all(size <= limit for size in sizes),
                    f"{case_id} accepts at most {limit} distinct keys because its hot key uses "
                    f"{REPEATED_KEY_ENTRIES} entries in one DeleteObjects request")
            counts[case_id] = sizes
        elif len(groups) == 1 and groups[0] == "S3C-1311":
            counts["S3C-1311"] = sizes
        else:
            counts["S3C-213"] = sizes
    return [(case_id, mode, count)
            for case_id in groups
            for mode in (default_modes_for(case_id) if modes is None else modes)
            for count in counts[case_id]]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", action="append", required=True)
    parser.add_argument("--result-dir", type=Path, required=True)
    parser.add_argument("--case", choices=GROUPS, action="append")
    parser.add_argument("--batch-sizes", metavar="SIZES",
                        help="comma-separated distinct-key counts for S3C-213 or a single write-load/S3C-1311 case")
    parser.add_argument("--profile", choices=("compatibility", "client-10s"), default="compatibility",
                        help="observe the S3 response or reproduce the original ten-second client")
    parser.add_argument("--key-shape", choices=KEY_SHAPES, default="short",
                        help="key layout (long/shallow for S3C-213/1306; mixed-case/with-dir also for S3C-1307/1308/1309)")
    parser.add_argument("--key-bytes", type=int, metavar="BYTES",
                        help="exact UTF-8 key length for long-shallow or long-deep (128 through 1024, default: 1024)")
    parser.add_argument("--put-targets", choices=PUT_TARGET_MODES, default="hot",
                        help="overlapping PUT targets for write-load cases (default: hot)")
    parser.add_argument("--restart-hook", metavar="CMD",
                        help="optional shell command to restart cluster nodes for post-restart cross-node inventory")
    parser.add_argument("--max-get-p99-ratio", type=float, default=5.0,
                        help="maximum overlapped/baseline GET P99 ratio for S3C-1311")
    parser.add_argument("--max-get-p99-ms", type=float, default=500.0,
                        help="maximum overlapped GET P99 latency in ms for S3C-1311")
    parser.add_argument("--mode", choices=MODES, action="append",
                        help="versioning mode to exercise (default: case-appropriate modes)")
    parser.add_argument("--observation-budget", type=int, default=180,
                        help="seconds available to observe a bulk delete in the compatibility profile")
    parser.add_argument("--workers", type=int, default=32)
    parser.add_argument("--prepare-budget", type=int, default=300)
    parser.add_argument("--request-budget", type=int, default=60)
    parser.add_argument("--load-budget", type=int, default=30)
    parser.add_argument("--cleanup-budget", type=int, default=180)
    args = parser.parse_args(argv)
    try:
        long_key_bytes(args.key_shape, args.key_bytes)
    except ValueError as exc:
        parser.error(str(exc))
    try:
        sizes = [int(value) for value in args.batch_sizes.split(",")] if args.batch_sizes is not None else None
        endpoints = [urlsplit(value) for value in args.endpoint]
        require(sizes is None or len(set(sizes)) == len(sizes) and all(1 <= n <= DELETE_OBJECTS_LIMIT for n in sizes),
                "InvalidArguments")
        require(1 <= args.workers <= 64
                and args.max_get_p99_ratio > 0 and args.max_get_p99_ms > 0
                and all(1 <= value <= 3600 for value in (args.prepare_budget, args.request_budget,
                                                        args.load_budget, args.cleanup_budget, args.observation_budget))
                and len(set(args.endpoint)) == len(args.endpoint)
                and all(e.scheme in ("http", "https") and e.hostname and not e.username and not e.password
                        and e.path in ("", "/") and not e.query and not e.fragment for e in endpoints), "InvalidArguments")
        groups = args.case or list(DEFAULT_GROUPS)
        require(len(set(groups)) == len(groups), "DuplicateCaseSelection")
        modes = args.mode
        if modes is not None:
            require(len(set(modes)) == len(modes), "DuplicateModeSelection")
        if args.key_shape in ("mixed-case", "with-dir"):
            require(all(case in ("S3C-213", "S3C-1306", *EXTENDED_KEY_SHAPE_WRITE_CASES) for case in groups),
                    "KeyShapeRequiresBatchOrGetLoadCase")
        elif args.key_shape != "short":
            require(all(case in ("S3C-213", "S3C-1306") for case in groups),
                    "KeyShapeRequiresBatchOrGetLoadCase")
        if args.put_targets != "hot":
            require(all(case in PUT_LOAD_CASES for case in groups), "PutTargetsRequiresWriteLoadCase")
        if args.put_targets == "hot-and-tail" or "S3C-1309" in groups:
            require(args.workers >= 2, "InvalidArguments")
        inventory = plan(groups, sizes, modes)
        credentials()
    except (ValueError, RequestFailure) as exc:
        parser.error(getattr(exc, "code", "InvalidArguments"))
    if sizes is not None and not (len(groups) == 1 and groups[0] in (*PUT_LOAD_CASES, "S3C-1311")):
        fixed = [f"{case_id} ({DEFAULT_BATCH_SIZES[case_id][0]})" for case_id in groups if case_id != "S3C-213"]
        if fixed:
            print(f"--batch-sizes leaves the fixed distinct-key counts in place for {', '.join(fixed)}.", file=sys.stderr)
    os.umask(0o077)
    args.result_dir.mkdir(parents=True, exist_ok=False)
    interrupted = False
    def terminate(*_):
        nonlocal interrupted
        if not interrupted:
            interrupted = True
            raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM, terminate)
    results, aborted = [], False
    planned_cases = [{"case_id": case_id, "mode": mode, "batch_size": count} for case_id, mode, count in inventory]
    for case_id, mode, count in inventory:
        name = f"{case_id}-{mode}-{count}"
        if aborted:
            result = {"case_id": case_id, "mode": mode, "batch_size": count, "verdict": "NOT_RUN"}
        else:
            extra_kwargs = {}
            if args.put_targets != "hot":
                extra_kwargs["put_targets"] = args.put_targets
            if args.restart_hook is not None:
                extra_kwargs["restart_hook"] = args.restart_hook
            if args.max_get_p99_ratio != 5.0:
                extra_kwargs["max_get_p99_ratio"] = args.max_get_p99_ratio
            if args.max_get_p99_ms != 500.0:
                extra_kwargs["max_get_p99_ms"] = args.max_get_p99_ms
            result = run_case(case_id, mode, count, args.endpoint, args.result_dir / name, args.workers,
                              prepare_budget=args.prepare_budget, request_budget=args.request_budget,
                              load_budget=args.load_budget, cleanup_budget=args.cleanup_budget,
                              profile=args.profile, key_shape=args.key_shape, observation_budget=args.observation_budget,
                              key_bytes=args.key_bytes, **extra_kwargs)
            aborted = result["cleanup"] != "PASS" or result.get("interrupted", False)
        results.append(result)
        print(json.dumps(result), flush=True)
        save(args.result_dir / "summary.json", {"results": results, "expected_cases": len(inventory),
                                                "requested_batch_sizes": sizes, "planned_cases": planned_cases,
                                                "aborted": aborted})
    lines = ["| Case | Mode | Batch Size | Verdict | Failure Phase | Recovery | Cleanup | HTTP 503 | Entry ServiceUnavailable |",
             "|---|---|---:|---|---|---|---|---:|---:|"]
    for row in results:
        lines.append("| " + " | ".join(str(row.get(k, "—")) for k in
            ("case_id", "mode", "batch_size", "verdict", "failure_phase", "recovery", "cleanup",
             "http_503_responses", "service_unavailable_entries")) + " |")
    observed = [row for row in results if "visibility_observation" in row]
    if observed:
        lines.extend(["", "| Case | Mode | Keys | Profile | Shape | Key bytes | SDK seconds | SDK response | Per-key outcome | First all absent (UTC) |",
                      "|---|---|---:|---|---|---:|---:|---|---|---|"])
        for row in observed:
            reply = row["delete_observation"]
            cells = (row["case_id"], row["mode"], row["batch_size"], row["profile"], row["key_shape"], row["key_bytes"],
                     reply["seconds"], reply["sdk_response"], reply["logical_outcome"],
                     row["visibility_observation"]["first_all_absent_at"])
            lines.append("| " + " | ".join("—" if value is None else str(value) for value in cells) + " |")
    (args.result_dir / "summary.md").write_text("\n".join(lines) + "\n")
    return 130 if interrupted else int(aborted or any(row["verdict"] != "PASS" for row in results))


if __name__ == "__main__":
    raise SystemExit(main())
