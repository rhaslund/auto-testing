"""Regression tests for RustFS pool-expansion production bugs #15-#22.

Covers the eight production defects uncovered during the ephemeral Aliyun Spot
RSI validation campaign:
  - Bug #15 & #18: Unversioned overwrite-then-delete under partition/lagging-disk
    fault followed by mandatory DeleteBucket cleanup (detecting BucketNotEmpty,
    blocked_delete_generation_conflict, and DeleteRecoveryLegacyAmbiguous).
  - Bug #16: Heterogeneous 3-pool expansion (4x4 1x16 -> +8x8 4x16 -> +12x4 3x16,
    uniform W=16, M=4) admission, geometry, disk format, and placement verification.
  - Bug #17: Standby candidate pool mid-format-init retryable preflight handling
    across both Admin API (hot_apply) and Console preflight loops.
  - Bug #19: Post-hot-reload scanner progression and zero 'No lock clients
    available' log audit across Local -> DistErasure and DistErasure -> +Pool.
  - Bug #20: HTTP/1.1 Expect: 100-continue 0-byte PutObject (Content-Length: 0)
    followed immediately by non-empty PutObject over a shared HTTP/1.1 keep-alive
    client (asserting Connection: close on 0-byte Expect: 100-continue and zero
    keep-alive poisoning or ReadTimeoutError).
  - Bug #21: Decommission watchdog on pool leader nodes
    (pool_first_endpoint_is_local == true) calling blocking
    refresh_pool_status_meta() (data_movement_operation_gate().write_owned().await)
    starving DeleteBucket usage cleanup (54s hang -> HTTP 503 ServiceUnavailable)
    and ScannerActivity RPCs (usage_persist_task_timed_out) while a 60s
    scanner_publication_lease read guard is held (fixed in rustfs/rustfs commit
    4791d5cbe via non-blocking try_refresh_pool_status_meta()).
  - Bug #22 (A/B/C/D): Delete-recovery runtime and immediate DeleteBucket cleanup
    after burst overwrite+delete storms and partition recovery (fixed in
    rustfs/rustfs#9942 commit 04a97e686):
      * 22A: stale delete_recovery_runtime hints for deleted/retired buckets drop
        cleanly on BucketNotFound instead of leaking pending_keys or spinning failed.
      * 22B: returning partitioned remote peers immediately wake MissingQuorum
        delete-recovery waiters across sets via zero-RPC runtime_state polling.
      * 22C: ordinary DeleteBucket immediately after deleting objects across a
        partition heal settles pending delete-recovery residue (orphan_directory /
        stale peer xl.meta) non-destructively instead of spuriously returning 409
        BucketNotEmpty, while real non-empty buckets and raw metadata-less residue
        still return 409 BucketNotEmpty untouched.
      * 22D: AdoptCommit selects a per-copy matching receipt peer and classifies
        witness-only null conflicts cleanly instead of looping on OutdatedXLMeta.
"""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import socket
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch
import uuid

from botocore.credentials import Credentials
from botocore.exceptions import ClientError, ReadTimeoutError

from scripts.validation_pool import expansion_console as console
from scripts.validation_pool import expansion_disk as disk
from scripts.validation_pool import expansion_gate as gate


def _client_error(status_code: int, code: str, message: str | None = None) -> ClientError:
    return ClientError(
        {
            "Error": {"Code": code, "Message": message or code},
            "ResponseMetadata": {"HTTPStatusCode": status_code},
        },
        "S3Operation",
    )


class _FaultyUnversionedS3Cluster:
    """In-memory multi-node unversioned S3 simulator for Bug #15 & #18 testing."""

    def __init__(
        self,
        evidence: Path,
        nodes: tuple[int, ...],
        *,
        bucket_not_empty_on_delete: bool = False,
        resurrect_key_on_fault_node: str | None = None,
        logs_by_node: dict[int, str] | None = None,
    ):
        self.evidence = evidence
        self.nodes = nodes
        self.stopped: set[int] = set()
        self.events: list[tuple] = []
        self.buckets: dict[str, dict[str, bytes]] = {}
        self.bucket_not_empty_on_delete = bucket_not_empty_on_delete
        self.resurrect_key_on_fault_node = resurrect_key_on_fault_node
        self._logs = logs_by_node or {node: "INFO server healthy\n" for node in nodes}

    def stop(self, nodes):
        for node in nodes:
            self.stopped.add(node)
            self.events.append(("stop", node))

    def start(self, nodes):
        for node in nodes:
            self.stopped.discard(node)
            self.events.append(("start", node))

    def wait_ready(self, nodes):
        self.events.append(("wait_ready", tuple(nodes)))

    def node_logs(self, nodes):
        return {node: self._logs.get(node, "") for node in nodes}

    def s3(self, node: int):
        parent = self

        class _Client:
            def create_bucket(self, Bucket):
                parent.events.append(("create_bucket", node, Bucket))
                parent.buckets[Bucket] = {}
                return {}

            def put_object(self, Bucket, Key, Body):
                parent.events.append(("put_object", node, Bucket, Key, len(Body), sorted(parent.stopped)))
                parent.buckets.setdefault(Bucket, {})[Key] = Body
                return {}

            def delete_object(self, Bucket, Key):
                parent.events.append(("delete_object", node, Bucket, Key, sorted(parent.stopped)))
                parent.buckets.setdefault(Bucket, {}).pop(Key, None)
                return {}

            def head_object(self, Bucket, Key):
                if (
                    parent.resurrect_key_on_fault_node is not None
                    and Key == parent.resurrect_key_on_fault_node
                    and not parent.stopped
                ):
                    return {"ContentLength": 16384}
                if Key not in parent.buckets.get(Bucket, {}):
                    raise _client_error(404, "NotFound")
                return {"ContentLength": len(parent.buckets[Bucket][Key])}

            def list_objects_v2(self, Bucket):
                keys = sorted(parent.buckets.get(Bucket, {}))
                return {"Contents": [{"Key": key} for key in keys]} if keys else {}

            def delete_bucket(self, Bucket):
                parent.events.append(("delete_bucket", node, Bucket))
                if parent.bucket_not_empty_on_delete:
                    raise _client_error(409, "BucketNotEmpty", "The bucket you tried to delete is not empty")
                if parent.buckets.get(Bucket):
                    raise _client_error(409, "BucketNotEmpty", "Bucket has remaining objects")
                parent.buckets.pop(Bucket, None)
                return {}

            def head_bucket(self, Bucket):
                if Bucket not in parent.buckets:
                    raise _client_error(404, "NoSuchBucket")
                return {}

        return type("Session", (), {
            "__enter__": lambda _self: _Client(),
            "__exit__": lambda _self, *_args: False,
        })()


class _LoopbackHTTP11ExpectServer:
    """Real TCP loopback HTTP/1.1 server exercising Bug #20 wire & keep-alive semantics."""

    def __init__(self, mode: str = "fixed"):
        self.mode = mode
        self.objects: dict[str, bytes] = {}
        self.requests: list[dict[str, object]] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._conn_counter = 0
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.1)
        self.host, self.port = self._sock.getsockname()
        self.endpoint = f"http://{self.host}:{self.port}"
        self._threads: list[threading.Thread] = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self) -> None:
        self._accept_thread.start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._accept_thread.join(timeout=2.0)
        for worker in self._threads:
            worker.join(timeout=2.0)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._conn_counter += 1
            worker = threading.Thread(target=self._serve_conn, args=(conn, self._conn_counter), daemon=True)
            self._threads.append(worker)
            worker.start()

    def _read_request_head(self, conn: socket.socket, buf: bytearray):
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                return None
            buf.extend(chunk)
        end = buf.index(b"\r\n\r\n")
        raw = bytes(buf[:end]).decode("latin-1")
        del buf[: end + 4]
        lines = raw.split("\r\n")
        method, path, _version = lines[0].split(" ", 2)
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                name, _, value = line.partition(":")
                headers[name.strip().lower()] = value.strip()
        return method, path, headers

    def _read_body(self, conn: socket.socket, buf: bytearray, length: int) -> bytes:
        while len(buf) < length:
            chunk = conn.recv(max(4096, length - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
        body = bytes(buf[:length])
        del buf[:length]
        return body

    def _serve_conn(self, conn: socket.socket, conn_id: int) -> None:
        conn.settimeout(1.0)
        buf = bytearray()
        poisoned = False
        try:
            while not self._stop.is_set():
                try:
                    head = self._read_request_head(conn, buf)
                except socket.timeout:
                    continue
                if head is None:
                    break
                method, path, headers = head
                content_length = int(headers.get("content-length", "0"))
                expect_val = headers.get("expect", "").lower()

                if poisoned:
                    # Simulate Bug #20 HTTP/1.1 keep-alive desync/stall on the reused socket.
                    self._stop.wait(2.5)
                    break

                if method == "PUT" and content_length == 0 and "100-continue" in expect_val:
                    with self._lock:
                        self.objects[path] = b""
                        self.requests.append({
                            "conn_id": conn_id,
                            "method": method,
                            "path": path,
                            "content_length": content_length,
                            "expect": expect_val,
                        })
                    if self.mode == "fixed":
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\n"
                            b"Connection: close\r\n"
                            b"Content-Length: 0\r\n"
                            b"ETag: \"d41d8cd98f00b204e9800998ecf8427e\"\r\n"
                            b"\r\n"
                        )
                        break
                    # Buggy server: omits Connection: close on 0-byte Expect: 100-continue.
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Connection: keep-alive\r\n"
                        b"Content-Length: 0\r\n"
                        b"ETag: \"d41d8cd98f00b204e9800998ecf8427e\"\r\n"
                        b"\r\n"
                    )
                    if self.mode == "poison-keepalive":
                        poisoned = True
                    continue

                if method == "PUT":
                    if "100-continue" in expect_val and content_length > 0:
                        conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                    body = self._read_body(conn, buf, content_length) if content_length > 0 else b""
                    etag = hashlib.md5(body).hexdigest()
                    with self._lock:
                        self.objects[path] = body
                        self.requests.append({
                            "conn_id": conn_id,
                            "method": method,
                            "path": path,
                            "content_length": len(body),
                            "expect": expect_val,
                        })
                    close_requested = "close" in headers.get("connection", "").lower()
                    conn_hdr = "close" if close_requested else "keep-alive"
                    conn.sendall(
                        f"HTTP/1.1 200 OK\r\nConnection: {conn_hdr}\r\nContent-Length: 0\r\n"
                        f"ETag: \"{etag}\"\r\n\r\n".encode("latin-1")
                    )
                    if close_requested:
                        break
                    continue

                if method == "GET":
                    with self._lock:
                        data = self.objects.get(path)
                        self.requests.append({
                            "conn_id": conn_id,
                            "method": method,
                            "path": path,
                            "content_length": 0,
                            "expect": expect_val,
                        })
                    close_requested = "close" in headers.get("connection", "").lower()
                    conn_hdr = "close" if close_requested else "keep-alive"
                    if data is None:
                        conn.sendall(
                            f"HTTP/1.1 404 Not Found\r\nConnection: {conn_hdr}\r\nContent-Length: 0\r\n\r\n"
                            .encode("latin-1")
                        )
                    else:
                        conn.sendall(
                            f"HTTP/1.1 200 OK\r\nConnection: {conn_hdr}\r\nContent-Length: {len(data)}\r\n\r\n"
                            .encode("latin-1")
                            + data
                        )
                    if close_requested:
                        break
                    continue

                if method == "DELETE":
                    with self._lock:
                        self.objects.pop(path, None)
                        self.requests.append({
                            "conn_id": conn_id,
                            "method": method,
                            "path": path,
                            "content_length": 0,
                            "expect": expect_val,
                        })
                    close_requested = "close" in headers.get("connection", "").lower()
                    conn_hdr = "close" if close_requested else "keep-alive"
                    conn.sendall(
                        f"HTTP/1.1 204 No Content\r\nConnection: {conn_hdr}\r\nContent-Length: 0\r\n\r\n"
                        .encode("latin-1")
                    )
                    if close_requested:
                        break
                    continue

                conn.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                break
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


class _ConcurrentScannerDeleteCluster:
    """Thread-safe multi-node S3 + Admin simulator for Bug #21 lock-starvation testing."""

    def __init__(
        self,
        evidence: Path,
        nodes: tuple[int, ...],
        *,
        delete_bucket_delay_by_node: dict[int, float] | None = None,
        delete_bucket_error_by_node: dict[int, Exception] | None = None,
        scanner_error: Exception | None = None,
        logs_by_node: dict[int, str] | None = None,
    ):
        self.evidence = evidence
        self.nodes = nodes
        self._lock = threading.Lock()
        self.buckets: dict[str, dict[str, bytes]] = {}
        self.events: list[tuple] = []
        self.scanner_cycle = 1
        self.delete_bucket_delay_by_node = delete_bucket_delay_by_node or {}
        self.delete_bucket_error_by_node = delete_bucket_error_by_node or {}
        self.scanner_error = scanner_error
        self._logs = logs_by_node or {node: "INFO server healthy\n" for node in nodes}

    def admin_ok(self, node: int, method: str, path: str, _body=None):
        if method == "GET" and path == "/datausageinfo":
            if self.scanner_error is not None:
                raise self.scanner_error
            with self._lock:
                self.scanner_cycle += 1
                cycle = self.scanner_cycle
                self.events.append(("datausageinfo", node, cycle))
            return {
                "scanner_cycle": cycle,
                "scanner_epoch": 1,
                "last_update": f"2026-12-05T05:00:{cycle % 60:02d}Z",
                "objects_total_count": cycle,
            }
        raise AssertionError(f"Unexpected admin_ok call: {method} {path}")

    def node_logs(self, nodes):
        return {node: self._logs.get(node, "") for node in nodes}

    def s3(self, node: int):
        parent = self

        class _Client:
            def create_bucket(self, Bucket):
                with parent._lock:
                    parent.buckets[Bucket] = {}
                    parent.events.append(("create_bucket", node, Bucket))
                return {}

            def put_object(self, Bucket, Key, Body):
                with parent._lock:
                    parent.buckets.setdefault(Bucket, {})[Key] = Body
                    parent.events.append(("put_object", node, Bucket, Key, len(Body)))
                return {}

            def delete_object(self, Bucket, Key):
                with parent._lock:
                    parent.buckets.setdefault(Bucket, {}).pop(Key, None)
                    parent.events.append(("delete_object", node, Bucket, Key))
                return {}

            def delete_bucket(self, Bucket):
                delay = parent.delete_bucket_delay_by_node.get(node, 0.0)
                if delay > 0:
                    time.sleep(delay)
                injected = parent.delete_bucket_error_by_node.get(node)
                if injected is not None:
                    with parent._lock:
                        parent.events.append(("delete_bucket_error", node, Bucket, type(injected).__name__))
                    raise injected
                with parent._lock:
                    if parent.buckets.get(Bucket):
                        raise _client_error(409, "BucketNotEmpty", "Bucket has remaining objects")
                    parent.buckets.pop(Bucket, None)
                    parent.events.append(("delete_bucket", node, Bucket))
                return {}

            def head_bucket(self, Bucket):
                with parent._lock:
                    exists = Bucket in parent.buckets
                if not exists:
                    raise _client_error(404, "NoSuchBucket")
                return {}

        return type("Session", (), {
            "__enter__": lambda _self: _Client(),
            "__exit__": lambda _self, *_args: False,
        })()


class _PartitionDeleteRecoveryCluster:
    """Thread-safe multi-node/multi-set S3 + Admin simulator for Bug #22 (A/B/C/D) testing."""

    def __init__(
        self,
        evidence: Path,
        nodes: tuple[int, ...],
        *,
        baseline_failed_by_node: dict[int, int] | None = None,
        spurious_409_on_storm_delete: bool = False,
        delete_bucket_delay_seconds: float = 0.0,
        allow_destructive_nonempty_delete: bool = False,
        corrupt_preserved_key: bool = False,
        allow_destructive_raw_residue_delete: bool = False,
        wipe_raw_residue_on_409: bool = False,
        leak_pending_keys_by_node: dict[int, int] | None = None,
        stall_missing_quorum_by_node: dict[int, int] | None = None,
        spin_failed_on_delete_by_node: dict[int, int] | None = None,
        spin_failed_after_settle_by_node: dict[int, int] | None = None,
        resurrect_transient_on_nodes: tuple[int, ...] = (),
        settle_polls_required: int = 2,
        status_endpoint: str = "/background-heal/status",
        logs_by_node: dict[int, str] | None = None,
        inject_503_on_delete_objects: bool = False,
        inject_503_on_writer_put: bool = False,
        write_quorum_profile: gate.PoolSpec | None = None,
    ):
        self.evidence = evidence
        self.nodes = nodes
        self._lock = threading.Lock()
        self.stopped: set[int] = set()
        self.healed_once = False
        self.storm_deleted = False
        self.events: list[tuple] = []
        self.buckets: dict[str, dict[str, bytes]] = {}
        self.pending_residue: dict[str, set[str]] = {}
        self.raw_residue_dirs: dict[str, Path] = {}
        self.inject_503_on_delete_objects = inject_503_on_delete_objects
        self.inject_503_on_writer_put = inject_503_on_writer_put
        self.write_quorum_profile = write_quorum_profile
        self.spurious_409_on_storm_delete = spurious_409_on_storm_delete
        self.delete_bucket_delay_seconds = delete_bucket_delay_seconds
        self.allow_destructive_nonempty_delete = allow_destructive_nonempty_delete
        self.corrupt_preserved_key = corrupt_preserved_key
        self.allow_destructive_raw_residue_delete = allow_destructive_raw_residue_delete
        self.wipe_raw_residue_on_409 = wipe_raw_residue_on_409
        self.leak_pending_keys_by_node = leak_pending_keys_by_node or {}
        self.stall_missing_quorum_by_node = stall_missing_quorum_by_node or {}
        self.spin_failed_on_delete_by_node = spin_failed_on_delete_by_node or {}
        self.spin_failed_after_settle_by_node = spin_failed_after_settle_by_node or {}
        self.resurrect_transient_on_nodes = frozenset(resurrect_transient_on_nodes)
        self.settle_polls_required = settle_polls_required
        self.status_endpoint = status_endpoint
        self._post_heal_polls: dict[int, int] = {node: 0 for node in nodes}
        self._settled_nodes: set[int] = set()
        self._logs = logs_by_node or {
            node: (
                "INFO rustfs::ecstore::delete_recovery: delete_recovery_runtime dropped stale hint on BucketNotFound\n"
                "DEBUG rustfs::ecstore::delete_recovery: runtime_state peer online, waking MissingQuorum waiters\n"
                "INFO rustfs::ecstore: DeleteBucket settled pending delete_recovery orphan_directory residue\n"
                "DEBUG rustfs::ecstore::delete_recovery: AdoptCommit selected per-copy matching receipt peer; "
                "classified witness-only null conflict cleanly\n"
            )
            for node in nodes
        }
        base_failed = baseline_failed_by_node or {}
        self.status_by_node: dict[int, dict[str, int]] = {
            node: {
                "pending_keys": 0,
                "failed": base_failed.get(node, 0),
                "waiting_quorum": 0,
                "completed": 0,
                "dropped_stale_bucket": 0,
            }
            for node in nodes
        }

    def register_raw_residue_dir(self, bucket: str, directory: Path) -> None:
        with self._lock:
            self.raw_residue_dirs[bucket] = directory

    def stop(self, nodes):
        with self._lock:
            for node in nodes:
                self.stopped.add(node)
                self.events.append(("stop", node))

    def start(self, nodes):
        with self._lock:
            for node in nodes:
                self.stopped.discard(node)
                # Process restart resets in-memory delete_recovery_runtime counters to 0.
                self.status_by_node[node]["failed"] = 0
                self.status_by_node[node]["pending_keys"] = 0
                self.status_by_node[node]["waiting_quorum"] = 0
                self.events.append(("start", node))

    def wait_ready(self, nodes):
        with self._lock:
            self.healed_once = True
            self.events.append(("wait_ready", tuple(nodes)))
            # Bug #22B: returning remote peers immediately wake MissingQuorum waiters across sets
            # unless a stall is explicitly injected.
            for node in self.nodes:
                if node in self.stall_missing_quorum_by_node:
                    self.status_by_node[node]["waiting_quorum"] = self.stall_missing_quorum_by_node[node]
                    self.status_by_node[node]["pending_keys"] = max(
                        self.status_by_node[node]["pending_keys"],
                        self.stall_missing_quorum_by_node[node],
                    )
                else:
                    self.status_by_node[node]["waiting_quorum"] = 0

    def node_logs(self, nodes):
        return {node: self._logs.get(node, "") for node in nodes}

    def admin(self, node: int, method: str, path: str, _body=None):
        with self._lock:
            if self.status_endpoint == "rustfs-9942-no-http-status":
                # Simulate real RustFS #9942 where Admin endpoints are healthy HTTP 200 JSON
                # payloads that do NOT expose an HTTP delete_recovery_status section.
                if path == "/scanner/status":
                    return 200, {"metrics": {"current_cycle": 5, "source_work": []}}
                if path == "/background-heal/status":
                    return 200, {"state": "idle", "clusterStatusComplete": True, "failed": 0}
                if path == "/info":
                    return 200, {"info": {"mode": "global"}}
                return 404, {"error": f"endpoint {method} {path} not found"}
            if path != self.status_endpoint:
                return 404, {"error": f"endpoint {method} {path} not configured"}
            st = self.status_by_node[node]
            if self.healed_once and (self.storm_deleted or self.write_quorum_profile is not None):
                self._post_heal_polls[node] += 1
                poll_no = self._post_heal_polls[node]
                if node in self.spin_failed_on_delete_by_node and poll_no == 1:
                    st["failed"] += self.spin_failed_on_delete_by_node[node]
                if node in self.stall_missing_quorum_by_node:
                    st["waiting_quorum"] = self.stall_missing_quorum_by_node[node]
                    st["pending_keys"] = max(st["pending_keys"], self.stall_missing_quorum_by_node[node])
                elif node in self.leak_pending_keys_by_node:
                    st["pending_keys"] = self.leak_pending_keys_by_node[node]
                elif poll_no >= self.settle_polls_required:
                    if node in self._settled_nodes and node in self.spin_failed_after_settle_by_node:
                        st["failed"] += self.spin_failed_after_settle_by_node[node]
                    st["completed"] += st["pending_keys"]
                    st["pending_keys"] = 0
                    st["waiting_quorum"] = 0
                    self._settled_nodes.add(node)
            snapshot = dict(st)

        if path == "/scanner/status":
            return 200, {"metrics": {"current_cycle": 5, "delete_recovery_status": snapshot}}
        if path == "/background-heal/status":
            return 200, {"state": "idle", "delete_recovery_status": snapshot}
        if path == "/delete-recovery/status":
            return 200, snapshot
        if path == "/info":
            return 200, {"info": {"deleteRecoveryStatus": {
                "pendingKeys": snapshot["pending_keys"],
                "failedCount": snapshot["failed"],
                "waitingQuorum": snapshot["waiting_quorum"],
                "completed": snapshot["completed"],
                "droppedStaleBucket": snapshot["dropped_stale_bucket"],
            }}}
        return 200, snapshot

    def s3(self, node: int):
        parent = self

        class _Client:
            def create_bucket(self, Bucket):
                with parent._lock:
                    parent.buckets[Bucket] = {}
                    parent.pending_residue[Bucket] = set()
                    parent.events.append(("create_bucket", node, Bucket))
                return {}

            def put_object(self, Bucket, Key, Body):
                with parent._lock:
                    bucket_map = parent.buckets.setdefault(Bucket, {})
                    if parent.inject_503_on_writer_put and Key.startswith("writers/") and Key in bucket_map:
                        raise _client_error(503, "ServiceUnavailable", "Lock timeout during concurrent bulk delete")
                    bucket_map[Key] = Body
                    parent.events.append(("put_object", node, Bucket, Key, len(Body), sorted(parent.stopped)))
                return {}

            def delete_object(self, Bucket, Key):
                with parent._lock:
                    if parent.write_quorum_profile is not None and parent.stopped:
                        quorums = gate.compute_degraded_set_quorums(parent.write_quorum_profile)
                        per_node = (parent.write_quorum_profile.drives + parent.write_quorum_profile.set_count - 1) // parent.write_quorum_profile.set_count
                        online_drives = max(0, quorums["stripeWidth"] - len(parent.stopped) * per_node)
                        if online_drives < quorums["writeQuorum"]:
                            parent.pending_residue.setdefault(Bucket, set()).add(Key)
                            for peer in parent.nodes:
                                if peer not in parent.stopped:
                                    parent.status_by_node[peer]["pending_keys"] += 1
                                    parent.status_by_node[peer]["waiting_quorum"] += 1
                            raise _client_error(503, "XMinioWriteQuorum", "Storage write quorum not reached for degraded delete")
                    parent.buckets.setdefault(Bucket, {}).pop(Key, None)
                    if parent.stopped or parent.healed_once:
                        parent.pending_residue.setdefault(Bucket, set()).add(Key)
                        for peer in parent.nodes:
                            if peer not in parent.stopped:
                                parent.status_by_node[peer]["pending_keys"] += 1
                                if parent.stopped:
                                    parent.status_by_node[peer]["waiting_quorum"] += 1
                    parent.events.append(("delete_object", node, Bucket, Key, sorted(parent.stopped)))
                return {}

            def delete_objects(self, Bucket, Delete):
                with parent._lock:
                    objects = Delete.get("Objects", [])
                    parent.events.append(("delete_objects", node, Bucket, len(objects)))
                    if parent.inject_503_on_delete_objects:
                        raise _client_error(503, "ServiceUnavailable", "Bulk delete lock contention")
                    deleted = []
                    store = parent.buckets.setdefault(Bucket, {})
                    for entry in objects:
                        key = entry["Key"]
                        store.pop(key, None)
                        deleted.append({"Key": key})
                    return {"Deleted": deleted, "Errors": []}

            def get_object(self, Bucket, Key):
                with parent._lock:
                    data = parent.buckets.get(Bucket, {}).get(Key)
                if data is None:
                    raise _client_error(404, "NoSuchKey")
                return {"Body": io.BytesIO(data)}

            def head_object(self, Bucket, Key):
                with parent._lock:
                    if (
                        parent.healed_once
                        and node in parent.resurrect_transient_on_nodes
                        and Key.startswith("transient/")
                    ):
                        return {"ContentLength": 8192}
                    data = parent.buckets.get(Bucket, {}).get(Key)
                if data is None:
                    raise _client_error(404, "NotFound")
                return {"ContentLength": len(data)}

            def list_objects_v2(self, Bucket):
                with parent._lock:
                    keys = sorted(parent.buckets.get(Bucket, {}))
                    if (
                        parent.healed_once
                        and node in parent.resurrect_transient_on_nodes
                        and Bucket != "regression-bug22-storm"
                        and "transient/deleted-during-partition.bin" not in keys
                    ):
                        keys = sorted(keys + ["transient/deleted-during-partition.bin"])
                return {"Contents": [{"Key": key} for key in keys]} if keys else {}

            def delete_bucket(self, Bucket):
                if parent.delete_bucket_delay_seconds > 0 and Bucket.endswith("storm"):
                    time.sleep(parent.delete_bucket_delay_seconds)
                with parent._lock:
                    parent.events.append(("delete_bucket", node, Bucket))
                    live_objects = parent.buckets.get(Bucket, {})
                    if live_objects:
                        if parent.allow_destructive_nonempty_delete:
                            parent.buckets.pop(Bucket, None)
                            parent.pending_residue.pop(Bucket, None)
                            return {}
                        if parent.corrupt_preserved_key:
                            for live_key in list(live_objects):
                                live_objects[live_key] = b"corrupted-by-delete-bucket"
                        raise _client_error(409, "BucketNotEmpty", "The bucket you tried to delete is not empty")

                    raw_dir = parent.raw_residue_dirs.get(Bucket)
                    if raw_dir is not None and raw_dir.exists():
                        raw_files = [path for path in raw_dir.rglob("*") if path.is_file()]
                        if raw_files:
                            if parent.allow_destructive_raw_residue_delete:
                                for path in raw_files:
                                    path.unlink()
                                parent.buckets.pop(Bucket, None)
                                parent.pending_residue.pop(Bucket, None)
                                return {}
                            if parent.wipe_raw_residue_on_409:
                                for path in raw_files:
                                    path.unlink()
                            raise _client_error(409, "BucketNotEmpty", "Bucket contains raw non-object files")

                    residue = parent.pending_residue.get(Bucket, set())
                    if residue and parent.spurious_409_on_storm_delete and Bucket.endswith("storm"):
                        raise _client_error(
                            409,
                            "BucketNotEmpty",
                            "The bucket you tried to delete is not empty (orphan_directory residue)",
                        )

                    # Bug #22C + #22A: settle delete-recovery residue non-destructively and drop stale hints.
                    if residue:
                        for peer in parent.nodes:
                            parent.status_by_node[peer]["dropped_stale_bucket"] += len(residue)
                    parent.pending_residue.pop(Bucket, None)
                    parent.buckets.pop(Bucket, None)
                    parent.storm_deleted = True
                    return {}

            def head_bucket(self, Bucket):
                with parent._lock:
                    exists = Bucket in parent.buckets
                if not exists:
                    raise _client_error(404, "NoSuchBucket")
                return {}

        return type("Session", (), {
            "__enter__": lambda _self: _Client(),
            "__exit__": lambda _self, *_args: False,
        })()


class PoolExpansionRSIRegressionTests(unittest.TestCase):
    # ------------------------------------------------------------------
    # Bug #15 & #18: Unversioned overwrite-then-delete + DeleteBucket
    # ------------------------------------------------------------------

    def test_bug15_18_unversioned_overwrite_delete_under_fault_succeeds_and_deletes_bucket(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = _FaultyUnversionedS3Cluster(root, (1, 2, 3, 4))
            evidence = gate.verify_unversioned_overwrite_delete_bucket_cleanup(
                cluster, (1, 2, 3, 4), fault_node=4,
            )
            self.assertTrue(evidence["bucketDeleted"])
            self.assertIsNone(evidence["deleteBucketError"])
            self.assertTrue(evidence["logAudit"]["clean"])
            self.assertEqual(evidence["logAudit"]["checkedNodes"], [1, 2, 3, 4])
            # Prove fault_node was stopped for overwrite + delete-during-fault, then rejoined before delete-after-rejoin.
            self.assertIn(("stop", 4), cluster.events)
            self.assertIn(("start", 4), cluster.events)
            saved = json.loads((root / "unversioned-overwrite-delete-cleanup.json").read_text())
            self.assertTrue(saved["bucketDeleted"])
            self.assertNotIn("regression-overwrite-delete", cluster.buckets)

    def test_bug15_18_detects_bucket_not_empty_after_unversioned_delete(self):
        with tempfile.TemporaryDirectory() as directory:
            cluster = _FaultyUnversionedS3Cluster(
                Path(directory), (1, 2, 3, 4), bucket_not_empty_on_delete=True,
            )
            with self.assertRaisesRegex(AssertionError, r"BucketNotEmpty.*Bug #15/#18"):
                gate.verify_unversioned_overwrite_delete_bucket_cleanup(
                    cluster, (1, 2, 3, 4), fault_node=4,
                )

    def test_bug15_18_detects_blocked_delete_generation_conflict_and_legacy_ambiguous_logs(self):
        for token, log_line in (
            ("blocked_delete_generation_conflict", "WARN rustfs::ecstore: blocked_delete_generation_conflict key=a"),
            ("DeleteRecoveryLegacyAmbiguous", "ERROR rustfs::heal: DeleteRecoveryLegacyAmbiguous for unversioned xl.meta"),
        ):
            with self.subTest(token=token), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                cluster = _FaultyUnversionedS3Cluster(
                    root, (1, 2, 3, 4),
                    logs_by_node={1: "INFO ok\n", 2: "INFO ok\n", 3: "INFO ok\n", 4: f"{log_line}\n"},
                )
                with self.assertRaisesRegex(AssertionError, token):
                    gate.verify_unversioned_overwrite_delete_bucket_cleanup(
                        cluster, (1, 2, 3, 4), fault_node=4,
                    )
                saved = json.loads((root / "unversioned-overwrite-delete-cleanup.json").read_text())
                self.assertFalse(saved["logAudit"]["clean"])
                self.assertEqual(saved["logAudit"]["findings"][0]["node"], 4)
                self.assertEqual(saved["logAudit"]["findings"][0]["token"], token)

    def test_bug15_18_detects_zombie_resurrection_after_lagging_node_rejoin(self):
        with tempfile.TemporaryDirectory() as directory:
            cluster = _FaultyUnversionedS3Cluster(
                Path(directory), (1, 2, 3, 4),
                resurrect_key_on_fault_node="fault/unversioned/delete-during-fault.bin",
            )
            with self.assertRaisesRegex(AssertionError, r"resurrected deleted unversioned object"):
                gate.verify_unversioned_overwrite_delete_bucket_cleanup(
                    cluster, (1, 2, 3, 4), fault_node=4,
                )

    # ------------------------------------------------------------------
    # Bug #16: Heterogeneous 3-pool expansion (4x4 -> +8x8 -> +12x4)
    # ------------------------------------------------------------------

    def test_bug16_heterogeneous_3pool_4x4_8x8_12x4_scenario_and_admission(self):
        scenario = gate.SCENARIOS_BY_NAME["4x4-to-8x8-to-12x4"]
        self.assertEqual(scenario.display_name, "4x4->+8x8->+12x4")
        self.assertEqual(scenario.total_nodes, 24)
        p0, p1, p2 = scenario.pools
        self.assertEqual((p0.nodes, p0.drives, p0.set_count, p0.stripe_width, p0.parity), (4, 4, 1, 16, 4))
        self.assertEqual((p1.nodes, p1.drives, p1.set_count, p1.stripe_width, p1.parity), (8, 8, 4, 16, 4))
        self.assertEqual((p2.nodes, p2.drives, p2.set_count, p2.stripe_width, p2.parity), (12, 4, 3, 16, 4))
        self.assertTrue(all(pool.tolerates_single_node_read_loss() for pool in scenario.pools))

        allocs = scenario.pool_allocations()
        self.assertEqual([start for start, _ in allocs], [1, 5, 13])
        volumes = " ".join(pool.volumes(start) for start, pool in allocs)
        self.assertEqual(
            volumes,
            "http://node{1...4}:9000/data/rustfs{1...4} "
            "http://node{5...12}:9000/data/rustfs{1...8} "
            "http://node{13...24}:9000/data/rustfs{1...4}",
        )

        # Selectable by canonical name, display alias, or specific mode without polluting default single-host matrix.
        self.assertNotIn("4x4-to-8x8-to-12x4-hot", gate.expected_cases(gate.PROFILES))
        sel_by_display = gate.resolve_selection(None, ["4x4->+8x8->+12x4"])
        self.assertEqual(
            gate.expected_cases(sel_by_display),
            {
                "4x4-to-8x8-to-12x4-hot",
                "4x4-to-8x8-to-12x4-hot-direct",
                "4x4-to-8x8-to-12x4-cold",
                "4x4-to-8x8-to-12x4-equivalence",
            },
        )
        sel_hot_direct = gate.resolve_selection(None, ["4x4-to-8x8-to-12x4-hot-direct"])
        self.assertEqual(gate.expected_cases(sel_hot_direct), {"4x4-to-8x8-to-12x4-hot-direct"})

        # Stepwise heterogeneous admission validator: 4x4 (1x16) -> +8x8 (4x16) -> +12x4 (3x16).
        step1 = gate.validate_heterogeneous_pool_admission((p0,), p1)
        self.assertTrue(step1["admitted"] and step1["heterogeneous"])
        self.assertEqual((step1["uniformStripeWidth"], step1["uniformParity"]), (16, 4))
        self.assertEqual((step1["totalNodes"], step1["totalDrives"], step1["totalSets"]), (12, 80, 5))

        step2 = gate.validate_heterogeneous_pool_admission((p0, p1), p2)
        self.assertTrue(step2["admitted"] and step2["heterogeneous"])
        self.assertEqual((step2["uniformStripeWidth"], step2["uniformParity"]), (16, 4))
        self.assertEqual((step2["totalNodes"], step2["totalDrives"], step2["totalSets"]), (24, 128, 8))

        # Reject mixed stripe width (e.g. 12x4 split into 4 sets -> W=12 != 16) and mixed parity (M=2 != 4).
        with self.assertRaisesRegex(AssertionError, r"stripe width mismatch.*12 != active W=16"):
            gate.validate_heterogeneous_pool_admission((p0, p1), gate.PoolSpec(12, 4, 4, set_count=4))
        with self.assertRaisesRegex(AssertionError, r"STANDARD parity mismatch.*EC:2 != active EC:4"):
            gate.validate_heterogeneous_pool_admission((p0, p1), gate.PoolSpec(12, 4, 2, set_count=3))

        # Verify require_boot and geometry() across all 3 heterogeneous pools.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = gate.Fixture(
                root, root / "rustfs", "image", root, range(1, 25), False,
                node_drives=scenario.node_drives(),
            )
            for node in fixture.nodes:
                fixture.config(node).parent.mkdir(parents=True)
            fixture.stage(fixture.nodes, volumes, width=16, parity=4)
            self.assertEqual(len(fixture.require_boot(fixture.nodes, volumes, scenario.pools, 4)), 24)

            cluster = Mock(evidence=root)
            maintenance_doc = {
                "activePoolCount": 3,
                "activeVolumes": volumes.split(),
                "activePools": [
                    {"setCount": 1, "drivesPerSet": 16, "parityDrives": 4, "endpointCount": 16},
                    {"setCount": 4, "drivesPerSet": 16, "parityDrives": 4, "endpointCount": 64},
                    {"setCount": 3, "drivesPerSet": 16, "parityDrives": 4, "endpointCount": 48},
                ],
            }
            storage_doc = {"info": {"backend": {"DrivesPerSet": [16, 16, 16], "StandardSCParities": [4, 4, 4]}}}
            cluster.admin_ok.side_effect = [maintenance_doc, storage_doc]
            gate.geometry(cluster, (1,), scenario.pools, "heterogeneous-3pool", volumes)

    def test_bug16_heterogeneous_3pool_physical_disk_format_and_placement(self):
        deployment = str(uuid.uuid4())
        data_dir = str(uuid.uuid4())

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def make_pool(name: str, set_count: int, width: int):
                sets = [[str(uuid.uuid4()) for _ in range(width)] for _ in range(set_count)]
                ids = [disk_id for row in sets for disk_id in row]
                entries = []
                for slot, disk_id in enumerate(ids):
                    drive_root = root / f"{name}-{slot}"
                    meta = drive_root / ".rustfs.sys"
                    meta.mkdir(parents=True)
                    (meta / "format.json").write_text(json.dumps({
                        "version": "1",
                        "format": "xl",
                        "id": deployment,
                        "xl": {
                            "version": "3",
                            "this": disk_id,
                            "sets": sets,
                            "distributionAlgo": "SIPMOD+PARITY",
                        },
                    }), encoding="utf-8")
                    entries.append((f"http://{name}-{slot}/disk", drive_root))
                return entries

            def write_object_on_set(pool_entries, set_index: int, key: str):
                start = set_index * 16
                for _, drive_root in pool_entries[start:start + 16]:
                    obj_dir = drive_root / gate.BUCKET / key
                    (obj_dir / data_dir).mkdir(parents=True)
                    (obj_dir / "xl.meta").write_bytes(b"meta")
                    (obj_dir / data_dir / "part.1").write_bytes(b"shard")

            # Real 128-disk heterogeneous layout: 4x4 (1x16) + 8x8 (4x16) + 12x4 (3x16).
            pool0 = make_pool("pool0-4x4", 1, 16)
            pool1 = make_pool("pool1-8x8", 4, 16)
            pool2 = make_pool("pool2-12x4", 3, 16)
            all_pools = [pool0, pool1, pool2]

            captured = disk.capture_pools(all_pools)
            self.assertEqual([row["setCount"] for row in captured], [1, 4, 3])
            self.assertEqual([row["drivesPerSet"] for row in captured], [16, 16, 16])
            self.assertEqual([len(row["disks"]) for row in captured], [16, 64, 48])

            write_object_on_set(pool0, 0, "before/p0")
            write_object_on_set(pool1, 3, "after/p1-set3")
            write_object_on_set(pool2, 2, "after/p2-set2")

            p0_proof = disk.capture_object(all_pools, gate.BUCKET, "before/p0", formats=captured, require_external=True)
            p1_proof = disk.capture_object(all_pools, gate.BUCKET, "after/p1-set3", formats=captured, require_external=True)
            p2_proof = disk.capture_object(all_pools, gate.BUCKET, "after/p2-set2", formats=captured, require_external=True)
            self.assertEqual((p0_proof["poolIndex"], p0_proof["setIndex"]), (0, 0))
            self.assertEqual((p1_proof["poolIndex"], p1_proof["setIndex"]), (1, 3))
            self.assertEqual((p2_proof["poolIndex"], p2_proof["setIndex"]), (2, 2))

            # verify_multi_pool_placement proves writes reach both pool 1 (8x8) and pool 2 (12x4) and cleans up probes.
            written, deleted = [], []

            class ProbeClient:
                def put_object(self, **kwargs):
                    written.append(kwargs["Key"])

                def delete_object(self, **kwargs):
                    deleted.append(kwargs["Key"])

            cluster = Mock(evidence=root)
            cluster.disk_roots.return_value = []
            cluster.s3.return_value = type("Session", (), {
                "__enter__": lambda _s: ProbeClient(),
                "__exit__": lambda _s, *_a: False,
            })()
            placements = iter([
                {"poolIndex": 0, "setIndex": 0},
                {"poolIndex": 1, "setIndex": 3},
                {"poolIndex": 0, "setIndex": 0},
                {"poolIndex": 2, "setIndex": 2},
            ])
            with patch.object(gate, "capture_pools", return_value=[]), patch.object(
                gate, "capture_object", side_effect=lambda *_a, **_k: next(placements)
            ):
                result = gate.verify_multi_pool_placement(
                    cluster, 13, (), (1, 2), limit=8, label="heterogeneous-3pool-placement"
                )
            self.assertTrue(result["placedAll"])
            self.assertEqual(result["observedPools"], [0, 1, 2])
            self.assertEqual(deleted, written)
            self.assertEqual(len(written), 4)

            # Fails clearly if pool 2 never receives any object.
            with patch.object(gate, "capture_pools", return_value=[]), patch.object(
                gate, "capture_object", return_value={"poolIndex": 1, "setIndex": 0}
            ), self.assertRaisesRegex(AssertionError, r"pool\(s\) \[2\]"):
                gate.verify_multi_pool_placement(cluster, 13, (), (1, 2), limit=3, label="missing-pool2")

    # ------------------------------------------------------------------
    # Bug #17: Standby candidate pool mid-format-init retryable preflight
    # ------------------------------------------------------------------

    def test_bug17_classify_preflight_distinguishes_mid_format_init_from_fatal(self):
        self.assertEqual(gate.classify_preflight_response(200, {"readyForHotReload": True}), "ready")
        self.assertEqual(
            gate.classify_preflight_response(
                200, {"readyForHotReload": False, "errors": ["standby candidate pool format.json initializing"]}
            ),
            "retryable",
        )
        self.assertEqual(
            gate.classify_preflight_response(
                503, {"message": "service unavailable: joining peer format init in progress"}
            ),
            "retryable",
        )
        self.assertEqual(
            gate.classify_preflight_response(412, {"retryable": True, "errors": ["unformatted disk on node5"]}),
            "retryable",
        )
        self.assertEqual(
            gate.classify_preflight_response(
                200, {"readyForHotReload": False, "errors": ["stripe width mismatch: drivesPerSet=8 != W=16"]}
            ),
            "fatal",
        )
        self.assertEqual(
            gate.classify_preflight_response(
                412, {"errors": ["STANDARD parity mismatch: EC:2 versus EC:4"]}
            ),
            "fatal",
        )
        self.assertEqual(
            gate.classify_preflight_response(
                412, {"error": "deployment ID mismatch on standby pool"}
            ),
            "fatal",
        )

    def test_bug17_hot_apply_retries_standby_mid_format_init_then_succeeds(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = Mock(evidence=root)
            preflight_calls = 0

            def fake_admin_ok(_node, _method, path, _body=None):
                nonlocal preflight_calls
                if path == "/pools/maintenance/enter":
                    return {"active": True, "configLocked": True}
                if path == "/pools/config/check":
                    return {"valid": True, "canExitMaintenance": True}
                if path == "/pools/preflight":
                    preflight_calls += 1
                    if preflight_calls == 1:
                        raise AssertionError(
                            "node1 /pools/preflight: HTTP 503: standby candidate pool format.json initializing"
                        )
                    if preflight_calls == 2:
                        return {
                            "readyForHotReload": False,
                            "retryable": True,
                            "errors": ["joining peer node5 unformatted disk initializing"],
                        }
                    if preflight_calls == 3:
                        raise ConnectionResetError("standby RPC listener starting")
                    return {"readyForHotReload": True, "errors": []}
                if path == "/pools/maintenance/exit":
                    return {
                        "reloaded": True, "zeroDowntime": True,
                        "previousGeneration": 1, "newGeneration": 2,
                    }
                raise AssertionError(f"Unexpected path: {path}")

            cluster.admin_ok.side_effect = fake_admin_ok
            orig_wait_for = gate.wait_for
            with patch.object(
                gate, "wait_for",
                side_effect=lambda label, cond, timeout=gate.READY_TIMEOUT, poll_interval=0.5: orig_wait_for(
                    label, cond, timeout=timeout, poll_interval=0.001
                ),
            ):
                result = gate.hot_apply(cluster, 1, "expand", "pool0 pool1", lambda: None, label="bug17")
            self.assertTrue(result["reloaded"])
            self.assertEqual(preflight_calls, 4)
            attempts = json.loads((root / "bug17-preflight-attempts.json").read_text())["attempts"]
            self.assertEqual([a["classification"] for a in attempts], ["retryable", "retryable", "retryable", "ready"])
            cluster.admin.assert_not_called()

    def test_bug17_hot_apply_fails_fast_on_fatal_preflight_rejection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = Mock(evidence=root)
            preflight_calls = 0

            def fake_admin_ok(_node, _method, path, _body=None):
                nonlocal preflight_calls
                if path == "/pools/maintenance/enter":
                    return {"active": True, "configLocked": True}
                if path == "/pools/config/check":
                    return {"valid": True, "canExitMaintenance": True}
                if path == "/pools/preflight":
                    preflight_calls += 1
                    return {
                        "readyForHotReload": False,
                        "errors": ["STANDARD parity mismatch: EC:2 does not match EC:4"],
                    }
                raise AssertionError(f"Unexpected path: {path}")

            cluster.admin_ok.side_effect = fake_admin_ok
            with self.assertRaisesRegex(AssertionError, r"rejected fatally.*STANDARD parity mismatch"):
                gate.hot_apply(cluster, 1, "expand", "pool0 pool1", lambda: None, label="bug17-fatal")
            # Must fail on the very first attempt rather than polling until timeout, and abort maintenance.
            self.assertEqual(preflight_calls, 1)
            cluster.admin.assert_called_once_with(
                1, "POST", "/pools/maintenance/exit", {"mode": "expand", "apply": False}
            )

    def test_bug17_console_preflight_retries_mid_format_init_and_fails_fast_on_fatal(self):
        page = MagicMock(url="http://127.0.0.1:9001/rustfs/console/pool-expand")
        candidate = {"mode": "expand", "volumesSpec": "pool0 pool1"}

        def make_response(status: int, payload: dict):
            resp = MagicMock(
                url="http://127.0.0.1:9001/rustfs/admin/v3/pools/preflight",
                request=SimpleNamespace(method="POST", post_data_json=candidate),
                ok=(200 <= status < 300),
                status=status,
            )
            resp.json.return_value = payload
            return resp

        responses = iter([
            make_response(503, {"message": "standby candidate pool format.json initializing"}),
            make_response(200, {"readyForHotReload": False, "retryable": True, "errors": ["peer not ready"]}),
            make_response(200, {"readyForHotReload": True}),
        ])
        page.expect_response.return_value.__enter__.side_effect = lambda: SimpleNamespace(value=next(responses))
        result = console._wait_for_console_preflight(page, candidate, deadline_seconds=5.0, poll_interval=0.001)
        self.assertTrue(result["readyForHotReload"])

        # Fatal rejection must raise immediately without looping.
        fatal_resp = make_response(412, {"errors": ["stripe width mismatch: 8 != 16"]})
        page.expect_response.return_value.__enter__.side_effect = lambda: SimpleNamespace(value=fatal_resp)
        with self.assertRaisesRegex(RuntimeError, r"rejected candidate fatally"):
            console._wait_for_console_preflight(page, candidate, deadline_seconds=5.0, poll_interval=0.001)

    # ------------------------------------------------------------------
    # Bug #19: Post-hot-reload scanner progression & zero lock client errors
    # ------------------------------------------------------------------

    def test_bug19_classify_expansion_transition_local_and_dist(self):
        self.assertEqual(
            gate.classify_expansion_transition((gate.PoolSpec(1, 1, 0),), (gate.PoolSpec(1, 1, 0), gate.PoolSpec(1, 1, 0))),
            "Local->DistErasure",
        )
        self.assertEqual(
            gate.classify_expansion_transition((gate.PoolSpec(1, 4, 2),), (gate.PoolSpec(1, 4, 2), gate.PoolSpec(2, 2, 2))),
            "Local->DistErasure",
        )
        self.assertEqual(
            gate.classify_expansion_transition(
                (gate.PoolSpec(4, 4, 4),), (gate.PoolSpec(4, 4, 4), gate.PoolSpec(4, 8, 4, set_count=2))
            ),
            "DistErasure->+Pool",
        )
        self.assertEqual(
            gate.classify_expansion_transition(
                (gate.PoolSpec(4, 4, 4), gate.PoolSpec(8, 8, 4, set_count=4)),
                gate.HETEROGENEOUS_3POOL_SCENARIO.pools,
            ),
            "DistErasure->+Pool",
        )

    def test_bug19_post_hot_reload_scanner_progression_and_clean_locks(self):
        for transition, nodes in (("Local->DistErasure", (1, 2)), ("DistErasure->+Pool", (1, 2, 3, 4, 5, 6, 7, 8))):
            with self.subTest(transition=transition), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                cluster = Mock(evidence=root)
                cluster.admin_ok.side_effect = [
                    {"scanner_cycle": 3, "scanner_epoch": 1, "last_update": "2026-12-05T00:00:00Z", "objects_total_count": 12},
                    {"scanner_cycle": 3, "scanner_epoch": 1, "last_update": "2026-12-05T00:00:00Z", "objects_total_count": 12},
                    {"scanner_cycle": 4, "scanner_epoch": 1, "last_update": "2026-12-05T00:00:10Z", "objects_total_count": 16},
                ]
                cluster.node_logs.return_value = {n: "INFO scanner cycle 4 completed\n" for n in nodes}
                evidence = gate.verify_post_hot_reload_scanner_and_locks(
                    cluster, nodes, transition=transition, label=f"scanner-{transition.replace('->', '-')}",
                    timeout=5.0, poll_interval=0.001,
                )
                self.assertEqual(evidence["transition"], transition)
                self.assertEqual(evidence["baseline"]["scanner_cycle"], 3)
                self.assertEqual(evidence["after"]["scanner_cycle"], 4)
                self.assertTrue(evidence["logAudit"]["clean"])

    def test_bug19_detects_no_lock_clients_available_in_node_logs(self):
        for transition, nodes, offending in (
            ("Local->DistErasure", (1, 2), 1),
            ("DistErasure->+Pool", (1, 2, 3, 4, 5, 6, 7, 8), 5),
        ):
            with self.subTest(transition=transition), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                cluster = Mock(evidence=root)
                cluster.admin_ok.side_effect = [
                    {"scanner_cycle": 1, "scanner_epoch": 1},
                    {"scanner_cycle": 2, "scanner_epoch": 1},
                ]
                logs = {n: "INFO ok\n" for n in nodes}
                logs[offending] = "ERROR rustfs::lock: No lock clients available during scanner tick\n"
                cluster.node_logs.return_value = logs
                with self.assertRaisesRegex(AssertionError, r"No lock clients available.*Bug #19"):
                    gate.verify_post_hot_reload_scanner_and_locks(
                        cluster, nodes, transition=transition, timeout=5.0, poll_interval=0.001,
                    )
                saved = json.loads((root / "post-hot-reload-scanner.json").read_text())
                self.assertFalse(saved["logAudit"]["clean"])
                self.assertEqual(saved["logAudit"]["findings"][0]["node"], offending)

    def test_bug19_detects_stalled_or_regressed_scanner_cycle(self):
        # Stalled scanner cycle times out cleanly.
        with tempfile.TemporaryDirectory() as directory:
            cluster = Mock(evidence=Path(directory))
            cluster.admin_ok.return_value = {"scanner_cycle": 5, "scanner_epoch": 2}
            with self.assertRaisesRegex(AssertionError, r"Timed out waiting for.*scanner progression"):
                gate.verify_post_hot_reload_scanner_and_locks(
                    cluster, (1, 2), transition="Local->DistErasure", timeout=0.02, poll_interval=0.005,
                )

        # Regressed scanner cycle fails immediately.
        with tempfile.TemporaryDirectory() as directory:
            cluster = Mock(evidence=Path(directory))
            cluster.admin_ok.side_effect = [
                {"scanner_cycle": 5, "scanner_epoch": 2},
                {"scanner_cycle": 3, "scanner_epoch": 2},
            ]
            with self.assertRaisesRegex(AssertionError, r"scanner_cycle regressed from 5 to 3"):
                gate.verify_post_hot_reload_scanner_and_locks(
                    cluster, (1, 2), transition="DistErasure->+Pool", timeout=5.0, poll_interval=0.001,
                )

        # Regressed scanner epoch fails immediately.
        with tempfile.TemporaryDirectory() as directory:
            cluster = Mock(evidence=Path(directory))
            cluster.admin_ok.side_effect = [
                {"scanner_cycle": 5, "scanner_epoch": 2},
                {"scanner_cycle": 6, "scanner_epoch": 1},
            ]
            with self.assertRaisesRegex(AssertionError, r"scanner_epoch regressed from 2 to 1"):
                gate.verify_post_hot_reload_scanner_and_locks(
                    cluster, (1, 2), transition="DistErasure->+Pool", timeout=5.0, poll_interval=0.001,
                )

    # ------------------------------------------------------------------
    # Bug #20: HTTP/1.1 Expect: 100-continue 0-byte PutObject keep-alive
    # ------------------------------------------------------------------

    def test_bug20_http11_zero_byte_expect_continue_closes_and_followup_succeeds(self):
        server = _LoopbackHTTP11ExpectServer(mode="fixed")
        server.start()
        self.addCleanup(server.close)
        creds = Credentials("test-ak", "test-sk")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = Mock(evidence=root, credentials=creds)
            cluster.endpoint.return_value = server.endpoint

            evidence = gate.verify_zero_byte_expect_continue_keepalive(
                cluster, 1, bucket="bug20-bucket", timeout=2.0,
            )
            self.assertEqual(evidence["wire"]["zeroByteStatus"], 200)
            self.assertIn("close", evidence["wire"]["zeroByteConnection"].lower())
            self.assertEqual(evidence["wire"]["followupStatus"], 200)
            self.assertEqual(evidence["boto3"]["zeroByteHttpStatus"], 200)
            self.assertEqual(evidence["boto3"]["followupHttpStatus"], 200)

            # Confirm server received BOTH wire and boto3 0-byte Expect: 100-continue PUTs
            # AND their follow-up non-empty PUTs over distinct connections (no poisoned socket reuse).
            zero_puts = [
                req for req in server.requests
                if req["method"] == "PUT" and req["content_length"] == 0 and "100-continue" in req["expect"]
            ]
            nonempty_puts = [
                req for req in server.requests
                if req["method"] == "PUT" and req["content_length"] > 0
            ]
            self.assertEqual(len(zero_puts), 2)
            self.assertEqual(len(nonempty_puts), 2)
            # Boto3 0-byte PUT and its immediate follow-up non-empty PUT must NOT share the closed socket.
            self.assertNotEqual(zero_puts[1]["conn_id"], nonempty_puts[1]["conn_id"])
            self.assertEqual(server.objects, {})
            saved = json.loads((root / "http11-expect-100-continue.json").read_text())
            self.assertEqual(saved["wire"]["zeroByteStatus"], 200)

    def test_bug20_detects_missing_connection_close_on_zero_byte_expect_continue(self):
        server = _LoopbackHTTP11ExpectServer(mode="missing-close")
        server.start()
        self.addCleanup(server.close)
        creds = Credentials("test-ak", "test-sk")

        with self.assertRaisesRegex(AssertionError, r"Bug #20.*omitted 'Connection: close'"):
            gate.probe_http11_zero_byte_expect_continue(
                server.endpoint, creds, "bug20-bucket", timeout=2.0,
            )

    def test_bug20_detects_keepalive_poisoning_read_timeout_on_followup_put(self):
        server = _LoopbackHTTP11ExpectServer(mode="poison-keepalive")
        server.start()
        self.addCleanup(server.close)
        creds = Credentials("test-ak", "test-sk")

        with self.assertRaisesRegex(AssertionError, r"Bug #20.*keep-alive poisoning or read timeout"):
            gate.probe_boto3_zero_byte_expect_continue_keepalive(
                server.endpoint, creds, "bug20-bucket", timeout=0.35,
            )

    # ------------------------------------------------------------------
    # Bug #21: Decommission watchdog movement-gate writer starvation
    # ------------------------------------------------------------------

    def test_bug21_pool_leader_nodes_and_clean_movement_gate_log_audit(self):
        self.assertEqual(
            gate.pool_leader_nodes(gate.SCENARIOS_BY_NAME["4x4-to-4x4"].pool_allocations()),
            (1, 5),
        )
        self.assertEqual(
            gate.pool_leader_nodes(gate.SCENARIOS_BY_NAME["4x4-to-8x8-to-12x4"].pool_allocations()),
            (1, 5, 13),
        )
        # Healthy logs after rustfs/rustfs commit 4791d5cbe (non-blocking try_refresh_pool_status_meta)
        # must audit clean without false positives.
        healthy_logs = {
            1: (
                "INFO rustfs::decommission: pool_first_endpoint_is_local=true periodic watchdog tick\n"
                "DEBUG rustfs::decommission: try_refresh_pool_status_meta deferred while scanner_publication_lease active\n"
                "INFO rustfs::s3: DeleteBucket usage cleanup completed in 12ms\n"
            ),
            2: "INFO rustfs::scanner: ScannerActivity heartbeat published cycle=7\n",
            5: (
                "INFO rustfs::decommission: try_refresh_pool_status_meta skipped: data_movement_operation_gate busy\n"
                "INFO rustfs::s3: DeleteBucket completed in 9ms\n"
            ),
        }
        audit = gate.audit_movement_gate_starvation_logs(healthy_logs, leader_nodes=(1, 5))
        self.assertTrue(audit["clean"])
        self.assertEqual(audit["checkedNodes"], [1, 2, 5])
        self.assertEqual(audit["leaderNodes"], [1, 5])
        self.assertEqual(audit["findings"], [])

    def test_bug21_log_audit_catches_usage_persist_timeout_and_starvation_markers(self):
        cases = (
            ("usage_persist_task_timed_out", 1, True, "WARN rustfs::scanner: usage_persist_task_timed_out elapsed=60s"),
            ("ScannerActivity", 3, False, "ERROR rustfs::rpc: ScannerActivity RPC timed out waiting for data_movement_operation_gate"),
            ("DeleteBucket", 5, True, "WARN rustfs::s3: DeleteBucket usage cleanup returned 503 ServiceUnavailable after 54s"),
            ("refresh_pool_status_meta", 1, True, "WARN rustfs::decommission: refresh_pool_status_meta starved scanner_publication_lease"),
            ("503", 1, True, "ERROR rustfs::s3: 503 ServiceUnavailable during DeleteBucket usage cleanup"),
        )
        for expected_fragment, offending_node, expected_leader, log_line in cases:
            with self.subTest(fragment=expected_fragment, node=offending_node):
                logs = {n: "INFO healthy\n" for n in (1, 2, 3, 4, 5)}
                logs[offending_node] = f"{log_line}\n"
                audit = gate.audit_movement_gate_starvation_logs(logs, leader_nodes=(1, 5))
                self.assertFalse(audit["clean"])
                self.assertEqual(len(audit["findings"]), 1)
                finding = audit["findings"][0]
                self.assertEqual(finding["node"], offending_node)
                self.assertIs(finding["isLeader"], expected_leader)
                self.assertIn(expected_fragment.lower(), finding["token"].lower())

    def test_bug21_concurrent_scanner_and_delete_bucket_passes_within_latency_bound(self):
        nodes = (1, 2, 3, 4, 5, 6, 7, 8)
        leaders = (1, 5)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = _ConcurrentScannerDeleteCluster(
                root,
                nodes,
                logs_by_node={
                    n: (
                        "INFO rustfs::decommission: try_refresh_pool_status_meta skipped while scanner_publication_lease active\n"
                        if n in leaders else "INFO rustfs::scanner: ScannerActivity cycle ok\n"
                    )
                    for n in nodes
                },
            )
            evidence = gate.verify_delete_bucket_under_concurrent_scanner_activity(
                cluster,
                nodes,
                leader_nodes=leaders,
                iterations=4,
                concurrency=2,
                max_delete_bucket_seconds=1.0,
                scanner_poll_interval=0.005,
            )
            self.assertTrue(evidence["logAudit"]["clean"])
            self.assertEqual(evidence["leaderNodes"], [1, 5])
            self.assertEqual(len(evidence["deleteAttempts"]), 4)
            self.assertEqual({row["node"] for row in evidence["deleteAttempts"]}, {1, 5})
            self.assertTrue(all(row["deleted"] and not row["stalled"] for row in evidence["deleteAttempts"]))
            self.assertLessEqual(evidence["maxObservedDeleteBucketSeconds"], 1.0)
            self.assertGreaterEqual(evidence["scannerPollCount"], 1)
            self.assertEqual(evidence["scannerErrors"], [])
            self.assertEqual(cluster.buckets, {})
            saved = json.loads((root / "movement-gate-delete-bucket-latency.json").read_text())
            self.assertEqual(saved["leaderNodes"], [1, 5])
            self.assertTrue(saved["logAudit"]["clean"])

    def test_bug21_detects_delete_bucket_latency_starvation_stall(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = _ConcurrentScannerDeleteCluster(
                root,
                (1, 2, 3, 4),
                delete_bucket_delay_by_node={1: 0.08},
            )
            with self.assertRaisesRegex(AssertionError, r"DeleteBucket latency exceeded.*Bug #21"):
                gate.verify_delete_bucket_under_concurrent_scanner_activity(
                    cluster,
                    (1, 2, 3, 4),
                    leader_nodes=(1,),
                    iterations=2,
                    concurrency=2,
                    max_delete_bucket_seconds=0.025,
                    scanner_poll_interval=0.005,
                    label="bug21-latency-stall",
                )
            saved = json.loads((root / "bug21-latency-stall.json").read_text())
            self.assertGreaterEqual(saved["maxObservedDeleteBucketSeconds"], 0.025)
            self.assertTrue(any(
                row["stalled"] and row["errorCode"] == "DeleteBucketLatencyExceeded"
                for row in saved["deleteAttempts"]
            ))

    def test_bug21_detects_delete_bucket_503_service_unavailable_and_read_timeout(self):
        with self.subTest(failure="503-ServiceUnavailable"), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = _ConcurrentScannerDeleteCluster(
                root,
                (1, 2, 3, 4),
                delete_bucket_error_by_node={
                    1: _client_error(503, "ServiceUnavailable", "usage cleanup starved on data_movement_operation_gate"),
                },
            )
            with self.assertRaisesRegex(AssertionError, r"HTTP 503 ServiceUnavailable.*Bug #21"):
                gate.verify_delete_bucket_under_concurrent_scanner_activity(
                    cluster,
                    (1, 2, 3, 4),
                    leader_nodes=(1,),
                    iterations=2,
                    concurrency=1,
                    max_delete_bucket_seconds=1.0,
                    scanner_poll_interval=0.005,
                    label="bug21-503",
                )
            saved = json.loads((root / "bug21-503.json").read_text())
            self.assertEqual(saved["deleteAttempts"][0]["httpStatus"], 503)
            self.assertEqual(saved["deleteAttempts"][0]["errorCode"], "ServiceUnavailable")
            self.assertTrue(saved["deleteAttempts"][0]["stalled"])

        with self.subTest(failure="ReadTimeoutError"), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = _ConcurrentScannerDeleteCluster(
                root,
                (1, 2, 3, 4),
                delete_bucket_error_by_node={
                    1: ReadTimeoutError(endpoint_url="http://127.0.0.1:9000", error="timed out after 54s"),
                },
            )
            with self.assertRaisesRegex(AssertionError, r"DeleteBucket timed out.*Bug #21"):
                gate.verify_delete_bucket_under_concurrent_scanner_activity(
                    cluster,
                    (1, 2, 3, 4),
                    leader_nodes=(1,),
                    iterations=1,
                    concurrency=1,
                    max_delete_bucket_seconds=1.0,
                    scanner_poll_interval=0.005,
                    label="bug21-timeout",
                )
            saved = json.loads((root / "bug21-timeout.json").read_text())
            self.assertEqual(saved["deleteAttempts"][0]["errorCode"], "ReadTimeoutError")
            self.assertTrue(saved["deleteAttempts"][0]["stalled"])

    def test_bug21_detects_usage_persist_task_timed_out_and_scanner_errors_during_delete_activity(self):
        with self.subTest(failure="usage_persist_task_timed_out"), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            logs = {n: "INFO ok\n" for n in (1, 2, 3, 4, 5, 6, 7, 8)}
            logs[5] = "WARN rustfs::scanner: usage_persist_task_timed_out while scanner_publication_lease held\n"
            cluster = _ConcurrentScannerDeleteCluster(root, (1, 2, 3, 4, 5, 6, 7, 8), logs_by_node=logs)
            with self.assertRaisesRegex(AssertionError, r"Bug #21.*usage_persist_task_timed_out"):
                gate.verify_delete_bucket_under_concurrent_scanner_activity(
                    cluster,
                    (1, 2, 3, 4, 5, 6, 7, 8),
                    leader_nodes=(1, 5),
                    iterations=2,
                    concurrency=2,
                    max_delete_bucket_seconds=1.0,
                    scanner_poll_interval=0.005,
                    label="bug21-usage-persist-timeout",
                )
            saved = json.loads((root / "bug21-usage-persist-timeout.json").read_text())
            self.assertFalse(saved["logAudit"]["clean"])
            self.assertEqual(saved["logAudit"]["findings"][0]["node"], 5)
            self.assertTrue(saved["logAudit"]["findings"][0]["isLeader"])

        with self.subTest(failure="scanner-poll-error"), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = _ConcurrentScannerDeleteCluster(
                root,
                (1, 2, 3, 4),
                scanner_error=AssertionError("node1 /datausageinfo: HTTP 503: ServiceUnavailable"),
            )
            with self.assertRaisesRegex(AssertionError, r"concurrent scanner/datausageinfo activity failed.*Bug #21"):
                gate.verify_delete_bucket_under_concurrent_scanner_activity(
                    cluster,
                    (1, 2, 3, 4),
                    leader_nodes=(1,),
                    iterations=1,
                    concurrency=1,
                    max_delete_bucket_seconds=1.0,
                    scanner_poll_interval=0.005,
                    label="bug21-scanner-error",
                )
            saved = json.loads((root / "bug21-scanner-error.json").read_text())
            self.assertGreaterEqual(len(saved["scannerErrors"]), 1)
            self.assertIn("503", saved["scannerErrors"][0]["error"])

    # ------------------------------------------------------------------
    # Bug #22 (A/B/C/D): Delete-recovery runtime & immediate DeleteBucket
    # ------------------------------------------------------------------

    def test_bug22_clean_logs_and_log_audit_catches_22a_22b_22c_22d_and_15_18_markers(self):
        # Healthy post-04a97e686 logs — including expected BucketNotFound hint drops,
        # runtime_state MissingQuorum wakeups, non-destructive orphan_directory settlement,
        # legitimate 409 BucketNotEmpty on non-empty/raw-residue buckets, and clean AdoptCommit
        # witness-only null conflict classification — must audit clean without false positives.
        healthy_logs = {
            1: (
                "INFO rustfs::ecstore::delete_recovery: delete_recovery_runtime dropped stale hint on BucketNotFound pending_keys=0 failed=0\n"
                "INFO rustfs::ecstore::delete_recovery: delete_recovery_runtime status failed=0 retries=0 requeued=0 leaked=0 after BucketNotFound\n"
                "DEBUG rustfs::ecstore::delete_recovery: BucketNotFound handled by delete_recovery_runtime failed: 0 failed_count=0\n"
                "INFO rustfs::ecstore::delete_recovery: delete_recovery_runtime 0 failed on BucketNotFound\n"
                "DEBUG rustfs::ecstore::delete_recovery: BucketNotFound for retired bucket; discarded cleanly pending_keys=0\n"
                "DEBUG rustfs::ecstore::delete_recovery: remote peer online via runtime_state; waking MissingQuorum waiters\n"
            ),
            2: (
                "INFO rustfs::ecstore: DeleteBucket settled pending delete_recovery orphan_directory residue non-destructively\n"
                "INFO rustfs::s3: DeleteBucket rejected non-empty bucket regression-bug22-nonempty with 409 BucketNotEmpty\n"
                "INFO rustfs::s3: DeleteBucket returned 409 BucketNotEmpty preserving raw metadata-less residue\n"
            ),
            4: (
                "DEBUG rustfs::ecstore::delete_recovery: AdoptCommit selected per-copy matching receipt peer; "
                "classified witness-only null conflict cleanly failed=0 error=none\n"
                "INFO rustfs::ecstore::delete_recovery: MissingQuorum waiter resumed cleanly across sets\n"
            ),
        }
        clean_audit = gate.audit_delete_recovery_bug22_logs(healthy_logs)
        self.assertTrue(clean_audit["clean"])
        self.assertEqual(clean_audit["checkedNodes"], [1, 2, 4])
        self.assertEqual(clean_audit["categories"], [])
        self.assertEqual(clean_audit["findings"], [])

        regression_cases = (
            (
                "22A-stale-bucket-spin",
                1,
                "WARN rustfs::ecstore::delete_recovery: delete_recovery_runtime failed on BucketNotFound pending_keys=4",
            ),
            (
                "22A-stale-bucket-spin",
                1,
                "WARN rustfs::ecstore::delete_recovery: delete_recovery_runtime BucketNotFound failed=1",
            ),
            (
                "22A-stale-bucket-spin",
                1,
                "WARN rustfs::ecstore::delete_recovery: delete_recovery_runtime BucketNotFound failed=10",
            ),
            (
                "22A-stale-bucket-spin",
                2,
                "WARN rustfs::ecstore::delete_recovery: delete_recovery_runtime BucketNotFound failed_count=2",
            ),
            (
                "22A-stale-bucket-spin",
                2,
                "ERROR rustfs::ecstore::delete_recovery: delete_recovery requeued hint after BucketNotFound",
            ),
            (
                "22B-missing-quorum-stall",
                5,
                "WARN rustfs::ecstore::delete_recovery: MissingQuorum waiter stalled across sets after peer rejoin",
            ),
            (
                "22C-delete-bucket-residue-409",
                1,
                "WARN rustfs::s3: DeleteBucket returned 409 BucketNotEmpty due to orphan_directory residue",
            ),
            (
                "22C-delete-bucket-residue-409",
                3,
                "ERROR rustfs::ecstore: delete_bucket rejected with BucketNotEmpty: stale peer xl.meta",
            ),
            (
                "22D-adopt-commit-outdated-xlmeta",
                4,
                "WARN rustfs::ecstore::delete_recovery: AdoptCommit failed with OutdatedXLMeta; retrying",
            ),
            (
                "22D-adopt-commit-outdated-xlmeta",
                8,
                "ERROR rustfs::ecstore::delete_recovery: AdoptCommit witness-only null conflict unresolved",
            ),
            (
                "15-18-delete-recovery-fault",
                4,
                "WARN rustfs::ecstore: blocked_delete_generation_conflict on lagging peer",
            ),
        )
        for expected_category, offending_node, log_line in regression_cases:
            with self.subTest(category=expected_category, node=offending_node):
                logs = {n: "INFO healthy\n" for n in (1, 2, 3, 4, 5, 8)}
                logs[offending_node] = f"{log_line}\n"
                audit = gate.audit_delete_recovery_bug22_logs(logs)
                self.assertFalse(audit["clean"])
                self.assertIn(expected_category, audit["categories"])
                self.assertTrue(
                    any(row["node"] == offending_node and row["category"] == expected_category for row in audit["findings"])
                )

    def test_bug22_extract_and_probe_delete_recovery_status_contract(self):
        # Direct snake_case, direct camelCase, and nested Admin envelopes all normalize identically.
        samples = (
            {"pending_keys": 0, "failed": 0, "waiting_quorum": 0, "completed": 6, "dropped_stale_bucket": 2},
            {"pendingKeys": 0, "failedCount": 0, "waitingQuorum": 0, "recovered": 6, "droppedStaleBucket": 2},
            {"state": "idle", "delete_recovery_status": {"pending_keys": 0, "failed": 0}},
            {"healOperations": {"deleteRecovery": {"pendingKeys": 0, "failed": 0}}},
            {"info": {"deleteRecoveryStatus": {"pendingKeys": 0, "failedCount": 0}}},
        )
        for payload in samples:
            with self.subTest(keys=sorted(payload.keys())):
                parsed = gate.extract_delete_recovery_status(payload)
                self.assertEqual(parsed["pending_keys"], 0)
                self.assertEqual(parsed["failed"], 0)

        # Malformed payloads (missing counters, booleans, negative ints) must fail loudly.
        invalid_payloads = (
            {"state": "idle"},
            {"pending_keys": 0},
            {"failed": 0},
            {"pending_keys": True, "failed": 0},
            {"pending_keys": 0, "failed": False},
            {"pending_keys": -1, "failed": 0},
            {"pending_keys": 0, "failed": 0, "waiting_quorum": -2},
        )
        for bad in invalid_payloads:
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                gate.extract_delete_recovery_status(bad)

        # Endpoint fallback order includes GET /scanner/status first, then background-heal, delete-recovery, and info.
        self.assertIn(("GET", "/scanner/status"), gate.DELETE_RECOVERY_STATUS_ENDPOINTS)
        self.assertEqual(gate.DELETE_RECOVERY_STATUS_ENDPOINTS[0], ("GET", "/scanner/status"))
        for endpoint in ("/scanner/status", "/background-heal/status", "/delete-recovery/status", "/info"):
            with self.subTest(endpoint=endpoint), tempfile.TemporaryDirectory() as directory:
                cluster = _PartitionDeleteRecoveryCluster(
                    Path(directory), (1, 2), status_endpoint=endpoint,
                )
                status = gate.probe_delete_recovery_status(cluster, 1)
                self.assertEqual(status["pending_keys"], 0)
                self.assertEqual(status["failed"], 0)

        # All endpoints returning 503 or lacking delete_recovery_status must fail loudly.
        unavailable = Mock()
        unavailable.admin.return_value = (503, {"error": "ServiceUnavailable"})
        with self.assertRaisesRegex(AssertionError, r"unable to retrieve delete_recovery_status"):
            gate.probe_delete_recovery_status(unavailable, 1)

        # Custom status_probe callback and admin_ok-only fallback both work cleanly.
        probed = gate.probe_delete_recovery_status(
            unavailable, 2, status_probe=lambda n: {"pending_keys": 0, "failed": n},
        )
        self.assertEqual((probed["pending_keys"], probed["failed"]), (0, 2))

        admin_ok_only = SimpleNamespace(
            admin_ok=lambda _node, _method, _path: {"delete_recovery": {"pending_keys": 0, "failed": 0}},
        )
        fallback = gate.probe_delete_recovery_status(admin_ok_only, 1)
        self.assertEqual((fallback["pending_keys"], fallback["failed"]), (0, 0))

        # Standalone verify_delete_recovery_settled detects transient post-settlement stability regressions
        # even when pending_keys returns to 0 on the final sample, and writes JSON evidence.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sequence = iter([
                {"pending_keys": 0, "failed": 0},
                {"pending_keys": 1, "failed": 0},
                {"pending_keys": 0, "failed": 0},
            ])
            stub_cluster = SimpleNamespace(evidence=root)
            with self.assertRaisesRegex(AssertionError, r"regressed after settlement during stability re-check.*Bug #22A"):
                gate.verify_delete_recovery_settled(
                    stub_cluster,
                    (1,),
                    timeout=0.5,
                    poll_interval=0.002,
                    stability_checks=2,
                    label="bug22a-stability-blip",
                    status_probe=lambda _node: next(sequence),
                )
            saved = json.loads((root / "bug22a-stability-blip.json").read_text())
            self.assertFalse(saved["settled"])
            self.assertEqual(len(saved["stabilityRegressions"]), 1)
            self.assertEqual(saved["stabilityRegressions"][0]["observed"]["pending_keys"], 1)

    def test_bug22_burst_overwrite_delete_partition_recovery_immediate_delete_bucket_passes(self):
        # Multi-set / multi-pool cluster (pool 0: nodes 1..4, pool 1: nodes 5..8) with one
        # partitioned peer per pool (4, 8), pre-existing non-zero baseline failed counts on
        # surviving nodes (to verify delta accounting), and a real raw metadata-less residue file.
        nodes = (1, 2, 3, 4, 5, 6, 7, 8)
        fault_nodes = (4, 8)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw_bucket = "regression-bug22-raw-residue"
            raw_dir = root / "disk-raw-bucket"
            raw_file = raw_dir / "untracked-dir" / "raw-without-xlmeta.dat"
            raw_payload = b"raw-metadata-less-residue-must-remain-untouched"
            raw_sha256 = hashlib.sha256(raw_payload).hexdigest()

            cluster = _PartitionDeleteRecoveryCluster(
                root,
                nodes,
                baseline_failed_by_node={1: 2, 4: 5, 5: 1, 8: 3},
                settle_polls_required=2,
            )

            def inject_raw_residue(bucket_name: str) -> dict[str, object]:
                raw_file.parent.mkdir(parents=True, exist_ok=True)
                raw_file.write_bytes(raw_payload)
                cluster.register_raw_residue_dir(bucket_name, raw_dir)
                return {"path": str(raw_file), "sha256": raw_sha256}

            def verify_raw_residue(_bucket_name: str, info: dict[str, object]) -> bool:
                target = Path(str(info["path"]))
                return target.is_file() and hashlib.sha256(target.read_bytes()).hexdigest() == info["sha256"]

            def cleanup_raw_residue(_bucket_name: str, info: dict[str, object]) -> None:
                Path(str(info["path"])).unlink()

            evidence = gate.verify_burst_overwrite_delete_partition_recovery_cleanup(
                cluster,
                nodes,
                fault_nodes,
                raw_residue_bucket=raw_bucket,
                object_count=8,
                overwrite_rounds=3,
                concurrency=4,
                max_delete_bucket_seconds=2.0,
                max_recovery_settle_seconds=2.0,
                poll_interval=0.005,
                stability_checks=2,
                raw_residue_injector=inject_raw_residue,
                raw_residue_verifier=verify_raw_residue,
                raw_residue_cleanup=cleanup_raw_residue,
            )

            self.assertTrue(evidence["stormDelete"]["deleted"])
            self.assertEqual(evidence["stormDelete"]["httpStatus"], 204)
            self.assertTrue(all(code == 404 for code in evidence["stormDelete"]["headBucketStatuses"].values()))
            self.assertEqual(evidence["nonEmptyBucket"]["rejectedHttpStatus"], 409)
            self.assertEqual(evidence["nonEmptyBucket"]["rejectedErrorCode"], "BucketNotEmpty")
            self.assertEqual(evidence["nonEmptyBucket"]["preservedVerifiedNodes"], list(nodes))
            self.assertTrue(evidence["nonEmptyBucket"]["cleanedUp"])
            self.assertEqual(evidence["rawResidueBucket"]["rejectedHttpStatus"], 409)
            self.assertEqual(evidence["rawResidueBucket"]["rejectedErrorCode"], "BucketNotEmpty")
            self.assertTrue(evidence["rawResidueBucket"]["residuePreserved"])
            self.assertTrue(evidence["rawResidueBucket"]["cleanedUp"])
            self.assertTrue(evidence["recoverySettlement"]["settled"])
            self.assertGreaterEqual(evidence["recoverySettlement"]["pollCount"], 2)
            self.assertEqual(evidence["recoverySettlement"]["restartedNodes"], [4, 8])
            # Verify baseline failed accounting: surviving node1 stayed at 2; restarted node4/8 stayed at 0.
            self.assertEqual(evidence["recoverySettlement"]["effectiveBaselineFailed"]["1"], 2)
            self.assertEqual(evidence["recoverySettlement"]["effectiveBaselineFailed"]["4"], 0)
            self.assertEqual(evidence["recoverySettlement"]["effectiveBaselineFailed"]["8"], 0)
            self.assertTrue(evidence["logAudit"]["clean"])
            self.assertEqual(cluster.buckets, {})
            # Confirm DeleteBucket(storm_bucket) was issued immediately after the last post-rejoin delete_object.
            delete_idx = next(
                idx for idx, ev in enumerate(cluster.events)
                if ev[0] == "delete_bucket" and ev[2] == "regression-bug22-storm"
            )
            self.assertEqual(cluster.events[delete_idx - 1][0], "delete_object")
            saved = json.loads((root / "bug22-delete-recovery-partition-cleanup.json").read_text())
            self.assertTrue(saved["recoverySettlement"]["settled"])
            self.assertTrue(saved["logAudit"]["clean"])

    def test_bug22a_detects_stale_bucket_pending_keys_leak_and_failed_spin(self):
        nodes = (1, 2, 3, 4)

        with self.subTest(failure="pending-keys-leak"), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = _PartitionDeleteRecoveryCluster(
                root, nodes, leak_pending_keys_by_node={2: 3},
            )
            with self.assertRaisesRegex(AssertionError, r"pending_keys failed to drain.*Bug #22A"):
                gate.verify_burst_overwrite_delete_partition_recovery_cleanup(
                    cluster, nodes, fault_node=4,
                    object_count=4, overwrite_rounds=2, concurrency=2,
                    max_delete_bucket_seconds=1.0, max_recovery_settle_seconds=0.03,
                    poll_interval=0.005, label="bug22a-pending-leak",
                )
            saved = json.loads((root / "bug22a-pending-leak.json").read_text())
            self.assertEqual(saved["recoverySettlement"]["pendingLeaks"], [{"node": 2, "pendingKeys": 3}])

        with self.subTest(failure="surviving-node-failed-spin"), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = _PartitionDeleteRecoveryCluster(
                root, nodes,
                baseline_failed_by_node={1: 1},
                spin_failed_on_delete_by_node={1: 2},
                settle_polls_required=1,
            )
            with self.assertRaisesRegex(AssertionError, r"delete_recovery_status\.failed incremented.*Bug #22A"):
                gate.verify_burst_overwrite_delete_partition_recovery_cleanup(
                    cluster, nodes, fault_node=4,
                    object_count=4, overwrite_rounds=2, concurrency=2,
                    max_delete_bucket_seconds=1.0, max_recovery_settle_seconds=0.5,
                    poll_interval=0.005, label="bug22a-failed-spin",
                )
            saved = json.loads((root / "bug22a-failed-spin.json").read_text())
            self.assertEqual(saved["recoverySettlement"]["failedLeaks"][0]["node"], 1)
            self.assertEqual(saved["recoverySettlement"]["failedLeaks"][0]["delta"], 2)

        with self.subTest(failure="restarted-peer-failed-spin-below-prestop-baseline"), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # Even though node4 had baseline failed=5 before stop, restarting node4 reset its
            # counter to 0; spinning up to failed=2 after rejoin must still be caught!
            cluster = _PartitionDeleteRecoveryCluster(
                root, nodes,
                baseline_failed_by_node={4: 5},
                spin_failed_on_delete_by_node={4: 2},
                settle_polls_required=1,
            )
            with self.assertRaisesRegex(AssertionError, r"delete_recovery_status\.failed incremented.*Bug #22A"):
                gate.verify_burst_overwrite_delete_partition_recovery_cleanup(
                    cluster, nodes, fault_node=4,
                    object_count=4, overwrite_rounds=2, concurrency=2,
                    max_delete_bucket_seconds=1.0, max_recovery_settle_seconds=0.5,
                    poll_interval=0.005, label="bug22a-restarted-spin",
                )
            saved = json.loads((root / "bug22a-restarted-spin.json").read_text())
            leak = saved["recoverySettlement"]["failedLeaks"][0]
            self.assertEqual((leak["node"], leak["baselineFailed"], leak["observedFailed"]), (4, 0, 2))
            self.assertTrue(leak["restarted"])

        with self.subTest(failure="post-settlement-delayed-failed-spin"), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = _PartitionDeleteRecoveryCluster(
                root, nodes,
                spin_failed_after_settle_by_node={3: 1},
                settle_polls_required=1,
            )
            with self.assertRaisesRegex(AssertionError, r"delete_recovery_status\.failed incremented.*Bug #22A"):
                gate.verify_burst_overwrite_delete_partition_recovery_cleanup(
                    cluster, nodes, fault_node=4,
                    object_count=4, overwrite_rounds=2, concurrency=2,
                    max_delete_bucket_seconds=1.0, max_recovery_settle_seconds=0.5,
                    poll_interval=0.005, stability_checks=1, label="bug22a-delayed-spin",
                )
            saved = json.loads((root / "bug22a-delayed-spin.json").read_text())
            self.assertGreaterEqual(len(saved["recoverySettlement"]["stabilityRegressions"]), 1)

    def test_bug22b_detects_missing_quorum_waiter_stall_after_peer_return(self):
        nodes = (1, 2, 3, 4, 5, 6, 7, 8)
        with self.subTest(failure="waiting-quorum-stall"), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = _PartitionDeleteRecoveryCluster(
                root, nodes, stall_missing_quorum_by_node={5: 2},
            )
            with self.assertRaisesRegex(AssertionError, r"MissingQuorum delete-recovery waiters stalled.*Bug #22B"):
                gate.verify_burst_overwrite_delete_partition_recovery_cleanup(
                    cluster, nodes, fault_node=(4, 8),
                    object_count=6, overwrite_rounds=2, concurrency=3,
                    max_delete_bucket_seconds=1.0, max_recovery_settle_seconds=0.03,
                    poll_interval=0.005, label="bug22b-quorum-stall",
                )
            saved = json.loads((root / "bug22b-quorum-stall.json").read_text())
            self.assertEqual(saved["recoverySettlement"]["quorumStalls"][0]["node"], 5)
            self.assertEqual(saved["recoverySettlement"]["quorumStalls"][0]["waitingQuorum"], 2)

        with self.subTest(failure="missing-quorum-stall-log"), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            logs = {n: "INFO ok\n" for n in nodes}
            logs[5] = "WARN rustfs::ecstore::delete_recovery: MissingQuorum waiter stalled after peer 8 rejoined\n"
            cluster = _PartitionDeleteRecoveryCluster(root, nodes, logs_by_node=logs, settle_polls_required=1)
            with self.assertRaisesRegex(AssertionError, r"Bug #22.*22B-missing-quorum-stall"):
                gate.verify_burst_overwrite_delete_partition_recovery_cleanup(
                    cluster, nodes, fault_node=(4, 8),
                    object_count=4, overwrite_rounds=2, concurrency=2,
                    max_delete_bucket_seconds=1.0, max_recovery_settle_seconds=0.5,
                    poll_interval=0.005, label="bug22b-stall-log",
                )
            saved = json.loads((root / "bug22b-stall-log.json").read_text())
            self.assertIn("22B-missing-quorum-stall", saved["logAudit"]["categories"])

    def test_bug22c_detects_spurious_409_and_enforces_non_destructive_bucket_contracts(self):
        nodes = (1, 2, 3, 4)

        with self.subTest(failure="spurious-409-on-storm-bucket"), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = _PartitionDeleteRecoveryCluster(
                root, nodes, spurious_409_on_storm_delete=True,
            )
            with self.assertRaisesRegex(AssertionError, r"spuriously returned HTTP 409 BucketNotEmpty.*Bug #22C"):
                gate.verify_burst_overwrite_delete_partition_recovery_cleanup(
                    cluster, nodes, fault_node=4,
                    object_count=6, overwrite_rounds=2, concurrency=3,
                    max_delete_bucket_seconds=1.0, max_recovery_settle_seconds=0.5,
                    poll_interval=0.005, label="bug22c-spurious-409",
                )
            saved = json.loads((root / "bug22c-spurious-409.json").read_text())
            self.assertEqual(saved["stormDelete"]["httpStatus"], 409)
            self.assertEqual(saved["stormDelete"]["errorCode"], "BucketNotEmpty")
            self.assertFalse(saved["stormDelete"]["deleted"])

        with self.subTest(failure="destructive-nonempty-bucket-delete"), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = _PartitionDeleteRecoveryCluster(
                root, nodes, allow_destructive_nonempty_delete=True, settle_polls_required=1,
            )
            with self.assertRaisesRegex(AssertionError, r"destructively deleted real non-empty bucket.*Bug #22C"):
                gate.verify_burst_overwrite_delete_partition_recovery_cleanup(
                    cluster, nodes, fault_node=4,
                    object_count=4, overwrite_rounds=2, concurrency=2,
                    max_delete_bucket_seconds=1.0, max_recovery_settle_seconds=0.5,
                    poll_interval=0.005, label="bug22c-destructive-nonempty",
                )
            saved = json.loads((root / "bug22c-destructive-nonempty.json").read_text())
            self.assertTrue(saved["nonEmptyBucket"]["deletedDestructively"])

        with self.subTest(failure="corrupted-preserved-object"), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = _PartitionDeleteRecoveryCluster(
                root, nodes, corrupt_preserved_key=True, settle_polls_required=1,
            )
            with self.assertRaisesRegex(AssertionError, r"preserved object SHA-256 mismatch"):
                gate.verify_burst_overwrite_delete_partition_recovery_cleanup(
                    cluster, nodes, fault_node=4,
                    object_count=4, overwrite_rounds=2, concurrency=2,
                    max_delete_bucket_seconds=1.0, max_recovery_settle_seconds=0.5,
                    poll_interval=0.005, label="bug22c-corrupted-live",
                )

        # Standalone raw metadata-less residue preservation contract (real temp file without xl.meta).
        for mode, expected_regex in (
            ("preserved", None),
            ("destructive-delete", r"destructively removed bucket.*raw metadata-less residue.*Bug #22C"),
            ("wiped-on-409", r"mutated or removed raw metadata-less residue.*Bug #22C"),
        ):
            with self.subTest(raw_residue_mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                raw_dir = root / "raw-disk"
                raw_file = raw_dir / "orphan.bin"
                raw_bytes = b"untouched-raw-bytes-without-xl-meta"
                raw_hash = hashlib.sha256(raw_bytes).hexdigest()
                cluster = _PartitionDeleteRecoveryCluster(
                    root,
                    nodes,
                    allow_destructive_raw_residue_delete=(mode == "destructive-delete"),
                    wipe_raw_residue_on_409=(mode == "wiped-on-409"),
                )

                def _inject(bucket_name: str, _raw_dir=raw_dir, _raw_file=raw_file, _cluster=cluster) -> dict[str, object]:
                    _raw_dir.mkdir(parents=True, exist_ok=True)
                    _raw_file.write_bytes(raw_bytes)
                    _cluster.register_raw_residue_dir(bucket_name, _raw_dir)
                    return {"path": str(_raw_file), "sha256": raw_hash}

                def _verify(_bucket_name: str, info: dict[str, object]) -> bool:
                    target = Path(str(info["path"]))
                    return target.is_file() and hashlib.sha256(target.read_bytes()).hexdigest() == info["sha256"]

                def _cleanup(_bucket_name: str, info: dict[str, object]) -> None:
                    target = Path(str(info["path"]))
                    if target.exists():
                        target.unlink()

                if expected_regex is None:
                    report = gate.verify_delete_bucket_preserves_raw_metadata_less_residue(
                        cluster, 1, "raw-residue-ok",
                        residue_injector=_inject, residue_verifier=_verify, cleanup=_cleanup,
                        label="bug22c-raw-ok",
                    )
                    self.assertEqual(report["rejectedHttpStatus"], 409)
                    self.assertEqual(report["rejectedErrorCode"], "BucketNotEmpty")
                    self.assertTrue(report["residuePreserved"])
                    self.assertTrue(report["cleanedUp"])
                else:
                    with self.assertRaisesRegex(AssertionError, expected_regex):
                        gate.verify_delete_bucket_preserves_raw_metadata_less_residue(
                            cluster, 1, f"raw-residue-{mode}",
                            residue_injector=_inject, residue_verifier=_verify, cleanup=_cleanup,
                            label=f"bug22c-raw-{mode}",
                        )

    def test_bug22d_detects_adopt_commit_outdated_xlmeta_loop_and_zombie_resurrection(self):
        nodes = (1, 2, 3, 4)

        with self.subTest(failure="adopt-commit-outdated-xlmeta-log"), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            logs = {n: "INFO ok\n" for n in nodes}
            logs[4] = "ERROR rustfs::ecstore::delete_recovery: AdoptCommit looping on OutdatedXLMeta witness-only conflict\n"
            cluster = _PartitionDeleteRecoveryCluster(root, nodes, logs_by_node=logs, settle_polls_required=1)
            with self.assertRaisesRegex(AssertionError, r"Bug #22.*22D-adopt-commit-outdated-xlmeta"):
                gate.verify_burst_overwrite_delete_partition_recovery_cleanup(
                    cluster, nodes, fault_node=4,
                    object_count=4, overwrite_rounds=2, concurrency=2,
                    max_delete_bucket_seconds=1.0, max_recovery_settle_seconds=0.5,
                    poll_interval=0.005, label="bug22d-adopt-log",
                )
            saved = json.loads((root / "bug22d-adopt-log.json").read_text())
            self.assertIn("22D-adopt-commit-outdated-xlmeta", saved["logAudit"]["categories"])
            self.assertEqual(saved["logAudit"]["findings"][0]["node"], 4)

        with self.subTest(failure="lagging-peer-zombie-resurrection"), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = _PartitionDeleteRecoveryCluster(
                root, nodes, resurrect_transient_on_nodes=(4,), settle_polls_required=1,
            )
            with self.assertRaisesRegex(AssertionError, r"resurrected deleted transient key.*Bug #22D"):
                gate.verify_burst_overwrite_delete_partition_recovery_cleanup(
                    cluster, nodes, fault_node=4,
                    object_count=4, overwrite_rounds=2, concurrency=2,
                    max_delete_bucket_seconds=1.0, max_recovery_settle_seconds=0.5,
                    poll_interval=0.005, label="bug22d-zombie",
                )

        with self.subTest(failure="delete-bucket-latency-exceeded"), tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = _PartitionDeleteRecoveryCluster(
                root, nodes, delete_bucket_delay_seconds=0.06, settle_polls_required=1,
            )
            with self.assertRaisesRegex(AssertionError, r"exceeding bound.*Bug #22B/Bug #22C/Bug #22D"):
                gate.verify_burst_overwrite_delete_partition_recovery_cleanup(
                    cluster, nodes, fault_node=4,
                    object_count=4, overwrite_rounds=2, concurrency=2,
                    max_delete_bucket_seconds=0.02, max_recovery_settle_seconds=0.5,
                    poll_interval=0.005, label="bug22d-delete-slow",
                )

    def test_bug22_tolerates_rustfs_9942_without_http_delete_recovery_status_and_fails_on_503(self):
        nodes = (1, 2, 3, 4)

        # 1. Real RustFS #9942 Admin endpoints return HTTP 200 (/scanner/status, /background-heal/status, /info)
        #    WITHOUT an HTTP delete_recovery_status section (and /background-heal/status may have an unrelated
        #    top-level "failed": 0 field). Must succeed cleanly with statusAvailable=False and settled=None!
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cluster = _PartitionDeleteRecoveryCluster(
                root, nodes, status_endpoint="rustfs-9942-no-http-status",
            )
            self.assertIsNone(gate.probe_delete_recovery_status(cluster, 1, allow_unsupported=True))
            evidence = gate.verify_burst_overwrite_delete_partition_recovery_cleanup(
                cluster, nodes, fault_node=4,
                object_count=4, overwrite_rounds=2, concurrency=2,
                max_delete_bucket_seconds=1.0, max_recovery_settle_seconds=0.5,
                poll_interval=0.005, stability_checks=1,
                label="bug22-rustfs-9942-no-http-status",
            )
            self.assertTrue(evidence["stormDelete"]["deleted"])
            self.assertFalse(evidence["recoverySettlement"]["statusAvailable"])
            self.assertIsNone(evidence["recoverySettlement"]["settled"])
            self.assertTrue(evidence["logAudit"]["clean"])

        # 2. Even without HTTP delete_recovery_status, Bug #22C spurious 409 and Bug #22 logs MUST STILL FAIL!
        with self.subTest(failure="9942-spurious-409"), tempfile.TemporaryDirectory() as directory:
            cluster = _PartitionDeleteRecoveryCluster(
                Path(directory), nodes,
                status_endpoint="rustfs-9942-no-http-status",
                spurious_409_on_storm_delete=True,
            )
            with self.assertRaisesRegex(AssertionError, r"spuriously returned HTTP 409 BucketNotEmpty.*Bug #22C"):
                gate.verify_burst_overwrite_delete_partition_recovery_cleanup(
                    cluster, nodes, fault_node=4,
                    object_count=4, overwrite_rounds=2, concurrency=2,
                    max_delete_bucket_seconds=1.0, max_recovery_settle_seconds=0.5,
                    poll_interval=0.005, label="bug22-9942-409",
                )

        # 3. If ALL Admin endpoints return 503, probe MUST FAIL loudly even with require_status_endpoint=False!
        with self.subTest(failure="all-admin-endpoints-503"), tempfile.TemporaryDirectory() as directory:
            cluster = _PartitionDeleteRecoveryCluster(Path(directory), nodes)
            cluster.admin = Mock(return_value=(503, {"error": "ServiceUnavailable"}))
            with self.assertRaisesRegex(AssertionError, r"unable to retrieve delete_recovery_status"):
                gate.verify_burst_overwrite_delete_partition_recovery_cleanup(
                    cluster, nodes, fault_node=4,
                    object_count=4, overwrite_rounds=2, concurrency=2,
                    max_delete_bucket_seconds=1.0, max_recovery_settle_seconds=0.5,
                    poll_interval=0.005, require_status_endpoint=False,
                    label="bug22-503-outage",
                )

    def test_bug22_and_rsi_helpers_are_wired_into_live_positive_trial_and_run_gate(self):
        # Verify single-node write-loss quorum classification across release profiles.
        self.assertFalse(gate.PoolSpec(1, 4, 2).tolerates_single_node_write_loss())
        self.assertFalse(gate.PoolSpec(2, 2, 2).tolerates_single_node_write_loss())
        self.assertFalse(gate.PoolSpec(2, 4, 2).tolerates_single_node_write_loss())
        self.assertTrue(gate.PoolSpec(3, 2, 3).tolerates_single_node_write_loss())
        self.assertTrue(gate.PoolSpec(4, 2, 4).tolerates_single_node_write_loss())
        self.assertTrue(gate.PoolSpec(4, 4, 4).tolerates_single_node_write_loss())
        self.assertTrue(gate.PoolSpec(4, 8, 4, set_count=2).tolerates_single_node_write_loss())
        self.assertTrue(gate.PoolSpec(8, 8, 4, set_count=4).tolerates_single_node_write_loss())
        self.assertTrue(gate.PoolSpec(12, 4, 4, set_count=3).tolerates_single_node_write_loss())

        scenario = gate.SCENARIOS_BY_NAME["4x4-to-4x4"]
        nodes = tuple(range(1, scenario.total_nodes + 1))

        class _LivePositiveTrialCluster(_PartitionDeleteRecoveryCluster):
            """Simulated 8-node RustFS #9942 cluster exercising positive_trial & run_gate end-to-end."""

            def __init__(self, evidence: Path, disk_root: Path, *, spurious_409: bool = False):
                super().__init__(
                    evidence,
                    nodes,
                    status_endpoint="rustfs-9942-no-http-status",
                    spurious_409_on_storm_delete=spurious_409,
                )
                self.credentials = Credentials("test-ak", "test-sk")
                self.secret = "test-sk"
                self._disk_root = disk_root
                self._pids = {n: (100 + n, "t0") for n in nodes}
                self._scanner_cycle = 1
                self.pool0_drive_roots: list[Path] = []
                for drive in range(16):
                    path = disk_root / f"pool0-drive-{drive}"
                    path.mkdir(parents=True, exist_ok=True)
                    self.pool0_drive_roots.append(path)

            def stage(self, *_args, **_kwargs):
                return None

            def start_new(self, target_nodes):
                self.start(target_nodes)

            def processes(self, target_nodes):
                return {n: self._pids[n] for n in target_nodes}

            def config_state(self, target_nodes):
                return {n: {"values": {}} for n in target_nodes}

            def require_boot(self, target_nodes, volumes, *_args, **_kwargs):
                return {n: {"values": {"RUSTFS_VOLUMES": volumes}} for n in target_nodes}

            def state(self, node: int):
                return {"Running": node not in self.stopped}

            def ready(self, node: int) -> bool:
                return node not in self.stopped

            def disk_roots(self, pools):
                result = []
                for start, profile in pools:
                    if start == 1:
                        result.append([(f"pool0:{i}", p) for i, p in enumerate(self.pool0_drive_roots[:profile.total_drives])])
                    else:
                        result.append([(f"pool{start}:{i}", self._disk_root) for i in range(profile.total_drives)])
                return result

            def admin_ok(self, node: int, method: str, path: str, _body=None):
                if method == "GET" and path == "/datausageinfo":
                    with self._lock:
                        self._scanner_cycle += 1
                        cycle = self._scanner_cycle
                    return {"scanner_cycle": cycle, "scanner_epoch": 1, "objects_total_count": 8}
                raise AssertionError(f"Unexpected admin_ok: {method} {path}")

            def s3(self, node: int):
                base_session = super().s3(node)
                parent = self

                class _DiskAwareClient:
                    def __init__(self, inner):
                        self._inner = inner

                    def __getattr__(self, item):
                        return getattr(self._inner, item)

                    def create_bucket(self, Bucket):
                        if Bucket == "regression-bug22-raw-residue":
                            for drive_root in parent.pool0_drive_roots:
                                (drive_root / Bucket).mkdir(parents=True, exist_ok=True)
                            parent.register_raw_residue_dir(Bucket, parent.pool0_drive_roots[0] / Bucket)
                        return self._inner.create_bucket(Bucket=Bucket)

                    def delete_bucket(self, Bucket):
                        return self._inner.delete_bucket(Bucket=Bucket)

                return type("Session", (), {
                    "__enter__": lambda _self: _DiskAwareClient(base_session.__enter__()),
                    "__exit__": lambda _self, *a: base_session.__exit__(*a),
                })()

        def run_simulated_gate(*, spurious_409: bool) -> tuple[dict, Path]:
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            root = Path(tmp.name)
            evidence_dir = root / "evidence"
            evidence_dir.mkdir()
            disk_dir = root / "disks"
            disk_dir.mkdir()

            disk_1 = [{"poolIndex": 0, "backend": "xl", "distributionAlgorithm": "SIPMOD+PARITY", "sets": [["a"]]}]
            disk_2 = [
                {"poolIndex": 0, "backend": "xl", "distributionAlgorithm": "SIPMOD+PARITY", "sets": [["a"]]},
                {"poolIndex": 1, "backend": "xl", "distributionAlgorithm": "SIPMOD+PARITY", "sets": [["b"]]},
            ]
            disk_retired = [{"poolIndex": 0, "backend": "xl", "distributionAlgorithm": "SIPMOD+PARITY", "sets": [["b"]]}]
            disk_seq = iter([(disk_1, {}), (disk_2, {}), (disk_2, {}), (disk_2, {"before/00": {"poolIndex": 1}}), (disk_retired, {})])

            def fake_hot_apply(_cluster, _coord, apply_mode, _cand, prepare, traffic=None, label=None):
                prepare()
                if traffic is not None:
                    traffic["begin"] = 1.0
                    traffic["end"] = 1.1
                if apply_mode == "expand":
                    return {"reloaded": True, "zeroDowntime": True, "previousGeneration": 1, "newGeneration": 2, "previousPoolCount": 1, "newPoolCount": 2}
                return {"reloaded": True, "zeroDowntime": True, "previousGeneration": 2, "newGeneration": 3, "previousPoolCount": 2, "newPoolCount": 1}

            def fake_fixture(_binary, _image, out_dir, label, *_args, **_kwargs):
                case_evidence = out_dir / label
                case_evidence.mkdir(parents=True, exist_ok=True)
                cluster = _LivePositiveTrialCluster(case_evidence, disk_dir, spurious_409=spurious_409)
                return type("Ctx", (), {
                    "__enter__": lambda _s: cluster,
                    "__exit__": lambda _s, *_a: False,
                })()

            selection = gate.resolve_selection(None, ["4x4-to-4x4-hot"])
            with patch.object(gate, "fixture", side_effect=fake_fixture), \
                 patch.object(gate, "put_fixtures", return_value={"before/00": "sha"}), \
                 patch.object(gate, "seed_history", return_value={"versions/0": {"versions": {"v1": "h1"}, "marker": None, "latest": "v1"}}), \
                 patch.object(gate, "verify_objects"), \
                 patch.object(gate, "verify_history"), \
                 patch.object(gate, "geometry"), \
                 patch.object(gate, "collect_disk_evidence", side_effect=lambda *_a, **_k: next(disk_seq)), \
                 patch.object(gate, "probe_new_pool_placement"), \
                 patch.object(gate, "live_io", side_effect=lambda *_a, **_k: type("C", (), {"__enter__": lambda _s: {}, "__exit__": lambda _s, *_x: False})()), \
                 patch.object(gate, "hot_apply", side_effect=fake_hot_apply), \
                 patch.object(gate, "rolling_restart_from_boot", side_effect=lambda c, ns, *_a, **_k: c.processes(ns)), \
                 patch.object(gate, "restart_from_boot"), \
                 patch.object(gate, "verify_zero_byte_expect_continue_keepalive", return_value={"ok": True}) as mock_bug20, \
                 patch.object(gate, "run_rebalance"), \
                 patch.object(gate, "drain"), \
                 patch.object(gate, "verify_post_offline", return_value=disk_retired):
                cases = gate.run_gate(root / "rustfs", "img", evidence_dir, selection, None)
            mock_bug20.assert_called_once()
            return cases, evidence_dir / "4x4-to-4x4-hot"

        # 1. Healthy RustFS #9942 run passes through run_gate -> positive_trial -> run_post_expand_rsi_regressions
        #    and produces real Bug #15/#18, #19, #21, and #22 (including raw residue!) evidence artifacts.
        cases_ok, case_dir_ok = run_simulated_gate(spurious_409=False)
        self.assertTrue(cases_ok["4x4-to-4x4-hot"]["pass"], cases_ok["4x4-to-4x4-hot"])
        bug22_saved = json.loads((case_dir_ok / "post-expand-bug22-delete-recovery.json").read_text())
        self.assertEqual(bug22_saved["faultNodes"], [4, 8])
        self.assertTrue(bug22_saved["stormDelete"]["deleted"])
        self.assertEqual(bug22_saved["rawResidueBucket"]["rejectedHttpStatus"], 409)
        self.assertTrue(bug22_saved["rawResidueBucket"]["residuePreserved"])
        self.assertTrue(bug22_saved["rawResidueBucket"]["cleanedUp"])
        self.assertFalse(bug22_saved["recoverySettlement"]["statusAvailable"])
        self.assertTrue(bug22_saved["logAudit"]["clean"])
        self.assertTrue((case_dir_ok / "post-expand-bug15-18-overwrite-delete.json").is_file())
        self.assertTrue((case_dir_ok / "post-expand-bug21-movement-gate.json").is_file())
        self.assertTrue((case_dir_ok / "post-expand-lock-clients-audit.json").is_file())

        # 2. A Bug #22C regression during live run_gate MUST FAIL the 4x4-to-4x4-hot gate case!
        cases_fail, _ = run_simulated_gate(spurious_409=True)
        self.assertFalse(cases_fail["4x4-to-4x4-hot"]["pass"])
        self.assertIn("Bug #22C", cases_fail["4x4-to-4x4-hot"]["error"])

    # ------------------------------------------------------------------
    # rustfs/rustfs#9991 Round-4: Multi-Pool Bulk-Delete Lock-Windowing &
    # Degraded-Set Heal Delete-Recovery Quorum Invariant
    # ------------------------------------------------------------------

    def test_issue_9991_multi_pool_post_expand_bulk_delete_lock_windowing_and_zero_503(self):
        # Verify proportional 32..96-key lock windows and zero HTTP 503 under concurrent
        # PutObject writers across healthy multi-pool topologies post-expansion.
        for scenario_name, key_count in (("4x4-to-4x4", 128), ("3x2-to-3x2", 160), ("4x4-to-8x8-to-12x4", 256)):
            scenario = gate.SCENARIOS_BY_NAME[scenario_name]
            nodes = tuple(range(1, scenario.total_nodes + 1))
            with self.subTest(scenario=scenario_name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                cluster = _PartitionDeleteRecoveryCluster(root, nodes)
                report = gate.verify_post_expand_bulk_delete_lock_windowing(
                    cluster,
                    nodes,
                    pool_count=len(scenario.pools),
                    key_count=key_count,
                    writer_count=4,
                    writer_rounds=4,
                    label=f"9991-bulk-delete-{scenario_name}",
                )
                self.assertEqual(report["poolCount"], len(scenario.pools))
                self.assertEqual(report["deletedCount"], key_count)
                self.assertGreaterEqual(report["minWindowSize"], 32)
                self.assertLessEqual(report["maxWindowSize"], 96)
                self.assertEqual(report["http503Count"], 0)
                self.assertGreater(report["writerSuccesses"], 0)
                self.assertTrue((root / f"9991-bulk-delete-{scenario_name}.json").is_file())

        # Injected HTTP 503 on either DeleteObjects or concurrent writers must fail loudly.
        for flag, pattern in (
            ("inject_503_on_delete_objects", r"DeleteObjects window .* HTTP 503 ServiceUnavailable"),
            ("inject_503_on_writer_put", r"observed HTTP 503 / ServiceUnavailable"),
        ):
            with self.subTest(failure=flag), tempfile.TemporaryDirectory() as directory:
                cluster = _PartitionDeleteRecoveryCluster(
                    Path(directory), (1, 2, 3, 4, 5, 6), **{flag: True},
                )
                with self.assertRaisesRegex(AssertionError, pattern):
                    gate.verify_post_expand_bulk_delete_lock_windowing(
                        cluster, (1, 2, 3, 4, 5, 6), pool_count=2, key_count=64, writer_count=2, writer_rounds=2,
                    )

    def test_issue_9991_degraded_set_heal_delete_recovery_quorum_invariant(self):
        # Verify exact R / W / delete-recovery quorum thresholds across degraded sets.
        expected_quorums = (
            (gate.PoolSpec(1, 4, 2), 4, 2, 3),
            (gate.PoolSpec(3, 2, 3), 6, 3, 4),
            (gate.PoolSpec(2, 2, 2), 4, 2, 3),
            (gate.PoolSpec(4, 4, 4), 16, 12, 12),
        )
        for profile, width, read_q, write_q in expected_quorums:
            q = gate.compute_degraded_set_quorums(profile)
            self.assertEqual((q["stripeWidth"], q["readQuorum"], q["writeQuorum"], q["deleteRecoveryQuorum"]),
                             (width, read_q, write_q, write_q))

        # Below write quorum (even when online_drives_per_set >= R), false commit or silent
        # drop of pending_keys/waiting_quorum must be rejected.
        ec2_1x4 = gate.PoolSpec(1, 4, 2)  # N=4, R=2, W=3
        ec3_3x2 = gate.PoolSpec(3, 2, 3)  # N=6, R=3, W=4
        for profile, online, ack in ((ec2_1x4, 2, 2), (ec3_3x2, 3, 3)):
            held = gate.verify_degraded_set_delete_recovery_quorum(
                profile,
                online_drives_per_set=online,
                ack_drives=ack,
                heal_committed=False,
                status_snapshot={"pending_keys": 1, "failed": 0, "waiting_quorum": 1},
            )
            self.assertTrue(held["hasReadQuorum"])
            self.assertFalse(held["hasWriteQuorum"])
            with self.assertRaisesRegex(AssertionError, r"falsely committed.*9991"):
                gate.verify_degraded_set_delete_recovery_quorum(
                    profile, online_drives_per_set=online, ack_drives=ack, heal_committed=True,
                )
            with self.assertRaisesRegex(AssertionError, r"silently cleared pending_keys"):
                gate.verify_degraded_set_delete_recovery_quorum(
                    profile,
                    online_drives_per_set=online,
                    ack_drives=ack,
                    heal_committed=False,
                    status_snapshot={"pending_keys": 0, "failed": 0, "waiting_quorum": 0},
                )

        # At or above write quorum on a degraded set (e.g. 3x2 EC:3 with 1 node offline -> 4 >= W=4),
        # degraded delete-recovery commits cleanly across surviving write-quorum drives.
        with tempfile.TemporaryDirectory() as directory:
            cluster_ok = _PartitionDeleteRecoveryCluster(
                Path(directory), (1, 2, 3), write_quorum_profile=ec3_3x2, settle_polls_required=1,
            )
            report_ok = gate.probe_degraded_set_delete_recovery_quorum(
                cluster_ok, (1, 2, 3), ec3_3x2, fault_nodes=(3,), poll_interval=0.005,
            )
            self.assertEqual(report_ok["onlineDrivesPerSet"], 4)
            self.assertTrue(report_ok["canCommitDegraded"])
            self.assertTrue(report_ok["degradedDeleteAccepted"])
            self.assertTrue(report_ok["settlement"]["settled"])

        # Below write quorum on a degraded set (2x2 EC:2 with 1 node offline -> 2 == R < W=3):
        # degraded delete refuses commit and holds waiting_quorum > 0 until the peer returns,
        # then settles cleanly with zero zombie resurrection.
        ec2_2x2 = gate.PoolSpec(2, 2, 2)
        with tempfile.TemporaryDirectory() as directory:
            cluster_sub_w = _PartitionDeleteRecoveryCluster(
                Path(directory), (1, 2), write_quorum_profile=ec2_2x2, settle_polls_required=1,
            )
            report_sub_w = gate.probe_degraded_set_delete_recovery_quorum(
                cluster_sub_w, (1, 2), ec2_2x2, fault_nodes=(2,), poll_interval=0.005,
            )
            self.assertEqual(report_sub_w["onlineDrivesPerSet"], 2)
            self.assertFalse(report_sub_w["canCommitDegraded"])
            self.assertFalse(report_sub_w["degradedDeleteAccepted"])
            self.assertIn("XMinioWriteQuorum", report_sub_w["degradedError"])
            self.assertTrue(report_sub_w["settlement"]["settled"])


if __name__ == "__main__":
    unittest.main()
