"""Regression tests for RustFS pool-expansion production bugs #15-#20.

Covers the six production defects uncovered during the 7-round ephemeral Aliyun
Spot RSI validation campaign:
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
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import socket
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch
import uuid

from botocore.credentials import Credentials
from botocore.exceptions import ClientError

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


if __name__ == "__main__":
    unittest.main()
