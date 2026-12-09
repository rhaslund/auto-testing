#!/usr/bin/env python3
"""Unit & integration tests for the GitHub-Actions-independent Pre-Release Soak & Perf Gate suite."""

from __future__ import annotations

import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import math
import os
from pathlib import Path
import random
import re
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple

from scripts.release_gate import perf_baseline_gate as pbg
from scripts.release_gate import soak_runner as sr

ROOT = Path(__file__).resolve().parent
LAUNCHER_SCRIPT = ROOT / "scripts" / "release_gate" / "run-pre-release-soak.sh"


class InMemoryS3State:
    """Thread-safe in-memory S3 + simulated disk capacity & corruption injection state."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.buckets: Dict[str, Dict[str, Any]] = {}
        self.objects: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.uploads: Dict[str, Dict[str, Any]] = {}
        self.version_seq = 0
        self.upload_seq = 0
        self.pinned_unreclaimed_bytes = 0
        self.reclaim_leak_fraction = 0.0  # 0.0 = 100% reclaimed; 0.70 = only 30% reclaimed
        self.corrupt_next_get = False
        self.corrupt_next_range_get = False

    def used_disk_bytes(self) -> int:
        with self.lock:
            live_bytes = sum(len(obj["data"]) for obj in self.objects.values())
            staging_bytes = sum(
                sum(len(p["data"]) for p in up["parts"].values())
                for up in self.uploads.values()
            )
            return 100 * 1024 * 1024 + live_bytes + staging_bytes + self.pinned_unreclaimed_bytes


class _StubS3Handler(BaseHTTPRequestHandler):
    server_version = "RustFSStub/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    @property
    def state(self) -> InMemoryS3State:
        return self.server.s3_state  # type: ignore[attr-defined]

    def _send(
        self,
        status: int,
        body: bytes = b"",
        content_type: str = "application/xml",
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("x-amz-request-id", "stub-req-001")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _send_s3_error(self, status: int, code: str, message: str) -> None:
        xml = (
            f'<?xml version="1.0" encoding="UTF-8"?>'
            f"<Error><Code>{code}</Code><Message>{message}</Message></Error>"
        ).encode("utf-8")
        self._send(status, xml)

    def _read_and_verify_sigv4(self) -> Optional[bytes]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length > 0 else b""
        auth = self.headers.get("Authorization", "")
        amz_date = self.headers.get("x-amz-date", "")
        amz_sha = self.headers.get("x-amz-content-sha256", "")
        if not auth.startswith("AWS4-HMAC-SHA256 Credential=") or not amz_date:
            self._send_s3_error(403, "AccessDenied", "Missing SigV4 headers")
            return None
        actual_sha = hashlib.sha256(body).hexdigest()
        if amz_sha != "UNSIGNED-PAYLOAD" and amz_sha != actual_sha:
            self._send_s3_error(400, "XAmzContentSHA256Mismatch", "Payload hash mismatch")
            return None
        md5_hdr = self.headers.get("Content-MD5")
        if md5_hdr is not None:
            expected_md5 = base64.b64encode(hashlib.md5(body).digest()).decode("ascii")
            if md5_hdr != expected_md5:
                self._send_s3_error(400, "BadDigest", "Content-MD5 mismatch")
                return None
        return body

    def _parse_target(self) -> Tuple[str, str, Dict[str, str]]:
        parsed = urllib.parse.urlsplit(self.path)
        raw_path = urllib.parse.unquote(parsed.path).lstrip("/")
        if "/" in raw_path:
            bucket, key = raw_path.split("/", 1)
        else:
            bucket, key = raw_path, ""
        params = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
        return bucket, key, params

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/minio/v2/metrics/cluster"):
            metrics_body = (
                b"# HELP rustfs_tokio_active_tasks Active tokio tasks\n"
                b"rustfs_tokio_active_tasks 14\n"
                b'rustfs_s3_http_requests_total{status="500"} 0\n'
                b"rustfs_heal_queue_backlog 0\n"
            )
            self._send(200, metrics_body, content_type="text/plain; version=0.0.4")
            return

        if self._read_and_verify_sigv4() is None:
            return
        bucket, key, params = self._parse_target()
        st = self.state

        with st.lock:
            if bucket not in st.buckets:
                self._send_s3_error(404, "NoSuchBucket", bucket)
                return

            if not key and "uploads" in params:
                prefix = params.get("prefix", "")
                items = []
                for uid, up in st.uploads.items():
                    if up["bucket"] == bucket and up["key"].startswith(prefix):
                        items.append(
                            f"<Upload><Key>{up['key']}</Key><UploadId>{uid}</UploadId></Upload>"
                        )
                xml = (
                    "<ListMultipartUploadsResult>"
                    + "".join(items)
                    + "</ListMultipartUploadsResult>"
                ).encode("utf-8")
                self._send(200, xml)
                return

            if not key and params.get("list-type") == "2":
                prefix = params.get("prefix", "")
                max_keys = int(params.get("max-keys", "1000"))
                token = params.get("continuation-token", "")
                all_keys = sorted(
                    k for (b, k) in st.objects.keys() if b == bucket and k.startswith(prefix)
                )
                start_idx = int(token) if token.isdigit() else 0
                page = all_keys[start_idx : start_idx + max_keys]
                next_idx = start_idx + len(page)
                truncated = next_idx < len(all_keys)
                contents_xml = "".join(
                    f"<Contents><Key>{k}</Key><Size>{len(st.objects[(bucket, k)]['data'])}</Size></Contents>"
                    for k in page
                )
                next_xml = (
                    f"<NextContinuationToken>{next_idx}</NextContinuationToken>"
                    if truncated
                    else ""
                )
                xml = (
                    f"<ListBucketResult>"
                    f"<IsTruncated>{'true' if truncated else 'false'}</IsTruncated>"
                    f"{next_xml}{contents_xml}"
                    f"</ListBucketResult>"
                ).encode("utf-8")
                self._send(200, xml)
                return

            obj = st.objects.get((bucket, key))
            if obj is None:
                self._send_s3_error(404, "NoSuchKey", key)
                return
            data = obj["data"]
            etag = obj["etag"]
            vid = obj.get("version_id")

            range_hdr = self.headers.get("Range")
            if range_hdr and range_hdr.startswith("bytes="):
                s_str, e_str = range_hdr[len("bytes=") :].split("-", 1)
                start_b, end_b = int(s_str), int(e_str)
                sliced = bytearray(data[start_b : end_b + 1])
                if st.corrupt_next_range_get and len(sliced) > 0:
                    st.corrupt_next_range_get = False
                    sliced[0] ^= 0x01
                hdrs = {"ETag": f'"{etag}"', "Content-Range": f"bytes {start_b}-{end_b}/{len(data)}"}
                if vid:
                    hdrs["x-amz-version-id"] = vid
                self._send(206, bytes(sliced), content_type="application/octet-stream", extra_headers=hdrs)
                return

            out = bytearray(data)
            if st.corrupt_next_get and len(out) > 0:
                st.corrupt_next_get = False
                out[len(out) // 2] ^= 0x01
            hdrs = {"ETag": f'"{etag}"'}
            if vid:
                hdrs["x-amz-version-id"] = vid
            self._send(200, bytes(out), content_type="application/octet-stream", extra_headers=hdrs)

    def do_PUT(self) -> None:  # noqa: N802
        body = self._read_and_verify_sigv4()
        if body is None:
            return
        bucket, key, params = self._parse_target()
        st = self.state

        with st.lock:
            if not key:
                if "versioning" in params:
                    st.buckets.setdefault(bucket, {})["versioned"] = True
                    self._send(200, b"")
                    return
                if "object-lock" in params:
                    st.buckets.setdefault(bucket, {})["object_lock"] = True
                    self._send(200, b"")
                    return
                st.buckets.setdefault(
                    bucket,
                    {
                        "versioned": False,
                        "object_lock": self.headers.get("x-amz-bucket-object-lock-enabled")
                        == "true",
                    },
                )
                self._send(200, b"")
                return

            if bucket not in st.buckets:
                self._send_s3_error(404, "NoSuchBucket", bucket)
                return

            if "uploadId" in params and "partNumber" in params:
                uid = params["uploadId"]
                pnum = int(params["partNumber"])
                up = st.uploads.get(uid)
                if up is None:
                    self._send_s3_error(404, "NoSuchUpload", uid)
                    return
                etag = hashlib.md5(body).hexdigest()
                up["parts"][pnum] = {"etag": etag, "data": body}
                self._send(200, b"", extra_headers={"ETag": f'"{etag}"'})
                return

            copy_src = self.headers.get("x-amz-copy-source")
            if copy_src:
                clean_src = urllib.parse.unquote(copy_src.split("?", 1)[0]).lstrip("/")
                src_bucket, src_key = clean_src.split("/", 1)
                src_obj = st.objects.get((src_bucket, src_key))
                if src_obj is None:
                    self._send_s3_error(404, "NoSuchKey", src_key)
                    return
                data = src_obj["data"]
                etag = hashlib.md5(data).hexdigest()
                vid = None
                if st.buckets[bucket].get("versioned"):
                    st.version_seq += 1
                    vid = f"v{st.version_seq}"
                st.objects[(bucket, key)] = {"data": data, "etag": etag, "version_id": vid}
                hdrs = {"ETag": f'"{etag}"'}
                if vid:
                    hdrs["x-amz-version-id"] = vid
                xml = f'<CopyObjectResult><ETag>"{etag}"</ETag></CopyObjectResult>'.encode("utf-8")
                self._send(200, xml, extra_headers=hdrs)
                return

            etag = hashlib.md5(body).hexdigest()
            vid = None
            if st.buckets[bucket].get("versioned"):
                st.version_seq += 1
                vid = f"v{st.version_seq}"
            st.objects[(bucket, key)] = {"data": body, "etag": etag, "version_id": vid}
            hdrs = {"ETag": f'"{etag}"'}
            if vid:
                hdrs["x-amz-version-id"] = vid
            self._send(200, b"", extra_headers=hdrs)

    def do_POST(self) -> None:  # noqa: N802
        body = self._read_and_verify_sigv4()
        if body is None:
            return
        bucket, key, params = self._parse_target()
        st = self.state

        with st.lock:
            if bucket not in st.buckets:
                self._send_s3_error(404, "NoSuchBucket", bucket)
                return

            if not key and "delete" in params:
                if self.headers.get("Content-MD5") is None:
                    self._send_s3_error(400, "MissingContentMD5", "Content-MD5 required")
                    return
                root = ET.fromstring(body)
                deleted_xml = []
                for obj_el in root:
                    if obj_el.tag.split("}")[-1] == "Object":
                        k_text = ""
                        for ch in obj_el:
                            if ch.tag.split("}")[-1] == "Key":
                                k_text = ch.text or ""
                        removed = st.objects.pop((bucket, k_text), None)
                        if removed is not None and st.reclaim_leak_fraction > 0:
                            st.pinned_unreclaimed_bytes += int(
                                len(removed["data"]) * st.reclaim_leak_fraction
                            )
                        deleted_xml.append(f"<Deleted><Key>{k_text}</Key></Deleted>")
                xml = ("<DeleteResult>" + "".join(deleted_xml) + "</DeleteResult>").encode(
                    "utf-8"
                )
                self._send(200, xml)
                return

            if key and "uploads" in params:
                st.upload_seq += 1
                uid = f"upload-{st.upload_seq}"
                st.uploads[uid] = {"bucket": bucket, "key": key, "parts": {}}
                xml = (
                    f"<InitiateMultipartUploadResult>"
                    f"<Bucket>{bucket}</Bucket><Key>{key}</Key><UploadId>{uid}</UploadId>"
                    f"</InitiateMultipartUploadResult>"
                ).encode("utf-8")
                self._send(200, xml)
                return

            if key and "uploadId" in params:
                uid = params["uploadId"]
                up = st.uploads.pop(uid, None)
                if up is None:
                    self._send_s3_error(404, "NoSuchUpload", uid)
                    return
                root = ET.fromstring(body)
                chunks = []
                for part_el in root:
                    if part_el.tag.split("}")[-1] == "Part":
                        pnum = 0
                        for ch in part_el:
                            if ch.tag.split("}")[-1] == "PartNumber":
                                pnum = int(ch.text or "0")
                        chunks.append(up["parts"][pnum]["data"])
                assembled = b"".join(chunks)
                etag = f"{hashlib.md5(assembled).hexdigest()}-{len(chunks)}"
                vid = None
                if st.buckets[bucket].get("versioned"):
                    st.version_seq += 1
                    vid = f"v{st.version_seq}"
                st.objects[(bucket, key)] = {"data": assembled, "etag": etag, "version_id": vid}
                hdrs = {}
                if vid:
                    hdrs["x-amz-version-id"] = vid
                xml = (
                    f"<CompleteMultipartUploadResult>"
                    f'<ETag>"{etag}"</ETag>'
                    f"</CompleteMultipartUploadResult>"
                ).encode("utf-8")
                self._send(200, xml, extra_headers=hdrs)
                return

            self._send_s3_error(400, "InvalidRequest", "Unsupported POST")

    def do_DELETE(self) -> None:  # noqa: N802
        if self._read_and_verify_sigv4() is None:
            return
        bucket, key, params = self._parse_target()
        st = self.state

        with st.lock:
            if key and "uploadId" in params:
                st.uploads.pop(params["uploadId"], None)
                self._send(204, b"")
                return
            removed = st.objects.pop((bucket, key), None)
            if removed is not None and st.reclaim_leak_fraction > 0:
                st.pinned_unreclaimed_bytes += int(
                    len(removed["data"]) * st.reclaim_leak_fraction
                )
            self._send(204, b"")


class FakeClusterTelemetryCollector(sr.TelemetryCollector):
    """Deterministic telemetry collector coupled to InMemoryS3State disk accounting."""

    def __init__(
        self,
        s3_state: InMemoryS3State,
        nodes: Tuple[str, ...] = ("rustfs-n1", "rustfs-n2"),
        tmp_orphan_files: int = 0,
        tmp_orphan_bytes: int = 0,
        bkp_residue_count: int = 0,
    ) -> None:
        self.s3_state = s3_state
        self.nodes = nodes
        self.tmp_orphan_files = tmp_orphan_files
        self.tmp_orphan_bytes = tmp_orphan_bytes
        self.bkp_residue_count = bkp_residue_count

    def measure_cluster_used_bytes(self) -> int:
        return self.s3_state.used_disk_bytes()

    def collect_all(self, elapsed_secs: float) -> List[Dict[str, Any]]:
        per_node_used = self.s3_state.used_disk_bytes() // max(1, len(self.nodes))
        now_epoch = time.time()
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_epoch))
        rows = []
        for idx, node in enumerate(self.nodes):
            rows.append(
                {
                    "timestamp": now_iso,
                    "epoch": now_epoch,
                    "elapsed_secs": elapsed_secs,
                    "node": node,
                    "pid": 10000 + idx,
                    "starttime_ticks": 500000 + idx,
                    "n_restarts": 0,
                    "service_result": "success",
                    "oom_kills": 0,
                    "rss_mib": 512.0 + (idx * 4.0),
                    "vmsize_mib": 2048.0,
                    "open_fds": 180 + idx,
                    "fd_limit": 65536,
                    "thread_count": 32,
                    "tokio_tasks": 14.0,
                    "metrics_5xx": 0.0,
                    "heal_backlog": 0.0,
                    "tmp_orphan_files": self.tmp_orphan_files if idx == 0 else 0,
                    "tmp_orphan_bytes": self.tmp_orphan_bytes if idx == 0 else 0,
                    "bkp_residue_count": self.bkp_residue_count if idx == 0 else 0,
                    "inline_rb_residue_count": 0,
                    "disk_used_bytes": per_node_used,
                    "disk_total_bytes": 100 * 1024 ** 3,
                    "probe_error": "",
                }
            )
        return rows


def _write_warp_fixture_dir(
    target_dir: Path,
    tp_scale: float = 1.0,
    p99_scale: float = 1.0,
    cleanup_had_errors: bool = False,
    omit_round: Optional[Tuple[str, str]] = None,
) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    summary_lines = [
        "method\tsize\tthroughput\tobj_per_s\treq_avg\treq_p50\treq_p90\treq_p99\tttfb_avg\tttfb_p99\tttfb_worst"
    ]
    rounds_lines = [
        "method\tsize\tverdict\treason\twarp_exit\tcapture_exit\telapsed_seconds\treport_present\terror_lines\tbucket\tprepare\tcleanup\tcleanup_error_entries\tremaining_objects\tcleanup_http_503_attempts\tcleanup_request_failures\tcleanup_had_errors"
    ]

    matrix = [
        ("get", "1KiB", 2.50, 2560.0, 480.0, 420.0, 750.0, 1100.0, "us"),
        ("put", "4MiB", 840.0, 210.0, 14.0, 12.5, 19.0, 25.0, "ms"),
        ("mixed", "1MiB", 520.0, 520.0, 8.2, 9.4, 0.0, 0.0, "ms"),
    ]
    for method, size, mib_s, objs, avg, p50, p90, p99, lat_unit in matrix:
        if omit_round == (method, size):
            continue
        adj_mib = mib_s * tp_scale
        adj_objs = objs * tp_scale
        bucket = f"warp-benchmark-bucket-{method}-{size.lower()}-{'a' * 32}"[:62]
        if method == "mixed":
            # Native 6-column mixed format produced by rustfs_performance_testing.sh
            summary_lines.append(
                f"mixed\t{size}\t{adj_mib:.2f} MiB/s\t{adj_objs:.1f}\t"
                f"{avg * p99_scale:.2f}{lat_unit}\t{p50 * p99_scale:.2f}{lat_unit}"
            )
            txt = (
                f"Report: Total. Concurrency: 64. Ran: 5m\n"
                f" * Average: {adj_mib:.2f} MiB/s, {adj_objs:.1f} obj/s\n"
                f" * Reqs: Avg: {avg * p99_scale:.2f}ms, 50%: {8.0 * p99_scale:.2f}ms, "
                f"90%: {13.0 * p99_scale:.2f}ms, 99%: {18.0 * p99_scale:.2f}ms, Fastest: 2ms, Slowest: {32.0 * p99_scale:.2f}ms\n"
                f"RustFS round status: warp=0 capture=0\n"
            )
        else:
            adj_p99 = p99 * p99_scale
            worst_val = adj_p99 * 1.6
            unit_sym = "µs" if lat_unit == "us" else "ms"
            summary_lines.append(
                f"{method}\t{size}\t{adj_mib:.2f} MiB/s\t{adj_objs:.1f}\t"
                f"{avg:.1f}{unit_sym}\t{p50:.1f}{unit_sym}\t{p90:.1f}{unit_sym}\t"
                f"{adj_p99:.1f}{unit_sym}\t{avg * 0.8:.1f}{unit_sym}\t"
                f"{adj_p99 * 0.9:.1f}{unit_sym}\t{worst_val:.1f}{unit_sym}"
            )
            txt = (
                f"Report: {method.upper()}. Concurrency: 64. Ran: 5m\n"
                f" * Average: {adj_mib:.2f} MiB/s, {adj_objs:.1f} obj/s\n"
                f"RustFS round status: warp=0 capture=0\n"
            )
        (target_dir / f"{method}_{size}.txt").write_text(txt, encoding="utf-8")

        had_err_flag = cleanup_had_errors and (method == "get")
        rounds_lines.append(
            f"{method}\t{size}\tPASS\tclean\t0\t0\t300\t1\t0\t{bucket}\tPASS\tPASS\t"
            f"{'1' if had_err_flag else '0'}\t0\t0\t0\t{'True' if had_err_flag else 'False'}"
        )
        receipt = {
            "version": 1,
            "bucket": bucket,
            "endpoint": "http://127.0.0.1:9000",
            "created": True,
            "prepare": "PASS",
            "cleanup": "PASS",
            "cleanup_in_progress": False,
            "cleanup_had_errors": had_err_flag,
            "cleanup_error_entries": 1 if had_err_flag else 0,
            "remaining_objects": 0,
            "cleanup_http_503_attempts": 0,
            "cleanup_request_failures": 0,
        }
        (target_dir / f"{method}_{size}.s3.json").write_text(
            json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
        )

    (target_dir / "summary.tsv").write_text("\n".join(summary_lines) + "\n", encoding="utf-8")
    (target_dir / "rounds.tsv").write_text("\n".join(rounds_lines) + "\n", encoding="utf-8")


class ReleaseGateSoakTests(unittest.TestCase):
    def setUp(self) -> None:
        logging.getLogger("rustfs.soak_runner").setLevel(logging.CRITICAL)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

        self.s3_state = InMemoryS3State()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _StubS3Handler)
        self.httpd.s3_state = self.s3_state  # type: ignore[attr-defined]
        self.server_thread = threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        self.server_thread.start()
        self.addCleanup(self._shutdown_server)
        host, port = self.httpd.server_address
        self.endpoint = f"http://{host}:{port}"

    def _shutdown_server(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.server_thread.join(timeout=3.0)

    def _fast_config(self, out_dir: Path, **overrides: Any) -> sr.SoakConfig:
        defaults: Dict[str, Any] = {
            "output_dir": out_dir,
            "endpoints": [self.endpoint],
            "nodes": ["rustfs-n1", "rustfs-n2"],
            "access_key": "rustfs@test",
            "secret_key": "rustfs@secret",
            "duration_hours": 0.35 / 3600.0,  # ~0.35s
            "concurrency": 6,
            "enable_worm": True,
            "warmup_minutes": 0.0,
            "sample_interval_secs": 0.12,
            "checkpoint_interval_secs": 0.20,
            "reclaim_wave_hours": 99.0,
            "run_reclaim_wave_at_end": True,
            "reclaim_wave_objects": 16,
            "reclaim_wave_object_bytes": 32 * 1024,
            "reclaim_grace_secs": 0.05,
            "pagination_seed_count": 1012,
            "medium_size_range": (256 * 1024, 512 * 1024),
            "multipart_part_bytes": 5 * 1024 * 1024,
            "multipart_tail_range": (4096, 16384),
        }
        defaults.update(overrides)
        return sr.SoakConfig(**defaults)

    def test_01_live_multithreaded_soak_mixed_workload_and_reclamation_pass(self) -> None:
        out_dir = self.root / "soak-pass"
        cfg = self._fast_config(out_dir)
        collector = FakeClusterTelemetryCollector(self.s3_state)
        runner = sr.SoakRunner(cfg, telemetry_collector=collector)

        # Deterministically guarantee every rare operation (including >=5MiB multipart & abort) executes
        runner._ensure_buckets()
        rng = random.Random(7)
        runner._op_put_sized("put_small", cfg.small_size_range, rng)
        runner._op_put_sized("put_medium", cfg.medium_size_range, rng)
        runner._op_multipart_upload(rng, abort_mode=False)
        runner._op_multipart_upload(rng, abort_mode=True)
        runner._op_copy_object(rng)
        runner._op_get_verify(rng)
        runner._op_range_get_verify(rng)
        runner._op_delete_single(rng)

        verdict = runner.run()
        self.assertEqual(verdict["verdict"], "PASS", json.dumps(verdict, indent=2))
        self.assertTrue(verdict["overall_passed"])
        for gate_name, ginfo in verdict["gates"].items():
            self.assertTrue(ginfo["passed"], f"gate {gate_name} failed: {ginfo}")
        self.assertGreaterEqual(verdict["paginated_1000plus_checks"], 1)
        self.assertGreaterEqual(verdict["operations"]["multipart_upload"]["ok"], 1)
        self.assertGreaterEqual(verdict["operations"]["abort_multipart"]["ok"], 1)
        self.assertGreaterEqual(verdict["operations"]["get_verify"]["ok"], 1)
        self.assertGreaterEqual(verdict["operations"]["range_get_verify"]["ok"], 1)
        self.assertGreaterEqual(len(verdict["reclamation_waves"]), 1)
        self.assertGreaterEqual(verdict["reclamation_waves"][0]["reclaim_ratio"], 0.85)
        self.assertTrue((out_dir / "soak-verdict.json").is_file())
        self.assertTrue((out_dir / "soak-report.md").is_file())

    def test_report_error_closes_pooled_connections_from_all_threads(self) -> None:
        cfg = self._fast_config(
            self.root / "report-error",
            duration_hours=0,
            pagination_seed_count=12,
            run_reclaim_wave_at_end=False,
        )
        runner = sr.SoakRunner(cfg, telemetry_collector=FakeClusterTelemetryCollector(self.s3_state))
        self.addCleanup(runner.s3.close)
        connections = []

        def fail_report(_verdict):
            for pool in runner.s3._all_pools:
                connections.extend(pool.values())
            self.assertGreaterEqual(len(connections), 2)
            self.assertTrue(all(conn.sock is not None for conn in connections))
            raise OSError("cannot write report")

        with patch.object(sr, "render_soak_report_markdown", side_effect=fail_report):
            with self.assertRaisesRegex(OSError, "cannot write report"):
                runner.run()

        self.assertTrue(all(conn.sock is None for conn in connections))
        self.assertFalse(runner.s3._all_pools)

    def test_02_single_bit_flip_on_get_triggers_p0_data_corruption_fail(self) -> None:
        out_dir = self.root / "soak-corrupt-get"
        cfg = self._fast_config(
            out_dir,
            pagination_seed_count=0,
            duration_hours=0.15 / 3600.0,
            run_reclaim_wave_at_end=False,
        )
        collector = FakeClusterTelemetryCollector(self.s3_state)
        runner = sr.SoakRunner(cfg, telemetry_collector=collector)
        runner._ensure_buckets()
        rng = random.Random(11)
        runner._op_put_sized("put_small", (4096, 4096), rng)

        self.s3_state.corrupt_next_get = True
        with self.assertRaises(sr.S3Error):
            runner._op_get_verify(rng)

        verdict = runner.run()
        self.assertEqual(verdict["verdict"], "FAIL")
        self.assertFalse(verdict["gates"]["data_integrity"]["passed"])
        self.assertGreaterEqual(verdict["integrity_violation_count"], 1)
        self.assertEqual(
            verdict["integrity_violations"][0]["severity"], "P0_DATA_CORRUPTION"
        )

    def test_03_single_bit_flip_on_range_get_triggers_p0_data_corruption_fail(self) -> None:
        out_dir = self.root / "soak-corrupt-range"
        cfg = self._fast_config(
            out_dir,
            pagination_seed_count=0,
            duration_hours=0.10 / 3600.0,
            run_reclaim_wave_at_end=False,
        )
        collector = FakeClusterTelemetryCollector(self.s3_state)
        runner = sr.SoakRunner(cfg, telemetry_collector=collector)
        runner._ensure_buckets()
        rng = random.Random(19)
        runner._op_put_sized("put_small", (8192, 8192), rng)

        self.s3_state.corrupt_next_range_get = True
        with self.assertRaises(sr.S3Error):
            runner._op_range_get_verify(rng)

        self.assertEqual(len(runner.ledger.integrity_violations), 1)
        self.assertEqual(
            runner.ledger.integrity_violations[0]["kind"], "range_get_mismatch"
        )
        runner.s3.close()

    def test_04_ols_leak_detector_catches_5mib_hr_leak_and_passes_noisy_plateau(self) -> None:
        base_ckpt = {
            "run_id": "synthetic-ols",
            "elapsed_prior_secs": 72 * 3600.0,
            "op_counts": {"get_verify": {"ok": 50000, "err": 0}},
            "status_counts": {"2xx": 50000},
            "unexpected_errors": 0,
            "chaos_window_errors": 0,
            "batch_delete_item_errors": 0,
            "integrity_violations": [],
            "reclamation_waves": [{"wave_id": 1, "reclaim_ratio": 0.96, "delete_errors": 0}],
            "chaos_events": [],
        }

        # Case A: 30m warmup ramp (128 -> 512 MiB) followed by 71.5h noisy cache plateau
        plateau_samples = []
        for minute in range(0, 72 * 60 + 1, 10):
            elapsed_s = minute * 60.0
            if minute < 30:
                rss = 128.0 + (512.0 - 128.0) * (minute / 30.0)
            else:
                rss = 512.0 + 12.0 * math.sin(minute / 17.0) + 5.0 * math.cos(minute / 7.0)
            plateau_samples.append(
                {
                    "node": "node-1",
                    "epoch": 1700000000.0 + elapsed_s,
                    "elapsed_secs": elapsed_s,
                    "pid": 4242,
                    "starttime_ticks": 99999,
                    "service_result": "success",
                    "oom_kills": 0,
                    "rss_mib": rss,
                    "open_fds": 220,
                    "fd_limit": 65536,
                    "thread_count": 32,
                    "tmp_orphan_files": 0,
                    "tmp_orphan_bytes": 0,
                    "bkp_residue_count": 0,
                    "inline_rb_residue_count": 0,
                }
            )
        verdict_ok = sr.evaluate_release_gates(
            checkpoint_doc=base_ckpt,
            telemetry_samples=plateau_samples,
            warmup_secs=30 * 60.0,
            thresholds=sr.SoakThresholds(),
        )
        self.assertEqual(verdict_ok["verdict"], "PASS", verdict_ok["gates"])
        self.assertAlmostEqual(
            verdict_ok["nodes"]["node-1"]["rss_slope_mib_per_hr"], 0.0, delta=0.15
        )

        # Case B: Monotonic +5.0 MiB/hr leak over 24 hours (only +24% growth, caught by OLS slope!)
        leak_samples = []
        for minute in range(0, 24 * 60 + 1, 10):
            elapsed_s = minute * 60.0
            hrs = elapsed_s / 3600.0
            rss = 500.0 + (5.0 * hrs) + 1.5 * math.sin(minute)
            leak_samples.append(
                dict(plateau_samples[0], elapsed_secs=elapsed_s, epoch=1700000000.0 + elapsed_s, rss_mib=rss)
            )
        verdict_leak = sr.evaluate_release_gates(
            checkpoint_doc=base_ckpt,
            telemetry_samples=leak_samples,
            warmup_secs=30 * 60.0,
            thresholds=sr.SoakThresholds(),
        )
        self.assertEqual(verdict_leak["verdict"], "FAIL")
        self.assertFalse(verdict_leak["gates"]["rss_memory_stability"]["passed"])
        self.assertAlmostEqual(
            verdict_leak["nodes"]["node-1"]["rss_slope_mib_per_hr"], 5.0, delta=0.15
        )
        self.assertGreater(verdict_leak["nodes"]["node-1"]["rss_r_squared"], 0.98)

    def test_05_fd_leak_and_unscheduled_vs_scheduled_pid_restart(self) -> None:
        base_ckpt = {
            "run_id": "synthetic-fd-pid",
            "elapsed_prior_secs": 12 * 3600.0,
            "op_counts": {"put_small": {"ok": 10000, "err": 0}},
            "status_counts": {"2xx": 10000},
            "unexpected_errors": 0,
            "chaos_window_errors": 0,
            "batch_delete_item_errors": 0,
            "integrity_violations": [],
            "reclamation_waves": [{"wave_id": 1, "reclaim_ratio": 0.95, "delete_errors": 0}],
            "chaos_events": [],
        }

        samples = []
        for hr in range(0, 13):
            elapsed_s = hr * 3600.0
            samples.append(
                {
                    "node": "node-a",
                    "epoch": 1700000000.0 + elapsed_s,
                    "elapsed_secs": elapsed_s,
                    "pid": 1001 if hr < 6 else 2055,  # PID restart at t=6h
                    "starttime_ticks": 100 if hr < 6 else 9800,
                    "service_result": "success",
                    "oom_kills": 0,
                    "rss_mib": 400.0,
                    "open_fds": 200 + hr * 4,  # +4 FD/hr leak (> 1.0 FD/hr limit)
                    "fd_limit": 65536,
                    "thread_count": 24,
                    "tmp_orphan_files": 0,
                    "tmp_orphan_bytes": 0,
                    "bkp_residue_count": 0,
                    "inline_rb_residue_count": 0,
                }
            )

        v_fail = sr.evaluate_release_gates(
            checkpoint_doc=base_ckpt,
            telemetry_samples=samples,
            warmup_secs=1800.0,
            thresholds=sr.SoakThresholds(),
        )
        self.assertEqual(v_fail["verdict"], "FAIL")
        self.assertFalse(v_fail["gates"]["fd_stability"]["passed"])
        self.assertFalse(v_fail["gates"]["no_unexpected_restarts"]["passed"])

        # Now mark the t=6h restart as a scheduled chaos restart & fix FD count
        scheduled_ckpt = dict(
            base_ckpt,
            chaos_events=[
                {
                    "cycle": 0,
                    "kind": "node_restart",
                    "node": "node-a",
                    "start_epoch": 1700000000.0 + 6 * 3600.0 - 10.0,
                    "end_epoch": 1700000000.0 + 6 * 3600.0 + 10.0,
                    "status": "PASS",
                }
            ],
        )
        clean_fd_samples = [dict(s, open_fds=200) for s in samples]
        v_scheduled = sr.evaluate_release_gates(
            checkpoint_doc=scheduled_ckpt,
            telemetry_samples=clean_fd_samples,
            warmup_secs=1800.0,
            thresholds=sr.SoakThresholds(),
            chaos_enabled=True,
        )
        self.assertEqual(v_scheduled["verdict"], "PASS", v_scheduled["gates"])
        self.assertTrue(v_scheduled["gates"]["no_unexpected_restarts"]["passed"])
        self.assertEqual(v_scheduled["nodes"]["node-a"]["scheduled_restarts"], 1)

    def test_06_failed_disk_reclamation_and_tmp_orphan_residue_fail(self) -> None:
        # Simulate 70% leaked unlinked space (only 30% reclaimed < 85%) + orphan tmp/bkp files
        self.s3_state.reclaim_leak_fraction = 0.70
        out_dir = self.root / "soak-reclaim-orphan-fail"
        cfg = self._fast_config(
            out_dir,
            pagination_seed_count=0,
            duration_hours=0.15 / 3600.0,
            reclaim_wave_objects=20,
            reclaim_wave_object_bytes=32 * 1024,
            reclaim_grace_secs=0.05,
        )
        collector = FakeClusterTelemetryCollector(
            self.s3_state,
            tmp_orphan_files=4,
            tmp_orphan_bytes=8 * 1024 * 1024,
            bkp_residue_count=2,
        )
        runner = sr.SoakRunner(cfg, telemetry_collector=collector)
        verdict = runner.run()

        self.assertEqual(verdict["verdict"], "FAIL")
        self.assertFalse(verdict["gates"]["disk_space_reclamation"]["passed"])
        self.assertFalse(verdict["gates"]["zero_orphan_accumulation"]["passed"])
        wave_ratio = verdict["reclamation_waves"][0]["reclaim_ratio"]
        self.assertAlmostEqual(wave_ratio, 0.30, delta=0.05)

    def test_07_checkpoint_save_and_resume_continuity(self) -> None:
        out_dir = self.root / "soak-resume"
        collector = FakeClusterTelemetryCollector(self.s3_state)

        # Phase 1: initial run writes objects & saves soak-checkpoint.json
        cfg1 = self._fast_config(
            out_dir,
            pagination_seed_count=40,
            duration_hours=0.15 / 3600.0,
            run_reclaim_wave_at_end=False,
        )
        runner1 = sr.SoakRunner(cfg1, telemetry_collector=collector)
        runner1.run()
        ckpt1 = json.loads((out_dir / "soak-checkpoint.json").read_text(encoding="utf-8"))
        run_id_1 = ckpt1["run_id"]
        elapsed_1 = float(ckpt1["elapsed_prior_secs"])
        ops_1 = sum(v["ok"] for v in ckpt1["op_counts"].values())
        self.assertGreater(len(ckpt1["live_objects"]), 0)

        # Phase 2: --resume continues from checkpoint, verifies pre-existing live keys, runs reclaim wave
        cfg2 = self._fast_config(
            out_dir,
            resume=True,
            pagination_seed_count=0,
            duration_hours=(elapsed_1 + 0.20) / 3600.0,
            run_reclaim_wave_at_end=True,
        )
        runner2 = sr.SoakRunner(cfg2, telemetry_collector=collector)
        verdict2 = runner2.run()

        self.assertEqual(verdict2["verdict"], "PASS", verdict2["gates"])
        self.assertEqual(verdict2["run_id"], run_id_1)
        self.assertGreater(verdict2["total_operations"], ops_1)
        self.assertGreater(verdict2["elapsed_hours"] * 3600.0, elapsed_1)

    def test_08_perf_baseline_gate_pass_and_failure_modes(self) -> None:
        base_dir = self.root / "perf-baseline"
        _write_warp_fixture_dir(base_dir)

        # A: Healthy candidate passes
        cand_ok = self.root / "perf-cand-ok"
        _write_warp_fixture_dir(cand_ok, tp_scale=1.03, p99_scale=0.98)
        rc_ok = pbg.main(["--baseline-dir", str(base_dir), "--candidate-dir", str(cand_ok)])
        self.assertEqual(rc_ok, 0)
        doc_ok = json.loads((cand_ok / "perf-gate-verdict.json").read_text(encoding="utf-8"))
        self.assertEqual(doc_ok["verdict"], "PASS")
        self.assertTrue((cand_ok / "perf-gate-report.md").is_file())

        # B: Throughput drop (-18% > 10% limit) fails
        cand_tp_drop = self.root / "perf-cand-tp-drop"
        _write_warp_fixture_dir(cand_tp_drop, tp_scale=0.82, p99_scale=1.0)
        rc_tp = pbg.main(["--baseline-dir", str(base_dir), "--candidate-dir", str(cand_tp_drop)])
        self.assertEqual(rc_tp, 1)
        doc_tp = json.loads((cand_tp_drop / "perf-gate-verdict.json").read_text(encoding="utf-8"))
        self.assertEqual(doc_tp["verdict"], "FAIL")
        self.assertTrue(any("dropped" in r for r in doc_tp["regressions"]))

        # C: Latency P99 spike (+35% > 20% limit) fails
        cand_p99 = self.root / "perf-cand-p99-spike"
        _write_warp_fixture_dir(cand_p99, tp_scale=1.0, p99_scale=1.35)
        rc_p99 = pbg.main(["--baseline-dir", str(base_dir), "--candidate-dir", str(cand_p99)])
        self.assertEqual(rc_p99, 1)
        doc_p99 = json.loads((cand_p99 / "perf-gate-verdict.json").read_text(encoding="utf-8"))
        self.assertTrue(any("P99 increased" in r for r in doc_p99["regressions"]))

        # D: Sticky cleanup_had_errors in .s3.json / rounds.tsv fails
        cand_dirty = self.root / "perf-cand-dirty-cleanup"
        _write_warp_fixture_dir(cand_dirty, cleanup_had_errors=True)
        rc_dirty = pbg.main(["--baseline-dir", str(base_dir), "--candidate-dir", str(cand_dirty)])
        self.assertEqual(rc_dirty, 1)
        doc_dirty = json.loads((cand_dirty / "perf-gate-verdict.json").read_text(encoding="utf-8"))
        self.assertTrue(any("cleanup" in r for r in doc_dirty["regressions"]))

        # E: Missing round in candidate fails
        cand_missing = self.root / "perf-cand-missing"
        _write_warp_fixture_dir(cand_missing, omit_round=("mixed", "1MiB"))
        rc_miss = pbg.main(["--baseline-dir", str(base_dir), "--candidate-dir", str(cand_missing)])
        self.assertEqual(rc_miss, 1)

        # F: 17-column mixed summary.tsv schema (#178) parses mixed GET/PUT P50/P99 even without raw .txt
        dir_17col = self.root / "perf-17col"
        _write_warp_fixture_dir(dir_17col)
        (dir_17col / "mixed_1MiB.txt").unlink()
        lines_17 = (dir_17col / "summary.tsv").read_text(encoding="utf-8").splitlines()
        lines_17[0] += "\tmixed_get_p50\tmixed_get_p90\tmixed_get_p99\tmixed_put_p50\tmixed_put_p90\tmixed_put_p99"
        for idx, row in enumerate(lines_17[1:], start=1):
            if row.startswith("mixed\t"):
                lines_17[idx] = "mixed\t1MiB\t520.00 MiB/s\t520.0\t8.20ms\t9.40ms\t\t\t\t\t\t7.50ms\t12.00ms\t17.50ms\t8.10ms\t13.20ms\t19.25ms"
            else:
                lines_17[idx] = row + "\t\t\t\t\t\t"
        (dir_17col / "summary.tsv").write_text("\n".join(lines_17) + "\n", encoding="utf-8")
        parsed_17 = pbg.load_perf_directory(dir_17col)
        self.assertAlmostEqual(parsed_17["metrics"][("mixed", "1MiB")]["p50_ms"], 8.10)
        self.assertAlmostEqual(parsed_17["metrics"][("mixed", "1MiB")]["p99_ms"], 19.25)

    def test_09_turnkey_launcher_smoke_and_status(self) -> None:
        # Prepare fake local storage dir + mock local process probe via --data-glob
        fake_disk = self.root / "fake-rustfs-disk0"
        (fake_disk / ".rustfs.sys" / "tmp").mkdir(parents=True)
        base_dir = self.root / "launcher-perf-base"
        cand_dir = self.root / "launcher-perf-cand"
        _write_warp_fixture_dir(base_dir)
        _write_warp_fixture_dir(cand_dir, tp_scale=1.02, p99_scale=0.99)
        gate_out = self.root / "launcher-gate-out"

        # Spawn a dummy sleep named via pgrep fallback? On macOS/Linux without a running `rustfs`
        # binary, test launcher's perf-fail fast-exit AND test `--status` cleanly!
        cand_bad = self.root / "launcher-perf-bad"
        _write_warp_fixture_dir(cand_bad, tp_scale=0.70)
        res_fail = subprocess.run(
            [
                "bash",
                str(LAUNCHER_SCRIPT),
                "--mode",
                "foreground",
                "--smoke-minutes",
                "0.01",
                "--endpoints",
                self.endpoint,
                "--nodes",
                "local",
                "--data-glob",
                str(fake_disk),
                "--output-dir",
                str(gate_out),
                "--perf-baseline",
                str(base_dir),
                "--perf-candidate",
                str(cand_bad),
            ],
            env={
                **os.environ,
                "RUSTFS_ACCESS_KEY": "rustfs@test",
                "RUSTFS_SECRET_KEY": "rustfs@secret",
            },
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_fail.returncode, 1)
        summary = json.loads(
            (gate_out / "release-gate-summary.json").read_text(encoding="utf-8")
        )
        self.assertEqual(summary["perf_gate_verdict"], "FAIL")

        status_res = subprocess.run(
            ["bash", str(LAUNCHER_SCRIPT), "--status", str(gate_out)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(status_res.returncode, 0, status_res.stderr)
        self.assertIn("Perf Gate      : FAIL", status_res.stdout)

        # Also verify detached --mode nohup full PASS pipeline (perf gate + soak + unified summary)
        dummy_proc = subprocess.Popen(["sleep", "60"])
        def _cleanup_dummy() -> None:
            dummy_proc.terminate()
            try:
                dummy_proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                dummy_proc.kill()
        self.addCleanup(_cleanup_dummy)

        shim_bin = self.root / "shim-bin"
        shim_bin.mkdir(parents=True, exist_ok=True)
        pgrep_shim = shim_bin / "pgrep"
        pgrep_shim.write_text(f"#!/usr/bin/env bash\necho {dummy_proc.pid}\n", encoding="utf-8")
        pgrep_shim.chmod(0o755)

        nohup_out = self.root / "launcher-nohup-pass"
        nohup_env = {
            **os.environ,
            "PATH": f"{shim_bin}:{os.environ.get('PATH', '')}",
            "RUSTFS_ACCESS_KEY": "rustfs@test",
            "RUSTFS_SECRET_KEY": "rustfs@secret",
        }
        res_nohup = subprocess.run(
            [
                "bash",
                str(LAUNCHER_SCRIPT),
                "--mode",
                "nohup",
                "--smoke-minutes",
                "0.005",
                "--endpoints",
                self.endpoint,
                "--nodes",
                "local",
                "--data-glob",
                str(fake_disk),
                "--output-dir",
                str(nohup_out),
                "--perf-baseline",
                str(base_dir),
                "--perf-candidate",
                str(cand_dir),
                "--",
                "--pagination-seed-count",
                "20",
                "--no-reclaim-wave-at-end",
            ],
            env=nohup_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_nohup.returncode, 0, res_nohup.stderr)
        self.assertTrue((nohup_out / "soak.pid").is_file())

        summary_file = nohup_out / "release-gate-summary.json"
        deadline = time.monotonic() + 8.0
        while not summary_file.is_file() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(
            summary_file.is_file(),
            f"nohup run did not finish; console={(nohup_out / 'soak-console.log').read_text(encoding='utf-8') if (nohup_out / 'soak-console.log').is_file() else 'missing'}",
        )
        nohup_summary = json.loads(summary_file.read_text(encoding="utf-8"))
        soak_verdict_debug = (
            (nohup_out / "soak-verdict.json").read_text(encoding="utf-8")
            if (nohup_out / "soak-verdict.json").is_file()
            else "missing"
        )
        self.assertEqual(nohup_summary["verdict"], "PASS", soak_verdict_debug)
        self.assertEqual(nohup_summary["perf_gate_verdict"], "PASS")
        self.assertEqual(nohup_summary["soak_verdict"], "PASS")

    def test_10_parse_ssh_node_distinguishes_loopback_port_forwards(self) -> None:
        self.assertEqual(sr._parse_ssh_node("local", 22, "spotrun"), (True, "local", 22))
        self.assertEqual(sr._parse_ssh_node("127.0.0.1", 22, "spotrun"), (True, "127.0.0.1", 22))
        self.assertEqual(
            sr._parse_ssh_node("127.0.0.1:22001", 22, "spotrun"),
            (False, "spotrun@127.0.0.1", 22001),
        )
        self.assertEqual(
            sr._parse_ssh_node("admin@127.0.0.1:22002", 22, "spotrun"),
            (False, "admin@127.0.0.1", 22002),
        )
        self.assertEqual(
            sr._parse_ssh_node("10.0.0.5", 2222, "spotrun"),
            (False, "spotrun@10.0.0.5", 2222),
        )


if __name__ == "__main__":
    unittest.main()
