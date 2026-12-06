#!/usr/bin/env python3
"""Unit & mutation tests for scripts/memory_rss_ratchet_probe.py (#9145, #8271, #9086, #9141)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
import urllib.parse

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.lib.s3_sigv4 import CaseFailed, SigV4Client
from scripts import memory_rss_ratchet_probe as mod


class _MockRssServerState:
    def __init__(self, rss_mode: str = "healthy") -> None:
        self.rss_mode = rss_mode
        self.lock = threading.Lock()
        self.objects: dict[str, bytes] = {}
        self.uploads: dict[str, int] = {}
        self.upload_calls = 0
        self.sample_calls = 0
        self.current_rss_mib = 220.0

    def next_rss_mib(self) -> float:
        with self.lock:
            self.sample_calls += 1
            if self.rss_mode == "ceiling_breach":
                return 1700.0
            if self.rss_mode == "monotonic_ratchet":
                self.current_rss_mib += 35.0
                return self.current_rss_mib
            # Healthy: fluctuates briefly during workload then recovers to ~225 MiB
            return 220.0 + (15.0 if self.sample_calls % 2 == 1 else 2.0)


def _make_handler(state: _MockRssServerState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            pass

        def _send(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None):
            self.send_response(status)
            hdrs = dict(headers or {})
            hdrs["Content-Length"] = str(len(body))
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_PUT(self):
            n = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(n) if n > 0 else b""
            sp = urllib.parse.urlsplit(self.path)
            q = dict(urllib.parse.parse_qsl(sp.query, keep_blank_values=True))
            with state.lock:
                if "uploadId" in q:
                    state.upload_calls += 1
                else:
                    state.objects[sp.path] = body
            self._send(200, b"", {"ETag": '"ok"'})

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0") or "0")
            if n > 0:
                self.rfile.read(n)
            sp = urllib.parse.urlsplit(self.path)
            q = dict(urllib.parse.parse_qsl(sp.query, keep_blank_values=True))
            if "uploads" in q:
                self._send(200, b"<InitiateMultipartUploadResult><UploadId>u-1</UploadId></InitiateMultipartUploadResult>")
                return
            if "delete" in q:
                with state.lock:
                    state.objects.clear()
                self._send(200, b"<DeleteResult/>")
                return
            self._send(400)

        def do_GET(self):
            sp = urllib.parse.urlsplit(self.path)
            if sp.path == "/minio/v2/metrics/cluster":
                rss_bytes = int(state.next_rss_mib() * 1024 * 1024)
                self._send(200, f"process_resident_memory_bytes {rss_bytes}\n".encode())
                return
            self._send(200, b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>")

        def do_DELETE(self):
            self._send(204)

    return Handler


class MemoryRssRatchetProbeTests(unittest.TestCase):
    def _run_probe(self, rss_mode: str = "healthy"):
        state = _MockRssServerState(rss_mode=rss_mode)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            client = SigV4Client(f"http://127.0.0.1:{srv.server_port}", "ak", "sk")
            report = mod.run_rss_ratchet_probe(
                client,
                lambda: mod.sample_rss_from_metrics(client),
                rounds=4,
                objects_per_round=4,
                object_bytes=256,
                upload_part_bytes=512,
                upload_concurrency=5,
                idle_settle_s=0.0,
            )
            return report, state
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)

    def test_healthy_workload_recovers_rss_and_runs_5way_uploads(self):
        report, state = self._run_probe("healthy")
        self.assertEqual(report["rounds"], 4)
        self.assertLess(report["max_peak_mib"], 1536.0)
        self.assertEqual(state.upload_calls, 20)  # 4 rounds x 5 concurrent UploadPart

    def test_ceiling_breach_and_monotonic_ratchet_fail(self):
        with self.assertRaisesRegex(CaseFailed, "exceeded ceiling"):
            self._run_probe("ceiling_breach")
        with self.assertRaisesRegex(CaseFailed, "ratchet|slope"):
            self._run_probe("monotonic_ratchet")

    def test_cgroup_file_and_cli_json_report(self):
        state = _MockRssServerState("healthy")
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                cg = Path(tmp) / "memory.current"
                cg.write_text(str(256 * 1024 * 1024), encoding="utf-8")
                out = Path(tmp) / "rss.json"
                rc = mod.main(
                    [
                        "--endpoint", f"http://127.0.0.1:{srv.server_port}",
                        "--cgroup-memory-file", str(cg),
                        "--rounds", "3",
                        "--objects-per-round", "2",
                        "--idle-settle-secs", "0",
                        "--json-out", str(out),
                    ]
                )
                self.assertEqual(rc, 0)
                doc = json.loads(out.read_text(encoding="utf-8"))
                self.assertEqual(doc["status"], "PASS")
                self.assertAlmostEqual(doc["max_peak_mib"], 256.0, places=1)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
