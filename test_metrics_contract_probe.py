#!/usr/bin/env python3
"""Unit & mutation tests for scripts/metrics_contract_probe.py (MET-101..MET-103)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
import threading
import unittest

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.lib.s3_sigv4 import CaseFailed, SigV4Client
from scripts import metrics_contract_probe as mod


class _MockMetricsState:
    def __init__(self, defect: str | None = None) -> None:
        self.defect = defect
        self.offline_peers = 0

    def render_prometheus(self) -> str:
        if self.defect == "missing_histogram":
            return f"cluster_servers_offline_total {self.offline_peers}\n"
        if self.defect == "coarse_buckets_only":
            buckets = [("1.0", 5), ("5.0", 5), ("+Inf", 5)]
        elif self.defect == "non_monotonic":
            buckets = [("0.005", 5), ("0.01", 3), ("0.05", 6), ("0.1", 6), ("+Inf", 6)]
        else:
            buckets = [("0.001", 1), ("0.005", 3), ("0.01", 4), ("0.05", 5), ("0.1", 5), ("1.0", 5), ("+Inf", 5)]
        lines = [
            f'rustfs_http_server_request_duration_seconds_bucket{{method="GET",le="{le}"}} {cnt}'
            for le, cnt in buckets
        ]
        if self.defect == "missing_subsecond_other_seconds":
            other_buckets = [("0", 0), ("5", 15410), ("10", 15410), ("+Inf", 15410)]
        elif self.defect == "non_monotonic_other_seconds":
            other_buckets = [("0.0001", 10), ("0.005", 5), ("+Inf", 10)]
        else:
            other_buckets = [("0.0001", 12), ("0.001", 15), ("0.005", 15), ("5", 15), ("+Inf", 15)]
        for le, cnt in other_buckets:
            lines.append(f'rustfs_io_disk_permit_wait_duration_seconds_bucket{{op="put",le="{le}"}} {cnt}')
        lines.append(f"cluster_servers_offline_total {self.offline_peers}")
        return "\n".join(lines) + "\n"


def _make_handler(state: _MockMetricsState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            pass

        def do_GET(self):
            body = b"ok" if self.path == "/minio/health/live" else state.render_prometheus().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


class _MockPeerHook:
    def __init__(self, state: _MockMetricsState) -> None:
        self.state = state

    def set_peer_offline(self, offline: bool) -> None:
        if offline:
            if self.state.defect != "never_rises_offline":
                self.state.offline_peers = 1
        else:
            if self.state.defect != "stuck_offline_after_recovery":
                self.state.offline_peers = 0


class MetricsContractProbeTests(unittest.TestCase):
    def _run_case(self, case_id: str, defect: str | None = None):
        state = _MockMetricsState(defect=defect)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            ctx = mod.MetricsContext(
                client=SigV4Client(f"http://127.0.0.1:{srv.server_port}", "ak", "sk"),
                peer_hook=_MockPeerHook(state),
                require_outage_transition=True,
            )
            _, fn = mod.CASES[case_id]
            return fn(ctx)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)

    def test_millisecond_buckets_and_offline_gauge_reset_pass(self):
        r1 = self._run_case("MET-101")
        self.assertEqual(r1["series_verified"], 1)
        r2 = self._run_case("MET-102")
        self.assertEqual(r2["during_outage"], 1.0)
        self.assertEqual(r2["after_recovery"], 0.0)
        r3 = self._run_case("MET-103")
        self.assertEqual(r3["metrics_count"], 2)
        self.assertEqual(r3["series_verified"], 2)

    def test_mutations_fail_metrics_oracles(self):
        for cid, defect in (
            ("MET-101", "missing_histogram"),
            ("MET-101", "coarse_buckets_only"),
            ("MET-101", "non_monotonic"),
            ("MET-102", "never_rises_offline"),
            ("MET-102", "stuck_offline_after_recovery"),
            ("MET-103", "missing_histogram"),
            ("MET-103", "coarse_buckets_only"),
            ("MET-103", "missing_subsecond_other_seconds"),
            ("MET-103", "non_monotonic_other_seconds"),
        ):
            with self.subTest(case=cid, defect=defect):
                with self.assertRaises(CaseFailed):
                    self._run_case(cid, defect=defect)


if __name__ == "__main__":
    unittest.main()
