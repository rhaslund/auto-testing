#!/usr/bin/env python3
"""Unit & mutation tests for scripts/s3_select_regressions.py (SEL-101..SEL-104)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
import threading
import unittest
import urllib.parse

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.lib.s3_sigv4 import CaseFailed, SigV4Client
from scripts import s3_select_regressions as mod


class _MockSelectState:
    def __init__(self, defect: str | None = None) -> None:
        self.defect = defect
        self.objects: dict[str, bytes] = {}


def _make_handler(state: _MockSelectState):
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
            if body and self.command != "HEAD":
                self.wfile.write(body)

        def do_PUT(self):
            n = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(n) if n > 0 else b""
            state.objects[self.path] = body
            self._send(200)

        def do_HEAD(self):
            self._send(200 if self.path in state.objects else 404)

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(n).decode("utf-8", errors="replace") if n > 0 else ""
            sp = urllib.parse.urlsplit(self.path)
            if "repeat(" in body:
                if state.defect == "sel102_returns_500":
                    self._send(500, b"<Error><Code>InternalError</Code></Error>")
                elif state.defect == "sel102_returns_200":
                    self._send(200, b"boom")
                else:
                    self._send(400, b"<Error><Code>InvalidRequest</Code></Error>")
                return
            if body.count(" + ") > 1000:
                if state.defect == "sel103_returns_500":
                    self._send(500, b"<Error><Code>InternalError</Code></Error>")
                else:
                    self._send(400, b"<Error><Code>InvalidRequest</Code></Error>")
                return
            if sp.path.endswith("/wide.csv"):
                if state.defect == "sel104_csv_500":
                    self._send(500)
                else:
                    self._send(400, b"<Error><Code>OverMaxRecordSize</Code></Error>")
                return
            if sp.path.endswith("/bad.parquet"):
                if state.defect == "sel104_parquet_200":
                    self._send(200, b"")
                else:
                    self._send(400, b"<Error><Code>InvalidDataSource</Code></Error>")
                return
            if "<Type>lines</Type>" in body and state.defect == "sel101_reject_lowercase":
                self._send(400, b"<Error><Code>InvalidJsonType</Code></Error>")
                return
            if state.defect == "sel101_scramble_key_order":
                payload = b'{"a_second":"two","m_third":true,"z_first":1}\n{"a_second":"four","m_third":false,"z_first":2}\n'
            else:
                payload = b'{"z_first":1,"a_second":"two","m_third":true}\n{"z_first":2,"a_second":"four","m_third":false}\n'
            msg = mod.encode_event_stream_message({":event-type": "Records", ":message-type": "event"}, payload)
            end = mod.encode_event_stream_message({":event-type": "End", ":message-type": "event"}, b"")
            self._send(200, msg + end)

    return Handler


class S3SelectRegressionsTests(unittest.TestCase):
    def _run_case(self, case_id: str, defect: str | None = None):
        state = _MockSelectState(defect=defect)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            client = SigV4Client(f"http://127.0.0.1:{srv.server_port}", "ak", "sk")
            _, fn = mod.CASES[case_id]
            return fn(client)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)

    def test_all_four_select_cases_pass(self):
        for cid in mod.CASES:
            with self.subTest(case=cid):
                res = self._run_case(cid)
                self.assertIsInstance(res, dict)

    def test_mutations_fail_every_select_oracle(self):
        for cid, defect in (
            ("SEL-101", "sel101_reject_lowercase"),
            ("SEL-101", "sel101_scramble_key_order"),
            ("SEL-102", "sel102_returns_500"),
            ("SEL-102", "sel102_returns_200"),
            ("SEL-103", "sel103_returns_500"),
            ("SEL-104", "sel104_csv_500"),
            ("SEL-104", "sel104_parquet_200"),
        ):
            with self.subTest(case=cid, defect=defect):
                with self.assertRaises(CaseFailed):
                    self._run_case(cid, defect=defect)


if __name__ == "__main__":
    unittest.main()
