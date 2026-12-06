#!/usr/bin/env python3
"""Unit & wire-protocol mutation tests for scripts/s3_http2_expect_continue.py (rustfs#9460)."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.lib.s3_sigv4 import CaseFailed
from scripts import s3_http2_expect_continue as h2


class _MockH2Server:
    def __init__(
        self,
        *,
        mode: str = "ok",
        continue_delay_s: float = 0.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.mode = mode
        self.continue_delay_s = continue_delay_s
        self.ssl_context = ssl_context
        self.received_headers: dict[str, str] = {}
        self.received_body = bytearray()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(5)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, raw_conn: socket.socket) -> None:
        conn: socket.socket = raw_conn
        try:
            if self.ssl_context is not None:
                conn = self.ssl_context.wrap_socket(raw_conn, server_side=True)
            conn.settimeout(2.0)
            preface = h2.recv_exact(conn, len(h2.H2_CLIENT_PREFACE))
            if preface != h2.H2_CLIENT_PREFACE:
                return
            conn.sendall(h2.pack_frame(h2.FRAME_SETTINGS, 0, 0, b""))

            stream_id = None
            while True:
                ftype, flags, sid, payload = h2.read_frame(conn)
                if ftype == h2.FRAME_SETTINGS:
                    if not (flags & h2.FLAG_ACK):
                        conn.sendall(h2.pack_frame(h2.FRAME_SETTINGS, h2.FLAG_ACK, 0, b""))
                    continue
                if ftype == h2.FRAME_HEADERS:
                    stream_id = sid
                    decoded = h2.decode_hpack_headers(payload)
                    self.received_headers = dict(decoded)
                    if self.mode == "no_100_direct_417":
                        blk = h2.encode_hpack_headers([(":status", "417")])
                        conn.sendall(h2.pack_frame(h2.FRAME_HEADERS, h2.FLAG_END_HEADERS | h2.FLAG_END_STREAM, sid, blk))
                        return
                    if self.mode == "hang_no_100":
                        time.sleep(1.5)
                        return
                    if self.mode == "goaway":
                        conn.sendall(h2.pack_frame(h2.FRAME_GOAWAY, 0, 0, b"\x00" * 8))
                        return
                    if self.continue_delay_s > 0:
                        time.sleep(self.continue_delay_s)
                    if self.received_headers.get("expect") == "100-continue":
                        c_blk = h2.encode_hpack_headers([(":status", "100")])
                        conn.sendall(h2.pack_frame(h2.FRAME_HEADERS, h2.FLAG_END_HEADERS, sid, c_blk))
                elif ftype == h2.FRAME_DATA and sid == stream_id:
                    self.received_body.extend(payload)
                    if flags & h2.FLAG_END_STREAM:
                        final_code = "500" if self.mode == "final_500" else "200"
                        f_blk = h2.encode_hpack_headers([(":status", final_code), ("etag", '"ok"')])
                        conn.sendall(h2.pack_frame(h2.FRAME_HEADERS, h2.FLAG_END_HEADERS | h2.FLAG_END_STREAM, sid, f_blk))
                        return
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


class Http2ExpectContinueTests(unittest.TestCase):
    def test_compliant_h2c_server_passes_under_200ms(self):
        srv = _MockH2Server(mode="ok")
        try:
            res = h2.probe_http2_expect_continue(
                f"http://127.0.0.1:{srv.port}",
                "/bucket/obj.bin",
                access_key="ak",
                secret_key="sk",
                body=b"payload-100-continue",
                max_continue_ms=200.0,
            )
            self.assertEqual(res.continue_status, "100")
            self.assertLess(res.continue_latency_ms, 200.0)
            self.assertEqual(res.final_status, "200")
            self.assertEqual(bytes(srv.received_body), b"payload-100-continue")
            self.assertEqual(srv.received_headers.get("expect"), "100-continue")
        finally:
            srv.close()

    def test_cli_entrypoint_writes_json_report(self):
        srv = _MockH2Server(mode="ok")
        try:
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "h2.json"
                rc = h2.main(
                    [
                        "--endpoint", f"http://127.0.0.1:{srv.port}",
                        "--bucket", "b",
                        "--skip-bucket-setup",
                        "--json-out", str(out),
                    ]
                )
                self.assertEqual(rc, 0)
                doc = json.loads(out.read_text(encoding="utf-8"))
                self.assertEqual(doc["status"], "PASS")
                self.assertEqual(doc["continue_status"], "100")
        finally:
            srv.close()

    def test_delayed_100_continue_fails_latency_budget(self):
        srv = _MockH2Server(mode="ok", continue_delay_s=0.25)
        try:
            with self.assertRaisesRegex(CaseFailed, "budget"):
                h2.probe_http2_expect_continue(
                    f"http://127.0.0.1:{srv.port}",
                    "/bucket/slow.bin",
                    access_key="ak",
                    secret_key="sk",
                    max_continue_ms=100.0,
                )
        finally:
            srv.close()

    def test_missing_100_continue_and_error_mutations_fail(self):
        for mode, pattern in (
            ("no_100_direct_417", "without sending informational 100 Continue"),
            ("hang_no_100", "timed out"),
            ("final_500", "expected final HTTP/2 PUT status '200'"),
            ("goaway", "GOAWAY"),
        ):
            with self.subTest(mode=mode):
                srv = _MockH2Server(mode=mode)
                try:
                    with self.assertRaisesRegex(CaseFailed, pattern):
                        h2.probe_http2_expect_continue(
                            f"http://127.0.0.1:{srv.port}",
                            "/bucket/obj.bin",
                            access_key="ak",
                            secret_key="sk",
                            timeout=0.35,
                        )
                finally:
                    srv.close()

    @unittest.skipUnless(shutil.which("openssl"), "openssl required for ephemeral TLS ALPN h2 test")
    def test_tls_alpn_h2_negotiation_and_http11_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert = Path(tmp) / "cert.pem"
            key = Path(tmp) / "key.pem"
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=127.0.0.1",
                ],
                check=True,
                capture_output=True,
            )
            ctx_h2 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx_h2.load_cert_chain(str(cert), str(key))
            ctx_h2.set_alpn_protocols(["h2"])
            srv = _MockH2Server(mode="ok", ssl_context=ctx_h2)
            try:
                res = h2.probe_http2_expect_continue(
                    f"https://127.0.0.1:{srv.port}",
                    "/bucket/tls.bin",
                    access_key="ak",
                    secret_key="sk",
                    insecure=True,
                )
                self.assertEqual(res.negotiated_alpn, "h2")
                self.assertEqual(res.final_status, "200")
            finally:
                srv.close()

            ctx_h1 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx_h1.load_cert_chain(str(cert), str(key))
            ctx_h1.set_alpn_protocols(["http/1.1"])
            srv_h1 = _MockH2Server(mode="ok", ssl_context=ctx_h1)
            try:
                with self.assertRaisesRegex(CaseFailed, "ALPN"):
                    h2.probe_http2_expect_continue(
                        f"https://127.0.0.1:{srv_h1.port}",
                        "/bucket/tls.bin",
                        access_key="ak",
                        secret_key="sk",
                        insecure=True,
                    )
            finally:
                srv_h1.close()


if __name__ == "__main__":
    unittest.main()
