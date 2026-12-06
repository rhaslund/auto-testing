#!/usr/bin/env python3
"""Unit & mutation tests for scripts/alt_protocols_smoke.py (WebDAV, FTPS, SFTP, macOS accept-liveness)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.lib.s3_sigv4 import CaseFailed, SigV4Client
from scripts import alt_protocols_smoke as mod


class _MockHttpState:
    def __init__(self, defect: str | None = None) -> None:
        self.defect = defect
        self.accept_hits = 0


def _make_http_handler(state: _MockHttpState):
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

        def do_OPTIONS(self):
            origin = self.headers.get("Origin", "")
            hdrs: dict[str, str] = {}
            if state.defect != "webdav_missing_cors":
                hdrs["Access-Control-Allow-Origin"] = origin
                hdrs["Access-Control-Allow-Methods"] = "OPTIONS, GET, PUT, DELETE, PROPFIND"
            self._send(204, b"", hdrs)

        def do_PROPFIND(self):
            if not (self.headers.get("Authorization") or "").startswith("Basic "):
                self._send(401)
                return
            if state.defect == "webdav_reject_sa":
                self._send(403)
                return
            body = b'<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/dav-bucket/</d:href></d:response></d:multistatus>'
            self._send(207, body, {"Content-Type": "application/xml"})

        def do_GET(self):
            sp = urllib.parse.urlsplit(self.path)
            if sp.path == "/minio/health/live":
                state.accept_hits += 1
                if state.defect == "accept_stall_503" and state.accept_hits >= 2:
                    self._send(503)
                    return
                self._send(200, b"ok")
                return
            if sp.path == "/rustfs/sftp-probe/list":
                q = dict(urllib.parse.parse_qsl(sp.query))
                entries = ["file1.txt", "subdir/"]
                if state.defect == "sftp_leaks_other_bucket":
                    entries.append("other-secret-bucket")
                self._send(200, json.dumps({"entries": entries, "path": q.get("path")}).encode())
                return
            self._send(404)

    return Handler


class _MockFtpsServer:
    def __init__(self, defect: str | None = None, ssl_context: ssl.SSLContext | None = None) -> None:
        self.defect = defect
        self.ssl_context = ssl_context
        self.sibling_exists = True
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(5)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        self.sock.settimeout(0.1)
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
            conn.sendall(b"220 RustFS FTPS ready\r\n")
            sf = conn.makefile("rb")
            while True:
                line = sf.readline()
                if not line:
                    break
                cmd = line.decode("utf-8", errors="replace").strip()
                upper = cmd.upper()
                if upper.startswith("USER "):
                    conn.sendall(b"331 Password required\r\n")
                elif upper.startswith("PASS "):
                    conn.sendall(b"230 Logged in\r\n")
                elif upper.startswith("PORT "):
                    if self.defect == "ftps_allows_port":
                        conn.sendall(b"200 PORT command successful\r\n")
                    else:
                        conn.sendall(b"502 Active mode disabled\r\n")
                elif upper.startswith("EPRT "):
                    if self.defect == "ftps_allows_eprt":
                        conn.sendall(b"200 EPRT command successful\r\n")
                    else:
                        conn.sendall(b"502 Active mode disabled\r\n")
                elif upper.startswith("RMD "):
                    if self.defect == "ftps_rmd_nukes_bucket":
                        self.sibling_exists = False
                    conn.sendall(b"250 Removed directory\r\n")
                elif upper.startswith("SIZE "):
                    if self.sibling_exists:
                        conn.sendall(b"213 42\r\n")
                    else:
                        conn.sendall(b"550 No such file or bucket\r\n")
                elif upper == "QUIT":
                    conn.sendall(b"221 Bye\r\n")
                    break
                else:
                    conn.sendall(b"500 Unknown command\r\n")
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


class AltProtocolsSmokeTests(unittest.TestCase):
    def _run_http_case(self, case_id: str, defect: str | None = None):
        state = _MockHttpState(defect=defect)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_http_handler(state))
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            ep = f"http://127.0.0.1:{srv.server_port}"
            ctx = mod.AltProtoContext(
                client=SigV4Client(ep, "ak", "sk"),
                webdav_endpoint=ep,
                accept_duration_s=0.06,
                accept_interval_s=0.02,
            )
            _, fn = mod.CASES[case_id]
            return fn(ctx)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)

    def test_webdav_sftp_and_accept_liveness_pass_and_catch_mutations(self):
        for cid in ("ALT-WEBDAV-01", "ALT-SFTP-01", "ALT-MACOS-ACCEPT-01"):
            with self.subTest(case=cid):
                res = self._run_http_case(cid)
                self.assertIsInstance(res, dict)

        for cid, defect in (
            ("ALT-WEBDAV-01", "webdav_missing_cors"),
            ("ALT-WEBDAV-01", "webdav_reject_sa"),
            ("ALT-SFTP-01", "sftp_leaks_other_bucket"),
            ("ALT-MACOS-ACCEPT-01", "accept_stall_503"),
        ):
            with self.subTest(case=cid, defect=defect):
                with self.assertRaises(CaseFailed):
                    self._run_http_case(cid, defect=defect)

    def test_ftps_rmd_safety_and_active_mode_block(self):
        srv = _MockFtpsServer()
        try:
            ctx = mod.AltProtoContext(client=SigV4Client("http://127.0.0.1:9", "ak", "sk"), ftps_host="127.0.0.1", ftps_port=srv.port)
            res = mod.case_alt_ftps_01(ctx)
            self.assertEqual(res["rmd_code"], 250)
            self.assertGreaterEqual(res["port_code"], 500)
        finally:
            srv.close()

        for defect in ("ftps_allows_port", "ftps_allows_eprt", "ftps_rmd_nukes_bucket"):
            with self.subTest(defect=defect):
                bad = _MockFtpsServer(defect=defect)
                try:
                    ctx = mod.AltProtoContext(client=SigV4Client("http://127.0.0.1:9", "ak", "sk"), ftps_host="127.0.0.1", ftps_port=bad.port)
                    with self.assertRaises(CaseFailed):
                        mod.case_alt_ftps_01(ctx)
                finally:
                    bad.close()

    @unittest.skipUnless(shutil.which("openssl"), "openssl required for ephemeral FTPS mTLS CA test")
    def test_ftps_mtls_enforces_trusted_ca(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            # Generate CA1 (trusted) + server cert + valid client cert, and CA2 (untrusted) + invalid client cert.
            def _run(*cmd):
                subprocess.run(cmd, check=True, capture_output=True)

            _run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(p / "ca1.key"), "-out", str(p / "ca1.crt"), "-days", "1", "-subj", "/CN=CA1")
            _run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(p / "srv.key"), "-out", str(p / "srv.csr"), "-subj", "/CN=127.0.0.1")
            _run("openssl", "x509", "-req", "-in", str(p / "srv.csr"), "-CA", str(p / "ca1.crt"), "-CAkey", str(p / "ca1.key"), "-CAcreateserial", "-out", str(p / "srv.crt"), "-days", "1")
            _run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(p / "cli.key"), "-out", str(p / "cli.csr"), "-subj", "/CN=valid-client")
            _run("openssl", "x509", "-req", "-in", str(p / "cli.csr"), "-CA", str(p / "ca1.crt"), "-CAkey", str(p / "ca1.key"), "-CAcreateserial", "-out", str(p / "cli.crt"), "-days", "1")
            _run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(p / "bad.key"), "-out", str(p / "bad.crt"), "-days", "1", "-subj", "/CN=untrusted-client")

            mtls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            mtls_ctx.load_cert_chain(str(p / "srv.crt"), str(p / "srv.key"))
            mtls_ctx.load_verify_locations(cafile=str(p / "ca1.crt"))
            mtls_ctx.verify_mode = ssl.CERT_REQUIRED

            srv = _MockFtpsServer(ssl_context=mtls_ctx)
            try:
                ctx = mod.AltProtoContext(
                    client=SigV4Client("http://127.0.0.1:9", "ak", "sk", insecure=True),
                    ftps_host="127.0.0.1",
                    ftps_port=srv.port,
                    ftps_tls=True,
                    ftps_ca_file=str(p / "ca1.crt"),
                    ftps_valid_cert=str(p / "cli.crt"),
                    ftps_valid_key=str(p / "cli.key"),
                    ftps_invalid_cert=str(p / "bad.crt"),
                    ftps_invalid_key=str(p / "bad.key"),
                )
                res = mod.case_alt_ftps_01(ctx)
                self.assertTrue(res["mtls_verified"])
            finally:
                srv.close()


if __name__ == "__main__":
    unittest.main()
