"""Unit & integration tests for `scripts/security_redteam_cases.py` and `rustfs-tls-redteam-test.sh`.

Uses stdlib `http.server.ThreadingHTTPServer` and `ssl.SSLContext` fixtures to verify:
1. `generate_pki_bundle` certificate hierarchy, SANs, expiration, and permissions
2. `TLS-101` .. `TLS-104` (including live certificate serial hot-reload via SNI callback and mTLS)
3. Both PASS (compliant server) and FAIL (non-compliant server) outcomes for every `SEC-RED-101` .. `SEC-RED-110` check
4. `rustfs-tls-redteam-test.sh` end-to-end execution with `--with-s3-conformance`
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import stat
import subprocess
import tarfile
import tempfile
import threading
from typing import Any
import unittest
from urllib.parse import parse_qs, urlsplit
import uuid

from scripts.security_redteam_cases import (
    SEC_RED_CASE_IDS,
    STATUS_FAIL,
    STATUS_PASS,
    SuiteConfig,
    PkiBundle,
    cert_serial_hex,
    der_cert_serial_hex,
    generate_pki_bundle,
    run_selected_cases,
    sign_sigv4_headers,
)


ADMIN_AK = "rustfsadmin"
ADMIN_SK = "rustfsadminsecret"
REGION = "us-east-1"


def _s3_error_xml(code: str, message: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f"<Error><Code>{code}</Code><Message>{message}</Message>"
        "<RequestId>req-mock-1</RequestId></Error>"
    ).encode("utf-8")


@dataclass
class SharedClusterState:
    """Shared in-memory S3 + IAM state across mock RustFS cluster nodes."""

    lock: threading.RLock = field(default_factory=threading.RLock)
    buckets: dict[str, dict[str, bytes]] = field(default_factory=dict)
    users: dict[str, dict[str, Any]] = field(
        default_factory=lambda: {
            ADMIN_AK: {"secret": ADMIN_SK, "status": "enabled", "policies": ["consoleAdmin"]}
        }
    )
    service_accounts: dict[str, dict[str, str]] = field(default_factory=dict)
    fault_mode: str = ""
    active_slow_headers: int = 0


class MockRustFSNode:
    """Configurable compliant / non-compliant HTTPS or HTTP mock RustFS server."""

    def __init__(
        self,
        state: SharedClusterState,
        *,
        ssl_context: ssl.SSLContext | None = None,
        stale_iam_cache: bool = False,
    ) -> None:
        self.state = state
        self.stale_iam_cache = stale_iam_cache
        self.cached_users: dict[str, dict[str, Any]] = {}
        self.cached_sas: dict[str, dict[str, str]] = {}
        self._active_ssl_ctx = ssl_context
        self._scheme = "https" if ssl_context is not None else "http"

        node_ref = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

            def handle_one_request(self) -> None:
                # Track partial slow headers for SEC-RED-110 fault simulation
                with node_ref.state.lock:
                    node_ref.state.active_slow_headers += 1
                try:
                    super().handle_one_request()
                except (ConnectionError, socket.timeout, ssl.SSLError, OSError):
                    self.close_connection = True
                finally:
                    with node_ref.state.lock:
                        node_ref.state.active_slow_headers = max(
                            0, node_ref.state.active_slow_headers - 1
                        )

            def _send(
                self,
                status: int,
                body: bytes = b"",
                content_type: str = "application/xml",
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if body and self.command != "HEAD":
                    self.wfile.write(body)
                self.close_connection = True

            def _read_body(self) -> tuple[int | None, bytes]:
                te = (self.headers.get("Transfer-Encoding") or "").lower()
                if "chunked" in te:
                    if node_ref.state.fault_mode == "SEC-RED-109":
                        return 500, b""
                    chunks: list[bytes] = []
                    while True:
                        line = self.rfile.readline(256)
                        if not line:
                            return 400, b""
                        size_token = line.strip().split(b";", 1)[0]
                        try:
                            chunk_len = int(size_token, 16)
                        except ValueError:
                            return 400, b""
                        if chunk_len < 0 or chunk_len > 8 * 1024 * 1024:
                            return 413, b""
                        if chunk_len == 0:
                            self.rfile.readline(64)
                            break
                        data = self.rfile.read(chunk_len)
                        if len(data) != chunk_len:
                            return 400, b""
                        self.rfile.read(2)
                        chunks.append(data)
                    return None, b"".join(chunks)

                raw_cl = self.headers.get("Content-Length")
                if not raw_cl:
                    return None, b""
                try:
                    cl = int(raw_cl)
                except ValueError:
                    return 400, b""
                if cl < 0 or cl > 16 * 1024 * 1024:
                    return 413, b""
                return None, self.rfile.read(cl)

            def _lookup_principal(self, ak: str) -> tuple[str, list[str]] | None:
                with node_ref.state.lock:
                    if node_ref.stale_iam_cache and node_ref.state.fault_mode == "SEC-RED-108":
                        if ak in node_ref.cached_users:
                            u = node_ref.cached_users[ak]
                            return str(u["secret"]), list(u["policies"])
                        if ak in node_ref.cached_sas:
                            sa = node_ref.cached_sas[ak]
                            return str(sa["secret"]), ["readonly"]

                    if ak in node_ref.state.users:
                        u = node_ref.state.users[ak]
                        if u.get("status") != "enabled":
                            return None
                        node_ref.cached_users[ak] = dict(u)
                        return str(u["secret"]), list(u.get("policies") or [])

                    if ak in node_ref.state.service_accounts:
                        sa = node_ref.state.service_accounts[ak]
                        parent = node_ref.state.users.get(sa["parent"])
                        if not parent or parent.get("status") != "enabled":
                            return None
                        node_ref.cached_sas[ak] = dict(sa)
                        return str(sa["secret"]), list(parent.get("policies") or [])
                return None

            def _authenticate_and_verify(
                self, raw_path: str, raw_query: str, body: bytes
            ) -> tuple[int | None, bytes, list[str]]:
                auth = self.headers.get("Authorization") or ""
                if not auth:
                    return 403, _s3_error_xml("AccessDenied", "Missing credentials"), []

                m = re.match(
                    r"^AWS4-HMAC-SHA256\s+Credential=([^/]+)/([^,]+),\s*"
                    r"SignedHeaders=([^,]+),\s*Signature=([0-9a-fA-F]+)$",
                    auth.strip(),
                )
                if not m:
                    return 403, _s3_error_xml("AccessDenied", "Malformed Authorization"), []

                ak, _scope, signed_hdrs_raw, client_sig = m.groups()
                principal = self._lookup_principal(ak)
                if principal is None:
                    return 403, _s3_error_xml("AccessDenied", "Principal disabled or unknown"), []
                secret, policies = principal

                if node_ref.state.fault_mode == "SEC-RED-105":
                    return None, b"", policies

                amz_date = (self.headers.get("x-amz-date") or "").strip()
                try:
                    req_dt = datetime.strptime(amz_date, "%Y%m%dT%H%M%SZ").replace(
                        tzinfo=timezone.utc
                    )
                except ValueError:
                    return 403, _s3_error_xml("AccessDenied", "Invalid x-amz-date"), []

                skew = abs((datetime.now(timezone.utc) - req_dt).total_seconds())
                if skew > 900:
                    return (
                        403,
                        _s3_error_xml("RequestTimeTooSkewed", "Request time skewed beyond 15m"),
                        [],
                    )

                declared_sha = (self.headers.get("x-amz-content-sha256") or "").strip()
                signed_names = [h.strip().lower() for h in signed_hdrs_raw.split(";") if h.strip()]
                hdr_subset: dict[str, str] = {}
                for h_name in signed_names:
                    val = self.headers.get(h_name)
                    if val is None:
                        return 403, _s3_error_xml("SignatureDoesNotMatch", "Missing signed header"), []
                    hdr_subset[h_name] = val

                recomputed = sign_sigv4_headers(
                    method=self.command,
                    host_header=hdr_subset.get("host", self.headers.get("Host") or ""),
                    path=raw_path,
                    query=raw_query,
                    headers=hdr_subset,
                    body=body,
                    access_key=ak,
                    secret_key=secret,
                    region=REGION,
                    amz_date=amz_date,
                    content_sha256=declared_sha,
                )
                expected_sig = recomputed["Authorization"].rsplit("Signature=", 1)[-1]
                if expected_sig.lower() != client_sig.lower():
                    return 403, _s3_error_xml("SignatureDoesNotMatch", "Signature mismatch"), []

                actual_sha = hashlib.sha256(body).hexdigest()
                if declared_sha != "UNSIGNED-PAYLOAD" and declared_sha.lower() != actual_sha.lower():
                    return (
                        400,
                        _s3_error_xml("XAmzContentSHA256Mismatch", "Body hash mismatch"),
                        [],
                    )

                return None, b"", policies

            def _handle_all(self) -> None:
                # 0. Health check
                if self.path == "/health/ready":
                    self._send(200, b'{"status":"ok"}', "application/json")
                    return

                # Slow-client isolation fault mode (SEC-RED-110)
                with node_ref.state.lock:
                    slow_Now = node_ref.state.active_slow_headers
                if node_ref.state.fault_mode == "SEC-RED-110" and slow_Now > 2:
                    self._send(503, _s3_error_xml("SlowDown", "Blocked by slow clients"))
                    return

                # 1. URL path normalization & reserved .rustfs.sys isolation (SEC-RED-106)
                raw_target = self.path
                split = urlsplit(raw_target)
                raw_path = split.path
                raw_query = split.query

                if re.search(r"(?i)(%2e%2e|/\.\./|/\.\.$|%2f\.\.)", raw_path):
                    if node_ref.state.fault_mode == "SEC-RED-106":
                        self._send(
                            200,
                            b'{"secretKey":"leaked-internal-root-secret"}',
                            "application/json",
                        )
                        return
                    self._send(400, _s3_error_xml("InvalidURI", "Dot-segment traversal rejected"))
                    return

                if raw_path == "/.rustfs.sys" or raw_path.startswith("/.rustfs.sys/"):
                    if node_ref.state.fault_mode == "SEC-RED-106":
                        self._send(
                            200,
                            b'{"secretKey":"leaked-internal-root-secret"}',
                            "application/json",
                        )
                        return
                    self._send(403, _s3_error_xml("AccessDenied", "Reserved system namespace"))
                    return

                err_code, body = self._read_body()
                if err_code is not None:
                    self._send(
                        err_code,
                        _s3_error_xml("InvalidRequest", "Framing error") if err_code < 500 else b"err",
                    )
                    return

                auth_status, auth_err, policies = self._authenticate_and_verify(
                    raw_path, raw_query, body
                )
                if auth_status is not None:
                    self._send(auth_status, auth_err)
                    return

                is_admin = "consoleAdmin" in policies

                # 2. Admin v3 routes
                if raw_path.startswith("/rustfs/admin/v3/"):
                    self._handle_admin(raw_path, raw_query, body, is_admin)
                    return

                # 3. S3 routes
                self._handle_s3(raw_path, raw_query, body, is_admin, policies)

            def _handle_admin(
                self, raw_path: str, raw_query: str, body: bytes, is_admin: bool
            ) -> None:
                if not is_admin and node_ref.state.fault_mode != "SEC-RED-107":
                    self._send(403, _s3_error_xml("AccessDenied", "Admin privilege required"))
                    return

                qs = parse_qs(raw_query)

                if raw_path == "/rustfs/admin/v3/add-user" and self.command == "PUT":
                    ak = (qs.get("accessKey") or [""])[0]
                    payload = json.loads(body.decode("utf-8"))
                    with node_ref.state.lock:
                        node_ref.state.users[ak] = {
                            "secret": payload["secretKey"],
                            "status": payload.get("status", "enabled"),
                            "policies": [],
                        }
                    self._send(200, b"{}", "application/json")
                    return

                if raw_path == "/rustfs/admin/v3/set-user-status" and self.command == "PUT":
                    ak = (qs.get("accessKey") or [""])[0]
                    st = (qs.get("status") or ["enabled"])[0]
                    with node_ref.state.lock:
                        if ak in node_ref.state.users:
                            node_ref.state.users[ak]["status"] = st
                    self._send(200, b"{}", "application/json")
                    return

                if raw_path == "/rustfs/admin/v3/remove-user" and self.command == "DELETE":
                    ak = (qs.get("accessKey") or [""])[0]
                    with node_ref.state.lock:
                        node_ref.state.users.pop(ak, None)
                    self._send(200, b"{}", "application/json")
                    return

                if raw_path == "/rustfs/admin/v3/idp/builtin/policy/attach" and self.command == "POST":
                    payload = json.loads(body.decode("utf-8"))
                    user = payload["user"]
                    pols = payload.get("policies") or []
                    with node_ref.state.lock:
                        if user in node_ref.state.users:
                            node_ref.state.users[user]["policies"] = list(pols)
                    self._send(200, b"{}", "application/json")
                    return

                if raw_path == "/rustfs/admin/v3/add-service-accounts" and self.command == "PUT":
                    payload = json.loads(body.decode("utf-8"))
                    target_u = payload["targetUser"]
                    sa_ak = f"SA{uuid.uuid4().hex[:10].upper()}"
                    sa_sk = f"SaSecret{uuid.uuid4().hex[:18]}"
                    with node_ref.state.lock:
                        node_ref.state.service_accounts[sa_ak] = {
                            "secret": sa_sk,
                            "parent": target_u,
                        }
                    resp_json = json.dumps(
                        {"credentials": {"accessKey": sa_ak, "secretKey": sa_sk}}
                    ).encode("utf-8")
                    self._send(200, resp_json, "application/json")
                    return

                if raw_path == "/rustfs/admin/v3/delete-service-account" and self.command == "DELETE":
                    sa_ak = (qs.get("accessKey") or [""])[0]
                    with node_ref.state.lock:
                        node_ref.state.service_accounts.pop(sa_ak, None)
                    self._send(200, b"{}", "application/json")
                    return

                if (
                    raw_path.startswith("/rustfs/admin/v3/target/webhook/")
                    or raw_path.startswith("/rustfs/admin/v3/audit/target/")
                    or raw_path == "/rustfs/admin/v3/set-remote-target"
                ):
                    if node_ref.state.fault_mode == "SEC-RED-104":
                        self._send(200, b'"arn:rustfs:replication:us-east-1:1:dest"', "application/json")
                        return
                    if not self._validate_outbound_target_json(body):
                        self._send(
                            400,
                            _s3_error_xml("InvalidArgument", "Disallowed loopback or link-local target"),
                        )
                        return
                    self._send(200, b"{}", "application/json")
                    return

                if raw_path in (
                    "/rustfs/admin/v3/list-users",
                    "/rustfs/admin/v3/list-canned-policies",
                    "/rustfs/admin/v3/kms/status",
                    "/rustfs/admin/v3/pools/list",
                ):
                    self._send(200, b'{"ok":true}', "application/json")
                    return

                self._send(404, _s3_error_xml("NoSuchPath", "Unknown admin route"))

            def _validate_outbound_target_json(self, body: bytes) -> bool:
                try:
                    data = json.loads(body.decode("utf-8"))
                except json.JSONDecodeError:
                    return False
                urls: list[str] = []
                if isinstance(data, dict):
                    for kv in data.get("key_values") or []:
                        if isinstance(kv, dict) and kv.get("key") == "endpoint":
                            urls.append(str(kv.get("value") or ""))
                    for field_name in ("endpoint", "redirect_url"):
                        if data.get(field_name):
                            val = str(data[field_name])
                            urls.append(val if "://" in val else f"http://{val}")
                for u in urls:
                    parsed = urlsplit(u)
                    host = (parsed.hostname or "").lower()
                    if host in ("localhost", ""):
                        return False
                    try:
                        ip = ipaddress.ip_address(host)
                        if ip.is_loopback or ip.is_link_local or ip.is_private or ip.is_unspecified:
                            return False
                    except ValueError:
                        pass
                return bool(urls)

            def _validate_xml_control(self, body: bytes) -> tuple[int | None, bytes]:
                text = body.decode("utf-8", errors="replace")
                if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", text, re.IGNORECASE):
                    if node_ref.state.fault_mode == "SEC-RED-101":
                        return 200, b"<DeleteResult/>"
                    return 400, _s3_error_xml("MalformedXML", "DOCTYPE/ENTITY prohibited")

                # Check nesting depth and object repetition (SEC-RED-102)
                depth = 0
                max_depth = 0
                for tok in re.finditer(r"<(/?)([A-Za-z0-9:_-]+)[^>]*?(/?)>", text):
                    closing, _name, self_close = tok.groups()
                    if self_close:
                        continue
                    if closing:
                        depth = max(0, depth - 1)
                    else:
                        depth += 1
                        max_depth = max(max_depth, depth)
                object_count = len(re.findall(r"<\s*Object\s*>", text))
                if max_depth > 64 or object_count > 1000:
                    if node_ref.state.fault_mode == "SEC-RED-102":
                        return 500, b"unbounded xml recursion crash"
                    return 400, _s3_error_xml("MalformedXML", "XML complexity limit exceeded")
                return None, b""

            def _handle_s3(
                self,
                raw_path: str,
                raw_query: str,
                body: bytes,
                is_admin: bool,
                policies: list[str],
            ) -> None:
                if raw_path == "/" and self.command == "GET":
                    self._send(
                        200,
                        b'<?xml version="1.0" encoding="UTF-8"?><ListAllMyBucketsResult/>',
                    )
                    return

                parts = [p for p in raw_path.lstrip("/").split("/", 1) if p]
                if not parts:
                    self._send(400, _s3_error_xml("InvalidBucketName", "Missing bucket"))
                    return
                bucket = parts[0]
                key = parts[1] if len(parts) > 1 else ""

                # S3 XML control operations (DeleteObjects / CompleteMultipartUpload / Lifecycle)
                if (
                    ("delete" in raw_query and self.command == "POST")
                    or ("uploadId=" in raw_query and self.command == "POST")
                    or ("lifecycle" in raw_query and self.command == "PUT")
                ):
                    st, err_xml = self._validate_xml_control(body)
                    if st is not None:
                        self._send(st, err_xml)
                        return
                    self._send(200, b"<Result/>")
                    return

                can_write = is_admin
                can_read = is_admin or ("readonly" in policies)

                if not key:
                    if self.command == "PUT":
                        if not can_write:
                            self._send(403, _s3_error_xml("AccessDenied", "Write denied"))
                            return
                        with node_ref.state.lock:
                            node_ref.state.buckets.setdefault(bucket, {})
                        self._send(200, b"")
                        return
                    if self.command == "DELETE":
                        if not can_write:
                            self._send(403, _s3_error_xml("AccessDenied", "Delete denied"))
                            return
                        with node_ref.state.lock:
                            node_ref.state.buckets.pop(bucket, None)
                        self._send(204, b"")
                        return
                    if self.command == "GET":
                        if not can_read:
                            self._send(403, _s3_error_xml("AccessDenied", "Read denied"))
                            return
                        with node_ref.state.lock:
                            if bucket not in node_ref.state.buckets:
                                self._send(404, _s3_error_xml("NoSuchBucket", "No such bucket"))
                                return
                        self._send(
                            200,
                            b'<?xml version="1.0" encoding="UTF-8"?><ListBucketResult/>',
                        )
                        return

                if self.command == "PUT":
                    if not can_write:
                        self._send(403, _s3_error_xml("AccessDenied", "Write denied"))
                        return
                    snowball = (
                        self.headers.get("x-amz-meta-snowball-auto-extract") or ""
                    ).lower() == "true"
                    if snowball:
                        self._handle_snowball_put(bucket, body)
                        return
                    with node_ref.state.lock:
                        if bucket not in node_ref.state.buckets:
                            self._send(404, _s3_error_xml("NoSuchBucket", "No such bucket"))
                            return
                        node_ref.state.buckets[bucket][key] = body
                    self._send(200, b"")
                    return

                if self.command in ("GET", "HEAD"):
                    if not can_read:
                        self._send(403, _s3_error_xml("AccessDenied", "Read denied"))
                        return
                    with node_ref.state.lock:
                        b_map = node_ref.state.buckets.get(bucket)
                        if b_map is None or key not in b_map:
                            self._send(404, _s3_error_xml("NoSuchKey", "No such key"))
                            return
                        data = b_map[key]
                    self._send(200, data, "application/octet-stream")
                    return

                if self.command == "DELETE":
                    if not can_write:
                        self._send(403, _s3_error_xml("AccessDenied", "Delete denied"))
                        return
                    with node_ref.state.lock:
                        if bucket in node_ref.state.buckets:
                            node_ref.state.buckets[bucket].pop(key, None)
                    self._send(204, b"")
                    return

                self._send(405, _s3_error_xml("MethodNotAllowed", "Unsupported method"))

            def _handle_snowball_put(self, bucket: str, body: bytes) -> None:
                raw_prefix = self.headers.get("x-amz-meta-snowball-prefix") or ""
                if node_ref.state.fault_mode != "SEC-RED-103":
                    if ".." in raw_prefix.split("/"):
                        self._send(
                            400, _s3_error_xml("InvalidArgument", "Unsafe snowball prefix")
                        )
                        return
                norm_prefix = raw_prefix.strip("/")

                try:
                    tf = tarfile.open(fileobj=io.BytesIO(body), mode="r:*")
                except tarfile.TarError:
                    self._send(400, _s3_error_xml("InvalidArgument", "Corrupt tar archive"))
                    return

                staged: list[tuple[str, str, bytes]] = []
                with tf:
                    for member in tf.getmembers():
                        name = member.name
                        if node_ref.state.fault_mode == "SEC-RED-103":
                            # Vulnerable behavior: allow '../bucket/key', os.path.join absolute escape, and symlink keys
                            if name.startswith("../"):
                                stripped = name[3:]
                                target_b, _, target_k = stripped.partition("/")
                                staged.append((target_b, target_k, b"escaped"))
                                continue
                            joined = os.path.join(norm_prefix, name).lstrip("/")
                            staged.append((bucket, joined, b"vuln"))
                            continue

                        if member.issym() or member.islnk():
                            continue
                        segments = [s for s in name.split("/") if s]
                        if ".." in segments or name.startswith("/"):
                            self._send(
                                400,
                                _s3_error_xml(
                                    "InvalidArgument", "Disallowed tar member path segment"
                                ),
                            )
                            return
                        clean_rel = "/".join(segments)
                        final_key = f"{norm_prefix}/{clean_rel}" if norm_prefix else clean_rel
                        extracted = tf.extractfile(member)
                        payload = extracted.read() if extracted is not None else b""
                        staged.append((bucket, final_key, payload))

                with node_ref.state.lock:
                    for tb, tk, payload in staged:
                        node_ref.state.buckets.setdefault(tb, {})[tk] = payload
                self._send(200, b"")

            def do_GET(self) -> None:
                self._handle_all()

            def do_PUT(self) -> None:
                self._handle_all()

            def do_POST(self) -> None:
                self._handle_all()

            def do_DELETE(self) -> None:
                self._handle_all()

            def do_HEAD(self) -> None:
                self._handle_all()

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        if ssl_context is not None:
            listener_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            listener_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            # Initial cert is still loaded on listener_ctx, while sni_callback swaps dynamically
            self._configure_sni_delegation(listener_ctx)
            self.httpd.socket = ssl_context.wrap_socket(self.httpd.socket, server_side=True)
            self._wrapped_with_sni = False
        self.port = self.httpd.server_address[1]
        self.endpoint = f"{self._scheme}://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    def _configure_sni_delegation(self, listener_ctx: ssl.SSLContext) -> None:
        def on_sni(
            ssl_sock: ssl.SSLSocket, _server_name: str | None, _initial_ctx: ssl.SSLContext
        ) -> None:
            if self._active_ssl_ctx is not None:
                ssl_sock.context = self._active_ssl_ctx

        listener_ctx.sni_callback = on_sni

    def enable_dynamic_cert_reload(self, initial_cert: Path, initial_key: Path) -> None:
        """Install an SNI callback on the server socket SSLContext for zero-downtime leaf rotation."""
        base_ctx = self._active_ssl_ctx
        if base_ctx is None:
            return

        def on_sni(
            ssl_sock: ssl.SSLSocket, _server_name: str | None, _initial_ctx: ssl.SSLContext
        ) -> None:
            if self._active_ssl_ctx is not None:
                ssl_sock.context = self._active_ssl_ctx

        base_ctx.load_cert_chain(certfile=str(initial_cert), keyfile=str(initial_key))
        base_ctx.sni_callback = on_sni

    def rotate_server_cert(self, new_cert: Path, new_key: Path) -> None:
        new_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        new_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        new_ctx.load_cert_chain(certfile=str(new_cert), keyfile=str(new_key))
        self._active_ssl_ctx = new_ctx

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=2.0)


def _make_server_ssl_ctx(
    cert: Path,
    key: Path,
    *,
    client_ca: Path | None = None,
    require_client_cert: bool = False,
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    if client_ca is not None:
        ctx.load_verify_locations(cafile=str(client_ca))
    if require_client_cert:
        ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class SecurityRedteamSuiteTests(unittest.TestCase):
    pki_tmp: tempfile.TemporaryDirectory[str]
    pki: PkiBundle

    @classmethod
    def setUpClass(cls) -> None:
        cls.pki_tmp = tempfile.TemporaryDirectory(prefix="rustfs-sec-test-pki-")
        cls.pki = generate_pki_bundle(Path(cls.pki_tmp.name), san_hosts=["127.0.0.1", "localhost"])

    @classmethod
    def tearDownClass(cls) -> None:
        cls.pki_tmp.cleanup()

    def test_generate_pki_bundle_creates_complete_isolated_hierarchy(self) -> None:
        for path in (
            self.pki.ca_cert,
            self.pki.ca_key,
            self.pki.untrusted_ca_cert,
            self.pki.server_cert,
            self.pki.server_key,
            self.pki.rotated_server_cert,
            self.pki.expired_server_cert,
            self.pki.mismatch_server_cert,
            self.pki.client_cert,
            self.pki.untrusted_client_cert,
            self.pki.rustfs_tls_dir / "rustfs_cert.pem",
            self.pki.rustfs_tls_dir / "rustfs_key.pem",
            self.pki.rustfs_tls_dir / "client_ca.crt",
        ):
            self.assertTrue(path.is_file(), f"missing PKI artifact: {path}")

        key_mode = stat.S_IMODE(os.stat(self.pki.rustfs_tls_dir / "rustfs_key.pem").st_mode)
        self.assertEqual(key_mode, 0o600)
        self.assertNotEqual(self.pki.server_serial, self.pki.rotated_server_serial)

        der = ssl.PEM_cert_to_DER_cert(self.pki.server_cert.read_text(encoding="utf-8"))
        self.assertEqual(der_cert_serial_hex(der), cert_serial_hex(self.pki.server_cert))

    def test_tls_101_through_tls_104_pass_on_compliant_servers_and_fail_on_misconfig(self) -> None:
        state = SharedClusterState()
        tls_ctx = _make_server_ssl_ctx(self.pki.server_cert, self.pki.server_key)
        mtls_ctx = _make_server_ssl_ctx(
            self.pki.server_cert,
            self.pki.server_key,
            client_ca=self.pki.ca_cert,
            require_client_cert=True,
        )
        node = MockRustFSNode(state, ssl_context=tls_ctx)
        node.enable_dynamic_cert_reload(self.pki.server_cert, self.pki.server_key)
        mtls_node = MockRustFSNode(state, ssl_context=mtls_ctx)
        try:
            cfg = SuiteConfig(
                endpoint=node.endpoint,
                mtls_endpoint=mtls_node.endpoint,
                access_key=ADMIN_AK,
                secret_key=ADMIN_SK,
                pki=self.pki,
                reload_callback=lambda: node.rotate_server_cert(
                    self.pki.rotated_server_cert, self.pki.rotated_server_key
                ),
                reload_timeout_sec=5.0,
            )
            summary = run_selected_cases(cfg, ["TLS-101", "TLS-102", "TLS-103", "TLS-104"])
            self.assertTrue(summary["passed"], msg=json.dumps(summary, indent=2))
            self.assertEqual(summary["counts"][STATUS_PASS], 4)

            # Negative TLS-102: server presenting mismatched SAN certificate must FAIL TLS-102
            mismatch_ctx = _make_server_ssl_ctx(
                self.pki.mismatch_server_cert, self.pki.mismatch_server_key
            )
            bad_san_node = MockRustFSNode(state, ssl_context=mismatch_ctx)
            try:
                bad_san_res = run_selected_cases(
                    SuiteConfig(
                        endpoint=bad_san_node.endpoint,
                        access_key=ADMIN_AK,
                        secret_key=ADMIN_SK,
                        pki=self.pki,
                    ),
                    ["TLS-102"],
                )
                self.assertFalse(bad_san_res["passed"])
                self.assertEqual(bad_san_res["cases"][0]["status"], STATUS_FAIL)
            finally:
                bad_san_node.close()

            # Negative TLS-103: mTLS endpoint that does NOT require client certs must FAIL TLS-103
            bad_mtls_res = run_selected_cases(
                SuiteConfig(
                    endpoint=node.endpoint,
                    mtls_endpoint=node.endpoint,  # node does not enforce client cert!
                    access_key=ADMIN_AK,
                    secret_key=ADMIN_SK,
                    pki=self.pki,
                ),
                ["TLS-103"],
            )
            self.assertFalse(bad_mtls_res["passed"])
            self.assertEqual(bad_mtls_res["cases"][0]["status"], STATUS_FAIL)

            # Negative TLS-104: reload callback that fails to rotate serial must FAIL TLS-104
            bad_reload_res = run_selected_cases(
                SuiteConfig(
                    endpoint=node.endpoint,
                    access_key=ADMIN_AK,
                    secret_key=ADMIN_SK,
                    pki=self.pki,
                    reload_callback=lambda: None,
                    reload_timeout_sec=0.5,
                ),
                ["TLS-104"],
            )
            self.assertFalse(bad_reload_res["passed"])
            self.assertEqual(bad_reload_res["cases"][0]["status"], STATUS_FAIL)
        finally:
            mtls_node.close()
            node.close()

    def test_all_sec_red_101_to_110_pass_on_compliant_cluster(self) -> None:
        state = SharedClusterState()
        nodes = [
            MockRustFSNode(
                state,
                ssl_context=_make_server_ssl_ctx(self.pki.server_cert, self.pki.server_key),
                stale_iam_cache=(idx > 0),
            )
            for idx in range(3)
        ]
        try:
            cfg = SuiteConfig(
                endpoint=nodes[0].endpoint,
                endpoints=[n.endpoint for n in nodes],
                access_key=ADMIN_AK,
                secret_key=ADMIN_SK,
                pki=self.pki,
            )
            summary = run_selected_cases(cfg, SEC_RED_CASE_IDS)
            self.assertTrue(summary["passed"], msg=json.dumps(summary, indent=2))
            self.assertEqual(summary["counts"][STATUS_PASS], 10)
            self.assertEqual(summary["counts"][STATUS_FAIL], 0)
        finally:
            for n in nodes:
                n.close()

    def test_each_sec_red_101_to_110_fails_on_non_compliant_server(self) -> None:
        state = SharedClusterState()
        nodes = [
            MockRustFSNode(
                state,
                ssl_context=_make_server_ssl_ctx(self.pki.server_cert, self.pki.server_key),
                stale_iam_cache=(idx > 0),
            )
            for idx in range(3)
        ]
        try:
            cfg = SuiteConfig(
                endpoint=nodes[0].endpoint,
                endpoints=[n.endpoint for n in nodes],
                access_key=ADMIN_AK,
                secret_key=ADMIN_SK,
                pki=self.pki,
            )
            for case_id in SEC_RED_CASE_IDS:
                with self.subTest(case_id=case_id):
                    state.fault_mode = case_id
                    res = run_selected_cases(cfg, [case_id])
                    self.assertFalse(
                        res["passed"],
                        msg=f"{case_id} unexpectedly passed against non-compliant mock server",
                    )
                    self.assertEqual(res["cases"][0]["status"], STATUS_FAIL)
            state.fault_mode = ""
        finally:
            for n in nodes:
                n.close()

    def test_bash_runner_end_to_end_produces_results_json_and_report_md(self) -> None:
        state = SharedClusterState()
        node = MockRustFSNode(
            state,
            ssl_context=_make_server_ssl_ctx(self.pki.server_cert, self.pki.server_key),
        )
        script_path = Path(__file__).resolve().parent / "rustfs-tls-redteam-test.sh"
        try:
            with tempfile.TemporaryDirectory() as out_tmp:
                out_dir = Path(out_tmp)
                completed = subprocess.run(
                    [
                        "bash",
                        str(script_path),
                        "--endpoint",
                        node.endpoint,
                        "--access-key",
                        ADMIN_AK,
                        "--secret-key",
                        ADMIN_SK,
                        "--pki-dir",
                        str(self.pki.out_dir),
                        "--cases",
                        "TLS-101,SEC-RED-101,SEC-RED-105",
                        "--with-s3-conformance",
                        "--conformance-mode",
                        "plan",
                        "--results-dir",
                        str(out_dir),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    completed.returncode,
                    0,
                    msg=f"stdout={completed.stdout}\nstderr={completed.stderr}",
                )
                results_json = out_dir / "results.json"
                report_md = out_dir / "report.md"
                self.assertTrue(results_json.is_file())
                self.assertTrue(report_md.is_file())
                payload = json.loads(results_json.read_text(encoding="utf-8"))
                self.assertTrue(payload["overall_passed"])
                self.assertEqual(payload["security_and_tls"]["counts"]["PASS"], 3)
                self.assertIsNotNone(payload["s3_conformance"])
        finally:
            node.close()


if __name__ == "__main__":
    unittest.main()
