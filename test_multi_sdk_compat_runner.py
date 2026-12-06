#!/usr/bin/env python3
"""Unit tests for the official multi-language AWS SDK compatibility runner."""

from __future__ import annotations

import ast
import base64
import configparser
from dataclasses import dataclass, field
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import py_compile
import runpy
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.parse
import uuid
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import multi_sdk_compat_runner as msr  # noqa: E402


@dataclass
class StoredS3Object:
    data: bytes
    etag: str
    crc32_b64: str | None = None
    sse: str | None = None
    kms_key_id: str | None = None
    delete_marker: bool = False


@dataclass
class MockBucketState:
    versioning_enabled: bool = False
    objects: dict[str, StoredS3Object] = field(default_factory=dict)
    multipart_uploads: dict[str, tuple[str, dict[int, tuple[str, bytes]]]] = field(
        default_factory=dict
    )


def _decode_aws_chunked_body(raw_wire: bytes) -> tuple[bytes, dict[str, str]]:
    """Parse ``aws-chunked`` payload + trailing checksum headers."""
    pos = 0
    decoded = bytearray()
    trailers: dict[str, str] = {}

    while True:
        line_end = raw_wire.find(b"\r\n", pos)
        if line_end == -1:
            raise ValueError("malformed aws-chunked header line")
        header_line = raw_wire[pos:line_end].decode("ascii")
        pos = line_end + 2
        semi = header_line.find(";")
        size_hex = header_line[:semi] if semi != -1 else header_line
        chunk_len = int(size_hex.strip(), 16)
        if chunk_len == 0:
            break
        decoded.extend(raw_wire[pos : pos + chunk_len])
        pos += chunk_len
        if raw_wire[pos : pos + 2] != b"\r\n":
            raise ValueError("missing CRLF after chunk body")
        pos += 2

    # Parse trailing headers until final blank CRLF
    while pos < len(raw_wire):
        line_end = raw_wire.find(b"\r\n", pos)
        if line_end == -1:
            break
        line = raw_wire[pos:line_end].decode("ascii")
        pos = line_end + 2
        if line == "":
            break
        if ":" in line:
            k, v = line.split(":", 1)
            trailers[k.strip().lower()] = v.strip()

    return bytes(decoded), trailers


class LocalS3CompatMockServer:
    """In-process HTTP/1.1 S3 mock server validating flexible checksums, CAS, MPU, presign & SSE."""

    def __init__(self, access_key: str = "testadmin", secret_key: str = "testsecret123") -> None:
        self.access_key = access_key
        self.secret_key = secret_key
        self.lock = threading.Lock()
        self.buckets: dict[str, MockBucketState] = {}
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self._httpd.daemon_threads = True
        self.port = int(self._httpd.server_address[1])
        self.endpoint = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self) -> LocalS3CompatMockServer:
        self._thread.start()
        return self

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5.0)

    def __enter__(self) -> LocalS3CompatMockServer:
        return self.start()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def _verify_presigned_query(
        self, method: str, raw_path: str, query_str: str, host_hdr: str
    ) -> bool:
        params = dict(urllib.parse.parse_qsl(query_str, keep_blank_values=True))
        provided_sig = params.get("X-Amz-Signature", "")
        cred = params.get("X-Amz-Credential", "")
        amz_date = params.get("X-Amz-Date", "")
        if not provided_sig or not cred or not amz_date:
            return False
        parts = cred.split("/")
        if len(parts) < 5 or parts[0] != self.access_key:
            return False
        date_stamp, region = parts[1], parts[2]
        scope = f"{date_stamp}/{region}/s3/aws4_request"
        unsigned_pairs = [
            (k, v)
            for k, v in urllib.parse.parse_qsl(query_str, keep_blank_values=True)
            if k != "X-Amz-Signature"
        ]
        c_query = "&".join(
            f"{msr.s3_uri_encode(k, encode_slash=True)}={msr.s3_uri_encode(v, encode_slash=True)}"
            for k, v in sorted(unsigned_pairs)
        )
        decoded_path = urllib.parse.unquote(raw_path)
        canonical_req = "\n".join(
            [
                method.upper(),
                msr.s3_uri_encode(decoded_path, encode_slash=False),
                c_query,
                f"host:{host_hdr}\n",
                "host",
                "UNSIGNED-PAYLOAD",
            ]
        )
        sts = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                scope,
                msr.sha256_hex(canonical_req.encode("utf-8")),
            ]
        )
        s_key = msr._signing_key(self.secret_key, date_stamp, region)
        expected_sig = hmac.new(
            s_key, sts.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(provided_sig, expected_sig)

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        outer = self

        class S3MockHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                del format, args

            def _send(
                self,
                status: int,
                body: bytes = b"",
                headers: dict[str, str] | None = None,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                if headers:
                    for hk, hv in headers.items():
                        self.send_header(hk, hv)
                self.end_headers()
                if body and self.command != "HEAD":
                    self.wfile.write(body)

            def _read_body(self) -> bytes:
                clen = int(self.headers.get("Content-Length", "0") or "0")
                return self.rfile.read(clen) if clen > 0 else b""

            def _check_auth(self, parsed_path: str, query_str: str) -> bool:
                if "X-Amz-Algorithm=" in query_str:
                    host_hdr = self.headers.get("Host", "")
                    if not outer._verify_presigned_query(
                        self.command, parsed_path, query_str, host_hdr
                    ):
                        self._send(
                            403,
                            b"<Error><Code>SignatureDoesNotMatch</Code></Error>",
                            {"Content-Type": "application/xml"},
                        )
                        return False
                    return True
                auth = self.headers.get("Authorization", "")
                if f"Credential={outer.access_key}/" not in auth:
                    self._send(
                        403,
                        b"<Error><Code>AccessDenied</Code></Error>",
                        {"Content-Type": "application/xml"},
                    )
                    return False
                return True

            def _dispatch(self) -> None:
                split = urllib.parse.urlsplit(self.path)
                raw_path = split.path
                query_str = split.query
                if not self._check_auth(raw_path, query_str):
                    return

                qparams = dict(urllib.parse.parse_qsl(query_str, keep_blank_values=True))
                decoded_path = urllib.parse.unquote(raw_path)

                # Root ListBuckets
                if decoded_path == "/":
                    with outer.lock:
                        bnames = sorted(outer.buckets.keys())
                    xml = (
                        "<ListAllMyBucketsResult><Buckets>"
                        + "".join(f"<Bucket><Name>{b}</Name></Bucket>" for b in bnames)
                        + "</Buckets></ListAllMyBucketsResult>"
                    ).encode("utf-8")
                    self._send(200, xml, {"Content-Type": "application/xml"})
                    return

                stripped = decoded_path.lstrip("/")
                if "/" not in stripped:
                    bucket = stripped
                    key = ""
                else:
                    bucket, key = stripped.split("/", 1)

                # Bucket-level operations
                if key == "":
                    if self.command == "PUT" and "versioning" in qparams:
                        body = self._read_body()
                        enabled = b"Enabled" in body
                        with outer.lock:
                            if bucket not in outer.buckets:
                                self._send(404, b"<Error><Code>NoSuchBucket</Code></Error>")
                                return
                            outer.buckets[bucket].versioning_enabled = enabled
                        self._send(200)
                        return

                    if self.command == "PUT":
                        self._read_body()
                        with outer.lock:
                            outer.buckets.setdefault(bucket, MockBucketState())
                        self._send(200)
                        return

                    if self.command == "HEAD":
                        with outer.lock:
                            exists = bucket in outer.buckets
                        self._send(200 if exists else 404)
                        return

                    if self.command == "DELETE":
                        with outer.lock:
                            bstate = outer.buckets.get(bucket)
                            if bstate is None:
                                self._send(404)
                                return
                            outer.buckets.pop(bucket, None)
                        self._send(204)
                        return

                    if self.command == "GET" and "uploads" in qparams:
                        with outer.lock:
                            bstate = outer.buckets.get(bucket)
                            if bstate is None:
                                self._send(404)
                                return
                            uploads = list(bstate.multipart_uploads.items())
                        xml = (
                            "<ListMultipartUploadsResult>"
                            + "".join(
                                f"<Upload><Key>{ukey}</Key><UploadId>{uid}</UploadId></Upload>"
                                for uid, (ukey, _) in uploads
                            )
                            + "</ListMultipartUploadsResult>"
                        ).encode("utf-8")
                        self._send(200, xml, {"Content-Type": "application/xml"})
                        return

                    if self.command == "POST" and "delete" in qparams:
                        body = self._read_body()
                        hdr_md5 = self.headers.get("Content-MD5")
                        hdr_crc32 = self.headers.get("x-amz-checksum-crc32")
                        expect_md5 = base64.b64encode(hashlib.md5(body).digest()).decode("ascii")
                        expect_crc32 = msr.crc32_base64(body)
                        if hdr_md5 is not None and hdr_md5 != expect_md5:
                            self._send(400, b"<Error><Code>InvalidDigest</Code></Error>")
                            return
                        if hdr_crc32 is not None and hdr_crc32 != expect_crc32:
                            self._send(400, b"<Error><Code>BadDigest</Code></Error>")
                            return
                        if hdr_md5 is None and hdr_crc32 is None:
                            self._send(400, b"<Error><Code>MissingContentMD5</Code></Error>")
                            return
                        root = ET.fromstring(body)
                        quiet = any(
                            el.tag.endswith("Quiet") and (el.text or "").strip().lower() == "true"
                            for el in root.iter()
                        )
                        del_keys = [
                            el.text or ""
                            for el in root.iter()
                            if el.tag.endswith("Key") and el.text is not None
                        ]
                        deleted_xml: list[str] = []
                        with outer.lock:
                            bstate = outer.buckets.get(bucket)
                            if bstate is None:
                                self._send(404)
                                return
                            for dk in del_keys:
                                if bstate.versioning_enabled:
                                    bstate.objects[dk] = StoredS3Object(
                                        b"", '""', delete_marker=True
                                    )
                                    if not quiet:
                                        deleted_xml.append(
                                            f"<Deleted><Key>{dk}</Key><DeleteMarker>true</DeleteMarker></Deleted>"
                                        )
                                else:
                                    bstate.objects.pop(dk, None)
                                    if not quiet:
                                        deleted_xml.append(f"<Deleted><Key>{dk}</Key></Deleted>")
                        resp_xml = (
                            "<DeleteResult>" + "".join(deleted_xml) + "</DeleteResult>"
                        ).encode("utf-8")
                        self._send(200, resp_xml, {"Content-Type": "application/xml"})
                        return

                # Object & Multipart operations
                with outer.lock:
                    bstate = outer.buckets.get(bucket)
                if bstate is None:
                    self._send(404, b"<Error><Code>NoSuchBucket</Code></Error>")
                    return

                if self.command == "POST" and "uploads" in qparams:
                    self._read_body()
                    uid = uuid.uuid4().hex
                    with outer.lock:
                        bstate.multipart_uploads[uid] = (key, {})
                    xml = (
                        f"<InitiateMultipartUploadResult><Bucket>{bucket}</Bucket>"
                        f"<Key>{key}</Key><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>"
                    ).encode("utf-8")
                    self._send(200, xml, {"Content-Type": "application/xml"})
                    return

                if "uploadId" in qparams:
                    uid = qparams["uploadId"]
                    if self.command == "PUT" and "partNumber" in qparams:
                        pnum = int(qparams["partNumber"])
                        pbytes = self._read_body()
                        etag = f'"{hashlib.md5(pbytes).hexdigest()}"'
                        with outer.lock:
                            if uid not in bstate.multipart_uploads:
                                self._send(404, b"<Error><Code>NoSuchUpload</Code></Error>")
                                return
                            bstate.multipart_uploads[uid][1][pnum] = (etag, pbytes)
                        self._send(200, b"", {"ETag": etag})
                        return

                    if self.command == "GET":
                        with outer.lock:
                            up = bstate.multipart_uploads.get(uid)
                            if up is None:
                                self._send(404)
                                return
                            parts_snapshot = sorted(up[1].items())
                        xml = (
                            "<ListPartsResult>"
                            + "".join(
                                f"<Part><PartNumber>{pn}</PartNumber><ETag>{et}</ETag><Size>{len(pb)}</Size></Part>"
                                for pn, (et, pb) in parts_snapshot
                            )
                            + "</ListPartsResult>"
                        ).encode("utf-8")
                        self._send(200, xml, {"Content-Type": "application/xml"})
                        return

                    if self.command == "POST":
                        comp_body = self._read_body()
                        comp_root = ET.fromstring(comp_body)
                        ordered_nums: list[int] = []
                        for el in comp_root.iter():
                            if el.tag.endswith("PartNumber") and el.text:
                                ordered_nums.append(int(el.text.strip()))
                        with outer.lock:
                            up = bstate.multipart_uploads.pop(uid, None)
                            if up is None:
                                self._send(404, b"<Error><Code>NoSuchUpload</Code></Error>")
                                return
                            assembled = b"".join(up[1][pn][1] for pn in ordered_nums)
                            etag = f'"{hashlib.md5(assembled).hexdigest()}-{len(ordered_nums)}"'
                            bstate.objects[key] = StoredS3Object(assembled, etag)
                        xml = (
                            f"<CompleteMultipartUploadResult><ETag>{etag}</ETag></CompleteMultipartUploadResult>"
                        ).encode("utf-8")
                        self._send(200, xml, {"Content-Type": "application/xml"})
                        return

                    if self.command == "DELETE":
                        with outer.lock:
                            bstate.multipart_uploads.pop(uid, None)
                        self._send(204)
                        return

                if self.command == "PUT":
                    raw_body = self._read_body()
                    sha_mode = self.headers.get("x-amz-content-sha256", "")
                    crc32_val: str | None = self.headers.get("x-amz-checksum-crc32")

                    if sha_mode == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER":
                        try:
                            payload, trailers = _decode_aws_chunked_body(raw_body)
                        except ValueError:
                            self._send(400, b"<Error><Code>MalformedTrailerError</Code></Error>")
                            return
                        dec_len = int(self.headers.get("x-amz-decoded-content-length", "-1"))
                        if dec_len != len(payload):
                            self._send(400, b"<Error><Code>IncompleteBody</Code></Error>")
                            return
                        trailer_crc = trailers.get("x-amz-checksum-crc32")
                        actual_crc = msr.crc32_base64(payload)
                        if not trailer_crc or trailer_crc != actual_crc:
                            self._send(
                                400,
                                b"<Error><Code>BadDigest</Code><Message>CRC32 trailer mismatch</Message></Error>",
                                {"Content-Type": "application/xml"},
                            )
                            return
                        crc32_val = actual_crc
                    else:
                        payload = raw_body
                        if crc32_val is not None and crc32_val != msr.crc32_base64(payload):
                            self._send(400, b"<Error><Code>BadDigest</Code></Error>")
                            return

                    if_none_match = self.headers.get("If-None-Match")
                    if_match = self.headers.get("If-Match")
                    sse_hdr = self.headers.get("x-amz-server-side-encryption")
                    kms_kid = self.headers.get("x-amz-server-side-encryption-aws-kms-key-id")

                    with outer.lock:
                        existing = bstate.objects.get(key)
                        live_existing = existing if (existing and not existing.delete_marker) else None
                        if if_none_match == "*" and live_existing is not None:
                            self._send(
                                412,
                                b"<Error><Code>PreconditionFailed</Code></Error>",
                                {"Content-Type": "application/xml"},
                            )
                            return
                        if if_match is not None:
                            if live_existing is None or live_existing.etag != if_match:
                                self._send(
                                    412,
                                    b"<Error><Code>PreconditionFailed</Code></Error>",
                                    {"Content-Type": "application/xml"},
                                )
                                return

                        etag = f'"{hashlib.md5(payload).hexdigest()}"'
                        resolved_kid: str | None = None
                        if sse_hdr == "aws:kms":
                            resolved_kid = kms_kid or "arn:aws:kms:us-east-1:000000000000:key/rustfs-default-key"
                        bstate.objects[key] = StoredS3Object(
                            data=payload,
                            etag=etag,
                            crc32_b64=crc32_val,
                            sse=sse_hdr,
                            kms_key_id=resolved_kid,
                        )

                    resp_h = {"ETag": etag}
                    if crc32_val:
                        resp_h["x-amz-checksum-crc32"] = crc32_val
                        resp_h["x-amz-checksum-type"] = "FULL_OBJECT"
                    if sse_hdr:
                        resp_h["x-amz-server-side-encryption"] = sse_hdr
                    if sse_hdr == "aws:kms" and resolved_kid:
                        resp_h["x-amz-server-side-encryption-aws-kms-key-id"] = resolved_kid
                    self._send(200, b"", resp_h)
                    return

                if self.command in ("GET", "HEAD"):
                    with outer.lock:
                        obj = bstate.objects.get(key)
                    if obj is None or obj.delete_marker:
                        self._send(404, b"<Error><Code>NoSuchKey</Code></Error>")
                        return

                    resp_h = {"ETag": obj.etag}
                    rng = self.headers.get("Range", "")
                    is_range = self.command == "GET" and rng.startswith("bytes=")
                    if (
                        not is_range
                        and self.headers.get("x-amz-checksum-mode", "").upper() == "ENABLED"
                        and obj.crc32_b64
                    ):
                        resp_h["x-amz-checksum-crc32"] = obj.crc32_b64
                        resp_h["x-amz-checksum-type"] = "FULL_OBJECT"
                    if obj.sse:
                        resp_h["x-amz-server-side-encryption"] = obj.sse
                    if obj.sse == "aws:kms" and obj.kms_key_id:
                        resp_h["x-amz-server-side-encryption-aws-kms-key-id"] = obj.kms_key_id

                    if is_range:
                        start_s, end_s = rng[len("bytes=") :].split("-", 1)
                        start_i = int(start_s)
                        end_i = min(int(end_s), len(obj.data) - 1)
                        chunk = obj.data[start_i : end_i + 1]
                        resp_h["Content-Range"] = f"bytes {start_i}-{end_i}/{len(obj.data)}"
                        self._send(206, chunk, resp_h)
                        return

                    self._send(200, obj.data, resp_h)
                    return

                if self.command == "DELETE":
                    with outer.lock:
                        bstate.objects.pop(key, None)
                    self._send(204)
                    return

                self._send(405)

            def do_GET(self) -> None:
                self._dispatch()

            def do_HEAD(self) -> None:
                self._dispatch()

            def do_PUT(self) -> None:
                self._dispatch()

            def do_POST(self) -> None:
                self._dispatch()

            def do_DELETE(self) -> None:
                self._dispatch()

        return S3MockHandler


class TemplateGenerationTests(unittest.TestCase):
    def test_rclone_immutable_requires_a_directory_conflict_and_unchanged_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = msr.generate_rclone_project(root / "client")
            probe = runpy.run_path(str(project["driver_py"]))["check_immutable_copy"]
            for name, exit_code, error, retained, expected in [
                ("conflict", 6, b"immutable file modified", b"v1", "PASS"),
                ("silent-success", 0, b"", b"v1", "FAIL"),
                ("network-error", 1, b"connection refused", b"v1", "FAIL"),
                ("changed-object", 6, b"immutable file modified", b"v2-mutated", "FAIL"),
            ]:
                with self.subTest(name=name):
                    copies = []

                    def rc(*args, check=True):
                        if args[0] == "cat":
                            self.assertEqual(args[1], "bucket/prefix/immutable.bin")
                            data = retained if len(copies) == 2 else b"v1"
                            return subprocess.CompletedProcess(args, 0, stdout=data)
                        self.assertEqual(args[:-2], ("copy", "--immutable", "--checksum", "--retries", "1"))
                        self.assertEqual(args[-1], "bucket/prefix")
                        copies.append((Path(args[-2]) / "immutable.bin").read_bytes())
                        if check:
                            return subprocess.CompletedProcess(args, 0)
                        return subprocess.CompletedProcess(args, exit_code, stderr=error)

                    self.assertEqual(probe(rc, root / name, "bucket/prefix")[0], expected)
                    self.assertEqual(copies, [b"v1", b"v2-mutated"])

    def test_all_five_ecosystem_templates_materialize_and_validate_syntax(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            generated = msr.materialize_all_projects(
                root,
                endpoint="https://127.0.0.1:9443",
                access_key="ak-unit",
                secret_key="sk-unit-secret",
                region="us-east-1",
            )
            self.assertEqual(set(generated.keys()), set(msr.OFFICIAL_ECOSYSTEMS))

            # 1. python-boto3 AST + py_compile + flexible checksums & all 10 cases
            boto_src = generated["python-boto3"]["probe_py"].read_text(encoding="utf-8")
            ast.parse(boto_src)
            py_compile.compile(str(generated["python-boto3"]["probe_py"]), doraise=True)
            self.assertIn("request_checksum_calculation", boto_src)
            self.assertIn(msr.SPECIAL_OBJECT_KEY, boto_src)
            for cid, _ in msr.CONTRACT_CASES:
                self.assertIn(cid, boto_src)

            # 2. rust-aws-sdk Cargo.toml + src/main.rs syntax verification
            cargo_toml = generated["rust-aws-sdk"]["cargo_toml"]
            main_rs = generated["rust-aws-sdk"]["main_rs"]
            rs_src = main_rs.read_text(encoding="utf-8")
            self.assertIn('aws-sdk-s3 = "1"', cargo_toml.read_text(encoding="utf-8"))
            self.assertIn("ChecksumAlgorithm::Crc32", rs_src)
            self.assertIn("ChecksumMode::Enabled", rs_src)
            for cid, _ in msr.CONTRACT_CASES:
                self.assertIn(cid, rs_src)

            if shutil.which("cargo") and shutil.which("rustc"):
                cm = subprocess.run(
                    ["cargo", "read-manifest", "--manifest-path", str(cargo_toml)],
                    capture_output=True,
                    text=True,
                    check=False,
                    close_fds=True,
                )
                self.assertEqual(cm.returncode, 0, msg=cm.stderr)
                rs_parse = subprocess.run(
                    ["rustc", "--edition", "2021", "--error-format=json", str(main_rs)],
                    capture_output=True,
                    text=True,
                    check=False,
                    close_fds=True,
                )
                for line in rs_parse.stderr.splitlines():
                    if not line.strip():
                        continue
                    diag = json.loads(line)
                    if diag.get("level") == "error" and diag.get("spans"):
                        err_code = (diag.get("code") or {}).get("code")
                        self.assertIn(
                            err_code,
                            ("E0432", "E0433"),
                            msg=f"Rust syntax error in generated main.rs: {diag}",
                        )

            # 3. go-aws-sdk-v2 go.mod + main.go AST syntax via gofmt -e
            go_mod_txt = generated["go-aws-sdk-v2"]["go_mod"].read_text(encoding="utf-8")
            main_go = generated["go-aws-sdk-v2"]["main_go"]
            go_src = main_go.read_text(encoding="utf-8")
            self.assertIn("github.com/aws/aws-sdk-go-v2/service/s3", go_mod_txt)
            self.assertIn("github.com/aws/aws-sdk-go-v2/feature/s3/manager", go_mod_txt)
            for cid, _ in msr.CONTRACT_CASES:
                self.assertIn(cid, go_src)
            if shutil.which("gofmt"):
                gf = subprocess.run(
                    ["gofmt", "-e", str(main_go)],
                    capture_output=True,
                    text=True,
                    check=False,
                    close_fds=True,
                )
                self.assertEqual(gf.returncode, 0, msg=gf.stderr)

            # 4. java-aws-sdk-v2 pom.xml + S3CompatProbe.java
            pom_tree = ET.parse(generated["java-aws-sdk-v2"]["pom_xml"])
            pom_txt = ET.tostring(pom_tree.getroot(), encoding="unicode")
            self.assertIn("software.amazon.awssdk", pom_txt)
            java_src = generated["java-aws-sdk-v2"]["probe_java"].read_text(encoding="utf-8")
            self.assertEqual(java_src.count("{"), java_src.count("}"))
            for cid, _ in msr.CONTRACT_CASES:
                self.assertIn(cid, java_src)

            # 5. rclone ephemeral 0600 rclone.conf + rclone_probe.py AST check
            rclone_conf = generated["rclone"]["rclone_conf"]
            mode = stat.S_IMODE(os.stat(rclone_conf).st_mode)
            self.assertEqual(mode, 0o600)
            cp = configparser.ConfigParser()
            cp.read(rclone_conf, encoding="utf-8")
            self.assertEqual(cp["rustfs"]["endpoint"], "https://127.0.0.1:9443")
            self.assertEqual(cp["rustfs"]["force_path_style"], "true")
            self.assertNotIn("upload_cutoff", cp["rustfs"])
            self.assertNotIn("chunk_size", cp["rustfs"])
            self.assertNotIn("disable_checksum", cp["rustfs"])
            py_compile.compile(str(generated["rclone"]["driver_py"]), doraise=True)


class WireProtocolAndReleaseGateTests(unittest.TestCase):
    def test_release_gate_requires_the_requested_sdk_and_all_ten_case_results(self) -> None:
        sdk = "rust-aws-sdk"
        complete = [{"case_id": cid, "status": "PASS", "duration_ms": 1} for cid, _ in msr.CONTRACT_CASES]
        skipped_kms = [*complete[:-1], {**complete[-1], "status": "SKIPPED_KMS_DISABLED"}]
        skipped_sse_s3 = [*complete[:-2], {**complete[-2], "status": "SKIPPED_KMS_DISABLED"}, complete[-1]]
        unknown_case = [*complete[:-1], {**complete[-1], "case_id": "SDK-11"}]
        examples = [
            ("complete reordered", sdk, complete[::-1], True, 0, True),
            ("KMS disabled", sdk, skipped_kms, False, 0, True),
            ("truncated", sdk, complete[:1], True, 0, False),
            ("duplicate replaces missing case", sdk, [*complete[:-1], complete[0]], True, 0, False),
            ("unknown case", sdk, unknown_case, True, 0, False),
            ("wrong SDK", "rclone", complete, True, 0, False),
            ("malformed row", sdk, [*complete, None], True, 0, False),
            ("missing duration", sdk, [{"case_id": "SDK-01", "status": "PASS"}, *complete[1:]], True, 0, False),
            ("KMS enabled but skipped", sdk, skipped_kms, True, 0, False),
            ("SSE-S3 skipped", sdk, skipped_sse_s3, False, 0, False),
            ("nonzero process exit", sdk, complete, True, 1, False),
        ]
        for bad_duration in ("invalid", -1, float("nan"), True):
            rows = [{**complete[0], "duration_ms": bad_duration}, *complete[1:]]
            examples.append((f"invalid duration {bad_duration!r}", sdk, rows, True, 0, False))
        with LocalS3CompatMockServer() as srv, tempfile.TemporaryDirectory() as tmp:
            for label, reported_sdk, rows, kms, rc, expected in examples:
                result = subprocess.CompletedProcess([], rc, json.dumps({"sdk": reported_sdk, "cases": rows}), "")
                with self.subTest(label=label), patch.object(msr, "_run_native_command", return_value=result):
                    summary = msr.run_multi_sdk_matrix(
                        ecosystems=[sdk],
                        endpoint=srv.endpoint,
                        access_key=srv.access_key,
                        secret_key=srv.secret_key,
                        enable_kms=kms,
                        release_gate=True,
                        work_dir=Path(tmp) / "work",
                        output_dir=Path(tmp) / "out",
                        which_fn=lambda _: sys.executable,
                    )
                    self.assertEqual(summary["overall_passed"], expected)
                    self.assertEqual(summary["ecosystems"][0]["status"], "PASS" if expected else "FAIL")

    def test_timeout_records_failure_continues_matrix_and_removes_only_private_config(self) -> None:
        with LocalS3CompatMockServer() as srv, tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "work"
            out = Path(tmp) / "out"
            originals = [work / sdk / "rclone.conf" for sdk in ("rclone", "python-wire")]
            for path in originals:
                path.parent.mkdir(parents=True)
                path.write_text("existing config", encoding="utf-8")
            configs = []

            def timeout(cmd, **kwargs):
                self.assertEqual(Path(cmd[-1]).name, "rclone_probe.py")
                config = Path(kwargs["env"]["RCLONE_CONFIG"])
                self.assertTrue(config.is_absolute())
                self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o600)
                configs.append(config)
                raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

            with patch.object(msr, "_run_native_command", side_effect=timeout):
                summary = msr.run_multi_sdk_matrix(
                    ecosystems=["rclone", "python-wire"],
                    endpoint=srv.endpoint,
                    access_key=srv.access_key,
                    secret_key=srv.secret_key,
                    release_gate=True,
                    work_dir=work,
                    output_dir=out,
                    which_fn=lambda _: sys.executable,
                    mp_part1_bytes=512 * msr.KIB,
                )

            self.assertEqual(summary["exit_code"], msr.EXIT_FAIL)
            self.assertEqual(json.loads((out / "multi-sdk-verdict.json").read_text()), summary)
            failed, following = summary["ecosystems"]
            self.assertEqual(failed["status"], "FAIL")
            self.assertIn("timed out", failed["detail"])
            self.assertEqual([case["status"] for case in failed["cases"]], ["FAIL"] * 10)
            self.assertEqual(following["status"], "PASS")
            self.assertEqual(len(configs), 1)
            self.assertFalse(configs[0].exists())
            for path in originals:
                self.assertEqual(path.read_text(encoding="utf-8"), "existing config")

    @unittest.skipUnless(os.name == "posix", "requires POSIX process groups")
    def test_rclone_timeout_stops_the_client_launched_by_the_driver(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
            root = Path(tmp)
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(2)
            client = root / "rclone"
            client.write_text(
                "#!/usr/bin/env python3\n"
                "import os, socket\n"
                "from urllib.parse import urlsplit\n"
                "url = urlsplit(os.environ['RUSTFS_ENDPOINT'])\n"
                "with socket.create_connection((url.hostname, url.port), timeout=10) as conn:\n"
                "    conn.sendall(b'R')\n"
                "    conn.recv(1)\n",
                encoding="utf-8",
            )
            client.chmod(0o700)
            with patch.dict(os.environ, {"PATH": str(root) + os.pathsep + os.environ.get("PATH", os.defpath)}):
                report = msr.execute_ecosystem(
                    "rclone",
                    root / "work",
                    endpoint=f"http://127.0.0.1:{listener.getsockname()[1]}",
                    access_key="test-access",
                    secret_key="test-secret",
                    timeout_sec=3,
                )
            self.assertEqual(report.status, "FAIL")
            self.assertIn("timed out", report.detail)
            # The child holds this connection until the runner stops it or the test closes its end.
            with listener.accept()[0] as peer:
                peer.settimeout(1)
                self.assertEqual(peer.recv(1), b"R")
                self.assertEqual(peer.recv(1), b"", "rclone still running after its driver timed out")

    def test_pure_python_wire_verifier_all_10_cases_with_kms_enabled(self) -> None:
        with LocalS3CompatMockServer() as srv, tempfile.TemporaryDirectory() as tmp:
            work_dir = Path(tmp) / "work"
            out_dir = Path(tmp) / "out"
            summary = msr.run_multi_sdk_matrix(
                ecosystems=["python-wire"],
                endpoint=srv.endpoint,
                access_key=srv.access_key,
                secret_key=srv.secret_key,
                enable_kms=True,
                kms_key_id="arn:aws:kms:us-east-1:111122223333:key/rustfs-test-k1",
                release_gate=True,
                work_dir=work_dir,
                output_dir=out_dir,
                mp_part1_bytes=5 * msr.MIB,
            )
            self.assertTrue(summary["overall_passed"], msg=json.dumps(summary, indent=2))
            self.assertEqual(summary["verdict"], "PASS")
            eco_rep = summary["ecosystems"][0]  # type: ignore[index]
            cases = eco_rep["cases"]  # type: ignore[index]
            self.assertEqual(len(cases), 10)
            for c in cases:
                self.assertEqual(c["status"], "PASS", msg=f"case failed: {c}")

            verdict_json = (out_dir / "multi-sdk-verdict.json").read_text(encoding="utf-8")
            report_md = (out_dir / "multi-sdk-report.md").read_text(encoding="utf-8")
            self.assertNotIn(srv.secret_key, verdict_json)
            self.assertNotIn(srv.secret_key, report_md)

    def test_flexible_checksum_streaming_trailer_rejection_vs_acceptance(self) -> None:
        with LocalS3CompatMockServer() as srv:
            probe = msr.PurePythonS3WireProbe(
                srv.endpoint, srv.access_key, srv.secret_key
            )
            st_b, _, _ = probe.request("PUT", "/trailer-test")
            self.assertEqual(st_b, 200)

            payload = msr.deterministic_payload("trailer-check", 9000)
            # 1. Corrupted CRC32 trailer MUST be rejected with 400 BadDigest!
            bad_status, _, bad_body = probe.put_streaming_trailer_crc32(
                "trailer-test",
                msr.SPECIAL_OBJECT_KEY,
                payload,
                override_crc32_b64="AAAAAA==",
            )
            self.assertEqual(bad_status, 400)
            self.assertIn(b"BadDigest", bad_body)

            # Rejected write must NOT be stored (HEAD -> 404).
            st_missing, _, _ = probe.request("HEAD", f"/trailer-test/{msr.SPECIAL_OBJECT_KEY}")
            self.assertEqual(st_missing, 404)

            # 2. Authentic CRC32 trailer MUST be accepted and echoed back!
            ok_status, ok_hdrs, _ = probe.put_streaming_trailer_crc32(
                "trailer-test",
                msr.SPECIAL_OBJECT_KEY,
                payload,
            )
            self.assertEqual(ok_status, 200)
            self.assertEqual(
                ok_hdrs.get("x-amz-checksum-crc32"), msr.crc32_base64(payload)
            )

            # 3. Tampered presigned URL signature MUST be rejected with 403!
            valid_presigned = probe.presign_url("GET", "trailer-test", msr.SPECIAL_OBJECT_KEY)
            tampered = valid_presigned[:-4] + ("0000" if valid_presigned[-4:] != "0000" else "ffff")
            p_url = urllib.parse.urlsplit(tampered)
            conn = probe._conn()
            try:
                conn.request(
                    "GET",
                    f"{p_url.path}?{p_url.query}",
                    headers={"Host": probe.host_header},
                )
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 403)
            finally:
                conn.close()

    def test_release_gate_fails_closed_when_required_sdk_toolchain_missing(self) -> None:
        with LocalS3CompatMockServer() as srv, tempfile.TemporaryDirectory() as tmp:
            work_dir = Path(tmp) / "work"
            out_gate = Path(tmp) / "out-gate"
            out_dev = Path(tmp) / "out-dev"

            # Simulate environment where python-wire is ready, but mvn & rclone are missing.
            def fake_which(cmd: str) -> str | None:
                if cmd in ("mvn", "rclone"):
                    return None
                return f"/usr/bin/{cmd}"

            # 1. Under --release-gate, missing mvn/rclone MUST fail closed (BLOCKED_TOOLCHAIN)!
            gate_summary = msr.run_multi_sdk_matrix(
                ecosystems=["python-wire", "java-aws-sdk-v2", "rclone"],
                endpoint=srv.endpoint,
                access_key=srv.access_key,
                secret_key=srv.secret_key,
                release_gate=True,
                work_dir=work_dir,
                output_dir=out_gate,
                mp_part1_bytes=512 * msr.KIB,
                which_fn=fake_which,
            )
            self.assertFalse(gate_summary["overall_passed"])
            self.assertEqual(gate_summary["verdict"], "FAIL")
            self.assertEqual(gate_summary["exit_code"], msr.EXIT_FAIL)
            self.assertEqual(gate_summary["missing_toolchain_policy"], "fail")
            statuses = {
                e["ecosystem"]: e["status"]  # type: ignore[index]
                for e in gate_summary["ecosystems"]  # type: ignore[union-attr]
            }
            self.assertEqual(statuses["python-wire"], "PASS")
            self.assertEqual(statuses["java-aws-sdk-v2"], "BLOCKED_TOOLCHAIN")
            self.assertEqual(statuses["rclone"], "BLOCKED_TOOLCHAIN")
            # Ephemeral rclone.conf containing credentials must be unlinked post-run!
            self.assertFalse((work_dir / "rclone" / "rclone.conf").exists())

            # 2. Outside --release-gate with --missing-toolchain skip, missing toolchains are explicitly marked SKIPPED_TOOLCHAIN.
            dev_summary = msr.run_multi_sdk_matrix(
                ecosystems=["python-wire", "rclone"],
                endpoint=srv.endpoint,
                access_key=srv.access_key,
                secret_key=srv.secret_key,
                release_gate=False,
                missing_toolchain="skip",
                work_dir=work_dir,
                output_dir=out_dev,
                mp_part1_bytes=512 * msr.KIB,
                which_fn=fake_which,
            )
            self.assertTrue(dev_summary["overall_passed"])
            dev_statuses = {
                e["ecosystem"]: e["status"]  # type: ignore[index]
                for e in dev_summary["ecosystems"]  # type: ignore[union-attr]
            }
            self.assertEqual(dev_statuses["python-wire"], "PASS")
            self.assertEqual(dev_statuses["rclone"], "SKIPPED_TOOLCHAIN")

    def test_cli_generate_only_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gen_dir = Path(tmp) / "generated"
            rc = msr.main(["--generate-only", str(gen_dir)])
            self.assertEqual(rc, msr.EXIT_OK)
            for eco in msr.OFFICIAL_ECOSYSTEMS:
                self.assertTrue((gen_dir / eco).is_dir())

    @unittest.skipUnless(
        msr.detect_toolchain("python-boto3").available,
        "optional live boto3 verification runs when boto3 is installed",
    )
    def test_live_official_boto3_harness_all_10_cases(self) -> None:
        with LocalS3CompatMockServer() as srv, tempfile.TemporaryDirectory() as tmp:
            rep = msr.execute_ecosystem(
                "python-boto3",
                Path(tmp),
                endpoint=srv.endpoint,
                access_key=srv.access_key,
                secret_key=srv.secret_key,
                enable_kms=True,
                kms_key_id="arn:aws:kms:us-east-1:111122223333:key/rustfs-test-k1",
                mp_part1_bytes=5 * msr.MIB,
            )
            self.assertEqual(rep.status, "PASS", msg=rep.detail)
            self.assertEqual(len(rep.cases), 10)
            for c in rep.cases:
                self.assertEqual(c.status, "PASS", msg=f"{c.case_id}: {c.detail}")


if __name__ == "__main__":
    unittest.main()
