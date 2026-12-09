#!/usr/bin/env python3
"""Unit tests for Gate 4 real-world S3 ecosystem & protocol certification runner."""

from __future__ import annotations

import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
import urllib.parse
import xml.etree.ElementTree as ET

from scripts.release_gate import cert_gate, ecosystem_cert_runner as ecr


class MockEcosystemS3Server:
    """Thread-safe loopback S3 server supporting CAS, MPU checksums, and 501 subresources."""

    def __init__(
        self,
        *,
        break_if_none_match: bool = False,
        ignore_bad_checksum: bool = False,
        return_200_on_unsupported_subresource: bool = False,
    ):
        self.break_if_none_match = break_if_none_match
        self.ignore_bad_checksum = ignore_bad_checksum
        self.return_200_on_unsupported_subresource = return_200_on_unsupported_subresource
        self.lock = threading.Lock()
        self.buckets: set[str] = set()
        self.objects: dict[tuple[str, str], tuple[bytes, str]] = {}
        self.uploads: dict[str, dict] = {}
        self._next_upload = 1
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> str:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def _send_xml(self, status: int, body: str, headers: dict[str, str] | None = None):
                raw = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def _send_err(self, status: int, code: str, msg: str = ""):
                self._send_xml(status, f"<Error><Code>{code}</Code><Message>{msg}</Message></Error>")

            def _parse_req(self):
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path.lstrip("/")
                query = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
                if "/" not in path:
                    return path, "", query
                b, k = path.split("/", 1)
                return b, k, query

            def _check_checksums(self, body: bytes) -> bool:
                if parent.ignore_bad_checksum:
                    return True
                hdr_md5 = self.headers.get("Content-MD5")
                if hdr_md5:
                    expected = base64.b64encode(hashlib.md5(body).digest()).decode("ascii")
                    if hdr_md5 != expected:
                        return False
                hdr_sha = self.headers.get("x-amz-checksum-sha256")
                if hdr_sha:
                    expected = base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")
                    if hdr_sha != expected:
                        return False
                return True

            def do_PUT(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                bucket, key, query = self._parse_req()
                if not key:
                    with parent.lock:
                        parent.buckets.add(bucket)
                    self.send_response(200)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                if not self._check_checksums(body):
                    self._send_err(400, "BadDigest", "checksum mismatch")
                    return

                if "uploadId" in query and "partNumber" in query:
                    uid = query["uploadId"]
                    pno = int(query["partNumber"])
                    etag = f'"{hashlib.md5(body).hexdigest()}"'
                    sha = base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")
                    with parent.lock:
                        up = parent.uploads.get(uid)
                        if up is None:
                            self._send_err(404, "NoSuchUpload")
                            return
                        up["parts"][pno] = (body, etag, sha)
                    self.send_response(200)
                    self.send_header("ETag", etag)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                if_none_match = self.headers.get("If-None-Match")
                if_match = self.headers.get("If-Match")
                etag = f'"{hashlib.md5(body).hexdigest()}"'

                with parent.lock:
                    existing = parent.objects.get((bucket, key))
                    if if_none_match == "*" and existing is not None and not parent.break_if_none_match:
                        self._send_err(412, "PreconditionFailed", "object already exists")
                        return
                    if if_match is not None:
                        if existing is None or existing[1].strip('"') != if_match.strip('"'):
                            self._send_err(412, "PreconditionFailed", "etag mismatch")
                            return
                    parent.objects[(bucket, key)] = (body, etag)

                self.send_response(200)
                self.send_header("ETag", etag)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                bucket, key, query = self._parse_req()

                if "uploads" in query:
                    with parent.lock:
                        uid = f"upload-{parent._next_upload}"
                        parent._next_upload += 1
                        parent.uploads[uid] = {"bucket": bucket, "key": key, "parts": {}}
                    self._send_xml(
                        200,
                        f"<InitiateMultipartUploadResult><Bucket>{bucket}</Bucket>"
                        f"<Key>{key}</Key><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>",
                    )
                    return

                if "uploadId" in query:
                    uid = query["uploadId"]
                    hdr_comp_sha = self.headers.get("x-amz-checksum-sha256")
                    with parent.lock:
                        up = parent.uploads.get(uid)
                        if up is None:
                            self._send_err(404, "NoSuchUpload")
                            return
                        root = ET.fromstring(body)
                        assembled = bytearray()
                        part_digests = bytearray()
                        part_count = 0
                        for part_el in root.findall("Part"):
                            pno = int(part_el.findtext("PartNumber") or "0")
                            pdata, _petag, psha = up["parts"][pno]
                            assembled.extend(pdata)
                            part_digests.extend(base64.b64decode(psha))
                            part_count += 1
                        expected_comp = (
                            base64.b64encode(hashlib.sha256(bytes(part_digests)).digest()).decode("ascii")
                            + f"-{part_count}"
                        )
                        if hdr_comp_sha and not parent.ignore_bad_checksum and hdr_comp_sha != expected_comp:
                            self._send_err(400, "BadDigest", "composite checksum mismatch")
                            return
                        final_bytes = bytes(assembled)
                        final_etag = f'"{hashlib.md5(final_bytes).hexdigest()}-{part_count}"'
                        parent.objects[(bucket, key)] = (final_bytes, final_etag)
                        parent.uploads.pop(uid, None)
                    self._send_xml(
                        200,
                        f"<CompleteMultipartUploadResult><Bucket>{bucket}</Bucket>"
                        f"<Key>{key}</Key><ETag>{final_etag}</ETag></CompleteMultipartUploadResult>",
                    )
                    return

                self._send_err(400, "InvalidRequest")

            def do_GET(self):
                bucket, key, query = self._parse_req()
                if not key:
                    for subres in ("torrent", "accelerate", "requestPayment", "analytics"):
                        if subres in query:
                            if parent.return_200_on_unsupported_subresource:
                                self._send_xml(200, "<ListBucketResult></ListBucketResult>")
                            else:
                                self._send_err(501, "NotImplemented", f"subresource {subres} not implemented")
                            return
                    self._send_xml(200, "<ListBucketResult></ListBucketResult>")
                    return
                with parent.lock:
                    item = parent.objects.get((bucket, key))
                if item is None:
                    self._send_err(404, "NoSuchKey")
                    return
                data, etag = item
                self.send_response(200)
                self.send_header("ETag", etag)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_DELETE(self):
                bucket, key, query = self._parse_req()
                with parent.lock:
                    if "uploadId" in query:
                        parent.uploads.pop(query["uploadId"], None)
                    elif key:
                        parent.objects.pop((bucket, key), None)
                    else:
                        parent.buckets.discard(bucket)
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


class EcosystemCertRunnerTests(unittest.TestCase):
    def test_dry_run_generates_plan_and_dry_run_gate4_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "eco"
            rc = ecr.main(
                [
                    "--endpoint",
                    "http://127.0.0.1:9000",
                    "--suite",
                    "all",
                    "--output-dir",
                    str(out),
                    "--dry-run",
                ]
            )
            self.assertEqual(rc, 0)
            plan = json.loads((out / "ecosystem-cert-plan.json").read_text(encoding="utf-8"))
            self.assertEqual(set(plan["selected_suites"]), set(ecr.ALL_SUITES))
            verdict = json.loads((out / "ecosystem-cert-verdict.json").read_text(encoding="utf-8"))
            self.assertEqual(verdict["schema_version"], 1)
            self.assertEqual(verdict["gate_id"], "gate_4_protocol_ecosystem")
            self.assertEqual(verdict["status"], "DRY_RUN")
            self.assertTrue(verdict["dry_run"])

    def test_builtin_probes_pass_on_compliant_s3_and_integrate_with_cert_gate(self):
        srv = MockEcosystemS3Server()
        endpoint = srv.start()
        self.addCleanup(srv.stop)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "eco"
            cand = {
                "version": "1.0.0-rc.1",
                "source_sha": "c" * 40,
                "package_sha256": "d" * 64,
            }
            rc, verdict = ecr.execute_ecosystem_certification(
                suites=ecr.BUILTIN_SUITES,
                endpoint=endpoint,
                access_key="rustfsadmin",
                secret_key="rustfsadmin",
                output_dir=out,
                concurrency=6,
                candidate_manifest=cand,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(verdict["status"], "PASS")
            self.assertEqual(verdict["summary"]["passed"], 3)
            by_id = {c["id"]: c for c in verdict["checks"]}
            self.assertEqual(by_id["iceberg-conditional-commit-race"]["metrics"]["if_none_match_conflicts"], 5)
            self.assertEqual(by_id["iceberg-conditional-commit-race"]["metrics"]["if_match_conflicts"], 5)
            self.assertEqual(by_id["multipart-checksum-regression-3434"]["metrics"]["complete_mpu_reject"]["code"], "BadDigest")
            self.assertEqual(
                by_id["unsupported-subresource-501-3473"]["metrics"]["checked_subresources"]["torrent"]["status"],
                501,
            )

            agg = cert_gate.evaluate_certification(
                profile="custom",
                required_gates_override=["gate_4_protocol_ecosystem"],
                candidate_manifest=cand,
                evidence_dirs=[out],
                require_provenance=True,
            )
            self.assertTrue(agg["overall_passed"])
            self.assertEqual(agg["gates"]["gate_4_protocol_ecosystem"]["status"], "PASS")
            self.assertEqual(agg["gates"]["gate_4_protocol_ecosystem"]["provenance_status"], "VERIFIED")

    def test_builtin_probes_detect_cas_checksum_and_501_regressions(self):
        # 1. Broken If-None-Match:* atomicity
        srv_cas = MockEcosystemS3Server(break_if_none_match=True)
        ep_cas = srv_cas.start()
        self.addCleanup(srv_cas.stop)
        with tempfile.TemporaryDirectory() as tmp:
            rc, verdict = ecr.execute_ecosystem_certification(
                suites=["iceberg-conditional-commit-race"],
                endpoint=ep_cas,
                access_key="k",
                secret_key="s",
                output_dir=Path(tmp),
                concurrency=4,
            )
            self.assertEqual(rc, 1)
            self.assertIn("violated linearizable exclusivity", verdict["checks"][0]["detail"])

        # 2. Broken #3434 checksum enforcement
        srv_ck = MockEcosystemS3Server(ignore_bad_checksum=True)
        ep_ck = srv_ck.start()
        self.addCleanup(srv_ck.stop)
        with tempfile.TemporaryDirectory() as tmp:
            rc, verdict = ecr.execute_ecosystem_certification(
                suites=["multipart-checksum-regression-3434"],
                endpoint=ep_ck,
                access_key="k",
                secret_key="s",
                output_dir=Path(tmp),
            )
            self.assertEqual(rc, 1)
            self.assertIn("expected HTTP (400,)", verdict["checks"][0]["detail"])

        # 3. Broken #3473 unsupported subresource returning 200 instead of 501
        srv_sub = MockEcosystemS3Server(return_200_on_unsupported_subresource=True)
        ep_sub = srv_sub.start()
        self.addCleanup(srv_sub.stop)
        with tempfile.TemporaryDirectory() as tmp:
            rc, verdict = ecr.execute_ecosystem_certification(
                suites=["unsupported-subresource-501-3473"],
                endpoint=ep_sub,
                access_key="k",
                secret_key="s",
                output_dir=Path(tmp),
            )
            self.assertEqual(rc, 1)
            self.assertIn("501 NotImplemented", verdict["checks"][0]["detail"])

    def test_external_ecosystem_adapters_run_and_fail_closed_when_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            s3tests_dir = root / "s3-tests"
            (s3tests_dir / "s3tests_boto3/functional").mkdir(parents=True)
            opendal_dir = root / "opendal"
            opendal_dir.mkdir()
            out = root / "out"
            invoked: list[tuple[list[str], dict]] = []

            def fake_exec(cmd, **kwargs):
                invoked.append((list(cmd), dict(kwargs.get("env") or {})))
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

            rc, verdict = ecr.execute_ecosystem_certification(
                suites=ecr.EXTERNAL_SUITES,
                endpoint="http://127.0.0.1:9000",
                access_key="ak-secret-test",
                secret_key="sk-secret-test",
                output_dir=out,
                s3tests_dir=s3tests_dir,
                opendal_dir=opendal_dir,
                which_resolver=lambda name: f"/usr/bin/{name}",
                command_exec=fake_exec,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(verdict["status"], "PASS")
            self.assertEqual(len(invoked), 4)
            # Ensure secrets are never passed as raw CLI flags.
            for argv, _env in invoked:
                joined = " ".join(argv)
                self.assertNotIn("sk-secret-test", joined)

            # Missing binaries fail closed with BLOCKED_CAPABILITY -> overall FAIL!
            rc_missing, verdict_missing = ecr.execute_ecosystem_certification(
                suites=["versitygw", "rclone"],
                endpoint="http://127.0.0.1:9000",
                access_key="k",
                secret_key="s",
                output_dir=root / "out-missing",
                which_resolver=lambda _name: None,
            )
            self.assertEqual(rc_missing, 1)
            self.assertEqual(verdict_missing["status"], "FAIL")
            self.assertTrue(all(c["status"] == "BLOCKED_CAPABILITY" for c in verdict_missing["checks"]))

    def test_external_suite_handles_timeout_expired_and_os_error_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def raise_timeout(cmd, **_kwargs):
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=1800, output=b"partial stdout", stderr=b"hung")

            rc_to, verdict_to = ecr.execute_ecosystem_certification(
                suites=["versitygw"],
                endpoint="http://127.0.0.1:9000",
                access_key="k",
                secret_key="s",
                output_dir=root / "timeout-out",
                which_resolver=lambda name: f"/usr/bin/{name}",
                command_exec=raise_timeout,
            )
            self.assertEqual(rc_to, 1)
            self.assertEqual(verdict_to["status"], "FAIL")
            self.assertEqual(verdict_to["checks"][0]["status"], "FAIL")
            self.assertEqual(verdict_to["checks"][0]["error_code"], "TIMEOUT")
            self.assertIn("timed out", verdict_to["checks"][0]["detail"])
            log_text = (root / "timeout-out/versitygw.log").read_text(encoding="utf-8")
            self.assertIn("partial stdout", log_text)

            def raise_oserror(_cmd, **_kwargs):
                raise OSError("Exec format error")

            rc_os, verdict_os = ecr.execute_ecosystem_certification(
                suites=["rclone"],
                endpoint="http://127.0.0.1:9000",
                access_key="k",
                secret_key="s",
                output_dir=root / "oserr-out",
                which_resolver=lambda name: f"/usr/bin/{name}",
                command_exec=raise_oserror,
            )
            self.assertEqual(rc_os, 1)
            self.assertEqual(verdict_os["status"], "FAIL")
            self.assertEqual(verdict_os["checks"][0]["status"], "FAIL")
            self.assertEqual(verdict_os["checks"][0]["error_code"], "OS_ERROR")
            self.assertIn("Exec format error", verdict_os["checks"][0]["detail"])


if __name__ == "__main__":
    unittest.main()
