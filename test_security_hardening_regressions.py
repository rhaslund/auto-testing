#!/usr/bin/env python3
"""Unit & mutation tests for scripts/security_hardening_regressions.py (WORM-201..206, SEC-201..218, KMS-610..612)."""

from __future__ import annotations

import base64
import datetime
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
import time
import unittest
import urllib.parse
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.lib.s3_sigv4 import CaseFailed, SigV4Client
from scripts import security_hardening_regressions as mod


class _MockSecurityState:
    def __init__(self, defect: str | None = None) -> None:
        self.defect = defect
        self.lock = threading.Lock()
        self.buckets: dict[str, dict] = {}
        self.objects: dict[str, dict[str, dict]] = {}  # bucket -> (key, vid) or latest
        self.uploads: dict[str, dict] = {}
        self.secret_rotated = False
        self.oidc_revoked = False
        self.kms_keys: dict[str, dict] = {"kms-contract-key-1": {"scheduled": False}}
        self.kms_backup_bytes = b"RUSTFS-KMS-BACKUP-V1:" + hashlib.sha256(b"keys").digest()
        self.counter = 0

    def next_id(self, pfx: str) -> str:
        self.counter += 1
        return f"{pfx}-{self.counter}"


def _make_handler(state: _MockSecurityState):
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

        def _err(self, status: int, code: str, msg: str = "denied"):
            self._send(status, f"<Error><Code>{code}</Code><Message>{msg}</Message></Error>".encode(), {"Content-Type": "application/xml"})

        def _caller(self) -> str:
            auth = self.headers.get("Authorization", "")
            if "Credential=" in auth:
                return auth.split("Credential=", 1)[1].split("/", 1)[0]
            return ""

        def _read_body(self) -> bytes:
            n = int(self.headers.get("Content-Length", "0") or "0")
            return self.rfile.read(n) if n > 0 else b""

        def _parse(self):
            sp = urllib.parse.urlsplit(self.path)
            raw = urllib.parse.unquote(sp.path).lstrip("/")
            bucket, key = raw.split("/", 1) if "/" in raw else (raw, "")
            q = dict(urllib.parse.parse_qsl(sp.query, keep_blank_values=True))
            return sp.path, bucket, key, q

        def do_PUT(self):
            full_path, bucket, key, q = self._parse()
            body = self._read_body()
            caller = self._caller()
            with state.lock:
                # Admin secret rotation (SEC-208)
                if full_path.startswith("/rustfs/admin/v3/add-user"):
                    state.secret_rotated = True
                    self._send(200, b'{"ok":true}')
                    return

                # Presigned unsigned x-rustfs-* header check (SEC-212)
                if "X-Amz-Signature" in q and any(k.lower().startswith("x-rustfs-") for k in self.headers):
                    if state.defect == "sec212_accept_unsigned_internal":
                        self._send(200)
                    else:
                        self._err(403, "AccessDenied", "unsigned internal header")
                    return

                # Bucket-level PUT
                if not key:
                    if "object-lock" in q:
                        state.buckets[bucket]["default_mode"] = "COMPLIANCE"
                        state.buckets[bucket]["default_days"] = 30
                        self._send(200)
                        return
                    if "publicAccessBlock" in q:
                        state.buckets[bucket]["block_public_policy"] = True
                        self._send(200)
                        return
                    if "policy" in q:
                        try:
                            doc = json.loads(body.decode())
                        except Exception:
                            self._err(400, "MalformedPolicy")
                            return
                        if not isinstance(doc.get("Statement"), list):
                            if state.defect == "sec218_accept_bad_policy":
                                self._send(204)
                            else:
                                self._err(400, "MalformedPolicy")
                            return
                        if state.buckets.get(bucket, {}).get("block_public_policy"):
                            for st in doc["Statement"]:
                                p = st.get("Principal")
                                if p in ("", "*") or (isinstance(p, dict) and p.get("AWS") == "*"):
                                    if state.defect != "sec206_allow_empty_principal":
                                        self._err(403, "AccessDenied")
                                        return
                        state.buckets.setdefault(bucket, {})["policy"] = doc
                        self._send(204)
                        return
                    state.buckets[bucket] = {
                        "object_lock": self.headers.get("x-amz-bucket-object-lock-enabled", "").lower() == "true",
                        "default_mode": None,
                        "block_public_policy": False,
                    }
                    state.objects.setdefault(bucket, {})
                    self._send(200)
                    return

                # Reserved key __XLDIR__ (SEC-215)
                if "__XLDIR__" in key.split("/"):
                    if state.defect == "sec215_allow_xldir":
                        self._send(200)
                    else:
                        self._err(400, "InvalidArgument")
                    return

                # UploadPart
                if "uploadId" in q and "partNumber" in q:
                    uid = q["uploadId"]
                    up = state.uploads[uid]
                    up["parts"][int(q["partNumber"])] = body
                    etag = f'"{hashlib.md5(body).hexdigest()}"'
                    self._send(200, b"", {"ETag": etag})
                    return

                # PutObjectRetention (WORM-202)
                if "retention" in q:
                    if state.defect == "worm202_allow_shorten":
                        self._send(200)
                    else:
                        self._err(403, "AccessDenied")
                    return

                # Empty x-amz-object-lock-mode header (WORM-206)
                if "x-amz-object-lock-mode" in {k.lower() for k in self.headers} and self.headers.get("x-amz-object-lock-mode") == "":
                    if state.defect == "worm206_allow_empty_mode":
                        self._send(200)
                    else:
                        self._err(400, "InvalidArgument")
                    return

                # Forged replication header on COMPLIANCE object (WORM-201)
                if self.headers.get("x-amz-bucket-replication-status") == "REPLICA":
                    existing = state.objects.get(bucket, {}).get(key)
                    if existing and existing.get("mode") == "COMPLIANCE":
                        if state.defect == "worm201_allow_forged_put":
                            existing["body"] = body
                            self._send(200)
                        else:
                            self._err(403, "AccessDenied")
                        return

                # Self-CopyObject (WORM-205)
                if self.headers.get("x-amz-copy-source") and key in state.objects.get(bucket, {}):
                    rec = state.objects[bucket][key]
                    if state.defect == "worm205_strip_legal_hold":
                        rec["legal_hold"] = "OFF"
                        self._send(200, b"<CopyObjectResult><ETag>\"c\"</ETag></CopyObjectResult>")
                        return
                    self._send(200, b"<CopyObjectResult><ETag>\"c\"</ETag></CopyObjectResult>")
                    return

                mode = self.headers.get("x-amz-object-lock-mode") or state.buckets.get(bucket, {}).get("default_mode")
                lh = self.headers.get("x-amz-object-lock-legal-hold")
                vid = state.next_id("v")
                state.objects.setdefault(bucket, {})[key] = {
                    "body": body,
                    "version_id": vid,
                    "mode": mode,
                    "legal_hold": lh,
                }
                self._send(200, b"", {"x-amz-version-id": vid, "ETag": f'"{hashlib.md5(body).hexdigest()}"'})

        def do_POST(self):
            full_path, bucket, key, q = self._parse()
            body = self._read_body()
            with state.lock:
                # Admin revoke-tokens OIDC (SEC-210)
                if full_path.startswith("/rustfs/admin/v3/revoke-tokens/oidc"):
                    state.oidc_revoked = True
                    self._send(200, b'{"revoked":1}')
                    return

                # KMS restore tampered archive (KMS-612)
                if full_path.startswith("/rustfs/admin/v3/kms/restore"):
                    if body != state.kms_backup_bytes:
                        if state.defect == "kms612_accept_tampered":
                            self._send(200)
                        else:
                            self._err(400, "InvalidArgument", "corrupted backup checksum")
                        return
                    self._send(200)
                    return

                # STS endpoints (SEC-207, 208, 209, 210, 211, 217)
                if full_path == "/":
                    form = dict(urllib.parse.parse_qsl(body.decode("utf-8", errors="replace")))
                    action = form.get("Action")
                    if action == "AssumeRole":
                        if not self.headers.get("Authorization"):
                            if state.defect == "sec217_return_500":
                                self._err(500, "InternalError")
                            else:
                                self._err(403, "AccessDenied")
                            return
                        pol = form.get("Policy")
                        if pol and '"Id"' in pol and state.defect == "sec207_reject_id":
                            self._err(400, "MalformedPolicyDocument")
                            return
                        xml = (
                            "<AssumeRoleResponse><AssumeRoleResult><Credentials>"
                            "<AccessKeyId>ASIA-STS-208</AccessKeyId>"
                            "<SecretAccessKey>sts-secret</SecretAccessKey>"
                            "<SessionToken>sts-token</SessionToken>"
                            "</Credentials></AssumeRoleResult></AssumeRoleResponse>"
                        ).encode()
                        self._send(200, xml, {"Content-Type": "application/xml"})
                        return
                    if action == "AssumeRoleWithWebIdentity":
                        tok = form.get("WebIdentityToken", "")
                        if tok.count(".") == 2:
                            hdr_raw = tok.split(".")[0] + "==="
                            try:
                                hdr = json.loads(base64.urlsafe_b64decode(hdr_raw))
                            except Exception:
                                hdr = {}
                            if hdr.get("alg") == "HS256":
                                if state.defect == "sec209_accept_hs256":
                                    self._send(200, b"<AssumeRoleWithWebIdentityResponse/>")
                                else:
                                    self._err(400, "InvalidIdentityToken", "HS256 rejected")
                                return
                        xml = (
                            "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>"
                            "<AccessKeyId>ASIA-OIDC-ALICE</AccessKeyId>"
                            "<SecretAccessKey>oidc-sk</SecretAccessKey>"
                            "<SessionToken>oidc-tok</SessionToken>"
                            "</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"
                        ).encode()
                        self._send(200, xml, {"Content-Type": "application/xml"})
                        return

                # POST Object SSE-C over cleartext HTTP (KMS-611)
                if not key and "multipart/form-data" in (self.headers.get("Content-Type") or ""):
                    if b"x-amz-server-side-encryption-customer-algorithm" in body:
                        if state.defect == "kms611_allow_http_post_ssec":
                            self._send(201)
                        else:
                            self._err(400, "InvalidRequest", "SSE-C requires TLS")
                        return

                # DeleteObjects (WORM-206)
                if not key and "delete" in q:
                    root = ET.fromstring(body)
                    errs = []
                    dels = []
                    for obj in root.iter():
                        if obj.tag.rsplit("}", 1)[-1] == "Object":
                            k = next((c.text for c in obj if c.tag.rsplit("}", 1)[-1] == "Key"), "")
                            rec = state.objects.get(bucket, {}).get(k)
                            if rec and rec.get("mode") == "COMPLIANCE" and state.defect != "worm206_delete_locked":
                                errs.append(f"<Error><Key>{k}</Key><Code>AccessDenied</Code></Error>")
                            else:
                                state.objects.get(bucket, {}).pop(k, None)
                                dels.append(f"<Deleted><Key>{k}</Key></Deleted>")
                    self._send(200, f"<DeleteResult>{''.join(dels)}{''.join(errs)}</DeleteResult>".encode())
                    return

                # CreateMultipartUpload
                if "uploads" in q:
                    if "__XLDIR__" in key.split("/") and state.defect != "sec215_allow_xldir":
                        self._err(400, "InvalidArgument")
                        return
                    uid = state.next_id("u")
                    state.uploads[uid] = {
                        "bucket": bucket,
                        "key": key,
                        "parts": {},
                        "mode": self.headers.get("x-amz-object-lock-mode"),
                        "legal_hold": self.headers.get("x-amz-object-lock-legal-hold"),
                        "ssec": bool(self.headers.get("x-amz-server-side-encryption-customer-algorithm")),
                    }
                    self._send(200, f"<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>".encode())
                    return

                # CompleteMultipartUpload
                if "uploadId" in q:
                    up = state.uploads[q["uploadId"]]
                    if up["ssec"] and not self.headers.get("x-amz-server-side-encryption-customer-key"):
                        combined = b"".join(up["parts"].values())
                        if state.defect == "kms611_leak_plaintext_md5":
                            self._err(400, "InvalidRequest", f"mismatch {hashlib.md5(combined).hexdigest()}")
                        elif state.defect == "kms611_allow_no_key_complete":
                            self._send(200, b"<CompleteMultipartUploadResult/>")
                        else:
                            self._err(400, "InvalidRequest", "SSE-C key required")
                        return
                    combined = b"".join(up["parts"].values())
                    vid = state.next_id("v")
                    state.objects.setdefault(bucket, {})[key] = {
                        "body": combined,
                        "version_id": vid,
                        "mode": None if state.defect == "worm204_drop_lock" else up["mode"],
                        "legal_hold": up["legal_hold"],
                    }
                    self._send(200, b"<CompleteMultipartUploadResult><ETag>\"m-1\"</ETag></CompleteMultipartUploadResult>", {"x-amz-version-id": vid})
                    return

                # RestoreObject (WORM-205)
                if "restore" in q:
                    self._send(202)
                    return

                self._err(400, "InvalidRequest")

        def do_GET(self):
            full_path, bucket, key, q = self._parse()
            caller = self._caller()
            with state.lock:
                # KMS admin endpoints
                if full_path == "/rustfs/admin/v3/kms/backup":
                    self._send(200, state.kms_backup_bytes)
                    return
                if full_path.startswith("/rustfs/admin/v3/kms/keys/"):
                    kid = full_path.rsplit("/", 1)[-1]
                    if kid in state.kms_keys:
                        self._send(200, json.dumps({"key_id": kid}).encode())
                    else:
                        self._err(404, "NotFound")
                    return

                # Admin/KMS access check for Deny */NotAction (SEC-202)
                if full_path.startswith("/rustfs/admin/v3/"):
                    if caller == "sec-user-ak" and state.defect != "sec202_allow_admin":
                        self._err(403, "AccessDenied")
                    else:
                        self._send(200, b"{}")
                    return

                # Internal .rustfs.sys bucket (SEC-201)
                if bucket == ".rustfs.sys":
                    if state.defect == "sec201_allow_sys":
                        self._send(200, b"<ListBucketResult/>")
                    else:
                        self._err(403, "AccessDenied")
                    return

                # IAM Deny vs Bucket Allow (SEC-203)
                if bucket == "sec203-bucket":
                    if state.defect == "sec203_bucket_allow_wins":
                        self._send(200, b"leaked")
                    else:
                        self._err(403, "AccessDenied")
                    return

                # s3:VersionId normalization (SEC-204)
                if bucket == "sec204-bucket":
                    vid = q.get("versionId", "")
                    norm = vid.lower().replace("-", "")
                    if norm == "123e4567e89b12d3a456426614174000":
                        if state.defect == "sec204_skip_norm" and vid != "123e4567-e89b-12d3-a456-426614174000":
                            self._send(200, b"bypassed")
                        else:
                            self._err(403, "AccessDenied")
                        return

                # aws:SourceIp / spoofed XFF (SEC-205)
                if bucket == "sec205-bucket":
                    if state.defect == "sec205_trust_xff":
                        self._send(200, b"spoofed")
                    else:
                        self._err(403, "AccessDenied")
                    return

                # STS rotated secret check (SEC-208)
                if caller == "ASIA-STS-208":
                    if state.secret_rotated and state.defect != "sec208_sts_survives_rotation":
                        self._err(403, "InvalidAccessKeyId")
                    else:
                        self._send(200, b"ok")
                    return

                # OIDC session checks (SEC-210, SEC-211)
                if caller == "ASIA-OIDC-ALICE":
                    if state.oidc_revoked and state.defect != "sec210_oidc_survives_revoke":
                        self._err(403, "ExpiredToken")
                        return
                    if key.startswith("alice/"):
                        self._send(200, b"alice-data")
                        return
                    if state.defect == "sec211_allow_sibling":
                        self._send(200, b"bob-secret")
                    else:
                        self._err(403, "AccessDenied")
                    return

                # s3:signatureAge check (SEC-213)
                if bucket == "sec213-bucket" and "X-Amz-Date" in q:
                    dt = datetime.datetime.strptime(q["X-Amz-Date"], "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
                    age_s = (datetime.datetime.now(datetime.timezone.utc) - dt).total_seconds()
                    if age_s > 60 and state.defect != "sec213_ignore_age":
                        self._err(403, "AccessDenied")
                    else:
                        self._send(200, b"aged-ok")
                    return

                # ReDoS wildcard latency check (SEC-214)
                if bucket.startswith("sec214"):
                    if state.defect == "sec214_redos_slow":
                        time.sleep(0.18)
                    self._err(403, "AccessDenied")
                    return

                # Object LegalHold query (WORM-205)
                if "legal-hold" in q:
                    rec = state.objects.get(bucket, {}).get(key)
                    status = (rec or {}).get("legal_hold") or "OFF"
                    self._send(200, f"<LegalHold><Status>{status}</Status></LegalHold>".encode())
                    return

                rec = state.objects.get(bucket, {}).get(key)
                if not rec:
                    self._err(404, "NoSuchKey")
                    return
                self._send(200, rec["body"])

        def do_HEAD(self):
            _, bucket, key, _ = self._parse()
            with state.lock:
                rec = state.objects.get(bucket, {}).get(key)
                if not rec:
                    self._send(404)
                    return
                self._send(200, b"", {"Content-Length": str(len(rec["body"]))})

        def do_DELETE(self):
            full_path, bucket, key, q = self._parse()
            caller = self._caller()
            with state.lock:
                # KMS force_immediate (KMS-610)
                if full_path.startswith("/rustfs/admin/v3/kms/keys/"):
                    kid = full_path.rsplit("/", 1)[-1]
                    kinfo = state.kms_keys.get(kid)
                    if kinfo and not kinfo["scheduled"] and q.get("force_immediate") == "true":
                        if state.defect == "kms610_allow_unscheduled_force":
                            state.kms_keys.pop(kid, None)
                            self._send(204)
                        else:
                            self._err(409, "KMSInvalidStateException", "key not scheduled for deletion")
                        return
                    self._send(204)
                    return

                rec = state.objects.get(bucket, {}).get(key)
                if rec:
                    if rec.get("mode") == "COMPLIANCE":
                        if state.defect in ("worm201_allow_forged_del", "worm204_allow_delete", "worm205_allow_delete"):
                            state.objects[bucket].pop(key, None)
                            self._send(204)
                        else:
                            self._err(403, "AccessDenied")
                        return
                    if rec.get("mode") == "GOVERNANCE" and caller == "sec-user-ak":
                        if state.defect == "worm203_allow_bypass":
                            state.objects[bucket].pop(key, None)
                            self._send(204)
                        else:
                            self._err(403, "AccessDenied")
                        return
                state.objects.get(bucket, {}).pop(key, None)
                self._send(204)

    return Handler


class SecurityHardeningRegressionsTests(unittest.TestCase):
    def _run_case(self, case_id: str, defect: str | None = None):
        state = _MockSecurityState(defect=defect)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
        thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            client = SigV4Client(f"http://127.0.0.1:{srv.server_port}", "root-ak", "root-sk")
            ctx = mod.SecurityContext(client=client, redos_budget_ms=100.0)
            _, fn = mod.CASES[case_id]
            return fn(ctx)
        finally:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=2)

    def test_all_twenty_seven_security_worm_kms_cases_pass(self):
        self.assertEqual(len(mod.CASES), 27)
        for cid in mod.CASES:
            with self.subTest(case=cid):
                res = self._run_case(cid)
                self.assertIsInstance(res, dict)

    def test_mutations_fail_every_security_oracle(self):
        mutations = [
            ("WORM-201", "worm201_allow_forged_put"),
            ("WORM-201", "worm201_allow_forged_del"),
            ("WORM-202", "worm202_allow_shorten"),
            ("WORM-203", "worm203_allow_bypass"),
            ("WORM-204", "worm204_drop_lock"),
            ("WORM-204", "worm204_allow_delete"),
            ("WORM-205", "worm205_strip_legal_hold"),
            ("WORM-205", "worm205_allow_delete"),
            ("WORM-206", "worm206_delete_locked"),
            ("WORM-206", "worm206_allow_empty_mode"),
            ("SEC-201", "sec201_allow_sys"),
            ("SEC-202", "sec202_allow_admin"),
            ("SEC-203", "sec203_bucket_allow_wins"),
            ("SEC-204", "sec204_skip_norm"),
            ("SEC-205", "sec205_trust_xff"),
            ("SEC-206", "sec206_allow_empty_principal"),
            ("SEC-207", "sec207_reject_id"),
            ("SEC-208", "sec208_sts_survives_rotation"),
            ("SEC-209", "sec209_accept_hs256"),
            ("SEC-210", "sec210_oidc_survives_revoke"),
            ("SEC-211", "sec211_allow_sibling"),
            ("SEC-212", "sec212_accept_unsigned_internal"),
            ("SEC-213", "sec213_ignore_age"),
            ("SEC-214", "sec214_redos_slow"),
            ("SEC-215", "sec215_allow_xldir"),
            ("SEC-217", "sec217_return_500"),
            ("SEC-218", "sec218_accept_bad_policy"),
            ("KMS-610", "kms610_allow_unscheduled_force"),
            ("KMS-611", "kms611_allow_http_post_ssec"),
            ("KMS-611", "kms611_leak_plaintext_md5"),
            ("KMS-611", "kms611_allow_no_key_complete"),
            ("KMS-612", "kms612_accept_tampered"),
        ]
        for cid, defect in mutations:
            with self.subTest(case=cid, defect=defect):
                with self.assertRaises(CaseFailed):
                    self._run_case(cid, defect=defect)


if __name__ == "__main__":
    unittest.main()
