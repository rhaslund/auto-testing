#!/usr/bin/env python3
"""True Dual-Cluster (Site A M-node <-> Site B N-node) Active-Active Replication Chaos Verifier.

Replaces single-node loopback target limitations with a real dual multi-node cluster
active-active replication conflict, WAN outage, source rolling-restart backlog durability,
degraded erasure-quorum + flaky WAN, and IAM/policy/lifecycle sync + credential revocation
verification suite.

Compatible with Python 3.9+ using the Python standard library only (zero pip dependencies).
"""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
import contextlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import random
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Protocol, Sequence
import urllib.parse
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

UTC = timezone.utc

ADMIN_PREFIX = "/rustfs/admin/v3"
DEFAULT_REGION = "us-east-1"
DEFAULT_SERVICE = "s3"
DEFAULT_SSE_S3_MASTER_KEY = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI="
DEFAULT_RPC_SECRET = "rustfs-repl-chaos-rpc-secret"
MIN_MULTIPART_PART_BYTES = 5 * 1024 * 1024

SCENARIO_01 = "REPL-CHAOS-01"
SCENARIO_02 = "REPL-CHAOS-02"
SCENARIO_03 = "REPL-CHAOS-03"
SCENARIO_04 = "REPL-CHAOS-04"
SCENARIO_05 = "REPL-CHAOS-05"

ALL_SCENARIOS = (
    SCENARIO_01,
    SCENARIO_02,
    SCENARIO_03,
    SCENARIO_04,
    SCENARIO_05,
)

# Error classification tags surfaced in ScenarioResult.failure_code
ERR_SPLIT_BRAIN = "SPLIT_BRAIN_DIVERGENCE"
ERR_LOST_NONCURRENT = "LOST_NONCURRENT_VERSION"
ERR_REPLICATION_LOOP = "INFINITE_REPLICATION_LOOP"
ERR_BACKLOG_LOST = "BACKLOG_DROPPED_ON_RESTART"
ERR_DATA_CORRUPTION = "SHA256_INTEGRITY_MISMATCH"
ERR_WORM_BREACH = "WORM_PROTECTION_NOT_ENFORCED"
ERR_REVOKED_CRED_ACCEPTED = "REVOKED_CREDENTIAL_ACCEPTED"
ERR_CONTROL_PLANE_DIVERGENCE = "CONTROL_PLANE_DIVERGENCE"
ERR_CONVERGENCE_TIMEOUT = "CONVERGENCE_TIMEOUT"

_SENSITIVE_KV_RE = re.compile(
    r"(?i)(\b(?:aws_secret_access_key|secret_key|secretkey|aws_access_key_id|access_key|accesskey|"
    r"session_token|password|x-amz-signature|x-amz-security-token|"
    r"x-amz-server-side-encryption-customer-key)\b\s*(?:=|:)\s*)([^\s\"',;&]+)"
)
_AUTH_HEADER_RE = re.compile(r"(?i)(authorization\s*:\s*AWS4-HMAC-SHA256\s+[^\r\n]+)")


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def md5_base64(data: bytes) -> str:
    return base64.b64encode(hashlib.md5(data).digest()).decode("ascii")


def deterministic_bytes(seed: str, size: int) -> bytes:
    """Generate deterministic incompressible payload bytes from `seed`."""
    if size <= 0:
        return b""
    block = bytearray()
    for idx in range(16):
        block.extend(hashlib.sha256(f"repl-chaos:{seed}:{idx}".encode("utf-8")).digest())
    pattern = bytes(block)  # 512 bytes
    repeats, rem = divmod(size, len(pattern))
    header = f"[{seed}|len={size}]".encode("utf-8")
    raw = bytearray(pattern * repeats + pattern[:rem])
    hlen = min(len(header), size)
    raw[:hlen] = header[:hlen]
    return bytes(raw)


def derived_ssec_key(label: str) -> bytes:
    """Derive a deterministic 32-byte AES-256 SSE-C key at runtime."""
    return hashlib.sha256(f"repl-chaos-ssec-key:{label}".encode("utf-8")).digest()


def normalize_etag(etag: str | None) -> str:
    if not etag:
        return ""
    return etag.strip().strip('"')


def redact_secrets(text: str, secrets_list: Sequence[str] = ()) -> str:
    if not text:
        return text
    out = text
    for token in sorted({s for s in secrets_list if isinstance(s, str) and len(s) >= 4}, key=len, reverse=True):
        out = out.replace(token, "<REDACTED>")
    out = _AUTH_HEADER_RE.sub("Authorization: <REDACTED>", out)
    out = _SENSITIVE_KV_RE.sub(r"\1<REDACTED>", out)
    return out


def redact_structure(value: Any, secrets_list: Sequence[str] = ()) -> Any:
    if isinstance(value, str):
        return redact_secrets(value, secrets_list)
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for k, v in value.items():
            ks = str(k)
            if re.search(r"(?i)(secret|password|signature|customer[_-]?key)", ks) and isinstance(v, str) and v:
                redacted[ks] = "<REDACTED>"
            else:
                redacted[ks] = redact_structure(v, secrets_list)
        return redacted
    if isinstance(value, (list, tuple)):
        return [redact_structure(item, secrets_list) for item in value]
    return value


class ReplicationChaosFailure(AssertionError):
    """Structured invariant violation raised by a chaos scenario."""

    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.details = details or {}


# ---------------------------------------------------------------------------
# Pure-Stdlib AWS Signature Version 4 S3 + RustFS Admin v3 HTTP Client
# ---------------------------------------------------------------------------


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def sigv4_uri_encode(value: str, encode_slash: bool = True) -> str:
    safe_chars = "-._~" + ("" if encode_slash else "/")
    return urllib.parse.quote(value, safe=safe_chars)


def canonical_query_string(raw_query: str) -> str:
    if not raw_query:
        return ""
    pairs = urllib.parse.parse_qsl(raw_query, keep_blank_values=True)
    encoded = [(sigv4_uri_encode(k, True), sigv4_uri_encode(v, True)) for k, v in pairs]
    encoded.sort(key=lambda item: (item[0], item[1]))
    return "&".join(f"{k}={v}" for k, v in encoded)


def parse_endpoint(endpoint: str) -> tuple[str, str, int, bool]:
    """Return (normalized_url, host_header, port, is_tls) for an HTTP(S) endpoint."""
    raw = endpoint if "://" in endpoint else f"http://{endpoint}"
    parsed = urllib.parse.urlsplit(raw)
    scheme = (parsed.scheme or "http").lower()
    is_tls = scheme == "https"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if is_tls else 80)
    if (is_tls and port == 443) or (not is_tls and port == 80):
        host_hdr = host
    else:
        host_hdr = f"{host}:{port}"
    return f"{scheme}://{host}:{port}", host_hdr, port, is_tls


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        if not self.body:
            return {}
        return json.loads(self.text())


def _strip_xml_ns(elem: ET.Element) -> ET.Element:
    for node in elem.iter():
        if "}" in node.tag:
            node.tag = node.tag.split("}", 1)[1]
    return elem


def parse_xml_root(body: bytes) -> ET.Element:
    root = ET.fromstring(body.decode("utf-8", errors="replace"))
    return _strip_xml_ns(root)


class SigV4Client:
    """Thread-safe pure-stdlib AWS SigV4 HTTP client for S3 and RustFS Admin v3 APIs."""

    def __init__(
        self,
        endpoint: str,
        access_key: str,
        secret_key: str,
        *,
        region: str = DEFAULT_REGION,
        service: str = DEFAULT_SERVICE,
        timeout_sec: float = 15.0,
    ) -> None:
        self.endpoint, self.host_header, self.port, self.is_tls = parse_endpoint(endpoint)
        self.hostname = urllib.parse.urlsplit(self.endpoint).hostname or "127.0.0.1"
        self.access_key = access_key
        self.secret_key = secret_key
        self.region = region
        self.service = service
        self.timeout_sec = timeout_sec

    def with_credentials(self, access_key: str, secret_key: str) -> SigV4Client:
        return SigV4Client(
            self.endpoint,
            access_key,
            secret_key,
            region=self.region,
            service=self.service,
            timeout_sec=self.timeout_sec,
        )

    def request(
        self,
        method: str,
        path: str,
        *,
        query: str = "",
        body: bytes | str = b"",
        headers: dict[str, str] | None = None,
        unsigned_payload: bool = False,
        now: datetime | None = None,
    ) -> HttpResponse:
        body_bytes = body.encode("utf-8") if isinstance(body, str) else body
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        amz_date = ts.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = ts.strftime("%Y%m%d")
        payload_hash = "UNSIGNED-PAYLOAD" if unsigned_payload else sha256_hex(body_bytes)

        canonical_uri = sigv4_uri_encode(path if path.startswith("/") else f"/{path}", encode_slash=False)
        canonical_query = canonical_query_string(query)

        merged_headers: dict[str, str] = {
            "host": self.host_header,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        if body_bytes and "content-length" not in {k.lower() for k in (headers or {})}:
            merged_headers["content-length"] = str(len(body_bytes))
        for k, v in (headers or {}).items():
            lk = k.strip().lower()
            if lk == "authorization":
                continue
            merged_headers[lk] = re.sub(r"[ \t]+", " ", str(v).strip())

        sorted_keys = sorted(merged_headers.keys())
        canonical_headers = "".join(f"{k}:{merged_headers[k]}\n" for k in sorted_keys)
        signed_headers = ";".join(sorted_keys)

        canonical_req = "\n".join(
            [
                method.upper(),
                canonical_uri,
                canonical_query,
                canonical_headers,
                signed_headers,
                payload_hash,
            ]
        )
        scope = f"{date_stamp}/{self.region}/{self.service}/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                scope,
                sha256_hex(canonical_req.encode("utf-8")),
            ]
        )
        k_date = _hmac_sha256(f"AWS4{self.secret_key}".encode("utf-8"), date_stamp)
        k_region = _hmac_sha256(k_date, self.region)
        k_service = _hmac_sha256(k_region, self.service)
        k_signing = _hmac_sha256(k_service, "aws4_request")
        signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        wire_headers = dict(merged_headers)
        wire_headers["Authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={self.access_key}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )

        target = canonical_uri + (f"?{canonical_query}" if canonical_query else "")
        conn_cls = http.client.HTTPSConnection if self.is_tls else http.client.HTTPConnection
        conn = conn_cls(self.hostname, self.port, timeout=self.timeout_sec)
        try:
            conn.request(method.upper(), target, body=body_bytes, headers=wire_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return HttpResponse(status=resp.status, headers=resp_headers, body=resp_body)
        finally:
            with contextlib.suppress(Exception):
                conn.close()

    # ---- High-level S3 Operations ----

    def check_live(self) -> bool:
        try:
            resp = self.request("HEAD", "/__chaos_probe_bucket__")
            return resp.status in (200, 403, 404)
        except OSError:
            return False
        except http.client.HTTPException:
            return False

    def create_bucket(self, bucket: str, *, object_lock: bool = False) -> None:
        hdrs: dict[str, str] = {}
        if object_lock:
            hdrs["x-amz-bucket-object-lock-enabled"] = "true"
        resp = self.request("PUT", f"/{bucket}", headers=hdrs)
        if resp.status not in (200, 409):
            raise RuntimeError(f"CreateBucket({bucket}) HTTP {resp.status}: {resp.text()}")
        if resp.status == 409 and "BucketAlreadyOwnedByYou" not in resp.text() and "BucketAlreadyExists" not in resp.text():
            raise RuntimeError(f"CreateBucket({bucket}) conflict: {resp.text()}")

    def enable_bucket_versioning(self, bucket: str) -> None:
        xml_body = (
            '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            "<Status>Enabled</Status></VersioningConfiguration>"
        )
        resp = self.request(
            "PUT",
            f"/{bucket}",
            query="versioning=",
            body=xml_body,
            headers={"content-type": "application/xml"},
        )
        if resp.status not in (200, 204):
            raise RuntimeError(f"PutBucketVersioning({bucket}) HTTP {resp.status}: {resp.text()}")

    def ensure_versioned_bucket(self, bucket: str, *, object_lock: bool = False) -> None:
        self.create_bucket(bucket, object_lock=object_lock)
        if not object_lock:
            self.enable_bucket_versioning(bucket)

    def put_object(
        self,
        bucket: str,
        key: str,
        data: bytes,
        *,
        metadata: dict[str, str] | None = None,
        content_type: str = "application/octet-stream",
        sse_mode: str = "none",
        ssec_key: bytes | None = None,
        lock_mode: str | None = None,
        retain_until: datetime | None = None,
        legal_hold: bool = False,
    ) -> dict[str, Any]:
        hdrs: dict[str, str] = {"content-type": content_type}
        for mk, mv in (metadata or {}).items():
            hdrs[f"x-amz-meta-{mk.lower()}"] = str(mv)
        if sse_mode == "sse-s3":
            hdrs["x-amz-server-side-encryption"] = "AES256"
        elif sse_mode == "sse-c":
            if not ssec_key or len(ssec_key) != 32:
                raise ValueError("sse-c requires a 32-byte key")
            hdrs["x-amz-server-side-encryption-customer-algorithm"] = "AES256"
            hdrs["x-amz-server-side-encryption-customer-key"] = base64.b64encode(ssec_key).decode("ascii")
            hdrs["x-amz-server-side-encryption-customer-key-md5"] = md5_base64(ssec_key)
        if lock_mode:
            hdrs["x-amz-object-lock-mode"] = lock_mode.upper()
            until_dt = retain_until or (datetime.now(UTC) + timedelta(days=1))
            hdrs["x-amz-object-lock-retain-until-date"] = until_dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        if legal_hold:
            hdrs["x-amz-object-lock-legal-hold"] = "ON"

        resp = self.request("PUT", f"/{bucket}/{key}", body=data, headers=hdrs)
        if resp.status not in (200, 201):
            raise RuntimeError(f"PutObject({bucket}/{key}) HTTP {resp.status}: {resp.text()}")
        return {
            "key": key,
            "etag": normalize_etag(resp.headers.get("etag")),
            "version_id": resp.headers.get("x-amz-version-id", ""),
            "sha256": sha256_hex(data),
            "size": len(data),
            "metadata": {k.lower(): str(v) for k, v in (metadata or {}).items()},
            "sse": resp.headers.get("x-amz-server-side-encryption", ""),
            "ssec_algo": resp.headers.get("x-amz-server-side-encryption-customer-algorithm", ""),
        }

    def get_object(
        self,
        bucket: str,
        key: str,
        *,
        version_id: str | None = None,
        ssec_key: bytes | None = None,
    ) -> dict[str, Any]:
        query = f"versionId={urllib.parse.quote(version_id, safe='')}" if version_id else ""
        hdrs: dict[str, str] = {}
        if ssec_key is not None:
            hdrs["x-amz-server-side-encryption-customer-algorithm"] = "AES256"
            hdrs["x-amz-server-side-encryption-customer-key"] = base64.b64encode(ssec_key).decode("ascii")
            hdrs["x-amz-server-side-encryption-customer-key-md5"] = md5_base64(ssec_key)
        resp = self.request("GET", f"/{bucket}/{key}", query=query, headers=hdrs)
        if resp.status == 404:
            return {"found": False, "status": 404, "delete_marker": resp.headers.get("x-amz-delete-marker") == "true"}
        if resp.status != 200:
            raise RuntimeError(f"GetObject({bucket}/{key}, vid={version_id}) HTTP {resp.status}: {resp.text()}")
        meta = {
            hk[len("x-amz-meta-") :]: hv
            for hk, hv in resp.headers.items()
            if hk.startswith("x-amz-meta-")
        }
        return {
            "found": True,
            "status": 200,
            "body": resp.body,
            "size": len(resp.body),
            "sha256": sha256_hex(resp.body),
            "etag": normalize_etag(resp.headers.get("etag")),
            "version_id": resp.headers.get("x-amz-version-id", ""),
            "replication_status": resp.headers.get("x-amz-replication-status", ""),
            "sse": resp.headers.get("x-amz-server-side-encryption", ""),
            "ssec_algo": resp.headers.get("x-amz-server-side-encryption-customer-algorithm", ""),
            "lock_mode": resp.headers.get("x-amz-object-lock-mode", ""),
            "legal_hold": resp.headers.get("x-amz-object-lock-legal-hold", ""),
            "metadata": meta,
        }

    def head_object(
        self,
        bucket: str,
        key: str,
        *,
        version_id: str | None = None,
        ssec_key: bytes | None = None,
    ) -> dict[str, Any]:
        query = f"versionId={urllib.parse.quote(version_id, safe='')}" if version_id else ""
        hdrs: dict[str, str] = {}
        if ssec_key is not None:
            hdrs["x-amz-server-side-encryption-customer-algorithm"] = "AES256"
            hdrs["x-amz-server-side-encryption-customer-key"] = base64.b64encode(ssec_key).decode("ascii")
            hdrs["x-amz-server-side-encryption-customer-key-md5"] = md5_base64(ssec_key)
        resp = self.request("HEAD", f"/{bucket}/{key}", query=query, headers=hdrs)
        if resp.status == 404:
            return {"found": False, "status": 404}
        if resp.status != 200:
            raise RuntimeError(f"HeadObject({bucket}/{key}) HTTP {resp.status}")
        return {
            "found": True,
            "status": 200,
            "etag": normalize_etag(resp.headers.get("etag")),
            "version_id": resp.headers.get("x-amz-version-id", ""),
            "content_length": int(resp.headers.get("content-length", "0")),
            "replication_status": resp.headers.get("x-amz-replication-status", ""),
            "sse": resp.headers.get("x-amz-server-side-encryption", ""),
            "ssec_algo": resp.headers.get("x-amz-server-side-encryption-customer-algorithm", ""),
            "lock_mode": resp.headers.get("x-amz-object-lock-mode", ""),
            "legal_hold": resp.headers.get("x-amz-object-lock-legal-hold", ""),
        }

    def delete_object(
        self,
        bucket: str,
        key: str,
        *,
        version_id: str | None = None,
        bypass_governance: bool = False,
        expect_success: bool = True,
    ) -> dict[str, Any]:
        query = f"versionId={urllib.parse.quote(version_id, safe='')}" if version_id else ""
        hdrs: dict[str, str] = {}
        if bypass_governance:
            hdrs["x-amz-bypass-governance-retention"] = "true"
        resp = self.request("DELETE", f"/{bucket}/{key}", query=query, headers=hdrs)
        if expect_success and resp.status not in (200, 204):
            raise RuntimeError(f"DeleteObject({bucket}/{key}, vid={version_id}) HTTP {resp.status}: {resp.text()}")
        return {
            "status": resp.status,
            "version_id": resp.headers.get("x-amz-version-id", ""),
            "delete_marker": resp.headers.get("x-amz-delete-marker", "").lower() == "true",
            "body": resp.text(),
        }

    def list_object_versions(self, bucket: str, *, prefix: str = "") -> dict[str, list[dict[str, Any]]]:
        versions: list[dict[str, Any]] = []
        delete_markers: list[dict[str, Any]] = []
        key_marker = ""
        vid_marker = ""
        seen: set[tuple[str, str]] = set()
        while True:
            q_parts = ["versions="]
            if prefix:
                q_parts.append(f"prefix={urllib.parse.quote(prefix, safe='')}")
            if key_marker:
                q_parts.append(f"key-marker={urllib.parse.quote(key_marker, safe='')}")
            if vid_marker:
                q_parts.append(f"version-id-marker={urllib.parse.quote(vid_marker, safe='')}")
            resp = self.request("GET", f"/{bucket}", query="&".join(q_parts))
            if resp.status != 200:
                raise RuntimeError(f"ListObjectVersions({bucket}) HTTP {resp.status}: {resp.text()}")
            root = parse_xml_root(resp.body)
            for ver in root.findall("Version"):
                versions.append(
                    {
                        "key": ver.findtext("Key", ""),
                        "version_id": ver.findtext("VersionId", ""),
                        "is_latest": ver.findtext("IsLatest", "false").lower() == "true",
                        "etag": normalize_etag(ver.findtext("ETag", "")),
                        "size": int(ver.findtext("Size", "0") or "0"),
                        "last_modified": ver.findtext("LastModified", ""),
                    }
                )
            for dm in root.findall("DeleteMarker"):
                delete_markers.append(
                    {
                        "key": dm.findtext("Key", ""),
                        "version_id": dm.findtext("VersionId", ""),
                        "is_latest": dm.findtext("IsLatest", "false").lower() == "true",
                        "last_modified": dm.findtext("LastModified", ""),
                    }
                )
            if root.findtext("IsTruncated", "false").lower() != "true":
                break
            next_k = root.findtext("NextKeyMarker", "")
            next_v = root.findtext("NextVersionIdMarker", "")
            token = (next_k, next_v)
            if not next_k or token in seen:
                break
            seen.add(token)
            key_marker, vid_marker = next_k, next_v
        return {"versions": versions, "delete_markers": delete_markers}

    def put_multipart_object(
        self,
        bucket: str,
        key: str,
        part_payloads: Sequence[bytes],
        *,
        sse_mode: str = "none",
        ssec_key: bytes | None = None,
    ) -> dict[str, Any]:
        hdrs: dict[str, str] = {"content-type": "application/octet-stream"}
        part_hdrs: dict[str, str] = {}
        if sse_mode == "sse-s3":
            hdrs["x-amz-server-side-encryption"] = "AES256"
        elif sse_mode == "sse-c" and ssec_key is not None:
            ssec_headers = {
                "x-amz-server-side-encryption-customer-algorithm": "AES256",
                "x-amz-server-side-encryption-customer-key": base64.b64encode(ssec_key).decode("ascii"),
                "x-amz-server-side-encryption-customer-key-md5": md5_base64(ssec_key),
            }
            hdrs.update(ssec_headers)
            part_hdrs.update(ssec_headers)

        init_resp = self.request("POST", f"/{bucket}/{key}", query="uploads=", headers=hdrs)
        if init_resp.status != 200:
            raise RuntimeError(f"CreateMultipartUpload({bucket}/{key}) HTTP {init_resp.status}: {init_resp.text()}")
        upload_id = parse_xml_root(init_resp.body).findtext("UploadId", "")
        if not upload_id:
            raise RuntimeError(f"CreateMultipartUpload missing UploadId: {init_resp.text()}")

        completed_parts: list[tuple[int, str]] = []
        hasher = hashlib.sha256()
        total_size = 0
        try:
            for idx, chunk in enumerate(part_payloads, start=1):
                q = f"partNumber={idx}&uploadId={urllib.parse.quote(upload_id, safe='')}"
                p_resp = self.request("PUT", f"/{bucket}/{key}", query=q, body=chunk, headers=part_hdrs)
                if p_resp.status != 200:
                    raise RuntimeError(f"UploadPart({idx}) HTTP {p_resp.status}: {p_resp.text()}")
                etag = p_resp.headers.get("etag", "")
                completed_parts.append((idx, etag))
                hasher.update(chunk)
                total_size += len(chunk)

            parts_xml = "".join(
                f"<Part><PartNumber>{pn}</PartNumber><ETag>{et}</ETag></Part>"
                for pn, et in completed_parts
            )
            complete_xml = f"<CompleteMultipartUpload>{parts_xml}</CompleteMultipartUpload>"
            c_resp = self.request(
                "POST",
                f"/{bucket}/{key}",
                query=f"uploadId={urllib.parse.quote(upload_id, safe='')}",
                body=complete_xml,
                headers={"content-type": "application/xml"},
            )
            if c_resp.status != 200:
                raise RuntimeError(f"CompleteMultipartUpload HTTP {c_resp.status}: {c_resp.text()}")
            c_root = parse_xml_root(c_resp.body)
            return {
                "key": key,
                "upload_id": upload_id,
                "etag": normalize_etag(c_root.findtext("ETag") or c_resp.headers.get("etag")),
                "version_id": c_resp.headers.get("x-amz-version-id", ""),
                "sha256": hasher.hexdigest(),
                "size": total_size,
            }
        except Exception:
            with contextlib.suppress(Exception):
                self.request(
                    "DELETE",
                    f"/{bucket}/{key}",
                    query=f"uploadId={urllib.parse.quote(upload_id, safe='')}",
                )
            raise

    def put_object_tagging(
        self,
        bucket: str,
        key: str,
        tags: dict[str, str],
        *,
        version_id: str | None = None,
    ) -> None:
        tag_items = "".join(f"<Tag><Key>{k}</Key><Value>{v}</Value></Tag>" for k, v in sorted(tags.items()))
        xml_body = f"<Tagging><TagSet>{tag_items}</TagSet></Tagging>"
        q = "tagging=" + (f"&versionId={urllib.parse.quote(version_id, safe='')}" if version_id else "")
        resp = self.request("PUT", f"/{bucket}/{key}", query=q, body=xml_body, headers={"content-type": "application/xml"})
        if resp.status not in (200, 204):
            raise RuntimeError(f"PutObjectTagging({bucket}/{key}) HTTP {resp.status}: {resp.text()}")

    def get_object_tagging(self, bucket: str, key: str, *, version_id: str | None = None) -> dict[str, str]:
        q = "tagging=" + (f"&versionId={urllib.parse.quote(version_id, safe='')}" if version_id else "")
        resp = self.request("GET", f"/{bucket}/{key}", query=q)
        if resp.status != 200:
            raise RuntimeError(f"GetObjectTagging({bucket}/{key}) HTTP {resp.status}: {resp.text()}")
        root = parse_xml_root(resp.body)
        tags: dict[str, str] = {}
        for tag in root.findall(".//Tag"):
            tags[tag.findtext("Key", "")] = tag.findtext("Value", "")
        return tags

    def put_bucket_policy(self, bucket: str, policy_doc: dict[str, Any]) -> None:
        resp = self.request(
            "PUT",
            f"/{bucket}",
            query="policy=",
            body=json.dumps(policy_doc, sort_keys=True),
            headers={"content-type": "application/json"},
        )
        if resp.status not in (200, 204):
            raise RuntimeError(f"PutBucketPolicy({bucket}) HTTP {resp.status}: {resp.text()}")

    def get_bucket_policy(self, bucket: str) -> dict[str, Any] | None:
        resp = self.request("GET", f"/{bucket}", query="policy=")
        if resp.status == 404:
            return None
        if resp.status != 200:
            raise RuntimeError(f"GetBucketPolicy({bucket}) HTTP {resp.status}: {resp.text()}")
        return resp.json()

    def put_bucket_lifecycle(self, bucket: str, rule_id: str, prefix: str, expire_days: int) -> None:
        xml_body = (
            '<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            f"<Rule><ID>{rule_id}</ID><Status>Enabled</Status>"
            f"<Filter><Prefix>{prefix}</Prefix></Filter>"
            f"<Expiration><Days>{expire_days}</Days></Expiration></Rule>"
            "</LifecycleConfiguration>"
        )
        resp = self.request(
            "PUT",
            f"/{bucket}",
            query="lifecycle=",
            body=xml_body,
            headers={"content-type": "application/xml"},
        )
        if resp.status not in (200, 204):
            raise RuntimeError(f"PutBucketLifecycle({bucket}) HTTP {resp.status}: {resp.text()}")

    def get_bucket_lifecycle(self, bucket: str) -> list[dict[str, Any]]:
        resp = self.request("GET", f"/{bucket}", query="lifecycle=")
        if resp.status == 404:
            return []
        if resp.status != 200:
            raise RuntimeError(f"GetBucketLifecycle({bucket}) HTTP {resp.status}: {resp.text()}")
        root = parse_xml_root(resp.body)
        rules: list[dict[str, Any]] = []
        for rule in root.findall("Rule"):
            rules.append(
                {
                    "id": rule.findtext("ID", ""),
                    "status": rule.findtext("Status", ""),
                    "prefix": rule.findtext(".//Prefix", ""),
                    "days": int(rule.findtext(".//Days", "0") or "0"),
                }
            )
        return rules

    # ---- RustFS Replication & Admin v3 Operations ----

    def admin_json(
        self,
        method: str,
        subpath: str,
        *,
        query: str = "",
        payload: Any = None,
    ) -> HttpResponse:
        body_str = "" if payload is None else (payload if isinstance(payload, str) else json.dumps(payload))
        return self.request(
            method,
            f"{ADMIN_PREFIX}/{subpath.lstrip('/')}",
            query=query,
            body=body_str,
            headers={"content-type": "application/json"},
        )

    def register_bucket_replication_target(
        self,
        source_bucket: str,
        target_endpoint: str,
        target_bucket: str,
        target_access_key: str,
        target_secret_key: str,
    ) -> str:
        _, host_hdr, _, is_tls = parse_endpoint(target_endpoint)
        payload = {
            "endpoint": host_hdr,
            "credentials": {"accessKey": target_access_key, "secretKey": target_secret_key},
            "targetbucket": target_bucket,
            "secure": is_tls,
            "skipTlsVerify": False,
            "type": "replication",
        }
        resp = self.admin_json("PUT", "set-remote-target", query=f"bucket={urllib.parse.quote(source_bucket, safe='')}", payload=payload)
        if resp.status != 200:
            raise RuntimeError(f"set-remote-target({source_bucket}) HTTP {resp.status}: {resp.text()}")
        parsed = resp.json()
        if isinstance(parsed, str):
            return parsed
        if isinstance(parsed, dict) and parsed.get("arn"):
            return str(parsed["arn"])
        if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
            return str(parsed[0].get("arn", ""))
        raise RuntimeError(f"Unexpected set-remote-target response: {resp.text()}")

    def put_bucket_replication_rule(
        self, bucket: str, target_arn: str, *, rule_id: str = "active-active-rule", role: str = ""
    ) -> None:
        xml_body = (
            '<ReplicationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            f"<Role>{xml_escape(role)}</Role>"
            f"<Rule><ID>{xml_escape(rule_id)}</ID><Priority>1</Priority><Status>Enabled</Status>"
            "<Filter><Prefix></Prefix></Filter>"
            "<DeleteMarkerReplication><Status>Enabled</Status></DeleteMarkerReplication>"
            "<ExistingObjectReplication><Status>Enabled</Status></ExistingObjectReplication>"
            f"<Destination><Bucket>{xml_escape(target_arn)}</Bucket></Destination>"
            "</Rule></ReplicationConfiguration>"
        )
        resp = self.request(
            "PUT",
            f"/{bucket}",
            query="replication=",
            body=xml_body,
            headers={"content-type": "application/xml"},
        )
        if resp.status not in (200, 204):
            raise RuntimeError(f"PutBucketReplication({bucket}) HTTP {resp.status}: {resp.text()}")

    def enable_site_replication(
        self,
        site_a_name: str,
        site_a_peer_endpoint: str,
        site_b_name: str,
        site_b_peer_endpoint: str,
        access_key: str,
        secret_key: str,
    ) -> None:
        info = self.admin_json("GET", "site-replication/info")
        if info.status == 200:
            data = info.json()
            if isinstance(data, dict) and data.get("enabled") is True:
                return
        payload = [
            {
                "name": site_a_name,
                "endpoints": site_a_peer_endpoint,
                "accessKey": access_key,
                "secretKey": secret_key,
                "skipTlsVerify": False,
                "caCertPem": "",
            },
            {
                "name": site_b_name,
                "endpoints": site_b_peer_endpoint,
                "accessKey": access_key,
                "secretKey": secret_key,
                "skipTlsVerify": False,
                "caCertPem": "",
            },
        ]
        resp = self.admin_json("PUT", "site-replication/add", query="replicateILMExpiry=false", payload=payload)
        if resp.status != 200:
            raise RuntimeError(f"site-replication/add HTTP {resp.status}: {resp.text()}")

    def add_iam_user(self, access_key: str, secret_key: str, *, status: str = "enabled") -> None:
        resp = self.admin_json(
            "PUT",
            "add-user",
            query=f"accessKey={urllib.parse.quote(access_key, safe='')}",
            payload={"secretKey": secret_key, "status": status},
        )
        if resp.status not in (200, 204):
            raise RuntimeError(f"add-user({access_key}) HTTP {resp.status}: {resp.text()}")

    def set_iam_user_status(self, access_key: str, status: str) -> None:
        resp = self.admin_json(
            "PUT",
            "set-user-status",
            query=f"accessKey={urllib.parse.quote(access_key, safe='')}&status={urllib.parse.quote(status, safe='')}",
        )
        if resp.status not in (200, 204):
            raise RuntimeError(f"set-user-status({access_key}, {status}) HTTP {resp.status}: {resp.text()}")

    def remove_iam_user(self, access_key: str) -> None:
        resp = self.admin_json("DELETE", "remove-user", query=f"accessKey={urllib.parse.quote(access_key, safe='')}")
        if resp.status not in (200, 204):
            raise RuntimeError(f"remove-user({access_key}) HTTP {resp.status}: {resp.text()}")

    def list_iam_users(self) -> dict[str, Any]:
        resp = self.admin_json("GET", "list-users")
        if resp.status != 200:
            raise RuntimeError(f"list-users HTTP {resp.status}: {resp.text()}")
        data = resp.json()
        return data if isinstance(data, dict) else {}

    def add_canned_policy(self, name: str, policy_doc: dict[str, Any]) -> None:
        resp = self.admin_json(
            "PUT",
            "add-canned-policy",
            query=f"name={urllib.parse.quote(name, safe='')}",
            payload=policy_doc,
        )
        if resp.status not in (200, 204):
            raise RuntimeError(f"add-canned-policy({name}) HTTP {resp.status}: {resp.text()}")

    def list_canned_policies(self) -> dict[str, Any]:
        resp = self.admin_json("GET", "list-canned-policies")
        if resp.status != 200:
            raise RuntimeError(f"list-canned-policies HTTP {resp.status}: {resp.text()}")
        data = resp.json()
        return data if isinstance(data, dict) else {}

    def attach_user_policies(self, user: str, policies: Sequence[str]) -> None:
        resp = self.admin_json(
            "POST",
            "idp/builtin/policy/attach",
            payload={"user": user, "policies": list(policies)},
        )
        if resp.status not in (200, 204):
            raise RuntimeError(f"policy/attach({user}) HTTP {resp.status}: {resp.text()}")


# ---------------------------------------------------------------------------
# Cluster Descriptors & Pluggable WAN / Node Chaos Controllers
# ---------------------------------------------------------------------------


@dataclass
class SiteCluster:
    site_id: str
    endpoints: list[str]
    access_key: str
    secret_key: str
    peer_dial_endpoint: str = ""

    def __post_init__(self) -> None:
        if not self.endpoints:
            raise ValueError(f"Site {self.site_id} requires at least 1 node endpoint")
        self.endpoints = [parse_endpoint(ep)[0] for ep in self.endpoints]
        if not self.peer_dial_endpoint:
            self.peer_dial_endpoint = self.endpoints[0]

    def node_clients(self, timeout_sec: float = 10.0) -> list[SigV4Client]:
        return [
            SigV4Client(ep, self.access_key, self.secret_key, timeout_sec=timeout_sec)
            for ep in self.endpoints
        ]

    def primary_client(self, timeout_sec: float = 10.0) -> SigV4Client:
        return SigV4Client(self.endpoints[0], self.access_key, self.secret_key, timeout_sec=timeout_sec)


class ChaosController(Protocol):
    """Pluggable cross-site WAN and per-node fault controller."""

    def partition_wan(self) -> None: ...
    def degrade_wan(self, *, latency_ms: int, jitter_ms: int, drop_rate: float) -> None: ...
    def heal_wan(self) -> None: ...
    def stop_site(self, site_id: str) -> None: ...
    def start_site(self, site_id: str) -> None: ...
    def stop_node(self, site_id: str, node_index: int) -> None: ...
    def start_node(self, site_id: str, node_index: int) -> None: ...
    def restart_node(self, site_id: str, node_index: int) -> None: ...


class WanTcpRelayGate:
    """Pure-stdlib L4 TCP proxy gate between Site A and Site B.

    Allows unprivileged cross-site network partition, latency/jitter injection,
    and probabilistic connection/packet drop on macOS and Linux without root/nftables.
    """

    def __init__(self, target_host: str, target_port: int, bind_host: str = "127.0.0.1") -> None:
        self.target_host = target_host
        self.target_port = target_port
        self.bind_host = bind_host
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind((bind_host, 0))
        self._listener.listen(128)
        self.port = int(self._listener.getsockname()[1])
        self._lock = threading.Lock()
        self._partitioned = False
        self._latency_ms = 0
        self._jitter_ms = 0
        self._drop_rate = 0.0
        self._closed = False
        self._active_sockets: set[socket.socket] = set()
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    @property
    def endpoint(self) -> str:
        return f"http://{self.bind_host}:{self.port}"

    def configure(
        self,
        *,
        partitioned: bool = False,
        latency_ms: int = 0,
        jitter_ms: int = 0,
        drop_rate: float = 0.0,
    ) -> None:
        with self._lock:
            self._partitioned = partitioned
            self._latency_ms = max(0, latency_ms)
            self._jitter_ms = max(0, jitter_ms)
            self._drop_rate = max(0.0, min(1.0, drop_rate))
            if partitioned:
                for sock in list(self._active_sockets):
                    with contextlib.suppress(OSError):
                        sock.shutdown(socket.SHUT_RDWR)
                    with contextlib.suppress(OSError):
                        sock.close()
                self._active_sockets.clear()

    def close(self) -> None:
        self._closed = True
        self.configure(partitioned=True)
        with contextlib.suppress(OSError):
            self._listener.close()

    def _accept_loop(self) -> None:
        while not self._closed:
            try:
                client_sock, _ = self._listener.accept()
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(client_sock,), daemon=True).start()

    def _snapshot_policy(self) -> tuple[bool, int, int, float]:
        with self._lock:
            return self._partitioned, self._latency_ms, self._jitter_ms, self._drop_rate

    def _handle_conn(self, client_sock: socket.socket) -> None:
        part, lat, jit, drop = self._snapshot_policy()
        if part or (drop > 0.0 and random.random() < drop):
            with contextlib.suppress(OSError):
                client_sock.close()
            return
        if lat > 0 or jit > 0:
            delay = max(0.0, (lat + random.uniform(-jit, jit)) / 1000.0)
            time.sleep(delay)
        try:
            upstream = socket.create_connection((self.target_host, self.target_port), timeout=5.0)
        except OSError:
            with contextlib.suppress(OSError):
                client_sock.close()
            return

        with self._lock:
            self._active_sockets.add(client_sock)
            self._active_sockets.add(upstream)
        try:
            sockets = [client_sock, upstream]
            while not self._closed:
                part_now, _, _, _ = self._snapshot_policy()
                if part_now:
                    break
                readable, _, _ = select.select(sockets, [], [], 0.25)
                for src in readable:
                    dst = upstream if src is client_sock else client_sock
                    chunk = src.recv(65536)
                    if not chunk:
                        return
                    dst.sendall(chunk)
        except OSError:
            pass
        finally:
            with self._lock:
                self._active_sockets.discard(client_sock)
                self._active_sockets.discard(upstream)
            with contextlib.suppress(OSError):
                client_sock.close()
            with contextlib.suppress(OSError):
                upstream.close()


class ExternalHookChaosController:
    """Chaos controller backed by WanTcpRelayGates and/or external shell fault hooks."""

    def __init__(
        self,
        site_a: SiteCluster,
        site_b: SiteCluster,
        *,
        gate_a_to_b: WanTcpRelayGate | None = None,
        gate_b_to_a: WanTcpRelayGate | None = None,
        fault_hook_cmd: str = "",
    ) -> None:
        self.site_a = site_a
        self.site_b = site_b
        self.gate_a_to_b = gate_a_to_b
        self.gate_b_to_a = gate_b_to_a
        self.fault_hook_cmd = fault_hook_cmd.strip()

    def _run_hook(self, action: str, extra_env: dict[str, str] | None = None) -> None:
        if not self.fault_hook_cmd:
            return
        env = dict(os.environ)
        env["CHAOS_ACTION"] = action
        env["SITE_A_ENDPOINTS"] = ",".join(self.site_a.endpoints)
        env["SITE_B_ENDPOINTS"] = ",".join(self.site_b.endpoints)
        if extra_env:
            env.update(extra_env)
        subprocess.run(
            self.fault_hook_cmd,
            shell=True,
            check=True,
            env=env,
            timeout=120,
        )

    def partition_wan(self) -> None:
        if self.gate_a_to_b:
            self.gate_a_to_b.configure(partitioned=True)
        if self.gate_b_to_a:
            self.gate_b_to_a.configure(partitioned=True)
        self._run_hook("partition-wan")

    def degrade_wan(self, *, latency_ms: int, jitter_ms: int, drop_rate: float) -> None:
        if self.gate_a_to_b:
            self.gate_a_to_b.configure(
                partitioned=False,
                latency_ms=latency_ms,
                jitter_ms=jitter_ms,
                drop_rate=drop_rate,
            )
        if self.gate_b_to_a:
            self.gate_b_to_a.configure(
                partitioned=False,
                latency_ms=latency_ms,
                jitter_ms=jitter_ms,
                drop_rate=drop_rate,
            )
        self._run_hook(
            "degrade-wan",
            {
                "CHAOS_LATENCY_MS": str(latency_ms),
                "CHAOS_JITTER_MS": str(jitter_ms),
                "CHAOS_DROP_RATE": str(drop_rate),
            },
        )

    def heal_wan(self) -> None:
        if self.gate_a_to_b:
            self.gate_a_to_b.configure(partitioned=False, latency_ms=0, jitter_ms=0, drop_rate=0.0)
        if self.gate_b_to_a:
            self.gate_b_to_a.configure(partitioned=False, latency_ms=0, jitter_ms=0, drop_rate=0.0)
        self._run_hook("heal-wan")

    def stop_site(self, site_id: str) -> None:
        if not self.fault_hook_cmd:
            raise RuntimeError(f"stop_site({site_id}) requires --rustfs-bin provisioning or --fault-hook-cmd")
        self._run_hook("stop-site", {"CHAOS_SITE": site_id})

    def start_site(self, site_id: str) -> None:
        if not self.fault_hook_cmd:
            raise RuntimeError(f"start_site({site_id}) requires --rustfs-bin provisioning or --fault-hook-cmd")
        self._run_hook("start-site", {"CHAOS_SITE": site_id})

    def stop_node(self, site_id: str, node_index: int) -> None:
        if not self.fault_hook_cmd:
            raise RuntimeError(f"stop_node({site_id}, {node_index}) requires --rustfs-bin provisioning or --fault-hook-cmd")
        self._run_hook("stop-node", {"CHAOS_SITE": site_id, "CHAOS_NODE_INDEX": str(node_index)})

    def start_node(self, site_id: str, node_index: int) -> None:
        if not self.fault_hook_cmd:
            raise RuntimeError(f"start_node({site_id}, {node_index}) requires --rustfs-bin provisioning or --fault-hook-cmd")
        self._run_hook("start-node", {"CHAOS_SITE": site_id, "CHAOS_NODE_INDEX": str(node_index)})

    def restart_node(self, site_id: str, node_index: int) -> None:
        if self.fault_hook_cmd:
            self._run_hook("restart-node", {"CHAOS_SITE": site_id, "CHAOS_NODE_INDEX": str(node_index)})
            return
        self.stop_node(site_id, node_index)
        self.start_node(site_id, node_index)


# ---------------------------------------------------------------------------
# Local & Docker Auto-Provisioners for Dual Multi-Node RustFS Clusters
# ---------------------------------------------------------------------------


def _allocate_free_ports(count: int, host: str = "127.0.0.1") -> list[int]:
    listeners: list[socket.socket] = []
    ports: list[int] = []
    try:
        for _ in range(count):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind((host, 0))
            listeners.append(sock)
            ports.append(int(sock.getsockname()[1]))
        return ports
    finally:
        for sock in listeners:
            with contextlib.suppress(OSError):
                sock.close()


def _stop_subprocess(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    with contextlib.suppress(ProcessLookupError, OSError):
        os.killpg(proc.pid, signal.SIGTERM)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError, OSError):
            os.killpg(proc.pid, signal.SIGKILL)
        with contextlib.suppress(Exception):
            proc.wait(timeout=5)


@dataclass
class _ManagedLocalNode:
    site_id: str
    node_index: int
    port: int
    root_dir: Path
    env: dict[str, str]
    binary: Path
    process: subprocess.Popen[bytes] | None = None


class LocalDualClusterProvisioner(ChaosController):
    """Auto-provisions two independent multi-node RustFS clusters on local ports."""

    def __init__(
        self,
        binary: Path,
        *,
        site_a_nodes: int = 4,
        site_b_nodes: int = 4,
        drives_per_node: int = 2,
        access_key: str = "rustfs@replchaos",
        secret_key: str = "rustfs@replchaos-secret",
        work_dir: Path | None = None,
    ) -> None:
        if not binary.is_file():
            raise FileNotFoundError(f"RustFS binary not found: {binary}")
        self.binary = binary.resolve()
        self.site_a_count = max(1, site_a_nodes)
        self.site_b_count = max(1, site_b_nodes)
        self.drives_per_node = max(1, drives_per_node)
        self.access_key = access_key
        self.secret_key = secret_key
        self._owns_workdir = work_dir is None
        self.work_dir = work_dir or Path(tempfile.mkdtemp(prefix="rustfs-dual-repl-"))
        self.nodes: dict[tuple[str, int], _ManagedLocalNode] = {}
        self.gate_a_to_b: WanTcpRelayGate | None = None
        self.gate_b_to_a: WanTcpRelayGate | None = None
        self.site_a: SiteCluster | None = None
        self.site_b: SiteCluster | None = None

    def start_all(self) -> tuple[SiteCluster, SiteCluster]:
        ports_a = _allocate_free_ports(self.site_a_count)
        ports_b = _allocate_free_ports(self.site_b_count)
        self._prepare_site("site-a", ports_a)
        self._prepare_site("site-b", ports_b)

        self.gate_a_to_b = WanTcpRelayGate("127.0.0.1", ports_b[0])
        self.gate_b_to_a = WanTcpRelayGate("127.0.0.1", ports_a[0])

        for idx in range(self.site_a_count):
            self._spawn_node("site-a", idx)
        for idx in range(self.site_b_count):
            self._spawn_node("site-b", idx)

        self._wait_site_ready("site-a", self.site_a_count)
        self._wait_site_ready("site-b", self.site_b_count)

        self.site_a = SiteCluster(
            site_id="site-a",
            endpoints=[f"http://127.0.0.1:{p}" for p in ports_a],
            access_key=self.access_key,
            secret_key=self.secret_key,
            peer_dial_endpoint=self.gate_b_to_a.endpoint,
        )
        self.site_b = SiteCluster(
            site_id="site-b",
            endpoints=[f"http://127.0.0.1:{p}" for p in ports_b],
            access_key=self.access_key,
            secret_key=self.secret_key,
            peer_dial_endpoint=self.gate_a_to_b.endpoint,
        )
        return self.site_a, self.site_b

    def _prepare_site(self, site_id: str, ports: list[int]) -> None:
        vol_tokens: list[str] = []
        site_root = self.work_dir / site_id
        for idx, port in enumerate(ports):
            nroot = site_root / f"node{idx}"
            (nroot / "logs").mkdir(parents=True, exist_ok=True)
            for d in range(1, self.drives_per_node + 1):
                ddir = nroot / f"data{d}"
                ddir.mkdir(parents=True, exist_ok=True)
                vol_tokens.append(f"http://127.0.0.1:{port}{ddir}")

        volumes_str = " ".join(vol_tokens)
        for idx, port in enumerate(ports):
            nroot = site_root / f"node{idx}"
            env = {
                "PATH": os.environ.get("PATH", os.defpath),
                "RUSTFS_ADDRESS": f"127.0.0.1:{port}",
                "RUSTFS_CONSOLE_ENABLE": "false",
                "RUSTFS_CONSOLE_ADDRESS": "127.0.0.1:0",
                "RUSTFS_VOLUMES": volumes_str,
                "RUSTFS_ACCESS_KEY": self.access_key,
                "RUSTFS_SECRET_KEY": self.secret_key,
                "RUSTFS_RPC_SECRET": f"{DEFAULT_RPC_SECRET}-{site_id}",
                "RUSTFS_SSE_S3_MASTER_KEY": DEFAULT_SSE_S3_MASTER_KEY,
                "RUSTFS_UNSAFE_BYPASS_DISK_CHECK": "true",
                "RUSTFS_REPLICATION_ALLOW_LOOPBACK_TARGET": "true",
                "RUSTFS_OBS_LOG_DIRECTORY": str(nroot / "logs"),
                "RUSTFS_OBS_LOGGER_LEVEL": "warn",
            }
            self.nodes[(site_id, idx)] = _ManagedLocalNode(
                site_id=site_id,
                node_index=idx,
                port=port,
                root_dir=nroot,
                env=env,
                binary=self.binary,
            )

    def _spawn_node(self, site_id: str, node_index: int) -> None:
        node = self.nodes[(site_id, node_index)]
        if node.process is not None and node.process.poll() is None:
            return
        log_path = node.root_dir / "server.log"
        with log_path.open("ab") as log_fp:
            node.process = subprocess.Popen(
                [str(node.binary), "server"],
                env=node.env,
                cwd=node.root_dir,
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=log_fp,
                stderr=log_fp,
            )

    def _wait_node_ready(self, site_id: str, node_index: int, timeout_sec: float = 60.0) -> None:
        node = self.nodes[(site_id, node_index)]
        client = SigV4Client(
            f"http://127.0.0.1:{node.port}",
            self.access_key,
            self.secret_key,
            timeout_sec=2.0,
        )
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            if node.process is not None and node.process.poll() is not None:
                raise RuntimeError(f"{site_id}[{node_index}] exited prematurely ({node.process.returncode})")
            if client.check_live():
                return
            time.sleep(0.2)
        raise RuntimeError(f"Timed out waiting for {site_id}[{node_index}] on port {node.port}")

    def _wait_site_ready(self, site_id: str, count: int) -> None:
        for idx in range(count):
            self._wait_node_ready(site_id, idx)

    def partition_wan(self) -> None:
        if self.gate_a_to_b:
            self.gate_a_to_b.configure(partitioned=True)
        if self.gate_b_to_a:
            self.gate_b_to_a.configure(partitioned=True)

    def degrade_wan(self, *, latency_ms: int, jitter_ms: int, drop_rate: float) -> None:
        if self.gate_a_to_b:
            self.gate_a_to_b.configure(partitioned=False, latency_ms=latency_ms, jitter_ms=jitter_ms, drop_rate=drop_rate)
        if self.gate_b_to_a:
            self.gate_b_to_a.configure(partitioned=False, latency_ms=latency_ms, jitter_ms=jitter_ms, drop_rate=drop_rate)

    def heal_wan(self) -> None:
        if self.gate_a_to_b:
            self.gate_a_to_b.configure(partitioned=False, latency_ms=0, jitter_ms=0, drop_rate=0.0)
        if self.gate_b_to_a:
            self.gate_b_to_a.configure(partitioned=False, latency_ms=0, jitter_ms=0, drop_rate=0.0)

    def stop_node(self, site_id: str, node_index: int) -> None:
        node = self.nodes[(site_id, node_index)]
        _stop_subprocess(node.process)
        node.process = None

    def start_node(self, site_id: str, node_index: int) -> None:
        self._spawn_node(site_id, node_index)
        self._wait_node_ready(site_id, node_index)

    def restart_node(self, site_id: str, node_index: int) -> None:
        self.stop_node(site_id, node_index)
        self.start_node(site_id, node_index)

    def stop_site(self, site_id: str) -> None:
        count = self.site_a_count if site_id == "site-a" else self.site_b_count
        for idx in range(count):
            self.stop_node(site_id, idx)

    def start_site(self, site_id: str) -> None:
        count = self.site_a_count if site_id == "site-a" else self.site_b_count
        for idx in range(count):
            self._spawn_node(site_id, idx)
        self._wait_site_ready(site_id, count)

    def close(self) -> None:
        if self.gate_a_to_b:
            self.gate_a_to_b.close()
        if self.gate_b_to_a:
            self.gate_b_to_a.close()
        for node in self.nodes.values():
            _stop_subprocess(node.process)
            node.process = None
        if self._owns_workdir:
            shutil.rmtree(self.work_dir, ignore_errors=True)


class DockerDualClusterProvisioner(ChaosController):
    """Auto-provisions two independent multi-node Docker RustFS clusters from --rustfs-bin."""

    def __init__(
        self,
        binary: Path,
        *,
        site_a_nodes: int = 3,
        site_b_nodes: int = 3,
        drives_per_node: int = 2,
        access_key: str = "rustfs@replchaos",
        secret_key: str = "rustfs@replchaos-secret",
        image: str = "debian:bookworm-slim",
    ) -> None:
        if not binary.is_file():
            raise FileNotFoundError(f"RustFS binary not found: {binary}")
        self.binary = binary.resolve()
        self.site_a_count = max(1, site_a_nodes)
        self.site_b_count = max(1, site_b_nodes)
        self.drives_per_node = max(1, drives_per_node)
        self.access_key = access_key
        self.secret_key = secret_key
        self.image = image
        self.prefix = f"rfs-chaos-{os.getpid()}"
        self.network = f"{self.prefix}-net"
        self.containers: dict[tuple[str, int], str] = {}
        self.host_ports: dict[tuple[str, int], int] = {}

    def _cname(self, site_id: str, idx: int) -> str:
        return f"{self.prefix}-{site_id}-n{idx + 1}"

    def start_all(self) -> tuple[SiteCluster, SiteCluster]:
        subprocess.run(["docker", "network", "create", self.network], check=True, stdout=subprocess.DEVNULL)
        ports_a = _allocate_free_ports(self.site_a_count)
        ports_b = _allocate_free_ports(self.site_b_count)
        self._launch_site("site-a", self.site_a_count, ports_a)
        self._launch_site("site-b", self.site_b_count, ports_b)
        site_a = SiteCluster(
            site_id="site-a",
            endpoints=[f"http://127.0.0.1:{p}" for p in ports_a],
            access_key=self.access_key,
            secret_key=self.secret_key,
            peer_dial_endpoint=f"http://{self._cname('site-a', 0)}:9000",
        )
        site_b = SiteCluster(
            site_id="site-b",
            endpoints=[f"http://127.0.0.1:{p}" for p in ports_b],
            access_key=self.access_key,
            secret_key=self.secret_key,
            peer_dial_endpoint=f"http://{self._cname('site-b', 0)}:9000",
        )
        return site_a, site_b

    def _launch_site(self, site_id: str, count: int, host_ports: list[int]) -> None:
        volumes_expr = (
            f"http://{self.prefix}-{site_id}-n{{1...{count}}}:9000/data/d{{1...{self.drives_per_node}}}"
            if count > 1
            else f"/data/d{{1...{self.drives_per_node}}}"
        )
        mkdir_cmd = " ".join(f"/data/d{d}" for d in range(1, self.drives_per_node + 1))
        for idx, hport in enumerate(host_ports):
            cname = self._cname(site_id, idx)
            self.containers[(site_id, idx)] = cname
            self.host_ports[(site_id, idx)] = hport
            subprocess.run(
                [
                    "docker",
                    "run",
                    "-d",
                    "--name",
                    cname,
                    "--hostname",
                    cname,
                    "--network",
                    self.network,
                    "--cap-add",
                    "NET_ADMIN",
                    "-p",
                    f"127.0.0.1:{hport}:9000",
                    "-v",
                    f"{self.binary}:/usr/local/bin/rustfs:ro",
                    "-e",
                    f"RUSTFS_ACCESS_KEY={self.access_key}",
                    "-e",
                    f"RUSTFS_SECRET_KEY={self.secret_key}",
                    "-e",
                    f"RUSTFS_RPC_SECRET={DEFAULT_RPC_SECRET}-{site_id}",
                    "-e",
                    f"RUSTFS_SSE_S3_MASTER_KEY={DEFAULT_SSE_S3_MASTER_KEY}",
                    "-e",
                    "RUSTFS_UNSAFE_BYPASS_DISK_CHECK=true",
                    "-e",
                    "RUSTFS_CONSOLE_ENABLE=false",
                    "-e",
                    "RUSTFS_ADDRESS=0.0.0.0:9000",
                    "-e",
                    f"RUSTFS_VOLUMES={volumes_expr}",
                    self.image,
                    "sh",
                    "-c",
                    f"mkdir -p {mkdir_cmd} && exec /usr/local/bin/rustfs server",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
            )
        for idx, hport in enumerate(host_ports):
            client = SigV4Client(f"http://127.0.0.1:{hport}", self.access_key, self.secret_key, timeout_sec=2.0)
            deadline = time.monotonic() + 60.0
            while time.monotonic() < deadline:
                if client.check_live():
                    break
                time.sleep(0.3)
            else:
                raise RuntimeError(f"Docker node {self._cname(site_id, idx)} failed readiness check")

    def partition_wan(self) -> None:
        for idx in range(self.site_a_count):
            ca = self.containers[("site-a", idx)]
            subprocess.run(["docker", "network", "disconnect", self.network, ca], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def degrade_wan(self, *, latency_ms: int, jitter_ms: int, drop_rate: float) -> None:
        loss_pct = max(0.0, min(100.0, drop_rate * 100.0))
        for idx in range(self.site_a_count):
            ca = self.containers[("site-a", idx)]
            subprocess.run(
                [
                    "docker",
                    "exec",
                    ca,
                    "tc",
                    "qdisc",
                    "replace",
                    "dev",
                    "eth0",
                    "root",
                    "netem",
                    "delay",
                    f"{latency_ms}ms",
                    f"{jitter_ms}ms",
                    "loss",
                    f"{loss_pct:.1f}%",
                ],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

    def heal_wan(self) -> None:
        for idx in range(self.site_a_count):
            ca = self.containers[("site-a", idx)]
            subprocess.run(["docker", "network", "connect", self.network, ca], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["docker", "exec", ca, "tc", "qdisc", "del", "dev", "eth0", "root"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def stop_node(self, site_id: str, node_index: int) -> None:
        subprocess.run(["docker", "stop", "-t", "2", self.containers[(site_id, node_index)]], check=True, stdout=subprocess.DEVNULL)

    def start_node(self, site_id: str, node_index: int) -> None:
        subprocess.run(["docker", "start", self.containers[(site_id, node_index)]], check=True, stdout=subprocess.DEVNULL)
        hport = self.host_ports[(site_id, node_index)]
        client = SigV4Client(f"http://127.0.0.1:{hport}", self.access_key, self.secret_key, timeout_sec=2.0)
        deadline = time.monotonic() + 60.0
        while time.monotonic() < deadline:
            if client.check_live():
                return
            time.sleep(0.3)
        raise RuntimeError(f"Docker node {self.containers[(site_id, node_index)]} failed to restart")

    def restart_node(self, site_id: str, node_index: int) -> None:
        self.stop_node(site_id, node_index)
        self.start_node(site_id, node_index)

    def stop_site(self, site_id: str) -> None:
        count = self.site_a_count if site_id == "site-a" else self.site_b_count
        for idx in range(count):
            self.stop_node(site_id, idx)

    def start_site(self, site_id: str) -> None:
        count = self.site_a_count if site_id == "site-a" else self.site_b_count
        for idx in range(count):
            self.start_node(site_id, idx)

    def close(self) -> None:
        for cname in self.containers.values():
            subprocess.run(["docker", "rm", "-f", cname], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["docker", "network", "rm", self.network], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


# ---------------------------------------------------------------------------
# Multi-Node Cross-Site Convergence & Invariant Verification Engine
# ---------------------------------------------------------------------------


@dataclass
class ChaosSuiteConfig:
    converge_timeout_sec: float = 90.0
    poll_interval_sec: float = 0.5
    stabilize_polls: int = 4
    stabilize_interval_sec: float = 0.25
    multipart_part1_bytes: int = MIN_MULTIPART_PART_BYTES
    multipart_part2_bytes: int = 512 * 1024
    wan_latency_ms: int = 90
    wan_jitter_ms: int = 40
    wan_drop_rate: float = 0.25
    request_timeout_sec: float = 12.0


@dataclass
class RecordedWrite:
    site_id: str
    key: str
    version_id: str
    sha256: str
    etag: str
    size: int
    metadata: dict[str, str] = field(default_factory=dict)
    ssec_key: bytes | None = None


@dataclass
class ScenarioResult:
    scenario_id: str
    name: str
    status: str  # "PASS" | "FAIL"
    failure_code: str = ""
    message: str = ""
    started_at: str = ""
    finished_at: str = ""
    duration_sec: float = 0.0
    metrics: dict[str, Any] = field(default_factory=dict)


def setup_bidirectional_bucket_replication(
    site_a: SiteCluster,
    site_b: SiteCluster,
    bucket: str,
    *,
    object_lock: bool = False,
    timeout_sec: float = 12.0,
) -> None:
    """Create matching versioned (or Object-Lock) buckets on Site A & Site B and wire active-active replication."""
    ca = site_a.primary_client(timeout_sec=timeout_sec)
    cb = site_b.primary_client(timeout_sec=timeout_sec)
    ca.ensure_versioned_bucket(bucket, object_lock=object_lock)
    cb.ensure_versioned_bucket(bucket, object_lock=object_lock)

    # Site A dials Site B via site_b.peer_dial_endpoint; Site B dials Site A via site_a.peer_dial_endpoint
    arn_a_to_b = ca.register_bucket_replication_target(
        bucket,
        site_b.peer_dial_endpoint,
        bucket,
        site_b.access_key,
        site_b.secret_key,
    )
    ca.put_bucket_replication_rule(bucket, arn_a_to_b, rule_id=f"{bucket}-a-to-b")

    arn_b_to_a = cb.register_bucket_replication_target(
        bucket,
        site_a.peer_dial_endpoint,
        bucket,
        site_a.access_key,
        site_a.secret_key,
    )
    cb.put_bucket_replication_rule(bucket, arn_b_to_a, rule_id=f"{bucket}-b-to-a")


def verify_all_nodes_converged(
    site_a: SiteCluster,
    site_b: SiteCluster,
    bucket: str,
    keys: Sequence[str],
    *,
    expected_preserved_writes: Sequence[RecordedWrite] = (),
    permanently_deleted_versions: set[tuple[str, str]] | None = None,
    ssec_keys_by_object: dict[str, bytes] | None = None,
    max_versions_per_key: int = 16,
    cfg: ChaosSuiteConfig,
) -> dict[str, Any]:
    """Assert 100% byte-for-byte SHA-256 + exact VersionId set convergence across ALL nodes of BOTH sites."""
    deleted_set = permanently_deleted_versions or set()
    ssec_map = ssec_keys_by_object or {}
    clients_a = site_a.node_clients(timeout_sec=cfg.request_timeout_sec)
    clients_b = site_b.node_clients(timeout_sec=cfg.request_timeout_sec)
    labeled_clients: list[tuple[str, SigV4Client]] = [
        *(("site-a", c) for c in clients_a),
        *(("site-b", c) for c in clients_b),
    ]

    preserved_by_kv: dict[tuple[str, str], RecordedWrite] = {
        (w.key, w.version_id): w
        for w in expected_preserved_writes
        if w.version_id and (w.key, w.version_id) not in deleted_set
    }

    deadline = time.monotonic() + cfg.converge_timeout_sec
    last_diag: dict[str, Any] = {}

    while time.monotonic() < deadline:
        try:
            listings_by_ep: dict[str, dict[str, list[dict[str, Any]]]] = {}
            loop_excess_key: tuple[str, int] | None = None

            for site_label, client in labeled_clients:
                listing = client.list_object_versions(bucket)
                listings_by_ep[f"{site_label}:{client.endpoint}"] = listing
                for k in keys:
                    k_total = sum(1 for v in listing["versions"] if v["key"] == k) + sum(
                        1 for d in listing["delete_markers"] if d["key"] == k
                    )
                    if k_total > max_versions_per_key:
                        loop_excess_key = (k, k_total)
                        break
                if loop_excess_key:
                    break

            if loop_excess_key is not None:
                raise ReplicationChaosFailure(
                    ERR_REPLICATION_LOOP,
                    f"Key {loop_excess_key[0]!r} exploded to {loop_excess_key[1]} versions "
                    f"(limit {max_versions_per_key}) indicating infinite REPLICA ping-pong loop",
                    {"key": loop_excess_key[0], "version_count": loop_excess_key[1]},
                )

            # Check VersionId set equality across all nodes of both sites for tracked keys
            tracked_set = set(keys)
            ver_sets: dict[str, set[tuple[str, str]]] = {}
            dm_sets: dict[str, set[tuple[str, str]]] = {}
            latest_by_ep: dict[str, dict[str, tuple[str, str]]] = {}

            for ep_label, listing in listings_by_ep.items():
                ver_sets[ep_label] = {
                    (v["key"], v["version_id"])
                    for v in listing["versions"]
                    if v["key"] in tracked_set
                }
                dm_sets[ep_label] = {
                    (d["key"], d["version_id"])
                    for d in listing["delete_markers"]
                    if d["key"] in tracked_set
                }
                ep_latest: dict[str, tuple[str, str]] = {}
                for v in listing["versions"]:
                    if v["key"] in tracked_set and v["is_latest"]:
                        ep_latest[v["key"]] = ("version", v["version_id"])
                for d in listing["delete_markers"]:
                    if d["key"] in tracked_set and d["is_latest"]:
                        ep_latest[d["key"]] = ("delete_marker", d["version_id"])
                latest_by_ep[ep_label] = ep_latest

            ref_ep = next(iter(listings_by_ep.keys()))
            ref_vers = ver_sets[ref_ep]
            ref_dms = dm_sets[ref_ep]
            ref_latest = latest_by_ep[ref_ep]

            sets_equal = all(v == ref_vers for v in ver_sets.values()) and all(
                d == ref_dms for d in dm_sets.values()
            )
            latest_equal = all(lat == ref_latest for lat in latest_by_ep.values())

            missing_preserved = [
                kv for kv in preserved_by_kv if kv not in ref_vers
            ]
            lingering_deleted = [
                kv for kv in deleted_set if kv in ref_vers or kv in ref_dms
            ]

            last_diag = {
                "sets_equal": sets_equal,
                "latest_equal": latest_equal,
                "missing_preserved": [list(x) for x in missing_preserved],
                "lingering_deleted": [list(x) for x in lingering_deleted],
                "latest_by_ep": {
                    ep: {k: list(val) for k, val in lm.items()}
                    for ep, lm in latest_by_ep.items()
                },
                "ver_counts_by_ep": {ep: len(vs) for ep, vs in ver_sets.items()},
            }

            if sets_equal and latest_equal and not missing_preserved and not lingering_deleted:
                # Stabilization window: verify zero ping-pong growth and identical GET across every node
                baseline_total = len(ref_vers) + len(ref_dms)
                for _ in range(cfg.stabilize_polls):
                    time.sleep(cfg.stabilize_interval_sec)
                    for site_label, client in labeled_clients:
                        probe = client.list_object_versions(bucket)
                        p_vers = {(v["key"], v["version_id"]) for v in probe["versions"] if v["key"] in tracked_set}
                        p_dms = {(d["key"], d["version_id"]) for d in probe["delete_markers"] if d["key"] in tracked_set}
                        if len(p_vers) + len(p_dms) > baseline_total:
                            raise ReplicationChaosFailure(
                                ERR_REPLICATION_LOOP,
                                f"Post-convergence version count continued growing on {site_label}:{client.endpoint} "
                                f"({baseline_total} -> {len(p_vers) + len(p_dms)})",
                                {"endpoint": client.endpoint},
                            )

                # Byte-for-byte SHA-256 verification of current winners across ALL M + N nodes
                winners: dict[str, dict[str, Any]] = {}
                for k in keys:
                    ssec = ssec_map.get(k)
                    observations: list[tuple[str, dict[str, Any]]] = []
                    for site_label, client in labeled_clients:
                        got = client.get_object(bucket, k, ssec_key=ssec)
                        observations.append((f"{site_label}:{client.endpoint}", got))

                    first_ep, first_obs = observations[0]
                    for ep_label, obs in observations[1:]:
                        if obs["found"] != first_obs["found"]:
                            raise ReplicationChaosFailure(
                                ERR_SPLIT_BRAIN,
                                f"Visibility split-brain on key {k!r}: {first_ep} found={first_obs['found']} "
                                f"vs {ep_label} found={obs['found']}",
                                {"key": k, "first": first_ep, "other": ep_label},
                            )
                        if first_obs["found"]:
                            if (
                                obs["sha256"] != first_obs["sha256"]
                                or obs["etag"] != first_obs["etag"]
                                or obs["version_id"] != first_obs["version_id"]
                            ):
                                raise ReplicationChaosFailure(
                                    ERR_SPLIT_BRAIN,
                                    f"Payload/winner split-brain on key {k!r}: {first_ep} "
                                    f"(vid={first_obs['version_id']}, sha={first_obs['sha256'][:12]}) != "
                                    f"{ep_label} (vid={obs['version_id']}, sha={obs['sha256'][:12]})",
                                    {"key": k},
                                )
                    winners[k] = {
                        "found": first_obs["found"],
                        "version_id": first_obs.get("version_id", ""),
                        "sha256": first_obs.get("sha256", ""),
                        "etag": first_obs.get("etag", ""),
                    }

                # Byte-for-byte SHA-256 verification of ALL preserved (including losing non-current) versions
                for (k, vid), expected_w in preserved_by_kv.items():
                    ssec = expected_w.ssec_key or ssec_map.get(k)
                    for site_label, client in labeled_clients:
                        ver_got = client.get_object(bucket, k, version_id=vid, ssec_key=ssec)
                        if not ver_got["found"]:
                            raise ReplicationChaosFailure(
                                ERR_LOST_NONCURRENT,
                                f"Preserved version ({k!r}, vid={vid!r}) unreadable on {site_label}:{client.endpoint}",
                                {"key": k, "version_id": vid, "endpoint": client.endpoint},
                            )
                        if ver_got["sha256"] != expected_w.sha256:
                            raise ReplicationChaosFailure(
                                ERR_DATA_CORRUPTION,
                                f"SHA-256 mismatch on ({k!r}, vid={vid!r}) at {site_label}:{client.endpoint}: "
                                f"expected {expected_w.sha256}, got {ver_got['sha256']}",
                                {"key": k, "version_id": vid, "endpoint": client.endpoint},
                            )

                return {
                    "nodes_verified": len(labeled_clients),
                    "converged_versions": len(ref_vers),
                    "converged_delete_markers": len(ref_dms),
                    "winners": winners,
                }

        except ReplicationChaosFailure:
            raise
        except Exception as exc:
            last_diag = {"transient_error": str(exc)}

        time.sleep(cfg.poll_interval_sec)

    # Classify exact root cause on deadline expiry so bug-injection tests get exact failure codes!
    latest_map = last_diag.get("latest_by_ep") or {}
    missing_pres = last_diag.get("missing_preserved") or []
    if latest_map:
        distinct_latest = {json.dumps(v, sort_keys=True) for v in latest_map.values()}
        if len(distinct_latest) > 1 and not missing_pres:
            raise ReplicationChaosFailure(
                ERR_SPLIT_BRAIN,
                f"Sites failed to agree on current winning versions before timeout: {last_diag}",
                last_diag,
            )
    if missing_pres:
        # Distinguish split-brain (where both sites kept only their own version or disagreed on winner)
        # vs silent overwrite loss of non-current versions when current winners already match
        if latest_map and len({json.dumps(v, sort_keys=True) for v in latest_map.values()}) > 1:
            raise ReplicationChaosFailure(
                ERR_SPLIT_BRAIN,
                f"Split-brain divergence across sites after heal: {last_diag}",
                last_diag,
            )
        raise ReplicationChaosFailure(
            ERR_LOST_NONCURRENT,
            f"Losing/concurrent versions missing from ListObjectVersions after convergence window: {missing_pres}",
            last_diag,
        )

    raise ReplicationChaosFailure(
        ERR_CONVERGENCE_TIMEOUT,
        f"Dual-cluster convergence timed out after {cfg.converge_timeout_sec}s: {last_diag}",
        last_diag,
    )


# ---------------------------------------------------------------------------
# The 5 Hardcore Distributed Multi-Cluster Replication Chaos Scenarios
# ---------------------------------------------------------------------------


def run_repl_chaos_01(
    site_a: SiteCluster,
    site_b: SiteCluster,
    chaos: ChaosController,
    cfg: ChaosSuiteConfig,
) -> dict[str, Any]:
    """REPL-CHAOS-01: Active-Active Same-Key Concurrent PUT vs PUT Under Cross-Site Partition."""
    bucket = f"repl-chaos-01-{int(time.time() * 1000) % 1000000}"
    setup_bidirectional_bucket_replication(site_a, site_b, bucket, timeout_sec=cfg.request_timeout_sec)

    keys = [f"conflict-key-{i}" for i in range(4)]
    recorded_writes: list[RecordedWrite] = []
    rec_lock = threading.Lock()

    # Seed baseline v0 on Site A and confirm baseline replication before partitioning WAN
    seed_client = site_a.primary_client(timeout_sec=cfg.request_timeout_sec)
    for k in keys:
        payload = deterministic_bytes(f"seed-{k}", 2048)
        res = seed_client.put_object(bucket, k, payload, metadata={"phase": "seed", "origin": "site-a"})
        recorded_writes.append(
            RecordedWrite(
                site_id="site-a",
                key=k,
                version_id=res["version_id"],
                sha256=res["sha256"],
                etag=res["etag"],
                size=res["size"],
                metadata=res["metadata"],
            )
        )

    verify_all_nodes_converged(
        site_a,
        site_b,
        bucket,
        keys,
        expected_preserved_writes=recorded_writes,
        cfg=cfg,
    )

    # Cut cross-site WAN network and drive concurrent conflicting PUTs to the SAME keys on both sites
    chaos.partition_wan()
    try:
        clients_a = site_a.node_clients(timeout_sec=cfg.request_timeout_sec)
        clients_b = site_b.node_clients(timeout_sec=cfg.request_timeout_sec)

        def _drive_site_write(site: SiteCluster, clients: list[SigV4Client], key: str, round_idx: int) -> None:
            node_client = clients[round_idx % len(clients)]
            payload = deterministic_bytes(
                f"{site.site_id}:{key}:round-{round_idx}",
                4096 + 512 * round_idx + (128 if site.site_id == "site-b" else 0),
            )
            meta = {
                "origin-site": site.site_id,
                "conflict-round": str(round_idx),
            }
            res = node_client.put_object(
                bucket,
                key,
                payload,
                metadata=meta,
                content_type="application/x-rustfs-conflict",
            )
            with rec_lock:
                recorded_writes.append(
                    RecordedWrite(
                        site_id=site.site_id,
                        key=key,
                        version_id=res["version_id"],
                        sha256=res["sha256"],
                        etag=res["etag"],
                        size=res["size"],
                        metadata=meta,
                    )
                )

        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = []
            for r_idx in range(2):
                for k in keys:
                    futs.append(pool.submit(_drive_site_write, site_a, clients_a, k, r_idx))
                    futs.append(pool.submit(_drive_site_write, site_b, clients_b, k, r_idx))
            for fut in as_completed(futs):
                fut.result()
    finally:
        chaos.heal_wan()

    summary = verify_all_nodes_converged(
        site_a,
        site_b,
        bucket,
        keys,
        expected_preserved_writes=recorded_writes,
        max_versions_per_key=12,
        cfg=cfg,
    )
    summary["total_concurrent_writes_verified"] = len(recorded_writes)
    return summary


def run_repl_chaos_02(
    site_a: SiteCluster,
    site_b: SiteCluster,
    chaos: ChaosController,
    cfg: ChaosSuiteConfig,
) -> dict[str, Any]:
    """REPL-CHAOS-02: Active-Active Same-Key PUT vs DELETE & Versioned Delete-Marker Conflict."""
    bucket = f"repl-chaos-02-{int(time.time() * 1000) % 1000000}"
    setup_bidirectional_bucket_replication(site_a, site_b, bucket, timeout_sec=cfg.request_timeout_sec)

    soft_keys = ["pvd-soft-0", "pvd-soft-1"]
    reverse_keys = ["pvd-rev-0", "pvd-rev-1"]
    perm_keys = ["pvd-perm-0", "pvd-perm-1"]
    all_keys = soft_keys + reverse_keys + perm_keys

    preserved_writes: list[RecordedWrite] = []
    seed_vids: dict[str, str] = {}
    permanently_deleted: set[tuple[str, str]] = set()

    ca = site_a.primary_client(timeout_sec=cfg.request_timeout_sec)
    cb = site_b.primary_client(timeout_sec=cfg.request_timeout_sec)

    for k in all_keys:
        res = ca.put_object(bucket, k, deterministic_bytes(f"base-{k}", 3072), metadata={"stage": "base"})
        seed_vids[k] = res["version_id"]
        preserved_writes.append(
            RecordedWrite(
                site_id="site-a",
                key=k,
                version_id=res["version_id"],
                sha256=res["sha256"],
                etag=res["etag"],
                size=res["size"],
            )
        )

    verify_all_nodes_converged(
        site_a,
        site_b,
        bucket,
        all_keys,
        expected_preserved_writes=preserved_writes,
        cfg=cfg,
    )

    chaos.partition_wan()
    try:
        with ThreadPoolExecutor(max_workers=6) as pool:
            futs = []
            # 1) PUT on Site A vs DeleteMarker on Site B
            for k in soft_keys:
                futs.append(
                    pool.submit(
                        ca.put_object,
                        bucket,
                        k,
                        deterministic_bytes(f"put-a-{k}", 4096),
                        metadata={"conflict": "put-vs-dm"},
                    )
                )
                futs.append(pool.submit(cb.delete_object, bucket, k))

            # 2) DeleteMarker on Site A vs PUT on Site B
            for k in reverse_keys:
                futs.append(pool.submit(ca.delete_object, bucket, k))
                futs.append(
                    pool.submit(
                        cb.put_object,
                        bucket,
                        k,
                        deterministic_bytes(f"put-b-{k}", 4096),
                        metadata={"conflict": "dm-vs-put"},
                    )
                )

            # 3) New PUT v2 on Site A vs targeted permanent DeleteObject(VersionId=seed_vid) on Site B
            for k in perm_keys:
                futs.append(
                    pool.submit(
                        ca.put_object,
                        bucket,
                        k,
                        deterministic_bytes(f"put-surviving-v2-{k}", 5120),
                        metadata={"conflict": "put-vs-ver-del"},
                    )
                )
                permanently_deleted.add((k, seed_vids[k]))
                futs.append(pool.submit(cb.delete_object, bucket, k, version_id=seed_vids[k]))

            for fut in as_completed(futs):
                out = fut.result()
                if isinstance(out, dict) and "sha256" in out and out.get("version_id"):
                    preserved_writes.append(
                        RecordedWrite(
                            site_id="concurrent",
                            key=out["key"],
                            version_id=out["version_id"],
                            sha256=out["sha256"],
                            etag=out["etag"],
                            size=out["size"],
                        )
                    )
    finally:
        chaos.heal_wan()

    summary = verify_all_nodes_converged(
        site_a,
        site_b,
        bucket,
        all_keys,
        expected_preserved_writes=preserved_writes,
        permanently_deleted_versions=permanently_deleted,
        max_versions_per_key=12,
        cfg=cfg,
    )
    # Perm keys had a fresh v2 PUT and only v1 permanently deleted -> current winner MUST be 200 OK!
    for k in perm_keys:
        if not summary["winners"][k]["found"]:
            raise ReplicationChaosFailure(
                ERR_SPLIT_BRAIN,
                f"Key {k!r} unexpectedly 404 after targeted DeleteObject(VersionId=v1) + concurrent PutObject(v2)",
                {"key": k, "winner": summary["winners"][k]},
            )
    return summary


def run_repl_chaos_03(
    site_a: SiteCluster,
    site_b: SiteCluster,
    chaos: ChaosController,
    cfg: ChaosSuiteConfig,
) -> dict[str, Any]:
    """REPL-CHAOS-03: Prolonged Site B Total Outage + Site A Leader Restart Backlog Durability."""
    bucket = f"repl-chaos-03-{int(time.time() * 1000) % 1000000}"
    setup_bidirectional_bucket_replication(
        site_a,
        site_b,
        bucket,
        object_lock=True,
        timeout_sec=cfg.request_timeout_sec,
    )

    # Take ENTIRE Site B cluster offline
    chaos.stop_site("site-b")
    for cb_node in site_b.node_clients(timeout_sec=1.5):
        if cb_node.check_live():
            raise RuntimeError(f"Site B node {cb_node.endpoint} still reachable after stop_site('site-b')")

    ssec_key = derived_ssec_key("chaos-03-ssec")
    ssec_keys_map: dict[str, bytes] = {"backlog-ssec": ssec_key}
    expected_writes: list[RecordedWrite] = []
    expected_tags = {"dr-tier": "p0-critical", "backlog": "survives-leader-restart"}
    retain_until = datetime.now(UTC) + timedelta(days=2)

    try:
        ca = site_a.primary_client(timeout_sec=cfg.request_timeout_sec)

        # 1. Standard objects
        for idx in range(2):
            k = f"backlog-std-{idx}"
            res = ca.put_object(bucket, k, deterministic_bytes(k, 8192), metadata={"kind": "standard"})
            expected_writes.append(
                RecordedWrite("site-a", k, res["version_id"], res["sha256"], res["etag"], res["size"])
            )

        # 2. >= 5 MiB Multipart upload
        mp_key = "backlog-multipart-5mib"
        p1 = deterministic_bytes("mp-part-1", max(MIN_MULTIPART_PART_BYTES, cfg.multipart_part1_bytes))
        p2 = deterministic_bytes("mp-part-2", cfg.multipart_part2_bytes)
        mp_res = ca.put_multipart_object(bucket, mp_key, [p1, p2])
        expected_writes.append(
            RecordedWrite("site-a", mp_key, mp_res["version_id"], mp_res["sha256"], mp_res["etag"], mp_res["size"])
        )

        # 3. Tagged object
        tag_key = "backlog-tagged"
        t_res = ca.put_object(bucket, tag_key, deterministic_bytes(tag_key, 4096))
        ca.put_object_tagging(bucket, tag_key, expected_tags, version_id=t_res["version_id"])
        expected_writes.append(
            RecordedWrite("site-a", tag_key, t_res["version_id"], t_res["sha256"], t_res["etag"], t_res["size"])
        )

        # 4. WORM Object-Lock GOVERNANCE + LegalHold objects
        worm_gov_key = "backlog-worm-governance"
        wg_res = ca.put_object(
            bucket,
            worm_gov_key,
            deterministic_bytes(worm_gov_key, 4096),
            lock_mode="GOVERNANCE",
            retain_until=retain_until,
        )
        expected_writes.append(
            RecordedWrite("site-a", worm_gov_key, wg_res["version_id"], wg_res["sha256"], wg_res["etag"], wg_res["size"])
        )

        worm_lh_key = "backlog-worm-legalhold"
        wlh_res = ca.put_object(
            bucket,
            worm_lh_key,
            deterministic_bytes(worm_lh_key, 4096),
            lock_mode="GOVERNANCE",
            retain_until=retain_until,
            legal_hold=True,
        )
        expected_writes.append(
            RecordedWrite("site-a", worm_lh_key, wlh_res["version_id"], wlh_res["sha256"], wlh_res["etag"], wlh_res["size"])
        )

        # 5. SSE-S3 & SSE-C encrypted objects
        sse_s3_key = "backlog-sse-s3"
        s3e_res = ca.put_object(
            bucket,
            sse_s3_key,
            deterministic_bytes(sse_s3_key, 6144),
            sse_mode="sse-s3",
        )
        expected_writes.append(
            RecordedWrite("site-a", sse_s3_key, s3e_res["version_id"], s3e_res["sha256"], s3e_res["etag"], s3e_res["size"])
        )

        ssec_obj_key = "backlog-ssec"
        ssec_res = ca.put_object(
            bucket,
            ssec_obj_key,
            deterministic_bytes(ssec_obj_key, 6144),
            sse_mode="sse-c",
            ssec_key=ssec_key,
        )
        expected_writes.append(
            RecordedWrite(
                "site-a",
                ssec_obj_key,
                ssec_res["version_id"],
                ssec_res["sha256"],
                ssec_res["etag"],
                ssec_res["size"],
                ssec_key=ssec_key,
            )
        )

        # Restart Site A leader node (node 0) WHILE Site B is still completely offline!
        chaos.restart_node("site-a", 0)
    finally:
        # Bring Site B back online so replication backlog drains
        chaos.start_site("site-b")

    all_keys = [w.key for w in expected_writes]
    try:
        summary = verify_all_nodes_converged(
            site_a,
            site_b,
            bucket,
            all_keys,
            expected_preserved_writes=expected_writes,
            ssec_keys_by_object=ssec_keys_map,
            cfg=cfg,
        )
    except ReplicationChaosFailure as exc:
        if exc.code in (ERR_LOST_NONCURRENT, ERR_CONVERGENCE_TIMEOUT, ERR_SPLIT_BRAIN):
            raise ReplicationChaosFailure(
                ERR_BACKLOG_LOST,
                f"Replication backlog did not drain cleanly after Site A leader restart + Site B recovery: {exc.message}",
                exc.details,
            ) from exc
        raise

    # Verify x-amz-replication-status (COMPLETED on Site A, REPLICA on Site B), tags, SSE, and WORM lock on Site B!
    deadline = time.monotonic() + cfg.converge_timeout_sec
    while True:
        head_a = site_a.primary_client(timeout_sec=cfg.request_timeout_sec).head_object(bucket, mp_key)
        head_b = site_b.primary_client(timeout_sec=cfg.request_timeout_sec).head_object(bucket, mp_key)
        if head_a.get("replication_status") == "COMPLETED" and head_b.get("replication_status") == "REPLICA":
            break
        if time.monotonic() >= deadline:
            raise ReplicationChaosFailure(
                ERR_BACKLOG_LOST,
                f"Replication status header mismatch on {mp_key!r}: "
                f"Site A={head_a.get('replication_status')!r} (want COMPLETED), "
                f"Site B={head_b.get('replication_status')!r} (want REPLICA)",
                {"site_a": head_a, "site_b": head_b},
            )
        time.sleep(cfg.poll_interval_sec)

    cb = site_b.primary_client(timeout_sec=cfg.request_timeout_sec)
    got_tags = cb.get_object_tagging(bucket, tag_key)
    if got_tags != expected_tags:
        raise ReplicationChaosFailure(
            ERR_DATA_CORRUPTION,
            f"Replicated tags mismatch on Site B: expected {expected_tags}, got {got_tags}",
        )

    sse_head_b = cb.head_object(bucket, sse_s3_key)
    if sse_head_b.get("sse") != "AES256":
        raise ReplicationChaosFailure(
            ERR_DATA_CORRUPTION,
            f"SSE-S3 encryption header lost on Site B replica: {sse_head_b}",
        )

    # WORM enforcement on Site B replica: non-bypass delete of GOVERNANCE version must return 403,
    # and even bypass delete of LegalHold=ON version must return 403!
    gov_del = cb.delete_object(bucket, worm_gov_key, version_id=wg_res["version_id"], expect_success=False)
    if gov_del["status"] != 403:
        raise ReplicationChaosFailure(
            ERR_WORM_BREACH,
            f"Site B failed to block non-bypass delete of replicated GOVERNANCE version (HTTP {gov_del['status']})",
        )
    lh_del = cb.delete_object(
        bucket,
        worm_lh_key,
        version_id=wlh_res["version_id"],
        bypass_governance=True,
        expect_success=False,
    )
    if lh_del["status"] != 403:
        raise ReplicationChaosFailure(
            ERR_WORM_BREACH,
            f"Site B failed to block bypass delete of replicated LegalHold=ON version (HTTP {lh_del['status']})",
        )

    summary["multipart_size_bytes"] = mp_res["size"]
    summary["replication_status_verified"] = True
    return summary


def run_repl_chaos_04(
    site_a: SiteCluster,
    site_b: SiteCluster,
    chaos: ChaosController,
    cfg: ChaosSuiteConfig,
) -> dict[str, Any]:
    """REPL-CHAOS-04: Degraded Quorum Source & Target + Flaky High-Latency WAN Link."""
    if len(site_a.endpoints) < 2 or len(site_b.endpoints) < 2:
        raise RuntimeError("REPL-CHAOS-04 requires multi-node clusters (>= 2 nodes per site)")

    bucket = f"repl-chaos-04-{int(time.time() * 1000) % 1000000}"
    setup_bidirectional_bucket_replication(site_a, site_b, bucket, timeout_sec=cfg.request_timeout_sec)

    faulted_a = len(site_a.endpoints) - 1
    faulted_b = len(site_b.endpoints) - 1
    recorded_writes: list[RecordedWrite] = []
    keys = [f"degraded-obj-{i}" for i in range(6)] + ["degraded-mp-0"]

    chaos.stop_node("site-a", faulted_a)
    chaos.stop_node("site-b", faulted_b)
    chaos.degrade_wan(
        latency_ms=cfg.wan_latency_ms,
        jitter_ms=cfg.wan_jitter_ms,
        drop_rate=cfg.wan_drop_rate,
    )
    try:
        surviving_a = [
            SigV4Client(ep, site_a.access_key, site_a.secret_key, timeout_sec=cfg.request_timeout_sec)
            for idx, ep in enumerate(site_a.endpoints)
            if idx != faulted_a
        ]
        surviving_b = [
            SigV4Client(ep, site_b.access_key, site_b.secret_key, timeout_sec=cfg.request_timeout_sec)
            for idx, ep in enumerate(site_b.endpoints)
            if idx != faulted_b
        ]

        for idx in range(6):
            k = f"degraded-obj-{idx}"
            target_clients = surviving_a if idx % 2 == 0 else surviving_b
            origin_site = "site-a" if idx % 2 == 0 else "site-b"
            client = target_clients[idx % len(target_clients)]
            payload = deterministic_bytes(f"degraded-{origin_site}-{idx}", 16384)
            res = client.put_object(bucket, k, payload, metadata={"degraded-quorum": "true"})
            recorded_writes.append(
                RecordedWrite(origin_site, k, res["version_id"], res["sha256"], res["etag"], res["size"])
            )

        mp_res = surviving_a[0].put_multipart_object(
            bucket,
            "degraded-mp-0",
            [
                deterministic_bytes("deg-mp-1", max(MIN_MULTIPART_PART_BYTES, cfg.multipart_part1_bytes)),
                deterministic_bytes("deg-mp-2", cfg.multipart_part2_bytes),
            ],
        )
        recorded_writes.append(
            RecordedWrite("site-a", "degraded-mp-0", mp_res["version_id"], mp_res["sha256"], mp_res["etag"], mp_res["size"])
        )
    finally:
        chaos.heal_wan()
        chaos.start_node("site-a", faulted_a)
        chaos.start_node("site-b", faulted_b)

    # Verify ALL nodes (including the rejoined faulted_a and faulted_b nodes!) serve bit-exact SHA-256
    summary = verify_all_nodes_converged(
        site_a,
        site_b,
        bucket,
        keys,
        expected_preserved_writes=recorded_writes,
        cfg=cfg,
    )
    summary["faulted_and_healed_nodes"] = {
        "site-a": site_a.endpoints[faulted_a],
        "site-b": site_b.endpoints[faulted_b],
    }
    return summary


def run_repl_chaos_05(
    site_a: SiteCluster,
    site_b: SiteCluster,
    chaos: ChaosController,
    cfg: ChaosSuiteConfig,
) -> dict[str, Any]:
    """REPL-CHAOS-05: Active-Active IAM / Bucket Policy / Lifecycle Config Sync Conflict & Revocation."""
    suffix = f"{int(time.time() * 1000) % 1000000}"
    bucket = f"repl-chaos-05-{suffix}"
    ca = site_a.primary_client(timeout_sec=cfg.request_timeout_sec)
    cb = site_b.primary_client(timeout_sec=cfg.request_timeout_sec)

    ca.enable_site_replication(
        "site-a",
        site_a.peer_dial_endpoint,
        "site-b",
        site_b.peer_dial_endpoint,
        site_a.access_key,
        site_a.secret_key,
    )
    ca.ensure_versioned_bucket(bucket)

    active_user = f"chaos-active-{suffix}"
    active_secret = f"active-secret-{suffix}-long"
    revoked_user = f"chaos-revoked-{suffix}"
    revoked_secret = f"revoked-secret-{suffix}-long"
    peer_user = f"chaos-peer-{suffix}"
    peer_secret = f"peer-secret-{suffix}-long"
    policy_name = f"chaos-policy-{suffix}"

    rw_policy_v1 = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ChaosRWv1",
                "Effect": "Allow",
                "Action": ["s3:*"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            }
        ],
    }
    ca.add_canned_policy(policy_name, rw_policy_v1)
    ca.add_iam_user(active_user, active_secret, status="enabled")
    ca.add_iam_user(revoked_user, revoked_secret, status="enabled")
    ca.attach_user_policies(active_user, [policy_name])
    ca.attach_user_policies(revoked_user, [policy_name])

    # Wait for initial IAM + bucket sync to Site B before partition
    deadline = time.monotonic() + cfg.converge_timeout_sec
    while time.monotonic() < deadline:
        users_b = cb.list_iam_users()
        if active_user in users_b and revoked_user in users_b:
            break
        time.sleep(cfg.poll_interval_sec)
    else:
        raise ReplicationChaosFailure(
            ERR_CONTROL_PLANE_DIVERGENCE,
            f"Initial IAM users did not replicate to Site B within {cfg.converge_timeout_sec}s",
        )

    # Confirm revoked_user initially works on Site B before revocation
    pre_revoked_b = cb.with_credentials(revoked_user, revoked_secret)
    pre_put = pre_revoked_b.put_object(bucket, "iam-precheck.txt", b"before-revocation")
    if not pre_put["sha256"]:
        raise RuntimeError("Pre-revocation PutObject failed unexpectedly")

    # Cut WAN and inject concurrent IAM / Bucket Policy / Lifecycle mutations + credential revocation!
    chaos.partition_wan()
    try:
        policy_a = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "SiteAPolicy",
                    "Effect": "Allow",
                    "Principal": {"AWS": ["*"]},
                    "Action": ["s3:GetObject"],
                    "Resource": [f"arn:aws:s3:::{bucket}/public-a/*"],
                }
            ],
        }
        policy_b = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "SiteBPolicy",
                    "Effect": "Allow",
                    "Principal": {"AWS": ["*"]},
                    "Action": ["s3:GetObject"],
                    "Resource": [f"arn:aws:s3:::{bucket}/public-b/*"],
                }
            ],
        }

        ca.put_bucket_policy(bucket, policy_a)
        ca.put_bucket_lifecycle(bucket, "lc-rule-site-a", "logs-a/", 7)
        # Revoke/remove `revoked_user` on Site A during partition!
        ca.set_iam_user_status(revoked_user, "disabled")
        ca.remove_iam_user(revoked_user)

        # Concurrently mutate bucket policy, lifecycle, and create peer_user on Site B!
        time.sleep(0.02)
        cb.put_bucket_policy(bucket, policy_b)
        cb.put_bucket_lifecycle(bucket, "lc-rule-site-b", "logs-b/", 14)
        cb.add_iam_user(peer_user, peer_secret, status="enabled")
        cb.attach_user_policies(peer_user, [policy_name])
    finally:
        chaos.heal_wan()

    # Poll until IAM, Bucket Policy, and Lifecycle converge across ALL nodes of BOTH sites
    clients_all = [
        *(("site-a", c) for c in site_a.node_clients(timeout_sec=cfg.request_timeout_sec)),
        *(("site-b", c) for c in site_b.node_clients(timeout_sec=cfg.request_timeout_sec)),
    ]

    deadline = time.monotonic() + cfg.converge_timeout_sec
    last_cp_state: dict[str, Any] = {}
    while time.monotonic() < deadline:
        users_a = ca.list_iam_users()
        users_b = cb.list_iam_users()
        pol_a = ca.get_bucket_policy(bucket)
        pol_b = cb.get_bucket_policy(bucket)
        lc_a = ca.get_bucket_lifecycle(bucket)
        lc_b = cb.get_bucket_lifecycle(bucket)

        revoked_gone_a = revoked_user not in users_a or users_a.get(revoked_user, {}).get("status") == "disabled"
        revoked_gone_b = revoked_user not in users_b or users_b.get(revoked_user, {}).get("status") == "disabled"
        peer_present_both = peer_user in users_a and peer_user in users_b
        policies_match = pol_a == pol_b and pol_a is not None
        lc_match = lc_a == lc_b and len(lc_a) > 0

        last_cp_state = {
            "revoked_gone_a": revoked_gone_a,
            "revoked_gone_b": revoked_gone_b,
            "peer_present_both": peer_present_both,
            "policies_match": policies_match,
            "lc_match": lc_match,
        }
        if revoked_gone_a and revoked_gone_b and peer_present_both and policies_match and lc_match:
            break
        time.sleep(cfg.poll_interval_sec)
    else:
        if not last_cp_state.get("revoked_gone_b", False):
            raise ReplicationChaosFailure(
                ERR_REVOKED_CRED_ACCEPTED,
                f"Revoked IAM user {revoked_user!r} remained active on Site B after heal: {last_cp_state}",
                last_cp_state,
            )
        raise ReplicationChaosFailure(
            ERR_CONTROL_PLANE_DIVERGENCE,
            f"IAM / BucketPolicy / Lifecycle failed to converge across Site A & Site B: {last_cp_state}",
            last_cp_state,
        )

    # Verify revoked user credentials are STRICTLY REJECTED (403) on EVERY node of Site A AND Site B!
    for site_label, node_client in clients_all:
        rev_client = node_client.with_credentials(revoked_user, revoked_secret)
        probe = rev_client.request("GET", f"/{bucket}/iam-precheck.txt")
        if probe.status != 403:
            raise ReplicationChaosFailure(
                ERR_REVOKED_CRED_ACCEPTED,
                f"Revoked user {revoked_user!r} was NOT rejected on {site_label}:{node_client.endpoint} "
                f"(got HTTP {probe.status}, expected 403)",
                {"site": site_label, "endpoint": node_client.endpoint, "status": probe.status},
            )

        # And verify newly synced peer_user succeeds on EVERY node of Site A AND Site B!
        peer_client = node_client.with_credentials(peer_user, peer_secret)
        ok_probe = peer_client.get_object(bucket, "iam-precheck.txt")
        if not ok_probe["found"] or ok_probe["body"] != b"before-revocation":
            raise ReplicationChaosFailure(
                ERR_CONTROL_PLANE_DIVERGENCE,
                f"Converged active user {peer_user!r} failed authorized read on {site_label}:{node_client.endpoint}",
                {"site": site_label, "endpoint": node_client.endpoint},
            )

    return {
        "nodes_verified": len(clients_all),
        "revoked_user_rejected_everywhere": True,
        "peer_user_authorized_everywhere": True,
        "converged_lifecycle_rules": len(lc_a),
    }


SCENARIO_RUNNERS: dict[str, tuple[str, Callable[[SiteCluster, SiteCluster, ChaosController, ChaosSuiteConfig], dict[str, Any]]]] = {
    SCENARIO_01: ("ActiveActiveConcurrentPutConflict", run_repl_chaos_01),
    SCENARIO_02: ("ActiveActivePutVsDeleteAndVersionDeleteConflict", run_repl_chaos_02),
    SCENARIO_03: ("ProlongedTargetOutageAndSourceLeaderRestartBacklog", run_repl_chaos_03),
    SCENARIO_04: ("DegradedQuorumAndFlakyHighLatencyWan", run_repl_chaos_04),
    SCENARIO_05: ("ActiveActiveIamPolicyLifecycleConflictAndRevocation", run_repl_chaos_05),
}


def execute_chaos_suite(
    site_a: SiteCluster,
    site_b: SiteCluster,
    chaos: ChaosController,
    *,
    scenarios: Sequence[str] = ALL_SCENARIOS,
    cfg: ChaosSuiteConfig | None = None,
) -> dict[str, Any]:
    """Execute selected multi-cluster replication chaos scenarios and return structured verdict."""
    suite_cfg = cfg or ChaosSuiteConfig()
    suite_started = utc_now_iso()
    t0 = time.monotonic()
    results: list[ScenarioResult] = []

    for sc_id in scenarios:
        if sc_id not in SCENARIO_RUNNERS:
            raise ValueError(f"Unknown scenario {sc_id!r}; valid: {', '.join(ALL_SCENARIOS)}")
        sc_name, runner = SCENARIO_RUNNERS[sc_id]
        sc_start_iso = utc_now_iso()
        sc_t0 = time.monotonic()
        try:
            metrics = runner(site_a, site_b, chaos, suite_cfg)
            results.append(
                ScenarioResult(
                    scenario_id=sc_id,
                    name=sc_name,
                    status="PASS",
                    message="All multi-node SHA-256, VersionId, and anti-split-brain invariants held",
                    started_at=sc_start_iso,
                    finished_at=utc_now_iso(),
                    duration_sec=round(time.monotonic() - sc_t0, 4),
                    metrics=metrics,
                )
            )
        except ReplicationChaosFailure as exc:
            results.append(
                ScenarioResult(
                    scenario_id=sc_id,
                    name=sc_name,
                    status="FAIL",
                    failure_code=exc.code,
                    message=exc.message,
                    started_at=sc_start_iso,
                    finished_at=utc_now_iso(),
                    duration_sec=round(time.monotonic() - sc_t0, 4),
                    metrics=exc.details,
                )
            )
        except Exception as exc:
            results.append(
                ScenarioResult(
                    scenario_id=sc_id,
                    name=sc_name,
                    status="FAIL",
                    failure_code="UNEXPECTED_RUNTIME_ERROR",
                    message=str(exc),
                    started_at=sc_start_iso,
                    finished_at=utc_now_iso(),
                    duration_sec=round(time.monotonic() - sc_t0, 4),
                )
            )

    passed = sum(1 for r in results if r.status == "PASS")
    failed = len(results) - passed
    verdict = "PASS" if failed == 0 and passed > 0 else "FAIL"
    secrets_to_scrub = [site_a.secret_key, site_b.secret_key]
    raw_report = {
        "suite": "multi-cluster-replication-chaos",
        "verdict": verdict,
        "started_at": suite_started,
        "finished_at": utc_now_iso(),
        "duration_sec": round(time.monotonic() - t0, 4),
        "topology": {
            "site_a_nodes": len(site_a.endpoints),
            "site_b_nodes": len(site_b.endpoints),
            "site_a_endpoints": site_a.endpoints,
            "site_b_endpoints": site_b.endpoints,
        },
        "summary": {
            "total": len(results),
            "passed": passed,
            "failed": failed,
        },
        "scenarios": [asdict(r) for r in results],
    }
    return redact_structure(raw_report, secrets_to_scrub)


def render_markdown_report(report: dict[str, Any]) -> str:
    lines = [
        "# RustFS Multi-Cluster Active-Active Replication Chaos Report",
        "",
        f"- **Verdict**: `{report['verdict']}`",
        f"- **Started**: `{report['started_at']}`",
        f"- **Finished**: `{report['finished_at']}`",
        f"- **Duration**: `{report['duration_sec']}s`",
        f"- **Topology**: Site A (`{report['topology']['site_a_nodes']}` nodes) <-> "
        f"Site B (`{report['topology']['site_b_nodes']}` nodes)",
        "",
        "## Scenario Results",
        "",
        "| ID | Scenario | Status | Failure Code | Duration (s) | Details |",
        "|---|---|---|---|---:|---|",
    ]
    for sc in report["scenarios"]:
        code = f"`{sc['failure_code']}`" if sc.get("failure_code") else "-"
        msg = str(sc.get("message", "")).replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| `{sc['scenario_id']}` | `{sc['name']}` | **{sc['status']}** | {code} | {sc['duration_sec']} | {msg} |"
        )
    lines.append("")
    return "\n".join(lines)


def _split_csv(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="RustFS Dual Multi-Node Cluster Active-Active Replication & WAN Chaos Verifier"
    )
    p.add_argument(
        "--site-a-endpoints",
        default="",
        help="Comma-separated HTTP(S) S3 endpoints for Site A nodes (e.g. http://a1:9000,http://a2:9000,http://a3:9000,http://a4:9000)",
    )
    p.add_argument(
        "--site-b-endpoints",
        default="",
        help="Comma-separated HTTP(S) S3 endpoints for Site B nodes (e.g. http://b1:9000,http://b2:9000,http://b3:9000,http://b4:9000)",
    )
    p.add_argument(
        "--rustfs-bin",
        default="",
        help="Path to rustfs binary to auto-provision two independent multi-node clusters when endpoints are omitted",
    )
    p.add_argument(
        "--provision-mode",
        choices=("local", "docker"),
        default="local",
        help="Auto-provisioning backend when --rustfs-bin is supplied (default: local)",
    )
    p.add_argument("--site-a-nodes", type=int, default=4, help="Node count for auto-provisioned Site A (default: 4)")
    p.add_argument("--site-b-nodes", type=int, default=4, help="Node count for auto-provisioned Site B (default: 4)")
    p.add_argument("--drives-per-node", type=int, default=2, help="Drives per node when auto-provisioning (default: 2)")
    p.add_argument(
        "--access-key",
        default=os.environ.get("RUSTFS_ACCESS_KEY", "rustfs@test"),
        help="Root S3/Admin access key (defaults to $RUSTFS_ACCESS_KEY)",
    )
    p.add_argument(
        "--secret-key",
        default=os.environ.get("RUSTFS_SECRET_KEY", "rustfs@test"),
        help="Root S3/Admin secret key (defaults to $RUSTFS_SECRET_KEY)",
    )
    p.add_argument(
        "--fault-hook-cmd",
        default="",
        help="Optional shell command invoked for WAN/node chaos on external clusters (receives CHAOS_ACTION env)",
    )
    p.add_argument(
        "--use-proxy-gate",
        action="store_true",
        help="Interpose local TCP WanTcpRelayGate proxies between external Site A and Site B for rootless WAN fault injection",
    )
    p.add_argument(
        "--scenarios",
        default=",".join(ALL_SCENARIOS),
        help=f"Comma-separated scenario IDs to run (default: {','.join(ALL_SCENARIOS)})",
    )
    p.add_argument("--converge-timeout-sec", type=float, default=90.0, help="Convergence timeout in seconds (default: 90)")
    p.add_argument("--output-dir", default="", help="Optional directory to write JSON verdict & Markdown report")
    p.add_argument("--dry-run", action="store_true", help="Validate CLI configuration and print execution plan without mutating clusters")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    scenarios = _split_csv(args.scenarios)
    for sc in scenarios:
        if sc not in SCENARIO_RUNNERS:
            print(f"ERROR: unknown scenario {sc!r}; choose from {', '.join(ALL_SCENARIOS)}", file=sys.stderr)
            return 64

    site_a_eps = _split_csv(args.site_a_endpoints)
    site_b_eps = _split_csv(args.site_b_endpoints)

    if args.dry_run:
        plan = {
            "mode": "external" if (site_a_eps and site_b_eps) else f"auto-{args.provision_mode}",
            "site_a_endpoints": site_a_eps,
            "site_b_endpoints": site_b_eps,
            "rustfs_bin": args.rustfs_bin,
            "scenarios": scenarios,
            "converge_timeout_sec": args.converge_timeout_sec,
        }
        print(json.dumps(plan, indent=2))
        return 0

    cfg = ChaosSuiteConfig(converge_timeout_sec=args.converge_timeout_sec)
    provisioner: LocalDualClusterProvisioner | DockerDualClusterProvisioner | None = None
    gate_ab: WanTcpRelayGate | None = None
    gate_ba: WanTcpRelayGate | None = None

    try:
        if site_a_eps and site_b_eps:
            if args.use_proxy_gate:
                _, _, port_a, _ = parse_endpoint(site_a_eps[0])
                host_a = urllib.parse.urlsplit(parse_endpoint(site_a_eps[0])[0]).hostname or "127.0.0.1"
                _, _, port_b, _ = parse_endpoint(site_b_eps[0])
                host_b = urllib.parse.urlsplit(parse_endpoint(site_b_eps[0])[0]).hostname or "127.0.0.1"
                gate_ab = WanTcpRelayGate(host_b, port_b)
                gate_ba = WanTcpRelayGate(host_a, port_a)
            site_a = SiteCluster(
                site_id="site-a",
                endpoints=site_a_eps,
                access_key=args.access_key,
                secret_key=args.secret_key,
                peer_dial_endpoint=gate_ba.endpoint if gate_ba else site_a_eps[0],
            )
            site_b = SiteCluster(
                site_id="site-b",
                endpoints=site_b_eps,
                access_key=args.access_key,
                secret_key=args.secret_key,
                peer_dial_endpoint=gate_ab.endpoint if gate_ab else site_b_eps[0],
            )
            chaos: ChaosController = ExternalHookChaosController(
                site_a,
                site_b,
                gate_a_to_b=gate_ab,
                gate_b_to_a=gate_ba,
                fault_hook_cmd=args.fault_hook_cmd,
            )
        elif args.rustfs_bin:
            bin_path = Path(args.rustfs_bin)
            if args.provision_mode == "docker":
                provisioner = DockerDualClusterProvisioner(
                    bin_path,
                    site_a_nodes=args.site_a_nodes,
                    site_b_nodes=args.site_b_nodes,
                    drives_per_node=args.drives_per_node,
                    access_key=args.access_key,
                    secret_key=args.secret_key,
                )
            else:
                provisioner = LocalDualClusterProvisioner(
                    bin_path,
                    site_a_nodes=args.site_a_nodes,
                    site_b_nodes=args.site_b_nodes,
                    drives_per_node=args.drives_per_node,
                    access_key=args.access_key,
                    secret_key=args.secret_key,
                )
            site_a, site_b = provisioner.start_all()
            chaos = provisioner
        else:
            print(
                "ERROR: supply either (--site-a-endpoints and --site-b-endpoints) or --rustfs-bin",
                file=sys.stderr,
            )
            return 64

        report = execute_chaos_suite(site_a, site_b, chaos, scenarios=scenarios, cfg=cfg)
        md_text = render_markdown_report(report)

        if args.output_dir:
            out_dir = Path(args.output_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "multi-cluster-replication-verdict.json").write_text(
                json.dumps(report, indent=2) + "\n",
                encoding="utf-8",
            )
            (out_dir / "multi-cluster-replication-report.md").write_text(md_text, encoding="utf-8")

        print(md_text)
        return 0 if report["verdict"] == "PASS" else 1
    finally:
        if gate_ab:
            gate_ab.close()
        if gate_ba:
            gate_ba.close()
        if provisioner:
            provisioner.close()


if __name__ == "__main__":
    sys.exit(main())
