#!/usr/bin/env python3
"""Zero-Downtime Rolling Mixed-Version Upgrade, Mid-Upgrade Crash & Downgrade Rollback Engine.

Supports:
  1. Multi-node SSH systemd clusters (`--cluster-mode ssh`, e.g. `vm000..vm003`)
  2. Local 4-node multi-process clusters (`--local-old-bin` / `--local-new-bin`)
  3. Pluggable `ClusterController` for deterministic in-process 4-node simulation

Cases verified and emitted:
  - UPG-501: Rolling upgrade 50/50 mixed-version cluster health & continuous HA availability
  - UPG-502: 50/50 mixed-version cross-node Multipart Upload, PeerDisk & RemoteLocker CAS RPCs
  - UPG-503: Abrupt SIGKILL crash during remaining rolling upgrade & 100% NEW full state integrity
  - UPG-504: NEW-era cohort seeding & live reverse rolling downgrade (NEW -> OLD)
  - UPG-505: Post-rollback 100% OLD SHA-256 integrity, WORM, SSE, control-plane & fresh CRUD

Compatible with Python 3.9+ using only the Python standard library (with optional `boto3` backend).
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
import datetime
import hashlib
import hmac
import http.client
import json
import math
import os
from pathlib import Path
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import urllib.parse
import xml.etree.ElementTree as ET

try:
    from . import upgrade_evidence
except ImportError:
    import upgrade_evidence  # type: ignore[no-redef]


UTC = datetime.timezone.utc
UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD"
S3_NS = "http://s3.amazonaws.com/doc/2006-03-01/"
ADMIN_PREFIX = "/rustfs/admin/v3"

KIB = 1024
MIB = 1024 * 1024
MPU_PART1_BYTES = 5 * MIB
MPU_TAIL_BYTES = 256 * KIB
WORM_RETAIN_UNTIL = "2099-01-01T00:00:00Z"


class RollingUpgradeError(Exception):
    """Structured rolling upgrade or rollback failure with an explicit failure code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.detail = message


class NoResponseError(RollingUpgradeError):
    """Transport-level connection or read failure before an HTTP status was received."""

    def __init__(self, message: str) -> None:
        super().__init__("TRANSPORT_UNREACHABLE", message)


class StartupRefusedError(RollingUpgradeError):
    """Node process refused startup cleanly (used to verify fail-closed incompatible downgrades)."""

    def __init__(self, message: str) -> None:
        super().__init__("STARTUP_REFUSED_FAIL_CLOSED", message)


# ---------------------------------------------------------------------------
# Deterministic payloads & cryptographic helpers
# ---------------------------------------------------------------------------


def deterministic_bytes(seed: str, size: int) -> bytes:
    """Generate deterministic incompressible bytes from `seed` of exact length `size`."""
    if size <= 0:
        return b""
    block = hashlib.sha256(f"rustfs-rolling-ha-stream:{seed}".encode("utf-8")).digest()
    # Expand fast in 32-byte blocks up to 4 KiB pattern, then tile with block counter XORs
    # so 5 MiB parts take <2ms in pure Python while staying non-trivial and deterministic.
    stride_chunks = [
        hashlib.sha256(block + idx.to_bytes(4, "little")).digest()
        for idx in range(128)
    ]
    stride = b"".join(stride_chunks)  # 4096 bytes
    out = bytearray()
    epoch = 0
    while len(out) < size:
        header = hashlib.md5(block + epoch.to_bytes(4, "little")).digest()
        take = min(size - len(out), len(stride))
        if take >= 16:
            out.extend(header)
            out.extend(stride[16:take])
        else:
            out.extend(header[:take])
        epoch += 1
    return bytes(out)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def md5_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.md5(data).digest()).decode("ascii")


def derive_ssec_headers(label: str) -> dict[str, str]:
    raw_key = hashlib.sha256(f"rustfs-rolling-ssec-key:{label}".encode("utf-8")).digest()
    return {
        "x-amz-server-side-encryption-customer-algorithm": "AES256",
        "x-amz-server-side-encryption-customer-key": base64.b64encode(raw_key).decode("ascii"),
        "x-amz-server-side-encryption-customer-key-md5": md5_b64(raw_key),
    }


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_s3_error(body: bytes) -> tuple[str, str]:
    if not body:
        return "", ""
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return "", ""
    if _local_tag(root.tag) != "Error":
        return "", ""
    code = ""
    msg = ""
    for child in root:
        t = _local_tag(child.tag)
        if t == "Code" and child.text:
            code = child.text.strip()
        elif t == "Message" and child.text:
            msg = child.text.strip()
    return code, msg


# ---------------------------------------------------------------------------
# Pure-stdlib SigV4 S3 & RustFS Admin v3 Client (with optional boto3 mode)
# ---------------------------------------------------------------------------


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _uri_encode(value: str, encode_slash: bool = True) -> str:
    safe = "-._~" if encode_slash else "/-._~"
    return urllib.parse.quote(value, safe=safe)


def _canonical_query(query: str) -> str:
    if not query:
        return ""
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    encoded = [(_uri_encode(k, True), _uri_encode(v, True)) for k, v in pairs]
    encoded.sort()
    return "&".join(f"{k}={v}" for k, v in encoded)


def sign_sigv4_headers(
    method: str,
    host: str,
    path: str,
    query: str,
    headers: dict[str, str] | None,
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
    service: str = "s3",
    payload_hash: str = UNSIGNED_PAYLOAD,
    now: datetime.datetime | None = None,
) -> dict[str, str]:
    ts = now or datetime.datetime.now(UTC)
    amz_date = ts.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = ts.strftime("%Y%m%d")
    signed: dict[str, str] = {
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if headers:
        for k, v in headers.items():
            signed[k.lower()] = str(v)
    sorted_names = sorted(signed.keys())
    signed_headers_str = ";".join(sorted_names)
    canonical_headers = "".join(
        f"{name}:{' '.join(signed[name].split())}\n" for name in sorted_names
    )
    canonical_req = "\n".join([
        method.upper(),
        _uri_encode(path, encode_slash=False),
        _canonical_query(query),
        canonical_headers,
        signed_headers_str,
        payload_hash,
    ])
    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        scope,
        sha256_hex(canonical_req.encode("utf-8")),
    ])
    k_date = _hmac_sha256(f"AWS4{secret_key}".encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    signed["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
        f"SignedHeaders={signed_headers_str}, Signature={signature}"
    )
    return signed


class S3NodeClient:
    """Direct SigV4 HTTP/S3 + RustFS Admin v3 client bound to one node endpoint."""

    def __init__(
        self,
        endpoint: str,
        access_key: str,
        secret_key: str,
        region: str = "us-east-1",
        timeout: float = 15.0,
        backend: str = "stdlib",
    ) -> None:
        parsed = urllib.parse.urlsplit(endpoint)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"invalid node endpoint: {endpoint!r}")
        self.endpoint = f"{parsed.scheme}://{parsed.netloc}"
        self.scheme = parsed.scheme
        self.netloc = parsed.netloc
        self.access_key = access_key
        self.secret_key = secret_key
        self.region = region
        self.timeout = timeout
        self.backend = backend
        self._boto_client: Any = None
        if backend in ("boto3", "auto"):
            try:
                import boto3  # type: ignore[import-not-found]
                from botocore.config import Config  # type: ignore[import-not-found]

                self._boto_client = boto3.client(
                    "s3",
                    endpoint_url=self.endpoint,
                    region_name=self.region,
                    aws_access_key_id=self.access_key,
                    aws_secret_access_key=self.secret_key,
                    config=Config(
                        s3={"addressing_style": "path"},
                        proxies={},
                        connect_timeout=min(5.0, timeout),
                        read_timeout=timeout,
                        retries={"total_max_attempts": 1},
                    ),
                )
            except ImportError:
                if backend == "boto3":
                    raise RuntimeError("boto3 requested via --s3-backend boto3, but boto3 is not installed")

    def raw_request(
        self,
        method: str,
        path: str,
        query: str = "",
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        signed: bool = True,
        timeout: float | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        req_headers: dict[str, str] = {}
        if headers:
            req_headers.update(headers)
        if body is not None and "content-length" not in {k.lower() for k in req_headers}:
            req_headers["Content-Length"] = str(len(body))
        if signed:
            wire_headers = sign_sigv4_headers(
                method=method,
                host=self.netloc,
                path=path,
                query=query,
                headers=req_headers,
                access_key=self.access_key,
                secret_key=self.secret_key,
                region=self.region,
            )
            send_headers = {k: v for k, v in wire_headers.items() if k != "host"}
            send_headers["Host"] = self.netloc
        else:
            send_headers = {"Host": self.netloc, **req_headers}

        canon_q = _canonical_query(query) if signed else query
        wire_url = _uri_encode(path, encode_slash=False) + (f"?{canon_q}" if canon_q else "")
        conn_cls = http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(self.netloc, timeout=timeout or self.timeout)
        try:
            conn.request(method.upper(), wire_url, body=body, headers=send_headers)
            resp = conn.getresponse()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            raw = resp.read()
            return resp.status, resp_headers, raw
        except (OSError, http.client.HTTPException) as exc:
            raise NoResponseError(f"{method} {self.endpoint}{path}: {exc}") from exc
        finally:
            conn.close()

    # ---- Health & Admin v3 ----

    def health_ready(self, timeout: float = 3.0) -> tuple[int, str]:
        for path in ("/minio/health/ready", "/health/ready"):
            status, _, raw = self.raw_request("GET", path, signed=False, timeout=timeout)
            if status == 200:
                return status, raw.decode("utf-8", errors="replace")
        return status, raw.decode("utf-8", errors="replace")

    def health_cluster(self, timeout: float = 3.0) -> tuple[int, dict[str, Any]]:
        status, _, raw = self.raw_request("GET", "/minio/health/cluster", signed=False, timeout=timeout)
        doc: dict[str, Any] = {}
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8", errors="replace"))
                if isinstance(parsed, dict):
                    doc = parsed
            except ValueError:
                doc = {"raw": raw.decode("utf-8", errors="replace")}
        return status, doc

    def admin_request(
        self,
        method: str,
        subpath: str,
        query: str = "",
        payload: dict[str, Any] | None = None,
    ) -> tuple[int, Any]:
        raw_body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if raw_body is not None else None
        path = f"{ADMIN_PREFIX}/{subpath.lstrip('/')}"
        status, _, raw = self.raw_request(method, path, query=query, body=raw_body, headers=headers, signed=True)
        if not raw:
            return status, None
        try:
            return status, json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            return status, raw.decode("utf-8", errors="replace")

    # ---- Bucket & Control-Plane Operations ----

    def create_bucket(self, bucket: str, object_lock: bool = False) -> int:
        headers: dict[str, str] = {}
        if object_lock:
            headers["x-amz-bucket-object-lock-enabled"] = "true"
        status, _, raw = self.raw_request("PUT", f"/{bucket}", body=b"", headers=headers)
        if status not in (200, 409):
            code, msg = parse_s3_error(raw)
            if code != "BucketAlreadyOwnedByYou":
                raise RollingUpgradeError(
                    "BUCKET_CREATE_FAILED",
                    f"create_bucket({bucket}) -> HTTP {status} ({code}: {msg})",
                )
        return status

    def put_bucket_versioning(self, bucket: str, enabled: bool = True) -> None:
        state_str = "Enabled" if enabled else "Suspended"
        xml_body = (
            f'<VersioningConfiguration xmlns="{S3_NS}">'
            f"<Status>{state_str}</Status>"
            f"</VersioningConfiguration>"
        ).encode("utf-8")
        status, _, raw = self.raw_request(
            "PUT",
            f"/{bucket}",
            query="versioning=",
            body=xml_body,
            headers={"Content-Type": "application/xml"},
        )
        if status != 200:
            code, msg = parse_s3_error(raw)
            raise RollingUpgradeError("VERSIONING_CONFIG_FAILED", f"HTTP {status} ({code}: {msg})")

    def put_bucket_policy(self, bucket: str, policy: dict[str, Any]) -> None:
        body = json.dumps(policy, separators=(",", ":")).encode("utf-8")
        status, _, raw = self.raw_request(
            "PUT",
            f"/{bucket}",
            query="policy=",
            body=body,
            headers={"Content-Type": "application/json"},
        )
        if status not in (200, 204):
            code, msg = parse_s3_error(raw)
            raise RollingUpgradeError("BUCKET_POLICY_PUT_FAILED", f"HTTP {status} ({code}: {msg})")

    def get_bucket_policy(self, bucket: str) -> dict[str, Any]:
        status, _, raw = self.raw_request("GET", f"/{bucket}", query="policy=")
        if status != 200:
            code, msg = parse_s3_error(raw)
            raise RollingUpgradeError("P0_CONTROL_PLANE_LOST", f"get_bucket_policy({bucket}) -> HTTP {status} ({code}: {msg})")
        try:
            doc = json.loads(raw.decode("utf-8"))
            if not isinstance(doc, dict):
                raise ValueError("policy JSON not an object")
            return doc
        except ValueError as exc:
            raise RollingUpgradeError("P0_CONTROL_PLANE_LOST", f"invalid bucket policy JSON: {exc}") from exc

    @staticmethod
    def _encode_tagging_xml(tags: dict[str, str]) -> bytes:
        tag_items = "".join(
            f"<Tag><Key>{k}</Key><Value>{v}</Value></Tag>" for k, v in sorted(tags.items())
        )
        return f'<Tagging xmlns="{S3_NS}"><TagSet>{tag_items}</TagSet></Tagging>'.encode("utf-8")

    @staticmethod
    def _decode_tagging_xml(raw: bytes) -> dict[str, str]:
        try:
            root = ET.fromstring(raw)
        except ET.ParseError as exc:
            raise RollingUpgradeError("P0_CONTROL_PLANE_LOST", f"invalid tagging XML: {exc}") from exc
        out: dict[str, str] = {}
        for elem in root.iter():
            if _local_tag(elem.tag) == "Tag":
                k_txt = ""
                v_txt = ""
                for child in elem:
                    ct = _local_tag(child.tag)
                    if ct == "Key" and child.text:
                        k_txt = child.text
                    elif ct == "Value" and child.text:
                        v_txt = child.text
                if k_txt:
                    out[k_txt] = v_txt
        return out

    def put_bucket_tagging(self, bucket: str, tags: dict[str, str]) -> None:
        body = self._encode_tagging_xml(tags)
        status, _, raw = self.raw_request(
            "PUT",
            f"/{bucket}",
            query="tagging=",
            body=body,
            headers={"Content-Type": "application/xml", "Content-MD5": md5_b64(body)},
        )
        if status not in (200, 204):
            code, msg = parse_s3_error(raw)
            raise RollingUpgradeError("BUCKET_TAGGING_PUT_FAILED", f"HTTP {status} ({code}: {msg})")

    def get_bucket_tagging(self, bucket: str) -> dict[str, str]:
        status, _, raw = self.raw_request("GET", f"/{bucket}", query="tagging=")
        if status != 200:
            code, msg = parse_s3_error(raw)
            raise RollingUpgradeError("P0_CONTROL_PLANE_LOST", f"get_bucket_tagging({bucket}) -> HTTP {status} ({code}: {msg})")
        return self._decode_tagging_xml(raw)

    def put_object_tagging(self, bucket: str, key: str, tags: dict[str, str], version_id: str | None = None) -> None:
        body = self._encode_tagging_xml(tags)
        query = "tagging=" + (f"&versionId={urllib.parse.quote(version_id, safe='')}" if version_id else "")
        status, _, raw = self.raw_request(
            "PUT",
            f"/{bucket}/{key}",
            query=query,
            body=body,
            headers={"Content-Type": "application/xml", "Content-MD5": md5_b64(body)},
        )
        if status not in (200, 204):
            code, msg = parse_s3_error(raw)
            raise RollingUpgradeError("OBJECT_TAGGING_PUT_FAILED", f"HTTP {status} ({code}: {msg})")

    def get_object_tagging(self, bucket: str, key: str, version_id: str | None = None) -> dict[str, str]:
        query = "tagging=" + (f"&versionId={urllib.parse.quote(version_id, safe='')}" if version_id else "")
        status, _, raw = self.raw_request("GET", f"/{bucket}/{key}", query=query)
        if status != 200:
            code, msg = parse_s3_error(raw)
            raise RollingUpgradeError("P0_CONTROL_PLANE_LOST", f"get_object_tagging({bucket}/{key}) -> HTTP {status} ({code}: {msg})")
        return self._decode_tagging_xml(raw)

    def put_bucket_lifecycle(self, bucket: str, rule_id: str, prefix: str, expire_days: int) -> None:
        xml_body = (
            f'<LifecycleConfiguration xmlns="{S3_NS}">'
            f"<Rule>"
            f"<ID>{rule_id}</ID>"
            f"<Filter><Prefix>{prefix}</Prefix></Filter>"
            f"<Status>Enabled</Status>"
            f"<Expiration><Days>{expire_days}</Days></Expiration>"
            f"</Rule>"
            f"</LifecycleConfiguration>"
        ).encode("utf-8")
        status, _, raw = self.raw_request(
            "PUT",
            f"/{bucket}",
            query="lifecycle=",
            body=xml_body,
            headers={"Content-Type": "application/xml", "Content-MD5": md5_b64(xml_body)},
        )
        if status not in (200, 204):
            code, msg = parse_s3_error(raw)
            raise RollingUpgradeError("LIFECYCLE_PUT_FAILED", f"HTTP {status} ({code}: {msg})")

    def get_bucket_lifecycle(self, bucket: str) -> dict[str, Any]:
        status, _, raw = self.raw_request("GET", f"/{bucket}", query="lifecycle=")
        if status != 200:
            code, msg = parse_s3_error(raw)
            raise RollingUpgradeError("P0_CONTROL_PLANE_LOST", f"get_bucket_lifecycle({bucket}) -> HTTP {status} ({code}: {msg})")
        try:
            root = ET.fromstring(raw)
        except ET.ParseError as exc:
            raise RollingUpgradeError("P0_CONTROL_PLANE_LOST", f"invalid lifecycle XML: {exc}") from exc
        rules: list[dict[str, Any]] = []
        for elem in root.iter():
            if _local_tag(elem.tag) == "Rule":
                rid = ""
                rstatus = ""
                days = 0
                for child in elem.iter():
                    ct = _local_tag(child.tag)
                    if ct == "ID" and child.text:
                        rid = child.text.strip()
                    elif ct == "Status" and child.text:
                        rstatus = child.text.strip()
                    elif ct == "Days" and child.text:
                        days = int(child.text.strip())
                rules.append({"id": rid, "status": rstatus, "days": days})
        return {"rules": rules}

    def put_bucket_quota(self, bucket: str, quota_bytes: int, quota_type: str = "HARD") -> None:
        status, out = self.admin_request(
            "PUT",
            f"quota/{bucket}",
            payload={"quota": quota_bytes, "quota_type": quota_type},
        )
        if status != 200:
            raise RollingUpgradeError("QUOTA_PUT_FAILED", f"put_bucket_quota({bucket}) -> HTTP {status}: {out}")

    def get_bucket_quota(self, bucket: str) -> dict[str, Any]:
        status, out = self.admin_request("GET", f"quota/{bucket}")
        if status != 200 or not isinstance(out, dict):
            raise RollingUpgradeError("P0_CONTROL_PLANE_LOST", f"get_bucket_quota({bucket}) -> HTTP {status}: {out}")
        return out

    # ---- Object CRUD, Versioning, Multipart, WORM & SSE ----

    def put_object(
        self,
        bucket: str,
        key: str,
        body: bytes,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        status, resp_headers, raw = self.raw_request("PUT", f"/{bucket}/{key}", body=body, headers=headers)
        code, msg = parse_s3_error(raw) if status >= 400 else ("", "")
        return {
            "status": status,
            "etag": resp_headers.get("etag", "").strip('"'),
            "version_id": resp_headers.get("x-amz-version-id", ""),
            "headers": resp_headers,
            "error_code": code,
            "error_message": msg,
        }

    def get_object(
        self,
        bucket: str,
        key: str,
        version_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        query = f"versionId={urllib.parse.quote(version_id, safe='')}" if version_id else ""
        status, resp_headers, raw = self.raw_request("GET", f"/{bucket}/{key}", query=query, headers=headers)
        if status >= 400:
            code, msg = parse_s3_error(raw)
            return {
                "status": status,
                "body": b"",
                "size": 0,
                "sha256": "",
                "etag": "",
                "version_id": resp_headers.get("x-amz-version-id", ""),
                "headers": resp_headers,
                "error_code": code,
                "error_message": msg,
            }
        return {
            "status": status,
            "body": raw,
            "size": len(raw),
            "sha256": sha256_hex(raw),
            "etag": resp_headers.get("etag", "").strip('"'),
            "version_id": resp_headers.get("x-amz-version-id", ""),
            "headers": resp_headers,
            "error_code": "",
            "error_message": "",
        }

    def head_object(
        self,
        bucket: str,
        key: str,
        version_id: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        query = f"versionId={urllib.parse.quote(version_id, safe='')}" if version_id else ""
        status, resp_headers, _ = self.raw_request("HEAD", f"/{bucket}/{key}", query=query, headers=headers)
        return {
            "status": status,
            "etag": resp_headers.get("etag", "").strip('"'),
            "content_length": int(resp_headers.get("content-length", "0") or "0"),
            "version_id": resp_headers.get("x-amz-version-id", ""),
            "headers": resp_headers,
        }

    def delete_object(
        self,
        bucket: str,
        key: str,
        version_id: str | None = None,
        bypass_governance: bool = False,
    ) -> dict[str, Any]:
        query = f"versionId={urllib.parse.quote(version_id, safe='')}" if version_id else ""
        headers = {"x-amz-bypass-governance-retention": "true"} if bypass_governance else None
        status, resp_headers, raw = self.raw_request("DELETE", f"/{bucket}/{key}", query=query, headers=headers)
        code, msg = parse_s3_error(raw) if status >= 400 else ("", "")
        return {
            "status": status,
            "version_id": resp_headers.get("x-amz-version-id", ""),
            "delete_marker": resp_headers.get("x-amz-delete-marker", "").lower() == "true",
            "headers": resp_headers,
            "error_code": code,
            "error_message": msg,
        }

    def list_object_versions(self, bucket: str, prefix: str = "") -> dict[str, list[dict[str, Any]]]:
        query = "versions=" + (f"&prefix={urllib.parse.quote(prefix, safe='')}" if prefix else "")
        status, _, raw = self.raw_request("GET", f"/{bucket}", query=query)
        if status != 200:
            code, msg = parse_s3_error(raw)
            raise RollingUpgradeError("LIST_VERSIONS_FAILED", f"HTTP {status} ({code}: {msg})")
        root = ET.fromstring(raw)
        versions: list[dict[str, Any]] = []
        delete_markers: list[dict[str, Any]] = []
        for elem in root:
            t = _local_tag(elem.tag)
            if t in ("Version", "DeleteMarker"):
                entry: dict[str, Any] = {}
                for child in elem:
                    ct = _local_tag(child.tag)
                    val = (child.text or "").strip()
                    if ct == "Key":
                        entry["Key"] = val
                    elif ct == "VersionId":
                        entry["VersionId"] = val
                    elif ct == "IsLatest":
                        entry["IsLatest"] = val.lower() == "true"
                    elif ct == "Size":
                        entry["Size"] = int(val or "0")
                if t == "Version":
                    versions.append(entry)
                else:
                    delete_markers.append(entry)
        return {"Versions": versions, "DeleteMarkers": delete_markers}

    def create_multipart_upload(self, bucket: str, key: str, headers: dict[str, str] | None = None) -> str:
        status, _, raw = self.raw_request("POST", f"/{bucket}/{key}", query="uploads=", body=b"", headers=headers)
        if status != 200:
            code, msg = parse_s3_error(raw)
            raise RollingUpgradeError("MPU_INIT_FAILED", f"create_multipart_upload({bucket}/{key}) -> HTTP {status} ({code}: {msg})")
        root = ET.fromstring(raw)
        for elem in root.iter():
            if _local_tag(elem.tag) == "UploadId" and elem.text:
                return elem.text.strip()
        raise RollingUpgradeError("MPU_INIT_FAILED", "missing UploadId in XML response")

    def upload_part(self, bucket: str, key: str, upload_id: str, part_number: int, body: bytes) -> str:
        query = f"partNumber={part_number}&uploadId={urllib.parse.quote(upload_id, safe='')}"
        status, resp_headers, raw = self.raw_request("PUT", f"/{bucket}/{key}", query=query, body=body)
        if status != 200:
            code, msg = parse_s3_error(raw)
            raise RollingUpgradeError(
                "P0_MIXED_VERSION_RPC_INCOMPATIBLE",
                f"upload_part({bucket}/{key}, part={part_number}) -> HTTP {status} ({code}: {msg})",
            )
        etag = resp_headers.get("etag", "").strip('"')
        if not etag:
            raise RollingUpgradeError("P0_MIXED_VERSION_RPC_INCOMPATIBLE", "upload_part returned empty ETag")
        return etag

    def complete_multipart_upload(
        self,
        bucket: str,
        key: str,
        upload_id: str,
        parts: list[tuple[int, str]],
    ) -> dict[str, Any]:
        part_xml = "".join(
            f'<Part><PartNumber>{pnum}</PartNumber><ETag>"{etag}"</ETag></Part>'
            for pnum, etag in sorted(parts, key=lambda item: item[0])
        )
        body = f'<CompleteMultipartUpload xmlns="{S3_NS}">{part_xml}</CompleteMultipartUpload>'.encode("utf-8")
        query = f"uploadId={urllib.parse.quote(upload_id, safe='')}"
        status, resp_headers, raw = self.raw_request(
            "POST",
            f"/{bucket}/{key}",
            query=query,
            body=body,
            headers={"Content-Type": "application/xml"},
        )
        if status != 200:
            code, msg = parse_s3_error(raw)
            raise RollingUpgradeError(
                "P0_MIXED_VERSION_RPC_INCOMPATIBLE",
                f"complete_multipart_upload({bucket}/{key}) -> HTTP {status} ({code}: {msg})",
            )
        # S3 CompleteMultipartUpload can return HTTP 200 with an <Error> body! Check explicitly.
        err_code, err_msg = parse_s3_error(raw)
        if err_code:
            raise RollingUpgradeError(
                "P0_MIXED_VERSION_RPC_INCOMPATIBLE",
                f"complete_multipart_upload({bucket}/{key}) embedded 200 XML error ({err_code}: {err_msg})",
            )
        etag = ""
        root = ET.fromstring(raw)
        for elem in root.iter():
            if _local_tag(elem.tag) == "ETag" and elem.text:
                etag = elem.text.strip().strip('"')
        return {"status": status, "etag": etag, "headers": resp_headers}

    def put_object_retention(
        self,
        bucket: str,
        key: str,
        mode: str,
        retain_until_iso: str,
        version_id: str | None = None,
    ) -> None:
        xml_body = (
            f'<Retention xmlns="{S3_NS}">'
            f"<Mode>{mode}</Mode>"
            f"<RetainUntilDate>{retain_until_iso}</RetainUntilDate>"
            f"</Retention>"
        ).encode("utf-8")
        query = "retention=" + (f"&versionId={urllib.parse.quote(version_id, safe='')}" if version_id else "")
        status, _, raw = self.raw_request(
            "PUT",
            f"/{bucket}/{key}",
            query=query,
            body=xml_body,
            headers={"Content-Type": "application/xml", "Content-MD5": md5_b64(xml_body)},
        )
        if status not in (200, 204):
            code, msg = parse_s3_error(raw)
            raise RollingUpgradeError("WORM_RETENTION_SET_FAILED", f"HTTP {status} ({code}: {msg})")

    def get_object_retention(self, bucket: str, key: str, version_id: str | None = None) -> dict[str, str]:
        query = "retention=" + (f"&versionId={urllib.parse.quote(version_id, safe='')}" if version_id else "")
        status, _, raw = self.raw_request("GET", f"/{bucket}/{key}", query=query)
        if status != 200:
            code, msg = parse_s3_error(raw)
            raise RollingUpgradeError(
                "P0_WORM_RETENTION_LOST",
                f"get_object_retention({bucket}/{key}) -> HTTP {status} ({code}: {msg})",
            )
        root = ET.fromstring(raw)
        mode = ""
        until = ""
        for elem in root.iter():
            t = _local_tag(elem.tag)
            if t == "Mode" and elem.text:
                mode = elem.text.strip()
            elif t == "RetainUntilDate" and elem.text:
                until = elem.text.strip()
        return {"mode": mode, "retain_until": until}

    def put_object_legal_hold(
        self,
        bucket: str,
        key: str,
        hold_status: str = "ON",
        version_id: str | None = None,
    ) -> None:
        xml_body = f'<LegalHold xmlns="{S3_NS}"><Status>{hold_status}</Status></LegalHold>'.encode("utf-8")
        query = "legal-hold=" + (f"&versionId={urllib.parse.quote(version_id, safe='')}" if version_id else "")
        status, _, raw = self.raw_request(
            "PUT",
            f"/{bucket}/{key}",
            query=query,
            body=xml_body,
            headers={"Content-Type": "application/xml", "Content-MD5": md5_b64(xml_body)},
        )
        if status not in (200, 204):
            code, msg = parse_s3_error(raw)
            raise RollingUpgradeError("WORM_LEGAL_HOLD_SET_FAILED", f"HTTP {status} ({code}: {msg})")

    def get_object_legal_hold(self, bucket: str, key: str, version_id: str | None = None) -> str:
        query = "legal-hold=" + (f"&versionId={urllib.parse.quote(version_id, safe='')}" if version_id else "")
        status, _, raw = self.raw_request("GET", f"/{bucket}/{key}", query=query)
        if status != 200:
            code, msg = parse_s3_error(raw)
            raise RollingUpgradeError(
                "P0_WORM_RETENTION_LOST",
                f"get_object_legal_hold({bucket}/{key}) -> HTTP {status} ({code}: {msg})",
            )
        root = ET.fromstring(raw)
        for elem in root.iter():
            if _local_tag(elem.tag) == "Status" and elem.text:
                return elem.text.strip()
        return ""


# ---------------------------------------------------------------------------
# Cluster Orchestration Abstractions (SSH systemd + Local Multi-Process)
# ---------------------------------------------------------------------------


@dataclass
class NodeSpec:
    index: int
    name: str
    host: str
    endpoint: str


class ClusterController:
    """Abstract multi-node lifecycle controller for rolling upgrades, crashes & downgrades."""

    def __init__(self, node_specs: list[NodeSpec], access_key: str, secret_key: str, region: str = "us-east-1",
                 s3_backend: str = "stdlib", request_timeout: float = 15.0) -> None:
        if len(node_specs) < 2:
            raise ValueError("rolling HA upgrade requires at least 2 cluster nodes (4 recommended)")
        self._nodes = node_specs
        self.access_key = access_key
        self.secret_key = secret_key
        self.region = region
        self.s3_backend = s3_backend
        self.request_timeout = request_timeout
        self._bounce_lock = threading.Lock()
        self._bouncing: set[int] = set()
        self._clients = [
            S3NodeClient(
                n.endpoint,
                access_key=access_key,
                secret_key=secret_key,
                region=region,
                timeout=request_timeout,
                backend=s3_backend,
            )
            for n in node_specs
        ]

    @property
    def nodes(self) -> list[NodeSpec]:
        return list(self._nodes)

    def client(self, index: int) -> S3NodeClient:
        return self._clients[index]

    def mark_bouncing(self, index: int, active: bool) -> None:
        with self._bounce_lock:
            if active:
                self._bouncing.add(index)
            else:
                self._bouncing.discard(index)

    def is_planned_bouncing(self, index: int) -> bool:
        with self._bounce_lock:
            return index in self._bouncing

    def get_node_version(self, index: int) -> str:
        raise NotImplementedError

    def switch_node_binary(self, index: int, target_era: str, wait_ready: bool = True) -> None:
        raise NotImplementedError

    def sigkill_node(self, index: int) -> None:
        raise NotImplementedError

    def start_node(self, index: int, wait_ready: bool = True) -> None:
        raise NotImplementedError

    def stop_node(self, index: int) -> None:
        raise NotImplementedError

    def wait_node_ready(self, index: int, timeout_secs: float = 60.0) -> None:
        deadline = time.monotonic() + timeout_secs
        last_err = "timeout"
        while time.monotonic() < deadline:
            try:
                st, _ = self.client(index).health_ready(timeout=2.5)
                if st == 200:
                    return
                last_err = f"health/ready HTTP {st}"
            except NoResponseError as exc:
                last_err = str(exc)
            time.sleep(0.15)
        raise RollingUpgradeError(
            "NODE_READINESS_TIMEOUT",
            f"node {self._nodes[index].name} ({self._nodes[index].endpoint}) not ready within {timeout_secs}s: {last_err}",
        )

    def wait_cluster_healthy(
        self,
        indices: list[int] | None = None,
        timeout_secs: float = 60.0,
    ) -> dict[str, Any]:
        targets = list(range(len(self._nodes))) if indices is None else indices
        deadline = time.monotonic() + timeout_secs
        snapshot: dict[str, Any] = {}
        while time.monotonic() < deadline:
            all_ok = True
            snapshot = {}
            for idx in targets:
                node_name = self._nodes[idx].name
                try:
                    r_status, _ = self.client(idx).health_ready(timeout=2.5)
                    c_status, c_doc = self.client(idx).health_cluster(timeout=2.5)
                    ready_flag = c_doc.get("ready") is True
                    snapshot[node_name] = {
                        "ready_http": r_status,
                        "cluster_http": c_status,
                        "ready": ready_flag,
                    }
                    if r_status != 200 or c_status != 200 or not ready_flag:
                        all_ok = False
                except NoResponseError as exc:
                    snapshot[node_name] = {"error": str(exc), "ready": False}
                    all_ok = False
            if all_ok:
                return snapshot
            time.sleep(0.15)
        raise RollingUpgradeError(
            "CLUSTER_QUORUM_NOT_READY",
            f"/minio/health/cluster not ready across {[self._nodes[i].name for i in targets]}: {json.dumps(snapshot)}",
        )

    def close(self) -> None:
        pass


class SshSystemdClusterController(ClusterController):
    """Production / VM multi-node controller via SSH + dpkg/binary + systemd."""

    def __init__(
        self,
        node_specs: list[NodeSpec],
        access_key: str,
        secret_key: str,
        old_deb_url: str = "",
        new_deb_url: str = "",
        old_sha256: str = "",
        new_sha256: str = "",
        old_remote_bin: str = "",
        new_remote_bin: str = "",
        ssh_user: str = "azureuser",
        ssh_port: int = 22,
        service_name: str = "rustfs",
        region: str = "us-east-1",
        s3_backend: str = "stdlib",
        readiness_timeout: float = 180.0,
    ) -> None:
        super().__init__(node_specs, access_key, secret_key, region=region, s3_backend=s3_backend)
        self.old_deb_url = old_deb_url
        self.new_deb_url = new_deb_url
        self.old_sha256 = old_sha256
        self.new_sha256 = new_sha256
        self.old_remote_bin = old_remote_bin
        self.new_remote_bin = new_remote_bin
        self.ssh_user = ssh_user
        self.ssh_port = ssh_port
        self.service_name = service_name
        self.readiness_timeout = readiness_timeout

    def _ssh(self, host: str, script: str, timeout: float = 180.0) -> subprocess.CompletedProcess[str]:
        cmd = [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10",
            "-o", "StrictHostKeyChecking=accept-new",
            "-p", str(self.ssh_port),
            f"{self.ssh_user}@{host}",
            "bash -s",
        ]
        return subprocess.run(cmd, input=script, text=True, capture_output=True, timeout=timeout)

    def get_node_version(self, index: int) -> str:
        host = self._nodes[index].host
        script = (
            "set -euo pipefail\n"
            "if command -v rustfs >/dev/null 2>&1; then rustfs --version 2>/dev/null || true\n"
            "elif [ -x /usr/bin/rustfs ]; then /usr/bin/rustfs --version 2>/dev/null || true\n"
            "elif [ -x /usr/local/bin/rustfs ]; then /usr/local/bin/rustfs --version 2>/dev/null || true\n"
            "else dpkg-query -W -f='${Version}' rustfs 2>/dev/null || true; fi\n"
        )
        res = self._ssh(host, script, timeout=20.0)
        line = (res.stdout or "").strip().splitlines()[0] if (res.stdout or "").strip() else "unknown"
        if line.startswith("rustfs "):
            parts = line.split()
            return parts[1] if len(parts) >= 2 else line
        return line

    def switch_node_binary(self, index: int, target_era: str, wait_ready: bool = True) -> None:
        if target_era not in ("OLD", "NEW"):
            raise ValueError(f"unsupported target_era: {target_era}")
        host = self._nodes[index].host
        deb_url = self.old_deb_url if target_era == "OLD" else self.new_deb_url
        deb_sha = self.old_sha256 if target_era == "OLD" else self.new_sha256
        remote_bin = self.old_remote_bin if target_era == "OLD" else self.new_remote_bin
        if not deb_url and not remote_bin:
            raise ValueError(f"SSH mode requires --{target_era.lower()}-deb-url or --{target_era.lower()}-remote-bin")

        self.mark_bouncing(index, True)
        try:
            if remote_bin:
                script = (
                    "set -euo pipefail\n"
                    'SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"\n'
                    f"${{SUDO}} systemctl stop {shlex.quote(self.service_name)}\n"
                    f"BIN_TARGET=$(command -v rustfs || echo /usr/bin/rustfs)\n"
                    f"${{SUDO}} install -m 0755 {shlex.quote(remote_bin)} \"${{BIN_TARGET}}\"\n"
                    f"${{SUDO}} systemctl daemon-reload\n"
                    f"${{SUDO}} systemctl start {shlex.quote(self.service_name)}\n"
                )
            else:
                sha_check = f'echo "{deb_sha}  ${{PKG_TMP}}" | sha256sum -c -\n' if deb_sha else ""
                script = (
                    "set -euo pipefail\n"
                    'SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"\n'
                    'PKG_TMP="$(mktemp /tmp/rustfs-rolling-pkg.XXXXXX.deb)"\n'
                    'trap \'rm -f "${PKG_TMP}"\' EXIT\n'
                    f'curl -fSL --retry 3 -o "${{PKG_TMP}}" {shlex.quote(deb_url)}\n'
                    f"{sha_check}"
                    f"${{SUDO}} systemctl stop {shlex.quote(self.service_name)} || true\n"
                    '${SUDO} dpkg -i --force-confold --force-downgrade "${PKG_TMP}"\n'
                    "${SUDO} systemctl daemon-reload\n"
                    f"${{SUDO}} systemctl restart {shlex.quote(self.service_name)}\n"
                )
            res = self._ssh(host, script, timeout=240.0)
            if res.returncode != 0:
                detail = ((res.stderr or "") + "\n" + (res.stdout or "")).strip()
                if target_era == "OLD":
                    raise StartupRefusedError(f"{host} downgrade to OLD refused/failed: {detail}")
                raise RollingUpgradeError("NODE_SWITCH_FAILED", f"{host} switch to {target_era} failed: {detail}")
            if wait_ready:
                try:
                    self.wait_node_ready(index, timeout_secs=self.readiness_timeout)
                except RollingUpgradeError as exc:
                    if target_era == "OLD":
                        # Check journal/systemctl to confirm fail-closed startup refusal
                        st_res = self._ssh(host, f"systemctl is-active {shlex.quote(self.service_name)} || true", timeout=15.0)
                        if (st_res.stdout or "").strip() != "active":
                            raise StartupRefusedError(f"{host} downgraded binary refused startup cleanly: {exc.detail}") from exc
                    raise
                self.mark_bouncing(index, False)
        except Exception:
            if not wait_ready:
                pass
            raise

    def sigkill_node(self, index: int) -> None:
        host = self._nodes[index].host
        self.mark_bouncing(index, True)
        script = (
            "set -euo pipefail\n"
            'SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"\n'
            f"unit={shlex.quote(self.service_name)}\n"
            'pid=$(systemctl show -p MainPID --value -- "$unit")\n'
            '[[ "$pid" =~ ^[0-9]+$ && "$pid" -gt 1 ]] || exit 1\n'
            '${SUDO} systemctl kill -s SIGKILL -- "$unit"\n'
            'for ((attempt=0; attempt<50; attempt++)); do\n'
            '  current=$(systemctl show -p MainPID --value -- "$unit")\n'
            '  [[ "$current" == 0 ]] && exit 0\n'
            '  [[ "$current" == "$pid" ]] || exit 1\n'
            '  sleep 0.1\n'
            'done\n'
            'exit 1\n'
        )
        result = self._ssh(host, script, timeout=20.0)
        if result.returncode != 0:
            raise RollingUpgradeError("CRASH_INJECTION_FAILED", f"{host} did not confirm that {self.service_name} stopped")

    def start_node(self, index: int, wait_ready: bool = True) -> None:
        host = self._nodes[index].host
        self.mark_bouncing(index, True)
        script = (
            "set -euo pipefail\n"
            'SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"\n'
            f"${{SUDO}} systemctl restart {shlex.quote(self.service_name)}\n"
        )
        res = self._ssh(host, script, timeout=60.0)
        if res.returncode != 0:
            raise StartupRefusedError(f"{host} start failed: {(res.stderr or res.stdout or '').strip()}")
        if wait_ready:
            self.wait_node_ready(index, timeout_secs=self.readiness_timeout)
            self.mark_bouncing(index, False)

    def stop_node(self, index: int) -> None:
        host = self._nodes[index].host
        self.mark_bouncing(index, True)
        script = (
            "set -euo pipefail\n"
            'SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo -n"\n'
            f"${{SUDO}} systemctl stop {shlex.quote(self.service_name)}\n"
        )
        self._ssh(host, script, timeout=60.0)


def _allocate_loopback_ports(count: int) -> list[int]:
    socks: list[socket.socket] = []
    ports: list[int] = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            socks.append(s)
    finally:
        for s in socks:
            s.close()
    return ports


class LocalMultiProcessClusterController(ClusterController):
    """Local 4-node multi-process controller (`--local-old-bin` / `--local-new-bin`)."""

    def __init__(
        self,
        old_bin: Path,
        new_bin: Path,
        access_key: str,
        secret_key: str,
        work_dir: Path | None = None,
        node_count: int = 4,
        drives_per_node: int = 2,
        enable_kms: bool = False,
        region: str = "us-east-1",
        s3_backend: str = "stdlib",
        readiness_timeout: float = 60.0,
    ) -> None:
        self.old_bin = old_bin.resolve()
        self.new_bin = new_bin.resolve()
        if not self.old_bin.is_file() or not os.access(self.old_bin, os.X_OK):
            raise ValueError(f"--local-old-bin is not an executable file: {self.old_bin}")
        if not self.new_bin.is_file() or not os.access(self.new_bin, os.X_OK):
            raise ValueError(f"--local-new-bin is not an executable file: {self.new_bin}")
        self._temp_dir: tempfile.TemporaryDirectory[str] | None = None
        if work_dir is None:
            self._temp_dir = tempfile.TemporaryDirectory(prefix="rustfs-rolling-local-")
            self.root = Path(self._temp_dir.name)
        else:
            self.root = work_dir.resolve()
            self.root.mkdir(parents=True, exist_ok=True)
        self.drives_per_node = max(1, drives_per_node)
        self.enable_kms = enable_kms
        self.readiness_timeout = readiness_timeout
        ports = _allocate_loopback_ports(node_count)
        specs = [
            NodeSpec(index=i, name=f"N{i + 1}", host="127.0.0.1", endpoint=f"http://127.0.0.1:{ports[i]}")
            for i in range(node_count)
        ]
        super().__init__(specs, access_key, secret_key, region=region, s3_backend=s3_backend)
        self._ports = ports
        self._procs: list[subprocess.Popen[bytes] | None] = [None] * node_count
        self._current_bins: list[Path] = [self.old_bin] * node_count

        vol_parts: list[str] = []
        for idx in range(node_count):
            ndir = self.root / f"node{idx + 1}"
            (ndir / "logs").mkdir(parents=True, exist_ok=True)
            for d_idx in range(1, self.drives_per_node + 1):
                ddir = ndir / f"d{d_idx}"
                ddir.mkdir(parents=True, exist_ok=True)
                vol_parts.append(f"http://127.0.0.1:{ports[idx]}{ddir}")
        self.volumes_arg = " ".join(vol_parts)
        self.kms_dir = self.root / "kms"
        self.kms_dir.mkdir(parents=True, exist_ok=True)

    def bootstrap_old_cluster(self) -> None:
        for idx in range(len(self._nodes)):
            self._spawn(idx, self.old_bin)
        for idx in range(len(self._nodes)):
            self.wait_node_ready(idx, timeout_secs=self.readiness_timeout)
            self.mark_bouncing(idx, False)
        self.wait_cluster_healthy(timeout_secs=self.readiness_timeout)

    def _spawn(self, index: int, binary: Path) -> None:
        ndir = self.root / f"node{index + 1}"
        env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "RUSTFS_ADDRESS": f"127.0.0.1:{self._ports[index]}",
            "RUSTFS_VOLUMES": self.volumes_arg,
            "RUSTFS_ACCESS_KEY": self.access_key,
            "RUSTFS_SECRET_KEY": self.secret_key,
            "RUSTFS_REGION": self.region,
            "RUSTFS_CONSOLE_ENABLE": "false",
            "RUSTFS_UNSAFE_BYPASS_DISK_CHECK": "true",
            "RUSTFS_SSE_S3_MASTER_KEY": "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=",
            "RUSTFS_OBS_LOG_DIRECTORY": str(ndir / "logs"),
            "RUSTFS_OBS_LOGGER_LEVEL": "warn",
        }
        if self.enable_kms:
            env.update({
                "RUSTFS_KMS_ENABLE": "true",
                "RUSTFS_KMS_BACKEND": "local",
                "RUSTFS_KMS_DEFAULT_KEY_ID": "kms-default",
                "RUSTFS_KMS_KEY_DIR": str(self.kms_dir),
                "RUSTFS_KMS_LOCAL_MASTER_KEY": "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=",
            })
        log_path = ndir / "stdout.log"
        with log_path.open("ab") as stream:
            proc = subprocess.Popen(
                [str(binary)],
                env=env,
                cwd=ndir,
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=stream,
                stderr=stream,
            )
        self._procs[index] = proc
        self._current_bins[index] = binary

    def _terminate(self, index: int, sig: int = signal.SIGTERM) -> None:
        proc = self._procs[index]
        if proc is None:
            return
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, sig)
            except ProcessLookupError:
                pass
            except PermissionError:
                proc.send_signal(sig)
            try:
                proc.wait(timeout=15 if sig != signal.SIGKILL else 5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    proc.kill()
                proc.wait(timeout=5)
        self._procs[index] = None

    def get_node_version(self, index: int) -> str:
        binary = self._current_bins[index]
        try:
            res = subprocess.run([str(binary), "--version"], capture_output=True, text=True, timeout=5)
            out = (res.stdout or res.stderr or "").strip()
            if out.startswith("rustfs "):
                parts = out.split()
                return parts[1] if len(parts) >= 2 else out
            if out:
                return out.splitlines()[0]
        except OSError:
            pass
        return binary.name

    def switch_node_binary(self, index: int, target_era: str, wait_ready: bool = True) -> None:
        binary = self.old_bin if target_era == "OLD" else self.new_bin
        self.mark_bouncing(index, True)
        self._terminate(index, signal.SIGTERM)
        self._spawn(index, binary)
        if wait_ready:
            self._wait_local_proc_ready(index, target_era)
            self.mark_bouncing(index, False)

    def _wait_local_proc_ready(self, index: int, target_era: str) -> None:
        proc = self._procs[index]
        deadline = time.monotonic() + self.readiness_timeout
        while time.monotonic() < deadline:
            if proc is not None and proc.poll() is not None:
                log_tail = ""
                log_file = self.root / f"node{index + 1}" / "stdout.log"
                if log_file.exists():
                    log_tail = log_file.read_text(errors="replace")[-1000:]
                if target_era == "OLD":
                    raise StartupRefusedError(
                        f"N{index + 1} OLD process exited fail-closed ({proc.returncode}): {log_tail}"
                    )
                raise RollingUpgradeError(
                    "NODE_PROCESS_EXITED",
                    f"N{index + 1} ({target_era}) exited during startup ({proc.returncode}): {log_tail}",
                )
            try:
                st, _ = self.client(index).health_ready(timeout=1.5)
                if st == 200:
                    return
            except NoResponseError:
                pass
            time.sleep(0.1)
        raise RollingUpgradeError("NODE_READINESS_TIMEOUT", f"N{index + 1} local process readiness deadline expired")

    def sigkill_node(self, index: int) -> None:
        self.mark_bouncing(index, True)
        self._terminate(index, signal.SIGKILL)

    def start_node(self, index: int, wait_ready: bool = True) -> None:
        self.mark_bouncing(index, True)
        self._terminate(index, signal.SIGTERM)
        self._spawn(index, self._current_bins[index])
        if wait_ready:
            era = "OLD" if self._current_bins[index] == self.old_bin else "NEW"
            self._wait_local_proc_ready(index, era)
            self.mark_bouncing(index, False)

    def stop_node(self, index: int) -> None:
        self.mark_bouncing(index, True)
        self._terminate(index, signal.SIGTERM)

    def close(self) -> None:
        for idx in range(len(self._nodes)):
            try:
                self._terminate(idx, signal.SIGTERM)
            except Exception:
                pass
        if self._temp_dir is not None:
            self._temp_dir.cleanup()
            self._temp_dir = None


# ---------------------------------------------------------------------------
# Continuous Background HA Traffic Prober
# ---------------------------------------------------------------------------


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 3)
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return round(sorted_vals[lo], 3)
    weight = rank - lo
    return round(sorted_vals[lo] * (1.0 - weight) + sorted_vals[hi] * weight, 3)


class ContinuousHaProber:
    """Background S3 traffic generator measuring zero-downtime SLA & P50/P99 latency."""

    def __init__(
        self,
        controller: ClusterController,
        bucket: str = "ha-prober",
        lb_endpoint: str = "",
        interval_secs: float = 0.03,
        max_5xx_allowed: int = 0,
        min_availability_pct: float = 100.0,
        max_p99_ms: float = 10000.0,
    ) -> None:
        self.controller = controller
        self.bucket = bucket
        self.interval_secs = max(0.005, interval_secs)
        self.max_5xx_allowed = max_5xx_allowed
        self.min_availability_pct = min_availability_pct
        self.max_p99_ms = max_p99_ms
        self._lb_client = (
            S3NodeClient(
                lb_endpoint,
                access_key=controller.access_key,
                secret_key=controller.secret_key,
                region=controller.region,
                timeout=controller.request_timeout,
                backend=controller.s3_backend,
            )
            if lb_endpoint
            else None
        )
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._latencies_ms: list[float] = []
        self._op_counts: dict[str, int] = {"GET": 0, "PUT": 0, "HEAD": 0, "CAS_PUT": 0, "DELETE": 0}
        self.total_ops = 0
        self.successful_ops = 0
        self.failed_ops = 0
        self.http_5xx_count = 0
        self.corruption_count = 0
        self.unhandled_transport_errors = 0
        self.planned_bounce_failovers = 0
        self.errors: list[str] = []
        self._rr_index = 0
        self._seq = 0
        self._live_objects: dict[str, tuple[int, str, str]] = {}  # key -> (size, sha256, etag)
        self._cas_key = "prober-cas-anchor"
        self._cas_etag = ""
        self._cas_body = b""

    def prepare(self) -> None:
        c0 = self._lb_client or self.controller.client(0)
        c0.create_bucket(self.bucket)
        # Seed initial anchor objects for immediate GET / HEAD / CAS_PUT traffic
        for i in range(4):
            key = f"prober-seed-{i}"
            payload = deterministic_bytes(f"prober-seed:{i}", 1024 + i * 512)
            res = c0.put_object(self.bucket, key, payload)
            if res["status"] != 200:
                raise RollingUpgradeError("PROBER_INIT_FAILED", f"failed to seed {key}: HTTP {res['status']}")
            self._live_objects[key] = (len(payload), sha256_hex(payload), res["etag"])
        cas_payload = deterministic_bytes("prober-cas:0", 512)
        cas_res = c0.put_object(self.bucket, self._cas_key, cas_payload)
        if cas_res["status"] != 200:
            raise RollingUpgradeError("PROBER_INIT_FAILED", f"failed to seed CAS anchor: HTTP {cas_res['status']}")
        self._cas_etag = cas_res["etag"]
        self._cas_body = cas_payload

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="rustfs-ha-prober", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=10.0)
            self._thread = None

    def _call_with_bounce_failover(self, fn_per_client) -> Any:
        if self._lb_client is not None:
            return fn_per_client(self._lb_client)
        n_nodes = len(self.controller.nodes)
        start_idx = self._rr_index % n_nodes
        self._rr_index += 1
        last_exc: NoResponseError | None = None
        for offset in range(n_nodes):
            idx = (start_idx + offset) % n_nodes
            try:
                return fn_per_client(self.controller.client(idx))
            except NoResponseError as exc:
                last_exc = exc
                if self.controller.is_planned_bouncing(idx):
                    with self._lock:
                        self.planned_bounce_failovers += 1
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    def _record_error(self, msg: str) -> None:
        if len(self.errors) < 50:
            self.errors.append(msg)

    def step_once(self) -> None:
        op_cycle = ("GET", "PUT", "HEAD", "CAS_PUT", "DELETE")
        op = op_cycle[self._seq % len(op_cycle)]
        self._seq += 1
        t0 = time.monotonic()
        ok = True
        saw_5xx = False
        saw_corruption = False
        saw_transport = False
        err_detail = ""

        try:
            if op == "GET":
                key, (exp_size, exp_sha, _) = next(iter(self._live_objects.items()))
                res = self._call_with_bounce_failover(lambda c: c.get_object(self.bucket, key))
                if res["status"] >= 500:
                    ok = False
                    saw_5xx = True
                    err_detail = f"GET {key} -> HTTP {res['status']} ({res['error_code']})"
                elif res["status"] != 200:
                    ok = False
                    err_detail = f"GET {key} -> HTTP {res['status']} ({res['error_code']})"
                elif res["size"] != exp_size or res["sha256"] != exp_sha:
                    ok = False
                    saw_corruption = True
                    err_detail = f"GET {key} SHA-256 mismatch: expected {exp_sha}, got {res['sha256']}"

            elif op == "PUT":
                key = f"prober-dyn-{self._seq}"
                payload = deterministic_bytes(f"prober-dyn:{self._seq}", 2048)
                res = self._call_with_bounce_failover(lambda c: c.put_object(self.bucket, key, payload))
                if res["status"] >= 500:
                    ok = False
                    saw_5xx = True
                    err_detail = f"PUT {key} -> HTTP {res['status']} ({res['error_code']})"
                elif res["status"] != 200:
                    ok = False
                    err_detail = f"PUT {key} -> HTTP {res['status']} ({res['error_code']})"
                else:
                    self._live_objects[key] = (len(payload), sha256_hex(payload), res["etag"])

            elif op == "HEAD":
                key, (exp_size, _, _) = next(iter(self._live_objects.items()))
                res = self._call_with_bounce_failover(lambda c: c.head_object(self.bucket, key))
                if res["status"] >= 500:
                    ok = False
                    saw_5xx = True
                    err_detail = f"HEAD {key} -> HTTP {res['status']}"
                elif res["status"] != 200 or res["content_length"] != exp_size:
                    ok = False
                    err_detail = f"HEAD {key} -> HTTP {res['status']} len={res['content_length']} (expected {exp_size})"

            elif op == "CAS_PUT":
                next_payload = deterministic_bytes(f"prober-cas:{self._seq}", 512)
                expected_etag = self._cas_etag
                res = self._call_with_bounce_failover(
                    lambda c: c.put_object(
                        self.bucket,
                        self._cas_key,
                        next_payload,
                        headers={"If-Match": f'"{expected_etag}"'},
                    )
                )
                if res["status"] >= 500:
                    ok = False
                    saw_5xx = True
                    err_detail = f"CAS_PUT {self._cas_key} -> HTTP {res['status']} ({res['error_code']})"
                elif res["status"] != 200:
                    ok = False
                    err_detail = f"CAS_PUT {self._cas_key} (If-Match={expected_etag}) -> HTTP {res['status']} ({res['error_code']})"
                else:
                    self._cas_etag = res["etag"]
                    self._cas_body = next_payload

            elif op == "DELETE":
                dyn_keys = [k for k in self._live_objects if k.startswith("prober-dyn-")]
                if dyn_keys:
                    target = dyn_keys[0]
                    res = self._call_with_bounce_failover(lambda c: c.delete_object(self.bucket, target))
                    if res["status"] >= 500:
                        ok = False
                        saw_5xx = True
                        err_detail = f"DELETE {target} -> HTTP {res['status']} ({res['error_code']})"
                    elif res["status"] not in (200, 204):
                        ok = False
                        err_detail = f"DELETE {target} -> HTTP {res['status']} ({res['error_code']})"
                    else:
                        self._live_objects.pop(target, None)
                else:
                    res = self._call_with_bounce_failover(lambda c: c.head_object(self.bucket, self._cas_key))
                    if res["status"] >= 500:
                        ok = False
                        saw_5xx = True
                        err_detail = f"HEAD {self._cas_key} -> HTTP {res['status']}"
                    elif res["status"] != 200:
                        ok = False
                        err_detail = f"HEAD {self._cas_key} -> HTTP {res['status']}"
        except NoResponseError as exc:
            ok = False
            saw_transport = True
            err_detail = str(exc)

        elapsed_ms = (time.monotonic() - t0) * 1000.0
        with self._lock:
            self.total_ops += 1
            self._op_counts[op] = self._op_counts.get(op, 0) + 1
            self._latencies_ms.append(elapsed_ms)
            if ok:
                self.successful_ops += 1
            else:
                self.failed_ops += 1
                if saw_5xx:
                    self.http_5xx_count += 1
                if saw_corruption:
                    self.corruption_count += 1
                if saw_transport:
                    self.unhandled_transport_errors += 1
                if err_detail:
                    self._record_error(err_detail)

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            self.step_once()
            self._stop_event.wait(self.interval_secs)

    def pump_burst(self, count: int = 10) -> None:
        """Deterministically drive `count` prober operations synchronously (in addition to background loop)."""
        for _ in range(count):
            self.step_once()

    def summary(self) -> dict[str, Any]:
        with self._lock:
            samples = sorted(self._latencies_ms)
            total = self.total_ops
            succ = self.successful_ops
            avail = round((succ / total * 100.0), 4) if total > 0 else 100.0
            p50 = _percentile(samples, 50.0)
            p95 = _percentile(samples, 95.0)
            p99 = _percentile(samples, 99.0)
            max_lat = round(samples[-1], 3) if samples else 0.0
            avg_lat = round(sum(samples) / len(samples), 3) if samples else 0.0
            sla_ok = (
                total > 0
                and self.http_5xx_count <= self.max_5xx_allowed
                and self.corruption_count == 0
                and self.unhandled_transport_errors == 0
                and avail >= self.min_availability_pct
                and p99 <= self.max_p99_ms
            )
            return {
                "total_ops": total,
                "successful_ops": succ,
                "failed_ops": self.failed_ops,
                "http_5xx_count": self.http_5xx_count,
                "corruption_count": self.corruption_count,
                "unhandled_transport_errors": self.unhandled_transport_errors,
                "planned_bounce_failovers": self.planned_bounce_failovers,
                "zero_downtime_availability_pct": avail,
                "latency_ms": {
                    "p50": p50,
                    "p95": p95,
                    "p99": p99,
                    "max": max_lat,
                    "avg": avg_lat,
                },
                "by_operation": dict(self._op_counts),
                "sla_passed": sla_ok,
                "sample_errors": list(self.errors[:10]),
            }


# ---------------------------------------------------------------------------
# Golden State Ledger & Rolling Upgrade / Crash / Rollback Engine
# ---------------------------------------------------------------------------


@dataclass
class EngineConfig:
    output_dir: Path
    phase: str = "all"  # "all", "upgrade-to-new", "rollback-to-old"
    state_file: Path | None = None
    skip_rollback: bool = False
    expect_incompatible_downgrade: bool = False
    enable_kms: bool = False
    kms_key_id: str = "kms-default"
    lb_endpoint: str = ""
    prober_interval_secs: float = 0.03
    prober_burst_per_step: int = 10
    crash_delay_ms: int = 50
    max_5xx_allowed: int = 0
    min_availability_pct: float = 100.0
    max_p99_ms: float = 10000.0
    allow_same_version: bool = False
    cluster_mode: str = "ssh"


@dataclass
class CaseRecord:
    id: str
    name: str
    status: str = "NOT_RUN"
    duration_ms: float = 0.0
    failure_code: str = ""
    error: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 2),
            "failure_code": self.failure_code,
            "error": self.error,
            "details": self.details,
        }


CASE_DEFINITIONS: list[tuple[str, str]] = [
    ("UPG-501", "rolling upgrade 50/50 mixed-version HA availability & latency SLA"),
    ("UPG-502", "50/50 mixed-version cross-node Multipart, PeerDisk & RemoteLocker CAS"),
    ("UPG-503", "mid-upgrade SIGKILL crash recovery & 100% NEW state integrity"),
    ("UPG-504", "NEW-era data seeding & live reverse rolling downgrade (NEW -> OLD)"),
    ("UPG-505", "post-rollback 100% OLD SHA-256 integrity, WORM, SSE & fresh CRUD"),
]


class RollingUpgradeEngine:
    """Executes Phases 1..4 across a 4-node cluster and produces structured evidence."""

    BUCKETS = {
        "std": "ha-std",
        "mpu": "ha-mpu",
        "ver": "ha-ver",
        "worm": "ha-worm",
        "sse": "ha-sse",
        "ctrl": "ha-ctrl",
        "prober": "ha-prober",
    }

    def __init__(self, config: EngineConfig, controller: ClusterController) -> None:
        self.cfg = config
        self.ctrl = controller
        self.prober = ContinuousHaProber(
            controller=controller,
            bucket=self.BUCKETS["prober"],
            lb_endpoint=config.lb_endpoint,
            interval_secs=config.prober_interval_secs,
            max_5xx_allowed=config.max_5xx_allowed,
            min_availability_pct=config.min_availability_pct,
            max_p99_ms=config.max_p99_ms,
        )
        self.ledger: dict[str, Any] = {
            "old_version": "unknown",
            "new_version": "unknown",
            "objects": {},          # logical_id -> object spec (bucket, key, size, sha256, era, headers_kind, ...)
            "inflight_mpus": {},    # name -> {bucket, key, upload_id, part1_etag, part2_seed, part2_size, total_sha256, era}
            "versioned": {},        # logical_id -> {bucket, key, versions: [{vid, sha256, size}], delete_marker_vid, live_vid, ...}
            "worm": {},             # logical_id -> {bucket, key, version_id, mode, retain_until, legal_hold, sha256, size, era}
            "control_plane": {},    # bucket -> {policy, bucket_tags, object_tags, lifecycle, quota}
            "phases": [],
        }
        active_defs = CASE_DEFINITIONS[:3] if config.skip_rollback else CASE_DEFINITIONS
        self.cases: dict[str, CaseRecord] = {
            cid: CaseRecord(id=cid, name=cname) for cid, cname in active_defs
        }
        self.failure_codes: list[str] = []

    def _add_failure_code(self, code: str) -> None:
        if code and code not in self.failure_codes:
            self.failure_codes.append(code)

    def _record_phase(self, phase_name: str, summary: dict[str, Any]) -> None:
        self.ledger["phases"].append({
            "phase": phase_name,
            "timestamp": datetime.datetime.now(UTC).isoformat(),
            **summary,
        })

    # ---- Golden Seeding Helpers ----

    def _seed_standard_cohort(self, node_idx: int, era: str) -> None:
        client = self.ctrl.client(node_idx)
        bucket = self.BUCKETS["std"]
        sizes = [("0b", 0), ("1kib", KIB), ("256kib", 256 * KIB), ("2mib", 2 * MIB)]
        for label, sz in sizes:
            key = f"{era.lower()}-std-{label}"
            body = deterministic_bytes(f"{era}:std:{label}", sz)
            res = client.put_object(bucket, key, body)
            if res["status"] != 200:
                raise RollingUpgradeError("SEED_FAILED", f"put {bucket}/{key} -> HTTP {res['status']}")
            self.ledger["objects"][f"{era}:std:{label}"] = {
                "bucket": bucket,
                "key": key,
                "size": sz,
                "sha256": sha256_hex(body),
                "etag": res["etag"],
                "era": era,
                "sse": "NONE",
            }

    def _seed_completed_mpu(self, node_idx: int, era: str) -> None:
        client = self.ctrl.client(node_idx)
        bucket = self.BUCKETS["mpu"]
        key = f"{era.lower()}-mpu-complete"
        part1 = deterministic_bytes(f"{era}:mpu-complete:p1", MPU_PART1_BYTES)
        part2 = deterministic_bytes(f"{era}:mpu-complete:p2", 384 * KIB)
        full_body = part1 + part2
        uid = client.create_multipart_upload(bucket, key)
        etag1 = client.upload_part(bucket, key, uid, 1, part1)
        etag2 = client.upload_part(bucket, key, uid, 2, part2)
        comp = client.complete_multipart_upload(bucket, key, uid, [(1, etag1), (2, etag2)])
        self.ledger["objects"][f"{era}:mpu:completed"] = {
            "bucket": bucket,
            "key": key,
            "size": len(full_body),
            "sha256": sha256_hex(full_body),
            "etag": comp["etag"],
            "era": era,
            "sse": "NONE",
        }

    def _seed_inflight_mpu(self, node_idx: int, name: str, era: str) -> None:
        client = self.ctrl.client(node_idx)
        bucket = self.BUCKETS["mpu"]
        key = f"{era.lower()}-{name}"
        part1 = deterministic_bytes(f"{name}:p1", MPU_PART1_BYTES)
        part2_seed = f"{name}:p2"
        part2 = deterministic_bytes(part2_seed, MPU_TAIL_BYTES)
        uid = client.create_multipart_upload(bucket, key)
        etag1 = client.upload_part(bucket, key, uid, 1, part1)
        self.ledger["inflight_mpus"][name] = {
            "bucket": bucket,
            "key": key,
            "upload_id": uid,
            "part1_etag": etag1,
            "part2_seed": part2_seed,
            "part2_size": MPU_TAIL_BYTES,
            "total_size": len(part1) + len(part2),
            "total_sha256": sha256_hex(part1 + part2),
            "era": era,
            "completed": False,
        }

    def _seed_versioned_cohort(self, node_idx: int, era: str) -> None:
        client = self.ctrl.client(node_idx)
        bucket = self.BUCKETS["ver"]

        # 1) 3 historical versions + DeleteMarker + post-marker live version
        key_live = f"{era.lower()}-ver-post-marker"
        hist_versions: list[dict[str, Any]] = []
        for v_num in (1, 2, 3):
            b = deterministic_bytes(f"{era}:ver-live:v{v_num}", 4 * KIB + v_num * 256)
            r = client.put_object(bucket, key_live, b)
            if r["status"] != 200 or not r["version_id"]:
                raise RollingUpgradeError("SEED_FAILED", f"versioned put {key_live} v{v_num} missing VersionId")
            hist_versions.append({"vid": r["version_id"], "sha256": sha256_hex(b), "size": len(b)})
        dm_res = client.delete_object(bucket, key_live)
        if dm_res["status"] not in (200, 204) or not dm_res["version_id"]:
            raise RollingUpgradeError("SEED_FAILED", f"delete marker on {key_live} missing VersionId")
        live_b = deterministic_bytes(f"{era}:ver-live:v4-post-dm", 6 * KIB)
        live_r = client.put_object(bucket, key_live, live_b)
        if live_r["status"] != 200 or not live_r["version_id"]:
            raise RollingUpgradeError("SEED_FAILED", f"post-marker put {key_live} failed")
        self.ledger["versioned"][f"{era}:ver_post_marker"] = {
            "bucket": bucket,
            "key": key_live,
            "historical": hist_versions,
            "mid_delete_marker_vid": dm_res["version_id"],
            "active_delete_marker": False,
            "live": {"vid": live_r["version_id"], "sha256": sha256_hex(live_b), "size": len(live_b)},
            "era": era,
        }

        # 2) 3 historical versions + active DeleteMarker at HEAD
        key_dm = f"{era.lower()}-ver-active-dm"
        dm_hist: list[dict[str, Any]] = []
        for v_num in (1, 2, 3):
            b = deterministic_bytes(f"{era}:ver-dm:v{v_num}", 3 * KIB + v_num * 128)
            r = client.put_object(bucket, key_dm, b)
            if r["status"] != 200 or not r["version_id"]:
                raise RollingUpgradeError("SEED_FAILED", f"versioned put {key_dm} v{v_num} missing VersionId")
            dm_hist.append({"vid": r["version_id"], "sha256": sha256_hex(b), "size": len(b)})
        head_dm = client.delete_object(bucket, key_dm)
        if head_dm["status"] not in (200, 204) or not head_dm["version_id"]:
            raise RollingUpgradeError("SEED_FAILED", f"active delete marker on {key_dm} missing VersionId")
        self.ledger["versioned"][f"{era}:ver_active_dm"] = {
            "bucket": bucket,
            "key": key_dm,
            "historical": dm_hist,
            "active_delete_marker_vid": head_dm["version_id"],
            "active_delete_marker": True,
            "era": era,
        }

    def _seed_worm_cohort(self, node_idx: int, era: str) -> None:
        client = self.ctrl.client(node_idx)
        bucket = self.BUCKETS["worm"]
        for mode_label, mode in (("compliance", "COMPLIANCE"), ("governance", "GOVERNANCE")):
            key = f"{era.lower()}-worm-{mode_label}"
            body = deterministic_bytes(f"{era}:worm:{mode_label}", 8 * KIB)
            res = client.put_object(bucket, key, body)
            if res["status"] != 200 or not res["version_id"]:
                raise RollingUpgradeError("SEED_FAILED", f"WORM put {key} failed or missing VersionId")
            client.put_object_retention(bucket, key, mode, WORM_RETAIN_UNTIL, version_id=res["version_id"])
            self.ledger["worm"][f"{era}:worm:{mode_label}"] = {
                "bucket": bucket,
                "key": key,
                "version_id": res["version_id"],
                "mode": mode,
                "retain_until": WORM_RETAIN_UNTIL,
                "legal_hold": "OFF",
                "size": len(body),
                "sha256": sha256_hex(body),
                "era": era,
            }

        lh_key = f"{era.lower()}-worm-legal-hold"
        lh_body = deterministic_bytes(f"{era}:worm:legal-hold", 8 * KIB)
        lh_res = client.put_object(bucket, lh_key, lh_body)
        if lh_res["status"] != 200 or not lh_res["version_id"]:
            raise RollingUpgradeError("SEED_FAILED", f"WORM legal-hold put {lh_key} failed")
        client.put_object_legal_hold(bucket, lh_key, "ON", version_id=lh_res["version_id"])
        self.ledger["worm"][f"{era}:worm:legal_hold"] = {
            "bucket": bucket,
            "key": lh_key,
            "version_id": lh_res["version_id"],
            "mode": "",
            "retain_until": "",
            "legal_hold": "ON",
            "size": len(lh_body),
            "sha256": sha256_hex(lh_body),
            "era": era,
        }

    def _seed_sse_cohort(self, node_idx: int, era: str) -> None:
        client = self.ctrl.client(node_idx)
        bucket = self.BUCKETS["sse"]

        # SSE-S3
        s3_key = f"{era.lower()}-enc-sse-s3"
        s3_body = deterministic_bytes(f"{era}:sse-s3", 16 * KIB)
        s3_res = client.put_object(bucket, s3_key, s3_body, headers={"x-amz-server-side-encryption": "AES256"})
        if s3_res["status"] != 200:
            raise RollingUpgradeError("SEED_FAILED", f"SSE-S3 put {s3_key} -> HTTP {s3_res['status']}")
        self.ledger["objects"][f"{era}:sse:s3"] = {
            "bucket": bucket,
            "key": s3_key,
            "size": len(s3_body),
            "sha256": sha256_hex(s3_body),
            "etag": s3_res["etag"],
            "era": era,
            "sse": "SSE-S3",
        }

        # SSE-C
        ssec_key = f"{era.lower()}-enc-sse-c"
        ssec_label = f"{era}:ssec-customer-key"
        ssec_body = deterministic_bytes(f"{era}:sse-c", 16 * KIB)
        ssec_res = client.put_object(bucket, ssec_key, ssec_body, headers=derive_ssec_headers(ssec_label))
        if ssec_res["status"] != 200:
            raise RollingUpgradeError("SEED_FAILED", f"SSE-C put {ssec_key} -> HTTP {ssec_res['status']}")
        self.ledger["objects"][f"{era}:sse:c"] = {
            "bucket": bucket,
            "key": ssec_key,
            "size": len(ssec_body),
            "sha256": sha256_hex(ssec_body),
            "etag": ssec_res["etag"],
            "era": era,
            "sse": "SSE-C",
            "ssec_label": ssec_label,
        }

        # SSE-KMS (optional when KMS enabled)
        if self.cfg.enable_kms:
            kms_key = f"{era.lower()}-enc-sse-kms"
            kms_body = deterministic_bytes(f"{era}:sse-kms", 16 * KIB)
            ctx_b64 = base64.b64encode(json.dumps({"era": era, "suite": "rolling-ha"}).encode("utf-8")).decode("ascii")
            kms_headers = {
                "x-amz-server-side-encryption": "aws:kms",
                "x-amz-server-side-encryption-aws-kms-key-id": self.cfg.kms_key_id,
                "x-amz-server-side-encryption-context": ctx_b64,
            }
            kms_res = client.put_object(bucket, kms_key, kms_body, headers=kms_headers)
            if kms_res["status"] != 200:
                raise RollingUpgradeError("SEED_FAILED", f"SSE-KMS put {kms_key} -> HTTP {kms_res['status']}")
            self.ledger["objects"][f"{era}:sse:kms"] = {
                "bucket": bucket,
                "key": kms_key,
                "size": len(kms_body),
                "sha256": sha256_hex(kms_body),
                "etag": kms_res["etag"],
                "era": era,
                "sse": "SSE-KMS",
                "kms_key_id": self.cfg.kms_key_id,
            }

    def seed_golden_ha(self) -> None:
        """Phase 1: Seed comprehensive production golden state on 100% OLD."""
        self.ctrl.wait_cluster_healthy()
        old_ver = self.ctrl.get_node_version(0)
        self.ledger["old_version"] = old_ver

        c0 = self.ctrl.client(0)
        c0.create_bucket(self.BUCKETS["std"])
        c0.create_bucket(self.BUCKETS["mpu"])
        c0.create_bucket(self.BUCKETS["ver"])
        c0.put_bucket_versioning(self.BUCKETS["ver"], enabled=True)
        c0.create_bucket(self.BUCKETS["worm"], object_lock=True)
        c0.create_bucket(self.BUCKETS["sse"])
        c0.create_bucket(self.BUCKETS["ctrl"])

        self._seed_standard_cohort(0, "OLD")
        self._seed_completed_mpu(1 % len(self.ctrl.nodes), "OLD")
        # Initiate inflight_mpu_old on N3 (index 2) so Phase 2 finishes it on N1 (NEW) and reads via N3 (OLD)
        n3_idx = min(2, len(self.ctrl.nodes) - 1)
        self._seed_inflight_mpu(n3_idx, "inflight_mpu_old", "OLD")
        self._seed_versioned_cohort(0, "OLD")
        self._seed_worm_cohort(1 % len(self.ctrl.nodes), "OLD")
        self._seed_sse_cohort(0, "OLD")

        # Control-plane state on ha-ctrl
        ctrl_bucket = self.BUCKETS["ctrl"]
        policy_doc = {
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "AllowPublicPrefixRead",
                "Effect": "Allow",
                "Principal": "*",
                "Action": ["s3:GetObject"],
                "Resource": [f"arn:aws:s3:::{ctrl_bucket}/public/*"],
            }],
        }
        bucket_tags = {"env": "prod-rolling-ha", "owner": "storage-reliability"}
        obj_tags = {"cohort": "golden-old", "classification": "critical"}
        tagged_key = "ctrl-tagged-object"
        tagged_body = deterministic_bytes("OLD:ctrl:tagged", 2 * KIB)
        put_res = c0.put_object(ctrl_bucket, tagged_key, tagged_body)
        if put_res["status"] != 200:
            raise RollingUpgradeError("SEED_FAILED", f"put {ctrl_bucket}/{tagged_key} failed")
        self.ledger["objects"]["OLD:ctrl:tagged"] = {
            "bucket": ctrl_bucket,
            "key": tagged_key,
            "size": len(tagged_body),
            "sha256": sha256_hex(tagged_body),
            "etag": put_res["etag"],
            "era": "OLD",
            "sse": "NONE",
        }
        c0.put_bucket_policy(ctrl_bucket, policy_doc)
        c0.put_bucket_tagging(ctrl_bucket, bucket_tags)
        c0.put_object_tagging(ctrl_bucket, tagged_key, obj_tags)
        c0.put_bucket_lifecycle(ctrl_bucket, "expire-temp-30d", "temp/", 30)
        quota_bytes = 10 * 1024 * MIB  # 10 GiB
        c0.put_bucket_quota(ctrl_bucket, quota_bytes, "HARD")
        self.ledger["control_plane"][ctrl_bucket] = {
            "policy_resource": f"arn:aws:s3:::{ctrl_bucket}/public/*",
            "bucket_tags": bucket_tags,
            "tagged_objects": {tagged_key: obj_tags},
            "lifecycle": {"id": "expire-temp-30d", "status": "Enabled", "days": 30},
            "quota_bytes": quota_bytes,
        }

        self.prober.prepare()
        self._record_phase("phase1_seed_golden_old", {
            "old_version": old_ver,
            "seeded_objects": len(self.ledger["objects"]),
            "inflight_mpus": list(self.ledger["inflight_mpus"].keys()),
            "worm_objects": len(self.ledger["worm"]),
        })

    # ---- Comprehensive State Verification Helpers ----

    def _verify_all_recorded_state(self, phase_label: str, is_post_rollback: bool = False) -> dict[str, Any]:
        """Verify every object, version, DeleteMarker, WORM lock, SSE key & control-plane rule across nodes."""
        corrupt_code = "P0_ROLLBACK_DATA_CORRUPTION" if is_post_rollback else "P0_UPGRADE_DATA_CORRUPTION"
        n_nodes = len(self.ctrl.nodes)
        verified_objects = 0

        # 1. Verify all standard, multipart, CAS & SSE objects across rotating nodes
        for idx, (logical_id, spec) in enumerate(sorted(self.ledger["objects"].items())):
            client = self.ctrl.client(idx % n_nodes)
            req_headers: dict[str, str] | None = None
            sse_kind = spec.get("sse", "NONE")
            if sse_kind == "SSE-C":
                # Negative check first: bare GET without SSE-C headers MUST be rejected
                bare_res = client.get_object(spec["bucket"], spec["key"])
                if bare_res["status"] == 200:
                    raise RollingUpgradeError(
                        "P0_SSE_PROTECTION_LOST",
                        f"{phase_label}: SSE-C object {spec['bucket']}/{spec['key']} readable without customer key!",
                    )
                # Wrong SSE-C key MUST also be rejected
                wrong_res = client.get_object(
                    spec["bucket"],
                    spec["key"],
                    headers=derive_ssec_headers("wrong-customer-key"),
                )
                if wrong_res["status"] == 200:
                    raise RollingUpgradeError(
                        "P0_SSE_PROTECTION_LOST",
                        f"{phase_label}: SSE-C object {spec['bucket']}/{spec['key']} readable with wrong customer key!",
                    )
                req_headers = derive_ssec_headers(spec["ssec_label"])

            res = client.get_object(spec["bucket"], spec["key"], headers=req_headers)
            if res["status"] != 200:
                raise RollingUpgradeError(
                    corrupt_code,
                    f"{phase_label}: {logical_id} ({spec['bucket']}/{spec['key']}) GET -> HTTP {res['status']} ({res['error_code']})",
                )
            if res["size"] != spec["size"] or res["sha256"] != spec["sha256"]:
                raise RollingUpgradeError(
                    corrupt_code,
                    f"{phase_label}: {logical_id} ({spec['bucket']}/{spec['key']}) byte corruption! "
                    f"expected size={spec['size']} sha256={spec['sha256']}, got size={res['size']} sha256={res['sha256']}",
                )
            if sse_kind == "SSE-S3":
                if res["headers"].get("x-amz-server-side-encryption") != "AES256":
                    raise RollingUpgradeError(
                        "P0_SSE_PROTECTION_LOST",
                        f"{phase_label}: {logical_id} lost SSE-S3 AES256 header: {res['headers']}",
                    )
            elif sse_kind == "SSE-KMS":
                if res["headers"].get("x-amz-server-side-encryption") != "aws:kms":
                    raise RollingUpgradeError(
                        "P0_SSE_PROTECTION_LOST",
                        f"{phase_label}: {logical_id} lost SSE-KMS aws:kms header: {res['headers']}",
                    )
            verified_objects += 1

        # 2. Verify all versioned histories & DeleteMarkers
        verified_versions = 0
        for idx, (v_id, v_spec) in enumerate(sorted(self.ledger["versioned"].items())):
            client = self.ctrl.client(idx % n_nodes)
            bucket = v_spec["bucket"]
            key = v_spec["key"]
            for h_ver in v_spec["historical"]:
                r = client.get_object(bucket, key, version_id=h_ver["vid"])
                if r["status"] != 200 or r["size"] != h_ver["size"] or r["sha256"] != h_ver["sha256"]:
                    raise RollingUpgradeError(
                        corrupt_code,
                        f"{phase_label}: historical version {v_id} vid={h_ver['vid']} corrupt or missing (HTTP {r['status']})",
                    )
                verified_versions += 1

            listing = client.list_object_versions(bucket, prefix=key)
            dm_vids = {
                dm["VersionId"]: dm
                for dm in listing["DeleteMarkers"]
                if dm.get("Key") == key
            }
            if v_spec["active_delete_marker"]:
                bare = client.get_object(bucket, key)
                if bare["status"] != 404:
                    raise RollingUpgradeError(
                        corrupt_code,
                        f"{phase_label}: bare GET on active DeleteMarker {bucket}/{key} returned HTTP {bare['status']} (expected 404)",
                    )
                adm_vid = v_spec["active_delete_marker_vid"]
                if adm_vid not in dm_vids or not dm_vids[adm_vid].get("IsLatest"):
                    raise RollingUpgradeError(
                        corrupt_code,
                        f"{phase_label}: active DeleteMarker {adm_vid} missing or not IsLatest on {bucket}/{key}",
                    )
            else:
                mid_dm = v_spec["mid_delete_marker_vid"]
                if mid_dm not in dm_vids:
                    raise RollingUpgradeError(
                        corrupt_code,
                        f"{phase_label}: historical DeleteMarker {mid_dm} lost from version chain on {bucket}/{key}",
                    )
                live = v_spec["live"]
                bare = client.get_object(bucket, key)
                if bare["status"] != 200 or bare["sha256"] != live["sha256"] or bare["size"] != live["size"]:
                    raise RollingUpgradeError(
                        corrupt_code,
                        f"{phase_label}: post-marker live version on {bucket}/{key} corrupt or unreadable",
                    )
                verified_versions += 1

        # 3. Verify WORM retention & LegalHold metadata AND active delete enforcement
        verified_worm = 0
        for idx, (w_id, w_spec) in enumerate(sorted(self.ledger["worm"].items())):
            client = self.ctrl.client(idx % n_nodes)
            bucket = w_spec["bucket"]
            key = w_spec["key"]
            vid = w_spec["version_id"]

            r = client.get_object(bucket, key, version_id=vid)
            if r["status"] != 200 or r["sha256"] != w_spec["sha256"] or r["size"] != w_spec["size"]:
                raise RollingUpgradeError(
                    corrupt_code,
                    f"{phase_label}: WORM object {w_id} ({bucket}/{key}@{vid}) corrupt or missing (HTTP {r['status']})",
                )
            if w_spec["mode"]:
                ret = client.get_object_retention(bucket, key, version_id=vid)
                if ret["mode"] != w_spec["mode"] or not ret["retain_until"].startswith("2099-01-01"):
                    raise RollingUpgradeError(
                        "P0_WORM_RETENTION_LOST",
                        f"{phase_label}: WORM retention metadata lost on {w_id}: got {ret}",
                    )
            if w_spec["legal_hold"] == "ON":
                lh = client.get_object_legal_hold(bucket, key, version_id=vid)
                if lh != "ON":
                    raise RollingUpgradeError(
                        "P0_WORM_RETENTION_LOST",
                        f"{phase_label}: WORM LegalHold lost on {w_id}: got {lh!r}",
                    )

            # Attempt prohibited versioned deletion -> MUST return 403 AccessDenied
            del_res = client.delete_object(bucket, key, version_id=vid, bypass_governance=False)
            if del_res["status"] != 403:
                raise RollingUpgradeError(
                    "P0_WORM_RETENTION_LOST",
                    f"{phase_label}: WORM {w_id} allowed versioned DELETE (HTTP {del_res['status']}, expected 403)!",
                )
            if w_spec["mode"] == "COMPLIANCE":
                bypass_res = client.delete_object(bucket, key, version_id=vid, bypass_governance=True)
                if bypass_res["status"] != 403:
                    raise RollingUpgradeError(
                        "P0_WORM_RETENTION_LOST",
                        f"{phase_label}: WORM COMPLIANCE {w_id} allowed governance-bypass DELETE (HTTP {bypass_res['status']})!",
                    )
            # Re-verify HEAD still intact after rejected deletes
            post_head = client.head_object(bucket, key, version_id=vid)
            if post_head["status"] != 200:
                raise RollingUpgradeError(
                    "P0_WORM_RETENTION_LOST",
                    f"{phase_label}: WORM {w_id} disappeared after rejected DELETE!",
                )
            verified_worm += 1

        # 4. Verify Bucket Control-Plane state (Policy, Bucket Tags, Object Tags, Lifecycle, Quota)
        for ctrl_bucket, c_spec in self.ledger["control_plane"].items():
            c_client = self.ctrl.client((n_nodes - 1) % n_nodes)
            pol = c_client.get_bucket_policy(ctrl_bucket)
            pol_raw = json.dumps(pol)
            if c_spec["policy_resource"] not in pol_raw:
                raise RollingUpgradeError(
                    "P0_CONTROL_PLANE_LOST",
                    f"{phase_label}: bucket policy resource {c_spec['policy_resource']} missing: {pol_raw}",
                )
            b_tags = c_client.get_bucket_tagging(ctrl_bucket)
            if b_tags != c_spec["bucket_tags"]:
                raise RollingUpgradeError(
                    "P0_CONTROL_PLANE_LOST",
                    f"{phase_label}: bucket tags drifted: expected {c_spec['bucket_tags']}, got {b_tags}",
                )
            for t_key, expected_otags in c_spec["tagged_objects"].items():
                got_otags = c_client.get_object_tagging(ctrl_bucket, t_key)
                if got_otags != expected_otags:
                    raise RollingUpgradeError(
                        "P0_CONTROL_PLANE_LOST",
                        f"{phase_label}: object tags drifted on {t_key}: expected {expected_otags}, got {got_otags}",
                    )
            lc = c_client.get_bucket_lifecycle(ctrl_bucket)
            exp_lc = c_spec["lifecycle"]
            if not any(
                r["id"] == exp_lc["id"] and r["status"] == exp_lc["status"] and r["days"] == exp_lc["days"]
                for r in lc["rules"]
            ):
                raise RollingUpgradeError(
                    "P0_CONTROL_PLANE_LOST",
                    f"{phase_label}: lifecycle rule {exp_lc} missing in {lc}",
                )
            q_doc = c_client.get_bucket_quota(ctrl_bucket)
            got_quota = q_doc.get("quota")
            if got_quota != c_spec["quota_bytes"]:
                raise RollingUpgradeError(
                    "P0_CONTROL_PLANE_LOST",
                    f"{phase_label}: bucket quota drifted: expected {c_spec['quota_bytes']}, got {q_doc}",
                )

        return {
            "verified_objects": verified_objects,
            "verified_versions": verified_versions,
            "verified_worm_locks": verified_worm,
            "verified_control_plane_buckets": len(self.ledger["control_plane"]),
        }

    # ---- Phase 2: Rolling 50/50 Mixed-Version Upgrade (UPG-501 & UPG-502) ----

    def run_phase2_mixed_upgrade(self) -> None:
        n_nodes = len(self.ctrl.nodes)
        midpoint = max(1, n_nodes // 2)  # 2 of 4 nodes -> 50/50 mixed state

        # Case UPG-501: Upgrade N1..N_{midpoint} one at a time under active HA prober
        rec_501 = self.cases["UPG-501"]
        t0 = time.monotonic()
        try:
            self.prober.start()
            self.prober.pump_burst(self.cfg.prober_burst_per_step)
            for idx in range(midpoint):
                self.ctrl.switch_node_binary(idx, "NEW", wait_ready=True)
                self.prober.pump_burst(self.cfg.prober_burst_per_step)
                self.ctrl.wait_cluster_healthy()

            new_ver = self.ctrl.get_node_version(0)
            self.ledger["new_version"] = new_ver
            if (
                not self.cfg.allow_same_version
                and self.ledger["old_version"] != "unknown"
                and new_ver == self.ledger["old_version"]
            ):
                raise RollingUpgradeError(
                    "SAME_VERSION_UPGRADE",
                    f"node version did not change after upgrading N1 to NEW ({new_ver})",
                )

            node_versions = {self.ctrl.nodes[i].name: self.ctrl.get_node_version(i) for i in range(n_nodes)}
            cluster_health = self.ctrl.wait_cluster_healthy()
            prober_snap = self.prober.summary()
            if not prober_snap["sla_passed"]:
                raise RollingUpgradeError(
                    "P1_HA_PROBER_5XX_SPIKE" if prober_snap["http_5xx_count"] > 0 else "P1_HA_SLA_VIOLATION",
                    f"HA prober SLA failed during rolling bounce to 50/50 mixed window: {json.dumps(prober_snap)}",
                )
            rec_501.status = "PASS"
            rec_501.details = {
                "mixed_node_versions": node_versions,
                "cluster_health": cluster_health,
                "prober_midpoint": prober_snap,
            }
            self._record_phase("phase2a_mixed_50_50_reached", rec_501.details)
        except RollingUpgradeError as exc:
            rec_501.status = "FAIL"
            rec_501.failure_code = exc.code
            rec_501.error = exc.detail
            self._add_failure_code(exc.code)
        finally:
            rec_501.duration_ms = (time.monotonic() - t0) * 1000.0

        # Case UPG-502: Cross-version MPU, PeerDisk & RemoteLocker CAS while pinned at 50/50
        rec_502 = self.cases["UPG-502"]
        t1 = time.monotonic()
        try:
            new_idx_a = 0
            new_idx_b = min(1, midpoint - 1)
            old_idx_a = midpoint
            old_idx_b = n_nodes - 1

            # 1) Finish inflight_mpu_old (started on OLD) via NEW (N1), read & verify SHA-256 via OLD (N3)
            mpu_old = self.ledger["inflight_mpus"]["inflight_mpu_old"]
            part2_old = deterministic_bytes(mpu_old["part2_seed"], mpu_old["part2_size"])
            etag2_old = self.ctrl.client(new_idx_a).upload_part(
                mpu_old["bucket"], mpu_old["key"], mpu_old["upload_id"], 2, part2_old
            )
            comp_old = self.ctrl.client(new_idx_a).complete_multipart_upload(
                mpu_old["bucket"],
                mpu_old["key"],
                mpu_old["upload_id"],
                [(1, mpu_old["part1_etag"]), (2, etag2_old)],
            )
            mpu_old["completed"] = True
            read_from_old = self.ctrl.client(old_idx_a).get_object(mpu_old["bucket"], mpu_old["key"])
            if (
                read_from_old["status"] != 200
                or read_from_old["size"] != mpu_old["total_size"]
                or read_from_old["sha256"] != mpu_old["total_sha256"]
            ):
                raise RollingUpgradeError(
                    "P0_MIXED_VERSION_RPC_INCOMPATIBLE",
                    f"inflight_mpu_old completed on NEW unreadable/corrupt on OLD: status={read_from_old['status']} "
                    f"sha256={read_from_old['sha256']} expected={mpu_old['total_sha256']}",
                )
            self.ledger["objects"]["MIXED:inflight_mpu_old"] = {
                "bucket": mpu_old["bucket"],
                "key": mpu_old["key"],
                "size": mpu_old["total_size"],
                "sha256": mpu_old["total_sha256"],
                "etag": comp_old["etag"],
                "era": "MIXED_UPGRADE",
                "sse": "NONE",
            }

            # 2) Initiate inflight_mpu_new on NEW (N1), complete + verify via OLD (N4)
            new_mpu_key = "mixed-inflight-mpu-new"
            p1_new = deterministic_bytes("inflight_mpu_new:p1", MPU_PART1_BYTES)
            p2_new = deterministic_bytes("inflight_mpu_new:p2", MPU_TAIL_BYTES)
            full_new_sha = sha256_hex(p1_new + p2_new)
            uid_new = self.ctrl.client(new_idx_a).create_multipart_upload(self.BUCKETS["mpu"], new_mpu_key)
            e1_new = self.ctrl.client(new_idx_a).upload_part(self.BUCKETS["mpu"], new_mpu_key, uid_new, 1, p1_new)
            e2_new = self.ctrl.client(old_idx_b).upload_part(self.BUCKETS["mpu"], new_mpu_key, uid_new, 2, p2_new)
            comp_new = self.ctrl.client(old_idx_b).complete_multipart_upload(
                self.BUCKETS["mpu"], new_mpu_key, uid_new, [(1, e1_new), (2, e2_new)]
            )
            for check_idx in (old_idx_b, new_idx_b):
                got_new = self.ctrl.client(check_idx).get_object(self.BUCKETS["mpu"], new_mpu_key)
                if got_new["status"] != 200 or got_new["sha256"] != full_new_sha:
                    raise RollingUpgradeError(
                        "P0_MIXED_VERSION_RPC_INCOMPATIBLE",
                        f"inflight_mpu_new verification failed on node {self.ctrl.nodes[check_idx].name}: HTTP {got_new['status']}",
                    )
            self.ledger["objects"]["MIXED:inflight_mpu_new"] = {
                "bucket": self.BUCKETS["mpu"],
                "key": new_mpu_key,
                "size": len(p1_new) + len(p2_new),
                "sha256": full_new_sha,
                "etag": comp_new["etag"],
                "era": "MIXED_UPGRADE",
                "sse": "NONE",
            }

            # 3) Cross-version PeerDisk + RemoteLocker CAS: write on NEW (N2), read & If-Match CAS update on OLD (N3)
            cas_key = "mixed-cross-peer-cas"
            cas_v1 = deterministic_bytes("mixed:cas:v1", 64 * KIB)
            put_v1 = self.ctrl.client(new_idx_b).put_object(self.BUCKETS["std"], cas_key, cas_v1)
            if put_v1["status"] != 200 or not put_v1["etag"]:
                raise RollingUpgradeError(
                    "P0_MIXED_VERSION_RPC_INCOMPATIBLE",
                    f"PUT on NEW ({self.ctrl.nodes[new_idx_b].name}) during 50/50 mixed state failed: HTTP {put_v1['status']}",
                )
            read_v1 = self.ctrl.client(old_idx_a).get_object(self.BUCKETS["std"], cas_key)
            if read_v1["status"] != 200 or read_v1["sha256"] != sha256_hex(cas_v1):
                raise RollingUpgradeError(
                    "P0_MIXED_VERSION_RPC_INCOMPATIBLE",
                    f"PeerDisk cross-version read on OLD ({self.ctrl.nodes[old_idx_a].name}) failed: HTTP {read_v1['status']}",
                )
            cas_v2 = deterministic_bytes("mixed:cas:v2", 64 * KIB)
            put_v2 = self.ctrl.client(old_idx_a).put_object(
                self.BUCKETS["std"],
                cas_key,
                cas_v2,
                headers={"If-Match": f'"{put_v1["etag"]}"'},
            )
            if put_v2["status"] != 200:
                raise RollingUpgradeError(
                    "P0_MIXED_VERSION_RPC_INCOMPATIBLE",
                    f"RemoteLocker cross-version If-Match CAS on OLD failed: HTTP {put_v2['status']} ({put_v2['error_code']})",
                )
            # Stale ETag on NEW must fail with 412 PreconditionFailed
            stale_cas = self.ctrl.client(new_idx_a).put_object(
                self.BUCKETS["std"],
                cas_key,
                cas_v1,
                headers={"If-Match": f'"{put_v1["etag"]}"'},
            )
            if stale_cas["status"] != 412:
                raise RollingUpgradeError(
                    "P0_MIXED_VERSION_RPC_INCOMPATIBLE",
                    f"stale If-Match on NEW expected 412 PreconditionFailed, got HTTP {stale_cas['status']}",
                )
            self.ledger["objects"]["MIXED:cross_peer_cas"] = {
                "bucket": self.BUCKETS["std"],
                "key": cas_key,
                "size": len(cas_v2),
                "sha256": sha256_hex(cas_v2),
                "etag": put_v2["etag"],
                "era": "MIXED_UPGRADE",
                "sse": "NONE",
            }
            self.prober.pump_burst(self.cfg.prober_burst_per_step)
            rec_502.status = "PASS"
            rec_502.details = {
                "inflight_mpu_old_sha256": mpu_old["total_sha256"],
                "inflight_mpu_new_sha256": full_new_sha,
                "cross_peer_cas_etag": put_v2["etag"],
            }
            self._record_phase("phase2b_mixed_50_50_rpc_verified", rec_502.details)
        except RollingUpgradeError as exc:
            rec_502.status = "FAIL"
            rec_502.failure_code = exc.code
            rec_502.error = exc.detail
            self._add_failure_code(exc.code)
        finally:
            rec_502.duration_ms = (time.monotonic() - t1) * 1000.0

    # ---- Phase 3: Abrupt SIGKILL Crash During Remaining Upgrade & 100% NEW Verification (UPG-503) ----

    def run_phase3_crash_and_complete_upgrade(self) -> None:
        n_nodes = len(self.ctrl.nodes)
        midpoint = max(1, n_nodes // 2)
        crash_idx = min(midpoint, n_nodes - 1)  # N3 (index 2)

        rec_503 = self.cases["UPG-503"]
        t0 = time.monotonic()
        try:
            # Upgrade N3 to NEW, inject abrupt SIGKILL mid-startup / mid-traffic
            self.ctrl.switch_node_binary(crash_idx, "NEW", wait_ready=False)
            if self.cfg.crash_delay_ms > 0:
                time.sleep(self.cfg.crash_delay_ms / 1000.0)
            self.ctrl.sigkill_node(crash_idx)
            # Exercise background HA traffic across surviving 3-of-4 quorum while N3 is dead!
            self.prober.pump_burst(self.cfg.prober_burst_per_step)

            # Recover N3 and wait for cluster quorum health
            self.ctrl.start_node(crash_idx, wait_ready=True)
            self.ctrl.wait_cluster_healthy()
            self.prober.pump_burst(self.cfg.prober_burst_per_step)

            # Upgrade remaining nodes (N4) to reach 100% NEW
            for idx in range(crash_idx + 1, n_nodes):
                self.ctrl.switch_node_binary(idx, "NEW", wait_ready=True)
                self.prober.pump_burst(self.cfg.prober_burst_per_step)

            health_100_new = self.ctrl.wait_cluster_healthy()
            versions_100_new = {self.ctrl.nodes[i].name: self.ctrl.get_node_version(i) for i in range(n_nodes)}
            verify_summary = self._verify_all_recorded_state("100%_NEW", is_post_rollback=False)

            prober_snap = self.prober.summary()
            if not prober_snap["sla_passed"]:
                raise RollingUpgradeError(
                    "P1_HA_PROBER_5XX_SPIKE" if prober_snap["http_5xx_count"] > 0 else "P1_HA_SLA_VIOLATION",
                    f"HA prober SLA failed during Phase 3 crash/upgrade to 100% NEW: {json.dumps(prober_snap)}",
                )

            rec_503.status = "PASS"
            rec_503.details = {
                "crashed_node": self.ctrl.nodes[crash_idx].name,
                "node_versions_100_new": versions_100_new,
                "cluster_health_100_new": health_100_new,
                "verification": verify_summary,
            }
            self._record_phase("phase3_crash_recovery_100_new", rec_503.details)
        except RollingUpgradeError as exc:
            rec_503.status = "FAIL"
            rec_503.failure_code = exc.code
            rec_503.error = exc.detail
            self._add_failure_code(exc.code)
        finally:
            rec_503.duration_ms = (time.monotonic() - t0) * 1000.0

    # ---- Phase 4: Seed NEW-Era Data & Execute Live Reverse Rolling Downgrade (UPG-504 & UPG-505) ----

    def run_phase4_seed_new_and_rollback(self) -> None:
        n_nodes = len(self.ctrl.nodes)
        midpoint_count = max(1, n_nodes // 2)

        rec_504 = self.cases["UPG-504"]
        rec_505 = self.cases["UPG-505"]
        t0 = time.monotonic()
        downgrade_refused_cleanly = False

        try:
            self.prober.start()
            # 1) Seed fresh NEW-era cohort across all critical types on 100% NEW
            self._seed_standard_cohort(0, "NEW")
            self._seed_completed_mpu(1 % n_nodes, "NEW")
            self._seed_versioned_cohort(2 % n_nodes, "NEW")
            self._seed_worm_cohort(3 % n_nodes, "NEW")
            self._seed_sse_cohort(0, "NEW")
            if not self.cfg.expect_incompatible_downgrade:
                self._seed_inflight_mpu(0, "inflight_mpu_rollback", "NEW")

            ctrl_bucket = self.BUCKETS["ctrl"]
            new_tagged_key = "ctrl-new-era-tagged"
            new_tagged_body = deterministic_bytes("NEW:ctrl:tagged", 2 * KIB)
            put_nt = self.ctrl.client(0).put_object(ctrl_bucket, new_tagged_key, new_tagged_body)
            if put_nt["status"] != 200:
                raise RollingUpgradeError("SEED_FAILED", f"put {ctrl_bucket}/{new_tagged_key} failed")
            new_otags = {"cohort": "golden-new", "rollback": "must-survive"}
            self.ctrl.client(0).put_object_tagging(ctrl_bucket, new_tagged_key, new_otags)
            self.ledger["objects"]["NEW:ctrl:tagged"] = {
                "bucket": ctrl_bucket,
                "key": new_tagged_key,
                "size": len(new_tagged_body),
                "sha256": sha256_hex(new_tagged_body),
                "etag": put_nt["etag"],
                "era": "NEW",
                "sse": "NONE",
            }
            self.ledger["control_plane"][ctrl_bucket]["tagged_objects"][new_tagged_key] = new_otags

            # 2) Reverse rolling downgrade: N4 -> N3 (pause at 50/50 rollback midpoint) -> N2 -> N1
            reverse_order = list(reversed(range(n_nodes)))
            first_half = reverse_order[:midpoint_count]   # [3, 2] -> N4, N3
            second_half = reverse_order[midpoint_count:]  # [1, 0] -> N2, N1

            if self.cfg.expect_incompatible_downgrade:
                target_idx = first_half[0]
                try:
                    self.ctrl.switch_node_binary(target_idx, "OLD", wait_ready=True)
                except StartupRefusedError as refused:
                    downgrade_refused_cleanly = True
                    # Surviving NEW quorum (N1..N3) must still serve 100% intact data with zero corruption!
                    surviving = [i for i in range(n_nodes) if i != target_idx]
                    self.ctrl.wait_cluster_healthy(indices=surviving)
                    rec_504.status = "PASS"
                    rec_504.details = {
                        "expect_incompatible_downgrade": True,
                        "fail_closed_node": self.ctrl.nodes[target_idx].name,
                        "refusal_reason": refused.detail,
                    }
                else:
                    raise RollingUpgradeError(
                        "EXPECTED_DOWNGRADE_REFUSAL_MISSING",
                        "downgrade to OLD succeeded despite --expect-incompatible-downgrade!",
                    )
            else:
                for idx in first_half:
                    try:
                        self.ctrl.switch_node_binary(idx, "OLD", wait_ready=True)
                    except StartupRefusedError as exc:
                        raise RollingUpgradeError("DOWNGRADE_STARTUP_REFUSED", exc.detail) from exc
                    self.prober.pump_burst(self.cfg.prober_burst_per_step)
                    self.ctrl.wait_cluster_healthy()

                # At 50/50 NEW -> OLD mixed-rollback midpoint (N4,N3 = OLD; N2,N1 = NEW)
                midpoint_health = self.ctrl.wait_cluster_healthy()
                midpoint_versions = {self.ctrl.nodes[i].name: self.ctrl.get_node_version(i) for i in range(n_nodes)}

                # Complete inflight_mpu_rollback (initiated on NEW N1) on OLD (N4) & read from OLD (N3) + NEW (N1)
                mpu_rb = self.ledger["inflight_mpus"]["inflight_mpu_rollback"]
                old_node_idx = first_half[0]
                new_node_idx = second_half[-1]
                p2_rb = deterministic_bytes(mpu_rb["part2_seed"], mpu_rb["part2_size"])
                e2_rb = self.ctrl.client(old_node_idx).upload_part(
                    mpu_rb["bucket"], mpu_rb["key"], mpu_rb["upload_id"], 2, p2_rb
                )
                comp_rb = self.ctrl.client(old_node_idx).complete_multipart_upload(
                    mpu_rb["bucket"],
                    mpu_rb["key"],
                    mpu_rb["upload_id"],
                    [(1, mpu_rb["part1_etag"]), (2, e2_rb)],
                )
                mpu_rb["completed"] = True
                for check_i in (old_node_idx, new_node_idx):
                    got_rb = self.ctrl.client(check_i).get_object(mpu_rb["bucket"], mpu_rb["key"])
                    if got_rb["status"] != 200 or got_rb["sha256"] != mpu_rb["total_sha256"]:
                        raise RollingUpgradeError(
                            "P0_ROLLBACK_DATA_CORRUPTION",
                            f"50/50 rollback midpoint MPU read failed on {self.ctrl.nodes[check_i].name}: HTTP {got_rb['status']}",
                        )
                self.ledger["objects"]["MIXED_ROLLBACK:inflight_mpu_rollback"] = {
                    "bucket": mpu_rb["bucket"],
                    "key": mpu_rb["key"],
                    "size": mpu_rb["total_size"],
                    "sha256": mpu_rb["total_sha256"],
                    "etag": comp_rb["etag"],
                    "era": "MIXED_ROLLBACK",
                    "sse": "NONE",
                }

                # Spot-check readability of NEW-era standard object on OLD node at 50/50 midpoint
                new_2m = self.ledger["objects"]["NEW:std:2mib"]
                mid_get = self.ctrl.client(old_node_idx).get_object(new_2m["bucket"], new_2m["key"])
                if mid_get["status"] != 200 or mid_get["sha256"] != new_2m["sha256"]:
                    raise RollingUpgradeError(
                        "P0_ROLLBACK_DATA_CORRUPTION",
                        f"NEW-era 2MiB object unreadable/corrupt on OLD at 50/50 rollback midpoint: HTTP {mid_get['status']}",
                    )

                # Downgrade remaining nodes (N2 -> N1) to reach 100% OLD
                for idx in second_half:
                    try:
                        self.ctrl.switch_node_binary(idx, "OLD", wait_ready=True)
                    except StartupRefusedError as exc:
                        raise RollingUpgradeError("DOWNGRADE_STARTUP_REFUSED", exc.detail) from exc
                    self.prober.pump_burst(self.cfg.prober_burst_per_step)
                    self.ctrl.wait_cluster_healthy()

                final_versions = {self.ctrl.nodes[i].name: self.ctrl.get_node_version(i) for i in range(n_nodes)}
                rec_504.status = "PASS"
                rec_504.details = {
                    "midpoint_versions": midpoint_versions,
                    "midpoint_health": midpoint_health,
                    "final_versions_100_old": final_versions,
                }
                self._record_phase("phase4_rolling_downgrade_100_old", rec_504.details)
        except RollingUpgradeError as exc:
            rec_504.status = "FAIL"
            rec_504.failure_code = exc.code
            rec_504.error = exc.detail
            self._add_failure_code(exc.code)
        finally:
            rec_504.duration_ms = (time.monotonic() - t0) * 1000.0

        # Case UPG-505: Post-rollback 100% OLD full data integrity, WORM, SSE, control-plane & fresh CRUD
        t1 = time.monotonic()
        try:
            self.prober.pump_burst(self.cfg.prober_burst_per_step)
            self.prober.stop()

            if downgrade_refused_cleanly and self.cfg.expect_incompatible_downgrade:
                # Restore failed-closed node back to NEW or verify surviving quorum zero-corruption
                surviving = [i for i in range(n_nodes) if not self.ctrl.is_planned_bouncing(i)]
                # Temporarily bind verification to surviving healthy nodes
                verify_summary = self._verify_surviving_after_refused_downgrade(surviving)
                rec_505.status = "PASS"
                rec_505.details = {
                    "mode": "expect_incompatible_downgrade_fail_closed",
                    "surviving_verification": verify_summary,
                }
                return

            if rec_504.status != "PASS":
                raise RollingUpgradeError(
                    rec_504.failure_code or "ROLLBACK_INCOMPLETE",
                    f"cannot certify 100% OLD state because UPG-504 failed: {rec_504.error}",
                )

            health_100_old = self.ctrl.wait_cluster_healthy()
            verify_summary = self._verify_all_recorded_state("100%_OLD_POST_ROLLBACK", is_post_rollback=True)

            # Fresh post-rollback PUT / GET / CAS / DELETE across all 4 OLD nodes
            fresh_key = "post-rollback-fresh-crud"
            fresh_v1 = deterministic_bytes("post-rollback:v1", 32 * KIB)
            p_res = self.ctrl.client(0).put_object(self.BUCKETS["std"], fresh_key, fresh_v1)
            if p_res["status"] != 200:
                raise RollingUpgradeError("POST_ROLLBACK_CRUD_FAILED", f"fresh PUT on 100% OLD -> HTTP {p_res['status']}")
            g_res = self.ctrl.client((n_nodes - 1) % n_nodes).get_object(self.BUCKETS["std"], fresh_key)
            if g_res["status"] != 200 or g_res["sha256"] != sha256_hex(fresh_v1):
                raise RollingUpgradeError("P0_ROLLBACK_DATA_CORRUPTION", "fresh post-rollback GET mismatch across nodes")
            fresh_v2 = deterministic_bytes("post-rollback:v2", 16 * KIB)
            cas_res = self.ctrl.client(1 % n_nodes).put_object(
                self.BUCKETS["std"],
                fresh_key,
                fresh_v2,
                headers={"If-Match": f'"{p_res["etag"]}"'},
            )
            if cas_res["status"] != 200:
                raise RollingUpgradeError("POST_ROLLBACK_CRUD_FAILED", f"fresh CAS PUT on 100% OLD -> HTTP {cas_res['status']}")
            d_res = self.ctrl.client(2 % n_nodes).delete_object(self.BUCKETS["std"], fresh_key)
            if d_res["status"] not in (200, 204):
                raise RollingUpgradeError("POST_ROLLBACK_CRUD_FAILED", f"fresh DELETE on 100% OLD -> HTTP {d_res['status']}")
            gone = self.ctrl.client(0).get_object(self.BUCKETS["std"], fresh_key)
            if gone["status"] != 404:
                raise RollingUpgradeError("POST_ROLLBACK_CRUD_FAILED", f"deleted object still returned HTTP {gone['status']}")

            prober_final = self.prober.summary()
            if not prober_final["sla_passed"]:
                raise RollingUpgradeError(
                    "P1_HA_PROBER_5XX_SPIKE" if prober_final["http_5xx_count"] > 0 else "P1_HA_SLA_VIOLATION",
                    f"End-to-end HA prober SLA failed across upgrade+rollback: {json.dumps(prober_final)}",
                )

            rec_505.status = "PASS"
            rec_505.details = {
                "cluster_health_100_old": health_100_old,
                "verification": verify_summary,
                "fresh_post_rollback_crud": "PASS",
                "ha_prober_final": prober_final,
            }
            self._record_phase("phase5_post_rollback_verified", rec_505.details)
        except RollingUpgradeError as exc:
            rec_505.status = "FAIL"
            rec_505.failure_code = exc.code
            rec_505.error = exc.detail
            self._add_failure_code(exc.code)
        finally:
            self.prober.stop()
            rec_505.duration_ms = (time.monotonic() - t1) * 1000.0

    def _verify_surviving_after_refused_downgrade(self, surviving: list[int]) -> dict[str, Any]:
        checked = 0
        for idx, (logical_id, spec) in enumerate(sorted(self.ledger["objects"].items())):
            client = self.ctrl.client(surviving[idx % len(surviving)])
            headers = derive_ssec_headers(spec["ssec_label"]) if spec.get("sse") == "SSE-C" else None
            res = client.get_object(spec["bucket"], spec["key"], headers=headers)
            if res["status"] != 200 or res["sha256"] != spec["sha256"]:
                raise RollingUpgradeError(
                    "P0_ROLLBACK_DATA_CORRUPTION",
                    f"silent corruption on surviving quorum after fail-closed downgrade ({logical_id})",
                )
            checked += 1
        return {"surviving_nodes": [self.ctrl.nodes[i].name for i in surviving], "checked_objects": checked}

    # ---- Persistence & Reporting ----

    def save_state(self, state_path: Path) -> None:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "ledger": self.ledger,
            "cases": {k: v.to_dict() for k, v in self.cases.items()},
            "failure_codes": self.failure_codes,
            "prober": {
                "total_ops": self.prober.total_ops,
                "successful_ops": self.prober.successful_ops,
                "failed_ops": self.prober.failed_ops,
                "http_5xx_count": self.prober.http_5xx_count,
                "corruption_count": self.prober.corruption_count,
                "unhandled_transport_errors": self.prober.unhandled_transport_errors,
                "planned_bounce_failovers": self.prober.planned_bounce_failovers,
                "latencies_ms": self.prober._latencies_ms[-5000:],
                "op_counts": self.prober._op_counts,
                "errors": self.prober.errors,
                "live_objects": {k: list(v) for k, v in self.prober._live_objects.items()},
                "cas_etag": self.prober._cas_etag,
            },
        }
        state_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    def load_state(self, state_path: Path) -> None:
        raw = json.loads(state_path.read_text(encoding="utf-8"))
        self.ledger = raw["ledger"]
        for cid, cdict in raw.get("cases", {}).items():
            if cid in self.cases:
                self.cases[cid] = CaseRecord(
                    id=cdict["id"],
                    name=cdict["name"],
                    status=cdict["status"],
                    duration_ms=cdict.get("duration_ms", 0.0),
                    failure_code=cdict.get("failure_code", ""),
                    error=cdict.get("error", ""),
                    details=cdict.get("details", {}),
                )
        self.failure_codes = list(raw.get("failure_codes", []))
        p = raw.get("prober", {})
        self.prober.total_ops = p.get("total_ops", 0)
        self.prober.successful_ops = p.get("successful_ops", 0)
        self.prober.failed_ops = p.get("failed_ops", 0)
        self.prober.http_5xx_count = p.get("http_5xx_count", 0)
        self.prober.corruption_count = p.get("corruption_count", 0)
        self.prober.unhandled_transport_errors = p.get("unhandled_transport_errors", 0)
        self.prober.planned_bounce_failovers = p.get("planned_bounce_failovers", 0)
        self.prober._latencies_ms = list(p.get("latencies_ms", []))
        self.prober._op_counts = dict(p.get("op_counts", self.prober._op_counts))
        self.prober.errors = list(p.get("errors", []))
        self.prober._live_objects = {k: (int(v[0]), str(v[1]), str(v[2])) for k, v in p.get("live_objects", {}).items()}
        self.prober._cas_etag = str(p.get("cas_etag", ""))

    def build_verdict(self) -> dict[str, Any]:
        prober_summary = self.prober.summary()
        if not prober_summary["sla_passed"]:
            code = "P1_HA_PROBER_5XX_SPIKE" if prober_summary["http_5xx_count"] > 0 else "P1_HA_SLA_VIOLATION"
            self._add_failure_code(code)
        case_list = [self.cases[cid].to_dict() for cid, _ in CASE_DEFINITIONS if cid in self.cases]
        all_cases_pass = bool(case_list) and all(c["status"] == "PASS" for c in case_list)
        overall_pass = all_cases_pass and prober_summary["sla_passed"] and not self.failure_codes

        by_era: dict[str, int] = {}
        for spec in self.ledger["objects"].values():
            era = spec.get("era", "UNKNOWN")
            by_era[era] = by_era.get(era, 0) + 1

        verdict_doc = {
            "schema": 1,
            "verdict": "PASS" if overall_pass else "FAIL",
            "failure_codes": list(self.failure_codes),
            "cluster_mode": self.cfg.cluster_mode,
            "old_version": self.ledger.get("old_version", "unknown"),
            "new_version": self.ledger.get("new_version", "unknown"),
            "expect_incompatible_downgrade": self.cfg.expect_incompatible_downgrade,
            "skip_rollback": self.cfg.skip_rollback,
            "completed_at": datetime.datetime.now(UTC).isoformat(),
            "cases": case_list,
            "ha_prober": prober_summary,
            "golden_inventory": {
                "total_objects": len(self.ledger["objects"]),
                "objects_by_era": by_era,
                "versioned_chains": len(self.ledger["versioned"]),
                "worm_locked_objects": len(self.ledger["worm"]),
                "control_plane_buckets": len(self.ledger["control_plane"]),
            },
            "phases": self.ledger["phases"],
        }
        return upgrade_evidence.safe_value(verdict_doc)

    def render_markdown_report(self, verdict: dict[str, Any]) -> str:
        prober = verdict["ha_prober"]
        lat = prober["latency_ms"]
        lines = [
            "# RustFS Rolling HA Upgrade, Crash-Recovery & Downgrade Rollback Report",
            "",
            f"- **Overall Verdict**: **{verdict['verdict']}**",
            f"- **Cluster Mode**: `{verdict['cluster_mode']}`",
            f"- **Version Transition**: `{verdict['old_version']}` -> `{verdict['new_version']}`"
            + ("" if verdict["skip_rollback"] else f" -> `{verdict['old_version']}`"),
            f"- **Failure Codes**: `{', '.join(verdict['failure_codes']) or 'NONE'}`",
            f"- **Completed At**: `{verdict['completed_at']}`",
            "",
            "## Continuous Background HA Prober SLA",
            "",
            "| Metric | Value |",
            "| --- | --- |",
            f"| Zero-Downtime Availability | `{prober['zero_downtime_availability_pct']}%` |",
            f"| Total Logical S3 Ops | `{prober['total_ops']}` (`PASS={prober['successful_ops']}`, `FAIL={prober['failed_ops']}`) |",
            f"| Unexpected HTTP 5xx Count | `{prober['http_5xx_count']}` |",
            f"| Silent Data Corruption Count | `{prober['corruption_count']}` |",
            f"| Planned Node-Bounce Failovers | `{prober['planned_bounce_failovers']}` |",
            f"| Request Latency P50 / P95 / P99 | `{lat['p50']} ms` / `{lat['p95']} ms` / `{lat['p99']} ms` (max `{lat['max']} ms`) |",
            f"| HA SLA Gate | **{'PASS' if prober['sla_passed'] else 'FAIL'}** |",
            "",
            "## Case Summary",
            "",
            "| Case | Name | Status |",
            "| --- | --- | --- |",
        ]
        for c in verdict["cases"]:
            lines.append(f"| {c['id']} | {c['name']} | {c['status']} |")
        lines.append("")
        failures = [c for c in verdict["cases"] if c["status"] != "PASS"]
        if failures:
            lines.append("## Failure Diagnostics")
            lines.append("")
            for c in failures:
                lines.append(f"- **{c['id']}** (`{c['failure_code'] or 'FAILED'}`): {c['error']}")
            lines.append("")
        return "\n".join(lines) + "\n"

    def write_artifacts(self) -> dict[str, Any]:
        self.cfg.output_dir.mkdir(parents=True, exist_ok=True)
        verdict = self.build_verdict()
        verdict_path = self.cfg.output_dir / "rolling-upgrade-verdict.json"
        report_path = self.cfg.output_dir / "rolling-upgrade-report.md"
        verdict_path.write_text(json.dumps(verdict, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        report_path.write_text(self.render_markdown_report(verdict), encoding="utf-8")
        return verdict

    def run(self) -> dict[str, Any]:
        try:
            if self.cfg.phase in ("all", "upgrade-to-new"):
                try:
                    self.seed_golden_ha()
                except RollingUpgradeError as exc:
                    self._add_failure_code(exc.code)
                    for c in self.cases.values():
                        c.status = "FAIL"
                        c.failure_code = exc.code
                        c.error = f"Phase 1 seed_golden_ha failed: {exc.detail}"
                    return self.write_artifacts()

                self.run_phase2_mixed_upgrade()
                if self.cases["UPG-501"].status == "PASS" and self.cases["UPG-502"].status == "PASS":
                    self.run_phase3_crash_and_complete_upgrade()
                else:
                    self.cases["UPG-503"].status = "FAIL"
                    self.cases["UPG-503"].failure_code = self.failure_codes[0] if self.failure_codes else "PRIOR_PHASE_FAILED"
                    self.cases["UPG-503"].error = "aborted before Phase 3 because 50/50 mixed-version phase failed"

                if self.cfg.phase == "upgrade-to-new":
                    self.prober.stop()
                    if self.cfg.state_file is not None:
                        self.save_state(self.cfg.state_file)
                    return self.write_artifacts()

            if self.cfg.phase == "rollback-to-old":
                if self.cfg.state_file is None or not self.cfg.state_file.is_file():
                    raise ValueError("--phase rollback-to-old requires an existing --state-file from upgrade-to-new")
                self.load_state(self.cfg.state_file)

            if not self.cfg.skip_rollback and self.cfg.phase in ("all", "rollback-to-old"):
                if self.cases["UPG-503"].status == "PASS":
                    self.run_phase4_seed_new_and_rollback()
                else:
                    for cid in ("UPG-504", "UPG-505"):
                        if cid in self.cases:
                            self.cases[cid].status = "FAIL"
                            self.cases[cid].failure_code = self.failure_codes[0] if self.failure_codes else "PRIOR_PHASE_FAILED"
                            self.cases[cid].error = "aborted before rollback because upgrade to 100% NEW failed"
            return self.write_artifacts()
        finally:
            self.prober.stop()


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cluster-mode", choices=("auto", "ssh", "local"), default="auto")
    p.add_argument("--phase", choices=("all", "upgrade-to-new", "rollback-to-old"), default="all")
    p.add_argument("--state-file", type=Path, help="State checkpoint file for split upgrade-to-new / rollback-to-old runs")
    p.add_argument("--skip-rollback", action="store_true", help="Stop at 100%% NEW after UPG-503 (for --mode rolling-ha)")
    p.add_argument("--expect-incompatible-downgrade", action="store_true",
                   help="Expect reverse downgrade to OLD to fail-closed cleanly with zero silent corruption")

    # SSH multi-node flags
    p.add_argument("--nodes", default=os.environ.get("RUSTFS_NODES", "vm000,vm001,vm002,vm003"),
                   help="Comma or space separated SSH node hostnames")
    p.add_argument("--endpoints", default="",
                   help="Comma-separated HTTP(S) S3 endpoints corresponding to --nodes")
    p.add_argument("--lb-endpoint", default="", help="Optional HA Load-Balancer endpoint for background prober")
    p.add_argument("--ssh-user", default=os.environ.get("RUSTFS_SSH_USER", "azureuser"))
    p.add_argument("--ssh-port", type=int, default=int(os.environ.get("RUSTFS_SSH_PORT", "22")))
    p.add_argument("--service", default="rustfs")
    p.add_argument("--old-deb-url", default=os.environ.get("FROM_URL", ""))
    p.add_argument("--new-deb-url", default=os.environ.get("TO_URL", ""))
    p.add_argument("--old-sha256", default=os.environ.get("FROM_SHA256", ""))
    p.add_argument("--new-sha256", default=os.environ.get("TO_SHA256", ""))
    p.add_argument("--old-remote-bin", default="")
    p.add_argument("--new-remote-bin", default="")

    # Local multi-process 4-node flags
    p.add_argument("--local-old-bin", type=Path)
    p.add_argument("--local-new-bin", type=Path)
    p.add_argument("--work-dir", type=Path)
    p.add_argument("--drives-per-node", type=int, default=2)

    # Auth, KMS, Prober & Output
    p.add_argument("--region", default=os.environ.get("RUSTFS_REGION", "us-east-1"))
    p.add_argument("--s3-backend", choices=("stdlib", "boto3", "auto"), default="stdlib")
    p.add_argument("--enable-kms", action="store_true")
    p.add_argument("--kms-key-id", default="kms-default")
    p.add_argument("--prober-interval-ms", type=int, default=30)
    p.add_argument("--crash-delay-ms", type=int, default=50)
    p.add_argument("--max-5xx-allowed", type=int, default=0)
    p.add_argument("--min-availability-pct", type=float, default=100.0)
    p.add_argument("--max-p99-ms", type=float, default=10000.0)
    p.add_argument("--readiness-timeout", type=float, default=180.0)
    p.add_argument("--allow-same-version", action="store_true",
                   default=os.environ.get("ALLOW_SAME_VERSION_UPGRADE", "0") == "1")
    p.add_argument("--output-dir", type=Path, required=True)
    return p


def _parse_node_specs(nodes_raw: str, endpoints_raw: str) -> list[NodeSpec]:
    hosts = [tok for tok in nodes_raw.replace(",", " ").split() if tok]
    if endpoints_raw.strip():
        eps = [tok.strip() for tok in endpoints_raw.split(",") if tok.strip()]
        if len(eps) != len(hosts):
            raise ValueError(f"--endpoints count ({len(eps)}) must match --nodes count ({len(hosts)})")
    else:
        eps = [f"http://rustfs-node{i + 1}:9000" for i in range(len(hosts))]
    return [
        NodeSpec(index=i, name=f"N{i + 1}", host=hosts[i], endpoint=eps[i])
        for i in range(len(hosts))
    ]


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    access_key = os.environ.get("RUSTFS_ACCESS_KEY") or os.environ.get("AWS_ACCESS_KEY_ID") or "rustfs@test"
    secret_key = os.environ.get("RUSTFS_SECRET_KEY") or os.environ.get("AWS_SECRET_ACCESS_KEY") or "rustfs@test"

    mode = args.cluster_mode
    if mode == "auto":
        mode = "local" if (args.local_old_bin or args.local_new_bin) else "ssh"

    controller: ClusterController | None = None
    try:
        if mode == "local":
            if not args.local_old_bin or not args.local_new_bin:
                parser.error("local cluster mode requires both --local-old-bin and --local-new-bin")
            local_ctrl = LocalMultiProcessClusterController(
                old_bin=args.local_old_bin,
                new_bin=args.local_new_bin,
                access_key=access_key,
                secret_key=secret_key,
                work_dir=args.work_dir,
                node_count=4,
                drives_per_node=args.drives_per_node,
                enable_kms=args.enable_kms,
                region=args.region,
                s3_backend=args.s3_backend,
                readiness_timeout=args.readiness_timeout,
            )
            local_ctrl.bootstrap_old_cluster()
            controller = local_ctrl
        else:
            specs = _parse_node_specs(args.nodes, args.endpoints)
            controller = SshSystemdClusterController(
                node_specs=specs,
                access_key=access_key,
                secret_key=secret_key,
                old_deb_url=args.old_deb_url,
                new_deb_url=args.new_deb_url,
                old_sha256=args.old_sha256,
                new_sha256=args.new_sha256,
                old_remote_bin=args.old_remote_bin,
                new_remote_bin=args.new_remote_bin,
                ssh_user=args.ssh_user,
                ssh_port=args.ssh_port,
                service_name=args.service,
                region=args.region,
                s3_backend=args.s3_backend,
                readiness_timeout=args.readiness_timeout,
            )

        cfg = EngineConfig(
            output_dir=args.output_dir,
            phase=args.phase,
            state_file=args.state_file,
            skip_rollback=args.skip_rollback,
            expect_incompatible_downgrade=args.expect_incompatible_downgrade,
            enable_kms=args.enable_kms,
            kms_key_id=args.kms_key_id,
            lb_endpoint=args.lb_endpoint,
            prober_interval_secs=max(0.005, args.prober_interval_ms / 1000.0),
            crash_delay_ms=args.crash_delay_ms,
            max_5xx_allowed=args.max_5xx_allowed,
            min_availability_pct=args.min_availability_pct,
            max_p99_ms=args.max_p99_ms,
            allow_same_version=args.allow_same_version,
            cluster_mode=mode,
        )
        engine = RollingUpgradeEngine(cfg, controller)
        verdict = engine.run()
        if args.phase == "upgrade-to-new":
            ok = all(
                c["status"] == "PASS"
                for c in verdict["cases"]
                if c["id"] in ("UPG-501", "UPG-502", "UPG-503")
            ) and verdict["ha_prober"]["sla_passed"]
            return 0 if ok else 1
        return 0 if verdict["verdict"] == "PASS" else 1
    except Exception as exc:
        print(f"rolling upgrade engine error: {upgrade_evidence.redact(str(exc))}", file=sys.stderr)
        return 1
    finally:
        if controller is not None:
            controller.close()


if __name__ == "__main__":
    raise SystemExit(main())
