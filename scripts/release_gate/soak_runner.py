#!/usr/bin/env python3
"""72-Hour Endurance, Controlled Chaos & Resource-Leak Acceptance Engine for RustFS.

Designed to execute 100% independently of GitHub Actions on a dedicated pre-release
jumpbox / load-generator host (via systemd-run, nohup, or tmux) with Python 3.9+
and zero mandatory third-party dependencies (stdlib SigV4 HTTP/HTTPS S3 client by
default, with optional boto3 acceleration if installed).
"""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import datetime
import functools
import hashlib
import hmac
import http.client
import json
import logging
import math
import os
from pathlib import Path
import random
import re
import shlex
import signal
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
import xml.etree.ElementTree as ET
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

LOG = logging.getLogger("rustfs.soak_runner")

UTC = datetime.timezone.utc
PAYLOAD_BLOCK_BYTES = 4096
PAYLOAD_HEADER_BYTES = 32
PAYLOAD_BODY_BYTES = PAYLOAD_BLOCK_BYTES - PAYLOAD_HEADER_BYTES  # 4064


# ---------------------------------------------------------------------------
# Deterministic Seeded Payload Generator (Full + Arbitrary Byte-Range Slices)
# ---------------------------------------------------------------------------


@functools.lru_cache(maxsize=512)
def _seed_material(seed: str) -> Tuple[bytes, bytes]:
    master = hashlib.sha256(seed.encode("utf-8")).digest()
    # 127 * 64 = 8128 bytes == 2 * PAYLOAD_BODY_BYTES for O(1) rotated slicing.
    base = b"".join(
        hashlib.blake2b(master + struct.pack(">H", idx), digest_size=64).digest()
        for idx in range(127)
    )
    return master, base


def _payload_block(master: bytes, base: bytes, block_index: int) -> bytes:
    hdr = hashlib.sha256(master + struct.pack(">Q", block_index)).digest()
    rot = ((block_index * 257) + hdr[0]) % PAYLOAD_BODY_BYTES
    return hdr + base[rot : rot + PAYLOAD_BODY_BYTES]


def generate_payload_slice(seed: str, start: int, length: int) -> bytes:
    """ deterministically synthesize [start, start + length) bytes for `seed`."""
    if start < 0 or length < 0:
        raise ValueError(f"invalid slice start={start} length={length}")
    if length == 0:
        return b""
    master, base = _seed_material(seed)
    first_blk = start // PAYLOAD_BLOCK_BYTES
    last_blk = (start + length - 1) // PAYLOAD_BLOCK_BYTES
    blocks = [_payload_block(master, base, blk) for blk in range(first_blk, last_blk + 1)]
    joined = b"".join(blocks)
    offset = start - (first_blk * PAYLOAD_BLOCK_BYTES)
    return joined[offset : offset + length]


def generate_payload(seed: str, size: int) -> Tuple[bytes, str]:
    """Return `(payload_bytes, sha256_hex)` for `seed` of `size` bytes."""
    data = generate_payload_slice(seed, 0, size)
    digest = hashlib.sha256(data).hexdigest()
    return data, digest


# ---------------------------------------------------------------------------
# S3 Protocol Exceptions & XML Utilities
# ---------------------------------------------------------------------------


class S3Error(Exception):
    """Structured error raised on unexpected S3 HTTP or XML error responses."""

    def __init__(
        self,
        operation: str,
        status: int,
        code: str,
        message: str = "",
        endpoint: str = "",
        request_id: str = "",
    ) -> None:
        self.operation = operation
        self.status = status
        self.code = code
        self.message = message
        self.endpoint = endpoint
        self.request_id = request_id
        super().__init__(
            f"{operation} failed status={status} code={code} endpoint={endpoint} msg={message}"
        )


def _xml_local_name(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _find_child_text(elem: ET.Element, name: str, default: str = "") -> str:
    for child in elem:
        if _xml_local_name(child.tag) == name:
            return (child.text or "").strip()
    return default


def _iter_children(elem: ET.Element, name: str) -> Iterable[ET.Element]:
    for child in elem:
        if _xml_local_name(child.tag) == name:
            yield child


def _parse_s3_error_xml(body: bytes) -> Tuple[str, str]:
    if not body:
        return ("HTTPStatusError", "")
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        snippet = body[:200].decode("utf-8", errors="replace").strip()
        return ("MalformedErrorBody", snippet)
    if _xml_local_name(root.tag) == "Error":
        return (
            _find_child_text(root, "Code", "UnknownS3Error"),
            _find_child_text(root, "Message", ""),
        )
    return ("HTTPStatusError", "")


# ---------------------------------------------------------------------------
# AWS Signature Version 4 Pure-Stdlib HTTP/HTTPS Client (+ Optional Boto3)
# ---------------------------------------------------------------------------


def _uri_encode(value: str, encode_slash: bool = True) -> str:
    safe = "-_.~" if encode_slash else "/-_.~"
    return urllib.parse.quote(value, safe=safe)


def build_canonical_query(params: Optional[Dict[str, str]]) -> str:
    if not params:
        return ""
    encoded_pairs = [
        (_uri_encode(str(k), True), _uri_encode(str(v), True))
        for k, v in params.items()
    ]
    encoded_pairs.sort(key=lambda item: (item[0], item[1]))
    return "&".join(f"{k}={v}" for k, v in encoded_pairs)


def sign_sigv4_headers(
    method: str,
    host: str,
    path: str,
    query_params: Optional[Dict[str, str]],
    headers: Dict[str, str],
    payload_sha256: str,
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
    service: str = "s3",
    session_token: Optional[str] = None,
    now_utc: Optional[datetime.datetime] = None,
) -> Dict[str, str]:
    """Compute AWS4-HMAC-SHA256 headers for an HTTP request."""
    ts = now_utc or datetime.datetime.now(UTC)
    amz_date = ts.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = ts.strftime("%Y%m%d")

    signed_map: Dict[str, str] = {}
    out_headers: Dict[str, str] = dict(headers)
    out_headers["Host"] = host
    out_headers["x-amz-date"] = amz_date
    out_headers["x-amz-content-sha256"] = payload_sha256
    if session_token:
        out_headers["x-amz-security-token"] = session_token

    for k, v in out_headers.items():
        lk = k.lower().strip()
        if lk in ("host", "content-md5", "content-type", "range") or lk.startswith("x-amz-"):
            signed_map[lk] = re.sub(r"\s+", " ", str(v).strip())

    sorted_header_keys = sorted(signed_map.keys())
    canonical_headers = "".join(f"{k}:{signed_map[k]}\n" for k in sorted_header_keys)
    signed_headers_str = ";".join(sorted_header_keys)
    canonical_uri = _uri_encode(path if path.startswith("/") else f"/{path}", encode_slash=False)
    canonical_query = build_canonical_query(query_params)

    canonical_request = "\n".join(
        [
            method.upper(),
            canonical_uri,
            canonical_query,
            canonical_headers,
            signed_headers_str,
            payload_sha256,
        ]
    )
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    def _sign(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _sign(k_date, region)
    k_service = _sign(k_region, service)
    k_signing = _sign(k_service, "aws4_request")
    signature = hmac.new(
        k_signing, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    out_headers["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers_str}, Signature={signature}"
    )
    return out_headers


class StdlibSigV4S3Client:
    """Thread-safe S3 client implemented strictly with the Python 3.9+ stdlib."""

    def __init__(
        self,
        endpoints: Sequence[str],
        access_key: str,
        secret_key: str,
        region: str = "us-east-1",
        session_token: Optional[str] = None,
        timeout_secs: float = 30.0,
        insecure_tls: bool = False,
        ca_bundle: Optional[str] = None,
    ) -> None:
        if not endpoints:
            raise ValueError("at least one S3 endpoint is required")
        self.endpoints = [self._normalize_endpoint(ep) for ep in endpoints]
        self.access_key = access_key
        self.secret_key = secret_key
        self.region = region
        self.session_token = session_token
        self.timeout_secs = timeout_secs
        self.insecure_tls = insecure_tls
        self.ca_bundle = ca_bundle
        self._rr_lock = threading.Lock()
        self._rr_idx = 0
        self._tls = threading.local()
        self._all_pools: List[Dict[Tuple[str, str], http.client.HTTPConnection]] = []

    @staticmethod
    def _normalize_endpoint(endpoint: str) -> str:
        ep = endpoint.strip().rstrip("/")
        if "://" not in ep:
            ep = f"http://{ep}"
        return ep

    def _pick_endpoint(self) -> str:
        with self._rr_lock:
            ep = self.endpoints[self._rr_idx % len(self.endpoints)]
            self._rr_idx += 1
            return ep

    def _ssl_context(self) -> ssl.SSLContext:
        if self.insecure_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        if self.ca_bundle:
            return ssl.create_default_context(cafile=self.ca_bundle)
        return ssl.create_default_context()

    def _get_conn(self, parsed: urllib.parse.ParseResult) -> Tuple[http.client.HTTPConnection, bool]:
        pool: Dict[Tuple[str, str], http.client.HTTPConnection] = getattr(
            self._tls, "conns", None
        )  # type: ignore[assignment]
        if pool is None:
            pool = {}
            self._tls.conns = pool
            with self._rr_lock:
                self._all_pools.append(pool)
        key = (parsed.scheme, parsed.netloc)
        existing = pool.get(key)
        if existing is not None:
            return existing, True
        conn = self._build_conn(parsed)
        pool[key] = conn
        return conn, False

    def _drop_conn(self, parsed: urllib.parse.ParseResult) -> None:
        pool: Optional[Dict[Tuple[str, str], http.client.HTTPConnection]] = getattr(
            self._tls, "conns", None
        )
        if pool is not None:
            conn = pool.pop((parsed.scheme, parsed.netloc), None)
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def close(self) -> None:
        with self._rr_lock:
            pools = list(self._all_pools)
            self._all_pools.clear()
            self._tls = threading.local()
        for pool in pools:
            for conn in list(pool.values()):
                try:
                    conn.close()
                except Exception:
                    pass
            pool.clear()

    def _build_conn(self, parsed: urllib.parse.ParseResult) -> http.client.HTTPConnection:
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port
        if parsed.scheme == "https":
            return http.client.HTTPSConnection(
                host,
                port=port or 443,
                timeout=self.timeout_secs,
                context=self._ssl_context(),
            )
        return http.client.HTTPConnection(
            host,
            port=port or 80,
            timeout=self.timeout_secs,
        )

    def raw_request(
        self,
        operation: str,
        method: str,
        path: str,
        query_params: Optional[Dict[str, str]] = None,
        body: bytes = b"",
        headers: Optional[Dict[str, str]] = None,
        expected_statuses: Tuple[int, ...] = (200,),
        endpoint_override: Optional[str] = None,
    ) -> Tuple[int, bytes, Dict[str, str], str]:
        endpoint = endpoint_override or self._pick_endpoint()
        parsed = urllib.parse.urlsplit(endpoint)
        base_path = parsed.path.rstrip("/")
        full_path = f"{base_path}{path}" if path.startswith("/") else f"{base_path}/{path}"
        payload_sha = hashlib.sha256(body).hexdigest()

        req_headers: Dict[str, str] = {"Content-Length": str(len(body))}
        if headers:
            req_headers.update(headers)
        signed_headers = sign_sigv4_headers(
            method=method,
            host=parsed.netloc,
            path=full_path,
            query_params=query_params,
            headers=req_headers,
            payload_sha256=payload_sha,
            access_key=self.access_key,
            secret_key=self.secret_key,
            region=self.region,
            session_token=self.session_token,
        )
        canonical_uri = _uri_encode(full_path, encode_slash=False)
        query_str = build_canonical_query(query_params)
        target = f"{canonical_uri}?{query_str}" if query_str else canonical_uri

        for attempt in range(2):
            conn, was_reused = self._get_conn(parsed)
            try:
                conn.request(method.upper(), target, body=body, headers=signed_headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                status = resp.status
                break
            except (
                http.client.RemoteDisconnected,
                BrokenPipeError,
                ConnectionResetError,
            ) as exc:
                self._drop_conn(parsed)
                if was_reused and attempt == 0:
                    continue
                raise S3Error(
                    operation=operation,
                    status=0,
                    code=type(exc).__name__,
                    message=str(exc),
                    endpoint=endpoint,
                ) from exc
            except Exception as exc:
                self._drop_conn(parsed)
                raise S3Error(
                    operation=operation,
                    status=0,
                    code=type(exc).__name__,
                    message=str(exc),
                    endpoint=endpoint,
                ) from exc

        req_id = resp_headers.get("x-amz-request-id", "")
        if status not in expected_statuses:
            code, msg = _parse_s3_error_xml(resp_body)
            raise S3Error(
                operation=operation,
                status=status,
                code=code,
                message=msg,
                endpoint=endpoint,
                request_id=req_id,
            )
        return status, resp_body, resp_headers, endpoint

    @staticmethod
    def _md5_b64(body: bytes) -> str:
        return base64.b64encode(hashlib.md5(body).digest()).decode("ascii")

    def ensure_bucket(
        self,
        bucket: str,
        versioned: bool = False,
        object_lock: bool = False,
    ) -> None:
        hdrs: Dict[str, str] = {}
        if object_lock:
            hdrs["x-amz-bucket-object-lock-enabled"] = "true"
        try:
            self.raw_request(
                "CreateBucket",
                "PUT",
                f"/{bucket}",
                headers=hdrs,
                expected_statuses=(200, 409),
            )
        except S3Error as exc:
            if exc.code not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
                raise
        if versioned and not object_lock:
            xml_body = (
                b'<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                b"<Status>Enabled</Status></VersioningConfiguration>"
            )
            self.raw_request(
                "PutBucketVersioning",
                "PUT",
                f"/{bucket}",
                query_params={"versioning": ""},
                body=xml_body,
                headers={
                    "Content-Type": "application/xml",
                    "Content-MD5": self._md5_b64(xml_body),
                },
                expected_statuses=(200, 204),
            )
        if object_lock:
            lock_xml = (
                b'<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                b"<ObjectLockEnabled>Enabled</ObjectLockEnabled>"
                b"</ObjectLockConfiguration>"
            )
            self.raw_request(
                "PutObjectLockConfiguration",
                "PUT",
                f"/{bucket}",
                query_params={"object-lock": ""},
                body=lock_xml,
                headers={
                    "Content-Type": "application/xml",
                    "Content-MD5": self._md5_b64(lock_xml),
                },
                expected_statuses=(200, 204),
            )

    def put_object(
        self,
        bucket: str,
        key: str,
        data: bytes,
        retain_until_iso: Optional[str] = None,
    ) -> Dict[str, Any]:
        hdrs: Dict[str, str] = {"Content-Type": "application/octet-stream"}
        if retain_until_iso:
            hdrs["x-amz-object-lock-mode"] = "GOVERNANCE"
            hdrs["x-amz-object-lock-retain-until-date"] = retain_until_iso
            hdrs["Content-MD5"] = self._md5_b64(data)
        _, _, resp_headers, endpoint = self.raw_request(
            "PutObject",
            "PUT",
            f"/{bucket}/{key}",
            body=data,
            headers=hdrs,
            expected_statuses=(200,),
        )
        return {
            "etag": resp_headers.get("etag", "").strip('"'),
            "version_id": resp_headers.get("x-amz-version-id") or None,
            "endpoint": endpoint,
        }

    def get_object(
        self,
        bucket: str,
        key: str,
        version_id: Optional[str] = None,
        byte_range: Optional[Tuple[int, int]] = None,
    ) -> Tuple[int, bytes, Dict[str, str], str]:
        q: Dict[str, str] = {}
        if version_id:
            q["versionId"] = version_id
        hdrs: Dict[str, str] = {}
        expected = (200,)
        if byte_range is not None:
            hdrs["Range"] = f"bytes={byte_range[0]}-{byte_range[1]}"
            expected = (206,)
        return self.raw_request(
            "GetObject" if byte_range is None else "GetObjectRange",
            "GET",
            f"/{bucket}/{key}",
            query_params=q or None,
            headers=hdrs or None,
            expected_statuses=expected,
        )

    def copy_object(
        self,
        src_bucket: str,
        src_key: str,
        dst_bucket: str,
        dst_key: str,
        src_version_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        copy_source = _uri_encode(f"/{src_bucket}/{src_key}", encode_slash=False)
        if src_version_id:
            copy_source = f"{copy_source}?versionId={_uri_encode(src_version_id, True)}"
        _, body, resp_headers, endpoint = self.raw_request(
            "CopyObject",
            "PUT",
            f"/{dst_bucket}/{dst_key}",
            headers={"x-amz-copy-source": copy_source},
            expected_statuses=(200,),
        )
        if body:
            try:
                root = ET.fromstring(body)
            except ET.ParseError as exc:
                raise S3Error(
                    "CopyObject", 200, "MalformedCopyXML", str(exc), endpoint=endpoint
                ) from exc
            if _xml_local_name(root.tag) == "Error":
                code, msg = _parse_s3_error_xml(body)
                raise S3Error("CopyObject", 200, code, msg, endpoint=endpoint)
            etag = _find_child_text(root, "ETag", "").strip('"')
        else:
            etag = resp_headers.get("etag", "").strip('"')
        return {
            "etag": etag,
            "version_id": resp_headers.get("x-amz-version-id") or None,
            "endpoint": endpoint,
        }

    def create_multipart_upload(self, bucket: str, key: str) -> str:
        _, body, _, endpoint = self.raw_request(
            "CreateMultipartUpload",
            "POST",
            f"/{bucket}/{key}",
            query_params={"uploads": ""},
            expected_statuses=(200,),
        )
        try:
            root = ET.fromstring(body)
        except ET.ParseError as exc:
            raise S3Error(
                "CreateMultipartUpload", 200, "MalformedMultipartXML", str(exc), endpoint=endpoint
            ) from exc
        upload_id = _find_child_text(root, "UploadId")
        if not upload_id:
            raise S3Error(
                "CreateMultipartUpload", 200, "MissingUploadId", "", endpoint=endpoint
            )
        return upload_id

    def upload_part(
        self, bucket: str, key: str, upload_id: str, part_number: int, data: bytes
    ) -> str:
        _, _, resp_headers, endpoint = self.raw_request(
            "UploadPart",
            "PUT",
            f"/{bucket}/{key}",
            query_params={"partNumber": str(part_number), "uploadId": upload_id},
            body=data,
            expected_statuses=(200,),
        )
        etag = resp_headers.get("etag", "").strip('"')
        if not etag:
            raise S3Error("UploadPart", 200, "MissingPartETag", "", endpoint=endpoint)
        return etag

    def complete_multipart_upload(
        self,
        bucket: str,
        key: str,
        upload_id: str,
        parts: Sequence[Tuple[int, str]],
    ) -> Dict[str, Any]:
        xml_parts = "".join(
            f"<Part><PartNumber>{pnum}</PartNumber><ETag>\"{etag}\"</ETag></Part>"
            for pnum, etag in parts
        )
        xml_body = f"<CompleteMultipartUpload>{xml_parts}</CompleteMultipartUpload>".encode(
            "utf-8"
        )
        _, body, resp_headers, endpoint = self.raw_request(
            "CompleteMultipartUpload",
            "POST",
            f"/{bucket}/{key}",
            query_params={"uploadId": upload_id},
            body=xml_body,
            headers={"Content-Type": "application/xml"},
            expected_statuses=(200,),
        )
        try:
            root = ET.fromstring(body)
        except ET.ParseError as exc:
            raise S3Error(
                "CompleteMultipartUpload", 200, "MalformedCompleteXML", str(exc), endpoint=endpoint
            ) from exc
        if _xml_local_name(root.tag) == "Error":
            code, msg = _parse_s3_error_xml(body)
            raise S3Error("CompleteMultipartUpload", 200, code, msg, endpoint=endpoint)
        etag = _find_child_text(root, "ETag", "").strip('"')
        return {
            "etag": etag,
            "version_id": resp_headers.get("x-amz-version-id") or None,
            "endpoint": endpoint,
        }

    def abort_multipart_upload(self, bucket: str, key: str, upload_id: str) -> None:
        self.raw_request(
            "AbortMultipartUpload",
            "DELETE",
            f"/{bucket}/{key}",
            query_params={"uploadId": upload_id},
            expected_statuses=(200, 204),
        )

    def list_multipart_uploads(self, bucket: str, prefix: str = "") -> List[Dict[str, str]]:
        q: Dict[str, str] = {"uploads": ""}
        if prefix:
            q["prefix"] = prefix
        _, body, _, endpoint = self.raw_request(
            "ListMultipartUploads",
            "GET",
            f"/{bucket}",
            query_params=q,
            expected_statuses=(200,),
        )
        try:
            root = ET.fromstring(body)
        except ET.ParseError as exc:
            raise S3Error(
                "ListMultipartUploads", 200, "MalformedUploadsXML", str(exc), endpoint=endpoint
            ) from exc
        uploads: List[Dict[str, str]] = []
        for up in _iter_children(root, "Upload"):
            uploads.append(
                {
                    "Key": _find_child_text(up, "Key"),
                    "UploadId": _find_child_text(up, "UploadId"),
                }
            )
        return uploads

    def list_objects_v2(
        self,
        bucket: str,
        prefix: str = "",
        max_keys: int = 1000,
        continuation_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        q: Dict[str, str] = {"list-type": "2", "max-keys": str(max_keys)}
        if prefix:
            q["prefix"] = prefix
        if continuation_token:
            q["continuation-token"] = continuation_token
        _, body, _, endpoint = self.raw_request(
            "ListObjectsV2",
            "GET",
            f"/{bucket}",
            query_params=q,
            expected_statuses=(200,),
        )
        try:
            root = ET.fromstring(body)
        except ET.ParseError as exc:
            raise S3Error(
                "ListObjectsV2", 200, "MalformedListXML", str(exc), endpoint=endpoint
            ) from exc
        keys: List[str] = []
        for content in _iter_children(root, "Contents"):
            k = _find_child_text(content, "Key")
            if k:
                keys.append(k)
        is_truncated = _find_child_text(root, "IsTruncated", "false").lower() == "true"
        next_token = _find_child_text(root, "NextContinuationToken", "") or None
        return {
            "keys": keys,
            "is_truncated": is_truncated,
            "next_token": next_token,
            "endpoint": endpoint,
        }

    def delete_object(
        self,
        bucket: str,
        key: str,
        version_id: Optional[str] = None,
        bypass_governance: bool = False,
    ) -> None:
        q: Dict[str, str] = {}
        if version_id:
            q["versionId"] = version_id
        hdrs: Dict[str, str] = {}
        if bypass_governance:
            hdrs["x-amz-bypass-governance-retention"] = "true"
        self.raw_request(
            "DeleteObject",
            "DELETE",
            f"/{bucket}/{key}",
            query_params=q or None,
            headers=hdrs or None,
            expected_statuses=(200, 204),
        )

    def delete_objects(self, bucket: str, keys: Sequence[str]) -> Dict[str, Any]:
        if not 1 <= len(keys) <= 1000:
            raise ValueError("DeleteObjects requires between 1 and 1000 keys")
        escaped_items = []
        for k in keys:
            esc = (
                k.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace('"', "&quot;")
                .replace("'", "&apos;")
            )
            escaped_items.append(f"<Object><Key>{esc}</Key></Object>")
        xml_body = (
            "<Delete><Quiet>false</Quiet>" + "".join(escaped_items) + "</Delete>"
        ).encode("utf-8")
        _, body, _, endpoint = self.raw_request(
            "DeleteObjects",
            "POST",
            f"/{bucket}",
            query_params={"delete": ""},
            body=xml_body,
            headers={
                "Content-Type": "application/xml",
                "Content-MD5": self._md5_b64(xml_body),
            },
            expected_statuses=(200,),
        )
        try:
            root = ET.fromstring(body)
        except ET.ParseError as exc:
            raise S3Error(
                "DeleteObjects", 200, "MalformedDeleteXML", str(exc), endpoint=endpoint
            ) from exc
        if _xml_local_name(root.tag) == "Error":
            code, msg = _parse_s3_error_xml(body)
            raise S3Error("DeleteObjects", 200, code, msg, endpoint=endpoint)
        deleted = [_find_child_text(el, "Key") for el in _iter_children(root, "Deleted")]
        errors = [
            {
                "Key": _find_child_text(el, "Key"),
                "Code": _find_child_text(el, "Code", "Unknown"),
                "Message": _find_child_text(el, "Message", ""),
            }
            for el in _iter_children(root, "Error")
        ]
        return {"deleted": deleted, "errors": errors, "endpoint": endpoint}


class Boto3S3ClientAdapter:
    """Optional boto3-accelerated adapter sharing the exact StdlibSigV4S3Client contract."""

    def __init__(
        self,
        endpoints: Sequence[str],
        access_key: str,
        secret_key: str,
        region: str = "us-east-1",
        session_token: Optional[str] = None,
        timeout_secs: float = 30.0,
        insecure_tls: bool = False,
        ca_bundle: Optional[str] = None,
    ) -> None:
        import boto3  # type: ignore[import-not-found]
        from botocore.config import Config  # type: ignore[import-not-found]

        self._boto3 = boto3
        self._config_cls = Config
        self.endpoints = [StdlibSigV4S3Client._normalize_endpoint(ep) for ep in endpoints]
        self.access_key = access_key
        self.secret_key = secret_key
        self.region = region
        self.session_token = session_token
        self.timeout_secs = timeout_secs
        self.verify: Any = False if insecure_tls else (ca_bundle or True)
        self._rr_lock = threading.Lock()
        self._rr_idx = 0
        self._tls = threading.local()
        self._all_pools: List[Dict[Tuple[str, str], http.client.HTTPConnection]] = []

    def _client_and_endpoint(self) -> Tuple[Any, str]:
        with self._rr_lock:
            ep = self.endpoints[self._rr_idx % len(self.endpoints)]
            self._rr_idx += 1
        clients: Dict[str, Any] = getattr(self._tls, "clients", None)  # type: ignore[assignment]
        if clients is None:
            clients = {}
            self._tls.clients = clients
        cli = clients.get(ep)
        if cli is None:
            cli = self._boto3.client(
                "s3",
                endpoint_url=ep,
                region_name=self.region,
                aws_access_key_id=self.access_key,
                aws_secret_access_key=self.secret_key,
                aws_session_token=self.session_token,
                verify=self.verify,
                config=self._config_cls(
                    s3={"addressing_style": "path"},
                    connect_timeout=min(10.0, self.timeout_secs),
                    read_timeout=self.timeout_secs,
                    retries={"total_max_attempts": 1},
                ),
            )
            clients[ep] = cli
        return cli, ep

    def _wrap(self, op: str, ep: str, fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except Exception as exc:
            resp = getattr(exc, "response", {}) or {}
            status = int(resp.get("ResponseMetadata", {}).get("HTTPStatusCode", 0) or 0)
            code = str(resp.get("Error", {}).get("Code", type(exc).__name__))
            msg = str(resp.get("Error", {}).get("Message", str(exc)))
            raise S3Error(op, status, code, msg, endpoint=ep) from exc

    def ensure_bucket(
        self, bucket: str, versioned: bool = False, object_lock: bool = False
    ) -> None:
        cli, ep = self._client_and_endpoint()
        kwargs: Dict[str, Any] = {"Bucket": bucket}
        if object_lock:
            kwargs["ObjectLockEnabledForBucket"] = True
        try:
            self._wrap("CreateBucket", ep, lambda: cli.create_bucket(**kwargs))
        except S3Error as exc:
            if exc.code not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
                raise
        if versioned and not object_lock:
            self._wrap(
                "PutBucketVersioning",
                ep,
                lambda: cli.put_bucket_versioning(
                    Bucket=bucket, VersioningConfiguration={"Status": "Enabled"}
                ),
            )

    def put_object(
        self,
        bucket: str,
        key: str,
        data: bytes,
        retain_until_iso: Optional[str] = None,
    ) -> Dict[str, Any]:
        cli, ep = self._client_and_endpoint()
        kwargs: Dict[str, Any] = {"Bucket": bucket, "Key": key, "Body": data}
        if retain_until_iso:
            kwargs["ObjectLockMode"] = "GOVERNANCE"
            kwargs["ObjectLockRetainUntilDate"] = retain_until_iso
        resp = self._wrap("PutObject", ep, lambda: cli.put_object(**kwargs))
        return {
            "etag": str(resp.get("ETag", "")).strip('"'),
            "version_id": resp.get("VersionId"),
            "endpoint": ep,
        }

    def get_object(
        self,
        bucket: str,
        key: str,
        version_id: Optional[str] = None,
        byte_range: Optional[Tuple[int, int]] = None,
    ) -> Tuple[int, bytes, Dict[str, str], str]:
        cli, ep = self._client_and_endpoint()
        kwargs: Dict[str, Any] = {"Bucket": bucket, "Key": key}
        if version_id:
            kwargs["VersionId"] = version_id
        if byte_range is not None:
            kwargs["Range"] = f"bytes={byte_range[0]}-{byte_range[1]}"
        resp = self._wrap("GetObject", ep, lambda: cli.get_object(**kwargs))
        body = resp["Body"].read()
        status = int(resp.get("ResponseMetadata", {}).get("HTTPStatusCode", 200))
        hdrs = {
            k.lower(): str(v)
            for k, v in (resp.get("ResponseMetadata", {}).get("HTTPHeaders", {}) or {}).items()
        }
        return status, body, hdrs, ep

    def copy_object(
        self,
        src_bucket: str,
        src_key: str,
        dst_bucket: str,
        dst_key: str,
        src_version_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        cli, ep = self._client_and_endpoint()
        source: Dict[str, Any] = {"Bucket": src_bucket, "Key": src_key}
        if src_version_id:
            source["VersionId"] = src_version_id
        resp = self._wrap(
            "CopyObject",
            ep,
            lambda: cli.copy_object(Bucket=dst_bucket, Key=dst_key, CopySource=source),
        )
        return {
            "etag": str(resp.get("CopyObjectResult", {}).get("ETag", "")).strip('"'),
            "version_id": resp.get("VersionId"),
            "endpoint": ep,
        }

    def create_multipart_upload(self, bucket: str, key: str) -> str:
        cli, ep = self._client_and_endpoint()
        resp = self._wrap(
            "CreateMultipartUpload",
            ep,
            lambda: cli.create_multipart_upload(Bucket=bucket, Key=key),
        )
        return str(resp["UploadId"])

    def upload_part(
        self, bucket: str, key: str, upload_id: str, part_number: int, data: bytes
    ) -> str:
        cli, ep = self._client_and_endpoint()
        resp = self._wrap(
            "UploadPart",
            ep,
            lambda: cli.upload_part(
                Bucket=bucket,
                Key=key,
                UploadId=upload_id,
                PartNumber=part_number,
                Body=data,
            ),
        )
        return str(resp.get("ETag", "")).strip('"')

    def complete_multipart_upload(
        self,
        bucket: str,
        key: str,
        upload_id: str,
        parts: Sequence[Tuple[int, str]],
    ) -> Dict[str, Any]:
        cli, ep = self._client_and_endpoint()
        mp = {"Parts": [{"PartNumber": p, "ETag": f'"{e}"'} for p, e in parts]}
        resp = self._wrap(
            "CompleteMultipartUpload",
            ep,
            lambda: cli.complete_multipart_upload(
                Bucket=bucket, Key=key, UploadId=upload_id, MultipartUpload=mp
            ),
        )
        return {
            "etag": str(resp.get("ETag", "")).strip('"'),
            "version_id": resp.get("VersionId"),
            "endpoint": ep,
        }

    def abort_multipart_upload(self, bucket: str, key: str, upload_id: str) -> None:
        cli, ep = self._client_and_endpoint()
        self._wrap(
            "AbortMultipartUpload",
            ep,
            lambda: cli.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload_id),
        )

    def list_multipart_uploads(self, bucket: str, prefix: str = "") -> List[Dict[str, str]]:
        cli, ep = self._client_and_endpoint()
        kwargs: Dict[str, Any] = {"Bucket": bucket}
        if prefix:
            kwargs["Prefix"] = prefix
        resp = self._wrap(
            "ListMultipartUploads", ep, lambda: cli.list_multipart_uploads(**kwargs)
        )
        return [
            {"Key": str(u["Key"]), "UploadId": str(u["UploadId"])}
            for u in resp.get("Uploads", []) or []
        ]

    def list_objects_v2(
        self,
        bucket: str,
        prefix: str = "",
        max_keys: int = 1000,
        continuation_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        cli, ep = self._client_and_endpoint()
        kwargs: Dict[str, Any] = {"Bucket": bucket, "MaxKeys": max_keys}
        if prefix:
            kwargs["Prefix"] = prefix
        if continuation_token:
            kwargs["ContinuationToken"] = continuation_token
        resp = self._wrap("ListObjectsV2", ep, lambda: cli.list_objects_v2(**kwargs))
        return {
            "keys": [str(row["Key"]) for row in resp.get("Contents", []) or []],
            "is_truncated": bool(resp.get("IsTruncated")),
            "next_token": resp.get("NextContinuationToken"),
            "endpoint": ep,
        }

    def delete_object(
        self,
        bucket: str,
        key: str,
        version_id: Optional[str] = None,
        bypass_governance: bool = False,
    ) -> None:
        cli, ep = self._client_and_endpoint()
        kwargs: Dict[str, Any] = {"Bucket": bucket, "Key": key}
        if version_id:
            kwargs["VersionId"] = version_id
        if bypass_governance:
            kwargs["BypassGovernanceRetention"] = True
        self._wrap("DeleteObject", ep, lambda: cli.delete_object(**kwargs))

    def delete_objects(self, bucket: str, keys: Sequence[str]) -> Dict[str, Any]:
        cli, ep = self._client_and_endpoint()
        resp = self._wrap(
            "DeleteObjects",
            ep,
            lambda: cli.delete_objects(
                Bucket=bucket,
                Delete={"Objects": [{"Key": k} for k in keys], "Quiet": False},
            ),
        )
        return {
            "deleted": [str(r["Key"]) for r in resp.get("Deleted", []) or []],
            "errors": [
                {
                    "Key": str(e.get("Key", "")),
                    "Code": str(e.get("Code", "Unknown")),
                    "Message": str(e.get("Message", "")),
                }
                for e in resp.get("Errors", []) or []
            ],
            "endpoint": ep,
        }


def build_s3_client(
    backend: str,
    endpoints: Sequence[str],
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
    session_token: Optional[str] = None,
    timeout_secs: float = 30.0,
    insecure_tls: bool = False,
    ca_bundle: Optional[str] = None,
) -> Any:
    if backend == "boto3":
        return Boto3S3ClientAdapter(
            endpoints=endpoints,
            access_key=access_key,
            secret_key=secret_key,
            region=region,
            session_token=session_token,
            timeout_secs=timeout_secs,
            insecure_tls=insecure_tls,
            ca_bundle=ca_bundle,
        )
    if backend == "auto":
        try:
            import boto3 as _unused  # noqa: F401 # type: ignore[import-not-found]

            return Boto3S3ClientAdapter(
                endpoints=endpoints,
                access_key=access_key,
                secret_key=secret_key,
                region=region,
                session_token=session_token,
                timeout_secs=timeout_secs,
                insecure_tls=insecure_tls,
                ca_bundle=ca_bundle,
            )
        except ImportError:
            pass
    return StdlibSigV4S3Client(
        endpoints=endpoints,
        access_key=access_key,
        secret_key=secret_key,
        region=region,
        session_token=session_token,
        timeout_secs=timeout_secs,
        insecure_tls=insecure_tls,
        ca_bundle=ca_bundle,
    )


# ---------------------------------------------------------------------------
# OLS Linear Regression & Leak / Stability Math
# ---------------------------------------------------------------------------


def compute_ols_regression(
    points: Sequence[Tuple[float, float]],
) -> Dict[str, float]:
    """Compute Ordinary Least Squares slope, intercept, and R^2 over (x_hours, y_value)."""
    n = len(points)
    if n < 2:
        val = float(points[0][1]) if n == 1 else 0.0
        return {"slope": 0.0, "intercept": val, "r_squared": 0.0, "sample_count": float(n)}
    mean_x = sum(p[0] for p in points) / n
    mean_y = sum(p[1] for p in points) / n
    ss_xx = sum((p[0] - mean_x) ** 2 for p in points)
    if ss_xx <= 1e-12:
        return {"slope": 0.0, "intercept": mean_y, "r_squared": 0.0, "sample_count": float(n)}
    ss_xy = sum((p[0] - mean_x) * (p[1] - mean_y) for p in points)
    slope = ss_xy / ss_xx
    intercept = mean_y - slope * mean_x
    ss_tot = sum((p[1] - mean_y) ** 2 for p in points)
    if ss_tot <= 1e-12:
        r_squared = 0.0
    else:
        ss_res = sum((p[1] - (slope * p[0] + intercept)) ** 2 for p in points)
        r_squared = max(0.0, min(1.0, 1.0 - (ss_res / ss_tot)))
    return {
        "slope": slope,
        "intercept": intercept,
        "r_squared": r_squared,
        "sample_count": float(n),
    }


# ---------------------------------------------------------------------------
# Per-Node Resource & Leak Telemetry Collector
# ---------------------------------------------------------------------------


REMOTE_LINUX_TELEMETRY_SNIPPET = r"""
set +e
DATA_GLOB="$1"
STALE_AGE="$2"

PID=""
if command -v systemctl >/dev/null 2>&1; then
  MPID=$(systemctl show -p ExecMainPID --value rustfs 2>/dev/null | tr -d '[:space:]')
  if [ -n "$MPID" ] && [ "$MPID" != "0" ] && [ -d "/proc/$MPID" ]; then
    PID="$MPID"
  fi
  NRESTARTS=$(systemctl show -p NRestarts --value rustfs 2>/dev/null | tr -d '[:space:]')
  SRESULT=$(systemctl show -p Result --value rustfs 2>/dev/null | tr -d '[:space:]')
else
  NRESTARTS=0
  SRESULT="unknown"
fi

if [ -z "$PID" ]; then
  PID=$(pgrep -x rustfs 2>/dev/null | head -n 1)
fi

echo "PID=${PID:-0}"
echo "NRESTARTS=${NRESTARTS:-0}"
echo "SRESULT=${SRESULT:-unknown}"

if [ -n "$PID" ] && [ -r "/proc/$PID/status" ]; then
  VMRSS_KB=$(awk '/^VmRSS:/ {print $2}' "/proc/$PID/status" 2>/dev/null)
  VMSIZE_KB=$(awk '/^VmSize:/ {print $2}' "/proc/$PID/status" 2>/dev/null)
  OPEN_FDS=$(ls -1 "/proc/$PID/fd" 2>/dev/null | wc -l | tr -d '[:space:]')
  FD_LIMIT=$(awk '/Max open files/ {print $4}' "/proc/$PID/limits" 2>/dev/null)
  THREADS=$(ls -1 "/proc/$PID/task" 2>/dev/null | wc -l | tr -d '[:space:]')
  STARTTIME=$(awk '{sub(/^.*\)[[:space:]]*/, ""); print $20}' "/proc/$PID/stat" 2>/dev/null)
  echo "VMRSS_KB=${VMRSS_KB:-0}"
  echo "VMSIZE_KB=${VMSIZE_KB:-0}"
  echo "OPEN_FDS=${OPEN_FDS:-0}"
  echo "FD_LIMIT=${FD_LIMIT:-65536}"
  echo "THREADS=${THREADS:-0}"
  echo "STARTTIME=${STARTTIME:-0}"
elif [ -n "$PID" ] && command -v ps >/dev/null 2>&1; then
  VMRSS_KB=$(ps -o rss= -p "$PID" 2>/dev/null | tr -d '[:space:]')
  VMSIZE_KB=$(ps -o vsz= -p "$PID" 2>/dev/null | tr -d '[:space:]')
  echo "VMRSS_KB=${VMRSS_KB:-0}"
  echo "VMSIZE_KB=${VMSIZE_KB:-0}"
  echo "OPEN_FDS=0"
  echo "FD_LIMIT=65536"
  echo "THREADS=1"
  echo "STARTTIME=1"
else
  echo "VMRSS_KB=0"
  echo "VMSIZE_KB=0"
  echo "OPEN_FDS=0"
  echo "FD_LIMIT=65536"
  echo "THREADS=0"
  echo "STARTTIME=0"
fi

OOM_KILLS=0
if command -v dmesg >/dev/null 2>&1; then
  OOM_KILLS=$(dmesg 2>/dev/null | grep -ciE 'Out of memory: Killed process .*rustfs|oom-kill:.*rustfs' || true)
fi
echo "OOM_KILLS=${OOM_KILLS:-0}"

python3 - "$DATA_GLOB" "$STALE_AGE" <<'PYEOF'
import glob, os, sys, time
pattern = sys.argv[1]
stale_age = float(sys.argv[2])
now = time.time()
cutoff = now - stale_age

tmp_files = 0
tmp_bytes = 0
bkp_count = 0
inline_rb_count = 0
seen_devs = {}

for root_dir in sorted(glob.glob(pattern)):
    if not os.path.isdir(root_dir):
        continue
    try:
        st_root = os.stat(root_dir)
        vfs = os.statvfs(root_dir)
        if st_root.st_dev not in seen_devs:
            total = vfs.f_frsize * vfs.f_blocks
            avail = vfs.f_frsize * vfs.f_bavail
            seen_devs[st_root.st_dev] = (max(0, total - avail), total)
    except OSError:
        pass

    sys_tmp = os.path.join(root_dir, ".rustfs.sys", "tmp")
    if os.path.isdir(sys_tmp):
        for dirpath, _, filenames in os.walk(sys_tmp):
            for fn in filenames:
                fp = os.path.join(dirpath, fn)
                try:
                    st = os.lstat(fp)
                    if st.st_mtime < cutoff:
                        tmp_files += 1
                        tmp_bytes += st.st_size
                except OSError:
                    pass

    for dirpath, dirnames, filenames in os.walk(root_dir):
        if os.path.basename(dirpath) == ".rustfs.sys":
            dirnames[:] = []
            continue
        for fn in filenames:
            if fn == "xl.meta.bkp" or fn.startswith("rustfs_inline_rb"):
                fp = os.path.join(dirpath, fn)
                try:
                    st = os.lstat(fp)
                    if st.st_mtime < cutoff:
                        if fn == "xl.meta.bkp":
                            bkp_count += 1
                        else:
                            inline_rb_count += 1
                except OSError:
                    pass

used_bytes = sum(v[0] for v in seen_devs.values())
total_bytes = sum(v[1] for v in seen_devs.values())
print(f"TMP_ORPHAN_FILES={tmp_files}")
print(f"TMP_ORPHAN_BYTES={tmp_bytes}")
print(f"BKP_RESIDUE={bkp_count}")
print(f"INLINE_RB_RESIDUE={inline_rb_count}")
print(f"DISK_USED_BYTES={used_bytes}")
print(f"DISK_TOTAL_BYTES={total_bytes}")
PYEOF
"""


def parse_prometheus_metrics(text: str) -> Dict[str, float]:
    """Extract Tokio task count, HTTP 5xx counters, and heal backlog gauges from Prometheus text."""
    tokio_tasks = 0.0
    http_5xx = 0.0
    heal_backlog = 0.0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        metric_token, val_token = parts[0], parts[1]
        try:
            value = float(val_token)
        except ValueError:
            continue
        if not math.isfinite(value):
            continue
        metric_name = metric_token.split("{", 1)[0].lower()
        if "tokio" in metric_name and ("task" in metric_name or "active" in metric_name):
            tokio_tasks += value
        if ("http" in metric_name or "s3" in metric_name) and (
            'status="5' in metric_token
            or 'code="5' in metric_token
            or metric_name.endswith("_5xx_total")
            or "5xx" in metric_name
        ):
            http_5xx += value
        if "heal" in metric_name and (
            "queue" in metric_name or "backlog" in metric_name or "pending" in metric_name
        ):
            heal_backlog += value
    return {
        "tokio_tasks": tokio_tasks,
        "metrics_5xx": http_5xx,
        "heal_backlog": heal_backlog,
    }


class TelemetryCollector:
    """Pluggable interface for per-node leak & cluster disk usage collection."""

    def collect_all(self, elapsed_secs: float) -> List[Dict[str, Any]]:
        raise NotImplementedError

    def measure_cluster_used_bytes(self) -> int:
        samples = self.collect_all(0.0)
        return sum(int(s.get("disk_used_bytes", 0)) for s in samples)


def _parse_ssh_node(node: str, default_port: int, default_user: Optional[str]) -> Tuple[bool, str, int]:
    """Parse a node specification into (is_local, ssh_target, ssh_port).

    Explicit loopback port forwards such as ``127.0.0.1:22001`` or
    ``spotrun@127.0.0.1:22001`` are treated as remote SSH targets so Session
    Manager port-forwarded Spot nodes are probed over SSH instead of locally.
    """
    raw = node.strip()
    if raw in ("local", "localhost", "127.0.0.1"):
        return True, raw, default_port
    user_prefix = ""
    host_part = raw
    if "@" in raw:
        user_prefix, host_part = raw.split("@", 1)
    port = default_port
    host = host_part
    if ":" in host_part and not host_part.startswith("["):
        maybe_host, maybe_port = host_part.rsplit(":", 1)
        if maybe_port.isdigit():
            host = maybe_host
            port = int(maybe_port)
    effective_user = user_prefix or default_user or ""
    target = f"{effective_user}@{host}" if effective_user else host
    return False, target, port


class SshLinuxTelemetryCollector(TelemetryCollector):
    """Collects `/proc`, `.rustfs.sys/tmp` orphans, disk usage, and Prometheus metrics per node."""

    def __init__(
        self,
        nodes: Sequence[str],
        endpoints: Sequence[str],
        data_glob: str = "/data/rustfs*",
        stale_tmp_age_secs: int = 1800,
        metrics_path: str = "/minio/v2/metrics/cluster",
        ssh_user: Optional[str] = None,
        ssh_port: int = 22,
        ssh_key: Optional[str] = None,
        ssh_timeout_secs: int = 15,
        insecure_tls: bool = False,
    ) -> None:
        self.nodes = list(nodes)
        self.endpoints = list(endpoints)
        self.data_glob = data_glob
        self.stale_tmp_age_secs = stale_tmp_age_secs
        self.metrics_path = metrics_path
        self.ssh_user = ssh_user
        self.ssh_port = ssh_port
        self.ssh_key = ssh_key
        self.ssh_timeout_secs = ssh_timeout_secs
        self.insecure_tls = insecure_tls

    def _run_node_probe(self, node: str) -> Dict[str, str]:
        is_local, target, port = _parse_ssh_node(node, self.ssh_port, self.ssh_user)
        if is_local:
            cmd = ["bash", "-c", REMOTE_LINUX_TELEMETRY_SNIPPET, "probe", self.data_glob, str(self.stale_tmp_age_secs)]
        else:
            ssh_cmd = [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                f"ConnectTimeout={self.ssh_timeout_secs}",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-p",
                str(port),
            ]
            if self.ssh_key:
                ssh_cmd.extend(["-i", self.ssh_key])
            remote_args = f"bash -s -- {shlex.quote(self.data_glob)} {int(self.stale_tmp_age_secs)}"
            ssh_cmd.extend([target, remote_args])
            proc = subprocess.run(
                ssh_cmd,
                input=REMOTE_LINUX_TELEMETRY_SNIPPET,
                capture_output=True,
                text=True,
                timeout=self.ssh_timeout_secs + 10,
                check=False,
            )
            return self._parse_kv(proc.stdout) if proc.returncode == 0 else {"PROBE_ERROR": proc.stderr.strip() or f"rc={proc.returncode}"}

        proc_local = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=self.ssh_timeout_secs + 10,
            check=False,
        )
        return self._parse_kv(proc_local.stdout)

    @staticmethod
    def _parse_kv(stdout: str) -> Dict[str, str]:
        kv: Dict[str, str] = {}
        for line in stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()
        return kv

    def _scrape_metrics(self, idx: int, node: str) -> Dict[str, float]:
        if not self.metrics_path:
            return {"tokio_tasks": 0.0, "metrics_5xx": 0.0, "heal_backlog": 0.0}
        if idx < len(self.endpoints):
            base = StdlibSigV4S3Client._normalize_endpoint(self.endpoints[idx])
        else:
            host = node.split("@")[-1]
            base = f"http://{host}:9000"
        parsed = urllib.parse.urlsplit(base)
        path = self.metrics_path if self.metrics_path.startswith("/") else f"/{self.metrics_path}"
        conn: Optional[http.client.HTTPConnection] = None
        try:
            if parsed.scheme == "https":
                ctx = ssl.create_default_context()
                if self.insecure_tls:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                conn = http.client.HTTPSConnection(
                    parsed.hostname or "127.0.0.1",
                    port=parsed.port or 443,
                    timeout=5.0,
                    context=ctx,
                )
            else:
                conn = http.client.HTTPConnection(
                    parsed.hostname or "127.0.0.1",
                    port=parsed.port or 80,
                    timeout=5.0,
                )
            conn.request("GET", path)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            if resp.status == 200:
                return parse_prometheus_metrics(raw)
        except Exception:
            pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        return {"tokio_tasks": 0.0, "metrics_5xx": 0.0, "heal_backlog": 0.0}

    def collect_all(self, elapsed_secs: float) -> List[Dict[str, Any]]:
        now_iso = datetime.datetime.now(UTC).isoformat()
        now_epoch = time.time()
        samples: List[Dict[str, Any]] = []
        for idx, node in enumerate(self.nodes):
            try:
                kv = self._run_node_probe(node)
            except Exception as exc:
                kv = {"PROBE_ERROR": str(exc)}
            metrics = self._scrape_metrics(idx, node)
            rss_kb = int(kv.get("VMRSS_KB", "0") or 0)
            vmsize_kb = int(kv.get("VMSIZE_KB", "0") or 0)
            open_fds = int(kv.get("OPEN_FDS", "0") or 0)
            fd_limit_raw = kv.get("FD_LIMIT", "65536")
            fd_limit = int(fd_limit_raw) if fd_limit_raw.isdigit() and int(fd_limit_raw) > 0 else 65536
            samples.append(
                {
                    "timestamp": now_iso,
                    "epoch": now_epoch,
                    "elapsed_secs": round(elapsed_secs, 3),
                    "node": node,
                    "pid": int(kv.get("PID", "0") or 0),
                    "starttime_ticks": int(kv.get("STARTTIME", "0") or 0),
                    "n_restarts": int(kv.get("NRESTARTS", "0") or 0),
                    "service_result": kv.get("SRESULT", "unknown"),
                    "oom_kills": int(kv.get("OOM_KILLS", "0") or 0),
                    "rss_mib": round(rss_kb / 1024.0, 3),
                    "vmsize_mib": round(vmsize_kb / 1024.0, 3),
                    "open_fds": open_fds,
                    "fd_limit": fd_limit,
                    "thread_count": int(kv.get("THREADS", "0") or 0),
                    "tokio_tasks": metrics["tokio_tasks"],
                    "metrics_5xx": metrics["metrics_5xx"],
                    "heal_backlog": metrics["heal_backlog"],
                    "tmp_orphan_files": int(kv.get("TMP_ORPHAN_FILES", "0") or 0),
                    "tmp_orphan_bytes": int(kv.get("TMP_ORPHAN_BYTES", "0") or 0),
                    "bkp_residue_count": int(kv.get("BKP_RESIDUE", "0") or 0),
                    "inline_rb_residue_count": int(kv.get("INLINE_RB_RESIDUE", "0") or 0),
                    "disk_used_bytes": int(kv.get("DISK_USED_BYTES", "0") or 0),
                    "disk_total_bytes": int(kv.get("DISK_TOTAL_BYTES", "0") or 0),
                    "probe_error": kv.get("PROBE_ERROR", ""),
                }
            )
        return samples


# ---------------------------------------------------------------------------
# Controlled Chaos Injector (Optional --enable-chaos)
# ---------------------------------------------------------------------------


class ChaosInjector:
    """Pluggable interface for optional controlled node restart & transient drive fault."""

    def execute_cycle(self, cycle_index: int, nodes: Sequence[str]) -> Dict[str, Any]:
        raise NotImplementedError


class SshChaosInjector(ChaosInjector):
    """Executes single-node `systemctl restart rustfs` or transient drive `chmod 000` -> Heal."""

    def __init__(
        self,
        ssh_user: Optional[str] = None,
        ssh_port: int = 22,
        ssh_key: Optional[str] = None,
        restart_cmd: str = "sudo systemctl restart rustfs",
        drive_glob: str = "/data/rustfs*",
        fault_duration_secs: float = 15.0,
        heal_cmd: str = "",
    ) -> None:
        self.ssh_user = ssh_user
        self.ssh_port = ssh_port
        self.ssh_key = ssh_key
        self.restart_cmd = restart_cmd
        self.drive_glob = drive_glob
        self.fault_duration_secs = fault_duration_secs
        self.heal_cmd = heal_cmd

    def _ssh(self, node: str, remote_cmd: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
        is_local, target, port = _parse_ssh_node(node, self.ssh_port, self.ssh_user)
        if is_local:
            return subprocess.run(
                ["bash", "-c", remote_cmd], capture_output=True, text=True, timeout=timeout, check=False
            )
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=15",
            "-p",
            str(port),
        ]
        if self.ssh_key:
            cmd.extend(["-i", self.ssh_key])
        cmd.extend([target, remote_cmd])
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)

    def execute_cycle(self, cycle_index: int, nodes: Sequence[str]) -> Dict[str, Any]:
        if not nodes:
            return {
                "cycle": cycle_index,
                "kind": "skipped_no_nodes",
                "node": "",
                "start_epoch": time.time(),
                "end_epoch": time.time(),
                "status": "SKIPPED",
            }
        node = nodes[cycle_index % len(nodes)]
        kind = "node_restart" if (cycle_index % 2 == 0) else "transient_drive_fault"
        start_epoch = time.time()
        detail = ""
        ok = True
        try:
            if kind == "node_restart":
                res = self._ssh(node, self.restart_cmd, timeout=90)
                ok = res.returncode == 0
                detail = (res.stderr or res.stdout).strip()[:300]
                time.sleep(2.0)
            else:
                fault_script = (
                    f"DRV=$(ls -1d {self.drive_glob} 2>/dev/null | head -n 1); "
                    f'if [ -n "$DRV" ]; then '
                    f'sudo chmod 000 "$DRV" && sleep {float(self.fault_duration_secs):.2f}; '
                    f'RC=$?; sudo chmod 755 "$DRV"; exit $RC; '
                    f"else exit 1; fi"
                )
                res = self._ssh(node, fault_script, timeout=int(self.fault_duration_secs) + 60)
                ok = res.returncode == 0
                detail = (res.stderr or res.stdout).strip()[:300]
                if self.heal_cmd:
                    heal_res = subprocess.run(
                        ["bash", "-c", self.heal_cmd],
                        capture_output=True,
                        text=True,
                        timeout=120,
                        check=False,
                    )
                    ok = ok and (heal_res.returncode == 0)
        except Exception as exc:
            ok = False
            detail = str(exc)
        end_epoch = time.time()
        return {
            "cycle": cycle_index,
            "kind": kind,
            "node": node,
            "start_epoch": start_epoch,
            "end_epoch": end_epoch,
            "status": "PASS" if ok else "FAIL",
            "detail": detail,
        }


# ---------------------------------------------------------------------------
# Thread-Safe Ground-Truth Ledger & Crash-Resumable Checkpoint
# ---------------------------------------------------------------------------


OPERATION_NAMES = (
    "put_small",
    "put_medium",
    "multipart_upload",
    "abort_multipart",
    "get_verify",
    "range_get_verify",
    "copy_object",
    "list_objects_v2",
    "delete_single",
    "delete_batch",
)


class SoakLedger:
    """Thread-safe ground-truth ledger with per-key reader leases and atomic checkpointing."""

    def __init__(self, run_id: str, buckets: Dict[str, str]) -> None:
        self.lock = threading.RLock()
        self.run_id = run_id
        self.buckets = dict(buckets)  # role -> bucket_name
        self.started_at_iso = datetime.datetime.now(UTC).isoformat()
        self.elapsed_prior_secs: float = 0.0
        self.seq_counter: int = 0
        self.live_objects: Dict[str, Dict[str, Any]] = {}
        self._active_readers: Dict[str, int] = {}
        self._checked_out_deletes: set[str] = set()
        self.op_counts: Dict[str, Dict[str, int]] = {
            op: {"ok": 0, "err": 0} for op in OPERATION_NAMES
        }
        self.status_counts: Dict[str, int] = {
            "2xx": 0,
            "4xx": 0,
            "5xx": 0,
            "conn_err": 0,
        }
        self.unexpected_errors: int = 0
        self.chaos_window_errors: int = 0
        self.batch_delete_item_errors: int = 0
        self.paginated_1000plus_checks: int = 0
        self.integrity_violations: List[Dict[str, Any]] = []
        self.error_samples: List[Dict[str, Any]] = []
        self.reclamation_waves: List[Dict[str, Any]] = []
        self.chaos_events: List[Dict[str, Any]] = []

    @staticmethod
    def _entry_id(bucket: str, key: str) -> str:
        return f"{bucket}/{key}"

    def next_key(self, prefix: str) -> Tuple[int, str]:
        with self.lock:
            self.seq_counter += 1
            seq = self.seq_counter
            return seq, f"{prefix}/{self.run_id}-{seq:09d}"

    def register_live_object(
        self,
        bucket: str,
        key: str,
        size: int,
        sha256: str,
        etag: str,
        seed: str,
        version_id: Optional[str] = None,
        worm_retain_until_epoch: Optional[float] = None,
    ) -> None:
        eid = self._entry_id(bucket, key)
        with self.lock:
            self.live_objects[eid] = {
                "bucket": bucket,
                "key": key,
                "size": int(size),
                "sha256": sha256,
                "etag": etag,
                "version_id": version_id,
                "seed": seed,
                "created_epoch": time.time(),
                "worm_retain_until_epoch": worm_retain_until_epoch,
            }

    def acquire_random_live_for_read(
        self, rng: random.Random, min_size: int = 0
    ) -> Optional[Tuple[str, Dict[str, Any]]]:
        with self.lock:
            candidates = [
                (eid, meta)
                for eid, meta in self.live_objects.items()
                if eid not in self._checked_out_deletes and int(meta["size"]) >= min_size
            ]
            if not candidates:
                return None
            eid, meta = rng.choice(candidates)
            self._active_readers[eid] = self._active_readers.get(eid, 0) + 1
            return eid, dict(meta)

    def acquire_specific_for_read(self, eid: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            if eid in self._checked_out_deletes or eid not in self.live_objects:
                return None
            self._active_readers[eid] = self._active_readers.get(eid, 0) + 1
            return dict(self.live_objects[eid])

    def release_read(self, eid: str) -> None:
        with self.lock:
            cur = self._active_readers.get(eid, 0)
            if cur <= 1:
                self._active_readers.pop(eid, None)
            else:
                self._active_readers[eid] = cur - 1

    def checkout_for_delete(
        self, rng: random.Random, max_count: int, bucket_filter: Optional[str] = None
    ) -> List[Tuple[str, Dict[str, Any]]]:
        now = time.time()
        with self.lock:
            deletable: List[Tuple[str, Dict[str, Any]]] = []
            for eid, meta in self.live_objects.items():
                if eid in self._checked_out_deletes:
                    continue
                if self._active_readers.get(eid, 0) > 0:
                    continue
                if bucket_filter and meta["bucket"] != bucket_filter:
                    continue
                retain_until = meta.get("worm_retain_until_epoch")
                if retain_until is not None and now < float(retain_until):
                    continue
                deletable.append((eid, dict(meta)))
            if not deletable:
                return []
            chosen = rng.sample(deletable, min(max_count, len(deletable)))
            for eid, _ in chosen:
                self._checked_out_deletes.add(eid)
            return chosen

    def commit_deleted(self, eids: Iterable[str]) -> None:
        with self.lock:
            for eid in eids:
                self._checked_out_deletes.discard(eid)
                self.live_objects.pop(eid, None)

    def rollback_delete_checkout(self, eids: Iterable[str]) -> None:
        with self.lock:
            for eid in eids:
                self._checked_out_deletes.discard(eid)

    def live_count(self) -> int:
        with self.lock:
            return len(self.live_objects)

    def record_op_success(self, op: str, paginated_1000plus: bool = False) -> None:
        with self.lock:
            self.op_counts.setdefault(op, {"ok": 0, "err": 0})["ok"] += 1
            self.status_counts["2xx"] += 1
            if paginated_1000plus:
                self.paginated_1000plus_checks += 1

    def record_op_error(
        self,
        op: str,
        exc: Exception,
        in_chaos_window: bool = False,
    ) -> None:
        with self.lock:
            self.op_counts.setdefault(op, {"ok": 0, "err": 0})["err"] += 1
            status = getattr(exc, "status", 0)
            if status == 0:
                self.status_counts["conn_err"] += 1
            elif 400 <= status < 500:
                self.status_counts["4xx"] += 1
            elif status >= 500:
                self.status_counts["5xx"] += 1
            if in_chaos_window:
                self.chaos_window_errors += 1
            else:
                self.unexpected_errors += 1
            if len(self.error_samples) < 100:
                self.error_samples.append(
                    {
                        "timestamp": datetime.datetime.now(UTC).isoformat(),
                        "operation": op,
                        "status": status,
                        "code": getattr(exc, "code", type(exc).__name__),
                        "message": str(exc)[:300],
                        "in_chaos_window": in_chaos_window,
                    }
                )

    def record_corruption(self, violation: Dict[str, Any]) -> None:
        violation = dict(violation)
        violation.setdefault("severity", "P0_DATA_CORRUPTION")
        violation.setdefault("timestamp", datetime.datetime.now(UTC).isoformat())
        with self.lock:
            self.integrity_violations.append(violation)
        LOG.error("P0_DATA_CORRUPTION detected: %s", json.dumps(violation, sort_keys=True))

    def to_checkpoint_dict(self, current_session_secs: float) -> Dict[str, Any]:
        with self.lock:
            return {
                "schema_version": 1,
                "run_id": self.run_id,
                "started_at_iso": self.started_at_iso,
                "saved_at_iso": datetime.datetime.now(UTC).isoformat(),
                "elapsed_prior_secs": round(self.elapsed_prior_secs + current_session_secs, 3),
                "seq_counter": self.seq_counter,
                "buckets": dict(self.buckets),
                "op_counts": {k: dict(v) for k, v in self.op_counts.items()},
                "status_counts": dict(self.status_counts),
                "unexpected_errors": self.unexpected_errors,
                "chaos_window_errors": self.chaos_window_errors,
                "batch_delete_item_errors": self.batch_delete_item_errors,
                "paginated_1000plus_checks": self.paginated_1000plus_checks,
                "integrity_violations": list(self.integrity_violations),
                "error_samples": list(self.error_samples),
                "reclamation_waves": list(self.reclamation_waves),
                "chaos_events": list(self.chaos_events),
                "live_objects": dict(self.live_objects),
            }

    def save_checkpoint(self, path: Path, current_session_secs: float) -> None:
        doc = self.to_checkpoint_dict(current_session_secs)
        tmp_path = path.with_suffix(path.suffix + ".tmp")
        tmp_path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp_path, path)

    @classmethod
    def load_checkpoint(cls, path: Path) -> "SoakLedger":
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or raw.get("schema_version") != 1:
            raise ValueError(f"unsupported soak checkpoint format in {path}")
        ledger = cls(run_id=str(raw["run_id"]), buckets=dict(raw["buckets"]))
        ledger.started_at_iso = str(raw.get("started_at_iso", ledger.started_at_iso))
        ledger.elapsed_prior_secs = float(raw.get("elapsed_prior_secs", 0.0))
        ledger.seq_counter = int(raw.get("seq_counter", 0))
        for op, counts in (raw.get("op_counts") or {}).items():
            ledger.op_counts[op] = {
                "ok": int(counts.get("ok", 0)),
                "err": int(counts.get("err", 0)),
            }
        for sk, sv in (raw.get("status_counts") or {}).items():
            ledger.status_counts[sk] = int(sv)
        ledger.unexpected_errors = int(raw.get("unexpected_errors", 0))
        ledger.chaos_window_errors = int(raw.get("chaos_window_errors", 0))
        ledger.batch_delete_item_errors = int(raw.get("batch_delete_item_errors", 0))
        ledger.paginated_1000plus_checks = int(raw.get("paginated_1000plus_checks", 0))
        ledger.integrity_violations = list(raw.get("integrity_violations") or [])
        ledger.error_samples = list(raw.get("error_samples") or [])
        ledger.reclamation_waves = list(raw.get("reclamation_waves") or [])
        ledger.chaos_events = list(raw.get("chaos_events") or [])
        ledger.live_objects = dict(raw.get("live_objects") or {})
        return ledger


# ---------------------------------------------------------------------------
# Telemetry Analysis & 7 Hard Acceptance Gates Evaluator
# ---------------------------------------------------------------------------


def _was_scheduled_chaos_restart(
    node: str,
    prev_epoch: float,
    curr_epoch: float,
    chaos_events: Sequence[Dict[str, Any]],
    grace_secs: float = 120.0,
) -> bool:
    for ev in chaos_events:
        if ev.get("kind") != "node_restart":
            continue
        if ev.get("node") != node:
            continue
        ev_start = float(ev.get("start_epoch", 0.0)) - 5.0
        ev_end = float(ev.get("end_epoch", 0.0)) + grace_secs
        if curr_epoch >= ev_start and prev_epoch <= ev_end:
            return True
    return False


def analyze_node_telemetry(
    samples: Sequence[Dict[str, Any]],
    warmup_secs: float,
    chaos_events: Sequence[Dict[str, Any]],
) -> Dict[str, Dict[str, Any]]:
    """Group telemetry by node and compute post-warmup OLS slopes, peaks, restarts, and residue."""
    by_node: Dict[str, List[Dict[str, Any]]] = {}
    for s in samples:
        node = str(s.get("node", "unknown"))
        by_node.setdefault(node, []).append(s)

    report: Dict[str, Dict[str, Any]] = {}
    for node, node_samples in sorted(by_node.items()):
        ordered = sorted(node_samples, key=lambda r: float(r.get("elapsed_secs", 0.0)))
        post_warmup = [
            s for s in ordered if float(s.get("elapsed_secs", 0.0)) >= warmup_secs
        ]
        # Fall back to all samples only when run duration was shorter than warmup window
        effective = post_warmup if len(post_warmup) >= 2 else ordered

        rss_points = [
            (float(s.get("elapsed_secs", 0.0)) / 3600.0, float(s.get("rss_mib", 0.0)))
            for s in effective
        ]
        fd_points = [
            (float(s.get("elapsed_secs", 0.0)) / 3600.0, float(s.get("open_fds", 0)))
            for s in effective
        ]
        rss_ols = compute_ols_regression(rss_points)
        fd_ols = compute_ols_regression(fd_points)
        obs_span_hours = (
            (rss_points[-1][0] - rss_points[0][0]) if len(rss_points) >= 2 else 0.0
        )

        init_slice = effective[: min(3, len(effective))]
        baseline_rss = (
            sum(float(s.get("rss_mib", 0.0)) for s in init_slice) / len(init_slice)
            if init_slice
            else 0.0
        )
        peak_rss = max((float(s.get("rss_mib", 0.0)) for s in effective), default=0.0)
        rss_growth_pct = (
            ((peak_rss - baseline_rss) / baseline_rss) * 100.0
            if baseline_rss > 0.0
            else 0.0
        )

        peak_fd_util_pct = 0.0
        for s in ordered:
            limit = max(1, int(s.get("fd_limit", 65536) or 65536))
            util = (float(s.get("open_fds", 0)) / limit) * 100.0
            if util > peak_fd_util_pct:
                peak_fd_util_pct = util

        unscheduled_restarts = 0
        scheduled_restarts = 0
        missing_pid_samples = 0
        oom_delta = 0
        panic_states = 0

        baseline_oom = int(ordered[0].get("oom_kills", 0) or 0) if ordered else 0
        for idx, s in enumerate(ordered):
            pid = int(s.get("pid", 0) or 0)
            st_ticks = int(s.get("starttime_ticks", 0) or 0)
            epoch = float(s.get("epoch", 0.0))
            s_res = str(s.get("service_result", "success")).lower()
            if s_res not in ("", "success", "unknown"):
                panic_states += 1
            oom_cur = int(s.get("oom_kills", 0) or 0)
            if oom_cur > baseline_oom:
                oom_delta = max(oom_delta, oom_cur - baseline_oom)
            if pid <= 0:
                if not _was_scheduled_chaos_restart(node, epoch, epoch, chaos_events):
                    missing_pid_samples += 1
                continue
            if idx > 0:
                prev = ordered[idx - 1]
                prev_pid = int(prev.get("pid", 0) or 0)
                prev_ticks = int(prev.get("starttime_ticks", 0) or 0)
                prev_epoch = float(prev.get("epoch", 0.0))
                if prev_pid > 0 and (pid != prev_pid or st_ticks != prev_ticks):
                    if _was_scheduled_chaos_restart(node, prev_epoch, epoch, chaos_events):
                        scheduled_restarts += 1
                    else:
                        unscheduled_restarts += 1

        terminal = ordered[-1] if ordered else {}
        report[node] = {
            "total_samples": len(ordered),
            "post_warmup_samples": len(post_warmup),
            "observation_span_hours": round(obs_span_hours, 4),
            "ols_window_sufficient": obs_span_hours >= 0.25,
            "baseline_rss_mib": round(baseline_rss, 3),
            "peak_rss_mib": round(peak_rss, 3),
            "rss_growth_pct": round(rss_growth_pct, 3),
            "rss_slope_mib_per_hr": round(rss_ols["slope"], 4),
            "rss_r_squared": round(rss_ols["r_squared"], 4),
            "fd_slope_per_hr": round(fd_ols["slope"], 4),
            "fd_r_squared": round(fd_ols["r_squared"], 4),
            "peak_open_fds": max((int(s.get("open_fds", 0)) for s in ordered), default=0),
            "fd_limit": int(terminal.get("fd_limit", 65536) or 65536),
            "peak_fd_utilization_pct": round(peak_fd_util_pct, 3),
            "peak_threads": max((int(s.get("thread_count", 0)) for s in ordered), default=0),
            "unscheduled_restarts": unscheduled_restarts,
            "scheduled_restarts": scheduled_restarts,
            "missing_pid_samples": missing_pid_samples,
            "oom_kills_delta": oom_delta,
            "service_failure_states": panic_states,
            "terminal_tmp_orphan_files": int(terminal.get("tmp_orphan_files", 0) or 0),
            "terminal_tmp_orphan_bytes": int(terminal.get("tmp_orphan_bytes", 0) or 0),
            "terminal_bkp_residue_count": int(terminal.get("bkp_residue_count", 0) or 0),
            "terminal_inline_rb_residue_count": int(
                terminal.get("inline_rb_residue_count", 0) or 0
            ),
            "terminal_disk_used_bytes": int(terminal.get("disk_used_bytes", 0) or 0),
        }
    return report


class SoakThresholds:
    """Configurable acceptance thresholds for the 7 release sign-off gates."""

    def __init__(
        self,
        max_error_rate: float = 0.001,
        max_chaos_error_rate: float = 0.02,
        max_rss_slope_mib_per_hr: float = 2.0,
        max_rss_growth_pct: float = 25.0,
        max_fd_slope_per_hr: float = 1.0,
        max_fd_utilization_pct: float = 80.0,
        min_reclaim_ratio: float = 0.85,
    ) -> None:
        self.max_error_rate = max_error_rate
        self.max_chaos_error_rate = max_chaos_error_rate
        self.max_rss_slope_mib_per_hr = max_rss_slope_mib_per_hr
        self.max_rss_growth_pct = max_rss_growth_pct
        self.max_fd_slope_per_hr = max_fd_slope_per_hr
        self.max_fd_utilization_pct = max_fd_utilization_pct
        self.min_reclaim_ratio = min_reclaim_ratio


def evaluate_release_gates(
    checkpoint_doc: Dict[str, Any],
    telemetry_samples: Sequence[Dict[str, Any]],
    warmup_secs: float,
    thresholds: SoakThresholds,
    chaos_enabled: bool = False,
    require_reclamation_wave: bool = True,
) -> Dict[str, Any]:
    """Evaluate all 7 hard release sign-off gates and produce structured verdict."""
    chaos_events = checkpoint_doc.get("chaos_events") or []
    node_analysis = analyze_node_telemetry(telemetry_samples, warmup_secs, chaos_events)

    op_counts = checkpoint_doc.get("op_counts") or {}
    total_ok = sum(int(v.get("ok", 0)) for v in op_counts.values())
    total_err = sum(int(v.get("err", 0)) for v in op_counts.values())
    total_ops = total_ok + total_err
    unexpected_errors = int(checkpoint_doc.get("unexpected_errors", 0))
    chaos_errors = int(checkpoint_doc.get("chaos_window_errors", 0))
    batch_item_errors = int(checkpoint_doc.get("batch_delete_item_errors", 0))
    violations = checkpoint_doc.get("integrity_violations") or []
    waves = checkpoint_doc.get("reclamation_waves") or []

    # Gate 1: data_integrity
    g1_pass = len(violations) == 0 and total_ops > 0
    g1_detail = (
        f"0 corruption events across {total_ops} S3 operations"
        if g1_pass
        else f"{len(violations)} P0_DATA_CORRUPTION violation(s); total_ops={total_ops}"
    )

    # Gate 2: availability_error_rate
    unexp_rate = (unexpected_errors / total_ops) if total_ops > 0 else 1.0
    chaos_rate = ((unexpected_errors + chaos_errors) / total_ops) if total_ops > 0 else 1.0
    g2_pass = (
        total_ops > 0
        and batch_item_errors == 0
        and unexp_rate <= thresholds.max_error_rate
        and (not chaos_enabled or chaos_rate <= thresholds.max_chaos_error_rate)
    )
    g2_detail = (
        f"unexpected_error_rate={unexp_rate:.6f} (limit {thresholds.max_error_rate:.6f}), "
        f"total_error_rate={chaos_rate:.6f}, batch_delete_item_errors={batch_item_errors}"
    )

    # Gate 3: no_unexpected_restarts
    restart_failures: List[str] = []
    for node, stats in node_analysis.items():
        if (
            stats["unscheduled_restarts"] > 0
            or stats["oom_kills_delta"] > 0
            or stats["service_failure_states"] > 0
            or stats["missing_pid_samples"] > 0
        ):
            restart_failures.append(
                f"{node}(unscheduled_restarts={stats['unscheduled_restarts']}, "
                f"oom={stats['oom_kills_delta']}, svc_fail={stats['service_failure_states']}, "
                f"missing_pid={stats['missing_pid_samples']})"
            )
    g3_pass = len(node_analysis) > 0 and len(restart_failures) == 0
    g3_detail = (
        f"0 unscheduled restarts/OOMs across {len(node_analysis)} node(s)"
        if g3_pass
        else ("no node telemetry collected" if not node_analysis else "; ".join(restart_failures))
    )

    # Gate 4: rss_memory_stability
    rss_failures: List[str] = []
    for node, stats in node_analysis.items():
        slope_exceeded = (
            stats.get("ols_window_sufficient", True)
            and stats["rss_slope_mib_per_hr"] > thresholds.max_rss_slope_mib_per_hr
        )
        if slope_exceeded or stats["rss_growth_pct"] > thresholds.max_rss_growth_pct:
            rss_failures.append(
                f"{node}(slope={stats['rss_slope_mib_per_hr']:.3f} MiB/h > {thresholds.max_rss_slope_mib_per_hr} "
                f"or growth={stats['rss_growth_pct']:.2f}% > {thresholds.max_rss_growth_pct}%, "
                f"R2={stats['rss_r_squared']:.3f})"
            )
    g4_pass = len(node_analysis) > 0 and len(rss_failures) == 0
    g4_detail = (
        "all nodes within RSS OLS slope & post-warmup growth bounds"
        if g4_pass
        else ("no node telemetry collected" if not node_analysis else "; ".join(rss_failures))
    )

    # Gate 5: fd_stability
    fd_failures: List[str] = []
    for node, stats in node_analysis.items():
        fd_slope_exceeded = (
            stats.get("ols_window_sufficient", True)
            and stats["fd_slope_per_hr"] > thresholds.max_fd_slope_per_hr
        )
        if (
            fd_slope_exceeded
            or stats["peak_fd_utilization_pct"] >= thresholds.max_fd_utilization_pct
        ):
            fd_failures.append(
                f"{node}(fd_slope={stats['fd_slope_per_hr']:.3f}/h, "
                f"peak_util={stats['peak_fd_utilization_pct']:.2f}%)"
            )
    g5_pass = len(node_analysis) > 0 and len(fd_failures) == 0
    g5_detail = (
        "all nodes within FD slope & <80% soft-limit utilization bounds"
        if g5_pass
        else ("no node telemetry collected" if not node_analysis else "; ".join(fd_failures))
    )

    # Gate 6: zero_orphan_accumulation
    orphan_failures: List[str] = []
    for node, stats in node_analysis.items():
        if (
            stats["terminal_tmp_orphan_files"] > 0
            or stats["terminal_tmp_orphan_bytes"] > 0
            or stats["terminal_bkp_residue_count"] > 0
            or stats["terminal_inline_rb_residue_count"] > 0
        ):
            orphan_failures.append(
                f"{node}(tmp_files={stats['terminal_tmp_orphan_files']}, "
                f"tmp_bytes={stats['terminal_tmp_orphan_bytes']}, "
                f"xl_meta_bkp={stats['terminal_bkp_residue_count']}, "
                f"inline_rb={stats['terminal_inline_rb_residue_count']})"
            )
    g6_pass = len(node_analysis) > 0 and len(orphan_failures) == 0
    g6_detail = (
        "0 stale .rustfs.sys/tmp, xl.meta.bkp, or inline_rb orphans"
        if g6_pass
        else ("no node telemetry collected" if not node_analysis else "; ".join(orphan_failures))
    )

    # Gate 7: disk_space_reclamation
    wave_failures: List[str] = []
    for w in waves:
        ratio = float(w.get("reclaim_ratio", 0.0))
        del_errs = int(w.get("delete_errors", 0))
        if ratio < thresholds.min_reclaim_ratio or del_errs > 0:
            wave_failures.append(
                f"wave#{w.get('wave_id')}(reclaimed={ratio * 100.0:.1f}% < "
                f"{thresholds.min_reclaim_ratio * 100.0:.1f}%, delete_errors={del_errs})"
            )
    if require_reclamation_wave and len(waves) == 0:
        g7_pass = False
        g7_detail = "0 space-reclamation waves executed (at least 1 required)"
    else:
        g7_pass = len(wave_failures) == 0
        g7_detail = (
            f"{len(waves)} wave(s) reclaimed >= {thresholds.min_reclaim_ratio * 100.0:.1f}% physical bytes"
            if g7_pass
            else "; ".join(wave_failures)
        )

    gates = {
        "data_integrity": {"passed": g1_pass, "detail": g1_detail},
        "availability_error_rate": {"passed": g2_pass, "detail": g2_detail},
        "no_unexpected_restarts": {"passed": g3_pass, "detail": g3_detail},
        "rss_memory_stability": {"passed": g4_pass, "detail": g4_detail},
        "fd_stability": {"passed": g5_pass, "detail": g5_detail},
        "zero_orphan_accumulation": {"passed": g6_pass, "detail": g6_detail},
        "disk_space_reclamation": {"passed": g7_pass, "detail": g7_detail},
    }
    overall_passed = all(g["passed"] for g in gates.values())

    return {
        "verdict": "PASS" if overall_passed else "FAIL",
        "overall_passed": overall_passed,
        "generated_at_iso": datetime.datetime.now(UTC).isoformat(),
        "run_id": checkpoint_doc.get("run_id", ""),
        "elapsed_hours": round(float(checkpoint_doc.get("elapsed_prior_secs", 0.0)) / 3600.0, 4),
        "total_operations": total_ops,
        "unexpected_errors": unexpected_errors,
        "chaos_window_errors": chaos_errors,
        "paginated_1000plus_checks": int(checkpoint_doc.get("paginated_1000plus_checks", 0)),
        "integrity_violation_count": len(violations),
        "integrity_violations": violations[:25],
        "gates": gates,
        "thresholds": {
            "max_error_rate": thresholds.max_error_rate,
            "max_chaos_error_rate": thresholds.max_chaos_error_rate,
            "max_rss_slope_mib_per_hr": thresholds.max_rss_slope_mib_per_hr,
            "max_rss_growth_pct": thresholds.max_rss_growth_pct,
            "max_fd_slope_per_hr": thresholds.max_fd_slope_per_hr,
            "max_fd_utilization_pct": thresholds.max_fd_utilization_pct,
            "min_reclaim_ratio": thresholds.min_reclaim_ratio,
        },
        "operations": op_counts,
        "status_counts": checkpoint_doc.get("status_counts", {}),
        "nodes": node_analysis,
        "reclamation_waves": waves,
        "chaos_events": chaos_events,
    }


def render_soak_report_markdown(verdict_doc: Dict[str, Any]) -> str:
    """Render human-reviewable Markdown release sign-off report."""
    lines = [
        f"# RustFS Pre-Release Soak & Leak Sign-Off Report — **{verdict_doc['verdict']}**",
        "",
        f"- **Run ID**: `{verdict_doc.get('run_id')}`",
        f"- **Generated At**: `{verdict_doc.get('generated_at_iso')}`",
        f"- **Accumulated Duration**: `{verdict_doc.get('elapsed_hours', 0.0):.3f} hours`",
        f"- **Total S3 Operations**: `{verdict_doc.get('total_operations', 0)}`",
        f"- **>1,000-Key Paginated List Checks**: `{verdict_doc.get('paginated_1000plus_checks', 0)}`",
        f"- **Data Corruption Events (`P0_DATA_CORRUPTION`)**: `{verdict_doc.get('integrity_violation_count', 0)}`",
        "",
        "## 1. Release Acceptance Gates (7/7 Required)",
        "",
        "| Gate | Verdict | Evidence / Detail |",
        "|---|---|---|",
    ]
    for gate_name, ginfo in verdict_doc.get("gates", {}).items():
        badge = "PASS" if ginfo["passed"] else "FAIL"
        lines.append(f"| `{gate_name}` | **{badge}** | {ginfo['detail']} |")

    lines.extend(
        [
            "",
            "## 2. S3 Mixed Workload Breakdown",
            "",
            "| Operation | Succeeded | Errors |",
            "|---|---:|---:|",
        ]
    )
    for op, counts in verdict_doc.get("operations", {}).items():
        lines.append(f"| `{op}` | {counts.get('ok', 0)} | {counts.get('err', 0)} |")

    lines.extend(
        [
            "",
            "## 3. Per-Node Resource & Leak Telemetry (Post-Warmup OLS)",
            "",
            "| Node | Samples (Post-Warmup) | Baseline RSS (MiB) | Peak RSS (MiB) | RSS Growth (%) | RSS Slope (MiB/h) | RSS R² | FD Slope (/h) | Peak FD Util (%) | Unscheduled Restarts | Terminal Orphans (tmp / bkp) |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
        ]
    )
    for node, st in verdict_doc.get("nodes", {}).items():
        lines.append(
            f"| `{node}` | {st['total_samples']} ({st['post_warmup_samples']}) | "
            f"{st['baseline_rss_mib']:.2f} | {st['peak_rss_mib']:.2f} | "
            f"{st['rss_growth_pct']:.2f}% | {st['rss_slope_mib_per_hr']:.4f} | "
            f"{st['rss_r_squared']:.3f} | {st['fd_slope_per_hr']:.4f} | "
            f"{st['peak_fd_utilization_pct']:.2f}% | {st['unscheduled_restarts']} | "
            f"{st['terminal_tmp_orphan_files']} / {st['terminal_bkp_residue_count']} |"
        )

    lines.extend(
        [
            "",
            "## 4. Disk Space-Reclamation Waves",
            "",
            "| Wave | Objects | Logical MiB | Added Physical MiB | Reclaimed Physical MiB | Reclaim Ratio | Delete Errors | Result |",
            "|---:|---:|---:|---:|---:|---:|---:|---|",
        ]
    )
    for w in verdict_doc.get("reclamation_waves", []):
        lines.append(
            f"| {w.get('wave_id')} | {w.get('objects')} | "
            f"{float(w.get('logical_bytes', 0)) / (1024 ** 2):.2f} | "
            f"{float(w.get('added_physical_bytes', 0)) / (1024 ** 2):.2f} | "
            f"{float(w.get('reclaimed_physical_bytes', 0)) / (1024 ** 2):.2f} | "
            f"{float(w.get('reclaim_ratio', 0.0)) * 100.0:.2f}% | "
            f"{w.get('delete_errors', 0)} | **{'PASS' if w.get('passed') else 'FAIL'}** |"
        )

    if verdict_doc.get("integrity_violations"):
        lines.extend(["", "## 5. P0 Data Corruption Evidence", ""])
        for v in verdict_doc["integrity_violations"]:
            lines.append(f"- `{json.dumps(v, sort_keys=True)}`")

    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Multi-Threaded Soak Runner Engine
# ---------------------------------------------------------------------------


class SoakConfig:
    """Runtime configuration for SoakRunner."""

    def __init__(
        self,
        output_dir: Path,
        endpoints: Sequence[str],
        nodes: Sequence[str],
        access_key: str,
        secret_key: str,
        duration_hours: float = 72.0,
        concurrency: int = 16,
        resume: bool = False,
        s3_backend: str = "stdlib",
        bucket_prefix: str = "rustfs-soak",
        enable_worm: bool = False,
        enable_chaos: bool = False,
        chaos_interval_hours: float = 4.0,
        warmup_minutes: float = 30.0,
        sample_interval_secs: float = 60.0,
        checkpoint_interval_secs: float = 60.0,
        reclaim_wave_hours: float = 6.0,
        reclaim_wave_objects: int = 128,
        reclaim_wave_object_bytes: int = 1024 * 1024,
        reclaim_grace_secs: float = 30.0,
        reclaim_trigger_cmd: str = "",
        run_reclaim_wave_at_end: bool = True,
        pagination_seed_count: int = 1020,
        max_live_keys: int = 4000,
        small_size_range: Tuple[int, int] = (1024, 32 * 1024),
        medium_size_range: Tuple[int, int] = (256 * 1024, 4 * 1024 * 1024),
        multipart_part_bytes: int = 5 * 1024 * 1024,
        multipart_tail_range: Tuple[int, int] = (1024, 256 * 1024),
        stale_tmp_age_secs: int = 1800,
        data_glob: str = "/data/rustfs*",
        metrics_path: str = "/minio/v2/metrics/cluster",
        insecure_tls: bool = False,
        ca_bundle: Optional[str] = None,
        thresholds: Optional[SoakThresholds] = None,
        stop_on_corruption: bool = True,
    ) -> None:
        self.output_dir = output_dir
        self.endpoints = list(endpoints)
        self.nodes = list(nodes)
        self.access_key = access_key
        self.secret_key = secret_key
        self.duration_hours = duration_hours
        self.concurrency = max(1, concurrency)
        self.resume = resume
        self.s3_backend = s3_backend
        self.bucket_prefix = bucket_prefix
        self.enable_worm = enable_worm
        self.enable_chaos = enable_chaos
        self.chaos_interval_hours = chaos_interval_hours
        self.warmup_minutes = warmup_minutes
        self.sample_interval_secs = sample_interval_secs
        self.checkpoint_interval_secs = checkpoint_interval_secs
        self.reclaim_wave_hours = reclaim_wave_hours
        self.reclaim_wave_objects = reclaim_wave_objects
        self.reclaim_wave_object_bytes = reclaim_wave_object_bytes
        self.reclaim_grace_secs = reclaim_grace_secs
        self.reclaim_trigger_cmd = reclaim_trigger_cmd
        self.run_reclaim_wave_at_end = run_reclaim_wave_at_end
        self.pagination_seed_count = pagination_seed_count
        self.max_live_keys = max_live_keys
        self.small_size_range = small_size_range
        self.medium_size_range = medium_size_range
        self.multipart_part_bytes = max(5 * 1024 * 1024, multipart_part_bytes)
        self.multipart_tail_range = multipart_tail_range
        self.stale_tmp_age_secs = stale_tmp_age_secs
        self.data_glob = data_glob
        self.metrics_path = metrics_path
        self.insecure_tls = insecure_tls
        self.ca_bundle = ca_bundle
        self.thresholds = thresholds or SoakThresholds()
        self.stop_on_corruption = stop_on_corruption


class SoakRunner:
    """Coordinates S3 mixed-workload workers, telemetry sampling, reclamation waves, and chaos."""

    def __init__(
        self,
        config: SoakConfig,
        s3_client: Optional[Any] = None,
        telemetry_collector: Optional[TelemetryCollector] = None,
        chaos_injector: Optional[ChaosInjector] = None,
    ) -> None:
        self.cfg = config
        self.cfg.output_dir.mkdir(parents=True, exist_ok=True)
        self.checkpoint_path = self.cfg.output_dir / "soak-checkpoint.json"
        self.telemetry_path = self.cfg.output_dir / "telemetry.jsonl"
        self.verdict_path = self.cfg.output_dir / "soak-verdict.json"
        self.report_path = self.cfg.output_dir / "soak-report.md"

        self.s3 = s3_client or build_s3_client(
            backend=self.cfg.s3_backend,
            endpoints=self.cfg.endpoints,
            access_key=self.cfg.access_key,
            secret_key=self.cfg.secret_key,
            insecure_tls=self.cfg.insecure_tls,
            ca_bundle=self.cfg.ca_bundle,
        )
        effective_nodes = self.cfg.nodes or ["local"]
        self.collector = telemetry_collector or SshLinuxTelemetryCollector(
            nodes=effective_nodes,
            endpoints=self.cfg.endpoints,
            data_glob=self.cfg.data_glob,
            stale_tmp_age_secs=self.cfg.stale_tmp_age_secs,
            metrics_path=self.cfg.metrics_path,
            insecure_tls=self.cfg.insecure_tls,
        )
        self.chaos = chaos_injector or SshChaosInjector(drive_glob=self.cfg.data_glob)

        if self.cfg.resume and self.checkpoint_path.is_file():
            self.ledger = SoakLedger.load_checkpoint(self.checkpoint_path)
            LOG.info(
                "Resumed run_id=%s with %d live objects and %.1fs prior elapsed",
                self.ledger.run_id,
                self.ledger.live_count(),
                self.ledger.elapsed_prior_secs,
            )
        else:
            run_id = uuid.uuid4().hex[:12]
            buckets = {
                "standard": f"{self.cfg.bucket_prefix}-{run_id}-std",
                "versioned": f"{self.cfg.bucket_prefix}-{run_id}-ver",
            }
            if self.cfg.enable_worm:
                buckets["worm"] = f"{self.cfg.bucket_prefix}-{run_id}-worm"
            self.ledger = SoakLedger(run_id=run_id, buckets=buckets)

        self._stop_event = threading.Event()
        self._quiesce_cond = threading.Condition()
        self._quiesce_requested = False
        self._active_workers = 0
        self._in_chaos_window = threading.Event()
        self._session_start_mono = time.monotonic()

    def request_stop(self) -> None:
        self._stop_event.set()
        with self._quiesce_cond:
            self._quiesce_cond.notify_all()

    def _total_elapsed_secs(self) -> float:
        return self.ledger.elapsed_prior_secs + (time.monotonic() - self._session_start_mono)

    def _ensure_buckets(self) -> None:
        self.s3.ensure_bucket(self.ledger.buckets["standard"], versioned=False, object_lock=False)
        self.s3.ensure_bucket(self.ledger.buckets["versioned"], versioned=True, object_lock=False)
        if "worm" in self.ledger.buckets:
            self.s3.ensure_bucket(self.ledger.buckets["worm"], versioned=True, object_lock=True)

    def _verify_resumed_sample(self, sample_size: int = 16) -> None:
        with self.ledger.lock:
            eids = list(self.ledger.live_objects.keys())
        if not eids:
            return
        rng = random.Random(42)
        chosen = rng.sample(eids, min(sample_size, len(eids)))
        for eid in chosen:
            meta = self.ledger.acquire_specific_for_read(eid)
            if not meta:
                continue
            try:
                self._do_get_verify_meta(meta)
            finally:
                self.ledger.release_read(eid)

    def _seed_pagination_keys_and_verify(self) -> None:
        """Ensure >1,000 keys exist in standard bucket and verify multi-page ListObjectsV2."""
        if self.cfg.pagination_seed_count <= 0:
            return
        bucket = self.ledger.buckets["standard"]
        existing_std = sum(
            1 for m in self.ledger.live_objects.values() if m["bucket"] == bucket
        )
        needed = max(0, self.cfg.pagination_seed_count - existing_std)
        if needed > 0:
            work_q: List[int] = list(range(needed))
            q_lock = threading.Lock()

            def _seeder() -> None:
                while not self._stop_event.is_set():
                    with q_lock:
                        if not work_q:
                            return
                        work_q.pop()
                    seq, key = self.ledger.next_key("page-seed")
                    seed = f"{self.ledger.run_id}:seed:{seq}"
                    data, sha = generate_payload(seed, 1024)
                    try:
                        res = self.s3.put_object(bucket, key, data)
                        self.ledger.register_live_object(
                            bucket=bucket,
                            key=key,
                            size=len(data),
                            sha256=sha,
                            etag=res["etag"],
                            seed=seed,
                            version_id=res.get("version_id"),
                        )
                        self.ledger.record_op_success("put_small")
                    except Exception as exc:
                        self.ledger.record_op_error("put_small", exc)

            worker_count = min(self.cfg.concurrency, 16)
            with ThreadPoolExecutor(max_workers=worker_count) as pool:
                futures = [pool.submit(_seeder) for _ in range(worker_count)]
                for future in futures:
                    future.result()

        self._op_list_objects_v2(bucket)

    # ---- Individual S3 Mixed-Workload Operations ----

    def _pick_write_bucket(self, rng: random.Random) -> Tuple[str, Optional[str], Optional[float]]:
        roles = list(self.ledger.buckets.keys())
        role = rng.choice(roles)
        bucket = self.ledger.buckets[role]
        if role == "worm":
            retain_epoch = time.time() + 2.0
            retain_iso = (
                datetime.datetime.fromtimestamp(retain_epoch, tz=UTC).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                )
            )
            return bucket, retain_iso, retain_epoch
        return bucket, None, None

    def _op_put_sized(
        self, op_name: str, size_range: Tuple[int, int], rng: random.Random
    ) -> None:
        bucket, retain_iso, retain_epoch = self._pick_write_bucket(rng)
        seq, key = self.ledger.next_key(op_name)
        size = rng.randint(size_range[0], size_range[1])
        seed = f"{self.ledger.run_id}:{op_name}:{seq}"
        data, sha = generate_payload(seed, size)
        res = self.s3.put_object(bucket, key, data, retain_until_iso=retain_iso)
        self.ledger.register_live_object(
            bucket=bucket,
            key=key,
            size=size,
            sha256=sha,
            etag=res["etag"],
            seed=seed,
            version_id=res.get("version_id"),
            worm_retain_until_epoch=retain_epoch,
        )
        self.ledger.record_op_success(op_name)

    def _op_multipart_upload(self, rng: random.Random, abort_mode: bool = False) -> None:
        bucket = self.ledger.buckets[rng.choice(["standard", "versioned"])]
        op_name = "abort_multipart" if abort_mode else "multipart_upload"
        seq, key = self.ledger.next_key(op_name)
        seed = f"{self.ledger.run_id}:{op_name}:{seq}"
        upload_id = self.s3.create_multipart_upload(bucket, key)
        if abort_mode:
            part1 = generate_payload_slice(seed, 0, 64 * 1024)
            self.s3.upload_part(bucket, key, upload_id, 1, part1)
            self.s3.abort_multipart_upload(bucket, key, upload_id)
            active = self.s3.list_multipart_uploads(bucket, prefix=key)
            if any(u.get("UploadId") == upload_id for u in active):
                raise S3Error(
                    "AbortMultipartUploadVerify",
                    200,
                    "AbortedUploadStillListed",
                    f"upload_id={upload_id} still listed after abort",
                )
            self.ledger.record_op_success("abort_multipart")
            return

        num_parts = rng.randint(2, 4)
        part_sizes = [self.cfg.multipart_part_bytes for _ in range(num_parts - 1)]
        part_sizes.append(
            rng.randint(self.cfg.multipart_tail_range[0], self.cfg.multipart_tail_range[1])
        )
        total_size = sum(part_sizes)
        full_hasher = hashlib.sha256()
        completed_parts: List[Tuple[int, str]] = []
        offset = 0
        try:
            for p_idx, p_len in enumerate(part_sizes, start=1):
                chunk = generate_payload_slice(seed, offset, p_len)
                full_hasher.update(chunk)
                etag = self.s3.upload_part(bucket, key, upload_id, p_idx, chunk)
                completed_parts.append((p_idx, etag))
                offset += p_len
            res = self.s3.complete_multipart_upload(bucket, key, upload_id, completed_parts)
        except Exception:
            try:
                self.s3.abort_multipart_upload(bucket, key, upload_id)
            except Exception:
                pass
            raise

        self.ledger.register_live_object(
            bucket=bucket,
            key=key,
            size=total_size,
            sha256=full_hasher.hexdigest(),
            etag=res["etag"],
            seed=seed,
            version_id=res.get("version_id"),
        )
        self.ledger.record_op_success("multipart_upload")

    def _do_get_verify_meta(self, meta: Dict[str, Any]) -> None:
        bucket = meta["bucket"]
        key = meta["key"]
        version_id = meta.get("version_id")
        try:
            _, body, _, endpoint = self.s3.get_object(bucket, key, version_id=version_id)
        except S3Error as exc:
            if exc.status == 404:
                self.ledger.record_corruption(
                    {
                        "kind": "unexpected_missing_live_object",
                        "bucket": bucket,
                        "key": key,
                        "version_id": version_id,
                        "expected_size": meta["size"],
                        "expected_sha256": meta["sha256"],
                        "endpoint": exc.endpoint,
                    }
                )
                if self.cfg.stop_on_corruption:
                    self.request_stop()
            raise

        actual_size = len(body)
        actual_sha = hashlib.sha256(body).hexdigest()
        if actual_size != int(meta["size"]) or actual_sha != meta["sha256"]:
            self.ledger.record_corruption(
                {
                    "kind": "get_sha256_or_size_mismatch",
                    "bucket": bucket,
                    "key": key,
                    "version_id": version_id,
                    "expected_size": meta["size"],
                    "actual_size": actual_size,
                    "expected_sha256": meta["sha256"],
                    "actual_sha256": actual_sha,
                    "endpoint": endpoint,
                }
            )
            if self.cfg.stop_on_corruption:
                self.request_stop()
            raise S3Error(
                "GetVerify",
                200,
                "P0_DATA_CORRUPTION",
                f"key={bucket}/{key} expected_sha={meta['sha256']} actual_sha={actual_sha}",
                endpoint=endpoint,
            )
        self.ledger.record_op_success("get_verify")

    def _op_get_verify(self, rng: random.Random) -> None:
        leased = self.ledger.acquire_random_live_for_read(rng, min_size=1)
        if leased is None:
            self._op_put_sized("put_small", self.cfg.small_size_range, rng)
            return
        eid, meta = leased
        try:
            self._do_get_verify_meta(meta)
        finally:
            self.ledger.release_read(eid)

    def _op_range_get_verify(self, rng: random.Random) -> None:
        leased = self.ledger.acquire_random_live_for_read(rng, min_size=8)
        if leased is None:
            self._op_put_sized("put_small", self.cfg.small_size_range, rng)
            return
        eid, meta = leased
        try:
            size = int(meta["size"])
            start = rng.randint(0, size - 1)
            max_span = min(size - start, 256 * 1024)
            span = rng.randint(1, max_span)
            end = start + span - 1
            expected_slice = generate_payload_slice(meta["seed"], start, span)
            expected_sha = hashlib.sha256(expected_slice).hexdigest()
            _, body, _, endpoint = self.s3.get_object(
                meta["bucket"],
                meta["key"],
                version_id=meta.get("version_id"),
                byte_range=(start, end),
            )
            actual_sha = hashlib.sha256(body).hexdigest()
            if len(body) != span or body != expected_slice:
                self.ledger.record_corruption(
                    {
                        "kind": "range_get_mismatch",
                        "bucket": meta["bucket"],
                        "key": meta["key"],
                        "range": f"{start}-{end}",
                        "expected_size": span,
                        "actual_size": len(body),
                        "expected_sha256": expected_sha,
                        "actual_sha256": actual_sha,
                        "endpoint": endpoint,
                    }
                )
                if self.cfg.stop_on_corruption:
                    self.request_stop()
                raise S3Error(
                    "RangeGetVerify",
                    206,
                    "P0_DATA_CORRUPTION",
                    f"range={start}-{end} mismatch on {meta['bucket']}/{meta['key']}",
                    endpoint=endpoint,
                )
            self.ledger.record_op_success("range_get_verify")
        finally:
            self.ledger.release_read(eid)

    def _op_copy_object(self, rng: random.Random) -> None:
        leased = self.ledger.acquire_random_live_for_read(rng, min_size=1)
        if leased is None:
            self._op_put_sized("put_small", self.cfg.small_size_range, rng)
            return
        eid, meta = leased
        try:
            dst_bucket = self.ledger.buckets[rng.choice(["standard", "versioned"])]
            _, dst_key = self.ledger.next_key("copy")
            res = self.s3.copy_object(
                src_bucket=meta["bucket"],
                src_key=meta["key"],
                dst_bucket=dst_bucket,
                dst_key=dst_key,
                src_version_id=meta.get("version_id"),
            )
            self.ledger.register_live_object(
                bucket=dst_bucket,
                key=dst_key,
                size=meta["size"],
                sha256=meta["sha256"],
                etag=res["etag"],
                seed=meta["seed"],
                version_id=res.get("version_id"),
            )
            self.ledger.record_op_success("copy_object")
        finally:
            self.ledger.release_read(eid)

    def _op_list_objects_v2(self, bucket: str) -> int:
        token: Optional[str] = None
        seen_tokens: set[str] = set()
        total_listed = 0
        pages = 0
        while True:
            resp = self.s3.list_objects_v2(
                bucket=bucket, max_keys=1000, continuation_token=token
            )
            pages += 1
            keys = resp["keys"]
            total_listed += len(keys)
            if not resp["is_truncated"]:
                break
            nxt = resp["next_token"]
            if not nxt or nxt in seen_tokens or not keys:
                raise S3Error(
                    "ListObjectsV2",
                    200,
                    "BrokenListPagination",
                    f"invalid continuation token={nxt} keys={len(keys)}",
                    endpoint=resp.get("endpoint", ""),
                )
            seen_tokens.add(nxt)
            token = nxt
        self.ledger.record_op_success(
            "list_objects_v2", paginated_1000plus=(total_listed > 1000 and pages >= 2)
        )
        return total_listed

    def _op_delete_single(self, rng: random.Random) -> None:
        checked = self.ledger.checkout_for_delete(rng, max_count=1)
        if not checked:
            return
        eid, meta = checked[0]
        try:
            self.s3.delete_object(meta["bucket"], meta["key"])
            self.ledger.commit_deleted([eid])
            self.ledger.record_op_success("delete_single")
        except Exception:
            self.ledger.rollback_delete_checkout([eid])
            raise

    def _op_delete_batch(self, rng: random.Random, batch_size: int = 64) -> None:
        bucket = self.ledger.buckets["standard"]
        checked = self.ledger.checkout_for_delete(
            rng, max_count=min(1000, batch_size), bucket_filter=bucket
        )
        if not checked:
            return
        eids = [eid for eid, _ in checked]
        keys = [meta["key"] for _, meta in checked]
        try:
            resp = self.s3.delete_objects(bucket, keys)
            errs = resp.get("errors") or []
            if errs:
                with self.ledger.lock:
                    self.ledger.batch_delete_item_errors += len(errs)
                err_keys = {e["Key"] for e in errs}
                deleted_eids = [
                    eid for eid, meta in checked if meta["key"] not in err_keys
                ]
                failed_eids = [
                    eid for eid, meta in checked if meta["key"] in err_keys
                ]
                self.ledger.commit_deleted(deleted_eids)
                self.ledger.rollback_delete_checkout(failed_eids)
                raise S3Error(
                    "DeleteObjects",
                    200,
                    str(errs[0].get("Code", "BatchDeleteItemError")),
                    f"{len(errs)} item errors in DeleteObjects",
                    endpoint=resp.get("endpoint", ""),
                )
            self.ledger.commit_deleted(eids)
            self.ledger.record_op_success("delete_batch")
        except S3Error:
            self.ledger.rollback_delete_checkout(eids)
            raise
        except Exception:
            self.ledger.rollback_delete_checkout(eids)
            raise

    # ---- Worker Thread Loop ----

    def _enter_worker_step(self) -> bool:
        with self._quiesce_cond:
            while self._quiesce_requested and not self._stop_event.is_set():
                self._quiesce_cond.wait(timeout=0.2)
            if self._stop_event.is_set():
                return False
            self._active_workers += 1
            return True

    def _leave_worker_step(self) -> None:
        with self._quiesce_cond:
            self._active_workers -= 1
            if self._active_workers == 0:
                self._quiesce_cond.notify_all()

    def _quiesce_workers(self) -> None:
        with self._quiesce_cond:
            self._quiesce_requested = True
            deadline = time.monotonic() + 30.0
            while self._active_workers > 0 and time.monotonic() < deadline:
                self._quiesce_cond.wait(timeout=0.1)

    def _resume_workers(self) -> None:
        with self._quiesce_cond:
            self._quiesce_requested = False
            self._quiesce_cond.notify_all()

    def _worker_loop(self, worker_id: int, deadline_mono: float) -> None:
        rng = random.Random((hash(self.ledger.run_id) ^ (worker_id * 7919)) & 0xFFFFFFFF)
        weighted_ops = (
            [("put_small", 24)]
            + [("put_medium", 8)]
            + [("multipart_upload", 3)]
            + [("abort_multipart", 2)]
            + [("get_verify", 26)]
            + [("range_get_verify", 14)]
            + [("copy_object", 6)]
            + [("list_objects_v2", 3)]
            + [("delete_single", 8)]
            + [("delete_batch", 6)]
        )
        population: List[str] = []
        for name, weight in weighted_ops:
            population.extend([name] * weight)

        while not self._stop_event.is_set() and time.monotonic() < deadline_mono:
            if not self._enter_worker_step():
                break
            op = rng.choice(population)
            # Keep live_objects bounded around max_live_keys
            if self.ledger.live_count() > self.cfg.max_live_keys and op in (
                "put_small",
                "put_medium",
                "multipart_upload",
                "copy_object",
            ):
                op = "delete_batch" if rng.random() < 0.6 else "delete_single"
            try:
                if op == "put_small":
                    self._op_put_sized("put_small", self.cfg.small_size_range, rng)
                elif op == "put_medium":
                    self._op_put_sized("put_medium", self.cfg.medium_size_range, rng)
                elif op == "multipart_upload":
                    self._op_multipart_upload(rng, abort_mode=False)
                elif op == "abort_multipart":
                    self._op_multipart_upload(rng, abort_mode=True)
                elif op == "get_verify":
                    self._op_get_verify(rng)
                elif op == "range_get_verify":
                    self._op_range_get_verify(rng)
                elif op == "copy_object":
                    self._op_copy_object(rng)
                elif op == "list_objects_v2":
                    self._op_list_objects_v2(self.ledger.buckets["standard"])
                elif op == "delete_single":
                    self._op_delete_single(rng)
                elif op == "delete_batch":
                    self._op_delete_batch(rng, batch_size=rng.randint(16, 256))
            except Exception as exc:
                self.ledger.record_op_error(
                    op, exc, in_chaos_window=self._in_chaos_window.is_set()
                )
            finally:
                self._leave_worker_step()

    # ---- Space-Reclamation Wave ----

    def run_reclamation_wave(self) -> Dict[str, Any]:
        """Write a dedicated wave, measure cluster disk growth, batch-delete 100%, verify reclaim."""
        self._quiesce_workers()
        try:
            with self.ledger.lock:
                wave_id = len(self.ledger.reclamation_waves) + 1
            bucket = self.ledger.buckets["standard"]
            prefix = f"reclaim-wave-{self.ledger.run_id}-{wave_id:04d}"
            before_used = self.collector.measure_cluster_used_bytes()

            wave_keys: List[str] = []
            keys_lock = threading.Lock()
            remaining = list(range(self.cfg.reclaim_wave_objects))
            write_errors = 0

            def _wave_writer() -> None:
                nonlocal write_errors
                while True:
                    with keys_lock:
                        if not remaining:
                            return
                        idx = remaining.pop()
                    key = f"{prefix}/obj-{idx:06d}"
                    seed = f"{prefix}:{idx}"
                    data, _ = generate_payload(seed, self.cfg.reclaim_wave_object_bytes)
                    try:
                        self.s3.put_object(bucket, key, data)
                        with keys_lock:
                            wave_keys.append(key)
                    except Exception as exc:
                        with keys_lock:
                            write_errors += 1
                        self.ledger.record_op_error("put_medium", exc)

            worker_count = min(self.cfg.concurrency, 16)
            with ThreadPoolExecutor(max_workers=worker_count) as pool:
                futures = [pool.submit(_wave_writer) for _ in range(worker_count)]
                for future in futures:
                    future.result()

            logical_bytes = len(wave_keys) * self.cfg.reclaim_wave_object_bytes
            after_write_used = self.collector.measure_cluster_used_bytes()
            added_physical = max(0, after_write_used - before_used)
            denom = added_physical if added_physical > 0 else max(1, logical_bytes)

            delete_errors = write_errors
            for start in range(0, len(wave_keys), 1000):
                batch = wave_keys[start : start + 1000]
                try:
                    resp = self.s3.delete_objects(bucket, batch)
                    errs = resp.get("errors") or []
                    if errs:
                        delete_errors += len(errs)
                        with self.ledger.lock:
                            self.ledger.batch_delete_item_errors += len(errs)
                except Exception as exc:
                    delete_errors += len(batch)
                    self.ledger.record_op_error("delete_batch", exc)

            if self.cfg.reclaim_trigger_cmd:
                subprocess.run(
                    ["bash", "-c", self.cfg.reclaim_trigger_cmd],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )

            grace_deadline = time.monotonic() + max(0.0, self.cfg.reclaim_grace_secs)
            after_reclaim_used = self.collector.measure_cluster_used_bytes()
            reclaimed_physical = after_write_used - after_reclaim_used
            reclaim_ratio = reclaimed_physical / float(denom)

            while (
                reclaim_ratio < self.cfg.thresholds.min_reclaim_ratio
                and time.monotonic() < grace_deadline
                and not self._stop_event.is_set()
            ):
                sleep_step = min(1.0, max(0.02, grace_deadline - time.monotonic()))
                time.sleep(sleep_step)
                after_reclaim_used = self.collector.measure_cluster_used_bytes()
                reclaimed_physical = after_write_used - after_reclaim_used
                reclaim_ratio = reclaimed_physical / float(denom)

            passed = (
                delete_errors == 0
                and len(wave_keys) == self.cfg.reclaim_wave_objects
                and reclaim_ratio >= self.cfg.thresholds.min_reclaim_ratio
            )
            receipt = {
                "wave_id": wave_id,
                "timestamp": datetime.datetime.now(UTC).isoformat(),
                "bucket": bucket,
                "prefix": prefix,
                "objects": len(wave_keys),
                "logical_bytes": logical_bytes,
                "before_write_used_bytes": before_used,
                "after_write_used_bytes": after_write_used,
                "after_reclaim_used_bytes": after_reclaim_used,
                "added_physical_bytes": added_physical,
                "reclaimed_physical_bytes": reclaimed_physical,
                "reclaim_ratio": round(reclaim_ratio, 4),
                "min_reclaim_ratio": self.cfg.thresholds.min_reclaim_ratio,
                "delete_errors": delete_errors,
                "passed": passed,
            }
            with self.ledger.lock:
                self.ledger.reclamation_waves.append(receipt)
            LOG.info(
                "Reclamation wave #%d finished: ratio=%.2f%% passed=%s",
                wave_id,
                reclaim_ratio * 100.0,
                passed,
            )
            return receipt
        finally:
            self._resume_workers()

    # ---- Telemetry Persistence ----

    def _append_telemetry_samples(self, samples: Sequence[Dict[str, Any]]) -> None:
        with self.telemetry_path.open("a", encoding="utf-8") as stream:
            for s in samples:
                stream.write(json.dumps(s, sort_keys=True) + "\n")

    def _load_all_telemetry(self) -> List[Dict[str, Any]]:
        if not self.telemetry_path.is_file():
            return []
        rows: List[Dict[str, Any]] = []
        for line in self.telemetry_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                rows.append(json.loads(line))
        return rows

    # ---- Full Execution Lifecycle ----

    def run(self) -> Dict[str, Any]:
        try:
            return self._run()
        finally:
            if hasattr(self.s3, "close"):
                self.s3.close()

    def _run(self) -> Dict[str, Any]:
        self._session_start_mono = time.monotonic()
        total_target_secs = self.cfg.duration_hours * 3600.0
        remaining_secs = max(0.0, total_target_secs - self.ledger.elapsed_prior_secs)
        deadline_mono = self._session_start_mono + remaining_secs

        self._ensure_buckets()
        if self.cfg.resume:
            self._verify_resumed_sample()

        # Initial telemetry sample (t=0 / resume baseline)
        init_samples = self.collector.collect_all(self._total_elapsed_secs())
        self._append_telemetry_samples(init_samples)

        # Seed >1,000 keys & verify paginated ListObjectsV2 before steady-state churn
        if self.ledger.paginated_1000plus_checks == 0 and not self._stop_event.is_set():
            self._seed_pagination_keys_and_verify()

        workers = [
            threading.Thread(
                target=self._worker_loop,
                args=(wid, deadline_mono),
                name=f"soak-worker-{wid}",
                daemon=True,
            )
            for wid in range(self.cfg.concurrency)
        ]
        next_sample_mono = time.monotonic() + self.cfg.sample_interval_secs
        next_ckpt_mono = time.monotonic() + self.cfg.checkpoint_interval_secs
        reclaim_period_secs = max(1.0, self.cfg.reclaim_wave_hours * 3600.0)
        next_reclaim_mono = time.monotonic() + reclaim_period_secs
        chaos_period_secs = max(1.0, self.cfg.chaos_interval_hours * 3600.0)
        next_chaos_mono = time.monotonic() + chaos_period_secs
        chaos_cycle = len(self.ledger.chaos_events)

        started_workers = []
        try:
            for worker in workers:
                worker.start()
                started_workers.append(worker)
            while not self._stop_event.is_set() and time.monotonic() < deadline_mono:
                now_mono = time.monotonic()
                if now_mono >= next_sample_mono:
                    samples = self.collector.collect_all(self._total_elapsed_secs())
                    self._append_telemetry_samples(samples)
                    next_sample_mono = time.monotonic() + self.cfg.sample_interval_secs

                if self.cfg.enable_chaos and now_mono >= next_chaos_mono:
                    self._in_chaos_window.set()
                    try:
                        ev = self.chaos.execute_cycle(
                            chaos_cycle, self.cfg.nodes or ["local"]
                        )
                        chaos_cycle += 1
                        with self.ledger.lock:
                            self.ledger.chaos_events.append(ev)
                    finally:
                        self._in_chaos_window.clear()
                    next_chaos_mono = time.monotonic() + chaos_period_secs

                if now_mono >= next_reclaim_mono:
                    self.run_reclamation_wave()
                    next_reclaim_mono = time.monotonic() + reclaim_period_secs

                if now_mono >= next_ckpt_mono:
                    self.ledger.save_checkpoint(
                        self.checkpoint_path,
                        time.monotonic() - self._session_start_mono,
                    )
                    next_ckpt_mono = time.monotonic() + self.cfg.checkpoint_interval_secs

                sleep_until = min(
                    deadline_mono,
                    next_sample_mono,
                    next_ckpt_mono,
                    next_reclaim_mono,
                    next_chaos_mono if self.cfg.enable_chaos else deadline_mono,
                    time.monotonic() + 0.25,
                )
                wait_for = max(0.01, sleep_until - time.monotonic())
                self._stop_event.wait(timeout=wait_for)
        finally:
            self.request_stop()
            for worker in started_workers:
                worker.join()

        # Execute terminal space-reclamation wave if none ran yet and configured
        if (
            self.cfg.run_reclaim_wave_at_end
            and len(self.ledger.reclamation_waves) == 0
            and len(self.ledger.integrity_violations) == 0
        ):
            self._stop_event.clear()
            self.run_reclamation_wave()
            self._stop_event.set()

        # Terminal telemetry sample + final checkpoint
        term_samples = self.collector.collect_all(self._total_elapsed_secs())
        self._append_telemetry_samples(term_samples)

        session_secs = time.monotonic() - self._session_start_mono
        self.ledger.save_checkpoint(self.checkpoint_path, session_secs)
        ckpt_doc = self.ledger.to_checkpoint_dict(session_secs)
        all_telemetry = self._load_all_telemetry()

        verdict = evaluate_release_gates(
            checkpoint_doc=ckpt_doc,
            telemetry_samples=all_telemetry,
            warmup_secs=self.cfg.warmup_minutes * 60.0,
            thresholds=self.cfg.thresholds,
            chaos_enabled=self.cfg.enable_chaos,
            require_reclamation_wave=(
                self.cfg.run_reclaim_wave_at_end or len(self.ledger.reclamation_waves) > 0
            ),
        )
        self.verdict_path.write_text(
            json.dumps(verdict, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        self.report_path.write_text(render_soak_report_markdown(verdict), encoding="utf-8")
        return verdict


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def _split_csv_or_space(raw: str) -> List[str]:
    return [tok for tok in re.split(r"[,\s]+", raw.strip()) if tok]


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="RustFS 72-Hour Pre-Release Endurance, Chaos & Leak Acceptance Engine"
    )
    p.add_argument(
        "--endpoints",
        required=True,
        help="Comma-separated S3 endpoints (e.g. http://n1:9000,http://n2:9000)",
    )
    p.add_argument(
        "--nodes",
        default="local",
        help="Comma/space-separated storage nodes for SSH /proc & disk telemetry",
    )
    p.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="Directory for soak-checkpoint.json, telemetry.jsonl, soak-verdict.json, soak-report.md",
    )
    p.add_argument("--duration-hours", type=float, default=72.0)
    p.add_argument("--concurrency", type=int, default=16)
    p.add_argument("--resume", action="store_true", help="Resume from soak-checkpoint.json")
    p.add_argument(
        "--s3-backend",
        choices=("stdlib", "boto3", "auto"),
        default="stdlib",
        help="S3 client implementation (default: zero-dependency Python stdlib SigV4)",
    )
    p.add_argument("--bucket-prefix", default="rustfs-soak")
    p.add_argument("--enable-worm", action="store_true", help="Include WORM Object-Lock bucket")
    p.add_argument("--enable-chaos", action="store_true", help="Enable controlled SSH fault cycles")
    p.add_argument("--chaos-interval-hours", type=float, default=4.0)
    p.add_argument("--chaos-restart-cmd", default="sudo systemctl restart rustfs")
    p.add_argument("--chaos-fault-duration-secs", type=float, default=15.0)
    p.add_argument("--heal-cmd", default="")
    p.add_argument("--warmup-minutes", type=float, default=30.0)
    p.add_argument("--sample-interval-secs", type=float, default=60.0)
    p.add_argument("--checkpoint-interval-secs", type=float, default=60.0)
    p.add_argument("--reclaim-wave-hours", type=float, default=6.0)
    p.add_argument("--reclaim-wave-objects", type=int, default=128)
    p.add_argument("--reclaim-wave-object-bytes", type=int, default=1024 * 1024)
    p.add_argument("--reclaim-grace-secs", type=float, default=60.0)
    p.add_argument("--reclaim-trigger-cmd", default="")
    p.add_argument("--no-reclaim-wave-at-end", action="store_true")
    p.add_argument("--pagination-seed-count", type=int, default=1020)
    p.add_argument("--max-live-keys", type=int, default=4000)
    p.add_argument("--stale-tmp-age-secs", type=int, default=1800)
    p.add_argument("--data-glob", default="/data/rustfs*")
    p.add_argument("--metrics-path", default="/minio/v2/metrics/cluster")
    p.add_argument("--ssh-user", default=None)
    p.add_argument("--ssh-port", type=int, default=22)
    p.add_argument("--ssh-key", default=None)
    p.add_argument("--insecure-tls", action="store_true")
    p.add_argument("--ca-bundle", default=None)
    # Gate Thresholds
    p.add_argument("--max-error-rate", type=float, default=0.001)
    p.add_argument("--max-chaos-error-rate", type=float, default=0.02)
    p.add_argument("--max-rss-slope-mib-per-hr", type=float, default=2.0)
    p.add_argument("--max-rss-growth-pct", type=float, default=25.0)
    p.add_argument("--max-fd-slope-per-hr", type=float, default=1.0)
    p.add_argument("--max-fd-utilization-pct", type=float, default=80.0)
    p.add_argument("--min-reclaim-ratio", type=float, default=0.85)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    args = build_arg_parser().parse_args(argv)
    access_key = (
        os.environ.get("RUSTFS_ACCESS_KEY")
        or os.environ.get("AWS_ACCESS_KEY_ID")
        or os.environ.get("WARP_ACCESS_KEY")
        or "rustfsadmin"
    )
    secret_key = (
        os.environ.get("RUSTFS_SECRET_KEY")
        or os.environ.get("AWS_SECRET_ACCESS_KEY")
        or os.environ.get("WARP_SECRET_KEY")
        or "rustfsadmin"
    )

    endpoints = _split_csv_or_space(args.endpoints)
    nodes = _split_csv_or_space(args.nodes)
    thresholds = SoakThresholds(
        max_error_rate=args.max_error_rate,
        max_chaos_error_rate=args.max_chaos_error_rate,
        max_rss_slope_mib_per_hr=args.max_rss_slope_mib_per_hr,
        max_rss_growth_pct=args.max_rss_growth_pct,
        max_fd_slope_per_hr=args.max_fd_slope_per_hr,
        max_fd_utilization_pct=args.max_fd_utilization_pct,
        min_reclaim_ratio=args.min_reclaim_ratio,
    )
    cfg = SoakConfig(
        output_dir=args.output_dir,
        endpoints=endpoints,
        nodes=nodes,
        access_key=access_key,
        secret_key=secret_key,
        duration_hours=args.duration_hours,
        concurrency=args.concurrency,
        resume=args.resume,
        s3_backend=args.s3_backend,
        bucket_prefix=args.bucket_prefix,
        enable_worm=args.enable_worm,
        enable_chaos=args.enable_chaos,
        chaos_interval_hours=args.chaos_interval_hours,
        warmup_minutes=args.warmup_minutes,
        sample_interval_secs=args.sample_interval_secs,
        checkpoint_interval_secs=args.checkpoint_interval_secs,
        reclaim_wave_hours=args.reclaim_wave_hours,
        reclaim_wave_objects=args.reclaim_wave_objects,
        reclaim_wave_object_bytes=args.reclaim_wave_object_bytes,
        reclaim_grace_secs=args.reclaim_grace_secs,
        reclaim_trigger_cmd=args.reclaim_trigger_cmd,
        run_reclaim_wave_at_end=not args.no_reclaim_wave_at_end,
        pagination_seed_count=args.pagination_seed_count,
        max_live_keys=args.max_live_keys,
        stale_tmp_age_secs=args.stale_tmp_age_secs,
        data_glob=args.data_glob,
        metrics_path=args.metrics_path,
        insecure_tls=args.insecure_tls,
        ca_bundle=args.ca_bundle,
        thresholds=thresholds,
    )
    collector = SshLinuxTelemetryCollector(
        nodes=nodes or ["local"],
        endpoints=endpoints,
        data_glob=args.data_glob,
        stale_tmp_age_secs=args.stale_tmp_age_secs,
        metrics_path=args.metrics_path,
        ssh_user=args.ssh_user,
        ssh_port=args.ssh_port,
        ssh_key=args.ssh_key,
        insecure_tls=args.insecure_tls,
    )
    chaos = SshChaosInjector(
        ssh_user=args.ssh_user,
        ssh_port=args.ssh_port,
        ssh_key=args.ssh_key,
        restart_cmd=args.chaos_restart_cmd,
        drive_glob=args.data_glob,
        fault_duration_secs=args.chaos_fault_duration_secs,
        heal_cmd=args.heal_cmd,
    )
    runner = SoakRunner(
        config=cfg, telemetry_collector=collector, chaos_injector=chaos
    )

    def _handle_sig(_signum: int, _frame: Any) -> None:
        LOG.warning("Signal received; flushing soak checkpoint and stopping gracefully...")
        runner.request_stop()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    verdict = runner.run()
    LOG.info("Soak completed with verdict=%s -> %s", verdict["verdict"], runner.verdict_path)
    return 0 if verdict["overall_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
