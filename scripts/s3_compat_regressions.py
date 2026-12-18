#!/usr/bin/env python3
"""Standalone S3 compatibility and wire-protocol regression suite (S3C-1408..S3C-1428).

Covers public rustfs/rustfs compatibility regressions using stdlib-only AWS SigV4
requests so each case can run either standalone against any S3 endpoint or through
`rustfs-s3-compat-test.sh --suite regressions`.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
from dataclasses import dataclass
import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import sys
import threading
import time
from typing import Any, Sequence
import urllib.parse
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.s3_sigv4 import (
    CaseFailed,
    EndpointUnavailable,
    Response,
    SigV4Client,
    crc32_ieee_b64,
    deterministic_bytes,
    hmac_sha256,
    require_error,
    require_status,
    run_case_suite,
    sha256_hex,
    sha256_b64,
    sign_v4_headers,
    ssec_headers_for_key,
    unique_bucket,
    uri_encode,
    xml_find_all,
    xml_find_text,
)


@dataclass
class S3CompatContext:
    client: SigV4Client
    restricted_access_key: str | None = None
    restricted_secret_key: str | None = None
    xl_meta_versions: int = 32
    xl_meta_header_bytes: int = 2048
    large_meta_min_total_bytes: int = 0
    mpu_part1_bytes: int = 5 * 1024 * 1024 + 137
    table_list_keys: int = 16001


def _create_bucket(client: SigV4Client, bucket: str, *, object_lock: bool = False) -> Response:
    headers = {"x-amz-bucket-object-lock-enabled": "true"} if object_lock else {}
    resp = client.request("PUT", f"/{bucket}", headers=headers)
    require_status(resp, (200, 204), f"CreateBucket {bucket}")
    return resp


def _enable_versioning(client: SigV4Client, bucket: str) -> None:
    body = (
        b'<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        b"<Status>Enabled</Status></VersioningConfiguration>"
    )
    resp = client.request("PUT", f"/{bucket}", query={"versioning": ""}, body=body, headers={"Content-Type": "application/xml"})
    require_status(resp, (200, 204), f"PutBucketVersioning {bucket}")


def _cleanup_bucket(client: SigV4Client, bucket: str) -> None:
    try:
        resp = client.request("GET", f"/{bucket}", query={"versions": ""})
        if resp.status == 200 and resp.body:
            root = resp.xml()
            for tag in ("Version", "DeleteMarker"):
                for item in xml_find_all(root, tag):
                    key = xml_find_text(item, "Key")
                    vid = xml_find_text(item, "VersionId")
                    if key:
                        q = {"versionId": vid} if vid and vid != "null" else None
                        client.request("DELETE", f"/{bucket}/{key.lstrip('/')}", query=q)
        uploads = client.request("GET", f"/{bucket}", query={"uploads": ""})
        if uploads.status == 200 and uploads.body:
            root = uploads.xml()
            for up in xml_find_all(root, "Upload"):
                key = xml_find_text(up, "Key")
                uid = xml_find_text(up, "UploadId")
                if key and uid:
                    client.request("DELETE", f"/{bucket}/{key.lstrip('/')}", query={"uploadId": uid})
        client.request("DELETE", f"/{bucket}")
    except Exception:
        pass


def _create_mpu(client: SigV4Client, bucket: str, key: str, *, headers: dict[str, str] | None = None) -> str:
    resp = client.request("POST", f"/{bucket}/{key}", query={"uploads": ""}, headers=headers)
    require_status(resp, 200, f"CreateMultipartUpload {bucket}/{key}")
    upload_id = xml_find_text(resp.xml(), "UploadId")
    if not upload_id:
        raise CaseFailed("CreateMultipartUpload returned empty UploadId")
    return upload_id


def _upload_part(
    client: SigV4Client,
    bucket: str,
    key: str,
    upload_id: str,
    part_num: int,
    data: bytes,
    *,
    headers: dict[str, str] | None = None,
) -> str:
    resp = client.request(
        "PUT",
        f"/{bucket}/{key}",
        query={"partNumber": str(part_num), "uploadId": upload_id},
        headers=headers,
        body=data,
    )
    require_status(resp, 200, f"UploadPart {part_num}")
    etag = resp.header("etag")
    if not etag:
        raise CaseFailed(f"UploadPart {part_num} returned empty ETag")
    return etag


def _complete_mpu_xml(
    parts: Sequence[tuple[int, str, str | None]],
    *,
    checksum_tag: str = "ChecksumSHA256",
) -> bytes:
    chunks = ['<CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/">']
    for part_num, etag, checksum_b64 in parts:
        chunks.append(f"<Part><PartNumber>{part_num}</PartNumber><ETag>{etag}</ETag>")
        if checksum_b64:
            chunks.append(f"<{checksum_tag}>{checksum_b64}</{checksum_tag}>")
        chunks.append("</Part>")
    chunks.append("</CompleteMultipartUpload>")
    return "".join(chunks).encode("utf-8")


# ---------------------------------------------------------------------------
# S3C-1408..S3C-1426
# ---------------------------------------------------------------------------


def case_s3c_1408(ctx: S3CompatContext) -> dict[str, Any]:
    """Conditional If-Match on a versioned key whose latest version is a delete marker returns 404 (#9081)."""
    client = ctx.client
    bucket = unique_bucket("s3c1408")
    _create_bucket(client, bucket)
    try:
        _enable_versioning(client, bucket)
        source = f"/{bucket}/source.txt"
        require_status(client.request("PUT", source, body=b"copy-source-data"), 200, "copy source PUT")

        original = b"initial-version"
        statuses = {}
        failures = []
        for operation, key, headers, body in (
            ("PUT", "put-target.txt", {}, b"should-not-overwrite"),
            ("CopyObject", "copy-target.txt", {"x-amz-copy-source": source}, b""),
        ):
            path = f"/{bucket}/{key}"
            try:
                put = client.request("PUT", path, body=original)
                require_status(put, 200, f"{operation} fixture PUT")
                etag = put.header("etag")
                version_id = put.header("x-amz-version-id")
                if not etag or not version_id or version_id == "null":
                    raise CaseFailed(f"{operation} fixture PUT did not return an ETag and a version ID")

                deleted = client.request("DELETE", path)
                require_status(deleted, 204, f"{operation} create delete marker")
                marker_id = deleted.header("x-amz-version-id")
                if deleted.header("x-amz-delete-marker") != "true" or not marker_id or marker_id == version_id:
                    raise CaseFailed(f"{operation} fixture DELETE did not create a distinct delete marker")

                response = client.request("PUT", path, body=body, headers={**headers, "If-Match": etag})
                require_error(response, 404, ("NoSuchKey",), f"If-Match {operation} on delete marker")

                require_status(client.request("HEAD", path), 404, f"HEAD after rejected {operation}")
                listing = client.request("GET", f"/{bucket}", query={"versions": "", "prefix": key})
                require_status(listing, 200, f"ListObjectVersions after rejected {operation}")
                history = listing.xml()
                versions = [xml_find_text(item, "VersionId") for item in xml_find_all(history, "Version")]
                markers = [xml_find_text(item, "VersionId") for item in xml_find_all(history, "DeleteMarker")]
                if versions != [version_id] or markers != [marker_id]:
                    raise CaseFailed(f"Rejected {operation} changed the version history: {versions=}, {markers=}")

                previous = client.request("GET", path, query={"versionId": version_id})
                require_status(previous, 200, f"GET original version after rejected {operation}")
                if previous.body != original or previous.header("etag") != etag:
                    raise CaseFailed(f"Rejected {operation} changed the original version")
                statuses[operation] = response.status
            except CaseFailed as exc:
                failures.append(f"{operation}: {exc}")

        if failures:
            raise CaseFailed(" | ".join(failures))
        return {"bucket": bucket, "put_status": statuses["PUT"], "copy_status": statuses["CopyObject"]}
    finally:
        _cleanup_bucket(client, bucket)


def case_s3c_1409(ctx: S3CompatContext) -> dict[str, Any]:
    """Presigned PUT with hoisted x-amz-meta-* query parameters preserves metadata on HEAD (#9142)."""
    client = ctx.client
    bucket = unique_bucket("s3c1409")
    _create_bucket(client, bucket)
    try:
        payload = b"presigned-hoisted-metadata-payload"
        presigned_target = client.presign_path(
            "PUT",
            f"/{bucket}/hoisted.txt",
            query=[
                ("x-amz-meta-owner", "alice"),
                ("x-amz-meta-trace-id", "req-9142"),
                ("x-amz-website-redirect-location", "/new-page"),
            ],
        )
        put_resp = client.raw_request_path("PUT", presigned_target, body=payload)
        require_status(put_resp, 200, "presigned PUT with hoisted metadata query")

        head_resp = client.request("HEAD", f"/{bucket}/hoisted.txt")
        require_status(head_resp, 200, "HEAD hoisted object")
        if head_resp.header("x-amz-meta-owner") != "alice":
            raise CaseFailed(f"missing or wrong x-amz-meta-owner: {head_resp.header('x-amz-meta-owner')!r}")
        if head_resp.header("x-amz-meta-trace-id") != "req-9142":
            raise CaseFailed(f"missing or wrong x-amz-meta-trace-id: {head_resp.header('x-amz-meta-trace-id')!r}")

        get_resp = client.request("GET", f"/{bucket}/hoisted.txt")
        require_status(get_resp, 200, "GET hoisted object")
        if get_resp.body != payload:
            raise CaseFailed("GET body mismatch after presigned PUT")
        for method, response in (("HEAD", head_resp), ("GET", get_resp)):
            if response.header("x-amz-website-redirect-location") != "/new-page":
                raise CaseFailed(f"{method} lost the website redirect metadata")
            if response.header("location") is not None:
                raise CaseFailed(f"{method} returned a website redirect on the S3 endpoint")
        return {"bucket": bucket, "owner": head_resp.header("x-amz-meta-owner")}
    finally:
        _cleanup_bucket(client, bucket)


def case_s3c_1410(ctx: S3CompatContext) -> dict[str, Any]:
    """ListObjectVersions returns a non-empty ETag for completed multipart objects (#9175, #8857)."""
    client = ctx.client
    bucket = unique_bucket("s3c1410")
    _create_bucket(client, bucket)
    try:
        _enable_versioning(client, bucket)
        upload_id = _create_mpu(client, bucket, "mpu-versioned.bin")
        part_etag = _upload_part(client, bucket, "mpu-versioned.bin", upload_id, 1, deterministic_bytes("1410", 4096))
        comp = client.request(
            "POST",
            f"/{bucket}/mpu-versioned.bin",
            query={"uploadId": upload_id},
            headers={"Content-Type": "application/xml"},
            body=_complete_mpu_xml([(1, part_etag, None)]),
        )
        require_status(comp, 200, "CompleteMultipartUpload")
        comp_etag = (xml_find_text(comp.xml(), "ETag") or "").strip()
        if not comp_etag or comp_etag in ('""', "''"):
            raise CaseFailed(f"CompleteMultipartUpload returned empty ETag: {comp_etag!r}")

        versions = client.request("GET", f"/{bucket}", query={"versions": ""})
        require_status(versions, 200, "ListObjectVersions")
        found = None
        for elem in xml_find_all(versions.xml(), "Version"):
            if xml_find_text(elem, "Key") == "mpu-versioned.bin":
                found = elem
                break
        if found is None:
            raise CaseFailed("ListObjectVersions omitted multipart object")
        listed_etag = (xml_find_text(found, "ETag") or "").strip()
        if not listed_etag or listed_etag in ('""', "''"):
            raise CaseFailed(f"ListObjectVersions returned empty ETag for multipart object: {listed_etag!r}")
        if listed_etag.strip('"') != comp_etag.strip('"'):
            raise CaseFailed(f"ListObjectVersions ETag {listed_etag!r} != CompleteMultipartUpload ETag {comp_etag!r}")
        return {"bucket": bucket, "etag": listed_etag}
    finally:
        _cleanup_bucket(client, bucket)


def case_s3c_1411(ctx: S3CompatContext) -> dict[str, Any]:
    """PUT /a/b followed by DeleteObjects with <Key>/a/b</Key> succeeds without InvalidArgument (#9248)."""
    client = ctx.client
    bucket = unique_bucket("s3c1411")
    _create_bucket(client, bucket)
    try:
        put_resp = client.request("PUT", f"/{bucket}//a/b", body=b"leading-slash-object")
        require_status(put_resp, 200, "PUT leading-slash key /a/b")

        delete_xml = (
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b"<Delete><Object><Key>/a/b</Key></Object></Delete>"
        )
        md5_b64 = base64.b64encode(hashlib.md5(delete_xml).digest()).decode("ascii")
        del_resp = client.request(
            "POST",
            f"/{bucket}",
            query={"delete": ""},
            headers={"Content-Type": "application/xml", "Content-MD5": md5_b64},
            body=delete_xml,
        )
        require_status(del_resp, 200, "DeleteObjects for /a/b")
        root = del_resp.xml()
        errors = xml_find_all(root, "Error")
        if errors:
            codes = [xml_find_text(e, "Code") for e in errors]
            raise CaseFailed(f"DeleteObjects reported per-key error(s) for /a/b: {codes}")
        deleted_keys = [xml_find_text(d, "Key") for d in xml_find_all(root, "Deleted")]
        if "/a/b" not in deleted_keys:
            raise CaseFailed(f"DeleteObjects response omitted /a/b from <Deleted>: {deleted_keys}")

        head_after = client.request("HEAD", f"/{bucket}//a/b")
        require_status(head_after, 404, "HEAD /a/b after DeleteObjects")
        return {"bucket": bucket, "deleted": deleted_keys}
    finally:
        _cleanup_bucket(client, bucket)


def case_s3c_1412(ctx: S3CompatContext) -> dict[str, Any]:
    """CompleteMultipartUpload with wrong x-amz-checksum-sha256 returns 4xx BadDigest, never 500 (#9272)."""
    client = ctx.client
    bucket = unique_bucket("s3c1412")
    _create_bucket(client, bucket)
    upload_id = None
    try:
        upload_id = _create_mpu(
            client,
            bucket,
            "checksum-mismatch.bin",
            headers={"x-amz-checksum-algorithm": "SHA256"},
        )
        part_data = deterministic_bytes("1412", 4096)
        part_sha = base64.b64encode(hashlib.sha256(part_data).digest()).decode("ascii")
        part_etag = _upload_part(
            client,
            bucket,
            "checksum-mismatch.bin",
            upload_id,
            1,
            part_data,
            headers={"x-amz-checksum-sha256": part_sha},
        )
        bad_composite = base64.b64encode(hashlib.sha256(b"definitely-wrong-checksum").digest()).decode("ascii") + "-1"
        comp = client.request(
            "POST",
            f"/{bucket}/checksum-mismatch.bin",
            query={"uploadId": upload_id},
            headers={
                "Content-Type": "application/xml",
                "x-amz-checksum-sha256": bad_composite,
            },
            body=_complete_mpu_xml([(1, part_etag, part_sha)]),
        )
        if comp.status >= 500:
            raise CaseFailed(f"CompleteMultipartUpload bad SHA256 returned 5xx ({comp.status}): {comp.text()[:200]}")
        require_error(
            comp,
            (400,),
            ("BadDigest", "InvalidDigest", "InvalidRequest", "InvalidArgument", "XAmzContentSHA256Mismatch"),
            "CompleteMultipartUpload bad x-amz-checksum-sha256",
        )
        head_after = client.request("HEAD", f"/{bucket}/checksum-mismatch.bin")
        require_status(head_after, 404, "HEAD after rejected checksum complete")
        return {"bucket": bucket, "status": comp.status, "error_code": comp.error_code()}
    finally:
        if upload_id:
            try:
                client.request("DELETE", f"/{bucket}/checksum-mismatch.bin", query={"uploadId": upload_id})
            except Exception:
                pass
        _cleanup_bucket(client, bucket)


def case_s3c_1413(ctx: S3CompatContext) -> dict[str, Any]:
    """GetObjectRetention/GetObjectLegalHold for missing object/version or unconfigured bucket returns 404 (#9456)."""
    client = ctx.client
    plain_bucket = unique_bucket("s3c1413-plain")
    lock_bucket = unique_bucket("s3c1413-lock")
    _create_bucket(client, plain_bucket)
    _create_bucket(client, lock_bucket, object_lock=True)
    try:
        put_plain = client.request("PUT", f"/{plain_bucket}/obj.txt", body=b"plain")
        require_status(put_plain, 200, "PUT plain bucket object")
        put_lock = client.request("PUT", f"/{lock_bucket}/obj.txt", body=b"lock-no-retention")
        require_status(put_lock, 200, "PUT lock bucket object")

        checks = [
            ("unconfigured bucket retention", f"/{plain_bucket}/obj.txt", {"retention": ""}),
            ("unconfigured bucket legal-hold", f"/{plain_bucket}/obj.txt", {"legal-hold": ""}),
            ("missing key retention", f"/{lock_bucket}/missing.txt", {"retention": ""}),
            ("missing key legal-hold", f"/{lock_bucket}/missing.txt", {"legal-hold": ""}),
            ("missing version retention", f"/{lock_bucket}/obj.txt", {"retention": "", "versionId": "00000000-0000-0000-0000-000000000000"}),
            ("unconfigured object retention", f"/{lock_bucket}/obj.txt", {"retention": ""}),
            ("unconfigured object legal-hold", f"/{lock_bucket}/obj.txt", {"legal-hold": ""}),
        ]
        observed = {}
        for label, path, query in checks:
            resp = client.request("GET", path, query=query)
            if resp.status >= 500 or resp.status == 200:
                raise CaseFailed(f"{label}: returned HTTP {resp.status} instead of 404 (body={resp.text()[:160]!r})")
            require_status(resp, (404, 400), label)
            if "missing" in label or "unconfigured object" in label:
                require_status(resp, 404, label)
            observed[label] = {"status": resp.status, "code": resp.error_code()}
        return {"observed": observed}
    finally:
        _cleanup_bucket(client, plain_bucket)
        _cleanup_bucket(client, lock_bucket)


def case_s3c_1414(ctx: S3CompatContext) -> dict[str, Any]:
    """Unsupported DELETE query refuses without deleting; 'health' bucket listable; no-ListBucket GET/HEAD returns 403 (#9477, #9485, #9472)."""
    client = ctx.client
    bucket = unique_bucket("s3c1414")
    _create_bucket(client, bucket)
    created_health = False
    try:
        # 1. DELETE /bucket/key?acl (unsupported S3 subresource query) must refuse without deleting (#9477).
        put_resp = client.request("PUT", f"/{bucket}/keep-me.txt", body=b"do-not-delete")
        require_status(put_resp, 200, "PUT keep-me.txt")
        bad_del = client.request("DELETE", f"/{bucket}/keep-me.txt", query={"acl": ""})
        if bad_del.status in (200, 204):
            raise CaseFailed(f"DELETE with ?acl succeeded ({bad_del.status}) instead of refusing")
        require_status(bad_del, (400, 405, 501), "DELETE with unsupported ?acl query")
        head_keep = client.request("HEAD", f"/{bucket}/keep-me.txt")
        require_status(head_keep, 200, "object survived unsupported DELETE query")

        # 2. Bucket literally named 'health' must be listable as an S3 bucket (#9485).
        health_head = client.request("HEAD", "/health")
        if health_head.status == 404:
            _create_bucket(client, "health")
            created_health = True
        health_list = client.request("GET", "/health", query={"list-type": "2"})
        require_status(health_list, 200, "ListObjectsV2 on bucket named 'health'")
        if health_list.xml().tag.rsplit("}", 1)[-1] != "ListBucketResult":
            raise CaseFailed(f"GET /health?list-type=2 did not return ListBucketResult XML: {health_list.text()[:120]}")

        # 3. Missing key GET/HEAD without s3:ListBucket permission returns 403, not 404 (#9472).
        if ctx.restricted_access_key and ctx.restricted_secret_key:
            low_client = client.with_credentials(ctx.restricted_access_key, ctx.restricted_secret_key)
            miss_get = low_client.request("GET", f"/{bucket}/does-not-exist.txt")
            miss_head = low_client.request("HEAD", f"/{bucket}/does-not-exist.txt")
        else:
            miss_get = client.request("GET", f"/{bucket}/does-not-exist.txt", sign=False)
            miss_head = client.request("HEAD", f"/{bucket}/does-not-exist.txt", sign=False)
        require_error(miss_get, 403, ("AccessDenied",), "no-ListBucket missing key GET")
        require_status(miss_head, 403, "no-ListBucket missing key HEAD")

        return {
            "unsupported_delete_status": bad_del.status,
            "health_list_status": health_list.status,
            "missing_get_status": miss_get.status,
            "missing_head_status": miss_head.status,
        }
    finally:
        _cleanup_bucket(client, bucket)
        if created_health:
            _cleanup_bucket(client, "health")


def case_s3c_1415(ctx: S3CompatContext) -> dict[str, Any]:
    """Listing and pagination edge cases (#8591, #8175, #8208, #8423, #7362, #8341, #9259)."""
    client = ctx.client
    bucket = unique_bucket("s3c1415")
    _create_bucket(client, bucket)
    upload_ids: list[tuple[str, str]] = []
    try:
        _enable_versioning(client, bucket)

        # (a) Interior double-slash prefix (#8591): ListObjectsV2/V1 must accept '//' in prefix (200, not 400 InvalidArgument)
        require_status(client.request("PUT", f"/{bucket}/pg/dir/item.txt", body=b"ds"), 200, "PUT pg/dir/item.txt")
        ds_list_v2 = client.request("GET", f"/{bucket}", query={"list-type": "2", "prefix": "pg//dir/"})
        require_status(ds_list_v2, 200, "ListObjectsV2 pg//dir/ prefix")
        _ = ds_list_v2.xml()
        ds_list_v1 = client.request("GET", f"/{bucket}", query={"prefix": "pg//dir/"})
        require_status(ds_list_v1, 200, "ListObjects V1 pg//dir/ prefix")
        _ = ds_list_v1.xml()

        # (b) Zero-byte 'prefix/' with MaxKeys=1 (#8175)
        require_status(client.request("PUT", f"/{bucket}/pfx/", body=b""), 200, "PUT zero-byte pfx/")
        require_status(client.request("PUT", f"/{bucket}/pfx/child.txt", body=b"c"), 200, "PUT pfx/child.txt")
        seen_keys: list[str] = []
        token: str | None = None
        for page in range(5):
            q = {"list-type": "2", "prefix": "pfx/", "max-keys": "1"}
            if token:
                q["continuation-token"] = token
            resp = client.request("GET", f"/{bucket}", query=q)
            require_status(resp, 200, f"ListObjectsV2 pfx/ page {page + 1}")
            root = resp.xml()
            for item in xml_find_all(root, "Contents"):
                k = xml_find_text(item, "Key")
                if k in seen_keys:
                    raise CaseFailed(f"ListObjectsV2 pagination looped on key {k!r}")
                if k:
                    seen_keys.append(k)
            trunc = (xml_find_text(root, "IsTruncated") or "").lower() == "true"
            if not trunc:
                break
            token = xml_find_text(root, "NextContinuationToken")
            if not token:
                raise CaseFailed("IsTruncated=true without NextContinuationToken")
        else:
            raise CaseFailed("ListObjectsV2 exceeded page bound on zero-byte prefix/")
        if set(seen_keys) != {"pfx/", "pfx/child.txt"}:
            raise CaseFailed(f"zero-byte prefix pagination returned unexpected keys: {seen_keys}")

        # (c) ListParts returns the last part number on every nonempty page,
        # including the final page, and zero for an empty page (#10447).
        parts_key = "parts-check.bin"
        uid_parts = _create_mpu(client, bucket, parts_key)
        upload_ids.append((parts_key, uid_parts))

        def check_parts(expected: list[str], truncated: bool, **params: str) -> str:
            response = client.request("GET", f"/{bucket}/{parts_key}", query={"uploadId": uid_parts, **params})
            require_status(response, 200, "ListParts")
            root = response.xml()
            numbers = [xml_find_text(part, "PartNumber") for part in xml_find_all(root, "Part")]
            if numbers != expected:
                raise CaseFailed(f"ListParts returned part numbers {numbers!r}, expected {expected!r}")
            flag = xml_find_text(root, "IsTruncated")
            if flag != str(truncated).lower():
                raise CaseFailed(f"ListParts returned IsTruncated={flag!r} for parts {expected!r}")
            marker = xml_find_text(root, "NextPartNumberMarker")
            expected_marker = expected[-1] if expected else "0"
            if marker != expected_marker:
                raise CaseFailed(f"ListParts returned NextPartNumberMarker={marker!r}, expected {expected_marker!r}")
            return marker

        check_parts([], False)
        _upload_part(client, bucket, parts_key, uid_parts, 1, b"part-one")
        check_parts(["1"], False)
        # Sparse numbering distinguishes the last part from the page size.
        _upload_part(client, bucket, parts_key, uid_parts, 3, b"part-three")
        cursor = check_parts(["1"], True, **{"max-parts": "1"})
        check_parts(["3"], False, **{"max-parts": "1", "part-number-marker": cursor})

        # (d) ListObjectVersions + delimiter truncation (#8423, #7362)
        require_status(client.request("PUT", f"/{bucket}/vdir/a.txt", body=b"a"), 200, "PUT vdir/a.txt")
        require_status(client.request("PUT", f"/{bucket}/vdir/b.txt", body=b"b"), 200, "PUT vdir/b.txt")
        v_resp = client.request("GET", f"/{bucket}", query={"versions": "", "prefix": "vdir/", "delimiter": "/", "max-keys": "1"})
        require_status(v_resp, 200, "ListObjectVersions with delimiter & max-keys=1")
        v_root = v_resp.xml()
        v_trunc = (xml_find_text(v_root, "IsTruncated") or "").lower() == "true"
        if not v_trunc or not xml_find_text(v_root, "NextKeyMarker"):
            raise CaseFailed("ListObjectVersions failed to truncate with NextKeyMarker on 2 keys with max-keys=1")

        # (e) ListMultipartUploads with encoding-type=url (#8341)
        uid_space = _create_mpu(client, bucket, "space key/part.bin")
        upload_ids.append(("space key/part.bin", uid_space))
        lmu = client.request("GET", f"/{bucket}", query={"uploads": "", "encoding-type": "url"})
        require_status(lmu, 200, "ListMultipartUploads encoding-type=url")
        lmu_root = lmu.xml()
        if (xml_find_text(lmu_root, "EncodingType") or "").lower() != "url":
            raise CaseFailed("ListMultipartUploads missing <EncodingType>url</EncodingType>")
        lmu_keys = [xml_find_text(u, "Key") or "" for u in xml_find_all(lmu_root, "Upload")]
        if not any(k in ("space+key/part.bin", "space%20key/part.bin") for k in lmu_keys):
            raise CaseFailed(f"ListMultipartUploads did not URL-encode key with space: {lmu_keys}")

        # (f) POST Object URL-encoded absolute Location (#9259) using SigV4 POST form policy
        dt = datetime.datetime.now(datetime.timezone.utc)
        amz_date = dt.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = dt.strftime("%Y%m%d")
        credential = f"{client.access_key}/{date_stamp}/{client.region}/s3/aws4_request"
        policy_doc = json.dumps(
            {
                "expiration": (dt + datetime.timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "conditions": [
                    {"bucket": bucket},
                    ["eq", "$key", "post space/file.txt"],
                    {"success_action_status": "201"},
                    {"x-amz-algorithm": "AWS4-HMAC-SHA256"},
                    {"x-amz-credential": credential},
                    {"x-amz-date": amz_date},
                ],
            },
            separators=(",", ":"),
        ).encode("utf-8")
        policy_b64 = base64.b64encode(policy_doc).decode("ascii")
        k_date = hmac_sha256(f"AWS4{client.secret_key}".encode("utf-8"), date_stamp)
        k_region = hmac_sha256(k_date, client.region)
        k_service = hmac_sha256(k_region, "s3")
        k_signing = hmac_sha256(k_service, "aws4_request")
        post_sig = hmac_sha256(k_signing, policy_b64).hex()
        boundary = "----RustfsPostBoundary1415"
        form_fields = [
            ("key", "post space/file.txt"),
            ("success_action_status", "201"),
            ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
            ("X-Amz-Credential", credential),
            ("X-Amz-Date", amz_date),
            ("Policy", policy_b64),
            ("X-Amz-Signature", post_sig),
        ]
        form_parts = [
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{val}\r\n'
            for name, val in form_fields
        ]
        form_parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="file.txt"\r\n'
            f'Content-Type: text/plain\r\n\r\nhello-post\r\n--{boundary}--\r\n'
        )
        form_body = "".join(form_parts).encode("utf-8")
        post_resp = client.request(
            "POST",
            f"/{bucket}",
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            body=form_body,
            sign=False,
        )
        require_status(post_resp, (201, 204), "POST Object form upload")
        location = post_resp.header("location") or (xml_find_text(post_resp.xml(), "Location") if post_resp.body else None)
        if not location or not location.startswith(("http://", "https://")) or " " in location:
            raise CaseFailed(f"POST Object Location must be absolute and URL-encoded, got {location!r}")

        # (g) ListObjects V1 must advance past a common prefix that holds many
        # delete markers: its NextMarker is a store cursor, and re-wrapping it
        # every page loses every later prefix (#10053).
        for separator, fixture in (
            (
                "/",
                {
                    "live": ["dm/A/x", "dm/C/live1", "dm/C/live2", "dm/G/y"],
                    "hidden": [f"dm/C/{index:04}" for index in range(120)],
                    "expected": ["dm/A/", "dm/C/", "dm/G/"],
                },
            ),
            (
                "-",
                {
                    "live": ["dk-A-x", "dk-C-live1", "dk-C-live2", "dk-G-y"],
                    "hidden": [f"dk-C-{index:04}" for index in range(120)],
                    "expected": ["dk-A-", "dk-C-", "dk-G-"],
                },
            ),
        ):
            for key in fixture["live"] + fixture["hidden"]:
                require_status(client.request("PUT", f"/{bucket}/{key}", body=b"dm"), 200, f"PUT {key}")
            for key in fixture["hidden"]:
                require_status(client.request("DELETE", f"/{bucket}/{key}"), (200, 204), f"DELETE {key}")
            seen_prefixes: list[str] = []
            marker = None
            for _page in range(40):
                query = {
                    "prefix": "dm/" if separator == "/" else "dk-",
                    "delimiter": separator,
                    "max-keys": "2",
                }
                if marker:
                    query["marker"] = marker
                page = client.request("GET", f"/{bucket}", query=query)
                require_status(page, 200, f"ListObjects V1 delete-marker pagination ({separator!r})")
                root = page.xml()
                for common in xml_find_all(root, "CommonPrefixes"):
                    prefix = xml_find_text(common, "Prefix")
                    if prefix and prefix not in seen_prefixes:
                        seen_prefixes.append(prefix)
                truncated = (xml_find_text(root, "IsTruncated") or "").lower() == "true"
                if not truncated:
                    break
                marker = xml_find_text(root, "NextMarker")
                if not marker:
                    raise CaseFailed(f"ListObjects V1 IsTruncated=true without NextMarker ({separator!r})")
                if len(marker) >= 4096:
                    raise CaseFailed(
                        f"ListObjects V1 re-wrapped its NextMarker to {len(marker)} chars ({separator!r})"
                    )
            else:
                raise CaseFailed(f"ListObjects V1 did not finish within 40 pages ({separator!r})")
            if seen_prefixes != fixture["expected"]:
                raise CaseFailed(
                    f"ListObjects V1 delete-marker pagination returned {seen_prefixes}, expected {fixture['expected']}"
                )

        return {"bucket": bucket, "pfx_keys": seen_keys, "post_location": location}
    finally:
        for k, uid in upload_ids:
            try:
                client.request("DELETE", f"/{bucket}/{k}", query={"uploadId": uid})
            except Exception:
                pass
        _cleanup_bucket(client, bucket)


def _check_cors_preflights(client: SigV4Client, bucket: str) -> None:
    for label, fields, expected in [
        ("wildcard", ["X-Amz-Acl, x-amz-meta-a"], 200),
        ("mixed", ["X-Amz-Acl, x-other"], 403),
        ("repeated", ["X-Amz-Acl", "x-amz-meta-a"], 403),
    ]:
        # A mapping would collapse two field lines into one and miss the repeated-field case.
        conn = client._connection()
        try:
            conn.putrequest("OPTIONS", f"/{bucket}/cors.txt")
            conn.putheader("Origin", "https://app.example.com")
            conn.putheader("Access-Control-Request-Method", "PUT")
            for value in fields:
                conn.putheader("Access-Control-Request-Headers", value)
            conn.endheaders()
            response = conn.getresponse()
            response.read()
            if response.status != expected:
                raise CaseFailed(f"{label} preflight: expected HTTP {expected}, got {response.status}")
            echo = response.headers.get_all("Access-Control-Allow-Headers", [])
            if expected == 200 and echo != fields:
                raise CaseFailed(f"preflight echo: expected {fields!r}, got {echo!r}")
            if expected == 403 and echo:
                raise CaseFailed(f"{label} denied preflight returned Access-Control-Allow-Headers")
        except (OSError, http.client.HTTPException) as exc:
            raise EndpointUnavailable(f"{label} preflight failed: {exc}") from exc
        finally:
            conn.close()


def case_s3c_1416(ctx: S3CompatContext) -> dict[str, Any]:
    """CORS emits Vary: Origin even without Origin header; x-amz-date format compatibility (#9195, #9336)."""
    client = ctx.client
    bucket = unique_bucket("s3c1416")
    _create_bucket(client, bucket)
    try:
        cors_xml = (
            b'<CORSConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            b"<CORSRule><AllowedOrigin>https://app.example.com</AllowedOrigin>"
            b"<AllowedMethod>GET</AllowedMethod><AllowedMethod>HEAD</AllowedMethod>"
            b"<AllowedHeader>*</AllowedHeader></CORSRule>"
            b"<CORSRule><AllowedOrigin>https://app.example.com</AllowedOrigin>"
            b"<AllowedMethod>PUT</AllowedMethod><AllowedHeader>x-amz-*</AllowedHeader></CORSRule></CORSConfiguration>"
        )
        md5_b64 = base64.b64encode(hashlib.md5(cors_xml).digest()).decode("ascii")
        put_cors = client.request(
            "PUT",
            f"/{bucket}",
            query={"cors": ""},
            headers={"Content-Type": "application/xml", "Content-MD5": md5_b64},
            body=cors_xml,
        )
        require_status(put_cors, (200, 204), "PutBucketCors")
        require_status(client.request("PUT", f"/{bucket}/cors.txt", body=b"cors-body"), 200, "PUT cors.txt")

        # Request WITHOUT an Origin header MUST still emit Vary containing Origin (#9195).
        no_origin_get = client.request("GET", f"/{bucket}/cors.txt")
        require_status(no_origin_get, 200, "GET without Origin header")
        vary_val = no_origin_get.header("vary", "") or ""
        vary_tokens = {tok.strip().lower() for tok in vary_val.split(",") if tok.strip()}
        if "origin" not in vary_tokens:
            raise CaseFailed(f"CORS-enabled bucket response missing Vary: Origin when Origin absent (Vary={vary_val!r})")

        # Request WITH matching Origin header returns ACAO + Vary: Origin.
        with_origin = client.request("GET", f"/{bucket}/cors.txt", headers={"Origin": "https://app.example.com"})
        require_status(with_origin, 200, "GET with matching Origin")
        if with_origin.header("access-control-allow-origin") != "https://app.example.com":
            raise CaseFailed(f"unexpected ACAO header: {with_origin.header('access-control-allow-origin')!r}")

        _check_cors_preflights(client, bucket)

        # x-amz-date format compatibility (#9336): standard ISO8601 basic format succeeds,
        # and malformed date returns 403/400 (never 500).
        now_utc = datetime.datetime.now(datetime.timezone.utc)
        rfc_date = now_utc.strftime("%a, %d %b %Y %H:%M:%S GMT")
        date_compat = client.request("GET", f"/{bucket}/cors.txt", headers={"Date": rfc_date})
        require_status(date_compat, 200, "GET with Date + x-amz-date")

        bad_date = client.request("GET", f"/{bucket}/cors.txt", amz_date_override="not-a-valid-date")
        if bad_date.status >= 500 or bad_date.status == 200:
            raise CaseFailed(f"malformed x-amz-date returned HTTP {bad_date.status} instead of 400/403")
        return {"bucket": bucket, "vary": vary_val, "bad_date_status": bad_date.status}
    finally:
        _cleanup_bucket(client, bucket)


def case_s3c_1417(ctx: S3CompatContext) -> dict[str, Any]:
    """CreateBucket Location, HeadObject x-amz-tagging-count, GetObject Expires, and 412 conditional copy/MPU (#8613, #9081)."""
    client = ctx.client
    bucket = unique_bucket("s3c1417")
    create_resp = _create_bucket(client, bucket)
    upload_id = None
    try:
        loc = create_resp.header("location")
        if not loc or bucket not in loc:
            raise CaseFailed(f"CreateBucket missing expected Location header for {bucket}: {loc!r}")

        expires_val = "Wed, 21 Oct 2037 07:28:00 GMT"
        put_resp = client.request(
            "PUT",
            f"/{bucket}/tagged.txt",
            headers={"Expires": expires_val, "x-amz-tagging": "env=prod&tier=hot"},
            body=b"tagged-payload",
        )
        require_status(put_resp, 200, "PUT tagged object with Expires")

        head_resp = client.request("HEAD", f"/{bucket}/tagged.txt")
        require_status(head_resp, 200, "HEAD tagged object")
        if head_resp.header("x-amz-tagging-count") != "2":
            raise CaseFailed(f"HeadObject expected x-amz-tagging-count=2, got {head_resp.header('x-amz-tagging-count')!r}")

        get_resp = client.request("GET", f"/{bucket}/tagged.txt")
        require_status(get_resp, 200, "GET object with Expires")
        if not get_resp.header("expires") or "2037" not in (get_resp.header("expires") or ""):
            raise CaseFailed(f"GetObject did not preserve Expires header: {get_resp.header('expires')!r}")

        # CopyObject with mismatched copy-source-if-match -> 412 PreconditionFailed.
        bad_copy = client.request(
            "PUT",
            f"/{bucket}/copy-dst.txt",
            headers={
                "x-amz-copy-source": f"/{bucket}/tagged.txt",
                "x-amz-copy-source-if-match": '"00000000000000000000000000000000"',
            },
        )
        require_error(bad_copy, 412, ("PreconditionFailed",), "CopyObject copy-source-if-match mismatch")

        # UploadPartCopy with mismatched copy-source-if-match -> 412 PreconditionFailed.
        upload_id = _create_mpu(client, bucket, "tagged.txt")
        bad_upc = client.request(
            "PUT",
            f"/{bucket}/tagged.txt",
            query={"partNumber": "1", "uploadId": upload_id},
            headers={
                "x-amz-copy-source": f"/{bucket}/tagged.txt",
                "x-amz-copy-source-if-match": '"00000000000000000000000000000000"',
            },
        )
        require_error(bad_upc, 412, ("PreconditionFailed",), "UploadPartCopy copy-source-if-match mismatch")

        # Conditional CompleteMultipartUpload with wrong If-Match -> 412 PreconditionFailed (#8613).
        part_etag = _upload_part(client, bucket, "tagged.txt", upload_id, 1, b"replacement-body")
        bad_comp = client.request(
            "POST",
            f"/{bucket}/tagged.txt",
            query={"uploadId": upload_id},
            headers={
                "Content-Type": "application/xml",
                "If-Match": '"00000000000000000000000000000000"',
            },
            body=_complete_mpu_xml([(1, part_etag, None)]),
        )
        require_error(bad_comp, 412, ("PreconditionFailed",), "Conditional CompleteMultipartUpload If-Match")

        verify = client.request("GET", f"/{bucket}/tagged.txt")
        require_status(verify, 200, "original object preserved after 412 MPU complete")
        if verify.body != b"tagged-payload":
            raise CaseFailed("rejected conditional CompleteMultipartUpload mutated the existing object")
        return {"bucket": bucket, "location": loc, "tagging_count": head_resp.header("x-amz-tagging-count")}
    finally:
        if upload_id:
            try:
                client.request("DELETE", f"/{bucket}/tagged.txt", query={"uploadId": upload_id})
            except Exception:
                pass
        _cleanup_bucket(client, bucket)


def case_s3c_1418(ctx: S3CompatContext) -> dict[str, Any]:
    """Object with large accumulated xl.meta (>16 MiB on live scale) remains listable without 503 SlowDownRead (#8623, #9120)."""
    client = ctx.client
    bucket = unique_bucket("s3c1418")
    _create_bucket(client, bucket)
    try:
        _enable_versioning(client, bucket)
        pad_len = max(64, ctx.xl_meta_header_bytes)
        versions = max(2, ctx.xl_meta_versions)
        meta_val = "m" * min(pad_len, 1800)
        total_meta_bytes = 0
        for idx in range(versions):
            hdrs = {f"x-amz-meta-pad-{idx % 4}": f"{idx:06d}-{meta_val}"}
            resp = client.request("PUT", f"/{bucket}/heavy-meta.bin", headers=hdrs, body=f"v{idx}".encode("ascii"))
            require_status(resp, 200, f"PUT heavy-meta version {idx + 1}/{versions}")
            total_meta_bytes += len(hdrs[f"x-amz-meta-pad-{idx % 4}"])
        if ctx.large_meta_min_total_bytes and total_meta_bytes < ctx.large_meta_min_total_bytes:
            raise CaseFailed(f"accumulated metadata bytes {total_meta_bytes} < configured minimum {ctx.large_meta_min_total_bytes}")

        list_resp = client.request("GET", f"/{bucket}", query={"list-type": "2"})
        if list_resp.status == 503:
            raise CaseFailed(f"ListObjectsV2 returned 503 SlowDownRead on large xl.meta: {list_resp.text()[:200]}")
        require_status(list_resp, 200, "ListObjectsV2 on large xl.meta object")
        keys = [xml_find_text(c, "Key") for c in xml_find_all(list_resp.xml(), "Contents")]
        if "heavy-meta.bin" not in keys:
            raise CaseFailed(f"ListObjectsV2 dropped heavy-meta.bin: {keys}")

        ver_resp = client.request("GET", f"/{bucket}", query={"versions": "", "prefix": "heavy-meta.bin"})
        if ver_resp.status == 503:
            raise CaseFailed("ListObjectVersions returned 503 SlowDownRead on large xl.meta")
        require_status(ver_resp, 200, "ListObjectVersions on large xl.meta object")
        listed_versions = xml_find_all(ver_resp.xml(), "Version")
        if len(listed_versions) < versions:
            raise CaseFailed(f"ListObjectVersions returned {len(listed_versions)} versions, expected >= {versions}")
        return {"bucket": bucket, "versions_written": versions, "meta_bytes": total_meta_bytes}
    finally:
        _cleanup_bucket(client, bucket)


def case_s3c_1419(ctx: S3CompatContext) -> dict[str, Any]:
    """Mid-transfer aborted UploadPart socket leaves upload cleanly abortable via AbortMultipartUpload (never 503 zombie)."""
    client = ctx.client
    bucket = unique_bucket("s3c1419")
    _create_bucket(client, bucket)
    try:
        upload_id = _create_mpu(client, bucket, "aborted-socket.bin")
        declared_len = 512 * 1024
        partial_bytes = b"A" * 4096
        query = [("partNumber", "1"), ("uploadId", upload_id)]
        signed = sign_v4_headers(
            "PUT",
            client.host_header,
            f"/{bucket}/aborted-socket.bin",
            query,
            {"content-length": str(declared_len)},
            client.access_key,
            client.secret_key,
            region=client.region,
            payload_hash="UNSIGNED-PAYLOAD",
            session_token=client.session_token,
        )
        raw_sock = socket.create_connection((client.hostname, client.port), timeout=client.timeout)
        sock: socket.socket = raw_sock
        if client.scheme == "https":
            ssl_ctx = ssl._create_unverified_context() if client.insecure else ssl.create_default_context(cafile=client.ca_file)
            sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=client.hostname)
        try:
            # Force immediate abrupt teardown (SO_LINGER with timeout 0 -> RST) after partial body.
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            except OSError:
                pass
            target = f"/{bucket}/aborted-socket.bin?partNumber=1&uploadId={urllib.parse.quote(upload_id, safe='')}"
            lines = [f"PUT {target} HTTP/1.1\r\n"]
            for k, v in signed.items():
                lines.append(f"{k}: {v}\r\n")
            lines.append("\r\n")
            sock.sendall("".join(lines).encode("ascii") + partial_bytes)
        finally:
            sock.close()

        abort_resp = client.request("DELETE", f"/{bucket}/aborted-socket.bin", query={"uploadId": upload_id})
        if abort_resp.status == 503:
            raise CaseFailed(f"AbortMultipartUpload returned 503 zombie lock after killed UploadPart: {abort_resp.text()[:200]}")
        require_status(abort_resp, (204, 200), "AbortMultipartUpload after killed socket")

        list_uploads = client.request("GET", f"/{bucket}", query={"uploads": ""})
        require_status(list_uploads, 200, "ListMultipartUploads after abort")
        remaining = [xml_find_text(u, "UploadId") for u in xml_find_all(list_uploads.xml(), "Upload")]
        if upload_id in remaining:
            raise CaseFailed(f"aborted upload {upload_id!r} still listed in ListMultipartUploads")
        return {"bucket": bucket, "upload_id": upload_id, "abort_status": abort_resp.status}
    finally:
        _cleanup_bucket(client, bucket)


def _put_objects_batch(
    client: SigV4Client,
    bucket: str,
    items: Sequence[tuple[str, bytes]],
    *,
    workers: int = 4,
    progress: list[tuple[str, bytes]] | None = None,
) -> None:
    """Upload many small objects concurrently using persistent per-thread HTTP(S) connections."""
    tls = threading.local()
    conns_lock = threading.Lock()
    progress_lock = threading.Lock()
    open_conns: list[http.client.HTTPConnection] = []

    def _get_conn() -> http.client.HTTPConnection:
        conn = getattr(tls, "conn", None)
        if conn is None:
            conn = client._connection()
            tls.conn = conn
            with conns_lock:
                open_conns.append(conn)
        return conn

    def _reset_conn() -> None:
        conn = getattr(tls, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            tls.conn = None

    def _put_one(entry: tuple[str, bytes]) -> None:
        key, body = entry
        raw_path = f"/{bucket}/{key}"
        target = uri_encode(raw_path, encode_slash=False)
        payload_hash = sha256_hex(body)
        for attempt in range(4):
            headers = sign_v4_headers(
                "PUT",
                client.host_header,
                raw_path,
                [],
                {"content-length": str(len(body))},
                client.access_key,
                client.secret_key,
                region=client.region,
                payload_hash=payload_hash,
                session_token=client.session_token,
            )
            conn = _get_conn()
            try:
                conn.request("PUT", target, body=body, headers=headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                if resp.status not in (200, 204):
                    raise CaseFailed(
                        f"batch PUT {raw_path}: expected HTTP 200/204, got {resp.status} ({resp_body[:160]!r})"
                    )
                if progress is not None:
                    with progress_lock:
                        progress.append(entry)
                return
            except (OSError, http.client.HTTPException) as exc:
                _reset_conn()
                if attempt == 3:
                    raise CaseFailed(f"batch PUT {raw_path} failed: {exc}") from exc
                time.sleep(0.02 * (attempt + 1))

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            for _ in pool.map(_put_one, items):
                pass
    finally:
        for conn in open_conns:
            try:
                conn.close()
            except Exception:
                pass


def _create_uploads_batch(
    client: SigV4Client,
    bucket: str,
    keys: Sequence[str],
    *,
    workers: int = 4,
    progress: list[tuple[str, str]] | None = None,
) -> list[tuple[str, str]]:
    """Create many multipart uploads concurrently using persistent per-thread connections."""
    tls = threading.local()
    conns_lock = threading.Lock()
    progress_lock = threading.Lock()
    open_conns: list[http.client.HTTPConnection] = []

    def _get_conn() -> http.client.HTTPConnection:
        conn = getattr(tls, "conn", None)
        if conn is None:
            conn = client._connection()
            tls.conn = conn
            with conns_lock:
                open_conns.append(conn)
        return conn

    def _reset_conn() -> None:
        conn = getattr(tls, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            tls.conn = None

    def _create_one(key: str) -> tuple[str, str]:
        raw_path = f"/{bucket}/{key}"
        target = f"{uri_encode(raw_path, encode_slash=False)}?uploads="
        payload_hash = sha256_hex(b"")
        for attempt in range(4):
            headers = sign_v4_headers(
                "POST",
                client.host_header,
                raw_path,
                [("uploads", "")],
                {},
                client.access_key,
                client.secret_key,
                region=client.region,
                payload_hash=payload_hash,
                session_token=client.session_token,
            )
            conn = _get_conn()
            try:
                conn.request("POST", target, headers=headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                if resp.status != 200:
                    raise CaseFailed(
                        f"batch CreateMultipartUpload {raw_path}: expected HTTP 200, got {resp.status} ({resp_body[:160]!r})"
                    )
                upload_id = xml_find_text(ET.fromstring(resp_body), "UploadId")
                if not upload_id:
                    raise CaseFailed(f"batch CreateMultipartUpload {raw_path}: missing UploadId")
                result = (key, upload_id)
                if progress is not None:
                    with progress_lock:
                        progress.append(result)
                return result
            except (OSError, http.client.HTTPException) as exc:
                _reset_conn()
                if attempt == 3:
                    raise CaseFailed(f"batch CreateMultipartUpload {raw_path} failed: {exc}") from exc
                time.sleep(0.02 * (attempt + 1))
        raise CaseFailed(f"batch CreateMultipartUpload {raw_path} exhausted attempts")

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(_create_one, keys))
    finally:
        for conn in open_conns:
            try:
                conn.close()
            except Exception:
                pass


def _abort_uploads_batch(
    client: SigV4Client,
    bucket: str,
    uploads: Sequence[tuple[str, str]],
    *,
    workers: int = 4,
) -> None:
    """Abort many multipart uploads concurrently using persistent per-thread connections."""
    tls = threading.local()
    conns_lock = threading.Lock()
    open_conns: list[http.client.HTTPConnection] = []

    def _get_conn() -> http.client.HTTPConnection:
        conn = getattr(tls, "conn", None)
        if conn is None:
            conn = client._connection()
            tls.conn = conn
            with conns_lock:
                open_conns.append(conn)
        return conn

    def _reset_conn() -> None:
        conn = getattr(tls, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            tls.conn = None

    def _abort_one(entry: tuple[str, str]) -> None:
        key, upload_id = entry
        raw_path = f"/{bucket}/{key}"
        target = f"{uri_encode(raw_path, encode_slash=False)}?uploadId={uri_encode(upload_id)}"
        payload_hash = sha256_hex(b"")
        for attempt in range(4):
            headers = sign_v4_headers(
                "DELETE",
                client.host_header,
                raw_path,
                [("uploadId", upload_id)],
                {},
                client.access_key,
                client.secret_key,
                region=client.region,
                payload_hash=payload_hash,
                session_token=client.session_token,
            )
            conn = _get_conn()
            try:
                conn.request("DELETE", target, headers=headers)
                resp = conn.getresponse()
                resp.read()
                if resp.status not in (200, 204, 404):
                    raise CaseFailed(f"batch AbortMultipartUpload {raw_path}: HTTP {resp.status}")
                return
            except (OSError, http.client.HTTPException) as exc:
                _reset_conn()
                if attempt == 3:
                    raise CaseFailed(f"batch AbortMultipartUpload {raw_path} failed: {exc}") from exc
                time.sleep(0.02 * (attempt + 1))

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            for _ in pool.map(_abort_one, uploads):
                pass
    finally:
        for conn in open_conns:
            try:
                conn.close()
            except Exception:
                pass


def _delete_objects_batch(
    client: SigV4Client,
    bucket: str,
    entries: Sequence[tuple[str, str | None]],
) -> None:
    """Issue S3 DeleteObjects in chunks of 1,000 keys (or key+versionId pairs)."""
    for start in range(0, len(entries), 1000):
        chunk = entries[start : start + 1000]
        parts = ['<Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Quiet>true</Quiet>']
        for key, vid in chunk:
            parts.append(f"<Object><Key>{xml_escape(key)}</Key>")
            if vid:
                parts.append(f"<VersionId>{xml_escape(vid)}</VersionId>")
            parts.append("</Object>")
        parts.append("</Delete>")
        body = "".join(parts).encode("utf-8")
        md5_b64 = base64.b64encode(hashlib.md5(body).digest()).decode("ascii")
        resp = client.request(
            "POST",
            f"/{bucket}",
            query={"delete": ""},
            headers={"Content-Type": "application/xml", "Content-MD5": md5_b64},
            body=body,
        )
        require_status(resp, 200, f"DeleteObjects batch ({len(chunk)} entries) on {bucket}")
        if resp.body:
            errors = xml_find_all(resp.xml(), "Error")
            if errors:
                sample = [
                    (xml_find_text(e, "Key"), xml_find_text(e, "Code"), xml_find_text(e, "Message"))
                    for e in errors[:5]
                ]
                raise CaseFailed(f"DeleteObjects batch reported errors on {bucket}: {sample}")


def _cleanup_versioned_bucket(client: SigV4Client, bucket: str) -> None:
    """Fast paginated batch cleanup for versioned buckets with thousands of versions/delete markers."""
    try:
        key_marker: str | None = None
        version_id_marker: str | None = None
        for _ in range(100):
            query: dict[str, str] = {"versions": "", "max-keys": "1000"}
            if key_marker:
                query["key-marker"] = key_marker
            if version_id_marker:
                query["version-id-marker"] = version_id_marker
            resp = client.request("GET", f"/{bucket}", query=query)
            if resp.status != 200 or not resp.body:
                break
            root = resp.xml()
            to_delete: list[tuple[str, str | None]] = []
            for tag in ("Version", "DeleteMarker"):
                for item in xml_find_all(root, tag):
                    k = xml_find_text(item, "Key")
                    vid = xml_find_text(item, "VersionId")
                    if k:
                        to_delete.append((k, vid if vid and vid != "null" else None))
            if to_delete:
                _delete_objects_batch(client, bucket, to_delete)
            trunc = (xml_find_text(root, "IsTruncated") or "").lower() == "true"
            if not trunc:
                break
            next_k = xml_find_text(root, "NextKeyMarker")
            next_v = xml_find_text(root, "NextVersionIdMarker")
            if not next_k or (next_k == key_marker and next_v == version_id_marker):
                break
            key_marker = next_k
            version_id_marker = next_v
        client.request("DELETE", f"/{bucket}")
    except Exception:
        _cleanup_bucket(client, bucket)


_RUSTFS_CACHE_PAYLOAD_RE = re.compile(r"\[rustfs_cache:[^\]]*?payload:([A-Za-z0-9+/=_-]+)")


def _decode_b64_text(raw_b64: str) -> str:
    padded = raw_b64 + "=" * (-len(raw_b64) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return decoder(padded).decode("utf-8", errors="replace")
        except Exception:
            continue
    return ""


def _validate_v1_next_marker(
    next_marker: str,
    prev_marker: str | None,
    seen_markers: set[str],
    page_idx: int,
) -> None:
    if len(next_marker) > 4096:
        raise CaseFailed(
            f"page {page_idx}: ListObjects V1 NextMarker length {len(next_marker)} exceeds 4096 chars"
        )
    if next_marker in seen_markers:
        raise CaseFailed(f"page {page_idx}: ListObjects V1 NextMarker repeated across pages: {next_marker!r}")
    tag_count = next_marker.count("[rustfs_cache:")
    if tag_count > 1:
        raise CaseFailed(
            f"page {page_idx}: ListObjects V1 NextMarker repeated [rustfs_cache:...] tag {tag_count} times: "
            f"{next_marker[:240]!r}"
        )
    if prev_marker and "[rustfs_cache:" in prev_marker and prev_marker in next_marker:
        raise CaseFailed(
            f"page {page_idx}: ListObjects V1 NextMarker re-wrapped previous cursor marker: {next_marker[:240]!r}"
        )
    for match in _RUSTFS_CACHE_PAYLOAD_RE.finditer(next_marker):
        decoded = _decode_b64_text(match.group(1))
        if not decoded:
            continue
        if "[rustfs_cache:" in decoded:
            raise CaseFailed(
                f"page {page_idx}: ListObjects V1 NextMarker nested [rustfs_cache:...] inside cursor payload"
            )
        try:
            parsed = json.loads(decoded)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            for val in parsed.values():
                if isinstance(val, str) and "[rustfs_cache:" in val:
                    raise CaseFailed(
                        f"page {page_idx}: ListObjects V1 NextMarker JSON payload nested [rustfs_cache:...] tag"
                    )


def case_s3c_1425(ctx: S3CompatContext) -> dict[str, Any]:
    """Empty-object suffix/byte ranges and zero-length suffix ranges return 416 InvalidRange (never 206); valid suffix ranges clamp cleanly."""
    client = ctx.client
    bucket = unique_bucket("s3c1425")
    _create_bucket(client, bucket)
    try:
        empty_key = "empty.bin"
        nonempty_key = "tenbytes.bin"
        payload = b"0123456789"

        require_status(client.request("PUT", f"/{bucket}/{empty_key}", body=b""), 200, "PUT 0-byte object")
        require_status(client.request("PUT", f"/{bucket}/{nonempty_key}", body=payload), 200, "PUT 10-byte object")

        empty_statuses: dict[str, int] = {}
        for rng in ("bytes=-1", "bytes=-35", "bytes=-99999", "bytes=-0", "bytes=0-0"):
            resp = client.request("GET", f"/{bucket}/{empty_key}", headers={"Range": rng})
            empty_statuses[rng] = resp.status
            if resp.status != 416:
                raise CaseFailed(
                    f"GET 0-byte object with Range={rng!r} expected 416 InvalidRange, got {resp.status} "
                    f"(content-range={resp.header('content-range')!r}, body={resp.text()[:160]!r})"
                )

        # Zero-length suffix and past-EOF start on non-empty object must also return 416.
        for rng in ("bytes=-0", "bytes=10-"):
            resp = client.request("GET", f"/{bucket}/{nonempty_key}", headers={"Range": rng})
            if resp.status != 416:
                raise CaseFailed(
                    f"GET 10-byte object with Range={rng!r} expected 416 InvalidRange, got {resp.status}: {resp.text()[:160]}"
                )

        # Inverted range (start > end) must never succeed with 206 or crash with 5xx.
        inv = client.request("GET", f"/{bucket}/{nonempty_key}", headers={"Range": "bytes=8-3"})
        if inv.status == 206 or inv.status >= 500 or inv.status not in (200, 400, 416):
            raise CaseFailed(
                f"GET 10-byte object with inverted Range='bytes=8-3' returned unexpected {inv.status}: {inv.text()[:160]}"
            )

        # Valid suffix ranges on non-empty object must return 206 with exact slice and Content-Range.
        tail = client.request("GET", f"/{bucket}/{nonempty_key}", headers={"Range": "bytes=-4"})
        require_status(tail, 206, "GET 10-byte object with Range='bytes=-4'")
        if tail.body != b"6789":
            raise CaseFailed(f"Range='bytes=-4' expected body b'6789', got {tail.body!r}")
        if tail.header("content-range") != "bytes 6-9/10":
            raise CaseFailed(f"Range='bytes=-4' expected Content-Range 'bytes 6-9/10', got {tail.header('content-range')!r}")

        clamped = client.request("GET", f"/{bucket}/{nonempty_key}", headers={"Range": "bytes=-999"})
        require_status(clamped, 206, "GET 10-byte object with clamped Range='bytes=-999'")
        if clamped.body != payload:
            raise CaseFailed(f"Range='bytes=-999' expected full 10B body, got {clamped.body!r}")
        if clamped.header("content-range") != "bytes 0-9/10":
            raise CaseFailed(f"Range='bytes=-999' expected Content-Range 'bytes 0-9/10', got {clamped.header('content-range')!r}")

        return {
            "bucket": bucket,
            "empty_statuses": empty_statuses,
            "inverted_status": inv.status,
            "tail_content_range": tail.header("content-range"),
            "clamped_content_range": clamped.header("content-range"),
        }

    finally:
        _cleanup_bucket(client, bucket)


def case_s3c_1426(ctx: S3CompatContext) -> dict[str, Any]:
    """ListObjects V1 with delimiter advances past thousands of delete markers without re-wrapping NextMarker (rustfs/rustfs#10053)."""
    client = ctx.client
    bucket = unique_bucket("s3c1426")
    _create_bucket(client, bucket)
    try:
        _enable_versioning(client, bucket)
        delete_marker_count = 2000
        dm_keys = [f"p/C/{idx:04d}" for idx in range(delete_marker_count)]
        live_keys = ["p/A/x", "p/C/live1", "p/C/live2", "p/G/y"]
        put_items = [(k, b"dm") for k in dm_keys] + [(k, b"live") for k in live_keys]

        _put_objects_batch(client, bucket, put_items, workers=4)
        _delete_objects_batch(client, bucket, [(k, None) for k in dm_keys])

        marker: str | None = None
        seen_markers: set[str] = set()
        common_prefixes: list[str] = []
        contents_keys: list[str] = []
        max_marker_len = 0
        max_pages = 64
        pages = 0

        for page_idx in range(1, max_pages + 1):
            query: dict[str, str] = {"prefix": "p/", "delimiter": "/", "max-keys": "5"}
            if marker is not None:
                query["marker"] = marker
            resp = client.request("GET", f"/{bucket}", query=query)
            require_status(resp, 200, f"ListObjects V1 page {page_idx}")
            root = resp.xml()

            for cp in xml_find_all(root, "CommonPrefixes"):
                pfx = xml_find_text(cp, "Prefix")
                if pfx:
                    common_prefixes.append(pfx)
            for item in xml_find_all(root, "Contents"):
                k = xml_find_text(item, "Key")
                if k:
                    contents_keys.append(k)

            pages = page_idx
            is_truncated = (xml_find_text(root, "IsTruncated") or "").lower() == "true"
            next_marker = xml_find_text(root, "NextMarker") or ""
            if next_marker:
                max_marker_len = max(max_marker_len, len(next_marker))
                _validate_v1_next_marker(next_marker, marker, seen_markers, page_idx)
                seen_markers.add(next_marker)

            if not is_truncated:
                break
            if not next_marker:
                raise CaseFailed(f"page {page_idx}: ListObjects V1 returned IsTruncated=true without NextMarker")
            marker = next_marker
        else:
            raise CaseFailed(
                f"ListObjects V1 exceeded {max_pages} pages without completing (common_prefixes={common_prefixes})"
            )

        if contents_keys:
            raise CaseFailed(f"ListObjects V1 returned unexpected Contents under p/ with delimiter=/: {contents_keys}")
        expected_prefixes = ["p/A/", "p/C/", "p/G/"]
        if common_prefixes != expected_prefixes:
            raise CaseFailed(
                f"ListObjects V1 CommonPrefixes mismatch: expected {expected_prefixes}, got {common_prefixes}"
            )
        return {
            "bucket": bucket,
            "delete_markers": delete_marker_count,
            "pages": pages,
            "max_marker_len": max_marker_len,
            "common_prefixes": common_prefixes,
        }
    finally:
        _cleanup_versioned_bucket(client, bucket)

def case_s3c_1421(ctx: S3CompatContext) -> dict[str, Any]:
    """0-byte object suffix Range bytes=-1 / bytes=-64 returns HTTP 416 InvalidRange (#10056)."""
    client = ctx.client
    bucket = unique_bucket("s3c1421")
    _create_bucket(client, bucket)
    try:
        require_status(client.request("PUT", f"/{bucket}/zero.bin", body=b""), 200, "PUT 0-byte object")
        for rng in ("bytes=-1", "bytes=-64"):
            resp = client.request("GET", f"/{bucket}/zero.bin", headers={"Range": rng})
            require_error(resp, 416, ("InvalidRange",), f"0-byte suffix Range {rng}")

        require_status(client.request("PUT", f"/{bucket}/nonempty.bin", body=b"abcdefghij"), 200, "PUT 10-byte object")
        ok_rng = client.request("GET", f"/{bucket}/nonempty.bin", headers={"Range": "bytes=-4"})
        require_status(ok_rng, 206, "non-empty suffix Range bytes=-4")
        if ok_rng.body != b"ghij":
            raise CaseFailed(f"non-empty suffix Range bytes=-4 mismatch: got {ok_rng.body!r}, expected b'ghij'")
        oob_rng = client.request("GET", f"/{bucket}/nonempty.bin", headers={"Range": "bytes=20-30"})
        require_error(oob_rng, 416, ("InvalidRange",), "out-of-bounds Range bytes=20-30")
        return {"bucket": bucket, "zero_byte_ranges_416": True}
    finally:
        _cleanup_bucket(client, bucket)


def case_s3c_1422(ctx: S3CompatContext) -> dict[str, Any]:
    """SSE-C + additional checksum MPU requires customer key on Complete, reports per-part checksums (#10081), and supports cross-part seam Range GET (#10114/#10126)."""
    client = ctx.client
    bucket = unique_bucket("s3c1422")
    _create_bucket(client, bucket)
    active_uploads: list[tuple[str, str]] = []
    try:
        algorithms = (
            ("CRC32", "x-amz-checksum-crc32", "ChecksumCRC32", crc32_ieee_b64),
            ("SHA256", "x-amz-checksum-sha256", "ChecksumSHA256", sha256_b64),
        )
        verified: dict[str, dict[str, Any]] = {}
        for algo, cksum_hdr, xml_tag, cksum_fn in algorithms:
            key_name = f"ssec-mpu-{algo.lower()}.bin"
            ssec_key = hashlib.sha256(f"s3c1422-{algo}".encode("utf-8")).digest()
            ssec_hdrs = ssec_headers_for_key(ssec_key)
            p1 = deterministic_bytes(f"1422-{algo}-p1", max(1024, ctx.mpu_part1_bytes))
            p2 = deterministic_bytes(f"1422-{algo}-p2", 4096)
            ck1 = cksum_fn(p1)
            ck2 = cksum_fn(p2)

            upload_id = _create_mpu(
                client,
                bucket,
                key_name,
                headers={"x-amz-checksum-algorithm": algo, **ssec_hdrs},
            )
            active_uploads.append((key_name, upload_id))
            etag1 = _upload_part(
                client,
                bucket,
                key_name,
                upload_id,
                1,
                p1,
                headers={cksum_hdr: ck1, "x-amz-sdk-checksum-algorithm": algo, **ssec_hdrs},
            )
            etag2 = _upload_part(
                client,
                bucket,
                key_name,
                upload_id,
                2,
                p2,
                headers={cksum_hdr: ck2, "x-amz-sdk-checksum-algorithm": algo, **ssec_hdrs},
            )
            comp_body = _complete_mpu_xml([(1, etag1, ck1), (2, etag2, ck2)], checksum_tag=xml_tag)

            # Keyless CompleteMultipartUpload MUST be rejected with HTTP 400 InvalidRequest.
            keyless = client.request(
                "POST",
                f"/{bucket}/{key_name}",
                query={"uploadId": upload_id},
                headers={"Content-Type": "application/xml"},
                body=comp_body,
            )
            if keyless.status >= 500 or keyless.status == 200:
                raise CaseFailed(
                    f"{algo} keyless SSE-C+Checksum CompleteMultipartUpload returned {keyless.status} (expected 400)"
                )
            require_error(
                keyless,
                400,
                ("InvalidRequest", "InvalidArgument"),
                f"{algo} keyless SSE-C+Checksum CompleteMultipartUpload",
            )

            # CompleteMultipartUpload WITH SSE-C customer key headers MUST succeed.
            comp = client.request(
                "POST",
                f"/{bucket}/{key_name}",
                query={"uploadId": upload_id},
                headers={"Content-Type": "application/xml", **ssec_hdrs},
                body=comp_body,
            )
            require_status(comp, 200, f"{algo} SSE-C+Checksum CompleteMultipartUpload")
            active_uploads.remove((key_name, upload_id))

            # Verify per-part checksums via ?partNumber=1 (HEAD) and ?partNumber=2 (GET) (#10081).
            read_hdrs = {"x-amz-checksum-mode": "ENABLED", **ssec_hdrs}
            hp1 = client.request("HEAD", f"/{bucket}/{key_name}", query={"partNumber": "1"}, headers=read_hdrs)
            require_status(hp1, (200, 206), f"{algo} HEAD ?partNumber=1")
            got_ck1 = hp1.header(cksum_hdr)
            if got_ck1 is None or got_ck1 != ck1:
                raise CaseFailed(f"{algo} HEAD ?partNumber=1 returned {cksum_hdr}={got_ck1!r}, expected {ck1!r}")

            gp2 = client.request("GET", f"/{bucket}/{key_name}", query={"partNumber": "2"}, headers=read_hdrs)
            require_status(gp2, (200, 206), f"{algo} GET ?partNumber=2")
            if gp2.body != p2:
                raise CaseFailed(f"{algo} GET ?partNumber=2 body mismatch: {len(gp2.body)}B vs {len(p2)}B")
            got_ck2 = gp2.header(cksum_hdr)
            if got_ck2 is None or got_ck2 != ck2:
                raise CaseFailed(f"{algo} GET ?partNumber=2 returned {cksum_hdr}={got_ck2!r}, expected {ck2!r}")

            # Verify cross-part seam SSE-C Range GET (#10114/#10126).
            seam_start = len(p1) - 128
            seam_end = len(p1) + 127
            seam_hdr = f"bytes={seam_start}-{seam_end}"
            seam = client.request(
                "GET",
                f"/{bucket}/{key_name}",
                headers={"Range": seam_hdr, **ssec_hdrs},
            )
            require_status(seam, 206, f"{algo} cross-part seam SSE-C Range {seam_hdr}")
            expected_seam = p1[-128:] + p2[:128]
            if seam.body != expected_seam:
                raise CaseFailed(
                    f"{algo} cross-part seam Range mismatch: got {len(seam.body)}B, expected {len(expected_seam)}B"
                )

            keyless_get = client.request("GET", f"/{bucket}/{key_name}")
            if keyless_get.status == 200 or keyless_get.status >= 500:
                raise CaseFailed(f"{algo} keyless GET of SSE-C MPU returned {keyless_get.status}")
            verified[algo] = {
                "keyless_complete_status": keyless.status,
                "part1_checksum_checked": True,
                "part2_checksum_checked": True,
                "part2_bytes": len(gp2.body),
                "seam_bytes": len(seam.body),
            }
        return {"bucket": bucket, "algorithms": verified}
    finally:
        for k, uid in active_uploads:
            try:
                client.request("DELETE", f"/{bucket}/{k}", query={"uploadId": uid})
            except Exception:
                pass
        _cleanup_bucket(client, bucket)


def _delete_objects_xml(items: Sequence[tuple[str, str | None]]) -> bytes:
    chunks = ['<?xml version="1.0" encoding="UTF-8"?><Delete>']
    for k, vid in items:
        chunks.append(f"<Object><Key>{k}</Key>")
        if vid:
            chunks.append(f"<VersionId>{vid}</VersionId>")
        chunks.append("</Object>")
    chunks.append("</Delete>")
    return "".join(chunks).encode("utf-8")


def case_s3c_1423(ctx: S3CompatContext) -> dict[str, Any]:
    """Batch DeleteObjects with unordered, duplicate, and non-existent keys succeeds idempotently (BUG-NEW-1 / #10119)."""
    client = ctx.client
    plain_bucket = unique_bucket("s3c1423-plain")
    ver_bucket = unique_bucket("s3c1423-ver")
    _create_bucket(client, plain_bucket)
    _create_bucket(client, ver_bucket)
    try:
        # 1. Unversioned unordered + duplicate + missing keys
        for k in ("z-key", "a-key", "m-key", "keep-key"):
            require_status(client.request("PUT", f"/{plain_bucket}/{k}", body=k.encode("ascii")), 200, f"PUT {k}")

        plain_batch = [
            ("z-key", None),
            ("missing-alpha", None),
            ("a-key", None),
            ("z-key", None),
            ("m-key", None),
            ("a-key", None),
            ("missing-omega", None),
        ]
        plain_xml = _delete_objects_xml(plain_batch)
        plain_md5 = base64.b64encode(hashlib.md5(plain_xml).digest()).decode("ascii")
        del_plain = client.request(
            "POST",
            f"/{plain_bucket}",
            query={"delete": ""},
            headers={"Content-Type": "application/xml", "Content-MD5": plain_md5},
            body=plain_xml,
        )
        require_status(del_plain, 200, "unordered duplicate DeleteObjects (unversioned)")
        plain_root = del_plain.xml()
        if xml_find_all(plain_root, "Error"):
            raise CaseFailed(
                f"unversioned DeleteObjects returned <Error>: {[xml_find_text(e, 'Code') for e in xml_find_all(plain_root, 'Error')]}"
            )
        for gone in ("z-key", "a-key", "m-key"):
            require_status(client.request("HEAD", f"/{plain_bucket}/{gone}"), 404, f"HEAD deleted {gone}")
        require_status(client.request("GET", f"/{plain_bucket}/keep-key"), 200, "GET survivor keep-key")

        # 2. Versioned unordered + duplicate (key, vid) + duplicate (key, None) + missing key
        _enable_versioning(client, ver_bucket)
        put_v1 = client.request("PUT", f"/{ver_bucket}/v-a", body=b"v1-body")
        require_status(put_v1, 200, "PUT v-a v1")
        v1_id = put_v1.header("x-amz-version-id")
        if not v1_id or v1_id == "null":
            raise CaseFailed("versioned PUT v-a did not return versionId")
        put_v2 = client.request("PUT", f"/{ver_bucket}/v-a", body=b"v2-body")
        require_status(put_v2, 200, "PUT v-a v2")
        require_status(client.request("PUT", f"/{ver_bucket}/v-b", body=b"vb-body"), 200, "PUT v-b")
        require_status(client.request("PUT", f"/{ver_bucket}/v-keep", body=b"vkeep-body"), 200, "PUT v-keep")

        ver_batch = [
            ("v-b", None),
            ("v-a", v1_id),
            ("missing-v", None),
            ("v-a", v1_id),
            ("v-b", None),
        ]
        ver_xml = _delete_objects_xml(ver_batch)
        ver_md5 = base64.b64encode(hashlib.md5(ver_xml).digest()).decode("ascii")
        del_ver = client.request(
            "POST",
            f"/{ver_bucket}",
            query={"delete": ""},
            headers={"Content-Type": "application/xml", "Content-MD5": ver_md5},
            body=ver_xml,
        )
        require_status(del_ver, 200, "unordered duplicate DeleteObjects (versioned)")
        ver_root = del_ver.xml()
        if xml_find_all(ver_root, "Error"):
            raise CaseFailed(
                f"versioned DeleteObjects returned <Error>: {[xml_find_text(e, 'Code') for e in xml_find_all(ver_root, 'Error')]}"
            )
        require_status(client.request("GET", f"/{ver_bucket}/v-a", query={"versionId": v1_id}), 404, "GET deleted v-a v1")
        get_v2 = client.request("GET", f"/{ver_bucket}/v-a")
        require_status(get_v2, 200, "GET surviving v-a v2")
        if get_v2.body != b"v2-body":
            raise CaseFailed("surviving v-a v2 body corrupted")
        require_status(client.request("GET", f"/{ver_bucket}/v-b"), 404, "GET delete-marked v-b")
        require_status(client.request("GET", f"/{ver_bucket}/v-keep"), 200, "GET survivor v-keep")

        list_ver = client.request("GET", f"/{ver_bucket}", query={"list-type": "2"})
        require_status(list_ver, 200, "ListObjectsV2 after versioned batch delete")
        live_keys = [xml_find_text(c, "Key") for c in xml_find_all(list_ver.xml(), "Contents")]
        if sorted(k for k in live_keys if k) != ["v-a", "v-keep"]:
            raise CaseFailed(f"unexpected live keys after versioned batch delete: {live_keys}")

        return {"plain_bucket": plain_bucket, "ver_bucket": ver_bucket, "live_keys": live_keys}
    finally:
        _cleanup_bucket(client, plain_bucket)
        _cleanup_bucket(client, ver_bucket)


def case_s3c_1424(ctx: S3CompatContext) -> dict[str, Any]:
    """ListObjectsV2 with Delimiter='/' + StartAfter obeys AWS S3 folded CommonPrefixes ordering."""
    client = ctx.client
    bucket = unique_bucket("s3c1424")
    _create_bucket(client, bucket)
    try:
        for k in ("dir/a/b/c/deep", "dir/a/b/c/deep2", "dir/a/d/leaf", "dir/a/z.txt"):
            require_status(client.request("PUT", f"/{bucket}/{k}", body=k.encode("ascii")), 200, f"PUT {k}")

        checks = [
            ("dir/a/b/c/deep", ["dir/a/d/"], ["dir/a/z.txt"]),
            ("dir/a/b/", ["dir/a/d/"], ["dir/a/z.txt"]),
            ("dir/a/a", ["dir/a/b/", "dir/a/d/"], ["dir/a/z.txt"]),
        ]
        observed = {}
        for start_after, expected_prefixes, expected_keys in checks:
            resp = client.request(
                "GET",
                f"/{bucket}",
                query={
                    "list-type": "2",
                    "prefix": "dir/a/",
                    "delimiter": "/",
                    "start-after": start_after,
                },
            )
            require_status(resp, 200, f"ListObjectsV2 start-after={start_after!r}")
            root = resp.xml()
            got_prefixes = [
                xml_find_text(cp, "Prefix")
                for cp in xml_find_all(root, "CommonPrefixes")
                if xml_find_text(cp, "Prefix") is not None
            ]
            got_keys = [
                xml_find_text(c, "Key")
                for c in xml_find_all(root, "Contents")
                if xml_find_text(c, "Key") is not None
            ]
            if got_prefixes != expected_prefixes or got_keys != expected_keys:
                raise CaseFailed(
                    f"ListObjectsV2 start-after={start_after!r}: got CommonPrefixes={got_prefixes} Contents={got_keys}, "
                    f"expected CommonPrefixes={expected_prefixes} Contents={expected_keys}"
                )
            observed[start_after] = {"common_prefixes": got_prefixes, "contents": got_keys}
        return {"bucket": bucket, "observed": observed}
    finally:
        _cleanup_bucket(client, bucket)


def case_s3c_1427(ctx: S3CompatContext) -> dict[str, Any]:
    """GetPart reads active and completed multipart parts with ranges and lifecycle errors (#10195)."""
    client = ctx.client
    bucket = unique_bucket("s3c1427")
    key = "getpart-object.bin"
    _create_bucket(client, bucket)
    try:
        upload_id = _create_mpu(client, bucket, key)
        part1 = deterministic_bytes("1427-part1", ctx.mpu_part1_bytes)
        part2 = deterministic_bytes("1427-part2", 2048)
        etag1 = _upload_part(client, bucket, key, upload_id, 1, part1)
        etag2 = _upload_part(client, bucket, key, upload_id, 2, part2)
        part1_query = {"part": "", "partNumber": "1", "uploadId": upload_id}
        part2_query = {"part": "", "partNumber": "2", "uploadId": upload_id}
        no_such_upload = (
            "The specified upload does not exist. The upload ID may be invalid, or the upload may have been aborted or deleted."
        )

        active = client.request("GET", f"/{bucket}/{key}", query=part1_query)
        require_status(active, 200, "GetPart active part 1")
        if active.body != part1:
            raise CaseFailed(f"GetPart active part 1 returned {len(active.body)}B instead of {len(part1)}B")
        for name, expected in (
            ("x-amz-multipart-upload-status", "IN_PROGRESS"),
            ("etag", etag1),
            ("accept-ranges", "bytes"),
            ("content-length", str(len(part1))),
            ("x-amz-storage-class", "STANDARD"),
        ):
            if active.header(name) != expected:
                raise CaseFailed(f"GetPart active part 1 header {name}: expected {expected!r}, got {active.header(name)!r}")

        ranged = client.request("GET", f"/{bucket}/{key}", query=part1_query, headers={"Range": "bytes=5-12"})
        require_status(ranged, 206, "GetPart active ranged part 1")
        expected_slice = part1[5:13]
        expected_range = f"bytes 5-12/{len(part1)}"
        if ranged.body != expected_slice:
            raise CaseFailed(f"GetPart active range returned {len(ranged.body)}B instead of {len(expected_slice)}B")
        if ranged.header("content-range") != expected_range:
            raise CaseFailed(f"GetPart active range content-range: expected {expected_range!r}, got {ranged.header('content-range')!r}")
        if ranged.header("x-amz-multipart-upload-status") != "IN_PROGRESS":
            raise CaseFailed(f"GetPart active range status: {ranged.header('x-amz-multipart-upload-status')!r}")

        suffix = client.request("GET", f"/{bucket}/{key}", query=part1_query, headers={"Range": "bytes=-7"})
        require_status(suffix, 206, "GetPart active suffix part 1")
        expected_suffix_range = f"bytes {len(part1) - 7}-{len(part1) - 1}/{len(part1)}"
        if suffix.body != part1[-7:]:
            raise CaseFailed("GetPart active suffix range returned the wrong bytes")
        if suffix.header("content-range") != expected_suffix_range:
            raise CaseFailed(
                f"GetPart active suffix content-range: expected {expected_suffix_range!r}, got {suffix.header('content-range')!r}"
            )

        invalid_range = client.request(
            "GET", f"/{bucket}/{key}", query=part1_query, headers={"Range": f"bytes={len(part1)}-{len(part1) + 10}"}
        )
        require_error(invalid_range, 416, ("InvalidRange",), "GetPart unsatisfiable range")
        if xml_find_text(invalid_range.xml(), "Message") != "The requested range is not satisfiable":
            raise CaseFailed(f"GetPart InvalidRange message: {invalid_range.text()[:240]!r}")

        missing_part = client.request(
            "GET", f"/{bucket}/{key}", query={"part": "", "partNumber": "7", "uploadId": upload_id}
        )
        require_error(missing_part, 404, ("NoSuchPart",), "GetPart missing active part")
        if xml_find_text(missing_part.xml(), "Message") != "The specified part does not exist.":
            raise CaseFailed(f"GetPart NoSuchPart message: {missing_part.text()[:240]!r}")

        for bad_part in ("0", "10001"):
            bad = client.request(
                "GET", f"/{bucket}/{key}", query={"part": "", "partNumber": bad_part, "uploadId": upload_id}
            )
            require_error(bad, 400, ("InvalidArgument",), f"GetPart partNumber={bad_part}")

        missing_upload = client.request(
            "GET", f"/{bucket}/{key}", query={"part": "", "partNumber": "1", "uploadId": "missing-upload-id"}
        )
        require_error(missing_upload, 404, ("NoSuchUpload",), "GetPart missing upload")
        if xml_find_text(missing_upload.xml(), "Message") != no_such_upload:
            raise CaseFailed(f"GetPart NoSuchUpload message: {missing_upload.text()[:240]!r}")

        aborted_key = "getpart-aborted.bin"
        aborted_id = _create_mpu(client, bucket, aborted_key)
        require_status(
            client.request("DELETE", f"/{bucket}/{aborted_key}", query={"uploadId": aborted_id}),
            (200, 204),
            "AbortMultipartUpload for GetPart",
        )
        aborted = client.request(
            "GET", f"/{bucket}/{aborted_key}", query={"part": "", "partNumber": "1", "uploadId": aborted_id}
        )
        require_error(aborted, 404, ("NoSuchUpload",), "GetPart aborted upload")
        if xml_find_text(aborted.xml(), "Message") != no_such_upload:
            raise CaseFailed(f"GetPart aborted upload message: {aborted.text()[:240]!r}")

        complete = client.request(
            "POST",
            f"/{bucket}/{key}",
            query={"uploadId": upload_id},
            headers={"Content-Type": "application/xml"},
            body=_complete_mpu_xml([(1, etag1, None), (2, etag2, None)]),
        )
        require_status(complete, 200, "CompleteMultipartUpload for GetPart")

        completed_one = client.request("GET", f"/{bucket}/{key}", query=part1_query)
        require_status(completed_one, 200, "GetPart completed part 1")
        if completed_one.body != part1:
            raise CaseFailed(f"GetPart completed part 1 returned {len(completed_one.body)}B instead of {len(part1)}B")
        if completed_one.header("x-amz-multipart-upload-status") != "COMPLETED":
            raise CaseFailed(f"GetPart completed status: {completed_one.header('x-amz-multipart-upload-status')!r}")
        if completed_one.header("etag") != etag1:
            raise CaseFailed(f"GetPart completed part 1 etag: expected {etag1!r}, got {completed_one.header('etag')!r}")

        completed_two_range = client.request(
            "GET", f"/{bucket}/{key}", query=part2_query, headers={"Range": "bytes=10-25"}
        )
        require_status(completed_two_range, 206, "GetPart completed ranged part 2")
        expected_two_slice = part2[10:26]
        expected_two_range = f"bytes 10-25/{len(part2)}"
        if completed_two_range.body != expected_two_slice:
            raise CaseFailed("GetPart completed ranged part 2 returned the wrong bytes")
        if completed_two_range.header("content-range") != expected_two_range:
            raise CaseFailed(
                f"GetPart completed range content-range: expected {expected_two_range!r}, "
                f"got {completed_two_range.header('content-range')!r}"
            )
        if completed_two_range.header("x-amz-multipart-upload-status") != "COMPLETED":
            raise CaseFailed("GetPart completed ranged part 2 did not report COMPLETED")
        if completed_two_range.header("etag") != etag2:
            raise CaseFailed(
                f"GetPart completed ranged part 2 etag: expected {etag2!r}, got {completed_two_range.header('etag')!r}"
            )

        completed_two = client.request("GET", f"/{bucket}/{key}", query=part2_query)
        require_status(completed_two, 200, "GetPart completed part 2")
        if completed_two.body != part2:
            raise CaseFailed(f"GetPart completed part 2 returned {len(completed_two.body)}B instead of {len(part2)}B")

        completed_missing_part = client.request(
            "GET", f"/{bucket}/{key}", query={"part": "", "partNumber": "3", "uploadId": upload_id}
        )
        require_error(completed_missing_part, 404, ("NoSuchPart",), "GetPart completed missing part")

        require_status(
            client.request("PUT", f"/{bucket}/{key}", body=b"replacement object"),
            200,
            "overwrite completed multipart object",
        )
        overwritten = client.request("GET", f"/{bucket}/{key}", query=part2_query)
        require_error(overwritten, 404, ("NoSuchUpload",), "GetPart overwritten completed upload")
        if xml_find_text(overwritten.xml(), "Message") != no_such_upload:
            raise CaseFailed(f"GetPart overwritten upload message: {overwritten.text()[:240]!r}")

        return {
            "bucket": bucket,
            "part1_bytes": len(part1),
            "part2_bytes": len(part2),
            "ranges_verified": 3,
        }
    finally:
        _cleanup_bucket(client, bucket)


def _assert_table_prefix_response(resp: Response, expected: Sequence[str], label: str) -> None:
    root = resp.xml()
    prefixes = [xml_find_text(item, "Prefix") or "" for item in xml_find_all(root, "CommonPrefixes")]
    truncated = (xml_find_text(root, "IsTruncated") or "").lower()
    if prefixes != list(expected) or truncated != "false":
        raise CaseFailed(
            f"{label}: expected common prefixes {list(expected)!r} with IsTruncated=false, "
            f"got {prefixes!r} with IsTruncated={truncated!r}"
        )
    for tag in ("Contents", "Version", "DeleteMarker", "Upload"):
        if xml_find_all(root, tag):
            raise CaseFailed(f"{label}: expected only common prefixes, got <{tag}> entries")


def _cleanup_table_list_bucket(
    client: SigV4Client,
    bucket: str,
    seeded_objects: list[tuple[str, bytes]],
    created_uploads: list[tuple[str, str]],
) -> None:
    try:
        force = client.request("DELETE", f"/{bucket}", headers={"x-minio-force-delete": "true"})
        if force.status in (200, 204, 404):
            return
        if created_uploads:
            _abort_uploads_batch(client, bucket, created_uploads, workers=16)
        if seeded_objects:
            _delete_objects_batch(client, bucket, [(key, None) for key, _ in seeded_objects])
        final = client.request("DELETE", f"/{bucket}")
        if final.status in (200, 204, 404):
            return
    except Exception:
        pass
    _cleanup_bucket(client, bucket)


def case_s3c_1428(ctx: S3CompatContext) -> dict[str, Any]:
    """Table-enabled listings skip emitted common prefixes past the raw scan cap (rustfs/rustfs#10603)."""
    client = ctx.client
    bucket = unique_bucket("s3c1428")
    root_prefix = "warehouse/iceberg/"
    first_prefix = f"{root_prefix}ns-a/"
    second_prefix = f"{root_prefix}ns-b/"
    keys = [f"{first_prefix}data/part-{index:05d}" for index in range(ctx.table_list_keys)]
    keys.append(f"{second_prefix}data/one")
    expected_prefixes = [first_prefix, second_prefix]
    seeded_objects: list[tuple[str, bytes]] = []
    created_uploads: list[tuple[str, str]] = []
    bucket_created = False
    try:
        _create_bucket(client, bucket)
        bucket_created = True
        enable = client.request("PUT", f"/iceberg/v1/buckets/{bucket}")
        require_status(enable, 200, "Enable table bucket for ListObjects isolation")
        _put_objects_batch(client, bucket, [(key, b"x") for key in keys], workers=16, progress=seeded_objects)
        _create_uploads_batch(client, bucket, keys, workers=16, progress=created_uploads)
        for query, label in (
            ({"list-type": "2", "prefix": root_prefix, "delimiter": "/", "max-keys": "1000"}, "ListObjectsV2"),
            ({"versions": "", "prefix": root_prefix, "delimiter": "/", "max-keys": "1000"}, "ListObjectVersions"),
            ({"uploads": "", "prefix": root_prefix, "delimiter": "/", "max-uploads": "1000"}, "ListMultipartUploads"),
        ):
            resp = client.request("GET", f"/{bucket}", query=query)
            require_status(resp, 200, label)
            _assert_table_prefix_response(resp, expected_prefixes, label)
        return {"bucket": bucket, "key_count": len(keys), "operations": 3}
    finally:
        if bucket_created:
            _cleanup_table_list_bucket(client, bucket, seeded_objects, created_uploads)


CASES = {
    "S3C-1408": ("ConditionalIfMatchOnDeleteMarker", case_s3c_1408),
    "S3C-1409": ("PresignedPutHoistedMetaQuery", case_s3c_1409),
    "S3C-1410": ("ListObjectVersionsMultipartEtag", case_s3c_1410),
    "S3C-1411": ("DeleteObjectsLeadingSlashParity", case_s3c_1411),
    "S3C-1412": ("MultipartBadSha256Returns400", case_s3c_1412),
    "S3C-1413": ("ObjectLockQueryErrorParity", case_s3c_1413),
    "S3C-1414": ("DeleteUnsupportedQueryAndHealthBucket", case_s3c_1414),
    "S3C-1415": ("ListingPaginationEdgeCases", case_s3c_1415),
    "S3C-1416": ("CorsVaryOriginAndDateCompat", case_s3c_1416),
    "S3C-1417": ("ConditionalMpuCopyAndHeaders", case_s3c_1417),
    "S3C-1418": ("LargeXlMetaOver16MiBListing", case_s3c_1418),
    "S3C-1419": ("KilledMultipartAbortable", case_s3c_1419),
    "S3C-1425": ("EmptyAndInvalidRangeReturns416", case_s3c_1425),
    "S3C-1426": ("ListObjectsV1DelimiterDeleteMarkers", case_s3c_1426),
    "S3C-1421": ("ZeroByteSuffixRange416", case_s3c_1421),
    "S3C-1422": ("SseCChecksumMpuAndCrossPartRange", case_s3c_1422),
    "S3C-1423": ("BatchDeleteUnorderedDuplicateIdempotent", case_s3c_1423),
    "S3C-1424": ("ListObjectsV2FoldedPrefixStartAfter", case_s3c_1424),
    "S3C-1427": ("GetPartActiveAndCompleted", case_s3c_1427),
    "S3C-1428": ("TableListCommonPrefixPagination", case_s3c_1428),
}


def _extra_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--restricted-access-key", default=os.environ.get("RUSTFS_RESTRICTED_ACCESS_KEY"))
    parser.add_argument("--restricted-secret-key", default=os.environ.get("RUSTFS_RESTRICTED_SECRET_KEY"))
    parser.add_argument("--xl-meta-versions", type=int, default=int(os.environ.get("S3C_XL_META_VERSIONS", "32")))
    parser.add_argument("--xl-meta-header-bytes", type=int, default=int(os.environ.get("S3C_XL_META_HEADER_BYTES", "1600")))
    parser.add_argument("--mpu-part1-bytes", type=int, default=int(os.environ.get("S3C_MPU_PART1_BYTES", str(5 * 1024 * 1024 + 137))))


def _build_ctx(args: argparse.Namespace, client: SigV4Client) -> S3CompatContext:
    return S3CompatContext(
        client=client,
        restricted_access_key=args.restricted_access_key,
        restricted_secret_key=args.restricted_secret_key,
        xl_meta_versions=args.xl_meta_versions,
        xl_meta_header_bytes=args.xl_meta_header_bytes,
        mpu_part1_bytes=args.mpu_part1_bytes,
    )


def main(argv: Sequence[str] | None = None) -> int:
    return run_case_suite("s3-compat-regressions", CASES, argv, extra_args=_extra_args, build_context=_build_ctx)


if __name__ == "__main__":
    raise SystemExit(main())
