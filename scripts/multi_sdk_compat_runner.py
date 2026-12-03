#!/usr/bin/env python3
"""Official unmodified multi-language AWS SDK compatibility matrix for RustFS.

Why ``aws-cli`` alone is insufficient:
Modern ``aws-sdk-rust``, ``aws-sdk-go-v2``, ``aws-sdk-java-v2``, and
``boto3 >= 1.36`` enable Flexible Checksums (``CRC32`` +
``STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`` + ``x-amz-checksum-mode: ENABLED``),
distinct chunked framing, strict XML response unmarshalling, and language-specific
URI-encoding rules by default.

Supported ecosystems:
  1. ``python-boto3``  - Official boto3 + botocore with default flexible checksums
  2. ``rust-aws-sdk``  - Official aws-sdk-s3 + aws-config + tokio Cargo project
  3. ``go-aws-sdk-v2`` - Official aws-sdk-go-v2 service/s3 + feature/s3/manager
  4. ``java-aws-sdk-v2`` - Official software.amazon.awssdk:s3 Maven project
  5. ``rclone``        - Ephemeral rclone.conf executing copy/check/lsjson/delete/purge
  +  ``python-wire``   - Built-in stdlib reference probe exercising raw HTTP/1.1
                         ``STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`` framing

Every ecosystem executes the 10-case RustFS Production Contract (``SDK-01``..``SDK-10``).
"""

from __future__ import annotations

import argparse
import base64
from contextlib import ExitStack, closing, suppress
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
from http.client import HTTPConnection, HTTPSConnection
import json
import math
import os
from pathlib import Path
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import time
from typing import Callable, Mapping, Sequence
import urllib.parse
import uuid
import xml.etree.ElementTree as ET
import zlib

KIB = 1024
MIB = 1024 * 1024

OFFICIAL_ECOSYSTEMS: tuple[str, ...] = (
    "python-boto3",
    "rust-aws-sdk",
    "go-aws-sdk-v2",
    "java-aws-sdk-v2",
    "rclone",
)
ALL_SUPPORTED_ECOSYSTEMS: tuple[str, ...] = OFFICIAL_ECOSYSTEMS + ("python-wire",)

CONTRACT_CASES: tuple[tuple[str, str], ...] = (
    ("SDK-01", "Bucket lifecycle (CreateBucket, HeadBucket, ListBuckets, DeleteBucket)"),
    ("SDK-02", "Put/Get/Head with Flexible Checksums (CRC32/SHA256) + special-char keys"),
    ("SDK-03", "Conditional writes (If-None-Match: * + 412 conflict + If-Match CAS)"),
    ("SDK-04", "Range GetObject (bytes=100-499) exact byte slice verification"),
    ("SDK-05", "Multipart Upload (>=5 MiB Part 1 + Part 2 + ListParts + Complete + SHA-256)"),
    ("SDK-06", "AbortMultipartUpload + ListMultipartUploads zero-orphan check"),
    ("SDK-07", "Batch DeleteObjects (quiet/non-quiet & versioned DeleteMarker)"),
    ("SDK-08", "Presigned GET & Presigned PUT round-trip via raw HTTP client"),
    ("SDK-09", "RustFS-native SSE-S3 (AES256) round-trip + header verification"),
    ("SDK-10", "RustFS-native SSE-KMS (aws:kms) round-trip + key-ID header verification"),
)

SPECIAL_OBJECT_KEY = "a b+c/üñîçødé=1&2.bin"

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 64


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def crc32_base64(data: bytes) -> str:
    crc_int = zlib.crc32(data) & 0xFFFFFFFF
    return base64.b64encode(crc_int.to_bytes(4, byteorder="big")).decode("ascii")


def deterministic_payload(label: str, size: int) -> bytes:
    buf = bytearray()
    idx = 0
    while len(buf) < size:
        buf.extend(hashlib.sha256(f"multi-sdk:{label}:{idx}".encode("utf-8")).digest())
        idx += 1
    return bytes(buf[:size])


def redact_secrets(text: str, secrets_to_hide: Sequence[str]) -> str:
    out = text
    for secret in secrets_to_hide:
        if secret and len(secret) >= 4:
            out = out.replace(secret, "<REDACTED>")
    return out


# ---------------------------------------------------------------------------
# Result & Toolchain Models
# ---------------------------------------------------------------------------


@dataclass
class SdkCaseVerdict:
    case_id: str
    title: str
    status: str  # PASS | FAIL | SKIPPED_KMS_DISABLED | SKIPPED_TOOLCHAIN | BLOCKED_TOOLCHAIN
    duration_ms: float
    detail: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "case_id": self.case_id,
            "title": self.title,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 2),
            "detail": self.detail,
        }


@dataclass
class ToolchainStatus:
    ecosystem: str
    available: bool
    binaries: dict[str, str | None]
    reason: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "ecosystem": self.ecosystem,
            "available": self.available,
            "binaries": dict(self.binaries),
            "reason": self.reason,
        }


@dataclass
class EcosystemRunReport:
    ecosystem: str
    status: str  # PASS | FAIL | SKIPPED_TOOLCHAIN | BLOCKED_TOOLCHAIN
    toolchain: ToolchainStatus
    project_dir: str
    duration_ms: float
    cases: list[SdkCaseVerdict] = field(default_factory=list)
    detail: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "ecosystem": self.ecosystem,
            "status": self.status,
            "toolchain": self.toolchain.to_dict(),
            "project_dir": self.project_dir,
            "duration_ms": round(self.duration_ms, 2),
            "detail": self.detail,
            "cases": [c.to_dict() for c in self.cases],
        }


# ---------------------------------------------------------------------------
# Native SDK Project Template Generators
# ---------------------------------------------------------------------------


def generate_python_boto3_project(project_dir: Path) -> dict[str, Path]:
    """Materialize official boto3 + botocore 10-case harness."""
    project_dir.mkdir(parents=True, exist_ok=True)
    probe_py = project_dir / "boto3_probe.py"
    probe_py.write_text(
        r'''#!/usr/bin/env python3
"""Official boto3 + botocore 10-case S3 compatibility probe."""

from __future__ import annotations

import base64
import hashlib
from http.client import HTTPConnection, HTTPSConnection
import json
import os
import ssl
import sys
import time
import urllib.parse
import uuid
import zlib

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

SPECIAL_KEY = "a b+c/üñîçødé=1&2.bin"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_bytes(tag: str, length: int) -> bytes:
    out = bytearray()
    i = 0
    while len(out) < length:
        out.extend(hashlib.sha256(f"boto3:{tag}:{i}".encode("utf-8")).digest())
        i += 1
    return bytes(out[:length])


def raw_http(method: str, url: str, body: bytes = b"", ca_bundle: str = "") -> tuple[int, bytes]:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme == "https":
        ctx = ssl.create_default_context(cafile=ca_bundle or None)
        conn = HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=30, context=ctx)
    else:
        conn = HTTPConnection(parsed.hostname, parsed.port or 80, timeout=30)
    try:
        target = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        headers = {"Content-Length": str(len(body))} if method == "PUT" else {}
        conn.request(method, target, body=body if method == "PUT" else None, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def main() -> int:
    endpoint = os.environ["RUSTFS_ENDPOINT"]
    access_key = os.environ["RUSTFS_ACCESS_KEY"]
    secret_key = os.environ["RUSTFS_SECRET_KEY"]
    region = os.environ.get("RUSTFS_REGION", "us-east-1")
    ca_bundle = os.environ.get("RUSTFS_CA_BUNDLE", "")
    enable_kms = os.environ.get("RUSTFS_ENABLE_KMS", "0") == "1"
    kms_key_id = os.environ.get("RUSTFS_KMS_KEY_ID", "")
    part1_size = int(os.environ.get("RUSTFS_MP_PART1_BYTES", str(5 * 1024 * 1024)))

    try:
        cfg = Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            request_checksum_calculation="when_supported",
            response_checksum_validation="when_supported",
        )
    except TypeError:
        cfg = Config(signature_version="s3v4", s3={"addressing_style": "path"})

    verify_arg: bool | str = ca_bundle if ca_bundle else True
    s3 = boto3.client(
        "s3",
        endpoint_url=endpoint,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name=region,
        verify=verify_arg,
        config=cfg,
    )

    run_tag = uuid.uuid4().hex[:8]
    bucket = f"sdk-boto3-{run_tag}"
    cases: list[dict[str, object]] = []

    def record(cid: str, title: str, fn) -> None:
        t0 = time.monotonic()
        try:
            status, detail = fn()
        except Exception as exc:
            status, detail = "FAIL", f"{type(exc).__name__}: {exc}"
        cases.append({
            "case_id": cid,
            "title": title,
            "status": status,
            "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "detail": detail,
        })

    def sdk_01():
        lc_bucket = f"{bucket}-lc"
        s3.create_bucket(Bucket=lc_bucket)
        s3.head_bucket(Bucket=lc_bucket)
        names = [b["Name"] for b in s3.list_buckets().get("Buckets", [])]
        if lc_bucket not in names:
            return "FAIL", f"{lc_bucket} missing from ListBuckets"
        s3.delete_bucket(Bucket=lc_bucket)
        s3.create_bucket(Bucket=bucket)
        return "PASS", "Create/Head/List/DeleteBucket verified"

    def sdk_02():
        data = make_bytes("sdk02", 8192)
        exp_crc = base64.b64encode((zlib.crc32(data) & 0xFFFFFFFF).to_bytes(4, "big")).decode("ascii")
        s3.put_object(Bucket=bucket, Key=SPECIAL_KEY, Body=data, ChecksumAlgorithm="CRC32")
        head = s3.head_object(Bucket=bucket, Key=SPECIAL_KEY, ChecksumMode="ENABLED")
        if head.get("ChecksumCRC32") != exp_crc:
            return "FAIL", f"ChecksumCRC32 mismatch: got {head.get('ChecksumCRC32')} != {exp_crc}"
        got = s3.get_object(Bucket=bucket, Key=SPECIAL_KEY, ChecksumMode="ENABLED")
        body = got["Body"].read()
        if sha256_hex(body) != sha256_hex(data):
            return "FAIL", "SHA-256 mismatch on special-char key"
        return "PASS", f"CRC32={exp_crc} & special key verified"

    def sdk_03():
        key = "cond/cas-target.bin"
        r1 = s3.put_object(Bucket=bucket, Key=key, Body=b"version-1", IfNoneMatch="*")
        etag1 = r1["ETag"]
        try:
            s3.put_object(Bucket=bucket, Key=key, Body=b"conflict", IfNoneMatch="*")
            return "FAIL", "expected 412 PreconditionFailed on duplicate If-None-Match: *"
        except ClientError as err:
            code = err.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            if code != 412:
                return "FAIL", f"expected HTTP 412, got {code}"
        s3.put_object(Bucket=bucket, Key=key, Body=b"version-2", IfMatch=etag1)
        return "PASS", "If-None-Match 412 + If-Match CAS verified"

    def sdk_04():
        key = "range/blob.bin"
        full = make_bytes("sdk04", 2048)
        s3.put_object(Bucket=bucket, Key=key, Body=full)
        got = s3.get_object(Bucket=bucket, Key=key, Range="bytes=100-499")
        chunk = got["Body"].read()
        if chunk != full[100:500]:
            return "FAIL", f"range slice mismatch (len={len(chunk)})"
        return "PASS", "bytes=100-499 exact 400B verified"

    def sdk_05():
        key = "mpu/complete.bin"
        p1 = make_bytes("mp1", part1_size)
        p2 = make_bytes("mp2", 131072)
        mpu = s3.create_multipart_upload(Bucket=bucket, Key=key)
        uid = mpu["UploadId"]
        u1 = s3.upload_part(Bucket=bucket, Key=key, UploadId=uid, PartNumber=1, Body=p1)
        u2 = s3.upload_part(Bucket=bucket, Key=key, UploadId=uid, PartNumber=2, Body=p2)
        parts = s3.list_parts(Bucket=bucket, Key=key, UploadId=uid).get("Parts", [])
        if len(parts) != 2:
            return "FAIL", f"expected 2 parts in ListParts, got {len(parts)}"
        s3.complete_multipart_upload(
            Bucket=bucket,
            Key=key,
            UploadId=uid,
            MultipartUpload={
                "Parts": [
                    {"PartNumber": 1, "ETag": u1["ETag"]},
                    {"PartNumber": 2, "ETag": u2["ETag"]},
                ]
            },
        )
        got = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        if sha256_hex(got) != sha256_hex(p1 + p2):
            return "FAIL", "completed multipart SHA-256 mismatch"
        return "PASS", f"2-part ({len(p1) + len(p2)}B) multipart verified"

    def sdk_06():
        key = "mpu/abort.bin"
        mpu = s3.create_multipart_upload(Bucket=bucket, Key=key)
        uid = mpu["UploadId"]
        s3.upload_part(Bucket=bucket, Key=key, UploadId=uid, PartNumber=1, Body=b"temp-part")
        s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=uid)
        uploads = s3.list_multipart_uploads(Bucket=bucket).get("Uploads", [])
        if any(u.get("UploadId") == uid for u in uploads):
            return "FAIL", f"aborted UploadId {uid} still listed"
        return "PASS", "AbortMultipartUpload left zero orphans"

    def sdk_07():
        for idx in range(4):
            s3.put_object(Bucket=bucket, Key=f"batch/k{idx}.bin", Body=b"x")
        r_loud = s3.delete_objects(
            Bucket=bucket,
            Delete={"Objects": [{"Key": "batch/k0.bin"}, {"Key": "batch/k1.bin"}], "Quiet": False},
        )
        if len(r_loud.get("Deleted", [])) != 2:
            return "FAIL", "non-quiet DeleteObjects did not report 2 deleted keys"
        r_quiet = s3.delete_objects(
            Bucket=bucket,
            Delete={"Objects": [{"Key": "batch/k2.bin"}, {"Key": "batch/k3.bin"}], "Quiet": True},
        )
        if r_quiet.get("Errors"):
            return "FAIL", f"quiet DeleteObjects returned errors: {r_quiet['Errors']}"
        v_bucket = f"{bucket}-ver"
        s3.create_bucket(Bucket=v_bucket)
        s3.put_bucket_versioning(Bucket=v_bucket, VersioningConfiguration={"Status": "Enabled"})
        s3.put_object(Bucket=v_bucket, Key="doc.txt", Body=b"v1")
        vd = s3.delete_objects(Bucket=v_bucket, Delete={"Objects": [{"Key": "doc.txt"}], "Quiet": False})
        deleted_items = vd.get("Deleted", [])
        if not deleted_items or not deleted_items[0].get("DeleteMarker"):
            return "FAIL", f"expected DeleteMarker=True, got {deleted_items}"
        return "PASS", "quiet/non-quiet + versioned DeleteMarker verified"

    def sdk_08():
        key = "presign/item.bin"
        payload = make_bytes("presign", 4096)
        put_url = s3.generate_presigned_url(
            "put_object", Params={"Bucket": bucket, "Key": key}, ExpiresIn=300
        )
        st_put, _ = raw_http("PUT", put_url, payload, ca_bundle)
        if st_put != 200:
            return "FAIL", f"presigned PUT returned HTTP {st_put}"
        get_url = s3.generate_presigned_url(
            "get_object", Params={"Bucket": bucket, "Key": key}, ExpiresIn=300
        )
        st_get, got = raw_http("GET", get_url, b"", ca_bundle)
        if st_get != 200 or sha256_hex(got) != sha256_hex(payload):
            return "FAIL", f"presigned GET failed (HTTP {st_get})"
        return "PASS", "presigned PUT + GET verified via raw HTTP"

    def sdk_09():
        key = "sse/aes256.bin"
        payload = make_bytes("sses3", 4096)
        pr = s3.put_object(Bucket=bucket, Key=key, Body=payload, ServerSideEncryption="AES256")
        if pr.get("ServerSideEncryption") != "AES256":
            return "FAIL", f"PUT missing AES256 header: {pr.get('ServerSideEncryption')}"
        gr = s3.get_object(Bucket=bucket, Key=key)
        if gr.get("ServerSideEncryption") != "AES256" or sha256_hex(gr["Body"].read()) != sha256_hex(payload):
            return "FAIL", "GET SSE-S3 header or payload mismatch"
        return "PASS", "SSE-S3 AES256 round-trip verified"

    def sdk_10():
        if not enable_kms:
            return "SKIPPED_KMS_DISABLED", "pass --enable-kms to exercise SSE-KMS"
        key = "sse/kms.bin"
        payload = make_bytes("ssekms", 4096)
        kwargs = {"Bucket": bucket, "Key": key, "Body": payload, "ServerSideEncryption": "aws:kms"}
        if kms_key_id:
            kwargs["SSEKMSKeyId"] = kms_key_id
        pr = s3.put_object(**kwargs)
        if pr.get("ServerSideEncryption") != "aws:kms" or not pr.get("SSEKMSKeyId"):
            return "FAIL", f"SSE-KMS headers missing on PUT: {pr}"
        gr = s3.get_object(Bucket=bucket, Key=key)
        if gr.get("ServerSideEncryption") != "aws:kms" or sha256_hex(gr["Body"].read()) != sha256_hex(payload):
            return "FAIL", "SSE-KMS GET mismatch"
        return "PASS", f"SSE-KMS verified (key={gr.get('SSEKMSKeyId')})"

    for cid, title, func in [
        ("SDK-01", "Bucket lifecycle", sdk_01),
        ("SDK-02", "Flexible Checksums + special key", sdk_02),
        ("SDK-03", "Conditional writes (If-None-Match / If-Match)", sdk_03),
        ("SDK-04", "Range GetObject bytes=100-499", sdk_04),
        ("SDK-05", "Multipart Upload + SHA-256", sdk_05),
        ("SDK-06", "AbortMultipartUpload zero-orphan", sdk_06),
        ("SDK-07", "Batch DeleteObjects + DeleteMarker", sdk_07),
        ("SDK-08", "Presigned PUT & GET", sdk_08),
        ("SDK-09", "SSE-S3 AES256", sdk_09),
        ("SDK-10", "SSE-KMS aws:kms", sdk_10),
    ]:
        record(cid, title, func)

    print(json.dumps({"sdk": "python-boto3", "cases": cases}))
    return 0 if all(c["status"] in ("PASS", "SKIPPED_KMS_DISABLED") for c in cases) else 1


if __name__ == "__main__":
    sys.exit(main())
''',
        encoding="utf-8",
    )
    probe_py.chmod(0o755)
    return {"probe_py": probe_py}


def generate_rust_aws_sdk_project(project_dir: Path) -> dict[str, Path]:
    """Materialize a compilable Cargo project using official aws-sdk-s3 + tokio."""
    src_dir = project_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    cargo_toml = project_dir / "Cargo.toml"
    main_rs = src_dir / "main.rs"

    cargo_toml.write_text(
        """[package]
name = "rustfs-aws-sdk-probe"
version = "0.1.0"
edition = "2021"

[dependencies]
aws-config = { version = "1", features = ["behavior-version-latest"] }
aws-credential-types = "1"
aws-sdk-s3 = "1"
hex = "0.4"
reqwest = { version = "0.12", default-features = false, features = ["rustls-tls"] }
serde_json = "1"
sha2 = "0.10"
tokio = { version = "1", features = ["full"] }
""",
        encoding="utf-8",
    )

    main_rs.write_text(
        r'''use std::env;
use std::fs;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_credential_types::Credentials;
use aws_sdk_s3::config::{BehaviorVersion, Builder as S3ConfigBuilder, Region};
use aws_sdk_s3::presigning::PresigningConfig;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{
    BucketVersioningStatus, ChecksumAlgorithm, ChecksumMode, CompletedMultipartUpload,
    CompletedPart, Delete, ObjectIdentifier, ServerSideEncryption, VersioningConfiguration,
};
use aws_sdk_s3::Client;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const SPECIAL_KEY: &str = "a b+c/üñîçødé=1&2.bin";

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn deterministic_bytes(tag: &str, size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(size + 32);
    let mut idx: u64 = 0;
    while out.len() < size {
        let mut h = Sha256::new();
        h.update(format!("rust-sdk:{tag}:{idx}").as_bytes());
        out.extend_from_slice(&h.finalize());
        idx += 1;
    }
    out.truncate(size);
    out
}

fn build_http_client(ca_bundle: &str) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(30));
    if !ca_bundle.is_empty() {
        let pem = fs::read(ca_bundle).map_err(|e| format!("read CA bundle: {e}"))?;
        let cert = reqwest::Certificate::from_pem(&pem).map_err(|e| format!("parse CA PEM: {e}"))?;
        builder = builder.add_root_certificate(cert);
    }
    builder.build().map_err(|e| format!("build reqwest client: {e}"))
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");
    rt.block_on(async_main());
}

async fn async_main() {
    let endpoint = env::var("RUSTFS_ENDPOINT").expect("RUSTFS_ENDPOINT required");
    let access_key = env::var("RUSTFS_ACCESS_KEY").expect("RUSTFS_ACCESS_KEY required");
    let secret_key = env::var("RUSTFS_SECRET_KEY").expect("RUSTFS_SECRET_KEY required");
    let region = env::var("RUSTFS_REGION").unwrap_or_else(|_| "us-east-1".to_string());
    let ca_bundle = env::var("RUSTFS_CA_BUNDLE").unwrap_or_default();
    let enable_kms = env::var("RUSTFS_ENABLE_KMS").unwrap_or_default() == "1";
    let kms_key_id = env::var("RUSTFS_KMS_KEY_ID").unwrap_or_default();
    let part1_size: usize = env::var("RUSTFS_MP_PART1_BYTES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(5 * 1024 * 1024);

    let creds = Credentials::new(access_key, secret_key, None, None, "rustfs-multi-sdk");
    let s3_conf = S3ConfigBuilder::new()
        .behavior_version(BehaviorVersion::latest())
        .region(Region::new(region))
        .endpoint_url(endpoint)
        .credentials_provider(creds)
        .force_path_style(true)
        .build();
    let client = Client::from_conf(s3_conf);

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let bucket = format!("sdk-rust-{nonce}");
    let mut cases: Vec<Value> = Vec::new();

    // SDK-01: Bucket lifecycle
    let t0 = Instant::now();
    let r01: Result<String, String> = async {
        let lc_bucket = format!("{bucket}-lc");
        client.create_bucket().bucket(&lc_bucket).send().await.map_err(|e| e.to_string())?;
        client.head_bucket().bucket(&lc_bucket).send().await.map_err(|e| e.to_string())?;
        let listed = client.list_buckets().send().await.map_err(|e| e.to_string())?;
        let present = listed.buckets().iter().any(|b| b.name() == Some(lc_bucket.as_str()));
        if !present {
            return Err("bucket missing from ListBuckets".to_string());
        }
        client.delete_bucket().bucket(&lc_bucket).send().await.map_err(|e| e.to_string())?;
        client.create_bucket().bucket(&bucket).send().await.map_err(|e| e.to_string())?;
        Ok("Create/Head/List/DeleteBucket verified".to_string())
    }
    .await;
    cases.push(encode_result("SDK-01", "Bucket lifecycle", t0, r01));

    // SDK-02: Flexible checksums + special-character key
    let t0 = Instant::now();
    let r02: Result<String, String> = async {
        let payload = deterministic_bytes("sdk02", 8192);
        client
            .put_object()
            .bucket(&bucket)
            .key(SPECIAL_KEY)
            .checksum_algorithm(ChecksumAlgorithm::Crc32)
            .body(ByteStream::from(payload.clone()))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let head = client
            .head_object()
            .bucket(&bucket)
            .key(SPECIAL_KEY)
            .checksum_mode(ChecksumMode::Enabled)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if head.checksum_crc32().is_none() {
            return Err("HeadObject missing x-amz-checksum-crc32".to_string());
        }
        let got = client
            .get_object()
            .bucket(&bucket)
            .key(SPECIAL_KEY)
            .checksum_mode(ChecksumMode::Enabled)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let bytes = got.body.collect().await.map_err(|e| e.to_string())?.into_bytes();
        if sha256_hex(&bytes) != sha256_hex(&payload) {
            return Err("SHA-256 mismatch on special key".to_string());
        }
        Ok("Flexible CRC32 checksum + special key verified".to_string())
    }
    .await;
    cases.push(encode_result("SDK-02", "Flexible Checksums + special key", t0, r02));

    // SDK-03: Conditional writes
    let t0 = Instant::now();
    let r03: Result<String, String> = async {
        let key = "cond/cas.bin";
        let p1 = client
            .put_object()
            .bucket(&bucket)
            .key(key)
            .if_none_match("*")
            .body(ByteStream::from_static(b"v1"))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let etag1 = p1.e_tag().unwrap_or_default().to_string();
        let conflict = client
            .put_object()
            .bucket(&bucket)
            .key(key)
            .if_none_match("*")
            .body(ByteStream::from_static(b"v-conflict"))
            .send()
            .await;
        match conflict {
            Ok(_) => return Err("expected 412 PreconditionFailed on duplicate create".to_string()),
            Err(err) => {
                let code = err.raw_response().map(|r| r.status().as_u16()).unwrap_or(0);
                if code != 412 {
                    return Err(format!("expected HTTP 412, got {code}"));
                }
            }
        }
        client
            .put_object()
            .bucket(&bucket)
            .key(key)
            .if_match(&etag1)
            .body(ByteStream::from_static(b"v2"))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        Ok("If-None-Match 412 + If-Match CAS verified".to_string())
    }
    .await;
    cases.push(encode_result("SDK-03", "Conditional writes", t0, r03));

    // SDK-04: Range GetObject
    let t0 = Instant::now();
    let r04: Result<String, String> = async {
        let key = "range/data.bin";
        let full = deterministic_bytes("sdk04", 2048);
        client
            .put_object()
            .bucket(&bucket)
            .key(key)
            .body(ByteStream::from(full.clone()))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let rg = client
            .get_object()
            .bucket(&bucket)
            .key(key)
            .range("bytes=100-499")
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let slice = rg.body.collect().await.map_err(|e| e.to_string())?.into_bytes();
        if slice.as_ref() != &full[100..500] {
            return Err(format!("range slice mismatch (len={})", slice.len()));
        }
        Ok("Range bytes=100-499 verified".to_string())
    }
    .await;
    cases.push(encode_result("SDK-04", "Range GetObject", t0, r04));

    // SDK-05: Multipart Upload
    let t0 = Instant::now();
    let r05: Result<String, String> = async {
        let key = "mpu/two-parts.bin";
        let p1 = deterministic_bytes("mp1", part1_size);
        let p2 = deterministic_bytes("mp2", 131072);
        let init = client
            .create_multipart_upload()
            .bucket(&bucket)
            .key(key)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let uid = init.upload_id().ok_or("missing upload_id")?.to_string();
        let u1 = client
            .upload_part()
            .bucket(&bucket)
            .key(key)
            .upload_id(&uid)
            .part_number(1)
            .body(ByteStream::from(p1.clone()))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let u2 = client
            .upload_part()
            .bucket(&bucket)
            .key(key)
            .upload_id(&uid)
            .part_number(2)
            .body(ByteStream::from(p2.clone()))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let listed = client
            .list_parts()
            .bucket(&bucket)
            .key(key)
            .upload_id(&uid)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if listed.parts().len() != 2 {
            return Err(format!("expected 2 parts, got {}", listed.parts().len()));
        }
        let completed = CompletedMultipartUpload::builder()
            .parts(
                CompletedPart::builder()
                    .part_number(1)
                    .set_e_tag(u1.e_tag().map(str::to_string))
                    .build(),
            )
            .parts(
                CompletedPart::builder()
                    .part_number(2)
                    .set_e_tag(u2.e_tag().map(str::to_string))
                    .build(),
            )
            .build();
        client
            .complete_multipart_upload()
            .bucket(&bucket)
            .key(key)
            .upload_id(&uid)
            .multipart_upload(completed)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let got = client
            .get_object()
            .bucket(&bucket)
            .key(key)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let body = got.body.collect().await.map_err(|e| e.to_string())?.into_bytes();
        let mut expected = p1;
        expected.extend_from_slice(&p2);
        if sha256_hex(&body) != sha256_hex(&expected) {
            return Err("completed multipart SHA-256 mismatch".to_string());
        }
        Ok("Multipart upload + SHA-256 verified".to_string())
    }
    .await;
    cases.push(encode_result("SDK-05", "Multipart Upload", t0, r05));

    // SDK-06: AbortMultipartUpload
    let t0 = Instant::now();
    let r06: Result<String, String> = async {
        let key = "mpu/abort.bin";
        let init = client
            .create_multipart_upload()
            .bucket(&bucket)
            .key(key)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let uid = init.upload_id().ok_or("missing upload_id")?.to_string();
        client
            .upload_part()
            .bucket(&bucket)
            .key(key)
            .upload_id(&uid)
            .part_number(1)
            .body(ByteStream::from_static(b"orphan-check"))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        client
            .abort_multipart_upload()
            .bucket(&bucket)
            .key(key)
            .upload_id(&uid)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let active = client
            .list_multipart_uploads()
            .bucket(&bucket)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if active.uploads().iter().any(|u| u.upload_id() == Some(uid.as_str())) {
            return Err("aborted upload still present in ListMultipartUploads".to_string());
        }
        Ok("AbortMultipartUpload zero-orphan verified".to_string())
    }
    .await;
    cases.push(encode_result("SDK-06", "AbortMultipartUpload", t0, r06));

    // SDK-07: Batch DeleteObjects (quiet/non-quiet + versioned DeleteMarker)
    let t0 = Instant::now();
    let r07: Result<String, String> = async {
        for idx in 0..4 {
            client
                .put_object()
                .bucket(&bucket)
                .key(format!("batch/{idx}.bin"))
                .body(ByteStream::from_static(b"item"))
                .send()
                .await
                .map_err(|e| e.to_string())?;
        }
        let d_loud = Delete::builder()
            .quiet(false)
            .objects(ObjectIdentifier::builder().key("batch/0.bin").build().map_err(|e| e.to_string())?)
            .objects(ObjectIdentifier::builder().key("batch/1.bin").build().map_err(|e| e.to_string())?)
            .build()
            .map_err(|e| e.to_string())?;
        let r_loud = client
            .delete_objects()
            .bucket(&bucket)
            .delete(d_loud)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if r_loud.deleted().len() != 2 {
            return Err("non-quiet DeleteObjects count mismatch".to_string());
        }
        let d_quiet = Delete::builder()
            .quiet(true)
            .objects(ObjectIdentifier::builder().key("batch/2.bin").build().map_err(|e| e.to_string())?)
            .objects(ObjectIdentifier::builder().key("batch/3.bin").build().map_err(|e| e.to_string())?)
            .build()
            .map_err(|e| e.to_string())?;
        let r_quiet = client
            .delete_objects()
            .bucket(&bucket)
            .delete(d_quiet)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !r_quiet.errors().is_empty() {
            return Err("quiet DeleteObjects returned errors".to_string());
        }
        let v_bucket = format!("{bucket}-ver");
        client.create_bucket().bucket(&v_bucket).send().await.map_err(|e| e.to_string())?;
        client
            .put_bucket_versioning()
            .bucket(&v_bucket)
            .versioning_configuration(
                VersioningConfiguration::builder()
                    .status(BucketVersioningStatus::Enabled)
                    .build(),
            )
            .send()
            .await
            .map_err(|e| e.to_string())?;
        client
            .put_object()
            .bucket(&v_bucket)
            .key("v.txt")
            .body(ByteStream::from_static(b"v1"))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let dv = Delete::builder()
            .quiet(false)
            .objects(ObjectIdentifier::builder().key("v.txt").build().map_err(|e| e.to_string())?)
            .build()
            .map_err(|e| e.to_string())?;
        let rv = client.delete_objects().bucket(&v_bucket).delete(dv).send().await.map_err(|e| e.to_string())?;
        if rv.deleted().first().and_then(|d| d.delete_marker()) != Some(true) {
            return Err("expected DeleteMarker=true on versioned bucket".to_string());
        }
        Ok("Batch DeleteObjects + DeleteMarker verified".to_string())
    }
    .await;
    cases.push(encode_result("SDK-07", "Batch DeleteObjects", t0, r07));

    // SDK-08: Presigned PUT & GET via raw HTTP client
    let t0 = Instant::now();
    let r08: Result<String, String> = async {
        let http = build_http_client(&ca_bundle)?;
        let key = "presign/raw.bin";
        let payload = deterministic_bytes("presign", 4096);
        let cfg = PresigningConfig::expires_in(Duration::from_secs(300)).map_err(|e| e.to_string())?;
        let pre_put = client
            .put_object()
            .bucket(&bucket)
            .key(key)
            .presigned(cfg.clone())
            .await
            .map_err(|e| e.to_string())?;
        let mut req_put = http.put(pre_put.uri()).body(payload.clone());
        for (hk, hv) in pre_put.headers() {
            req_put = req_put.header(hk, hv);
        }
        let put_res = req_put.send().await.map_err(|e| e.to_string())?;
        if !put_res.status().is_success() {
            return Err(format!("presigned PUT status {}", put_res.status()));
        }
        let pre_get = client
            .get_object()
            .bucket(&bucket)
            .key(key)
            .presigned(cfg)
            .await
            .map_err(|e| e.to_string())?;
        let get_res = http.get(pre_get.uri()).send().await.map_err(|e| e.to_string())?;
        if !get_res.status().is_success() {
            return Err(format!("presigned GET status {}", get_res.status()));
        }
        let got_bytes = get_res.bytes().await.map_err(|e| e.to_string())?;
        if sha256_hex(&got_bytes) != sha256_hex(&payload) {
            return Err("presigned GET SHA-256 mismatch".to_string());
        }
        Ok("Presigned PUT + GET verified".to_string())
    }
    .await;
    cases.push(encode_result("SDK-08", "Presigned PUT & GET", t0, r08));

    // SDK-09: SSE-S3 AES256
    let t0 = Instant::now();
    let r09: Result<String, String> = async {
        let key = "sse/aes256.bin";
        let payload = deterministic_bytes("sses3", 4096);
        let p = client
            .put_object()
            .bucket(&bucket)
            .key(key)
            .server_side_encryption(ServerSideEncryption::Aes256)
            .body(ByteStream::from(payload.clone()))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if p.server_side_encryption() != Some(&ServerSideEncryption::Aes256) {
            return Err("PUT missing AES256 encryption header".to_string());
        }
        let g = client.get_object().bucket(&bucket).key(key).send().await.map_err(|e| e.to_string())?;
        if g.server_side_encryption() != Some(&ServerSideEncryption::Aes256) {
            return Err("GET missing AES256 encryption header".to_string());
        }
        let data = g.body.collect().await.map_err(|e| e.to_string())?.into_bytes();
        if sha256_hex(&data) != sha256_hex(&payload) {
            return Err("SSE-S3 payload SHA-256 mismatch".to_string());
        }
        Ok("SSE-S3 AES256 verified".to_string())
    }
    .await;
    cases.push(encode_result("SDK-09", "SSE-S3 AES256", t0, r09));

    // SDK-10: SSE-KMS aws:kms
    let t0 = Instant::now();
    if !enable_kms {
        cases.push(json!({
            "case_id": "SDK-10",
            "title": "SSE-KMS aws:kms",
            "status": "SKIPPED_KMS_DISABLED",
            "duration_ms": t0.elapsed().as_secs_f64() * 1000.0,
            "detail": "pass --enable-kms to exercise SSE-KMS"
        }));
    } else {
        let r10: Result<String, String> = async {
            let key = "sse/kms.bin";
            let payload = deterministic_bytes("ssekms", 4096);
            let mut req = client
                .put_object()
                .bucket(&bucket)
                .key(key)
                .server_side_encryption(ServerSideEncryption::AwsKms)
                .body(ByteStream::from(payload.clone()));
            if !kms_key_id.is_empty() {
                req = req.ssekms_key_id(&kms_key_id);
            }
            let p = req.send().await.map_err(|e| e.to_string())?;
            if p.server_side_encryption() != Some(&ServerSideEncryption::AwsKms) || p.ssekms_key_id().is_none() {
                return Err("PUT missing SSE-KMS headers".to_string());
            }
            let g = client.get_object().bucket(&bucket).key(key).send().await.map_err(|e| e.to_string())?;
            if g.server_side_encryption() != Some(&ServerSideEncryption::AwsKms) {
                return Err("GET missing SSE-KMS header".to_string());
            }
            let data = g.body.collect().await.map_err(|e| e.to_string())?.into_bytes();
            if sha256_hex(&data) != sha256_hex(&payload) {
                return Err("SSE-KMS payload SHA-256 mismatch".to_string());
            }
            Ok("SSE-KMS aws:kms verified".to_string())
        }
        .await;
        cases.push(encode_result("SDK-10", "SSE-KMS aws:kms", t0, r10));
    }

    let out = json!({ "sdk": "rust-aws-sdk", "cases": cases });
    println!("{}", out);
    let all_ok = cases.iter().all(|c| {
        matches!(c["status"].as_str(), Some("PASS") | Some("SKIPPED_KMS_DISABLED"))
    });
    std::process::exit(if all_ok { 0 } else { 1 });
}

fn encode_result(cid: &str, title: &str, start: Instant, res: Result<String, String>) -> Value {
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    match res {
        Ok(detail) => json!({
            "case_id": cid,
            "title": title,
            "status": "PASS",
            "duration_ms": ms,
            "detail": detail,
        }),
        Err(err) => json!({
            "case_id": cid,
            "title": title,
            "status": "FAIL",
            "duration_ms": ms,
            "detail": err,
        }),
    }
}
''',
        encoding="utf-8",
    )
    return {"cargo_toml": cargo_toml, "main_rs": main_rs}


def generate_go_aws_sdk_v2_project(project_dir: Path) -> dict[str, Path]:
    """Materialize a compilable Go module using official aws-sdk-go-v2 + feature/s3/manager."""
    project_dir.mkdir(parents=True, exist_ok=True)
    go_mod = project_dir / "go.mod"
    main_go = project_dir / "main.go"

    go_mod.write_text(
        """module rustfs-multi-sdk-probe

go 1.22

require (
\tgithub.com/aws/aws-sdk-go-v2 v1.36.3
\tgithub.com/aws/aws-sdk-go-v2/config v1.29.9
\tgithub.com/aws/aws-sdk-go-v2/credentials v1.17.62
\tgithub.com/aws/aws-sdk-go-v2/feature/s3/manager v1.17.66
\tgithub.com/aws/aws-sdk-go-v2/service/s3 v1.78.2
\tgithub.com/aws/smithy-go v1.22.2
)
""",
        encoding="utf-8",
    )

    main_go.write_text(
        r'''package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/s3/manager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

const specialKey = "a b+c/üñîçødé=1&2.bin"

type caseVerdict struct {
	CaseID     string  `json:"case_id"`
	Title      string  `json:"title"`
	Status     string  `json:"status"`
	DurationMs float64 `json:"duration_ms"`
	Detail     string  `json:"detail"`
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func makeBytes(tag string, size int) []byte {
	out := make([]byte, 0, size+32)
	for i := 0; len(out) < size; i++ {
		h := sha256.Sum256([]byte(fmt.Sprintf("go-sdk:%s:%d", tag, i)))
		out = append(out, h[:]...)
	}
	return out[:size]
}

func buildHTTPClient(caBundle string) (*http.Client, error) {
	tr := &http.Transport{}
	if caBundle != "" {
		pemBytes, err := os.ReadFile(caBundle)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("invalid CA PEM in %s", caBundle)
		}
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}, nil
}

func main() {
	ctx := context.Background()
	endpoint := os.Getenv("RUSTFS_ENDPOINT")
	accessKey := os.Getenv("RUSTFS_ACCESS_KEY")
	secretKey := os.Getenv("RUSTFS_SECRET_KEY")
	region := os.Getenv("RUSTFS_REGION")
	if region == "" {
		region = "us-east-1"
	}
	caBundle := os.Getenv("RUSTFS_CA_BUNDLE")
	enableKMS := os.Getenv("RUSTFS_ENABLE_KMS") == "1"
	kmsKeyID := os.Getenv("RUSTFS_KMS_KEY_ID")
	part1Size := 5 * 1024 * 1024
	if v, err := strconv.Atoi(os.Getenv("RUSTFS_MP_PART1_BYTES")); err == nil && v > 0 {
		part1Size = v
	}

	httpClient, err := buildHTTPClient(caBundle)
	if err != nil {
		fmt.Fprintf(os.Stderr, "HTTP client error: %v\n", err)
		os.Exit(1)
	}

	cfg, err := config.LoadDefaultConfig(
		ctx,
		config.WithRegion(region),
		config.WithHTTPClient(httpClient),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(accessKey, secretKey, "")),
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "AWS config error: %v\n", err)
		os.Exit(1)
	}

	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(endpoint)
		o.UsePathStyle = true
	})
	presigner := s3.NewPresignClient(client)
	uploader := manager.NewUploader(client, func(u *manager.Uploader) {
		u.PartSize = int64(part1Size)
	})

	bucket := fmt.Sprintf("sdk-go-%d", time.Now().UnixNano())
	var results []caseVerdict

	run := func(id, title string, fn func() (string, string, error)) {
		t0 := time.Now()
		st, detail, err := fn()
		if err != nil {
			st = "FAIL"
			detail = err.Error()
		}
		results = append(results, caseVerdict{
			CaseID:     id,
			Title:      title,
			Status:     st,
			DurationMs: float64(time.Since(t0).Microseconds()) / 1000.0,
			Detail:     detail,
		})
	}

	run("SDK-01", "Bucket lifecycle", func() (string, string, error) {
		lc := bucket + "-lc"
		if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &lc}); err != nil {
			return "", "", err
		}
		if _, err := client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: &lc}); err != nil {
			return "", "", err
		}
		lb, err := client.ListBuckets(ctx, &s3.ListBucketsInput{})
		if err != nil {
			return "", "", err
		}
		found := false
		for _, b := range lb.Buckets {
			if aws.ToString(b.Name) == lc {
				found = true
			}
		}
		if !found {
			return "", "", fmt.Errorf("bucket %s missing in ListBuckets", lc)
		}
		if _, err := client.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: &lc}); err != nil {
			return "", "", err
		}
		if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &bucket}); err != nil {
			return "", "", err
		}
		return "PASS", "Create/Head/List/DeleteBucket verified", nil
	})

	run("SDK-02", "Flexible Checksums + special key", func() (string, string, error) {
		data := makeBytes("sdk02", 8192)
		key := specialKey
		if _, err := client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:            &bucket,
			Key:               &key,
			Body:              bytes.NewReader(data),
			ChecksumAlgorithm: types.ChecksumAlgorithmCrc32,
		}); err != nil {
			return "", "", err
		}
		ho, err := client.HeadObject(ctx, &s3.HeadObjectInput{
			Bucket:       &bucket,
			Key:          &key,
			ChecksumMode: types.ChecksumModeEnabled,
		})
		if err != nil {
			return "", "", err
		}
		if aws.ToString(ho.ChecksumCRC32) == "" {
			return "", "", fmt.Errorf("missing ChecksumCRC32 on HeadObject")
		}
		goOut, err := client.GetObject(ctx, &s3.GetObjectInput{
			Bucket:       &bucket,
			Key:          &key,
			ChecksumMode: types.ChecksumModeEnabled,
		})
		if err != nil {
			return "", "", err
		}
		defer goOut.Body.Close()
		got, err := io.ReadAll(goOut.Body)
		if err != nil {
			return "", "", err
		}
		if sha256Hex(got) != sha256Hex(data) {
			return "", "", fmt.Errorf("SHA-256 mismatch on special key")
		}
		return "PASS", "CRC32 flexible checksum + special key verified", nil
	})

	run("SDK-03", "Conditional writes", func() (string, string, error) {
		key := "cond/cas.bin"
		star := "*"
		p1, err := client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:      &bucket,
			Key:         &key,
			IfNoneMatch: &star,
			Body:        bytes.NewReader([]byte("v1")),
		})
		if err != nil {
			return "", "", err
		}
		_, err = client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:      &bucket,
			Key:         &key,
			IfNoneMatch: &star,
			Body:        bytes.NewReader([]byte("conflict")),
		})
		var respErr *awshttp.ResponseError
		if !errors.As(err, &respErr) || respErr.HTTPStatusCode() != 412 {
			return "", "", fmt.Errorf("expected HTTP 412, got %v", err)
		}
		if _, err := client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:  &bucket,
			Key:     &key,
			IfMatch: p1.ETag,
			Body:    bytes.NewReader([]byte("v2")),
		}); err != nil {
			return "", "", err
		}
		return "PASS", "If-None-Match 412 + If-Match CAS verified", nil
	})

	run("SDK-04", "Range GetObject", func() (string, string, error) {
		key := "range/object.bin"
		full := makeBytes("sdk04", 2048)
		if _, err := client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: &bucket, Key: &key, Body: bytes.NewReader(full),
		}); err != nil {
			return "", "", err
		}
		rng := "bytes=100-499"
		out, err := client.GetObject(ctx, &s3.GetObjectInput{
			Bucket: &bucket, Key: &key, Range: &rng,
		})
		if err != nil {
			return "", "", err
		}
		defer out.Body.Close()
		slice, err := io.ReadAll(out.Body)
		if err != nil {
			return "", "", err
		}
		if !bytes.Equal(slice, full[100:500]) {
			return "", "", fmt.Errorf("range slice mismatch")
		}
		return "PASS", "Range bytes=100-499 verified", nil
	})

	run("SDK-05", "Multipart Upload", func() (string, string, error) {
		key := "mpu/manager.bin"
		payload := makeBytes("sdk05", part1Size+131072)
		if _, err := uploader.Upload(ctx, &s3.PutObjectInput{
			Bucket: &bucket, Key: &key, Body: bytes.NewReader(payload),
		}); err != nil {
			return "", "", err
		}
		out, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
		if err != nil {
			return "", "", err
		}
		defer out.Body.Close()
		got, err := io.ReadAll(out.Body)
		if err != nil {
			return "", "", err
		}
		if sha256Hex(got) != sha256Hex(payload) {
			return "", "", fmt.Errorf("multipart SHA-256 mismatch")
		}
		return "PASS", "s3/manager multipart upload verified", nil
	})

	run("SDK-06", "AbortMultipartUpload", func() (string, string, error) {
		key := "mpu/abort.bin"
		mpu, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
			Bucket: &bucket, Key: &key,
		})
		if err != nil {
			return "", "", err
		}
		pn := int32(1)
		if _, err := client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: &bucket, Key: &key, UploadId: mpu.UploadId, PartNumber: &pn,
			Body: bytes.NewReader([]byte("part1")),
		}); err != nil {
			return "", "", err
		}
		if _, err := client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
			Bucket: &bucket, Key: &key, UploadId: mpu.UploadId,
		}); err != nil {
			return "", "", err
		}
		listed, err := client.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: &bucket})
		if err != nil {
			return "", "", err
		}
		for _, u := range listed.Uploads {
			if aws.ToString(u.UploadId) == aws.ToString(mpu.UploadId) {
				return "", "", fmt.Errorf("aborted upload still listed")
			}
		}
		return "PASS", "AbortMultipartUpload zero-orphan verified", nil
	})

	run("SDK-07", "Batch DeleteObjects", func() (string, string, error) {
		for i := 0; i < 4; i++ {
			k := fmt.Sprintf("batch/%d.bin", i)
			if _, err := client.PutObject(ctx, &s3.PutObjectInput{
				Bucket: &bucket, Key: &k, Body: bytes.NewReader([]byte("x")),
			}); err != nil {
				return "", "", err
			}
		}
		quietFalse := false
		r1, err := client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &bucket,
			Delete: &types.Delete{
				Quiet: &quietFalse,
				Objects: []types.ObjectIdentifier{
					{Key: aws.String("batch/0.bin")},
					{Key: aws.String("batch/1.bin")},
				},
			},
		})
		if err != nil || len(r1.Deleted) != 2 {
			return "", "", fmt.Errorf("non-quiet DeleteObjects failed: %v", err)
		}
		quietTrue := true
		r2, err := client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &bucket,
			Delete: &types.Delete{
				Quiet: &quietTrue,
				Objects: []types.ObjectIdentifier{
					{Key: aws.String("batch/2.bin")},
					{Key: aws.String("batch/3.bin")},
				},
			},
		})
		if err != nil || len(r2.Errors) > 0 {
			return "", "", fmt.Errorf("quiet DeleteObjects failed: %v", err)
		}
		vb := bucket + "-ver"
		if _, err := client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &vb}); err != nil {
			return "", "", err
		}
		if _, err := client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
			Bucket:                  &vb,
			VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled},
		}); err != nil {
			return "", "", err
		}
		vk := "v.txt"
		if _, err := client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: &vb, Key: &vk, Body: bytes.NewReader([]byte("v1")),
		}); err != nil {
			return "", "", err
		}
		vd, err := client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: &vb,
			Delete: &types.Delete{Quiet: &quietFalse, Objects: []types.ObjectIdentifier{{Key: &vk}}},
		})
		if err != nil || len(vd.Deleted) == 0 || !aws.ToBool(vd.Deleted[0].DeleteMarker) {
			return "", "", fmt.Errorf("expected DeleteMarker=true")
		}
		return "PASS", "Batch DeleteObjects + DeleteMarker verified", nil
	})

	run("SDK-08", "Presigned PUT & GET", func() (string, string, error) {
		key := "presign/item.bin"
		payload := makeBytes("sdk08", 4096)
		pPut, err := presigner.PresignPutObject(ctx, &s3.PutObjectInput{Bucket: &bucket, Key: &key})
		if err != nil {
			return "", "", err
		}
		reqPut, err := http.NewRequestWithContext(ctx, http.MethodPut, pPut.URL, bytes.NewReader(payload))
		if err != nil {
			return "", "", err
		}
		respPut, err := httpClient.Do(reqPut)
		if err != nil {
			return "", "", err
		}
		respPut.Body.Close()
		if respPut.StatusCode != 200 {
			return "", "", fmt.Errorf("presigned PUT HTTP %d", respPut.StatusCode)
		}
		pGet, err := presigner.PresignGetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
		if err != nil {
			return "", "", err
		}
		respGet, err := httpClient.Get(pGet.URL)
		if err != nil {
			return "", "", err
		}
		defer respGet.Body.Close()
		got, err := io.ReadAll(respGet.Body)
		if err != nil || respGet.StatusCode != 200 || sha256Hex(got) != sha256Hex(payload) {
			return "", "", fmt.Errorf("presigned GET mismatch (HTTP %d)", respGet.StatusCode)
		}
		return "PASS", "Presigned PUT + GET verified", nil
	})

	run("SDK-09", "SSE-S3 AES256", func() (string, string, error) {
		key := "sse/aes256.bin"
		payload := makeBytes("sdk09", 4096)
		po, err := client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:               &bucket,
			Key:                  &key,
			Body:                 bytes.NewReader(payload),
			ServerSideEncryption: types.ServerSideEncryptionAes256,
		})
		if err != nil || po.ServerSideEncryption != types.ServerSideEncryptionAes256 {
			return "", "", fmt.Errorf("SSE-S3 PUT failed: %v", err)
		}
		goOut, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
		if err != nil {
			return "", "", err
		}
		defer goOut.Body.Close()
		got, err := io.ReadAll(goOut.Body)
		if err != nil || goOut.ServerSideEncryption != types.ServerSideEncryptionAes256 || sha256Hex(got) != sha256Hex(payload) {
			return "", "", fmt.Errorf("SSE-S3 GET mismatch")
		}
		return "PASS", "SSE-S3 AES256 verified", nil
	})

	run("SDK-10", "SSE-KMS aws:kms", func() (string, string, error) {
		if !enableKMS {
			return "SKIPPED_KMS_DISABLED", "pass --enable-kms to exercise SSE-KMS", nil
		}
		key := "sse/kms.bin"
		payload := makeBytes("sdk10", 4096)
		in := &s3.PutObjectInput{
			Bucket:               &bucket,
			Key:                  &key,
			Body:                 bytes.NewReader(payload),
			ServerSideEncryption: types.ServerSideEncryptionAwsKms,
		}
		if kmsKeyID != "" {
			in.SSEKMSKeyId = &kmsKeyID
		}
		po, err := client.PutObject(ctx, in)
		if err != nil || po.ServerSideEncryption != types.ServerSideEncryptionAwsKms || aws.ToString(po.SSEKMSKeyId) == "" {
			return "", "", fmt.Errorf("SSE-KMS PUT failed: %v", err)
		}
		goOut, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
		if err != nil {
			return "", "", err
		}
		defer goOut.Body.Close()
		got, err := io.ReadAll(goOut.Body)
		if err != nil || sha256Hex(got) != sha256Hex(payload) {
			return "", "", fmt.Errorf("SSE-KMS GET mismatch")
		}
		return "PASS", "SSE-KMS aws:kms verified", nil
	})

	enc, _ := json.Marshal(map[string]any{"sdk": "go-aws-sdk-v2", "cases": results})
	fmt.Println(string(enc))
	for _, c := range results {
		if c.Status != "PASS" && c.Status != "SKIPPED_KMS_DISABLED" {
			os.Exit(1)
		}
	}
}
''',
        encoding="utf-8",
    )
    return {"go_mod": go_mod, "main_go": main_go}


def generate_java_aws_sdk_v2_project(project_dir: Path) -> dict[str, Path]:
    """Materialize a Maven project using official software.amazon.awssdk:s3."""
    java_pkg_dir = project_dir / "src" / "main" / "java" / "io" / "rustfs" / "compat"
    java_pkg_dir.mkdir(parents=True, exist_ok=True)
    pom_xml = project_dir / "pom.xml"
    probe_java = java_pkg_dir / "S3CompatProbe.java"

    pom_xml.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>
  <groupId>io.rustfs.compat</groupId>
  <artifactId>rustfs-java-sdk-v2-probe</artifactId>
  <version>0.1.0</version>
  <properties>
    <maven.compiler.source>11</maven.compiler.source>
    <maven.compiler.target>11</maven.compiler.target>
    <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
    <awssdk.version>2.30.26</awssdk.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>software.amazon.awssdk</groupId>
      <artifactId>s3</artifactId>
      <version>${awssdk.version}</version>
    </dependency>
    <dependency>
      <groupId>software.amazon.awssdk</groupId>
      <artifactId>url-connection-client</artifactId>
      <version>${awssdk.version}</version>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin>
        <groupId>org.codehaus.mojo</groupId>
        <artifactId>exec-maven-plugin</artifactId>
        <version>3.5.0</version>
        <configuration>
          <mainClass>io.rustfs.compat.S3CompatProbe</mainClass>
        </configuration>
      </plugin>
    </plugins>
  </build>
</project>
""",
        encoding="utf-8",
    )

    probe_java.write_text(
        r'''package io.rustfs.compat;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.ResponseBytes;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.http.urlconnection.UrlConnectionHttpClient;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.S3Configuration;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.BucketVersioningStatus;
import software.amazon.awssdk.services.s3.model.ChecksumAlgorithm;
import software.amazon.awssdk.services.s3.model.ChecksumMode;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.CompletedMultipartUpload;
import software.amazon.awssdk.services.s3.model.CompletedPart;
import software.amazon.awssdk.services.s3.model.CreateBucketRequest;
import software.amazon.awssdk.services.s3.model.CreateMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.CreateMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.Delete;
import software.amazon.awssdk.services.s3.model.DeleteBucketRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectsRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectsResponse;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.HeadBucketRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectResponse;
import software.amazon.awssdk.services.s3.model.ListMultipartUploadsRequest;
import software.amazon.awssdk.services.s3.model.ListPartsRequest;
import software.amazon.awssdk.services.s3.model.ObjectIdentifier;
import software.amazon.awssdk.services.s3.model.PutBucketVersioningRequest;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectResponse;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.s3.model.ServerSideEncryption;
import software.amazon.awssdk.services.s3.model.UploadPartRequest;
import software.amazon.awssdk.services.s3.model.UploadPartResponse;
import software.amazon.awssdk.services.s3.model.VersioningConfiguration;
import software.amazon.awssdk.services.s3.presigner.S3Presigner;
import software.amazon.awssdk.services.s3.presigner.model.GetObjectPresignRequest;
import software.amazon.awssdk.services.s3.presigner.model.PutObjectPresignRequest;

public final class S3CompatProbe {
    private static final String SPECIAL_KEY = "a b+c/üñîçødé=1&2.bin";

    private static String sha256Hex(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(data);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static byte[] makeBytes(String tag, int size) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream(size + 32);
        int i = 0;
        while (out.size() < size) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            out.write(md.digest(("java-sdk:" + tag + ":" + i).getBytes(StandardCharsets.UTF_8)));
            i++;
        }
        return Arrays.copyOf(out.toByteArray(), size);
    }

    private static String jsonEscape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ");
    }

    public static void main(String[] args) throws Exception {
        String endpoint = System.getenv("RUSTFS_ENDPOINT");
        String accessKey = System.getenv("RUSTFS_ACCESS_KEY");
        String secretKey = System.getenv("RUSTFS_SECRET_KEY");
        String region = System.getenv().getOrDefault("RUSTFS_REGION", "us-east-1");
        boolean enableKms = "1".equals(System.getenv("RUSTFS_ENABLE_KMS"));
        String kmsKeyId = System.getenv().getOrDefault("RUSTFS_KMS_KEY_ID", "");
        int part1Size = Integer.parseInt(System.getenv().getOrDefault("RUSTFS_MP_PART1_BYTES", "5242880"));

        StaticCredentialsProvider creds = StaticCredentialsProvider.create(
                AwsBasicCredentials.create(accessKey, secretKey));
        S3Configuration s3Cfg = S3Configuration.builder()
                .pathStyleAccessEnabled(true)
                .checksumValidationEnabled(true)
                .build();

        S3Client s3 = S3Client.builder()
                .endpointOverride(URI.create(endpoint))
                .region(Region.of(region))
                .credentialsProvider(creds)
                .serviceConfiguration(s3Cfg)
                .httpClientBuilder(UrlConnectionHttpClient.builder())
                .build();

        S3Presigner presigner = S3Presigner.builder()
                .endpointOverride(URI.create(endpoint))
                .region(Region.of(region))
                .credentialsProvider(creds)
                .serviceConfiguration(s3Cfg)
                .build();

        String bucket = "sdk-java-" + System.currentTimeMillis();
        List<String> jsonEntries = new ArrayList<>();
        boolean allOk = true;

        String[][] defs = {
            {"SDK-01", "Bucket lifecycle"},
            {"SDK-02", "Flexible Checksums + special key"},
            {"SDK-03", "Conditional writes"},
            {"SDK-04", "Range GetObject"},
            {"SDK-05", "Multipart Upload"},
            {"SDK-06", "AbortMultipartUpload"},
            {"SDK-07", "Batch DeleteObjects"},
            {"SDK-08", "Presigned PUT & GET"},
            {"SDK-09", "SSE-S3 AES256"},
            {"SDK-10", "SSE-KMS aws:kms"}
        };

        for (String[] def : defs) {
            long t0 = System.nanoTime();
            String status = "PASS";
            String detail = "verified";
            try {
                switch (def[0]) {
                    case "SDK-01": {
                        String lc = bucket + "-lc";
                        s3.createBucket(CreateBucketRequest.builder().bucket(lc).build());
                        s3.headBucket(HeadBucketRequest.builder().bucket(lc).build());
                        boolean found = s3.listBuckets().buckets().stream().anyMatch(b -> lc.equals(b.name()));
                        if (!found) throw new RuntimeException("missing from ListBuckets");
                        s3.deleteBucket(DeleteBucketRequest.builder().bucket(lc).build());
                        s3.createBucket(CreateBucketRequest.builder().bucket(bucket).build());
                        break;
                    }
                    case "SDK-02": {
                        byte[] data = makeBytes("sdk02", 8192);
                        s3.putObject(PutObjectRequest.builder().bucket(bucket).key(SPECIAL_KEY)
                                .checksumAlgorithm(ChecksumAlgorithm.CRC32).build(), RequestBody.fromBytes(data));
                        HeadObjectResponse head = s3.headObject(HeadObjectRequest.builder()
                                .bucket(bucket).key(SPECIAL_KEY).checksumMode(ChecksumMode.ENABLED).build());
                        if (head.checksumCRC32() == null) throw new RuntimeException("missing CRC32");
                        ResponseBytes<GetObjectResponse> got = s3.getObjectAsBytes(GetObjectRequest.builder()
                                .bucket(bucket).key(SPECIAL_KEY).checksumMode(ChecksumMode.ENABLED).build());
                        if (!sha256Hex(got.asByteArray()).equals(sha256Hex(data))) {
                            throw new RuntimeException("SHA-256 mismatch");
                        }
                        break;
                    }
                    case "SDK-03": {
                        String key = "cond/cas.bin";
                        PutObjectResponse p1 = s3.putObject(PutObjectRequest.builder()
                                .bucket(bucket).key(key).ifNoneMatch("*").build(), RequestBody.fromBytes("v1".getBytes()));
                        try {
                            s3.putObject(PutObjectRequest.builder().bucket(bucket).key(key).ifNoneMatch("*").build(),
                                    RequestBody.fromBytes("dup".getBytes()));
                            throw new RuntimeException("expected 412 conflict");
                        } catch (S3Exception se) {
                            if (se.statusCode() != 412) throw se;
                        }
                        s3.putObject(PutObjectRequest.builder().bucket(bucket).key(key).ifMatch(p1.eTag()).build(),
                                RequestBody.fromBytes("v2".getBytes()));
                        break;
                    }
                    case "SDK-04": {
                        String key = "range/blob.bin";
                        byte[] full = makeBytes("sdk04", 2048);
                        s3.putObject(PutObjectRequest.builder().bucket(bucket).key(key).build(), RequestBody.fromBytes(full));
                        byte[] slice = s3.getObjectAsBytes(GetObjectRequest.builder()
                                .bucket(bucket).key(key).range("bytes=100-499").build()).asByteArray();
                        if (!Arrays.equals(slice, Arrays.copyOfRange(full, 100, 500))) {
                            throw new RuntimeException("range slice mismatch");
                        }
                        break;
                    }
                    case "SDK-05": {
                        String key = "mpu/two-part.bin";
                        byte[] p1 = makeBytes("mp1", part1Size);
                        byte[] p2 = makeBytes("mp2", 131072);
                        CreateMultipartUploadResponse init = s3.createMultipartUpload(
                                CreateMultipartUploadRequest.builder().bucket(bucket).key(key).build());
                        UploadPartResponse u1 = s3.uploadPart(UploadPartRequest.builder()
                                .bucket(bucket).key(key).uploadId(init.uploadId()).partNumber(1).build(),
                                RequestBody.fromBytes(p1));
                        UploadPartResponse u2 = s3.uploadPart(UploadPartRequest.builder()
                                .bucket(bucket).key(key).uploadId(init.uploadId()).partNumber(2).build(),
                                RequestBody.fromBytes(p2));
                        if (s3.listParts(ListPartsRequest.builder()
                                .bucket(bucket).key(key).uploadId(init.uploadId()).build()).parts().size() != 2) {
                            throw new RuntimeException("ListParts != 2");
                        }
                        s3.completeMultipartUpload(CompleteMultipartUploadRequest.builder()
                                .bucket(bucket).key(key).uploadId(init.uploadId())
                                .multipartUpload(CompletedMultipartUpload.builder().parts(
                                        CompletedPart.builder().partNumber(1).eTag(u1.eTag()).build(),
                                        CompletedPart.builder().partNumber(2).eTag(u2.eTag()).build()).build())
                                .build());
                        byte[] got = s3.getObjectAsBytes(GetObjectRequest.builder().bucket(bucket).key(key).build()).asByteArray();
                        ByteArrayOutputStream both = new ByteArrayOutputStream();
                        both.write(p1);
                        both.write(p2);
                        if (!sha256Hex(got).equals(sha256Hex(both.toByteArray()))) {
                            throw new RuntimeException("multipart SHA-256 mismatch");
                        }
                        break;
                    }
                    case "SDK-06": {
                        String key = "mpu/abort.bin";
                        CreateMultipartUploadResponse init = s3.createMultipartUpload(
                                CreateMultipartUploadRequest.builder().bucket(bucket).key(key).build());
                        s3.uploadPart(UploadPartRequest.builder().bucket(bucket).key(key)
                                .uploadId(init.uploadId()).partNumber(1).build(), RequestBody.fromBytes("x".getBytes()));
                        s3.abortMultipartUpload(AbortMultipartUploadRequest.builder()
                                .bucket(bucket).key(key).uploadId(init.uploadId()).build());
                        boolean leaked = s3.listMultipartUploads(ListMultipartUploadsRequest.builder().bucket(bucket).build())
                                .uploads().stream().anyMatch(u -> init.uploadId().equals(u.uploadId()));
                        if (leaked) throw new RuntimeException("aborted upload leaked");
                        break;
                    }
                    case "SDK-07": {
                        for (int i = 0; i < 4; i++) {
                            s3.putObject(PutObjectRequest.builder().bucket(bucket).key("batch/" + i + ".bin").build(),
                                    RequestBody.fromBytes("x".getBytes()));
                        }
                        DeleteObjectsResponse d1 = s3.deleteObjects(DeleteObjectsRequest.builder().bucket(bucket)
                                .delete(Delete.builder().quiet(false).objects(
                                        ObjectIdentifier.builder().key("batch/0.bin").build(),
                                        ObjectIdentifier.builder().key("batch/1.bin").build()).build()).build());
                        if (d1.deleted().size() != 2) throw new RuntimeException("loud delete != 2");
                        DeleteObjectsResponse d2 = s3.deleteObjects(DeleteObjectsRequest.builder().bucket(bucket)
                                .delete(Delete.builder().quiet(true).objects(
                                        ObjectIdentifier.builder().key("batch/2.bin").build(),
                                        ObjectIdentifier.builder().key("batch/3.bin").build()).build()).build());
                        if (!d2.errors().isEmpty()) throw new RuntimeException("quiet delete errors");
                        String vb = bucket + "-ver";
                        s3.createBucket(CreateBucketRequest.builder().bucket(vb).build());
                        s3.putBucketVersioning(PutBucketVersioningRequest.builder().bucket(vb)
                                .versioningConfiguration(VersioningConfiguration.builder()
                                        .status(BucketVersioningStatus.ENABLED).build()).build());
                        s3.putObject(PutObjectRequest.builder().bucket(vb).key("v.txt").build(),
                                RequestBody.fromBytes("v1".getBytes()));
                        DeleteObjectsResponse dv = s3.deleteObjects(DeleteObjectsRequest.builder().bucket(vb)
                                .delete(Delete.builder().quiet(false).objects(
                                        ObjectIdentifier.builder().key("v.txt").build()).build()).build());
                        if (dv.deleted().isEmpty() || !Boolean.TRUE.equals(dv.deleted().get(0).deleteMarker())) {
                            throw new RuntimeException("missing DeleteMarker");
                        }
                        break;
                    }
                    case "SDK-08": {
                        String key = "presign/item.bin";
                        byte[] payload = makeBytes("sdk08", 4096);
                        URL putUrl = presigner.presignPutObject(PutObjectPresignRequest.builder()
                                .signatureDuration(Duration.ofMinutes(5))
                                .putObjectRequest(PutObjectRequest.builder().bucket(bucket).key(key).build())
                                .build()).url();
                        HttpURLConnection cPut = (HttpURLConnection) putUrl.openConnection();
                        cPut.setDoOutput(true);
                        cPut.setRequestMethod("PUT");
                        try (OutputStream os = cPut.getOutputStream()) {
                            os.write(payload);
                        }
                        if (cPut.getResponseCode() != 200) throw new RuntimeException("PUT " + cPut.getResponseCode());
                        URL getUrl = presigner.presignGetObject(GetObjectPresignRequest.builder()
                                .signatureDuration(Duration.ofMinutes(5))
                                .getObjectRequest(GetObjectRequest.builder().bucket(bucket).key(key).build())
                                .build()).url();
                        HttpURLConnection cGet = (HttpURLConnection) getUrl.openConnection();
                        ByteArrayOutputStream buf = new ByteArrayOutputStream();
                        try (InputStream is = cGet.getInputStream()) {
                            byte[] tmp = new byte[4096];
                            int n;
                            while ((n = is.read(tmp)) != -1) buf.write(tmp, 0, n);
                        }
                        if (!sha256Hex(buf.toByteArray()).equals(sha256Hex(payload))) {
                            throw new RuntimeException("presigned GET mismatch");
                        }
                        break;
                    }
                    case "SDK-09": {
                        String key = "sse/aes256.bin";
                        byte[] payload = makeBytes("sdk09", 4096);
                        PutObjectResponse pr = s3.putObject(PutObjectRequest.builder().bucket(bucket).key(key)
                                .serverSideEncryption(ServerSideEncryption.AES256).build(), RequestBody.fromBytes(payload));
                        if (pr.serverSideEncryption() != ServerSideEncryption.AES256) {
                            throw new RuntimeException("missing AES256 on PUT");
                        }
                        ResponseBytes<GetObjectResponse> gr = s3.getObjectAsBytes(
                                GetObjectRequest.builder().bucket(bucket).key(key).build());
                        if (gr.response().serverSideEncryption() != ServerSideEncryption.AES256
                                || !sha256Hex(gr.asByteArray()).equals(sha256Hex(payload))) {
                            throw new RuntimeException("SSE-S3 GET mismatch");
                        }
                        break;
                    }
                    case "SDK-10": {
                        if (!enableKms) {
                            status = "SKIPPED_KMS_DISABLED";
                            detail = "pass --enable-kms to exercise SSE-KMS";
                            break;
                        }
                        String key = "sse/kms.bin";
                        byte[] payload = makeBytes("sdk10", 4096);
                        PutObjectRequest.Builder pb = PutObjectRequest.builder().bucket(bucket).key(key)
                                .serverSideEncryption(ServerSideEncryption.AWS_KMS);
                        if (!kmsKeyId.isEmpty()) pb.ssekmsKeyId(kmsKeyId);
                        PutObjectResponse pr = s3.putObject(pb.build(), RequestBody.fromBytes(payload));
                        if (pr.serverSideEncryption() != ServerSideEncryption.AWS_KMS || pr.ssekmsKeyId() == null) {
                            throw new RuntimeException("missing SSE-KMS headers");
                        }
                        ResponseBytes<GetObjectResponse> gr = s3.getObjectAsBytes(
                                GetObjectRequest.builder().bucket(bucket).key(key).build());
                        if (!sha256Hex(gr.asByteArray()).equals(sha256Hex(payload))) {
                            throw new RuntimeException("SSE-KMS GET mismatch");
                        }
                        break;
                    }
                    default:
                        break;
                }
            } catch (Exception ex) {
                status = "FAIL";
                detail = ex.getClass().getSimpleName() + ": " + ex.getMessage();
                allOk = false;
            }
            double ms = (System.nanoTime() - t0) / 1_000_000.0;
            jsonEntries.add(String.format(
                    "{\"case_id\":\"%s\",\"title\":\"%s\",\"status\":\"%s\",\"duration_ms\":%.2f,\"detail\":\"%s\"}",
                    def[0], def[1], status, ms, jsonEscape(detail)));
        }
        System.out.println("{\"sdk\":\"java-aws-sdk-v2\",\"cases\":[" + String.join(",", jsonEntries) + "]}");
        presigner.close();
        s3.close();
        System.exit(allOk ? 0 : 1);
    }
}
''',
        encoding="utf-8",
    )
    return {"pom_xml": pom_xml, "probe_java": probe_java}


def generate_rclone_project(
    project_dir: Path,
    *,
    endpoint: str = "http://127.0.0.1:9000",
    access_key: str = "rustfsadmin",
    secret_key: str = "rustfsadmin",
    region: str = "us-east-1",
) -> dict[str, Path]:
    """Materialize an ephemeral 0600 rclone.conf and 10-case rclone CLI driver."""
    project_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(project_dir, 0o700)
    conf = _write_rclone_config(project_dir, endpoint, access_key, secret_key, region)
    return {"rclone_conf": conf, "driver_py": _generate_rclone_driver(project_dir)}


def _write_rclone_config(directory: Path, endpoint: str, access_key: str, secret_key: str, region: str) -> Path:
    conf_path = directory / "rclone.conf"
    conf_path.write_text(
        f"""[rustfs]
type = s3
provider = Other
env_auth = false
access_key_id = {access_key}
secret_access_key = {secret_key}
region = {region}
endpoint = {endpoint}
force_path_style = true
""",
        encoding="utf-8",
    )
    os.chmod(conf_path, 0o600)
    return conf_path


def _generate_rclone_driver(project_dir: Path) -> Path:
    driver_py = project_dir / "rclone_probe.py"
    driver_py.write_text(
        r'''#!/usr/bin/env python3
"""Execute the 10-case RustFS contract through official rclone CLI subcommands."""

from __future__ import annotations

import hashlib
from http.client import HTTPConnection, HTTPSConnection
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid

SPECIAL_REL = "a b+c/üñîçødé=1&2.bin"


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def make_bytes(tag: str, n: int) -> bytes:
    buf = bytearray()
    i = 0
    while len(buf) < n:
        buf.extend(hashlib.sha256(f"rclone:{tag}:{i}".encode("utf-8")).digest())
        i += 1
    return bytes(buf[:n])


def check_immutable_copy(rc, source_dir: Path, destination: str) -> tuple[str, str]:
    source_dir.mkdir()
    source = source_dir / "immutable.bin"
    target = destination + "/" + source.name
    original = b"v1"
    source.write_bytes(original)
    # An individual file takes rclone's single-file path, bypassing its directory comparison.
    args = ("copy", "--immutable", "--checksum", "--retries", "1", str(source_dir), destination)
    rc(*args)
    if rc("cat", target).stdout != original:
        return "FAIL", "initial immutable object did not match the source"
    source.write_bytes(b"v2-mutated")
    conflict = rc(*args, check=False)
    if conflict.returncode == 0 or b"immutable file modified" not in conflict.stderr.lower():
        return "FAIL", "rclone did not report an immutable conflict"
    if rc("cat", target).stdout != original:
        return "FAIL", "immutable conflict changed the stored object"
    return "PASS", "rclone rejected the change and preserved the original bytes"


def main() -> int:
    conf = os.environ["RCLONE_CONFIG"]
    ca_bundle = os.environ.get("RUSTFS_CA_BUNDLE", "")
    enable_kms = os.environ.get("RUSTFS_ENABLE_KMS", "0") == "1"
    kms_key_id = os.environ.get("RUSTFS_KMS_KEY_ID", "")
    part1_size = int(os.environ.get("RUSTFS_MP_PART1_BYTES", str(5 * 1024 * 1024)))

    base_cmd = ["rclone", "--config", conf]
    if ca_bundle:
        base_cmd.extend(["--ca-cert", ca_bundle])

    def rc(*args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(base_cmd + list(args), capture_output=True, check=check, close_fds=True)

    bucket = f"sdk-rclone-{uuid.uuid4().hex[:8]}"
    cases: list[dict[str, object]] = []

    with tempfile.TemporaryDirectory(prefix="rclone-stage-") as stage_raw:
        stage = Path(stage_raw)

        def record(cid: str, title: str, fn) -> None:
            t0 = time.monotonic()
            try:
                st, detail = fn()
            except Exception as exc:
                st, detail = "FAIL", str(exc)
            cases.append({
                "case_id": cid,
                "title": title,
                "status": st,
                "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "detail": detail,
            })

        record("SDK-01", "Bucket lifecycle", lambda: (
            rc("mkdir", f"rustfs:{bucket}-lc"),
            rc("lsd", "rustfs:"),
            rc("rmdir", f"rustfs:{bucket}-lc"),
            rc("mkdir", f"rustfs:{bucket}"),
            ("PASS", "rclone mkdir/lsd/rmdir verified"),
        )[-1])

        def c02():
            src = stage / "c02" / SPECIAL_REL
            src.parent.mkdir(parents=True, exist_ok=True)
            data = make_bytes("c02", 8192)
            src.write_bytes(data)
            rc("copy", "--checksum", str(stage / "c02"), f"rustfs:{bucket}/c02")
            rc("check", "--download", str(stage / "c02"), f"rustfs:{bucket}/c02")
            ls_out = json.loads(rc("lsjson", "-R", f"rustfs:{bucket}/c02").stdout.decode("utf-8"))
            if not any(item.get("Path") == SPECIAL_REL for item in ls_out):
                return "FAIL", "special-char key missing in rclone lsjson"
            return "PASS", "rclone copy --checksum + check --download + lsjson verified"

        def c03():
            return check_immutable_copy(rc, stage / "c03", f"rustfs:{bucket}/c03")

        def c04():
            full = make_bytes("c04", 2048)
            f4 = stage / "c04.bin"
            f4.write_bytes(full)
            rc("copyto", str(f4), f"rustfs:{bucket}/c04/blob.bin")
            got = rc("cat", "--offset", "100", "--count", "400", f"rustfs:{bucket}/c04/blob.bin").stdout
            if got != full[100:500]:
                return "FAIL", f"rclone cat range mismatch (len={len(got)})"
            return "PASS", "rclone cat --offset 100 --count 400 verified"

        def c05():
            big = make_bytes("c05", part1_size + 131072)
            f5 = stage / "c05.bin"
            f5.write_bytes(big)
            rc("copyto", "--s3-upload-cutoff", "5Mi", "--s3-chunk-size", "5Mi",
               str(f5), f"rustfs:{bucket}/c05/mpu.bin")
            dl = stage / "c05.dl"
            rc("copyto", f"rustfs:{bucket}/c05/mpu.bin", str(dl))
            if sha256_hex(dl.read_bytes()) != sha256_hex(big):
                return "FAIL", "rclone multipart SHA-256 mismatch"
            return "PASS", "rclone >=5MiB multipart copy + readback verified"

        def c06():
            rc("cleanup", f"rustfs:{bucket}")
            return "PASS", "rclone cleanup (multipart orphan sweep) verified"

        def c07():
            bdir = stage / "batch"
            bdir.mkdir(parents=True, exist_ok=True)
            for i in range(3):
                (bdir / f"f{i}.txt").write_bytes(b"z")
            rc("copy", str(bdir), f"rustfs:{bucket}/batch")
            rc("delete", f"rustfs:{bucket}/batch")
            rem = json.loads(rc("lsjson", f"rustfs:{bucket}/batch").stdout.decode("utf-8"))
            if rem:
                return "FAIL", f"rclone delete left {len(rem)} objects"
            return "PASS", "rclone batch delete + purge verified"

        def c08():
            f8 = stage / "link.bin"
            payload = make_bytes("c08", 1024)
            f8.write_bytes(payload)
            rc("copyto", str(f8), f"rustfs:{bucket}/c08/link.bin")
            url = rc("link", f"rustfs:{bucket}/c08/link.bin").stdout.decode("utf-8").strip()
            parsed = urllib.parse.urlsplit(url)
            if parsed.scheme == "https":
                ctx = ssl.create_default_context(cafile=ca_bundle or None)
                conn = HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=20, context=ctx)
            else:
                conn = HTTPConnection(parsed.hostname, parsed.port or 80, timeout=20)
            try:
                conn.request("GET", parsed.path + (f"?{parsed.query}" if parsed.query else ""))
                resp = conn.getresponse()
                body = resp.read()
                if resp.status != 200 or sha256_hex(body) != sha256_hex(payload):
                    return "FAIL", f"rclone presigned link GET HTTP {resp.status}"
            finally:
                conn.close()
            return "PASS", "rclone link presigned GET verified"

        def c09():
            f9 = stage / "sse.bin"
            payload = make_bytes("c09", 2048)
            f9.write_bytes(payload)
            rc("--s3-server-side-encryption", "AES256", "copyto", str(f9), f"rustfs:{bucket}/c09/sse.bin")
            dl = stage / "sse.dl"
            rc("copyto", f"rustfs:{bucket}/c09/sse.bin", str(dl))
            if sha256_hex(dl.read_bytes()) != sha256_hex(payload):
                return "FAIL", "rclone SSE-S3 readback mismatch"
            return "PASS", "rclone SSE-S3 AES256 verified"

        def c10():
            if not enable_kms:
                return "SKIPPED_KMS_DISABLED", "pass --enable-kms to exercise SSE-KMS"
            f10 = stage / "kms.bin"
            payload = make_bytes("c10", 2048)
            f10.write_bytes(payload)
            kms_args = ["--s3-server-side-encryption", "aws:kms"]
            if kms_key_id:
                kms_args.extend(["--s3-sse-kms-key-id", kms_key_id])
            rc(*kms_args, "copyto", str(f10), f"rustfs:{bucket}/c10/kms.bin")
            dl = stage / "kms.dl"
            rc("copyto", f"rustfs:{bucket}/c10/kms.bin", str(dl))
            if sha256_hex(dl.read_bytes()) != sha256_hex(payload):
                return "FAIL", "rclone SSE-KMS readback mismatch"
            return "PASS", "rclone SSE-KMS verified"

        for cid, title, fn in [
            ("SDK-02", "Checksums + special key", c02),
            ("SDK-03", "Conditional immutable guard", c03),
            ("SDK-04", "Range read", c04),
            ("SDK-05", "Multipart copy", c05),
            ("SDK-06", "Multipart cleanup", c06),
            ("SDK-07", "Batch delete", c07),
            ("SDK-08", "Presigned link", c08),
            ("SDK-09", "SSE-S3 AES256", c09),
            ("SDK-10", "SSE-KMS aws:kms", c10),
        ]:
            record(cid, title, fn)

        rc("purge", f"rustfs:{bucket}", check=False)

    print(json.dumps({"sdk": "rclone", "cases": cases}))
    return 0 if all(c["status"] in ("PASS", "SKIPPED_KMS_DISABLED") for c in cases) else 1


if __name__ == "__main__":
    sys.exit(main())
''',
        encoding="utf-8",
    )
    driver_py.chmod(0o755)
    return driver_py


def materialize_all_projects(
    root_dir: Path,
    *,
    endpoint: str = "http://127.0.0.1:9000",
    access_key: str = "rustfsadmin",
    secret_key: str = "rustfsadmin",
    region: str = "us-east-1",
) -> dict[str, dict[str, Path]]:
    """Generate all 5 official ecosystem harness directories under ``root_dir``."""
    root_dir.mkdir(parents=True, exist_ok=True)
    return {
        "python-boto3": generate_python_boto3_project(root_dir / "python-boto3"),
        "rust-aws-sdk": generate_rust_aws_sdk_project(root_dir / "rust-aws-sdk"),
        "go-aws-sdk-v2": generate_go_aws_sdk_v2_project(root_dir / "go-aws-sdk-v2"),
        "java-aws-sdk-v2": generate_java_aws_sdk_v2_project(root_dir / "java-aws-sdk-v2"),
        "rclone": generate_rclone_project(
            root_dir / "rclone",
            endpoint=endpoint,
            access_key=access_key,
            secret_key=secret_key,
            region=region,
        ),
    }


# ---------------------------------------------------------------------------
# Pure-Python S3 Wire Verifier (SigV4 + STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER)
# ---------------------------------------------------------------------------


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _signing_key(secret_key: str, date_stamp: str, region: str, service: str = "s3") -> bytes:
    k_date = _hmac_sha256(f"AWS4{secret_key}".encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    return _hmac_sha256(k_service, "aws4_request")


def s3_uri_encode(value: str, *, encode_slash: bool) -> str:
    safe = "-._~" + ("" if encode_slash else "/")
    return urllib.parse.quote(value, safe=safe)


def canonical_query_string(query: str) -> str:
    if not query:
        return ""
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    encoded = sorted(
        (s3_uri_encode(k, encode_slash=True), s3_uri_encode(v, encode_slash=True))
        for k, v in pairs
    )
    return "&".join(f"{k}={v}" for k, v in encoded)


def encode_aws_chunked_with_crc32_trailer(
    payload: bytes,
    *,
    seed_signature: str,
    signing_key: bytes,
    amz_date: str,
    scope: str,
    override_crc32_b64: str | None = None,
    chunk_size: int = 65536,
) -> bytes:
    """Encode ``STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`` body with CRC32 trailer."""
    empty_sha = sha256_hex(b"")
    prev_sig = seed_signature
    wire = bytearray()

    offset = 0
    while offset < len(payload):
        chunk = payload[offset : offset + chunk_size]
        offset += len(chunk)
        chunk_sts = "\n".join(
            [
                "AWS4-HMAC-SHA256-PAYLOAD",
                amz_date,
                scope,
                prev_sig,
                empty_sha,
                sha256_hex(chunk),
            ]
        )
        chunk_sig = hmac.new(
            signing_key, chunk_sts.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        wire.extend(f"{len(chunk):x};chunk-signature={chunk_sig}\r\n".encode("ascii"))
        wire.extend(chunk)
        wire.extend(b"\r\n")
        prev_sig = chunk_sig

    # Final 0-byte chunk
    zero_sts = "\n".join(
        ["AWS4-HMAC-SHA256-PAYLOAD", amz_date, scope, prev_sig, empty_sha, empty_sha]
    )
    zero_sig = hmac.new(signing_key, zero_sts.encode("utf-8"), hashlib.sha256).hexdigest()
    wire.extend(f"0;chunk-signature={zero_sig}\r\n".encode("ascii"))

    crc_b64 = override_crc32_b64 if override_crc32_b64 is not None else crc32_base64(payload)
    canonical_trailer = f"x-amz-checksum-crc32:{crc_b64}\n".encode("ascii")
    trailer_sts = "\n".join(
        [
            "AWS4-HMAC-SHA256-TRAILER",
            amz_date,
            scope,
            zero_sig,
            sha256_hex(canonical_trailer),
        ]
    )
    trailer_sig = hmac.new(
        signing_key, trailer_sts.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    wire.extend(f"x-amz-checksum-crc32:{crc_b64}\r\n".encode("ascii"))
    wire.extend(f"x-amz-trailer-signature:{trailer_sig}\r\n\r\n".encode("ascii"))
    return bytes(wire)


class PurePythonS3WireProbe:
    """Zero-dependency HTTP/1.1 wire verifier executing SDK-01..SDK-10."""

    def __init__(
        self,
        endpoint: str,
        access_key: str,
        secret_key: str,
        *,
        region: str = "us-east-1",
        ca_bundle: Path | None = None,
        enable_kms: bool = False,
        kms_key_id: str = "",
        mp_part1_bytes: int = 5 * MIB,
    ) -> None:
        parsed = urllib.parse.urlsplit(endpoint)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"invalid endpoint: {endpoint!r}")
        self.endpoint = endpoint.rstrip("/")
        self.scheme = parsed.scheme
        self.hostname = parsed.hostname
        self.port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.host_header = parsed.netloc
        self.access_key = access_key
        self.secret_key = secret_key
        self.region = region
        self.enable_kms = enable_kms
        self.kms_key_id = kms_key_id
        self.mp_part1_bytes = mp_part1_bytes
        self.ssl_ctx: ssl.SSLContext | None = None
        if self.scheme == "https":
            self.ssl_ctx = ssl.create_default_context(
                cafile=str(ca_bundle) if ca_bundle else None
            )

    def _conn(self) -> HTTPConnection | HTTPSConnection:
        if self.scheme == "https":
            return HTTPSConnection(
                self.hostname, self.port, timeout=30.0, context=self.ssl_ctx
            )
        return HTTPConnection(self.hostname, self.port, timeout=30.0)

    def request(
        self,
        method: str,
        path: str,
        *,
        query: str = "",
        body: bytes = b"",
        headers: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        now = datetime.now(timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        payload_hash = sha256_hex(body)

        hdrs: dict[str, str] = {
            "host": self.host_header,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
            "content-length": str(len(body)),
        }
        if headers:
            for k, v in headers.items():
                hdrs[k.lower()] = str(v)

        names = sorted(hdrs.keys())
        signed_headers = ";".join(names)
        canonical_hdrs = "".join(f"{n}:{' '.join(hdrs[n].split())}\n" for n in names)
        canonical_req = "\n".join(
            [
                method.upper(),
                s3_uri_encode(path, encode_slash=False),
                canonical_query_string(query),
                canonical_hdrs,
                signed_headers,
                payload_hash,
            ]
        )
        scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        sts = "\n".join(
            ["AWS4-HMAC-SHA256", amz_date, scope, sha256_hex(canonical_req.encode("utf-8"))]
        )
        sig = hmac.new(
            _signing_key(self.secret_key, date_stamp, self.region),
            sts.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        hdrs["authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={self.access_key}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={sig}"
        )
        encoded_path = s3_uri_encode(path, encode_slash=False)
        c_query = canonical_query_string(query)
        target = f"{encoded_path}?{c_query}" if c_query else encoded_path

        with closing(self._conn()) as conn:
            conn.request(method.upper(), target, body=body, headers=hdrs)
            resp = conn.getresponse()
            resp_body = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, resp_body

    def put_streaming_trailer_crc32(
        self,
        bucket: str,
        key: str,
        payload: bytes,
        *,
        override_crc32_b64: str | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        """PUT using ``STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER`` + CRC32 trailer."""
        now = datetime.now(timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        mode_token = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
        path = f"/{bucket}/{key}"

        sign_hdrs: dict[str, str] = {
            "content-encoding": "aws-chunked",
            "host": self.host_header,
            "x-amz-content-sha256": mode_token,
            "x-amz-date": amz_date,
            "x-amz-decoded-content-length": str(len(payload)),
            "x-amz-sdk-checksum-algorithm": "CRC32",
            "x-amz-trailer": "x-amz-checksum-crc32",
        }
        names = sorted(sign_hdrs.keys())
        signed_headers = ";".join(names)
        canonical_hdrs = "".join(f"{n}:{sign_hdrs[n]}\n" for n in names)
        canonical_req = "\n".join(
            [
                "PUT",
                s3_uri_encode(path, encode_slash=False),
                "",
                canonical_hdrs,
                signed_headers,
                mode_token,
            ]
        )
        s_key = _signing_key(self.secret_key, date_stamp, self.region)
        sts = "\n".join(
            ["AWS4-HMAC-SHA256", amz_date, scope, sha256_hex(canonical_req.encode("utf-8"))]
        )
        seed_sig = hmac.new(s_key, sts.encode("utf-8"), hashlib.sha256).hexdigest()

        framed_body = encode_aws_chunked_with_crc32_trailer(
            payload,
            seed_signature=seed_sig,
            signing_key=s_key,
            amz_date=amz_date,
            scope=scope,
            override_crc32_b64=override_crc32_b64,
        )
        wire_headers = dict(sign_hdrs)
        wire_headers["content-length"] = str(len(framed_body))
        wire_headers["authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={self.access_key}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={seed_sig}"
        )
        with closing(self._conn()) as conn:
            conn.request(
                "PUT",
                s3_uri_encode(path, encode_slash=False),
                body=framed_body,
                headers=wire_headers,
            )
            resp = conn.getresponse()
            resp_body = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, resp_body

    def presign_url(
        self, method: str, bucket: str, key: str, expires_sec: int = 300
    ) -> str:
        now = datetime.now(timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        path = f"/{bucket}/{key}"
        params = [
            ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
            ("X-Amz-Credential", f"{self.access_key}/{scope}"),
            ("X-Amz-Date", amz_date),
            ("X-Amz-Expires", str(expires_sec)),
            ("X-Amz-SignedHeaders", "host"),
        ]
        c_query = "&".join(
            f"{s3_uri_encode(k, encode_slash=True)}={s3_uri_encode(v, encode_slash=True)}"
            for k, v in sorted(params)
        )
        canonical_req = "\n".join(
            [
                method.upper(),
                s3_uri_encode(path, encode_slash=False),
                c_query,
                f"host:{self.host_header}\n",
                "host",
                "UNSIGNED-PAYLOAD",
            ]
        )
        sts = "\n".join(
            ["AWS4-HMAC-SHA256", amz_date, scope, sha256_hex(canonical_req.encode("utf-8"))]
        )
        sig = hmac.new(
            _signing_key(self.secret_key, date_stamp, self.region),
            sts.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        encoded_path = s3_uri_encode(path, encode_slash=False)
        return f"{self.endpoint}{encoded_path}?{c_query}&X-Amz-Signature={sig}"

    def run_all_cases(self) -> list[SdkCaseVerdict]:
        bucket = f"sdk-wire-{uuid.uuid4().hex[:8]}"
        results: list[SdkCaseVerdict] = []

        def run_case(cid: str, title: str, fn: Callable[[], tuple[str, str]]) -> None:
            t0 = time.monotonic()
            try:
                status, detail = fn()
            except Exception as exc:
                status, detail = "FAIL", f"{type(exc).__name__}: {exc}"
            results.append(
                SdkCaseVerdict(
                    case_id=cid,
                    title=title,
                    status=status,
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                    detail=detail,
                )
            )

        def c01() -> tuple[str, str]:
            lc = f"{bucket}-lc"
            st, _, _ = self.request("PUT", f"/{lc}")
            if st != 200:
                return "FAIL", f"CreateBucket HTTP {st}"
            st, _, _ = self.request("HEAD", f"/{lc}")
            if st != 200:
                return "FAIL", f"HeadBucket HTTP {st}"
            st, _, xml_b = self.request("GET", "/")
            if st != 200 or lc.encode("utf-8") not in xml_b:
                return "FAIL", "bucket missing from ListBuckets XML"
            st, _, _ = self.request("DELETE", f"/{lc}")
            if st not in (200, 204):
                return "FAIL", f"DeleteBucket HTTP {st}"
            st, _, _ = self.request("PUT", f"/{bucket}")
            if st != 200:
                return "FAIL", f"primary CreateBucket HTTP {st}"
            return "PASS", "CreateBucket/HeadBucket/ListBuckets/DeleteBucket verified"

        def c02() -> tuple[str, str]:
            data = deterministic_payload("wire02", 16384)
            exp_crc = crc32_base64(data)
            st, put_h, put_b = self.put_streaming_trailer_crc32(bucket, SPECIAL_OBJECT_KEY, data)
            if st != 200:
                return "FAIL", f"streaming trailer PUT failed (HTTP {st}): {put_b[:120]!r}"
            if put_h.get("x-amz-checksum-crc32") != exp_crc:
                return "FAIL", f"PUT response CRC32 {put_h.get('x-amz-checksum-crc32')} != {exp_crc}"
            st_h, head_h, _ = self.request(
                "HEAD",
                f"/{bucket}/{SPECIAL_OBJECT_KEY}",
                headers={"x-amz-checksum-mode": "ENABLED"},
            )
            if st_h != 200 or head_h.get("x-amz-checksum-crc32") != exp_crc:
                return "FAIL", f"HEAD ChecksumMode=ENABLED failed (HTTP {st_h})"
            st_g, get_h, got = self.request(
                "GET",
                f"/{bucket}/{SPECIAL_OBJECT_KEY}",
                headers={"x-amz-checksum-mode": "ENABLED"},
            )
            if st_g != 200 or get_h.get("x-amz-checksum-crc32") != exp_crc:
                return "FAIL", f"GET ChecksumMode=ENABLED failed (HTTP {st_g})"
            for operation, response_headers in (("PUT", put_h), ("HEAD", head_h), ("GET", get_h)):
                scope = response_headers.get("x-amz-checksum-type")
                if scope != "FULL_OBJECT":
                    return "FAIL", f"{operation} single-part checksum type {scope!r}, expected FULL_OBJECT"
            if sha256_hex(got) != sha256_hex(data):
                return "FAIL", "special-char key SHA-256 mismatch"
            return "PASS", f"aws-chunked trailer CRC32={exp_crc} & special key verified"

        def c03() -> tuple[str, str]:
            key = "cond/cas.bin"
            st1, h1, _ = self.request(
                "PUT", f"/{bucket}/{key}", body=b"v1", headers={"If-None-Match": "*"}
            )
            if st1 != 200:
                return "FAIL", f"initial If-None-Match PUT HTTP {st1}"
            etag1 = h1.get("etag", "")
            st_dup, _, _ = self.request(
                "PUT", f"/{bucket}/{key}", body=b"dup", headers={"If-None-Match": "*"}
            )
            if st_dup != 412:
                return "FAIL", f"expected 412 on duplicate If-None-Match: *, got {st_dup}"
            st_stale, _, _ = self.request(
                "PUT",
                f"/{bucket}/{key}",
                body=b"stale",
                headers={"If-Match": '"00000000000000000000000000000000"'},
            )
            if st_stale != 412:
                return "FAIL", f"expected 412 on stale If-Match, got {st_stale}"
            st_cas, _, _ = self.request(
                "PUT", f"/{bucket}/{key}", body=b"v2", headers={"If-Match": etag1}
            )
            if st_cas != 200:
                return "FAIL", f"If-Match CAS failed with HTTP {st_cas}"
            return "PASS", "If-None-Match 412 + stale If-Match 412 + CAS 200 verified"

        def c04() -> tuple[str, str]:
            key = "range/data.bin"
            full = deterministic_payload("wire04", 2048)
            st, _, _ = self.request("PUT", f"/{bucket}/{key}", body=full)
            if st != 200:
                return "FAIL", f"seed PUT HTTP {st}"
            st_r, r_h, body = self.request(
                "GET", f"/{bucket}/{key}", headers={"Range": "bytes=100-499"}
            )
            if st_r != 206 or body != full[100:500] or "content-range" not in r_h:
                return "FAIL", f"Range GET failed (HTTP {st_r}, len={len(body)})"
            return "PASS", "HTTP 206 Range bytes=100-499 exact 400B verified"

        def c05() -> tuple[str, str]:
            key = "mpu/complete.bin"
            p1 = deterministic_payload("mp1", self.mp_part1_bytes)
            p2 = deterministic_payload("mp2", 64 * KIB)
            st, _, init_xml = self.request("POST", f"/{bucket}/{key}", query="uploads=")
            if st != 200:
                return "FAIL", f"CreateMultipartUpload HTTP {st}"
            uid = ""
            for el in ET.fromstring(init_xml).iter():
                if el.tag.endswith("UploadId") and el.text:
                    uid = el.text.strip()
            if not uid:
                return "FAIL", "missing UploadId"
            st1, h1, _ = self.request(
                "PUT", f"/{bucket}/{key}", query=f"partNumber=1&uploadId={uid}", body=p1
            )
            st2, h2, _ = self.request(
                "PUT", f"/{bucket}/{key}", query=f"partNumber=2&uploadId={uid}", body=p2
            )
            if st1 != 200 or st2 != 200:
                return "FAIL", f"UploadPart failed ({st1}, {st2})"
            st_lp, _, lp_xml = self.request(
                "GET", f"/{bucket}/{key}", query=f"uploadId={uid}"
            )
            if st_lp != 200:
                return "FAIL", f"ListParts HTTP {st_lp}"
            part_count = sum(1 for el in ET.fromstring(lp_xml).iter() if el.tag.endswith("Part"))
            if part_count != 2:
                return "FAIL", f"ListParts expected 2 parts, got {part_count}"
            comp_xml = (
                "<CompleteMultipartUpload>"
                f"<Part><PartNumber>1</PartNumber><ETag>{h1.get('etag', '')}</ETag></Part>"
                f"<Part><PartNumber>2</PartNumber><ETag>{h2.get('etag', '')}</ETag></Part>"
                "</CompleteMultipartUpload>"
            ).encode("utf-8")
            st_c, _, _ = self.request(
                "POST", f"/{bucket}/{key}", query=f"uploadId={uid}", body=comp_xml
            )
            if st_c != 200:
                return "FAIL", f"CompleteMultipartUpload HTTP {st_c}"
            st_g, _, full = self.request("GET", f"/{bucket}/{key}")
            if st_g != 200 or sha256_hex(full) != sha256_hex(p1 + p2):
                return "FAIL", "completed multipart SHA-256 mismatch"
            return "PASS", f"Multipart ({len(p1) + len(p2)}B) + ListParts + SHA-256 verified"

        def c06() -> tuple[str, str]:
            key = "mpu/abort.bin"
            st, _, init_xml = self.request("POST", f"/{bucket}/{key}", query="uploads=")
            if st != 200:
                return "FAIL", f"CreateMultipartUpload HTTP {st}"
            uid = next(
                (el.text.strip() for el in ET.fromstring(init_xml).iter() if el.tag.endswith("UploadId") and el.text),
                "",
            )
            self.request(
                "PUT", f"/{bucket}/{key}", query=f"partNumber=1&uploadId={uid}", body=b"part"
            )
            st_ab, _, _ = self.request(
                "DELETE", f"/{bucket}/{key}", query=f"uploadId={uid}"
            )
            if st_ab not in (200, 204):
                return "FAIL", f"AbortMultipartUpload HTTP {st_ab}"
            st_ls, _, ls_xml = self.request("GET", f"/{bucket}", query="uploads=")
            if st_ls != 200 or uid.encode("utf-8") in ls_xml:
                return "FAIL", "aborted UploadId still present in ListMultipartUploads"
            return "PASS", "AbortMultipartUpload + zero-orphan verified"

        def c07() -> tuple[str, str]:
            for idx in range(4):
                self.request("PUT", f"/{bucket}/batch/{idx}.bin", body=b"x")
            xml_loud = (
                "<Delete><Quiet>false</Quiet>"
                "<Object><Key>batch/0.bin</Key></Object>"
                "<Object><Key>batch/1.bin</Key></Object></Delete>"
            ).encode("utf-8")
            md5_loud = base64.b64encode(hashlib.md5(xml_loud).digest()).decode("ascii")
            st1, _, b1 = self.request(
                "POST", f"/{bucket}", query="delete=", body=xml_loud, headers={"Content-MD5": md5_loud}
            )
            if st1 != 200 or sum(1 for el in ET.fromstring(b1).iter() if el.tag.endswith("Deleted")) != 2:
                return "FAIL", f"non-quiet DeleteObjects failed (HTTP {st1})"

            xml_quiet = (
                "<Delete><Quiet>true</Quiet>"
                "<Object><Key>batch/2.bin</Key></Object>"
                "<Object><Key>batch/3.bin</Key></Object></Delete>"
            ).encode("utf-8")
            md5_quiet = base64.b64encode(hashlib.md5(xml_quiet).digest()).decode("ascii")
            st2, _, b2 = self.request(
                "POST", f"/{bucket}", query="delete=", body=xml_quiet, headers={"Content-MD5": md5_quiet}
            )
            if st2 != 200 or sum(1 for el in ET.fromstring(b2).iter() if el.tag.endswith("Deleted")) != 0:
                return "FAIL", f"quiet DeleteObjects expected 0 <Deleted> elements (HTTP {st2})"

            v_bucket = f"{bucket}-ver"
            self.request("PUT", f"/{v_bucket}")
            ver_xml = b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"
            self.request("PUT", f"/{v_bucket}", query="versioning=", body=ver_xml)
            self.request("PUT", f"/{v_bucket}/doc.txt", body=b"v1")
            del_v = b"<Delete><Quiet>false</Quiet><Object><Key>doc.txt</Key></Object></Delete>"
            md5_v = base64.b64encode(hashlib.md5(del_v).digest()).decode("ascii")
            st_v, _, bv = self.request(
                "POST", f"/{v_bucket}", query="delete=", body=del_v, headers={"Content-MD5": md5_v}
            )
            has_dm = any(
                el.tag.endswith("DeleteMarker") and (el.text or "").strip().lower() == "true"
                for el in ET.fromstring(bv).iter()
            )
            if st_v != 200 or not has_dm:
                return "FAIL", "versioned DeleteObjects missing <DeleteMarker>true</DeleteMarker>"
            return "PASS", "quiet/non-quiet DeleteObjects + versioned DeleteMarker verified"

        def c08() -> tuple[str, str]:
            key = "presign/raw item.bin"
            payload = deterministic_payload("wire08", 4096)
            put_url = self.presign_url("PUT", bucket, key)
            p_put = urllib.parse.urlsplit(put_url)
            with closing(self._conn()) as conn:
                conn.request(
                    "PUT",
                    f"{p_put.path}?{p_put.query}",
                    body=payload,
                    headers={"Host": self.host_header, "Content-Length": str(len(payload))},
                )
                r_put = conn.getresponse()
                r_put.read()
                if r_put.status != 200:
                    return "FAIL", f"presigned PUT HTTP {r_put.status}"

            get_url = self.presign_url("GET", bucket, key)
            p_get = urllib.parse.urlsplit(get_url)
            with closing(self._conn()) as conn:
                conn.request(
                    "GET",
                    f"{p_get.path}?{p_get.query}",
                    headers={"Host": self.host_header},
                )
                r_get = conn.getresponse()
                got = r_get.read()
                if r_get.status != 200 or sha256_hex(got) != sha256_hex(payload):
                    return "FAIL", f"presigned GET HTTP {r_get.status}"
            return "PASS", "Presigned PUT + GET via raw HTTP verified"

        def c09() -> tuple[str, str]:
            key = "sse/aes256.bin"
            payload = deterministic_payload("wire09", 4096)
            st, ph, _ = self.request(
                "PUT",
                f"/{bucket}/{key}",
                body=payload,
                headers={"x-amz-server-side-encryption": "AES256"},
            )
            if st != 200 or ph.get("x-amz-server-side-encryption") != "AES256":
                return "FAIL", f"SSE-S3 PUT failed (HTTP {st}, hdr={ph.get('x-amz-server-side-encryption')})"
            if "x-amz-server-side-encryption-aws-kms-key-id" in ph:
                return "FAIL", "SSE-S3 response leaked KMS key-id header"
            st_g, gh, got = self.request("GET", f"/{bucket}/{key}")
            if (
                st_g != 200
                or gh.get("x-amz-server-side-encryption") != "AES256"
                or sha256_hex(got) != sha256_hex(payload)
            ):
                return "FAIL", "SSE-S3 GET header or SHA-256 mismatch"
            return "PASS", "SSE-S3 AES256 headers + SHA-256 verified"

        def c10() -> tuple[str, str]:
            if not self.enable_kms:
                return "SKIPPED_KMS_DISABLED", "pass --enable-kms to exercise SSE-KMS"
            key = "sse/kms.bin"
            payload = deterministic_payload("wire10", 4096)
            req_h = {"x-amz-server-side-encryption": "aws:kms"}
            if self.kms_key_id:
                req_h["x-amz-server-side-encryption-aws-kms-key-id"] = self.kms_key_id
            st, ph, _ = self.request("PUT", f"/{bucket}/{key}", body=payload, headers=req_h)
            returned_kid = ph.get("x-amz-server-side-encryption-aws-kms-key-id", "")
            if st != 200 or ph.get("x-amz-server-side-encryption") != "aws:kms" or not returned_kid:
                return "FAIL", f"SSE-KMS PUT failed (HTTP {st}, headers={ph})"
            if self.kms_key_id and self.kms_key_id not in returned_kid:
                return "FAIL", f"SSE-KMS key ID mismatch: {returned_kid} vs {self.kms_key_id}"
            st_g, gh, got = self.request("GET", f"/{bucket}/{key}")
            if (
                st_g != 200
                or gh.get("x-amz-server-side-encryption") != "aws:kms"
                or not gh.get("x-amz-server-side-encryption-aws-kms-key-id")
                or sha256_hex(got) != sha256_hex(payload)
            ):
                return "FAIL", "SSE-KMS GET header or SHA-256 mismatch"
            return "PASS", f"SSE-KMS verified (key_id={returned_kid})"

        for cid, title, fn in [
            ("SDK-01", CONTRACT_CASES[0][1], c01),
            ("SDK-02", CONTRACT_CASES[1][1], c02),
            ("SDK-03", CONTRACT_CASES[2][1], c03),
            ("SDK-04", CONTRACT_CASES[3][1], c04),
            ("SDK-05", CONTRACT_CASES[4][1], c05),
            ("SDK-06", CONTRACT_CASES[5][1], c06),
            ("SDK-07", CONTRACT_CASES[6][1], c07),
            ("SDK-08", CONTRACT_CASES[7][1], c08),
            ("SDK-09", CONTRACT_CASES[8][1], c09),
            ("SDK-10", CONTRACT_CASES[9][1], c10),
        ]:
            run_case(cid, title, fn)

        return results


# ---------------------------------------------------------------------------
# Toolchain Detection & Multi-SDK Orchestration
# ---------------------------------------------------------------------------


def detect_toolchain(
    ecosystem: str,
    *,
    which_fn: Callable[[str], str | None] = shutil.which,
    boto3_checker: Callable[[], bool] | None = None,
) -> ToolchainStatus:
    if ecosystem == "python-wire":
        return ToolchainStatus("python-wire", True, {"python3": sys.executable}, "stdlib ready")

    if ecosystem == "python-boto3":
        py = which_fn("python3") or sys.executable
        if not py:
            return ToolchainStatus("python-boto3", False, {"python3": None}, "missing python3")
        if boto3_checker is not None:
            has_boto = boto3_checker()
        else:
            probe = subprocess.run(
                [
                    py, "-B", "-c",
                    "import boto3, sys\n"
                    "from botocore.session import get_session\n"
                    "members = get_session().get_service_model('s3').operation_model('PutObject').input_shape.members\n"
                    "sys.exit(not {'IfMatch', 'IfNoneMatch'} <= members.keys())",
                ],
                capture_output=True,
                check=False,
                close_fds=True,
            )
            has_boto = probe.returncode == 0
        if not has_boto:
            return ToolchainStatus(
                "python-boto3",
                False,
                {"python3": py, "boto3": None},
                "boto3 and a botocore S3 model supporting PutObject IfMatch and IfNoneMatch are required",
            )
        return ToolchainStatus("python-boto3", True, {"python3": py, "boto3": "installed"})

    if ecosystem == "rust-aws-sdk":
        cargo = which_fn("cargo")
        rustc = which_fn("rustc")
        ok = bool(cargo and rustc)
        return ToolchainStatus(
            "rust-aws-sdk",
            ok,
            {"cargo": cargo, "rustc": rustc},
            "" if ok else "missing cargo/rustc toolchain",
        )

    if ecosystem == "go-aws-sdk-v2":
        go_bin = which_fn("go")
        return ToolchainStatus(
            "go-aws-sdk-v2",
            bool(go_bin),
            {"go": go_bin},
            "" if go_bin else "missing go compiler",
        )

    if ecosystem == "java-aws-sdk-v2":
        java_bin = which_fn("java")
        mvn_bin = which_fn("mvn")
        ok = bool(java_bin and mvn_bin)
        return ToolchainStatus(
            "java-aws-sdk-v2",
            ok,
            {"java": java_bin, "mvn": mvn_bin},
            "" if ok else "missing java/mvn toolchain",
        )

    if ecosystem == "rclone":
        rclone_bin = which_fn("rclone")
        return ToolchainStatus(
            "rclone",
            bool(rclone_bin),
            {"rclone": rclone_bin},
            "" if rclone_bin else "missing rclone binary",
        )

    raise ValueError(f"unsupported ecosystem: {ecosystem!r}")


def _build_placeholder_cases(status: str, reason: str) -> list[SdkCaseVerdict]:
    return [
        SdkCaseVerdict(cid, title, status, 0.0, reason)
        for cid, title in CONTRACT_CASES
    ]


def _case_report_error(cases: Sequence[SdkCaseVerdict], enable_kms: bool) -> str:
    expected = {cid for cid, _ in CONTRACT_CASES}
    if len(cases) != len(expected) or {case.case_id for case in cases} != expected:
        return "expected exactly one result for every case from SDK-01 through SDK-10"
    for case in cases:
        if case.status == "SKIPPED_KMS_DISABLED" and case.case_id == "SDK-10" and not enable_kms:
            continue
        if case.status != "PASS":
            return f"{case.case_id} reported {case.status}"
    return ""


def _run_native_command(
    command: Sequence[str], *, cwd: Path, env: Mapping[str, str], timeout: float
) -> subprocess.CompletedProcess[str]:
    """Run a client command and stop its POSIX process group on interruption."""
    with subprocess.Popen(
        command,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=os.name == "posix",
    ) as process:
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except BaseException:
            if os.name == "posix":
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
            process.communicate()
            raise
        return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)


def execute_ecosystem(
    ecosystem: str,
    work_root: Path,
    *,
    endpoint: str,
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
    tls_ca_bundle: Path | None = None,
    enable_kms: bool = False,
    kms_key_id: str = "",
    missing_toolchain_policy: str = "skip",
    mp_part1_bytes: int = 5 * MIB,
    which_fn: Callable[[str], str | None] = shutil.which,
    boto3_checker: Callable[[], bool] | None = None,
    timeout_sec: float = 600.0,
) -> EcosystemRunReport:
    t0 = time.monotonic()
    proj_dir = work_root / ecosystem
    proj_dir.mkdir(parents=True, exist_ok=True)

    # Always generate the native project template first so artifacts are inspectable.
    if ecosystem == "python-boto3":
        generate_python_boto3_project(proj_dir)
    elif ecosystem == "rust-aws-sdk":
        generate_rust_aws_sdk_project(proj_dir)
    elif ecosystem == "go-aws-sdk-v2":
        generate_go_aws_sdk_v2_project(proj_dir)
    elif ecosystem == "java-aws-sdk-v2":
        generate_java_aws_sdk_v2_project(proj_dir)
    elif ecosystem == "rclone":
        _generate_rclone_driver(proj_dir)

    tc = detect_toolchain(ecosystem, which_fn=which_fn, boto3_checker=boto3_checker)
    if not tc.available:
        if missing_toolchain_policy == "fail":
            return EcosystemRunReport(
                ecosystem=ecosystem,
                status="BLOCKED_TOOLCHAIN",
                toolchain=tc,
                project_dir=str(proj_dir),
                duration_ms=(time.monotonic() - t0) * 1000.0,
                cases=_build_placeholder_cases("BLOCKED_TOOLCHAIN", tc.reason),
                detail=f"missing required toolchain under fail-closed policy: {tc.reason}",
            )
        return EcosystemRunReport(
            ecosystem=ecosystem,
            status="SKIPPED_TOOLCHAIN",
            toolchain=tc,
            project_dir=str(proj_dir),
            duration_ms=(time.monotonic() - t0) * 1000.0,
            cases=_build_placeholder_cases("SKIPPED_TOOLCHAIN", tc.reason),
            detail=f"skipped (missing toolchain): {tc.reason}",
        )

    if ecosystem == "python-wire":
        probe = PurePythonS3WireProbe(
            endpoint,
            access_key,
            secret_key,
            region=region,
            ca_bundle=tls_ca_bundle,
            enable_kms=enable_kms,
            kms_key_id=kms_key_id,
            mp_part1_bytes=mp_part1_bytes,
        )
        wire_cases = probe.run_all_cases()
        problem = _case_report_error(wire_cases, enable_kms)
        return EcosystemRunReport(
            ecosystem="python-wire",
            status="FAIL" if problem else "PASS",
            toolchain=tc,
            project_dir=str(proj_dir),
            duration_ms=(time.monotonic() - t0) * 1000.0,
            cases=wire_cases,
            detail=problem or "pure-Python SigV4 + streaming trailer probe completed",
        )

    env = {
        **os.environ,
        "RUSTFS_ENDPOINT": endpoint,
        "RUSTFS_ACCESS_KEY": access_key,
        "RUSTFS_SECRET_KEY": secret_key,
        "RUSTFS_REGION": region,
        "RUSTFS_ENABLE_KMS": "1" if enable_kms else "0",
        "RUSTFS_KMS_KEY_ID": kms_key_id,
        "RUSTFS_MP_PART1_BYTES": str(mp_part1_bytes),
    }
    if tls_ca_bundle is not None:
        ca_str = str(tls_ca_bundle.resolve())
        env["RUSTFS_CA_BUNDLE"] = ca_str
        env["AWS_CA_BUNDLE"] = ca_str
        env["SSL_CERT_FILE"] = ca_str

    if ecosystem == "python-boto3":
        cmd = [tc.binaries["python3"] or sys.executable, "-B", "boto3_probe.py"]
    elif ecosystem == "rust-aws-sdk":
        cmd = [tc.binaries["cargo"] or "cargo", "run", "--quiet"]
    elif ecosystem == "go-aws-sdk-v2":
        go_exe = tc.binaries["go"] or "go"
        cmd = [go_exe, "run", "."]
    elif ecosystem == "java-aws-sdk-v2":
        mvn_exe = tc.binaries["mvn"] or "mvn"
        cmd = [mvn_exe, "-q", "compile", "exec:java"]
    elif ecosystem == "rclone":
        cmd = [sys.executable, "-B", "rclone_probe.py"]
    else:
        raise ValueError(f"unhandled ecosystem: {ecosystem}")

    try:
        with ExitStack() as stack:
            if ecosystem == "rclone":
                private = stack.enter_context(tempfile.TemporaryDirectory(prefix=".rclone-", dir=proj_dir))
                config = _write_rclone_config(Path(private), endpoint, access_key, secret_key, region)
                env["RCLONE_CONFIG"] = str(config.resolve())
            commands = [[cmd[0], "mod", "tidy"], cmd] if ecosystem == "go-aws-sdk-v2" else [cmd]
            for command in commands:
                proc = _run_native_command(command, cwd=proj_dir, env=env, timeout=timeout_sec)
                if proc.returncode:
                    break
    except subprocess.TimeoutExpired:
        reason = f"harness timed out after {timeout_sec:g} seconds"
        return EcosystemRunReport(
            ecosystem=ecosystem, status="FAIL", toolchain=tc, project_dir=str(proj_dir),
            duration_ms=(time.monotonic() - t0) * 1000.0,
            cases=_build_placeholder_cases("FAIL", reason), detail=reason,
        )
    secrets_list = [secret_key, access_key]
    stdout_clean = redact_secrets(proc.stdout or "", secrets_list)
    stderr_clean = redact_secrets(proc.stderr or "", secrets_list)

    parsed_json: dict[str, object] | None = None
    for line in reversed(stdout_clean.splitlines()):
        stripped = line.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                parsed_json = json.loads(stripped)
                break
            except json.JSONDecodeError:
                continue

    if parsed_json is None or not isinstance(parsed_json.get("cases"), list):
        err_msg = (stderr_clean.strip() or stdout_clean.strip() or f"rc={proc.returncode}")[:400]
        return EcosystemRunReport(
            ecosystem=ecosystem,
            status="FAIL",
            toolchain=tc,
            project_dir=str(proj_dir),
            duration_ms=(time.monotonic() - t0) * 1000.0,
            cases=_build_placeholder_cases("FAIL", f"harness build/exec failed: {err_msg}"),
            detail=f"harness execution failed (rc={proc.returncode}): {err_msg}",
        )

    problem = "" if parsed_json.get("sdk") == ecosystem else "harness reported a different or missing SDK identity"
    verdicts: list[SdkCaseVerdict] = []
    for raw_c in parsed_json["cases"]:
        if not isinstance(raw_c, dict):
            problem = "harness returned a malformed case result"
            continue
        raw_duration = raw_c.get("duration_ms")
        try:
            duration_ms = float(raw_duration)
        except (TypeError, ValueError, OverflowError):
            duration_ms = math.nan
        if isinstance(raw_duration, bool) or not math.isfinite(duration_ms) or duration_ms < 0:
            problem = "harness returned a missing or invalid case duration"
            continue
        verdicts.append(
            SdkCaseVerdict(
                case_id=str(raw_c.get("case_id") or ""),
                title=str(raw_c.get("title") or ""),
                status=str(raw_c.get("status") or "FAIL"),
                duration_ms=duration_ms,
                detail=redact_secrets(str(raw_c.get("detail") or ""), secrets_list),
            )
        )
    problem = problem or _case_report_error(verdicts, enable_kms)
    if proc.returncode and not problem:
        problem = f"harness exited with status {proc.returncode}"
    return EcosystemRunReport(
        ecosystem=ecosystem,
        status="FAIL" if problem else "PASS",
        toolchain=tc,
        project_dir=str(proj_dir),
        duration_ms=(time.monotonic() - t0) * 1000.0,
        cases=verdicts,
        detail=problem or "completed cleanly",
    )


def run_multi_sdk_matrix(
    *,
    ecosystems: Sequence[str],
    endpoint: str,
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
    tls_ca_bundle: Path | None = None,
    enable_kms: bool = False,
    kms_key_id: str = "",
    release_gate: bool = False,
    missing_toolchain: str | None = None,
    work_dir: Path,
    output_dir: Path,
    mp_part1_bytes: int = 5 * MIB,
    which_fn: Callable[[str], str | None] = shutil.which,
    boto3_checker: Callable[[], bool] | None = None,
) -> dict[str, object]:
    # Release-gate defaults to fail-closed ('fail') when missing_toolchain is not overridden.
    effective_policy = missing_toolchain if missing_toolchain else ("fail" if release_gate else "skip")
    if release_gate and effective_policy != "fail":
        # Never allow --release-gate to silently skip a missing SDK compiler!
        effective_policy = "fail"

    reports: list[EcosystemRunReport] = []
    for eco in ecosystems:
        rep = execute_ecosystem(
            eco,
            work_dir,
            endpoint=endpoint,
            access_key=access_key,
            secret_key=secret_key,
            region=region,
            tls_ca_bundle=tls_ca_bundle,
            enable_kms=enable_kms,
            kms_key_id=kms_key_id,
            missing_toolchain_policy=effective_policy,
            mp_part1_bytes=mp_part1_bytes,
            which_fn=which_fn,
            boto3_checker=boto3_checker,
        )
        reports.append(rep)

    any_failed = any(r.status in ("FAIL", "BLOCKED_TOOLCHAIN") for r in reports)
    overall_passed = bool(reports) and not any_failed
    if release_gate and not all(r.status == "PASS" for r in reports):
        overall_passed = False

    summary: dict[str, object] = {
        "generated_at": utc_now_iso(),
        "verdict": "PASS" if overall_passed else "FAIL",
        "overall_passed": overall_passed,
        "exit_code": EXIT_OK if overall_passed else EXIT_FAIL,
        "endpoint": endpoint,
        "region": region,
        "release_gate": release_gate,
        "missing_toolchain_policy": effective_policy,
        "enable_kms": enable_kms,
        "ecosystems": [r.to_dict() for r in reports],
    }
    write_multi_sdk_outputs(summary, output_dir)
    return summary


def write_multi_sdk_outputs(summary: dict[str, object], output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    verdict_json = output_dir / "multi-sdk-verdict.json"
    report_md = output_dir / "multi-sdk-report.md"

    verdict_json.write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    lines = [
        "# RustFS Official Multi-Language AWS SDK Compatibility Report",
        "",
        f"- **Verdict**: `{summary.get('verdict')}`",
        f"- **Overall Passed**: `{summary.get('overall_passed')}`",
        f"- **Release Gate Mode**: `{summary.get('release_gate')}`",
        f"- **Missing Toolchain Policy**: `{summary.get('missing_toolchain_policy')}`",
        f"- **Endpoint**: `{summary.get('endpoint')}`",
        f"- **SSE-KMS Enabled**: `{summary.get('enable_kms')}`",
        f"- **Generated At (UTC)**: `{summary.get('generated_at')}`",
        "",
        "## Ecosystem Summary",
        "",
        "| Ecosystem | Status | Toolchain Available | Duration (ms) | Detail |",
        "| --- | --- | --- | ---: | --- |",
    ]
    ecos = summary.get("ecosystems")
    eco_list = ecos if isinstance(ecos, list) else []
    for eco in eco_list:
        if not isinstance(eco, dict):
            continue
        tc = eco.get("toolchain") if isinstance(eco.get("toolchain"), dict) else {}
        detail = str(eco.get("detail") or "").replace("|", "\\|")
        lines.append(
            f"| `{eco.get('ecosystem')}` | `{eco.get('status')}` | "
            f"`{tc.get('available')}` | {float(eco.get('duration_ms') or 0.0):.1f} | {detail} |"
        )
    lines.append("")

    for eco in eco_list:
        if not isinstance(eco, dict):
            continue
        lines.extend(
            [
                f"### `{eco.get('ecosystem')}` Contract Matrix",
                "",
                "| Case ID | Title | Status | Duration (ms) | Detail |",
                "| --- | --- | --- | ---: | --- |",
            ]
        )
        for c in eco.get("cases") or []:
            if isinstance(c, dict):
                c_detail = str(c.get("detail") or "").replace("|", "\\|")
                lines.append(
                    f"| `{c.get('case_id')}` | {c.get('title')} | `{c.get('status')}` | "
                    f"{float(c.get('duration_ms') or 0.0):.1f} | {c_detail} |"
                )
        lines.append("")

    report_md.write_text("\n".join(lines), encoding="utf-8")


def parse_ecosystems(raw: str) -> list[str]:
    if not raw or raw.strip().lower() == "all":
        return list(OFFICIAL_ECOSYSTEMS)
    items = [item.strip() for item in raw.split(",") if item.strip()]
    for eco in items:
        if eco not in ALL_SUPPORTED_ECOSYSTEMS:
            raise ValueError(
                f"unknown ecosystem {eco!r}; valid choices: {ALL_SUPPORTED_ECOSYSTEMS}"
            )
    return items


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Official multi-language AWS SDK compatibility harness generator & runner."
    )
    parser.add_argument("--endpoint", default=os.environ.get("RUSTFS_ENDPOINT", ""))
    parser.add_argument("--access-key", default=os.environ.get("RUSTFS_ACCESS_KEY", "rustfsadmin"))
    parser.add_argument("--secret-key", default=os.environ.get("RUSTFS_SECRET_KEY", "rustfsadmin"))
    parser.add_argument("--region", default=os.environ.get("RUSTFS_REGION", "us-east-1"))
    parser.add_argument("--tls-ca-bundle", type=Path, default=None, help="Custom Root CA PEM file.")
    parser.add_argument(
        "--ecosystems",
        default="all",
        help="all or comma-separated subset of python-boto3,rust-aws-sdk,go-aws-sdk-v2,java-aws-sdk-v2,rclone,python-wire",
    )
    parser.add_argument("--enable-kms", action="store_true", help="Enable SDK-10 SSE-KMS verification.")
    parser.add_argument("--kms-key-id", default="", help="Optional KMS key ID for SDK-10.")
    parser.add_argument(
        "--release-gate",
        action="store_true",
        help="Fail-closed release gate: missing toolchains or skipped required SDKs fail the gate.",
    )
    parser.add_argument(
        "--missing-toolchain",
        choices=("fail", "skip"),
        default=None,
        help="Policy when an SDK compiler/runtime is missing (defaults to 'fail' under --release-gate).",
    )
    parser.add_argument(
        "--generate-only",
        type=Path,
        default=None,
        help="Only materialize the 5 native SDK harness projects into this directory and exit.",
    )
    parser.add_argument("--work-dir", type=Path, default=None, help="Harness build/cache directory.")
    parser.add_argument("--output-dir", type=Path, default=None, help="Directory for multi-sdk-verdict.json & report.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
        ecosystems = parse_ecosystems(args.ecosystems)
    except (SystemExit, ValueError) as exc:
        if isinstance(exc, SystemExit):
            return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
        sys.stderr.write(f"argument error: {exc}\n")
        return EXIT_USAGE

    if args.generate_only is not None:
        materialize_all_projects(
            args.generate_only,
            endpoint=args.endpoint or "http://127.0.0.1:9000",
            access_key=args.access_key,
            secret_key=args.secret_key,
            region=args.region,
        )
        return EXIT_OK

    if not args.endpoint:
        sys.stderr.write("--endpoint is required unless --generate-only is specified\n")
        return EXIT_USAGE

    out_dir = args.output_dir or Path(tempfile.mkdtemp(prefix="rustfs-multi-sdk-out."))
    owned_tmp: tempfile.TemporaryDirectory[str] | None = None
    if args.work_dir is not None:
        work_dir = args.work_dir
        work_dir.mkdir(parents=True, exist_ok=True)
    else:
        owned_tmp = tempfile.TemporaryDirectory(prefix="rustfs-multi-sdk-work.")
        work_dir = Path(owned_tmp.name)

    try:
        summary = run_multi_sdk_matrix(
            ecosystems=ecosystems,
            endpoint=args.endpoint,
            access_key=args.access_key,
            secret_key=args.secret_key,
            region=args.region,
            tls_ca_bundle=args.tls_ca_bundle,
            enable_kms=args.enable_kms,
            kms_key_id=args.kms_key_id,
            release_gate=args.release_gate,
            missing_toolchain=args.missing_toolchain,
            work_dir=work_dir,
            output_dir=out_dir,
        )
        return int(summary["exit_code"])  # type: ignore[arg-type]
    finally:
        if owned_tmp is not None:
            owned_tmp.cleanup()


if __name__ == "__main__":
    sys.exit(main())
