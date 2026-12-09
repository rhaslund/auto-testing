#!/usr/bin/env python3
"""Real-World S3 Ecosystem & Protocol Certification Runner (Gate 4).

Orchestrates real-world S3 ecosystem certification suites alongside built-in
zero-dependency Python 3.9+ stdlib protocol regression probes:

Built-in pure-stdlib probes (always runnable with zero external tools):
  1. ``iceberg-conditional-commit-race``: Apache Iceberg-style concurrent
     atomic metadata commit race verifying ``If-None-Match: *`` creation
     exclusivity and ``If-Match: <etag>`` compare-and-swap atomicity.
  2. ``multipart-checksum-regression-3434``: Single-part & Multipart
     ``x-amz-checksum-algorithm: SHA256`` / ``Content-MD5`` mismatch regression
     verifying ``400 BadDigest`` (never 200 or 5xx, issue ``#3434``).
  3. ``unsupported-subresource-501-3473``: Unsupported bucket subresources
     (``?torrent``, ``?accelerate``, ``?requestPayment``, ``?analytics``)
     verifying ``501 NotImplemented`` (issue ``#3473``).

External ecosystem certification adapters:
  4. ``ceph-s3-tests``: ``ceph/s3-tests`` functional suite via isolated ``s3tests.conf``.
  5. ``versitygw``: ``versitygw`` conditional-write & WORM Object Lock checks.
  6. ``opendal``: Apache OpenDAL S3 behavior test suite.
  7. ``rclone``: ``rclone`` S3 integration copy/check/purge verification.

Emits standardized ``schema_version: 1`` ``gate_4_protocol_ecosystem`` verdict
JSON consumable by ``scripts/release_gate/cert_gate.py``.
"""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.lib.s3_sigv4 import (  # noqa: E402
    CaseFailed,
    SigV4Client,
    deterministic_bytes,
    require_error,
    require_status,
    sha256_hex,
    unique_bucket,
    xml_find_text,
)

UTC = datetime.timezone.utc
SCHEMA_VERSION = 1
GATE_ID = "gate_4_protocol_ecosystem"
SUITE_NAME = "ecosystem-cert"

BUILTIN_SUITES: Tuple[str, ...] = (
    "iceberg-conditional-commit-race",
    "multipart-checksum-regression-3434",
    "unsupported-subresource-501-3473",
)
EXTERNAL_SUITES: Tuple[str, ...] = (
    "ceph-s3-tests",
    "versitygw",
    "opendal",
    "rclone",
)
ALL_SUITES: Tuple[str, ...] = BUILTIN_SUITES + EXTERNAL_SUITES

BAD_DIGEST_CODES: Tuple[str, ...] = (
    "BadDigest",
    "InvalidDigest",
    "InvalidRequest",
    "InvalidArgument",
    "XAmzContentSHA256Mismatch",
)
DEFAULT_UNSUPPORTED_SUBRESOURCES: Tuple[str, ...] = (
    "torrent",
    "accelerate",
    "requestPayment",
    "analytics",
)


def utc_now_iso() -> str:
    return datetime.datetime.now(UTC).isoformat()


def _md5_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.md5(data).digest()).decode("ascii")


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def _create_bucket(client: SigV4Client, bucket: str) -> None:
    resp = client.request("PUT", f"/{bucket}")
    require_status(resp, (200, 409), f"CreateBucket {bucket}")


def _cleanup_bucket(client: SigV4Client, bucket: str, keys: Sequence[str]) -> None:
    for key in keys:
        try:
            client.request("DELETE", f"/{bucket}/{key}")
        except Exception:
            pass
    try:
        client.request("DELETE", f"/{bucket}")
    except Exception:
        pass


def _complete_mpu_xml(parts: Sequence[Tuple[int, str, Optional[str]]]) -> bytes:
    items: List[str] = ["<CompleteMultipartUpload>"]
    for part_no, etag, sha256_b64 in parts:
        clean_etag = etag.strip().strip('"')
        items.append("<Part>")
        items.append(f"<PartNumber>{part_no}</PartNumber>")
        items.append(f"<ETag>&quot;{clean_etag}&quot;</ETag>")
        if sha256_b64:
            items.append(f"<ChecksumSHA256>{sha256_b64}</ChecksumSHA256>")
        items.append("</Part>")
    items.append("</CompleteMultipartUpload>")
    return "".join(items).encode("utf-8")


# ---------------------------------------------------------------------------
# Built-in Pure-Stdlib Regression Probes
# ---------------------------------------------------------------------------


def probe_iceberg_conditional_commit_race(
    client: SigV4Client,
    *,
    concurrency: int = 8,
) -> Dict[str, Any]:
    """Verify Apache Iceberg-style If-None-Match:* and If-Match CAS atomic commits."""
    workers = max(2, int(concurrency))
    bucket = unique_bucket("rustfs-iceberg-cas")
    key = "warehouse/db/tbl/metadata/v1.metadata.json"
    _create_bucket(client, bucket)

    try:
        # Phase 1: N concurrent writers race on If-None-Match: *
        barrier_p1 = threading.Barrier(workers)
        payloads_p1: Dict[int, bytes] = {}
        for wid in range(workers):
            doc = {
                "format-version": 2,
                "table-uuid": bucket,
                "snapshot-id": 1,
                "writer-id": wid,
                "manifest-list": f"s3://{bucket}/metadata/snap-1-w{wid}.avro",
            }
            payloads_p1[wid] = json.dumps(doc, sort_keys=True).encode("utf-8")

        def _race_create(wid: int) -> Tuple[int, int, Optional[str], Optional[str]]:
            barrier_p1.wait(timeout=10.0)
            resp = client.request(
                "PUT",
                f"/{bucket}/{key}",
                headers={"If-None-Match": "*", "Content-Type": "application/json"},
                body=payloads_p1[wid],
            )
            return wid, resp.status, resp.header("etag"), resp.error_code()

        p1_results: List[Tuple[int, int, Optional[str], Optional[str]]] = []
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(_race_create, wid) for wid in range(workers)]
            for fut in as_completed(futs):
                p1_results.append(fut.result())

        p1_winners = [r for r in p1_results if r[1] == 200]
        p1_conflicts = [r for r in p1_results if r[1] in (409, 412)]
        p1_other = [r for r in p1_results if r[1] not in (200, 409, 412)]
        if len(p1_winners) != 1 or len(p1_conflicts) != workers - 1 or p1_other:
            raise CaseFailed(
                f"If-None-Match:* race violated linearizable exclusivity: "
                f"winners={len(p1_winners)}, conflicts={len(p1_conflicts)}, unexpected={p1_other}"
            )

        winner_id, _, winning_etag, _ = p1_winners[0]
        get_p1 = client.request("GET", f"/{bucket}/{key}")
        require_status(get_p1, 200, "GET after If-None-Match:* winner")
        if get_p1.body != payloads_p1[winner_id]:
            raise CaseFailed(
                f"GET body after If-None-Match:* does not match winning writer {winner_id}"
            )
        effective_etag = winning_etag or get_p1.header("etag")
        if not effective_etag:
            raise CaseFailed("winning object missing ETag header for If-Match CAS test")

        # Negative check: stale/bogus If-Match MUST fail with 412 PreconditionFailed.
        stale_resp = client.request(
            "PUT",
            f"/{bucket}/{key}",
            headers={"If-Match": '"00000000000000000000000000000000"', "Content-Type": "application/json"},
            body=b'{"stale":true}',
        )
        require_status(stale_resp, (412, 409), "PUT with stale If-Match must be rejected")

        # Phase 2: N concurrent writers race on If-Match: <effective_etag>
        barrier_p2 = threading.Barrier(workers)
        payloads_p2: Dict[int, bytes] = {}
        for wid in range(workers):
            doc = {
                "format-version": 2,
                "table-uuid": bucket,
                "snapshot-id": 2,
                "parent-snapshot-id": 1,
                "writer-id": wid,
            }
            payloads_p2[wid] = json.dumps(doc, sort_keys=True).encode("utf-8")

        def _race_cas(wid: int) -> Tuple[int, int, Optional[str], Optional[str]]:
            barrier_p2.wait(timeout=10.0)
            resp = client.request(
                "PUT",
                f"/{bucket}/{key}",
                headers={"If-Match": effective_etag, "Content-Type": "application/json"},
                body=payloads_p2[wid],
            )
            return wid, resp.status, resp.header("etag"), resp.error_code()

        p2_results: List[Tuple[int, int, Optional[str], Optional[str]]] = []
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(_race_cas, wid) for wid in range(workers)]
            for fut in as_completed(futs):
                p2_results.append(fut.result())

        p2_winners = [r for r in p2_results if r[1] == 200]
        p2_conflicts = [r for r in p2_results if r[1] in (409, 412)]
        p2_other = [r for r in p2_results if r[1] not in (200, 409, 412)]
        if len(p2_winners) != 1 or len(p2_conflicts) != workers - 1 or p2_other:
            raise CaseFailed(
                f"If-Match CAS race violated exclusivity: "
                f"winners={len(p2_winners)}, conflicts={len(p2_conflicts)}, unexpected={p2_other}"
            )

        p2_winner_id = p2_winners[0][0]
        get_p2 = client.request("GET", f"/{bucket}/{key}")
        require_status(get_p2, 200, "GET after If-Match CAS winner")
        if get_p2.body != payloads_p2[p2_winner_id]:
            raise CaseFailed(
                f"GET body after If-Match CAS does not match winning writer {p2_winner_id}"
            )

        return {
            "bucket": bucket,
            "concurrency": workers,
            "if_none_match_winner": winner_id,
            "if_none_match_conflicts": len(p1_conflicts),
            "if_match_winner": p2_winner_id,
            "if_match_conflicts": len(p2_conflicts),
            "stale_if_match_status": stale_resp.status,
        }
    finally:
        _cleanup_bucket(client, bucket, [key])


def probe_multipart_checksum_3434(client: SigV4Client) -> Dict[str, Any]:
    """Verify single-part & multipart checksum mismatch returns 400 BadDigest (#3434)."""
    bucket = unique_bucket("rustfs-cksum-3434")
    _create_bucket(client, bucket)
    upload_id: Optional[str] = None
    keys_to_clean = ["single-bad-sha256.bin", "single-bad-md5.bin", "mpu-checksum.bin"]
    try:
        sample = deterministic_bytes("issue-3434-single", 4096)
        wrong_sha = _sha256_b64(b"corrupted-sha256-payload")
        wrong_md5 = _md5_b64(b"corrupted-md5-payload")

        # 1. Single-part PutObject with wrong x-amz-checksum-sha256
        r_sha = client.request(
            "PUT",
            f"/{bucket}/single-bad-sha256.bin",
            headers={
                "x-amz-checksum-algorithm": "SHA256",
                "x-amz-checksum-sha256": wrong_sha,
            },
            body=sample,
        )
        require_error(r_sha, (400,), BAD_DIGEST_CODES, "PutObject wrong x-amz-checksum-sha256 (#3434)")

        # 2. Single-part PutObject with wrong Content-MD5
        r_md5 = client.request(
            "PUT",
            f"/{bucket}/single-bad-md5.bin",
            headers={"Content-MD5": wrong_md5},
            body=sample,
        )
        require_error(r_md5, (400,), BAD_DIGEST_CODES, "PutObject wrong Content-MD5 (#3434)")

        # 3. Multipart upload checksum enforcement
        init_resp = client.request(
            "POST",
            f"/{bucket}/mpu-checksum.bin",
            query={"uploads": ""},
            headers={"x-amz-checksum-algorithm": "SHA256"},
        )
        require_status(init_resp, 200, "CreateMultipartUpload with SHA256 checksum")
        upload_id = xml_find_text(init_resp.xml(), "UploadId")
        if not upload_id:
            raise CaseFailed("CreateMultipartUpload missing UploadId")

        part_data = deterministic_bytes("issue-3434-part1", 8192)
        valid_part_sha = _sha256_b64(part_data)

        bad_part = client.request(
            "PUT",
            f"/{bucket}/mpu-checksum.bin",
            query={"partNumber": "1", "uploadId": upload_id},
            headers={"x-amz-checksum-sha256": wrong_sha},
            body=part_data,
        )
        require_error(bad_part, (400,), BAD_DIGEST_CODES, "UploadPart wrong x-amz-checksum-sha256 (#3434)")

        good_part = client.request(
            "PUT",
            f"/{bucket}/mpu-checksum.bin",
            query={"partNumber": "1", "uploadId": upload_id},
            headers={"x-amz-checksum-sha256": valid_part_sha},
            body=part_data,
        )
        require_status(good_part, 200, "UploadPart valid x-amz-checksum-sha256")
        part_etag = good_part.header("etag")
        if not part_etag:
            raise CaseFailed("UploadPart response missing ETag")

        # CompleteMultipartUpload with wrong composite checksum MUST fail 400 BadDigest (never 500)
        bad_comp = client.request(
            "POST",
            f"/{bucket}/mpu-checksum.bin",
            query={"uploadId": upload_id},
            headers={
                "Content-Type": "application/xml",
                "x-amz-checksum-sha256": wrong_sha + "-1",
            },
            body=_complete_mpu_xml([(1, part_etag, valid_part_sha)]),
        )
        if bad_comp.status >= 500:
            raise CaseFailed(f"CompleteMultipartUpload wrong checksum returned 5xx ({bad_comp.status})")
        require_error(bad_comp, (400,), BAD_DIGEST_CODES, "CompleteMultipartUpload wrong checksum (#3434)")

        # CompleteMultipartUpload with valid part checksum succeeds and GET matches SHA-256
        good_comp = client.request(
            "POST",
            f"/{bucket}/mpu-checksum.bin",
            query={"uploadId": upload_id},
            headers={"Content-Type": "application/xml"},
            body=_complete_mpu_xml([(1, part_etag, valid_part_sha)]),
        )
        require_status(good_comp, 200, "CompleteMultipartUpload valid checksum")
        upload_id = None

        get_resp = client.request("GET", f"/{bucket}/mpu-checksum.bin")
        require_status(get_resp, 200, "GET completed multipart object")
        if sha256_hex(get_resp.body) != sha256_hex(part_data):
            raise CaseFailed("GET payload SHA-256 mismatch after valid CompleteMultipartUpload")

        return {
            "bucket": bucket,
            "single_sha256_reject": {"status": r_sha.status, "code": r_sha.error_code()},
            "single_md5_reject": {"status": r_md5.status, "code": r_md5.error_code()},
            "upload_part_reject": {"status": bad_part.status, "code": bad_part.error_code()},
            "complete_mpu_reject": {"status": bad_comp.status, "code": bad_comp.error_code()},
            "valid_mpu_verified": True,
        }
    finally:
        if upload_id:
            try:
                client.request("DELETE", f"/{bucket}/mpu-checksum.bin", query={"uploadId": upload_id})
            except Exception:
                pass
        _cleanup_bucket(client, bucket, keys_to_clean)


def probe_unsupported_subresource_501_3473(
    client: SigV4Client,
    *,
    subresources: Sequence[str] = DEFAULT_UNSUPPORTED_SUBRESOURCES,
) -> Dict[str, Any]:
    """Verify unsupported bucket subresources return 501 NotImplemented (#3473)."""
    bucket = unique_bucket("rustfs-subres-3473")
    _create_bucket(client, bucket)
    observed: Dict[str, Dict[str, Any]] = {}
    try:
        for subres in subresources:
            resp = client.request("GET", f"/{bucket}", query={subres: ""})
            if resp.status == 200:
                raise CaseFailed(
                    f"GET /{bucket}?{subres} silently returned HTTP 200 instead of 501 NotImplemented (#3473)"
                )
            require_error(
                resp,
                (501,),
                ("NotImplemented",),
                f"GET /{bucket}?{subres} unsupported subresource (#3473)",
            )
            observed[subres] = {"status": resp.status, "code": resp.error_code()}
        return {"bucket": bucket, "checked_subresources": observed}
    finally:
        _cleanup_bucket(client, bucket, [])


# ---------------------------------------------------------------------------
# External Real-World Ecosystem Suite Adapters
# ---------------------------------------------------------------------------


def build_external_suite_plan(
    suite_id: str,
    *,
    endpoint: str,
    region: str,
    s3tests_dir: Optional[Path] = None,
    versitygw_bin: str = "versitygw",
    opendal_dir: Optional[Path] = None,
    rclone_bin: str = "rclone",
) -> Dict[str, Any]:
    """Describe command template and required tooling for an external ecosystem suite."""
    parsed = urllib.parse.urlsplit(endpoint)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    is_secure = parsed.scheme == "https"

    if suite_id == "ceph-s3-tests":
        target = str(s3tests_dir / "s3tests_boto3/functional") if s3tests_dir else "s3tests_boto3/functional"
        return {
            "id": "ceph-s3-tests",
            "name": "Ceph s3-tests S3 functional compatibility suite",
            "required_binary": "pytest",
            "required_dir": str(s3tests_dir) if s3tests_dir else None,
            "command": ["pytest", "-v", target],
            "config_template": {
                "host": host,
                "port": port,
                "is_secure": is_secure,
                "region": region,
            },
        }
    if suite_id == "versitygw":
        return {
            "id": "versitygw",
            "name": "versitygw conditional-write & WORM Object Lock certification suite",
            "required_binary": versitygw_bin,
            "required_dir": None,
            "command": [
                versitygw_bin,
                "test",
                "--endpoint",
                endpoint,
                "--region",
                region,
                "--suite",
                "conditional-writes,object-lock",
            ],
        }
    if suite_id == "opendal":
        return {
            "id": "opendal",
            "name": "Apache OpenDAL S3 service behavior test suite",
            "required_binary": "cargo",
            "required_dir": str(opendal_dir) if opendal_dir else None,
            "command": [
                "cargo",
                "test",
                "--package",
                "opendal",
                "--features",
                "services-s3",
                "--test",
                "behavior",
            ],
            "env_keys": [
                "OPENDAL_TEST",
                "OPENDAL_S3_ENDPOINT",
                "OPENDAL_S3_REGION",
                "OPENDAL_S3_BUCKET",
                "OPENDAL_S3_ACCESS_KEY_ID",
                "OPENDAL_S3_SECRET_ACCESS_KEY",
            ],
        }
    if suite_id == "rclone":
        return {
            "id": "rclone",
            "name": "rclone S3 integration copy/check/purge verification",
            "required_binary": rclone_bin,
            "required_dir": None,
            "command": [rclone_bin, "test", "info", "--all", "rustfs:"],
        }
    raise ValueError(f"unknown external ecosystem suite: {suite_id!r}")


def _run_external_suite(
    suite_id: str,
    *,
    endpoint: str,
    region: str,
    access_key: str,
    secret_key: str,
    output_dir: Path,
    s3tests_dir: Optional[Path],
    versitygw_bin: str,
    opendal_dir: Optional[Path],
    rclone_bin: str,
    which_resolver: Callable[[str], Optional[str]],
    command_exec: Callable[..., subprocess.CompletedProcess],
) -> Dict[str, Any]:
    plan = build_external_suite_plan(
        suite_id,
        endpoint=endpoint,
        region=region,
        s3tests_dir=s3tests_dir,
        versitygw_bin=versitygw_bin,
        opendal_dir=opendal_dir,
        rclone_bin=rclone_bin,
    )
    req_bin = plan["required_binary"]
    resolved_bin = which_resolver(req_bin)
    if not resolved_bin:
        return {
            "id": suite_id,
            "name": plan["name"],
            "status": "BLOCKED_CAPABILITY",
            "detail": f"required binary unavailable on PATH: {req_bin}",
        }
    if suite_id == "ceph-s3-tests" and (s3tests_dir is None or not s3tests_dir.is_dir()):
        return {
            "id": suite_id,
            "name": plan["name"],
            "status": "BLOCKED_CAPABILITY",
            "detail": "missing --s3tests-dir checkout for ceph/s3-tests",
        }
    if suite_id == "opendal" and (opendal_dir is None or not opendal_dir.is_dir()):
        return {
            "id": suite_id,
            "name": plan["name"],
            "status": "BLOCKED_CAPABILITY",
            "detail": "missing --opendal-dir checkout for Apache OpenDAL",
        }

    with tempfile.TemporaryDirectory(prefix=f"rustfs-eco-{suite_id}-") as tmp:
        tmp_path = Path(tmp)
        env = dict(os.environ)
        cmd: List[str]
        cwd: Optional[Path] = None

        if suite_id == "ceph-s3-tests":
            cfg = plan["config_template"]
            conf_path = tmp_path / "s3tests.conf"
            conf_body = (
                "[DEFAULT]\n"
                f"host = {cfg['host']}\n"
                f"port = {cfg['port']}\n"
                f"is_secure = {'true' if cfg['is_secure'] else 'false'}\n"
                "[fixtures]\n"
                "bucket prefix = rustfs-s3tests-{random}-\n"
                "[s3 main]\n"
                f"access_key = {access_key}\n"
                f"secret_key = {secret_key}\n"
                "user_id = rustfsadmin\n"
                "display_name = rustfsadmin\n"
                "email = rustfsadmin@example.com\n"
            )
            conf_path.write_text(conf_body, encoding="utf-8")
            conf_path.chmod(0o600)
            env["S3TEST_CONF"] = str(conf_path)
            cmd = [resolved_bin, "-v", str(s3tests_dir / "s3tests_boto3/functional")]
            cwd = s3tests_dir
        elif suite_id == "versitygw":
            env["AWS_ACCESS_KEY_ID"] = access_key
            env["AWS_SECRET_ACCESS_KEY"] = secret_key
            cmd = [resolved_bin, *plan["command"][1:]]
        elif suite_id == "opendal":
            env.update(
                {
                    "OPENDAL_TEST": "s3",
                    "OPENDAL_S3_ENDPOINT": endpoint,
                    "OPENDAL_S3_REGION": region,
                    "OPENDAL_S3_BUCKET": unique_bucket("rustfs-opendal"),
                    "OPENDAL_S3_ACCESS_KEY_ID": access_key,
                    "OPENDAL_S3_SECRET_ACCESS_KEY": secret_key,
                }
            )
            cmd = [resolved_bin, *plan["command"][1:]]
            cwd = opendal_dir
        else:  # rclone
            conf_path = tmp_path / "rclone.conf"
            conf_body = (
                "[rustfs]\n"
                "type = s3\n"
                "provider = Other\n"
                f"access_key_id = {access_key}\n"
                f"secret_access_key = {secret_key}\n"
                f"endpoint = {endpoint}\n"
                f"region = {region}\n"
                "force_path_style = true\n"
            )
            conf_path.write_text(conf_body, encoding="utf-8")
            conf_path.chmod(0o600)
            bucket = unique_bucket("rustfs-rclone")
            cmd = [resolved_bin, "--config", str(conf_path), "test", "info", f"rustfs:{bucket}"]

        log_path = output_dir / f"{suite_id}.log"

        def _decode_stream(raw: object) -> str:
            if raw is None:
                return ""
            if isinstance(raw, bytes):
                return raw.decode("utf-8", errors="replace")
            return str(raw)

        try:
            completed = command_exec(
                cmd,
                cwd=str(cwd) if cwd else None,
                env=env,
                capture_output=True,
                text=True,
                timeout=1800,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            partial_log = (
                f"[TIMEOUT after {exc.timeout}s]\n"
                + _decode_stream(exc.stdout)
                + "\n"
                + _decode_stream(exc.stderr)
            )
            log_path.write_text(partial_log, encoding="utf-8")
            return {
                "id": suite_id,
                "name": plan["name"],
                "status": "FAIL",
                "error_code": "TIMEOUT",
                "detail": f"{suite_id} timed out after {exc.timeout}s (see {log_path.name})",
                "log_path": str(log_path),
            }
        except OSError as exc:
            log_path.write_text(f"[OS_ERROR] {exc}\n", encoding="utf-8")
            return {
                "id": suite_id,
                "name": plan["name"],
                "status": "FAIL",
                "error_code": "OS_ERROR",
                "detail": f"{suite_id} failed to launch ({exc}; see {log_path.name})",
                "log_path": str(log_path),
            }

        log_path.write_text(
            _decode_stream(completed.stdout) + "\n" + _decode_stream(completed.stderr),
            encoding="utf-8",
        )
        passed = completed.returncode == 0
        return {
            "id": suite_id,
            "name": plan["name"],
            "status": "PASS" if passed else "FAIL",
            "detail": (
                f"{suite_id} passed (rc=0, log={log_path.name})"
                if passed
                else f"{suite_id} failed (rc={completed.returncode}, see {log_path.name})"
            ),
            "log_path": str(log_path),
        }


def render_markdown_report(verdict: Dict[str, Any]) -> str:
    lines = [
        f"# RustFS Gate 4 S3 Protocol & Ecosystem Certification Report — **{verdict['status']}**",
        "",
        f"- **Gate ID**: `{verdict['gate_id']}`",
        f"- **Mode**: `{verdict['mode']}`",
        f"- **Generated At (UTC)**: `{verdict['generated_at_utc']}`",
        f"- **Endpoint**: `{verdict.get('endpoint', '')}`",
        "",
        "## Certification Checks",
        "",
        "| Check ID | Name | Status | Detail |",
        "|---|---|---|---|",
    ]
    for chk in verdict.get("checks", []):
        detail = str(chk.get("detail", "")).replace("|", "\\|")
        lines.append(f"| `{chk['id']}` | {chk['name']} | **{chk['status']}** | {detail} |")
    if verdict.get("failure_reasons"):
        lines.extend(["", "## Failure Reasons", ""])
        for reason in verdict["failure_reasons"]:
            lines.append(f"- {reason}")
    lines.append("")
    return "\n".join(lines)


def execute_ecosystem_certification(
    *,
    suites: Sequence[str],
    endpoint: str,
    access_key: str,
    secret_key: str,
    output_dir: Path,
    region: str = "us-east-1",
    concurrency: int = 8,
    unsupported_subresources: Sequence[str] = DEFAULT_UNSUPPORTED_SUBRESOURCES,
    dry_run: bool = False,
    candidate_manifest: Optional[Dict[str, Any]] = None,
    s3tests_dir: Optional[Path] = None,
    versitygw_bin: str = "versitygw",
    opendal_dir: Optional[Path] = None,
    rclone_bin: str = "rclone",
    client: Optional[SigV4Client] = None,
    which_resolver: Optional[Callable[[str], Optional[str]]] = None,
    command_exec: Optional[Callable[..., subprocess.CompletedProcess]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Run or dry-run Gate 4 ecosystem & protocol certification suites."""
    output_dir.mkdir(parents=True, exist_ok=True)
    candidate_block = None
    if candidate_manifest:
        candidate_block = {
            k: candidate_manifest[k]
            for k in ("version", "source_sha", "package_sha256", "binary_sha256")
            if k in candidate_manifest
        }

    builtin_names = {
        "iceberg-conditional-commit-race": "Apache Iceberg-style If-None-Match:* & If-Match CAS atomic commit race",
        "multipart-checksum-regression-3434": "Single-part & Multipart SHA256/MD5 checksum BadDigest regression (#3434)",
        "unsupported-subresource-501-3473": "Unsupported bucket subresources 501 NotImplemented regression (#3473)",
    }

    plan_suites: Dict[str, Any] = {}
    for sid in suites:
        if sid in builtin_names:
            plan_suites[sid] = {"id": sid, "kind": "builtin", "name": builtin_names[sid]}
        else:
            plan_suites[sid] = {
                "kind": "external",
                **build_external_suite_plan(
                    sid,
                    endpoint=endpoint,
                    region=region,
                    s3tests_dir=s3tests_dir,
                    versitygw_bin=versitygw_bin,
                    opendal_dir=opendal_dir,
                    rclone_bin=rclone_bin,
                ),
            }

    plan_doc = {
        "schema_version": SCHEMA_VERSION,
        "gate_id": GATE_ID,
        "suite": SUITE_NAME,
        "generated_at_utc": utc_now_iso(),
        "endpoint": endpoint,
        "region": region,
        "selected_suites": list(suites),
        "suites": plan_suites,
    }
    plan_path = output_dir / "ecosystem-cert-plan.json"
    plan_path.write_text(json.dumps(plan_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if dry_run:
        checks = [
            {
                "id": sid,
                "name": plan_suites[sid]["name"],
                "status": "DRY_RUN",
                "detail": "certification plan generated without live requests",
            }
            for sid in suites
        ]
        verdict: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "gate_id": GATE_ID,
            "suite": SUITE_NAME,
            "mode": "dry-run",
            "dry_run": True,
            "status": "DRY_RUN",
            "overall_passed": False,
            "generated_at_utc": utc_now_iso(),
            "endpoint": endpoint,
            "candidate": candidate_block,
            "plan_path": str(plan_path),
            "summary": {"total": len(checks), "passed": 0, "failed": 0, "skipped": len(checks)},
            "checks": checks,
            "failure_reasons": [],
        }
        (output_dir / "ecosystem-cert-verdict.json").write_text(
            json.dumps(verdict, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (output_dir / "ecosystem-cert-report.md").write_text(
            render_markdown_report(verdict), encoding="utf-8"
        )
        return 0, verdict

    s3_client = client or SigV4Client(
        endpoint=endpoint, access_key=access_key, secret_key=secret_key, region=region
    )
    which = which_resolver or shutil.which
    exec_fn = command_exec or subprocess.run

    checks = []
    failure_reasons: List[str] = []
    for sid in suites:
        if sid in builtin_names:
            try:
                if sid == "iceberg-conditional-commit-race":
                    detail_data = probe_iceberg_conditional_commit_race(
                        s3_client, concurrency=concurrency
                    )
                elif sid == "multipart-checksum-regression-3434":
                    detail_data = probe_multipart_checksum_3434(s3_client)
                else:
                    detail_data = probe_unsupported_subresource_501_3473(
                        s3_client, subresources=unsupported_subresources
                    )
                res = {
                    "id": sid,
                    "name": builtin_names[sid],
                    "status": "PASS",
                    "detail": f"{sid} passed",
                    "metrics": detail_data,
                }
            except Exception as exc:
                res = {
                    "id": sid,
                    "name": builtin_names[sid],
                    "status": "FAIL",
                    "detail": str(exc),
                }
        else:
            res = _run_external_suite(
                sid,
                endpoint=endpoint,
                region=region,
                access_key=access_key,
                secret_key=secret_key,
                output_dir=output_dir,
                s3tests_dir=s3tests_dir,
                versitygw_bin=versitygw_bin,
                opendal_dir=opendal_dir,
                rclone_bin=rclone_bin,
                which_resolver=which,
                command_exec=exec_fn,
            )
        checks.append(res)
        if res["status"] != "PASS":
            failure_reasons.append(f"{sid}: {res['detail']}")

    passed_count = sum(1 for c in checks if c["status"] == "PASS")
    failed_count = len(checks) - passed_count
    overall_passed = failed_count == 0 and len(checks) > 0
    verdict = {
        "schema_version": SCHEMA_VERSION,
        "gate_id": GATE_ID,
        "suite": SUITE_NAME,
        "mode": "live",
        "dry_run": False,
        "status": "PASS" if overall_passed else "FAIL",
        "overall_passed": overall_passed,
        "generated_at_utc": utc_now_iso(),
        "endpoint": endpoint,
        "candidate": candidate_block,
        "plan_path": str(plan_path),
        "summary": {
            "total": len(checks),
            "passed": passed_count,
            "failed": failed_count,
            "skipped": 0,
        },
        "checks": checks,
        "failure_reasons": failure_reasons,
    }
    (output_dir / "ecosystem-cert-verdict.json").write_text(
        json.dumps(verdict, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (output_dir / "ecosystem-cert-report.md").write_text(
        render_markdown_report(verdict), encoding="utf-8"
    )
    return (0 if overall_passed else 1), verdict


def _parse_suites(raw_items: Sequence[str]) -> List[str]:
    selected: List[str] = []
    for raw in raw_items:
        for tok in raw.split(","):
            item = tok.strip().lower()
            if item:
                selected.append(item)
    if not selected or selected == ["builtin"]:
        return list(BUILTIN_SUITES)
    if "all" in selected:
        return list(ALL_SUITES)
    expanded: List[str] = []
    for item in selected:
        if item == "builtin":
            expanded.extend(BUILTIN_SUITES)
        elif item == "external":
            expanded.extend(EXTERNAL_SUITES)
        elif item in ALL_SUITES:
            expanded.append(item)
        else:
            raise ValueError(
                f"unknown ecosystem suite {item!r}; expected builtin, external, all, or subset of {', '.join(ALL_SUITES)}"
            )
    return list(dict.fromkeys(expanded))


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="RustFS Gate 4 Real-World S3 Ecosystem & Protocol Certification Runner"
    )
    p.add_argument("--endpoint", default=os.environ.get("RUSTFS_ENDPOINT", "http://127.0.0.1:9000"))
    p.add_argument("--region", default=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"))
    p.add_argument("--candidate-manifest", type=Path, default=None)
    p.add_argument("--output-dir", type=Path, required=True)
    p.add_argument(
        "--suite",
        action="append",
        default=[],
        help="Suite(s) to run: builtin (default), external, all, or specific suite IDs",
    )
    p.add_argument("--concurrency", type=int, default=8, help="Concurrent writers for Iceberg CAS race")
    p.add_argument(
        "--unsupported-subresources",
        default=",".join(DEFAULT_UNSUPPORTED_SUBRESOURCES),
        help="Comma-separated unsupported bucket subresources expected to return 501 NotImplemented",
    )
    p.add_argument("--s3tests-dir", type=Path, default=None, help="Path to ceph/s3-tests checkout")
    p.add_argument("--versitygw-bin", default="versitygw")
    p.add_argument("--opendal-dir", type=Path, default=None, help="Path to Apache OpenDAL checkout")
    p.add_argument("--rclone-bin", default="rclone")
    p.add_argument("--dry-run", action="store_true", help="Generate certification plan without contacting S3")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(list(argv) if argv is not None else None)
    try:
        suites = _parse_suites(args.suite)
        subresources = [s.strip() for s in args.unsupported_subresources.split(",") if s.strip()]
        candidate = (
            json.loads(args.candidate_manifest.read_text(encoding="utf-8"))
            if args.candidate_manifest
            else None
        )
    except (OSError, ValueError) as exc:
        print(f"ecosystem_cert_runner: {exc}", file=sys.stderr)
        return 64

    access_key = os.environ.get("RUSTFS_ACCESS_KEY") or os.environ.get("AWS_ACCESS_KEY_ID") or "rustfsadmin"
    secret_key = os.environ.get("RUSTFS_SECRET_KEY") or os.environ.get("AWS_SECRET_ACCESS_KEY") or "rustfsadmin"

    rc, _ = execute_ecosystem_certification(
        suites=suites,
        endpoint=args.endpoint,
        access_key=access_key,
        secret_key=secret_key,
        output_dir=args.output_dir,
        region=args.region,
        concurrency=args.concurrency,
        unsupported_subresources=subresources,
        dry_run=args.dry_run,
        candidate_manifest=candidate,
        s3tests_dir=args.s3tests_dir,
        versitygw_bin=args.versitygw_bin,
        opendal_dir=args.opendal_dir,
        rclone_bin=args.rclone_bin,
    )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
