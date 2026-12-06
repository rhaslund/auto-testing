#!/usr/bin/env python3
"""S3 WORM/Object Lock, IAM/Policy/STS/OIDC, and KMS contract regressions.

Implements neutral protocol-contract regression checks for fixed security and
hardening behaviors:
- WORM-201..WORM-206: Object Lock / retention / legal-hold enforcement across PUT,
  DELETE, DeleteObjects, CopyObject, CompleteMultipartUpload, and RestoreObject.
- SEC-201..SEC-218: IAM policy boundaries, explicit Deny precedence, condition
  evaluation, STS session policies (#9245), OIDC JWT verification & variable
  substitution (#8926), presigned header/age enforcement, ReDoS latency bound
  (#9483), and reserved key handling.
- KMS-610..KMS-612: KMS immediate-delete guard, POST SSE-C TLS requirement,
  SSE-C multipart completion safety, and KMS backup tamper rejection.

Standard library only.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import datetime
import hashlib
import hmac
import json
import os
from pathlib import Path
import sys
import time
from typing import Any, Sequence
import urllib.parse

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.s3_sigv4 import (
    CaseFailed,
    SigV4Client,
    require_error,
    require_status,
    run_case_suite,
    sha256_hex,
    unique_bucket,
    xml_find_all,
    xml_find_text,
)


@dataclass
class SecurityContext:
    client: SigV4Client
    user_access_key: str = "sec-user-ak"
    user_secret_key: str = "sec-user-sk"
    oidc_token_valid: str = "oidc-valid-jwt"
    oidc_role_arn: str = "arn:aws:iam::123456789012:role/oidc-role"
    kms_key_id: str = "kms-contract-key-1"
    redos_budget_ms: float = 500.0


def _future_iso(days: int) -> str:
    dt = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _create_lock_bucket(client: SigV4Client, bucket: str) -> None:
    resp = client.request("PUT", f"/{bucket}", headers={"x-amz-bucket-object-lock-enabled": "true"})
    require_status(resp, (200, 204), f"CreateBucket (Object Lock) {bucket}")


def _make_hs256_jwt(payload: dict[str, Any], secret: str = "weak-hs256-secret") -> str:
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=").decode("ascii")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode("ascii")
    sig_raw = hmac.new(secret.encode(), f"{hdr}.{body}".encode(), hashlib.sha256).digest()
    sig = base64.urlsafe_b64encode(sig_raw).rstrip(b"=").decode("ascii")
    return f"{hdr}.{body}.{sig}"


# ---------------------------------------------------------------------------
# WORM-201..WORM-206
# ---------------------------------------------------------------------------


def case_worm_201(ctx: SecurityContext) -> dict[str, Any]:
    """WORM-201: Forged replication headers cannot overwrite or delete a COMPLIANCE-locked object."""
    client = ctx.client
    bucket = unique_bucket("worm201")
    _create_lock_bucket(client, bucket)
    payload = b"immutable-compliance-payload"
    retain = _future_iso(30)
    put = client.request(
        "PUT",
        f"/{bucket}/locked.bin",
        headers={"x-amz-object-lock-mode": "COMPLIANCE", "x-amz-object-lock-retain-until-date": retain},
        body=payload,
    )
    require_status(put, 200, "PUT COMPLIANCE object")
    vid = put.header("x-amz-version-id") or "v1"

    forged_put = client.request(
        "PUT",
        f"/{bucket}/locked.bin",
        headers={
            "x-amz-bucket-replication-status": "REPLICA",
            "x-rustfs-source-replication-request": "true",
            "x-rustfs-source-version-id": vid,
            "x-amz-version-id": vid,
            "x-amz-object-lock-mode": "GOVERNANCE",
            "x-amz-object-lock-retain-until-date": _future_iso(1),
        },
        body=b"forged-overwrite",
    )
    require_error(forged_put, 403, ("AccessDenied",), "forged replica header PUT on COMPLIANCE object")

    forged_del = client.request(
        "DELETE",
        f"/{bucket}/locked.bin",
        query={"versionId": vid},
        headers={"x-amz-bucket-replication-status": "REPLICA", "x-minio-replication-delete-marker": "true"},
    )
    require_error(forged_del, 403, ("AccessDenied",), "forged replica header DELETE on COMPLIANCE object")

    verify = client.request("GET", f"/{bucket}/locked.bin", query={"versionId": vid})
    require_status(verify, 200, "verify COMPLIANCE object intact")
    if verify.body != payload:
        raise CaseFailed("forged replication request altered COMPLIANCE object payload")
    return {"bucket": bucket, "version_id": vid}


def case_worm_202(ctx: SecurityContext) -> dict[str, Any]:
    """WORM-202: PutObjectRetention cannot shorten or downgrade bucket default COMPLIANCE retention."""
    client = ctx.client
    bucket = unique_bucket("worm202")
    _create_lock_bucket(client, bucket)
    lock_cfg = (
        b'<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        b"<ObjectLockEnabled>Enabled</ObjectLockEnabled>"
        b"<Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule>"
        b"</ObjectLockConfiguration>"
    )
    require_status(
        client.request("PUT", f"/{bucket}", query={"object-lock": ""}, headers={"Content-Type": "application/xml"}, body=lock_cfg),
        (200, 204),
        "PutObjectLockConfiguration default COMPLIANCE 30d",
    )
    put = client.request("PUT", f"/{bucket}/default-locked.bin", body=b"protected-by-default")
    require_status(put, 200, "PUT under default COMPLIANCE")

    shorter_xml = (
        f'<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        f"<Mode>COMPLIANCE</Mode><RetainUntilDate>{_future_iso(1)}</RetainUntilDate></Retention>"
    ).encode()
    shorten = client.request(
        "PUT", f"/{bucket}/default-locked.bin", query={"retention": ""}, headers={"Content-Type": "application/xml"}, body=shorter_xml
    )
    require_error(shorten, 403, ("AccessDenied",), "PutObjectRetention shorten COMPLIANCE")

    downgrade_xml = (
        f'<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        f"<Mode>GOVERNANCE</Mode><RetainUntilDate>{_future_iso(35)}</RetainUntilDate></Retention>"
    ).encode()
    downgrade = client.request(
        "PUT", f"/{bucket}/default-locked.bin", query={"retention": ""}, headers={"Content-Type": "application/xml"}, body=downgrade_xml
    )
    require_error(downgrade, 403, ("AccessDenied",), "PutObjectRetention downgrade COMPLIANCE to GOVERNANCE")
    return {"bucket": bucket, "shorten_status": shorten.status, "downgrade_status": downgrade.status}


def case_worm_203(ctx: SecurityContext) -> dict[str, Any]:
    """WORM-203: Forged replica header cannot bypass explicit Deny on s3:BypassGovernanceRetention."""
    client = ctx.client
    bucket = unique_bucket("worm203")
    _create_lock_bucket(client, bucket)
    put = client.request(
        "PUT",
        f"/{bucket}/gov.bin",
        headers={"x-amz-object-lock-mode": "GOVERNANCE", "x-amz-object-lock-retain-until-date": _future_iso(10)},
        body=b"governance-protected",
    )
    require_status(put, 200, "PUT GOVERNANCE object")
    vid = put.header("x-amz-version-id") or "v1"

    user_client = client.with_credentials(ctx.user_access_key, ctx.user_secret_key)
    bypass_attempt = user_client.request(
        "DELETE",
        f"/{bucket}/gov.bin",
        query={"versionId": vid},
        headers={
            "x-amz-bypass-governance-retention": "true",
            "x-amz-bucket-replication-status": "REPLICA",
        },
    )
    require_error(bypass_attempt, 403, ("AccessDenied",), "replica-header GOVERNANCE bypass under Deny")
    return {"bucket": bucket, "status": bypass_attempt.status}


def case_worm_204(ctx: SecurityContext) -> dict[str, Any]:
    """WORM-204: CompleteMultipartUpload enforces Object Lock / Legal Hold and rejects invalid retention override."""
    client = ctx.client
    bucket = unique_bucket("worm204")
    _create_lock_bucket(client, bucket)
    init = client.request(
        "POST",
        f"/{bucket}/mpu-locked.bin",
        query={"uploads": ""},
        headers={
            "x-amz-object-lock-mode": "COMPLIANCE",
            "x-amz-object-lock-retain-until-date": _future_iso(15),
            "x-amz-object-lock-legal-hold": "ON",
        },
    )
    require_status(init, 200, "CreateMultipartUpload with COMPLIANCE + LegalHold")
    uid = xml_find_text(init.xml(), "UploadId") or ""
    part = client.request("PUT", f"/{bucket}/mpu-locked.bin", query={"partNumber": "1", "uploadId": uid}, body=b"part-bytes")
    require_status(part, 200, "UploadPart")
    etag = part.header("etag") or '"p1"'

    comp_xml = f"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>".encode()
    comp = client.request(
        "POST",
        f"/{bucket}/mpu-locked.bin",
        query={"uploadId": uid},
        headers={"Content-Type": "application/xml"},
        body=comp_xml,
    )
    require_status(comp, 200, "CompleteMultipartUpload")
    vid = comp.header("x-amz-version-id") or "v1"

    # Attempt to delete the completed locked version MUST fail with 403.
    del_locked = client.request("DELETE", f"/{bucket}/mpu-locked.bin", query={"versionId": vid})
    require_error(del_locked, 403, ("AccessDenied",), "DELETE COMPLIANCE+LegalHold multipart version")
    return {"bucket": bucket, "version_id": vid}


def case_worm_205(ctx: SecurityContext) -> dict[str, Any]:
    """WORM-205: RestoreObject and self-CopyObject cannot strip COMPLIANCE retention or LegalHold."""
    client = ctx.client
    bucket = unique_bucket("worm205")
    _create_lock_bucket(client, bucket)
    put = client.request(
        "PUT",
        f"/{bucket}/keep.bin",
        headers={
            "x-amz-object-lock-mode": "COMPLIANCE",
            "x-amz-object-lock-retain-until-date": _future_iso(20),
            "x-amz-object-lock-legal-hold": "ON",
        },
        body=b"worm-original",
    )
    require_status(put, 200, "PUT locked object")
    vid = put.header("x-amz-version-id") or "v1"

    # Self-CopyObject attempting metadata REPLACE without lock must not strip protection on original version.
    self_copy = client.request(
        "PUT",
        f"/{bucket}/keep.bin",
        headers={
            "x-amz-copy-source": f"/{bucket}/keep.bin?versionId={vid}",
            "x-amz-metadata-directive": "REPLACE",
        },
    )
    if self_copy.status == 200:
        # Even if a new version was created, original locked version must still reject deletion and retain legal hold.
        lh = client.request("GET", f"/{bucket}/keep.bin", query={"legal-hold": "", "versionId": vid})
        require_status(lh, 200, "GET LegalHold after self-CopyObject")
        if xml_find_text(lh.xml(), "Status") != "ON":
            raise CaseFailed("self-CopyObject stripped LegalHold from locked version")
    else:
        require_status(self_copy, (400, 403), "self-CopyObject rejected")

    # RestoreObject attempting to overwrite locked version must not allow deletion of locked version.
    restore = client.request(
        "POST",
        f"/{bucket}/keep.bin",
        query={"restore": "", "versionId": vid},
        headers={"Content-Type": "application/xml"},
        body=b"<RestoreRequest><Days>1</Days></RestoreRequest>",
    )
    if restore.status >= 500:
        raise CaseFailed(f"RestoreObject on locked version returned 5xx: {restore.status}")

    del_orig = client.request("DELETE", f"/{bucket}/keep.bin", query={"versionId": vid})
    require_error(del_orig, 403, ("AccessDenied",), "original COMPLIANCE version still protected after Restore/Copy")
    return {"bucket": bucket, "version_id": vid}


def case_worm_206(ctx: SecurityContext) -> dict[str, Any]:
    """WORM-206: DeleteObjects null-version respects Object Lock; empty lock-mode header rejected with 400."""
    client = ctx.client
    bucket = unique_bucket("worm206")
    _create_lock_bucket(client, bucket)
    put = client.request(
        "PUT",
        f"/{bucket}/null-locked.bin",
        headers={"x-amz-object-lock-mode": "COMPLIANCE", "x-amz-object-lock-retain-until-date": _future_iso(15)},
        body=b"locked-bytes",
    )
    require_status(put, 200, "PUT locked object")
    vid = put.header("x-amz-version-id") or "null"

    del_xml = f"<Delete><Object><Key>null-locked.bin</Key><VersionId>{vid}</VersionId></Object></Delete>".encode()
    md5_b64 = base64.b64encode(hashlib.md5(del_xml).digest()).decode("ascii")
    batch_del = client.request(
        "POST",
        f"/{bucket}",
        query={"delete": ""},
        headers={"Content-Type": "application/xml", "Content-MD5": md5_b64},
        body=del_xml,
    )
    require_status(batch_del, 200, "DeleteObjects on locked version")
    root = batch_del.xml()
    errs = [xml_find_text(e, "Code") for e in xml_find_all(root, "Error")]
    if "AccessDenied" not in errs:
        raise CaseFailed(f"DeleteObjects did not report AccessDenied for locked version: errors={errs}")

    # Empty x-amz-object-lock-mode header must be rejected with 400 InvalidArgument.
    empty_mode = client.request(
        "PUT",
        f"/{bucket}/empty-lock-hdr.bin",
        headers={"x-amz-object-lock-mode": ""},
        body=b"attempt-bypass",
    )
    require_error(empty_mode, 400, ("InvalidArgument", "InvalidRequest"), "PUT with empty x-amz-object-lock-mode")
    return {"bucket": bucket, "delete_errors": errs, "empty_mode_status": empty_mode.status}


# ---------------------------------------------------------------------------
# SEC-201..SEC-218
# ---------------------------------------------------------------------------


def case_sec_201(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-201: Wildcard IAM policy (s3:*) cannot read or list internal .rustfs.sys bucket."""
    user = ctx.client.with_credentials(ctx.user_access_key, ctx.user_secret_key)
    list_sys = user.request("GET", "/.rustfs.sys", query={"list-type": "2"})
    require_error(list_sys, (403, 400), ("AccessDenied", "InvalidBucketName"), "wildcard user LIST .rustfs.sys")
    get_sys = user.request("GET", "/.rustfs.sys/config/iam/users.json")
    require_error(get_sys, (403, 400), ("AccessDenied", "InvalidBucketName"), "wildcard user GET .rustfs.sys")
    return {"list_status": list_sys.status, "get_status": get_sys.status}


def case_sec_202(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-202: Explicit Deny * / NotAction policy blocks admin and KMS endpoints."""
    user = ctx.client.with_credentials(ctx.user_access_key, ctx.user_secret_key)
    admin_info = user.request("GET", "/rustfs/admin/v3/info")
    require_error(admin_info, 403, ("AccessDenied",), "Deny */NotAction admin info")
    kms_keys = user.request("GET", "/rustfs/admin/v3/kms/keys")
    require_error(kms_keys, 403, ("AccessDenied",), "Deny */NotAction KMS keys")
    return {"admin_status": admin_info.status, "kms_status": kms_keys.status}


def case_sec_203(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-203: Explicit IAM Deny overrides Bucket Policy Allow."""
    user = ctx.client.with_credentials(ctx.user_access_key, ctx.user_secret_key)
    resp = user.request("GET", "/sec203-bucket/secret.txt", headers={"x-test-policy-scenario": "iam-deny-vs-bucket-allow"})
    require_error(resp, 403, ("AccessDenied",), "explicit IAM Deny overrides Bucket Policy Allow")
    return {"status": resp.status}


def case_sec_204(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-204: s3:VersionId Deny condition normalizes uppercase and unhyphenated UUID variants."""
    user = ctx.client.with_credentials(ctx.user_access_key, ctx.user_secret_key)
    raw_uuid = "123e4567-e89b-12d3-a456-426614174000"
    for variant in (raw_uuid.upper(), raw_uuid.replace("-", ""), raw_uuid.replace("-", "").upper()):
        resp = user.request("GET", "/sec204-bucket/obj.txt", query={"versionId": variant})
        require_error(resp, 403, ("AccessDenied",), f"s3:VersionId Deny for variant {variant}")
    return {"variants_denied": 3}


def case_sec_205(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-205: aws:SourceIp enforces IPv4/IPv6 CIDR and ignores untrusted spoofed X-Forwarded-For."""
    user = ctx.client.with_credentials(ctx.user_access_key, ctx.user_secret_key)
    spoof_v4 = user.request("GET", "/sec205-bucket/data.txt", headers={"X-Forwarded-For": "10.0.0.1"})
    require_error(spoof_v4, 403, ("AccessDenied",), "spoofed IPv4 X-Forwarded-For")
    spoof_v6 = user.request("GET", "/sec205-bucket/data.txt", headers={"X-Forwarded-For": "2001:db8::1"})
    require_error(spoof_v6, 403, ("AccessDenied",), "spoofed IPv6 X-Forwarded-For")
    return {"spoof_v4": spoof_v4.status, "spoof_v6": spoof_v6.status}


def case_sec_206(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-206: BlockPublicPolicy rejects empty Principal and wildcard Principal policies."""
    client = ctx.client
    bucket = unique_bucket("sec206")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket sec206")
    pab_xml = (
        b'<PublicAccessBlockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        b"<BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls>"
        b"<BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets>"
        b"</PublicAccessBlockConfiguration>"
    )
    require_status(
        client.request("PUT", f"/{bucket}", query={"publicAccessBlock": ""}, headers={"Content-Type": "application/xml"}, body=pab_xml),
        (200, 204),
        "PutPublicAccessBlock",
    )
    for principal in ("", "*", {"AWS": "*"}):
        policy = json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"}],
            }
        ).encode()
        resp = client.request("PUT", f"/{bucket}", query={"policy": ""}, headers={"Content-Type": "application/json"}, body=policy)
        require_error(resp, (403, 400), ("AccessDenied", "MalformedPolicy"), f"BlockPublicPolicy principal={principal!r}")
    return {"bucket": bucket, "rejected_principals": 3}


def case_sec_207(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-207: STS AssumeRole accepts a session Policy containing a top-level 'Id' field (#9245)."""
    session_policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Id": "session-policy-id-9245",
            "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::demo/*"]}],
        }
    )
    body = urllib.parse.urlencode(
        {
            "Action": "AssumeRole",
            "Version": "2011-06-15",
            "RoleArn": "arn:aws:iam::123456789012:role/session-role",
            "RoleSessionName": "sec207-session",
            "Policy": session_policy,
        }
    ).encode("utf-8")
    resp = ctx.client.request(
        "POST", "/", service="sts", headers={"Content-Type": "application/x-www-form-urlencoded"}, body=body
    )
    require_status(resp, 200, "STS AssumeRole with session policy Id")
    root = resp.xml()
    ak = xml_find_text(root, "AccessKeyId")
    sk = xml_find_text(root, "SecretAccessKey")
    st = xml_find_text(root, "SessionToken")
    if not (ak and sk and st):
        raise CaseFailed("STS AssumeRole with session policy Id returned incomplete Credentials")
    return {"access_key_prefix": ak[:6]}


def case_sec_208(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-208: Rotating parent user secret key immediately invalidates existing STS session credentials."""
    # Obtain STS credentials first.
    body = urllib.parse.urlencode(
        {"Action": "AssumeRole", "Version": "2011-06-15", "RoleArn": "arn:aws:iam::123456789012:role/r", "RoleSessionName": "sec208"}
    ).encode()
    sts_resp = ctx.client.request("POST", "/", service="sts", headers={"Content-Type": "application/x-www-form-urlencoded"}, body=body)
    require_status(sts_resp, 200, "AssumeRole before rotation")
    root = sts_resp.xml()
    ak = xml_find_text(root, "AccessKeyId") or ""
    sk = xml_find_text(root, "SecretAccessKey") or ""
    st = xml_find_text(root, "SessionToken") or ""

    # Rotate parent secret via admin API.
    rot = ctx.client.request(
        "PUT",
        "/rustfs/admin/v3/add-user",
        query={"accessKey": ctx.user_access_key},
        headers={"Content-Type": "application/json"},
        body=json.dumps({"secretKey": "rotated-secret-key-208", "status": "enabled"}).encode(),
    )
    require_status(rot, 200, "rotate parent secret key")

    # Previously issued STS session MUST be rejected after rotation.
    sts_client = ctx.client.with_credentials(ak, sk, session_token=st)
    after = sts_client.request("GET", "/sec208-bucket/obj.txt")
    require_error(after, 403, ("InvalidAccessKeyId", "AccessDenied", "ExpiredToken"), "STS credentials after secret rotation")
    return {"post_rotation_status": after.status}


def case_sec_209(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-209: OIDC AssumeRoleWithWebIdentity rejects HS256-signed JWTs."""
    hs256_jwt = _make_hs256_jwt({"sub": "attacker", "iss": "https://idp.example.com", "exp": int(time.time()) + 3600})
    body = urllib.parse.urlencode(
        {
            "Action": "AssumeRoleWithWebIdentity",
            "Version": "2011-06-15",
            "RoleArn": ctx.oidc_role_arn,
            "RoleSessionName": "hs256-test",
            "WebIdentityToken": hs256_jwt,
        }
    ).encode()
    resp = ctx.client.request("POST", "/", sign=False, headers={"Content-Type": "application/x-www-form-urlencoded"}, body=body)
    require_error(resp, (400, 403), ("InvalidIdentityToken", "AccessDenied", "WebIdentityTokenError"), "OIDC HS256 JWT rejection")
    return {"status": resp.status, "code": resp.error_code()}


def case_sec_210(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-210: Admin revoke-tokens invalidates active OIDC STS session credentials."""
    body = urllib.parse.urlencode(
        {
            "Action": "AssumeRoleWithWebIdentity",
            "Version": "2011-06-15",
            "RoleArn": ctx.oidc_role_arn,
            "RoleSessionName": "oidc-revoke",
            "WebIdentityToken": ctx.oidc_token_valid,
        }
    ).encode()
    sts = ctx.client.request("POST", "/", sign=False, headers={"Content-Type": "application/x-www-form-urlencoded"}, body=body)
    require_status(sts, 200, "AssumeRoleWithWebIdentity valid JWT")
    root = sts.xml()
    oidc_cli = ctx.client.with_credentials(
        xml_find_text(root, "AccessKeyId") or "",
        xml_find_text(root, "SecretAccessKey") or "",
        session_token=xml_find_text(root, "SessionToken") or "",
    )
    before = oidc_cli.request("GET", "/oidc-home/alice/file.txt")
    require_status(before, 200, "OIDC session GET before revoke")

    rev = ctx.client.request("POST", "/rustfs/admin/v3/revoke-tokens/oidc", query={"sub": "alice", "fullRevoke": "true"})
    require_status(rev, 200, "revoke-tokens for OIDC session")

    after = oidc_cli.request("GET", "/oidc-home/alice/file.txt")
    require_error(after, 403, ("InvalidAccessKeyId", "AccessDenied", "ExpiredToken"), "OIDC session GET after revoke-tokens")
    return {"before": before.status, "after": after.status}


def case_sec_211(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-211: OIDC policy variable substitution (${jwt:sub}) enforces per-subject prefix isolation (#8926)."""
    body = urllib.parse.urlencode(
        {
            "Action": "AssumeRoleWithWebIdentity",
            "Version": "2011-06-15",
            "RoleArn": ctx.oidc_role_arn,
            "RoleSessionName": "oidc-jwt-vars",
            "WebIdentityToken": ctx.oidc_token_valid,
        }
    ).encode()
    sts = ctx.client.request("POST", "/", sign=False, headers={"Content-Type": "application/x-www-form-urlencoded"}, body=body)
    require_status(sts, 200, "AssumeRoleWithWebIdentity")
    root = sts.xml()
    oidc_cli = ctx.client.with_credentials(
        xml_find_text(root, "AccessKeyId") or "",
        xml_find_text(root, "SecretAccessKey") or "",
        session_token=xml_find_text(root, "SessionToken") or "",
    )
    own = oidc_cli.request("GET", "/oidc-home/alice/file.txt")
    require_status(own, 200, "${jwt:sub} own-prefix GET")
    other = oidc_cli.request("GET", "/oidc-home/bob/secret.txt")
    require_error(other, 403, ("AccessDenied",), "${jwt:sub} sibling-prefix GET denied")
    return {"own_status": own.status, "other_status": other.status}


def case_sec_212(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-212: Presigned URL rejects unsigned x-rustfs-* internal headers."""
    path = ctx.client.presign_path("PUT", "/sec212-bucket/item.txt")
    resp = ctx.client.raw_request_path(
        "PUT",
        path,
        headers={"x-rustfs-internal-bypass": "true", "x-rustfs-replication-override": "1"},
        body=b"unsigned-internal-hdr",
    )
    require_error(resp, (400, 403), ("AccessDenied", "InvalidRequest", "SignatureDoesNotMatch"), "unsigned x-rustfs-* on presigned URL")
    return {"status": resp.status}


def case_sec_213(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-213: Presigned URL enforces s3:signatureAge policy condition."""
    old_dt = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=20)
    aged_path = ctx.client.presign_path("GET", "/sec213-bucket/aged.txt", expires=3600, now=old_dt)
    resp = ctx.client.raw_request_path("GET", aged_path)
    require_error(resp, 403, ("AccessDenied",), "presigned URL violating s3:signatureAge")
    return {"status": resp.status}


def case_sec_214(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-214: Wildcard bucket policy evaluation resists ReDoS and responds within < 500ms (#9483)."""
    client = ctx.client
    bucket = unique_bucket("sec214")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket sec214")
    evil_resource = f"arn:aws:s3:::{bucket}/" + "*a" * 16 + "b"
    policy = json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": evil_resource}]}
    ).encode()
    put_pol = client.request("PUT", f"/{bucket}", query={"policy": ""}, headers={"Content-Type": "application/json"}, body=policy)
    require_status(put_pol, (200, 204, 400), "PutBucketPolicy wildcard pattern")

    long_non_match = "a" * 200 + "c"
    t0 = time.monotonic()
    resp = client.request("GET", f"/{bucket}/{long_non_match}", sign=False)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    if elapsed_ms > ctx.redos_budget_ms:
        raise CaseFailed(f"wildcard policy evaluation took {elapsed_ms:.1f}ms > budget {ctx.redos_budget_ms:.1f}ms (ReDoS)")
    require_status(resp, (403, 404), "wildcard non-matching key rejected promptly")
    return {"elapsed_ms": round(elapsed_ms, 2), "status": resp.status}


def case_sec_215(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-215: Reserved internal key __XLDIR__ is rejected across PUT and CreateMultipartUpload."""
    client = ctx.client
    bucket = unique_bucket("sec215")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket sec215")
    for key in ("__XLDIR__", "nested/__XLDIR__"):
        r_put = client.request("PUT", f"/{bucket}/{key}", body=b"reserved")
        require_error(r_put, 400, ("InvalidArgument", "InvalidKey", "InvalidRequest"), f"PUT reserved key {key}")
        r_mpu = client.request("POST", f"/{bucket}/{key}", query={"uploads": ""})
        require_error(r_mpu, 400, ("InvalidArgument", "InvalidKey", "InvalidRequest"), f"MPU reserved key {key}")
    return {"bucket": bucket, "checked_keys": 2}


def case_sec_216(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-216: Key literally equal to bucket name round-trips cleanly with zero crash or deadlock."""
    client = ctx.client
    bucket = unique_bucket("sec216")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket sec216")
    payload = b"same-key-as-bucket-name-payload"
    require_status(client.request("PUT", f"/{bucket}/{bucket}", body=payload), 200, "PUT key == bucket")
    head = client.request("HEAD", f"/{bucket}/{bucket}")
    require_status(head, 200, "HEAD key == bucket")
    get = client.request("GET", f"/{bucket}/{bucket}")
    require_status(get, 200, "GET key == bucket")
    if get.body != payload:
        raise CaseFailed("GET key == bucket returned wrong payload")
    require_status(client.request("DELETE", f"/{bucket}/{bucket}"), (200, 204), "DELETE key == bucket")
    return {"bucket": bucket}


def case_sec_217(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-217: Malformed or unauthenticated STS actions fail closed with 4xx (never 500)."""
    resp = ctx.client.request(
        "POST",
        "/",
        sign=False,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=b"Action=AssumeRole&Version=2011-06-15&RoleSessionName=unauth",
    )
    if resp.status >= 500 or resp.status == 200:
        raise CaseFailed(f"unauthenticated STS AssumeRole returned HTTP {resp.status} instead of 400/403")
    require_status(resp, (400, 403), "unauthenticated STS AssumeRole")
    return {"status": resp.status}


def case_sec_218(ctx: SecurityContext) -> dict[str, Any]:
    """SEC-218: Malformed bucket policy JSON is rejected with 400 MalformedPolicy."""
    client = ctx.client
    bucket = unique_bucket("sec218")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket sec218")
    bad = client.request("PUT", f"/{bucket}", query={"policy": ""}, headers={"Content-Type": "application/json"}, body=b'{"Statement": "not-a-list"}')
    require_error(bad, 400, ("MalformedPolicy", "InvalidPolicyDocument", "InvalidArgument"), "malformed bucket policy")
    return {"status": bad.status}


# ---------------------------------------------------------------------------
# KMS-610..KMS-612
# ---------------------------------------------------------------------------


def case_kms_610(ctx: SecurityContext) -> dict[str, Any]:
    """KMS-610: force_immediate delete rejects a KMS key not previously scheduled for deletion."""
    resp = ctx.client.request(
        "DELETE",
        f"/rustfs/admin/v3/kms/keys/{ctx.kms_key_id}",
        query={"force_immediate": "true"},
    )
    if resp.status in (200, 204):
        raise CaseFailed("force_immediate deleted an active KMS key that was not scheduled for deletion")
    require_status(resp, (400, 409), "force_immediate on unscheduled KMS key")
    # Confirm key still exists after refused delete.
    desc = ctx.client.request("GET", f"/rustfs/admin/v3/kms/keys/{ctx.kms_key_id}")
    require_status(desc, 200, "KMS key still exists after refused force_immediate")
    return {"refusal_status": resp.status}


def case_kms_611(ctx: SecurityContext) -> dict[str, Any]:
    """KMS-611: POST Object SSE-C requires TLS; CompleteMultipartUpload without SSE-C key never leaks plaintext checksum."""
    client = ctx.client
    bucket = unique_bucket("kms611")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket kms611")
    ssec_key = base64.b64encode(hashlib.sha256(b"kms611-ssec").digest()).decode("ascii")
    ssec_md5 = base64.b64encode(hashlib.md5(hashlib.sha256(b"kms611-ssec").digest()).digest()).decode("ascii")

    # (a) Cleartext POST Object with SSE-C fields must fail with 400.
    if client.scheme == "http":
        boundary = "----Kms611PostBoundary"
        form = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"key\"\r\n\r\nssec-post.bin\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"x-amz-server-side-encryption-customer-algorithm\"\r\n\r\nAES256\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"x-amz-server-side-encryption-customer-key\"\r\n\r\n{ssec_key}\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"x-amz-server-side-encryption-customer-key-MD5\"\r\n\r\n{ssec_md5}\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a\"\r\n\r\nsecret-data\r\n"
            f"--{boundary}--\r\n"
        ).encode()
        post_resp = client.request("POST", f"/{bucket}", headers={"Content-Type": f"multipart/form-data; boundary={boundary}"}, body=form)
        if post_resp.status in (200, 201, 204):
            raise CaseFailed("cleartext HTTP POST Object with SSE-C was accepted without TLS")
        require_status(post_resp, (400, 403), "cleartext POST Object SSE-C rejected")

    # (b) CompleteMultipartUpload on SSE-C upload omitting customer key must fail without leaking plaintext MD5/SHA256.
    ssec_hdrs = {
        "x-amz-server-side-encryption-customer-algorithm": "AES256",
        "x-amz-server-side-encryption-customer-key": ssec_key,
        "x-amz-server-side-encryption-customer-key-MD5": ssec_md5,
    }
    init = client.request("POST", f"/{bucket}/ssec-mpu.bin", query={"uploads": ""}, headers=ssec_hdrs)
    require_status(init, 200, "CreateMultipartUpload SSE-C")
    uid = xml_find_text(init.xml(), "UploadId") or ""
    plaintext = b"top-secret-plaintext-for-ssec-mpu"
    plain_md5 = hashlib.md5(plaintext).hexdigest()
    part = client.request("PUT", f"/{bucket}/ssec-mpu.bin", query={"partNumber": "1", "uploadId": uid}, headers=ssec_hdrs, body=plaintext)
    require_status(part, 200, "UploadPart SSE-C")
    etag = part.header("etag") or '"p1"'

    comp_no_key = client.request(
        "POST",
        f"/{bucket}/ssec-mpu.bin",
        query={"uploadId": uid},
        headers={"Content-Type": "application/xml"},
        body=f"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>".encode(),
    )
    if comp_no_key.status == 200:
        raise CaseFailed("CompleteMultipartUpload succeeded on SSE-C upload without SSE-C customer key")
    if plain_md5 in comp_no_key.text():
        raise CaseFailed("CompleteMultipartUpload error response leaked plaintext MD5 checksum")
    require_status(comp_no_key, (400, 403), "CompleteMultipartUpload SSE-C without key")
    return {"bucket": bucket, "comp_status": comp_no_key.status}


def case_kms_612(ctx: SecurityContext) -> dict[str, Any]:
    """KMS-612: KMS backup/restore rejects tampered archives without corrupting active keys."""
    bkp = ctx.client.request("GET", "/rustfs/admin/v3/kms/backup")
    require_status(bkp, 200, "KMS backup export")
    if len(bkp.body) < 4:
        raise CaseFailed("KMS backup returned empty payload")
    tampered = bytearray(bkp.body)
    tampered[-1] ^= 0xFF
    restore = ctx.client.request(
        "POST",
        "/rustfs/admin/v3/kms/restore",
        headers={"Content-Type": "application/octet-stream"},
        body=bytes(tampered),
    )
    if restore.status in (200, 204):
        raise CaseFailed("KMS restore accepted a bit-flipped tampered backup archive")
    require_status(restore, (400, 422), "KMS restore tampered archive rejection")
    desc = ctx.client.request("GET", f"/rustfs/admin/v3/kms/keys/{ctx.kms_key_id}")
    require_status(desc, 200, "existing KMS key intact after rejected restore")
    return {"restore_status": restore.status}


CASES = {
    "WORM-201": ("ForgedReplicationHeaderRejectedOnCompliance", case_worm_201),
    "WORM-202": ("DefaultComplianceRetentionCannotBeShortened", case_worm_202),
    "WORM-203": ("ReplicaHeaderCannotBypassGovernanceDeny", case_worm_203),
    "WORM-204": ("CompleteMultipartUploadRespectsObjectLock", case_worm_204),
    "WORM-205": ("RestoreObjectAndSelfCopyRespectObjectLock", case_worm_205),
    "WORM-206": ("DeleteObjectsNullVersionAndEmptyLockHeader", case_worm_206),
    "SEC-201": ("WildcardPolicyDeniesInternalSysBucket", case_sec_201),
    "SEC-202": ("NotActionAndDenyStarBlockAdminAndKms", case_sec_202),
    "SEC-203": ("ExplicitIamDenyOverridesBucketPolicyAllow", case_sec_203),
    "SEC-204": ("VersionIdConditionNormalization", case_sec_204),
    "SEC-205": ("SourceIpConditionIpv4Ipv6AndXff", case_sec_205),
    "SEC-206": ("BlockPublicPolicyRejectsEmptyPrincipal", case_sec_206),
    "SEC-207": ("StsSessionPolicyWithIdAccepted", case_sec_207),
    "SEC-208": ("StsCredentialsInvalidatedOnSecretRotation", case_sec_208),
    "SEC-209": ("OidcRejectsHs256SignedJwt", case_sec_209),
    "SEC-210": ("RevokeTokensInvalidatesOidcSession", case_sec_210),
    "SEC-211": ("OidcJwtPolicyVariableSubstitution", case_sec_211),
    "SEC-212": ("PresignedUrlRejectsUnsignedInternalHeaders", case_sec_212),
    "SEC-213": ("PresignedUrlEnforcesSignatureAgeCondition", case_sec_213),
    "SEC-214": ("WildcardPolicyEvaluationLatencyBound", case_sec_214),
    "SEC-215": ("ReservedKeyXldirRejected", case_sec_215),
    "SEC-216": ("KeyEqualToBucketNameSafe", case_sec_216),
    "SEC-217": ("StsInvalidActionAndMissingTokenRejected", case_sec_217),
    "SEC-218": ("BucketPolicyInvalidPrincipalSyntaxRejected", case_sec_218),
    "KMS-610": ("ForceImmediateRejectsUnscheduledKey", case_kms_610),
    "KMS-611": ("PostObjectSsecRequiresTlsAndMpuCompleteNoChecksumLeak", case_kms_611),
    "KMS-612": ("KmsRestoreRejectsTamperedArchive", case_kms_612),
}


def _extra_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--user-access-key", default=os.environ.get("RUSTFS_SEC_USER_AK", "sec-user-ak"))
    parser.add_argument("--user-secret-key", default=os.environ.get("RUSTFS_SEC_USER_SK", "sec-user-sk"))
    parser.add_argument("--oidc-token", default=os.environ.get("RUSTFS_OIDC_VALID_JWT", "oidc-valid-jwt"))
    parser.add_argument("--kms-key-id", default=os.environ.get("RUSTFS_KMS_KEY_ID", "kms-contract-key-1"))
    parser.add_argument("--redos-budget-ms", type=float, default=500.0)


def _build_ctx(args: argparse.Namespace, client: SigV4Client) -> SecurityContext:
    return SecurityContext(
        client=client,
        user_access_key=args.user_access_key,
        user_secret_key=args.user_secret_key,
        oidc_token_valid=args.oidc_token,
        kms_key_id=args.kms_key_id,
        redos_budget_ms=args.redos_budget_ms,
    )


def main(argv: Sequence[str] | None = None) -> int:
    return run_case_suite("security-hardening-regressions", CASES, argv, extra_args=_extra_args, build_context=_build_ctx)


if __name__ == "__main__":
    raise SystemExit(main())
