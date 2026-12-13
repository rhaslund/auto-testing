#!/usr/bin/env python3
"""Enterprise storage, S3 Tables/Vectors, Notification/Audit, and Replication regressions.

Covers:
- STOR-138..STOR-140: Quota v2 sharded credit reclaim & cross-node reload (#9807,
  #8728, #9271), compressed/SSE raw movement integrity (#6025), and large flat-bucket
  listing latency & zero 503 (#9395, #9028).
- TBL-108..TBL-113: AWS SDK CreateTableBucket & CreateVectorBucket (#9806),
  RenameTable crash recovery (#9421), empty catalog DeleteBucket (#8805, #9294),
  cross-node enablement & vended credential isolation (#8993, #9184),
  merge/overwrite/delete correctness (#9631, #9632), and vector bucket deletion (rustfs/backlog#3407).
- EVT-109..EVT-112 & AUD-108: Recreated bucket zero ghost events (#9500),
  unreachable target quarantine & bare DELETE (#9545), DeleteMarkerCreated
  versionId (#8835), Kafka key decode & partition affinity (#9437), and audit
  real IAM accessKey + full DeleteObjects key logging (#8511, #9170, #6589).
- SITE-107..SITE-109 & REP-112..REP-113: Versioned site-replication 1000-key
  DeleteObjects zero 503 + Site 2 disk reclaim, force-delete (#9068) & GOVERNANCE
  purge (#6850), unreachable peer remove-all + secret/tag sync (#6851), generic S3
  target non-duplication (#6822..#6824), and mixed-version replicated DELETE (#9670).

Standard library only.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import sys
import time
from typing import Any, Mapping, Protocol, Sequence
import urllib.parse

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.s3_sigv4 import (
    CaseFailed,
    Response,
    SigV4Client,
    deterministic_bytes,
    require_error,
    require_status,
    run_case_suite,
    sha256_hex,
    unique_bucket,
    xml_find_all,
    xml_find_text,
)


class EnterpriseTelemetryHook(Protocol):
    """Abstract adapter for event sink, Kafka consumer, audit log, and site disk telemetry."""

    def fetch_events(self, target_id: str) -> list[dict[str, Any]]: ...
    def fetch_audit_entries(self, bucket: str) -> list[dict[str, Any]]: ...
    def site_disk_bytes(self, site: str, bucket: str) -> int: ...
    def trigger_action(self, action: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]: ...


@dataclass
class HttpEnterpriseTelemetryHook:
    """Default telemetry adapter querying JSON admin/collector endpoints."""

    collector_url: str | None = None
    client: SigV4Client | None = None

    def _get_json(self, path: str, query: Mapping[str, str] | None = None) -> Any:
        if self.collector_url:
            cli = SigV4Client(self.collector_url, "ak", "sk", timeout=10.0)
            resp = cli.request("GET", path, query=query, sign=False)
        elif self.client:
            resp = self.client.request("GET", path, query=query)
        else:
            raise CaseFailed("no collector_url or client configured")
        require_status(resp, 200, f"GET {path}")
        return resp.json()

    def fetch_events(self, target_id: str) -> list[dict[str, Any]]:
        data = self._get_json("/collector/events", {"target": target_id})
        return list(data.get("events", [])) if isinstance(data, dict) else list(data)

    def fetch_audit_entries(self, bucket: str) -> list[dict[str, Any]]:
        data = self._get_json("/collector/audit", {"bucket": bucket})
        return list(data.get("entries", [])) if isinstance(data, dict) else list(data)

    def site_disk_bytes(self, site: str, bucket: str) -> int:
        data = self._get_json("/collector/disk-usage", {"site": site, "bucket": bucket})
        return int(data["bytes"])

    def trigger_action(self, action: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        target = self.client
        if target is None:
            raise CaseFailed("no client configured for trigger_action")
        resp = target.request(
            "POST",
            f"/rustfs/admin/v3/test-action/{action}",
            headers={"Content-Type": "application/json"},
            body=json.dumps(dict(params or {})).encode(),
        )
        require_status(resp, (200, 202, 204), f"trigger_action {action}")
        return resp.json() if resp.body else {}


@dataclass
class EnterpriseContext:
    client: SigV4Client
    peer_client: SigV4Client
    site2_client: SigV4Client
    generic_s3_client: SigV4Client
    telemetry: EnterpriseTelemetryHook
    flat_object_count: int = 120
    flat_list_budget_s: float = 10.0
    bulk_delete_count: int = 1000


# ---------------------------------------------------------------------------
# STOR-138..STOR-140
# ---------------------------------------------------------------------------


def case_stor_138(ctx: EnterpriseContext) -> dict[str, Any]:
    """STOR-138: Quota v2 sharded credit reclaim, UploadPart, trailing-slash, suspended CopyObject, cross-node reload (#9807, #8728, #9271)."""
    client = ctx.client
    peer = ctx.peer_client
    bucket = unique_bucket("stor138")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket stor138")

    # Configure 8 KiB hard quota (reservation_protocol=2) on primary node.
    quota_body = json.dumps({"quota": 8192, "quotatype": "hard", "reservation_protocol": 2}).encode()
    require_status(
        client.request("PUT", f"/rustfs/admin/v3/set-bucket-quota", query={"bucket": bucket}, headers={"Content-Type": "application/json"}, body=quota_body),
        (200, 204),
        "set Quota v2 8KiB",
    )

    # 1. Cross-node quota reload (#8728, #9271): peer node enforces 8 KiB immediately.
    over_peer = peer.request("PUT", f"/{bucket}/too-big-peer.bin", body=b"X" * 9000)
    require_status(over_peer, (400, 403, 507), "peer node enforces freshly set quota")

    # 2. Sharded credit reclaim (#9807): fill 6 KiB across shards, delete 4 KiB, then write 4 KiB on another shard (total 6 KiB < 8 KiB).
    for i in range(6):
        require_status(client.request("PUT", f"/{bucket}/shard-{i}.bin", body=b"A" * 1024), 200, f"PUT shard-{i}")
    for i in range(4):
        require_status(client.request("DELETE", f"/{bucket}/shard-{i}.bin"), (200, 204), f"DELETE shard-{i}")
    reclaimed_put = peer.request("PUT", f"/{bucket}/reclaimed-shard.bin", body=b"B" * 4096)
    if reclaimed_put.status != 200:
        raise CaseFailed(f"false QuotaExceeded after deleting freed bytes across shards: HTTP {reclaimed_put.status}")

    # 3. UploadPart must respect hard quota (existing 6 KiB + 4 KiB part = 10 KiB > 8 KiB).
    init = client.request("POST", f"/{bucket}/mpu-over.bin", query={"uploads": ""})
    require_status(init, 200, "CreateMultipartUpload")
    uid = xml_find_text(init.xml(), "UploadId") or ""
    over_part = client.request("PUT", f"/{bucket}/mpu-over.bin", query={"partNumber": "1", "uploadId": uid}, body=b"P" * 4096)
    if over_part.status == 200:
        raise CaseFailed("UploadPart bypassed bucket hard quota")
    require_status(over_part, (400, 403, 507), "UploadPart over quota")

    # 4. Trailing-slash key must respect hard quota.
    over_slash = client.request("PUT", f"/{bucket}/dir-slash/", body=b"S" * 4096)
    if over_slash.status == 200:
        raise CaseFailed("trailing-slash key PUT bypassed bucket hard quota")

    # 5. Suspended-version CopyObject must respect hard quota.
    require_status(
        client.request("PUT", f"/{bucket}", query={"versioning": ""}, body=b"<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>"),
        (200, 204),
        "suspend versioning",
    )
    over_copy = client.request("PUT", f"/{bucket}/copy-over.bin", headers={"x-amz-copy-source": f"/{bucket}/reclaimed-shard.bin"})
    if over_copy.status == 200:
        raise CaseFailed("suspended-version CopyObject bypassed bucket hard quota")
    return {"bucket": bucket, "reclaimed_put": reclaimed_put.status, "over_part": over_part.status}


def case_stor_139(ctx: EnterpriseContext) -> dict[str, Any]:
    """STOR-139: Compressed + SSE object integrity across rebalance, decommission, and tier transition+restore (#6025)."""
    client = ctx.client
    bucket = unique_bucket("stor139")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket stor139")
    payload = (b"compressible-sse-raw-movement-block-" * 512)
    expected_sha = sha256_hex(payload)
    put = client.request(
        "PUT",
        f"/{bucket}/comp-sse.txt",
        headers={"x-amz-server-side-encryption": "AES256", "Content-Type": "text/plain"},
        body=payload,
    )
    require_status(put, 200, "PUT compressed SSE-S3 object")

    for op in ("rebalance", "decommission", "tier_transition_and_restore"):
        act = ctx.telemetry.trigger_action(op, {"bucket": bucket, "key": "comp-sse.txt"})
        if act.get("error"):
            raise CaseFailed(f"{op} failed: {act['error']}")
        get_r = client.request("GET", f"/{bucket}/comp-sse.txt")
        require_status(get_r, 200, f"GET after {op}")
        if sha256_hex(get_r.body) != expected_sha:
            raise CaseFailed(f"byte corruption after {op}: SHA-256 mismatch")
        if get_r.header("x-amz-server-side-encryption") != "AES256":
            raise CaseFailed(f"SSE header lost after {op}: {get_r.header('x-amz-server-side-encryption')!r}")
    return {"bucket": bucket, "sha256": expected_sha}


def case_stor_140(ctx: EnterpriseContext) -> dict[str, Any]:
    """STOR-140: Large flat-bucket listing latency stays under budget with 0 HTTP 503 (#9395, #9028)."""
    client = ctx.client
    bucket = unique_bucket("stor140")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket stor140")
    total = max(10, ctx.flat_object_count)
    for i in range(total):
        require_status(client.request("PUT", f"/{bucket}/flat-{i:06d}.bin", body=b"x"), 200, f"seed flat-{i}")

    t0 = time.monotonic()
    listed = 0
    token: str | None = None
    while True:
        q = {"list-type": "2", "max-keys": "50"}
        if token:
            q["continuation-token"] = token
        resp = client.request("GET", f"/{bucket}", query=q)
        if resp.status == 503:
            raise CaseFailed("flat-bucket ListObjectsV2 returned HTTP 503")
        require_status(resp, 200, "flat-bucket ListObjectsV2")
        root = resp.xml()
        listed += len(xml_find_all(root, "Contents"))
        if (xml_find_text(root, "IsTruncated") or "").lower() != "true":
            break
        token = xml_find_text(root, "NextContinuationToken")
        if not token:
            raise CaseFailed("truncated flat listing omitted NextContinuationToken")
    elapsed = time.monotonic() - t0
    if elapsed > ctx.flat_list_budget_s:
        raise CaseFailed(f"flat-bucket listing took {elapsed:.2f}s > budget {ctx.flat_list_budget_s:.2f}s")
    if listed != total:
        raise CaseFailed(f"flat-bucket listing returned {listed} keys, expected {total}")
    return {"bucket": bucket, "listed": listed, "elapsed_s": round(elapsed, 3)}


# ---------------------------------------------------------------------------
# TBL-108..TBL-113
# ---------------------------------------------------------------------------


def case_tbl_108(ctx: EnterpriseContext) -> dict[str, Any]:
    """TBL-108: AWS SDK CreateTableBucket and CreateVectorBucket succeed with valid ARNs (#9806)."""
    tb_name = unique_bucket("tbl108")
    tb_resp = ctx.client.request(
        "PUT",
        "/buckets",
        service="s3tables",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"name": tb_name}).encode(),
    )
    require_status(tb_resp, (200, 201), "CreateTableBucket")
    tb_arn = tb_resp.json().get("arn") or tb_resp.json().get("tableBucketARN")
    if not tb_arn or tb_name not in str(tb_arn):
        raise CaseFailed(f"CreateTableBucket missing valid ARN: {tb_resp.text()[:160]}")

    vb_name = unique_bucket("vec108")
    vb_resp = ctx.client.request(
        "POST",
        "/CreateVectorBucket",
        service="s3vectors",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"vectorBucketName": vb_name}).encode(),
    )
    require_status(vb_resp, (200, 201), "CreateVectorBucket")
    vb_arn = vb_resp.json().get("vectorBucketArn") or vb_resp.json().get("arn")
    if not vb_arn or vb_name not in str(vb_arn):
        raise CaseFailed(f"CreateVectorBucket missing valid ARN: {vb_resp.text()[:160]}")
    return {"table_bucket_arn": tb_arn, "vector_bucket_arn": vb_arn}


def case_tbl_109(ctx: EnterpriseContext) -> dict[str, Any]:
    """TBL-109: Interrupted RenameTable recovers cleanly without permanent 503 active_rename_id deadlock (#9421)."""
    tb_name = unique_bucket("tbl109")
    require_status(
        ctx.client.request("PUT", "/buckets", service="s3tables", headers={"Content-Type": "application/json"}, body=json.dumps({"name": tb_name}).encode()),
        (200, 201),
        "CreateTableBucket",
    )
    ctx.telemetry.trigger_action("inject_table_rename_crash", {"table_bucket": tb_name, "from": "orders", "to": "orders_v2"})
    # After recovery, GetTable / RenameTable MUST NOT wedge with 503.
    get_tbl = ctx.client.request("GET", f"/tables/{tb_name}/default/orders_v2", service="s3tables")
    if get_tbl.status == 503:
        raise CaseFailed(f"RenameTable crash left table permanently locked with HTTP 503: {get_tbl.text()[:160]}")
    require_status(get_tbl, 200, "GetTable after RenameTable crash recovery")
    if get_tbl.json().get("active_rename_id"):
        raise CaseFailed(f"orphan active_rename_id remained set after recovery: {get_tbl.json()}")
    return {"table_bucket": tb_name, "status": get_tbl.status}


def case_tbl_110(ctx: EnterpriseContext) -> dict[str, Any]:
    """TBL-110: Deleting all tables allows DeleteTableBucket without BucketNotEmpty and CreateTable latency stays bounded (#8805, #9294)."""
    tb_name = unique_bucket("tbl110")
    require_status(
        ctx.client.request("PUT", "/buckets", service="s3tables", headers={"Content-Type": "application/json"}, body=json.dumps({"name": tb_name}).encode()),
        (200, 201),
        "CreateTableBucket",
    )
    latencies: list[float] = []
    for idx in range(5):
        t0 = time.monotonic()
        r = ctx.client.request(
            "PUT",
            f"/tables/{tb_name}/default",
            service="s3tables",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"name": f"t_{idx}", "format": "ICEBERG"}).encode(),
        )
        require_status(r, (200, 201), f"CreateTable t_{idx}")
        latencies.append((time.monotonic() - t0) * 1000.0)
        require_status(ctx.client.request("DELETE", f"/tables/{tb_name}/default/t_{idx}", service="s3tables"), (200, 204), f"DeleteTable t_{idx}")

    if max(latencies) > 2000.0:
        raise CaseFailed(f"CreateTable latency degraded above 2000ms: {latencies}")
    del_bkt = ctx.client.request("DELETE", f"/buckets/{tb_name}", service="s3tables")
    require_status(del_bkt, (200, 204), "DeleteTableBucket after deleting all tables")
    return {"table_bucket": tb_name, "max_create_ms": round(max(latencies), 2)}


def case_tbl_111(ctx: EnterpriseContext) -> dict[str, Any]:
    """TBL-111: Cross-node table bucket enablement visibility and vended credential table isolation (#8993, #9184)."""
    tb_name = unique_bucket("tbl111")
    require_status(
        ctx.client.request("PUT", "/buckets", service="s3tables", headers={"Content-Type": "application/json"}, body=json.dumps({"name": tb_name}).encode()),
        (200, 201),
        "CreateTableBucket on primary",
    )
    peer_get = ctx.peer_client.request("GET", f"/buckets/{tb_name}", service="s3tables")
    require_status(peer_get, 200, "peer node sees newly enabled table bucket immediately")

    vend = ctx.client.request("GET", f"/tables/{tb_name}/default/table_a/credentials", service="s3tables")
    require_status(vend, 200, "vend credentials for table_a")
    creds = vend.json()
    vended_client = ctx.client.with_credentials(
        creds["accessKeyId"], creds["secretAccessKey"], session_token=creds.get("sessionToken")
    )
    allow_a = vended_client.request("GET", f"/{tb_name}/table_a/metadata.json")
    require_status(allow_a, 200, "vended credential reads table_a")
    deny_b = vended_client.request("GET", f"/{tb_name}/table_b/metadata.json")
    require_error(deny_b, 403, ("AccessDenied",), "vended credential denied on sibling table_b")
    return {"table_bucket": tb_name, "allow_a": allow_a.status, "deny_b": deny_b.status}


def case_tbl_112(ctx: EnterpriseContext) -> dict[str, Any]:
    """TBL-112: Table merge/overwrite/delete sequence converges to exact expected row set (#9631, #9632)."""
    tb_name = unique_bucket("tbl112")
    require_status(
        ctx.client.request("PUT", "/buckets", service="s3tables", headers={"Content-Type": "application/json"}, body=json.dumps({"name": tb_name}).encode()),
        (200, 201),
        "CreateTableBucket",
    )
    op = ctx.telemetry.trigger_action("table_merge_overwrite_delete", {"table_bucket": tb_name, "table": "events"})
    rows = op.get("final_rows")
    if rows != [{"id": 2, "val": "updated"}, {"id": 3, "val": "inserted"}]:
        raise CaseFailed(f"table merge/overwrite/delete produced wrong row set: {rows!r}")
    return {"table_bucket": tb_name, "final_rows": rows}


def case_tbl_113(ctx: EnterpriseContext) -> dict[str, Any]:
    """Reject deletion with a live index, preserve vector data and allow empty bucket recreation."""
    bucket = unique_bucket("vec113")

    def request(operation: str, **fields: Any) -> Response:
        return ctx.client.request(
            "POST", f"/{operation}", service="s3vectors", headers={"Content-Type": "application/json"},
            body=json.dumps({"vectorBucketName": bucket, **fields}).encode(),
        )

    require_status(request("CreateVectorBucket"), 200, "create empty vector bucket")
    require_status(request("DeleteVectorBucket"), 200, "delete empty vector bucket")
    require_error(request("GetVectorBucket"), (404,), ("NotFoundException",), "read deleted vector bucket")
    require_status(request("CreateVectorBucket"), 200, "recreate vector bucket with the same name")

    index = "test.index"
    vector = {"key": "retained", "data": {"float32": [1.25, -2.5]}}
    require_status(
        request("CreateIndex", indexName=index, dataType="float32", dimension=2, distanceMetric="euclidean"),
        200, "create vector index",
    )
    require_status(request("PutVectors", indexName=index, vectors=[vector]), 200, "write vector")
    require_error(request("DeleteVectorBucket"), (409,), ("ConflictException",), "delete nonempty vector bucket")
    read = request("GetVectors", indexName=index, keys=[vector["key"]], returnData=True)
    require_status(read, 200, "read vector after rejected deletion")
    vectors = read.json().get("vectors")
    if vectors != [vector]:
        raise CaseFailed(f"expected preserved vector {vector!r}, got {vectors!r}")
    require_status(request("DeleteIndex", indexName=index), 200, "delete test index")
    # Index retention can keep its bucket nonempty until catalog maintenance runs.
    cleanup = request("DeleteVectorBucket")
    if cleanup.status == 409:
        require_error(cleanup, (409,), ("ConflictException",), "retained index cleanup")
    else:
        require_status(cleanup, 200, "delete test bucket")
    return {"bucket": bucket, "index": index, "key": vector["key"], "bucket_deleted": cleanup.status == 200}


# ---------------------------------------------------------------------------
# EVT-109..EVT-112 & AUD-108
# ---------------------------------------------------------------------------


def case_evt_109(ctx: EnterpriseContext) -> dict[str, Any]:
    """EVT-109: Deleting and recreating a bucket with the same name emits zero ghost events (#9500)."""
    client = ctx.client
    bucket = unique_bucket("evt109")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket evt109")
    notif_xml = b"<NotificationConfiguration><QueueConfiguration><Id>q1</Id><Queue>arn:rustfs:sqs::evt109:webhook</Queue><Event>s3:ObjectCreated:*</Event></QueueConfiguration></NotificationConfiguration>"
    require_status(client.request("PUT", f"/{bucket}", query={"notification": ""}, body=notif_xml), (200, 204), "PutBucketNotification")
    require_status(client.request("DELETE", f"/{bucket}"), (200, 204), "DeleteBucket evt109")
    # Recreate same bucket WITHOUT notification rules.
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "recreate bucket evt109")
    require_status(client.request("PUT", f"/{bucket}/after-recreate.txt", body=b"no-event"), 200, "PUT after recreate")
    events = [e for e in ctx.telemetry.fetch_events("evt109") if e.get("bucket") == bucket and e.get("key") == "after-recreate.txt"]
    if events:
        raise CaseFailed(f"recreated bucket emitted ghost notification event(s): {events}")
    return {"bucket": bucket, "ghost_events": 0}


def case_evt_110(ctx: EnterpriseContext) -> dict[str, Any]:
    """EVT-110: Unreachable notification target is quarantined without poisoning Admin API and supports bare DELETE (#9545)."""
    client = ctx.client
    require_status(
        client.request(
            "PUT",
            "/rustfs/admin/v3/notification/targets/bad-target",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"endpoint": "http://127.0.0.1:1/unreachable"}).encode(),
        ),
        (200, 201, 204),
        "register unreachable target",
    )
    t0 = time.monotonic()
    info = client.request("GET", "/rustfs/admin/v3/info")
    elapsed = time.monotonic() - t0
    require_status(info, 200, "Admin API healthy despite unreachable notification target")
    if elapsed > 2.0:
        raise CaseFailed(f"Admin API poisoned/delayed by unreachable target ({elapsed:.2f}s)")

    # Bare DELETE of the bad target must succeed cleanly.
    del_t = client.request("DELETE", "/rustfs/admin/v3/notification/targets/bad-target")
    require_status(del_t, (200, 204), "bare DELETE unreachable notification target")
    return {"admin_elapsed_ms": round(elapsed * 1000.0, 2), "delete_status": del_t.status}


def case_evt_111(ctx: EnterpriseContext) -> dict[str, Any]:
    """EVT-111: DeleteMarkerCreated notification event includes non-empty s3.object.versionId (#8835)."""
    client = ctx.client
    bucket = unique_bucket("evt111")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket evt111")
    require_status(
        client.request("PUT", f"/{bucket}", query={"versioning": ""}, body=b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"),
        (200, 204),
        "enable versioning",
    )
    require_status(client.request("PUT", f"/{bucket}/dm-key.txt", body=b"v1"), 200, "PUT dm-key.txt")
    del_r = client.request("DELETE", f"/{bucket}/dm-key.txt")
    require_status(del_r, (200, 204), "DELETE creates delete marker")
    dm_vid = del_r.header("x-amz-version-id") or ""

    events = ctx.telemetry.fetch_events("evt111")
    matched = [
        e for e in events
        if e.get("eventName") == "s3:ObjectRemoved:DeleteMarkerCreated" and e.get("key") == "dm-key.txt"
    ]
    if not matched:
        raise CaseFailed(f"missing DeleteMarkerCreated event for dm-key.txt: {events}")
    ev_vid = matched[-1].get("versionId")
    if not ev_vid or (dm_vid and ev_vid != dm_vid):
        raise CaseFailed(f"DeleteMarkerCreated event versionId={ev_vid!r} != expected {dm_vid!r}")
    return {"bucket": bucket, "version_id": ev_vid}


def case_evt_112(ctx: EnterpriseContext) -> dict[str, Any]:
    """EVT-112: Kafka notification decodes object keys consistently and maintains partition affinity (#9437)."""
    client = ctx.client
    bucket = unique_bucket("evt112")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket evt112")
    key = "folder/file with space.txt"
    for i in range(2):
        require_status(client.request("PUT", f"/{bucket}/{key}", body=f"rev-{i}".encode()), 200, f"PUT Kafka key rev {i}")

    records = [e for e in ctx.telemetry.fetch_events("kafka") if e.get("bucket") == bucket]
    if len(records) < 2:
        raise CaseFailed(f"expected >= 2 Kafka events for {bucket}, got {len(records)}")
    for rec in records:
        if rec.get("decoded_key") != key:
            raise CaseFailed(f"Kafka event key decode mismatch: got {rec.get('decoded_key')!r}, expected {key!r}")
    partitions = {rec.get("partition") for rec in records}
    if len(partitions) != 1 or None in partitions:
        raise CaseFailed(f"Kafka events for identical key landed on multiple/missing partitions: {partitions}")
    return {"bucket": bucket, "partition": next(iter(partitions))}


def case_aud_108(ctx: EnterpriseContext) -> dict[str, Any]:
    """AUD-108: Audit logs record real IAM accessKey and every key deleted by DeleteObjects (#8511, #9170, #6589)."""
    iam_client = ctx.client.with_credentials("audit-iam-user", "audit-iam-secret")
    bucket = unique_bucket("aud108")
    require_status(ctx.client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket aud108")
    keys = ["a.txt", "b.txt", "c.txt"]
    for k in keys:
        require_status(iam_client.request("PUT", f"/{bucket}/{k}", body=b"aud"), 200, f"IAM PUT {k}")

    del_xml = ("<Delete>" + "".join(f"<Object><Key>{k}</Key></Object>" for k in keys) + "</Delete>").encode()
    md5_b64 = base64.b64encode(hashlib.md5(del_xml).digest()).decode("ascii")
    require_status(
        iam_client.request("POST", f"/{bucket}", query={"delete": ""}, headers={"Content-Type": "application/xml", "Content-MD5": md5_b64}, body=del_xml),
        200,
        "IAM DeleteObjects",
    )
    entries = ctx.telemetry.fetch_audit_entries(bucket)
    batch_entries = [e for e in entries if e.get("api") == "DeleteMultipleObjects"]
    if not batch_entries:
        raise CaseFailed(f"audit log missing DeleteMultipleObjects entry: {entries}")
    entry = batch_entries[-1]
    if entry.get("accessKey") != "audit-iam-user":
        raise CaseFailed(f"audit log recorded wrong accessKey: {entry.get('accessKey')!r}")
    logged_keys = set(entry.get("deletedKeys") or [])
    if logged_keys != set(keys):
        raise CaseFailed(f"audit log missed DeleteObjects keys: logged={sorted(logged_keys)}, expected={keys}")
    return {"bucket": bucket, "access_key": entry["accessKey"], "deleted_keys": sorted(logged_keys)}


# ---------------------------------------------------------------------------
# SITE-107..SITE-109 & REP-112..REP-113
# ---------------------------------------------------------------------------


def case_site_107(ctx: EnterpriseContext) -> dict[str, Any]:
    """SITE-107: Versioned site-replication bulk DeleteObjects has 0 HTTP 503 and reclaims Site 2 disk space."""
    bucket = unique_bucket("site107")
    require_status(ctx.client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket site107")
    require_status(
        ctx.client.request("PUT", f"/{bucket}", query={"versioning": ""}, body=b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"),
        (200, 204),
        "enable versioning",
    )
    count = max(10, ctx.bulk_delete_count)
    ver_pairs: list[tuple[str, str]] = []
    for i in range(count):
        r = ctx.client.request("PUT", f"/{bucket}/k-{i:04d}.bin", body=b"Z" * 128)
        require_status(r, 200, f"PUT k-{i:04d}")
        ver_pairs.append((f"k-{i:04d}.bin", r.header("x-amz-version-id") or f"v{i}"))

    before_bytes = ctx.telemetry.site_disk_bytes("site2", bucket)
    # Delete in batches up to 1000 keys; 0 HTTP 503 allowed.
    for start in range(0, len(ver_pairs), 1000):
        batch = ver_pairs[start : start + 1000]
        xml = ("<Delete>" + "".join(f"<Object><Key>{k}</Key><VersionId>{v}</VersionId></Object>" for k, v in batch) + "</Delete>").encode()
        md5_b64 = base64.b64encode(hashlib.md5(xml).digest()).decode("ascii")
        resp = ctx.client.request("POST", f"/{bucket}", query={"delete": ""}, headers={"Content-Type": "application/xml", "Content-MD5": md5_b64}, body=xml)
        if resp.status == 503:
            raise CaseFailed("versioned site-replication DeleteObjects returned HTTP 503")
        require_status(resp, 200, "bulk DeleteObjects")
        if xml_find_all(resp.xml(), "Error"):
            raise CaseFailed(f"bulk DeleteObjects returned per-key errors: {resp.text()[:200]}")

    after_bytes = ctx.telemetry.site_disk_bytes("site2", bucket)
    if after_bytes >= before_bytes:
        raise CaseFailed(f"Site 2 disk usage did not reclaim after bulk purge ({before_bytes} -> {after_bytes})")
    return {"bucket": bucket, "deleted": count, "site2_bytes_before": before_bytes, "site2_bytes_after": after_bytes}


def case_site_108(ctx: EnterpriseContext) -> dict[str, Any]:
    """SITE-108: force-delete (#9068) and GOVERNANCE purge (#6850) propagate cleanly to Site 2."""
    bucket = unique_bucket("site108")
    require_status(ctx.client.request("PUT", f"/{bucket}", headers={"x-amz-bucket-object-lock-enabled": "true"}), (200, 204), "CreateBucket site108")
    retain_until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400 * 7))
    put = ctx.client.request(
        "PUT",
        f"/{bucket}/gov.bin",
        headers={
            "x-amz-object-lock-mode": "GOVERNANCE",
            "x-amz-object-lock-retain-until-date": retain_until,
        },
        body=b"gov-purge",
    )
    require_status(put, 200, "PUT GOVERNANCE object")
    vid = put.header("x-amz-version-id") or "v1"

    require_status(
        ctx.client.request("DELETE", f"/{bucket}/gov.bin", query={"versionId": vid}, headers={"x-amz-bypass-governance-retention": "true"}),
        (200, 204),
        "GOVERNANCE bypass purge on Site 1",
    )
    site2_head = ctx.site2_client.request("HEAD", f"/{bucket}/gov.bin", query={"versionId": vid})
    require_status(site2_head, 404, "Site 2 purged GOVERNANCE version")

    require_status(ctx.client.request("DELETE", f"/{bucket}", headers={"x-minio-force-delete": "true"}), (200, 204), "force-delete on Site 1")
    site2_bkt = ctx.site2_client.request("HEAD", f"/{bucket}")
    require_status(site2_bkt, 404, "Site 2 removed force-deleted bucket")
    return {"bucket": bucket}


def case_site_109(ctx: EnterpriseContext) -> dict[str, Any]:
    """SITE-109: Unreachable peer does not block site remove-all; healthy pair propagates secret & tag updates (#6851)."""
    # 1. Secret rotation + object tag propagation between healthy sites.
    bucket = unique_bucket("site109")
    require_status(ctx.client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket site109")
    require_status(ctx.client.request("PUT", f"/{bucket}/tagged.txt", body=b"t"), 200, "PUT tagged.txt")
    tag_xml = b"<Tagging><TagSet><Tag><Key>team</Key><Value>core</Value></Tag></TagSet></Tagging>"
    require_status(ctx.client.request("PUT", f"/{bucket}/tagged.txt", query={"tagging": ""}, body=tag_xml), (200, 204), "PutObjectTagging Site 1")
    s2_tags = ctx.site2_client.request("GET", f"/{bucket}/tagged.txt", query={"tagging": ""})
    require_status(s2_tags, 200, "GetObjectTagging Site 2")
    if "core" not in s2_tags.text():
        raise CaseFailed(f"object tag did not propagate to Site 2: {s2_tags.text()[:160]}")

    # 2. Unreachable peer does not hang remove-all in pending_remove.
    rem = ctx.client.request("POST", "/rustfs/admin/v3/site-replication/remove", query={"all": "true", "ignoreOffline": "true"})
    require_status(rem, 200, "site-replication remove-all with unreachable peer")
    body = rem.json()
    if body.get("status") == "pending_remove":
        raise CaseFailed(f"site-replication remove-all wedged in pending_remove: {body}")
    return {"bucket": bucket, "remove_status": body.get("status")}


def case_rep_112(ctx: EnterpriseContext) -> dict[str, Any]:
    """REP-112: Replicating to a generic external S3 target does not duplicate versions or mask current version (#6822..#6824)."""
    bucket = unique_bucket("rep112")
    require_status(ctx.client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket rep112")
    require_status(ctx.client.request("PUT", f"/{bucket}/item.txt", body=b"v1"), 200, "PUT v1")
    require_status(ctx.client.request("PUT", f"/{bucket}/item.txt", body=b"v2-latest"), 200, "PUT v2")

    tgt_vers = ctx.generic_s3_client.request("GET", f"/{bucket}", query={"versions": "", "prefix": "item.txt"})
    require_status(tgt_vers, 200, "ListObjectVersions on generic S3 target")
    versions = xml_find_all(tgt_vers.xml(), "Version")
    if len(versions) != 2:
        raise CaseFailed(f"generic S3 target duplicated or dropped versions: count={len(versions)} != 2")
    tgt_get = ctx.generic_s3_client.request("GET", f"/{bucket}/item.txt")
    require_status(tgt_get, 200, "GET latest on generic S3 target")
    if tgt_get.body != b"v2-latest":
        raise CaseFailed(f"generic S3 target masked current version: got {tgt_get.body!r}")
    return {"bucket": bucket, "target_versions": len(versions)}


def case_rep_113(ctx: EnterpriseContext) -> dict[str, Any]:
    """REP-113: Mixed-version replicated DELETE converges cleanly without hanging (#9670)."""
    bucket = unique_bucket("rep113")
    require_status(ctx.client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket rep113")
    require_status(ctx.client.request("PUT", f"/{bucket}/mixed.txt", body=b"before-del"), 200, "PUT mixed.txt")
    ctx.telemetry.trigger_action("set_peer_mixed_version", {"peer": "site2", "mixed": True})
    t0 = time.monotonic()
    require_status(ctx.client.request("DELETE", f"/{bucket}/mixed.txt"), (200, 204), "DELETE on primary during mixed-version repl")
    elapsed = time.monotonic() - t0
    if elapsed > 5.0:
        raise CaseFailed(f"mixed-version replicated DELETE hung ({elapsed:.2f}s)")
    s2_head = ctx.site2_client.request("HEAD", f"/{bucket}/mixed.txt")
    require_status(s2_head, 404, "Site 2 reflects replicated delete marker")
    return {"bucket": bucket, "delete_ms": round(elapsed * 1000.0, 2)}


CASES = {
    "STOR-138": ("QuotaV2ShardedReclaimAndEnforcement", case_stor_138),
    "STOR-139": ("CompressedSseRawMovementIntegrity", case_stor_139),
    "STOR-140": ("LargeFlatBucketListingLatencyAndZero503", case_stor_140),
    "TBL-108": ("AwsSdkCreateTableAndVectorBucket", case_tbl_108),
    "TBL-109": ("RenameTableCrashRecoveryNo503Deadlock", case_tbl_109),
    "TBL-110": ("EmptyCatalogDeleteBucketAndCreateLatency", case_tbl_110),
    "TBL-111": ("CrossNodeTableEnablementAndVendedCredIsolation", case_tbl_111),
    "TBL-112": ("TableMergeOverwriteAndDeleteRegression", case_tbl_112),
    "TBL-113": ("VectorBucketDeletePreservesNonemptyIndex", case_tbl_113),
    "EVT-109": ("RecreatedBucketZeroGhostEvents", case_evt_109),
    "EVT-110": ("UnreachableTargetQuarantineAndBareDelete", case_evt_110),
    "EVT-111": ("DeleteMarkerCreatedIncludesVersionId", case_evt_111),
    "EVT-112": ("KafkaKeyDecodeAndPartitionAffinity", case_evt_112),
    "AUD-108": ("AuditLogsRealIamAccessKeyAndDeleteObjectsKeys", case_aud_108),
    "SITE-107": ("VersionedSiteReplBulkDeleteZero503AndDiskReclaim", case_site_107),
    "SITE-108": ("ForceDeleteAndGovernancePurgePropagation", case_site_108),
    "SITE-109": ("UnreachablePeerRemoveAllAndSecretTagSync", case_site_109),
    "REP-112": ("GenericS3TargetNoDuplicateVersions", case_rep_112),
    "REP-113": ("MixedVersionReplicatedDeleteNoHang", case_rep_113),
}


def _extra_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--peer-endpoint", default=os.environ.get("RUSTFS_PEER_ENDPOINT"))
    parser.add_argument("--site2-endpoint", default=os.environ.get("RUSTFS_SITE2_ENDPOINT"))
    parser.add_argument("--generic-s3-endpoint", default=os.environ.get("RUSTFS_GENERIC_S3_ENDPOINT"))
    parser.add_argument("--collector-url", default=os.environ.get("RUSTFS_COLLECTOR_URL"))
    parser.add_argument("--flat-object-count", type=int, default=120)
    parser.add_argument("--bulk-delete-count", type=int, default=1000)


def _build_ctx(args: argparse.Namespace, client: SigV4Client) -> EnterpriseContext:
    peer = SigV4Client(args.peer_endpoint or client.endpoint, client.access_key, client.secret_key, region=client.region)
    site2 = SigV4Client(args.site2_endpoint or client.endpoint, client.access_key, client.secret_key, region=client.region)
    generic = SigV4Client(args.generic_s3_endpoint or client.endpoint, client.access_key, client.secret_key, region=client.region)
    return EnterpriseContext(
        client=client,
        peer_client=peer,
        site2_client=site2,
        generic_s3_client=generic,
        telemetry=HttpEnterpriseTelemetryHook(collector_url=args.collector_url, client=client),
        flat_object_count=args.flat_object_count,
        bulk_delete_count=args.bulk_delete_count,
    )


def main(argv: Sequence[str] | None = None) -> int:
    return run_case_suite("storage-enterprise-regressions", CASES, argv, extra_args=_extra_args, build_context=_build_ctx)


if __name__ == "__main__":
    raise SystemExit(main())
