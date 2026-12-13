#!/usr/bin/env python3
"""Unit & mutation tests for scripts/storage_enterprise_regressions.py."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
import unittest
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.lib.s3_sigv4 import CaseFailed, SigV4Client
from scripts import storage_enterprise_regressions as mod


class _MockEnterpriseState:
    def __init__(self, defect: str | None = None) -> None:
        self.defect = defect
        self.lock = threading.Lock()
        self.buckets: dict[str, dict] = {}
        self.objects: dict[str, dict[str, list[dict]]] = {}  # primary
        self.site2_objects: dict[str, dict[str, list[dict]]] = {}
        self.site2_buckets: set[str] = set()
        self.generic_objects: dict[str, dict[str, list[dict]]] = {}
        self.quotas: dict[str, int] = {}
        self.usage: dict[str, int] = {}
        self.reclaimed_blocked: set[str] = set()
        self.vector_buckets: dict[str, dict[str, list[dict]]] = {}
        self.table_buckets: dict[str, dict] = {}
        self.events: dict[str, list[dict]] = {"evt109": [], "evt111": [], "kafka": []}
        self.audit: dict[str, list[dict]] = {}
        self.notif_rules: dict[str, bool] = {}
        self.targets: set[str] = set()
        self.tags: dict[tuple[str, str], str] = {}
        self.counter = 0

    def next_id(self, pfx: str) -> str:
        self.counter += 1
        return f"{pfx}-{self.counter}"


def _make_handler(state: _MockEnterpriseState, role: str):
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

        def _err(self, status: int, code: str):
            self._send(status, f"<Error><Code>{code}</Code></Error>".encode(), {"Content-Type": "application/xml"})

        def _read_body(self) -> bytes:
            n = int(self.headers.get("Content-Length", "0") or "0")
            return self.rfile.read(n) if n > 0 else b""

        def _caller(self) -> str:
            auth = self.headers.get("Authorization", "")
            return auth.split("Credential=", 1)[1].split("/", 1)[0] if "Credential=" in auth else ""

        def _parse(self):
            sp = urllib.parse.urlsplit(self.path)
            raw = urllib.parse.unquote(sp.path).lstrip("/")
            bucket, key = raw.split("/", 1) if "/" in raw else (raw, "")
            q = dict(urllib.parse.parse_qsl(sp.query, keep_blank_values=True))
            return sp.path, bucket, key, q

        def do_PUT(self):
            full_path, bucket, key, q = self._parse()
            body = self._read_body()
            with state.lock:
                # Admin Quota v2
                if full_path == "/rustfs/admin/v3/set-bucket-quota":
                    b = q["bucket"]
                    state.quotas[b] = int(json.loads(body.decode())["quota"])
                    state.usage.setdefault(b, 0)
                    self._send(200)
                    return
                if full_path.startswith("/rustfs/admin/v3/notification/targets/"):
                    state.targets.add(full_path.rsplit("/", 1)[-1])
                    self._send(200)
                    return

                # S3 Tables CreateTableBucket / CreateTable
                if full_path == "/buckets":
                    name = json.loads(body.decode())["name"]
                    state.table_buckets[name] = {"tables": set(), "rename_locked": False}
                    arn = "" if state.defect == "tbl108_missing_arn" else f"arn:aws:s3tables:us-east-1:123456789012:bucket/{name}"
                    self._send(200, json.dumps({"arn": arn}).encode())
                    return
                if full_path.startswith("/tables/"):
                    parts = full_path.strip("/").split("/")
                    tb = parts[1]
                    tname = json.loads(body.decode())["name"]
                    state.table_buckets[tb]["tables"].add(tname)
                    self._send(200, json.dumps({"tableARN": f"arn:table:{tb}:{tname}"}).encode())
                    return

                # Bucket-level operations
                if not key:
                    if "versioning" in q:
                        self._send(200)
                        return
                    if "notification" in q:
                        state.notif_rules[bucket] = True
                        self._send(200)
                        return
                    state.buckets[bucket] = {"recreated": bucket in state.buckets}
                    state.objects.setdefault(bucket, {})
                    state.site2_buckets.add(bucket)
                    state.site2_objects.setdefault(bucket, {})
                    state.generic_objects.setdefault(bucket, {})
                    self._send(200)
                    return

                # Tagging
                if "tagging" in q:
                    state.tags[(bucket, key)] = body.decode("utf-8", errors="replace")
                    self._send(200)
                    return

                # Quota checks for STOR-138
                if bucket in state.quotas:
                    if role == "peer" and state.defect == "stor138_peer_stale_quota":
                        self._send(200)
                        return
                    limit = state.quotas[bucket]
                    eff_size = len(body)
                    copy_src = self.headers.get("x-amz-copy-source")
                    if copy_src:
                        sb, sk = copy_src.lstrip("/").split("/", 1)
                        eff_size = len(state.objects[sb][sk][-1]["body"])
                        if state.usage[bucket] + eff_size > limit and state.defect == "stor138_copy_bypass":
                            self._send(200)
                            return
                    if "uploadId" in q and state.usage[bucket] + eff_size > limit and state.defect == "stor138_uploadpart_bypass":
                        self._send(200)
                        return
                    if key.endswith("/") and state.usage[bucket] + eff_size > limit and state.defect == "stor138_slash_bypass":
                        self._send(200)
                        return
                    if key == "reclaimed-shard.bin" and state.defect == "stor138_no_reclaim":
                        self._err(507, "QuotaExceeded")
                        return
                    if state.usage[bucket] + eff_size > limit:
                        self._err(507, "QuotaExceeded")
                        return
                    state.usage[bucket] += eff_size

                if "uploadId" in q:
                    self._send(200, b"", {"ETag": '"p"'})
                    return

                vid = state.next_id("v")
                rec = {
                    "body": body,
                    "version_id": vid,
                    "sse": self.headers.get("x-amz-server-side-encryption"),
                    "delete_marker": False,
                }
                state.objects.setdefault(bucket, {}).setdefault(key, []).append(rec)
                state.site2_objects.setdefault(bucket, {}).setdefault(key, []).append(dict(rec))
                state.generic_objects.setdefault(bucket, {}).setdefault(key, []).append(dict(rec))
                if state.defect == "rep112_duplicate_version":
                    state.generic_objects[bucket][key].append(dict(rec, version_id=state.next_id("dup")))
                elif state.defect == "rep112_mask_latest" and len(state.generic_objects[bucket][key]) > 1:
                    state.generic_objects[bucket][key][-1]["body"] = b"stale-v1"

                # Notification events
                if state.notif_rules.get(bucket) or state.defect == "evt109_ghost_event":
                    if key == "after-recreate.txt" and state.defect == "evt109_ghost_event":
                        state.events["evt109"].append({"bucket": bucket, "key": key})
                if bucket.startswith("evt112"):
                    decoded = key.replace(" ", "+") if state.defect == "evt112_bad_decode" else key
                    part = len(state.events["kafka"]) if state.defect == "evt112_split_partition" else 2
                    state.events["kafka"].append({"bucket": bucket, "decoded_key": decoded, "partition": part})

                self._send(200, b"", {"x-amz-version-id": vid, "ETag": '"ok"'})

        def do_POST(self):
            full_path, bucket, key, q = self._parse()
            body = self._read_body()
            caller = self._caller()
            with state.lock:
                if full_path == "/CreateVectorBucket":
                    name = json.loads(body.decode())["vectorBucketName"]
                    if state.defect == "tbl108_vector_400":
                        self._err(400, "InvalidRequest")
                        return
                    if name in state.vector_buckets:
                        self._err(409, "ConflictException")
                        return
                    state.vector_buckets[name] = {}
                    self._send(200, json.dumps({"vectorBucketArn": f"arn:aws:s3vectors:us-east-1:123456789012:bucket/{name}"}).encode())
                    return
                if full_path in {"/GetVectorBucket", "/DeleteVectorBucket", "/CreateIndex", "/DeleteIndex", "/PutVectors", "/GetVectors"}:
                    request = json.loads(body)
                    name = request["vectorBucketName"]
                    if name not in state.vector_buckets:
                        self._err(404, "NotFoundException")
                        return
                    indexes = state.vector_buckets[name]
                    if full_path == "/DeleteVectorBucket":
                        if indexes and state.defect != "tbl113_accept_nonempty":
                            if state.defect == "tbl113_lose_vector":
                                for vectors in indexes.values():
                                    vectors.clear()
                            self._err(409, "ConflictException")
                            return
                        if state.defect != "tbl113_empty_delete_noop":
                            del state.vector_buckets[name]
                    elif full_path == "/CreateIndex":
                        indexes[request["indexName"]] = []
                    elif full_path == "/DeleteIndex":
                        del indexes[request["indexName"]]
                    elif full_path == "/PutVectors":
                        indexes[request["indexName"]] = request["vectors"]
                    elif full_path == "/GetVectors":
                        vectors = [v for v in indexes[request["indexName"]] if v["key"] in request["keys"]]
                        self._send(200, json.dumps({"vectors": vectors}).encode())
                        return
                    self._send(200, b"{}")
                    return
                if full_path == "/rustfs/admin/v3/site-replication/remove":
                    st = "pending_remove" if state.defect == "site109_pending_remove" else "removed"
                    self._send(200, json.dumps({"status": st}).encode())
                    return
                if "uploads" in q:
                    self._send(200, f"<InitiateMultipartUploadResult><UploadId>{state.next_id('u')}</UploadId></InitiateMultipartUploadResult>".encode())
                    return
                if not key and "delete" in q:
                    if bucket.startswith("site107") and state.defect == "site107_bulk_503":
                        self._err(503, "ServiceUnavailable")
                        return
                    root = ET.fromstring(body)
                    deleted_keys = []
                    for obj in root.iter():
                        if obj.tag.rsplit("}", 1)[-1] == "Object":
                            k = next((c.text for c in obj if c.tag.rsplit("}", 1)[-1] == "Key"), "")
                            deleted_keys.append(k)
                            state.objects.get(bucket, {}).pop(k, None)
                            if state.defect != "site107_no_disk_reclaim":
                                state.site2_objects.get(bucket, {}).pop(k, None)
                    ak = "root" if state.defect == "aud108_wrong_ak" else caller
                    logged_keys = deleted_keys[:1] if state.defect == "aud108_missing_keys" else deleted_keys
                    state.audit.setdefault(bucket, []).append(
                        {"api": "DeleteMultipleObjects", "accessKey": ak, "deletedKeys": logged_keys}
                    )
                    xml = "<DeleteResult>" + "".join(f"<Deleted><Key>{k}</Key></Deleted>" for k in deleted_keys) + "</DeleteResult>"
                    self._send(200, xml.encode())
                    return
                self._err(400, "InvalidRequest")

        def do_GET(self):
            full_path, bucket, key, q = self._parse()
            caller = self._caller()
            with state.lock:
                if full_path == "/rustfs/admin/v3/info":
                    self._send(200, b'{"status":"ok"}')
                    return
                if full_path.startswith("/buckets/"):
                    tb = full_path.split("/")[2]
                    if role == "peer" and state.defect == "tbl111_peer_unaware":
                        self._err(404, "NotFound")
                        return
                    if tb in state.table_buckets:
                        self._send(200, json.dumps({"name": tb}).encode())
                    else:
                        self._err(404, "NotFound")
                    return
                if full_path.startswith("/tables/") and full_path.endswith("/credentials"):
                    self._send(200, json.dumps({"accessKeyId": "VENDED-TABLE-A", "secretAccessKey": "vsk", "sessionToken": "vst"}).encode())
                    return
                if full_path.startswith("/tables/"):
                    tb = full_path.split("/")[2]
                    info = state.table_buckets.get(tb, {})
                    if info.get("rename_locked"):
                        self._err(503, "ServiceUnavailable")
                        return
                    self._send(200, json.dumps({"name": "orders_v2", "active_rename_id": None}).encode())
                    return

                # Vended table credential isolation (TBL-111)
                if caller == "VENDED-TABLE-A":
                    if key.startswith("table_a/"):
                        self._send(200, b'{"table":"a"}')
                    elif state.defect == "tbl111_vended_leaks_b":
                        self._send(200, b'{"table":"b"}')
                    else:
                        self._err(403, "AccessDenied")
                    return

                if "tagging" in q:
                    val = "<Tagging><TagSet/></Tagging>" if state.defect == "site109_missing_tag" else state.tags.get((bucket, key), "")
                    self._send(200, val.encode())
                    return

                store = state.generic_objects if role == "generic" else (state.site2_objects if role == "site2" else state.objects)
                if not key:
                    if "versions" in q:
                        prefix = q.get("prefix", "")
                        parts = ["<ListVersionsResult>"]
                        for k, hist in sorted(store.get(bucket, {}).items()):
                            if prefix and not k.startswith(prefix):
                                continue
                            for r in hist:
                                parts.append(f"<Version><Key>{k}</Key><VersionId>{r['version_id']}</VersionId></Version>")
                        parts.append("</ListVersionsResult>")
                        self._send(200, "".join(parts).encode())
                        return
                    if bucket.startswith("stor140") and state.defect == "stor140_list_503":
                        self._err(503, "ServiceUnavailable")
                        return
                    keys = sorted(store.get(bucket, {}).keys())
                    max_keys = int(q.get("max-keys", "1000"))
                    start = int(q.get("continuation-token", "0") or "0")
                    page = keys[start : start + max_keys]
                    trunc = (start + max_keys) < len(keys)
                    parts = ["<ListBucketResult>", f"<IsTruncated>{'true' if trunc else 'false'}</IsTruncated>"]
                    if trunc:
                        parts.append(f"<NextContinuationToken>{start + max_keys}</NextContinuationToken>")
                    for k in page:
                        parts.append(f"<Contents><Key>{k}</Key></Contents>")
                    parts.append("</ListBucketResult>")
                    self._send(200, "".join(parts).encode())
                    return

                hist = store.get(bucket, {}).get(key, [])
                if not hist:
                    self._err(404, "NoSuchKey")
                    return
                rec = hist[-1]
                hdrs = {}
                if rec.get("sse") and state.defect != "stor139_lose_sse":
                    hdrs["x-amz-server-side-encryption"] = rec["sse"]
                body_out = b"corrupted" if (state.defect == "stor139_corrupt_body" and key == "comp-sse.txt") else rec["body"]
                self._send(200, body_out, hdrs)

        def do_HEAD(self):
            _, bucket, key, _ = self._parse()
            with state.lock:
                if role == "site2":
                    if not key:
                        if bucket in state.site2_buckets:
                            self._send(200)
                        else:
                            self._send(404)
                        return
                    hist = state.site2_objects.get(bucket, {}).get(key, [])
                    self._send(200 if hist else 404)
                    return
                self._send(200 if key in state.objects.get(bucket, {}) else 404)

        def do_DELETE(self):
            full_path, bucket, key, q = self._parse()
            with state.lock:
                if full_path.startswith("/rustfs/admin/v3/notification/targets/"):
                    if state.defect == "evt110_delete_target_500":
                        self._err(500, "InternalError")
                        return
                    state.targets.discard(full_path.rsplit("/", 1)[-1])
                    self._send(204)
                    return
                if full_path.startswith("/tables/"):
                    parts = full_path.strip("/").split("/")
                    state.table_buckets[parts[1]]["tables"].discard(parts[3])
                    self._send(204)
                    return
                if full_path.startswith("/buckets/"):
                    tb = full_path.split("/")[2]
                    if state.defect == "tbl110_bucket_not_empty":
                        self._err(409, "BucketNotEmpty")
                        return
                    state.table_buckets.pop(tb, None)
                    self._send(204)
                    return
                if not key:
                    if state.defect != "evt109_ghost_event":
                        state.notif_rules.pop(bucket, None)
                    state.objects.pop(bucket, None)
                    if self.headers.get("x-minio-force-delete") == "true" and state.defect != "site108_no_force_prop":
                        state.site2_buckets.discard(bucket)
                        state.site2_objects.pop(bucket, None)
                    self._send(204)
                    return

                hist = state.objects.get(bucket, {}).pop(key, [])
                if bucket in state.usage and hist:
                    state.usage[bucket] = max(0, state.usage[bucket] - sum(len(r["body"]) for r in hist))
                dm_vid = state.next_id("dm")
                if bucket.startswith("evt111"):
                    ev_vid = "" if state.defect == "evt111_empty_vid" else dm_vid
                    state.events["evt111"].append({"eventName": "s3:ObjectRemoved:DeleteMarkerCreated", "key": key, "versionId": ev_vid})
                if state.defect not in ("site108_no_gov_prop", "rep113_site2_never_deletes"):
                    state.site2_objects.get(bucket, {}).pop(key, None)
                self._send(204, b"", {"x-amz-version-id": dm_vid})

    return Handler


class _MockTelemetryHook:
    def __init__(self, state: _MockEnterpriseState) -> None:
        self.state = state

    def fetch_events(self, target_id: str) -> list[dict[str, Any]]:
        with self.state.lock:
            return list(self.state.events.get(target_id, []))

    def fetch_audit_entries(self, bucket: str) -> list[dict[str, Any]]:
        with self.state.lock:
            return list(self.state.audit.get(bucket, []))

    def site_disk_bytes(self, site: str, bucket: str) -> int:
        with self.state.lock:
            return sum(
                len(rec["body"])
                for hist in self.state.site2_objects.get(bucket, {}).values()
                for rec in hist
            )

    def trigger_action(self, action: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        p = dict(params or {})
        with self.state.lock:
            if action == "inject_table_rename_crash":
                if self.state.defect == "tbl109_wedged_503":
                    self.state.table_buckets[p["table_bucket"]]["rename_locked"] = True
                return {"recovered": self.state.defect != "tbl109_wedged_503"}
            if action == "table_merge_overwrite_delete":
                if self.state.defect == "tbl112_ghost_row":
                    return {"final_rows": [{"id": 1, "val": "ghost"}, {"id": 2, "val": "updated"}, {"id": 3, "val": "inserted"}]}
                return {"final_rows": [{"id": 2, "val": "updated"}, {"id": 3, "val": "inserted"}]}
            return {"ok": True}


class StorageEnterpriseRegressionsTests(unittest.TestCase):
    def _run_case(self, case_id: str, defect: str | None = None):
        state = _MockEnterpriseState(defect=defect)
        srvs = {}
        threads = []
        for role in ("primary", "peer", "site2", "generic"):
            srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state, role))
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            srvs[role] = srv
            threads.append(t)
        try:
            ctx = mod.EnterpriseContext(
                client=SigV4Client(f"http://127.0.0.1:{srvs['primary'].server_port}", "ak", "sk"),
                peer_client=SigV4Client(f"http://127.0.0.1:{srvs['peer'].server_port}", "ak", "sk"),
                site2_client=SigV4Client(f"http://127.0.0.1:{srvs['site2'].server_port}", "ak", "sk"),
                generic_s3_client=SigV4Client(f"http://127.0.0.1:{srvs['generic'].server_port}", "ak", "sk"),
                telemetry=_MockTelemetryHook(state),
                flat_object_count=25,
                bulk_delete_count=20,
            )
            _, fn = mod.CASES[case_id]
            return fn(ctx)
        finally:
            for srv in srvs.values():
                srv.shutdown()
                srv.server_close()
            for t in threads:
                t.join(timeout=2)

    def test_all_enterprise_cases_pass(self):
        self.assertEqual(len(mod.CASES), 19)
        for cid in mod.CASES:
            with self.subTest(case=cid):
                res = self._run_case(cid)
                self.assertIsInstance(res, dict)

    def test_mutations_fail_every_enterprise_oracle(self):
        mutations = [
            ("STOR-138", "stor138_peer_stale_quota"),
            ("STOR-138", "stor138_no_reclaim"),
            ("STOR-138", "stor138_uploadpart_bypass"),
            ("STOR-138", "stor138_slash_bypass"),
            ("STOR-138", "stor138_copy_bypass"),
            ("STOR-139", "stor139_corrupt_body"),
            ("STOR-139", "stor139_lose_sse"),
            ("STOR-140", "stor140_list_503"),
            ("TBL-108", "tbl108_missing_arn"),
            ("TBL-108", "tbl108_vector_400"),
            ("TBL-109", "tbl109_wedged_503"),
            ("TBL-110", "tbl110_bucket_not_empty"),
            ("TBL-111", "tbl111_peer_unaware"),
            ("TBL-111", "tbl111_vended_leaks_b"),
            ("TBL-112", "tbl112_ghost_row"),
            ("TBL-113", "tbl113_accept_nonempty"),
            ("TBL-113", "tbl113_lose_vector"),
            ("TBL-113", "tbl113_empty_delete_noop"),
            ("EVT-109", "evt109_ghost_event"),
            ("EVT-110", "evt110_delete_target_500"),
            ("EVT-111", "evt111_empty_vid"),
            ("EVT-112", "evt112_bad_decode"),
            ("EVT-112", "evt112_split_partition"),
            ("AUD-108", "aud108_wrong_ak"),
            ("AUD-108", "aud108_missing_keys"),
            ("SITE-107", "site107_bulk_503"),
            ("SITE-107", "site107_no_disk_reclaim"),
            ("SITE-108", "site108_no_gov_prop"),
            ("SITE-108", "site108_no_force_prop"),
            ("SITE-109", "site109_missing_tag"),
            ("SITE-109", "site109_pending_remove"),
            ("REP-112", "rep112_duplicate_version"),
            ("REP-112", "rep112_mask_latest"),
            ("REP-113", "rep113_site2_never_deletes"),
        ]
        for cid, defect in mutations:
            with self.subTest(case=cid, defect=defect):
                with self.assertRaises(CaseFailed):
                    self._run_case(cid, defect=defect)


if __name__ == "__main__":
    unittest.main()
