"""Comprehensive unittest suite for scripts/rolling_upgrade_rollback.py.

Includes a real loopback 4-node HTTP/S3/Admin-v3 cluster simulator tracking:
  - Per-node binary version (`1.0.4` OLD vs `1.0.5` NEW) and online/crashed state
  - 3-of-4 erasure read/write quorum & `/minio/health/cluster` readiness
  - Multi-part uploads (including cross-version initiation vs completion)
  - Object versioning, historical version chains, and DeleteMarkers
  - WORM Object Lock (`COMPLIANCE`, `GOVERNANCE`, `LegalHold=ON`, governance-bypass)
  - Server-Side Encryption (`SSE-S3`, `SSE-C`, `SSE-KMS`)
  - Bucket Policy, Bucket/Object Tagging, Lifecycle ILM, and Admin v3 Quota
  - Targeted fault injection for mixed-version RPC failure, silent rollback corruption,
    WORM retention loss, 5xx spikes during node bounce, and fail-closed downgrades.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.parse
import uuid
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

sys.path.insert(0, str(Path(__file__).resolve().parent / "scripts"))
from scripts import rolling_upgrade_rollback as rur
from scripts import upgrade_evidence as evidence


OLD_VER = "1.0.4"
NEW_VER = "1.0.5"
ACCESS_KEY = "sim-admin"
SECRET_KEY = "sim-secret-canary-key"


@dataclass
class FaultInjector:
    """Configurable fault injection knobs for the 4-node cluster simulator."""

    fail_mixed_version_mpu: bool = False
    fail_mixed_version_cas_peerdisk: bool = False
    corrupt_new_era_on_old_read: bool = False
    drop_worm_after_transition: bool = False
    spike_5xx_during_bounce_count: int = 0
    refuse_downgrade_to_old: bool = False
    lose_ssec_enforcement_on_new: bool = False
    drop_quota_after_upgrade: bool = False


@dataclass
class SimVersionObj:
    version_id: str
    body: bytes = b""
    etag: str = ""
    is_delete_marker: bool = False
    written_version: str = OLD_VER
    sse: str = "NONE"
    ssec_key_md5: str = ""
    kms_key_id: str = ""
    tags: dict[str, str] = field(default_factory=dict)
    retention_mode: str = ""
    retain_until: str = ""
    legal_hold: str = "OFF"


@dataclass
class SimMultipartUpload:
    upload_id: str
    bucket: str
    key: str
    initiated_version: str
    parts: dict[int, tuple[bytes, str, str]] = field(default_factory=dict)  # part_num -> (bytes, etag, node_ver)


@dataclass
class SimBucket:
    name: str
    versioning: bool = False
    object_lock: bool = False
    policy: dict | None = None
    tags: dict[str, str] = field(default_factory=dict)
    lifecycle_xml: bytes = b""
    quota: dict | None = None
    objects: dict[str, list[SimVersionObj]] = field(default_factory=dict)  # key -> stack (oldest..newest)


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class SimulatedRustfsCluster:
    """In-process 4-node HTTP/S3 cluster simulator with real TCP endpoints."""

    def __init__(self, faults: FaultInjector | None = None, node_count: int = 4) -> None:
        self.faults = faults or FaultInjector()
        self.lock = threading.RLock()
        self.node_count = node_count
        self.node_versions: list[str] = [OLD_VER] * node_count
        self.node_online: list[bool] = [True] * node_count
        self.crash_events: list[int] = []
        self.transition_count = 0
        self.buckets: dict[str, SimBucket] = {}
        self.mpus: dict[str, SimMultipartUpload] = {}
        self._servers: list[ReusableThreadingHTTPServer] = []
        self._threads: list[threading.Thread] = []
        self.endpoints: list[str] = []

        for idx in range(node_count):
            handler_cls = self._make_handler(idx)
            srv = ReusableThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, name=f"sim-rustfs-n{idx + 1}", daemon=True)
            t.start()
            self._servers.append(srv)
            self._threads.append(t)
            self.endpoints.append(f"http://127.0.0.1:{port}")

    def close(self) -> None:
        for srv in self._servers:
            srv.shutdown()
            srv.server_close()
        for t in self._threads:
            t.join(timeout=5.0)

    def online_count(self) -> int:
        with self.lock:
            return sum(1 for up in self.node_online if up)

    def has_quorum(self) -> bool:
        return self.online_count() >= (self.node_count // 2 + 1)

    def is_mixed_version_window(self) -> bool:
        with self.lock:
            live_vers = {self.node_versions[i] for i in range(self.node_count) if self.node_online[i]}
            return len(live_vers) > 1

    def is_all_old(self) -> bool:
        with self.lock:
            return all(v == OLD_VER for v in self.node_versions)

    def _make_handler(self, node_idx: int):
        cluster = self

        class NodeHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args) -> None:
                return

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length", "0") or "0")
                return self.rfile.read(length) if length > 0 else b""

            def _send(self, status: int, body: bytes = b"", content_type: str = "application/xml",
                      extra_headers: dict[str, str] | None = None) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                if extra_headers:
                    for hk, hv in extra_headers.items():
                        self.send_header(hk, hv)
                self.end_headers()
                if body and self.command != "HEAD":
                    self.wfile.write(body)

            def _s3_error(self, status: int, code: str, message: str) -> None:
                xml = (
                    f"<Error><Code>{escape(code)}</Code>"
                    f"<Message>{escape(message)}</Message>"
                    f"<RequestId>sim-req-{node_idx}</RequestId></Error>"
                ).encode("utf-8")
                self._send(status, xml)

            def _dispatch(self) -> None:
                body = self._read_body()
                with cluster.lock:
                    if not cluster.node_online[node_idx]:
                        # Simulate abrupt dead/closed TCP socket
                        self.close_connection = True
                        return
                    my_ver = cluster.node_versions[node_idx]

                parsed = urllib.parse.urlsplit(self.path)
                raw_path = urllib.parse.unquote(parsed.path)
                qs = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))

                # Health endpoints
                if raw_path in ("/health/ready", "/minio/health/ready"):
                    self._send(200, b"OK", content_type="text/plain")
                    return
                if raw_path == "/minio/health/cluster":
                    ready = cluster.has_quorum()
                    doc = json.dumps({"ready": ready, "node": f"N{node_idx + 1}", "version": my_ver}).encode("utf-8")
                    self._send(200 if ready else 503, doc, content_type="application/json")
                    return

                # Fault injection: 5xx spike during rolling bounce
                with cluster.lock:
                    any_offline_or_mixed = (not all(cluster.node_online)) or cluster.is_mixed_version_window()
                    if any_offline_or_mixed and cluster.faults.spike_5xx_during_bounce_count > 0:
                        if raw_path.startswith("/ha-prober/"):
                            cluster.faults.spike_5xx_during_bounce_count -= 1
                            self._s3_error(503, "ServiceUnavailable", "Simulated 503 spike during rolling bounce")
                            return

                if not cluster.has_quorum():
                    self._s3_error(503, "SlowDown", "Cluster quorum unavailable")
                    return

                # Admin v3 endpoints
                if raw_path.startswith("/rustfs/admin/v3/quota/"):
                    bname = raw_path.rsplit("/", 1)[-1]
                    with cluster.lock:
                        bkt = cluster.buckets.get(bname)
                        if bkt is None:
                            self._send(404, b'{"error":"NoSuchBucket"}', content_type="application/json")
                            return
                        if self.command == "PUT":
                            bkt.quota = json.loads(body.decode("utf-8"))
                            self._send(200, json.dumps(bkt.quota).encode("utf-8"), content_type="application/json")
                            return
                        if self.command == "GET":
                            if cluster.faults.drop_quota_after_upgrade and cluster.transition_count > 0:
                                self._send(200, b'{"quota":0,"quota_type":"HARD"}', content_type="application/json")
                                return
                            self._send(200, json.dumps(bkt.quota or {}).encode("utf-8"), content_type="application/json")
                            return

                # S3 path parsing: /{bucket} or /{bucket}/{key...}
                parts = raw_path.lstrip("/").split("/", 1)
                bucket_name = parts[0] if parts else ""
                obj_key = parts[1] if len(parts) > 1 else ""

                if not obj_key:
                    self._handle_bucket(bucket_name, qs, body, my_ver)
                else:
                    self._handle_object(bucket_name, obj_key, qs, body, my_ver)

            def _handle_bucket(self, bucket_name: str, qs: dict[str, str], body: bytes, _my_ver: str) -> None:
                with cluster.lock:
                    if self.command == "PUT" and not qs:
                        olock = self.headers.get("x-amz-bucket-object-lock-enabled", "").lower() == "true"
                        if bucket_name not in cluster.buckets:
                            cluster.buckets[bucket_name] = SimBucket(
                                name=bucket_name,
                                versioning=olock,
                                object_lock=olock,
                            )
                        self._send(200, b"")
                        return

                    bkt = cluster.buckets.get(bucket_name)
                    if bkt is None:
                        self._s3_error(404, "NoSuchBucket", f"Bucket {bucket_name} does not exist")
                        return

                    if "versioning" in qs and self.command == "PUT":
                        bkt.versioning = b"<Status>Enabled</Status>" in body
                        self._send(200, b"")
                        return

                    if "policy" in qs:
                        if self.command == "PUT":
                            bkt.policy = json.loads(body.decode("utf-8"))
                            self._send(204, b"")
                        elif self.command == "GET":
                            if bkt.policy is None:
                                self._s3_error(404, "NoSuchBucketPolicy", "No policy")
                            else:
                                self._send(200, json.dumps(bkt.policy).encode("utf-8"), content_type="application/json")
                        return

                    if "tagging" in qs:
                        if self.command == "PUT":
                            bkt.tags = rur.S3NodeClient._decode_tagging_xml(body)
                            self._send(204, b"")
                        elif self.command == "GET":
                            self._send(200, rur.S3NodeClient._encode_tagging_xml(bkt.tags))
                        return

                    if "lifecycle" in qs:
                        if self.command == "PUT":
                            bkt.lifecycle_xml = body
                            self._send(200, b"")
                        elif self.command == "GET":
                            if not bkt.lifecycle_xml:
                                self._s3_error(404, "NoSuchLifecycleConfiguration", "No lifecycle")
                            else:
                                self._send(200, bkt.lifecycle_xml)
                        return

                    if "versions" in qs and self.command == "GET":
                        prefix = qs.get("prefix", "")
                        xml_parts = [f'<ListVersionsResult xmlns="{rur.S3_NS}"><Name>{escape(bucket_name)}</Name>']
                        for k, stack in sorted(bkt.objects.items()):
                            if prefix and not k.startswith(prefix):
                                continue
                            for idx_v, ver in enumerate(reversed(stack)):
                                is_latest = "true" if idx_v == 0 else "false"
                                if ver.is_delete_marker:
                                    xml_parts.append(
                                        f"<DeleteMarker><Key>{escape(k)}</Key>"
                                        f"<VersionId>{escape(ver.version_id)}</VersionId>"
                                        f"<IsLatest>{is_latest}</IsLatest></DeleteMarker>"
                                    )
                                else:
                                    xml_parts.append(
                                        f"<Version><Key>{escape(k)}</Key>"
                                        f"<VersionId>{escape(ver.version_id)}</VersionId>"
                                        f"<IsLatest>{is_latest}</IsLatest>"
                                        f"<Size>{len(ver.body)}</Size>"
                                        f'<ETag>"{ver.etag}"</ETag></Version>'
                                    )
                        xml_parts.append("</ListVersionsResult>")
                        self._send(200, "".join(xml_parts).encode("utf-8"))
                        return

                self._s3_error(400, "InvalidRequest", f"Unsupported bucket op {self.command} {qs}")

            def _handle_object(self, bucket_name: str, key: str, qs: dict[str, str], body: bytes, my_ver: str) -> None:
                with cluster.lock:
                    bkt = cluster.buckets.get(bucket_name)
                    if bkt is None:
                        self._s3_error(404, "NoSuchBucket", bucket_name)
                        return

                    # Multipart initiate
                    if "uploads" in qs and self.command == "POST":
                        uid = f"mpu-{uuid.uuid4().hex[:12]}"
                        cluster.mpus[uid] = SimMultipartUpload(
                            upload_id=uid,
                            bucket=bucket_name,
                            key=key,
                            initiated_version=my_ver,
                        )
                        xml = (
                            f'<InitiateMultipartUploadResult xmlns="{rur.S3_NS}">'
                            f"<Bucket>{escape(bucket_name)}</Bucket><Key>{escape(key)}</Key>"
                            f"<UploadId>{uid}</UploadId></InitiateMultipartUploadResult>"
                        ).encode("utf-8")
                        self._send(200, xml)
                        return

                    # Multipart UploadPart / Complete
                    if "uploadId" in qs:
                        uid = qs["uploadId"]
                        mpu = cluster.mpus.get(uid)
                        if mpu is None:
                            self._s3_error(404, "NoSuchUpload", uid)
                            return
                        if self.command == "PUT" and "partNumber" in qs:
                            pnum = int(qs["partNumber"])
                            if (
                                cluster.faults.fail_mixed_version_mpu
                                and cluster.is_mixed_version_window()
                                and mpu.initiated_version != my_ver
                            ):
                                self._s3_error(500, "PeerDiskWireVersionMismatch", "Simulated mixed-version UploadPart RPC failure")
                                return
                            etag = hashlib.md5(body).hexdigest()
                            mpu.parts[pnum] = (body, etag, my_ver)
                            self._send(200, b"", extra_headers={"ETag": f'"{etag}"'})
                            return
                        if self.command == "POST":
                            if (
                                cluster.faults.fail_mixed_version_mpu
                                and cluster.is_mixed_version_window()
                                and (mpu.initiated_version != my_ver or any(p[2] != my_ver for p in mpu.parts.values()))
                            ):
                                self._s3_error(500, "PeerDiskWireVersionMismatch", "Simulated mixed-version CompleteMPU RPC failure")
                                return
                            root = ET.fromstring(body)
                            ordered_chunks: list[bytes] = []
                            etags_bin = bytearray()
                            for elem in root:
                                if elem.tag.rsplit("}", 1)[-1] == "Part":
                                    pnum = 0
                                    petag = ""
                                    for c in elem:
                                        ct = c.tag.rsplit("}", 1)[-1]
                                        if ct == "PartNumber" and c.text:
                                            pnum = int(c.text.strip())
                                        elif ct == "ETag" and c.text:
                                            petag = c.text.strip().strip('"')
                                    stored = mpu.parts.get(pnum)
                                    if stored is None or stored[1] != petag:
                                        self._s3_error(400, "InvalidPart", f"part {pnum} mismatch")
                                        return
                                    ordered_chunks.append(stored[0])
                                    etags_bin.extend(bytes.fromhex(petag))
                            combined = b"".join(ordered_chunks)
                            final_etag = f"{hashlib.md5(bytes(etags_bin)).hexdigest()}-{len(ordered_chunks)}"
                            vid = f"v-{uuid.uuid4().hex[:10]}" if bkt.versioning else ""
                            obj = SimVersionObj(
                                version_id=vid,
                                body=combined,
                                etag=final_etag,
                                written_version=my_ver,
                            )
                            if bkt.versioning:
                                bkt.objects.setdefault(key, []).append(obj)
                            else:
                                bkt.objects[key] = [obj]
                            cluster.mpus.pop(uid, None)
                            xml = (
                                f'<CompleteMultipartUploadResult xmlns="{rur.S3_NS}">'
                                f"<Bucket>{escape(bucket_name)}</Bucket><Key>{escape(key)}</Key>"
                                f'<ETag>"{final_etag}"</ETag></CompleteMultipartUploadResult>'
                            ).encode("utf-8")
                            self._send(200, xml)
                            return

                    # Subresources: tagging, retention, legal-hold
                    target_vid = qs.get("versionId", "")
                    stack = bkt.objects.get(key, [])

                    def resolve_version() -> SimVersionObj | None:
                        if not stack:
                            return None
                        if target_vid:
                            return next((v for v in stack if v.version_id == target_vid), None)
                        return stack[-1]

                    if "tagging" in qs:
                        ver_obj = resolve_version()
                        if ver_obj is None or ver_obj.is_delete_marker:
                            self._s3_error(404, "NoSuchKey", key)
                            return
                        if self.command == "PUT":
                            ver_obj.tags = rur.S3NodeClient._decode_tagging_xml(body)
                            self._send(200, b"")
                        elif self.command == "GET":
                            self._send(200, rur.S3NodeClient._encode_tagging_xml(ver_obj.tags))
                        return

                    if "retention" in qs:
                        ver_obj = resolve_version()
                        if ver_obj is None or ver_obj.is_delete_marker:
                            self._s3_error(404, "NoSuchKey", key)
                            return
                        if self.command == "PUT":
                            r_root = ET.fromstring(body)
                            for c in r_root:
                                ct = c.tag.rsplit("}", 1)[-1]
                                if ct == "Mode" and c.text:
                                    ver_obj.retention_mode = c.text.strip()
                                elif ct == "RetainUntilDate" and c.text:
                                    ver_obj.retain_until = c.text.strip()
                            self._send(200, b"")
                        elif self.command == "GET":
                            mode = "" if (cluster.faults.drop_worm_after_transition and cluster.transition_count > 0) else ver_obj.retention_mode
                            xml = (
                                f'<Retention xmlns="{rur.S3_NS}">'
                                f"<Mode>{mode}</Mode>"
                                f"<RetainUntilDate>{ver_obj.retain_until}</RetainUntilDate>"
                                f"</Retention>"
                            ).encode("utf-8")
                            self._send(200, xml)
                        return

                    if "legal-hold" in qs:
                        ver_obj = resolve_version()
                        if ver_obj is None or ver_obj.is_delete_marker:
                            self._s3_error(404, "NoSuchKey", key)
                            return
                        if self.command == "PUT":
                            lh_root = ET.fromstring(body)
                            for c in lh_root:
                                if c.tag.rsplit("}", 1)[-1] == "Status" and c.text:
                                    ver_obj.legal_hold = c.text.strip()
                            self._send(200, b"")
                        elif self.command == "GET":
                            hold = "OFF" if (cluster.faults.drop_worm_after_transition and cluster.transition_count > 0) else ver_obj.legal_hold
                            xml = f'<LegalHold xmlns="{rur.S3_NS}"><Status>{hold}</Status></LegalHold>'.encode("utf-8")
                            self._send(200, xml)
                        return

                    # Standard PUT Object (including If-Match CAS & SSE)
                    if self.command == "PUT":
                        if_match = self.headers.get("If-Match", "").strip().strip('"')
                        if if_match:
                            cur = stack[-1] if stack and not stack[-1].is_delete_marker else None
                            if cur is None or cur.etag != if_match:
                                self._s3_error(412, "PreconditionFailed", "If-Match ETag mismatch")
                                return
                        etag = hashlib.md5(body).hexdigest()
                        vid = f"v-{uuid.uuid4().hex[:10]}" if bkt.versioning else ""
                        sse_hdr = self.headers.get("x-amz-server-side-encryption", "")
                        ssec_algo = self.headers.get("x-amz-server-side-encryption-customer-algorithm", "")
                        ssec_md5 = self.headers.get("x-amz-server-side-encryption-customer-key-md5", "")
                        kms_kid = self.headers.get("x-amz-server-side-encryption-aws-kms-key-id", "")
                        sse_mode = "SSE-C" if ssec_algo == "AES256" else ("SSE-S3" if sse_hdr == "AES256" else ("SSE-KMS" if sse_hdr == "aws:kms" else "NONE"))
                        obj = SimVersionObj(
                            version_id=vid,
                            body=body,
                            etag=etag,
                            written_version=my_ver,
                            sse=sse_mode,
                            ssec_key_md5=ssec_md5,
                            kms_key_id=kms_kid,
                        )
                        if bkt.versioning:
                            bkt.objects.setdefault(key, []).append(obj)
                        else:
                            bkt.objects[key] = [obj]
                        resp_h = {"ETag": f'"{etag}"'}
                        if vid:
                            resp_h["x-amz-version-id"] = vid
                        if sse_mode == "SSE-S3":
                            resp_h["x-amz-server-side-encryption"] = "AES256"
                        elif sse_mode == "SSE-KMS":
                            resp_h["x-amz-server-side-encryption"] = "aws:kms"
                        elif sse_mode == "SSE-C":
                            resp_h["x-amz-server-side-encryption-customer-algorithm"] = "AES256"
                            resp_h["x-amz-server-side-encryption-customer-key-md5"] = ssec_md5
                        self._send(200, b"", extra_headers=resp_h)
                        return

                    # GET / HEAD Object
                    if self.command in ("GET", "HEAD"):
                        ver_obj = resolve_version()
                        if ver_obj is None or (ver_obj.is_delete_marker and not target_vid):
                            self._s3_error(404, "NoSuchKey", key)
                            return
                        if ver_obj.is_delete_marker and target_vid:
                            self._send(405, b"", extra_headers={"x-amz-delete-marker": "true"})
                            return

                        # Fault injection: cross-version PeerDisk read failure on mixed-window objects
                        if (
                            cluster.faults.fail_mixed_version_cas_peerdisk
                            and bucket_name != "ha-prober"
                            and cluster.is_mixed_version_window()
                            and ver_obj.written_version != my_ver
                        ):
                            self._s3_error(500, "PeerDiskWireVersionMismatch", "Simulated PeerDisk cross-version read error")
                            return

                        # SSE-C check
                        if ver_obj.sse == "SSE-C" and not (
                            cluster.faults.lose_ssec_enforcement_on_new and my_ver == NEW_VER
                        ):
                            req_algo = self.headers.get("x-amz-server-side-encryption-customer-algorithm", "")
                            req_md5 = self.headers.get("x-amz-server-side-encryption-customer-key-md5", "")
                            if req_algo != "AES256" or req_md5 != ver_obj.ssec_key_md5:
                                self._s3_error(403, "AccessDenied", "SSE-C customer key missing or invalid")
                                return

                        payload = ver_obj.body
                        # Fault injection: silent 1-byte corruption of NEW-era data after rolling back to 100% OLD
                        if (
                            self.command == "GET"
                            and cluster.faults.corrupt_new_era_on_old_read
                            and cluster.is_all_old()
                            and ver_obj.written_version == NEW_VER
                            and len(payload) > 0
                        ):
                            mutated = bytearray(payload)
                            mutated[0] ^= 0xFF
                            payload = bytes(mutated)

                        resp_h = {"ETag": f'"{ver_obj.etag}"'}
                        if ver_obj.version_id:
                            resp_h["x-amz-version-id"] = ver_obj.version_id
                        if ver_obj.sse == "SSE-S3":
                            resp_h["x-amz-server-side-encryption"] = "AES256"
                        elif ver_obj.sse == "SSE-KMS":
                            resp_h["x-amz-server-side-encryption"] = "aws:kms"
                        elif ver_obj.sse == "SSE-C":
                            resp_h["x-amz-server-side-encryption-customer-algorithm"] = "AES256"
                            resp_h["x-amz-server-side-encryption-customer-key-md5"] = ver_obj.ssec_key_md5
                        self._send(200, payload, content_type="application/octet-stream", extra_headers=resp_h)
                        return

                    # DELETE Object
                    if self.command == "DELETE":
                        if not target_vid:
                            if bkt.versioning:
                                dm_vid = f"dm-{uuid.uuid4().hex[:10]}"
                                bkt.objects.setdefault(key, []).append(
                                    SimVersionObj(version_id=dm_vid, is_delete_marker=True, written_version=my_ver)
                                )
                                self._send(
                                    204,
                                    b"",
                                    extra_headers={"x-amz-version-id": dm_vid, "x-amz-delete-marker": "true"},
                                )
                            else:
                                bkt.objects.pop(key, None)
                                self._send(204, b"")
                            return

                        ver_obj = resolve_version()
                        if ver_obj is None:
                            self._s3_error(404, "NoSuchVersion", target_vid)
                            return

                        bypass = self.headers.get("x-amz-bypass-governance-retention", "").lower() == "true"
                        worm_dropped = cluster.faults.drop_worm_after_transition and cluster.transition_count > 0
                        if not worm_dropped:
                            if ver_obj.legal_hold == "ON":
                                self._s3_error(403, "AccessDenied", "Object is under active LegalHold")
                                return
                            if ver_obj.retention_mode == "COMPLIANCE":
                                self._s3_error(403, "AccessDenied", "Object is locked in COMPLIANCE mode")
                                return
                            if ver_obj.retention_mode == "GOVERNANCE" and not bypass:
                                self._s3_error(403, "AccessDenied", "Object is locked in GOVERNANCE mode")
                                return

                        bkt.objects[key] = [v for v in stack if v.version_id != target_vid]
                        self._send(204, b"", extra_headers={"x-amz-version-id": target_vid})
                        return

                self._s3_error(400, "InvalidRequest", f"Unsupported object op {self.command}")

            do_GET = _dispatch
            do_PUT = _dispatch
            do_POST = _dispatch
            do_HEAD = _dispatch
            do_DELETE = _dispatch

        return NodeHandler


class SimulatedClusterController(rur.ClusterController):
    """`ClusterController` adapter driving `SimulatedRustfsCluster`."""

    def __init__(self, sim: SimulatedRustfsCluster) -> None:
        self.sim = sim
        specs = [
            rur.NodeSpec(index=i, name=f"N{i + 1}", host=f"sim-vm00{i}", endpoint=sim.endpoints[i])
            for i in range(sim.node_count)
        ]
        super().__init__(specs, access_key=ACCESS_KEY, secret_key=SECRET_KEY)

    def get_node_version(self, index: int) -> str:
        with self.sim.lock:
            return self.sim.node_versions[index]

    def switch_node_binary(self, index: int, target_era: str, wait_ready: bool = True) -> None:
        target_ver = OLD_VER if target_era == "OLD" else NEW_VER
        self.mark_bouncing(index, True)
        with self.sim.lock:
            self.sim.node_online[index] = False
            self.sim.transition_count += 1
            if target_era == "OLD" and self.sim.faults.refuse_downgrade_to_old:
                self.sim.node_versions[index] = OLD_VER
                raise rur.StartupRefusedError(
                    f"N{index + 1} (v{OLD_VER}) refused startup: unsupported format version written by v{NEW_VER}"
                )
            self.sim.node_versions[index] = target_ver
            self.sim.node_online[index] = True
        if wait_ready:
            self.wait_node_ready(index, timeout_secs=5.0)
            self.mark_bouncing(index, False)

    def sigkill_node(self, index: int) -> None:
        self.mark_bouncing(index, True)
        with self.sim.lock:
            self.sim.node_online[index] = False
            self.sim.crash_events.append(index)

    def start_node(self, index: int, wait_ready: bool = True) -> None:
        self.mark_bouncing(index, True)
        with self.sim.lock:
            self.sim.node_online[index] = True
        if wait_ready:
            self.wait_node_ready(index, timeout_secs=5.0)
            self.mark_bouncing(index, False)

    def stop_node(self, index: int) -> None:
        self.mark_bouncing(index, True)
        with self.sim.lock:
            self.sim.node_online[index] = False


class RollingUpgradeRollbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out_dir = Path(self.temp.name) / "artifacts"

    def test_ssh_crash_requires_the_selected_systemd_unit_to_stop(self) -> None:
        specs = rur._parse_node_specs("node-a,node-b", "http://127.0.0.1:9000,http://127.0.0.1:9001")
        ctrl = rur.SshSystemdClusterController(specs, ACCESS_KEY, SECRET_KEY, service_name="fixture-only")
        directory = Path(self.temp.name)
        systemd = '''
id() { echo 0; }
pkill() { touch global-kill; return 0; }
systemctl() {
  [[ "${!#}" == fixture-only ]] || return 90
  case "$1" in
    show) cat pid ;;
    kill)
      [[ "$*" == "kill -s SIGKILL -- fixture-only" ]] || return 91
      touch signal-attempt
      [[ "$result" != rejected ]] || return 1
      if [[ "$result" == restarted ]]; then echo 425 >pid; else echo 0 >pid; fi ;;
    *) return 92 ;;
  esac
}
'''
        for outcome, pid, signal_attempted in (("stopped", 424, True), ("rejected", 424, True),
                                                ("restarted", 424, True), ("already-down", 0, False)):
            with self.subTest(outcome=outcome):
                (directory / "pid").write_text(str(pid))
                (directory / "signal-attempt").unlink(missing_ok=True)

                def ssh(host: str, script: str, timeout: float) -> subprocess.CompletedProcess[str]:
                    self.assertEqual(host, "node-b")
                    return subprocess.run(["bash", "-s"], input=systemd + f"result={outcome}\n" + script,
                                          cwd=directory, text=True, capture_output=True, timeout=timeout)

                with patch.object(ctrl, "_ssh", side_effect=ssh):
                    if outcome == "stopped":
                        ctrl.sigkill_node(1)
                    else:
                        with self.assertRaises(rur.RollingUpgradeError) as caught:
                            ctrl.sigkill_node(1)
                        self.assertEqual(caught.exception.code, "CRASH_INJECTION_FAILED")
                self.assertEqual((directory / "signal-attempt").exists(), signal_attempted)
                self.assertFalse((directory / "global-kill").exists())

    def _run_sim(
        self,
        faults: FaultInjector | None = None,
        *,
        skip_rollback: bool = False,
        expect_incompatible_downgrade: bool = False,
        enable_kms: bool = True,
        phase: str = "all",
        state_file: Path | None = None,
    ) -> tuple[dict, SimulatedRustfsCluster]:
        sim = SimulatedRustfsCluster(faults=faults)
        self.addCleanup(sim.close)
        ctrl = SimulatedClusterController(sim)
        cfg = rur.EngineConfig(
            output_dir=self.out_dir,
            phase=phase,
            state_file=state_file,
            skip_rollback=skip_rollback,
            expect_incompatible_downgrade=expect_incompatible_downgrade,
            enable_kms=enable_kms,
            prober_interval_secs=0.01,
            prober_burst_per_step=5,
            crash_delay_ms=5,
            cluster_mode="simulator",
        )
        engine = rur.RollingUpgradeEngine(cfg, ctrl)
        verdict = engine.run()
        return verdict, sim

    def test_1_full_green_rolling_upgrade_crash_and_downgrade_rollback_passes(self) -> None:
        verdict, sim = self._run_sim()
        self.assertEqual(verdict["verdict"], "PASS", json.dumps(verdict, indent=2))
        self.assertEqual(verdict["failure_codes"], [])
        self.assertEqual(verdict["old_version"], OLD_VER)
        self.assertEqual(verdict["new_version"], NEW_VER)
        # Cluster ended back at 100% OLD and recorded N3 (index 2) SIGKILL crash
        self.assertEqual(sim.node_versions, [OLD_VER, OLD_VER, OLD_VER, OLD_VER])
        self.assertIn(2, sim.crash_events)

        cases = {c["id"]: c["status"] for c in verdict["cases"]}
        self.assertEqual(
            cases,
            {
                "UPG-501": "PASS",
                "UPG-502": "PASS",
                "UPG-503": "PASS",
                "UPG-504": "PASS",
                "UPG-505": "PASS",
            },
        )
        prober = verdict["ha_prober"]
        self.assertTrue(prober["sla_passed"])
        self.assertEqual(prober["http_5xx_count"], 0)
        self.assertEqual(prober["corruption_count"], 0)
        self.assertEqual(prober["zero_downtime_availability_pct"], 100.0)
        self.assertGreater(prober["total_ops"], 20)
        self.assertGreaterEqual(prober["latency_ms"]["p99"], prober["latency_ms"]["p50"])

        # Both JSON verdict and Markdown report written & secret-redacted
        verdict_file = self.out_dir / "rolling-upgrade-verdict.json"
        report_file = self.out_dir / "rolling-upgrade-report.md"
        self.assertTrue(verdict_file.is_file())
        self.assertTrue(report_file.is_file())
        self.assertNotIn(SECRET_KEY, verdict_file.read_text() + report_file.read_text())
        evidence.validate_rolling_verdict(verdict_file)
        for cid in ("UPG-501", "UPG-502", "UPG-503", "UPG-504", "UPG-505"):
            matched = evidence.validate_rolling_verdict(verdict_file, cid)
            self.assertEqual(matched["status"], "PASS")

    def test_2_cross_version_peerdisk_or_mpu_failure_in_50_50_window_fails_upg_502(self) -> None:
        for mode, injector in (
            ("mpu", FaultInjector(fail_mixed_version_mpu=True)),
            ("peerdisk", FaultInjector(fail_mixed_version_cas_peerdisk=True)),
        ):
            with self.subTest(mixed_fault=mode):
                shutil.rmtree(self.out_dir, ignore_errors=True)
                verdict, _ = self._run_sim(injector)
                self.assertEqual(verdict["verdict"], "FAIL")
                self.assertIn("P0_MIXED_VERSION_RPC_INCOMPATIBLE", verdict["failure_codes"])
                cases = {c["id"]: c for c in verdict["cases"]}
                self.assertEqual(cases["UPG-501"]["status"], "PASS")
                self.assertEqual(cases["UPG-502"]["status"], "FAIL")
                self.assertEqual(cases["UPG-502"]["failure_code"], "P0_MIXED_VERSION_RPC_INCOMPATIBLE")
                # Downstream phases must not falsely pass when mixed-version RPC broke
                self.assertEqual(cases["UPG-503"]["status"], "FAIL")
                self.assertEqual(cases["UPG-504"]["status"], "FAIL")
                self.assertEqual(cases["UPG-505"]["status"], "FAIL")
                with self.assertRaisesRegex(ValueError, "UPG-502 failed"):
                    evidence.validate_rolling_verdict(self.out_dir / "rolling-upgrade-verdict.json", "UPG-502")

    def test_3_silent_byte_corruption_of_new_era_object_after_rollback_caught_as_p0(self) -> None:
        verdict, _ = self._run_sim(FaultInjector(corrupt_new_era_on_old_read=True))
        self.assertEqual(verdict["verdict"], "FAIL")
        self.assertIn("P0_ROLLBACK_DATA_CORRUPTION", verdict["failure_codes"])
        cases = {c["id"]: c for c in verdict["cases"]}
        self.assertEqual(cases["UPG-501"]["status"], "PASS")
        self.assertEqual(cases["UPG-502"]["status"], "PASS")
        self.assertEqual(cases["UPG-503"]["status"], "PASS")
        # Caught either at 50/50 rollback midpoint (UPG-504) or 100% OLD verification (UPG-505)
        self.assertEqual(cases["UPG-505"]["status"], "FAIL")
        self.assertEqual(cases["UPG-505"]["failure_code"], "P0_ROLLBACK_DATA_CORRUPTION")
        with self.assertRaisesRegex(ValueError, "P0_ROLLBACK_DATA_CORRUPTION"):
            evidence.validate_rolling_verdict(self.out_dir / "rolling-upgrade-verdict.json", "UPG-505")

    def test_4_worm_retention_lost_across_upgrade_or_rollback_caught_as_fail(self) -> None:
        verdict, _ = self._run_sim(FaultInjector(drop_worm_after_transition=True))
        self.assertEqual(verdict["verdict"], "FAIL")
        self.assertIn("P0_WORM_RETENTION_LOST", verdict["failure_codes"])
        cases = {c["id"]: c for c in verdict["cases"]}
        self.assertEqual(cases["UPG-503"]["status"], "FAIL")
        self.assertEqual(cases["UPG-503"]["failure_code"], "P0_WORM_RETENTION_LOST")

    def test_5_background_ha_prober_5xx_spike_during_rolling_bounce_caught_as_sla_fail(self) -> None:
        verdict, _ = self._run_sim(FaultInjector(spike_5xx_during_bounce_count=3))
        self.assertEqual(verdict["verdict"], "FAIL")
        self.assertIn("P1_HA_PROBER_5XX_SPIKE", verdict["failure_codes"])
        prober = verdict["ha_prober"]
        self.assertFalse(prober["sla_passed"])
        self.assertGreaterEqual(prober["http_5xx_count"], 1)
        self.assertLess(prober["zero_downtime_availability_pct"], 100.0)
        with self.assertRaisesRegex(ValueError, "5xx|P1_HA_PROBER_5XX_SPIKE"):
            evidence.validate_rolling_verdict(self.out_dir / "rolling-upgrade-verdict.json", "UPG-501")

    def test_6_expect_incompatible_downgrade_verifies_fail_closed_startup_refusal(self) -> None:
        verdict, _ = self._run_sim(
            FaultInjector(refuse_downgrade_to_old=True),
            expect_incompatible_downgrade=True,
        )
        self.assertEqual(verdict["verdict"], "PASS", json.dumps(verdict, indent=2))
        cases = {c["id"]: c for c in verdict["cases"]}
        self.assertEqual(cases["UPG-504"]["status"], "PASS")
        self.assertEqual(cases["UPG-505"]["status"], "PASS")
        self.assertTrue(cases["UPG-504"]["details"]["expect_incompatible_downgrade"])

        # Conversely, if --expect-incompatible-downgrade is set when OLD DOES start silently, fail!
        shutil.rmtree(self.out_dir, ignore_errors=True)
        bad_verdict, _ = self._run_sim(
            FaultInjector(refuse_downgrade_to_old=False),
            expect_incompatible_downgrade=True,
        )
        self.assertEqual(bad_verdict["verdict"], "FAIL")
        self.assertIn("EXPECTED_DOWNGRADE_REFUSAL_MISSING", bad_verdict["failure_codes"])

    def test_7_ssec_and_control_plane_drift_are_caught(self) -> None:
        ssec_verdict, _ = self._run_sim(FaultInjector(lose_ssec_enforcement_on_new=True), skip_rollback=True)
        self.assertEqual(ssec_verdict["verdict"], "FAIL")
        self.assertIn("P0_SSE_PROTECTION_LOST", ssec_verdict["failure_codes"])

        shutil.rmtree(self.out_dir, ignore_errors=True)
        quota_verdict, _ = self._run_sim(FaultInjector(drop_quota_after_upgrade=True), skip_rollback=True)
        self.assertEqual(quota_verdict["verdict"], "FAIL")
        self.assertIn("P0_CONTROL_PLANE_LOST", quota_verdict["failure_codes"])

    def test_8_split_phase_upgrade_then_rollback_state_handoff_passes(self) -> None:
        sim = SimulatedRustfsCluster()
        self.addCleanup(sim.close)
        ctrl = SimulatedClusterController(sim)
        state_file = Path(self.temp.name) / "rolling-state.json"

        cfg_up = rur.EngineConfig(
            output_dir=self.out_dir,
            phase="upgrade-to-new",
            state_file=state_file,
            enable_kms=True,
            prober_interval_secs=0.01,
            prober_burst_per_step=4,
            crash_delay_ms=5,
            cluster_mode="simulator",
        )
        verdict_up = rur.RollingUpgradeEngine(cfg_up, ctrl).run()
        self.assertEqual(sim.node_versions, [NEW_VER, NEW_VER, NEW_VER, NEW_VER])
        self.assertTrue(state_file.is_file())
        for cid in ("UPG-501", "UPG-502", "UPG-503"):
            self.assertEqual(
                evidence.validate_rolling_verdict(self.out_dir / "rolling-upgrade-verdict.json", cid)["status"],
                "PASS",
            )
        # Before rollback phase runs, UPG-504/505 are still NOT_RUN
        cases_up = {c["id"]: c["status"] for c in verdict_up["cases"]}
        self.assertEqual(cases_up["UPG-504"], "NOT_RUN")
        self.assertEqual(cases_up["UPG-505"], "NOT_RUN")

        # Now resume Phase 4/5 (`rollback-to-old`) from saved state
        cfg_rb = rur.EngineConfig(
            output_dir=self.out_dir,
            phase="rollback-to-old",
            state_file=state_file,
            enable_kms=True,
            prober_interval_secs=0.01,
            prober_burst_per_step=4,
            cluster_mode="simulator",
        )
        verdict_rb = rur.RollingUpgradeEngine(cfg_rb, ctrl).run()
        self.assertEqual(verdict_rb["verdict"], "PASS", json.dumps(verdict_rb, indent=2))
        self.assertEqual(sim.node_versions, [OLD_VER, OLD_VER, OLD_VER, OLD_VER])
        evidence.validate_rolling_verdict(self.out_dir / "rolling-upgrade-verdict.json")

    def test_9_local_multiprocess_controller_lifecycle_and_sigkill_recovery(self) -> None:
        mock_server_code = '''#!{py}
import json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

VER = {ver!r}
if "--version" in sys.argv:
    print(f"rustfs {{VER}}")
    raise SystemExit(0)

host, port_s = os.environ["RUSTFS_ADDRESS"].rsplit(":", 1)

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_GET(self):
        if self.path in ("/health/ready", "/minio/health/ready"):
            body = b"OK"
            self.send_response(200)
        elif self.path == "/minio/health/cluster":
            body = json.dumps({{"ready": True, "version": VER}}).encode()
            self.send_response(200)
        else:
            body = b""
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

HTTPServer((host, int(port_s)), H).serve_forever()
'''
        bin_dir = Path(self.temp.name) / "bins"
        bin_dir.mkdir()
        old_bin = bin_dir / "rustfs-old"
        new_bin = bin_dir / "rustfs-new"
        old_bin.write_text(mock_server_code.format(py=sys.executable, ver=OLD_VER), encoding="utf-8")
        new_bin.write_text(mock_server_code.format(py=sys.executable, ver=NEW_VER), encoding="utf-8")
        old_bin.chmod(0o755)
        new_bin.chmod(0o755)

        local_ctrl = rur.LocalMultiProcessClusterController(
            old_bin=old_bin,
            new_bin=new_bin,
            access_key=ACCESS_KEY,
            secret_key=SECRET_KEY,
            work_dir=Path(self.temp.name) / "local-cluster",
            node_count=4,
            drives_per_node=2,
            enable_kms=True,
            readiness_timeout=10.0,
        )
        self.addCleanup(local_ctrl.close)
        local_ctrl.bootstrap_old_cluster()
        self.assertEqual([local_ctrl.get_node_version(i) for i in range(4)], [OLD_VER] * 4)

        local_ctrl.switch_node_binary(0, "NEW", wait_ready=True)
        self.assertEqual(local_ctrl.get_node_version(0), NEW_VER)
        self.assertEqual(local_ctrl.get_node_version(1), OLD_VER)

        local_ctrl.sigkill_node(2)
        self.assertTrue(local_ctrl.is_planned_bouncing(2))
        local_ctrl.start_node(2, wait_ready=True)
        self.assertFalse(local_ctrl.is_planned_bouncing(2))
        health = local_ctrl.wait_cluster_healthy()
        self.assertEqual(len(health), 4)

        local_ctrl.switch_node_binary(0, "OLD", wait_ready=True)
        self.assertEqual(local_ctrl.get_node_version(0), OLD_VER)


import shutil  # noqa: E402


if __name__ == "__main__":
    unittest.main()
