#!/usr/bin/env python3
"""Contract & mutation unit tests for scripts/s3_compat_regressions.py (S3C-1408..S3C-1424)."""

from __future__ import annotations

import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import struct
import sys
import tempfile
import threading
import unittest
import urllib.parse
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape
import zlib

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.lib.s3_sigv4 import CaseFailed, SigV4Client, crc32_ieee_b64, sha256_b64
from scripts.ephyra_s3_explorer import parse_byte_range
from scripts import s3_compat_regressions as mod


class _MockS3State:
    def __init__(self, defect: str | None = None) -> None:
        self.defect = defect
        self.lock = threading.Lock()
        self.buckets: dict[str, dict] = {}
        # objects[bucket][key] = list of dicts (newest last)
        self.objects: dict[str, dict[str, list[dict]]] = {}
        self.uploads: dict[str, dict[str, dict]] = {}
        self.counter = 0

    def next_id(self, prefix: str) -> str:
        self.counter += 1
        return f"{prefix}-{self.counter}"


def _make_handler(state: _MockS3State):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            pass

        def _send(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None) -> None:
            self.send_response(status)
            hdrs = dict(headers or {})
            hdrs["Content-Length"] = str(len(body))
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)

        def _xml_err(self, status: int, code: str, msg: str = "error") -> None:
            body = f"<Error><Code>{code}</Code><Message>{msg}</Message></Error>".encode("utf-8")
            self._send(status, body, {"Content-Type": "application/xml"})

        def _parse(self):
            parsed = urllib.parse.urlsplit(self.path)
            raw_path = urllib.parse.unquote(parsed.path)
            trimmed = raw_path[1:] if raw_path.startswith("/") else raw_path
            if "/" in trimmed:
                bucket, key = trimmed.split("/", 1)
            else:
                bucket, key = trimmed, ""
            qlist = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
            qdict = dict(qlist)
            return bucket, key, qdict, qlist

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return b""
            try:
                return self.rfile.read(length)
            except OSError:
                return b""

        def _cors_headers(self, bucket: str) -> dict[str, str]:
            binfo = state.buckets.get(bucket, {})
            if not binfo.get("cors"):
                return {}
            out: dict[str, str] = {}
            if state.defect != "cors_missing_vary_origin":
                out["Vary"] = "Origin"
            origin = self.headers.get("Origin")
            if origin and origin in binfo.get("cors_origins", set()):
                out["Access-Control-Allow-Origin"] = origin
            return out

        def _check_amz_date(self) -> bool:
            amz_date = self.headers.get("x-amz-date")
            if amz_date and not (len(amz_date) == 16 and amz_date[8] == "T" and amz_date.endswith("Z")):
                if state.defect == "bad_date_returns_500":
                    self._xml_err(500, "InternalError")
                else:
                    self._xml_err(403, "AccessDenied", "invalid x-amz-date")
                return False
            return True

        def do_OPTIONS(self):
            bucket, key, _, _ = self._parse()
            if (
                key != "cors.txt"
                or not state.buckets.get(bucket, {}).get("cors_put_wildcard")
                or self.headers.get("Origin") != "https://app.example.com"
                or self.headers.get("Access-Control-Request-Method") != "PUT"
            ):
                self._send(400)
                return
            fields = self.headers.get_all("Access-Control-Request-Headers", [])
            if fields == ["X-Amz-Acl", "x-amz-meta-a"]:
                allowed = state.defect == "cors_allow_repeated"
            elif fields == ["X-Amz-Acl, x-other"]:
                allowed = state.defect == "cors_allow_mixed"
            elif fields == ["X-Amz-Acl, x-amz-meta-a"]:
                allowed = state.defect != "cors_reject_wildcard"
            else:
                self._send(400)
                return
            echo = fields[0].lower() if state.defect == "cors_lowercase_echo" else fields[0]
            headers = {"Access-Control-Allow-Headers": echo} if allowed or state.defect == "cors_echo_denied" else {}
            self._send(200 if allowed else 403, headers=headers)

        def do_PUT(self):
            if not self._check_amz_date():
                return
            bucket, key, q, _ = self._parse()
            body = self._read_body()
            with state.lock:
                if bucket == "iceberg" and key.startswith("v1/buckets/"):
                    self._send(200)
                    return
                # Bucket-level operations
                if not key:
                    if "versioning" in q:
                        state.buckets[bucket]["versioning"] = True
                        self._send(200)
                        return
                    if "cors" in q:
                        state.buckets[bucket]["cors_put_wildcard"] = any(
                            rule.findtext("{*}AllowedMethod") == "PUT" and rule.findtext("{*}AllowedHeader") == "x-amz-*"
                            for rule in ET.fromstring(body).findall("{*}CORSRule")
                        )
                        state.buckets[bucket]["cors"] = True
                        state.buckets[bucket]["cors_origins"] = {"https://app.example.com"}
                        self._send(200)
                        return
                    state.buckets[bucket] = {
                        "versioning": False,
                        "object_lock": self.headers.get("x-amz-bucket-object-lock-enabled", "").lower() == "true",
                        "cors": False,
                    }
                    state.objects.setdefault(bucket, {})
                    state.uploads.setdefault(bucket, {})
                    hdrs = {} if state.defect == "missing_location_header" else {"Location": f"/{bucket}"}
                    self._send(200, b"", hdrs)
                    return

                # UploadPart or UploadPartCopy
                if "uploadId" in q and "partNumber" in q:
                    uid = q["uploadId"]
                    pnum = int(q["partNumber"])
                    up = state.uploads.get(bucket, {}).get(uid)
                    if not up:
                        self._xml_err(404, "NoSuchUpload")
                        return
                    copy_src = self.headers.get("x-amz-copy-source")
                    if copy_src:
                        if_match = self.headers.get("x-amz-copy-source-if-match")
                        if if_match and state.defect != "copy_if_match_200":
                            self._xml_err(412, "PreconditionFailed")
                            return
                        etag = f'"{hashlib.md5(b"copy-part").hexdigest()}"'
                        up["parts"][pnum] = (b"copy-part", etag, None)
                        self._send(200, f"<CopyPartResult><ETag>{etag}</ETag></CopyPartResult>".encode())
                        return
                    etag = f'"{hashlib.md5(body).hexdigest()}"'
                    alg = up.get("checksum_alg")
                    cksum = None
                    if alg == "CRC32":
                        cksum = crc32_ieee_b64(body)
                    elif alg == "SHA256":
                        cksum = sha256_b64(body)
                    up["parts"][pnum] = (body, etag, cksum)
                    self._send(200, b"", {"ETag": etag})
                    return

                if bucket not in state.buckets:
                    self._xml_err(404, "NoSuchBucket")
                    return
                if state.defect == "table_list_put_failure" and key.endswith("/part-00001"):
                    self._xml_err(500, "InternalError")
                    return

                copy_src = self.headers.get("x-amz-copy-source")

                # Conditional If-Match on current delete marker (#9081)
                if_match = self.headers.get("If-Match")
                existing = state.objects[bucket].get(key, [])
                latest = existing[-1] if existing else None
                if if_match:
                    if latest is None or latest.get("delete_marker"):
                        if state.defect == "if_match_marker_adds_version" and latest:
                            extra = {**existing[0], "version_id": state.next_id("v")}
                            existing.insert(-1, extra)
                        if state.defect != ("if_match_marker_copy_200" if copy_src else "if_match_marker_put_200"):
                            self._xml_err(404, "NoSuchKey")
                            return
                    elif latest["etag"] != if_match:
                        self._xml_err(412, "PreconditionFailed")
                        return

                # CopyObject
                if copy_src:
                    if self.headers.get("x-amz-copy-source-if-match") and state.defect != "copy_if_match_200":
                        self._xml_err(412, "PreconditionFailed")
                        return
                    src_b, src_k = copy_src.lstrip("/").split("/", 1)
                    src_hist = state.objects.get(src_b, {}).get(src_k, [])
                    if not src_hist:
                        self._xml_err(404, "NoSuchKey")
                        return
                    body = src_hist[-1]["body"]

                meta: dict[str, str] = {}
                for k, v in self.headers.items():
                    if k.lower().startswith("x-amz-meta-"):
                        meta[k.lower()] = v
                if state.defect != "drop_hoisted_meta":
                    for k, v in q.items():
                        if k.lower().startswith("x-amz-meta-") or k.lower() == "x-amz-website-redirect-location":
                            meta[k.lower()] = v

                tagging = self.headers.get("x-amz-tagging", "")
                tag_count = len([p for p in tagging.split("&") if p]) if tagging else 0
                etag = f'"{hashlib.md5(body).hexdigest()}"'
                vid = state.next_id("v") if state.buckets[bucket]["versioning"] else "null"
                rec = {
                    "body": body,
                    "etag": etag,
                    "version_id": vid,
                    "delete_marker": False,
                    "meta": meta,
                    "expires": self.headers.get("Expires"),
                    "tag_count": tag_count,
                    "mpu": False,
                    "ssec_md5": self.headers.get("x-amz-server-side-encryption-customer-key-md5"),
                }
                if state.buckets[bucket]["versioning"]:
                    state.objects[bucket].setdefault(key, []).append(rec)
                else:
                    state.objects[bucket][key] = [rec]
                self._send(200, b"", {"ETag": etag, "x-amz-version-id": vid})

        def do_POST(self):
            if not self._check_amz_date():
                return
            bucket, key, q, _ = self._parse()
            body = self._read_body()
            with state.lock:
                # DeleteObjects
                if not key and "delete" in q:
                    root = ET.fromstring(body)
                    deleted_xml = []
                    errors_xml = []
                    seen_batch: set[tuple[str, str | None]] = set()
                    for obj in root.iter():
                        if obj.tag.rsplit("}", 1)[-1] == "Object":
                            k_elem = next((c for c in obj if c.tag.rsplit("}", 1)[-1] == "Key"), None)
                            if k_elem is None or k_elem.text is None:
                                continue
                            k = k_elem.text
                            v_elem = next((c for c in obj if c.tag.rsplit("}", 1)[-1] == "VersionId"), None)
                            vid = v_elem.text if (v_elem is not None and v_elem.text) else None
                            if (k, vid) in seen_batch and state.defect == "dup_delete_returns_error":
                                errors_xml.append(f"<Error><Key>{k}</Key><Code>InternalError</Code></Error>")
                                continue
                            seen_batch.add((k, vid))
                            if k.startswith("/") and state.defect == "leading_slash_invalid_arg":
                                errors_xml.append(f"<Error><Key>{k}</Key><Code>InvalidArgument</Code></Error>")
                            else:
                                if state.buckets.get(bucket, {}).get("versioning"):
                                    if vid:
                                        hist = state.objects.get(bucket, {}).get(k, [])
                                        kept = [r for r in hist if r["version_id"] != vid]
                                        if kept:
                                            state.objects[bucket][k] = kept
                                        else:
                                            state.objects.get(bucket, {}).pop(k, None)
                                    else:
                                        marker_id = state.next_id("dm")
                                        state.objects.get(bucket, {}).setdefault(k, []).append(
                                            {"delete_marker": True, "version_id": marker_id, "body": b"", "etag": "", "meta": {}, "expires": None, "tag_count": 0, "mpu": False}
                                        )
                                else:
                                    state.objects.get(bucket, {}).pop(k, None)
                                deleted_xml.append(f"<Deleted><Key>{k}</Key></Deleted>")
                    resp_xml = f"<DeleteResult>{''.join(deleted_xml)}{''.join(errors_xml)}</DeleteResult>".encode()
                    self._send(200, resp_xml, {"Content-Type": "application/xml"})
                    return

                # POST Object multipart form upload (#9259)
                if not key and "multipart/form-data" in (self.headers.get("Content-Type") or ""):
                    text = body.decode("utf-8", errors="replace")
                    key_name = "post space/file.txt"
                    if "name=\"key\"\r\n\r\n" in text:
                        key_name = text.split("name=\"key\"\r\n\r\n", 1)[1].split("\r\n", 1)[0]
                    encoded_key = key_name if state.defect == "post_location_space" else urllib.parse.quote(key_name, safe="/")
                    host = self.headers.get("Host", "127.0.0.1")
                    loc = f"http://{host}/{bucket}/{encoded_key}"
                    resp_xml = f"<PostResponse><Location>{loc}</Location><Bucket>{bucket}</Bucket><Key>{key_name}</Key></PostResponse>".encode()
                    self._send(201, resp_xml, {"Location": loc, "Content-Type": "application/xml"})
                    return

                # CreateMultipartUpload
                if "uploads" in q:
                    if state.defect == "table_list_upload_failure" and key.endswith("/part-00001"):
                        self._xml_err(500, "InternalError")
                        return
                    uid = state.next_id("upload")
                    state.uploads.setdefault(bucket, {})[uid] = {
                        "key": key,
                        "parts": {},
                        "checksum_alg": (self.headers.get("x-amz-checksum-algorithm") or "").upper() or None,
                        "ssec_md5": self.headers.get("x-amz-server-side-encryption-customer-key-md5"),
                    }
                    xml = (
                        f"<InitiateMultipartUploadResult><Bucket>{bucket}</Bucket>"
                        f"<Key>{key}</Key><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>"
                    ).encode()
                    self._send(200, xml, {"Content-Type": "application/xml"})
                    return

                # CompleteMultipartUpload
                if "uploadId" in q:
                    uid = q["uploadId"]
                    up = state.uploads.get(bucket, {}).get(uid)
                    if not up:
                        self._xml_err(404, "NoSuchUpload")
                        return
                    if self.headers.get("x-amz-checksum-sha256"):
                        if state.defect == "bad_sha256_returns_500":
                            self._xml_err(500, "InternalError")
                        else:
                            self._xml_err(400, "BadDigest")
                        return
                    if up.get("ssec_md5") and up.get("checksum_alg"):
                        req_md5 = self.headers.get("x-amz-server-side-encryption-customer-key-md5")
                        if not req_md5 and state.defect != "ssec_mpu_keyless_complete_200":
                            self._xml_err(400, "InvalidRequest", "SSE-C multipart uploads with additional checksums require customer key")
                            return
                        if req_md5 and req_md5 != up["ssec_md5"]:
                            self._xml_err(403, "AccessDenied")
                            return
                    if_match = self.headers.get("If-Match")
                    existing = state.objects.get(bucket, {}).get(key, [])
                    if if_match and state.defect != "cond_mpu_200":
                        if not existing or existing[-1]["etag"] != if_match:
                            self._xml_err(412, "PreconditionFailed")
                            return
                    sorted_parts = sorted(up["parts"].items())
                    combined = b"".join(item[1][0] for item in sorted_parts)
                    part_bodies = [item[1][0] for item in sorted_parts]
                    part_numbers = [pnum for pnum, _ in sorted_parts]
                    part_etags = [item[1] for _, item in sorted_parts]
                    part_checksums = {pnum: item[2] for pnum, item in sorted_parts if item[2] is not None}
                    etag = f'"{hashlib.md5(combined).hexdigest()}-{len(up["parts"])}"'
                    vid = state.next_id("v") if state.buckets[bucket]["versioning"] else "null"
                    rec = {
                        "body": combined,
                        "etag": etag,
                        "version_id": vid,
                        "delete_marker": False,
                        "meta": {},
                        "expires": None,
                        "tag_count": 0,
                        "mpu": True,
                        "upload_id": uid,
                        "ssec_md5": up.get("ssec_md5"),
                        "checksum_alg": up.get("checksum_alg"),
                        "part_bodies": part_bodies,
                        "part_numbers": part_numbers,
                        "part_etags": part_etags,
                        "part_checksums": part_checksums,
                    }
                    if state.buckets[bucket]["versioning"]:
                        state.objects[bucket].setdefault(key, []).append(rec)
                    else:
                        state.objects[bucket][key] = [rec]
                    state.uploads[bucket].pop(uid, None)
                    xml = (
                        f"<CompleteMultipartUploadResult><Bucket>{bucket}</Bucket>"
                        f"<Key>{key}</Key><ETag>{etag}</ETag></CompleteMultipartUploadResult>"
                    ).encode()
                    self._send(200, xml, {"Content-Type": "application/xml", "x-amz-version-id": vid})
                    return

                self._xml_err(400, "InvalidRequest")

        def do_HEAD(self):
            if not self._check_amz_date():
                return
            bucket, key, q, _ = self._parse()
            with state.lock:
                if not key:
                    if bucket in state.buckets:
                        self._send(200)
                    else:
                        self._send(404)
                    return
                if not self.headers.get("Authorization"):
                    if state.defect == "no_listbucket_returns_404":
                        self._send(404)
                    else:
                        self._send(403)
                    return
                hist = state.objects.get(bucket, {}).get(key, [])
                if not hist or hist[-1].get("delete_marker"):
                    self._send(404)
                    return
                rec = hist[-1]
                req_algo = self.headers.get("x-amz-server-side-encryption-customer-algorithm")
                req_key = self.headers.get("x-amz-server-side-encryption-customer-key")
                req_md5 = self.headers.get("x-amz-server-side-encryption-customer-key-md5")
                has_ssec_hdrs = any((req_algo, req_key, req_md5))
                if rec.get("ssec_md5"):
                    if not req_md5:
                        self._send(400)
                        return
                    if req_md5 != rec["ssec_md5"]:
                        self._send(403)
                        return
                elif has_ssec_hdrs and state.defect != "ssec_on_unencrypted_200":
                    self._send(400)
                    return
                body = rec["body"]
                hdrs = {"ETag": rec["etag"], "Content-Length": str(len(body))}
                if "partNumber" in q and rec.get("part_bodies"):
                    pnum = int(q["partNumber"])
                    if 1 <= pnum <= len(rec["part_bodies"]):
                        body = rec["part_bodies"][pnum - 1]
                        hdrs["Content-Length"] = str(len(body))
                        alg = rec.get("checksum_alg")
                        ck = rec.get("part_checksums", {}).get(pnum)
                        if state.defect == "wrong_part_checksum" and rec.get("part_checksums"):
                            ck = "AAAAAAAAAAAAAAAAAAAAAA=="
                        elif state.defect in ("omit_part_checksum", "omit_part1_checksum"):
                            ck = None
                        if alg and ck:
                            hdrs[f"x-amz-checksum-{alg.lower()}"] = ck
                hdrs.update(rec["meta"])
                hdrs.update(self._cors_headers(bucket))
                if rec["tag_count"]:
                    tc = rec["tag_count"] + 1 if state.defect == "wrong_tagging_count" else rec["tag_count"]
                    hdrs["x-amz-tagging-count"] = str(tc)
                if rec["expires"] and state.defect != "missing_expires":
                    hdrs["Expires"] = rec["expires"]
                self._send(200, b"", hdrs)

        def do_GET(self):
            if not self._check_amz_date():
                return
            bucket, key, q, _ = self._parse()
            with state.lock:
                # Bucket listings
                if not key:
                    if bucket == "health" and state.defect == "health_bucket_hijacked":
                        self._send(200, b'{"status":"ok"}', {"Content-Type": "application/json"})
                        return
                    if bucket not in state.buckets:
                        self._xml_err(404, "NoSuchBucket")
                        return
                    if "uploads" in q:
                        enc = q.get("encoding-type", "")
                        prefix = q.get("prefix", "")
                        delimiter = q.get("delimiter", "")
                        common: set[str] = set()
                        rows: list[tuple[str, str]] = []
                        for uid, up in state.uploads.get(bucket, {}).items():
                            k = up["key"]
                            if prefix and not k.startswith(prefix):
                                continue
                            if delimiter:
                                didx = k.find(delimiter, len(prefix))
                                if didx != -1:
                                    common.add(k[: didx + len(delimiter)])
                                    continue
                            rows.append((k, uid))
                        if (
                            state.defect == "table_list_prefix_truncated_uploads"
                            and prefix == "warehouse/iceberg/"
                            and delimiter == "/"
                            and common
                        ):
                            common = {sorted(common)[0]}
                            truncated = True
                        else:
                            truncated = False
                        parts = [
                            "<ListMultipartUploadsResult>",
                            f"<IsTruncated>{'true' if truncated else 'false'}</IsTruncated>",
                        ]
                        if enc == "url":
                            parts.append("<EncodingType>url</EncodingType>")
                        for cp in sorted(common):
                            parts.append(f"<CommonPrefixes><Prefix>{cp}</Prefix></CommonPrefixes>")
                        for k, uid in rows:
                            if enc == "url" and state.defect != "list_uploads_unencoded":
                                k = urllib.parse.quote(k, safe="/")
                            parts.append(f"<Upload><Key>{k}</Key><UploadId>{uid}</UploadId></Upload>")
                        parts.append("</ListMultipartUploadsResult>")
                        self._send(200, "".join(parts).encode(), {"Content-Type": "application/xml"})
                        return
                    if "versions" in q:
                        if state.defect == "large_meta_503" and any(len(h) >= 4 for h in state.objects[bucket].values()):
                            self._xml_err(503, "SlowDownRead")
                            return
                        prefix = q.get("prefix", "")
                        delimiter = q.get("delimiter", "")
                        max_keys = int(q.get("max-keys", "1000"))
                        entries = []
                        common: set[str] = set()
                        for k, hist in sorted(state.objects[bucket].items()):
                            if prefix and not k.startswith(prefix):
                                continue
                            if delimiter:
                                didx = k.find(delimiter, len(prefix))
                                if didx != -1:
                                    common.add(k[: didx + len(delimiter)])
                                    continue
                            for rec in hist:
                                entries.append((k, rec))
                        truncated = len(entries) > max_keys
                        if (
                            state.defect == "table_list_prefix_truncated_versions"
                            and prefix == "warehouse/iceberg/"
                            and delimiter == "/"
                            and common
                        ):
                            common = {sorted(common)[0]}
                            truncated = True
                        shown = entries[:max_keys]
                        parts = ["<ListVersionsResult>", f"<IsTruncated>{'true' if truncated else 'false'}</IsTruncated>"]
                        if truncated and shown:
                            parts.append(f"<NextKeyMarker>{shown[-1][0]}</NextKeyMarker>")
                        for k, rec in shown:
                            if rec.get("delete_marker"):
                                parts.append(f"<DeleteMarker><Key>{k}</Key><VersionId>{rec['version_id']}</VersionId></DeleteMarker>")
                            else:
                                etag = "" if (rec["mpu"] and state.defect == "empty_mpu_version_etag") else rec["etag"]
                                parts.append(f"<Version><Key>{k}</Key><VersionId>{rec['version_id']}</VersionId><ETag>{etag}</ETag></Version>")
                        for cp in sorted(common):
                            parts.append(f"<CommonPrefixes><Prefix>{cp}</Prefix></CommonPrefixes>")
                        parts.append("</ListVersionsResult>")
                        self._send(200, "".join(parts).encode(), {"Content-Type": "application/xml"})
                        return

                    # ListObjectsV2 / ListObjects V1
                    if state.defect == "large_meta_503" and any(len(h) >= 4 for h in state.objects[bucket].values()):
                        self._xml_err(503, "SlowDownRead")
                        return
                    prefix = q.get("prefix", "")
                    if "//" in prefix and state.defect == "double_slash_prefix_400":
                        self._xml_err(400, "InvalidArgument", "Invalid argument")
                        return
                    delimiter = q.get("delimiter", "")
                    is_v2 = q.get("list-type") == "2"
                    start_after = q.get("start-after", "") if is_v2 else ""
                    marker = q.get("marker", "") if not is_v2 else ""
                    max_keys = int(q.get("max-keys", "1000"))
                    dm_count = sum(
                        1
                        for k, hist in state.objects[bucket].items()
                        if k.startswith(prefix) and hist and hist[-1].get("delete_marker")
                    )
                    if not is_v2 and delimiter and dm_count >= 1000:
                        if state.defect in ("v1_rewrap_cache_marker", "v1_nested_fallback_cache_marker"):
                            payload = base64.b64encode(
                                json.dumps({"fallback": "[rustfs_cache:v2,payload:QQ==]"}).encode()
                            ).decode()
                            next_marker = (
                                f"p/A/[rustfs_cache:v2,scan:1,payload:{payload}]"
                                if state.defect == "v1_nested_fallback_cache_marker"
                                else "p/A/[rustfs_cache:v2,payload:QQ==][rustfs_cache:v2,payload:Qg==]"
                            )
                            xml = (
                                "<ListBucketResult><IsTruncated>true</IsTruncated>"
                                f"<NextMarker>{next_marker}</NextMarker>"
                                "<CommonPrefixes><Prefix>p/A/</Prefix></CommonPrefixes></ListBucketResult>"
                            )
                            self._send(200, xml.encode(), {"Content-Type": "application/xml"})
                            return
                        if state.defect == "v1_loop_without_reaching_pg":
                            index = int(marker.rsplit("/", 1)[-1]) + 1 if marker.startswith("p/C/") else 0
                            next_marker = f"p/C/{index:04d}"
                            xml = (
                                "<ListBucketResult><IsTruncated>true</IsTruncated>"
                                f"<NextMarker>{next_marker}</NextMarker></ListBucketResult>"
                            )
                            self._send(200, xml.encode(), {"Content-Type": "application/xml"})
                            return
                    token = q.get("continuation-token") if is_v2 else None

                    keys = sorted(
                        k
                        for k, hist in state.objects[bucket].items()
                        if hist and not hist[-1].get("delete_marker") and k.startswith(prefix)
                    )
                    if is_v2 and start_after and state.defect == "start_after_before_fold":
                        keys = [k for k in keys if k > start_after]

                    entries_map: dict[str, str] = {}
                    plen = len(prefix)
                    for k in keys:
                        if delimiter:
                            didx = k.find(delimiter, plen)
                            if didx != -1:
                                entries_map.setdefault(k[: didx + len(delimiter)], "prefix")
                                continue
                        entries_map[k] = "key"

                    ordered = sorted(entries_map.items(), key=lambda pair: pair[0])
                    if is_v2:
                        if token:
                            if state.defect == "zero_byte_prefix_loop":
                                cursor = None
                            else:
                                cursor = token
                        else:
                            cursor = start_after or None
                        if cursor is not None and state.defect != "start_after_before_fold":
                            ordered = [(name, kind) for name, kind in ordered if name > cursor]
                    else:
                        if marker:
                            ordered = [(name, kind) for name, kind in ordered if name > marker]

                    page = ordered[:max_keys]
                    truncated = len(ordered) > max_keys
                    if (
                        state.defect == "table_list_prefix_truncated_objects"
                        and prefix == "warehouse/iceberg/"
                        and delimiter == "/"
                    ):
                        page = [entry for entry in ordered if entry[1] == "prefix"][:1]
                        truncated = True
                    parts = [
                        "<ListBucketResult>",
                        f"<IsTruncated>{'true' if truncated else 'false'}</IsTruncated>",
                    ]
                    if truncated and page:
                        next_tok = page[-1][0]
                        if state.defect == "zero_byte_prefix_loop" and is_v2:
                            next_tok = "0"
                        if is_v2:
                            parts.append(f"<NextContinuationToken>{next_tok}</NextContinuationToken>")
                        elif delimiter:
                            parts.append(f"<NextMarker>{next_tok}</NextMarker>")
                    for name, kind in page:
                        if kind == "prefix":
                            parts.append(f"<CommonPrefixes><Prefix>{name}</Prefix></CommonPrefixes>")
                            if state.defect == "dup_common_prefix":
                                parts.append(f"<CommonPrefixes><Prefix>{name}</Prefix></CommonPrefixes>")
                        else:
                            parts.append(f"<Contents><Key>{name}</Key><ETag>{state.objects[bucket][name][-1]['etag']}</ETag></Contents>")
                    parts.append("</ListBucketResult>")
                    self._send(200, "".join(parts).encode(), {"Content-Type": "application/xml"})
                    return

                # GetPart: GET object?part&partNumber=N&uploadId=X
                if "part" in q and "partNumber" in q and "uploadId" in q:
                    uid = q["uploadId"]
                    try:
                        pnum = int(q["partNumber"])
                    except ValueError:
                        self._xml_err(400, "InvalidArgument", "PartNumber")
                        return
                    if pnum < 1 or pnum > 10000:
                        self._xml_err(400, "InvalidArgument", "PartNumber")
                        return
                    up = state.uploads.get(bucket, {}).get(uid)
                    part_status = None
                    body = b""
                    etag = ""
                    if up is not None and up["key"] == key:
                        if pnum not in up["parts"]:
                            if state.defect == "get_part_missing_part_200":
                                self._send(200, b"", {})
                                return
                            self._xml_err(404, "NoSuchPart", "The specified part does not exist.")
                            return
                        body, etag, _ = up["parts"][pnum]
                        part_status = "COMPLETED" if state.defect == "get_part_wrong_status" else "IN_PROGRESS"
                        if state.defect == "get_part_active_wrong_bytes":
                            body = (body[:-1] + bytes([body[-1] ^ 0xFF])) if body else b"wrong"
                    else:
                        hist = state.objects.get(bucket, {}).get(key, [])
                        rec = next(
                            (
                                item
                                for item in reversed(hist)
                                if not item.get("delete_marker")
                                and item.get("upload_id") == uid
                                and item.get("part_numbers")
                            ),
                            None,
                        )
                        if rec is None:
                            self._xml_err(
                                404,
                                "NoSuchUpload",
                                "The specified upload does not exist. The upload ID may be invalid, or the upload may have been aborted or deleted.",
                            )
                            return
                        if pnum not in rec["part_numbers"]:
                            self._xml_err(404, "NoSuchPart", "The specified part does not exist.")
                            return
                        index = rec["part_numbers"].index(pnum)
                        body = rec["part_bodies"][index]
                        etag = rec["part_etags"][index]
                        part_status = "IN_PROGRESS" if state.defect == "get_part_wrong_status" else "COMPLETED"
                    hdrs = {
                        "ETag": etag,
                        "Accept-Ranges": "bytes",
                        "x-amz-multipart-upload-status": part_status,
                        "x-amz-storage-class": "STANDARD",
                    }
                    if state.defect == "get_part_missing_status":
                        hdrs.pop("x-amz-multipart-upload-status", None)
                    status = 200
                    rng_hdr = self.headers.get("Range")
                    if rng_hdr and state.defect != "get_part_ignore_range":
                        if state.defect == "get_part_wrong_range_status":
                            self._send(200, body, hdrs)
                            return
                        total = len(body)
                        span = parse_byte_range(rng_hdr, total)
                        if span is None:
                            self._xml_err(416, "InvalidRange", "The requested range is not satisfiable")
                            return
                        start, end = span
                        body = body[start : end + 1]
                        hdrs["Content-Range"] = f"bytes {start}-{end}/{total}"
                        status = 206
                    self._send(status, body, hdrs)
                    return

                # ListParts
                if "uploadId" in q:
                    uid = q["uploadId"]
                    up = state.uploads.get(bucket, {}).get(uid)
                    if not up:
                        self._xml_err(404, "NoSuchUpload")
                        return
                    marker = int(q.get("part-number-marker", "0"))
                    limit = int(q.get("max-parts", "1000"))
                    remaining = sorted(number for number in up["parts"] if number > marker)
                    page = remaining[:limit]
                    truncated = len(remaining) > len(page)
                    next_marker = page[-1] if page else 0
                    if not page and state.defect == "list_parts_nonzero_empty_marker":
                        next_marker = 1
                    elif truncated and state.defect == "list_parts_wrong_page_marker":
                        next_marker = remaining[-1]
                    elif page and not truncated and state.defect == "list_parts_final_marker_is_count":
                        next_marker = len(page)
                    reported = truncated and state.defect != "list_parts_premature_end"
                    parts = [f"<ListPartsResult><IsTruncated>{str(reported).lower()}</IsTruncated>"]
                    if not (page and not truncated and state.defect == "list_parts_missing_final_marker"):
                        parts.append(f"<NextPartNumberMarker>{next_marker}</NextPartNumberMarker>")
                    for pnum in page:
                        _, etag, _ = up["parts"][pnum]
                        parts.append(f"<Part><PartNumber>{pnum}</PartNumber><ETag>{etag}</ETag></Part>")
                    parts.append("</ListPartsResult>")
                    self._send(200, "".join(parts).encode(), {"Content-Type": "application/xml"})
                    return

                # Object Lock retention / legal-hold queries (#9456)
                if "retention" in q or "legal-hold" in q:
                    if state.defect == "lock_query_returns_500":
                        self._xml_err(500, "InternalError")
                        return
                    if state.defect == "lock_query_returns_200":
                        self._send(200, b"<Retention/>", {"Content-Type": "application/xml"})
                        return
                    binfo = state.buckets.get(bucket)
                    if not binfo or not binfo.get("object_lock"):
                        self._xml_err(400, "InvalidRequest", "bucket missing Object Lock")
                        return
                    hist = state.objects.get(bucket, {}).get(key, [])
                    if not hist:
                        self._xml_err(404, "NoSuchKey")
                        return
                    if "versionId" in q and not any(r["version_id"] == q["versionId"] for r in hist):
                        self._xml_err(404, "NoSuchVersion")
                        return
                    self._xml_err(404, "NoSuchObjectLockConfiguration")
                    return

                # Standard GetObject
                if not self.headers.get("Authorization"):
                    if state.defect == "no_listbucket_returns_404":
                        self._xml_err(404, "NoSuchKey")
                    else:
                        self._xml_err(403, "AccessDenied")
                    return
                hist = state.objects.get(bucket, {}).get(key, [])
                if "versionId" in q:
                    rec = next((item for item in hist if item["version_id"] == q["versionId"]), None)
                    if rec is None:
                        self._xml_err(404, "NoSuchVersion")
                        return
                else:
                    rec = hist[-1] if hist else None
                if not rec or rec["delete_marker"]:
                    self._xml_err(404, "NoSuchKey")
                    return
                req_algo = self.headers.get("x-amz-server-side-encryption-customer-algorithm")
                req_key = self.headers.get("x-amz-server-side-encryption-customer-key")
                req_md5 = self.headers.get("x-amz-server-side-encryption-customer-key-md5")
                has_ssec_hdrs = any((req_algo, req_key, req_md5))
                if rec.get("ssec_md5") and state.defect != "ssec_keyless_get_200":
                    if not req_md5:
                        self._xml_err(400, "InvalidRequest", "missing SSE-C key")
                        return
                    if req_md5 != rec["ssec_md5"]:
                        self._xml_err(403, "AccessDenied", "SSE-C key mismatch")
                        return
                elif not rec.get("ssec_md5") and has_ssec_hdrs and state.defect != "ssec_on_unencrypted_200":
                    self._xml_err(400, "InvalidRequest", "object is not encrypted with SSE-C")
                    return
                hdrs = {"ETag": rec["etag"]}
                hdrs.update(rec["meta"])
                if state.defect == "drop_get_website_redirect":
                    hdrs.pop("x-amz-website-redirect-location", None)
                if state.defect == "get_website_location":
                    hdrs["Location"] = "/new-page"
                hdrs.update(self._cors_headers(bucket))
                if rec["expires"] and state.defect != "missing_expires":
                    hdrs["Expires"] = rec["expires"]
                body = b"altered version" if "versionId" in q and state.defect == "wrong_version_bytes" else rec["body"]
                if "partNumber" in q and rec.get("part_bodies"):
                    pnum = int(q["partNumber"])
                    if 1 <= pnum <= len(rec["part_bodies"]):
                        body = rec["part_bodies"][pnum - 1]
                        alg = rec.get("checksum_alg")
                        ck = rec.get("part_checksums", {}).get(pnum)
                        if state.defect == "wrong_part_checksum" and rec.get("part_checksums"):
                            ck = "AAAAAAAAAAAAAAAAAAAAAA=="
                        elif state.defect in ("omit_part_checksum", "omit_part2_checksum"):
                            ck = None
                        if alg and ck:
                            hdrs[f"x-amz-checksum-{alg.lower()}"] = ck
                rng_hdr = self.headers.get("Range")
                if rng_hdr:
                    if len(body) == 0 and state.defect == "zero_byte_suffix_range_200":
                        self._send(200, body, hdrs)
                        return
                    if rng_hdr.startswith("bytes="):
                        spec = rng_hdr[len("bytes=") :]
                        suffix = spec[1:] if spec.startswith("-") else None
                        if len(body) == 0 and suffix not in (None, "0") and state.defect == "empty_suffix_range_206":
                            hdrs["Content-Range"] = "bytes 0--1/0"
                            self._send(206, b"", hdrs)
                            return
                        if suffix == "0" and state.defect == "zero_suffix_range_206":
                            hdrs["Content-Range"] = f"bytes {len(body)}-{len(body) - 1}/{len(body)}"
                            self._send(206, b"", hdrs)
                            return
                        if "-" in spec and not spec.startswith("-"):
                            start_s, _, end_s = spec.partition("-")
                            if end_s and int(start_s) > int(end_s) and state.defect == "inverted_range_206":
                                hdrs["Content-Range"] = f"bytes {start_s}-{end_s}/{len(body)}"
                                self._send(206, b"", hdrs)
                                return
                    span = parse_byte_range(rng_hdr, len(body))
                    if span is None:
                        self._xml_err(416, "InvalidRange", "Requested range not satisfiable")
                        return
                    start, end = span
                    sliced = body[start : end + 1]
                    if state.defect == "wrong_seam_range_bytes" and sliced:
                        sliced = b"\x00" * len(sliced)
                    hdrs["Content-Range"] = f"bytes {start}-{end}/{len(body)}"
                    self._send(206, sliced, hdrs)
                    return
                self._send(200, body, hdrs)

        def do_DELETE(self):
            if not self._check_amz_date():
                return
            bucket, key, q, _ = self._parse()
            with state.lock:
                if not key:
                    if (
                        state.defect in ("table_list_put_failure", "table_list_upload_failure")
                        and self.headers.get("x-minio-force-delete")
                    ):
                        self._xml_err(409, "BucketNotEmpty")
                        return
                    state.buckets.pop(bucket, None)
                    state.objects.pop(bucket, None)
                    state.uploads.pop(bucket, None)
                    self._send(204)
                    return
                if "uploadId" in q:
                    if state.defect == "killed_mpu_503":
                        self._xml_err(503, "ServiceUnavailable")
                        return
                    state.uploads.get(bucket, {}).pop(q["uploadId"], None)
                    self._send(204)
                    return
                unsupported = [k for k in q if k not in ("versionId",)]
                if unsupported:
                    if state.defect == "unsupported_delete_deletes":
                        state.objects.get(bucket, {}).pop(key, None)
                        self._send(204)
                        return
                    self._xml_err(400, "InvalidArgument", f"unsupported query: {unsupported}")
                    return
                if bucket in state.buckets and state.buckets[bucket]["versioning"] and "versionId" not in q:
                    marker_id = state.next_id("dm")
                    state.objects[bucket].setdefault(key, []).append(
                        {"delete_marker": True, "version_id": marker_id, "body": b"", "etag": "", "meta": {}, "expires": None, "tag_count": 0, "mpu": False}
                    )
                    self._send(204, headers={"x-amz-delete-marker": "true", "x-amz-version-id": marker_id})
                    return
                else:
                    state.objects.get(bucket, {}).pop(key, None)
                self._send(204)

    return Handler


class _QuietHTTPServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


class S3CompatRegressionsTest(unittest.TestCase):
    def _run_with_stub(self, case_id: str, defect: str | None = None):
        state = _MockS3State(defect=defect)
        server = _QuietHTTPServer(("127.0.0.1", 0), _make_handler(state))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = SigV4Client(f"http://127.0.0.1:{server.server_port}", "testak", "testsk")
            # The live table-list case uses the default 16,001 keys to pass the
            # raw scan cap; the offline stub seeds a small set and injects the
            # truncation defect in its pagination oracle.
            ctx = mod.S3CompatContext(
                client=client,
                xl_meta_versions=6,
                xl_meta_header_bytes=128,
                mpu_part1_bytes=4096,
                table_list_keys=3,
            )
            _, fn = mod.CASES[case_id]
            return fn(ctx)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_all_regression_cases_pass_against_compliant_stub(self):
        for cid in mod.CASES:
            with self.subTest(case=cid):
                detail = self._run_with_stub(cid)
                self.assertIsInstance(detail, dict)

    def test_s3c_1416_preflight_failures(self):
        for defect, expected in [
            ("cors_reject_wildcard", "wildcard preflight"),
            ("cors_lowercase_echo", "preflight echo"),
            ("cors_allow_mixed", "mixed preflight"),
            ("cors_allow_repeated", "repeated preflight"),
            ("cors_echo_denied", "denied preflight"),
        ]:
            with self.subTest(defect=defect), self.assertRaisesRegex(CaseFailed, expected):
                self._run_with_stub("S3C-1416", defect=defect)

    def test_s3c_1428_cleans_partial_seed_when_force_delete_is_refused(self):
        for defect in ("table_list_put_failure", "table_list_upload_failure"):
            with self.subTest(defect=defect):
                state = _MockS3State(defect=defect)
                server = _QuietHTTPServer(("127.0.0.1", 0), _make_handler(state))
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    client = SigV4Client(f"http://127.0.0.1:{server.server_port}", "testak", "testsk")
                    ctx = mod.S3CompatContext(client=client, table_list_keys=3)
                    with self.assertRaises(CaseFailed):
                        mod.case_s3c_1428(ctx)
                    self.assertEqual(state.buckets, {})
                    self.assertTrue(all(not entries for entries in state.objects.values()))
                    self.assertTrue(all(not entries for entries in state.uploads.values()))
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=2)

    def test_s3c_1426_passes_single_page_plain_listing(self):
        detail = self._run_with_stub("S3C-1426", defect="v1_plain_single_page")
        self.assertEqual(detail["common_prefixes"], ["p/A/", "p/C/", "p/G/"])
        self.assertEqual(detail["delete_markers"], 2000)
        self.assertEqual(detail["pages"], 1)

    def test_s3c_1426_fails_on_rewrapped_cache_marker_and_loop(self):
        with self.assertRaises(CaseFailed) as rewrap_ctx:
            self._run_with_stub("S3C-1426", defect="v1_rewrap_cache_marker")
        self.assertIn("rustfs_cache", str(rewrap_ctx.exception))

        with self.assertRaises(CaseFailed) as nested_ctx:
            self._run_with_stub("S3C-1426", defect="v1_nested_fallback_cache_marker")
        self.assertIn("rustfs_cache", str(nested_ctx.exception))

        with self.assertRaises(CaseFailed) as loop_ctx:
            self._run_with_stub("S3C-1426", defect="v1_loop_without_reaching_pg")
        self.assertIn("exceeded", str(loop_ctx.exception))

    def test_cli_list_and_json_report(self):
        state = _MockS3State()
        server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "results.json"
                rc = mod.main(
                    [
                        "--endpoint", f"http://127.0.0.1:{server.server_port}",
                        "--case", "S3C-1408,S3C-1411,S3C-1416",
                        "--xl-meta-versions", "4",
                        "--json-out", str(out),
                    ]
                )
                self.assertEqual(rc, 0)
                report = json.loads(out.read_text(encoding="utf-8"))
                self.assertEqual(report["passed"], 3)
                self.assertEqual(report["failed"], 0)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_conditional_writes_require_rejection_and_unchanged_versions(self):
        for defect, message in (
            ("if_match_marker_put_200", "If-Match PUT on delete marker"),
            ("if_match_marker_copy_200", "If-Match CopyObject on delete marker"),
            ("if_match_marker_adds_version", "changed the version history"),
            ("wrong_version_bytes", "changed the original version"),
        ):
            with self.subTest(defect=defect):
                with self.assertRaisesRegex(CaseFailed, message):
                    self._run_with_stub("S3C-1408", defect=defect)

    def test_mutations_fail_every_oracle(self):
        mutations = [
            ("S3C-1409", "drop_hoisted_meta"),
            ("S3C-1409", "drop_get_website_redirect"),
            ("S3C-1409", "get_website_location"),
            ("S3C-1410", "empty_mpu_version_etag"),
            ("S3C-1411", "leading_slash_invalid_arg"),
            ("S3C-1412", "bad_sha256_returns_500"),
            ("S3C-1413", "lock_query_returns_500"),
            ("S3C-1413", "lock_query_returns_200"),
            ("S3C-1414", "unsupported_delete_deletes"),
            ("S3C-1414", "health_bucket_hijacked"),
            ("S3C-1414", "no_listbucket_returns_404"),
            ("S3C-1415", "double_slash_prefix_400"),
            ("S3C-1415", "zero_byte_prefix_loop"),
            ("S3C-1415", "list_parts_nonzero_empty_marker"),
            ("S3C-1415", "list_parts_wrong_page_marker"),
            ("S3C-1415", "list_parts_final_marker_is_count"),
            ("S3C-1415", "list_parts_missing_final_marker"),
            ("S3C-1415", "list_parts_premature_end"),
            ("S3C-1415", "list_uploads_unencoded"),
            ("S3C-1415", "post_location_space"),
            ("S3C-1416", "cors_missing_vary_origin"),
            ("S3C-1416", "bad_date_returns_500"),
            ("S3C-1417", "missing_location_header"),
            ("S3C-1417", "wrong_tagging_count"),
            ("S3C-1417", "missing_expires"),
            ("S3C-1417", "copy_if_match_200"),
            ("S3C-1417", "cond_mpu_200"),
            ("S3C-1418", "large_meta_503"),
            ("S3C-1419", "killed_mpu_503"),
            ("S3C-1425", "empty_suffix_range_206"),
            ("S3C-1425", "zero_suffix_range_206"),
            ("S3C-1425", "inverted_range_206"),
            ("S3C-1426", "v1_rewrap_cache_marker"),
            ("S3C-1426", "v1_nested_fallback_cache_marker"),
            ("S3C-1426", "v1_loop_without_reaching_pg"),
            ("S3C-1421", "zero_byte_suffix_range_200"),
            ("S3C-1422", "ssec_mpu_keyless_complete_200"),
            ("S3C-1422", "wrong_part_checksum"),
            ("S3C-1422", "omit_part1_checksum"),
            ("S3C-1422", "omit_part2_checksum"),
            ("S3C-1422", "wrong_seam_range_bytes"),
            ("S3C-1422", "ssec_keyless_get_200"),
            ("S3C-1423", "dup_delete_returns_error"),
            ("S3C-1424", "start_after_before_fold"),
            ("S3C-1427", "get_part_active_wrong_bytes"),
            ("S3C-1427", "get_part_wrong_status"),
            ("S3C-1427", "get_part_missing_status"),
            ("S3C-1427", "get_part_missing_part_200"),
            ("S3C-1427", "get_part_wrong_range_status"),
            ("S3C-1427", "get_part_ignore_range"),
            ("S3C-1428", "table_list_prefix_truncated_objects"),
            ("S3C-1428", "table_list_prefix_truncated_versions"),
            ("S3C-1428", "table_list_prefix_truncated_uploads"),
        ]
        for cid, defect in mutations:
            with self.subTest(case=cid, defect=defect):
                with self.assertRaises(CaseFailed):
                    self._run_with_stub(cid, defect=defect)


if __name__ == "__main__":
    unittest.main()
