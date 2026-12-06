#!/usr/bin/env python3
"""S3 Select compatibility and resource-bound regressions (SEL-101..SEL-104).

Covers:
- SEL-101 (#9020): JSON LINES lowercase enum compatibility and deterministic key order.
- SEL-102: repeat() expansion bomb fails closed with 4xx without OOM or server crash.
- SEL-103: Deeply chained SQL expressions hit parser/depth bound with 4xx (no stack overflow).
- SEL-104: Oversized/wide CSV and malformed Parquet inputs fail closed with 4xx while server stays healthy.

Standard library only (includes AWS event-stream message framing decoder).
"""

from __future__ import annotations

import json
from pathlib import Path
import struct
import sys
from typing import Any, Sequence
import zlib

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.s3_sigv4 import (
    CaseFailed,
    SigV4Client,
    require_status,
    run_case_suite,
    unique_bucket,
)


def encode_event_stream_message(headers: dict[str, str], payload: bytes) -> bytes:
    """Encode an AWS binary event-stream message (prelude + headers + payload + CRC32)."""
    hdr_buf = bytearray()
    for name, val in headers.items():
        nb = name.encode("utf-8")
        vb = val.encode("utf-8")
        hdr_buf.append(len(nb))
        hdr_buf.extend(nb)
        hdr_buf.append(7)  # type 7 = string
        hdr_buf.extend(struct.pack("!H", len(vb)))
        hdr_buf.extend(vb)
    total_len = 12 + len(hdr_buf) + len(payload) + 4
    prelude = struct.pack("!II", total_len, len(hdr_buf))
    prelude_crc = struct.pack("!I", zlib.crc32(prelude) & 0xFFFFFFFF)
    body_without_crc = prelude + prelude_crc + bytes(hdr_buf) + payload
    msg_crc = struct.pack("!I", zlib.crc32(body_without_crc) & 0xFFFFFFFF)
    return body_without_crc + msg_crc


def decode_event_stream_records(raw: bytes) -> bytes:
    """Extract concatenated `:event-type == Records` payloads from an AWS event-stream (or raw text fallback)."""
    if len(raw) < 16:
        return raw
    pos = 0
    out = bytearray()
    parsed_any = False
    while pos + 16 <= len(raw):
        total_len, hdr_len, prelude_crc = struct.unpack("!III", raw[pos : pos + 12])
        if total_len < 16 or pos + total_len > len(raw):
            break
        expected_prelude = zlib.crc32(raw[pos : pos + 8]) & 0xFFFFFFFF
        if expected_prelude != prelude_crc:
            break
        hdr_end = pos + 12 + hdr_len
        payload = raw[hdr_end : pos + total_len - 4]
        headers: dict[str, str] = {}
        hp = pos + 12
        while hp < hdr_end:
            nlen = raw[hp]
            hp += 1
            name = raw[hp : hp + nlen].decode("utf-8", errors="replace")
            hp += nlen
            htype = raw[hp]
            hp += 1
            if htype == 7:
                vlen = struct.unpack("!H", raw[hp : hp + 2])[0]
                hp += 2
                headers[name] = raw[hp : hp + vlen].decode("utf-8", errors="replace")
                hp += vlen
            else:
                break
        parsed_any = True
        if headers.get(":event-type") == "Records":
            out.extend(payload)
        pos += total_len
    return bytes(out) if parsed_any else raw


def _select_request_xml(sql: str, input_xml: str, output_xml: str = "<JSON><RecordDelimiter>\n</RecordDelimiter></JSON>") -> bytes:
    escaped = sql.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return (
        f'<SelectObjectContentRequest xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        f"<Expression>{escaped}</Expression>"
        f"<ExpressionType>SQL</ExpressionType>"
        f"<InputSerialization>{input_xml}</InputSerialization>"
        f"<OutputSerialization>{output_xml}</OutputSerialization>"
        f"</SelectObjectContentRequest>"
    ).encode("utf-8")


def _assert_server_alive(client: SigV4Client, bucket: str, key: str) -> None:
    head = client.request("HEAD", f"/{bucket}/{key}")
    require_status(head, 200, "server still alive after S3 Select boundary test")


def case_sel_101(client: SigV4Client) -> dict[str, Any]:
    """SEL-101: JSON LINES supports lowercase 'lines' enum and preserves JSON object key order (#9020)."""
    bucket = unique_bucket("sel101")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket sel101")
    doc = b'{"z_first":1,"a_second":"two","m_third":true}\n{"z_first":2,"a_second":"four","m_third":false}\n'
    require_status(client.request("PUT", f"/{bucket}/data.jsonl", body=doc), 200, "PUT data.jsonl")

    for json_type in ("LINES", "lines"):
        body = _select_request_xml(
            "SELECT s.z_first, s.a_second, s.m_third FROM s3object s",
            f"<JSON><Type>{json_type}</Type></JSON>",
        )
        resp = client.request(
            "POST",
            f"/{bucket}/data.jsonl",
            query={"select": "", "select-type": "2"},
            headers={"Content-Type": "application/xml"},
            body=body,
        )
        require_status(resp, 200, f"SelectObjectContent JSON Type={json_type}")
        records = decode_event_stream_records(resp.body).decode("utf-8", errors="replace").strip().splitlines()
        if len(records) != 2:
            raise CaseFailed(f"Type={json_type}: expected 2 JSON lines, got {len(records)}: {records!r}")
        first_keys = list(json.loads(records[0]).keys())
        if first_keys != ["z_first", "a_second", "m_third"]:
            raise CaseFailed(f"Type={json_type}: JSON key order was not preserved: {first_keys}")
    return {"bucket": bucket, "verified_types": ["LINES", "lines"]}


def case_sel_102(client: SigV4Client) -> dict[str, Any]:
    """SEL-102: repeat() expansion bomb fails closed with 4xx without OOM or crashing the server."""
    bucket = unique_bucket("sel102")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket sel102")
    require_status(client.request("PUT", f"/{bucket}/tiny.csv", body=b"a\n1\n"), 200, "PUT tiny.csv")

    body = _select_request_xml("SELECT repeat('A', 100000000) FROM s3object", "<CSV><FileHeaderInfo>USE</FileHeaderInfo></CSV>")
    resp = client.request(
        "POST",
        f"/{bucket}/tiny.csv",
        query={"select": "", "select-type": "2"},
        headers={"Content-Type": "application/xml"},
        body=body,
    )
    if resp.status == 200 or resp.status >= 500:
        raise CaseFailed(f"repeat() expansion bomb returned HTTP {resp.status} instead of 4xx")
    require_status(resp, (400, 413, 422), "repeat() expansion bomb rejected")
    _assert_server_alive(client, bucket, "tiny.csv")
    return {"bucket": bucket, "status": resp.status}


def case_sel_103(client: SigV4Client) -> dict[str, Any]:
    """SEL-103: Deeply chained SQL expression fails closed with 4xx without stack overflow."""
    bucket = unique_bucket("sel103")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket sel103")
    require_status(client.request("PUT", f"/{bucket}/tiny.csv", body=b"x\n1\n"), 200, "PUT tiny.csv")

    deep_expr = " + ".join(["1"] * 5000)
    body = _select_request_xml(f"SELECT {deep_expr} FROM s3object", "<CSV><FileHeaderInfo>USE</FileHeaderInfo></CSV>")
    resp = client.request(
        "POST",
        f"/{bucket}/tiny.csv",
        query={"select": "", "select-type": "2"},
        headers={"Content-Type": "application/xml"},
        body=body,
    )
    if resp.status == 200 or resp.status >= 500:
        raise CaseFailed(f"deep SQL chain returned HTTP {resp.status} instead of 4xx")
    require_status(resp, (400, 413, 422), "deep SQL chain rejected")
    _assert_server_alive(client, bucket, "tiny.csv")
    return {"bucket": bucket, "status": resp.status}


def case_sel_104(client: SigV4Client) -> dict[str, Any]:
    """SEL-104: Wide CSV row and malformed/oversized Parquet input fail closed with 4xx without OOM."""
    bucket = unique_bucket("sel104")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket sel104")

    wide_csv = (",".join(f"c{i}" for i in range(4096)) + "\n" + ",".join("v" * 32 for _ in range(4096)) + "\n").encode()
    require_status(client.request("PUT", f"/{bucket}/wide.csv", body=wide_csv), 200, "PUT wide.csv")
    csv_resp = client.request(
        "POST",
        f"/{bucket}/wide.csv",
        query={"select": "", "select-type": "2"},
        headers={"Content-Type": "application/xml"},
        body=_select_request_xml("SELECT * FROM s3object", "<CSV><FileHeaderInfo>USE</FileHeaderInfo></CSV>"),
    )
    if csv_resp.status == 200 or csv_resp.status >= 500:
        raise CaseFailed(f"excessively wide CSV returned HTTP {csv_resp.status} instead of bounded 4xx")

    bad_parquet = b"PAR1" + b"\xff" * 64 + b"PAR1"
    require_status(client.request("PUT", f"/{bucket}/bad.parquet", body=bad_parquet), 200, "PUT bad.parquet")
    pq_resp = client.request(
        "POST",
        f"/{bucket}/bad.parquet",
        query={"select": "", "select-type": "2"},
        headers={"Content-Type": "application/xml"},
        body=_select_request_xml("SELECT * FROM s3object", "<Parquet/>"),
    )
    if pq_resp.status == 200 or pq_resp.status >= 500:
        raise CaseFailed(f"malformed Parquet returned HTTP {pq_resp.status} instead of 4xx")
    _assert_server_alive(client, bucket, "bad.parquet")
    return {"bucket": bucket, "csv_status": csv_resp.status, "parquet_status": pq_resp.status}


CASES = {
    "SEL-101": ("JsonLinesLowercaseAndKeyOrder", case_sel_101),
    "SEL-102": ("RepeatExpansionBombReturns4xx", case_sel_102),
    "SEL-103": ("SqlChainDepthLimitReturns4xx", case_sel_103),
    "SEL-104": ("WideCsvAndParquetMemoryBounds", case_sel_104),
}


def main(argv: Sequence[str] | None = None) -> int:
    return run_case_suite("s3-select-regressions", CASES, argv)


if __name__ == "__main__":
    raise SystemExit(main())
