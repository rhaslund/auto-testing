#!/usr/bin/env python3
"""HTTP/2 Expect: 100-continue latency & wire-contract probe (rustfs#9460).

Sends a SigV4-signed S3 PUT (and optional UploadPart) over HTTP/2 (TLS ALPN 'h2' or
h2c prior knowledge) with `expect: 100-continue` WITHOUT sending the DATA frame
until an informational `:status: 100` HEADERS frame arrives. Asserts that `100 Continue`
arrives within `< max_continue_ms` (default 200ms) and that the subsequent DATA frame
completes with HTTP 200.

Standard library only (minimal RFC 7540 frame codec + HPACK literal codec), with no
third-party `h2` dependency required.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import sys
import time
from typing import Any, Mapping, Sequence
import urllib.parse

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.s3_sigv4 import CaseFailed, SigV4Client, sha256_hex, sign_v4_headers, unique_bucket

H2_CLIENT_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

FRAME_DATA = 0x0
FRAME_HEADERS = 0x1
FRAME_RST_STREAM = 0x3
FRAME_SETTINGS = 0x4
FRAME_PING = 0x6
FRAME_GOAWAY = 0x7
FRAME_WINDOW_UPDATE = 0x8

FLAG_END_STREAM = 0x1
FLAG_ACK = 0x1
FLAG_END_HEADERS = 0x4
FLAG_PADDED = 0x8
FLAG_PRIORITY = 0x20

# Minimal RFC 7541 Appendix A static table entries commonly returned in HTTP/2 responses.
HPACK_STATIC_TABLE: dict[int, tuple[str, str]] = {
    1: (":authority", ""),
    2: (":method", "GET"),
    3: (":method", "POST"),
    4: (":path", "/"),
    5: (":path", "/index.html"),
    6: (":scheme", "http"),
    7: (":scheme", "https"),
    8: (":status", "200"),
    9: (":status", "204"),
    10: (":status", "206"),
    11: (":status", "304"),
    12: (":status", "400"),
    13: (":status", "404"),
    14: (":status", "500"),
    28: ("content-length", ""),
    31: ("content-type", ""),
    33: ("date", ""),
    34: ("etag", ""),
    37: ("expect", ""),
    54: ("server", ""),
}

# RFC 7541 Appendix B Huffman codes for ASCII digits & common lowercase tokens (for fallback decode).
_HUFFMAN_CODES: dict[int, tuple[int, int]] = {
    ord("0"): (0x0, 5), ord("1"): (0x1, 5), ord("2"): (0x2, 5), ord("a"): (0x3, 5),
    ord("c"): (0x4, 5), ord("e"): (0x5, 5), ord("i"): (0x6, 5), ord("o"): (0x7, 5),
    ord("s"): (0x8, 5), ord("t"): (0x9, 5), ord(" "): (0x14, 6), ord("%"): (0x15, 6),
    ord("-"): (0x16, 6), ord("."): (0x17, 6), ord("/"): (0x18, 6), ord("3"): (0x19, 6),
    ord("4"): (0x1A, 6), ord("5"): (0x1B, 6), ord("6"): (0x1C, 6), ord("7"): (0x1D, 6),
    ord("8"): (0x1E, 6), ord("9"): (0x1F, 6), ord("="): (0x20, 6), ord("A"): (0x21, 6),
    ord("_"): (0x22, 6), ord("b"): (0x23, 6), ord("d"): (0x24, 6), ord("f"): (0x25, 6),
    ord("g"): (0x26, 6), ord("h"): (0x27, 6), ord("l"): (0x28, 6), ord("m"): (0x29, 6),
    ord("n"): (0x2A, 6), ord("p"): (0x2B, 6), ord("r"): (0x2C, 6), ord("u"): (0x2D, 6),
    ord(":"): (0x5C, 7), ord("B"): (0x5D, 7), ord("C"): (0x5E, 7), ord("D"): (0x5F, 7),
    ord("E"): (0x60, 7), ord("F"): (0x61, 7), ord("G"): (0x62, 7), ord("H"): (0x63, 7),
    ord("I"): (0x64, 7), ord("J"): (0x65, 7), ord("K"): (0x66, 7), ord("L"): (0x67, 7),
    ord("M"): (0x68, 7), ord("N"): (0x69, 7), ord("O"): (0x6A, 7), ord("P"): (0x6B, 7),
    ord("Q"): (0x6C, 7), ord("R"): (0x6D, 7), ord("S"): (0x6E, 7), ord("T"): (0x6F, 7),
    ord("U"): (0x70, 7), ord("V"): (0x71, 7), ord("W"): (0x72, 7), ord("Y"): (0x73, 7),
    ord("j"): (0x74, 7), ord("k"): (0x75, 7), ord("q"): (0x76, 7), ord("v"): (0x77, 7),
    ord("w"): (0x78, 7), ord("x"): (0x79, 7), ord("y"): (0x7A, 7), ord("z"): (0x7B, 7),
    ord('"'): (0x3FE, 10),
}
_HUFFMAN_TREE: dict[tuple[int, int], int] = {(bits, length): sym for sym, (bits, length) in _HUFFMAN_CODES.items()}


def _huffman_decode(data: bytes) -> bytes:
    out = bytearray()
    acc = 0
    nbits = 0
    for byte in data:
        for shift in range(7, -1, -1):
            acc = (acc << 1) | ((byte >> shift) & 1)
            nbits += 1
            sym = _HUFFMAN_TREE.get((acc, nbits))
            if sym is not None:
                out.append(sym)
                acc = 0
                nbits = 0
            elif nbits > 10:
                return data
    return bytes(out)


def encode_hpack_int(value: int, prefix_bits: int, prefix_mask: int = 0) -> bytes:
    max_prefix = (1 << prefix_bits) - 1
    if value < max_prefix:
        return bytes([prefix_mask | value])
    out = bytearray([prefix_mask | max_prefix])
    value -= max_prefix
    while value >= 128:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def decode_hpack_int(buf: bytes, offset: int, prefix_bits: int) -> tuple[int, int]:
    max_prefix = (1 << prefix_bits) - 1
    val = buf[offset] & max_prefix
    offset += 1
    if val < max_prefix:
        return val, offset
    m = 0
    while offset < len(buf):
        b = buf[offset]
        offset += 1
        val += (b & 0x7F) << m
        if (b & 0x80) == 0:
            break
        m += 7
    return val, offset


def encode_hpack_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    return encode_hpack_int(len(raw), 7, 0x00) + raw


def decode_hpack_str(buf: bytes, offset: int) -> tuple[str, int]:
    huffman = bool(buf[offset] & 0x80)
    length, offset = decode_hpack_int(buf, offset, 7)
    raw = buf[offset : offset + length]
    offset += length
    if huffman:
        raw = _huffman_decode(raw)
    return raw.decode("utf-8", errors="replace"), offset


def encode_hpack_headers(headers: Sequence[tuple[str, str]]) -> bytes:
    """Encode headers using RFC 7541 literal-without-indexing frames (always valid HPACK)."""
    out = bytearray()
    for name, value in headers:
        out.append(0x00)  # literal header field without indexing, new name
        out.extend(encode_hpack_str(name.lower()))
        out.extend(encode_hpack_str(value))
    return bytes(out)


def decode_hpack_headers(block: bytes, dynamic_table: list[tuple[str, str]] | None = None) -> list[tuple[str, str]]:
    dyn = dynamic_table if dynamic_table is not None else []
    headers: list[tuple[str, str]] = []
    pos = 0

    def _lookup(idx: int) -> tuple[str, str]:
        if idx in HPACK_STATIC_TABLE:
            return HPACK_STATIC_TABLE[idx]
        dyn_idx = idx - 62
        if 0 <= dyn_idx < len(dyn):
            return dyn[dyn_idx]
        return (f"unknown-{idx}", "")

    while pos < len(block):
        first = block[pos]
        if first & 0x80:  # Indexed header field
            idx, pos = decode_hpack_int(block, pos, 7)
            headers.append(_lookup(idx))
        elif first & 0x40:  # Literal with incremental indexing
            idx, pos = decode_hpack_int(block, pos, 6)
            if idx == 0:
                name, pos = decode_hpack_str(block, pos)
            else:
                name = _lookup(idx)[0]
            val, pos = decode_hpack_str(block, pos)
            dyn.insert(0, (name, val))
            headers.append((name, val))
        elif first & 0x20:  # Dynamic table size update
            _, pos = decode_hpack_int(block, pos, 5)
        else:  # Literal without indexing / never indexed
            idx, pos = decode_hpack_int(block, pos, 4)
            if idx == 0:
                name, pos = decode_hpack_str(block, pos)
            else:
                name = _lookup(idx)[0]
            val, pos = decode_hpack_str(block, pos)
            headers.append((name, val))
    return headers


def pack_frame(frame_type: int, flags: int, stream_id: int, payload: bytes = b"") -> bytes:
    length = len(payload)
    header = struct.pack(
        "!BBBI",
        (length >> 16) & 0xFF,
        (length >> 8) & 0xFF,
        length & 0xFF,
        ((frame_type & 0xFF) << 24) | ((flags & 0xFF) << 16) | 0,
    )
    # Build exact 9-byte RFC 7540 frame header: 24-bit length, 8-bit type, 8-bit flags, 31-bit stream id.
    raw_hdr = (
        bytes([(length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF, frame_type & 0xFF, flags & 0xFF])
        + struct.pack("!I", stream_id & 0x7FFFFFFF)
    )
    return raw_hdr + payload


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise CaseFailed(f"HTTP/2 connection closed early after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def read_frame(sock: socket.socket) -> tuple[int, int, int, bytes]:
    hdr = recv_exact(sock, 9)
    length = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
    ftype = hdr[3]
    flags = hdr[4]
    stream_id = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
    payload = recv_exact(sock, length) if length else b""
    return ftype, flags, stream_id, payload


def _extract_header_block(flags: int, payload: bytes) -> bytes:
    pos = 0
    pad_len = 0
    if flags & FLAG_PADDED:
        pad_len = payload[0]
        pos += 1
    if flags & FLAG_PRIORITY:
        pos += 5
    end = len(payload) - pad_len if pad_len else len(payload)
    return payload[pos:end]


@dataclass
class ExpectContinueResult:
    continue_status: str
    continue_latency_ms: float
    final_status: str
    final_latency_ms: float
    negotiated_alpn: str | None
    final_headers: dict[str, str]
    final_body: bytes


def probe_http2_expect_continue(
    endpoint: str,
    path: str,
    *,
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
    body: bytes = b"http2-expect-100-continue-payload",
    max_continue_ms: float = 200.0,
    timeout: float = 5.0,
    insecure: bool = False,
    ca_file: str | None = None,
    query: Sequence[tuple[str, str]] = (),
) -> ExpectContinueResult:
    parsed = urllib.parse.urlsplit(endpoint.rstrip("/"))
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"invalid endpoint: {endpoint!r}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    host_header = parsed.netloc

    signed = sign_v4_headers(
        "PUT",
        host_header,
        path,
        query,
        {"expect": "100-continue", "content-length": str(len(body))},
        access_key,
        secret_key,
        region=region,
        payload_hash=sha256_hex(body),
    )

    full_path = path
    if query:
        full_path = f"{path}?{urllib.parse.urlencode(query)}"

    h2_headers: list[tuple[str, str]] = [
        (":method", "PUT"),
        (":scheme", parsed.scheme),
        (":authority", host_header),
        (":path", full_path),
    ]
    for k, v in sorted(signed.items()):
        if k == "host":
            continue
        h2_headers.append((k, v))

    raw_sock = socket.create_connection((parsed.hostname, port), timeout=timeout)
    sock: socket.socket = raw_sock
    alpn: str | None = None
    if parsed.scheme == "https":
        ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context(cafile=ca_file)
        ctx.set_alpn_protocols(["h2"])
        sock = ctx.wrap_socket(raw_sock, server_hostname=parsed.hostname)
        alpn = sock.selected_alpn_protocol()
        if alpn != "h2":
            sock.close()
            raise CaseFailed(f"TLS endpoint did not negotiate HTTP/2 via ALPN (negotiated={alpn!r})")

    sock.settimeout(timeout)
    dyn_table: list[tuple[str, str]] = []
    try:
        # 1. HTTP/2 connection preface + empty client SETTINGS frame.
        sock.sendall(H2_CLIENT_PREFACE + pack_frame(FRAME_SETTINGS, 0, 0, b""))

        # 2. Send request HEADERS with END_HEADERS, deliberately omitting END_STREAM and DATA.
        stream_id = 1
        req_block = encode_hpack_headers(h2_headers)
        t_headers_sent = time.monotonic()
        sock.sendall(pack_frame(FRAME_HEADERS, FLAG_END_HEADERS, stream_id, req_block))

        # 3. Wait for informational :status 100 HEADERS frame before transmitting DATA.
        continue_status: str | None = None
        continue_ms: float | None = None
        final_status: str | None = None
        final_headers: dict[str, str] = {}
        final_body = bytearray()
        data_sent = False

        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                if continue_status is None:
                    raise CaseFailed(f"timed out after {timeout:.2f}s waiting for HTTP/2 100 Continue")
                raise CaseFailed(f"timed out after {timeout:.2f}s waiting for final HTTP/2 PUT response")
            sock.settimeout(remaining)
            try:
                ftype, flags, sid, payload = read_frame(sock)
            except socket.timeout as exc:
                if continue_status is None:
                    raise CaseFailed(f"timed out waiting for HTTP/2 100 Continue ({timeout:.2f}s)") from exc
                raise CaseFailed(f"timed out waiting for final HTTP/2 response ({timeout:.2f}s)") from exc

            if ftype == FRAME_SETTINGS:
                if not (flags & FLAG_ACK):
                    sock.sendall(pack_frame(FRAME_SETTINGS, FLAG_ACK, 0, b""))
                continue
            if ftype == FRAME_PING:
                if not (flags & FLAG_ACK):
                    sock.sendall(pack_frame(FRAME_PING, FLAG_ACK, 0, payload))
                continue
            if ftype == FRAME_WINDOW_UPDATE:
                continue
            if ftype == FRAME_GOAWAY:
                raise CaseFailed(f"received HTTP/2 GOAWAY before request completed (payload={payload.hex()})")
            if ftype == FRAME_RST_STREAM and sid == stream_id:
                err_code = struct.unpack("!I", payload[:4])[0] if len(payload) >= 4 else -1
                raise CaseFailed(f"received HTTP/2 RST_STREAM error_code={err_code} on stream {stream_id}")

            if sid != stream_id:
                continue

            if ftype == FRAME_HEADERS:
                hdr_block = _extract_header_block(flags, payload)
                decoded = decode_hpack_headers(hdr_block, dyn_table)
                hdr_dict = {k.lower(): v for k, v in decoded}
                status = hdr_dict.get(":status", "")
                if status == "100":
                    continue_status = status
                    continue_ms = (time.monotonic() - t_headers_sent) * 1000.0
                    if continue_ms > max_continue_ms:
                        raise CaseFailed(
                            f"HTTP/2 100 Continue arrived in {continue_ms:.1f}ms > budget {max_continue_ms:.1f}ms"
                        )
                    if not data_sent:
                        sock.sendall(pack_frame(FRAME_DATA, FLAG_END_STREAM, stream_id, body))
                        data_sent = True
                else:
                    if continue_status is None:
                        raise CaseFailed(
                            f"server returned HTTP/2 status {status!r} without sending informational 100 Continue first"
                        )
                    final_status = status
                    final_headers.update(hdr_dict)
                    if flags & FLAG_END_STREAM:
                        break
            elif ftype == FRAME_DATA:
                final_body.extend(payload)
                if flags & FLAG_END_STREAM:
                    break

        if continue_status != "100" or continue_ms is None:
            raise CaseFailed("never received HTTP/2 informational 100 Continue")
        if final_status != "200":
            raise CaseFailed(f"expected final HTTP/2 PUT status '200', got {final_status!r} (body={bytes(final_body)!r})")

        final_ms = (time.monotonic() - t_headers_sent) * 1000.0
        return ExpectContinueResult(
            continue_status=continue_status,
            continue_latency_ms=round(continue_ms, 2),
            final_status=final_status,
            final_latency_ms=round(final_ms, 2),
            negotiated_alpn=alpn,
            final_headers=final_headers,
            final_body=bytes(final_body),
        )
    finally:
        sock.close()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", default=os.environ.get("RUSTFS_ENDPOINT", "https://127.0.0.1:9000"))
    parser.add_argument("--access-key", default=os.environ.get("RUSTFS_ACCESS_KEY", "rustfsadmin"))
    parser.add_argument("--secret-key", default=os.environ.get("RUSTFS_SECRET_KEY", "rustfsadmin"))
    parser.add_argument("--region", default=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"))
    parser.add_argument("--bucket", default=None, help="Existing bucket (if omitted, creates & cleans up a temp bucket)")
    parser.add_argument("--key", default="h2-expect-continue.bin")
    parser.add_argument("--max-continue-ms", type=float, default=200.0)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--insecure", action="store_true")
    parser.add_argument("--ca-file", default=None)
    parser.add_argument("--skip-bucket-setup", action="store_true", help="Do not create/delete bucket via HTTP/1.1 first")
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(list(argv) if argv is not None else None)

    bucket = args.bucket or unique_bucket("h2-continue")
    client = SigV4Client(
        endpoint=args.endpoint,
        access_key=args.access_key,
        secret_key=args.secret_key,
        region=args.region,
        insecure=args.insecure,
        ca_file=args.ca_file,
    )
    created_bucket = False
    try:
        if not args.skip_bucket_setup and not args.bucket:
            resp = client.request("PUT", f"/{bucket}")
            if resp.status not in (200, 204):
                raise CaseFailed(f"CreateBucket {bucket} failed: HTTP {resp.status}")
            created_bucket = True

        result = probe_http2_expect_continue(
            args.endpoint,
            f"/{bucket}/{args.key}",
            access_key=args.access_key,
            secret_key=args.secret_key,
            region=args.region,
            max_continue_ms=args.max_continue_ms,
            timeout=args.timeout,
            insecure=args.insecure,
            ca_file=args.ca_file,
        )
        summary: dict[str, Any] = {
            "case_id": "S3C-H2-100-CONTINUE",
            "status": "PASS",
            "endpoint": args.endpoint,
            "continue_status": result.continue_status,
            "continue_latency_ms": result.continue_latency_ms,
            "max_continue_ms": args.max_continue_ms,
            "final_status": result.final_status,
            "final_latency_ms": result.final_latency_ms,
            "alpn": result.negotiated_alpn,
        }
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(summary))
        return 0
    except Exception as exc:
        print(f"[FAIL] S3C-H2-100-CONTINUE: {exc}", file=sys.stderr)
        return 1
    finally:
        if created_bucket:
            try:
                client.request("DELETE", f"/{bucket}/{args.key}")
                client.request("DELETE", f"/{bucket}")
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
