#!/usr/bin/env python3
"""Zero-dependency AWS SigV4 HTTP/HTTPS client and case-runner helpers."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, field
import datetime
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import struct
import sys
import time
from typing import Any, Callable, Mapping, Sequence
import urllib.parse
import xml.etree.ElementTree as ET
import zlib


REGION_DEFAULT = "us-east-1"
UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD"
EXIT_USAGE = 64


class CaseFailed(Exception):
    """Raised when a regression contract assertion fails."""


class EndpointUnavailable(CaseFailed):
    """Raised when the target endpoint cannot be reached or drops the connection unexpectedly."""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_sha256(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def uri_encode(value: str, *, encode_slash: bool = True) -> str:
    safe = "-._~" + ("" if encode_slash else "/")
    return urllib.parse.quote(value, safe=safe)


def canonical_query_string(pairs: Sequence[tuple[str, str]]) -> str:
    encoded = sorted((uri_encode(k, encode_slash=True), uri_encode(v, encode_slash=True)) for k, v in pairs)
    return "&".join(f"{k}={v}" for k, v in encoded)


def parse_query_pairs(raw_query: str) -> list[tuple[str, str]]:
    if not raw_query:
        return []
    return urllib.parse.parse_qsl(raw_query, keep_blank_values=True)


def unique_bucket(prefix: str) -> str:
    token = secrets.token_hex(4)
    cleaned = "".join(ch for ch in prefix.lower() if ch.isalnum() or ch == "-").strip("-")
    return f"{cleaned[:48]}-{token}"


def deterministic_bytes(seed: str, size: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < size:
        out.extend(hashlib.sha256(f"{seed}:{counter}".encode("utf-8")).digest())
        counter += 1
    return bytes(out[:size])


def sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def crc32_ieee_b64(data: bytes) -> str:
    val = zlib.crc32(data) & 0xFFFFFFFF
    return base64.b64encode(struct.pack("!I", val)).decode("ascii")


def ssec_headers_for_key(key_bytes: bytes) -> dict[str, str]:
    if len(key_bytes) != 32:
        raise ValueError(f"SSE-C key must be 32 bytes, got {len(key_bytes)}")
    return {
        "x-amz-server-side-encryption-customer-algorithm": "AES256",
        "x-amz-server-side-encryption-customer-key": base64.b64encode(key_bytes).decode("ascii"),
        "x-amz-server-side-encryption-customer-key-md5": base64.b64encode(hashlib.md5(key_bytes).digest()).decode("ascii"),
    }


_BRACE_RANGE_RE = re.compile(r"\{(\d+)\.\.\.?(\d+)\}")


def expand_host_pattern(pattern: str) -> list[str]:
    """Expand bash-style numeric brace ranges such as `http://b601-n{001...128}:9000`."""
    match = _BRACE_RANGE_RE.search(pattern)
    if not match:
        return [pattern]
    start_raw, end_raw = match.group(1), match.group(2)
    start_val, end_val = int(start_raw), int(end_raw)
    if start_val > end_val:
        raise ValueError(f"invalid host brace range {match.group(0)!r}: start > end")
    width = max(len(start_raw), len(end_raw)) if (
        (len(start_raw) > 1 and start_raw.startswith("0"))
        or (len(end_raw) > 1 and end_raw.startswith("0"))
    ) else 0
    prefix = pattern[: match.start()]
    suffix = pattern[match.end() :]
    expanded: list[str] = []
    for num in range(start_val, end_val + 1):
        token = f"{num:0{width}d}" if width else str(num)
        for tail in expand_host_pattern(suffix):
            expanded.append(f"{prefix}{token}{tail}")
    return expanded


def resolve_endpoints(
    endpoints: Sequence[str] | str | None = None,
    host_patterns: Sequence[str] | str | None = None,
    *,
    default: str | None = "http://127.0.0.1:9000",
) -> list[str]:
    """Resolve and deduplicate endpoint URLs or host names from comma lists and brace patterns."""
    raw_items: list[str] = []
    for source in (endpoints, host_patterns):
        if not source:
            continue
        entries = [source] if isinstance(source, str) else list(source)
        for entry in entries:
            for part in str(entry).split(","):
                cleaned = part.strip()
                if cleaned:
                    raw_items.append(cleaned)
    resolved: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        for exp in expand_host_pattern(item):
            norm = exp.rstrip("/") if "://" in exp else exp
            if norm and norm not in seen:
                seen.add(norm)
                resolved.append(norm)
    if not resolved and default:
        resolved.append(default.rstrip("/"))
    return resolved


@dataclass
class Response:
    status: int
    reason: str
    headers: dict[str, str]
    raw_headers: list[tuple[str, str]]
    body: bytes
    elapsed_ms: float

    def header(self, name: str, default: str | None = None) -> str | None:
        return self.headers.get(name.lower(), default)

    def header_values(self, name: str) -> list[str]:
        target = name.lower()
        return [v for k, v in self.raw_headers if k.lower() == target]

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CaseFailed(f"HTTP {self.status}: invalid JSON body: {exc}; body={self.text()[:200]!r}") from exc

    def xml(self) -> ET.Element:
        try:
            return ET.fromstring(self.body)
        except ET.ParseError as exc:
            raise CaseFailed(f"HTTP {self.status}: invalid XML body: {exc}; body={self.text()[:200]!r}") from exc

    def error_code(self) -> str | None:
        if not self.body:
            return None
        trimmed = self.body.lstrip()
        if trimmed.startswith(b"<"):
            try:
                root = ET.fromstring(self.body)
            except ET.ParseError:
                return None
            for elem in root.iter():
                if elem.tag.rsplit("}", 1)[-1] == "Code" and elem.text:
                    return elem.text.strip()
        elif trimmed.startswith(b"{"):
            try:
                parsed = json.loads(self.body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None
            if isinstance(parsed, dict):
                for key in ("Code", "code", "__type", "error"):
                    val = parsed.get(key)
                    if isinstance(val, str) and val:
                        return val
        return None


def xml_find_text(root: ET.Element, tag: str) -> str | None:
    for elem in root.iter():
        if elem.tag.rsplit("}", 1)[-1] == tag:
            return elem.text
    return None


def xml_find_all(root: ET.Element, tag: str) -> list[ET.Element]:
    return [elem for elem in root.iter() if elem.tag.rsplit("}", 1)[-1] == tag]


def sign_v4_headers(
    method: str,
    host: str,
    path: str,
    query_pairs: Sequence[tuple[str, str]],
    headers: Mapping[str, str],
    access_key: str,
    secret_key: str,
    *,
    region: str = REGION_DEFAULT,
    service: str = "s3",
    payload_hash: str = UNSIGNED_PAYLOAD,
    now: datetime.datetime | None = None,
    amz_date_override: str | None = None,
    session_token: str | None = None,
) -> dict[str, str]:
    dt = now or datetime.datetime.now(datetime.timezone.utc)
    amz_date = amz_date_override or dt.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = amz_date[:8] if len(amz_date) >= 8 and amz_date[:8].isdigit() else dt.strftime("%Y%m%d")

    canonical_map: dict[str, str] = {"host": host, "x-amz-date": amz_date}
    if service == "s3":
        canonical_map["x-amz-content-sha256"] = payload_hash
    if session_token:
        canonical_map["x-amz-security-token"] = session_token
    for key, val in headers.items():
        low = key.lower().strip()
        if low in ("authorization",):
            continue
        canonical_map[low] = " ".join(str(val).split())

    signed_keys = sorted(canonical_map)
    canonical_headers = "".join(f"{k}:{canonical_map[k]}\n" for k in signed_keys)
    signed_headers = ";".join(signed_keys)
    canonical_uri = uri_encode(path or "/", encode_slash=False)
    canonical_query = canonical_query_string(query_pairs)
    canonical_request = "\n".join(
        [method.upper(), canonical_uri, canonical_query, canonical_headers, signed_headers, payload_hash]
    )
    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, sha256_hex(canonical_request.encode("utf-8"))])

    k_date = hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = hmac_sha256(k_date, region)
    k_service = hmac_sha256(k_region, service)
    k_signing = hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    out = dict(canonical_map)
    out["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return out


@dataclass
class SigV4Client:
    endpoint: str
    access_key: str
    secret_key: str
    region: str = REGION_DEFAULT
    session_token: str | None = None
    timeout: float = 30.0
    insecure: bool = False
    ca_file: str | None = None
    default_service: str = "s3"
    _parsed: urllib.parse.SplitResult = field(init=False)

    def __post_init__(self) -> None:
        self.endpoint = self.endpoint.rstrip("/")
        self._parsed = urllib.parse.urlsplit(self.endpoint)
        if self._parsed.scheme not in ("http", "https") or not self._parsed.hostname:
            raise ValueError(f"invalid endpoint URL: {self.endpoint!r}")

    @property
    def host_header(self) -> str:
        return self._parsed.netloc

    @property
    def scheme(self) -> str:
        return self._parsed.scheme

    @property
    def hostname(self) -> str:
        assert self._parsed.hostname is not None
        return self._parsed.hostname

    @property
    def port(self) -> int:
        if self._parsed.port is not None:
            return self._parsed.port
        return 443 if self.scheme == "https" else 80

    def with_credentials(
        self, access_key: str, secret_key: str, *, session_token: str | None = None
    ) -> "SigV4Client":
        return SigV4Client(
            endpoint=self.endpoint,
            access_key=access_key,
            secret_key=secret_key,
            region=self.region,
            session_token=session_token,
            timeout=self.timeout,
            insecure=self.insecure,
            ca_file=self.ca_file,
            default_service=self.default_service,
        )

    def _connection(self, timeout: float | None = None) -> http.client.HTTPConnection:
        eff_timeout = timeout if timeout is not None else self.timeout
        if self.scheme == "https":
            if self.insecure:
                ctx = ssl._create_unverified_context()
            elif self.ca_file:
                ctx = ssl.create_default_context(cafile=self.ca_file)
            else:
                ctx = ssl.create_default_context()
            return http.client.HTTPSConnection(self.hostname, self.port, timeout=eff_timeout, context=ctx)
        return http.client.HTTPConnection(self.hostname, self.port, timeout=eff_timeout)

    def request(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, str] | Sequence[tuple[str, str]] | str | None = None,
        headers: Mapping[str, str] | None = None,
        body: bytes = b"",
        sign: bool = True,
        service: str | None = None,
        payload_hash: str | None = None,
        amz_date_override: str | None = None,
        extra_unsigned_headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> Response:
        raw_path, _, embedded_query = path.partition("?")
        pairs: list[tuple[str, str]] = parse_query_pairs(embedded_query)
        if isinstance(query, str):
            pairs.extend(parse_query_pairs(query))
        elif isinstance(query, Mapping):
            pairs.extend((str(k), str(v)) for k, v in query.items())
        elif query is not None:
            pairs.extend((str(k), str(v)) for k, v in query)

        req_headers: dict[str, str] = {}
        if headers:
            for k, v in headers.items():
                req_headers[k] = str(v)

        svc = service or self.default_service
        if sign:
            eff_hash = payload_hash if payload_hash is not None else sha256_hex(body)
            signed = sign_v4_headers(
                method,
                self.host_header,
                raw_path,
                pairs,
                req_headers,
                self.access_key,
                self.secret_key,
                region=self.region,
                service=svc,
                payload_hash=eff_hash,
                amz_date_override=amz_date_override,
                session_token=self.session_token,
            )
            send_headers = signed
        else:
            send_headers = {"host": self.host_header}
            send_headers.update({k.lower(): v for k, v in req_headers.items()})

        if extra_unsigned_headers:
            for k, v in extra_unsigned_headers.items():
                send_headers[k.lower()] = str(v)

        if body and "content-length" not in send_headers:
            send_headers["content-length"] = str(len(body))

        encoded_path = uri_encode(raw_path or "/", encode_slash=False)
        target = encoded_path
        if pairs:
            target = f"{encoded_path}?{canonical_query_string(pairs)}"

        started = time.monotonic()
        conn = self._connection(timeout=timeout)
        try:
            conn.request(method.upper(), target, body=body if body else None, headers=send_headers)
            resp = conn.getresponse()
            data = resp.read()
            raw_hdrs = resp.getheaders()
            low_hdrs: dict[str, str] = {}
            for k, v in raw_hdrs:
                lk = k.lower()
                low_hdrs[lk] = f"{low_hdrs[lk]}, {v}" if lk in low_hdrs else v
            elapsed_ms = (time.monotonic() - started) * 1000.0
            return Response(
                status=resp.status,
                reason=resp.reason,
                headers=low_hdrs,
                raw_headers=raw_hdrs,
                body=data,
                elapsed_ms=elapsed_ms,
            )
        except (OSError, http.client.HTTPException) as exc:
            raise EndpointUnavailable(f"{method} {target} failed: {exc}") from exc
        finally:
            conn.close()

    def presign_path(
        self,
        method: str,
        path: str,
        *,
        expires: int = 300,
        query: Sequence[tuple[str, str]] | Mapping[str, str] | None = None,
        signed_headers: Mapping[str, str] | None = None,
        now: datetime.datetime | None = None,
    ) -> str:
        dt = now or datetime.datetime.now(datetime.timezone.utc)
        amz_date = dt.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = dt.strftime("%Y%m%d")
        scope = f"{date_stamp}/{self.region}/s3/aws4_request"

        hdr_map: dict[str, str] = {"host": self.host_header}
        if signed_headers:
            for k, v in signed_headers.items():
                hdr_map[k.lower().strip()] = " ".join(str(v).split())
        signed_keys = sorted(hdr_map)
        signed_header_str = ";".join(signed_keys)

        pairs: list[tuple[str, str]] = []
        if isinstance(query, Mapping):
            pairs.extend((str(k), str(v)) for k, v in query.items())
        elif query is not None:
            pairs.extend((str(k), str(v)) for k, v in query)
        pairs.extend(
            [
                ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
                ("X-Amz-Credential", f"{self.access_key}/{scope}"),
                ("X-Amz-Date", amz_date),
                ("X-Amz-Expires", str(expires)),
                ("X-Amz-SignedHeaders", signed_header_str),
            ]
        )
        if self.session_token:
            pairs.append(("X-Amz-Security-Token", self.session_token))

        canonical_uri = uri_encode(path or "/", encode_slash=False)
        canonical_query = canonical_query_string(pairs)
        canonical_headers = "".join(f"{k}:{hdr_map[k]}\n" for k in signed_keys)
        canonical_request = "\n".join(
            [method.upper(), canonical_uri, canonical_query, canonical_headers, signed_header_str, UNSIGNED_PAYLOAD]
        )
        string_to_sign = "\n".join(
            ["AWS4-HMAC-SHA256", amz_date, scope, sha256_hex(canonical_request.encode("utf-8"))]
        )
        k_date = hmac_sha256(("AWS4" + self.secret_key).encode("utf-8"), date_stamp)
        k_region = hmac_sha256(k_date, self.region)
        k_service = hmac_sha256(k_region, "s3")
        k_signing = hmac_sha256(k_service, "aws4_request")
        signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        return f"{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}"

    def raw_request_path(
        self,
        method: str,
        raw_target: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes = b"",
        timeout: float | None = None,
    ) -> Response:
        send_headers = {"host": self.host_header}
        if headers:
            send_headers.update({k.lower(): str(v) for k, v in headers.items()})
        if body and "content-length" not in send_headers:
            send_headers["content-length"] = str(len(body))
        started = time.monotonic()
        conn = self._connection(timeout=timeout)
        try:
            conn.request(method.upper(), raw_target, body=body if body else None, headers=send_headers)
            resp = conn.getresponse()
            data = resp.read()
            raw_hdrs = resp.getheaders()
            low_hdrs: dict[str, str] = {}
            for k, v in raw_hdrs:
                lk = k.lower()
                low_hdrs[lk] = f"{low_hdrs[lk]}, {v}" if lk in low_hdrs else v
            return Response(
                status=resp.status,
                reason=resp.reason,
                headers=low_hdrs,
                raw_headers=raw_hdrs,
                body=data,
                elapsed_ms=(time.monotonic() - started) * 1000.0,
            )
        except (OSError, http.client.HTTPException) as exc:
            raise EndpointUnavailable(f"{method} {raw_target} failed: {exc}") from exc
        finally:
            conn.close()


def require_status(resp: Response, expected: int | Sequence[int], label: str) -> None:
    allowed = (expected,) if isinstance(expected, int) else tuple(expected)
    if resp.status not in allowed:
        raise CaseFailed(
            f"{label}: expected HTTP {allowed}, got {resp.status} "
            f"(code={resp.error_code()!r}, body={resp.text()[:240]!r})"
        )


def require_error(
    resp: Response,
    expected_statuses: int | Sequence[int],
    expected_codes: Sequence[str] | None,
    label: str,
) -> None:
    require_status(resp, expected_statuses, label)
    if expected_codes:
        code = resp.error_code()
        if code not in expected_codes:
            raise CaseFailed(
                f"{label}: expected S3 error code in {tuple(expected_codes)}, got {code!r} "
                f"(status={resp.status}, body={resp.text()[:240]!r})"
            )


def run_case_suite(
    suite_name: str,
    cases: Mapping[str, tuple[str, Callable[..., dict[str, Any] | None]]],
    argv: Sequence[str] | None = None,
    *,
    extra_args: Callable[[argparse.ArgumentParser], None] | None = None,
    build_context: Callable[[argparse.Namespace, SigV4Client], Any] | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=f"{suite_name} standalone regression runner")
    parser.add_argument("--endpoint", default=os.environ.get("RUSTFS_ENDPOINT", "http://127.0.0.1:9000"))
    parser.add_argument("--access-key", default=os.environ.get("RUSTFS_ACCESS_KEY", "rustfsadmin"))
    parser.add_argument("--secret-key", default=os.environ.get("RUSTFS_SECRET_KEY", "rustfsadmin"))
    parser.add_argument("--region", default=os.environ.get("AWS_DEFAULT_REGION", REGION_DEFAULT))
    parser.add_argument("--case", action="append", default=[], help="Case ID(s) to execute (repeatable or comma-separated)")
    parser.add_argument("--list-cases", action="store_true", help="Print registered case IDs and descriptions")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--insecure", action="store_true", help="Skip TLS certificate verification")
    parser.add_argument("--ca-file", default=None)
    parser.add_argument("--json-out", type=Path, default=None, help="Write machine-readable JSON results")
    if extra_args is not None:
        extra_args(parser)

    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return EXIT_USAGE if code == 2 else code

    if args.list_cases:
        for cid, (desc, _) in cases.items():
            print(f"{cid}\t{desc}")
        return 0

    selected: list[str] = []
    for raw in args.case:
        for part in raw.split(","):
            item = part.strip()
            if item:
                selected.append(item)
    if not selected or "all" in [s.lower() for s in selected]:
        selected = list(cases.keys())
    unknown = [cid for cid in selected if cid not in cases]
    if unknown:
        print(f"unknown case ID(s): {', '.join(unknown)}", file=sys.stderr)
        return EXIT_USAGE

    client = SigV4Client(
        endpoint=args.endpoint,
        access_key=args.access_key,
        secret_key=args.secret_key,
        region=args.region,
        timeout=args.timeout,
        insecure=args.insecure,
        ca_file=args.ca_file,
    )
    ctx = build_context(args, client) if build_context is not None else client

    results: list[dict[str, Any]] = []
    passed = 0
    failed = 0
    for cid in selected:
        desc, fn = cases[cid]
        t0 = time.monotonic()
        try:
            detail = fn(ctx) or {}
            elapsed = round((time.monotonic() - t0) * 1000.0, 2)
            results.append({"case_id": cid, "name": desc, "status": "PASS", "elapsed_ms": elapsed, "detail": detail})
            passed += 1
            print(f"[PASS] {cid} {desc} ({elapsed:.1f}ms)")
        except Exception as exc:
            elapsed = round((time.monotonic() - t0) * 1000.0, 2)
            results.append({"case_id": cid, "name": desc, "status": "FAIL", "elapsed_ms": elapsed, "error": str(exc)})
            failed += 1
            print(f"[FAIL] {cid} {desc}: {exc}", file=sys.stderr)

    summary = {
        "suite": suite_name,
        "endpoint": args.endpoint,
        "passed": passed,
        "failed": failed,
        "total": len(results),
        "cases": results,
    }
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    return 0 if failed == 0 else 1
