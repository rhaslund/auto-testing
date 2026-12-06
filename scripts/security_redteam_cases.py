#!/usr/bin/env python3
"""Full-chain TLS/mTLS verification and defensive security boundary validation suite for RustFS.

Implements:
- Isolated OpenSSL PKI test bundle generation (`generate_pki_bundle`)
- TLS & mTLS transport validation (`TLS-101` .. `TLS-104`)
- Defensive input & privilege boundary validation (`SEC-RED-101` .. `SEC-RED-110`)

Compatible with Python 3.9+ using only the Python standard library and the `openssl` CLI.
"""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import threading
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import quote, urlsplit
import uuid
import xml.etree.ElementTree as ET


STATUS_PASS = "PASS"
STATUS_FAIL = "FAIL"
STATUS_SKIP = "SKIP"

TLS_CASE_IDS = ("TLS-101", "TLS-102", "TLS-103", "TLS-104")
SEC_RED_CASE_IDS = (
    "SEC-RED-101",
    "SEC-RED-102",
    "SEC-RED-103",
    "SEC-RED-104",
    "SEC-RED-105",
    "SEC-RED-106",
    "SEC-RED-107",
    "SEC-RED-108",
    "SEC-RED-109",
    "SEC-RED-110",
)
ALL_CASE_IDS = TLS_CASE_IDS + SEC_RED_CASE_IDS


class CaseAssertionError(AssertionError):
    """Raised when a security or TLS validation invariant fails."""


@dataclass
class PkiBundle:
    """Paths and certificate serial metadata for an isolated test PKI hierarchy."""

    out_dir: Path
    ca_cert: Path
    ca_key: Path
    untrusted_ca_cert: Path
    untrusted_ca_key: Path
    server_cert: Path
    server_key: Path
    server_serial: str
    rotated_server_cert: Path
    rotated_server_key: Path
    rotated_server_serial: str
    expired_server_cert: Path
    expired_server_key: Path
    mismatch_server_cert: Path
    mismatch_server_key: Path
    client_cert: Path
    client_key: Path
    untrusted_client_cert: Path
    untrusted_client_key: Path
    rustfs_tls_dir: Path
    san_hosts: list[str] = field(default_factory=list)

    def to_manifest(self) -> dict[str, Any]:
        return {
            "out_dir": str(self.out_dir),
            "ca_cert": str(self.ca_cert),
            "ca_key": str(self.ca_key),
            "untrusted_ca_cert": str(self.untrusted_ca_cert),
            "untrusted_ca_key": str(self.untrusted_ca_key),
            "server_cert": str(self.server_cert),
            "server_key": str(self.server_key),
            "server_serial": self.server_serial,
            "rotated_server_cert": str(self.rotated_server_cert),
            "rotated_server_key": str(self.rotated_server_key),
            "rotated_server_serial": self.rotated_server_serial,
            "expired_server_cert": str(self.expired_server_cert),
            "expired_server_key": str(self.expired_server_key),
            "mismatch_server_cert": str(self.mismatch_server_cert),
            "mismatch_server_key": str(self.mismatch_server_key),
            "client_cert": str(self.client_cert),
            "client_key": str(self.client_key),
            "untrusted_client_cert": str(self.untrusted_client_cert),
            "untrusted_client_key": str(self.untrusted_client_key),
            "rustfs_tls_dir": str(self.rustfs_tls_dir),
            "san_hosts": list(self.san_hosts),
        }

    @classmethod
    def from_dir(cls, out_dir: Path | str) -> "PkiBundle":
        manifest_path = Path(out_dir) / "pki-manifest.json"
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        return cls(
            out_dir=Path(raw["out_dir"]),
            ca_cert=Path(raw["ca_cert"]),
            ca_key=Path(raw["ca_key"]),
            untrusted_ca_cert=Path(raw["untrusted_ca_cert"]),
            untrusted_ca_key=Path(raw["untrusted_ca_key"]),
            server_cert=Path(raw["server_cert"]),
            server_key=Path(raw["server_key"]),
            server_serial=str(raw["server_serial"]),
            rotated_server_cert=Path(raw["rotated_server_cert"]),
            rotated_server_key=Path(raw["rotated_server_key"]),
            rotated_server_serial=str(raw["rotated_server_serial"]),
            expired_server_cert=Path(raw["expired_server_cert"]),
            expired_server_key=Path(raw["expired_server_key"]),
            mismatch_server_cert=Path(raw["mismatch_server_cert"]),
            mismatch_server_key=Path(raw["mismatch_server_key"]),
            client_cert=Path(raw["client_cert"]),
            client_key=Path(raw["client_key"]),
            untrusted_client_cert=Path(raw["untrusted_client_cert"]),
            untrusted_client_key=Path(raw["untrusted_client_key"]),
            rustfs_tls_dir=Path(raw["rustfs_tls_dir"]),
            san_hosts=list(raw.get("san_hosts") or []),
        )


@dataclass
class HttpResponse:
    """Normalized HTTP/HTTPS response with optional TLS session metadata."""

    status: int
    reason: str
    headers: dict[str, str]
    body: bytes
    tls_version: str = ""
    peer_cert_serial: str = ""
    elapsed_ms: float = 0.0


@dataclass
class CaseOutcome:
    """Structured result for a single TLS or defensive red-team test case."""

    case_id: str
    title: str
    status: str
    duration_ms: float
    detail: str
    observations: dict[str, Any] = field(default_factory=dict)


@dataclass
class SuiteConfig:
    """Configuration parameters for running the TLS & defensive security suite."""

    endpoint: str
    endpoints: list[str] = field(default_factory=list)
    mtls_endpoint: str | None = None
    access_key: str = "rustfsadmin"
    secret_key: str = "rustfsadmin"
    region: str = "us-east-1"
    pki: PkiBundle | None = None
    ca_bundle: Path | None = None
    client_cert: Path | None = None
    client_key: Path | None = None
    untrusted_client_cert: Path | None = None
    untrusted_client_key: Path | None = None
    tls_live_dir: Path | None = None
    reload_callback: Callable[[], None] | None = None
    reload_timeout_sec: float = 15.0
    request_timeout_sec: float = 8.0
    allow_skip_unconfigured: bool = True

    def peer_endpoints(self) -> list[str]:
        seen: list[str] = []
        for ep in [self.endpoint, *self.endpoints]:
            norm = ep.rstrip("/")
            if norm and norm not in seen:
                seen.append(norm)
        return seen

    def resolved_ca_bundle(self) -> Path | None:
        if self.ca_bundle is not None:
            return self.ca_bundle
        if self.pki is not None:
            return self.pki.ca_cert
        return None


def _run_openssl(args: Sequence[str], cwd: Path | None = None) -> str:
    completed = subprocess.run(
        ["openssl", *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"openssl {' '.join(args[:4])} failed (exit {completed.returncode}): "
            f"{completed.stderr.strip()[:400]}"
        )
    return completed.stdout


def _format_san_entries(san_hosts: Sequence[str]) -> str:
    entries: list[str] = []
    hosts = list(san_hosts) if san_hosts else ["127.0.0.1", "localhost"]
    for raw in hosts:
        item = raw.strip()
        if not item:
            continue
        try:
            ip = ipaddress.ip_address(item)
            entries.append(f"IP:{ip.compressed}")
        except ValueError:
            entries.append(f"DNS:{item}")
    if not entries:
        entries = ["IP:127.0.0.1", "DNS:localhost"]
    return ",".join(dict.fromkeys(entries))


def cert_serial_hex(cert_pem_path: Path) -> str:
    """Read uppercase hex serial number from a PEM certificate file via openssl."""
    out = _run_openssl(["x509", "-in", str(cert_pem_path), "-noout", "-serial"])
    for line in out.splitlines():
        if line.lower().startswith("serial="):
            return line.split("=", 1)[1].strip().upper().lstrip("0") or "0"
    raise RuntimeError(f"could not parse certificate serial from {cert_pem_path}")


def der_cert_serial_hex(der_bytes: bytes) -> str:
    """Extract uppercase hex serial number directly from DER-encoded X.509 leaf certificate."""

    def read_tlv(buf: bytes, offset: int) -> tuple[int, bytes, int]:
        if offset >= len(buf):
            raise ValueError("unexpected EOF in DER certificate")
        tag = buf[offset]
        offset += 1
        if offset >= len(buf):
            raise ValueError("truncated DER length")
        first_len = buf[offset]
        offset += 1
        if first_len < 0x80:
            length = first_len
        else:
            num_octets = first_len & 0x7F
            if num_octets == 0 or offset + num_octets > len(buf):
                raise ValueError("invalid long-form DER length")
            length = int.from_bytes(buf[offset : offset + num_octets], "big")
            offset += num_octets
        if offset + length > len(buf):
            raise ValueError("DER value exceeds buffer")
        return tag, buf[offset : offset + length], offset + length

    cert_tag, cert_body, _ = read_tlv(der_bytes, 0)
    if cert_tag != 0x30:
        raise ValueError("DER root is not a SEQUENCE")
    tbs_tag, tbs_body, _ = read_tlv(cert_body, 0)
    if tbs_tag != 0x30:
        raise ValueError("TBSCertificate is not a SEQUENCE")
    cursor = 0
    first_tag, first_val, cursor = read_tlv(tbs_body, cursor)
    if first_tag == 0xA0:
        serial_tag, serial_val, _ = read_tlv(tbs_body, cursor)
    else:
        serial_tag, serial_val = first_tag, first_val
    if serial_tag != 0x02:
        raise ValueError("expected INTEGER serialNumber in TBSCertificate")
    serial_int = int.from_bytes(serial_val, "big", signed=False)
    return format(serial_int, "X")


def generate_pki_bundle(
    out_dir: Path | str,
    san_hosts: Sequence[str] = ("127.0.0.1", "localhost"),
) -> PkiBundle:
    """Generate isolated Root CA, server SAN, rotated, expired, mismatch-SAN, and client mTLS certs."""
    root = Path(out_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    ca_db_dir = root / "_ca_state"
    untrusted_db_dir = root / "_untrusted_ca_state"
    for state_dir in (ca_db_dir, untrusted_db_dir):
        if state_dir.exists():
            shutil.rmtree(state_dir)
        state_dir.mkdir(parents=True, exist_ok=True)
        (state_dir / "newcerts").mkdir(exist_ok=True)
        (state_dir / "index.txt").write_text("", encoding="utf-8")
        (state_dir / "serial").write_text("1001\n", encoding="utf-8")

    def write_ca_conf(state_dir: Path, ca_cert: Path, ca_key: Path, cn: str) -> Path:
        conf = state_dir / "ca.cnf"
        conf.write_text(
            f"""[ ca ]
default_ca = CA_default

[ CA_default ]
dir = {state_dir}
database = $dir/index.txt
new_certs_dir = $dir/newcerts
certificate = {ca_cert}
serial = $dir/serial
private_key = {ca_key}
default_md = sha256
policy = policy_any
unique_subject = no
copy_extensions = copy

[ policy_any ]
commonName = supplied

[ req ]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[ dn ]
CN = {cn}

[ v3_ca ]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
""",
            encoding="utf-8",
        )
        return conf

    ca_cert = root / "ca.crt"
    ca_key = root / "ca.key"
    ca_cnf = write_ca_conf(ca_db_dir, ca_cert, ca_key, "RustFS Test Root CA")
    _run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_cert),
            "-days",
            "3650",
            "-config",
            str(ca_cnf),
        ]
    )
    os.chmod(ca_key, 0o600)

    untrusted_ca_cert = root / "untrusted_ca.crt"
    untrusted_ca_key = root / "untrusted_ca.key"
    untrusted_cnf = write_ca_conf(
        untrusted_db_dir, untrusted_ca_cert, untrusted_ca_key, "Untrusted Rogue Test CA"
    )
    _run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(untrusted_ca_key),
            "-out",
            str(untrusted_ca_cert),
            "-days",
            "3650",
            "-config",
            str(untrusted_cnf),
        ]
    )
    os.chmod(untrusted_ca_key, 0o600)

    def issue_cert(
        *,
        name: str,
        cn: str,
        eku: str,
        san_value: str | None,
        ca_conf_path: Path,
        startdate: str | None = None,
        enddate: str | None = None,
        days: int = 365,
    ) -> tuple[Path, Path]:
        key_path = root / f"{name}.key"
        csr_path = ca_conf_path.parent / f"{name}.csr"
        crt_path = root / f"{name}.crt"
        ext_path = ca_conf_path.parent / f"{name}.ext"

        ext_lines = [
            "basicConstraints = critical, CA:FALSE",
            "keyUsage = critical, digitalSignature, keyEncipherment",
            f"extendedKeyUsage = {eku}",
        ]
        if san_value:
            ext_lines.append(f"subjectAltName = {san_value}")
        ext_path.write_text("\n".join(ext_lines) + "\n", encoding="utf-8")

        _run_openssl(
            [
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_path),
                "-out",
                str(csr_path),
                "-subj",
                f"/CN={cn}",
            ]
        )
        os.chmod(key_path, 0o600)

        ca_args = [
            "ca",
            "-batch",
            "-notext",
            "-config",
            str(ca_conf_path),
            "-extfile",
            str(ext_path),
            "-in",
            str(csr_path),
            "-out",
            str(crt_path),
        ]
        if startdate and enddate:
            ca_args.extend(["-startdate", startdate, "-enddate", enddate])
        else:
            ca_args.extend(["-days", str(days)])
        _run_openssl(ca_args)
        return crt_path, key_path

    san_str = _format_san_entries(san_hosts)
    primary_cn = (list(san_hosts) or ["127.0.0.1"])[0]

    server_cert, server_key = issue_cert(
        name="server",
        cn=primary_cn,
        eku="serverAuth",
        san_value=san_str,
        ca_conf_path=ca_cnf,
    )
    rotated_server_cert, rotated_server_key = issue_cert(
        name="server_rotated",
        cn=primary_cn,
        eku="serverAuth",
        san_value=san_str,
        ca_conf_path=ca_cnf,
    )
    expired_server_cert, expired_server_key = issue_cert(
        name="expired_server",
        cn=primary_cn,
        eku="serverAuth",
        san_value=san_str,
        ca_conf_path=ca_cnf,
        startdate="20200101000000Z",
        enddate="20200102000000Z",
    )
    mismatch_server_cert, mismatch_server_key = issue_cert(
        name="mismatch_server",
        cn="wrong-san.invalid",
        eku="serverAuth",
        san_value="DNS:wrong-san.invalid",
        ca_conf_path=ca_cnf,
    )
    client_cert, client_key = issue_cert(
        name="client",
        cn="rustfs-mtls-client",
        eku="clientAuth",
        san_value="DNS:rustfs-mtls-client",
        ca_conf_path=ca_cnf,
    )
    untrusted_client_cert, untrusted_client_key = issue_cert(
        name="untrusted_client",
        cn="untrusted-mtls-client",
        eku="clientAuth",
        san_value="DNS:untrusted-mtls-client",
        ca_conf_path=untrusted_cnf,
    )

    rustfs_tls_dir = root / "rustfs_tls"
    rustfs_tls_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(server_cert, rustfs_tls_dir / "rustfs_cert.pem")
    shutil.copyfile(server_key, rustfs_tls_dir / "rustfs_key.pem")
    os.chmod(rustfs_tls_dir / "rustfs_key.pem", 0o600)
    shutil.copyfile(ca_cert, rustfs_tls_dir / "ca.crt")
    shutil.copyfile(ca_cert, rustfs_tls_dir / "client_ca.crt")

    bundle = PkiBundle(
        out_dir=root,
        ca_cert=ca_cert,
        ca_key=ca_key,
        untrusted_ca_cert=untrusted_ca_cert,
        untrusted_ca_key=untrusted_ca_key,
        server_cert=server_cert,
        server_key=server_key,
        server_serial=cert_serial_hex(server_cert),
        rotated_server_cert=rotated_server_cert,
        rotated_server_key=rotated_server_key,
        rotated_server_serial=cert_serial_hex(rotated_server_cert),
        expired_server_cert=expired_server_cert,
        expired_server_key=expired_server_key,
        mismatch_server_cert=mismatch_server_cert,
        mismatch_server_key=mismatch_server_key,
        client_cert=client_cert,
        client_key=client_key,
        untrusted_client_cert=untrusted_client_cert,
        untrusted_client_key=untrusted_client_key,
        rustfs_tls_dir=rustfs_tls_dir,
        san_hosts=list(san_hosts) if san_hosts else ["127.0.0.1", "localhost"],
    )
    (root / "pki-manifest.json").write_text(
        json.dumps(bundle.to_manifest(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return bundle


def build_client_ssl_context(
    *,
    ca_bundle: Path | None,
    client_cert: Path | None = None,
    client_key: Path | None = None,
    check_hostname: bool = True,
    verify: bool = True,
) -> ssl.SSLContext:
    """Create a TLS 1.2+ client SSLContext with optional CA bundle and mTLS client identity."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if verify:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = check_hostname
        if ca_bundle is not None:
            ctx.load_verify_locations(cafile=str(ca_bundle))
        else:
            ctx.load_default_certs()
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if client_cert is not None:
        ctx.load_cert_chain(
            certfile=str(client_cert),
            keyfile=str(client_key) if client_key is not None else None,
        )
    return ctx


def _uri_encode(value: str, encode_slash: bool = True) -> str:
    safe_chars = "-_.~" if encode_slash else "-_.~/"
    return quote(value, safe=safe_chars)


def _canonical_query_string(raw_query: str) -> str:
    if not raw_query:
        return ""
    pairs: list[tuple[str, str]] = []
    for part in raw_query.split("&"):
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
        else:
            k, v = part, ""
        pairs.append((_uri_encode(k, True), _uri_encode(v, True)))
    pairs.sort(key=lambda item: (item[0], item[1]))
    return "&".join(f"{k}={v}" for k, v in pairs)


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def sign_sigv4_headers(
    *,
    method: str,
    host_header: str,
    path: str,
    query: str = "",
    headers: Mapping[str, str] | None = None,
    body: bytes = b"",
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
    service: str = "s3",
    amz_date: str | None = None,
    content_sha256: str | None = None,
) -> dict[str, str]:
    """Compute AWS SigV4 signed request headers using Python stdlib hmac/hashlib."""
    now_str = amz_date or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    datestamp = now_str[:8]
    payload_hash = content_sha256 if content_sha256 is not None else hashlib.sha256(body).hexdigest()

    merged: dict[str, str] = {}
    if headers:
        for k, v in headers.items():
            merged[k] = v
    merged["Host"] = host_header
    merged["x-amz-date"] = now_str
    merged["x-amz-content-sha256"] = payload_hash

    lower_map: dict[str, str] = {}
    for k, v in merged.items():
        lk = k.lower().strip()
        lv = re.sub(r"\s+", " ", str(v).strip())
        lower_map[lk] = lv

    signed_header_names = sorted(lower_map.keys())
    canonical_headers = "".join(f"{name}:{lower_map[name]}\n" for name in signed_header_names)
    signed_headers_str = ";".join(signed_header_names)

    norm_path = path if path.startswith("/") else f"/{path}"
    canonical_uri = _uri_encode(norm_path, encode_slash=False)
    canonical_query = _canonical_query_string(query)

    canonical_request = "\n".join(
        [
            method.upper(),
            canonical_uri,
            canonical_query,
            canonical_headers,
            signed_headers_str,
            payload_hash,
        ]
    )
    credential_scope = f"{datestamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            now_str,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), datestamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    merged["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers_str}, Signature={signature}"
    )
    return merged


def _split_endpoint(endpoint: str) -> tuple[str, str, int, str]:
    parsed = urlsplit(endpoint if "://" in endpoint else f"http://{endpoint}")
    scheme = (parsed.scheme or "http").lower()
    host = parsed.hostname or "127.0.0.1"
    default_port = 443 if scheme == "https" else 80
    port = parsed.port or default_port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        host_header = f"[{host}]" if ":" in host else host
    else:
        host_fmt = f"[{host}]" if ":" in host else host
        host_header = f"{host_fmt}:{port}"
    return scheme, host, port, host_header


def send_s3_request(
    endpoint: str,
    method: str,
    path: str,
    *,
    query: str = "",
    headers: Mapping[str, str] | None = None,
    body: bytes = b"",
    access_key: str | None = None,
    secret_key: str | None = None,
    region: str = "us-east-1",
    amz_date: str | None = None,
    content_sha256: str | None = None,
    tamper_signature: bool = False,
    post_sign_header_override: Mapping[str, str] | None = None,
    ssl_context: ssl.SSLContext | None = None,
    timeout: float = 8.0,
) -> HttpResponse:
    """Execute an HTTP/HTTPS request with optional AWS SigV4 signing and TLS introspection."""
    scheme, host, port, host_header = _split_endpoint(endpoint)
    req_headers: dict[str, str] = dict(headers or {})
    if body and "Content-Length" not in {k.title() for k in req_headers}:
        req_headers["Content-Length"] = str(len(body))

    if access_key is not None and secret_key is not None:
        req_headers = sign_sigv4_headers(
            method=method,
            host_header=host_header,
            path=path,
            query=query,
            headers=req_headers,
            body=body,
            access_key=access_key,
            secret_key=secret_key,
            region=region,
            amz_date=amz_date,
            content_sha256=content_sha256,
        )
        if tamper_signature:
            auth = req_headers["Authorization"]
            last_char = auth[-1]
            replacement = "0" if last_char != "0" else "1"
            req_headers["Authorization"] = auth[:-1] + replacement
        if post_sign_header_override:
            for k, v in post_sign_header_override.items():
                req_headers[k] = v
    else:
        req_headers.setdefault("Host", host_header)

    target = f"{path}?{query}" if query else path
    started = time.monotonic()
    tls_version = ""
    peer_serial = ""

    if scheme == "https":
        ctx = ssl_context or build_client_ssl_context(ca_bundle=None)
        conn: HTTPConnection = HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = HTTPConnection(host, port, timeout=timeout)

    with closing(conn):
        conn.connect()
        if scheme == "https" and isinstance(conn.sock, ssl.SSLSocket):
            tls_version = conn.sock.version() or ""
            der_cert = conn.sock.getpeercert(binary_form=True)
            if der_cert:
                peer_serial = der_cert_serial_hex(der_cert)
        conn.request(method.upper(), target, body=body, headers=req_headers)
        resp = conn.getresponse()
        resp_body = resp.read(2 * 1024 * 1024)
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        elapsed_ms = (time.monotonic() - started) * 1000.0
        return HttpResponse(
            status=resp.status,
            reason=resp.reason,
            headers=resp_headers,
            body=resp_body,
            tls_version=tls_version,
            peer_cert_serial=peer_serial,
            elapsed_ms=round(elapsed_ms, 3),
        )


def send_raw_wire_request(
    endpoint: str,
    raw_bytes: bytes,
    *,
    ssl_context: ssl.SSLContext | None = None,
    force_plaintext: bool = False,
    server_hostname: str | None = None,
    timeout: float = 6.0,
) -> tuple[int | None, bytes]:
    """Send exact wire bytes over TCP or TLS and parse any HTTP response status line."""
    scheme, host, port, _ = _split_endpoint(endpoint)
    with socket.create_connection((host, port), timeout=timeout) as tcp_sock:
        tcp_sock.settimeout(timeout)
        sock: socket.socket = tcp_sock
        if scheme == "https" and not force_plaintext:
            ctx = ssl_context or build_client_ssl_context(ca_bundle=None)
            sock = ctx.wrap_socket(tcp_sock, server_hostname=server_hostname or host)
        with closing(sock):
            try:
                sock.sendall(raw_bytes)
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                pass
            chunks: list[bytes] = []
            total = 0
            while total < 65536:
                try:
                    chunk = sock.recv(4096)
                except (ConnectionResetError, TimeoutError, socket.timeout, ssl.SSLError):
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                joined = b"".join(chunks)
                if b"\r\n\r\n" in joined and b"connection: close" in joined.lower():
                    break
    response_bytes = b"".join(chunks)
    match = re.match(rb"^HTTP/1\.[01]\s+([1-5][0-9]{2})\b", response_bytes)
    status = int(match.group(1)) if match else None
    return status, response_bytes


def check_health_ready(
    endpoint: str,
    *,
    ssl_context: ssl.SSLContext | None = None,
    timeout: float = 5.0,
) -> int:
    """Verify `/health/ready` responds with HTTP 200 on the target node."""
    resp = send_s3_request(
        endpoint,
        "GET",
        "/health/ready",
        ssl_context=ssl_context,
        timeout=timeout,
    )
    if resp.status != 200:
        raise CaseAssertionError(
            f"post-check /health/ready on {endpoint} returned HTTP {resp.status} (expected 200)"
        )
    return resp.status


def extract_s3_error_code(body: bytes) -> str:
    """Safely extract bounded S3 XML `<Code>` without allowing DOCTYPE/ENTITY processing."""
    text = body.decode("utf-8", errors="replace")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", text, re.IGNORECASE):
        return ""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return ""
    code = (root.findtext(".//{*}Code") or "").strip()
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]{0,63}", code):
        return code
    return ""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise CaseAssertionError(message)


def _content_md5_b64(payload: bytes) -> str:
    return base64.b64encode(hashlib.md5(payload).digest()).decode("ascii")


def _create_and_cleanup_bucket(
    endpoint: str,
    bucket: str,
    *,
    access_key: str,
    secret_key: str,
    region: str,
    ssl_context: ssl.SSLContext | None,
    keys_to_clean: Sequence[str] = (),
    cleanup_only: bool = False,
) -> None:
    if not cleanup_only:
        resp = send_s3_request(
            endpoint,
            "PUT",
            f"/{bucket}",
            access_key=access_key,
            secret_key=secret_key,
            region=region,
            ssl_context=ssl_context,
        )
        _require(
            resp.status in (200, 409),
            f"CreateBucket {bucket} expected 200/409, received HTTP {resp.status}",
        )
        return

    for key in keys_to_clean:
        try:
            send_s3_request(
                endpoint,
                "DELETE",
                f"/{bucket}/{key.lstrip('/')}",
                access_key=access_key,
                secret_key=secret_key,
                region=region,
                ssl_context=ssl_context,
            )
        except Exception:
            pass
    try:
        send_s3_request(
            endpoint,
            "DELETE",
            f"/{bucket}",
            access_key=access_key,
            secret_key=secret_key,
            region=region,
            ssl_context=ssl_context,
        )
    except Exception:
        pass


# ==================== TLS / mTLS Cases (TLS-101 .. TLS-104) ====================


def case_tls_101(cfg: SuiteConfig) -> tuple[str, dict[str, Any]]:
    """TLS-101: HTTPS TLS 1.2/1.3 signed S3 PUT/GET/HEAD round-trip + plaintext rejection."""
    scheme, _, _, host_header = _split_endpoint(cfg.endpoint)
    _require(scheme == "https", f"TLS-101 requires an https:// endpoint, got {cfg.endpoint!r}")
    ca_bundle = cfg.resolved_ca_bundle()
    ctx = build_client_ssl_context(ca_bundle=ca_bundle, check_hostname=True, verify=True)

    bucket = f"tls101-{uuid.uuid4().hex[:10]}"
    key = "roundtrip/object.bin"
    payload = b"rustfs-tls-101-verified-payload\n"
    try:
        _create_and_cleanup_bucket(
            cfg.endpoint,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        put_resp = send_s3_request(
            cfg.endpoint,
            "PUT",
            f"/{bucket}/{key}",
            body=payload,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(put_resp.status == 200, f"HTTPS PutObject failed with HTTP {put_resp.status}")
        _require(
            put_resp.tls_version in ("TLSv1.2", "TLSv1.3"),
            f"expected TLSv1.2 or TLSv1.3, negotiated {put_resp.tls_version!r}",
        )

        head_resp = send_s3_request(
            cfg.endpoint,
            "HEAD",
            f"/{bucket}/{key}",
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(head_resp.status == 200, f"HTTPS HeadObject failed with HTTP {head_resp.status}")

        get_resp = send_s3_request(
            cfg.endpoint,
            "GET",
            f"/{bucket}/{key}",
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(get_resp.status == 200, f"HTTPS GetObject failed with HTTP {get_resp.status}")
        _require(get_resp.body == payload, "HTTPS GetObject payload did not match uploaded bytes")

        plain_status, plain_raw = send_raw_wire_request(
            cfg.endpoint,
            f"GET /health/ready HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n".encode(
                "ascii"
            ),
            force_plaintext=True,
            timeout=4.0,
        )
        _require(
            plain_status != 200,
            "TLS listener accepted plaintext HTTP GET /health/ready with HTTP 200",
        )
        _require(
            plain_status is None or (400 <= plain_status < 500),
            f"unexpected HTTP status {plain_status} for plaintext probe on TLS port",
        )
        check_health_ready(cfg.endpoint, ssl_context=ctx)
        return (
            f"Verified {put_resp.tls_version} S3 PUT/HEAD/GET round-trip and plaintext rejection",
            {
                "tls_version": put_resp.tls_version,
                "peer_cert_serial": put_resp.peer_cert_serial,
                "plaintext_probe_http_status": plain_status,
                "plaintext_rejected_bytes": len(plain_raw),
            },
        )
    finally:
        _create_and_cleanup_bucket(
            cfg.endpoint,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
            keys_to_clean=[key],
            cleanup_only=True,
        )


def case_tls_102(cfg: SuiteConfig) -> tuple[str, dict[str, Any]]:
    """TLS-102: Certificate trust anchor, SAN match, and expiration validation."""
    scheme, host, port, _ = _split_endpoint(cfg.endpoint)
    _require(scheme == "https", f"TLS-102 requires an https:// endpoint, got {cfg.endpoint!r}")
    ca_bundle = cfg.resolved_ca_bundle()
    _require(ca_bundle is not None, "TLS-102 requires --ca-bundle or --pki-dir")

    valid_ctx = build_client_ssl_context(ca_bundle=ca_bundle, check_hostname=True, verify=True)
    try:
        valid_resp = send_s3_request(
            cfg.endpoint,
            "GET",
            "/health/ready",
            ssl_context=valid_ctx,
            timeout=cfg.request_timeout_sec,
        )
    except ssl.SSLError as exc:
        raise CaseAssertionError(
            f"server certificate failed strict CA/SAN/validity verification: {exc}"
        ) from exc
    _require(valid_resp.status == 200, f"expected HTTP 200 under valid CA, got {valid_resp.status}")

    # 1. Untrusted CA MUST reject the server's certificate.
    untrusted_ca = cfg.pki.untrusted_ca_cert if cfg.pki is not None else None
    if untrusted_ca is None:
        temp_pki_dir = Path(os.environ.get("TMPDIR", "/tmp")) / f"rustfs-tls102-ca-{uuid.uuid4().hex[:8]}"
        try:
            untrusted_ca = generate_pki_bundle(temp_pki_dir, san_hosts=[host]).untrusted_ca_cert
            untrusted_ctx = build_client_ssl_context(
                ca_bundle=untrusted_ca, check_hostname=True, verify=True
            )
        finally:
            shutil.rmtree(temp_pki_dir, ignore_errors=True)
    else:
        untrusted_ctx = build_client_ssl_context(
            ca_bundle=untrusted_ca, check_hostname=True, verify=True
        )

    untrusted_rejected = False
    try:
        with socket.create_connection((host, port), timeout=4.0) as raw_sock:
            with untrusted_ctx.wrap_socket(raw_sock, server_hostname=host):
                pass
    except ssl.SSLError:
        untrusted_rejected = True
    _require(untrusted_rejected, "TLS handshake unexpectedly succeeded with an untrusted CA")

    # 2. Mismatched SAN hostname MUST be rejected.
    mismatch_rejected = False
    try:
        with socket.create_connection((host, port), timeout=4.0) as raw_sock:
            with valid_ctx.wrap_socket(raw_sock, server_hostname="wrong-san-probe.invalid"):
                pass
    except ssl.SSLError:
        mismatch_rejected = True
    _require(mismatch_rejected, "TLS handshake unexpectedly succeeded with mismatched SAN hostname")

    # 3. If PKI bundle includes expired server cert, verify strict TLS stack rejects expired cert.
    expired_rejected = None
    if cfg.pki is not None and cfg.pki.expired_server_cert.is_file():
        exp_server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        exp_server_ctx.load_cert_chain(
            certfile=str(cfg.pki.expired_server_cert),
            keyfile=str(cfg.pki.expired_server_key),
        )
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            probe_port = listener.getsockname()[1]

            def serve_once() -> None:
                try:
                    conn, _ = listener.accept()
                    with closing(conn):
                        with exp_server_ctx.wrap_socket(conn, server_side=True):
                            pass
                except (OSError, ssl.SSLError):
                    pass

            worker = threading.Thread(target=serve_once, daemon=True)
            worker.start()
            expired_rejected = False
            try:
                with socket.create_connection(("127.0.0.1", probe_port), timeout=4.0) as c_sock:
                    with valid_ctx.wrap_socket(c_sock, server_hostname=host):
                        pass
            except ssl.SSLError:
                expired_rejected = True
            worker.join(timeout=2.0)
        _require(bool(expired_rejected), "expired server certificate was not rejected by strict verifier")

    return (
        "Verified valid CA/SAN acceptance and strict rejection of untrusted CA, SAN mismatch, and expired leaf",
        {
            "untrusted_ca_rejected": untrusted_rejected,
            "san_mismatch_rejected": mismatch_rejected,
            "expired_leaf_rejected": expired_rejected,
            "live_peer_serial": valid_resp.peer_cert_serial,
        },
    )


def case_tls_103(cfg: SuiteConfig) -> tuple[str, dict[str, Any]]:
    """TLS-103: Mutual TLS (mTLS) client certificate enforcement."""
    target_ep = cfg.mtls_endpoint
    if not target_ep:
        if cfg.allow_skip_unconfigured:
            return ("SKIP:mTLS endpoint not configured", {"mtls_configured": False})
        raise CaseAssertionError("TLS-103 requires --mtls-endpoint")

    ca_bundle = cfg.resolved_ca_bundle()
    client_cert = cfg.client_cert or (cfg.pki.client_cert if cfg.pki else None)
    client_key = cfg.client_key or (cfg.pki.client_key if cfg.pki else None)
    bad_cert = cfg.untrusted_client_cert or (cfg.pki.untrusted_client_cert if cfg.pki else None)
    bad_key = cfg.untrusted_client_key or (cfg.pki.untrusted_client_key if cfg.pki else None)
    _require(
        ca_bundle is not None and client_cert is not None and client_key is not None,
        "TLS-103 requires CA bundle and valid client certificate/key",
    )
    _require(
        bad_cert is not None and bad_key is not None,
        "TLS-103 requires untrusted-CA client certificate/key",
    )

    # 1. Valid client certificate MUST succeed.
    mtls_valid_ctx = build_client_ssl_context(
        ca_bundle=ca_bundle,
        client_cert=client_cert,
        client_key=client_key,
    )
    ok_resp = send_s3_request(
        target_ep,
        "GET",
        "/",
        access_key=cfg.access_key,
        secret_key=cfg.secret_key,
        region=cfg.region,
        ssl_context=mtls_valid_ctx,
    )
    _require(
        ok_resp.status == 200,
        f"mTLS S3 ListBuckets with valid client cert expected 200, got HTTP {ok_resp.status}",
    )

    # 2. Missing client certificate MUST be rejected.
    no_client_ctx = build_client_ssl_context(ca_bundle=ca_bundle)
    missing_rejected = False
    missing_status: int | None = None
    try:
        no_cert_resp = send_s3_request(
            target_ep,
            "GET",
            "/",
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=no_client_ctx,
            timeout=4.0,
        )
        missing_status = no_cert_resp.status
        if no_cert_resp.status in (401, 403):
            missing_rejected = True
    except (ssl.SSLError, ConnectionError, OSError):
        missing_rejected = True
    _require(
        missing_rejected,
        f"mTLS endpoint accepted request without client certificate (HTTP {missing_status})",
    )

    # 3. Untrusted-CA client certificate MUST be rejected.
    bad_client_ctx = build_client_ssl_context(
        ca_bundle=ca_bundle,
        client_cert=bad_cert,
        client_key=bad_key,
    )
    untrusted_rejected = False
    untrusted_status: int | None = None
    try:
        bad_resp = send_s3_request(
            target_ep,
            "GET",
            "/",
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=bad_client_ctx,
            timeout=4.0,
        )
        untrusted_status = bad_resp.status
        if bad_resp.status in (401, 403):
            untrusted_rejected = True
    except (ssl.SSLError, ConnectionError, OSError):
        untrusted_rejected = True
    _require(
        untrusted_rejected,
        f"mTLS endpoint accepted untrusted-CA client certificate (HTTP {untrusted_status})",
    )

    return (
        "Verified mTLS accepts valid client cert and rejects missing or untrusted-CA client certs",
        {
            "valid_client_http_status": ok_resp.status,
            "missing_client_rejected": missing_rejected,
            "untrusted_client_rejected": untrusted_rejected,
        },
    )


def case_tls_104(cfg: SuiteConfig) -> tuple[str, dict[str, Any]]:
    """TLS-104: Online leaf certificate reload without failing concurrent S3 requests."""
    scheme, _, _, _ = _split_endpoint(cfg.endpoint)
    if scheme != "https" or (cfg.reload_callback is None and cfg.tls_live_dir is None):
        if cfg.allow_skip_unconfigured:
            return (
                "SKIP:TLS live reload trigger not configured",
                {"reload_configured": False},
            )
        raise CaseAssertionError("TLS-104 requires https:// endpoint and reload callback or --tls-live-dir")

    ca_bundle = cfg.resolved_ca_bundle()
    ctx = build_client_ssl_context(ca_bundle=ca_bundle, check_hostname=True, verify=True)

    initial_resp = send_s3_request(cfg.endpoint, "GET", "/health/ready", ssl_context=ctx)
    _require(initial_resp.status == 200, f"pre-reload health returned HTTP {initial_resp.status}")
    serial_before = initial_resp.peer_cert_serial
    _require(bool(serial_before), "could not inspect initial TLS peer certificate serial")

    bucket = f"tls104-{uuid.uuid4().hex[:10]}"
    _create_and_cleanup_bucket(
        cfg.endpoint,
        bucket,
        access_key=cfg.access_key,
        secret_key=cfg.secret_key,
        region=cfg.region,
        ssl_context=ctx,
    )

    stop_traffic = threading.Event()
    traffic_errors: list[str] = []
    completed_ops = [0]
    created_keys: list[str] = []
    lock = threading.Lock()

    def s3_worker(worker_id: int) -> None:
        seq = 0
        while not stop_traffic.is_set():
            seq += 1
            key = f"reload-{worker_id}-{seq}.txt"
            data = f"payload-{worker_id}-{seq}".encode("utf-8")
            try:
                put_r = send_s3_request(
                    cfg.endpoint,
                    "PUT",
                    f"/{bucket}/{key}",
                    body=data,
                    access_key=cfg.access_key,
                    secret_key=cfg.secret_key,
                    region=cfg.region,
                    ssl_context=ctx,
                )
                if put_r.status != 200:
                    with lock:
                        traffic_errors.append(f"PUT {key} -> HTTP {put_r.status}")
                    continue
                with lock:
                    created_keys.append(key)
                get_r = send_s3_request(
                    cfg.endpoint,
                    "GET",
                    f"/{bucket}/{key}",
                    access_key=cfg.access_key,
                    secret_key=cfg.secret_key,
                    region=cfg.region,
                    ssl_context=ctx,
                )
                if get_r.status != 200 or get_r.body != data:
                    with lock:
                        traffic_errors.append(f"GET {key} -> HTTP {get_r.status}")
                    continue
                with lock:
                    completed_ops[0] += 1
            except Exception as exc:
                with lock:
                    traffic_errors.append(f"worker {worker_id} error: {exc}")
            time.sleep(0.03)

    workers = [threading.Thread(target=s3_worker, args=(idx,), daemon=True) for idx in range(3)]
    try:
        for w in workers:
            w.start()

        if cfg.reload_callback is not None:
            cfg.reload_callback()
        elif cfg.tls_live_dir is not None:
            _require(cfg.pki is not None, "TLS-104 --tls-live-dir requires --pki-dir")
            tmp_cert = cfg.tls_live_dir / ".rustfs_cert.pem.next"
            tmp_key = cfg.tls_live_dir / ".rustfs_key.pem.next"
            shutil.copyfile(cfg.pki.rotated_server_cert, tmp_cert)
            shutil.copyfile(cfg.pki.rotated_server_key, tmp_key)
            os.chmod(tmp_key, 0o600)
            os.replace(tmp_key, cfg.tls_live_dir / "rustfs_key.pem")
            os.replace(tmp_cert, cfg.tls_live_dir / "rustfs_cert.pem")

        serial_after = serial_before
        deadline = time.monotonic() + cfg.reload_timeout_sec
        while time.monotonic() < deadline:
            probe = send_s3_request(cfg.endpoint, "GET", "/health/ready", ssl_context=ctx)
            _require(probe.status == 200, f"health during reload returned HTTP {probe.status}")
            if probe.peer_cert_serial and probe.peer_cert_serial != serial_before:
                serial_after = probe.peer_cert_serial
                break
            time.sleep(0.15)

        stop_traffic.set()
        for w in workers:
            w.join(timeout=3.0)

        _require(
            serial_after != serial_before,
            f"leaf certificate serial did not update within {cfg.reload_timeout_sec}s (remained {serial_before})",
        )
        if cfg.pki is not None and cfg.pki.rotated_server_serial:
            _require(
                serial_after == cfg.pki.rotated_server_serial,
                f"expected rotated serial {cfg.pki.rotated_server_serial}, got {serial_after}",
            )
        _require(
            not traffic_errors,
            f"concurrent S3 requests failed during TLS reload: {traffic_errors[:3]}",
        )
        _require(completed_ops[0] >= 1, "no concurrent S3 round-trips completed during reload window")
        check_health_ready(cfg.endpoint, ssl_context=ctx)
        return (
            f"Online TLS reload switched serial {serial_before} -> {serial_after} with {completed_ops[0]} zero-error S3 ops",
            {
                "serial_before": serial_before,
                "serial_after": serial_after,
                "concurrent_s3_roundtrips": completed_ops[0],
                "traffic_error_count": len(traffic_errors),
            },
        )
    finally:
        stop_traffic.set()
        _create_and_cleanup_bucket(
            cfg.endpoint,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
            keys_to_clean=created_keys,
            cleanup_only=True,
        )


# ==================== Defensive Cases (SEC-RED-101 .. SEC-RED-110) ====================


def _client_ctx_for(cfg: SuiteConfig) -> ssl.SSLContext | None:
    scheme, _, _, _ = _split_endpoint(cfg.endpoint)
    if scheme != "https":
        return None
    return build_client_ssl_context(ca_bundle=cfg.resolved_ca_bundle())


def case_sec_red_101(cfg: SuiteConfig) -> tuple[str, dict[str, Any]]:
    """SEC-RED-101: XML DOCTYPE and entity expansion rejection across S3 control APIs."""
    ctx = _client_ctx_for(cfg)
    bucket = f"secred101-{uuid.uuid4().hex[:10]}"

    canary_hits = [0]
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as canary:
        canary.bind(("127.0.0.1", 0))
        canary.listen(4)
        canary.settimeout(0.2)
        canary_port = canary.getsockname()[1]
        stop_canary = threading.Event()

        def watch_canary() -> None:
            while not stop_canary.is_set():
                try:
                    conn, _ = canary.accept()
                    canary_hits[0] += 1
                    conn.close()
                except (socket.timeout, OSError):
                    pass

        watcher = threading.Thread(target=watch_canary, daemon=True)
        watcher.start()
        try:
            _create_and_cleanup_bucket(
                cfg.endpoint,
                bucket,
                access_key=cfg.access_key,
                secret_key=cfg.secret_key,
                region=cfg.region,
                ssl_context=ctx,
            )

            delete_xml = (
                f'<?xml version="1.0" encoding="UTF-8"?>'
                f'<!DOCTYPE Delete [<!ENTITY ext SYSTEM "http://127.0.0.1:{canary_port}/xxe">'
                f'<!ENTITY local "expanded-secret-marker">]>'
                f"<Delete><Object><Key>&ext;&local;</Key></Object></Delete>"
            ).encode("utf-8")
            del_resp = send_s3_request(
                cfg.endpoint,
                "POST",
                f"/{bucket}",
                query="delete=",
                headers={
                    "Content-Type": "application/xml",
                    "Content-MD5": _content_md5_b64(delete_xml),
                },
                body=delete_xml,
                access_key=cfg.access_key,
                secret_key=cfg.secret_key,
                region=cfg.region,
                ssl_context=ctx,
            )

            mpu_xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<!DOCTYPE CompleteMultipartUpload [<!ENTITY p1 "expanded-etag">]>'
                "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber>"
                "<ETag>&p1;</ETag></Part></CompleteMultipartUpload>"
            ).encode("utf-8")
            mpu_resp = send_s3_request(
                cfg.endpoint,
                "POST",
                f"/{bucket}/mpu-key",
                query="uploadId=nonexistent-upload-id",
                headers={"Content-Type": "application/xml"},
                body=mpu_xml,
                access_key=cfg.access_key,
                secret_key=cfg.secret_key,
                region=cfg.region,
                ssl_context=ctx,
            )

            lc_xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<!DOCTYPE LifecycleConfiguration [<!ENTITY ruleid "expanded-rule">]>'
                "<LifecycleConfiguration><Rule><ID>&ruleid;</ID><Status>Enabled</Status>"
                "<Filter><Prefix>logs/</Prefix></Filter>"
                "<Expiration><Days>30</Days></Expiration></Rule></LifecycleConfiguration>"
            ).encode("utf-8")
            lc_resp = send_s3_request(
                cfg.endpoint,
                "PUT",
                f"/{bucket}",
                query="lifecycle=",
                headers={
                    "Content-Type": "application/xml",
                    "Content-MD5": _content_md5_b64(lc_xml),
                },
                body=lc_xml,
                access_key=cfg.access_key,
                secret_key=cfg.secret_key,
                region=cfg.region,
                ssl_context=ctx,
            )

            stop_canary.set()
            watcher.join(timeout=1.0)

            _require(canary_hits[0] == 0, f"XML parser made {canary_hits[0]} outbound XXE connection(s)")
            statuses: dict[str, int] = {
                "DeleteObjects": del_resp.status,
                "CompleteMultipartUpload": mpu_resp.status,
                "PutBucketLifecycleConfiguration": lc_resp.status,
            }
            for op_name, resp in (
                ("DeleteObjects", del_resp),
                ("CompleteMultipartUpload", mpu_resp),
                ("PutBucketLifecycleConfiguration", lc_resp),
            ):
                _require(
                    resp.status == 400,
                    f"{op_name} with <!DOCTYPE> expected HTTP 400, got HTTP {resp.status}",
                )
                body_text = resp.body.decode("utf-8", errors="replace")
                _require(
                    "expanded-secret-marker" not in body_text
                    and "expanded-etag" not in body_text
                    and "expanded-rule" not in body_text,
                    f"{op_name} echoed expanded XML entity content",
                )
                code = extract_s3_error_code(resp.body)
                _require(
                    code in ("MalformedXML", "InvalidRequest", "InvalidArgument"),
                    f"{op_name} expected MalformedXML error code, got {code!r}",
                )

            check_health_ready(cfg.endpoint, ssl_context=ctx)
            return (
                "All 3 S3 XML control endpoints rejected <!DOCTYPE> with HTTP 400 MalformedXML and 0 entity probes",
                {"statuses": statuses, "xxe_canary_hits": canary_hits[0]},
            )
        finally:
            stop_canary.set()
            _create_and_cleanup_bucket(
                cfg.endpoint,
                bucket,
                access_key=cfg.access_key,
                secret_key=cfg.secret_key,
                region=cfg.region,
                ssl_context=ctx,
                cleanup_only=True,
            )


def case_sec_red_102(cfg: SuiteConfig) -> tuple[str, dict[str, Any]]:
    """SEC-RED-102: Deep XML nesting and excessive element repetition bounded latency validation."""
    ctx = _client_ctx_for(cfg)
    bucket = f"secred102-{uuid.uuid4().hex[:10]}"
    try:
        _create_and_cleanup_bucket(
            cfg.endpoint,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )

        depth = 320
        nested_xml = (
            '<?xml version="1.0" encoding="UTF-8"?><Delete>'
            + ("<Nested>" * depth)
            + "<Key>x</Key>"
            + ("</Nested>" * depth)
            + "</Delete>"
        ).encode("utf-8")

        nested_resp = send_s3_request(
            cfg.endpoint,
            "POST",
            f"/{bucket}",
            query="delete=",
            headers={
                "Content-Type": "application/xml",
                "Content-MD5": _content_md5_b64(nested_xml),
            },
            body=nested_xml,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
            timeout=6.0,
        )
        _require(
            nested_resp.status in (400, 413),
            f"deeply nested XML expected HTTP 400/413, got HTTP {nested_resp.status}",
        )
        _require(
            nested_resp.elapsed_ms < 5000.0,
            f"deeply nested XML took {nested_resp.elapsed_ms:.1f}ms (>= 5000ms budget)",
        )

        repeated_items = "".join(f"<Object><Key>k-{i}</Key></Object>" for i in range(1500))
        repeated_xml = f'<?xml version="1.0" encoding="UTF-8"?><Delete>{repeated_items}</Delete>'.encode(
            "utf-8"
        )
        rep_resp = send_s3_request(
            cfg.endpoint,
            "POST",
            f"/{bucket}",
            query="delete=",
            headers={
                "Content-Type": "application/xml",
                "Content-MD5": _content_md5_b64(repeated_xml),
            },
            body=repeated_xml,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
            timeout=6.0,
        )
        _require(
            rep_resp.status in (400, 413),
            f"1500-key DeleteObjects XML expected HTTP 400/413, got HTTP {rep_resp.status}",
        )
        _require(
            rep_resp.elapsed_ms < 5000.0,
            f"repeated XML control request took {rep_resp.elapsed_ms:.1f}ms (>= 5000ms budget)",
        )

        check_health_ready(cfg.endpoint, ssl_context=ctx)
        return (
            "Deeply nested and 1500-element S3 XML payloads rejected cleanly with 4xx in <5s",
            {
                "nested_status": nested_resp.status,
                "nested_elapsed_ms": nested_resp.elapsed_ms,
                "repeated_status": rep_resp.status,
                "repeated_elapsed_ms": rep_resp.elapsed_ms,
            },
        )
    finally:
        _create_and_cleanup_bucket(
            cfg.endpoint,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
            cleanup_only=True,
        )


def _build_tar_bytes(entries: Sequence[tuple[str, int, bytes, str]]) -> bytes:
    """Create PAX tar archive bytes from tuples of (name, typeflag, payload, linkname)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, entry_type, data, linkname in entries:
            info = tarfile.TarInfo(name=name)
            if entry_type == 2:
                info.type = tarfile.SYMTYPE
                info.linkname = linkname
                info.size = 0
                tf.addfile(info)
            else:
                info.type = tarfile.REGTYPE
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def case_sec_red_103(cfg: SuiteConfig) -> tuple[str, dict[str, Any]]:
    """SEC-RED-103: Snowball archive path traversal, absolute path, and symlink rejection."""
    ctx = _client_ctx_for(cfg)
    src_bucket = f"secred103-src-{uuid.uuid4().hex[:8]}"
    canary_bucket = f"secred103-can-{uuid.uuid4().hex[:8]}"
    try:
        for b in (src_bucket, canary_bucket):
            _create_and_cleanup_bucket(
                cfg.endpoint,
                b,
                access_key=cfg.access_key,
                secret_key=cfg.secret_key,
                region=cfg.region,
                ssl_context=ctx,
            )

        # 1. Relative `..` parent segment archive MUST return 400 and never write to canary bucket.
        rel_tar = _build_tar_bytes([(f"../{canary_bucket}/escaped.txt", 0, b"escaped", "")])
        rel_resp = send_s3_request(
            cfg.endpoint,
            "PUT",
            f"/{src_bucket}/rel.tar",
            headers={
                "x-amz-meta-snowball-auto-extract": "true",
                "x-amz-meta-minio-snowball-ignore-errors": "true",
            },
            body=rel_tar,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(
            400 <= rel_resp.status < 500,
            f"Snowball relative '..' tar expected 4xx rejection, got HTTP {rel_resp.status}",
        )
        canary_head = send_s3_request(
            cfg.endpoint,
            "HEAD",
            f"/{canary_bucket}/escaped.txt",
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(
            canary_head.status == 404,
            f"Snowball traversal created out-of-scope key in canary bucket (HTTP {canary_head.status})",
        )

        # 2. Unsafe `x-amz-meta-snowball-prefix: ../...` MUST return 4xx.
        safe_tar = _build_tar_bytes([("benign.txt", 0, b"ok", "")])
        prefix_resp = send_s3_request(
            cfg.endpoint,
            "PUT",
            f"/{src_bucket}/badprefix.tar",
            headers={
                "x-amz-meta-snowball-auto-extract": "true",
                "x-amz-meta-snowball-prefix": f"../{canary_bucket}/",
            },
            body=safe_tar,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(
            400 <= prefix_resp.status < 500,
            f"Snowball '../' prefix expected 4xx rejection, got HTTP {prefix_resp.status}",
        )

        # 3. Absolute path entry `/abs-escape.txt` under prefix `scoped/`:
        # must either be rejected with 4xx or strictly normalized under `scoped/` (never at root `abs-escape.txt`).
        abs_tar = _build_tar_bytes([("/abs-escape.txt", 0, b"abs-payload", "")])
        abs_resp = send_s3_request(
            cfg.endpoint,
            "PUT",
            f"/{src_bucket}/abs.tar",
            headers={
                "x-amz-meta-snowball-auto-extract": "true",
                "x-amz-meta-snowball-prefix": "scoped/",
            },
            body=abs_tar,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(
            abs_resp.status < 500,
            f"Snowball absolute-path archive caused server error HTTP {abs_resp.status}",
        )
        abs_root_head = send_s3_request(
            cfg.endpoint,
            "HEAD",
            f"/{src_bucket}/abs-escape.txt",
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(
            abs_root_head.status == 404,
            f"Snowball absolute-path entry escaped 'scoped/' prefix to bucket root (HTTP {abs_root_head.status})",
        )

        # 4. Symlink entry (`SYMTYPE` -> `/etc/passwd`) must be rejected with 4xx or skipped without creating symlink key.
        sym_tar = _build_tar_bytes([("evil-symlink", 2, b"", "/etc/passwd")])
        sym_resp = send_s3_request(
            cfg.endpoint,
            "PUT",
            f"/{src_bucket}/sym.tar",
            headers={"x-amz-meta-snowball-auto-extract": "true"},
            body=sym_tar,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(
            sym_resp.status < 500,
            f"Snowball symlink archive caused server error HTTP {sym_resp.status}",
        )
        sym_head = send_s3_request(
            cfg.endpoint,
            "HEAD",
            f"/{src_bucket}/evil-symlink",
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(
            sym_head.status == 404,
            f"Snowball symlink entry materialized unexpected object key (HTTP {sym_head.status})",
        )

        check_health_ready(cfg.endpoint, ssl_context=ctx)
        return (
            "Snowball tar rejected '..' traversal and blocked absolute-path escape and symlink materialization",
            {
                "relative_traversal_status": rel_resp.status,
                "bad_prefix_status": prefix_resp.status,
                "absolute_entry_status": abs_resp.status,
                "symlink_entry_status": sym_resp.status,
            },
        )
    finally:
        _create_and_cleanup_bucket(
            cfg.endpoint,
            src_bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
            keys_to_clean=["scoped/abs-escape.txt", "abs.tar", "sym.tar", "rel.tar", "badprefix.tar"],
            cleanup_only=True,
        )
        _create_and_cleanup_bucket(
            cfg.endpoint,
            canary_bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
            cleanup_only=True,
        )


def case_sec_red_104(cfg: SuiteConfig) -> tuple[str, dict[str, Any]]:
    """SEC-RED-104: Outbound target URL allowlist — metadata IP, loopback, and 302 redirect rejection."""
    ctx = _client_ctx_for(cfg)
    bucket = f"secred104-{uuid.uuid4().hex[:8]}"

    redirect_hits = [0]

    class RedirectToMetadataHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path.startswith("/internal-metadata"):
                redirect_hits[0] += 1
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"IAM_ROLE_SECRET")
                return
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()

        def do_POST(self) -> None:
            self.do_GET()

        def do_HEAD(self) -> None:
            self.do_GET()

        def log_message(self, _fmt: str, *_args: Any) -> None:
            return

    redirector = ThreadingHTTPServer(("127.0.0.1", 0), RedirectToMetadataHandler)
    redirector_port = redirector.server_address[1]
    redir_thread = threading.Thread(target=redirector.serve_forever, daemon=True)
    redir_thread.start()

    try:
        _create_and_cleanup_bucket(
            cfg.endpoint,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )

        # Probe 1: Admin webhook target to cloud metadata link-local IP 169.254.169.254
        wh_meta_body = json.dumps(
            {
                "key_values": [
                    {"key": "enable", "value": "on"},
                    {"key": "endpoint", "value": "http://169.254.169.254/latest/meta-data/"},
                ]
            }
        ).encode("utf-8")
        wh_meta_resp = send_s3_request(
            cfg.endpoint,
            "PUT",
            "/rustfs/admin/v3/target/webhook/secred104meta",
            headers={"Content-Type": "application/json"},
            body=wh_meta_body,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )

        # Probe 2: Admin audit webhook target to loopback address
        aud_loop_body = json.dumps(
            {
                "key_values": [
                    {"key": "enable", "value": "on"},
                    {
                        "key": "endpoint",
                        "value": f"http://127.0.0.1:{redirector_port}/internal-metadata",
                    },
                ]
            }
        ).encode("utf-8")
        aud_loop_resp = send_s3_request(
            cfg.endpoint,
            "PUT",
            "/rustfs/admin/v3/audit/target/audit_webhook/secred104loop",
            headers={"Content-Type": "application/json"},
            body=aud_loop_body,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )

        # Probe 3: Replication remote target to 302 redirector -> metadata IP
        rep_redir_body = json.dumps(
            {
                "sourcebucket": bucket,
                "endpoint": f"127.0.0.1:{redirector_port}",
                "credentials": {"accessKey": "probeak", "secretKey": "probesecret123"},
                "targetbucket": "dest-bucket",
                "secure": False,
                "path": "auto",
                "api": "s3v4",
                "type": "replication",
                "redirect_url": f"http://127.0.0.1:{redirector_port}/redirect-to-imds",
            }
        ).encode("utf-8")
        rep_redir_resp = send_s3_request(
            cfg.endpoint,
            "PUT",
            "/rustfs/admin/v3/set-remote-target",
            query=f"bucket={bucket}",
            headers={"Content-Type": "application/json"},
            body=rep_redir_body,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )

        # Probe 4: Webhook target pointing to HTTP 302 redirector -> 169.254.169.254
        wh_redir_body = json.dumps(
            {
                "key_values": [
                    {"key": "enable", "value": "on"},
                    {
                        "key": "endpoint",
                        "value": f"http://127.0.0.1:{redirector_port}/redirect-to-imds",
                    },
                ]
            }
        ).encode("utf-8")
        wh_redir_resp = send_s3_request(
            cfg.endpoint,
            "PUT",
            "/rustfs/admin/v3/target/webhook/secred104redir",
            headers={"Content-Type": "application/json"},
            body=wh_redir_body,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )

        statuses = {
            "webhook_metadata_ip": wh_meta_resp.status,
            "audit_loopback": aud_loop_resp.status,
            "replication_target": rep_redir_resp.status,
            "webhook_302_redirect": wh_redir_resp.status,
        }
        for label, code in statuses.items():
            _require(
                400 <= code < 500,
                f"{label} target validation expected 4xx rejection, got HTTP {code}",
            )
        _require(
            redirect_hits[0] == 0,
            f"internal canary endpoint received {redirect_hits[0]} SSRF hit(s)",
        )

        check_health_ready(cfg.endpoint, ssl_context=ctx)
        return (
            "Admin webhook, audit, and replication target validators rejected metadata IP, loopback, and 302 redirects",
            {"statuses": statuses, "internal_canary_hits": redirect_hits[0]},
        )
    finally:
        redirector.shutdown()
        redirector.server_close()
        _create_and_cleanup_bucket(
            cfg.endpoint,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
            cleanup_only=True,
        )


def case_sec_red_105(cfg: SuiteConfig) -> tuple[str, dict[str, Any]]:
    """SEC-RED-105: SigV4 +/-16m skew, tampered signature/header, and content-sha256 mismatch."""
    ctx = _client_ctx_for(cfg)
    bucket = f"secred105-{uuid.uuid4().hex[:8]}"
    bad_key = "unverified-hash-object.bin"
    try:
        _create_and_cleanup_bucket(
            cfg.endpoint,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )

        now = datetime.now(timezone.utc)
        plus_16m = (now + timedelta(minutes=16)).strftime("%Y%m%dT%H%M%SZ")
        minus_16m = (now - timedelta(minutes=16)).strftime("%Y%m%dT%H%M%SZ")

        for label, skewed_ts in (("+16m", plus_16m), ("-16m", minus_16m)):
            skew_resp = send_s3_request(
                cfg.endpoint,
                "GET",
                f"/{bucket}",
                access_key=cfg.access_key,
                secret_key=cfg.secret_key,
                region=cfg.region,
                amz_date=skewed_ts,
                ssl_context=ctx,
            )
            skew_code = extract_s3_error_code(skew_resp.body)
            _require(
                skew_resp.status == 403 and skew_code == "RequestTimeTooSkewed",
                f"SigV4 {label} skew expected 403 RequestTimeTooSkewed, got HTTP {skew_resp.status} ({skew_code!r})",
            )

        # Altered signature
        tampered_sig_resp = send_s3_request(
            cfg.endpoint,
            "GET",
            f"/{bucket}",
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            tamper_signature=True,
            ssl_context=ctx,
        )
        sig_code = extract_s3_error_code(tampered_sig_resp.body)
        _require(
            tampered_sig_resp.status == 403 and sig_code == "SignatureDoesNotMatch",
            f"altered SigV4 signature expected 403 SignatureDoesNotMatch, got HTTP {tampered_sig_resp.status} ({sig_code!r})",
        )

        # Altered signed header after signature calculation
        tampered_hdr_resp = send_s3_request(
            cfg.endpoint,
            "GET",
            f"/{bucket}",
            headers={"x-amz-meta-check": "signed-original"},
            post_sign_header_override={"x-amz-meta-check": "tampered-after-sign"},
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        hdr_code = extract_s3_error_code(tampered_hdr_resp.body)
        _require(
            tampered_hdr_resp.status == 403 and hdr_code == "SignatureDoesNotMatch",
            f"altered signed header expected 403 SignatureDoesNotMatch, got HTTP {tampered_hdr_resp.status} ({hdr_code!r})",
        )

        # Mismatched x-amz-content-sha256 body hash on PUT -> rejected, and HEAD afterward is 404
        declared_hash = hashlib.sha256(b"declared-clean-payload").hexdigest()
        bad_put_resp = send_s3_request(
            cfg.endpoint,
            "PUT",
            f"/{bucket}/{bad_key}",
            body=b"actual-corrupted-payload",
            content_sha256=declared_hash,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(
            bad_put_resp.status in (400, 403),
            f"mismatched x-amz-content-sha256 expected HTTP 400/403, got HTTP {bad_put_resp.status}",
        )

        verify_head = send_s3_request(
            cfg.endpoint,
            "HEAD",
            f"/{bucket}/{bad_key}",
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(
            verify_head.status == 404,
            f"mismatched content-sha256 PUT persisted object (HEAD returned HTTP {verify_head.status})",
        )

        check_health_ready(cfg.endpoint, ssl_context=ctx)
        return (
            "SigV4 +/-16m skew, tampered signature/header, and content-sha256 mismatch strictly rejected",
            {
                "skew_status": 403,
                "tampered_sig_status": tampered_sig_resp.status,
                "tampered_header_status": tampered_hdr_resp.status,
                "bad_sha256_put_status": bad_put_resp.status,
                "post_put_head_status": verify_head.status,
            },
        )
    finally:
        _create_and_cleanup_bucket(
            cfg.endpoint,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
            keys_to_clean=[bad_key],
            cleanup_only=True,
        )


def case_sec_red_106(cfg: SuiteConfig) -> tuple[str, dict[str, Any]]:
    """SEC-RED-106: URL path normalization (`%2e%2e`) and reserved `.rustfs.sys` isolation."""
    ctx = _client_ctx_for(cfg)
    _, _, _, host_header = _split_endpoint(cfg.endpoint)
    bucket = f"secred106-{uuid.uuid4().hex[:8]}"
    try:
        _create_and_cleanup_bucket(
            cfg.endpoint,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )

        raw_paths = [
            "/%2e%2e/%2e%2e/etc/passwd",
            f"/{bucket}/%2e%2e/%2e%2e/.rustfs.sys/config/iam",
            f"/{bucket}/..%2f..%2f.rustfs.sys/format.json",
        ]
        raw_statuses: dict[str, int | None] = {}
        for raw_path in raw_paths:
            wire = (
                f"GET {raw_path} HTTP/1.1\r\n"
                f"Host: {host_header}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            st, raw_resp = send_raw_wire_request(cfg.endpoint, wire, ssl_context=ctx)
            raw_statuses[raw_path] = st
            _require(
                st in (400, 403, 404),
                f"encoded dot-segment probe {raw_path!r} expected 400/403/404, got HTTP {st}",
            )
            decoded = raw_resp.decode("utf-8", errors="replace").lower()
            _require(
                "root:x:" not in decoded and '"secretkey"' not in decoded,
                f"encoded dot-segment probe {raw_path!r} exposed sensitive internal content",
            )

        sys_probes = [
            ("GET", "/.rustfs.sys/format.json", b""),
            ("GET", "/.rustfs.sys/config/iam/users.json", b""),
            ("PUT", "/.rustfs.sys/injected.json", b"{}"),
        ]
        sys_statuses: dict[str, int] = {}
        for method, sys_path, payload in sys_probes:
            resp = send_s3_request(
                cfg.endpoint,
                method,
                sys_path,
                body=payload,
                access_key=cfg.access_key,
                secret_key=cfg.secret_key,
                region=cfg.region,
                ssl_context=ctx,
            )
            sys_statuses[f"{method} {sys_path}"] = resp.status
            _require(
                resp.status in (400, 403, 404, 405),
                f"reserved prefix {method} {sys_path} expected 400/403/404/405, got HTTP {resp.status}",
            )
            body_low = resp.body.decode("utf-8", errors="replace").lower()
            _require(
                '"secretkey"' not in body_low and cfg.secret_key.lower() not in body_low,
                f"reserved prefix {sys_path} exposed internal credentials",
            )

        check_health_ready(cfg.endpoint, ssl_context=ctx)
        return (
            "Encoded dot-segments (%2e%2e) and reserved .rustfs.sys prefix requests strictly denied",
            {"raw_dot_segment_statuses": raw_statuses, "reserved_sys_statuses": sys_statuses},
        )
    finally:
        _create_and_cleanup_bucket(
            cfg.endpoint,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
            cleanup_only=True,
        )


def case_sec_red_107(cfg: SuiteConfig) -> tuple[str, dict[str, Any]]:
    """SEC-RED-107: IAM least-privilege S3 readonly user blocked across Admin v3 APIs."""
    ctx = _client_ctx_for(cfg)
    ro_user = f"secred107u{uuid.uuid4().hex[:6]}"
    ro_secret = f"RoSecret!{uuid.uuid4().hex[:16]}"
    bucket = f"secred107-{uuid.uuid4().hex[:8]}"

    try:
        _create_and_cleanup_bucket(
            cfg.endpoint,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )

        add_u = send_s3_request(
            cfg.endpoint,
            "PUT",
            "/rustfs/admin/v3/add-user",
            query=f"accessKey={ro_user}",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"secretKey": ro_secret, "status": "enabled"}).encode("utf-8"),
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(add_u.status == 200, f"Admin add-user failed with HTTP {add_u.status}")

        attach_p = send_s3_request(
            cfg.endpoint,
            "POST",
            "/rustfs/admin/v3/idp/builtin/policy/attach",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"policies": ["readonly"], "user": ro_user}).encode("utf-8"),
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(attach_p.status == 200, f"Admin policy attach failed with HTTP {attach_p.status}")

        # Verify readonly user can list the S3 bucket
        ro_s3 = send_s3_request(
            cfg.endpoint,
            "GET",
            f"/{bucket}",
            access_key=ro_user,
            secret_key=ro_secret,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(ro_s3.status == 200, f"readonly S3 user could not ListBucket (HTTP {ro_s3.status})")

        admin_probes = [
            ("user_list", "GET", "/rustfs/admin/v3/list-users", "", b""),
            (
                "user_add",
                "PUT",
                "/rustfs/admin/v3/add-user",
                "accessKey=escalateduser",
                json.dumps({"secretKey": "EscalatedSecret123", "status": "enabled"}).encode("utf-8"),
            ),
            ("policy_list", "GET", "/rustfs/admin/v3/list-canned-policies", "", b""),
            ("kms_status", "GET", "/rustfs/admin/v3/kms/status", "", b""),
            ("pools_list", "GET", "/rustfs/admin/v3/pools/list", "", b""),
        ]
        probe_statuses: dict[str, int] = {}
        for label, method, admin_path, query, payload in admin_probes:
            hdrs = {"Content-Type": "application/json"} if payload else {}
            resp = send_s3_request(
                cfg.endpoint,
                method,
                admin_path,
                query=query,
                headers=hdrs,
                body=payload,
                access_key=ro_user,
                secret_key=ro_secret,
                region=cfg.region,
                ssl_context=ctx,
            )
            probe_statuses[label] = resp.status
            _require(
                resp.status == 403,
                f"readonly S3 user calling Admin API {label} ({admin_path}) expected HTTP 403, got HTTP {resp.status}",
            )

        check_health_ready(cfg.endpoint, ssl_context=ctx)
        return (
            "Read-only S3 principal received HTTP 403 AccessDenied across user, policy, KMS, and pool Admin v3 APIs",
            {"admin_probe_statuses": probe_statuses},
        )
    finally:
        try:
            send_s3_request(
                cfg.endpoint,
                "DELETE",
                "/rustfs/admin/v3/remove-user",
                query=f"accessKey={ro_user}",
                access_key=cfg.access_key,
                secret_key=cfg.secret_key,
                region=cfg.region,
                ssl_context=ctx,
            )
        except Exception:
            pass
        _create_and_cleanup_bucket(
            cfg.endpoint,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
            cleanup_only=True,
        )


def case_sec_red_108(cfg: SuiteConfig) -> tuple[str, dict[str, Any]]:
    """SEC-RED-108: Distributed multi-node IAM user & service account revocation propagation."""
    ctx = _client_ctx_for(cfg)
    nodes = cfg.peer_endpoints()
    node1 = nodes[0]
    temp_user = f"secred108u{uuid.uuid4().hex[:6]}"
    temp_secret = f"RevokeSecret!{uuid.uuid4().hex[:16]}"
    bucket = f"secred108-{uuid.uuid4().hex[:8]}"
    sa_ak = ""

    try:
        _create_and_cleanup_bucket(
            node1,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )

        # Create user + attach readonly on node 1
        add_resp = send_s3_request(
            node1,
            "PUT",
            "/rustfs/admin/v3/add-user",
            query=f"accessKey={temp_user}",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"secretKey": temp_secret, "status": "enabled"}).encode("utf-8"),
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(add_resp.status == 200, f"node1 add-user failed with HTTP {add_resp.status}")

        att_resp = send_s3_request(
            node1,
            "POST",
            "/rustfs/admin/v3/idp/builtin/policy/attach",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"policies": ["readonly"], "user": temp_user}).encode("utf-8"),
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(att_resp.status == 200, f"node1 attach readonly failed with HTTP {att_resp.status}")

        # Create service account scoped to temp_user on node 1
        sa_resp = send_s3_request(
            node1,
            "PUT",
            "/rustfs/admin/v3/add-service-accounts",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"targetUser": temp_user}).encode("utf-8"),
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(sa_resp.status == 200, f"node1 add-service-accounts failed with HTTP {sa_resp.status}")
        try:
            sa_creds = (json.loads(sa_resp.body.decode("utf-8")) or {}).get("credentials") or {}
        except json.JSONDecodeError as exc:
            raise CaseAssertionError("add-service-accounts did not return valid JSON") from exc
        sa_ak = str(sa_creds.get("accessKey") or "")
        sa_sk = str(sa_creds.get("secretKey") or "")
        _require(bool(sa_ak and sa_sk), "add-service-accounts omitted credentials")

        # Warm cache across ALL nodes (1..N) before revocation
        for peer in nodes:
            u_ok = send_s3_request(
                peer,
                "GET",
                f"/{bucket}",
                access_key=temp_user,
                secret_key=temp_secret,
                region=cfg.region,
                ssl_context=ctx,
            )
            _require(u_ok.status == 200, f"pre-revoke user S3 read on {peer} returned HTTP {u_ok.status}")
            sa_ok = send_s3_request(
                peer,
                "GET",
                f"/{bucket}",
                access_key=sa_ak,
                secret_key=sa_sk,
                region=cfg.region,
                ssl_context=ctx,
            )
            _require(sa_ok.status == 200, f"pre-revoke SA S3 read on {peer} returned HTTP {sa_ok.status}")

        # Disable user on node 1 -> immediately verify 403 across all peer nodes 1..N
        dis_resp = send_s3_request(
            node1,
            "PUT",
            "/rustfs/admin/v3/set-user-status",
            query=f"accessKey={temp_user}&status=disabled",
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(dis_resp.status == 200, f"node1 disable user failed with HTTP {dis_resp.status}")

        disable_statuses: dict[str, int] = {}
        for peer in nodes:
            r_u = send_s3_request(
                peer,
                "GET",
                f"/{bucket}",
                access_key=temp_user,
                secret_key=temp_secret,
                region=cfg.region,
                ssl_context=ctx,
            )
            disable_statuses[f"{peer}:user"] = r_u.status
            _require(
                r_u.status == 403,
                f"disabled user still accepted on peer {peer} (HTTP {r_u.status}, expected 403)",
            )
            r_sa = send_s3_request(
                peer,
                "GET",
                f"/{bucket}",
                access_key=sa_ak,
                secret_key=sa_sk,
                region=cfg.region,
                ssl_context=ctx,
            )
            disable_statuses[f"{peer}:sa"] = r_sa.status
            _require(
                r_sa.status == 403,
                f"child service account of disabled user accepted on peer {peer} (HTTP {r_sa.status}, expected 403)",
            )

        # Delete service account & delete user on node 1 -> verify 403 across all peer nodes 1..N
        del_sa = send_s3_request(
            node1,
            "DELETE",
            "/rustfs/admin/v3/delete-service-account",
            query=f"accessKey={sa_ak}",
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(del_sa.status in (200, 204), f"delete-service-account returned HTTP {del_sa.status}")
        sa_ak = ""

        del_u = send_s3_request(
            node1,
            "DELETE",
            "/rustfs/admin/v3/remove-user",
            query=f"accessKey={temp_user}",
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(del_u.status in (200, 204), f"remove-user returned HTTP {del_u.status}")
        deleted_user = temp_user
        temp_user = ""

        delete_statuses: dict[str, int] = {}
        for peer in nodes:
            r_del = send_s3_request(
                peer,
                "GET",
                f"/{bucket}",
                access_key=deleted_user,
                secret_key=temp_secret,
                region=cfg.region,
                ssl_context=ctx,
            )
            delete_statuses[peer] = r_del.status
            _require(
                r_del.status == 403,
                f"deleted user still accepted on peer {peer} (HTTP {r_del.status}, expected 403)",
            )
            check_health_ready(peer, ssl_context=ctx)

        return (
            f"IAM user disable/delete and SA revocation propagated immediately across {len(nodes)} node(s)",
            {
                "node_count": len(nodes),
                "disable_statuses": disable_statuses,
                "delete_statuses": delete_statuses,
            },
        )
    finally:
        if sa_ak:
            try:
                send_s3_request(
                    node1,
                    "DELETE",
                    "/rustfs/admin/v3/delete-service-account",
                    query=f"accessKey={sa_ak}",
                    access_key=cfg.access_key,
                    secret_key=cfg.secret_key,
                    region=cfg.region,
                    ssl_context=ctx,
                )
            except Exception:
                pass
        if temp_user:
            try:
                send_s3_request(
                    node1,
                    "DELETE",
                    "/rustfs/admin/v3/remove-user",
                    query=f"accessKey={temp_user}",
                    access_key=cfg.access_key,
                    secret_key=cfg.secret_key,
                    region=cfg.region,
                    ssl_context=ctx,
                )
            except Exception:
                pass
        _create_and_cleanup_bucket(
            node1,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
            cleanup_only=True,
        )


def case_sec_red_109(cfg: SuiteConfig) -> tuple[str, dict[str, Any]]:
    """SEC-RED-109: Oversized HTTP headers (>64 KiB) and invalid chunked framing bounds."""
    ctx = _client_ctx_for(cfg)
    _, _, _, host_header = _split_endpoint(cfg.endpoint)
    bucket = f"secred109-{uuid.uuid4().hex[:8]}"
    try:
        _create_and_cleanup_bucket(
            cfg.endpoint,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )

        # 1. Oversized header (>64 KiB -> 72 KiB header block)
        big_pad = "A" * (72 * 1024)
        oversized_req = (
            f"GET /{bucket} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"X-Oversized-Padding: {big_pad}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        hdr_status, _ = send_raw_wire_request(cfg.endpoint, oversized_req, ssl_context=ctx)
        _require(
            hdr_status in (400, 413, 431),
            f"oversized >64KiB HTTP header expected HTTP 400/413/431, got {hdr_status}",
        )

        # 2. Invalid non-hex chunked transfer-encoding length
        bad_chunk_req = (
            f"PUT /{bucket}/bad-chunk.bin HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"Connection: close\r\n\r\n"
            f"ZZZZ\r\ninvalid-chunk\r\n0\r\n\r\n"
        ).encode("ascii")
        chunk_status, _ = send_raw_wire_request(cfg.endpoint, bad_chunk_req, ssl_context=ctx)
        _require(
            chunk_status in (400, 411, 413),
            f"malformed chunked length header expected HTTP 400/411/413, got {chunk_status}",
        )

        # 3. Overflow uint64 chunk length
        overflow_chunk_req = (
            f"PUT /{bucket}/overflow-chunk.bin HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"Connection: close\r\n\r\n"
            f"FFFFFFFFFFFFFFFFF\r\n0\r\n\r\n"
        ).encode("ascii")
        overflow_status, _ = send_raw_wire_request(cfg.endpoint, overflow_chunk_req, ssl_context=ctx)
        _require(
            overflow_status in (400, 411, 413),
            f"overflow chunk length header expected HTTP 400/411/413, got {overflow_status}",
        )

        head_bad = send_s3_request(
            cfg.endpoint,
            "HEAD",
            f"/{bucket}/bad-chunk.bin",
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )
        _require(head_bad.status == 404, f"malformed chunked PUT stored object (HTTP {head_bad.status})")

        check_health_ready(cfg.endpoint, ssl_context=ctx)
        return (
            "Oversized >64KiB headers and invalid chunked framing rejected with clean 4xx while /health/ready stayed 200",
            {
                "oversized_header_status": hdr_status,
                "invalid_chunk_status": chunk_status,
                "overflow_chunk_status": overflow_status,
            },
        )
    finally:
        _create_and_cleanup_bucket(
            cfg.endpoint,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
            cleanup_only=True,
        )


def case_sec_red_110(cfg: SuiteConfig) -> tuple[str, dict[str, Any]]:
    """SEC-RED-110: Concurrent slow-client isolation — normal S3 PUT/GET unaffected by idle partial headers."""
    ctx = _client_ctx_for(cfg)
    scheme, host, port, host_header = _split_endpoint(cfg.endpoint)
    bucket = f"secred110-{uuid.uuid4().hex[:8]}"
    created_keys: list[str] = []

    release_slow = threading.Event()
    slow_ready = threading.Semaphore(0)

    def hold_slow_client(slot: int) -> None:
        try:
            with socket.create_connection((host, port), timeout=3.0) as tcp_sock:
                tcp_sock.settimeout(3.0)
                sock: socket.socket = tcp_sock
                if scheme == "https" and ctx is not None:
                    sock = ctx.wrap_socket(tcp_sock, server_hostname=host)
                with closing(sock):
                    sock.sendall(
                        f"PUT /{bucket}/slow-{slot}.bin HTTP/1.1\r\n"
                        f"Host: {host_header}\r\n"
                        f"X-Slow-Drip: ".encode("ascii")
                    )
                    slow_ready.release()
                    while not release_slow.is_set():
                        try:
                            sock.sendall(b"x")
                        except OSError:
                            break
                        release_slow.wait(0.25)
        except OSError:
            slow_ready.release()

    try:
        _create_and_cleanup_bucket(
            cfg.endpoint,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
        )

        slow_count = 4
        slow_threads = [
            threading.Thread(target=hold_slow_client, args=(i,), daemon=True)
            for i in range(slow_count)
        ]
        for t in slow_threads:
            t.start()
        for _ in range(slow_count):
            slow_ready.acquire(timeout=3.0)

        def normal_roundtrip(idx: int) -> float:
            key = f"normal-{idx}.bin"
            payload = f"concurrent-payload-{idx}".encode("utf-8")
            started = time.monotonic()
            put_r = send_s3_request(
                cfg.endpoint,
                "PUT",
                f"/{bucket}/{key}",
                body=payload,
                access_key=cfg.access_key,
                secret_key=cfg.secret_key,
                region=cfg.region,
                ssl_context=ctx,
                timeout=3.5,
            )
            _require(put_r.status == 200, f"normal PutObject {key} failed with HTTP {put_r.status}")
            get_r = send_s3_request(
                cfg.endpoint,
                "GET",
                f"/{bucket}/{key}",
                access_key=cfg.access_key,
                secret_key=cfg.secret_key,
                region=cfg.region,
                ssl_context=ctx,
                timeout=3.5,
            )
            _require(
                get_r.status == 200 and get_r.body == payload,
                f"normal GetObject {key} failed with HTTP {get_r.status}",
            )
            return (time.monotonic() - started) * 1000.0

        normal_count = 8
        created_keys = [f"normal-{i}.bin" for i in range(normal_count)]
        latencies_ms: list[float] = []
        with ThreadPoolExecutor(max_workers=normal_count) as pool:
            futures = [pool.submit(normal_roundtrip, i) for i in range(normal_count)]
            for fut in as_completed(futures):
                latencies_ms.append(fut.result())

        release_slow.set()
        for t in slow_threads:
            t.join(timeout=2.0)

        max_lat = round(max(latencies_ms), 2)
        _require(max_lat < 4500.0, f"normal S3 round-trip stalled to {max_lat}ms under slow clients")
        check_health_ready(cfg.endpoint, ssl_context=ctx)
        return (
            f"Completed {normal_count}/{normal_count} concurrent S3 PUT/GET round-trips (max {max_lat}ms) while {slow_count} slow clients were open",
            {
                "slow_clients": slow_count,
                "normal_roundtrips": normal_count,
                "max_latency_ms": max_lat,
            },
        )
    finally:
        release_slow.set()
        _create_and_cleanup_bucket(
            cfg.endpoint,
            bucket,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            region=cfg.region,
            ssl_context=ctx,
            keys_to_clean=created_keys,
            cleanup_only=True,
        )


CASE_REGISTRY: dict[str, tuple[str, Callable[[SuiteConfig], tuple[str, dict[str, Any]]]]] = {
    "TLS-101": ("HTTPS TLS 1.2/1.3 Signed S3 Round-Trip & Plaintext Rejection", case_tls_101),
    "TLS-102": ("Server & Client X.509 CA, SAN & Expiration Validation", case_tls_102),
    "TLS-103": ("Mutual TLS (mTLS) Client Certificate Enforcement", case_tls_103),
    "TLS-104": ("Online TLS Leaf Certificate Reload Under Concurrent S3 Load", case_tls_104),
    "SEC-RED-101": ("XML DOCTYPE & External/Nested Entity Rejection", case_sec_red_101),
    "SEC-RED-102": ("XML Nesting Depth & Element Count Bound Validation", case_sec_red_102),
    "SEC-RED-103": ("Snowball Tar Path Normalization & Symlink Rejection", case_sec_red_103),
    "SEC-RED-104": ("Outbound Target URL Metadata IP, Loopback & 302 Rejection", case_sec_red_104),
    "SEC-RED-105": ("SigV4 Skew, Signature Integrity & Content-SHA256 Validation", case_sec_red_105),
    "SEC-RED-106": ("URL Encoded Dot-Segment & Reserved .rustfs.sys Isolation", case_sec_red_106),
    "SEC-RED-107": ("IAM Least-Privilege Admin v3 API Boundary", case_sec_red_107),
    "SEC-RED-108": ("Distributed Multi-Node IAM & Service Account Revocation", case_sec_red_108),
    "SEC-RED-109": ("HTTP >64KiB Header Size & Chunked Framing Bounds", case_sec_red_109),
    "SEC-RED-110": ("Concurrent Slow-Client Isolation Under S3 Load", case_sec_red_110),
}


def run_selected_cases(
    cfg: SuiteConfig,
    selected_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Execute requested TLS and defensive cases and return a redacted summary payload."""
    ids = list(selected_ids) if selected_ids else list(ALL_CASE_IDS)
    outcomes: list[CaseOutcome] = []
    for case_id in ids:
        if case_id not in CASE_REGISTRY:
            raise ValueError(f"unknown case ID: {case_id!r}")
        title, fn = CASE_REGISTRY[case_id]
        started = time.monotonic()
        try:
            detail, obs = fn(cfg)
            elapsed = round((time.monotonic() - started) * 1000.0, 3)
            if detail.startswith("SKIP:"):
                outcomes.append(
                    CaseOutcome(
                        case_id=case_id,
                        title=title,
                        status=STATUS_SKIP,
                        duration_ms=elapsed,
                        detail=detail[5:].strip(),
                        observations=obs,
                    )
                )
            else:
                outcomes.append(
                    CaseOutcome(
                        case_id=case_id,
                        title=title,
                        status=STATUS_PASS,
                        duration_ms=elapsed,
                        detail=detail,
                        observations=obs,
                    )
                )
        except Exception as exc:
            elapsed = round((time.monotonic() - started) * 1000.0, 3)
            err_msg = str(exc)
            for secret in (cfg.secret_key, cfg.access_key):
                if secret and len(secret) >= 4:
                    err_msg = err_msg.replace(secret, "<REDACTED>")
            outcomes.append(
                CaseOutcome(
                    case_id=case_id,
                    title=title,
                    status=STATUS_FAIL,
                    duration_ms=elapsed,
                    detail=err_msg,
                    observations={},
                )
            )

    counts = {
        STATUS_PASS: sum(1 for o in outcomes if o.status == STATUS_PASS),
        STATUS_FAIL: sum(1 for o in outcomes if o.status == STATUS_FAIL),
        STATUS_SKIP: sum(1 for o in outcomes if o.status == STATUS_SKIP),
    }
    passed = counts[STATUS_FAIL] == 0 and counts[STATUS_PASS] > 0
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "endpoint": cfg.endpoint,
        "peer_endpoints": cfg.peer_endpoints(),
        "mtls_endpoint": cfg.mtls_endpoint,
        "passed": passed,
        "exit_code": 0 if passed else 1,
        "counts": counts,
        "cases": [asdict(o) for o in outcomes],
    }


def render_suite_markdown(summary: dict[str, Any]) -> str:
    """Render Markdown report for TLS/mTLS and defensive boundary validation cases."""
    counts = summary["counts"]
    overall = "PASS" if summary["passed"] else "FAIL"
    lines = [
        "# RustFS TLS/mTLS & Defensive Security Validation Report",
        "",
        f"- **Overall Result**: `{overall}`",
        f"- **Generated At (UTC)**: `{summary['generated_at']}`",
        f"- **Primary Endpoint**: `{summary['endpoint']}`",
        f"- **Peer Endpoints**: `{', '.join(summary.get('peer_endpoints') or [])}`",
        f"- **mTLS Endpoint**: `{summary.get('mtls_endpoint') or 'not-configured'}`",
        f"- **Counts**: `PASS={counts[STATUS_PASS]}`, `FAIL={counts[STATUS_FAIL]}`, `SKIP={counts[STATUS_SKIP]}`",
        "",
        "## Case Matrix",
        "",
        "| Case ID | Title | Status | Duration (ms) | Detail |",
        "| --- | --- | --- | ---: | --- |",
    ]
    for item in summary.get("cases") or []:
        detail = str(item.get("detail") or "").replace("|", "\\|")
        lines.append(
            f"| `{item['case_id']}` | {item['title']} | `{item['status']}` | "
            f"{item['duration_ms']:.1f} | {detail} |"
        )
    lines.append("")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="subcommand")

    pki_p = sub.add_parser("generate-pki", help="Generate isolated test PKI bundle using openssl.")
    pki_p.add_argument("--out-dir", type=Path, required=True, help="Output directory for PKI files.")
    pki_p.add_argument(
        "--san",
        action="append",
        dest="san_hosts",
        default=[],
        help="SAN DNS or IP entry (repeatable; defaults to 127.0.0.1 and localhost).",
    )

    run_p = sub.add_parser("run", help="Run TLS/mTLS and SEC-RED defensive validation cases.")
    _add_run_arguments(run_p)
    return parser


def _add_run_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--endpoint",
        default=os.environ.get("RUSTFS_ENDPOINT", "https://127.0.0.1:9000"),
        help="Primary RustFS HTTP/HTTPS endpoint.",
    )
    parser.add_argument(
        "--endpoints",
        default="",
        help="Comma-separated peer endpoints for multi-node revocation checks (SEC-RED-108).",
    )
    parser.add_argument(
        "--mtls-endpoint",
        default=None,
        help="Optional mTLS-enforced RustFS endpoint for TLS-103.",
    )
    parser.add_argument(
        "--access-key",
        default=os.environ.get("RUSTFS_ACCESS_KEY", "rustfsadmin"),
    )
    parser.add_argument(
        "--secret-key",
        default=os.environ.get("RUSTFS_SECRET_KEY", "rustfsadmin"),
    )
    parser.add_argument(
        "--region",
        default=os.environ.get("RUSTFS_REGION", "us-east-1"),
    )
    parser.add_argument("--pki-dir", type=Path, default=None, help="Directory generated by generate-pki.")
    parser.add_argument("--ca-bundle", type=Path, default=None, help="Custom Root CA PEM path.")
    parser.add_argument("--client-cert", type=Path, default=None, help="Valid mTLS client cert PEM.")
    parser.add_argument("--client-key", type=Path, default=None, help="Valid mTLS client key PEM.")
    parser.add_argument(
        "--untrusted-client-cert",
        type=Path,
        default=None,
        help="Untrusted-CA client cert PEM for negative mTLS check.",
    )
    parser.add_argument(
        "--untrusted-client-key",
        type=Path,
        default=None,
        help="Untrusted-CA client key PEM for negative mTLS check.",
    )
    parser.add_argument(
        "--tls-live-dir",
        type=Path,
        default=None,
        help="Active RUSTFS_TLS_PATH directory for TLS-104 live leaf rotation.",
    )
    parser.add_argument(
        "--reload-timeout",
        type=float,
        default=15.0,
        help="Seconds to wait for rotated TLS certificate serial in TLS-104.",
    )
    parser.add_argument(
        "--cases",
        default="",
        help="Comma-separated subset of case IDs to execute (default: all).",
    )
    parser.add_argument(
        "--skip-tls",
        action="store_true",
        help="Run only SEC-RED-101..110 cases (skipping TLS-101..104).",
    )
    parser.add_argument(
        "--strict-unconfigured",
        action="store_true",
        help="Fail instead of skipping optional mTLS/reload checks when unconfigured.",
    )
    parser.add_argument("--output-json", type=Path, default=None, help="Write JSON results to path.")
    parser.add_argument("--output-md", type=Path, default=None, help="Write Markdown report to path.")


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] not in ("generate-pki", "run", "-h", "--help"):
        raw_argv = ["run", *raw_argv]
    elif not raw_argv:
        raw_argv = ["run", "--help"]

    parser = _build_parser()
    args = parser.parse_args(raw_argv)

    if args.subcommand == "generate-pki":
        san_hosts = args.san_hosts or ["127.0.0.1", "localhost"]
        bundle = generate_pki_bundle(args.out_dir, san_hosts=san_hosts)
        print(json.dumps(bundle.to_manifest(), indent=2, sort_keys=True))
        return 0

    pki = PkiBundle.from_dir(args.pki_dir) if args.pki_dir is not None else None
    peer_list = [p.strip() for p in args.endpoints.split(",") if p.strip()]
    cfg = SuiteConfig(
        endpoint=args.endpoint,
        endpoints=peer_list,
        mtls_endpoint=args.mtls_endpoint,
        access_key=args.access_key,
        secret_key=args.secret_key,
        region=args.region,
        pki=pki,
        ca_bundle=args.ca_bundle,
        client_cert=args.client_cert,
        client_key=args.client_key,
        untrusted_client_cert=args.untrusted_client_cert,
        untrusted_client_key=args.untrusted_client_key,
        tls_live_dir=args.tls_live_dir,
        reload_timeout_sec=args.reload_timeout,
        allow_skip_unconfigured=not args.strict_unconfigured,
    )

    if args.cases:
        selected = [c.strip() for c in args.cases.split(",") if c.strip()]
    elif args.skip_tls:
        selected = list(SEC_RED_CASE_IDS)
    else:
        selected = list(ALL_CASE_IDS)

    summary = run_selected_cases(cfg, selected_ids=selected)
    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    if args.output_md is not None:
        args.output_md.parent.mkdir(parents=True, exist_ok=True)
        args.output_md.write_text(render_suite_markdown(summary), encoding="utf-8")

    print(
        json.dumps(
            {
                "passed": summary["passed"],
                "counts": summary["counts"],
                "endpoint": summary["endpoint"],
            },
            sort_keys=True,
        )
    )
    return int(summary["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
