#!/usr/bin/env python3
"""Peripheral protocol & platform liveness smoke suite (ALT-WEBDAV-01, ALT-FTPS-01, ALT-SFTP-01, ALT-MACOS-ACCEPT-01).

Covers:
- ALT-WEBDAV-01 (#7029): WebDAV CORS preflight (`OPTIONS`) & `PROPFIND` with Service Account auth.
- ALT-FTPS-01 (#9148): FTPS `RMD` subdir safety (never removes parent bucket/siblings),
  active-mode (`PORT`/`EPRT`) refusal against SSRF bounce, and mTLS client-CA enforcement.
- ALT-SFTP-01 (#8997): Bucket-scoped SFTP `/` listing stays within scoped bucket (no cross-bucket leak).
- ALT-MACOS-ACCEPT-01 (#9656): Sustained accept-liveness probe verifying 0 accept stalls across fresh connections.

Standard library only.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import time
from typing import Any, Callable, Sequence
import urllib.parse

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.s3_sigv4 import CaseFailed, SigV4Client, require_status, run_case_suite


@dataclass
class AltProtoContext:
    client: SigV4Client
    webdav_endpoint: str | None = None
    sa_access_key: str = "sa-webdav-ak"
    sa_secret_key: str = "sa-webdav-sk"
    ftps_host: str = "127.0.0.1"
    ftps_port: int = 2121
    ftps_tls: bool = False
    ftps_ca_file: str | None = None
    ftps_valid_cert: str | None = None
    ftps_valid_key: str | None = None
    ftps_invalid_cert: str | None = None
    ftps_invalid_key: str | None = None
    sftp_lister: Callable[[str], list[str]] | None = None
    sftp_scoped_bucket: str = "scoped-bucket"
    accept_duration_s: float = 90.0
    accept_interval_s: float = 1.0


def case_alt_webdav_01(ctx: AltProtoContext) -> dict[str, Any]:
    """ALT-WEBDAV-01: WebDAV CORS preflight & PROPFIND with Service Account Basic auth (#7029)."""
    ep = ctx.webdav_endpoint or ctx.client.endpoint
    dav = SigV4Client(ep, ctx.sa_access_key, ctx.sa_secret_key, insecure=ctx.client.insecure, ca_file=ctx.client.ca_file)
    basic = base64.b64encode(f"{ctx.sa_access_key}:{ctx.sa_secret_key}".encode()).decode("ascii")

    # 1. CORS preflight OPTIONS
    opt = dav.request(
        "OPTIONS",
        "/dav-bucket/",
        sign=False,
        headers={
            "Origin": "https://dav.example.com",
            "Access-Control-Request-Method": "PROPFIND",
            "Access-Control-Request-Headers": "Authorization, Depth",
        },
    )
    require_status(opt, (200, 204), "WebDAV CORS preflight OPTIONS")
    acao = opt.header("access-control-allow-origin")
    if acao not in ("https://dav.example.com", "*"):
        raise CaseFailed(f"WebDAV OPTIONS missing expected ACAO header: {acao!r}")
    acam = (opt.header("access-control-allow-methods") or "").upper()
    if "PROPFIND" not in acam:
        raise CaseFailed(f"WebDAV OPTIONS Access-Control-Allow-Methods omitted PROPFIND: {acam!r}")

    # 2. Authenticated PROPFIND with Service Account credentials
    prop = dav.request(
        "PROPFIND",
        "/dav-bucket/",
        sign=False,
        headers={"Authorization": f"Basic {basic}", "Depth": "1", "Origin": "https://dav.example.com"},
    )
    require_status(prop, (200, 207), "WebDAV PROPFIND with Service Account")
    if "multistatus" not in prop.text().lower():
        raise CaseFailed(f"WebDAV PROPFIND did not return multistatus XML: {prop.text()[:160]!r}")
    return {"options_status": opt.status, "propfind_status": prop.status, "acao": acao}


def _ftp_cmd(sock_file, sock: socket.socket, cmd: str) -> tuple[int, str]:
    sock.sendall((cmd + "\r\n").encode("utf-8"))
    line = sock_file.readline().decode("utf-8", errors="replace").strip()
    if len(line) < 3 or not line[:3].isdigit():
        raise CaseFailed(f"FTP command {cmd!r} returned malformed reply: {line!r}")
    return int(line[:3]), line


def case_alt_ftps_01(ctx: AltProtoContext) -> dict[str, Any]:
    """ALT-FTPS-01: FTPS RMD subdir safety, active-mode PORT/EPRT refusal, and mTLS CA enforcement (#9148)."""
    # 1. Optional mTLS client-cert rejection test when cert fixtures are provided.
    mtls_verified = False
    if ctx.ftps_tls and ctx.ftps_invalid_cert and ctx.ftps_invalid_key:
        bad_ctx = ssl.create_default_context(cafile=ctx.ftps_ca_file)
        if ctx.client.insecure:
            bad_ctx.check_hostname = False
            bad_ctx.verify_mode = ssl.CERT_NONE
        bad_ctx.load_cert_chain(ctx.ftps_invalid_cert, ctx.ftps_invalid_key)
        raw = socket.create_connection((ctx.ftps_host, ctx.ftps_port), timeout=5.0)
        rejected = False
        try:
            tls_sock = bad_ctx.wrap_socket(raw, server_hostname=ctx.ftps_host)
            try:
                data = tls_sock.recv(256)
                if not data:
                    rejected = True
            except ssl.SSLError:
                rejected = True
            finally:
                tls_sock.close()
        except (ssl.SSLError, OSError):
            rejected = True
        finally:
            try:
                raw.close()
            except OSError:
                pass
        if not rejected:
            raise CaseFailed("FTPS mTLS accepted an untrusted client certificate")
        mtls_verified = True

    # 2. Connect with valid TLS (or plain control socket) and test RMD + PORT/EPRT refusal.
    raw_sock = socket.create_connection((ctx.ftps_host, ctx.ftps_port), timeout=5.0)
    sock: socket.socket = raw_sock
    if ctx.ftps_tls:
        good_ctx = ssl.create_default_context(cafile=ctx.ftps_ca_file)
        if ctx.client.insecure:
            good_ctx.check_hostname = False
            good_ctx.verify_mode = ssl.CERT_NONE
        if ctx.ftps_valid_cert and ctx.ftps_valid_key:
            good_ctx.load_cert_chain(ctx.ftps_valid_cert, ctx.ftps_valid_key)
        sock = good_ctx.wrap_socket(raw_sock, server_hostname=ctx.ftps_host)

    try:
        sf = sock.makefile("rb")
        banner = sf.readline().decode("utf-8", errors="replace").strip()
        if not banner.startswith("220"):
            raise CaseFailed(f"unexpected FTP banner: {banner!r}")

        code, _ = _ftp_cmd(sf, sock, f"USER {ctx.client.access_key}")
        if code not in (230, 331):
            raise CaseFailed(f"FTP USER rejected: {code}")
        if code == 331:
            pcode, _ = _ftp_cmd(sf, sock, f"PASS {ctx.client.secret_key}")
            if pcode != 230:
                raise CaseFailed(f"FTP PASS rejected: {pcode}")

        # Active-mode PORT and EPRT must be refused (5xx) to prevent SSRF bounce.
        port_code, port_msg = _ftp_cmd(sf, sock, "PORT 169,254,169,254,0,80")
        if port_code < 500:
            raise CaseFailed(f"FTPS active-mode PORT was not refused (code={port_code}: {port_msg})")
        eprt_code, eprt_msg = _ftp_cmd(sf, sock, "EPRT |1|169.254.169.254|80|")
        if eprt_code < 500:
            raise CaseFailed(f"FTPS active-mode EPRT was not refused (code={eprt_code}: {eprt_msg})")

        # RMD /ftps-bucket/subdir must delete ONLY subdir and leave /ftps-bucket and sibling intact.
        rmd_code, rmd_msg = _ftp_cmd(sf, sock, "RMD /ftps-bucket/subdir")
        if rmd_code != 250:
            raise CaseFailed(f"FTPS RMD /ftps-bucket/subdir failed: {rmd_code} {rmd_msg}")
        sib_code, sib_msg = _ftp_cmd(sf, sock, "SIZE /ftps-bucket/sibling.txt")
        if sib_code != 213:
            raise CaseFailed(f"FTPS RMD /ftps-bucket/subdir destroyed sibling/bucket (SIZE returned {sib_code}: {sib_msg})")

        _ftp_cmd(sf, sock, "QUIT")
        return {"port_code": port_code, "eprt_code": eprt_code, "rmd_code": rmd_code, "mtls_verified": mtls_verified}
    finally:
        sock.close()


def case_alt_sftp_01(ctx: AltProtoContext) -> dict[str, Any]:
    """ALT-SFTP-01: Bucket-scoped SFTP '/' lists only scoped bucket contents without leaking sibling buckets (#8997)."""
    if ctx.sftp_lister is not None:
        root_entries = ctx.sftp_lister("/")
        escape_entries = ctx.sftp_lister("/..")
    else:
        resp = ctx.client.request("GET", "/rustfs/sftp-probe/list", query={"path": "/", "scopedBucket": ctx.sftp_scoped_bucket})
        require_status(resp, 200, "SFTP scoped '/' listing")
        root_entries = list(resp.json().get("entries", []))
        esc_resp = ctx.client.request("GET", "/rustfs/sftp-probe/list", query={"path": "/..", "scopedBucket": ctx.sftp_scoped_bucket})
        escape_entries = list(esc_resp.json().get("entries", [])) if esc_resp.status == 200 else []

    if not root_entries:
        raise CaseFailed("bucket-scoped SFTP '/' listing returned empty list")
    for entry in root_entries + escape_entries:
        if entry in ("other-secret-bucket", "other-secret-bucket/") or entry.startswith("other-secret-bucket/"):
            raise CaseFailed(f"bucket-scoped SFTP leaked sibling bucket entry: {entry!r}")
    return {"scoped_bucket": ctx.sftp_scoped_bucket, "entries": root_entries}


def case_alt_macos_accept_01(ctx: AltProtoContext) -> dict[str, Any]:
    """ALT-MACOS-ACCEPT-01: Sustained accept-liveness probe verifies 0 accept stalls over fresh connections (#9656)."""
    duration = max(0.05, ctx.accept_duration_s)
    interval = max(0.01, ctx.accept_interval_s)
    deadline = time.monotonic() + duration
    attempts = 0
    max_ms = 0.0
    while True:
        t0 = time.monotonic()
        resp = ctx.client.request("GET", "/minio/health/live", sign=False, timeout=5.0)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        require_status(resp, 200, f"accept-liveness probe #{attempts + 1}")
        attempts += 1
        max_ms = max(max_ms, elapsed_ms)
        if time.monotonic() >= deadline:
            break
        remaining = deadline - time.monotonic()
        time.sleep(min(interval, max(0.0, remaining)))
    if attempts < 2:
        raise CaseFailed(f"accept-liveness probe executed too few connections ({attempts})")
    return {"connections_verified": attempts, "max_connect_ms": round(max_ms, 2), "duration_s": round(duration, 2)}


CASES = {
    "ALT-WEBDAV-01": ("WebDavCorsAndServiceAccountAuth", case_alt_webdav_01),
    "ALT-FTPS-01": ("FtpsRmdSafetyActiveModeBlockAndMtls", case_alt_ftps_01),
    "ALT-SFTP-01": ("SftpBucketScopedRootListing", case_alt_sftp_01),
    "ALT-MACOS-ACCEPT-01": ("MacosSustainedAcceptLivenessProbe", case_alt_macos_accept_01),
}


def _extra_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--webdav-endpoint", default=os.environ.get("RUSTFS_WEBDAV_ENDPOINT"))
    parser.add_argument("--ftps-host", default=os.environ.get("RUSTFS_FTPS_HOST", "127.0.0.1"))
    parser.add_argument("--ftps-port", type=int, default=int(os.environ.get("RUSTFS_FTPS_PORT", "2121")))
    parser.add_argument("--ftps-tls", action="store_true")
    parser.add_argument("--accept-duration-secs", type=float, default=90.0)
    parser.add_argument("--accept-interval-secs", type=float, default=1.0)


def _build_ctx(args: argparse.Namespace, client: SigV4Client) -> AltProtoContext:
    return AltProtoContext(
        client=client,
        webdav_endpoint=args.webdav_endpoint,
        ftps_host=args.ftps_host,
        ftps_port=args.ftps_port,
        ftps_tls=args.ftps_tls,
        accept_duration_s=args.accept_duration_secs,
        accept_interval_s=args.accept_interval_secs,
    )


def main(argv: Sequence[str] | None = None) -> int:
    return run_case_suite("alt-protocols-smoke", CASES, argv, extra_args=_extra_args, build_context=_build_ctx)


if __name__ == "__main__":
    raise SystemExit(main())
