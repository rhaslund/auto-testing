#!/usr/bin/env python3
"""Verify self-hosted tier outbound policy for an allowlisted shared-address endpoint (rustfs/rustfs#11006)."""

from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

if __package__:
    from .lib.s3_sigv4 import CaseFailed, EndpointUnavailable, SigV4Client, require_status, xml_find_all
    from .sts_root_regression import stop_process
else:
    from lib.s3_sigv4 import CaseFailed, EndpointUnavailable, SigV4Client, require_status, xml_find_all
    from sts_root_regression import stop_process


CASE_ID = "tiering.outbound-allowlist-shared"
REGION = "us-east-1"
TIER_NAME = "COLD"
HOT_BUCKET = "hot-tier-bucket"
COLD_BUCKET = "cold-tier-bucket"
OBJECT_KEY = "transitioned-object.bin"
PAYLOAD = b"allowlisted shared-address tier payload for rustfs/rustfs#11006\n" * 512
ADMIN_TIER = "/rustfs/admin/v3/tier"
TRANSITION_RUN = "/rustfs/admin/v3/ilm/transition/run"
SHARED_NETWORK = ipaddress.ip_network("100.64.0.0/10")
METADATA_ORIGIN = "http://169.254.169.254:80"
LINK_LOCAL_ORIGIN = "http://[fe80::1]:80"
LOOPBACK_ORIGIN = "http://127.0.0.1:1"


def normalize_target_host(value: str) -> str:
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as error:
        raise ValueError(f"--target-host must be a literal IPv4 shared address: {value!r}") from error
    if address not in SHARED_NETWORK:
        raise ValueError(f"--target-host {address} must be in shared address space {SHARED_NETWORK}")
    return str(address)


def resolve_endpoint_host(target_host: str, hostname: str | None, port: int | None = None) -> str:
    if hostname is None or hostname == target_host:
        return target_host
    try:
        infos = socket.getaddrinfo(hostname, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except socket.gaierror as error:
        raise ValueError(f"--target-hostname {hostname!r} could not be resolved: {error}") from error
    resolved = sorted({info[4][0] for info in infos})
    if resolved != [target_host]:
        raise ValueError(
            f"--target-hostname {hostname!r} must resolve only to target host {target_host}; resolved {resolved}"
        )
    return hostname


def tier_origin(host: str, port: int) -> str:
    return f"http://{host}:{port}"


def build_allow_origins(origin: str) -> str:
    return ",".join((origin, METADATA_ORIGIN, LINK_LOCAL_ORIGIN, LOOPBACK_ORIGIN))


def tier_config_body(
    name: str,
    endpoint: str,
    bucket: str,
    access_key: str,
    secret_key: str,
) -> dict:
    return {
        "type": "rustfs",
        "rustfs": {
            "name": name,
            "endpoint": endpoint,
            "accessKey": access_key,
            "secretKey": secret_key,
            "bucket": bucket,
            "prefix": "",
            "region": REGION,
            "storageClass": "",
        },
    }


def transition_lifecycle_xml(tier: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        "<Rule>"
        "<ID>transition-to-cold</ID>"
        "<Status>Enabled</Status>"
        "<Filter><Prefix></Prefix></Filter>"
        f"<Transition><Days>0</Days><StorageClass>{tier}</StorageClass></Transition>"
        "</Rule>"
        "</LifecycleConfiguration>"
    )


def add_tier_request(client: SigV4Client, name: str, endpoint: str, bucket: str, access_key: str, secret_key: str):
    body = json.dumps(tier_config_body(name, endpoint, bucket, access_key, secret_key)).encode("utf-8")
    return client.request("PUT", ADMIN_TIER, headers={"content-type": "application/json"}, body=body, timeout=60)


def verify_policy_refusal(response, expected_reason: str) -> None:
    if response.status != 400:
        raise ValueError(
            f"tier endpoint refusal expected HTTP 400, got {response.status} "
            f"(code={response.error_code()!r}, body={response.text()[:300]!r})"
        )
    text = response.text()
    if "<Code>InvalidArgument</Code>" not in text or "tier endpoint is not allowed" not in text:
        raise ValueError(f"tier endpoint was not rejected by outbound policy: {text[:300]!r}")
    if expected_reason not in text:
        raise ValueError(f"tier endpoint refusal did not name {expected_reason!r}: {text[:300]!r}")


def put_transition_lifecycle(client: SigV4Client, bucket: str, tier: str) -> None:
    response = client.request(
        "PUT",
        f"/{bucket}",
        query={"lifecycle": ""},
        headers={"content-type": "application/xml"},
        body=transition_lifecycle_xml(tier).encode("utf-8"),
    )
    require_status(response, (200, 204), "put transition lifecycle")


def verify_transition_response(response) -> dict:
    require_status(response, (200, 201, 202), "manual transition run")
    payload = response.json()
    if not isinstance(payload, dict) or not isinstance(payload.get("report"), dict):
        raise ValueError(f"manual transition response omitted report: {payload!r}")
    report = payload["report"]
    if report.get("lifecycle_config_found") is not True:
        raise ValueError(f"manual transition run did not find the lifecycle rule: {report!r}")
    if report.get("dry_run") is not False:
        raise ValueError(f"manual transition run was not executed: {report!r}")
    if report.get("tier_failure", 0) or report.get("transition_failed", 0):
        raise ValueError(f"manual transition run reported failures: {report!r}")
    if report.get("eligible", 0) < 1 or report.get("enqueued", 0) < 1:
        raise ValueError(f"manual transition run did not enqueue the target object: {report!r}")
    return payload


def remote_keys(client: SigV4Client, bucket: str) -> list[str]:
    response = client.request("GET", f"/{bucket}", query={"list-type": "2"})
    require_status(response, 200, "list remote objects")
    root = response.xml()
    if root.findtext("{*}IsTruncated") == "true":
        raise ValueError("remote bucket listing unexpectedly truncated")
    return [element.text or "" for element in xml_find_all(root, "Key")]


def verify_transitioned_get(response, payload: bytes) -> None:
    require_status(response, 200, "read transitioned object")
    if response.body != payload:
        raise ValueError(
            f"transitioned object body differed: expected {len(payload)} bytes, got {len(response.body)}"
        )


def wait_for_transitioned_read(
    source: SigV4Client,
    target: SigV4Client,
    hot_bucket: str,
    cold_bucket: str,
    key: str,
    payload: bytes,
    *,
    timeout_secs: float = 90.0,
) -> dict:
    deadline = time.monotonic() + timeout_secs
    last_head = None
    last_keys: list[str] = []
    while time.monotonic() < deadline:
        last_keys = remote_keys(target, cold_bucket)
        head = source.request("HEAD", f"/{hot_bucket}/{key}", timeout=5)
        last_head = head.status
        if last_keys and head.status == 200 and head.headers.get("x-amz-storage-class") == TIER_NAME:
            return {
                "remote_key_count": len(last_keys),
                "storage_class": TIER_NAME,
                "body": source.request("GET", f"/{hot_bucket}/{key}", timeout=15),
            }
        time.sleep(0.5)
    raise ValueError(
        f"object did not transition to {TIER_NAME} within {timeout_secs}s: "
        f"head_status={last_head}, remote_keys={last_keys}"
    )


@contextmanager
def rustfs_server(
    binary: Path,
    bind_host: str,
    access_key: str,
    secret_key: str,
    root: Path,
    *,
    allow_origins: str | None = None,
):
    root.mkdir(parents=True, exist_ok=True)
    data = root / "data"
    data.mkdir(exist_ok=True)
    logs = root / "logs"
    logs.mkdir(exist_ok=True)
    with socket.socket() as listener:
        listener.bind((bind_host, 0))
        port = listener.getsockname()[1]
    client = SigV4Client(f"http://{bind_host}:{port}", access_key, secret_key, timeout=60)
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("RUSTFS_") and key.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")
    }
    env.update(
        {
            "RUSTFS_CONSOLE_ENABLE": "false",
            "RUSTFS_CONSOLE_ADDRESS": "127.0.0.1:0",
            "RUSTFS_SCANNER_ENABLED": "false",
            "RUSTFS_UNSAFE_BYPASS_DISK_CHECK": "true",
            "RUSTFS_OBS_METRICS_EXPORT_ENABLED": "false",
            "RUSTFS_OBS_LOG_DIRECTORY": str(logs),
            "RUSTFS_OBS_LOGGER_LEVEL": "warn",
            "NO_PROXY": "*",
            "no_proxy": "*",
        }
    )
    if allow_origins is not None:
        env["RUSTFS_OUTBOUND_ALLOW_ORIGINS"] = allow_origins
    with (root / "server.log").open("ab") as log:
        child = subprocess.Popen(
            [
                str(binary.resolve()),
                "server",
                "--address",
                f"{bind_host}:{port}",
                "--access-key",
                access_key,
                "--secret-key",
                secret_key,
                "--region",
                REGION,
                str(data),
            ],
            cwd=root,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=log,
            start_new_session=True,
        )
        try:
            deadline = time.monotonic() + 90
            while child.poll() is None and time.monotonic() < deadline:
                try:
                    if client.request("GET", "/health/ready", sign=False, timeout=2).status == 200:
                        break
                except EndpointUnavailable:
                    pass
                time.sleep(0.2)
            else:
                raise ValueError(f"{root.name} RustFS did not become ready on {bind_host}:{port} (exit={child.poll()})")
            yield port, client
        finally:
            stop_process(child)


def reserve_unused_port(host: str) -> int:
    with socket.socket() as listener:
        listener.bind((host, 0))
        return listener.getsockname()[1]


def exercise(binary: Path, target_host: str, target_hostname: str | None = None, *, timeout_secs: float = 90.0) -> dict:
    target_host = normalize_target_host(target_host)
    try:
        with closing(socket.socket()) as probe:
            probe.bind((target_host, 0))
    except OSError as error:
        raise ValueError(f"--target-host {target_host} is not assigned to this host: {error}") from error

    source_access_key = f"allowlist-src-{secrets.token_hex(6)}"
    source_secret_key = f"allowlist-src-secret-{secrets.token_hex(12)}"
    target_access_key = f"allowlist-cold-{secrets.token_hex(6)}"
    target_secret_key = f"allowlist-cold-secret-{secrets.token_hex(12)}"

    with tempfile.TemporaryDirectory(prefix="rustfs-tier-allowlist-11006-") as directory:
        root = Path(directory)
        with rustfs_server(binary, target_host, target_access_key, target_secret_key, root / "target") as (
            target_port,
            target,
        ):
            endpoint_host = resolve_endpoint_host(target_host, target_hostname, target_port)
            origin = tier_origin(endpoint_host, target_port)
            allow_origins = build_allow_origins(origin)
            with rustfs_server(
                binary,
                "127.0.0.1",
                source_access_key,
                source_secret_key,
                root / "source",
                allow_origins=allow_origins,
            ) as (_source_port, source):
                require_status(target.request("PUT", f"/{COLD_BUCKET}"), 200, "create cold bucket")
                require_status(source.request("PUT", f"/{HOT_BUCKET}"), 200, "create hot bucket")

                blocked = []
                for name, endpoint, expected_reason in (
                    ("DENYMETA", METADATA_ORIGIN, "metadata endpoint"),
                    ("DENYLINK", LINK_LOCAL_ORIGIN, "link-local address"),
                    ("DENYLOOP", LOOPBACK_ORIGIN, "loopback address"),
                ):
                    response = add_tier_request(
                        source, name, endpoint, COLD_BUCKET, target_access_key, target_secret_key
                    )
                    try:
                        verify_policy_refusal(response, expected_reason)
                    except ValueError as error:
                        raise ValueError(f"{name} ({endpoint}): {error}") from error
                    blocked.append({"name": name, "endpoint": endpoint, "reason": expected_reason})

                other_port = reserve_unused_port(target_host)
                while other_port == target_port:
                    other_port = reserve_unused_port(target_host)
                unlisted_origin = tier_origin(target_host, other_port)
                response = add_tier_request(
                    source, "DENYSHARED", unlisted_origin, COLD_BUCKET, target_access_key, target_secret_key
                )
                try:
                    verify_policy_refusal(response, "shared address")
                except ValueError as error:
                    raise ValueError(f"DENYSHARED ({unlisted_origin}): {error}") from error
                blocked.append({"name": "DENYSHARED", "endpoint": unlisted_origin, "reason": "shared address"})

                response = add_tier_request(
                    source, TIER_NAME, origin, COLD_BUCKET, target_access_key, target_secret_key
                )
                if response.status != 200:
                    raise ValueError(
                        f"tier add for allowlisted shared origin {origin!r} failed: "
                        f"HTTP {response.status} {response.text()[:300]!r}"
                    )
                require_status(
                    source.request(
                        "PUT",
                        f"/{HOT_BUCKET}/{OBJECT_KEY}",
                        headers={"content-type": "application/octet-stream"},
                        body=PAYLOAD,
                    ),
                    200,
                    "put hot object",
                )
                put_transition_lifecycle(source, HOT_BUCKET, TIER_NAME)
                transition = source.request(
                    "POST",
                    TRANSITION_RUN,
                    query={"bucket": HOT_BUCKET, "tier": TIER_NAME, "dryRun": "false"},
                )
                transition_payload = verify_transition_response(transition)
                transitioned = wait_for_transitioned_read(
                    source,
                    target,
                    HOT_BUCKET,
                    COLD_BUCKET,
                    OBJECT_KEY,
                    PAYLOAD,
                    timeout_secs=timeout_secs,
                )
                verify_transitioned_get(transitioned["body"], PAYLOAD)
                return {
                    "case_id": CASE_ID,
                    "target_host": target_host,
                    "endpoint_host": endpoint_host,
                    "allowlisted_origin": origin,
                    "transition_state": transition_payload.get("state"),
                    "remote_keys": transitioned["remote_key_count"],
                    "blocked_endpoints": blocked,
                    "transitioned_get_bytes": len(PAYLOAD),
                }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustfs-bin", required=True, type=Path)
    parser.add_argument(
        "--target-host",
        required=True,
        help="shared IPv4 address in 100.64.0.0/10 assigned to this host for the temporary cold tier",
    )
    parser.add_argument(
        "--target-hostname",
        default=None,
        help="optional hostname resolving only to --target-host; the tier endpoint uses this hostname",
    )
    parser.add_argument("--timeout", type=float, default=90.0, help="seconds to wait for the transitioned read")
    args = parser.parse_args()
    try:
        result = exercise(args.rustfs_bin, args.target_host, args.target_hostname, timeout_secs=args.timeout)
    except (CaseFailed, ValueError, OSError, subprocess.TimeoutExpired) as error:
        print(f"FAIL {CASE_ID}: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
