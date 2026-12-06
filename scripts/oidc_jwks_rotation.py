#!/usr/bin/env python3
"""Verify real STS exchanges across three local RustFS nodes during Keycloak signing-key rotation."""

from __future__ import annotations

import argparse
import base64
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError
import uuid
import xml.etree.ElementTree as ET

if __package__:
    from . import validation_oidc as oidc
    from .sts_root_regression import stop_process
else:
    import validation_oidc as oidc
    from sts_root_regression import stop_process


class MissingRuntime(Exception):
    pass


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


@contextmanager
def process(command, directory, env, log):
    with log.open("wb") as output:
        child = subprocess.Popen(command, cwd=directory, env=env, stdout=output,
                                 stderr=subprocess.STDOUT, start_new_session=True)
        try:
            yield child
        finally:
            stop_process(child)


def four_ports():
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(4)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


def wait_http(url, child, label, seconds=120):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        require(child.poll() is None, f"{label} exited before readiness")
        try:
            status, body = oidc.http(url)
            if status == 200:
                return body
        except OSError:
            pass
        time.sleep(0.5)
    raise RuntimeError(f"{label} readiness deadline exceeded")


@contextmanager
def provider(home, directory, port, state, generation):
    # Rotate by re-importing the same run-owned realm into an empty database.
    # A fresh Keycloak generates its own signing keys; realm/user/client inputs stay identical.
    data = home / "data"
    if data.exists():
        data.rename(directory / "retired-provider-data")
    imports = data / "import"
    imports.mkdir(parents=True)
    realm = oidc.realm_fixture(state)
    realm["accessTokenLifespan"] = 600
    oidc.save(imports / "realm.json", realm)
    env = {k: v for k, v in os.environ.items() if not k.startswith("KC_")}
    env.update(KC_HOSTNAME=f"http://127.0.0.1:{port}", KC_HTTP_HOST="127.0.0.1", KC_HTTP_PORT=str(port),
               KC_CACHE="local", JAVA_OPTS_APPEND="-XX:ActiveProcessorCount=2 -Xms128m -Xmx512m")
    with process([str(home / "bin/kc.sh"), "start-dev", "--import-realm"], home, env,
                 directory / f"keycloak-{generation}.log") as child:
        doc = json.loads(wait_http(state["config_url"], child, "Keycloak", 180))
        require(doc.get("issuer") == state["issuer"], "Keycloak discovery returned a different issuer")
        status, raw = oidc.http(doc["jwks_uri"])
        require(status == 200, f"Keycloak JWKS returned HTTP {status}")
        keys = {key["kid"] for key in json.loads(raw)["keys"] if key.get("use") == "sig"}
        encoded, claims = oidc.token(state, "rustfs-validation", "client_secret")
        header = encoded.split(".")[0]
        kid = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))["kid"]
        require(kid in keys, "ID token signing key missing from published JWKS")
        yield encoded, claims, kid, keys


def cluster(stack, directory, binary, ports, state):
    endpoints = [f"http://127.0.0.1:{p}" for p in ports]
    volumes = []
    for port in ports:
        for disk in range(2):
            path = directory / f"drive-{port}-{disk}"
            path.mkdir()
            volumes.append(f"http://localhost:{port}{path}")
    env = {k: v for k, v in os.environ.items() if not k.startswith("RUSTFS_")}
    env.update(RUSTFS_ACCESS_KEY=secrets.token_hex(10), RUSTFS_SECRET_KEY=secrets.token_hex(24),
               RUSTFS_CONSOLE_ENABLE="false", RUSTFS_REGION="us-east-1",
               RUSTFS_UNSAFE_BYPASS_DISK_CHECK="true", RUSTFS_OBS_METRICS_EXPORT_ENABLED="false",
               TOKIO_WORKER_THREADS="2", RAYON_NUM_THREADS="2", RUSTFS_IDENTITY_OPENID_ENABLE="on",
               RUSTFS_IDENTITY_OPENID_CONFIG_URL=state["config_url"], RUSTFS_IDENTITY_OPENID_ISSUER=state["issuer"],
               RUSTFS_IDENTITY_OPENID_CLIENT_ID="rustfs-validation", RUSTFS_IDENTITY_OPENID_CLIENT_SECRET=state["client_secret"],
               RUSTFS_IDENTITY_OPENID_ROLE_POLICY="readonly", RUSTFS_IDENTITY_OPENID_ALLOW_INSECURE_TRANSPORT="true",
               RUSTFS_OUTBOUND_ALLOW_ORIGINS=state["issuer"].split("/realms/")[0])
    children = [stack.enter_context(process([str(binary), "server", "--address", f"127.0.0.1:{p}", *volumes],
                 directory, env, directory / f"rustfs-{p}.log")) for p in ports]
    for endpoint, child in zip(endpoints, children):
        wait_http(endpoint + "/health/ready", child, "RustFS")
    return endpoints, env


def access_denied(status, body):
    root = ET.fromstring(body)
    tag = root.tag.rsplit("}", 1)[-1]
    if tag == "ErrorResponse":
        error = root.find("{*}Error")
    elif tag == "Error":
        error = root
    else:
        return False
    return (status == 403 and error is not None and error.findtext("{*}Code") == "AccessDenied"
            and not any(root.find(".//{*}" + field) is not None
                        for field in ("Credentials", "AccessKeyId", "SecretAccessKey", "SessionToken")))


def refreshed_session(endpoint, encoded, subject):
    # A previous refresh result can be cached for 60 seconds. Retry only an explicit
    # identity denial; transport failures, malformed XML and other STS errors fail the run.
    deadline = time.monotonic() + 90
    while True:
        status, body = oidc.exchange(endpoint, encoded)
        if status == 200:
            credentials, _ = oidc.session_result(status, body, subject)
            return credentials
        require(access_denied(status, body) and time.monotonic() < deadline,
                f"current signing key failed STS at {endpoint} (HTTP {status})")
        time.sleep(2)


def assert_retired(endpoint, encoded, expires):
    require(time.time() < expires - 5, "old ID token expired before the retired-key check")
    status, body = oidc.exchange(endpoint, encoded)
    require(access_denied(status, body), f"still-unexpired retired key did not receive AccessDenied at {endpoint}")
    remaining = expires - time.time()
    require(remaining > 5, "old ID token expired during the retired-key check")
    return round(remaining, 2)


def check_report(endpoints, report):
    keys = report.get("published_keys", {})
    require(keys.get("old") and keys.get("new") and keys["old"] != keys["new"], "missing signing-key rotation")
    rows = report.get("nodes", {})
    require(len(set(endpoints)) == 3 and set(rows) == set(endpoints), "missing distinct direct-node evidence")
    for endpoint, row in rows.items():
        require(all(row.get(k) is True for k in ("initial_session", "cached_session_during_outage",
                "replacement_session", "s3_readonly")) and row.get("retired_denial") == "403 AccessDenied"
                and row.get("retired_token_seconds_remaining", 0) >= 5,
                f"incomplete STS or S3 evidence for {endpoint}")


def s3_client(endpoint, credentials):
    import boto3
    from botocore.config import Config
    return boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1",
                        aws_access_key_id=credentials["AWS_ACCESS_KEY_ID"],
                        aws_secret_access_key=credentials["AWS_SECRET_ACCESS_KEY"],
                        aws_session_token=credentials.get("AWS_SESSION_TOKEN"),
                        config=Config(signature_version="s3v4", proxies={}, retries={"total_max_attempts": 1},
                                      s3={"addressing_style": "path"}))


def check_readonly(endpoint, credentials, bucket, payload):
    from botocore.exceptions import ClientError
    s3 = s3_client(endpoint, credentials)
    with s3.get_object(Bucket=bucket, Key="object")["Body"] as body:
        require(body.read() == payload, f"STS credentials read different bytes from {endpoint}")
    try:
        s3.put_object(Bucket=bucket, Key="readonly-check", Body=b"outside read policy")
    except ClientError as exc:
        require(exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode") == 403
                and exc.response.get("Error", {}).get("Code") == "AccessDenied",
                f"STS credentials did not receive the readonly policy denial at {endpoint}")
    else:
        raise RuntimeError(f"readonly session wrote an object at {endpoint}")


def run(binary, distribution, report):
    if not binary or not shutil.which(binary) or not distribution or not (distribution / "bin/kc.sh").is_file():
        raise MissingRuntime("provide a RustFS binary and an unpacked Keycloak distribution")
    java = str(Path(os.environ["JAVA_HOME"]) / "bin/java") if os.environ.get("JAVA_HOME") else "java"
    if not shutil.which(java):
        raise MissingRuntime("a Java runtime is required to start Keycloak")
    try:
        import boto3  # noqa: F401
    except ImportError as exc:
        raise MissingRuntime("boto3 is required for authenticated S3 checks") from exc
    binary = Path(shutil.which(binary)).resolve()
    version = subprocess.check_output([str(binary), "--version"], text=True, timeout=15).splitlines()
    report["rustfs"] = version[0]
    with tempfile.TemporaryDirectory(prefix="rustfs-oidc-rotation-") as temp, ExitStack() as stack:
        directory = Path(temp).resolve()
        home = directory / "keycloak"
        shutil.copytree(distribution, home, ignore=lambda src, names: {"data"} if Path(src) == distribution else set())
        report["keycloak"] = subprocess.check_output([str(home / "bin/kc.sh"), "--version"],
                                                     text=True, timeout=30).strip()
        provider_port, *node_ports = four_ports()
        origin = f"http://127.0.0.1:{provider_port}"
        issuer = origin + "/realms/rustfs-validation"
        state = {"issuer": issuer, "config_url": issuer + "/.well-known/openid-configuration",
                 "subject": str(uuid.uuid4()), "client_secret": secrets.token_hex(24),
                 "wrong_client_secret": secrets.token_hex(24), "password": secrets.token_hex(20)}
        with provider(home, directory, provider_port, state, "initial") as (old, claims, old_kid, _):
            endpoints, env = cluster(stack, directory, binary, node_ports, state)
            nodes = report["nodes"] = {endpoint: {} for endpoint in endpoints}
            root = s3_client(endpoints[0], {"AWS_ACCESS_KEY_ID": env["RUSTFS_ACCESS_KEY"],
                                            "AWS_SECRET_ACCESS_KEY": env["RUSTFS_SECRET_KEY"]})
            bucket, payload = "oidc-rotation-" + secrets.token_hex(6), secrets.token_bytes(64)
            root.create_bucket(Bucket=bucket)
            root.put_object(Bucket=bucket, Key="object", Body=payload)
            for endpoint in endpoints:
                oidc.sts(endpoint, old, claims["preferred_username"])
                nodes[endpoint]["initial_session"] = True
        try:
            oidc.http(state["config_url"])
        except URLError as exc:
            require(isinstance(exc.reason, ConnectionRefusedError), "provider outage was not confirmed")
        else:
            raise RuntimeError("discovery still reachable after the run-owned provider stopped")
        for endpoint in endpoints:
            oidc.sts(endpoint, old, claims["preferred_username"])
            nodes[endpoint]["cached_session_during_outage"] = True
        with provider(home, directory, provider_port, state, "replacement") as (new, new_claims, new_kid, keys):
            require(new_kid != old_kid and old_kid not in keys, "old signing key was not retired from the new JWKS")
            report["published_keys"] = {"old": old_kid, "new": new_kid}
            for endpoint in endpoints:
                credentials = refreshed_session(endpoint, new, new_claims["preferred_username"])
                nodes[endpoint]["replacement_session"] = True
                remaining = assert_retired(endpoint, old, claims["exp"])
                nodes[endpoint]["retired_denial"] = "403 AccessDenied"
                nodes[endpoint]["retired_token_seconds_remaining"] = remaining
                check_readonly(endpoint, credentials, bucket, payload)
                nodes[endpoint]["s3_readonly"] = True
        check_report(endpoints, report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustfs-binary", default=os.getenv("RUSTFS_BINARY", "rustfs"))
    parser.add_argument("--keycloak-home", type=Path, default=os.getenv("KEYCLOAK_HOME"))
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    report = {}
    try:
        run(args.rustfs_binary, args.keycloak_home.resolve() if args.keycloak_home else None, report)
    except MissingRuntime as exc:
        report.update(status="SKIP", reason=str(exc))
        code = 77
    except (Exception, KeyboardInterrupt) as exc:
        report.update(status="FAIL", reason=str(exc) or type(exc).__name__)
        code = 1
    else:
        report["status"], code = "PASS", 0
    if args.report:
        oidc.save(args.report, report)
    print(json.dumps(report, indent=2))
    return code


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    sys.exit(main())
