#!/usr/bin/env python3
"""Validate RustFS cold and hot expansion against an exact Linux package."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

import boto3
from botocore import httpsession
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import ClientError, ReadTimeoutError

from .expansion_console import apply_via_console
from .expansion_disk import capture_object, capture_pools
from .expansion_mounts import FixtureDrives
from .pool_status import decommission_complete

ADMIN = "/rustfs/admin/v3"
CONFIG_PATH = "/etc/rustfs-gate/startup.env"
BUCKET = "expansion-fixtures"
VERSION_BUCKET = "expansion-versions"
PLACEMENT_PROBE_LIMIT = 64
BASE_IMAGE = "ubuntu:24.04"
READY_TIMEOUT = 120
DECOMMISSION_TIMEOUT = 240
GEOMETRY_REJECTION = re.compile(
    r"incorrect number of endpoints|invalid number of endpoints|invalid set drive count|"
    r"requires at least \d+ drive endpoints|erasure.*(?:width|minimum|incompatible|mismatch)|"
    r"format.*(?:geometry|drive count|layout)|all args must have ellipses|"
    r"(?:singleton|single.drive|SNSD|legacy).*(?:unsupported|cannot|does not support|mismatch)",
    re.IGNORECASE,
)
PARITY_REJECTION = re.compile(
    r"(?:parity|storage.class|\bEC[:= ]+\d).{0,100}(?:mismatch|differ|incompatible|unexpected|"
    r"conflict|does not match|must match|must be consistent|less than or equal|out of range|too high|exceeds)|"
    r"(?:mismatch|differ|incompatible|unexpected|conflict|must match).{0,100}"
    r"(?:parity|storage.class|standard EC)",
    re.IGNORECASE,
)


admission_policy_commit = "7aac2a2c5b7c882e68c1ce017d8256be2feea27f"


def default_standard_parity(width):
    # STANDARD parity for one erasure set: none at width 1, one at widths 2-3,
    # two at widths 4-5, three at widths 6-7, and four thereafter.
    if width == 1:
        return 0
    if width <= 3:
        return 1
    if width <= 5:
        return 2
    if width <= 7:
        return 3
    return 4


@dataclass(frozen=True)
class Profile:
    nodes: int
    drives: int
    parity: int
    first_drive: int = 1

    @property
    def width(self):
        return self.nodes * self.drives

    @property
    def name(self):
        suffix = "-zero-based" if self.first_drive == 0 else ""
        return f"{self.nodes}x{self.drives}-ec{self.parity}{suffix}"

    @property
    def drive_path(self):
        stop = self.first_drive + self.drives - 1
        if self.first_drive == stop:
            return f"/data/rustfs{stop}"
        return f"/data/rustfs{{{self.first_drive}...{stop}}}"

    def pool(self, index):
        return self.volumes(index * self.nodes + 1)

    def volumes(self, start):
        stop = start + self.nodes - 1
        host = f"node{start}" if start == stop else f"node{{{start}...{stop}}}"
        return f"http://{host}:9000{self.drive_path}"

    def startup(self):
        return self.drive_path if self.nodes == 1 else self.pool(0)


PROFILES = (
    Profile(1, 1, 0), Profile(1, 2, 1, first_drive=0), Profile(1, 2, 1), Profile(1, 3, 1),
    Profile(1, 4, 0), Profile(1, 4, 1), Profile(1, 4, 2),
    Profile(2, 1, 1), Profile(2, 2, 2), Profile(2, 4, 2),
    Profile(3, 1, 1), Profile(3, 2, 2), Profile(3, 2, 3),
)
ADDITIONS = {
    Profile(1, 2, 1): Profile(1, 2, 1),
    Profile(1, 3, 1): Profile(1, 3, 1),
    Profile(1, 4, 2): Profile(1, 4, 2),
    Profile(2, 2, 2): Profile(2, 2, 2),
    Profile(2, 4, 2): Profile(1, 4, 2),
    Profile(3, 2, 3): Profile(3, 2, 3),
}
INVALID_STARTUP_OVERRIDES = (
    ("invalid-width-one", "/data/rustfs{1...4}", 1, None, GEOMETRY_REJECTION),
    ("invalid-width-three-on-four-drives", "/data/rustfs{1...4}", 3, None, GEOMETRY_REJECTION),
    ("invalid-standard-ec3-on-width4", "/data/rustfs{1...4}", None, 3, PARITY_REJECTION),
)
NEGATIVE_EXPANSIONS = {
    "incompatible-parity-for-narrower-pool": (Profile(2, 4, 4), Profile(1, 4, 4)),
    "peer-parity-mismatch": (Profile(3, 2, 2), Profile(3, 2, 3)),
    "standalone-append": (Profile(1, 1, 0), Profile(1, 1, 0)),
    "standalone-to-erasure": (Profile(1, 1, 0), Profile(1, 4, 2)),
    "standalone-to-erasure-in-place": (Profile(1, 1, 0), None),
}


def modes_for(profile):
    if profile not in ADDITIONS:
        return ()
    extra = {Profile(1, 4, 2): ("hot-console",)}
    return ("hot", "cold", *extra.get(profile, ()))


def expected_cases(profiles):
    return (
        {label for label, _, _, _, _ in INVALID_STARTUP_OVERRIDES}
        | {f"{profile.name}-startup" for profile in profiles}
        | {f"{profile.name}-{case}" for profile in profiles if profile in ADDITIONS
           for case in ("equivalence", *modes_for(profile))}
        | {f"reject-{mismatch}-{mode}" for mismatch in NEGATIVE_EXPANSIONS for mode in ("hot", "cold")}
    )


def gate_passes(cases, profiles):
    return cases.keys() == expected_cases(profiles) and all(case.get("pass") is True for case in cases.values())



def require(condition, message):
    if not condition:
        raise AssertionError(message)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def run(*argv, **kwargs):
    try:
        return subprocess.run(argv, capture_output=True, text=True, check=True, **kwargs).stdout.strip()
    except subprocess.CalledProcessError as error:
        raise RuntimeError(f"{' '.join(argv[:2])} failed ({error.returncode}): {error.stderr.strip()}") from error


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def wait_for(label, condition, timeout=READY_TIMEOUT):
    deadline = time.monotonic() + timeout
    while True:
        result = condition()
        if result:
            return result
        if time.monotonic() >= deadline:
            raise AssertionError(f"Timed out waiting for {label}")
        time.sleep(0.5)


class Fixture:
    def __init__(self, sandbox, binary, image, evidence, nodes, console):
        self.sandbox = sandbox
        self.binary = binary
        self.image = image
        self.evidence = evidence
        self.nodes = tuple(nodes)
        self.console = console
        self.network = f"rustfs-expansion-{secrets.token_hex(5)}"
        self.started = []
        self.network_created = False
        self.drives = FixtureDrives(sandbox)
        self.secret = secrets.token_hex(24)
        self.credentials = Credentials("expansion-fixture", self.secret)
        self.http = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def name(self, node):
        return f"{self.network}-node{node}"

    def data(self, node):
        return self.sandbox / f"node{node}" / "data"

    def config(self, node):
        return self.sandbox / f"node{node}" / "config" / "startup.env"

    def provision(self):
        run("docker", "network", "create", self.network)
        self.network_created = True
        mounted = []
        for node in self.nodes:
            self.config(node).parent.mkdir(parents=True)
            for drive in range(7):
                mountpoint = self.data(node) / f"rustfs{drive}"
                mountpoint.mkdir(parents=True)
                mounted.append(self.drives.attach(mountpoint))
        write_json(self.evidence / "drives.json", mounted)

    def stage(self, nodes, volumes, width=None, parity=None):
        for node in nodes:
            contents = [f'RUSTFS_VOLUMES="{volumes}"']
            if width is not None:
                contents.append(f"RUSTFS_ERASURE_SET_DRIVE_COUNT={width}")
            if parity is not None:
                contents.append(f"RUSTFS_STORAGE_CLASS_STANDARD=EC:{parity}")
            config = self.config(node)
            temporary = config.with_suffix(".pending")
            temporary.write_text("\n".join(contents) + "\n", encoding="utf-8")
            temporary.replace(config)

    def config_state(self, nodes):
        return {
            node: {
                "values": {
                    key: value.strip('"')
                    for line in self.config(node).read_text(encoding="utf-8").splitlines()
                    if "=" in line
                    for key, value in [line.partition("=")[::2]]
                    if key in {
                        "RUSTFS_VOLUMES", "RUSTFS_ERASURE_SET_DRIVE_COUNT",
                        "RUSTFS_STORAGE_CLASS_STANDARD",
                    }
                },
                "sha256": sha256(self.config(node)),
            }
            for node in nodes
        }

    def require_boot(self, nodes, volumes, profiles, explicit_parity=None):
        snapshot = self.config_state(nodes)
        widths = {profile.width for profile in profiles}
        uniform_width = str(next(iter(widths))) if len(widths) == 1 else None
        parity = f"EC:{profiles[0].parity}"
        for node, state in snapshot.items():
            values = state["values"]
            require(values.get("RUSTFS_VOLUMES") == volumes, f"node{node} durable boot volumes differ from committed topology")
            require(values.get("RUSTFS_ERASURE_SET_DRIVE_COUNT") in (None, uniform_width),
                    f"node{node} boot stripe override is incompatible with the committed pools")
            permitted_parities = (parity,) if explicit_parity is not None else (None, parity)
            require(values.get("RUSTFS_STORAGE_CLASS_STANDARD") in permitted_parities,
                    f"node{node} boot standard EC changed")
        return snapshot

    def start_new(self, nodes):
        # The minimal Ubuntu image has no CA bundle for the internode HTTP client.
        ca_bundle = Path(ssl.get_default_verify_paths().cafile or httpsession.get_cert_path(True)).resolve(strict=True)
        console_args = (
            ("--publish", "127.0.0.1::9001", "--env", "RUSTFS_CONSOLE_ADDRESS=0.0.0.0:9001",
             "--env", "RUSTFS_CONSOLE_ENABLE=true")
            if self.console else ("--env", "RUSTFS_CONSOLE_ENABLE=false")
        )
        for node in nodes:
            env = os.environ | {
                "RUSTFS_ACCESS_KEY": self.credentials.access_key,
                "RUSTFS_SECRET_KEY": self.secret,
                "RUSTFS_RPC_SECRET": self.secret,
            }
            run(
                "docker", "run", "--detach", "--pull=never",
                "--name", self.name(node), "--hostname", f"node{node}",
                "--network", self.network, "--network-alias", f"node{node}",
                "--publish", "127.0.0.1::9000", "--user", f"{os.getuid()}:{os.getgid()}",
                "--tmpfs", "/tmp",
                "--mount", f"type=bind,source={ca_bundle},target=/etc/ssl/certs/ca-certificates.crt,readonly",
                "--mount", f"type=bind,source={self.binary},target=/opt/rustfs,readonly",
                "--mount", f"type=bind,source={self.data(node)},target=/data",
                "--mount", f"type=bind,source={self.config(node).parent},target=/etc/rustfs-gate",
                "--env", "RUSTFS_ACCESS_KEY", "--env", "RUSTFS_SECRET_KEY",
                "--env", "RUSTFS_RPC_SECRET", "--env", f"RUSTFS_CONFIG_FILE={CONFIG_PATH}",
                "--env", "RUSTFS_ADDRESS=:9000", *console_args,
                "--env", "RUSTFS_UNSAFE_BYPASS_DISK_CHECK=false",
                "--entrypoint", "/bin/sh", self.image, "-ec",
                f"set -a; . {CONFIG_PATH}; set +a; exec /opt/rustfs server",
                env=env,
            )
            self.started.append(node)

    def stop(self, nodes):
        run("docker", "stop", "--timeout", "15", *(self.name(node) for node in nodes))

    def start(self, nodes):
        run("docker", "start", *(self.name(node) for node in nodes))

    def state(self, node):
        return json.loads(run("docker", "inspect", "--format", "{{json .State}}", self.name(node)))

    def processes(self, nodes):
        processes = {}
        for node in nodes:
            state = self.state(node)
            require(state["Running"] and state["Pid"] > 0, f"node{node} process is stopped")
            processes[node] = (state["Pid"], state["StartedAt"])
        return processes

    def endpoint(self, node, port=9000):
        return "http://" + run("docker", "port", self.name(node), f"{port}/tcp")

    def request(self, endpoint, method, path, payload=None):
        url = endpoint + path
        data = None if payload is None else json.dumps(payload).encode()
        headers = {"Content-Type": "application/json"} if data is not None else {}
        request = AWSRequest(method=method, url=url, data=data, headers=headers)
        if path.startswith(ADMIN):
            S3SigV4Auth(self.credentials, "s3", "us-east-1").add_auth(request)
        try:
            reply = self.http.open(urllib.request.Request(url, data, dict(request.headers), method=method),
                                   timeout=90 if path.startswith(ADMIN) else 2)
        except urllib.error.HTTPError as error:
            reply = error
        with reply:
            return reply.code, reply.read().decode("utf-8", errors="replace")

    def ready(self, node):
        if not self.state(node)["Running"]:
            return False
        try:
            endpoint = self.endpoint(node)
        except RuntimeError:
            if self.state(node)["Running"]:
                raise
            return False
        try:
            return self.request(endpoint, "GET", "/health/ready")[0] == 200
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            return False

    def wait_ready(self, nodes):
        def all_ready():
            for node in nodes:
                state = self.state(node)
                require(state["Running"], f"node{node} exited with code {state['ExitCode']}")
            return all(self.ready(node) for node in nodes)

        wait_for(f"S3 readiness on nodes {nodes}", all_ready)

    def admin(self, node, method, path, body=None):
        code, raw = self.request(self.endpoint(node), method, ADMIN + path, body)
        try:
            document = json.loads(raw)
        except ValueError:
            document = raw
        return code, document

    def admin_ok(self, node, method, path, body=None):
        code, document = self.admin(node, method, path, body)
        require(code == 200 and isinstance(document, dict), f"node{node} {path}: HTTP {code}: {document}")
        return document

    def s3(self, node):
        client = boto3.client(
            "s3", endpoint_url=self.endpoint(node), region_name="us-east-1",
            aws_access_key_id=self.credentials.access_key, aws_secret_access_key=self.secret,
            config=Config(
                signature_version="s3v4", s3={"addressing_style": "path"},
                retries={"total_max_attempts": 1}, connect_timeout=4, read_timeout=6,
                proxies={},
            ),
        )
        return closing(client)

    def disk_roots(self, pools):
        return [
            [
                (f"node{node}:/data/rustfs{drive}", self.data(node) / f"rustfs{drive}")
                for node in range(start, start + profile.nodes)
                for drive in range(profile.first_drive, profile.first_drive + profile.drives)
            ]
            for start, profile in pools
        ]

    def cleanup(self):
        errors = []
        for node in self.started:
            result = subprocess.run(
                ["docker", "logs", self.name(node)], capture_output=True, text=True, check=False
            )
            log = (result.stdout + result.stderr).replace(self.secret, "[REDACTED]")
            (self.evidence / f"node{node}.log").write_text(log, encoding="utf-8")
            try:
                run("docker", "rm", "--force", "--volumes", self.name(node))
            except RuntimeError as error:
                errors.append(str(error))
        if self.network_created:
            try:
                run("docker", "network", "rm", self.network)
            except RuntimeError as error:
                errors.append(str(error))
        try:
            self.drives.close()
        except RuntimeError as error:
            errors.append(str(error))
        require(not errors, "Fixture cleanup failed: " + "; ".join(errors))


@contextmanager
def fixture(binary, image, out, label, nodes, *, console=False):
    evidence = out / label
    evidence.mkdir()
    with tempfile.TemporaryDirectory(prefix="rustfs-expansion-") as work:
        instance = Fixture(Path(work), binary, image, evidence, nodes, console)
        try:
            instance.provision()
            yield instance
        finally:
            instance.cleanup()


def startup_rejected(cluster, label, nodes, diagnostic=GEOMETRY_REJECTION):
    def excluded():
        require(not any(cluster.ready(node) for node in nodes), f"{label} reached S3 readiness")
        states = [cluster.state(node) for node in nodes]
        return states if all(not state["Running"] for state in states) else None

    states = wait_for(f"{label} to exit", excluded)
    for node, state in zip(nodes, states, strict=True):
        require(state["ExitCode"] != 0, f"{label}: node{node} exited successfully")
        log = subprocess.run(["docker", "logs", cluster.name(node)], capture_output=True, text=True, check=True)
        require(diagnostic.search(log.stdout + log.stderr),
                f"{label}: node{node} did not report a layout/geometry rejection")


def paginated(s3, operation, bucket, limit):
    pages = []
    for page in s3.get_paginator(operation).paginate(Bucket=bucket, MaxKeys=2):
        pages.append(page)
        require(len(pages) <= limit, f"{operation}: unexpected continuation cycle or extra page")
    require(len(pages) > 1, f"{operation}: fixture did not exercise pagination")
    return pages


def verify_objects(cluster, nodes, corpus):
    expected = sorted(corpus)
    for node in nodes:
        with cluster.s3(node) as s3:
            pages = paginated(s3, "list_objects_v2", BUCKET, len(corpus) + 1)
            actual = [item["Key"] for page in pages for item in page.get("Contents", [])]
            require(actual == expected, f"node{node} LIST pages differ: {actual!r} != {expected!r}")
            for key, digest in corpus.items():
                body = s3.get_object(Bucket=BUCKET, Key=key)["Body"]
                try:
                    require(hashlib.sha256(body.read()).hexdigest() == digest,
                            f"node{node} returned corrupt bytes for {key}")
                finally:
                    body.close()


def probe_new_pool_placement(cluster, node, pools, target_pool, limit=PLACEMENT_PROBE_LIMIT):
    """Write objects until one is stored on target_pool, then delete every probe.

    Pool selection is weighted, so a fixed series can all land on the original
    pool. Probe keys stay out of the durable corpus and the hot/cold comparison.
    """
    roots = cluster.disk_roots(pools)
    formats = capture_pools(roots)
    observations = []
    placed = False
    with cluster.s3(node) as client:
        try:
            for number in range(limit):
                key = f"placement/{number:03d}"
                payload = hashlib.shake_128(key.encode()).digest(4096)
                client.put_object(Bucket=BUCKET, Key=key, Body=payload)
                observations.append({"key": key, "poolIndex": None})
                located = capture_object(roots, BUCKET, key, formats=formats)
                pool_index = located["poolIndex"]
                observations[-1]["poolIndex"] = pool_index
                if pool_index == target_pool:
                    placed = True
                    break
        finally:
            for row in observations:
                client.delete_object(Bucket=BUCKET, Key=row["key"])
    write_json(cluster.evidence / "placement-probe.json", {
        "targetPool": target_pool, "limit": limit, "placed": placed, "attempts": observations,
    })
    require(placed, f"No probed object landed on pool {target_pool} within {limit} attempts")


def put_fixtures(cluster, node, prefix, count):
    result = {}
    with cluster.s3(node) as s3:
        for number in range(count):
            key = f"{prefix}/{number:02d}"
            payload = hashlib.shake_128(key.encode()).digest(1024 * 1024)
            s3.put_object(Bucket=BUCKET, Key=key, Body=payload)
            result[key] = hashlib.sha256(payload).hexdigest()
    return result


def seed_history(cluster, node):
    history = {}
    with cluster.s3(node) as s3:
        s3.create_bucket(Bucket=VERSION_BUCKET)
        s3.put_bucket_versioning(Bucket=VERSION_BUCKET, VersioningConfiguration={"Status": "Enabled"})
        for number in range(3):
            key = f"versions/{number}"
            versions = {}
            for generation in range(2):
                body = f"{key} generation {generation}".encode()
                reply = s3.put_object(Bucket=VERSION_BUCKET, Key=key, Body=body)
                version_id = reply.get("VersionId")
                require(version_id and version_id != "null" and version_id not in versions,
                        f"{key}: PUT did not publish a distinct version ID")
                versions[version_id] = hashlib.sha256(body).hexdigest()
            marker = None
            latest = version_id
            if number == 0:
                reply = s3.delete_object(Bucket=VERSION_BUCKET, Key=key)
                marker = reply.get("VersionId")
                require(reply.get("DeleteMarker") is True and marker and marker not in versions,
                        f"{key}: DELETE did not publish a delete marker")
                latest = marker
            history[key] = {"versions": versions, "marker": marker, "latest": latest}
    return history


def verify_history(cluster, nodes, history, label):
    expected = set()
    for key, entry in history.items():
        expected.update((key, version, version == entry["latest"], False) for version in entry["versions"])
        if entry["marker"]:
            expected.add((key, entry["marker"], True, True))
    for node in nodes:
        with cluster.s3(node) as s3:
            pages = paginated(s3, "list_object_versions", VERSION_BUCKET, len(expected) + 1)
            observed = [
                (item["Key"], item["VersionId"], item["IsLatest"], deleted)
                for page in pages
                for category, deleted in (("Versions", False), ("DeleteMarkers", True))
                for item in page.get(category, [])
            ]
            require(len(observed) == len(expected) and set(observed) == expected,
                    f"node{node} {label}: version pages contain missing, phantom, repeated or reordered latest entries")
            for key, entry in history.items():
                for version, digest in entry["versions"].items():
                    body = s3.get_object(Bucket=VERSION_BUCKET, Key=key, VersionId=version)["Body"]
                    try:
                        require(hashlib.sha256(body.read()).hexdigest() == digest,
                                f"node{node} {label}: version {version} of {key} is corrupt")
                    finally:
                        body.close()
                if entry["marker"]:
                    try:
                        s3.head_object(Bucket=VERSION_BUCKET, Key=key)
                    except ClientError as error:
                        require(error.response["ResponseMetadata"]["HTTPStatusCode"] == 404,
                                f"node{node} {label}: delete marker returned the wrong status")
                    else:
                        raise AssertionError(f"node{node} {label}: latest delete marker resurrected {key}")
    write_json(cluster.evidence / f"{label}-versions.json", history)


def storage_backend(document):
    """Return erasure backend fields from an enveloped or bare storageinfo payload."""
    require(isinstance(document, dict), "storageinfo response is not an object")
    payload = document["info"] if isinstance(document.get("info"), dict) else document
    backend = payload.get("backend")
    require(isinstance(backend, dict), "storageinfo response has no backend")
    return backend


def geometry(cluster, nodes, profiles, label, volumes):
    pool_count = len(profiles)
    observations = {}
    for node in nodes:
        document = cluster.admin_ok(node, "GET", "/pools/maintenance/status")
        observed = [
            (pool["setCount"], pool["drivesPerSet"], pool["parityDrives"], pool["endpointCount"])
            for pool in document["activePools"]
        ]
        expected = [(1, profile.width, profile.parity, profile.width) for profile in profiles]
        require(document["activePoolCount"] == pool_count and observed == expected,
                f"node{node} {label} observed {observed!r}, expected {expected!r}")
        require(document.get("activeVolumes") == volumes.split(),
                f"node{node} {label} active volume order does not match the candidate")
        backend = storage_backend(cluster.admin_ok(node, "GET", "/storageinfo"))
        parities = backend.get("StandardSCParities")
        if parities is None:
            parities = [backend.get("StandardSCParity")] * pool_count
        require(backend.get("DrivesPerSet") == [profile.width for profile in profiles]
                and parities == [profile.parity for profile in profiles],
                f"node{node} {label} storageinfo disagrees with width or standard EC")
        observations[node] = {"maintenance": document, "backend": backend}
    write_json(cluster.evidence / f"{label}-admin.json", observations)
    return {node: value["maintenance"] for node, value in observations.items()}


def cutover_covered(samples, begin, end):
    """True when a successful call overlaps cutover or consecutive calls bracket it.

    A fast reload can finish between two calls. That gap is still coverage when
    both calls succeeded and the later call started after the window opened.
    """
    if not samples or begin > end:
        return False
    for low, high in samples:
        if low < end and high > begin:
            return True
    for (_, high), (next_low, _) in zip(samples, samples[1:]):
        if high <= end and next_low >= begin:
            return True
    return False


@contextmanager
def live_io(cluster, nodes, known_key, digest):
    stop = threading.Event()
    ready = [threading.Event() for _ in nodes]

    def exercise(node, sampled):
        recorded = []
        with cluster.s3(node) as s3:
            while not stop.is_set():
                begin = time.monotonic()
                body = s3.get_object(Bucket=BUCKET, Key=known_key)["Body"]
                try:
                    require(hashlib.sha256(body.read()).hexdigest() == digest, f"node{node} live GET corruption")
                finally:
                    body.close()
                key = f"live/node{node}"
                payload = f"node{node} live mutation".encode()
                s3.put_object(Bucket=BUCKET, Key=key, Body=payload)
                recorded.append((begin, time.monotonic()))
                sampled.set()
        return recorded

    window = {}
    with ThreadPoolExecutor(max_workers=len(nodes)) as workers:
        tasks = {node: workers.submit(exercise, node, signal) for node, signal in zip(nodes, ready, strict=True)}
        try:
            require(all(signal.wait(10) for signal in ready), "Live IO failed to establish before hot reload")
            yield window
        finally:
            stop.set()
            observed = {node: task.result() for node, task in tasks.items()}
            write_json(cluster.evidence / "hot-traffic.json", {"cutover": window, "nodes": observed})
    require("begin" in window and "end" in window and all(
        cutover_covered(samples, window["begin"], window["end"]) for samples in observed.values()
    ), "Hot cutover is outside the successful GET/PUT samples on at least one old node")


def hot_apply(cluster, coordinator, mode, candidate, prepare, traffic=None):
    entered = cluster.admin_ok(coordinator, "POST", "/pools/maintenance/enter", {"mode": mode})
    require(entered.get("active") is True and entered.get("configLocked") is True,
            f"{mode}: maintenance lease did not lock active config")
    request = {"mode": mode}
    if candidate is not None:
        request["volumesSpec"] = candidate
    try:
        prepare()
        checked = cluster.admin_ok(coordinator, "POST", "/pools/config/check", request)
        write_json(cluster.evidence / f"{mode}-config-check.json", checked)
        require(checked.get("valid") is True and checked.get("canExitMaintenance") is True,
                f"{mode}: candidate config rejected: {checked}")

        def preflight():
            report = cluster.admin_ok(coordinator, "POST", "/pools/preflight", request)
            write_json(cluster.evidence / f"{mode}-preflight.json", report)
            return report.get("readyForHotReload") is True

        wait_for(f"{mode} hot preflight", preflight)
        if traffic is not None:
            traffic["begin"] = time.monotonic()
        result = cluster.admin_ok(coordinator, "POST", "/pools/maintenance/exit", {**request, "apply": True})
        if traffic is not None:
            traffic["end"] = time.monotonic()
        write_json(cluster.evidence / f"{mode}-apply.json", result)
        require(result.get("reloaded") is True and result.get("zeroDowntime") is True
                and result["newGeneration"] > result["previousGeneration"],
                f"{mode}: API did not report a fresh hot commit: {result}")
        return result
    except Exception:
        cluster.admin(coordinator, "POST", "/pools/maintenance/exit", {"mode": mode, "apply": False})
        raise


def collect_disk_evidence(cluster, pools, corpus, label, inspector):
    roots = cluster.disk_roots(pools)
    formats = capture_pools(roots)
    for info, (_, profile) in zip(formats, pools, strict=True):
        require(info["setCount"] == 1 and info["drivesPerSet"] == profile.width,
                f"{label}: physical format width differs from release profile")
    parities = {profile.parity for _, profile in pools}
    require(len(parities) == 1, "A positive fixture must declare one compatible STANDARD parity")
    parity = next(iter(parities))
    objects = {
        key: capture_object(
            roots, BUCKET, key, formats=formats, require_external=True,
            inspector=inspector, parity=parity if inspector is not None else None,
        )
        for key in corpus if key.startswith(("before/", "after/"))
    }
    write_json(cluster.evidence / f"{label}-disks.json", {"formats": formats, "objects": objects})
    return formats, objects


def topology_signature(formats):
    return [{field: info[field] for field in ("backend", "distributionAlgorithm", "sets")} for info in formats]


def live_corpus(nodes):
    return {
        f"live/node{node}": hashlib.sha256(f"node{node} live mutation".encode()).hexdigest()
        for node in nodes
    }


def restart_from_boot(cluster, nodes, profiles, volumes, explicit_parity, before):
    count = len(profiles)
    snapshot = cluster.require_boot(nodes, volumes, profiles, explicit_parity)
    cluster.stop(nodes)
    cluster.start(nodes)
    cluster.wait_ready(nodes)
    after = cluster.processes(nodes)
    require(all(before[node] != after[node] for node in nodes), "Restart did not replace all processes")
    require(cluster.config_state(nodes) == snapshot, "Boot configuration changed during restart")
    geometry(cluster, nodes, profiles, f"restart-{count}-pools", volumes)
    write_json(cluster.evidence / f"restart-{count}-processes.json", {"before": before, "after": after})


def drain(cluster, coordinator):
    path = "/pools/decommission?pool=0&by-id=true"
    status, result = cluster.admin(coordinator, "POST", path)
    write_json(cluster.evidence / "decommission-start.json", {"status": status, "response": result})
    require(status in (200, 202), f"Opening decommission failed: HTTP {status}: {result}")

    def completed():
        document = cluster.admin_ok(coordinator, "GET", "/decommission/status")
        write_json(cluster.evidence / "decommission-status.json", document)
        return decommission_complete(document, 0)

    wait_for("real decommission to complete with positive movement", completed, DECOMMISSION_TIMEOUT)


def verify_2x2_quorum(cluster, initial, history):
    # This is the only active pool, so routing cannot substitute a healthy set.
    survivor, failed = initial
    key = "versions/1"
    version, digest = next(iter(history[key]["versions"].items()))
    rejected_key = "one-node-down/unacknowledged"
    cluster.stop((failed,))
    try:
        with cluster.s3(survivor) as s3:
            body = s3.get_object(Bucket=VERSION_BUCKET, Key=key, VersionId=version)["Body"]
            try:
                require(hashlib.sha256(body.read()).hexdigest() == digest,
                        "2x2: committed version was corrupted when one node was down")
            finally:
                body.close()
            try:
                s3.put_object(Bucket=BUCKET, Key=rejected_key, Body=b"below quorum")
            except ClientError as error:
                detail = error.response["Error"]
                require(re.search(r"quorum|service.?unavailable", f"{detail['Code']} {detail.get('Message', '')}", re.I),
                        f"2x2: unexpected failure below write quorum: {detail}")
                outcome = detail["Code"]
            except ReadTimeoutError:
                outcome = "client-timeout"
            else:
                raise AssertionError("2x2: PUT was acknowledged below write quorum")
    finally:
        cluster.start((failed,))
        cluster.wait_ready(initial)
    with cluster.s3(survivor) as s3:
        try:
            s3.head_object(Bucket=BUCKET, Key=rejected_key)
        except ClientError as error:
            require(error.response["ResponseMetadata"]["HTTPStatusCode"] == 404,
                    "2x2: rejected PUT remained indeterminate after recovery")
        else:
            raise AssertionError("2x2: rejected PUT became visible after recovery")
    write_json(cluster.evidence / "node-outage-quorum.json", {"read": "verified-version", "write": outcome})


def positive_trial(cluster, profile, mode, inspector):
    addition = ADDITIONS[profile]
    initial = tuple(range(1, profile.nodes + 1))
    joining = tuple(range(profile.nodes + 1, profile.nodes + addition.nodes + 1))
    nodes = initial + joining
    source_pools = ((1, profile),)
    survivor_pools = ((joining[0], addition),)
    expanded_pools = source_pools + survivor_pools
    source_volumes = profile.pool(0)
    survivor_volumes = addition.volumes(joining[0])
    target_volumes = f"{source_volumes} {survivor_volumes}"
    parity = profile.parity if profile.parity != default_standard_parity(profile.width) else None

    cluster.stage(initial, source_volumes, parity=parity)
    cluster.start_new(initial)
    cluster.wait_ready(initial)
    with cluster.s3(1) as s3:
        s3.create_bucket(Bucket=BUCKET)
    corpus = put_fixtures(cluster, 1, "before", 4)
    history = seed_history(cluster, 1)
    verify_objects(cluster, initial, corpus)
    verify_history(cluster, initial, history, "initial")
    geometry(cluster, initial, (profile,), "initial", source_volumes)
    if profile == Profile(2, 2, 2):
        verify_2x2_quorum(cluster, initial, history)
    if profile == Profile(3, 2, 3):
        cluster.stop(initial[-1:])
        verify_objects(cluster, initial[:-1], corpus)
        corpus.update(put_fixtures(cluster, 1, "one-node-down", 2))
        verify_objects(cluster, initial[:-1], corpus)
        cluster.start(initial[-1:])
        cluster.wait_ready(initial)
    before_disk, _ = collect_disk_evidence(cluster, source_pools, corpus, "initial", inspector)
    before = cluster.processes(initial)
    write_json(cluster.evidence / "initial-boot.json", cluster.require_boot(initial, source_volumes, (profile,), parity))

    if mode.startswith("hot"):
        def prepare():
            cluster.stage(joining, target_volumes, parity=parity)
            cluster.stage(initial, target_volumes, parity=parity)
            cluster.start_new(joining)

        with live_io(cluster, initial, "before/00", corpus["before/00"]) as traffic:
            if mode == "hot-console":
                def prepare_console_joiners():
                    prepare()
                    wait_for(
                        "new pool disk formats before Console preflight",
                        lambda: all((root / ".rustfs.sys/format.json").is_file()
                                    for _, root in cluster.disk_roots(survivor_pools)[0]),
                    )

                result = apply_via_console(
                    cluster.endpoint(1, 9001), cluster.credentials.access_key, cluster.secret,
                    target_volumes, prepare_console_joiners,
                )
                traffic["begin"] = result["cutoverStartedMonotonic"]
                traffic["end"] = result["cutoverFinishedMonotonic"]
                write_json(cluster.evidence / "console-expand-apply.json", result)
                require(result.get("zeroDowntime") is True and result["newGeneration"] > result["previousGeneration"],
                        "Console receipt did not prove a new zero-downtime generation")
            else:
                result = hot_apply(cluster, 1, "expand", None, prepare, traffic)
        require(result.get("previousPoolCount") == 1 and result.get("newPoolCount") == 2,
                "Hot expansion succeeded with an incorrect pool delta")
    else:
        cluster.stop(initial)
        cluster.stage(nodes, target_volumes, parity=parity)
        cluster.start(initial)
        cluster.start_new(joining)
        with cluster.s3(1) as s3:
            cluster.wait_ready(nodes)
            for node in initial:
                s3.put_object(Bucket=BUCKET, Key=f"live/node{node}", Body=f"node{node} live mutation".encode())
    cluster.wait_ready(nodes)
    after = cluster.processes(nodes)
    require(all((before[node] == after[node]) == mode.startswith("hot") for node in initial),
            f"Observed process identities do not prove {mode} expansion")
    write_json(cluster.evidence / "expansion-processes.json", {"before": before, "after": after})
    corpus.update(live_corpus(initial))
    corpus.update(put_fixtures(cluster, joining[0], "after", 12))
    verify_objects(cluster, nodes, corpus)
    verify_history(cluster, nodes, history, "expanded")
    geometry(cluster, nodes, (profile, addition), "expanded", target_volumes)
    expanded_disk, _ = collect_disk_evidence(
        cluster, expanded_pools, corpus, "expanded", inspector
    )
    require(before_disk[0] == expanded_disk[0], "Expansion changed existing pool format or disk IDs")
    probe_new_pool_placement(cluster, joining[0], expanded_pools, 1)

    write_json(cluster.evidence / "expanded-boot.json", cluster.config_state(nodes))
    expansion_error = None
    try:
        restart_from_boot(cluster, nodes, (profile, addition), target_volumes, parity, after)
        verify_objects(cluster, nodes, corpus)
        verify_history(cluster, nodes, history, "expanded-restarted")
        reloaded, _ = collect_disk_evidence(cluster, expanded_pools, corpus, "expanded-restarted", inspector)
        require(reloaded == expanded_disk, "Expanded on-disk format changed after restart")
    except AssertionError as error:
        expansion_error = str(error)
        write_json(cluster.evidence / "expanded-restart-failure.json", {"failure": expansion_error})
        require(all(cluster.ready(node) for node in nodes),
                f"{expansion_error}; expanded cluster is unavailable for decommission")

    # Reuse this branch's real expansion. Keep the persistence failure even if retirement succeeds.
    drain(cluster, joining[0])
    verify_objects(cluster, joining, corpus)
    verify_history(cluster, joining, history, "drained")
    moved, moved_objects = collect_disk_evidence(cluster, expanded_pools, corpus, "drained", inspector)
    require(moved == expanded_disk, "Drain changed active format or disk identities")
    require(all(row["poolIndex"] == 1 for row in moved_objects.values()), "Drain left fixture data on the old pool")

    survivor_before = cluster.processes(joining)
    if mode.startswith("hot"):
        def stage_retirement():
            cluster.stage(joining, survivor_volumes, parity=parity)

        result = hot_apply(cluster, joining[0], "decommission", None, stage_retirement)
        require(result.get("previousPoolCount") == 2 and result.get("newPoolCount") == 1,
                "Hot retirement committed an incorrect pool delta")
        require(cluster.processes(joining) == survivor_before, "Hot retirement restarted a surviving node")
        cluster.stop(initial)
    else:
        cluster.stop(nodes)
        cluster.stage(joining, survivor_volumes, parity=parity)
        cluster.start(joining)
    cluster.wait_ready(joining)
    geometry(cluster, joining, (addition,), "retired", survivor_volumes)
    verify_objects(cluster, joining, corpus)
    verify_history(cluster, joining, history, "retired")
    retired_disk, _ = collect_disk_evidence(cluster, survivor_pools, corpus, "retired", inspector)
    require(retired_disk[0] == (expanded_disk[1] | {"poolIndex": 0}), "Retirement rewrote the surviving format")
    require(all(not cluster.state(node)["Running"] for node in initial), "Removed pool services are still running")
    write_json(cluster.evidence / "retired-boot.json", cluster.config_state(joining))
    restart_from_boot(cluster, joining, (addition,), survivor_volumes, parity, cluster.processes(joining))
    verify_objects(cluster, joining, corpus)
    verify_history(cluster, joining, history, "retired-restarted")
    require(expansion_error is None, expansion_error)
    return {
        "expanded": topology_signature(expanded_disk),
        "retired": topology_signature(retired_disk),
        "objects": corpus,
        "versionContents": {
            key: {
                "sha256": sorted(entry["versions"].values()),
                "hasDeleteMarker": entry["marker"] is not None,
            }
            for key, entry in history.items()
        },
    }


def diagnostic_messages(document):
    if isinstance(document, str):
        return document
    if not isinstance(document, dict):
        return ""
    messages = [document[field] for field in ("message", "Message", "error") if isinstance(document.get(field), str)]
    errors = document.get("errors")
    if isinstance(errors, list):
        messages.extend(error for error in errors if isinstance(error, str))
    for field in ("configCheck", "diff"):
        if field in document:
            messages.append(diagnostic_messages(document[field]))
    if isinstance(document.get("nodes"), list):
        messages.extend(diagnostic_messages(node) for node in document["nodes"])
    return "\n".join(messages)


def begin_negative(cluster, mismatch, mode):
    profile, addition = NEGATIVE_EXPANSIONS[mismatch]
    start = tuple(range(1, profile.nodes + 1))
    joining = cluster.nodes[profile.nodes:]
    initial_volumes = "/data/rustfs1" if profile.width == 1 else profile.pool(0)
    original_parity = None if profile.width == 1 else profile.parity
    cluster.stage(start, initial_volumes, parity=original_parity)
    cluster.start_new(start)
    cluster.wait_ready(start)
    with cluster.s3(1) as s3:
        s3.create_bucket(Bucket=BUCKET)
    fixtures = put_fixtures(cluster, 1, "before", 4)
    verify_objects(cluster, start, fixtures)
    if profile.width > 1:
        geometry(cluster, start, (profile,), "before-reject", initial_volumes)
    baseline = cluster.config_state(start)
    baseline_format = capture_pools(cluster.disk_roots(((1, profile),)))
    before = cluster.processes(start)
    if addition is None:
        candidate = "/data/rustfs{1...4}"
        new_parity = 2
    else:
        candidate = f"{profile.pool(0)} {addition.volumes(joining[0])}"
        new_parity = addition.parity
    write_json(cluster.evidence / "negative-candidate.json", {
        "volumes": candidate, "existing": vars(profile), "joining": vars(addition) if addition else None,
    })
    parity_case = "parity" in mismatch
    diagnostic = PARITY_REJECTION if parity_case else GEOMETRY_REJECTION
    if mode == "cold":
        cluster.stop(start)
        cluster.stage(start, candidate, parity=new_parity if not joining else original_parity)
        cluster.stage(joining, candidate, parity=new_parity)
        cluster.start(start)
        cluster.start_new(joining)
        startup_rejected(cluster, f"cold {mismatch} mismatch", start + joining, diagnostic)
        require(capture_pools(cluster.disk_roots(((1, profile),))) == baseline_format,
                f"Rejected cold {mismatch} changed the original format")
        cluster.stage(start, initial_volumes, parity=original_parity)
        cluster.start(start)
        cluster.wait_ready(start)
        require(cluster.config_state(start) == baseline, "Restoring the rejected config did not recover the original boot source")
        verify_objects(cluster, start, fixtures)
        return
    original_runtime = cluster.admin_ok(1, "GET", "/pools/maintenance/status")
    entered = cluster.admin_ok(1, "POST", "/pools/maintenance/enter", {"mode": "expand"})
    require(entered.get("active") is True and entered.get("configLocked") is True, "Missing maintenance lock")
    try:
        cluster.stage(joining, candidate, parity=new_parity)
        cluster.start_new(joining)
        request = {"mode": "expand", "volumesSpec": candidate}
        receipts = {}
        for name, path in (("configCheck", "/pools/config/check"), ("preflight", "/pools/preflight")):
            def observation():
                code, reply = cluster.admin(1, "POST", path, request)
                receipts[name] = {"http": code, "body": reply}
                return (
                    not parity_case or diagnostic.search(diagnostic_messages(reply))
                    or isinstance(reply, dict) and reply.get("readyForHotReload") is True
                )

            if parity_case and name == "preflight":
                wait_for("joining-pool parity observation", observation)
            else:
                observation()
        code, reply = cluster.admin(1, "POST", "/pools/maintenance/exit", request | {"apply": True})
        receipts["apply"] = {"http": code, "body": reply}
        write_json(cluster.evidence / "negative-replies.json", receipts)
        require(400 <= code < 500, f"Hot mismatch was accepted or failed ambiguously: {receipts['apply']}")
        require(any(diagnostic.search(diagnostic_messages(receipt["body"])) for receipt in receipts.values()),
                f"Hot {mismatch} mismatch lacks a geometry-specific rejection")
    finally:
        cluster.admin(1, "POST", "/pools/maintenance/exit", {"mode": "expand", "apply": False})
    require(cluster.processes(start) == before, "Rejected hot reload restarted the existing process")
    final_runtime = cluster.admin_ok(1, "GET", "/pools/maintenance/status")
    require(final_runtime["topologyGeneration"] == original_runtime["topologyGeneration"]
            and final_runtime["activeVolumes"] == original_runtime["activeVolumes"]
            and final_runtime["active"] is False and final_runtime.get("pendingCommit") is None,
            "Rejected hot reload advanced or left a pending runtime topology")
    require(cluster.config_state(start) == baseline, "Rejected hot reload altered the existing boot config")
    require(capture_pools(cluster.disk_roots(((1, profile),))) == baseline_format,
            "Rejected hot reload changed the original format")
    verify_objects(cluster, start, fixtures)
    if profile.width > 1:
        geometry(cluster, start, (profile,), "after-reject", initial_volumes)


def startup_trial(cluster, profile, inspector):
    nodes = cluster.nodes
    parity = profile.parity if profile.parity != default_standard_parity(profile.width) else None
    volumes = profile.startup()
    cluster.stage(nodes, volumes, parity=parity)
    cluster.start_new(nodes)
    cluster.wait_ready(nodes)
    if profile.width > 1:
        geometry(cluster, nodes, (profile,), "startup", volumes)
    with cluster.s3(nodes[0]) as s3:
        s3.create_bucket(Bucket=BUCKET)
    corpus = put_fixtures(cluster, nodes[0], "before", 4)
    verify_objects(cluster, nodes, corpus)
    formats, objects = collect_disk_evidence(cluster, ((1, profile),), corpus, "startup", inspector)
    require(len(objects) == len(corpus), "Startup fixture disk evidence is incomplete")
    return {"formats": topology_signature(formats), "objects": corpus}


def run_gate(binary, image, evidence, profiles, inspector):
    cases = {}

    def record(label, action):
        try:
            cases[label] = {"pass": True, "evidence": action()}
        except Exception as error:
            cases[label] = {"pass": False, "error": str(error), "errorType": type(error).__name__}
        print(f"{label}: {'PASS' if cases[label]['pass'] else cases[label]['error']}", flush=True)

    for label, volumes, width, parity, diagnostic in INVALID_STARTUP_OVERRIDES:
        def configured_negative_start():
            with fixture(binary, image, evidence, label, (1,)) as cluster:
                cluster.stage((1,), volumes, width, parity)
                cluster.start_new((1,))
                startup_rejected(cluster, label, (1,), diagnostic)

        record(label, configured_negative_start)

    for profile in profiles:
        label = f"{profile.name}-startup"

        def positive_start():
            with fixture(binary, image, evidence, label, range(1, profile.nodes + 1)) as cluster:
                return startup_trial(cluster, profile, inspector)

        record(label, positive_start)

        if profile not in ADDITIONS:
            continue
        for mode in modes_for(profile):
            label = f"{profile.name}-{mode}"

            def expansion():
                with fixture(
                    binary, image, evidence, label, range(1, profile.nodes + ADDITIONS[profile].nodes + 1),
                    console=(mode == "hot-console"),
                ) as cluster:
                    return positive_trial(cluster, profile, mode, inspector)

            record(label, expansion)

        cold = cases[f"{profile.name}-cold"]
        hot = [cases[f"{profile.name}-{mode}"] for mode in modes_for(profile) if mode.startswith("hot")]
        record(
            f"{profile.name}-equivalence",
            lambda: require(cold["pass"] and all(row["pass"] and row["evidence"] == cold["evidence"] for row in hot),
                            "Complete hot and cold observations differ or are unavailable"),
        )

    for mismatch, (existing, joining) in NEGATIVE_EXPANSIONS.items():
        nodes = range(1, 1 + existing.nodes + (joining.nodes if joining else 0))
        for mode in ("hot", "cold"):
            label = f"reject-{mismatch}-{mode}"

            def expansion_rejection():
                with fixture(binary, image, evidence, label, nodes) as cluster:
                    begin_negative(cluster, mismatch, mode)

            record(label, expansion_rejection)

    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-manifest", required=True, type=Path)
    parser.add_argument("--evidence-dir", required=True, type=Path)
    parser.add_argument("--profile", action="append", choices=[profile.name for profile in PROFILES])
    parser.add_argument("--inspector", type=Path, help="Candidate-built heal_meta_inspect executable")
    args = parser.parse_args()
    args.evidence_dir.mkdir(parents=True)
    evidence = args.evidence_dir.resolve()
    result = {"schema": 1, "pass": False, "qualifiesCandidate": False, "cases": {},
              "storage": "independent ext4 loop devices on one Linux host", "parityPolicyCommit": admission_policy_commit}
    try:
        candidate = json.loads(args.candidate_manifest.read_text(encoding="utf-8"))
        digest, source = candidate["package_sha256"], candidate["source_sha"]
        require(re.fullmatch(r"[0-9a-f]{64}", digest), "Candidate package SHA-256 is invalid")
        require(re.fullmatch(r"[0-9a-f]{40}", source), "Candidate RustFS source SHA is invalid")
        result["candidate"] = {"packageSha256": digest, "sourceSha": source}
        result["harnessSha"] = run("git", "rev-parse", "HEAD", cwd=Path(__file__).resolve().parents[2])
        with tempfile.TemporaryDirectory(prefix="rustfs-package-") as directory:
            root = Path(directory)
            package = root / "rustfs.deb"
            run("curl", "--fail", "--silent", "--show-error", "--location",
                "--proto", "=https", "--proto-redir", "=https", "--max-time", "300",
                "--output", str(package), "--", candidate["package_url"])
            require(sha256(package) == digest, "Downloaded RustFS package SHA-256 does not match the candidate")
            run("dpkg-deb", "--extract", str(package), str(root / "package"))
            binary = root / "package/usr/bin/rustfs"
            require(binary.is_file() and not binary.is_symlink() and os.access(binary, os.X_OK),
                    "Candidate package does not contain an executable RustFS binary")
            result["candidate"]["binarySha256"] = sha256(binary)
            run("docker", "pull", BASE_IMAGE)
            image = run("docker", "image", "inspect", "--format", "{{.Id}}", BASE_IMAGE)
            require(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "Base image ID is invalid")
            result["image"] = image
            version = run(
                "docker", "run", "--rm", "--pull=never",
                "--mount", f"type=bind,source={binary},target=/opt/rustfs,readonly",
                "--entrypoint", "/opt/rustfs", image, "--version",
            )
            (evidence / "candidate-version.txt").write_text(version + "\n", encoding="utf-8")
            embedded = re.search(r"^git commit\s*:\s*([0-9a-f]{40})\s*$", version, re.MULTILINE)
            require(embedded is not None and embedded[1] == source,
                    "RustFS executable embedded commit does not match the candidate source")
            if args.inspector is not None:
                result["inspectorSha256"] = sha256(args.inspector)
            profiles = tuple(profile for profile in PROFILES if not args.profile or profile.name in args.profile)
            result["cases"] = run_gate(binary, image, evidence, profiles, args.inspector)
            result["requiredCases"] = sorted(expected_cases(profiles))
            result["completeMatrix"] = profiles == PROFILES
            result["pass"] = gate_passes(result["cases"], profiles)
            result["qualifiesCandidate"] = result["pass"] and result["completeMatrix"] and args.inspector is not None
    except Exception as error:
        result["error"] = str(error)
        print(error, flush=True)
    finally:
        write_json(evidence / "result.json", result)
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
