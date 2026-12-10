"""Replay TierAdd recovery from stopped source media supplied by an isolated lab."""

from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time
from uuid import UUID

from . import expansion_gate as pool
from .expansion_mounts import DRIVE_BYTES
from .upgrade_integrity import Ledger, Object, Version, payload

STATES = ("prepared", "committed")
INTENT_SCHEMA = "rustfs-tier-mutation-intent-v1"
CONFIG_KEY = "config/tier-config.bin"
SOURCE_PROFILE = pool.PoolSpec(4, 4, 4)
WARM_NODE = 5
SOURCE_NODES = tuple(SOURCE_PROFILE.node_drives())
ALL_NODES = SOURCE_NODES + (WARM_NODE,)
CONTROL_BUCKET = "upgrade-tier-transaction"
CONTROL_KEY = "control/history"
MAX_CAPTURE_WINDOW_NS = 16 * 60 * 1_000_000_000
MAX_METADATA_SIZE = 1024 * 1024
PEER_RETENTION_SKEW_NS = 5 * 60 * 1_000_000_000
ETAG = re.compile(r"[0-9a-f]{32}")


def canonical_json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def payload_etag(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def read_intent(path, state):
    pool.require(path.is_file() and path.stat().st_size <= 64 * 1024, "Expected a small exported mutation intent")
    return decode_intent(path.read_bytes(), state)


def decode_intent(data, state):
    pool.require(len(data) <= 64 * 1024, "Expected a small exported mutation intent")
    document = json.loads(data)
    intent = document["intent"]
    pool.require(
        document["schema"] == INTENT_SCHEMA and data == canonical_json(document)
        and document["content_sha256"] == hashlib.sha256(canonical_json(intent)).hexdigest(),
        "Mutation intent must be the original checksummed on-disk object payload",
    )
    pool.require(
        intent["kind"] == "add" and intent["state"] == state
        and type(intent["revision"]) is int and intent["revision"] > 0
        and type(intent["expires_at_unix_nanos"]) is int and intent["expires_at_unix_nanos"] > 0,
        f"Expected a {state} TierAdd record",
    )
    digest = intent["candidate_digest"]
    pool.require(
        len(digest) == 32 and all(type(byte) is int and 0 <= byte <= 255 for byte in digest) and any(digest),
        "Mutation candidate digest must be a nonzero 32-byte value",
    )
    changed = intent["affected_targets"]
    pool.require(len(changed) == 1 and changed[0].get("new_backend_identity"), "Expected exactly one TierAdd destination")
    return document, payload_etag(data)


def require_interrupted_client(receipt, state, mutation, captured_at):
    in_flight = {"received": False, "connectionOpen": True}
    sent = receipt.get("sentAtUnixNs")
    pool.require(
        receipt.get("state") == state and receipt.get("observedOnMedia", {}).get("mutationId") == mutation.hex
        and receipt.get("cutAtUnixNs") == captured_at and type(sent) is int and 0 < sent <= captured_at
        and receipt.get("clientBeforeStop") == in_flight and receipt.get("clientAfterStop") == in_flight
        and receipt.get("clientAfterKill") == {"received": False, "connectionOpen": False},
        "Tier intent capture must prove the original client was interrupted before acknowledging the mutation",
    )


@dataclass(frozen=True)
class TierCapture:
    path: Path
    mutation: UUID
    expires_at: int
    tier_name: str
    config_etag: str
    coordinator_etag: str
    peer_etag: str
    terminal_peer_etag: str
    versions: tuple[str, str]

    @classmethod
    def load(cls, path, state, expected_source):
        manifest = json.loads((path / "capture.json").read_text(encoding="utf-8"))
        pool.require(
            manifest["schema"] == 1 and manifest["observedBinaries"] == dict.fromkeys(map(str, ALL_NODES), expected_source),
            "Capture must record the pinned source process digest on every source and warm node",
        )
        coordinator, coordinator_etag = read_intent(path / "coordinator.json", state)
        peer, peer_etag = read_intent(path / "peer.json", state)
        left, right = coordinator["intent"], peer["intent"]
        pool.require(
            {key: value for key, value in left.items() if key != "revision"}
            == {key: value for key, value in right.items() if key != "revision"},
            "Coordinator and peer records describe different mutations",
        )
        mutation = UUID(left["mutation_id"])
        pool.require(mutation.int != 0, "Capture has a nil mutation ID")
        captured_at = manifest["capturedAtUnixNs"]
        expires_at = left["expires_at_unix_nanos"]
        pool.require(
            type(captured_at) is int and 0 < captured_at <= time.time_ns()
            and 0 < expires_at - captured_at <= MAX_CAPTURE_WINDOW_NS,
            "Capture missed the original transaction window",
        )
        require_interrupted_client(manifest.get("interruption", {}), state, mutation, captured_at)
        old_config = left.get("old_config_etag")
        pool.require(isinstance(old_config, str) and ETAG.fullmatch(old_config), "Capture requires a persisted old config generation")
        config = old_config
        if state == "prepared":
            pool.require("committed_config_etag" not in left, "Prepared record carries a committed config ETag")
            terminal = {**right, "revision": right["revision"] + 1, "state": "aborted"}
            terminal_peer_etag = payload_etag(canonical_json({
                **peer, "content_sha256": hashlib.sha256(canonical_json(terminal)).hexdigest(), "intent": terminal,
            }))
        else:
            config = left.get("committed_config_etag")
            pool.require(isinstance(config, str) and ETAG.fullmatch(config) and config != old_config,
                         "Committed record has no new config generation")
            terminal_peer_etag = peer_etag
        versions = tuple(manifest["controlVersions"])
        pool.require(len(versions) == 2 and len(set(versions)) == 2 and all(
            str(UUID(version)) == version and UUID(version).int for version in versions
        ), "Capture needs exact, distinct non-null historical and current control version IDs")
        return cls(path, mutation, expires_at, left["affected_targets"][0]["tier_name"], config,
                   coordinator_etag, peer_etag, terminal_peer_etag, versions)

    def ledger(self):
        historical, current = self.versions
        history_body, current_body = control_payloads()
        versions = [
            Version(CONTROL_KEY, historical, False, Object.from_bytes(history_body)),
            Version(CONTROL_KEY, current, True, Object.from_bytes(current_body)),
        ]
        return Ledger(versions={CONTROL_BUCKET: versions}, versioning={CONTROL_BUCKET: "Enabled"})

    def object_keys(self):
        key = self.mutation.hex
        suffix = f"{key[:2]}/{key[2:4]}/{key}.json"
        return {
            "config": CONFIG_KEY,
            "coordinator": f"tier/mutation-intents/coordinators/{suffix}",
            "peer": f"tier/mutation-intents/records/{suffix}",
        }


def control_payloads():
    return payload("tier-intent-history", 65537), payload("tier-intent-current", 65539)


def copy_capture(source, destination):
    source = source.resolve(strict=True)
    pool.require(source.is_dir(), "Capture drive must be a directory from a stopped fixture")
    remaining = DRIVE_BYTES
    for folder, directories, files in os.walk(source, followlinks=False):
        parent = Path(folder)
        target = destination / parent.relative_to(source)
        for name in directories:
            pool.require(stat.S_ISDIR((parent / name).lstat().st_mode), "Capture drive contains a symlink")
            (target / name).mkdir()
        for name in files:
            entry = parent / name
            info = entry.lstat()
            pool.require(stat.S_ISREG(info.st_mode), "Capture drive contains a special file or symlink")
            remaining -= info.st_size
            pool.require(remaining >= 0, "Capture drive exceeds the disposable drive size")
            with entry.open("rb") as old, (target / name).open("xb") as copy:
                shutil.copyfileobj(old, copy)


def stage_capture(cluster, capture):
    for node, drives in cluster.node_drives.items():
        for drive in drives:
            target = cluster.data(node) / f"rustfs{drive}"
            stored = capture.path / target.relative_to(cluster.sandbox)
            pool.require(stored.resolve(strict=True) == stored, "Capture drive path must not contain symlinks")
            copy_capture(stored, target)


def media_etags(cluster, capture, inspector):
    return {name: object_etags(cluster, key, inspector) for name, key in capture.object_keys().items()}


def object_etags(cluster, key, inspector):
    roots, = cluster.disk_roots(((1, SOURCE_PROFILE),))
    observations = {}
    for endpoint, root in roots:
        meta = root / ".rustfs.sys" / key / "xl.meta"
        try:
            with os.fdopen(os.open(meta, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
                info = os.fstat(stream.fileno())
                pool.require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_METADATA_SIZE,
                             "Expected a small regular xl.meta")
                data = stream.read(MAX_METADATA_SIZE + 1)
                pool.require(len(data) == info.st_size, "Configuration metadata changed while it was being read")
        except FileNotFoundError:
            continue
        with tempfile.TemporaryDirectory(prefix="tier-meta-", dir=cluster.sandbox) as directory:
            snapshot = Path(directory) / "xl.meta"
            snapshot.write_bytes(data)
            output = subprocess.check_output([str(inspector), str(snapshot)], stderr=subprocess.PIPE, timeout=10, text=True)
        etags = re.findall(r'^etag: Some\("([a-f0-9]{32})"\)$', output, re.MULTILINE)
        pool.require(len(etags) == 1, "Offline metadata inspector did not return one config or intent ETag")
        observations[endpoint] = etags[0]
    return observations


def matches_etag(observed, expected):
    return Counter(observed.values())[expected] > SOURCE_PROFILE.total_drives // 2


def visible_tier_nodes(cluster, tier_name):
    visible = []
    for node in SOURCE_NODES:
        code, result = cluster.admin(node, "GET", "/tier")
        pool.require(code == 200 and isinstance(result, list), f"node{node}: could not list configured tiers")
        if any(row.get("rustfs", {}).get("name") == tier_name for row in result):
            visible.append(node)
    return visible


def verify_recovery(cluster, capture, inspector, state, timeout, label):
    expected_nodes = list(SOURCE_NODES) if state == "committed" else []

    def recovered():
        result = media_etags(cluster, capture, inspector)
        visible = visible_tier_nodes(cluster, capture.tier_name)
        pool.write_json(cluster.evidence / f"{label}-state.json", {"mediaEtags": result, "visibleTierNodes": visible})
        peer_collected = not result["peer"] and time.time_ns() >= capture.expires_at + PEER_RETENTION_SKEW_NS
        return (matches_etag(result["config"], capture.config_etag) and not result["coordinator"]
                and (peer_collected or matches_etag(result["peer"], capture.terminal_peer_etag))
                and visible == expected_nodes)

    pool.wait_for(f"{state} TierAdd recovery and terminal evidence", recovered, timeout, poll_interval=2)
