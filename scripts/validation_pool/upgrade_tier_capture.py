"""Capture real TierAdd interruption media using only the pinned source binary."""

from argparse import ArgumentParser
from collections import Counter
from contextlib import ExitStack, closing
import http.client
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest

from . import expansion_gate as pool
from . import upgrade_tier_transactions as intents
from .upgrade_expansion import Plan, record_tier_media, verify_binaries
from .upgrade_integrity import Ledger, Version, create_fixture_bucket, put, wait_fixture_write_quorum

COORDINATOR = 1
WRITE_QUORUM = intents.SOURCE_PROFILE.total_drives // 2 + 1
MUTATION_ID = re.compile(r"[a-f0-9]{32}")
TIER_NAME = "UPGRADEINTERRUPTED"
WARM_BUCKET = "upgrade-tier-transaction-warm"
PREFIX = "tier/mutation-intents"


def drive_stamps(paths):
    stamped = {}
    for path in paths:
        try:
            value = path.stat()
        except FileNotFoundError:
            continue
        stamped[path] = (value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
    return stamped


def intent_locations(roots, kind):
    locations = {}
    for root in roots:
        for path in (root / ".rustfs.sys" / PREFIX / kind).glob("*/*/*.json/xl.meta"):
            mutation = path.parent.stem
            if MUTATION_ID.fullmatch(mutation) and path.parent.parent.name == mutation[2:4] and path.parent.parent.parent.name == mutation[:2]:
                locations.setdefault(mutation, []).append(path)
    return locations


def record_keys(mutation):
    suffix = f"{mutation[:2]}/{mutation[2:4]}/{mutation}.json"
    return {"coordinator": f"{PREFIX}/coordinators/{suffix}", "peer": f"{PREFIX}/records/{suffix}"}


def read_pair(reader, roots, mutation, wanted):
    result = {}
    for name, key in record_keys(mutation).items():
        data = subprocess.check_output([str(reader), key, *map(str, roots)], stderr=subprocess.PIPE, timeout=5)
        document, _ = intents.decode_intent(data, wanted)
        pool.require(document["intent"]["mutation_id"].replace("-", "") == mutation, "Intent UUID does not match its path")
        result[name] = data
    return result


def seed_control(cluster, phases):
    with cluster.s3(intents.WARM_NODE) as warm:
        create_fixture_bucket(warm, WARM_BUCKET, phases, node=intents.WARM_NODE)
    versions = []
    with cluster.s3(COORDINATOR) as source:
        create_fixture_bucket(source, intents.CONTROL_BUCKET, phases, node=COORDINATOR)
        source.put_bucket_versioning(Bucket=intents.CONTROL_BUCKET, VersioningConfiguration={"Status": "Enabled"})
        for latest, body in enumerate(intents.control_payloads()):
            reply, expected = put(source, intents.CONTROL_BUCKET, intents.CONTROL_KEY, body)
            versions.append(Version(intents.CONTROL_KEY, reply["VersionId"], bool(latest), expected))
    ledger = Ledger(versions={intents.CONTROL_BUCKET: versions}, versioning={intents.CONTROL_BUCKET: "Enabled"})
    ledger.checkpoint(cluster, intents.SOURCE_NODES, "before-interruption")
    return [version.version_id for version in versions]


def issue_tier_add(cluster, connection, endpoint):
    path = f"{pool.ADMIN}/tier"
    body = intents.canonical_json({"type": "rustfs", "rustfs": {
        "name": TIER_NAME, "endpoint": f"http://node{intents.WARM_NODE}:9000", "bucket": WARM_BUCKET,
        "accessKey": cluster.credentials.access_key, "secretKey": cluster.secret,
    }})
    request = AWSRequest(method="PUT", url=endpoint + path, data=body, headers={"Content-Type": "application/json"})
    S3SigV4Auth(cluster.credentials, "s3", "us-east-1").add_auth(request)
    connection.request(request.method, path, body=body, headers=dict(request.headers) | {"Connection": "close"})


def client_state(connection):
    try:
        sample = connection.sock.recv(64, socket.MSG_PEEK | socket.MSG_DONTWAIT)
    except BlockingIOError:
        return {"received": False, "connectionOpen": True}
    except ConnectionResetError:
        return {"received": False, "connectionOpen": False}
    if not sample:
        return {"received": False, "connectionOpen": False}
    status = re.match(rb"HTTP/1\.[01] (\d{3})[ \r]", sample)
    return {"received": True, "connectionOpen": True, "status": int(status[1]) if status else None}


def no_reply(connection, receipt, stage):
    observed = client_state(connection)
    receipt[stage] = observed
    pool.require(observed == {"received": False, "connectionOpen": True}, "TierAdd client received a reply or its connection closed before the cut")


def wait_stopped(pids, nodes):
    def stopped():
        for node in nodes:
            tasks = tuple(Path(f"/proc/{pids[node]}/task").glob("*/status"))
            try:
                complete = tasks and all(re.search(r"^State:\s+T\b", path.read_text(encoding="utf-8"), re.MULTILINE)
                                         for path in tasks)
            except FileNotFoundError:
                return False
            if not complete:
                return False
        return True

    pool.wait_for("fixture source processes stopped", stopped, timeout=3, poll_interval=0.01)


def monitor_cut(roots, wanted, reader, connection, receipt, timeout, config_paths, baseline):
    attempted = set()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        no_reply(connection, receipt, "lastClientObservation")
        coordinators = intent_locations(roots, "coordinators")
        config = drive_stamps(config_paths)
        changed = sum(baseline.get(path) != stamp for path, stamp in config.items())
        peers = intent_locations(roots, "records")
        receipt["peakCoordinatorDrives"] = max(receipt.get("peakCoordinatorDrives", 0), max(map(len, coordinators.values()), default=0))
        receipt["peakPeerDrives"] = max(receipt.get("peakPeerDrives", 0), max(map(len, peers.values()), default=0))
        receipt["peakChangedConfigDrives"] = max(receipt.get("peakChangedConfigDrives", 0), changed)
        ready = changed >= WRITE_QUORUM if wanted == "committed" else len(config) - changed >= WRITE_QUORUM
        if ready:
            for mutation in coordinators.keys() & peers.keys():
                coordinator = drive_stamps(coordinators[mutation])
                peer = drive_stamps(peers[mutation])
                if len(coordinator) < WRITE_QUORUM or len(peer) < WRITE_QUORUM:
                    continue
                fingerprint = (mutation, frozenset(coordinator.items()), frozenset(peer.items()))
                if fingerprint in attempted:
                    continue
                attempted.add(fingerprint)
                try:
                    read_pair(reader, roots, mutation, wanted)
                except (AssertionError, KeyError, ValueError, subprocess.SubprocessError) as error:
                    receipt["lastIncompleteObservation"] = type(error).__name__
                    continue
                receipt["observedOnMedia"] = {"mutationId": mutation, "coordinatorDrives": len(coordinator),
                                              "peerDrives": len(peer), "changedConfigDrives": changed}
                return mutation
        time.sleep(0.01)
    raise AssertionError(f"Did not observe the source's {wanted} quorum before the capture deadline")


def fault_tier_add(cluster, wanted, reader, roots, timeout, receipt):
    before = cluster.processes(intents.SOURCE_NODES)
    pids = {node: process[0] for node, process in before.items()}
    endpoint = cluster.endpoint(COORDINATOR)
    parsed = urlsplit(endpoint)
    pool.require(parsed.hostname == "127.0.0.1", "TierAdd fault must run against the fixture's published loopback endpoint")
    with ExitStack() as stack:
        handles = {}
        for node, pid in pids.items():
            handles[node] = os.pidfd_open(pid)
            stack.callback(os.close, handles[node])
            container = pool.run("docker", "inspect", "--format", "{{.Id}}", cluster.name(node), timeout=5)
            cgroup = Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8")
            pool.require(re.fullmatch(r"[0-9a-f]{64}", container)
                         and re.search(rf"(?<![0-9a-f]){container}(?![0-9a-f])", cgroup),
                         f"node{node}: host PID does not belong to the inspected fixture container")
        pool.require(before == cluster.processes(intents.SOURCE_NODES), "Source identity changed before the fault was armed")
        connection = stack.enter_context(closing(http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5)))
        paused = set()

        def pause(node):
            if node not in paused:
                signal.pidfd_send_signal(handles[node], signal.SIGSTOP)
                paused.add(node)

        try:
            config_paths = [root / ".rustfs.sys" / intents.CONFIG_KEY / "xl.meta" for root in roots]
            baseline = drive_stamps(config_paths)
            pool.require(len(baseline) >= WRITE_QUORUM, "Source starts without a quorum of old tier-config metadata")
            issue_tier_add(cluster, connection, endpoint)
            connection.sock.setblocking(False)
            receipt["sentAtUnixNs"] = time.time_ns()
            mutation = monitor_cut(roots, wanted, reader, connection, receipt, timeout, config_paths, baseline)
            no_reply(connection, receipt, "clientBeforeStop")
            for node in intents.SOURCE_NODES:
                pause(node)
            wait_stopped(pids, intents.SOURCE_NODES)
            no_reply(connection, receipt, "clientAfterStop")
            receipt["cutAtUnixNs"] = time.time_ns()
            records = read_pair(reader, roots, mutation, wanted)
            for node in intents.SOURCE_NODES:
                signal.pidfd_send_signal(handles[node], signal.SIGKILL)
                paused.remove(node)
            pool.wait_for("interrupted source containers exited", lambda: all(
                not cluster.state(node)["Running"] for node in intents.SOURCE_NODES
            ), timeout=15, poll_interval=0.1)

            def client_closed_without_reply():
                observed = client_state(connection)
                receipt["clientAfterKill"] = observed
                pool.require(not observed["received"], "TierAdd client received buffered response bytes from before the cut")
                return not observed["connectionOpen"]

            pool.wait_for("interrupted client connection closed without a response", client_closed_without_reply,
                          timeout=5, poll_interval=0.02)
            return records
        finally:
            for node in paused:
                try:
                    signal.pidfd_send_signal(handles[node], signal.SIGCONT)
                except ProcessLookupError:
                    continue


def capture_attempt(source, digest, image, output, work, wanted, attempt, inspector, reader, secret, timeout,
                    *, source_lock_timeout):
    profile = intents.SOURCE_PROFILE
    drives = profile.node_drives() | {intents.WARM_NODE: (1,)}
    receipt = {"state": wanted, "attempt": attempt, "pass": False}
    phases = {}
    server_env = {"RUSTFS_OUTBOUND_ALLOW_ORIGINS": f"http://node{intents.WARM_NODE}:9000"}
    if source_lock_timeout is not None:
        timeout_value = str(source_lock_timeout)
        server_env.update(RUSTFS_OBJECT_LOCK_ACQUIRE_TIMEOUT=timeout_value, RUSTFS_LOCK_ACQUIRE_TIMEOUT=timeout_value)
    with pool.fixture(source, image, output / "attempts", f"{wanted}-{attempt}", intents.ALL_NODES,
                      node_drives=drives, scratch=work, secret=secret, server_env=server_env) as cluster:
        try:
            cluster.stage((intents.WARM_NODE,), "/data/rustfs1")
            cluster.stage(intents.SOURCE_NODES, profile.startup(), profile.stripe_width, profile.parity)
            cluster.start_new(intents.ALL_NODES, binary=source)
            cluster.wait_ready(intents.ALL_NODES)
            wait_fixture_write_quorum(cluster, intents.ALL_NODES, "capture-source")
            expected = dict.fromkeys(intents.ALL_NODES, digest)
            verify_binaries(cluster, expected, "capture-source")
            versions = seed_control(cluster, phases)
            record_tier_media(cluster, profile, "capture-source")
            source_drives, = cluster.disk_roots(((1, profile),))
            roots = [root for _, root in source_drives]
            pool.require(not intent_locations(roots, "coordinators") and not intent_locations(roots, "records"),
                         "Fresh source already contains Tier mutation records")
            config = intents.object_etags(cluster, intents.CONFIG_KEY, inspector)
            majority = Counter(config.values()).most_common(1)
            pool.require(majority and majority[0][1] >= WRITE_QUORUM, "Source starts without a quorum of one tier config generation")
            generation = majority[0][0]
            receipt["oldConfigEtag"] = generation
            records = fault_tier_add(cluster, wanted, reader, roots, timeout, receipt)
            cluster.stop((intents.WARM_NODE,))
            with tempfile.TemporaryDirectory(prefix=f".{wanted}-", dir=output) as directory:
                staging = Path(directory) / wanted
                staging.mkdir()
                pool.write_json(staging / "capture.json", {"schema": 1, "observedBinaries": expected,
                                "capturedAtUnixNs": receipt["cutAtUnixNs"], "controlVersions": versions,
                                "interruption": receipt})
                for name, data in records.items():
                    (staging / f"{name}.json").write_bytes(data)
                capture = intents.TierCapture.load(staging, wanted, digest)
                observed = intents.media_etags(cluster, capture, inspector)
                receipt["stoppedMediaEtags"] = observed
                pool.require(intents.matches_etag(observed["config"], capture.config_etag)
                             and intents.matches_etag(observed["coordinator"], capture.coordinator_etag)
                             and intents.matches_etag(observed["peer"], capture.peer_etag),
                             "Stopped old media did not retain both record payloads and the exact intended config generation")
                coordinator, _ = intents.decode_intent(records["coordinator"], wanted)
                pool.require(coordinator["intent"].get("old_config_etag") == generation,
                             "Stopped intent does not reference the measured pre-request config generation")
                for node, indices in cluster.node_drives.items():
                    for drive in indices:
                        root = cluster.data(node) / f"rustfs{drive}"
                        pool.run("sync", "-f", "--", str(root), timeout=20)
                        target = staging / root.relative_to(cluster.sandbox)
                        target.mkdir(parents=True)
                        intents.copy_capture(root, target)
                pool.write_json(staging / "interruption.json", receipt | {"pass": True})
                staging.rename(output / wanted)
            receipt["pass"] = True
        except Exception as error:
            receipt.update({"errorType": type(error).__name__, "error": str(error)})
        finally:
            pool.write_json(cluster.evidence / "interruption.json", receipt | {"seedingPhases": phases})
    return receipt


def main(argv=None):
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="New private directory for original media and attempt receipts")
    parser.add_argument("--scratch", type=Path)
    parser.add_argument("--artifact-cache", type=Path)
    parser.add_argument("--inspector", type=Path, required=True, help="Linux build of the RustFS dump_fileinfo example")
    parser.add_argument("--intent-reader", type=Path, required=True, help="Linux build of the read-only Tier intent payload reader")
    parser.add_argument("--attempts", type=int, default=3, help="Independent old media attempts per state, up to 8")
    parser.add_argument("--window-seconds", type=int, default=45, help="Maximum observation time per attempt, up to 90 seconds")
    parser.add_argument("--source-lock-timeout-seconds", type=int, help="Override namespace lock acquisition only for the capture fixture")
    args = parser.parse_args(argv)
    try:
        pool.require(sys.platform == "linux" and hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"),
                     "Capture requires a Linux host with pidfd support")
        pool.require(1 <= args.attempts <= 8 and 1 <= args.window_seconds <= 90, "Capture retries and observation time must be bounded")
        if args.source_lock_timeout_seconds is not None:
            pool.require(1 <= args.source_lock_timeout_seconds <= args.window_seconds,
                         "Source lock timeout must fit inside the observation window")
        plan = Plan.load(args.config.resolve(strict=True), None)
        output = args.output.resolve()
        work = args.scratch.resolve(strict=True) if args.scratch else None
        cache = args.artifact_cache.resolve(strict=True) if args.artifact_cache else None
        inspector = args.inspector.resolve(strict=True)
        reader = args.intent_reader.resolve(strict=True)
        for tool in (inspector, reader):
            pool.require(tool.is_file() and os.access(tool, os.X_OK), "Capture tools must be trusted executable local files")
        secret = os.environ.get("RUSTFS_TIER_FIXTURE_SECRET")
        pool.require(secret is not None and len(secret) >= 8, "Provide the disposable fixture secret in RUSTFS_TIER_FIXTURE_SECRET")
        output.mkdir(mode=0o700, parents=False, exist_ok=False)
        (output / "attempts").mkdir()
    except (KeyError, ValueError, OSError, AssertionError) as error:
        parser.error(str(error))

    report = {"schema": 1, "pass": False, "attempts": {}, "inspectorSha256": pool.sha256(inspector),
              "intentReaderSha256": pool.sha256(reader), "sourceLockTimeoutSeconds": args.source_lock_timeout_seconds,
              "observationWindowSeconds": args.window_seconds}
    try:
        with tempfile.TemporaryDirectory(prefix="rustfs-tier-old-artifact-", dir=work) as directory:
            if cache is None:
                pool.run("docker", "pull", plan.fixture_image, timeout=600)
            image = pool.run("docker", "image", "inspect", "--format", "{{.Id}}", plan.fixture_image)
            source, report["source"] = plan.source.prepare(Path(directory) / "source", image, cache=cache)
            digest = report["source"]["binarySha256"]
            for state in ("committed", "prepared"):
                results = []
                report["attempts"][state] = results
                for attempt in range(1, args.attempts + 1):
                    try:
                        result = capture_attempt(source, digest, image, output, work, state, attempt,
                                                 inspector, reader, secret, args.window_seconds,
                                                 source_lock_timeout=args.source_lock_timeout_seconds)
                    except Exception as error:
                        result = {"state": state, "attempt": attempt, "pass": False, "error": str(error)}
                    results.append(result)
                    pool.write_json(output / "capture-report.json", report)
                    if result["pass"] or (output / state).exists():
                        break
            report["pass"] = all(any(row["pass"] for row in report["attempts"][state]) for state in intents.STATES)
    except Exception as error:
        report["error"] = str(error)
    finally:
        pool.write_json(output / "capture-report.json", report)
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
