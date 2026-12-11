"""Run a version-pinned upgrade and expansion matrix on disposable Linux disks."""

from argparse import ArgumentParser
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import time
from urllib.parse import urlsplit
import zipfile

from botocore.exceptions import ClientError

from . import expansion_gate as pool
from . import upgrade_tier_transactions as intents
from .expansion_disk import capture_object, capture_pools
from .pool_status import rebalance_active, rebalance_complete
from .upgrade_integrity import (
    MPU_ABORT_KEY, MPU_KEY, VERSIONED, WRITE_OPTIONS, Ledger, Object, complete_upload, delete_noncurrent_version,
    delete_with_marker, expect_absent, overwrite_version, payload, put, seed, stream_digest, verify_current,
    verify_version_inventory, wait_fixture_write_quorum,
)
from .upgrade_admin_admission import (
    ADMIN_ADMISSION_CASE, LEGACY_DECOMMISSION_CASE, LEGACY_MANAGEMENT_CASES, AdminAdmission, seed_integrity_source,
)
from .upgrade_features import (
    TIER_BUCKET, Features, ScannerWindowUnavailable, inject_before_expansion, inject_before_upgrade, verify_recovery,
)

# This released build lists a null version but parses GetObjectTagging's selector as a UUID.
RC5_LINUX_AMD64_RELEASE_SHA256 = "3ee8df71e8edcfada533be452c4135868f697bc515460ae97b027313eade7a3d"

CASES = {
    "upgrade-only": ("cold", "none", "none"),
    "rolling-upgrade": ("rolling", "none", "none"),
    "hot-no-rebalance": ("cold", "hot", "none"),
    "hot-rebalance": ("cold", "hot", "complete"),
    "cold-no-rebalance": ("cold", "cold", "none"),
    "cold-rebalance": ("cold", "cold", "complete"),
    "hot-reject-and-retry": ("cold", "hot", "none"),
    "fresh-target-control": ("fresh", "hot", "complete"),
    "legacy-heal-hot": ("cold", "hot", "none"),
    "legacy-heal-cold-rebalance": ("cold", "cold", "complete"),
    "heal-hot-rebalance": ("cold", "hot", "complete"),
    "heal-cold": ("cold", "cold", "none"),
    "scanner-hot-rebalance": ("cold", "hot", "complete"),
    "scanner-cold": ("cold", "cold", "none"),
    "rebalance-restart": ("cold", "hot", "restart"),
    "rebalance-concurrent-versions": ("cold", "hot", "versions"),
    "rebalance-multipart-fence": ("cold", "hot", "multiparts"),
    "ilm-hot-rebalance": ("cold", "hot", "complete"),
    "ilm-hot-no-rebalance": ("cold", "hot", "none"),
    "tier-hot-rebalance": ("cold", "hot", "complete"),
    "tier-hot-no-rebalance": ("cold", "hot", "none"),
    "replication-cold-rebalance": ("cold", "cold", "complete"),
    "replication-cold-no-rebalance": ("cold", "cold", "none"),
    "all-features-hot-rebalance": ("cold", "hot", "complete"),
    ADMIN_ADMISSION_CASE: ("cold", "none", "none"),
    LEGACY_DECOMMISSION_CASE: ("cold", "cold", "none"),
}
DEFAULT_CASES = tuple(CASES)[:6]
FULL_CASES = tuple(name for name in CASES if name not in LEGACY_MANAGEMENT_CASES)
RC_CASES = {name for name in CASES if name.startswith(("tier-", "replication-", "all-features-"))}
SCANNER_CASES = {"scanner-cold", "scanner-hot-rebalance"}
TIER_CASES = {"tier-hot-rebalance", "tier-hot-no-rebalance", "all-features-hot-rebalance"}
DEFAULT_CONTEXTS = ("original", "scanner-after-upgrade", "tier-after-upgrade", "bucket-metadata-after-upgrade", "fresh-target")
REPLICATION_RESTART_CONTEXT = "replication-restart-without-scanner"
MARKER_ONLY_CONTEXT = "replication-marker-only"
CONTEXTS = (*DEFAULT_CONTEXTS, REPLICATION_RESTART_CONTEXT, MARKER_ONLY_CONTEXT)
FROZEN_TIER_ADD_SOURCE = (
    "1c8088d0b2af0a1afc8df128014b2176037a0622",
    "ae77d173c520d523b7fd48fea93e8f8c4ad0c496b16cb47f14660677621424d5",
)
UBUNTU_26_04_FIXTURE = "ubuntu@sha256:59ece4bf6b7ecc5850550e13c2703fd252715fa4b0108bddb402651f68274c4c"


def follow_up_contexts(name):
    if CASES[name][0] == "fresh":
        return
    if name in SCANNER_CASES:
        yield "scanner-after-upgrade"
    if name in TIER_CASES:
        yield "tier-after-upgrade"
    if name == "replication-cold-no-rebalance":
        yield REPLICATION_RESTART_CONTEXT
        yield MARKER_ONLY_CONTEXT
    if CASES[name][2] != "none" and name not in SCANNER_CASES | TIER_CASES:
        yield "bucket-metadata-after-upgrade"
    if CASES[name][2] != "none" or name in SCANNER_CASES | TIER_CASES or name in RC_CASES:
        yield "fresh-target"


def fields(document, names, label):
    pool.require(isinstance(document, dict), f"{label} must be an object")
    pool.require(not document.keys() - names, f"{label}: unknown fields {sorted(document.keys() - names)}")


def integer(value, minimum, label):
    pool.require(type(value) is int and value >= minimum, f"{label} must be an integer >= {minimum}")
    return value


@dataclass(frozen=True)
class Artifact:
    location: str
    sha256: str
    format: str
    version: str | None = None
    source_sha: str | None = None
    run: int | None = None
    attempt: int | None = None

    @classmethod
    def parse(cls, document, base):
        fields(document, {"path", "url", "format", "sha256", "version", "source_sha", "nightly_manifest"}, "artifact")
        if "nightly_manifest" in document:
            fields(document, {"nightly_manifest"}, "nightly artifact")
            manifest_path = (base / document["nightly_manifest"]).resolve(strict=True)
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            pool.require(manifest.get("source_ref") == "main", "Expected a nightly main candidate")
            artifact = cls.parse({
                "url": manifest["package_url"], "sha256": manifest["package_sha256"],
                "source_sha": manifest["source_sha"], "format": "deb",
            }, base)
            run = integer(manifest["build_run_id"], 1, "nightly run")
            attempt = integer(manifest["build_run_attempt"], 1, "nightly attempt")
            pool.require(
                f"/runs/{run}/{attempt}/{artifact.sha256}/" in urlsplit(artifact.location).path,
                "Nightly package URL is not bound to its run, attempt and SHA-256",
            )
            return cls(artifact.location, artifact.sha256, "deb", source_sha=artifact.source_sha, run=run, attempt=attempt)
        pool.require(("url" in document) != ("path" in document), "Specify exactly one artifact url or path")
        digest = document.get("sha256")
        pool.require(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest), "Artifact SHA-256 is required")
        archive = document.get("format")
        pool.require(archive in ("zip", "tar.gz", "deb", "binary"), "Unsupported artifact format")
        version = document.get("version")
        source_sha = document.get("source_sha")
        pool.require(version is None or isinstance(version, str) and version.strip(), "Invalid version")
        pool.require(source_sha is None or isinstance(source_sha, str) and re.fullmatch(r"[0-9a-f]{40}", source_sha),
                     "Invalid artifact source SHA")
        pool.require(version or source_sha, "A version or source commit is required")
        if "url" in document:
            location = document["url"]
            url = urlsplit(location)
            pool.require(url.scheme == "https" and url.hostname and not (url.username or url.password),
                         "Artifact URL must use HTTPS without embedded credentials")
        else:
            location = str((base / document["path"]).resolve())
        return cls(location, digest, archive, version, source_sha)

    def download(self, package):
        if self.location.startswith("https://"):
            pool.run(
                "curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https",
                "--proto-redir", "=https", "--max-time", "300", "--output", str(package), "--", self.location,
            )
        else:
            shutil.copyfile(self.location, package)
        pool.require(pool.sha256(package) == self.sha256, f"{package.name}: artifact SHA-256 mismatch")

    def prepare(self, directory, image, executable="rustfs", cache=None):
        directory.mkdir()
        package = directory / "download"
        if cache is None:
            self.download(package)
        else:
            shutil.copyfile(cache / self.sha256, package)
            pool.require(pool.sha256(package) == self.sha256, f"{directory.name}: cached artifact SHA-256 mismatch")
        binary = directory / executable
        if self.format == "zip":
            with zipfile.ZipFile(package) as archive:
                members = [
                    row for row in archive.infolist()
                    if Path(row.filename).name == executable and not row.is_dir()
                ]
                pool.require(
                    len(members) == 1 and not stat.S_ISLNK(members[0].external_attr >> 16),
                    f"Expected one regular {executable} in ZIP",
                )
                with archive.open(members[0]) as source, binary.open("xb") as target:
                    shutil.copyfileobj(source, target)
        elif self.format == "tar.gz":
            with tarfile.open(package, mode="r:gz") as archive:
                members = [member for member in archive if Path(member.name).name == executable and member.isfile()]
                pool.require(len(members) == 1, f"Expected one regular {executable} in tar archive")
                with archive.extractfile(members[0]) as source, binary.open("xb") as target:
                    shutil.copyfileobj(source, target)
        elif self.format == "deb":
            pool.run("dpkg-deb", "--extract", str(package), str(directory / "package"))
            root = (directory / "package").resolve()
            extracted = root / "usr/bin" / executable
            pool.require(
                extracted.is_file() and not extracted.is_symlink() and extracted.resolve().is_relative_to(root),
                f"Debian package is missing a regular usr/bin/{executable}",
            )
            shutil.copyfile(extracted, binary)
        else:
            package.replace(binary)
        binary.chmod(0o755)
        version = pool.run(
            "docker", "run", "--rm", "--pull=never",
            "--mount", f"type=bind,source={binary},target=/opt/{executable},readonly",
            "--entrypoint", f"/opt/{executable}", image, "--version",
        )
        if self.version:
            pattern = r"(?<![\w.-])v?" + re.escape(self.version) + r"(?![\w.+-])"
            pool.require(re.search(pattern, version), f"{directory.name}: expected {self.version}, got {version}")
        return binary, {**asdict(self), "reportedVersion": version, "binarySha256": pool.sha256(binary)}


@dataclass(frozen=True)
class Plan:
    source: Artifact
    target: Artifact
    rc: Artifact | None
    scenario: pool.ExpansionScenario
    existing_pools: int
    cases: tuple[str, ...]
    objects: int
    object_bytes: int
    movement_objects: int
    timeout: int
    contexts: tuple[str, ...]
    fixture_image: str = pool.BASE_IMAGE

    @classmethod
    def load(cls, path, selection):
        config = json.loads(path.read_text(encoding="utf-8"))
        fields(config, {
            "source", "target", "rc", "pools", "existing_pools", "cases", "objects", "object_bytes", "timeout_seconds",
            "contexts", "movement_objects", "fixture_image",
        }, "plan")
        fixture_image = config.get("fixture_image", pool.BASE_IMAGE)
        pool.require(fixture_image in (pool.BASE_IMAGE, UBUNTU_26_04_FIXTURE), "Unsupported upgrade fixture image")
        cases = selection or config.get("cases", DEFAULT_CASES)
        pool.require(isinstance(cases, (list, tuple)) and cases and all(
            isinstance(case, str) and case in CASES for case in cases
        ) and len(cases) == len(set(cases)), f"Invalid or repeated case names: {cases}")
        contexts = config.get("contexts", list(DEFAULT_CONTEXTS))
        pool.require(
            isinstance(contexts, list) and contexts and all(isinstance(context, str) and context in CONTEXTS for context in contexts)
            and len(contexts) == len(set(contexts)), f"Invalid or repeated test contexts: {contexts}",
        )
        pool.require(all(
            "original" in contexts or set(follow_up_contexts(name)).intersection(contexts) for name in cases
        ), "At least one selected context must apply to each case")
        profiles = config.get("pools", [{"nodes": 4, "drives": 4, "parity": 4}] * 2)
        pool.require(isinstance(profiles, list), "pools must be an ordered list")
        for profile in profiles:
            fields(profile, {"nodes", "drives", "parity", "first_drive", "set_count"}, "pool")
            for name, value in profile.items():
                integer(value, 0 if name in {"parity", "first_drive"} else 1, name)
        scenario = pool.ExpansionScenario("configured", "Configured expansion", tuple(pool.PoolSpec(**p) for p in profiles))
        existing = integer(config.get("existing_pools", 1), 1, "existing_pools")
        pool.require(existing < len(profiles), "At least one extra pool is required")
        if LEGACY_DECOMMISSION_CASE in cases:
            pool.require(existing == 1, "The decommission fixture starts with every seeded object on one source pool")
        if "rolling-upgrade" in cases:
            pool.require(
                all(profile.tolerates_single_node_write_loss() for profile in scenario.pools[:existing]),
                "The rolling availability case requires write quorum with one node offline in each existing pool",
            )
        rc = Artifact.parse(config["rc"], path.parent) if "rc" in config else None
        pool.require(rc is not None or not RC_CASES.intersection(cases), "The selected feature cases require an rc artifact")
        return cls(
            Artifact.parse(config["source"], path.parent), Artifact.parse(config["target"], path.parent), rc,
            scenario, existing, tuple(cases), integer(config.get("objects", 8), 4, "objects"),
            integer(config.get("object_bytes", 2 * 1024 * 1024 + 65536), 2 * 1024 * 1024 + 1, "object_bytes"),
            integer(config.get("movement_objects", 128), 4, "movement_objects"),
            integer(config.get("timeout_seconds", 240), 1, "timeout_seconds"), tuple(contexts), fixture_image,
        )


def placements(cluster, allocations, keys, label):
    roots = cluster.disk_roots(allocations)
    formats = capture_pools(roots)
    objects = {
        key: capture_object(roots, pool.BUCKET, key, formats=formats, require_external=True)["poolIndex"]
        for key in keys
    }
    pool.write_json(cluster.evidence / f"{label}-placement.json", {"formats": formats, "poolsByKey": objects})
    return formats, objects


def verify_binaries(cluster, expected, label):
    observed = {
        node: pool.run("docker", "exec", cluster.name(node), "sha256sum", "/proc/1/exe").split()[0]
        for node in expected
    }
    pool.write_json(cluster.evidence / f"{label}-binaries.json", {"expected": expected, "observed": observed})
    pool.require(observed == expected, f"{label}: an active process is running an unexpected binary")


def verify_rebalance_idle(cluster, nodes, label):
    observed = {node: cluster.admin(node, "GET", "/rebalance/status") for node in nodes}
    pool.write_json(cluster.evidence / f"{label}-rebalance-idle.json", observed)
    pool.require(
        all(code == 404 and "NoSuchResource" in str(body) for code, body in observed.values()),
        f"{label}: expected no persisted Rebalance operation",
    )


def rolling_delete(cluster, node, key, *, mixed):
    with cluster.s3(node) as s3:
        try:
            reply = s3.delete_object(Bucket=pool.BUCKET, Key=key)
        except ClientError as error:
            detail = error.response["Error"]
            if (
                mixed and error.response["ResponseMetadata"]["HTTPStatusCode"] == 503
                and detail.get("Code") == "ServiceUnavailable" and "protocol version" in detail.get("Message", "")
            ):
                return {"key": key, "status": 503, "detail": detail}
            raise
        return {"key": key, "status": reply["ResponseMetadata"]["HTTPStatusCode"]}


def assert_rolling_deletes(cluster, nodes, keys):
    for node in nodes:
        with cluster.s3(node) as s3:
            for key in keys:
                expect_absent(s3, pool.BUCKET, key)


def drop_live_keys(cluster, nodes, ledger, *, allow_unwritten=False):
    with cluster.s3(nodes[0]) as s3:
        for node in nodes:
            key = f"live/node{node}"
            expected = pool.live_corpus((node,))[key]
            try:
                size, digest = stream_digest(s3.get_object(Bucket=pool.BUCKET, Key=key))
            except ClientError as error:
                if allow_unwritten and error.response["ResponseMetadata"]["HTTPStatusCode"] == 404:
                    continue
                raise
            pool.require(size > 0 and digest == expected, f"Acknowledged live write {key} is unreadable")
            s3.delete_object(Bucket=pool.BUCKET, Key=key)
        verify_current(s3, pool.BUCKET, ledger.plain[pool.BUCKET], read=False)


def add_pool(cluster, mode, active, joining, next_allocations, volumes, parity, ledger, label):
    old_processes = cluster.processes(active)
    profiles = tuple(profile for _, profile in next_allocations)
    if mode == "hot":
        def prepare_joiners():
            cluster.stage(joining, volumes, profiles[0].stripe_width, parity)
            cluster.start_new(joining)

        anchor = "before/000"
        with pool.live_io(cluster, active, anchor, ledger.plain[pool.BUCKET][anchor].sha256, label) as traffic:
            receipt = pool.hot_apply(cluster, active[0], "expand", volumes, prepare_joiners, traffic, label)
        pool.require(
            (receipt["previousPoolCount"], receipt["newPoolCount"]) == (len(profiles) - 1, len(profiles)),
            "Hot reload returned an unexpected pool count",
        )
        drop_live_keys(cluster, active, ledger)
    else:
        begin = time.monotonic()
        cluster.stop(active)
        cluster.stage(active + joining, volumes, profiles[0].stripe_width, parity)
        cluster.start_new(joining)
        cluster.start(active)
    nodes = active + joining
    cluster.wait_ready(nodes)
    if mode == "cold":
        pool.write_json(cluster.evidence / f"{label}-restart-window.json", {"readySeconds": time.monotonic() - begin})
    after = cluster.processes(nodes)
    pool.require(all((old_processes[node] == after[node]) == (mode == "hot") for node in active),
                 f"{label}: process identities do not match {mode} expansion")
    pool.write_json(cluster.evidence / f"{label}-processes.json", {"before": old_processes, "after": after})
    pool.write_json(cluster.evidence / f"{label}-boot.json", cluster.require_boot(nodes, volumes, profiles, parity))
    pool.geometry(cluster, nodes, profiles, label, volumes)
    pool.probe_new_pool_placement(cluster, joining[0], next_allocations, len(profiles) - 1, label=f"{label}-new-pool")
    with cluster.s3(joining[0]) as s3:
        key = f"added/{len(profiles)}"
        _, ledger.plain[pool.BUCKET][key] = put(s3, pool.BUCKET, key, payload(key, 257))
    ledger.checkpoint(cluster, nodes, label)
    return nodes


def reject_bad_topology(cluster, active, volumes, width, ledger):
    coordinator = active[0]
    prior = cluster.admin_ok(coordinator, "GET", "/pools/maintenance/status")
    config = cluster.config_state(active)
    processes = cluster.processes(active)
    cluster.admin_ok(coordinator, "POST", "/pools/maintenance/enter", {"mode": "expand"})
    try:
        code, response = cluster.admin(coordinator, "POST", "/pools/config/check", {
            "mode": "expand", "volumesSpec": pool._invalid_mixed_width_candidate(volumes, width),
        })
        pool.require(
            code in (400, 409, 412) or code == 200 and isinstance(response, dict) and response.get("valid") is False,
            f"Invalid expansion topology accepted: HTTP {code}: {response}",
        )
        pool.require(
            pool.matches_diagnostic(pool.diagnostic_messages(response), pool.GEOMETRY_REJECTION),
            f"Topology rejected without an erasure geometry diagnostic: {response}",
        )
        pool.write_json(cluster.evidence / "invalid-topology.json", {"http": code, "response": response})
    finally:
        cluster.admin_ok(coordinator, "POST", "/pools/maintenance/exit", {"mode": "expand", "apply": False})
    status = cluster.admin_ok(coordinator, "GET", "/pools/maintenance/status")
    pool.require(
        all(status[field] == prior[field] for field in ("topologyGeneration", "activeVolumes", "activePoolCount"))
        and cluster.config_state(active) == config and cluster.processes(active) == processes,
        "Rejected expansion changed the live or durable topology",
    )
    ledger.checkpoint(cluster, active, "after-rejected-expansion")


def attempt_rebalance_delete(s3, ledger, action, args, stage, attempts):
    try:
        reply = action(s3, ledger, VERSIONED, *args)
    except ClientError as error:
        metadata = error.response["ResponseMetadata"]
        attempts.append({"stage": stage, "status": metadata["HTTPStatusCode"],
                         "requestId": metadata.get("RequestId"), "code": error.response["Error"]["Code"]})
        if metadata["HTTPStatusCode"] != 503:
            raise
        return False
    metadata = reply["ResponseMetadata"]
    attempts.append({"stage": stage, "status": metadata["HTTPStatusCode"], "requestId": metadata.get("RequestId"),
                     "versionId": reply.get("VersionId"), "deleteMarker": reply.get("DeleteMarker")})
    return True


def retry_rebalance_delete(s3, ledger, action, args, attempts, timeout):
    def retry():
        # A delete-marker request without a version ID must be replayed only
        # when the original request demonstrably left the key unchanged.
        try:
            verify_version_inventory(s3, VERSIONED, ledger.versions[VERSIONED], key=args[0])
        except ClientError as error:
            if error.response["ResponseMetadata"]["HTTPStatusCode"] != 503:
                raise
            return False
        return attempt_rebalance_delete(s3, ledger, action, args, "after-rebalance", attempts)

    pool.wait_for(f"delete retry for {VERSIONED}/{args[0]} after Rebalance", retry, timeout)


def exercise_multipart_fence(cluster, nodes, ledger, status, operation, phases):
    upload = ledger.uploads[MPU_KEY]
    abort_upload = ledger.uploads[MPU_ABORT_KEY]
    part_body = payload(MPU_KEY + "/during-rebalance", 333)
    part_source = "inline"
    original = upload.parts[0]
    calls = [
        ("upload_part", MPU_KEY, upload.upload_id, {"PartNumber": 2, "Body": part_body}),
        ("upload_part_copy", MPU_KEY, upload.upload_id, {
            "PartNumber": 3, "CopySource": {"Bucket": pool.BUCKET, "Key": part_source},
        }),
        ("complete_multipart_upload", MPU_KEY, upload.upload_id, {
            "MultipartUpload": {"Parts": [{"PartNumber": 1, "ETag": original["ETag"]}]},
        }),
        ("abort_multipart_upload", MPU_ABORT_KEY, abort_upload.upload_id, {}),
    ]
    receipts, listings, failures = {}, {}, []
    expected_uploads = sorted((key, pending.upload_id) for key, pending in ledger.uploads.items())
    for node in nodes:
        with cluster.s3(node) as s3:
            try:
                ledger.verify_pending_upload(s3)
            except (AssertionError, ClientError) as error:
                failures.append(f"node{node} ListParts during migration: {error}")
            observed = listings[node] = []
            try:
                pages = s3.get_paginator("list_multipart_uploads").paginate(
                    Bucket=pool.BUCKET, PaginationConfig={"PageSize": 1},
                )
                for ordinal, page in enumerate(pages, start=1):
                    pool.require(ordinal <= len(expected_uploads), "Unexpected multipart listing page")
                    observed.extend((row["Key"], row["UploadId"]) for row in page.get("Uploads", []))
                pool.require(sorted(observed) == expected_uploads,
                             "Paginated listing differs from the existing user uploads")
            except (AssertionError, ClientError) as error:
                failures.append(f"node{node} ListMultipartUploads during migration: {error}")
    with cluster.s3(nodes[-1]) as s3:
        for action, key, upload_id, arguments in calls:
            active_before = rebalance_active(status(), operation, require_progress=False)
            receipt = receipts[action] = {"key": key, "uploadId": upload_id, "rebalanceActiveBefore": active_before}
            if not active_before:
                failures.append(f"{action} missed the active migration window")
                continue
            try:
                answer = getattr(s3, action)(Bucket=pool.BUCKET, Key=key, UploadId=upload_id, **arguments)
            except ClientError as error:
                metadata = error.response["ResponseMetadata"]
                receipt.update(status=metadata["HTTPStatusCode"], code=error.response["Error"]["Code"],
                               requestId=metadata.get("RequestId"))
                if (receipt["status"], receipt["code"]) != (503, "SlowDown"):
                    failures.append(f"{action} returned HTTP {receipt['status']} {receipt['code']}")
                continue
            # Preserve the first unexpected outcome and keep later integrity
            # checkpoints usable when the request actually committed.
            metadata = answer["ResponseMetadata"]
            receipt.update(status=metadata["HTTPStatusCode"], requestId=metadata.get("RequestId"))
            if action == "upload_part":
                upload.parts.append({"PartNumber": 2, "ETag": answer["ETag"], "Size": len(part_body)})
            elif action == "upload_part_copy":
                upload.parts.append({"PartNumber": 3, "ETag": answer["CopyPartResult"]["ETag"],
                                     "Size": ledger.plain[pool.BUCKET][part_source].size})
            else:
                del ledger.uploads[key]
                if action == "complete_multipart_upload":
                    ledger.plain[pool.BUCKET][key] = Object.from_bytes(payload(key, original["Size"]))
                else:
                    ledger.aborted_uploads[key] = upload_id
            failures.append(f"{action} was accepted after observing active migration")
    pool.write_json(cluster.evidence / "rebalance-multipart-fence.json", {
        "operationId": operation, "calls": receipts, "uploadListings": listings,
    })
    phases["rebalance-multipart-mutations"] = (
        {"pass": False, "error": "; ".join(failures)} if failures else {"pass": True}
    )
    ledger.record_checkpoint(cluster, nodes, "rebalance-multipart-after-attempts", phases)
    return abort_upload.upload_id


def verify_aborted_upload(cluster, nodes, ledger, upload_id):
    if MPU_ABORT_KEY in ledger.uploads:
        with cluster.s3(nodes[0]) as s3:
            s3.abort_multipart_upload(Bucket=pool.BUCKET, Key=MPU_ABORT_KEY, UploadId=upload_id)
        del ledger.uploads[MPU_ABORT_KEY]
        ledger.aborted_uploads[MPU_ABORT_KEY] = upload_id
    for node in nodes:
        with cluster.s3(node) as s3:
            ledger.verify_pending_upload(s3)


def move(cluster, nodes, joining, mode, ledger, timeout, phases):
    coordinator = nodes[0]
    anchor = "before/000"
    operation = None

    def start():
        code, initial = cluster.admin(coordinator, "POST", "/rebalance/start")
        pool.require(code in (200, 202) and isinstance(initial, dict), f"Rebalance start failed: HTTP {code}")
        pool.write_json(cluster.evidence / "rebalance-start.json", initial)
        return initial["id"]

    def status():
        document = cluster.admin_ok(coordinator, "GET", "/rebalance/status")
        pool.write_json(cluster.evidence / "rebalance-status.json", document)
        pools = document.get("pools")
        if document.get("id") == operation and isinstance(pools, list):
            errors = [str(row["lastError"]) for row in pools if isinstance(row, dict)
                      and str(row.get("status")).lower() == "failed" and row.get("lastError")]
            pool.require(not errors, "Rebalance failed: " + "; ".join(errors))
        return document

    def moving():
        document = status()
        pool.require(not rebalance_complete(document, operation), f"Rebalance completed before the {mode} window")
        if not rebalance_active(document, operation, require_progress=False):
            return None
        if rebalance_active(document, operation, require_progress=True):
            return {"status": document}
        # The status checkpoint is periodic. A seeded key on a joining drive
        # witnesses real movement before the first checkpoint on small fixtures.
        moved = [
            f"node{node}:{path.relative_to(cluster.data(node))}"
            for node in joining
            for path in cluster.data(node).glob(f"*/{pool.BUCKET}/{anchor}/xl.meta")
            if path.is_file()
        ]
        return {"status": document, "destinationShards": moved} if moved else None

    if mode == "restart":
        operation = start()
        before = pool.wait_for("active rebalance with movement", moving, timeout, poll_interval=0.10)
        process = cluster.processes((coordinator,))[coordinator]
        pool.write_json(cluster.evidence / "rebalance-before-restart.json", {
            "node": coordinator, "process": process, "movement": before,
        })
        survivors = tuple(node for node in nodes if node != coordinator)
        pool.run("docker", "kill", cluster.name(coordinator))
        try:
            ledger.record_checkpoint(cluster, survivors, "rebalance-owner-stopped", phases)
        finally:
            cluster.start((coordinator,))
        cluster.wait_ready(nodes)
        restarted = cluster.processes((coordinator,))[coordinator]
        pool.require(restarted != process, "Rebalance restart did not replace the process")
        pool.write_json(cluster.evidence / "rebalance-after-restart.json", {
            "node": coordinator, "process": restarted, "operationId": operation,
        })
        ledger.record_checkpoint(cluster, nodes, "rebalance-owner-restarted", phases)
        pool.wait_for("recovered rebalance", lambda: rebalance_complete(status(), operation), timeout)
    elif mode == "multiparts":
        operation = start()
        pool.wait_for("active rebalance with movement", moving, timeout, poll_interval=0.10)
        abort_upload_id = exercise_multipart_fence(cluster, nodes, ledger, status, operation, phases)
        pool.wait_for("rebalance with positive completed movement", lambda: rebalance_complete(status(), operation), timeout)
        try:
            verify_aborted_upload(cluster, nodes, ledger, abort_upload_id)
        except (AssertionError, ClientError) as error:
            phases["rebalance-multipart-abort"] = {"pass": False, "error": str(error)}
        else:
            phases["rebalance-multipart-abort"] = {"pass": True}
    elif mode == "versions":
        operation = start()
        before = pool.wait_for("active movement before version operations", moving, timeout, poll_interval=0.10)
        pool.write_json(cluster.evidence / "rebalance-before-version-operations.json", before)
        key = "history/2"
        deleted = next(row for row in ledger.versions[VERSIONED] if row.key == key and row.data is not None and not row.latest)
        deletes = (
            ("rebalance-version-delete", delete_noncurrent_version, (key, deleted.version_id)),
            ("rebalance-delete-marker", delete_with_marker, ("history/1",)),
        )
        pending = []
        receipts = {phase: {"key": args[0], "requestedVersionId": args[1] if len(args) > 1 else None, "attempts": []}
                    for phase, _, args in deletes}
        try:
            with cluster.s3(nodes[-1]) as s3:
                try:
                    overwrite_version(s3, ledger, VERSIONED, key)
                except (AssertionError, ClientError) as error:
                    phases["rebalance-overwrite"] = {"pass": False, "error": str(error)}
                else:
                    phases["rebalance-overwrite"] = {"pass": True}
                for phase, action, args in deletes:
                    try:
                        accepted = attempt_rebalance_delete(s3, ledger, action, args, "active-rebalance", receipts[phase]["attempts"])
                    except (AssertionError, ClientError) as error:
                        phases[phase] = {"pass": False, "error": str(error)}
                    else:
                        if accepted:
                            phases[phase] = {"pass": True, "retried": False}
                        else:
                            pending.append((phase, action, args))
                            phases[phase] = {"pass": False, "error": "HTTP 503 awaiting verified post-Rebalance retry"}
            try:
                after = moving()
                pool.require(after, "Version operations did not finish during active movement")
            except AssertionError as error:
                phases["rebalance-version-window"] = {"pass": False, "error": str(error)}
            else:
                phases["rebalance-version-window"] = {"pass": True}
                pool.write_json(cluster.evidence / "rebalance-version-window.json", {"before": before, "after": after})
            pool.wait_for("rebalance with positive completed movement", lambda: rebalance_complete(status(), operation), timeout)
            if pending:
                ledger.record_checkpoint(cluster, nodes, "rebalance-before-delete-retries", phases)
                with cluster.s3(nodes[-1]) as s3:
                    for phase, action, args in pending:
                        try:
                            retry_rebalance_delete(s3, ledger, action, args, receipts[phase]["attempts"], timeout)
                        except (AssertionError, ClientError) as error:
                            phases[phase] = {"pass": False, "error": str(error), "retried": True}
                        else:
                            phases[phase] = {"pass": True, "retried": True}
        finally:
            pool.write_json(cluster.evidence / "rebalance-version-deletes.json", receipts)
    else:
        with pool.live_io(cluster, nodes, anchor, ledger.plain[pool.BUCKET][anchor].sha256, "rebalance-traffic") as traffic:
            traffic["begin"] = time.monotonic()
            operation = start()
            pool.wait_for("rebalance with positive completed movement", lambda: rebalance_complete(status(), operation), timeout)
            traffic["end"] = time.monotonic()
        drop_live_keys(cluster, nodes, ledger)
    ledger.record_checkpoint(cluster, nodes, "rebalanced", phases)
    return operation


def refresh_bucket_metadata(cluster, nodes, ledger):
    # This diagnostic uses the same public bucket-config mutation path as a client.
    tags = [{"Key": "upgrade-recovery-context", "Value": "bucket-metadata-after-upgrade"}]
    with cluster.s3(nodes[0]) as s3:
        for bucket in sorted(ledger.plain.keys() | ledger.versions.keys()):
            s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tags})
            ledger.bucket_tags[bucket] = tags
    ledger.checkpoint(cluster, nodes, "bucket-metadata-after-upgrade")


def run_case(plan, name, source, target, rc, image, work, evidence, binary_digests, *, context, phases):
    upgrade, expansion, rebalance = CASES[name]
    if context == "fresh-target":
        upgrade = "fresh"
    defer_tier = context == "tier-after-upgrade"
    defer_scanner = context == "scanner-after-upgrade" or (defer_tier and name != "all-features-hot-rebalance")
    restart_replication_source = context == REPLICATION_RESTART_CONTEXT
    marker_only = context == MARKER_ONLY_CONTEXT
    allocations = plan.scenario.pool_allocations()
    if expansion == "none":
        allocations = allocations[:plan.existing_pools]
    profiles = tuple(profile for _, profile in allocations)
    parity = profiles[0].parity
    groups = [tuple(range(start, start + profile.nodes)) for start, profile in allocations]
    existing = tuple(node for group in groups[:plan.existing_pools] for node in group)
    all_nodes = tuple(node for group in groups for node in group)
    volumes = [profile.volumes(start) for start, profile in allocations]
    source_volumes = " ".join(volumes[:plan.existing_pools])
    if plan.existing_pools == 1 and profiles[0].total_drives == 1:
        source_volumes = profiles[0].startup()
    nodes_drives = plan.scenario.node_drives()
    features = Features(name, rc, len(all_nodes) + 1, phases)
    nodes_drives.update({node: (1,) for node in features.peers})
    nodes = all_nodes + features.peers
    server_env = (
        {"RUSTFS_SCANNER_CYCLE": "10", "RUSTFS_SCANNER_START_DELAY_SECS": "2"}
        if name.startswith("scanner") or features.expiry or features.tier else {}
    )
    if expansion == "cold":
        # Joining containers can start before the stopped peers regain their DNS aliases.
        server_env["RUSTFS_STARTUP_TOPOLOGY_WAIT_MODE"] = "orchestrated"
    if features.peers:
        server_env["RUSTFS_OUTBOUND_ALLOW_ORIGINS"] = ",".join(f"http://node{node}:9000" for node in features.peers)
    if defer_scanner or restart_replication_source or marker_only or name in LEGACY_MANAGEMENT_CASES:
        server_env["RUSTFS_SCANNER_ENABLED"] = "false"
    with pool.fixture(
        target, image, evidence, name, nodes, node_drives=nodes_drives, scratch=work, server_env=server_env,
    ) as cluster:
        phases["current"] = "source-data"
        cluster.stage(existing, source_volumes, profiles[0].stripe_width, parity)
        cluster.start_new(existing, binary=target if upgrade == "fresh" else source)
        cluster.wait_ready(existing)
        wait_fixture_write_quorum(cluster, existing, "source")
        target_digest = binary_digests["target"]
        active_digests = dict.fromkeys(existing, target_digest if upgrade == "fresh" else binary_digests["source"])
        verify_binaries(cluster, active_digests, "source")
        source_uses_nil_tags = plan.source.sha256 == RC5_LINUX_AMD64_RELEASE_SHA256
        null_tag_alias_nodes = set(existing) if upgrade != "fresh" and source_uses_nil_tags else set()
        with cluster.s3(existing[0]) as s3:
            count = max(plan.objects, plan.movement_objects) if rebalance in ("restart", "versions", "multiparts") else plan.objects
            ledger = seed(s3, count, plan.object_bytes, phases, node=existing[0], cover_abort=rebalance == "multiparts")
        if name in LEGACY_MANAGEMENT_CASES:
            # Pending-upload readback on the regular bucket can initialize
            # metadata on older binaries. Use an independent Integrity bucket.
            with cluster.s3(existing[0]) as s3:
                seed_integrity_source(s3, ledger, phases, node=existing[0])
        delete_keys = {node: f"rolling-delete/node{node}" for node in existing} if upgrade == "rolling" else {}
        if delete_keys:
            with cluster.s3(existing[0]) as s3:
                for key in delete_keys.values():
                    _, ledger.plain[pool.BUCKET][key] = put(s3, pool.BUCKET, key, payload(key, 257))
        if features.peers or features.expiry:
            ledger.checkpoint(cluster, existing, "source-before-features", null_tag_alias_nodes=null_tag_alias_nodes)
        phases["current"] = "source-features"
        features.prepare(cluster, existing, ledger, marker_only=marker_only)
        if not defer_tier:
            features.activate_tier(cluster, existing[0], ledger, plan.timeout, "source")
        ledger.checkpoint(cluster, existing, "source", null_tag_alias_nodes=null_tag_alias_nodes)
        features.checkpoint(cluster, existing, ledger, "source", plan.timeout)
        admission = AdminAdmission(cluster, existing, ledger, plan.timeout, case=name) if name in LEGACY_MANAGEMENT_CASES else None
        stable_keys = tuple(key for key in ledger.plain[pool.BUCKET] if key.startswith("before/"))
        source_allocations = allocations[:plan.existing_pools]
        original_formats, original_locations = placements(cluster, source_allocations, stable_keys, "source")
        phases["current"] = "pre-upgrade-fault"
        fault = inject_before_upgrade(cluster, existing, name, ledger, phases)
        rejected_deletes = []
        accepted_deletes = []
        phases["current"] = "upgrade"
        if defer_scanner:
            cluster.server_env["RUSTFS_SCANNER_ENABLED"] = "true"
        if name == ADMIN_ADMISSION_CASE:
            cluster.server_env.update(RUSTFS_SHARD_INTEGRITY_WRITE="true", RUSTFS_SHARD_INTEGRITY_FLEET_CONFIRMED="true")
        if name == LEGACY_DECOMMISSION_CASE:
            # This cold upgrade stops the entire source fleet before any V2 writer starts.
            cluster.server_env.update(RUSTFS_POOL_META_V2_WRITE="true", RUSTFS_POOL_META_V2_FLEET_CONFIRMED="true")
        if upgrade != "fresh":
            groups_to_upgrade = (existing,) if upgrade == "cold" else tuple((node,) for node in existing)
            for group in groups_to_upgrade:
                label = "upgrade" if upgrade == "cold" else f"upgrade-node{group[0]}"
                if upgrade == "rolling":
                    survivors = tuple(node for node in existing if node not in group)
                    anchor = "before/000"
                    with pool.live_io(
                        cluster, survivors, anchor, ledger.plain[pool.BUCKET][anchor].sha256,
                        label, write_options=WRITE_OPTIONS,
                    ) as traffic:
                        traffic["begin"] = time.monotonic()
                        cluster.replace_binary(group, target, label)
                        cluster.wait_ready(existing)
                        traffic["end"] = time.monotonic()
                    for node in survivors:
                        ledger.plain[pool.BUCKET][f"live/node{node}"] = Object.from_bytes(f"node{node} live mutation".encode())
                    key = delete_keys[group[0]]
                    receipt = rolling_delete(cluster, group[0], key, mixed=group[0] != existing[-1])
                    pool.write_json(cluster.evidence / f"{label}-delete.json", receipt)
                    if receipt["status"] == 503:
                        rejected_deletes.append(key)
                    else:
                        ledger.plain[pool.BUCKET].pop(key)
                        accepted_deletes.append(key)
                else:
                    cluster.replace_binary(group, target, label)
                    cluster.wait_ready(existing)
                active_digests.update(dict.fromkeys(group, target_digest))
                verify_binaries(cluster, active_digests, label)
                null_tag_alias_nodes.difference_update(group)
                ledger.checkpoint(cluster, existing, label, null_tag_alias_nodes=null_tag_alias_nodes)
        if delete_keys:
            retried = [rolling_delete(cluster, existing[-1], key, mixed=False) for key in rejected_deletes]
            for key in rejected_deletes:
                ledger.plain[pool.BUCKET].pop(key)
            accepted_deletes.extend(rejected_deletes)
            assert_rolling_deletes(cluster, existing, accepted_deletes)
            pool.write_json(cluster.evidence / "rolling-delete-retry.json", retried)
        if fault:
            verify_recovery(cluster, existing, ledger, fault, plan.timeout)
        active = existing
        ledger.checkpoint(cluster, active, "target-original-layout")
        formats, located = placements(cluster, source_allocations, stable_keys, "target-original-layout")
        pool.require(formats == original_formats and located == original_locations, "Upgrade changed original disk or pool identity")
        if defer_tier:
            phases["current"] = "target-tier-activation"
            features.activate_tier(cluster, existing[0], ledger, plan.timeout, "target")
        if context == "bucket-metadata-after-upgrade":
            phases["current"] = "bucket-metadata-after-upgrade"
            refresh_bucket_metadata(cluster, active, ledger)
            phases["bucket-metadata-after-upgrade"] = {"pass": True}
        if name == ADMIN_ADMISSION_CASE:
            phases["current"] = "legacy-admin-admission"
            wait_fixture_write_quorum(cluster, active, "admin-admission")
            admission.run(phases)
        features.checkpoint(cluster, existing, ledger, "target-original-layout", plan.timeout)
        phases["current"] = "pre-expansion-fault"
        try:
            fault = inject_before_expansion(cluster, active, name, ledger, plan.timeout, phases)
        except ScannerWindowUnavailable as error:
            phases["pre-expansion-fault"] = {"pass": False, "error": str(error)}
            fault = None
        phases["current"] = "expansion"
        if name == "hot-reject-and-retry":
            reject_bad_topology(cluster, active, source_volumes, profiles[0].stripe_width, ledger)
        for index in range(plan.existing_pools, len(allocations)):
            active = add_pool(
                cluster, expansion, active, groups[index], allocations[:index + 1],
                " ".join(volumes[:index + 1]), parity, ledger, f"expand-p{index + 1}",
            )
            active_digests.update(dict.fromkeys(groups[index], target_digest))
            verify_binaries(cluster, active_digests, f"expand-p{index + 1}")
            formats, located = placements(cluster, allocations[:index + 1], stable_keys, f"expand-p{index + 1}")
            pool.require(formats[:plan.existing_pools] == original_formats, "Expansion changed original disk identities")
            pool.require(located == original_locations, "Expansion moved historical data before Rebalance")
            features.checkpoint(cluster, active, ledger, f"expand-p{index + 1}", plan.timeout)

        if name == LEGACY_DECOMMISSION_CASE:
            phases["current"] = "legacy-decommission"
            verify_rebalance_idle(cluster, active, "before-decommission")
            return admission.run_decommission(active, allocations, volumes, phases)

        phases["current"] = "post-expansion-heal"
        if fault and fault.kind == "heal":
            verify_recovery(cluster, active, ledger, fault, plan.timeout)
        phases["current"] = "feature-workload"
        if marker_only:
            try:
                features.verify_marker_only_purge(cluster, active, ledger, plan.timeout)
            except (AssertionError, ClientError) as error:
                phases["replication-marker-only-purge"] = {"pass": False, "error": str(error)}
            else:
                phases["replication-marker-only-purge"] = {"pass": True}
        else:
            started_features = features.begin_operations(cluster, active, ledger)
        if restart_replication_source:
            phases["current"] = "replication-source-restart"
            deletes = features.replica_delete_receipts
            pool.write_json(cluster.evidence / "replication-peer-down-delete-responses.json", deletes)
            pool.require([reply["action"] for reply in deletes] == ["purge-version", "create-marker"]
                         and all(reply["status"] == 204 and reply["versionId"] for reply in deletes)
                         and not features.replica_pending_deletes,
                         "The source must acknowledge both deletes before the restart")
            pool.require(not cluster.state(features.replica)["Running"], "The replication target must remain stopped")
            ledger.record_checkpoint(cluster, active, "replication-peer-down-before-source-restart", phases)
            previous_processes = cluster.processes(active)
            cluster.stop(active)
            cluster.start(active)
            cluster.wait_ready(active)
            wait_fixture_write_quorum(cluster, active, "replication-source-restart")
            restarted_processes = cluster.processes(active)
            pool.require(all(restarted_processes[node] != previous_processes[node] for node in active),
                         "The outage checkpoint did not restart every source node")
            scanner_env = '{{range .Config.Env}}{{if eq . "RUSTFS_SCANNER_ENABLED=false"}}disabled{{end}}{{end}}'
            scanner_disabled = {
                node: pool.run("docker", "inspect", "--format", scanner_env, cluster.name(node)) == "disabled"
                for node in active
            }
            pool.require(all(scanner_disabled.values()), "The restarted source must keep Scanner disabled")
            pool.require(not cluster.state(features.replica)["Running"], "The replication target restarted too early")
            pool.write_json(cluster.evidence / "replication-source-restart.json", {
                "before": previous_processes, "after": restarted_processes,
                "scannerDisabled": scanner_disabled, "targetRunning": False,
            })
            verify_binaries(cluster, active_digests, "replication-source-restart")
            ledger.record_checkpoint(cluster, active, "replication-peer-down-after-source-restart", phases)
        phases["current"] = "rebalance"
        operation = None
        try:
            if rebalance != "none":
                joining = tuple(node for node in active if node not in existing)
                operation = move(cluster, active, joining, rebalance, ledger, plan.timeout, phases)
        except Exception as error:
            phases["rebalance"] = {"pass": False, "error": str(error)}
            if rebalance == "complete":
                try:
                    drop_live_keys(cluster, active, ledger, allow_unwritten=True)
                except Exception as cleanup_error:
                    phases["rebalance-live-io-cleanup"] = {"pass": False, "error": str(cleanup_error)}
            ledger.record_checkpoint(cluster, active, "rebalance-failed", phases)
        else:
            if rebalance != "none":
                phases["rebalance"] = {"pass": True, "operationId": operation}
        phases["current"] = "feature-convergence"
        if not marker_only:
            features.settle_operations(cluster, active, ledger, started_features, plan.timeout)
        if fault and fault.kind == "scanner":
            phases["current"] = "scanner-recovery"
            try:
                verify_recovery(cluster, active, ledger, fault, plan.timeout)
            except Exception as error:
                phases["scanner-recovery"] = {"pass": False, "error": str(error)}
            else:
                phases["scanner-recovery"] = {"pass": True}
        phases["current"] = "post-expansion-integrity"
        if operation:
            _, moved = placements(cluster, allocations, stable_keys, "rebalanced")
            pool.require(moved != original_locations, "Rebalance reported movement without moving any historical sample")
        elif rebalance == "none":
            _, located = placements(cluster, allocations, stable_keys, "without-rebalance")
            pool.require(located == original_locations, "Historical placement changed without Rebalance")
            if expansion != "none":
                verify_rebalance_idle(cluster, active, "without-rebalance")
        ledger.record_checkpoint(cluster, active, "background-settled", phases)
        features.checkpoint(cluster, active, ledger, "background-settled", plan.timeout)

        phases["current"] = "full-restart"
        cluster.stop(active)
        cluster.start(active)
        cluster.wait_ready(active)
        verify_binaries(cluster, active_digests, "full-restart")
        ledger.record_checkpoint(cluster, active, "full-restart", phases)
        if admission is not None:
            admission.record_phase(phases, "admin-restart-identities", admission.verify_after_restart)
        features.checkpoint(cluster, active, ledger, "full-restart", plan.timeout)
        final_formats, final_locations = placements(cluster, allocations, stable_keys, "full-restart")
        pool.require(final_formats == formats, "Restart changed persisted disk or pool identity")
        if rebalance == "none":
            pool.require(final_locations == original_locations, "Restart moved historical data without Rebalance")
            if expansion != "none":
                verify_rebalance_idle(cluster, active, "full-restart")
        phases["current"] = "multipart-completion"
        with cluster.s3(active[-1]) as s3:
            if rebalance != "multiparts" or MPU_KEY in ledger.uploads:
                complete_upload(s3, ledger)
        ledger.checkpoint(cluster, active, "multipart-completed")
        phases["multipart-completion"] = {"pass": True}
        return {"rebalanceId": operation, "nodeCount": len(active), "poolCount": len(allocations)}


def run_attempt(plan, name, source, target, rc, image, work, evidence, binary_digests, context):
    phases = {"current": "fixture"}
    result = {
        "context": context,
        "seedArtifact": "target" if context == "fresh-target" or CASES[name][0] == "fresh" else "source",
        "phases": phases,
    }
    try:
        result.update(run_case(plan, name, source, target, rc, image, work, evidence, binary_digests,
                               context=context, phases=phases))
    except Exception as error:
        phases[phases["current"]] = {"pass": False, "error": str(error), "errorType": type(error).__name__}
    finally:
        result["lastPhase"] = phases.pop("current")
    failures = [(phase, row["error"]) for phase, row in phases.items() if not row["pass"]]
    result["pass"] = not failures
    if failures:
        result["error"] = "; ".join(f"{phase}: {error}" for phase, error in failures)
    return result


def record_tier_media(cluster, profile, label, *, source_formats=None):
    actual = capture_pools(cluster.disk_roots(((1, profile),)))
    pool.write_json(cluster.evidence / f"{label}-formats.json", actual)
    if source_formats is not None:
        old, = source_formats
        new, = actual
        pool.require(
            new["deploymentId"] == old["deploymentId"] and new["sets"] == old["sets"]
            and [disk["diskId"] for disk in new["disks"]] == [disk["diskId"] for disk in old["disks"]],
            f"{label}: source media identity changed",
        )
    return actual


def run_legacy_tier_history(source, target, rc, image, work, evidence, binary_digests, timeout):
    phases = {}
    result = {"status": "failed", "phases": phases, "sourceTopology": "1x4-ec2", "warmArtifact": "source"}
    source_nodes = (1,)
    features = Features("tier-history", rc, 2, phases)
    nodes = source_nodes + features.peers
    profile = pool.PoolSpec(1, 4, 2)
    drives = profile.node_drives() | {features.tier_peer: (1,)}
    server_env = {
        "RUSTFS_SCANNER_CYCLE": "10", "RUSTFS_SCANNER_START_DELAY_SECS": "2",
        "RUSTFS_OUTBOUND_ALLOW_ORIGINS": f"http://node{features.tier_peer}:9000",
    }
    phase = "fixture"
    try:
        with pool.fixture(target, image, evidence, "legacy-tier-history", nodes, node_drives=drives,
                          scratch=work, server_env=server_env) as cluster:
            ledger = Ledger()
            phase = "source-history"
            cluster.stage(source_nodes, profile.startup(), profile.stripe_width, profile.parity)
            cluster.start_new(source_nodes, binary=source)
            cluster.wait_ready(source_nodes)
            wait_fixture_write_quorum(cluster, source_nodes, "history-source")
            verify_binaries(cluster, {1: binary_digests["source"]}, "history-source-before-seed")
            features.prepare(cluster, source_nodes, ledger, peer_binary=source)
            verify_binaries(cluster, dict.fromkeys(nodes, binary_digests["source"]), "history-frozen-processes")
            ledger.checkpoint(cluster, source_nodes, "history-seeded")
            features.activate_tier(cluster, 1, ledger, timeout, "frozen-source")
            ledger.checkpoint(cluster, source_nodes, "history-source")
            pool.require(phases["tier-activation-frozen-source"]["pass"], "Frozen source did not complete its tier transitions")
            baseline = features.historical_tier_mapping(cluster, ledger, "history-source")
            formats = record_tier_media(cluster, profile, "history-source")
            warm_process = cluster.processes(features.peers)
            phases[phase] = {"pass": True, "versions": len(baseline)}

            phase = "candidate-upgrade"
            cluster.replace_binary(source_nodes, target, "history-source-stop")
            cluster.wait_ready(source_nodes)
            target_digests = {1: binary_digests["target"], features.tier_peer: binary_digests["source"]}
            versions = ledger.versions[TIER_BUCKET]
            for label in ("history-candidate", "history-candidate-restart"):
                verify_binaries(cluster, target_digests, label)
                pool.require(cluster.processes(features.peers) == warm_process, f"{label}: warm process changed")
                record_tier_media(cluster, profile, label, source_formats=formats)
                ledger.checkpoint(cluster, source_nodes, label)
                features.wait_for_tier(cluster, 1, versions, timeout)
                mapping = features.historical_tier_mapping(cluster, ledger, label)
                pool.require(mapping == baseline, f"{label}: warm location or body changed across the upgrade")
                phases[phase] = {"pass": True, "versions": len(mapping)}
                if label == "history-candidate":
                    phase = "candidate-restart"
                    cluster.stop(source_nodes)
                    cluster.start(source_nodes)
                    cluster.wait_ready(source_nodes)

            phase = "historical-restore"
            historical, = [row for row in versions if not row.latest]
            restore = features.restore_tier_version(cluster, 1, historical, timeout)
            phases[phase] = {"pass": True, "sourceVersionId": historical.version_id, "restore": restore}
            for label in ("history-restored", "history-restored-restart"):
                phase = label
                ledger.checkpoint(cluster, source_nodes, label)
                mapping = features.historical_tier_mapping(cluster, ledger, label)
                pool.require(mapping == baseline, f"{label}: Restore changed the warm object mapping or payload")
                with cluster.s3(1) as s3:
                    status = s3.head_object(Bucket=TIER_BUCKET, Key=historical.key, VersionId=historical.version_id).get("Restore", "")
                pool.require('ongoing-request="false"' in status, f"{label}: historical Restore status changed")
                phases[phase] = {"pass": True, "restore": status}
                if label == "history-restored":
                    phase = "restart-after-restore"
                    cluster.stop(source_nodes)
                    cluster.start(source_nodes)
                    cluster.wait_ready(source_nodes)
                    verify_binaries(cluster, target_digests, "history-restored-restart")
                    pool.require(cluster.processes(features.peers) == warm_process, "Warm process changed after Restore")
            phase = "cleanup"
    except Exception as error:
        phases[phase] = {"pass": False, "error": str(error), "errorType": type(error).__name__}
    if phases and all(row["pass"] for row in phases.values()):
        result["status"] = "passed"
    return result


def run_tier_transaction(bundle, state, inspector, secret, source, target, image, work, evidence, digests, timeout):
    phases = {}
    result = {"status": "failed", "phases": phases}
    profile = intents.SOURCE_PROFILE
    source_nodes = intents.SOURCE_NODES
    warm = (intents.WARM_NODE,)
    drives = profile.node_drives() | {intents.WARM_NODE: (1,)}
    phase = "source-capture"
    try:
        capture = intents.TierCapture.load(bundle / state, state, digests["source"])
        result["mutationId"] = str(capture.mutation)
        with pool.fixture(target, image, evidence, f"legacy-tier-{state}", intents.ALL_NODES, node_drives=drives,
                          server_env={"RUSTFS_OUTBOUND_ALLOW_ORIGINS": f"http://node{intents.WARM_NODE}:9000"},
                          scratch=work, secret=secret) as cluster:
            intents.stage_capture(cluster, capture)
            formats = record_tier_media(cluster, profile, "capture")
            warm_profile = pool.PoolSpec(1, 1, 0)
            pool.write_json(cluster.evidence / "capture-warm-formats.json", capture_pools(
                cluster.disk_roots(((intents.WARM_NODE, warm_profile),)),
            ))
            before = intents.media_etags(cluster, capture, inspector)
            pool.write_json(cluster.evidence / "capture-etags.json", before)
            config = capture.config_etag
            pool.require(intents.matches_etag(before["config"], config)
                         and intents.matches_etag(before["coordinator"], capture.coordinator_etag)
                         and intents.matches_etag(before["peer"], capture.peer_etag),
                         "Offline disks do not contain the captured config generation and both captured intent payloads")
            phases[phase] = {"pass": True, "expiresAtUnixNs": capture.expires_at}

            phase = "candidate-start"
            cluster.stage(warm, "/data/rustfs1")
            cluster.stage(source_nodes, profile.startup(), profile.stripe_width, profile.parity)
            cluster.start_new(warm, binary=source)
            cluster.wait_ready(warm)
            cluster.start_new(source_nodes, binary=target)
            cluster.wait_ready(source_nodes)
            expected = dict.fromkeys(source_nodes, digests["target"]) | {intents.WARM_NODE: digests["source"]}
            verify_binaries(cluster, expected, "candidate")
            ledger = capture.ledger()
            ledger.checkpoint(cluster, source_nodes, "candidate-start")
            phases[phase] = {"pass": True}

            if state == "prepared":
                phase = "prepared-before-expiry"
                unexpired = False
                if time.time_ns() < capture.expires_at:
                    retained = intents.media_etags(cluster, capture, inspector)
                    visible = intents.visible_tier_nodes(cluster, capture.tier_name)
                    pool.write_json(cluster.evidence / "candidate-unexpired-state.json", {
                        "mediaEtags": retained, "visibleTierNodes": visible,
                    })
                    if time.time_ns() < capture.expires_at:
                        pool.require(intents.matches_etag(retained["config"], config) and not visible
                                     and intents.matches_etag(retained["coordinator"], capture.coordinator_etag)
                                     and intents.matches_etag(retained["peer"], capture.peer_etag),
                                     "Candidate did not preserve the unexpired Prepared records and old config")
                        unexpired = True
                phases[phase] = {"pass": unexpired}
                if not unexpired:
                    phases[phase].update({
                        "status": "not-verified", "error": "Captured Prepared intent expired before candidate observations",
                    })
                phase = "restart-after-expiry"
                remaining = (capture.expires_at - time.time_ns()) / 1_000_000_000
                pool.wait_for("recorded source intent expiration", lambda: time.time_ns() >= capture.expires_at,
                              max(remaining, 0) + 4, poll_interval=2)
                cluster.stop(source_nodes)
                cluster.start(source_nodes)
                cluster.wait_ready(source_nodes)
                phases[phase] = {"pass": True}

            phase = "candidate-recovery"
            intents.verify_recovery(cluster, capture, inspector, state, timeout, "candidate-recovered")
            ledger.checkpoint(cluster, source_nodes, "candidate-recovered")
            phases[phase] = {"pass": True}
            phase = "candidate-restart"
            cluster.stop(source_nodes)
            cluster.start(source_nodes)
            cluster.wait_ready(source_nodes)
            verify_binaries(cluster, expected, "candidate-restart")
            intents.verify_recovery(cluster, capture, inspector, state, timeout, "candidate-restart")
            ledger.checkpoint(cluster, source_nodes, "candidate-restart")
            record_tier_media(cluster, profile, "candidate-restart", source_formats=formats)
            phases[phase] = {"pass": True}
            phase = "cleanup"
    except Exception as error:
        phases[phase] = {"pass": False, "error": str(error), "errorType": type(error).__name__}
    failures = [row for row in phases.values() if not row["pass"]]
    if phases and not failures:
        result["status"] = "passed"
    elif failures and all(row.get("status") == "not-verified" for row in failures):
        result["status"] = "not-verified"
    return result


def tier_candidate_compatibility(tier, *, history_required):
    recovery = tier.get("transactionRecovery", {})
    checks = {state: recovery.get(state, {}).get("status", "not-verified") for state in intents.STATES}
    if history_required:
        checks["historicalTransition"] = tier.get("historicalTransition", {}).get("status", "not-verified")
    if "failed" in checks.values():
        status = "failed"
    elif all(value == "passed" for value in checks.values()):
        status = "passed"
    else:
        status = "not-verified"
    return {"status": status, "checks": checks}


def frozen_tier_add_failure(artifact, error):
    if (artifact.source_sha, artifact.sha256) != FROZEN_TIER_ADD_SOURCE:
        return None
    if "HTTP 500:" not in error or "<Code>TierAddFailed</Code>" not in error:
        return None
    if ("Remote tier mutation prepare failed:" in error
            and "Lock acquisition timeout for resource" in error
            and ".rustfs.sys/tier/mutation-intents/records/" in error):
        return "prepare-lock-timeout"
    if ("Remote tier mutation commit failed: Remote tier mutation committed replay failed:" in error
            and "tier mutation peer store error: Precondition failed" in error):
        return "commit-replay-precondition"
    return None


def candidate_qualification(plan, cases, tier):
    decisions = {}
    for name in plan.cases:
        if "original" not in plan.contexts:
            decisions[name] = {"status": "not-verified", "requiredContext": "original"}
            continue
        case = cases[name]
        if case["pass"]:
            decisions[name] = {"status": "passed", "evidenceContext": "original"}
            continue
        phases = case.get("phases", {})
        failures = {phase for phase, details in phases.items() if not details["pass"]}
        source_error = phases.get("tier-activation-source", {}).get("error") or ""
        limitation = frozen_tier_add_failure(plan.source, source_error) if name in TIER_CASES else None
        if limitation and failures == {"tier-activation-source"}:
            alternate = case.get("continuations", {}).get("tier-after-upgrade")
            status = "not-verified" if alternate is None else ("passed" if alternate["pass"] else "failed")
            decisions[name] = {"status": status, "sourceLimitation": limitation, "requiredContext": "tier-after-upgrade"}
        else:
            decisions[name] = {"status": "failed", "evidenceContext": "original"}
            if limitation:
                decisions[name]["sourceLimitation"] = limitation

    statuses = [decision["status"] for decision in decisions.values()]
    if tier is not None:
        statuses.append(tier["candidateCompatibility"]["status"])
    if "failed" in statuses:
        status = "failed"
    elif all(value == "passed" for value in statuses):
        status = "passed"
    else:
        status = "not-verified"
    return {"status": status, "cases": decisions}


def main(argv=None):
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--case", action="append", choices=tuple(CASES), help="Replace default case selection")
    parser.add_argument("--evidence-dir", type=Path)
    parser.add_argument("--scratch", type=Path, help="Linux filesystem for independent temporary drives")
    parser.add_argument("--artifact-cache", type=Path, help="Read previously verified artifacts and the cached Docker image")
    parser.add_argument("--prefetch", action="store_true", help="Download pinned packages and Docker image, then exit")
    parser.add_argument("--plan", action="store_true", help="Validate and print configuration without running the fixture")
    parser.add_argument("--tier-transaction-bundle", type=Path, help="Stopped lab captures for both source TierAdd interruption states")
    parser.add_argument("--tier-transaction-inspector", type=Path, help="Path to the RustFS dump_fileinfo offline metadata inspector")
    args = parser.parse_args(argv)
    try:
        plan = Plan.load(args.config.resolve(), args.case)
        if args.plan:
            print(json.dumps(asdict(plan), indent=2))
            return 0
        pool.require(sys.platform == "linux", "Run on an isolated Linux Docker host")
        cache = args.artifact_cache.resolve() if args.artifact_cache else None
        if args.prefetch:
            pool.require(cache is not None, "--prefetch requires --artifact-cache")
            cache.mkdir(parents=True, exist_ok=False)
            pool.run("docker", "pull", plan.fixture_image, timeout=600)
            for artifact in (plan.source, plan.target, plan.rc):
                if artifact and not (cache / artifact.sha256).exists():
                    artifact.download(cache / artifact.sha256)
            return 0
        pool.require(args.evidence_dir is not None, "--evidence-dir is required")
        evidence = args.evidence_dir.resolve()
        evidence.mkdir(parents=True, exist_ok=False)
        work = args.scratch.resolve(strict=True) if args.scratch else None
        bundle = args.tier_transaction_bundle.resolve(strict=True) if args.tier_transaction_bundle else None
        inspector = args.tier_transaction_inspector.resolve(strict=True) if args.tier_transaction_inspector else None
        pool.require(bool(bundle) == bool(inspector), "Supply both Tier transaction bundle and inspector paths")
        secret = os.environ.get("RUSTFS_TIER_FIXTURE_SECRET")
        if bundle is not None:
            pool.require(bundle.is_dir() and inspector.is_file() and os.access(inspector, os.X_OK),
                         "Tier replay requires a capture directory and executable offline metadata inspector")
            pool.require(secret is not None and len(secret) >= 8, "Restore the disposable capture credentials from RUSTFS_TIER_FIXTURE_SECRET")
    except (KeyError, TypeError, OSError, ValueError, AssertionError) as error:
        parser.error(str(error))

    report = {"schema": 2, "pass": False, "plan": asdict(plan), "cases": {}}
    try:
        with tempfile.TemporaryDirectory(prefix="rustfs-upgrade-artifacts-", dir=work) as directory:
            root = Path(directory)
            if cache is None:
                pool.run("docker", "pull", plan.fixture_image, timeout=600)
            image = pool.run("docker", "image", "inspect", "--format", "{{.Id}}", plan.fixture_image)
            report["image"] = image
            source, report["source"] = plan.source.prepare(root / "source", image, cache=cache)
            target, report["target"] = plan.target.prepare(root / "target", image, cache=cache)
            rc = None
            if plan.rc:
                rc, report["rc"] = plan.rc.prepare(root / "cli", image, "rc", cache=cache)
            digests = {role: report[role]["binarySha256"] for role in ("source", "target")}
            tier_cases = TIER_CASES.intersection(plan.cases)
            tier = report.setdefault("tierQualification", {}) if bundle or tier_cases else None
            if tier is not None:
                tier["transactionRecovery"] = {state: {"status": "not-verified"} for state in intents.STATES}
                if bundle is not None:
                    for state in intents.STATES:
                        print(f"legacy-tier-{state}: START", flush=True)
                        result = run_tier_transaction(bundle, state, inspector, secret, source, target, image, work,
                                                      evidence, digests, plan.timeout)
                        tier["transactionRecovery"][state] = result
                        print(f"legacy-tier-{state}: {result['status']}", flush=True)
                        pool.write_json(evidence / "report.json", report)
            if "original" in plan.contexts and tier_cases:
                print("legacy-tier-history: START", flush=True)
                tier["historicalTransition"] = run_legacy_tier_history(
                    source, target, rc, image, work, evidence, digests, plan.timeout,
                )
                print(f"legacy-tier-history: {tier['historicalTransition']['status']}", flush=True)
                pool.write_json(evidence / "report.json", report)
            for name in plan.cases:
                row = {"pass": False, "continuations": {}}
                report["cases"][name] = row
                for context in ("original", *follow_up_contexts(name)):
                    if context not in plan.contexts or (context != "original" and row["pass"]):
                        continue
                    if (context == "bucket-metadata-after-upgrade" and "original" in plan.contexts
                            and "bucket incarnation metadata is not authoritative" not in row.get("error", "")):
                        continue
                    print(f"{name} [{context}]: START", flush=True)
                    output = evidence if context == "original" else evidence / "continuations" / context
                    output.mkdir(parents=True, exist_ok=True)
                    attempt = run_attempt(plan, name, source, target, rc, image, work, output, digests, context)
                    if context == "original":
                        row.update(attempt)
                    else:
                        row["continuations"][context] = attempt
                    print(f"{name} [{context}]: {attempt}", flush=True)
                    pool.write_json(evidence / "report.json", report)
        if tier is not None:
            tier["candidateCompatibility"] = tier_candidate_compatibility(tier, history_required=bool(tier_cases))
        report["originalPass"] = "original" in plan.contexts and all(report["cases"][name]["pass"] for name in plan.cases)
        report["candidateQualification"] = candidate_qualification(plan, report["cases"], tier)
        report["pass"] = report["candidateQualification"]["status"] == "passed"
    except Exception as error:
        report["error"] = str(error)
        print(str(error), file=sys.stderr)
    finally:
        pool.write_json(evidence / "report.json", report)
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
