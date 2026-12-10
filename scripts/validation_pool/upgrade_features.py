"""Feature workloads and faults that span the upgrade fixture's checkpoints."""

from contextlib import nullcontext
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import os
import subprocess

from botocore.exceptions import ClientError

from . import expansion_gate as pool
from .upgrade_integrity import (
    Version, create_fixture_bucket, delete_noncurrent_version, delete_with_marker, expect_absent, list_pages, local_object_reads,
    overwrite_version, payload, put, seed_versions, stream_digest, verify_object, verify_version_inventory, verify_versions,
    wait_fixture_write_quorum,
)

EXPIRY_BUCKET = "upgrade-expiry"
TIER_BUCKET = "upgrade-tier"
REMOTE_TIER = "upgrade-tier-remote"
REPL_BUCKET = "upgrade-replication"
REPL_HISTORY_KEY = "history/2"
REPL_OUTAGE_KEY = "queued/during-peer-outage"
TIER_CLASS = "UPGRADEWARM"


def replication_read_receipt(s3, operation, key, version=None):
    read = {
        "HeadObject": s3.head_object,
        "GetObject": s3.get_object,
        "GetObjectTagging": s3.get_object_tagging,
    }[operation]
    args = {"Bucket": REPL_BUCKET, "Key": key}
    if version is not None:
        args["VersionId"] = version
    try:
        reply = read(**args)
    except ClientError as error:
        reply = error.response
    metadata = reply["ResponseMetadata"]
    headers = metadata.get("HTTPHeaders", {})
    receipt = {"status": metadata["HTTPStatusCode"], "requestId": metadata.get("RequestId"),
               "code": reply.get("Error", {}).get("Code"),
               "versionId": reply.get("VersionId") or headers.get("x-amz-version-id"),
               "deleteMarker": reply.get("DeleteMarker", headers.get("x-amz-delete-marker"))}
    if "Body" in reply:
        receipt["size"], receipt["sha256"] = stream_digest(reply)
    if "TagSet" in reply:
        receipt["tags"] = reply["TagSet"]
    return receipt


@dataclass(frozen=True)
class Fault:
    kind: str
    node: int
    key: str | None = None
    progress: dict | None = None


class ScannerWindowUnavailable(AssertionError):
    pass


def missing_node_shards(cluster, node, ledger, active, label, phases):
    key = f"heal/{label}"
    group = tuple(member for member in active if member != node)
    cluster.stop((node,))
    with cluster.s3(group[0]) as s3:
        _, ledger.plain[pool.BUCKET][key] = put(s3, pool.BUCKET, key, payload(key, 3 * 1024 * 1024))
    pool.require(not node_shards(cluster, node, key), f"{label}: target already contains shards")
    ledger.record_checkpoint(cluster, group, label, phases)
    return Fault("heal", node, key=key)


def node_shards(cluster, node, key):
    return sorted(
        str(root.relative_to(cluster.data(node)))
        for root in cluster.data(node).glob(f"*/{pool.BUCKET}/{key}/xl.meta")
        if root.is_file() and root.stat().st_size
    )


def inject_before_upgrade(cluster, active, name, ledger, phases):
    if name.startswith("legacy-heal"):
        return missing_node_shards(cluster, active[-1], ledger, active, "legacy-node-down", phases)
    return None


def inject_before_expansion(cluster, active, name, ledger, timeout, phases):
    if name.startswith("heal") or name.startswith("all-features"):
        fault = missing_node_shards(cluster, active[-1], ledger, active, "pre-expand-node-down", phases)
        cluster.start((fault.node,))
        cluster.wait_ready(active)
        return fault
    if not name.startswith("scanner"):
        return None

    def scanning():
        observed = {}
        for node in active:
            status = cluster.admin_ok(node, "GET", "/scanner/status")
            metrics = status.get("metrics", {})
            observed[node] = {
                "enabled": status.get("enabled"), "schedule": status.get("cycle_schedule"),
                "currentCycle": metrics.get("current_cycle"), "active": metrics.get("current_cycle_active"),
            }
            if metrics.get("current_cycle_active") is True and status.get("enabled") is True:
                progress = pool.extract_scanner_progress(cluster.admin_ok(node, "GET", "/datausageinfo"))
                return node, progress, observed[node]
        pool.write_json(cluster.evidence / "scanner-poll.json", observed)
        return None

    try:
        owner, before, status = pool.wait_for("active scanner cycle before fault", scanning, timeout, poll_interval=0.15)
    except AssertionError as error:
        raise ScannerWindowUnavailable(str(error)) from error
    pool.write_json(cluster.evidence / "scanner-before-crash.json", {"owner": owner, "progress": before, "status": status})
    pool.run("docker", "kill", cluster.name(owner))
    survivors = tuple(node for node in active if node != owner)
    try:
        ledger.record_checkpoint(cluster, survivors, "scanner-owner-down", phases)
    finally:
        cluster.start((owner,))
    cluster.wait_ready(active)
    ledger.record_checkpoint(cluster, active, "scanner-owner-restarted", phases)
    return Fault("scanner", owner, progress=before)


def verify_recovery(cluster, nodes, ledger, fault, timeout):
    if fault.kind == "heal":
        def repaired():
            return node_shards(cluster, fault.node, fault.key)

        shards = pool.wait_for(f"healed shards on node{fault.node} for {fault.key}", repaired, timeout)
        label = "legacy-heal" if "legacy" in fault.key else "post-expand-heal"
        pool.write_json(cluster.evidence / f"{label}-shards.json", {"key": fault.key, "restored": shards})
        ledger.checkpoint(cluster, nodes, label)
        return

    def published():
        snapshot = pool.extract_scanner_progress(cluster.admin_ok(fault.node, "GET", "/datausageinfo"))
        before, current = fault.progress.get("scanner_cycle"), snapshot.get("scanner_cycle")
        if current is not None and current > (before or 0):
            return snapshot
        before_update, current_update = fault.progress.get("last_update"), snapshot.get("last_update")
        if current_update and (
            (before_update and current_update > before_update)
            or (not before_update and (snapshot.get("objects_total_count") or 0) > 0)
        ):
            return snapshot
        return None

    snapshot = pool.wait_for("new Scanner publication after owner crash", published, timeout)
    pool.write_json(cluster.evidence / "scanner-after-crash.json", snapshot)
    ledger.checkpoint(cluster, nodes, "scanner-recovered")


class Features:
    def __init__(self, name, rc, peer, phases):
        both = name.startswith("all-features")
        self.expiry = both or name.startswith("ilm")
        self.tier = both or name.startswith("tier")
        self.replication = both or name.startswith("replication")
        self.replica = peer if self.replication else None
        self.tier_peer = peer + int(self.replication) if self.tier else None
        self.peers = tuple(node for node in (self.replica, self.tier_peer) if node is not None)
        self.rc = rc
        self.phases = phases
        self.replica_pending_deletes = []
        self.replica_delete_receipts = []
        self.replica_purged_versions = []

    def _cli(self, cluster, *args):
        config = cluster.sandbox / "rc-config"
        config.mkdir(exist_ok=True)
        completed = subprocess.run(
            [
                "docker", "run", "--rm", "--pull=never", "--network", cluster.network,
                "--user", f"{os.getuid()}:{os.getgid()}",
                "--mount", f"type=bind,source={self.rc},target=/opt/rc,readonly",
                "--mount", f"type=bind,source={config},target=/rc-config",
                "--env", "RC_CONFIG_DIR=/rc-config", "--entrypoint", "/opt/rc", cluster.image, *args,
            ],
            capture_output=True, text=True, timeout=60, check=False,
        )
        text = (completed.stdout + completed.stderr).replace(cluster.secret, "[REDACTED]")
        pool.require(completed.returncode == 0, f"rc {args[0]} failed: {text.strip()}")

    def _rules(self, client, ledger, bucket, rules):
        client.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": rules})
        ledger.lifecycle[bucket] = client.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]

    def prepare(self, cluster, nodes, ledger, *, marker_only=False, peer_binary=None):
        source = nodes[0]
        if self.peers:
            cluster.stage(self.peers, "/data/rustfs1")
            cluster.start_new(self.peers, binary=peer_binary)
            cluster.wait_ready(self.peers)
            wait_fixture_write_quorum(cluster, self.peers, "feature-peer")
            aliases = [("source", source)]
            if self.replica is not None:
                aliases.append(("peer", self.replica))
            for name, node in aliases:
                self._cli(cluster, "alias", "set", name, f"http://node{node}:9000",
                          cluster.credentials.access_key, cluster.secret)
        with cluster.s3(source) as s3:
            if self.expiry:
                create_fixture_bucket(s3, EXPIRY_BUCKET, self.phases, node=source)
                ledger.plain[EXPIRY_BUCKET] = {}
                for key in ("keep", "expire"):
                    _, ledger.plain[EXPIRY_BUCKET][key] = put(s3, EXPIRY_BUCKET, key, payload(key, 128))
                self._rules(s3, ledger, EXPIRY_BUCKET, [{
                    "ID": "expiration", "Filter": {"Prefix": "expire"}, "Status": "Disabled",
                    "Expiration": {"Date": datetime(2026, 1, 1, tzinfo=timezone.utc)},
                }])
            if self.tier:
                with cluster.s3(self.tier_peer) as peer:
                    create_fixture_bucket(peer, REMOTE_TIER, self.phases, node=self.tier_peer)
                create_fixture_bucket(s3, TIER_BUCKET, self.phases, node=source)
                s3.put_bucket_versioning(Bucket=TIER_BUCKET, VersioningConfiguration={"Status": "Enabled"})
                ledger.versioning[TIER_BUCKET] = "Enabled"
                ledger.versions[TIER_BUCKET] = []
                self.tier_put(s3, ledger, "old/transitioned", payload("old/historical", 65537))
                self.tier_put(s3, ledger, "old/transitioned", payload("old/current", 65539))
            if self.replication:
                with cluster.s3(self.replica) as peer:
                    create_fixture_bucket(peer, REPL_BUCKET, self.phases, node=self.replica)
                    peer.put_bucket_versioning(Bucket=REPL_BUCKET, VersioningConfiguration={"Status": "Enabled"})
                create_fixture_bucket(s3, REPL_BUCKET, self.phases, node=source)
                s3.put_bucket_versioning(Bucket=REPL_BUCKET, VersioningConfiguration={"Status": "Enabled"})
                replicate = "delete-marker,existing-objects" if marker_only else "delete,delete-marker,existing-objects"
                self._cli(
                    cluster, "bucket", "replication", "add", f"source/{REPL_BUCKET}", "--remote-bucket",
                    f"peer/{REPL_BUCKET}", "--replicate", replicate,
                    "--healthcheck-seconds", "1", "--force",
                )
                ledger.replication[REPL_BUCKET] = s3.get_bucket_replication(Bucket=REPL_BUCKET)["ReplicationConfiguration"]
                pool.require(ledger.replication[REPL_BUCKET].get("Rules"), "Expected active bucket replication")
                seed_versions(s3, ledger, REPL_BUCKET)

    def verify_marker_only_purge(self, cluster, nodes, ledger, timeout):
        key = "legacy-rule/marker-purge"
        body = payload(key, 4097)
        receipt = {}
        rows = ledger.versions[REPL_BUCKET]
        with cluster.s3(nodes[0]) as source, cluster.s3(self.replica) as peer:
            configured = source.get_bucket_replication(Bucket=REPL_BUCKET)["ReplicationConfiguration"]["Rules"]
            pool.require(configured and all(rule.get("DeleteReplication", {}).get("Status") != "Enabled"
                                           and rule.get("DeleteMarkerReplication", {}).get("Status") == "Enabled"
                                           for rule in configured), "Expected the marker-only source rule after upgrade")
            written, data = put(source, REPL_BUCKET, key, body)
            version = written["VersionId"]
            rows.append(Version(key, version, True, data))

            def target_versions():
                return peer.list_object_versions(Bucket=REPL_BUCKET, Prefix=key)

            def readbacks(label):
                receipt[label] = checked = {}
                for node in (*nodes, self.replica):
                    with cluster.s3(node) as s3, local_object_reads(s3):
                        reply = s3.get_object(Bucket=REPL_BUCKET, Key=key, VersionId=version)
                        size, digest = stream_digest(reply)
                        checked[node] = {"versionId": reply.get("VersionId"), "size": size, "sha256": digest}
                        pool.require((size, digest) == (data.size, data.sha256), f"node{node}: legacy rule changed the object body")

            try:
                pool.wait_for("the legacy rule's original replica", lambda: any(
                    row["VersionId"] == version for row in target_versions().get("Versions", [])
                ), timeout, poll_interval=0.10)
                readbacks("before-marker")
                created = delete_with_marker(source, ledger, REPL_BUCKET, key)
                marker = created["VersionId"]
                receipt["create"] = {"status": created["ResponseMetadata"]["HTTPStatusCode"], "versionId": marker}

                def marker_on_target():
                    return any(row["VersionId"] == marker for row in target_versions().get("DeleteMarkers", []))

                try:
                    pool.wait_for("the marker from the legacy rule", marker_on_target, 30, poll_interval=0.10)
                    readbacks("marker-visible")
                finally:
                    purged = source.delete_object(Bucket=REPL_BUCKET, Key=key, VersionId=marker)
                    receipt["purge"] = {"status": purged["ResponseMetadata"]["HTTPStatusCode"],
                                        "versionId": purged.get("VersionId")}
                    rows[:] = [row for row in rows if row.key != key]
                    rows.append(Version(key, version, True, data))
                pool.require(receipt["create"]["status"] == receipt["purge"]["status"] == 204
                             and receipt["purge"]["versionId"] == marker,
                             "The source did not accept both marker operations")
                try:
                    pool.wait_for("legacy watcher removes the exact target marker", lambda: not marker_on_target(),
                                  25, poll_interval=0.10)
                    receipt["targetMarkerPurged"] = True
                finally:
                    readbacks("after-source-purge")
            finally:
                pool.write_json(cluster.evidence / "replication-marker-only-receipts.json", receipt)

    def activate_tier(self, cluster, node, ledger, timeout, stage):
        self._run_feature_phases(f"activation-{stage}", {"tier": self.tier}, self._activate_tier,
                                 cluster, node, ledger, timeout)

    def _activate_tier(self, _feature, cluster, node, ledger, timeout):
        self._cli(
            cluster, "ilm", "tier", "add", "rustfs", TIER_CLASS, "source", "--endpoint",
            f"http://node{self.tier_peer}:9000", "--access-key", cluster.credentials.access_key,
            "--secret-key", cluster.secret, "--bucket", REMOTE_TIER,
        )
        with cluster.s3(node) as s3:
            self._rules(s3, ledger, TIER_BUCKET, [self.tier_rule("old/")])
        self.wait_for_tier(cluster, node, ledger.versions[TIER_BUCKET], timeout)

    @staticmethod
    def tier_put(s3, ledger, key, payload_bytes):
        rows = ledger.versions[TIER_BUCKET]
        reply, data = put(s3, TIER_BUCKET, key, payload_bytes)
        version_id = reply.get("VersionId")
        pool.require(version_id and version_id != "null", "Tier fixture PUT omitted its version ID")
        rows[:] = [replace(row, latest=False) if row.key == key else row for row in rows]
        rows.append(Version(key, version_id, True, data))

    @staticmethod
    def tier_rule(prefix):
        return {"ID": prefix.rstrip("/"), "Filter": {"Prefix": prefix}, "Status": "Enabled",
                "Transitions": [{"Days": 0, "StorageClass": TIER_CLASS}],
                "NoncurrentVersionTransitions": [{"NoncurrentDays": 0, "StorageClass": TIER_CLASS}]}

    def wait_for_tier(self, cluster, node, versions, timeout):
        def ready():
            with cluster.s3(node) as s3:
                return all(
                    s3.head_object(Bucket=TIER_BUCKET, Key=row.key, VersionId=row.version_id).get("StorageClass") == TIER_CLASS
                    for row in versions
                )

        pool.wait_for("tiered fixture objects", ready, timeout, poll_interval=2)

    def historical_tier_mapping(self, cluster, ledger, label):
        versions = ledger.versions[TIER_BUCKET]
        source_by_body = {(row.data.size, row.data.sha256): row for row in versions}
        pool.require(len(source_by_body) == len(versions), "Historical tier versions must have distinct payloads")
        remote_objects = []
        with cluster.s3(self.tier_peer) as remote:
            for page in list_pages(remote, "list_objects_v2", REMOTE_TIER, len(versions)):
                for item in page.get("Contents", []):
                    key = item["Key"]
                    reply = remote.get_object(Bucket=REMOTE_TIER, Key=key)
                    size, digest = stream_digest(reply)
                    source = source_by_body.get((size, digest))
                    remote_objects.append({
                        "remoteKey": key, "remoteVersionId": reply.get("VersionId"), "size": size, "sha256": digest,
                        "sourceKey": source.key if source else None, "sourceVersionId": source.version_id if source else None,
                    })
        mapping = sorted(remote_objects, key=lambda row: row["remoteKey"])
        pool.write_json(cluster.evidence / f"{label}-tier-mapping.json", mapping)
        expected = {(row.key, row.version_id) for row in versions}
        associated = {(row["sourceKey"], row["sourceVersionId"]) for row in mapping}
        pool.require(
            associated == expected and len(mapping) == len(versions)
            and len({row["remoteKey"] for row in mapping}) == len(versions),
            f"{label}: each historical source version must have exactly one matching warm object",
        )
        return mapping

    def check_replica(self, cluster, ledger, label, timeout):
        versions = ledger.versions[REPL_BUCKET]

        def exact_replica():
            properties = []
            with cluster.s3(self.replica) as remote, local_object_reads(remote):
                try:
                    verify_versions(remote, REPL_BUCKET, versions, replica_properties=properties)
                except (AssertionError, ClientError) as error:
                    if isinstance(error, ClientError) and error.response["ResponseMetadata"]["HTTPStatusCode"] not in (404, 503):
                        raise
                    pool.write_json(cluster.evidence / f"{label}-replication-retry.json", {
                        "targetNode": self.replica, "mismatch": str(error),
                    })
                    return None
            return {"targetNode": self.replica, "versions": len(versions), "propertyMismatches": properties,
                    "verifiedObjectsAndVersions": sum(row.data is not None for row in versions)}

        try:
            receipt = pool.wait_for("replicated versions, delete markers, and payloads on the target", exact_replica,
                                    timeout, poll_interval=2)
        except AssertionError:
            self._record_unconverged_payloads(cluster, label, versions)
            raise
        self._record_replica(cluster, label, receipt)

    def _record_unconverged_payloads(self, cluster, label, versions):
        checks = []
        with cluster.s3(self.replica) as remote, local_object_reads(remote):
            for row in versions:
                if row.data is None:
                    continue
                check = {"key": row.key, "versionId": row.version_id, "propertyMismatches": []}
                checks.append(check)
                try:
                    verify_object(remote, REPL_BUCKET, row.key, row.data, row.version_id,
                                  replica_properties=check["propertyMismatches"])
                except Exception as error:
                    check["error"] = str(error)
                else:
                    check.update(size=row.data.size, sha256=row.data.sha256)
        pool.write_json(cluster.evidence / f"{label}-replication-unconverged-payloads.json", {
            "targetNode": self.replica, "objects": checks,
        })

    def _check_source_marker_reads(self, route, cluster, nodes, ledger, label):
        markers = [row for row in ledger.versions[REPL_BUCKET] if row.latest and row.data is None]
        receipts, failures = {}, []
        for node in nodes:
            checks = receipts[node] = []
            with cluster.s3(node) as s3:
                access = local_object_reads(s3, include_tagging=True) if route == "replication-local-reads" else nullcontext()
                with access:
                    for marker in markers:
                        # The original source's seed markers provide a
                        # visibility baseline. Check exact headers and
                        # explicit-marker reads for the acknowledged upgrade
                        # operation while the target may still be behind.
                        post_upgrade = marker.key == REPL_HISTORY_KEY
                        selectors = [(None, 404)]
                        if post_upgrade:
                            selectors.append((marker.version_id, 405))
                        for version, expected_status in selectors:
                            reads = {"key": marker.key, "expectedMarkerVersionId": marker.version_id}
                            if version:
                                reads["selector"] = version
                            checks.append(reads)
                            for operation in ("HeadObject", "GetObject"):
                                receipt = self._record_source_read(s3, reads, operation, marker.key, version)
                                mismatch = post_upgrade and (
                                    receipt.get("deleteMarker") not in (True, "true") or receipt.get("versionId") != marker.version_id
                                )
                                if receipt.get("status") != expected_status or receipt.get("code") == "NoSuchBucket" or mismatch:
                                    failures.append(f"node{node} {marker.key} {version or 'current'} {operation}: {receipt}")
                    for version in self.replica_purged_versions:
                        reads = {"key": REPL_HISTORY_KEY, "purgedVersionId": version}
                        checks.append(reads)
                        for operation in ("HeadObject", "GetObject", "GetObjectTagging"):
                            receipt = self._record_source_read(s3, reads, operation, REPL_HISTORY_KEY, version)
                            expected_code = operation == "HeadObject" or receipt.get("code") == "NoSuchVersion"
                            if receipt.get("status") != 404 or not expected_code or receipt.get("deleteMarker") in (True, "true"):
                                failures.append(f"node{node} {REPL_HISTORY_KEY} {version} {operation}: {receipt}")
        pool.write_json(cluster.evidence / f"{label}-{route}.json", receipts)
        pool.require(not failures, f"{route}: source deletion semantics differed: {', '.join(failures)}")

    @staticmethod
    def _record_source_read(s3, reads, operation, key, version):
        try:
            receipt = replication_read_receipt(s3, operation, key, version)
        except Exception as error:
            receipt = {"error": str(error)}
        reads[operation] = receipt
        return receipt

    def _check_replication_source(self, cluster, nodes, ledger, label):
        self._run_feature_phases(label, {"replication-local-reads": True, "replication-proxy-reads": True},
                                 self._check_source_marker_reads, cluster, nodes, ledger, label)

    def _record_replica(self, cluster, label, receipt):
        if receipt["propertyMismatches"]:
            failure = self.phases.setdefault("replication-object-properties", {
                "pass": False, "error": "Replica metadata or tags differ after inventory and payload verification",
                "mismatchCounts": {},
            })
            failure["mismatchCounts"][label] = len(receipt["propertyMismatches"])
        pool.write_json(cluster.evidence / f"{label}-replication.json", receipt)

    def checkpoint(self, cluster, nodes, ledger, label, timeout):
        if self.replication:
            self._check_replication_source(cluster, nodes, ledger, label)
        self._run_feature_phases(
            label, {"replication-target-convergence": self.replication, "tier": TIER_BUCKET in ledger.lifecycle},
            self._checkpoint, cluster, ledger, label, timeout,
        )

    def _checkpoint(self, feature, cluster, ledger, label, timeout):
        if feature == "replication-target-convergence":
            self.check_replica(cluster, ledger, label, timeout)
        else:
            expected = sorted((row.data.size, row.data.sha256) for row in ledger.versions[TIER_BUCKET])
            with cluster.s3(self.tier_peer) as remote:
                rows = (row for page in remote.get_paginator("list_objects_v2").paginate(Bucket=REMOTE_TIER)
                        for row in page.get("Contents", []))
                actual = sorted(
                    stream_digest(remote.get_object(Bucket=REMOTE_TIER, Key=row["Key"])) for row in rows
                )
            pool.require(actual == expected, f"{label}: remote tier inventory or payloads differ")
            pool.write_json(cluster.evidence / f"{label}-tier.json", {"contents": actual})

    def begin_operations(self, cluster, nodes, ledger):
        run = {
            "replication": self.replication,
            "expiry": self.expiry,
            "tier": TIER_BUCKET in ledger.lifecycle,
        }
        return self._run_feature_phases("begin", run, self._begin, cluster, nodes, ledger)

    def _run_feature_phases(self, stage, features, action, *args):
        successes = {}
        for name, enabled in features.items():
            if not enabled:
                continue
            label = f"{name}-{stage}"
            try:
                action(name, *args)
            except Exception as error:
                self.phases[label] = {"pass": False, "error": str(error), "errorType": type(error).__name__}
            else:
                self.phases[label] = {"pass": True}
                successes[name] = True
        return successes

    def _begin(self, feature, cluster, nodes, ledger):
        if feature == "replication":
            cluster.stop((self.replica,))
        with cluster.s3(nodes[0]) as s3:
            if feature == "replication":
                key = REPL_OUTAGE_KEY
                reply, data = put(s3, REPL_BUCKET, key, payload("replication-backlog", 2049))
                version = reply.get("VersionId")
                pool.require(version, "Backlog PUT omitted its version ID")
                ledger.versions[REPL_BUCKET].append(Version(key, version, True, data))
                status = s3.head_object(Bucket=REPL_BUCKET, Key=key, VersionId=version).get("ReplicationStatus")
                pool.require(status in ("PENDING", "FAILED"), f"Outbound work was not queued during the outage: {status!r}")
                pool.write_json(cluster.evidence / "replication-peer-down.json", {"key": key, "version": version, "status": status})
                deleted = next(row for row in ledger.versions[REPL_BUCKET]
                               if row.key == REPL_HISTORY_KEY and row.data is not None and not row.latest)
                overwrite_version(s3, ledger, REPL_BUCKET, REPL_HISTORY_KEY)
                self.replica_pending_deletes = [deleted.version_id, None]
                try:
                    self._delete_replica_versions(s3, ledger)
                except ClientError as error:
                    if error.response["ResponseMetadata"]["HTTPStatusCode"] != 503:
                        raise
                    self.phases["replication-delete-while-peer-down"] = {"pass": False, "error": str(error)}
            elif feature == "expiry":
                ledger.expiry_pending[EXPIRY_BUCKET] = {"expire": ledger.plain[EXPIRY_BUCKET].pop("expire")}
                self._rules(s3, ledger, EXPIRY_BUCKET, [dict(ledger.lifecycle[EXPIRY_BUCKET][0], Status="Enabled")])
            else:
                self.tier_put(s3, ledger, "new/transitioned", payload("new/transitioned", 98305))
                self._rules(s3, ledger, TIER_BUCKET, [self.tier_rule("old/"), self.tier_rule("new/")])

    def settle_operations(self, cluster, nodes, ledger, started, timeout):
        if self.replication and not cluster.state(self.replica)["Running"]:
            self._run_feature_phases("peer-recovery", {"replication": True}, self._restart_peer, cluster)
        self._run_feature_phases("settle", started, self._settle, cluster, nodes, ledger, timeout)

    def _restart_peer(self, _feature, cluster):
        cluster.start((self.replica,))
        cluster.wait_ready((self.replica,))

    def _delete_replica_versions(self, s3, ledger):
        while self.replica_pending_deletes:
            version = self.replica_pending_deletes[0]
            if version is None:
                reply = delete_with_marker(s3, ledger, REPL_BUCKET, REPL_HISTORY_KEY)
            else:
                reply = delete_noncurrent_version(s3, ledger, REPL_BUCKET, REPL_HISTORY_KEY, version)
                self.replica_purged_versions.append(version)
            response = reply.get("ResponseMetadata", {})
            self.replica_delete_receipts.append({
                "action": "create-marker" if version is None else "purge-version",
                "versionId": reply.get("VersionId") if version is None else version,
                "status": response.get("HTTPStatusCode"),
                "requestId": response.get("RequestId"),
            })
            self.replica_pending_deletes.pop(0)

    def _verify_replica_backlog(self, _feature, cluster, ledger, timeout):
        queued = next(row for row in ledger.versions[REPL_BUCKET] if row.key == REPL_OUTAGE_KEY)

        def readable():
            properties = []
            try:
                with cluster.s3(self.replica) as s3, local_object_reads(s3):
                    verify_object(s3, REPL_BUCKET, queued.key, queued.data, queued.version_id, replica_properties=properties)
            except ClientError as error:
                if error.response["ResponseMetadata"]["HTTPStatusCode"] != 404:
                    raise
                return None
            return {"versionId": queued.version_id, "size": queued.data.size, "sha256": queued.data.sha256,
                    "propertyMismatches": properties}

        receipt = pool.wait_for("full read of the version queued during the peer outage", readable, timeout, poll_interval=2)
        self._record_replica(cluster, "replication-backlog-recovered", receipt)

    def _retry_replica_deletes(self, _feature, cluster, nodes, ledger, timeout):
        def verified_source():
            for node in nodes:
                try:
                    with cluster.s3(node) as s3:
                        verify_version_inventory(s3, REPL_BUCKET, ledger.versions[REPL_BUCKET], key=REPL_HISTORY_KEY)
                except ClientError as error:
                    if error.response["ResponseMetadata"]["HTTPStatusCode"] != 503:
                        raise
                else:
                    return node
            return None

        # A lost response to a marker creation must not produce a second marker.
        # Reconcile the affected key before replaying the remaining requests.
        node = pool.wait_for("source replication inventory before retrying deletes", verified_source, timeout)
        with cluster.s3(node) as s3:
            self._delete_replica_versions(s3, ledger)
            verify_version_inventory(s3, REPL_BUCKET, ledger.versions[REPL_BUCKET], key=REPL_HISTORY_KEY)
        pool.write_json(cluster.evidence / "replication-delete-retry.json", {"verifiedSourceNode": node})

    def _settle(self, feature, cluster, nodes, ledger, timeout):
        if feature == "replication":
            self._run_feature_phases("backlog-read", {"replication": True}, self._verify_replica_backlog,
                                     cluster, ledger, timeout)
            self._run_feature_phases("retry", {"replication-source-delete": bool(self.replica_pending_deletes)},
                                     self._retry_replica_deletes, cluster, nodes, ledger, timeout)
            self._check_replication_source(cluster, nodes, ledger, "peer-recovered")
            self._run_feature_phases("peer-recovered", {"replication-target-convergence": True},
                                     self._checkpoint, cluster, ledger, "replication-recovered", timeout)
        elif feature == "expiry":
            def expired():
                with cluster.s3(nodes[0]) as s3:
                    try:
                        s3.head_object(Bucket=EXPIRY_BUCKET, Key="expire")
                    except ClientError as error:
                        if error.response["ResponseMetadata"]["HTTPStatusCode"] == 404:
                            return True
                        raise
                    verify_object(s3, EXPIRY_BUCKET, "expire", ledger.expiry_pending[EXPIRY_BUCKET]["expire"])
                return False

            pool.wait_for("ILM expiry while the control survives", expired, timeout, poll_interval=2)
            ledger.expiry_pending.pop(EXPIRY_BUCKET)
            for node in nodes:
                with cluster.s3(node) as s3:
                    expect_absent(s3, EXPIRY_BUCKET, "expire")
        else:
            versions = ledger.versions[TIER_BUCKET]
            self.wait_for_tier(cluster, nodes[0], versions, timeout)
            historical, = [row for row in versions if row.key == "old/transitioned" and not row.latest]
            self.restore_tier_version(cluster, nodes[0], historical, timeout)

    @staticmethod
    def restore_tier_version(cluster, node, version, timeout):
        restore_args = {"Bucket": TIER_BUCKET, "Key": version.key, "VersionId": version.version_id}
        with cluster.s3(node) as s3:
            s3.restore_object(**restore_args, RestoreRequest={"Days": 1})

        def restored():
            with cluster.s3(node) as s3:
                head = s3.head_object(**restore_args)
                status = head.get("Restore", "")
                return status if 'ongoing-request="false"' in status else None

        return pool.wait_for(f"restored tier object {version.key}@{version.version_id}", restored, timeout, poll_interval=2)
