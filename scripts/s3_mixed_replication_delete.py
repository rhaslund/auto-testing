#!/usr/bin/env python3
"""Check version and delete-marker delivery with independent site and bucket targets."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import secrets
import tempfile
import time
from types import SimpleNamespace

if __package__:
    from .local_rustfs import HOST, local_rustfs
    from .multi_cluster_replication_chaos import SigV4Client, parse_xml_root
else:
    from local_rustfs import HOST, local_rustfs
    from multi_cluster_replication_chaos import SigV4Client, parse_xml_root


def wait_for(description, observe, ready):
    deadline = time.monotonic() + 60
    while True:
        value = observe()
        if ready(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} did not converge: {value}")
        time.sleep(0.25)


def replica_state(client, bucket, key, version, marker, expected_body):
    previous = client.get_object(bucket, key, version_id=version)
    listing = client.list_object_versions(bucket, prefix=key)
    versions = [row["version_id"] for row in listing["versions"] if row["key"] == key]
    markers = [(row["version_id"], row["is_latest"]) for row in listing["delete_markers"] if row["key"] == key]
    readable = previous.get("version_id") == version and previous.get("body") == expected_body
    return {"versions": versions, "delete_markers": markers, "original_readable": readable,
            "converged": readable and versions == [version] and markers == [(marker, True)]}


def exercise(binary):
    credentials = SimpleNamespace(access_key="qa" + secrets.token_hex(8), secret_key=secrets.token_hex(24))
    settings = {"RUSTFS_REPLICATION_ALLOW_LOOPBACK_TARGET": "true", "TOKIO_WORKER_THREADS": "2"}
    with tempfile.TemporaryDirectory(prefix="rustfs-mixed-replication-") as tmp, ExitStack() as sites:
        clients = []
        for name in ("source", "site-peer", "bucket-target"):
            root = Path(tmp) / name
            root.mkdir()
            port = sites.enter_context(local_rustfs(binary, credentials, root, settings))
            clients.append(SigV4Client(f"http://{HOST}:{port}", credentials.access_key, credentials.secret_key))
        source, peer, archive = clients
        source.enable_site_replication("source", source.endpoint, "peer", peer.endpoint,
                                       credentials.access_key, credentials.secret_key)
        bucket, destination = "mixed-source", "mixed-archive"
        source.ensure_versioned_bucket(bucket)
        archive.ensure_versioned_bucket(destination)
        before = source.put_object(bucket, "before", b"site-only")["version_id"]
        if before in ("", "null"):
            raise AssertionError("the site-only PUT did not create a version")
        wait_for("site-only version", lambda: peer.get_object(bucket, "before", version_id=before),
                 lambda row: row.get("version_id") == before and row.get("body") == b"site-only")

        arn = source.register_bucket_replication_target(bucket, archive.endpoint, destination,
                                                       credentials.access_key, credentials.secret_key)
        source.put_bucket_replication_rule(bucket, arn, rule_id="operator", role=arn)
        config = source.request("GET", f"/{bucket}", query="replication=")
        if config.status != 200:
            raise AssertionError(f"GetBucketReplication returned HTTP {config.status}")
        rules = parse_xml_root(config.body)
        targets = {row.text for row in rules.findall("Rule/Destination/Bucket")}
        if rules.findtext("Role") != arn or len(targets) != 2 or arn not in targets:
            raise AssertionError(f"the operator role and two destinations were not present: {targets}")

        key, body = "delete-after-rule", b"preserve this version"
        version = source.put_object(bucket, key, body)["version_id"]
        if version in ("", "null"):
            raise AssertionError("the source PUT did not create a version")
        wait_for("archive version", lambda: archive.get_object(destination, key, version_id=version),
                 lambda row: row.get("version_id") == version and row.get("body") == body)
        deleted = source.delete_object(bucket, key)
        marker = deleted["version_id"]
        if deleted["status"] != 204 or not deleted["delete_marker"] or marker in ("", "null", version):
            raise AssertionError("source DELETE did not return HTTP 204 and a distinct delete marker")

        def observe():
            return {name: replica_state(client, target, key, version, marker, body) for name, client, target in
                    (("source", source, bucket), ("site-peer", peer, bucket), ("bucket-target", archive, destination))}

        replicas = wait_for("source, site peer and bucket target", observe,
                            lambda observed: all(row["converged"] for row in observed.values()))
        return {"case_id": "s3.mixed-replication-delete", "delete_status": deleted["status"],
                "version_id": version, "marker_id": marker, "replicas": replicas}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustfs-bin", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(exercise(args.rustfs_bin)))


if __name__ == "__main__":
    main()
