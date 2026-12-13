#!/usr/bin/env python3
"""Replica delete-marker creation re-delivery regression (REP-114).

A replication source sends "create delete marker M" to its target as a
DELETE without a `versionId` query: the marker's version id travels in the
source-version header next to the delete-marker header and the REPLICA
status. The source's S3 client re-sends that request when the response is
lost after the target committed it.

The target has to keep marker M on every delivery. A target that treats the
retry as a marker purge removes the marker it just created, so the key is
deleted on the source and stays readable on the target, and nothing repairs
it afterwards.

The case plays the target side only, against one endpoint:

1. PUT a data version into a fresh versioned bucket.
2. Deliver the same marker creation three times. After each delivery marker M
   is the latest version, the data version is still listed and readable by
   version id, and a plain GET answers 404.
3. Purge marker M the way a source does (`versionId` query, no delete-marker
   header). The marker is gone and the data version is current again, so a
   target that merely ignores replica deletes of a present marker fails too.

Standard library only.
"""

from __future__ import annotations

import datetime
from pathlib import Path
import re
import sys
from typing import Any
import uuid

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.s3_sigv4 import (
    CaseFailed,
    Response,
    SigV4Client,
    deterministic_bytes,
    require_status,
    run_case_suite,
    unique_bucket,
    xml_find_all,
    xml_find_text,
)

DELIVERIES = 3
KEY = "redelivered.bin"
VERSIONING_ENABLED = (
    b'<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
    b"<Status>Enabled</Status></VersioningConfiguration>"
)


def replica_delete_headers(marker: str | None, source_mtime: str) -> dict[str, str]:
    """Headers of an authorized replication DELETE.

    With `marker` the request names the delete marker to create. A sender
    writes each internal header under both prefixes; the case does the same.
    """
    headers = {"x-amz-replication-status": "REPLICA"}
    internal = {"source-replication-request": "true", "source-mtime": source_mtime}
    if marker is not None:
        internal["source-version-id"] = marker
        internal["source-deletemarker"] = "true"
    for suffix, value in internal.items():
        headers[f"x-rustfs-{suffix}"] = value
        headers[f"x-minio-{suffix}"] = value
    return headers


def list_key_versions(client: SigV4Client, bucket: str, key: str) -> dict[str, list[tuple[str, bool]]]:
    resp = client.request("GET", f"/{bucket}", query=[("versions", ""), ("prefix", key)])
    require_status(resp, 200, "ListObjectVersions")
    root = resp.xml()
    listing: dict[str, list[tuple[str, bool]]] = {"versions": [], "delete_markers": []}
    for tag, field in (("Version", "versions"), ("DeleteMarker", "delete_markers")):
        for entry in xml_find_all(root, tag):
            if xml_find_text(entry, "Key") != key:
                continue
            listing[field].append((xml_find_text(entry, "VersionId") or "", xml_find_text(entry, "IsLatest") == "true"))
    return listing


def source_mtime_after(client: SigV4Client, bucket: str, key: str, version_id: str) -> str:
    """A delete-marker time shortly after the target's own time for `version_id`.

    A marker sorts above the version it hides by modification time. Taking the
    time from the target's listing keeps the case independent of the clock on
    the host that runs it.
    """
    resp = client.request("GET", f"/{bucket}", query=[("versions", ""), ("prefix", key)])
    require_status(resp, 200, "ListObjectVersions")
    for entry in xml_find_all(resp.xml(), "Version"):
        if xml_find_text(entry, "Key") == key and xml_find_text(entry, "VersionId") == version_id:
            raw = xml_find_text(entry, "LastModified") or ""
            # Whole seconds only: the fraction's width varies and one second is ample margin.
            match = re.fullmatch(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?Z", raw)
            if match is None:
                raise CaseFailed(f"ListObjectVersions returned an unreadable LastModified {raw!r}")
            modified = datetime.datetime.strptime(match.group(1), "%Y-%m-%dT%H:%M:%S")
            return (modified + datetime.timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    raise CaseFailed(f"ListObjectVersions does not list data version {version_id}")


def require_marker_state(
    client: SigV4Client, bucket: str, data_version: str, marker: str, body: bytes, label: str
) -> None:
    listing = list_key_versions(client, bucket, KEY)
    if listing["delete_markers"] != [(marker, True)]:
        raise CaseFailed(
            f"{label}: expected delete marker {marker} as the latest version, "
            f"got delete markers {listing['delete_markers']} and versions {listing['versions']}"
        )
    if listing["versions"] != [(data_version, False)]:
        raise CaseFailed(f"{label}: expected data version {data_version} below the marker, got {listing['versions']}")
    current = client.request("GET", f"/{bucket}/{KEY}")
    if current.status != 404:
        raise CaseFailed(f"{label}: GET of the deleted key answered {current.status}, expected 404")
    previous = client.request("GET", f"/{bucket}/{KEY}", query={"versionId": data_version})
    require_status(previous, 200, f"{label}: GET of the data version")
    if previous.body != body:
        raise CaseFailed(f"{label}: the data version no longer returns the uploaded bytes")


def remove_bucket(client: SigV4Client, bucket: str) -> None:
    """Best-effort cleanup; a leftover bucket must not turn a result around."""
    try:
        listing = list_key_versions(client, bucket, KEY)
        for version_id, _ in listing["delete_markers"] + listing["versions"]:
            client.request("DELETE", f"/{bucket}/{KEY}", query={"versionId": version_id})
        client.request("DELETE", f"/{bucket}")
    except CaseFailed:
        pass


def case_rep_114(client: SigV4Client) -> dict[str, Any]:
    """REP-114: a re-delivered replica delete-marker creation keeps the marker."""
    bucket = unique_bucket("rep114")
    body = deterministic_bytes("rep114", 4096)
    marker = str(uuid.uuid4())

    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket")
    try:
        require_status(
            client.request("PUT", f"/{bucket}", query=[("versioning", "")], body=VERSIONING_ENABLED),
            200,
            "PutBucketVersioning",
        )
        put = client.request("PUT", f"/{bucket}/{KEY}", body=body)
        require_status(put, 200, "PutObject")
        data_version = put.header("x-amz-version-id") or ""
        if data_version in ("", "null"):
            raise CaseFailed("PutObject on a versioned bucket returned no version id")
        source_mtime = source_mtime_after(client, bucket, KEY, data_version)

        for delivery in range(1, DELIVERIES + 1):
            label = f"delivery {delivery} of {DELIVERIES}"
            created: Response = client.request(
                "DELETE", f"/{bucket}/{KEY}", headers=replica_delete_headers(marker, source_mtime)
            )
            require_status(created, (200, 204), f"{label}: replica delete-marker creation")
            require_marker_state(client, bucket, data_version, marker, body, label)

        purged = client.request(
            "DELETE",
            f"/{bucket}/{KEY}",
            query={"versionId": marker},
            headers=replica_delete_headers(None, source_mtime),
        )
        require_status(purged, (200, 204), "replica delete-marker purge")
        listing = list_key_versions(client, bucket, KEY)
        if listing["delete_markers"] or listing["versions"] != [(data_version, True)]:
            raise CaseFailed(
                "replica delete-marker purge: expected only the data version as the latest version, "
                f"got delete markers {listing['delete_markers']} and versions {listing['versions']}"
            )
        restored = client.request("GET", f"/{bucket}/{KEY}")
        require_status(restored, 200, "GET after the marker purge")
        if restored.body != body:
            raise CaseFailed("GET after the marker purge did not return the uploaded bytes")
    finally:
        remove_bucket(client, bucket)

    return {"bucket": bucket, "marker": marker, "data_version": data_version, "deliveries": DELIVERIES}


CASES = {
    "REP-114": ("ReplicaDeleteMarkerRedelivery", case_rep_114),
}


def main(argv: list[str] | None = None) -> int:
    return run_case_suite("replica-delete-marker-redelivery", CASES, argv)


if __name__ == "__main__":
    sys.exit(main())
