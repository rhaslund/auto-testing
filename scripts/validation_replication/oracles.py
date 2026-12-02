"""Pure assertions for replicated object version inventories."""

from __future__ import annotations

import urllib.parse
from collections.abc import Iterable, Mapping
from typing import Any


def version_inventory(
    response: Mapping[str, Any],
    *,
    key: str,
) -> dict[str, list[dict[str, Any]]]:
    """Return the complete version and delete-marker inventory for one key."""

    if response.get("IsTruncated") is True:
        raise AssertionError("version listing is truncated")
    versions: list[dict[str, Any]] = []
    for item in response.get("Versions", []) or []:
        if item.get("Key") == key:
            versions.append(
                {
                    "versionId": item.get("VersionId"),
                    "isLatest": item.get("IsLatest"),
                    "size": item.get("Size"),
                    "etag": item.get("ETag"),
                }
            )
    markers: list[dict[str, Any]] = []
    for item in response.get("DeleteMarkers", []) or []:
        if item.get("Key") == key:
            markers.append(
                {
                    "versionId": item.get("VersionId"),
                    "isLatest": item.get("IsLatest"),
                }
            )
    versions.sort(key=lambda item: str(item.get("versionId")))
    markers.sort(key=lambda item: str(item.get("versionId")))
    return {"versions": versions, "deleteMarkers": markers}


def require_version_ids(
    response: Mapping[str, Any],
    *,
    key: str,
    versions: Iterable[str],
    delete_markers: Iterable[str] = (),
) -> dict[str, list[dict[str, Any]]]:
    """Require exact version and marker IDs, with no hidden extra entries."""

    observed = version_inventory(response, key=key)
    expected_versions = sorted(str(value) for value in versions)
    expected_markers = sorted(str(value) for value in delete_markers)
    actual_versions = sorted(
        str(item.get("versionId")) for item in observed["versions"]
    )
    actual_markers = sorted(
        str(item.get("versionId")) for item in observed["deleteMarkers"]
    )
    if actual_versions != expected_versions or actual_markers != expected_markers:
        raise AssertionError(
            f"{key} version inventory mismatch: "
            f"expected versions={expected_versions}, markers={expected_markers}; "
            f"observed versions={actual_versions}, markers={actual_markers}"
        )
    return observed


def _site_endpoint_identity(endpoint: str) -> tuple[str, int] | None:
    """Return RustFS' product identity for one site endpoint.

    RustFS intentionally keys a site by lower-case host plus effective port;
    transport scheme and URL path are not part of the persisted identity.
    Keeping the test harness on that exact contract prevents it from trying to
    add two URLs that the product will collapse into one deployment.
    """

    if not isinstance(endpoint, str):
        return None
    try:
        parsed = urllib.parse.urlsplit(endpoint)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return None
    if scheme not in {"http", "https"} or not host:
        return None
    if port is None:
        port = 80 if scheme == "http" else 443
    return host, port


def classify_site_group_state(
    info_by_site: dict[str, Any],
    expected_endpoints: tuple[str, str],
) -> tuple[str, str]:
    """Classify the two-site control-plane snapshot without mutating it."""

    expected_identities = tuple(
        _site_endpoint_identity(endpoint) for endpoint in expected_endpoints
    )
    if any(identity is None for identity in expected_identities):
        return "malformed", "a configured validation endpoint is invalid"
    if len(set(expected_identities)) != 2:
        return "malformed", "the configured validation endpoints are not distinct"

    expected_sites = ("site-a", "site-b")
    if any(not isinstance(info_by_site.get(site_id), dict) for site_id in expected_sites):
        return "malformed", "site info is missing or is not an object"

    snapshots = [info_by_site[site_id] for site_id in expected_sites]
    enabled = [snapshot.get("enabled") for snapshot in snapshots]
    if all(value is False for value in enabled):
        stale = [
            expected_sites[index]
            for index, snapshot in enumerate(snapshots)
            if snapshot.get("serviceAccountAccessKey") not in (None, "")
            or snapshot.get("pendingOperation") is not None
            or snapshot.get("sites") not in (None, [])
            or _site_retry_state_is_degraded(snapshot.get("retryStats"))
        ]
        if stale:
            return "malformed", f"disabled site(s) retain replication state: {', '.join(stale)}"
        return "disabled", "both sites are cleanly unconfigured"

    if not all(value is True for value in enabled):
        return "partial", f"site enabled flags differ or are invalid: {enabled!r}"

    if any(snapshot.get("pendingOperation") is not None for snapshot in snapshots):
        return "pending", "a site-replication operation is still pending"

    degraded = [
        expected_sites[index]
        for index, snapshot in enumerate(snapshots)
        if _site_retry_state_is_degraded(snapshot.get("retryStats"))
    ]
    if degraded:
        return "degraded", f"site retry state is not clear: {', '.join(degraded)}"

    expected_identity_set = set(expected_identities)

    peer_maps: list[dict[tuple[str, int], str]] = []
    service_accounts: list[str] = []
    for site_id, snapshot in zip(expected_sites, snapshots, strict=True):
        service_account = snapshot.get("serviceAccountAccessKey")
        if not isinstance(service_account, str) or not service_account:
            return "malformed", f"{site_id} has no site-replication service account"
        service_accounts.append(service_account)
        peers = snapshot.get("sites")
        if not isinstance(peers, list) or len(peers) != 2:
            return "malformed", f"{site_id} peer membership does not contain exactly two entries"
        if not all(isinstance(peer, dict) for peer in peers):
            return "malformed", f"{site_id} peer membership contains a non-object entry"
        peer_map: dict[tuple[str, int], str] = {}
        for peer in peers:
            deployment_id = peer.get("deploymentID")
            endpoint = peer.get("endpoint")
            sync = peer.get("sync")
            if not isinstance(deployment_id, str) or not deployment_id:
                return "malformed", f"{site_id} has an invalid deployment ID"
            identity = _site_endpoint_identity(endpoint)
            if identity is None:
                return "malformed", f"{site_id} has an invalid peer endpoint"
            if not isinstance(sync, str) or sync.lower() != "enable":
                return "malformed", f"{site_id} has a peer without sync=enable"
            if identity in peer_map:
                return "malformed", f"{site_id} reports a duplicate peer endpoint"
            peer_map[identity] = deployment_id
        if len(set(peer_map.values())) != 2:
            return "malformed", f"{site_id} does not report two unique deployment IDs"
        if set(peer_map) != expected_identity_set:
            return "malformed", (
                f"{site_id} site-group endpoints do not match the configured "
                "validation sites"
            )
        peer_maps.append(peer_map)

    if peer_maps[0] != peer_maps[1]:
        return "malformed", "the two sites report different endpoint/deployment membership"
    if len(set(service_accounts)) != 1:
        return "malformed", "the two sites report different service-account access keys"
    return "active", "both sites report one stable two-deployment group"


def _site_retry_state_is_degraded(value: Any) -> bool:
    if value is None:
        return False
    if not isinstance(value, dict):
        return True
    pending = value.get("pending", 0)
    failed = value.get("failed", 0)
    last_error = value.get("lastError", "")
    return (
        not isinstance(pending, int)
        or isinstance(pending, bool)
        or pending < 0
        or not isinstance(failed, int)
        or isinstance(failed, bool)
        or failed < 0
        or pending != 0
        or failed != 0
        or not isinstance(last_error, str)
        or bool(last_error)
    )
