"""Pure lifecycle state oracles shared by live checks and unit tests."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def version_inventory(response: dict[str, Any], key: str) -> dict[str, list[dict[str, Any]]]:
    """Return the exact version and delete-marker inventory for one key."""

    if not isinstance(response, dict):
        raise AssertionError("version listing is not an object")
    if response.get("IsTruncated") is True:
        raise AssertionError("version listing is truncated")
    inventory: dict[str, list[dict[str, Any]]] = {"versions": [], "deleteMarkers": []}
    source_fields = {"versions": "Versions", "deleteMarkers": "DeleteMarkers"}
    for field, source_field in source_fields.items():
        items = response.get(source_field, [])
        if not isinstance(items, list):
            raise AssertionError(f"{field} is not a list")
        for item in items:
            if not isinstance(item, dict) or item.get("Key") != key:
                continue
            version_id = item.get("VersionId")
            if not isinstance(version_id, str) or not version_id:
                raise AssertionError(f"{field} contains an invalid version ID")
            inventory[field].append(
                {
                    "versionId": version_id,
                    "isLatest": item.get("IsLatest") is True,
                    **({"size": item.get("Size")} if field == "versions" else {}),
                }
            )
    return inventory


def require_exact_version_ids(
    inventory: dict[str, list[dict[str, Any]]],
    expected_versions: set[str],
    expected_markers: set[str] | None = None,
) -> None:
    """Reject missing, extra, or duplicated version and marker records."""

    expected_markers = set() if expected_markers is None else expected_markers
    versions = [item["versionId"] for item in inventory["versions"]]
    markers = [item["versionId"] for item in inventory["deleteMarkers"]]
    if len(versions) != len(set(versions)) or len(markers) != len(set(markers)):
        raise AssertionError("version listing contains duplicate IDs")
    if set(versions) != expected_versions or set(markers) != expected_markers:
        raise AssertionError(
            "version listing differs from the expected state: "
            f"versions={versions!r}, markers={markers!r}"
        )


def require_single_latest_marker(inventory: dict[str, list[dict[str, Any]]]) -> str:
    """Return the only latest marker and reject ambiguous marker state."""

    latest = [item["versionId"] for item in inventory["deleteMarkers"] if item["isLatest"]]
    if len(latest) != 1:
        raise AssertionError(f"expected one latest delete marker, got {latest!r}")
    return latest[0]


def require_scanner_disabled(cluster: dict[str, Any]) -> None:
    nodes = cluster.get("nodes", [])
    if not nodes or any(
        node.get("status", {}).get("data", {}).get("enabled") is not False
        for node in nodes
    ):
        raise RuntimeError("the immediate transition case requires every source scanner to be disabled")


def scanner_node_configuration_matches(
    data: dict[str, Any], expected_interval: int
) -> bool:
    """Return whether one scanner status node has the configured runtime.

    Only the leader schedules cycles, so followers report
    ``effective_interval_available=false`` with a zero effective interval by
    design. Comparing that zero with the configured interval makes a healthy
    cluster look permanently unconfigured; the effective interval is checked
    on the leader, which is also the node whose cycle the readiness gate waits
    for.
    """

    metrics = data.get("metrics", {})
    runtime = data.get("runtime_config", {})
    cycle = runtime.get("cycle_interval_seconds", {})
    start_delay = runtime.get("start_delay_seconds", {})
    schedule = data.get("cycle_schedule", {})
    # The product serializes "unknown" (ScanCyclePartialReason::Unknown) when
    # a cycle completed without a budget-driven partial reason; that is the
    # normal sentinel, not a partial cycle.
    partial_reason = str(metrics.get("last_cycle_partial_reason") or "").strip().lower()
    if (
        data.get("enabled") is not True
        or cycle.get("value") != expected_interval
        or cycle.get("source") != "env"
        or start_delay.get("value") != 0
        or start_delay.get("source") != "env"
        or partial_reason not in ("", "unknown")
    ):
        return False
    current_cycle = metrics.get("current_cycle")
    if current_cycle is not None and (
        type(current_cycle) is not int or current_cycle < 0
    ):
        return False
    if metrics.get("leader_lock_held_by_this_process") is True:
        return schedule.get("effective_interval_seconds") == expected_interval
    return True


def _is_nonneg_int(value: Any) -> bool:
    return type(value) is int and value >= 0


def _unwrap_scanner_nodes(snapshot: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    if not isinstance(snapshot, Mapping):
        raise AssertionError("scanner status snapshot must be an object")
    if isinstance(snapshot.get("nodes"), list):
        nodes = snapshot["nodes"]
        if not nodes:
            raise AssertionError("scanner status contains no nodes")
        unwrapped: list[Mapping[str, Any]] = []
        for node in nodes:
            if not isinstance(node, Mapping):
                raise AssertionError("scanner node entry must be an object")
            data = node.get("status", {}).get("data") if isinstance(node.get("status"), Mapping) else node.get("data", node)
            if not isinstance(data, Mapping):
                raise AssertionError("scanner node entry is missing status data")
            unwrapped.append(data)
        return unwrapped
    data = snapshot.get("status", {}).get("data") if isinstance(snapshot.get("status"), Mapping) else snapshot.get("data", snapshot)
    if not isinstance(data, Mapping):
        raise AssertionError("scanner status is missing data")
    return [data]


def _node_lifecycle_counters(data: Mapping[str, Any]) -> dict[str, int]:
    metrics = data.get("metrics")
    raw: Mapping[str, Any] | None = None
    if isinstance(metrics, Mapping) and isinstance(metrics.get("source_work"), list):
        for entry in metrics["source_work"]:
            if isinstance(entry, Mapping) and str(entry.get("source", "")).strip().lower() in {"lifecycle", "ilm"}:
                raw = entry
                break
    if raw is None:
        for container_key in ("fleet_source_work", "work_sources", "workSources", "sources", "scanner_work_sources"):
            container = data.get(container_key)
            if isinstance(container, Mapping):
                for alias in ("lifecycle", "Lifecycle", "ilm", "ILM"):
                    candidate = container.get(alias)
                    if isinstance(candidate, Mapping):
                        raw = candidate
                        break
            if raw is not None:
                break
    if raw is None:
        raise AssertionError("scanner status does not expose lifecycle source counters")
    fields = ("checked", "skipped", "queued", "executed", "failed", "missed")
    checked = raw.get("checked")
    skipped = raw.get("skipped")
    if not _is_nonneg_int(checked) or not _is_nonneg_int(skipped):
        raise AssertionError("lifecycle source counters require non-negative integer checked and skipped counts")
    result = {"checked": checked, "skipped": skipped}
    for field in fields[2:]:
        val = raw.get(field, 0)
        if not _is_nonneg_int(val):
            raise AssertionError(f"lifecycle source counter {field!r} must be a non-negative integer")
        result[field] = val
    return result


def extract_lifecycle_counters(snapshot: Mapping[str, Any]) -> dict[str, int]:
    """Aggregate lifecycle source counters across all nodes in a scanner status snapshot."""
    totals = {"checked": 0, "skipped": 0, "queued": 0, "executed": 0, "failed": 0, "missed": 0}
    for node_data in _unwrap_scanner_nodes(snapshot):
        row = _node_lifecycle_counters(node_data)
        for key in totals:
            totals[key] += row[key]
    return totals


def extract_scanner_cycle(snapshot: Mapping[str, Any]) -> int:
    """Return the authoritative scanner cycle count from a leader or single-node snapshot."""
    nodes = _unwrap_scanner_nodes(snapshot)
    candidates = [
        node for node in nodes
        if isinstance(node.get("metrics"), Mapping)
        and node["metrics"].get("leader_lock_held_by_this_process") is True
    ]
    target = candidates[0] if len(candidates) == 1 else (nodes[0] if len(nodes) == 1 else None)
    if target is None:
        raise AssertionError("scanner status must expose exactly one leader or single-node cycle")
    metrics = target.get("metrics")
    if not isinstance(metrics, Mapping):
        raise AssertionError("scanner status is missing metrics")
    cycle = metrics.get("current_cycle")
    if not _is_nonneg_int(cycle):
        life_time = metrics.get("life_time_ops")
        if isinstance(life_time, Mapping):
            cycle = life_time.get("scan_cycle")
    if not _is_nonneg_int(cycle):
        raise AssertionError("scanner status is missing a non-negative integer cycle counter")
    return cycle


def verify_usage_converged(
    usage_snapshot: Mapping[str, Any],
    bucket: str,
    expected_objects: int,
    expected_bytes: int,
    *,
    min_cycle: int = 1,
) -> dict[str, Any]:
    """Verify that bucket usage converged to exact expected counts after scanner work."""
    if not isinstance(usage_snapshot, Mapping):
        raise AssertionError("usage snapshot must be an object")
    if usage_snapshot.get("usage_snapshot_complete") is not True:
        raise AssertionError("usage snapshot is incomplete")
    if usage_snapshot.get("usage_snapshot_converged") is not True:
        raise AssertionError("usage snapshot has not converged")
    for veto in (
        "usage_snapshot_partial",
        "usage_snapshot_observational",
        "usage_snapshot_admin_projection",
    ):
        if usage_snapshot.get(veto) is True:
            raise AssertionError(f"usage snapshot reported {veto}=true")
    cycle = usage_snapshot.get("scanner_cycle")
    if not _is_nonneg_int(cycle) or cycle < min_cycle:
        raise AssertionError(f"usage snapshot scanner_cycle {cycle!r} did not reach {min_cycle}")
    buckets = usage_snapshot.get("buckets_usage")
    if not isinstance(buckets, Mapping) or not isinstance(buckets.get(bucket), Mapping):
        raise AssertionError(f"usage snapshot is missing bucket {bucket!r}")
    entry = buckets[bucket]
    state = entry.get("usage_value_state")
    if state is not None and state != "certified":
        raise AssertionError(f"bucket usage state is {state!r}, expected 'certified'")
    if entry.get("objects_count") != expected_objects or entry.get("size") != expected_bytes:
        raise AssertionError(
            f"bucket usage mismatch for {bucket!r}: expected ({expected_objects}, {expected_bytes}), "
            f"got ({entry.get('objects_count')!r}, {entry.get('size')!r})"
        )
    return {
        "scanner_cycle": cycle,
        "objects_count": entry["objects_count"],
        "size": entry["size"],
        "converged": True,
    }


def verify_transitioned_skip_cycles(
    before_status: Mapping[str, Any],
    after_status: Mapping[str, Any],
    *,
    usage_after: Mapping[str, Any],
    bucket: str,
    expected_objects: int,
    expected_bytes: int,
    usage_before: Mapping[str, Any] | None = None,
    max_checked_delta: int = 0,
) -> dict[str, Any]:
    """Assert consecutive scanner cycles skip already-transitioned objects under transition-only rules."""
    if not _is_nonneg_int(max_checked_delta):
        raise ValueError("max_checked_delta must be a non-negative integer")
    cycle_before = extract_scanner_cycle(before_status)
    cycle_after = extract_scanner_cycle(after_status)
    cycle_delta = cycle_after - cycle_before
    if cycle_delta < 1:
        raise AssertionError(
            f"consecutive scanner cycles did not advance (before={cycle_before}, after={cycle_after})"
        )
    counters_before = extract_lifecycle_counters(before_status)
    counters_after = extract_lifecycle_counters(after_status)
    checked_delta = counters_after["checked"] - counters_before["checked"]
    skipped_delta = counters_after["skipped"] - counters_before["skipped"]
    if checked_delta < 0 or skipped_delta < 0:
        raise AssertionError(
            f"lifecycle counters regressed (checked_delta={checked_delta}, skipped_delta={skipped_delta})"
        )
    if checked_delta > max_checked_delta:
        raise AssertionError(
            f"already-transitioned cold-tier objects were re-evaluated unnecessarily: "
            f"lifecycle.checked delta={checked_delta} exceeds bound {max_checked_delta}"
        )
    if skipped_delta <= 0:
        raise AssertionError(
            f"lifecycle.skipped did not increase across consecutive scanner cycles (skipped_delta={skipped_delta})"
        )
    min_usage_cycle = 1
    if isinstance(usage_before, Mapping) and _is_nonneg_int(usage_before.get("scanner_cycle")):
        min_usage_cycle = usage_before["scanner_cycle"] + 1
    usage = verify_usage_converged(
        usage_after,
        bucket,
        expected_objects,
        expected_bytes,
        min_cycle=min_usage_cycle,
    )
    return {
        "cycle_delta": cycle_delta,
        "checked_delta": checked_delta,
        "skipped_delta": skipped_delta,
        "usage": usage,
    }


def verify_lifecycle_reevaluation(
    before_status: Mapping[str, Any],
    after_status: Mapping[str, Any],
    *,
    trigger: str,
) -> dict[str, int]:
    """Assert adding an expiration rule or initiating restore triggers lifecycle re-evaluation."""
    if trigger not in {"expiration_rule", "restore"}:
        raise ValueError(f"unsupported reevaluation trigger: {trigger!r}")
    cycle_before = extract_scanner_cycle(before_status)
    cycle_after = extract_scanner_cycle(after_status)
    cycle_delta = cycle_after - cycle_before
    if cycle_delta < 1:
        raise AssertionError(
            f"scanner cycle did not advance after {trigger} (before={cycle_before}, after={cycle_after})"
        )
    counters_before = extract_lifecycle_counters(before_status)
    counters_after = extract_lifecycle_counters(after_status)
    checked_delta = counters_after["checked"] - counters_before["checked"]
    if checked_delta <= 0:
        raise AssertionError(
            f"{trigger} did not trigger lifecycle re-evaluation (lifecycle.checked delta={checked_delta})"
        )
    return {"cycle_delta": cycle_delta, "checked_delta": checked_delta}


def evaluate_scanner_skip_already_transitioned(observation: Mapping[str, Any]) -> dict[str, Any]:
    """Evaluate steady-state skip, usage convergence, and re-evaluation triggers from captured snapshots."""
    steady = verify_transitioned_skip_cycles(
        observation["steady_before"],
        observation["steady_after"],
        usage_before=observation.get("usage_before"),
        usage_after=observation["usage_after"],
        bucket=observation["bucket"],
        expected_objects=observation["expected_objects"],
        expected_bytes=observation["expected_bytes"],
        max_checked_delta=observation.get("max_checked_delta", 0),
    )
    triggers = observation.get("reevaluation", {})
    if not isinstance(triggers, Mapping) or not triggers:
        raise AssertionError("missing reevaluation trigger observations")
    reevaluated: dict[str, dict[str, int]] = {}
    for trigger, window in triggers.items():
        if not isinstance(window, Mapping):
            raise AssertionError(f"reevaluation window for {trigger!r} must be an object")
        reevaluated[trigger] = verify_lifecycle_reevaluation(
            window["before"],
            window["after"],
            trigger=trigger,
        )
    return {"steady": steady, "reevaluation": reevaluated}
