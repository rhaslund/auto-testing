"""Deterministic cross-duty oracles for INV-1 through INV-8 and journal correlation."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Collection, Mapping, Sequence

from scripts.validation_replication.oracles import version_inventory
from scripts.validation_scanner_usage.client import ProbeError, bucket_view
from scripts.validation_scanner_usage.cycle import CycleTracker

SCANNER_WORK_SOURCES: tuple[str, ...] = (
    "usage",
    "lifecycle",
    "bucket_replication",
    "site_replication",
    "heal",
    "bitrot",
)

SOURCE_KEY_ALIASES: dict[str, tuple[str, ...]] = {
    "usage": ("usage", "Usage"),
    "lifecycle": ("lifecycle", "Lifecycle", "ilm", "ILM"),
    "bucket_replication": ("bucket_replication", "BucketReplication", "bucketReplication"),
    "site_replication": ("site_replication", "SiteReplication", "siteReplication"),
    "heal": ("heal", "Heal"),
    "bitrot": ("bitrot", "Bitrot"),
}

ALL_IN_ONE_CASES: tuple[str, ...] = (
    "scanner.all-in-one.steady-convergence",
    "scanner.all-in-one.cross-feature-races",
    "scanner.all-in-one.restart-and-recovery",
)

CASE_ASSERTIONS: dict[str, tuple[tuple[str, tuple[str, ...]], ...]] = {
    "scanner.all-in-one.steady-convergence": (
        (
            "All six ScannerWorkSource duties (usage, lifecycle, bucket_replication, site_replication, heal, bitrot) execute concurrently on the all-in-one topology with positive checked and queued/executed deltas and zero post-recovery missed or failed counts (INV-6).",
            ("INV-6",),
        ),
        (
            "WORM-protected versions (COMPLIANCE, GOVERNANCE, and LegalHold=ON) survive concurrent ILM expiration, quota eviction, replication deletes, and heal with intact SHA-256 payloads (INV-3).",
            ("INV-3",),
        ),
        (
            "Autonomous scanner deep scan discovers and heals cold shard bitrot and degraded-write MRF debt with correlated rustfs::scanner scan_mode=Deep and source=scanner journal evidence, and without propagating corrupt bytes to remote tier or replication peers (INV-1).",
            ("INV-1", "JOURNAL"),
        ),
        (
            "After quiescence and a fenced scanner cycle, every bucket reaches usage_value_state == certified with exact object, version, delete-marker, and logical-byte counts matching independent paginated S3 inventories (INV-5).",
            ("INV-5",),
        ),
        (
            "Suite cleanup removes all owned buckets, leaves zero orphan residue, and releases the functional environment lease cleanly (INV-8).",
            ("INV-8",),
        ),
    ),
    "scanner.all-in-one.cross-feature-races": (
        (
            "Cold objects with injected shard bitrot that trigger ILM transition or bucket/site replication are reconstructed before propagation so remote tier and peer sites receive byte-identical SHA-256 payloads (INV-1).",
            ("INV-1", "JOURNAL"),
        ),
        (
            "Objects and versions expired by ILM or deleted during an offline-node window never resurrect after node rejoin, MRF replay, read-repair, or site-replication resync, and bidirectional replication exhibits zero queues stuck or replication loops (INV-2, INV-4).",
            ("INV-2", "INV-4"),
        ),
        (
            "Objects corrupted beyond parity redundancy are contained and skipped cleanly without stalling scanner cycles, triggering unbounded MRF retry storms, or starving healthy duties across wide buckets (INV-6, INV-7).",
            ("INV-6", "INV-7"),
        ),
        (
            "Certified usage totals match independent S3 inventories after race convergence and cleanup releases all owned buckets and fleet leases with zero orphan residue (INV-5, INV-8).",
            ("INV-5", "INV-8"),
        ),
    ),
    "scanner.all-in-one.restart-and-recovery": (
        (
            "Rolling restarts of scanner leader and follower nodes mid-cycle preserve monotonic leader_epoch and scanner_cycle progression and resume from durable scanner checkpoints without lock timeout deadlocks (INV-6).",
            ("INV-6",),
        ),
        (
            "All six scanner responsibilities complete with zero lost writes, zero zombie resurrections, and intact WORM protections across the restart window (INV-2, INV-3, INV-4, INV-6).",
            ("INV-2", "INV-3", "INV-4", "INV-6"),
        ),
        (
            "Post-recovery usage reaches usage_value_state == certified matching independent paginated S3 inventories across all buckets and cleanup exits cleanly with zero orphan residue (INV-5, INV-8).",
            ("INV-5", "INV-8"),
        ),
    ),
}


@dataclass(frozen=True)
class OracleCheckResult:
    """Result returned by an invariant or journal correlation oracle."""

    invariant: str
    passed: bool
    summary: str
    violations: tuple[str, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _is_nonneg_int(value: Any) -> bool:
    return type(value) is int and value >= 0


def _parse_iso_timestamp(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc) if parsed.tzinfo is not None else None


def resumed_bucket_checkpoint(events_by_node: Mapping[str, Sequence[Mapping[str, Any]]],
                             restarted_pids: Mapping[str, Sequence[int]], owned_buckets: Collection[str],
                             before_epoch: Any, after_epoch: Any) -> dict[str, Any] | None:
    """Match an owned bucket's saved scan position across service processes and leader epochs."""
    if not (_is_nonneg_int(before_epoch) and _is_nonneg_int(after_epoch) and 0 < before_epoch < after_epoch):
        return None
    valid_restarts: dict[str, tuple[int, int]] = {}
    for node, pids in restarted_pids.items():
        if not isinstance(pids, (tuple, list)) or len(pids) != 2:
            continue
        old_pid, new_pid = pids
        if all(_is_nonneg_int(pid) and pid > 0 for pid in pids) and old_pid != new_pid:
            valid_restarts[node] = (old_pid, new_pid)
    if not valid_restarts:
        return None

    def _valid_checkpoint_event(event: Mapping[str, Any]):
        if (event.get("target"), event.get("event"), event.get("state")) != (
            "rustfs::scanner::data_usage", "scanner_cache_load_state", "bucket_checkpoint_prepared"
        ) or event.get("resume_position") is not True:
            return None
        bucket = event.get("bucket")
        pool, erasure_set = event.get("pool"), event.get("set")
        epoch, cycle = event.get("leader_epoch"), event.get("cycle")
        time = _parse_iso_timestamp(event.get("timestamp"))
        pid = event.get("journal_pid")
        if (not isinstance(bucket, str) or bucket not in owned_buckets or time is None
                or not _is_nonneg_int(pid) or pid == 0
                or not all(_is_nonneg_int(v) for v in (pool, erasure_set, epoch, cycle)) or min(epoch, cycle) == 0):
            return None
        return (bucket, pool, erasure_set), epoch, cycle, time, pid

    saved: dict[tuple[str, int, int, int, int], tuple[str, int, datetime]] = {}
    for node, (old_pid, _) in valid_restarts.items():
        for event in events_by_node.get(node, ()):
            parsed = _valid_checkpoint_event(event)
            if parsed is None:
                continue
            scope, epoch, cycle, time, pid = parsed
            if pid == old_pid and epoch <= before_epoch:
                saved.setdefault((*scope, epoch, cycle), (node, old_pid, time))

    if not saved:
        return None

    for node, events in events_by_node.items():
        expected_new_pid = valid_restarts[node][1] if node in valid_restarts else None
        for event in events:
            parsed = _valid_checkpoint_event(event)
            if parsed is None:
                continue
            scope, epoch, cycle, time, pid = parsed
            if not (before_epoch < epoch <= after_epoch):
                continue
            if expected_new_pid is not None and pid != expected_new_pid:
                continue
            old_epoch, old_cycle = event.get("previous_leader_epoch"), event.get("previous_cycle")
            if not (_is_nonneg_int(old_epoch) and _is_nonneg_int(old_cycle) and old_cycle <= cycle):
                continue
            prior_entry = saved.get((*scope, old_epoch, old_cycle))
            if prior_entry is None:
                continue
            old_node, old_pid, prior = prior_entry
            if prior < time:
                bucket, pool, erasure_set = scope
                return {"node": node, "old_node": old_node, "bucket": bucket, "pool": pool, "set": erasure_set,
                        "old_pid": old_pid, "new_pid": pid, "previous_epoch": old_epoch,
                        "epoch": epoch, "previous_cycle": old_cycle, "cycle": cycle,
                        "before": prior.isoformat(), "after": time.isoformat()}
    return None


def normalize_scanner_source_counters(status_snapshot: Mapping[str, Any]) -> dict[str, dict[str, int]]:
    """Extract normalized checked/queued/executed/failed/skipped/missed counts for all 6 sources."""

    source_container: Mapping[str, Any] = {}
    fleet = status_snapshot.get("fleet_source_work")
    metrics = status_snapshot.get("metrics")
    if isinstance(fleet, Mapping):
        source_container = fleet
    elif isinstance(metrics, Mapping) and isinstance(metrics.get("source_work"), list):
        # Deltas span cycles. The lifetime counters are distinct from the current and last cycle arrays.
        rows = metrics["source_work"]
        source_container = {
            row["source"]: row for row in rows
            if isinstance(row, Mapping) and isinstance(row.get("source"), str)
            and all(_is_nonneg_int(row.get(field)) for field in ("checked", "queued", "executed", "failed", "skipped", "missed"))
        }
    for candidate_key in ("work_sources", "workSources", "sources", "scanner_work_sources"):
        if source_container or isinstance(fleet, Mapping):
            break
        candidate = status_snapshot.get(candidate_key)
        if isinstance(candidate, Mapping):
            source_container = candidate
            break
    if not source_container and not isinstance(fleet, Mapping):
        cycle_work = status_snapshot.get("cycle_work") or status_snapshot.get("cycleWork")
        if isinstance(cycle_work, Mapping):
            for candidate_key in ("work_sources", "workSources", "sources"):
                candidate = cycle_work.get(candidate_key)
                if isinstance(candidate, Mapping):
                    source_container = candidate
                    break

    normalized: dict[str, dict[str, int]] = {}
    for canonical in SCANNER_WORK_SOURCES:
        raw_entry: Mapping[str, Any] | None = None
        for alias in SOURCE_KEY_ALIASES[canonical]:
            entry = source_container.get(alias)
            if isinstance(entry, Mapping):
                raw_entry = entry
                break
        if raw_entry is None:
            normalized[canonical] = {
                "checked": 0,
                "queued": 0,
                "executed": 0,
                "failed": 0,
                "skipped": 0,
                "missed": 0,
                "present": 0,
            }
            continue
        row: dict[str, int] = {"present": 1}
        for field_name in ("checked", "queued", "executed", "failed", "skipped", "missed"):
            val = raw_entry.get(field_name, 0)
            row[field_name] = int(val) if isinstance(val, int) and not isinstance(val, bool) else 0
        normalized[canonical] = row
    return normalized


def correlate_scanner_deep_heal_journal(
    events_by_node: Mapping[str, Sequence[Mapping[str, Any]]],
    targets: Sequence[Mapping[str, Any]],
) -> OracleCheckResult:
    """Correlate rustfs::scanner scan_mode=Deep cycles to source=scanner heal tasks."""

    violations: list[str] = []
    if not targets:
        violations.append("no bitrot/heal journal targets supplied for autonomous scanner correlation")
        return OracleCheckResult(
            invariant="JOURNAL",
            passed=False,
            summary="Missing targets for scanner Deep-scan journal correlation",
            violations=tuple(violations),
            details={"correlated": [], "missing": []},
        )

    deep_cycles: list[dict[str, Any]] = []
    for node, events in events_by_node.items():
        pending: tuple[int, datetime] | None = None
        for event in events:
            if (
                event.get("target") != "rustfs::scanner"
                or event.get("event") != "scanner_cycle_state"
            ):
                continue
            ts = _parse_iso_timestamp(event.get("timestamp"))
            if ts is None:
                pending = None
                continue
            state = event.get("state")
            cycle = event.get("cycle")
            if state == "started" and _is_nonneg_int(cycle) and cycle > 0 and event.get("scan_mode") == "Deep":
                pending = (cycle, ts)
            elif state == "completed" and pending is not None:
                if _is_nonneg_int(cycle) and cycle in (0, pending[0]) and ts >= pending[1]:
                    deep_cycles.append(
                        {
                            "node": node,
                            "cycle": pending[0],
                            "started": pending[1],
                            "completed": ts,
                        }
                    )
                pending = None
            elif state in {"failed", "aborted", "budget_exhausted", "deferred"}:
                pending = None

    if not deep_cycles:
        violations.append("no completed rustfs::scanner cycle with scan_mode='Deep' observed in journal")

    correlated: list[dict[str, Any]] = []
    missing: list[dict[str, Any]] = []

    for target in targets:
        bucket = target.get("bucket")
        key = target.get("key")
        matched: dict[str, Any] | None = None
        for node, events in events_by_node.items():
            admissions = [
                ev
                for ev in events
                if ev.get("target") == "rustfs::scanner::folder"
                and ev.get("event") == "scanner_heal_admission"
                and ev.get("state") == "request_started"
                and ev.get("bucket") == bucket
                and ev.get("object") == key
                and _parse_iso_timestamp(ev.get("timestamp")) is not None
            ]
            if not admissions:
                continue
            for ev in events:
                if not (
                    ev.get("target") == "rustfs::heal::manager"
                    and ev.get("message") == "Heal queue request accepted"
                    and ev.get("source") == "scanner"
                    and ev.get("result") == "accepted"
                ):
                    continue
                task_id = ev.get("request_id") or ev.get("task_id")
                accept_ts = _parse_iso_timestamp(ev.get("timestamp"))
                if not isinstance(task_id, str) or not task_id or accept_ts is None:
                    continue
                # Verify object binding on either channel start_received or heal::task start.
                object_bound = any(
                    (
                        other.get("target") == "rustfs::heal::task"
                        and other.get("task_id") == task_id
                        and other.get("bucket") == bucket
                        and other.get("object") == key
                    )
                    or (
                        other.get("target") == "rustfs::heal::channel"
                        and other.get("request_id") == task_id
                        and other.get("bucket") == bucket
                        and other.get("object_prefix") == key
                    )
                    for other in events
                )
                if not object_bound:
                    continue
                completed_ev = next(
                    (
                        other
                        for other in events
                        if other.get("target") == "rustfs::heal::manager"
                        and other.get("state") == "task_completed"
                        and other.get("task_id") == task_id
                        and _parse_iso_timestamp(other.get("timestamp")) is not None
                        and _parse_iso_timestamp(other.get("timestamp")) >= accept_ts
                    ),
                    None,
                )
                if completed_ev is None:
                    continue
                discovery_ev = next(
                    (
                        adm
                        for adm in reversed(admissions)
                        if _parse_iso_timestamp(adm.get("timestamp")) <= accept_ts
                    ),
                    None,
                )
                if discovery_ev is None:
                    continue
                disc_ts = _parse_iso_timestamp(discovery_ev.get("timestamp"))
                cycle_match = next(
                    (
                        cyc
                        for cyc in deep_cycles
                        if cyc["started"] <= disc_ts <= cyc["completed"]
                    ),
                    None,
                )
                if cycle_match is None:
                    continue
                matched = {
                    "bucket": bucket,
                    "key": key,
                    "node": node,
                    "task_id": task_id,
                    "source": "scanner",
                    "scan_mode": "Deep",
                    "cycle": cycle_match["cycle"],
                    "leader_node": cycle_match["node"],
                }
                break
            if matched is not None:
                break
        if matched is None:
            missing.append({"bucket": bucket, "key": key})
            violations.append(
                f"target {bucket}/{key} lacked correlated Deep-scan -> source='scanner' heal task proof"
            )
        else:
            correlated.append(matched)

    passed = not violations
    summary = (
        f"Correlated {len(correlated)}/{len(targets)} autonomous Deep-scan heal tasks"
        if passed
        else f"Journal correlation failed for {len(missing)}/{len(targets)} target(s)"
    )
    return OracleCheckResult(
        invariant="JOURNAL",
        passed=passed,
        summary=summary,
        violations=tuple(violations),
        details={
            "deep_cycles_observed": len(deep_cycles),
            "correlated": correlated,
            "missing": missing,
        },
    )


def verify_inv1_heal_before_propagate(
    observations: Mapping[str, Any],
) -> OracleCheckResult:
    """INV-1: Cold bitrot/missing shards are healed before ILM transition or replication."""

    violations: list[str] = []
    objects = observations.get("bitrot_propagated_objects") or []
    if not objects:
        violations.append("INV-1 vacuous: no bitrot-injected objects evaluated for propagation safety")

    checked = 0
    for item in objects:
        checked += 1
        ident = f"{item.get('bucket')}/{item.get('key')}"
        expected_sha = item.get("expected_sha256")
        if not isinstance(expected_sha, str) or len(expected_sha) != 64:
            violations.append(f"{ident}: missing 64-hex expected ground-truth SHA-256")
            continue
        if item.get("site_a_repaired_sha256") != expected_sha:
            violations.append(
                f"{ident}: Site A reconstructed SHA-256 mismatch "
                f"(expected {expected_sha[:12]}, got {str(item.get('site_a_repaired_sha256'))[:12]})"
            )
        if item.get("physical_shards_intact") is not True:
            violations.append(f"{ident}: Site A physical shard parity not restored after heal")
        if item.get("transitioned_to_tier"):
            if item.get("warm_tier_sha256") != expected_sha:
                violations.append(
                    f"{ident}: Warm Tier received corrupt payload "
                    f"(expected {expected_sha[:12]}, got {str(item.get('warm_tier_sha256'))[:12]})"
                )
        if item.get("replicated_to_site_b"):
            if item.get("site_b_sha256") != expected_sha:
                violations.append(
                    f"{ident}: Site B replica received corrupt payload "
                    f"(expected {expected_sha[:12]}, got {str(item.get('site_b_sha256'))[:12]})"
                )
        if not item.get("transitioned_to_tier") and not item.get("replicated_to_site_b"):
            violations.append(f"{ident}: object exercised neither ILM transition nor replication")

    return OracleCheckResult(
        invariant="INV-1",
        passed=not violations,
        summary=(
            f"Verified heal-before-propagate across {checked} corrupted cold object(s)"
            if not violations
            else f"INV-1 failed with {len(violations)} violation(s)"
        ),
        violations=tuple(violations),
        details={"checked_objects": checked},
    )


def verify_inv2_no_resurrection(
    observations: Mapping[str, Any],
) -> OracleCheckResult:
    """INV-2: Deleted or ILM-expired objects/versions never resurrect after heal/MRF/resync."""

    violations: list[str] = []
    deleted_targets = observations.get("deleted_targets") or []
    site_inventories = observations.get("post_recovery_inventories") or {}
    if not deleted_targets:
        violations.append("INV-2 vacuous: no deleted or expired targets recorded")

    checked = 0
    for target in deleted_targets:
        checked += 1
        bucket = target.get("bucket")
        key = target.get("key")
        version_id = target.get("version_id")
        sites = target.get("sites") or list(site_inventories.keys()) or ["site_a"]
        for site in sites:
            bucket_listing = (site_inventories.get(site) or {}).get(bucket)
            if bucket_listing is None:
                violations.append(f"{site}:{bucket}/{key}: missing post-recovery inventory")
                continue
            if "Versions" in bucket_listing or "DeleteMarkers" in bucket_listing:
                inv = version_inventory(bucket_listing, key=key)
                live_versions = [item["versionId"] for item in inv["versions"]]
                if version_id:
                    if version_id in live_versions:
                        violations.append(
                            f"{site}:{bucket}/{key}@{version_id} resurrected as live version"
                        )
                elif live_versions and target.get("expect_completely_gone", True):
                    violations.append(
                        f"{site}:{bucket}/{key} resurrected with live versions {live_versions}"
                    )
            else:
                present_keys = {
                    row.get("Key") or row.get("key")
                    for row in bucket_listing.get("Contents", []) or []
                }
                if key in present_keys:
                    violations.append(f"{site}:{bucket}/{key} resurrected in live object listing")

    return OracleCheckResult(
        invariant="INV-2",
        passed=not violations,
        summary=(
            f"Verified zero resurrection across {checked} deleted/expired target(s)"
            if not violations
            else f"INV-2 detected {len(violations)} resurrection violation(s)"
        ),
        violations=tuple(violations),
        details={"checked_targets": checked},
    )


def verify_inv3_worm_supremacy(
    observations: Mapping[str, Any],
) -> OracleCheckResult:
    """INV-3: WORM-protected versions survive ILM expiry, quota eviction, replication deletes, and heal."""

    violations: list[str] = []
    worm_objects = observations.get("worm_objects") or []
    if not worm_objects:
        violations.append("INV-3 vacuous: no WORM-protected objects evaluated")

    modes_seen: set[str] = set()
    for item in worm_objects:
        ident = f"{item.get('bucket')}/{item.get('key')}@{item.get('version_id')}"
        protection = item.get("protection")
        if protection in {"COMPLIANCE", "GOVERNANCE", "LEGAL_HOLD"}:
            modes_seen.add(protection)
        else:
            violations.append(f"{ident}: unrecognized WORM protection mode {protection!r}")
        if item.get("present_after_test") is not True:
            violations.append(f"{ident}: WORM-protected version disappeared during concurrent operations")
        if item.get("observed_sha256") != item.get("expected_sha256"):
            violations.append(f"{ident}: WORM-protected payload SHA-256 altered or truncated")
        if protection in {"COMPLIANCE", "GOVERNANCE"} and item.get("retention_mode") != protection:
            violations.append(
                f"{ident}: retention header drifted (expected {protection}, got {item.get('retention_mode')!r})"
            )
        if protection == "LEGAL_HOLD" and item.get("legal_hold_status") != "ON":
            violations.append(f"{ident}: LegalHold status is not ON")
        if item.get("delete_attempt_rejected") is not True:
            violations.append(f"{ident}: unprivileged delete attempt was not rejected")

    missing_modes = sorted({"COMPLIANCE", "GOVERNANCE", "LEGAL_HOLD"} - modes_seen)
    if missing_modes:
        violations.append(
            f"INV-3 incomplete: missing required WORM protection mode(s): {', '.join(missing_modes)}"
        )

    return OracleCheckResult(
        invariant="INV-3",
        passed=not violations,
        summary=(
            f"Verified WORM supremacy for {len(worm_objects)} object(s) across modes {sorted(modes_seen)}"
            if not violations
            else f"INV-3 failed with {len(violations)} violation(s)"
        ),
        violations=tuple(violations),
        details={"checked_objects": len(worm_objects), "modes_seen": sorted(modes_seen)},
    )


def verify_inv4_ilm_replication_convergence(
    observations: Mapping[str, Any],
) -> OracleCheckResult:
    """INV-4: ILM expiration + replication converge with zero deadlock and zero bidirectional loop."""

    violations: list[str] = []
    repl = observations.get("ilm_replication") or {}
    if not repl:
        violations.append("INV-4 vacuous: missing ilm_replication convergence observations")
        return OracleCheckResult(
            invariant="INV-4",
            passed=False,
            summary="Missing ILM-replication convergence observations",
            violations=tuple(violations),
        )

    pending_after = repl.get("pending_queue_count_after")
    failed_after = repl.get("failed_queue_count_after")
    if not _is_nonneg_int(pending_after) or pending_after != 0:
        violations.append(f"replication queue did not drain to 0 pending (got {pending_after!r})")
    if not _is_nonneg_int(failed_after) or failed_after != 0:
        violations.append(f"replication queue retained failed entries after convergence (got {failed_after!r})")

    loop_events = repl.get("bidirectional_loop_events", 0)
    if not _is_nonneg_int(loop_events) or loop_events > 0:
        violations.append(f"bidirectional site-replication loop detected ({loop_events} loop events)")

    expected_markers_raw = repl.get("expected_replicated_delete_markers")
    if (
        not isinstance(expected_markers_raw, Sequence)
        or isinstance(expected_markers_raw, (str, bytes))
        or len(expected_markers_raw) == 0
    ):
        violations.append("INV-4 vacuous: expected_replicated_delete_markers must be non-empty")
        expected_markers: Sequence[Any] = ()
    else:
        expected_markers = expected_markers_raw
    observed_markers = set(repl.get("observed_replicated_delete_markers") or [])
    for marker_key in expected_markers:
        if marker_key not in observed_markers:
            violations.append(f"expected delete marker not replicated to peer: {marker_key}")

    site_a_versions = repl.get("site_a_final_versions")
    site_b_versions = repl.get("site_b_final_versions")
    if (
        not isinstance(site_a_versions, Sequence)
        or isinstance(site_a_versions, (str, bytes))
        or not isinstance(site_b_versions, Sequence)
        or isinstance(site_b_versions, (str, bytes))
        or len(site_a_versions) == 0
        or len(site_b_versions) == 0
    ):
        violations.append(
            "INV-4 vacuous: site_a_final_versions and site_b_final_versions must both be non-empty lists"
        )
    elif sorted(site_a_versions) != sorted(site_b_versions):
        violations.append(
            f"bidirectional site-replication final version inventories diverged "
            f"(site_a={len(site_a_versions)}, site_b={len(site_b_versions)})"
        )

    return OracleCheckResult(
        invariant="INV-4",
        passed=not violations,
        summary=(
            "ILM expiration and bucket/site replication converged cleanly with zero loops"
            if not violations
            else f"INV-4 failed with {len(violations)} violation(s)"
        ),
        violations=tuple(violations),
        details={
            "pending_queue_count_after": pending_after,
            "failed_queue_count_after": failed_after,
            "bidirectional_loop_events": loop_events,
            "replicated_delete_markers": len(observed_markers),
        },
    )


def verify_inv5_certified_usage_ground_truth(
    observations: Mapping[str, Any],
) -> OracleCheckResult:
    """INV-5: Reuses CycleTracker & bucket_view to certify exact ground-truth usage convergence."""

    violations: list[str] = []
    usage = observations.get("usage_convergence") or {}
    snapshots = usage.get("snapshots") or []
    fence_cycle = usage.get("fence_cycle", 0)
    fence_epoch = usage.get("fence_epoch")
    expected_buckets = usage.get("ground_truth_buckets") or {}

    if not snapshots:
        violations.append("INV-5 vacuous: no Admin /datausageinfo snapshots recorded")
    if not expected_buckets:
        violations.append("INV-5 vacuous: no ground-truth S3 bucket inventories recorded")

    tracker = CycleTracker()
    last_snapshot: Mapping[str, Any] | None = None
    observed_cycles: list[dict[str, Any]] = []
    for idx, sample in enumerate(snapshots):
        endpoint_index = int(sample.get("endpoint_index", 0))
        snap = sample.get("snapshot") if isinstance(sample, Mapping) and "snapshot" in sample else sample
        if not isinstance(snap, Mapping):
            violations.append(f"usage snapshot #{idx} is not a JSON object")
            continue
        try:
            obs = tracker.observe(dict(snap), endpoint_index)
            observed_cycles.append(obs)
            last_snapshot = snap
        except ProbeError as exc:
            violations.append(f"CycleTracker rejected snapshot #{idx}: {exc}")

    if last_snapshot is not None:
        final_cycle = last_snapshot.get("scanner_cycle")
        final_epoch = last_snapshot.get("scanner_epoch")
        if not _is_nonneg_int(final_cycle) or final_cycle <= fence_cycle:
            violations.append(
                f"final scanner_cycle ({final_cycle!r}) did not advance strictly past fence ({fence_cycle})"
            )
        if fence_epoch is not None and _is_nonneg_int(final_epoch):
            if final_epoch < fence_epoch:
                violations.append(
                    f"final scanner_epoch ({final_epoch}) regressed below fence_epoch ({fence_epoch})"
                )

        bucket_summaries: dict[str, Any] = {}
        has_nonempty_bucket = False
        required_truth_fields = ("count", "size", "versions", "markers")
        for bucket, truth in expected_buckets.items():
            if not isinstance(truth, Mapping):
                violations.append(f"bucket {bucket}: ground_truth entry is not a mapping")
                continue
            missing_fields = [
                f for f in required_truth_fields if f not in truth or not _is_nonneg_int(truth[f])
            ]
            if missing_fields:
                violations.append(
                    f"bucket {bucket}: ground_truth missing or invalid required field(s): {', '.join(missing_fields)}"
                )
                continue
            if truth["count"] > 0 and truth["size"] > 0:
                has_nonempty_bucket = True
            try:
                view = bucket_view(dict(last_snapshot), bucket)
            except ProbeError as exc:
                violations.append(f"bucket {bucket}: malformed usage metadata ({exc})")
                continue
            bucket_summaries[bucket] = view
            if not view["present"]:
                violations.append(f"bucket {bucket}: absent from final /datausageinfo snapshot")
                continue
            if view["state"] != "certified":
                violations.append(
                    f"bucket {bucket}: usage_value_state is {view['state']!r}, expected 'certified'"
                )
            if not view["converged"]:
                violations.append(f"bucket {bucket}: snapshot is not complete/converged")
            for field_name in required_truth_fields:
                if view.get(field_name) != truth[field_name]:
                    violations.append(
                        f"bucket {bucket}: {field_name} mismatch "
                        f"(certified={view.get(field_name)}, ground_truth={truth[field_name]})"
                    )
        if expected_buckets and not has_nonempty_bucket:
            violations.append(
                "INV-5 vacuous: at least one bucket must have positive ground-truth object count and size"
            )
    else:
        bucket_summaries = {}

    return OracleCheckResult(
        invariant="INV-5",
        passed=not violations,
        summary=(
            f"Certified exact usage across {len(expected_buckets)} bucket(s) after fenced cycle"
            if not violations
            else f"INV-5 failed with {len(violations)} violation(s)"
        ),
        violations=tuple(violations),
        details={
            "fence_cycle": fence_cycle,
            "observed_cycles": observed_cycles,
            "buckets": bucket_summaries,
        },
    )


def verify_inv6_all_sources_anti_starvation(
    observations: Mapping[str, Any],
    *,
    require_checkpoint: bool = False,
    allow_unrecoverable_bitrot_failures: int = 0,
) -> OracleCheckResult:
    """INV-6: All 6 ScannerWorkSource counters advance (Anti-Vacuity) with zero starvation."""

    violations: list[str] = []
    status_before = observations.get("scanner_status_before") or {}
    status_after = observations.get("scanner_status_after") or {}

    before = normalize_scanner_source_counters(status_before)
    after = normalize_scanner_source_counters(status_after)

    deltas: dict[str, dict[str, int]] = {}
    for source in SCANNER_WORK_SOURCES:
        if after[source]["present"] == 0:
            violations.append(f"ScannerWorkSource '{source}' missing from /v3/scanner/status")
            deltas[source] = {"checked": 0, "queued": 0, "executed": 0, "failed": 0, "missed": 0}
            continue
        delta = {
            metric: after[source][metric] - before[source][metric]
            for metric in ("checked", "queued", "executed", "failed", "skipped", "missed")
        }
        deltas[source] = delta
        if delta["checked"] <= 0:
            violations.append(
                f"anti-vacuity failure: ScannerWorkSource '{source}' had checked delta {delta['checked']} (must be > 0)"
            )
        if (delta["queued"] + delta["executed"]) <= 0:
            violations.append(
                f"anti-vacuity failure: ScannerWorkSource '{source}' had queued+executed delta "
                f"{delta['queued'] + delta['executed']} (must be > 0)"
            )
        if delta["missed"] > 0:
            violations.append(
                f"starvation/miss detected: ScannerWorkSource '{source}' recorded missed={delta['missed']}"
            )
        max_allowed_failed = (
            allow_unrecoverable_bitrot_failures if source in {"bitrot", "heal"} else 0
        )
        if delta["failed"] > max_allowed_failed:
            violations.append(
                f"ScannerWorkSource '{source}' recorded failed={delta['failed']} "
                f"(max allowed {max_allowed_failed})"
            )

    # Check leader epoch AND scanner cycle monotonicity independently plus checkpoint resume.
    epoch_trace = observations.get("leader_epoch_trace") or []
    for prev, curr in zip(epoch_trace, epoch_trace[1:]):
        prev_epoch = prev.get("leader_epoch")
        curr_epoch = curr.get("leader_epoch")
        prev_cycle = prev.get("scanner_cycle")
        curr_cycle = curr.get("scanner_cycle")
        if not (
            _is_nonneg_int(prev_epoch)
            and _is_nonneg_int(curr_epoch)
            and _is_nonneg_int(prev_cycle)
            and _is_nonneg_int(curr_cycle)
        ):
            violations.append(
                f"invalid non-integer leader_epoch/scanner_cycle sample: {prev} -> {curr}"
            )
            continue
        if curr_epoch < prev_epoch:
            violations.append(
                f"leader_epoch regressed from {prev_epoch} to {curr_epoch}"
            )
        if curr_cycle < prev_cycle:
            violations.append(
                f"scanner_cycle regressed from {prev_cycle} to {curr_cycle} "
                f"(leader_epoch {prev_epoch} -> {curr_epoch})"
            )
    if observations.get("lock_timeout_503_count", 0) > 0:
        violations.append(
            f"lock timeout deadlocks observed ({observations['lock_timeout_503_count']} HTTP 503 responses)"
        )
    checkpoint = None
    if require_checkpoint or observations.get("require_checkpoint_resume"):
        restart = observations.get("rolling_restart") or {}
        checkpoint = resumed_bucket_checkpoint(
            (observations.get("journal") or {}).get("events_by_node", {}), restart.get("pids", {}),
            (observations.get("post_recovery_inventories") or {}).get("site_a", {}),
            restart.get("before_epoch"), restart.get("after_epoch"),
        )
        if checkpoint is None:
            violations.append("scanner did not resume from durable checkpoint after rolling leader restart")

    return OracleCheckResult(
        invariant="INV-6",
        passed=not violations,
        summary=(
            "All 6 ScannerWorkSource duties advanced with zero starvation or vacuity"
            if not violations
            else f"INV-6 failed with {len(violations)} violation(s)"
        ),
        violations=tuple(violations),
        details={"source_deltas": deltas, "leader_epoch_samples": len(epoch_trace), "resumed_checkpoint": checkpoint},
    )


def scanner_containment_failure(events_by_node: Mapping[str, Sequence[Mapping[str, Any]]],
                                fault: Mapping[str, Any]) -> bool:
    """Find a scanner task that failed on the injected object's data after verifying the damage."""
    boundary = _parse_iso_timestamp(fault.get("corruption_boundary"))
    until = _parse_iso_timestamp(fault.get("observed_until"))
    if (boundary is None or not isinstance(fault.get("bucket"), str) or not fault.get("bucket")
            or not isinstance(fault.get("key"), str) or not fault.get("key")
            or ("observed_until" in fault and (until is None or until < boundary))):
        return False
    for events in events_by_node.values():
        accepted = {}
        for event in events:
            timestamp = _parse_iso_timestamp(event.get("timestamp"))
            if timestamp is None:
                continue
            if (event.get("target"), event.get("event"), event.get("source"), event.get("result")) == (
                "rustfs::heal::manager", "heal_queue_admission", "scanner", "accepted"
            ):
                task = event.get("request_id") or event.get("task_id")
                if isinstance(task, str) and task:
                    accepted[task] = timestamp
                continue
            if (event.get("target"), event.get("event"), event.get("result"), event.get("bucket"), event.get("object")) != (
                "rustfs::heal::task", "heal_object_result", "failed", fault["bucket"], fault["key"]
            ) or timestamp < boundary or (until is not None and timestamp > until):
                continue
            task = event.get("task_id")
            if not isinstance(task, str) or task not in accepted or accepted[task] > timestamp:
                continue
            error = str(event.get("error", "")).lower().replace(fault["key"].lower(), "").replace(fault["bucket"].lower(), "")
            if any(reason in error for reason in ("read quorum", "readquorum", "checksum mismatch", "hash mismatch", "corrupt", "bitrot")):
                return True
    return False


def verify_inv7_unrecoverable_bitrot_containment(
    observations: Mapping[str, Any],
) -> OracleCheckResult:
    """INV-7: Unrecoverable bitrot (> parity_shards) is isolated without stalling cycles or MRF storms."""

    violations: list[str] = []
    containment = observations.get("unrecoverable_bitrot") or {}
    if not containment:
        violations.append("INV-7 vacuous: no unrecoverable bitrot containment observations supplied")
        return OracleCheckResult(
            invariant="INV-7",
            passed=False,
            summary="Missing unrecoverable bitrot containment observations",
            violations=tuple(violations),
        )

    corrupted_shards = containment.get("corrupted_shards", 0)
    parity_shards = containment.get("parity_shards", 0)
    if not (_is_nonneg_int(corrupted_shards) and _is_nonneg_int(parity_shards) and corrupted_shards > parity_shards):
        violations.append(
            f"invalid INV-7 fixture: corrupted_shards ({corrupted_shards}) must exceed parity_shards ({parity_shards})"
        )

    if not containment.get("observed_until") or not scanner_containment_failure(
        (observations.get("journal") or {}).get("events_by_node", {}), containment
    ):
        violations.append("unrecoverable object was not explicitly recorded/isolated by scanner")

    cycles_after = containment.get("subsequent_cycles_completed", 0)
    if not _is_nonneg_int(cycles_after) or cycles_after < 1:
        violations.append(f"scanner stalled after unrecoverable bitrot (completed cycles={cycles_after})")

    mrf_retries = containment.get("mrf_retry_count", 0)
    max_retries = containment.get("max_allowed_mrf_retries", 5)
    if not _is_nonneg_int(mrf_retries) or mrf_retries > max_retries:
        violations.append(
            f"unbounded MRF retry storm detected (retries={mrf_retries}, max={max_retries})"
        )

    if containment.get("healthy_duties_unblocked") is not True:
        violations.append("healthy objects' ILM, replication, or usage was blocked by unrecoverable object")

    return OracleCheckResult(
        invariant="INV-7",
        passed=not violations,
        summary=(
            "Unrecoverable bitrot cleanly contained without scanner stall or MRF retry storm"
            if not violations
            else f"INV-7 failed with {len(violations)} violation(s)"
        ),
        violations=tuple(violations),
        details=dict(containment),
    )


def verify_inv8_cleanup_and_zero_orphan_residue(
    observations: Mapping[str, Any],
) -> OracleCheckResult:
    """INV-8: Owned buckets removed, zero orphan shards/temp files, fleet lease released."""

    violations: list[str] = []
    cleanup = observations.get("cleanup") or {}
    if cleanup.get("status") != "PASS":
        violations.append(f"cleanup status is {cleanup.get('status')!r}, expected 'PASS'")
    remaining_buckets = cleanup.get("remaining_owned_buckets") or []
    if remaining_buckets:
        violations.append(f"leaked owned buckets remain after cleanup: {remaining_buckets}")
    orphan_files = cleanup.get("orphan_files") or []
    if orphan_files:
        violations.append(f"orphan shard/temp files remain after cleanup: {orphan_files}")
    if cleanup.get("lease_released") is not True:
        violations.append("functional environment lease was not cleanly released")
    lingering_mrf = cleanup.get("lingering_mrf_entries", 0)
    if not _is_nonneg_int(lingering_mrf) or lingering_mrf > 0:
        violations.append(f"lingering MRF entries remain after cleanup: {lingering_mrf}")

    return OracleCheckResult(
        invariant="INV-8",
        passed=not violations,
        summary=(
            "Cleanup removed all owned buckets with zero orphan residue and released fleet lease"
            if not violations
            else f"INV-8 failed with {len(violations)} violation(s)"
        ),
        violations=tuple(violations),
        details=dict(cleanup),
    )


def evaluate_case_oracles(
    case_id: str,
    observations: Mapping[str, Any],
) -> dict[str, Any]:
    """Run all required invariant oracles for one canonical all-in-one case."""

    if case_id not in CASE_ASSERTIONS:
        raise ValueError(f"unknown all-in-one scanner case: {case_id}")

    allow_unrec = 0
    if case_id == "scanner.all-in-one.cross-feature-races":
        allow_unrec = int(
            (observations.get("unrecoverable_bitrot") or {}).get("unrecoverable_object_count", 1)
        )

    needed_keys: set[str] = set()
    for _, invariants in CASE_ASSERTIONS[case_id]:
        needed_keys.update(invariants)

    results: dict[str, OracleCheckResult] = {}
    if "INV-1" in needed_keys:
        results["INV-1"] = verify_inv1_heal_before_propagate(observations)
    if "INV-2" in needed_keys:
        results["INV-2"] = verify_inv2_no_resurrection(observations)
    if "INV-3" in needed_keys:
        results["INV-3"] = verify_inv3_worm_supremacy(observations)
    if "INV-4" in needed_keys:
        results["INV-4"] = verify_inv4_ilm_replication_convergence(observations)
    if "INV-5" in needed_keys:
        results["INV-5"] = verify_inv5_certified_usage_ground_truth(observations)
    if "INV-6" in needed_keys:
        results["INV-6"] = verify_inv6_all_sources_anti_starvation(
            observations, allow_unrecoverable_bitrot_failures=allow_unrec,
            require_checkpoint=case_id == "scanner.all-in-one.restart-and-recovery",
        )
    if "INV-7" in needed_keys:
        results["INV-7"] = verify_inv7_unrecoverable_bitrot_containment(observations)
    if "INV-8" in needed_keys:
        results["INV-8"] = verify_inv8_cleanup_and_zero_orphan_residue(observations)
    if "JOURNAL" in needed_keys:
        journal = observations.get("journal") or {}
        results["JOURNAL"] = correlate_scanner_deep_heal_journal(
            journal.get("events_by_node") or {},
            journal.get("targets") or [],
        )

    assertion_outcomes = []
    all_violations: list[str] = []
    for index, (source_assertion, inv_keys) in enumerate(CASE_ASSERTIONS[case_id], 1):
        sub_violations: list[str] = []
        sub_details: dict[str, Any] = {}
        for key in inv_keys:
            check = results[key]
            sub_details[key] = check.to_dict()
            sub_violations.extend(check.violations)
        all_violations.extend(sub_violations)
        assertion_outcomes.append(
            {
                "assertion_id": f"AIO-A{index:02d}",
                "source_assertion": source_assertion,
                "status": "PASS" if not sub_violations else "FAIL",
                "invariants": list(inv_keys),
                "violations": sub_violations,
                "details": sub_details,
            }
        )

    return {
        "case_id": case_id,
        "passed": not all_violations,
        "violations": all_violations,
        "invariants": {key: val.to_dict() for key, val in results.items()},
        "assertions": assertion_outcomes,
    }
