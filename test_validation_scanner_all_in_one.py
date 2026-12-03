#!/usr/bin/env python3
"""Unit tests for the all-in-one six-responsibility scanner validation suite."""

from __future__ import annotations

import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.validation_report import validate_results
from scripts.validation_scanner_all_in_one.oracles import (
    ALL_IN_ONE_CASES,
    SCANNER_WORK_SOURCES,
    correlate_scanner_deep_heal_journal,
    evaluate_case_oracles,
    normalize_scanner_source_counters,
    verify_inv1_heal_before_propagate,
    verify_inv2_no_resurrection,
    verify_inv3_worm_supremacy,
    verify_inv4_ilm_replication_convergence,
    verify_inv5_certified_usage_ground_truth,
    verify_inv6_all_sources_anti_starvation,
    verify_inv7_unrecoverable_bitrot_containment,
    verify_inv8_cleanup_and_zero_orphan_residue,
)
from scripts.validation_scanner_all_in_one.runner import (
    LiveAllInOneDriver,
    execute_case,
    main as runner_main,
)
from scripts.validation_scanner_all_in_one.topology import (
    DEFAULT_ALL_IN_ONE_ENV,
    FleetLease,
    build_topology,
    render_systemd_env,
    validate_topology_spec,
)
from scripts.validation_scanner_usage.client import Evidence, ProbeError, utc_now
from unittest.mock import Mock


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _make_scanner_status(
    *,
    base: int = 0,
    checked: int = 20,
    queued: int = 5,
    executed: int = 5,
    failed: int = 0,
    missed: int = 0,
    zero_source: str | None = None,
) -> dict:
    sources = {}
    for src in SCANNER_WORK_SOURCES:
        if src == zero_source:
            sources[src] = {
                "checked": base,
                "queued": base,
                "executed": base,
                "failed": 0,
                "skipped": 0,
                "missed": 0,
            }
        else:
            sources[src] = {
                "checked": base + checked,
                "queued": base + queued,
                "executed": base + executed,
                "failed": failed if src in {"bitrot", "heal"} else 0,
                "skipped": 0,
                "missed": missed,
            }
    return {"work_sources": sources}


def _make_certified_usage_snapshot(cycle: int, epoch: int, buckets: dict[str, dict]) -> dict:
    buckets_usage = {}
    for bkt, stats in buckets.items():
        buckets_usage[bkt] = {
            "objects_count": stats["count"],
            "size": stats["size"],
            "versions_count": stats["versions"],
            "delete_markers_count": stats["markers"],
            "usage_value_state": stats.get("state", "certified"),
            "usage_certification": (
                None
                if stats.get("state", "certified") == "observed"
                else {
                    "epoch": epoch,
                    "cycle": cycle,
                    "certified_at": {"secs_since_epoch": 1735689600, "nanos_since_epoch": 0},
                }
            ),
        }
    return {
        "scanner_cycle": cycle,
        "scanner_epoch": epoch,
        "usage_snapshot_complete": True,
        "usage_snapshot_converged": True,
        "usage_snapshot_partial": False,
        "usage_snapshot_observational": False,
        "usage_snapshot_admin_projection": False,
        "usage_snapshot_pending_buckets": [],
        "buckets_usage": buckets_usage,
    }


def _make_journal_events(bucket: str, key: str, *, scan_mode: str = "Deep", source: str = "scanner") -> dict:
    return {
        "vm000": [
            {
                "timestamp": "2026-11-30T01:00:00Z",
                "target": "rustfs::scanner",
                "event": "scanner_cycle_state",
                "state": "started",
                "cycle": 12,
                "scan_mode": scan_mode,
            },
            {
                "timestamp": "2026-11-30T01:00:02Z",
                "target": "rustfs::scanner::folder",
                "event": "scanner_heal_admission",
                "state": "request_started",
                "bucket": bucket,
                "object": key,
            },
            {
                "timestamp": "2026-11-30T01:00:03Z",
                "target": "rustfs::heal::channel",
                "state": "start_received",
                "request_id": "heal-task-001",
                "bucket": bucket,
                "object_prefix": key,
            },
            {
                "timestamp": "2026-11-30T01:00:03Z",
                "target": "rustfs::heal::manager",
                "message": "Heal queue request accepted",
                "request_id": "heal-task-001",
                "source": source,
                "result": "accepted",
            },
            {
                "timestamp": "2026-11-30T01:00:04Z",
                "target": "rustfs::heal::task",
                "task_id": "heal-task-001",
                "bucket": bucket,
                "object": key,
            },
            {
                "timestamp": "2026-11-30T01:00:05Z",
                "target": "rustfs::heal::manager",
                "state": "task_completed",
                "task_id": "heal-task-001",
            },
            {
                "timestamp": "2026-11-30T01:00:10Z",
                "target": "rustfs::scanner",
                "event": "scanner_cycle_state",
                "state": "completed",
                "cycle": 12,
                "scan_mode": scan_mode,
            },
        ]
    }


def _checkpoint_events(bucket, pids, epochs):
    position = dict(event="scanner_cache_load_state", target="rustfs::scanner::data_usage",
                    state="bucket_checkpoint_prepared", bucket=bucket, pool=0, set=0,
                    cycle=11, resume_position=True)
    return [dict(position, timestamp="2026-11-30T01:00:00Z", journal_pid=pids[0], leader_epoch=epochs[0]),
            dict(position, timestamp="2026-11-30T01:00:05Z", journal_pid=pids[1], leader_epoch=epochs[1],
                 previous_cycle=11, previous_leader_epoch=epochs[0])]


def _failed_shard_heal(bucket, key, timestamp):
    return [
        dict(target="rustfs::heal::manager", event="heal_queue_admission", message="Heal queue request accepted",
             request_id="bad-shard-task", source="scanner", result="accepted", timestamp=timestamp),
        dict(target="rustfs::heal::task", event="heal_object_result", result="failed", error="Insufficient read quorum",
             task_id="bad-shard-task", bucket=bucket, object=key, timestamp=timestamp),
    ]


def _healthy_observations() -> dict:
    payload_sha = _sha("cold-bitrot-payload")
    worm_sha = _sha("worm-payload")
    ground_truth = {
        "aio-test-usage-ilm": {"count": 10, "size": 40960, "versions": 14, "markers": 2},
        "aio-test-site-repl": {"count": 6, "size": 24576, "versions": 6, "markers": 0},
    }
    events = _make_journal_events("aio-test-bitrot-heal", "cold/object-01.bin")
    events["vm000"].extend(_checkpoint_events("aio-test-usage-ilm", (101, 203), (1, 2)))
    events["vm000"].extend(_failed_shard_heal("aio-test-bitrot-heal", "bad.bin", "2026-11-30T01:00:07Z"))
    return {
        "scanner_status_before": _make_scanner_status(base=10, checked=0, queued=0, executed=0),
        "scanner_status_after": _make_scanner_status(base=10, checked=40, queued=12, executed=12),
        "leader_epoch_trace": [
            {"leader_epoch": 1, "scanner_cycle": 10},
            {"leader_epoch": 2, "scanner_cycle": 11},
            {"leader_epoch": 2, "scanner_cycle": 12},
        ],
        "require_checkpoint_resume": True,
        "rolling_restart": {"pids": {"vm000": [101, 203]}, "before_epoch": 1, "after_epoch": 2},
        "lock_timeout_503_count": 0,
        "bitrot_propagated_objects": [
            {
                "bucket": "aio-test-bitrot-heal",
                "key": "cold/object-01.bin",
                "expected_sha256": payload_sha,
                "site_a_repaired_sha256": payload_sha,
                "physical_shards_intact": True,
                "transitioned_to_tier": True,
                "warm_tier_sha256": payload_sha,
                "replicated_to_site_b": True,
                "site_b_sha256": payload_sha,
            }
        ],
        "deleted_targets": [
            {
                "bucket": "aio-test-usage-ilm",
                "key": "expired/old-obj.bin",
                "version_id": "v-expired-1",
                "sites": ["site_a", "site_b"],
            }
        ],
        "post_recovery_inventories": {
            "site_a": {
                "aio-test-usage-ilm": {
                    "IsTruncated": False,
                    "Versions": [{"Key": "live/keep.bin", "VersionId": "v-live-1", "IsLatest": True, "Size": 1024, "ETag": "e1"}],
                    "DeleteMarkers": [{"Key": "expired/old-obj.bin", "VersionId": "dm-1", "IsLatest": True}],
                }
            },
            "site_b": {
                "aio-test-usage-ilm": {
                    "IsTruncated": False,
                    "Versions": [{"Key": "live/keep.bin", "VersionId": "v-live-1", "IsLatest": True, "Size": 1024, "ETag": "e1"}],
                    "DeleteMarkers": [{"Key": "expired/old-obj.bin", "VersionId": "dm-1", "IsLatest": True}],
                }
            },
        },
        "worm_objects": [
            {
                "bucket": "aio-test-usage-ilm",
                "key": "worm/compliance.bin",
                "version_id": "v-comp-1",
                "protection": "COMPLIANCE",
                "retention_mode": "COMPLIANCE",
                "present_after_test": True,
                "expected_sha256": worm_sha,
                "observed_sha256": worm_sha,
                "delete_attempt_rejected": True,
            },
            {
                "bucket": "aio-test-usage-ilm",
                "key": "worm/governance.bin",
                "version_id": "v-gov-1",
                "protection": "GOVERNANCE",
                "retention_mode": "GOVERNANCE",
                "present_after_test": True,
                "expected_sha256": worm_sha,
                "observed_sha256": worm_sha,
                "delete_attempt_rejected": True,
            },
            {
                "bucket": "aio-test-usage-ilm",
                "key": "worm/legal-hold.bin",
                "version_id": "v-lh-1",
                "protection": "LEGAL_HOLD",
                "legal_hold_status": "ON",
                "present_after_test": True,
                "expected_sha256": worm_sha,
                "observed_sha256": worm_sha,
                "delete_attempt_rejected": True,
            },
        ],
        "ilm_replication": {
            "pending_queue_count_after": 0,
            "failed_queue_count_after": 0,
            "bidirectional_loop_events": 0,
            "expected_replicated_delete_markers": ["expired/old-obj.bin"],
            "observed_replicated_delete_markers": ["expired/old-obj.bin"],
            "site_a_final_versions": ["live/keep.bin@v-live-1"],
            "site_b_final_versions": ["live/keep.bin@v-live-1"],
        },
        "usage_convergence": {
            "fence_cycle": 10,
            "fence_epoch": 2,
            "snapshots": [
                {"endpoint_index": 0, "snapshot": _make_certified_usage_snapshot(10, 2, ground_truth)},
                {"endpoint_index": 0, "snapshot": _make_certified_usage_snapshot(12, 2, ground_truth)},
            ],
            "ground_truth_buckets": ground_truth,
        },
        "unrecoverable_bitrot": {
            "bucket": "aio-test-bitrot-heal", "key": "bad.bin", "corruption_boundary": "2026-11-30T01:00:06Z",
            "observed_until": "2026-11-30T01:00:08Z",
            "corrupted_shards": 5,
            "parity_shards": 4,
            "unrecoverable_object_count": 1,
            "isolated_error_recorded": True,
            "subsequent_cycles_completed": 3,
            "mrf_retry_count": 2,
            "max_allowed_mrf_retries": 5,
            "healthy_duties_unblocked": True,
        },
        "journal": {
            "events_by_node": events,
            "targets": [{"bucket": "aio-test-bitrot-heal", "key": "cold/object-01.bin"}],
        },
        "cleanup": {
            "status": "PASS",
            "remaining_owned_buckets": [],
            "orphan_files": [],
            "lease_released": True,
            "lingering_mrf_entries": 0,
        },
    }


class TopologyAndLeaseTests(unittest.TestCase):

    def test_site_add_lost_reply_removes_only_the_group_created_by_this_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            spec = build_topology(run_prefix="lost-add")
            sites = (spec.site_a.endpoints[0], spec.site_b.endpoints[0])
            joined = {
                "enabled": True, "serviceAccountAccessKey": "case-service",
                "sites": [{"endpoint": endpoint, "deploymentID": f"deployment-{i}", "sync": "enable"} for i, endpoint in enumerate(sites)],
            }
            for outcome in ("committed", "unchanged", "partial", "foreign", "already-active", "remove-kept-active", "remove-lost-reply"):
                with self.subTest(outcome=outcome):
                    driver = LiveAllInOneDriver(spec, Evidence(Path(tmp)))
                    source, peer = Mock(), Mock()
                    driver._make_client = lambda *_: peer
                    snapshots = [joined, joined] if outcome == "already-active" else [{"enabled": False}, {"enabled": False}]
                    mutations = []

                    def admin(client, method, path, **kwargs):
                        if path.endswith("/info"):
                            return snapshots[0 if client is source else 1]
                        if path.endswith("/add"):
                            mutations.append("add")
                            if outcome in {"committed", "remove-kept-active", "already-active", "remove-lost-reply"}:
                                snapshots[:] = [joined, joined]
                            elif outcome == "partial":
                                snapshots[0] = joined
                            elif outcome == "foreign":
                                other = {**joined, "sites": [{"endpoint": "https://foreign.invalid", "deploymentID": "other"}]}
                                snapshots[:] = [other, other]
                            raise ProbeError("lost response")
                        self.assertTrue(path.endswith("/remove"))
                        mutations.append("remove")
                        if outcome != "remove-kept-active":
                            snapshots[:] = [{"enabled": False}, {"enabled": False}]
                        if outcome == "remove-lost-reply":
                            raise ProbeError("lost remove response")
                        return {}

                    driver._admin_request = admin
                    with self.assertRaises(ProbeError):
                        driver._configure_site_replication(source)
                    errors = driver._teardown_control_plane(source)
                    expected = [] if outcome == "already-active" else ["add"]
                    if outcome in {"committed", "remove-kept-active", "remove-lost-reply"}:
                        expected.append("remove")
                    self.assertEqual(mutations, expected)
                    self.assertEqual(bool(errors), outcome not in {"committed", "already-active", "remove-lost-reply"})
                    if outcome == "committed":
                        self.assertEqual(snapshots, [{"enabled": False}, {"enabled": False}])

    def test_single_put_shard_selector_rejects_integrity_files_and_ambiguous_versions(self):
        import shlex
        for files, expected in (
            ({"a/part.1.integrity.1": b"sidecar"}, None),
            ({"a/part.2": b"other part"}, None),
            ({"a/part.1": b"first", "b/part.1": b"second"}, None),
            ({"a/part.1": b"", "a/part.1.integrity.1": b"sidecar"}, None),
            ({"a/part.1.integrity.1": b"sidecar", "a/part.1": b"data"}, b"data"),
        ):
            with self.subTest(files=list(files)), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                shell = LiveAllInOneDriver._shard_command(1, "bucket", "key", 'cat "$f"')
                for disk in ("/data/rustfs1", "/data/disk1", "/tmp/rustfs-smoke/site-a/disk1"):
                    shell = shell.replace(disk, shlex.quote(str(root)))
                for rel, data in files.items():
                    path = root / "bucket/key" / rel
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(data)
                proc = subprocess.run(["sh", "-c", shell], capture_output=True)
                self.assertEqual(proc.returncode == 0, expected is not None)
                if expected is not None:
                    self.assertEqual(proc.stdout, expected)

    def test_paired_usage_rejects_stale_counts_and_changing_version_ids(self):
        truth = {"count": 1, "size": 3, "versions": 1, "markers": 1}
        listing = {"Versions": [{"Key": "obj", "VersionId": "v1", "Size": 3}],
                   "DeleteMarkers": [{"Key": "obj", "VersionId": "m1"}]}
        with tempfile.TemporaryDirectory() as tmp:
            for scenario, reason in (("stale", "markers mismatch"), ("changing", "inventory changed")):
                with self.subTest(scenario=scenario):
                    now = [0]
                    driver = LiveAllInOneDriver(build_topology(run_prefix="paired"), Evidence(Path(tmp)),
                                                clock_fn=lambda: now[0], poll_interval=1,
                                                sleep_fn=lambda delay: now.__setitem__(0, now[0] + delay))
                    driver.owned_site_a = {"bucket"}
                    changed = {**listing, "DeleteMarkers": [{"Key": "obj", "VersionId": "m2"}]}
                    driver._s3_call = Mock(side_effect=[listing, changed] * 2 if scenario == "changing" else None,
                                           return_value=listing)
                    stats = dict(truth, markers=0) if scenario == "stale" else truth
                    snap = _make_certified_usage_snapshot(12, 2, {"bucket": stats})
                    driver._admin_request = Mock(return_value=snap)
                    samples = []
                    with self.assertRaisesRegex(ProbeError, reason):
                        driver._wait_for_usage_inventory(object(), samples, 11, 2, deadline=2)
                    self.assertEqual(len(samples), 2)
                    self.assertEqual(now[0], 2)

    def test_reads_lifetime_source_work_from_admin_metrics(self):
        row = {"source": "usage", "checked": 19, "queued": 5, "executed": 4, "failed": 1, "skipped": 2, "missed": 3}
        metrics = {"source_work": [row], "current_cycle_source_work": [dict(row, checked=0)]}
        parsed = normalize_scanner_source_counters({"metrics": metrics})
        self.assertEqual(parsed["usage"]["checked"], 19)
        self.assertEqual(parsed["usage"]["failed"], 1)
        self.assertEqual(parsed["heal"]["present"], 0)
        metrics["source_work"] = [dict(row, failed=False)]
        self.assertEqual(normalize_scanner_source_counters({"metrics": metrics})["usage"]["present"], 0)

    def test_corrupt_shard_must_regain_its_original_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            part = root / "bucket/cold/object/version/part.1"
            part.parent.mkdir(parents=True)
            payload = bytes(range(128))
            part.write_bytes(payload)
            def ssh(_node, command):
                command = command.replace("/data/rustfs1 /data/disk1 /tmp/rustfs-smoke/site-a/disk1", str(root))
                result = subprocess.run(["sh", "-c", command], capture_output=True, text=True)
                return {"exit_code": result.returncode, "stdout": result.stdout}
            driver = LiveAllInOneDriver(build_topology(run_prefix="shard"), Evidence(root / "evidence"),
                                        ssh_runner=ssh, convergence_timeout=0.02)
            digest = driver._inject_shard_bitrot("vm000", 1, "bucket", "cold/object")
            self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
            self.assertNotEqual(part.read_bytes(), payload)
            self.assertFalse(driver._observe_shard_repair("vm000", 1, "bucket", "cold/object", digest, threading.Event()))
            part.write_bytes(payload)
            self.assertTrue(driver._observe_shard_repair("vm000", 1, "bucket", "cold/object", digest, threading.Event()))

    def test_unrecoverable_fixture_requires_a_shared_above_parity_window(self):
        for scenario in ("stable", "repaired", "restored_between_reads", "missing", "different_versions", "replaced_version"):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as tmp:
                topology = build_topology(run_prefix="window")
                driver = LiveAllInOneDriver(topology, Evidence(Path(tmp)))
                goal = topology.parity_shards + 1
                slots = [(node, drive) for drive in range(1, topology.site_a.disks_per_node + 1)
                         for node in topology.site_a.nodes]
                if scenario == "missing":
                    slots = slots[:goal - 1]
                originals = {slot: _sha(str(slot)) for slot in slots}
                current = dict(originals)
                mutated = set()
                reads = {}
                lock = threading.Lock()

                def inject(node, drive, bucket, key):
                    slot = node, drive
                    with lock:
                        if slot not in originals:
                            return None
                        mutated.add(slot)
                        if scenario != "repaired":
                            current[slot] = _sha("damaged" + str(slot))
                        return originals[slot]

                def observe(node, drive, bucket, key):
                    slot = node, drive
                    with lock:
                        observed = current.get(slot)
                        if slot in mutated:
                            reads[slot] = reads.get(slot, 0) + 1
                            if scenario == "restored_between_reads" and reads[slot] == 1:
                                current[slot] = originals[slot]
                        generation = "second" if slot == slots[0] and (
                            scenario == "different_versions" or (scenario == "replaced_version" and slot in mutated)
                        ) else "first"
                        return (generation, observed) if observed else None

                driver._inject_shard_bitrot = inject
                driver._shard_sample = observe
                if scenario == "stable":
                    count, boundary = driver._inject_unrecoverable_shards("bucket", "key")
                    self.assertEqual(count, goal)
                    self.assertTrue(boundary)
                    self.assertEqual(len(mutated), goal)
                else:
                    with self.assertRaises(ProbeError):
                        driver._inject_unrecoverable_shards("bucket", "key")

    def test_existing_bucket_sample_requires_completed_site_copy_and_empty_operator_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            driver = LiveAllInOneDriver(build_topology(run_prefix="existing"), Evidence(Path(tmp)), convergence_timeout=0)
            sample = {"key": "repl/before-rule.bin", "version_id": "v1", "sha256": _sha("existing")}
            driver._put_payload = Mock(return_value=sample)
            driver._get_payload_sha256 = Mock(return_value=sample["sha256"])
            driver._s3_call = Mock(return_value={"ReplicationStatus": "PENDING"})
            with self.assertRaisesRegex(ProbeError, "Site replication did not finish"):
                driver._seed_existing_bucket_replica("a", "b", "src", "dst")
            driver._get_payload_sha256.assert_not_called()
            driver._s3_call.side_effect = [{"ReplicationStatus": "COMPLETED"}, {"Versions": [{"Key": sample["key"]}]}]
            with self.assertRaisesRegex(ProbeError, "already exists"):
                driver._seed_existing_bucket_replica("a", "b", "src", "dst")
            driver._get_payload_sha256.assert_called_once_with("b", "src", sample["key"], "v1")

    def test_fleet_metrics_include_work_done_on_a_follower_and_keep_missing_sources_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            driver = LiveAllInOneDriver(build_topology(run_prefix="metrics"), Evidence(Path(tmp)))
            def admin(_client, _method, path, endpoint_index=0):
                if path.endswith("datausageinfo"):
                    return {"scanner_epoch": 9, "scanner_cycle": 12}
                row = dict(source="heal", checked=endpoint_index, queued=1, executed=int(endpoint_index == 3),
                           failed=0, skipped=0, missed=0)
                return {"metrics": {"leader_lock_held_by_this_process": endpoint_index == 1, "source_work": [row]}}
            driver._admin_request = admin
            status = driver._fleet_scanner_status(object())
            self.assertEqual((status["leader_epoch"], status["scanner_cycle"]), (9, 12))
            parsed = normalize_scanner_source_counters(status)
            self.assertEqual((parsed["heal"]["checked"], parsed["heal"]["executed"]), (6, 1))
            self.assertEqual(parsed["bitrot"]["present"], 0)

    def test_restart_waits_for_the_specific_peer_to_serve_signed_admin_requests(self):
        with tempfile.TemporaryDirectory() as tmp:
            driver = LiveAllInOneDriver(build_topology(run_prefix="restart"), Evidence(Path(tmp)), sleep_fn=lambda _: None)
            peers = []
            def admin(_client, _method, _path, endpoint_index=0):
                peers.append(endpoint_index)
                if endpoint_index == 1 and peers.count(1) == 1:
                    raise ProbeError("Admin returned HTTP 500")
                return {"enabled": True}
            driver._admin_request = admin
            driver._wait_site_a_ready(object(), 1)
            self.assertEqual(peers, [1, 1])

    def test_fleet_waits_for_a_published_root_before_reporting_a_scanner_epoch(self):
        with tempfile.TemporaryDirectory() as tmp:
            ticks = [0.0]
            driver = LiveAllInOneDriver(build_topology(run_prefix="published"), Evidence(Path(tmp)),
                                        poll_interval=1, clock_fn=lambda: ticks[0],
                                        sleep_fn=lambda delay: ticks.__setitem__(0, ticks[0] + delay))
            observed = {"scanner_epoch": 9, "scanner_cycle": 90, "usage_snapshot_observational": True}
            root = {"scanner_epoch": 2, "scanner_cycle": 5}
            samples = Mock(side_effect=[observed, {**observed, "usage_snapshot_authoritative_baseline": root}])

            def admin(_client, _method, path, endpoint_index=0):
                if path.endswith("datausageinfo"):
                    return samples()
                return {"metrics": {"leader_lock_held_by_this_process": endpoint_index == 1}}

            driver._admin_request = admin
            status = driver._fleet_scanner_status(object())
            self.assertEqual((status["leader_epoch"], status["scanner_cycle"]), (2, 5))
            self.assertEqual(samples.call_count, 2)

    def test_rolling_restart_refuses_an_observation_only_sample_before_touching_nodes(self):
        with tempfile.TemporaryDirectory() as tmp:
            ticks = [0.0]
            driver = LiveAllInOneDriver(build_topology(run_prefix="published"), Evidence(Path(tmp)),
                                        poll_interval=1, clock_fn=lambda: ticks[0],
                                        sleep_fn=lambda delay: ticks.__setitem__(0, ticks[0] + delay))
            driver._admin_request = Mock(return_value={"scanner_epoch": 1, "scanner_cycle": 5,
                                                        "usage_snapshot_observational": True})
            with self.assertRaisesRegex(ProbeError, "No published Scanner epoch and cycle"):
                driver._wait_for_published_usage(object(), 2.0)
            self.assertEqual(ticks[0], 2.0)

    def test_restart_fence_waits_for_a_new_epoch_at_or_beyond_the_previous_cycle(self):
        previous = {"scanner_epoch": 4, "scanner_cycle": 16}
        current = {"scanner_epoch": 5, "scanner_cycle": 18}
        with tempfile.TemporaryDirectory() as tmp:
            ticks = [0.0]
            driver = LiveAllInOneDriver(build_topology(run_prefix="epoch"), Evidence(Path(tmp)),
                                        poll_interval=1, clock_fn=lambda: ticks[0],
                                        sleep_fn=lambda delay: ticks.__setitem__(0, ticks[0] + delay))
            driver._admin_request = Mock(side_effect=[previous, current])
            self.assertEqual(driver._restart_usage_fence(object(), previous, 4.0), current)
            for invalid in (previous, {"scanner_epoch": 3, "scanner_cycle": 20},
                            {"scanner_epoch": 5, "scanner_cycle": 15}, {"scanner_epoch": True}):
                with self.subTest(invalid=invalid):
                    ticks[0] = 0.0
                    driver._admin_request = Mock(return_value=invalid)
                    with self.assertRaises(ProbeError):
                        driver._restart_usage_fence(object(), previous, 2.0)

    def test_restart_fence_follows_the_authoritative_publication_behind_observed_usage(self):
        previous = {"scanner_epoch": 1, "scanner_cycle": 10, "usage_snapshot_observational": True,
                    "usage_snapshot_authoritative_baseline": {"scanner_epoch": 1, "scanner_cycle": 8}}
        observation = {**previous, "scanner_epoch": 3, "scanner_cycle": 12}
        certified = {"scanner_epoch": 3, "scanner_cycle": 8}
        with tempfile.TemporaryDirectory() as tmp:
            ticks = [0.0]
            driver = LiveAllInOneDriver(build_topology(run_prefix="rolling"), Evidence(Path(tmp)),
                                        poll_interval=1, clock_fn=lambda: ticks[0],
                                        sleep_fn=lambda delay: ticks.__setitem__(0, ticks[0] + delay))
            driver._admin_request = Mock(side_effect=[observation, certified])
            self.assertEqual(driver._restart_usage_fence(object(), previous, 4.0), certified)
            self.assertEqual(driver._admin_request.call_count, 2)

            anchored = {**observation, "usage_snapshot_authoritative_baseline": certified}
            driver._admin_request = Mock(return_value=anchored)
            accepted = driver._restart_usage_fence(object(), previous, 4.0)
            self.assertEqual(accepted, anchored)
            self.assertEqual(driver._published_usage_identity(accepted), certified)

            for baseline in ({"scanner_epoch": 1, "scanner_cycle": 7},
                             {"scanner_epoch": 0, "scanner_cycle": 12}):
                with self.subTest(regression=baseline):
                    driver._admin_request = Mock(return_value={**observation, "usage_snapshot_authoritative_baseline": baseline})
                    with self.assertRaisesRegex(ProbeError, "regressed"):
                        driver._restart_usage_fence(object(), previous, 4.0)

            for baseline in (None, {}, {"scanner_epoch": True, "scanner_cycle": 8}):
                with self.subTest(missing=baseline):
                    driver._admin_request = Mock(return_value=certified)
                    with self.assertRaisesRegex(ProbeError, "Missing published"):
                        driver._restart_usage_fence(object(), {**previous, "usage_snapshot_authoritative_baseline": baseline}, 4.0)
                    driver._admin_request.assert_not_called()

    def test_rolling_restart_selects_the_measured_active_leader_and_a_distinct_follower(self):
        with tempfile.TemporaryDirectory() as tmp:
            clock = [0]
            driver = LiveAllInOneDriver(build_topology(run_prefix="roles"), Evidence(Path(tmp)),
                                        poll_interval=1, clock_fn=lambda: clock[0],
                                        sleep_fn=lambda delay: clock.__setitem__(0, clock[0] + delay))
            roles = [False, False, False, True]
            active = [True]
            def status(_site, _method, _path, endpoint_index=0):
                return {"metrics": {"leader_lock_held_by_this_process": roles[endpoint_index],
                                    "current_cycle_active": active[0], "current_cycle": 27}}
            driver._admin_request = status
            leader, _, owner, cycle = driver._rolling_restart_target(object(), set(), 4)
            self.assertEqual(leader, 3)
            self.assertEqual((owner, cycle), (3, 27))
            roles = [True, False, False, False]
            follower, _, owner, cycle = driver._rolling_restart_target(object(), {leader}, 4)
            self.assertNotIn(follower, (leader, owner))
            self.assertEqual((owner, cycle), (0, 27))
            for leaders, busy in [([True, False, False, True], True), (roles, False), ([None] * 4, True)]:
                with self.subTest(leaders=leaders, busy=busy):
                    roles, active[0], clock[0] = leaders, busy, 0
                    with self.assertRaises(ProbeError):
                        driver._rolling_restart_target(object(), set(), 2)
            single = LiveAllInOneDriver(build_topology("smoke", run_prefix="single"), Evidence(Path(tmp)))
            with self.assertRaisesRegex(ProbeError, "distinct leader and follower"):
                single._rolling_restart_target(object(), set(), 2)

    def test_teardown_cleans_both_mirrors_before_releasing_the_tier(self):
        with tempfile.TemporaryDirectory() as tmp:
            driver = LiveAllInOneDriver(build_topology(run_prefix="teardown"), Evidence(Path(tmp)))
            driver._configured_tier_name = "WARM_FIXTURE"
            driver.owned_site_a = {"src"}
            driver.owned_site_b = {"dst"}
            driver.owned_tier = {"warm-bucket"}
            driver._mirror_candidates = {"src", "dst"}
            calls = []
            driver._s3_call = lambda *_args: {}
            driver._listed_bucket_names = lambda _client: {"src", "dst", "unrelated"}
            def cleanup(client, buckets, **_kwargs):
                calls.append((client, sorted(buckets)))
                buckets.clear()
                return []
            driver._cleanup_buckets = cleanup
            driver._admin_request = lambda _client, method, path, **_kw: calls.append((method, path))
            driver._scan_orphan_files_on_nodes = lambda _prefix: []
            lease = Mock(entered=False)
            lease.finish.return_value = {"state": "clean"}
            self.assertEqual(driver._finish_case("a", "b", "tier", lease, 0)["status"], "PASS")
            self.assertEqual(calls, [("a", ["dst", "src"]), ("b", ["dst", "src"]),
                                     ("DELETE", "/rustfs/admin/v3/tier/WARM_FIXTURE"), ("tier", ["warm-bucket"])])

    def test_operator_scanner_lease_uses_the_same_four_node_quarantine(self):
        run_id = "d7c1b640-bbb8-4c67-9759-4e9bb7641caa"
        spec = build_topology(run_prefix="operator")
        active = {}
        def transition(node, user, mode, identity):
            self.assertEqual(identity.get("operator_run_id"), run_id)
            self.assertNotIn("run_id", identity)
            if mode == "check" and node in active:
                raise ValueError("quarantined")
            if mode == "enter":
                self.assertNotIn(node, active)
                active[node] = identity
            if mode in ("verify", "finish"):
                self.assertEqual(active[node], identity)
            if mode == "finish":
                del active[node]
        env = {"RUSTFS_SCANNER_OPERATOR_RUN_ID": run_id}
        lease = FleetLease(spec, env=env, execute=transition)
        lease.enter()
        self.assertEqual(set(active), set(spec.site_a.nodes))
        with self.assertRaisesRegex(ValueError, "quarantined"):
            lease.check()
        lease.finish("success")
        self.assertEqual(active, {})
        with self.assertRaisesRegex(ValueError, "Actions"):
            FleetLease(spec, env=dict(env, GITHUB_RUN_ID="42"), execute=transition).check()
        with self.assertRaisesRegex(ValueError, "UUIDv4"):
            FleetLease(spec, env={"RUSTFS_SCANNER_OPERATOR_RUN_ID": "42"}, execute=transition).check()

    def test_remote_target_cleanup_requires_confirmed_absence(self) -> None:
        arn = "arn:rustfs:replication::peer:archive"
        with tempfile.TemporaryDirectory() as tmp:
            driver = LiveAllInOneDriver(build_topology(run_prefix="cleanup"), Evidence(Path(tmp)))
            for response, clean in (([], True), ([{"arn": "other"}], True), ([{"arn": arn}], False),
                                    ([{}], False), ({}, False), (ProbeError("unavailable"), False)):
                with self.subTest(response=response):
                    driver._configured_remote_targets = [("source", arn)]
                    client = Mock()
                    client.admin_request.side_effect = [ProbeError("already removed"), response]
                    errors = driver._teardown_control_plane(client)
                    self.assertEqual(not errors, clean)
                    self.assertEqual(driver._configured_remote_targets, [] if clean else [("source", arn)])
                    self.assertEqual(client.admin_request.call_args.args[1], "/rustfs/admin/v3/list-remote-targets")

    def test_midcase_failure_records_cleanup_and_releases_the_lease(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for dirty in (False, True):
                with self.subTest(dirty=dirty):
                    spec = build_topology(run_prefix="early-failure")
                    client = Mock()
                    client.admin_request.side_effect = ProbeError("initial status unavailable")
                    lease = Mock(entered=False)
                    lease.enter.side_effect = lambda: setattr(lease, "entered", True)
                    def finish(outcome):
                        lease.entered = False
                        return {"state": "clean" if outcome == "success" else "quarantined"}
                    lease.finish.side_effect = finish
                    driver = LiveAllInOneDriver(spec, Evidence(Path(tmp)), client_factory=lambda *_: client,
                                                lease_factory=lambda *_: lease)
                    driver._scan_orphan_files_on_nodes = Mock(return_value=["remaining"] if dirty else [])
                    with self.assertRaisesRegex(ProbeError, "initial status unavailable"):
                        driver.run_case(ALL_IN_ONE_CASES[0])
                    lease.finish.assert_called_once_with("failure" if dirty else "success")
                    self.assertEqual(driver.last_cleanup["status"], "FAIL" if dirty else "PASS")

    def test_bitrot_seed_exceeds_the_versioned_inline_threshold_on_four_nodes(self) -> None:
        spec = build_topology("all-in-one-4x4-rep2-tier", run_prefix="shard-layout")
        self.assertEqual(spec.non_inline_bytes, 4 * 1024 * 1024)
        with self.assertRaisesRegex(ValueError, "per data shard"):
            validate_topology_spec(replace(spec, non_inline_bytes=160 * 1024))

    def test_full_4x4_rep2_tier_topology_and_env_flags(self) -> None:
        spec = build_topology("all-in-one-4x4-rep2-tier", run_prefix="aio-unit")
        self.assertEqual(spec.profile, "all-in-one-4x4-rep2-tier")
        self.assertEqual(len(spec.site_a.nodes), 4)
        self.assertEqual(spec.site_a.port, 9000)
        self.assertEqual(spec.site_b.port, 19000)
        self.assertEqual(spec.warm_tier.port, 19001)
        self.assertTrue(spec.use_fleet_lease)
        for key, value in DEFAULT_ALL_IN_ONE_ENV.items():
            self.assertEqual(spec.site_a.env[key], value)
        systemd = render_systemd_env(spec.site_a.env)
        self.assertIn('Environment="RUSTFS_SCANNER_ENABLED=true"', systemd)
        self.assertIn('Environment="RUSTFS_ILM_DEBUG_DAY_SECS=10"', systemd)

    def test_render_systemd_env_escapes_backslash_and_rejects_newlines(self) -> None:
        rendered = render_systemd_env({"RUSTFS_CUSTOM": r'a\"b\c'})
        self.assertIn('Environment="RUSTFS_CUSTOM=a\\\\\\"b\\\\c"', rendered)
        with self.assertRaisesRegex(ValueError, "CR or LF"):
            render_systemd_env({"RUSTFS_BAD": "line1\nEnvironment=INJECTED=1"})
        with self.assertRaisesRegex(ValueError, "CR or LF"):
            render_systemd_env({"BAD\rKEY": "val"})

    def test_smoke_profile_topology(self) -> None:
        spec = build_topology("smoke", run_prefix="aio-smoke")
        self.assertEqual(spec.profile, "smoke-single-4disk")
        self.assertEqual(len(spec.site_a.nodes), 1)
        self.assertEqual(spec.site_a.disks_per_node, 4)
        self.assertEqual(spec.seed_objects, 200)
        self.assertFalse(spec.use_fleet_lease)

    def test_disabled_duty_flag_or_endpoint_collision_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "RUSTFS_HEAL_AUTO_HEAL_ENABLE=true"):
            build_topology("smoke", extra_env={"RUSTFS_HEAL_AUTO_HEAL_ENABLE": "false"})
        with self.assertRaisesRegex(ValueError, "endpoint collision"):
            build_topology(
                "smoke",
                site_a_endpoints=["http://127.0.0.1:9000"],
                site_b_endpoint="http://127.0.0.1:9000",
            )
        with self.assertRaisesRegex(ValueError, "at least 4 nodes"):
            build_topology("all-in-one-4x4-rep2-tier", nodes=["vm000", "vm001"])

    def test_fleet_lease_integrates_with_functional_environment(self) -> None:
        spec = build_topology("all-in-one-4x4-rep2-tier", run_prefix="aio-lease")
        calls: list[tuple[str, str]] = []

        def fake_remote(node: str, user: str, mode: str, value: dict) -> None:
            calls.append((node, mode))

        with tempfile.TemporaryDirectory() as tmp:
            receipt_path = Path(tmp) / "lease.json"
            lease = FleetLease(
                spec,
                suite="scanner-all-in-one",
                env={
                    "GITHUB_RUN_ID": "42",
                    "GITHUB_RUN_ATTEMPT": "1",
                    "RUSTFS_NODES": "vm000 vm001 vm002 vm003",
                    "RUSTFS_SSH_USER": "azureuser",
                },
                receipt_path=receipt_path,
                execute=fake_remote,
            )
            entered = lease.enter()
            self.assertEqual(entered["state"], "owned")
            finished = lease.finish("success")
            self.assertEqual(finished["state"], "clean")
            self.assertTrue(receipt_path.is_file())
            self.assertEqual(sum(1 for _, m in calls if m == "enter"), 4)
            self.assertEqual(sum(1 for _, m in calls if m == "finish"), 4)


class InvariantOracleTests(unittest.TestCase):
    def test_containment_requires_a_scanner_failure_for_the_injected_object(self):
        from scripts.validation_scanner_all_in_one.oracles import scanner_containment_failure

        fault = {"bucket": "damaged", "key": "corrupt.bin", "corruption_boundary": "2026-12-02T00:00:01Z"}
        admitted, failed = _failed_shard_heal("damaged", "corrupt.bin", "2026-12-02T00:00:02Z")
        def check(adm, result):
            return scanner_containment_failure({"vm0": [adm, result]}, fault)
        self.assertTrue(check(admitted, failed))
        for changes in ({"bucket": "different"}, {"object": "wrong"}, {"task_id": "another"},
                        {"error": "Object damaged/corrupt.bin not found"}, {"result": "ok"}, {"timestamp": "2026-12-02T00:00:00Z"}):
            with self.subTest(changes=changes):
                self.assertFalse(check(admitted, dict(failed, **changes)))
        self.assertFalse(check(dict(admitted, source="manual"), failed))
        self.assertFalse(scanner_containment_failure({"vm0": [admitted, failed]}, dict(fault, observed_until="2026-12-02T00:00:01Z")))
        self.assertFalse(scanner_containment_failure({"vm0": [admitted], "vm1": [failed]}, fault))
        obs = _healthy_observations()
        obs["journal"]["events_by_node"].clear()
        self.assertFalse(verify_inv7_unrecoverable_bitrot_containment(obs).passed)

    def test_late_journal_work_is_read_before_teardown_within_the_case_deadline(self):
        from unittest.mock import Mock
        target = dict(bucket="bucket", key="cold")
        fault = dict(bucket="bucket", key="damaged", corruption_boundary="2026-11-30T01:00:00Z")
        early = _make_journal_events("bucket", "cold")
        del early["vm000"][-1]
        late = _make_journal_events("bucket", "cold")
        late["vm000"].extend(_failed_shard_heal("bucket", "damaged", "2026-11-30T01:00:07Z"))
        driver = object.__new__(LiveAllInOneDriver)
        for until, expected in ((2, late), (0, early)):
            now = [0]
            driver.poll_interval = 1
            driver._clock_fn = lambda: now[0]
            driver._sleep_fn = lambda n: now.__setitem__(0, now[0] + n)
            driver._read_fleet_journal = Mock(side_effect=[early, late])
            result = driver._wait_for_heal_journal("start", early, target, fault, until)
            self.assertEqual(result, expected)
            self.assertEqual(driver._read_fleet_journal.call_count, 2 if until else 0)

    def test_resumed_cursor_requires_the_same_checkpoint_across_real_processes(self):
        from scripts.validation_scanner_all_in_one.oracles import resumed_bucket_checkpoint

        old = dict(event="scanner_cache_load_state", target="rustfs::scanner::data_usage",
                   state="bucket_checkpoint_prepared", bucket="wide", pool=0, set=0,
                   cycle=11, leader_epoch=2, resume_position=True, journal_pid=101,
                   timestamp="2026-12-01T10:00:00Z")
        new = dict(old, journal_pid=203, leader_epoch=3, previous_cycle=11,
                   previous_leader_epoch=2, timestamp="2026-12-01T10:00:05Z")
        def resume(before, after, **kw):
            return resumed_bucket_checkpoint({"vm1": [before, after]}, {"vm1": (101, 203)},
                                             {"wide"}, kw.get("before_epoch", 2), kw.get("after_epoch", 3))

        self.assertEqual(resume(old, new)["bucket"], "wide")
        for field, value in {"bucket": "other", "set": 1, "pool": 1, "journal_pid": 101,
                             "previous_cycle": 0, "previous_leader_epoch": 3, "resume_position": False,
                             "timestamp": old["timestamp"], "target": "other"}.items():
            with self.subTest(field=field):
                self.assertIsNone(resume(old, dict(new, **{field: value})))
        self.assertIsNone(resume(dict(old, journal_pid=202), new))
        self.assertIsNone(resume(dict(old, resume_position=False), new))
        self.assertIsNone(resume(old, new, after_epoch=2))
        cross_peer_restarted = resumed_bucket_checkpoint(
            {"vm2": [dict(new, journal_pid=250)], "vm1": [old]},
            {"vm1": (101, 203), "vm2": (150, 250)},
            {"wide"}, 2, 3,
        )
        self.assertEqual((cross_peer_restarted["old_node"], cross_peer_restarted["node"], cross_peer_restarted["new_pid"]),
                         ("vm1", "vm2", 250))
        self.assertIsNone(resumed_bucket_checkpoint(
            {"vm2": [dict(new, journal_pid=150)], "vm1": [old]},
            {"vm1": (101, 203), "vm2": (150, 250)},
            {"wide"}, 2, 3,
        ))
        cross_peer_unrestarted = resumed_bucket_checkpoint(
            {"vm3": [dict(new, journal_pid=305)], "vm1": [old]},
            {"vm1": (101, 203)},
            {"wide"}, 2, 3,
        )
        self.assertEqual((cross_peer_unrestarted["old_node"], cross_peer_unrestarted["node"], cross_peer_unrestarted["new_pid"]),
                         ("vm1", "vm3", 305))
        obs = _healthy_observations()
        del obs["rolling_restart"], obs["require_checkpoint_resume"]
        obs["checkpoint_resumed"] = True
        self.assertFalse(evaluate_case_oracles("scanner.all-in-one.restart-and-recovery", obs)["passed"])

    def test_site_a_inventory_paginates_object_versions_and_markers(self):
        with tempfile.TemporaryDirectory() as tmp:
            driver = LiveAllInOneDriver(build_topology(run_prefix="inv-page"), Evidence(Path(tmp)))
            driver.owned_site_a = {"bucket"}
            calls = []

            def s3_call(_client, op, *args, **_kw):
                calls.append((op, args))
                if "--key-marker" not in args:
                    return {
                        "IsTruncated": True,
                        "NextKeyMarker": "k1000",
                        "NextVersionIdMarker": "v1000",
                        "Versions": [{"Key": f"k{i:04d}", "VersionId": f"v{i:04d}", "Size": 10} for i in range(1, 1001)],
                        "DeleteMarkers": [{"Key": "m1", "VersionId": "dm1", "IsLatest": True}],
                    }
                return {
                    "IsTruncated": False,
                    "Versions": [{"Key": "k1001", "VersionId": "v1001", "Size": 25}],
                    "DeleteMarkers": [{"Key": "m2", "VersionId": "dm2", "IsLatest": False}],
                }

            driver._s3_call = s3_call
            listings, _identities, totals = driver._site_a_inventory(object())
            self.assertEqual(len(calls), 2)
            self.assertIn("--no-paginate", calls[0][1])
            self.assertIn("--key-marker", calls[1][1])
            self.assertIn("k1000", calls[1][1])
            self.assertIn("--version-id-marker", calls[1][1])
            self.assertIn("v1000", calls[1][1])
            self.assertFalse(listings["bucket"]["IsTruncated"])
            self.assertEqual(totals["bucket"], {"count": 1001, "size": 10025, "versions": 1001, "markers": 2})

            driver._s3_call = Mock(return_value={"IsTruncated": True, "Versions": []})
            with self.assertRaisesRegex(ProbeError, "NextKeyMarker"):
                driver._site_a_inventory(object())

    def test_successful_access_logs_are_filtered_before_ssh_returns(self):
        import os

        success = {"target": "rustfs::server::http", "event": "http_request_completed",
                   "level": "INFO", "status_code": 200, "result": "success", "message": "HTTP request completed"}
        retained = [
            dict(success, status_code=503), dict(success, http_status=503),
            dict(success, level="WARN"), dict(success, result="error"),
            dict(success, message="namespace_lock_timeout"),
            dict(success, message="replication_loop detected"),
            dict(success, target="rustfs::scanner"), dict(success, status_code="unknown"),
            {"target": "rustfs::scanner::data_usage", "event": "scanner_cache_load_state"},
        ]
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            rows = root / "rows"
            records = [json.dumps({"_PID": "417", "MESSAGE": json.dumps(e)}) for e in [success] * 512 + retained]
            rows.write_text("\n".join(records) + "\n")
            journal = root / "journalctl"
            journal.write_text('#!/bin/sh\ncat "$ROWS"\nexit "$JOURNAL_EXIT"\n')
            journal.chmod(0o700)
            env = {**os.environ, "PATH": scratch + os.pathsep + os.environ["PATH"],
                   "ROWS": str(rows), "JOURNAL_EXIT": "0"}
            returned = []
            def run_remote(_node, command):
                process = subprocess.run(["sh", "-c", command], env=env, capture_output=True, text=True, check=False)
                returned.append(len(process.stdout.splitlines()))
                return {"exit_code": process.returncode, "timed_out": False, "stdout": process.stdout}
            driver = object.__new__(LiveAllInOneDriver)
            driver._exec_ssh = run_remote
            self.assertEqual(driver._ssh_json_journal("vm1", "2026-12-02 02:00:00 UTC"),
                             [dict(event, journal_pid=417) for event in retained])
            self.assertEqual(returned, [len(retained)])
            env["JOURNAL_EXIT"] = "3"
            with self.assertRaises(ProbeError):
                driver._ssh_json_journal("vm1", "2026-12-02 02:00:00 UTC")

    def test_journal_counts_published_503_status_fields(self):
        from scripts.validation_scanner_all_in_one import runner

        for key in ("status_code", "status", "http_status"):
            for code in (503, "503"):
                with self.subTest(key=key, code=code):
                    self.assertTrue(runner.journal_lock_timeout(json.dumps({"span": {key: code}})))
        self.assertTrue(runner.journal_lock_timeout(json.dumps({"error": "Namespace_Lock_Timeout"})))
        for value in ({"status_code": 200}, {"status": 5030}, {"object_size": 503}, {"message": "tier 503"}):
            self.assertFalse(runner.journal_lock_timeout(json.dumps(value)))

    def test_journal_requires_success_and_reads_pid_from_journald(self):
        import unittest.mock as mock

        driver = object.__new__(LiveAllInOneDriver)
        service = json.dumps({"event": "scanner_cache_load_state", "journal_pid": 999})
        wrapped = json.dumps({"MESSAGE": service, "_PID": "118"})
        row = dict(exit_code=0, timed_out=False, stdout=wrapped)
        driver._exec_ssh = mock.Mock(return_value=row)
        self.assertEqual(driver._ssh_json_journal("vm1", "date")[0]["journal_pid"], 118)
        for failed in (dict(row, exit_code=1), dict(row, timed_out=True)):
            driver._exec_ssh.return_value = failed
            with self.assertRaises(ProbeError):
                driver._ssh_json_journal("vm1", "date")

    def test_all_eight_invariants_and_journal_pass_on_healthy_fixture(self) -> None:
        obs = _healthy_observations()
        self.assertTrue(verify_inv1_heal_before_propagate(obs).passed)
        self.assertTrue(verify_inv2_no_resurrection(obs).passed)
        self.assertTrue(verify_inv3_worm_supremacy(obs).passed)
        self.assertTrue(verify_inv4_ilm_replication_convergence(obs).passed)
        self.assertTrue(verify_inv5_certified_usage_ground_truth(obs).passed)
        self.assertTrue(verify_inv6_all_sources_anti_starvation(obs).passed)
        self.assertTrue(verify_inv7_unrecoverable_bitrot_containment(obs).passed)
        self.assertTrue(verify_inv8_cleanup_and_zero_orphan_residue(obs).passed)
        self.assertTrue(
            correlate_scanner_deep_heal_journal(
                obs["journal"]["events_by_node"], obs["journal"]["targets"]
            ).passed
        )

    def test_inv1_detects_corrupt_tier_or_replica_propagation(self) -> None:
        obs = _healthy_observations()
        obs["bitrot_propagated_objects"][0]["warm_tier_sha256"] = _sha("corrupted")
        res = verify_inv1_heal_before_propagate(obs)
        self.assertFalse(res.passed)
        self.assertTrue(any("Warm Tier received corrupt payload" in v for v in res.violations))

    def test_inv2_detects_resurrected_version_after_mrf_replay(self) -> None:
        obs = _healthy_observations()
        obs["post_recovery_inventories"]["site_a"]["aio-test-usage-ilm"]["Versions"].append(
            {"Key": "expired/old-obj.bin", "VersionId": "v-expired-1", "IsLatest": False, "Size": 100, "ETag": "z"}
        )
        res = verify_inv2_no_resurrection(obs)
        self.assertFalse(res.passed)
        self.assertTrue(any("resurrected" in v for v in res.violations))

    def test_inv3_detects_worm_deletion_violation_and_missing_modes(self) -> None:
        obs = _healthy_observations()
        obs["worm_objects"][0]["present_after_test"] = False
        res = verify_inv3_worm_supremacy(obs)
        self.assertFalse(res.passed)
        self.assertTrue(any("disappeared" in v for v in res.violations))

        # Omitting COMPLIANCE mode or omitting delete_attempt_rejected must fail closed.
        obs_missing_mode = _healthy_observations()
        obs_missing_mode["worm_objects"] = obs_missing_mode["worm_objects"][1:]
        res_mode = verify_inv3_worm_supremacy(obs_missing_mode)
        self.assertFalse(res_mode.passed)
        self.assertTrue(any("COMPLIANCE" in v for v in res_mode.violations))

        obs_none_del = _healthy_observations()
        obs_none_del["worm_objects"][0]["delete_attempt_rejected"] = None
        res_del = verify_inv3_worm_supremacy(obs_none_del)
        self.assertFalse(res_del.passed)
        self.assertTrue(any("delete attempt was not rejected" in v for v in res_del.violations))

    def test_inv4_detects_bidirectional_replication_loop_stuck_queue_and_vacuity(self) -> None:
        obs = _healthy_observations()
        obs["ilm_replication"]["bidirectional_loop_events"] = 3
        obs["ilm_replication"]["pending_queue_count_after"] = 4
        res = verify_inv4_ilm_replication_convergence(obs)
        self.assertFalse(res.passed)
        self.assertTrue(any("loop detected" in v for v in res.violations))
        self.assertTrue(any("did not drain to 0 pending" in v for v in res.violations))

        vacuous = _healthy_observations()
        vacuous["ilm_replication"]["site_a_final_versions"] = []
        vacuous["ilm_replication"]["site_b_final_versions"] = []
        vacuous["ilm_replication"]["expected_replicated_delete_markers"] = []
        res_vac = verify_inv4_ilm_replication_convergence(vacuous)
        self.assertFalse(res_vac.passed)
        self.assertTrue(any("INV-4 vacuous" in v for v in res_vac.violations))

    def test_inv5_detects_uncertified_usage_inflation_and_incomplete_truth(self) -> None:
        obs = _healthy_observations()
        obs["usage_convergence"]["snapshots"][-1]["snapshot"]["buckets_usage"]["aio-test-site-repl"]["usage_value_state"] = "carried"
        res = verify_inv5_certified_usage_ground_truth(obs)
        self.assertFalse(res.passed)
        self.assertTrue(any("expected 'certified'" in v for v in res.violations))

        obs2 = _healthy_observations()
        obs2["usage_convergence"]["snapshots"][-1]["snapshot"]["buckets_usage"]["aio-test-site-repl"]["objects_count"] = 12
        res2 = verify_inv5_certified_usage_ground_truth(obs2)
        self.assertFalse(res2.passed)
        self.assertTrue(any("count mismatch" in v for v in res2.violations))

        obs3 = _healthy_observations()
        del obs3["usage_convergence"]["ground_truth_buckets"]["aio-test-site-repl"]["markers"]
        res3 = verify_inv5_certified_usage_ground_truth(obs3)
        self.assertFalse(res3.passed)
        self.assertTrue(any("markers" in v for v in res3.violations))

    def test_inv6_rejects_any_vacuous_scanner_work_source(self) -> None:
        for src in SCANNER_WORK_SOURCES:
            with self.subTest(vacuous_source=src):
                obs = _healthy_observations()
                obs["scanner_status_after"] = _make_scanner_status(
                    base=10, checked=40, queued=12, executed=12, zero_source=src
                )
                res = verify_inv6_all_sources_anti_starvation(obs)
                self.assertFalse(res.passed)
                self.assertTrue(any(f"'{src}'" in v and "anti-vacuity" in v for v in res.violations))

    def test_inv6_detects_leader_epoch_and_independent_cycle_regression_and_lock_timeout(self) -> None:
        obs = _healthy_observations()
        # Even when leader_epoch bumps (2 -> 3), scanner_cycle regressing (12 -> 5) MUST fail!
        obs["leader_epoch_trace"].append({"leader_epoch": 3, "scanner_cycle": 5})
        obs["lock_timeout_503_count"] = 2
        res = verify_inv6_all_sources_anti_starvation(obs)
        self.assertFalse(res.passed)
        self.assertTrue(any("scanner_cycle regressed" in v for v in res.violations))
        self.assertTrue(any("503" in v for v in res.violations))

    def test_inv7_detects_scanner_stall_and_mrf_retry_storm(self) -> None:
        obs = _healthy_observations()
        obs["unrecoverable_bitrot"]["subsequent_cycles_completed"] = 0
        obs["unrecoverable_bitrot"]["mrf_retry_count"] = 99
        res = verify_inv7_unrecoverable_bitrot_containment(obs)
        self.assertFalse(res.passed)
        self.assertTrue(any("stalled" in v for v in res.violations))
        self.assertTrue(any("retry storm" in v for v in res.violations))

    def test_inv8_detects_leaked_bucket_or_orphan_files(self) -> None:
        obs = _healthy_observations()
        obs["cleanup"]["orphan_files"] = ["/data/rustfs1/.tmp/orphan-part.1"]
        obs["cleanup"]["lease_released"] = False
        res = verify_inv8_cleanup_and_zero_orphan_residue(obs)
        self.assertFalse(res.passed)
        self.assertTrue(any("orphan" in v for v in res.violations))
        self.assertTrue(any("lease" in v for v in res.violations))

    def test_journal_correlation_rejects_manual_or_non_deep_heal(self) -> None:
        targets = [{"bucket": "bkt", "key": "k1"}]
        normal_events = _make_journal_events("bkt", "k1", scan_mode="Normal", source="scanner")
        self.assertFalse(correlate_scanner_deep_heal_journal(normal_events, targets).passed)
        manual_events = _make_journal_events("bkt", "k1", scan_mode="Deep", source="manual")
        self.assertFalse(correlate_scanner_deep_heal_journal(manual_events, targets).passed)


class EndToEndReceiptGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.rc_bin = self.root / "rc"
        self.rc_bin.write_bytes(b"fake-rc-binary")
        self.head = subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True
        ).strip()
        self.manifest = self.root / "candidate.json"
        self.manifest.write_text(
            json.dumps(
                {
                    "package_url": "https://example.invalid/rustfs.deb",
                    "package_sha256": "a" * 64,
                    "binary_sha256": "b" * 64,
                    "source_sha": "c" * 40,
                }
            ),
            encoding="utf-8",
        )
        self.catalog = json.loads((ROOT / "validation-cases.json").read_text(encoding="utf-8"))

    def test_all_three_cases_pass_validation_report_gate(self) -> None:
        obs_file = self.root / "observations.json"
        healthy = _healthy_observations()
        obs_file.write_text(
            json.dumps({case_id: copy.deepcopy(healthy) for case_id in ALL_IN_ONE_CASES}),
            encoding="utf-8",
        )
        artifacts = self.root / "artifacts-pass"
        rc = runner_main(
            [
                "--cases",
                "all",
                "--profile",
                "smoke",
                "--candidate-manifest",
                str(self.manifest),
                "--testing-commit",
                self.head,
                "--validation-artifacts-dir",
                str(artifacts),
                "--rc-bin",
                str(self.rc_bin),
                "--observations-file",
                str(obs_file),
                "-y",
            ]
        )
        self.assertEqual(rc, 0)
        for case_id in ALL_IN_ONE_CASES:
            _, errors = validate_results(
                self.catalog,
                artifacts / "cases",
                gate_statuses=set(),
                gate_cases={case_id},
            )
            self.assertEqual(errors, [], f"validation_report errors for {case_id}: {errors}")

        # Also validate CLI invocation of scripts/validation_report.py directly.
        report_out = self.root / "gate-report.md"
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "scripts/validation_report.py"),
                "--catalog",
                str(ROOT / "validation-cases.json"),
                "--results-dir",
                str(artifacts / "cases"),
                "--output",
                str(report_out),
                "--gate-case",
                "scanner.all-in-one.steady-convergence",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

        # Verify generated report.md passes functional_chain_evidence.py verify-report.
        verify_proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "scripts/functional_chain_evidence.py"),
                "verify-report",
                "--suite",
                "scanner-all-in-one",
                "--report",
                str(artifacts / "report.md"),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(verify_proc.returncode, 0, verify_proc.stderr)

    def test_failed_oracle_fails_validation_report_gate(self) -> None:
        broken = _healthy_observations()
        broken["scanner_status_after"] = _make_scanner_status(
            base=10, checked=40, queued=12, executed=12, zero_source="site_replication"
        )
        obs_file = self.root / "broken.json"
        obs_file.write_text(json.dumps(broken), encoding="utf-8")
        artifacts = self.root / "artifacts-fail"
        rc = runner_main(
            [
                "--validation-case",
                "scanner.all-in-one.steady-convergence",
                "--profile",
                "smoke",
                "--candidate-manifest",
                str(self.manifest),
                "--testing-commit",
                self.head,
                "--validation-artifacts-dir",
                str(artifacts),
                "--rc-bin",
                str(self.rc_bin),
                "--observations-file",
                str(obs_file),
                "-y",
            ]
        )
        self.assertEqual(rc, 1)
        _, errors = validate_results(
            self.catalog,
            artifacts / "cases",
            gate_statuses=set(),
            gate_cases={"scanner.all-in-one.steady-convergence"},
        )
        self.assertTrue(any("gate verdict is 'FAIL'" in err for err in errors))

    def test_shell_entrypoint_dry_run_exits_zero(self) -> None:
        proc = subprocess.run(
            [
                "bash",
                str(ROOT / "rustfs-scanner-all-in-one-test.sh"),
                "--validation-case",
                "scanner.all-in-one.steady-convergence",
                "--profile",
                "smoke",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["cases"], ["scanner.all-in-one.steady-convergence"])
        self.assertEqual(parsed["topology"]["profile"], "smoke-single-4disk")

    def test_live_driver_releases_lease_and_populates_all_invariants(self) -> None:
        from scripts.validation_scanner_usage.client import Evidence, ProbeError

        topo = replace(build_topology("full", seed_objects=4, run_prefix="aio-live"), use_fleet_lease=False)

        class FakeClusterState:
            def __init__(self) -> None:
                self.sites: dict[str, FakeS3AdminClient] = {}
                self.tier_name: str | None = None
                self.tier_bucket: str | None = None
                self.bucket_repl_map: dict[str, str] = {}
                self.site_repl_enabled = False
                self.lifecycle_rules: dict[str, list[dict]] = {}
                self.admin_ops: list[tuple[str, str]] = []
                self.wide_max_keys_seen = 0
                self.clock = 100.0
                self.journal_reads = 0
                self.late_miss = False

            def propagate_background_duties(self) -> None:
                site_a = self.sites[topo.site_a.endpoints[0]]
                site_b = self.sites[topo.site_b.endpoints[0]]
                tier = self.sites[topo.warm_tier.endpoints[0]]
                # 1. Bucket replication (including delete markers)
                for src_bkt, dst_bkt in self.bucket_repl_map.items():
                    site_b.buckets.setdefault(dst_bkt, {})
                    site_b.markers.setdefault(dst_bkt, [])
                    for vid, obj in site_a.buckets.get(src_bkt, {}).items():
                        site_b.buckets[dst_bkt][vid] = copy.deepcopy(obj)
                    existing_dm = {(m["Key"], m["VersionId"]) for m in site_b.markers[dst_bkt]}
                    for dm in site_a.markers.get(src_bkt, []):
                        if (dm["Key"], dm["VersionId"]) not in existing_dm:
                            site_b.markers[dst_bkt].append(copy.deepcopy(dm))
                # 2. Site replication across versioned buckets
                if self.site_repl_enabled:
                    for bkt in (topo.buckets.site_repl_bucket, topo.buckets.bitrot_heal_bucket):
                        if bkt in site_a.buckets:
                            site_b.buckets.setdefault(bkt, {})
                            site_b.markers.setdefault(bkt, [])
                            for vid, obj in site_a.buckets[bkt].items():
                                site_b.buckets[bkt][vid] = copy.deepcopy(obj)
                # 3. Lifecycle Warm Tier transition
                if self.tier_name and self.tier_bucket:
                    for bkt, rules in self.lifecycle_rules.items():
                        for rule in rules:
                            prefix = (rule.get("Filter") or {}).get("Prefix", "")
                            transitions = rule.get("Transitions") or []
                            if transitions:
                                sc = transitions[0]["StorageClass"]
                                for vid, obj in site_a.buckets.get(bkt, {}).items():
                                    if obj["Key"].startswith(prefix):
                                        obj["storage_class"] = sc
                                        t_vid = f"{bkt}-{vid}"
                                        t_copy = copy.deepcopy(obj)
                                        t_copy["VersionId"] = t_vid
                                        tier.buckets.setdefault(self.tier_bucket, {})[t_vid] = t_copy

        class FakeS3AdminClient:
            def __init__(self, endpoint: str, cluster: FakeClusterState) -> None:
                self.endpoint = endpoint
                self.cluster = cluster
                self.buckets: dict[str, dict[str, dict]] = {}
                self.markers: dict[str, list[dict]] = {}
                self.versioned: dict[str, bool] = {}
                self.admin_calls = 0
                self.usage_polls = 0
                self.reported_late_expiry = False
                self.epoch = 1
                self.cycle = 2

            def s3(self, op: str, *args: object, **_kwargs: object) -> dict:
                tokens = [str(a) for a in args]

                def _arg(flag: str) -> str | None:
                    return tokens[tokens.index(flag) + 1] if flag in tokens else None

                bkt = _arg("--bucket") or ""
                key = _arg("--key") or ""
                vid = _arg("--version-id")
                if op == "create-bucket":
                    self.buckets.setdefault(bkt, {})
                    self.markers.setdefault(bkt, [])
                    return {}
                if op == "list-buckets":
                    return {"Buckets": [{"Name": name} for name in sorted(self.buckets)]}
                if op == "put-bucket-versioning":
                    self.versioned[bkt] = True
                    return {}
                if op == "put-bucket-lifecycle-configuration":
                    cfg = json.loads(_arg("--lifecycle-configuration") or "{}")
                    self.cluster.lifecycle_rules[bkt] = cfg.get("Rules", [])
                    return {}
                if op == "delete-bucket-lifecycle":
                    self.cluster.lifecycle_rules.pop(bkt, None)
                    return {}
                if op == "put-bucket-replication":
                    return {}
                if op == "delete-bucket-replication":
                    return {}
                if op == "put-object-retention":
                    ret = json.loads(_arg("--retention") or "{}")
                    if vid and vid in self.buckets.get(bkt, {}):
                        self.buckets[bkt][vid]["locked"] = ret.get("Mode")
                        self.buckets[bkt][vid]["retain_until_mono"] = self.cluster.clock + 5.0
                    return {}
                if op == "get-object-retention":
                    item = self.buckets.get(bkt, {}).get(vid or "")
                    if not item or not item.get("locked"):
                        raise ProbeError("NoSuchObjectLockConfiguration", "FAIL")
                    return {"Retention": {"Mode": item["locked"], "RetainUntilDate": "2099-01-01T00:00:00Z"}}
                if op == "put-object-legal-hold":
                    if vid and vid in self.buckets.get(bkt, {}):
                        raw = json.loads(_arg("--legal-hold") or "{}")
                        self.buckets[bkt][vid]["legal_hold"] = raw.get("Status") == "ON"
                    return {}
                if op == "get-object-legal-hold":
                    item = self.buckets.get(bkt, {}).get(vid or "")
                    if not item:
                        raise ProbeError("NoSuchKey", "FAIL")
                    return {"LegalHold": {"Status": "ON" if item.get("legal_hold") else "OFF"}}
                if op == "put-object":
                    body_path = Path(_arg("--body") or "")
                    payload = body_path.read_bytes()
                    new_vid = f"v{len(self.buckets.setdefault(bkt, {})) + 1}"
                    self.buckets[bkt][new_vid] = {
                        "Key": key,
                        "VersionId": new_vid,
                        "Size": len(payload),
                        "bytes": payload,
                        "locked": None,
                        "retain_until_mono": 0.0,
                        "legal_hold": False,
                        "storage_class": "STANDARD",
                    }
                    if bkt == topo.buckets.wide_bucket:
                        self.cluster.wide_max_keys_seen = max(
                            self.cluster.wide_max_keys_seen, len(self.buckets[bkt])
                        )
                    if bkt == topo.buckets.bucket_repl_source and self.cluster.site_repl_enabled:
                        peer = self.cluster.sites[topo.site_b.endpoints[0]]
                        peer.buckets.setdefault(bkt, {})[new_vid] = copy.deepcopy(self.buckets[bkt][new_vid])
                        self.buckets[bkt][new_vid]["replication_status"] = "COMPLETED"
                    return {"VersionId": new_vid}
                if op == "head-object":
                    entries = [
                        v
                        for v in self.buckets.get(bkt, {}).values()
                        if v["Key"] == key and (vid is None or v["VersionId"] == vid)
                    ]
                    if not entries:
                        raise ProbeError("NoSuchKey", "FAIL")
                    return {
                        "VersionId": entries[-1]["VersionId"],
                        "ContentLength": entries[-1]["Size"],
                        "StorageClass": entries[-1]["storage_class"],
                        "ReplicationStatus": entries[-1].get("replication_status"),
                    }
                if op == "get-object":
                    out_file = Path(tokens[-1])
                    entries = [
                        v
                        for v in self.buckets.get(bkt, {}).values()
                        if v["Key"] == key and (vid is None or v["VersionId"] == vid)
                    ]
                    if not entries:
                        raise ProbeError("NoSuchKey", "FAIL")
                    out_file.write_bytes(entries[-1]["bytes"])
                    return {}
                if op == "delete-object":
                    bypass = "--bypass-governance-retention" in tokens
                    if vid:
                        item = self.buckets.get(bkt, {}).get(vid)
                        if item:
                            if item["legal_hold"]:
                                raise ProbeError("AccessDenied", "FAIL")
                            if item["locked"] == "GOVERNANCE" and not bypass:
                                raise ProbeError("AccessDenied", "FAIL")
                            if item["locked"] == "COMPLIANCE" and self.cluster.clock < item["retain_until_mono"]:
                                raise ProbeError("AccessDenied", "FAIL")
                        self.buckets.get(bkt, {}).pop(vid, None)
                        if bkt in self.markers:
                            self.markers[bkt] = [m for m in self.markers[bkt] if m["VersionId"] != vid]
                    else:
                        if self.versioned.get(bkt, False):
                            if key:
                                self.markers.setdefault(bkt, []).append(
                                    {
                                        "Key": key,
                                        "VersionId": f"dm-{len(self.markers.get(bkt, [])) + 1}",
                                        "IsLatest": True,
                                    }
                                )
                        else:
                            for k_vid in [kv for kv, item in self.buckets.get(bkt, {}).items() if item["Key"] == key]:
                                self.buckets[bkt].pop(k_vid, None)
                    return {}
                if op == "list-objects-v2":
                    return {
                        "Contents": [
                            {"Key": v["Key"], "Size": v["Size"]}
                            for v in self.buckets.get(bkt, {}).values()
                        ]
                    }
                if op == "list-object-versions":
                    dm_latest = {m["Key"] for m in self.markers.get(bkt, []) if m.get("IsLatest")}
                    return {
                        "Versions": [
                            {
                                "Key": v["Key"],
                                "VersionId": v["VersionId"],
                                "Size": v["Size"],
                                "IsLatest": v["Key"] not in dm_latest,
                            }
                            for v in self.buckets.get(bkt, {}).values()
                        ],
                        "DeleteMarkers": list(self.markers.get(bkt, [])),
                    }
                if op == "delete-bucket":
                    if self.buckets.get(bkt) or self.markers.get(bkt):
                        raise ProbeError("BucketNotEmpty", "FAIL")
                    self.buckets.pop(bkt, None)
                    self.markers.pop(bkt, None)
                    return {}
                return {}

            def admin_request(
                self, method: str, path: str, *, query: str = "", payload: object = None, **_kw: object
            ) -> object:
                self.cluster.admin_ops.append((method, path))
                if method == "PUT" and path == "/rustfs/admin/v3/tier" and isinstance(payload, dict):
                    r_cfg = payload["rustfs"]
                    self.cluster.tier_name = r_cfg["name"]
                    self.cluster.tier_bucket = r_cfg["bucket"]
                    return {"status": "ok"}
                if method == "DELETE" and path.startswith("/rustfs/admin/v3/tier/"):
                    self.cluster.tier_name = None
                    return {"status": "ok"}
                if method == "PUT" and path == "/rustfs/admin/v3/set-remote-target" and isinstance(payload, dict):
                    src_bkt = query.split("bucket=")[-1]
                    dst_bkt = payload["targetbucket"]
                    self.cluster.bucket_repl_map[src_bkt] = dst_bkt
                    return f"arn:rustfs:replication::{src_bkt}:{dst_bkt}"
                if method == "DELETE" and path == "/rustfs/admin/v3/remove-remote-target":
                    self.cluster.bucket_repl_map.clear()
                    return {}
                if method == "PUT" and path == "/rustfs/admin/v3/site-replication/add":
                    self.cluster.site_repl_enabled = True
                    return {"success": True}
                if method == "PUT" and path == "/rustfs/admin/v3/site-replication/remove":
                    self.cluster.site_repl_enabled = False
                    return {"status": "ok"}
                if method == "GET" and path == "/rustfs/admin/v3/site-replication/info":
                    if not self.cluster.site_repl_enabled:
                        return {"enabled": False}
                    return {
                        "enabled": True, "serviceAccountAccessKey": "case-service",
                        "sites": [
                            {"endpoint": site.endpoints[0], "deploymentID": site.role, "sync": "enable"}
                            for site in (topo.site_a, topo.site_b)
                        ],
                    }
                if method == "GET" and path == "/rustfs/admin/v3/site-replication/status":
                    return {"enabled": True, "Metrics": {"failedCount": 0}}
                response = self.admin(path)
                if path.endswith("/scanner/status") and self.cluster.current_case == "scanner.all-in-one.restart-and-recovery":
                    response["metrics"] = {"leader_lock_held_by_this_process": _kw.get("endpoint_index", 0) == 3,
                                           "current_cycle_active": True, "current_cycle": self.cycle}
                return response

            def admin(self, path: str, **_kwargs: object) -> dict:
                self.admin_calls += 1
                if path.endswith("/scanner/status"):
                    if self.admin_calls == 1:
                        st = _make_scanner_status(base=0, checked=5, queued=1, executed=1)
                        st.update({"leader_epoch": self.epoch, "scanner_cycle": self.cycle})
                        return st
                    st = _make_scanner_status(
                        base=0,
                        checked=35,
                        queued=10,
                        executed=10,
                        failed=(1 if self.cluster.current_case == "scanner.all-in-one.cross-feature-races" else 0),
                    )
                    if self.cluster.late_miss and self.cluster.journal_reads >= 2:
                        st["work_sources"]["bitrot"]["missed"] += 1
                    st.update(
                        {
                            "leader_epoch": self.epoch,
                            "scanner_cycle": self.cycle,
                            "checkpoint_resumed": self.epoch > 1,
                        }
                    )
                    return st
                # /datausageinfo: first call establishes post-mutation fence; subsequent polls advance scanner cycle.
                self.usage_polls += 1
                if self.usage_polls >= 2:
                    self.cluster.propagate_background_duties()
                    self.cycle += 2
                buckets_usage = {}
                for bkt, vers in self.buckets.items():
                    dms = self.markers.get(bkt, [])
                    if not self.reported_late_expiry and any(m["VersionId"] == "late-ilm" for m in dms):
                        # The first published scan still predates the marker visible in S3.
                        dms = [m for m in dms if m["VersionId"] != "late-ilm"]
                        self.reported_late_expiry = True
                    buckets_usage[bkt] = {
                        "size": sum(v["Size"] for v in vers.values()),
                        "objects_count": len({v["Key"] for v in vers.values()}),
                        "versions_count": len(vers),
                        "delete_markers_count": len(dms),
                        "usage_value_state": "certified",
                        "usage_certification": {
                            "epoch": self.epoch,
                            "cycle": self.cycle,
                            "certified_at": {"secs_since_epoch": 1735689600, "nanos_since_epoch": 0},
                        },
                    }
                return {
                    "scanner_cycle": self.cycle,
                    "scanner_epoch": self.epoch,
                    "usage_snapshot_complete": True,
                    "usage_snapshot_converged": True,
                    "usage_snapshot_partial": False,
                    "usage_snapshot_observational": False,
                    "usage_snapshot_admin_projection": False,
                    "usage_snapshot_pending_buckets": [],
                    "buckets_usage": buckets_usage,
                }

        journal_lines = "\n".join(
            json.dumps({"MESSAGE": json.dumps(ev), "_PID": "100"})
            for ev in [
                {
                    "timestamp": "2026-11-30T01:00:00Z",
                    "target": "rustfs::scanner",
                    "event": "scanner_cycle_state",
                    "state": "started",
                    "cycle": 3,
                    "scan_mode": "Deep",
                },
                {
                    "timestamp": "2026-11-30T01:00:01Z",
                    "target": "rustfs::scanner::folder",
                    "event": "scanner_heal_admission",
                    "state": "request_started",
                    "bucket": topo.buckets.bitrot_heal_bucket,
                    "object": "cold/bitrot-target.bin",
                },
                {
                    "timestamp": "2026-11-30T01:00:02Z",
                    "target": "rustfs::heal::manager",
                    "message": "Heal queue request accepted",
                    "source": "scanner",
                    "result": "accepted",
                    "task_id": "task-live-1",
                },
                {
                    "timestamp": "2026-11-30T01:00:02Z",
                    "target": "rustfs::heal::task",
                    "task_id": "task-live-1",
                    "bucket": topo.buckets.bitrot_heal_bucket,
                    "object": "cold/bitrot-target.bin",
                },
                {
                    "timestamp": "2026-11-30T01:00:03Z",
                    "target": "rustfs::heal::manager",
                    "state": "task_completed",
                    "task_id": "task-live-1",
                },
                {
                    "timestamp": "2026-11-30T01:00:04Z",
                    "target": "rustfs::scanner",
                    "event": "scanner_cycle_state",
                    "state": "completed",
                    "cycle": 3,
                },
            ]
        )

        scenarios = [(case, False) for case in ALL_IN_ONE_CASES] + [("scanner.all-in-one.cross-feature-races", True)]
        for case_id, late_miss in scenarios:
            with self.subTest(case_id=case_id, late_miss=late_miss):
                cluster = FakeClusterState()
                cluster.late_miss = late_miss
                cluster.current_case = case_id  # type: ignore[attr-defined]
                lease_outcomes: list[str] = []
                damaged_drives = set()
                restarted_pids = {}
                restarted_epochs = {}

                def make_client(eps: tuple[str, ...], _adm: tuple[str, ...]) -> FakeS3AdminClient:
                    if eps[0] not in cluster.sites:
                        cluster.sites[eps[0]] = FakeS3AdminClient(eps[0], cluster)
                    return cluster.sites[eps[0]]

                def fake_ssh(_node: str, cmd: str) -> dict:
                    if "journalctl" in cmd:
                        if _node == topo.site_a.nodes[0]:
                            cluster.journal_reads += 1
                        # ILM may expire the current key after the peer-convergence poll.
                        site_a = cluster.sites[topo.site_a.endpoints[0]]
                        markers = site_a.markers[topo.buckets.usage_ilm_bucket]
                        if not any(m["VersionId"] == "late-ilm" for m in markers):
                            markers.append({"Key": "exp/worm-comp.bin", "VersionId": "late-ilm", "IsLatest": True})
                        positions = _checkpoint_events(topo.buckets.usage_ilm_bucket, restarted_pids[_node],
                                                       restarted_epochs[_node]) if _node in restarted_pids else []
                        extra = [json.dumps({"_PID": str(ev["journal_pid"]), "MESSAGE": json.dumps(ev)}) for ev in positions]
                        if case_id == "scanner.all-in-one.cross-feature-races":
                            failures = _failed_shard_heal(topo.buckets.bitrot_heal_bucket, "unrecoverable/corrupt.bin", utc_now())
                            extra.extend(json.dumps({"_PID": "100", "MESSAGE": json.dumps(ev)}) for ev in failures)
                        return {"exit_code": 0, "timed_out": False, "stdout": "\n".join([journal_lines, *extra])}
                    if "systemctl restart rustfs" in cmd:
                        site_a = cluster.sites[topo.site_a.endpoints[0]]
                        restarted_epochs[_node] = (site_a.epoch, site_a.epoch + 1)
                        site_a.epoch += 1
                        restarted_pids[_node] = (100, 100 + site_a.epoch)
                        site_a.cycle += 1
                        return {"exit_code": 0, "timed_out": False, "stdout": f"100 {100 + site_a.epoch}"}
                    if "SHARDS=" in cmd:
                        return {"exit_code": 0, "timed_out": False, "stdout": "SHARDS=4 CORRUPT=0\n"}
                    drive = (_node, cmd.partition(";")[0])
                    if "FLIPPED" in cmd:
                        if "unrecoverable/corrupt.bin" in cmd:
                            damaged_drives.add(drive)
                        return {"exit_code": 0, "timed_out": False, "stdout": f"FLIPPED {_sha('shard')}\n"}
                    if "sha256sum" in cmd:
                        damaged = "unrecoverable/corrupt.bin" in cmd and drive in damaged_drives
                        digest = _sha("damaged" if damaged else "shard")
                        return {"exit_code": 0, "timed_out": False, "stdout": f"{digest}  /data/fixture/generation/part.1\n"}
                    return {"exit_code": 0, "timed_out": False, "stdout": ""}

                class TrackingLease(FleetLease):
                    def finish(self, cleanup_outcome: str) -> dict:
                        lease_outcomes.append(cleanup_outcome)
                        return super().finish(cleanup_outcome)

                ev = Evidence(self.root / f"live-driver-{case_id}-{late_miss}")
                driver = LiveAllInOneDriver(
                    topo,
                    ev,
                    poll_interval=0.0,
                    compliance_retention_seconds=5.0,
                    clock_fn=lambda: cluster.clock,
                    sleep_fn=lambda s: setattr(cluster, "clock", cluster.clock + s),
                    client_factory=make_client,
                    ssh_runner=fake_ssh,
                    lease_factory=lambda sp, rp: TrackingLease(sp, receipt_path=rp),
                )
                obs = driver.run_case(case_id)
                self.assertEqual(lease_outcomes, ["success"], "lease.finish must be called once with success")
                self.assertGreaterEqual(cluster.wide_max_keys_seen, 65)
                self.assertIn(("PUT", "/rustfs/admin/v3/tier"), cluster.admin_ops)
                self.assertIn(("PUT", "/rustfs/admin/v3/set-remote-target"), cluster.admin_ops)
                self.assertIn(("PUT", "/rustfs/admin/v3/site-replication/add"), cluster.admin_ops)
                self.assertLess(cluster.admin_ops.index(("PUT", "/rustfs/admin/v3/site-replication/add")),
                                cluster.admin_ops.index(("PUT", "/rustfs/admin/v3/set-remote-target")))
                self.assertEqual(obs["cleanup"]["status"], "PASS")
                self.assertTrue(obs["bitrot_propagated_objects"][0]["transitioned_to_tier"])
                self.assertTrue(obs["bitrot_propagated_objects"][0]["replicated_to_site_b"])
                paired = obs["usage_convergence"]["snapshots"][-2:]
                self.assertEqual([s["snapshot"]["buckets_usage"][topo.buckets.usage_ilm_bucket]["delete_markers_count"]
                                  for s in paired], [0, 1])
                evaluated = evaluate_case_oracles(case_id, obs)
                if late_miss:
                    self.assertGreaterEqual(cluster.journal_reads, 2)
                    self.assertFalse(evaluated["passed"], "The last journal poll reported a missed bitrot job")
                    self.assertTrue(any("'bitrot' recorded missed=1" in reason for reason in evaluated["violations"]))
                else:
                    self.assertTrue(evaluated["passed"], evaluated["violations"])

        # Verify failed bitrot injection raises ProbeError instead of being masked!
        cluster_fail = FakeClusterState()
        cluster_fail.current_case = "scanner.all-in-one.steady-convergence"  # type: ignore[attr-defined]
        fail_driver = LiveAllInOneDriver(
            topo,
            Evidence(self.root / "live-driver-bitrot-fail"),
            poll_interval=0.0,
            client_factory=lambda eps, _adm: cluster_fail.sites.setdefault(
                eps[0], FakeS3AdminClient(eps[0], cluster_fail)
            ),
            ssh_runner=lambda _node, cmd: ({"exit_code": 0, "stdout": "SHARDS=4 CORRUPT=0"}
                                            if "SHARDS=" in cmd else {"exit_code": 1, "stdout": ""}),
        )
        with self.assertRaisesRegex(ProbeError, "Failed to inject single-shard silent bitrot"):
            fail_driver.run_case("scanner.all-in-one.steady-convergence")


if __name__ == "__main__":
    unittest.main()
