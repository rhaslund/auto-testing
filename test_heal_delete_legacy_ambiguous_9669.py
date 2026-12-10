#!/usr/bin/env python3
"""Regression suite and contract validators for rustfs/rustfs#9669.

Covers:
  1. Real RustFS execution against a local binary (`RUSTFS_BIN`), a 3-node x
     3-drive EC:3 Docker cluster (`RUSTFS_DOCKER_IMAGE`), and the native RustFS
     crate test suite (`RUSTFS_REPO`).
  2. Shell harness syntax, CLI argument validation, and contract assertions for
     `scripts/run-heal-legacy-ambiguous-9669.sh` and
     `scripts/validation_heal/delete_legacy_ambiguous_docker.sh`.
  3. Contract validator unit tests over real filesystem trees and NDJSON log
     streams, including out-of-order timestamp sorting, `heldCount` enforcement,
     and fail-closed negative mutation tests.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import uuid

import pytest

from scripts.validation_heal.delete_legacy_ambiguous_9669 import (
    BUCKET,
    LEGACY_AMBIGUITY_SUPPRESSION_WINDOW_SECONDS,
    OBJECT,
    _collect_all_log_events,
    exercise_local_rustfs,
    inspect_9669_disk_trees,
    parse_rustfs_log_events,
    validate_9669_on_disk_preservation,
    validate_exact_key_delete_recovery_result,
    validate_heal_storage_repair_op_logs,
    validate_mrf_parked_listing_and_quiescence,
    validate_recheck_convergence,
    validate_risk_acceptance_rejection,
    validate_scheduler_blocked_event,
)

ROOT = Path(__file__).resolve().parent
NATIVE_RUNNER = ROOT / "scripts/run-heal-legacy-ambiguous-9669.sh"
DOCKER_RUNNER = ROOT / "scripts/validation_heal/delete_legacy_ambiguous_docker.sh"

OWNER_UUID = "12345678-1234-4234-8234-123456789abc"
INCARNATION_UUID = "32345678-1234-4234-8234-123456789abc"
RESPONSIBILITY_UUID = "42345678-1234-4234-8234-123456789abc"
TX_A_UUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
TX_B_UUID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
BACKUP_BYTES = b"legacy-xl-meta-bkp-payload-9669"


def _seed_real_9669_disks(base_dir: Path, drive_count: int = 12, ambiguous_drive: int = 0) -> list[Path]:
    """Create real drive directories with N/N TxA CommitFinished and 1/N TxB xl.meta.bkp."""
    roots = []
    for idx in range(drive_count):
        disk = base_dir / f"disk-{idx}"
        obj_dir = disk / BUCKET / OBJECT
        tx_a_dir = obj_dir / TX_A_UUID
        tx_a_dir.mkdir(parents=True, exist_ok=True)
        (tx_a_dir / "delete-commit-finished").write_bytes(b"")
        (tx_a_dir / "delete-quorum-committed").write_text(
            json.dumps({"journal": {"committed": True}, "finished": True}),
            encoding="utf-8",
        )
        if idx == ambiguous_drive:
            tx_b_dir = obj_dir / TX_B_UUID
            tx_b_dir.mkdir(parents=True, exist_ok=True)
            (tx_b_dir / "xl.meta.bkp").write_bytes(BACKUP_BYTES)
        roots.append(disk)
    return roots


def _ndjson_storage_log_lines(version_id: str | None = None, *, unordered: bool = False) -> str:
    # Mirror real RustFS `heal_storage_repair_op` NDJSON output: no synthetic `pool`/`set` fields.
    entries = [
        {
            "timestamp": "2026-12-09T10:00:00.000000Z",
            "level": "ERROR",
            "target": "rustfs::heal::storage",
            "event": "heal_storage_repair_op",
            "result": "failed",
            "operation": "heal_mrf_object_at_incarnation",
            "bucket": BUCKET,
            "object": OBJECT,
            "version_id": version_id,
            "error": "Storage error: delete recovery found an ambiguous legacy residue; operator inspection is required",
        },
        {
            "timestamp": "2026-12-09T10:00:05.000000Z",
            "level": "DEBUG",
            "target": "rustfs::heal::storage",
            "event": "heal_storage_repair_op",
            "result": "failed",
            "operation": "heal_mrf_object_at_incarnation",
            "bucket": BUCKET,
            "object": OBJECT,
            "version_id": version_id,
            "error": "Storage error: delete recovery found an ambiguous legacy residue; operator inspection is required",
        },
        {
            "timestamp": "2026-12-09T10:00:01.000000Z",
            "level": "ERROR",
            "target": "rustfs::heal::storage",
            "event": "heal_storage_repair_op",
            "result": "failed",
            "operation": "recover_delete_transactions",
            "bucket": BUCKET,
            "object": OBJECT,
            "version_id": version_id,
            "error": "Storage error: delete recovery found an ambiguous legacy residue; operator inspection is required",
        },
        {
            "timestamp": "2026-12-09T10:00:06.000000Z",
            "level": "DEBUG",
            "target": "rustfs::heal::storage",
            "event": "heal_storage_repair_op",
            "result": "failed",
            "operation": "recover_delete_transactions",
            "bucket": BUCKET,
            "object": OBJECT,
            "version_id": version_id,
            "error": "Storage error: delete recovery found an ambiguous legacy residue; operator inspection is required",
        },
    ]
    if unordered:
        entries = [entries[1], entries[3], entries[0], entries[2]]
    return "\n".join(json.dumps(item) for item in entries) + "\n"


def _sample_mrf_listing(status: str = "blocked_delete_legacy_ambiguous", *, held_count: int = 1, accepted=None) -> dict:
    return {
        "contractVersion": 1,
        "nodeLocal": True,
        "checkpointOwner": OWNER_UUID,
        "checkpointSequence": 7,
        "heldCount": held_count,
        "responsibilities": [
            {
                "responsibilityId": RESPONSIBILITY_UUID,
                "bucket": BUCKET,
                "object": OBJECT,
                "sourceBucketIncarnationId": INCARNATION_UUID,
                "versionId": None,
                "poolIndex": 0,
                "setIndex": 0,
                "bucketIncarnationId": INCARNATION_UUID,
                "enqueuedAtMs": 1700000000000,
                "status": status,
                "heldSinceMs": 1700000000250,
                "accepted": accepted,
            }
        ],
    }


def _sample_scheduler_ndjson(version_id: str | None = None, *, first_level: str = "DEBUG") -> str:
    rows = [
        {
            "timestamp": "2026-12-09T10:00:00.100000Z",
            "level": first_level,
            "target": "rustfs::heal::manager",
            "event": "heal_scheduler_state",
            "state": "blocked_delete_legacy_ambiguous",
            "task_id": RESPONSIBILITY_UUID,
            "heal_type": "object",
            "set": "0/0",
            "bucket": BUCKET,
            "object": OBJECT,
            "version_id": version_id,
        },
        {
            "timestamp": "2026-12-09T10:00:05.100000Z",
            "level": "DEBUG",
            "target": "rustfs::heal::manager",
            "event": "heal_scheduler_state",
            "state": "blocked_delete_legacy_ambiguous",
            "task_id": "52345678-1234-4234-8234-123456789abc",
            "heal_type": "object",
            "set": "0/0",
            "bucket": BUCKET,
            "object": OBJECT,
            "version_id": version_id,
        },
    ]
    return "\n".join(json.dumps(r) for r in rows) + "\n"


# ---------------------------------------------------------------------------
# Live RustFS Execution Tests (Fail if rustfs/rustfs#9669 regresses)
# ---------------------------------------------------------------------------


class LiveRustfs9669RegressionTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("RUSTFS_BIN"), "set RUSTFS_BIN to test a local RustFS binary")
    def test_9669_on_local_rustfs_binary(self) -> None:
        result = exercise_local_rustfs(Path(os.environ["RUSTFS_BIN"]))
        self.assertTrue(result["converged"])

    @unittest.skipUnless(os.environ.get("RUSTFS_DOCKER_IMAGE"), "set RUSTFS_DOCKER_IMAGE to test a 3x3 EC:3 Docker cluster")
    def test_9669_on_docker_cluster(self) -> None:
        completed = subprocess.run(
            ["bash", str(DOCKER_RUNNER), os.environ["RUSTFS_DOCKER_IMAGE"]],
            capture_output=True,
            text=True,
            timeout=600,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + "\n" + completed.stderr)

    @unittest.skipUnless(os.environ.get("RUSTFS_REPO"), "set RUSTFS_REPO to run native RustFS crate tests for #9669")
    def test_9669_native_rustfs_regressions(self) -> None:
        cmd = ["bash", str(NATIVE_RUNNER), os.environ["RUSTFS_REPO"]]
        if os.environ.get("RUSTFS_CANDIDATE_SHA"):
            cmd.append(os.environ["RUSTFS_CANDIDATE_SHA"])
        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=1200)
        self.assertEqual(completed.returncode, 0, completed.stdout + "\n" + completed.stderr)


# ---------------------------------------------------------------------------
# Shell Runner & Harness Contract Tests
# ---------------------------------------------------------------------------


class HarnessScriptContractTests(unittest.TestCase):
    def test_scripts_exist_are_executable_and_pass_bash_syntax(self) -> None:
        for script in (NATIVE_RUNNER, DOCKER_RUNNER):
            with self.subTest(script=script.name):
                self.assertTrue(script.is_file(), f"Missing {script}")
                self.assertTrue(script.stat().st_mode & 0o111, f"Not executable: {script}")
                syntax = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, timeout=10)
                self.assertEqual(syntax.returncode, 0, syntax.stderr)

    def test_docker_runner_cli_requires_exact_image_argument(self) -> None:
        for argv in ([], ["img-a", "img-b"]):
            with self.subTest(argv=argv):
                res = subprocess.run(["bash", str(DOCKER_RUNNER), *argv], capture_output=True, text=True, timeout=10)
                self.assertEqual(res.returncode, 2)
                self.assertIn("Usage:", res.stderr)

    def test_native_runner_targets_exact_9669_rustfs_regressions(self) -> None:
        source = NATIVE_RUNNER.read_text(encoding="utf-8")
        for expected in (
            "issue_9669_finished_delete_and_separate_legacy_backup_parks_mrf_and_emits_keyed_storage_event",
            "legacy_ambiguity_execution_logs_once_but_each_new_task_remains_failed",
            "legacy_ambiguity_storage_adapter_suppresses_repeated_errors_without_erasing_them",
            "legacy_ambiguity_receipt_adapter_logs_ordinary_and_dry_run_object_heals",
            "delete_legacy_ambiguous_stops_dispatch_and_rechecks_the_same_responsibility_on_replay",
            "delete_recovery_legacy_ambiguous_backs_off_without_delaying_other_keys_and_preserves_evidence",
            "delete_recovery_blocked_legacy_key_backs_off_without_delaying_other_keys",
            "heal_scheduler_states_match_their_failure_rules",
        ):
            self.assertIn(expected, source)

    def test_docker_runner_wires_real_endpoints_mrf_actions_and_python_validators(self) -> None:
        source = DOCKER_RUNNER.read_text(encoding="utf-8")
        for expected in (
            "RUSTFS_STORAGE_CLASS_STANDARD=EC:3",
            "/rustfs/admin/v4/heal/mrf/cluster/responsibilities",
            "/rustfs/admin/v4/heal/mrf/cluster/responsibilities/actions",
            "/rustfs/admin/v3/heal/",
            "acceptUnverifiedRisk",
            "recheck",
            "blocked_delete_legacy_ambiguous",
            "xl.meta.bkp",
            "validate_heal_storage_repair_op_logs",
            'operation="heal_mrf_object_at_incarnation"',
            'operation="recover_delete_transactions"',
            "responsibilities-after-risk.json",
            "post_heal_sha",
            "validate_scheduler_blocked_event",
            "validate_mrf_parked_listing_and_quiescence",
        ):
            self.assertIn(expected, source)


# ---------------------------------------------------------------------------
# Contract Validator & Parser Unit Tests (Real Disk Files + NDJSON Logs)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("drive_count", [4, 12])
def test_validator_disk_tree_preserves_ambiguous_backup_and_txa_receipts(drive_count: int) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        roots = _seed_real_9669_disks(Path(tmp), drive_count=drive_count, ambiguous_drive=0)
        before = inspect_9669_disk_trees(roots, BUCKET, OBJECT)
        after = inspect_9669_disk_trees(roots, BUCKET, OBJECT)
        validate_9669_on_disk_preservation(before, after)


@pytest.mark.parametrize("mutation", ["dropped-backup", "corrupted-backup", "dropped-txa-receipt", "live-xl-meta"])
def test_validator_disk_tree_mutation_fails_closed(mutation: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        roots = _seed_real_9669_disks(Path(tmp), drive_count=12, ambiguous_drive=0)
        before = inspect_9669_disk_trees(roots, BUCKET, OBJECT)
        if mutation == "dropped-backup":
            (roots[0] / BUCKET / OBJECT / TX_B_UUID / "xl.meta.bkp").unlink()
        elif mutation == "corrupted-backup":
            (roots[0] / BUCKET / OBJECT / TX_B_UUID / "xl.meta.bkp").write_bytes(b"corrupted")
        elif mutation == "dropped-txa-receipt":
            (roots[3] / BUCKET / OBJECT / TX_A_UUID / "delete-commit-finished").unlink()
            (roots[3] / BUCKET / OBJECT / TX_A_UUID / "delete-quorum-committed").unlink()
        elif mutation == "live-xl-meta":
            (roots[0] / BUCKET / OBJECT / "xl.meta").write_bytes(b"resurrected")
        after = inspect_9669_disk_trees(roots, BUCKET, OBJECT)
        with pytest.raises(AssertionError):
            validate_9669_on_disk_preservation(before, after)


@pytest.mark.parametrize("version_id", [None, "62345678-1234-4234-8234-123456789abc"])
def test_validator_parses_ndjson_and_sorts_out_of_order_timestamps(version_id: str | None) -> None:
    # Feed log lines intentionally out of chronological order (10:00:05 before 10:00:00),
    # with real RustFS fields (no synthetic pool/set) mixing MRF replay and Admin heal ERRORs.
    events = parse_rustfs_log_events(_ndjson_storage_log_lines(version_id=version_id, unordered=True))
    validate_heal_storage_repair_op_logs(events, version_id=version_id, expected_attempts=4)
    validate_heal_storage_repair_op_logs(
        events,
        version_id=version_id,
        operation="heal_mrf_object_at_incarnation",
        expected_attempts=2,
    )
    validate_heal_storage_repair_op_logs(
        events,
        version_id=version_id,
        operation="recover_delete_transactions",
        expected_attempts=2,
    )


def test_collect_all_log_events_does_not_duplicate_stdout_and_file_sinks() -> None:
    ndjson = _ndjson_storage_log_lines()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "server.log").write_text(ndjson, encoding="utf-8")
        (root / "logs").mkdir()
        (root / "logs" / "rustfs.log").write_text(ndjson, encoding="utf-8")
        events = _collect_all_log_events(root)
        assert len(events) == 4
        validate_heal_storage_repair_op_logs(events, expected_attempts=4)


def test_validator_out_of_order_timestamps_catch_unsuppressed_or_premature_debug() -> None:
    # If the earlier timestamp (10:00:00) is DEBUG and later (10:00:05) is ERROR,
    # sorting must expose that the first chronological log was NOT ERROR.
    bad_lines = "\n".join(
        [
            json.dumps(
                {
                    "timestamp": "2026-12-09T10:00:05.000000Z",
                    "level": "ERROR",
                    "target": "rustfs::heal::storage",
                    "event": "heal_storage_repair_op",
                    "result": "failed",
                    "operation": "heal_mrf_object_at_incarnation",
                    "bucket": BUCKET,
                    "object": OBJECT,
                    "version_id": None,
                    "error": "Storage error: delete recovery found an ambiguous legacy residue; operator inspection is required",
                }
            ),
            json.dumps(
                {
                    "timestamp": "2026-12-09T10:00:00.000000Z",
                    "level": "DEBUG",
                    "target": "rustfs::heal::storage",
                    "event": "heal_storage_repair_op",
                    "result": "failed",
                    "operation": "heal_mrf_object_at_incarnation",
                    "bucket": BUCKET,
                    "object": OBJECT,
                    "version_id": None,
                    "error": "Storage error: delete recovery found an ambiguous legacy residue; operator inspection is required",
                }
            ),
        ]
    )
    with pytest.raises(AssertionError):
        validate_heal_storage_repair_op_logs(
            parse_rustfs_log_events(bad_lines),
            operation="heal_mrf_object_at_incarnation",
            expected_attempts=2,
        )


def test_validator_storage_heal_re_emits_error_after_15min_suppression_window_expires() -> None:
    events = parse_rustfs_log_events(_ndjson_storage_log_lines())
    events.append(
        {
            "timestamp": "2026-12-09T10:15:00.000000Z",
            "level": "ERROR",
            "target": "rustfs::heal::storage",
            "event": "heal_storage_repair_op",
            "result": "failed",
            "operation": "heal_mrf_object_at_incarnation",
            "bucket": BUCKET,
            "object": OBJECT,
            "version_id": None,
            "error": "Storage error: delete recovery found an ambiguous legacy residue; operator inspection is required",
        }
    )
    assert LEGACY_AMBIGUITY_SUPPRESSION_WINDOW_SECONDS == 900
    validate_heal_storage_repair_op_logs(
        events,
        operation="heal_mrf_object_at_incarnation",
        expected_attempts=3,
    )


@pytest.mark.parametrize("mutation", ["missing-held-count", "zero-held-count", "bool-held-count", "understated-held-count"])
def test_validator_rejects_missing_or_invalid_held_count_on_parked_listing(mutation: str) -> None:
    listing = _sample_mrf_listing()
    timeline = [{"queue_length": 0, "active_tasks": 0, "failed_tasks": 1}]
    if mutation == "missing-held-count":
        del listing["heldCount"]
    elif mutation == "zero-held-count":
        listing["heldCount"] = 0
    elif mutation == "bool-held-count":
        listing["heldCount"] = True
    elif mutation == "understated-held-count":
        second = copy.deepcopy(listing["responsibilities"][0])
        second["responsibilityId"] = "52345678-1234-4234-8234-123456789abc"
        second["status"] = "held_unverified_legacy"
        listing["responsibilities"].append(second)
        listing["heldCount"] = 1
    with pytest.raises(AssertionError):
        validate_mrf_parked_listing_and_quiescence(listing, timeline, incarnation_id=INCARNATION_UUID)


@pytest.mark.parametrize("mutation", ["missing-held-count", "nonzero-held-count", "still-parked", "recheck-error", "resurrected-xl-meta"])
def test_validator_recheck_convergence_enforces_zero_held_count_and_cleanup(mutation: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        roots = _seed_real_9669_disks(Path(tmp), drive_count=12, ambiguous_drive=0)
        (roots[0] / BUCKET / OBJECT / TX_B_UUID / "xl.meta.bkp").unlink()
        (roots[0] / BUCKET / OBJECT / TX_B_UUID).rmdir()
        recheck_resp = {"httpStatus": 200, "error": None}
        listing_after = {"heldCount": 0, "responsibilities": []}

        if mutation == "missing-held-count":
            del listing_after["heldCount"]
        elif mutation == "nonzero-held-count":
            listing_after["heldCount"] = 1
        elif mutation == "still-parked":
            listing_after = _sample_mrf_listing()
        elif mutation == "recheck-error":
            recheck_resp = {"httpStatus": 409, "error": "still blocked"}
        elif mutation == "resurrected-xl-meta":
            (roots[0] / BUCKET / OBJECT / "xl.meta").write_bytes(b"resurrected")

        disk_after = inspect_9669_disk_trees(roots, BUCKET, OBJECT)
        with pytest.raises(AssertionError):
            validate_recheck_convergence(recheck_resp, listing_after, disk_after, RESPONSIBILITY_UUID)


@pytest.mark.parametrize(
    "mutation",
    ["slowdown-error", "immediate-retry-loop", "failed-nonzero", "delayed-independent-key"],
)
def test_validator_mutation_slowdown_or_requeue_loop_fails(mutation: str) -> None:
    result = {
        "bucket": BUCKET,
        "object": OBJECT,
        "bucket_incarnation_id": INCARNATION_UUID,
        "pool": 0,
        "set": 0,
        "error": "DeleteRecoveryLegacyAmbiguous",
        "blocked": 1,
        "failed": 0,
        "immediate_retry_blocked": 0,
        "independent_key_settled": True,
    }
    if mutation == "slowdown-error":
        result["error"] = "SlowDown"
    elif mutation == "immediate-retry-loop":
        result["immediate_retry_blocked"] = 1
    elif mutation == "failed-nonzero":
        result["failed"] = 1
    elif mutation == "delayed-independent-key":
        result["independent_key_settled"] = False
    with pytest.raises(AssertionError):
        validate_exact_key_delete_recovery_result(result)


@pytest.mark.parametrize("mutation", ["http-200-accepted", "status-operator-accepted", "accepted-field-populated"])
def test_validator_mutation_accepted_risk_on_blocked_delete_legacy_ambiguous_fails(mutation: str) -> None:
    parked = _sample_mrf_listing()["responsibilities"][0]
    rejection = {
        "httpStatus": 400,
        "body": '{"code":"InvalidRequest","message":"ambiguous delete residue requires inspection and recheck"}',
    }
    if mutation == "http-200-accepted":
        rejection = {"httpStatus": 200, "body": '{"state":"operatorAcceptedUnverified"}'}
    elif mutation == "status-operator-accepted":
        parked["status"] = "operator_accepted_unverified"
    elif mutation == "accepted-field-populated":
        parked["accepted"] = {"actor": "ops", "reason": "bypass"}
    with pytest.raises(AssertionError):
        validate_risk_acceptance_rejection(rejection, parked)


def test_validator_scheduler_ndjson_accepts_debug_or_single_error_and_rejects_mutations() -> None:
    # Real RustFS shares the 15-min log_legacy_ambiguity gate across storage.rs and scheduler.rs,
    # so heal_scheduler_state is emitted at DEBUG (error_count == 0) after storage logs ERROR.
    debug_events = parse_rustfs_log_events(_sample_scheduler_ndjson(first_level="DEBUG"))
    validate_scheduler_blocked_event(debug_events)

    # Also allow at most 1 ERROR when scheduler runs without a prior storage ERROR.
    single_error_events = parse_rustfs_log_events(_sample_scheduler_ndjson(first_level="ERROR"))
    validate_scheduler_blocked_event(single_error_events)

    for bad_field, bad_val in (("state", "failed"), ("level", "ERROR")):
        mutated = copy.deepcopy(single_error_events)
        mutated[1 if bad_field == "level" else 0][bad_field] = bad_val
        with pytest.raises(AssertionError):
            validate_scheduler_blocked_event(mutated)
