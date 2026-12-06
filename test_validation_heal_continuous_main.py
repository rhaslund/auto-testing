#!/usr/bin/env python3
"""Verify strict SHA pinning by default and continuous-main sweep opt-in."""

from __future__ import annotations

import datetime
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

if not hasattr(datetime, "UTC"):
    datetime.UTC = datetime.timezone.utc  # Python 3.9 local test compatibility

from scripts.validation_heal import (
    execution_policy,
    mrf_records,
    network,
    network_fixtures,
    network_load,
    network_load_repair,
    quorum_boundary,
    shard_boundaries,
    shared_fixture,
    write_quorum,
)
from scripts.validation_heal.prepare_heal_shared_fixture import ROLE as SHARED_ROLE


ROOT = Path(__file__).resolve().parent
MAIN_SHA = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
BAD_SHA = "not-a-sha"


def _size_manifest(candidate_sha: str, mod_sha: str = "1" * 64) -> dict:
    return {
        "sizeContract": {
            "recognized": True,
            "candidateCommit": candidate_sha,
            "defaultInlineBytes": 128 * 1024,
            "defaultECBlockSize": 1024 * 1024,
            "sourceFiles": {
                "crates/ecstore/src/set_disk/mod.rs": mod_sha,
                "crates/ecstore/src/set_disk/metadata.rs": "2" * 64,
                "crates/ecstore/src/erasure_coding/mod.rs": "3" * 64,
                "crates/ecstore/src/config/storageclass.rs": "4" * 64,
            },
        }
    }


def _shared_fixture_dir(root: Path, candidate_sha: str) -> Path:
    directory = root / "shared"
    directory.mkdir()
    binary = directory / "heal-shared-fixture"
    binary.write_bytes(b"\x7fELF\x02\x01" + b"\x00" * 12 + b"\x3e\x00" + b"payload")
    lock = directory / "shared-Cargo.lock"
    lock.write_text("version = 3\n", encoding="utf-8")
    helper = ROOT / "scripts/validation_heal/tools/heal_shared_version_fixture.rs"
    helper_sha = hashlib.sha256(helper.read_bytes()).hexdigest()
    (directory / "tool-run.json").write_text(json.dumps({
        "id": 999,
        "run_attempt": 1,
        "status": "completed",
        "conclusion": "success",
        "path": ".github/workflows/rustfs-validation-tools.yml",
    }), encoding="utf-8")
    (directory / "shared-fixture-tests.log").write_text(
        "\n".join([
            "running 3 tests",
            *(f"test {name} ... ok" for name in shared_fixture.TESTS),
            "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out",
        ]) + "\n",
        encoding="utf-8",
    )
    manifest = {
        "schemaVersion": 1,
        "runId": "999",
        "runAttempt": "1",
        "candidateCommit": candidate_sha,
        "candidateSourceTree": "f" * 40,
        "candidateLockSha256": "e" * 64,
        "built": True,
        "sourceUnmodified": True,
        "target": "x86_64-unknown-linux-gnu",
        "role": SHARED_ROLE,
        "filesystemMutationPerformed": False,
        "physicalByteEqualityClaimed": False,
        "helperSourceSha256": helper_sha,
        "binarySha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "sharedLockSha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
    }
    (directory / "heal-shared-fixture.json").write_text(json.dumps(manifest), encoding="utf-8")
    return directory


class ContinuousMainPolicyTests(unittest.TestCase):
    def test_helper_enforces_pins_by_default_and_allows_main_when_opted_in(self) -> None:
        reviewed = quorum_boundary.LOCK_REFERENCE["candidateCommit"]
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(execution_policy.CONTINUOUS_MAIN_ENV, None)
            self.assertFalse(execution_policy.continuous_main_enabled())
            pinned = execution_policy.require_reviewed_candidate_or_sweep(reviewed, (reviewed,), "unreviewed")
            self.assertTrue(pinned["reviewedCandidate"])
            self.assertEqual(pinned["candidatePinMode"], "reviewed-pin")
            with self.assertRaisesRegex(ValueError, "unreviewed"):
                execution_policy.require_reviewed_candidate_or_sweep(MAIN_SHA, (reviewed,), "unreviewed")

        with mock.patch.dict(os.environ, {execution_policy.CONTINUOUS_MAIN_ENV: "1"}, clear=False):
            self.assertTrue(execution_policy.continuous_main_enabled())
            sweep = execution_policy.require_reviewed_candidate_or_sweep(MAIN_SHA, (reviewed,), "unreviewed")
            self.assertFalse(sweep["reviewedCandidate"])
            self.assertEqual(sweep["candidatePinMode"], "continuous-main")
            self.assertEqual(sweep["candidateCommit"], MAIN_SHA)
            self.assertEqual(sweep["referenceCommit"], reviewed)
            with self.assertRaisesRegex(ValueError, "unreviewed"):
                execution_policy.require_reviewed_candidate_or_sweep(BAD_SHA, (reviewed,), "unreviewed")

    def test_contract_helpers_reject_by_default_and_emit_continuous_main_mode(self) -> None:
        candidate = {"source_sha": MAIN_SHA}
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(execution_policy.CONTINUOUS_MAIN_ENV, None)
            for fn, arg in (
                (quorum_boundary.lock_reference, MAIN_SHA),
                (write_quorum.source_reference, MAIN_SHA),
                (mrf_records.verify_reference, candidate),
                (network.source_reference, MAIN_SHA),
                (network_load.source_reference, MAIN_SHA),
                (network_load_repair.source_reference, MAIN_SHA),
            ):
                with self.subTest(fn=fn.__module__ + "." + fn.__name__), self.assertRaises(ValueError):
                    fn(arg)

        with mock.patch.dict(os.environ, {execution_policy.CONTINUOUS_MAIN_ENV: "1"}, clear=False):
            locks = quorum_boundary.lock_reference(MAIN_SHA)
            self.assertEqual(locks["candidateCommit"], MAIN_SHA)
            self.assertEqual(locks["candidatePinMode"], "continuous-main")

            wq = write_quorum.source_reference(MAIN_SHA)
            self.assertEqual(wq["lock"]["candidatePinMode"], "continuous-main")
            self.assertEqual(wq["storage"]["candidatePinMode"], "continuous-main")

            mrf = mrf_records.verify_reference(candidate)
            self.assertEqual(mrf["candidateCommit"], MAIN_SHA)
            self.assertEqual(mrf["candidatePinMode"], "continuous-main")

            net_ref = network.source_reference(MAIN_SHA)
            self.assertEqual(net_ref["candidateCommit"], MAIN_SHA)
            self.assertEqual(net_ref["candidatePinMode"], "continuous-main")
            neg = network.negative_get_contract(
                {"recognized": True, "candidateCommit": MAIN_SHA, "sourceFiles": {"rustfs/src/error.rs": "9" * 64}},
                {"lockClients": 1},
                {"sharedLockQuorum": 2},
            )
            self.assertEqual(neg["unrecoverableGet"]["httpStatus"], 503)

            nl = network_load.source_reference(MAIN_SHA)
            self.assertEqual(nl["candidatePinMode"], "continuous-main")

            nlr = network_load_repair.source_reference(MAIN_SHA)
            self.assertEqual(nlr["candidatePinMode"], "continuous-main")

    def test_shard_and_network_boundary_parameters_support_continuous_main(self) -> None:
        candidate = {"source_sha": MAIN_SHA}
        manifest = _size_manifest(MAIN_SHA, mod_sha="7" * 64)
        calibration = {"actualLogicalInlineLimit": 128 * 1024, "actualECBlockSize": 1024 * 1024, "actualDataBlocks": 2}
        processes = {"vm000": {"env": {}}}
        original = [{"key": f"objects/{i:04d}.bin"} for i in range(128)]

        class _FakeProbe:
            binding = {"maxInventoryBytes": 512 * 1024**2, "maxInventoryObjects": 512}

        class _FakeRecorder:
            bytes_written = 0
            probe = _FakeProbe()

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(execution_policy.CONTINUOUS_MAIN_ENV, None)
            with self.assertRaises(ValueError):
                shard_boundaries.parameters(manifest, candidate, calibration, processes, _FakeRecorder(), original)
            with self.assertRaises(ValueError):
                network_fixtures.db_parameters(manifest, candidate, calibration, processes)

        with mock.patch.dict(os.environ, {execution_policy.CONTINUOUS_MAIN_ENV: "1"}, clear=False):
            with mock.patch.object(shard_boundaries, "verify_size_contract", return_value=manifest["sizeContract"]), \
                 mock.patch.object(shard_boundaries, "boundary_sizes", return_value={"groups": {"small": [0, 1024]}}):
                sb = shard_boundaries.parameters(manifest, candidate, calibration, processes, _FakeRecorder(), original)
            self.assertEqual(sb["candidatePinMode"], "continuous-main")
            self.assertEqual(sb["multipartBoundarySourceSha256"], "7" * 64)

            with mock.patch.object(network_fixtures, "verify_size_contract", return_value=manifest["sizeContract"]), \
                 mock.patch.object(network_fixtures, "boundary_sizes", return_value={"groups": {"small": [0, 1024]}}):
                nf = network_fixtures.db_parameters(manifest, candidate, calibration, processes)
            self.assertEqual(nf["candidatePinMode"], "continuous-main")
            self.assertEqual(nf["multipartBoundarySourceSha256"], "7" * 64)

    def test_shared_fixture_verify_supports_continuous_main(self) -> None:
        candidate = {"source_sha": MAIN_SHA}
        with tempfile.TemporaryDirectory() as tmp:
            directory = _shared_fixture_dir(Path(tmp), MAIN_SHA)
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop(execution_policy.CONTINUOUS_MAIN_ENV, None)
                with self.assertRaises(ValueError):
                    shared_fixture.verify(directory, candidate)

            with mock.patch.dict(os.environ, {execution_policy.CONTINUOUS_MAIN_ENV: "1"}, clear=False):
                verified = shared_fixture.verify(directory, candidate)
                self.assertEqual(verified["candidateCommit"], MAIN_SHA)
                self.assertEqual(verified["candidatePinMode"], "continuous-main")
                self.assertTrue(verified["exactCodecTestsPassed"])

    def test_heal_sweep_workflow_enables_continuous_main_env(self) -> None:
        workflow = (ROOT / ".github/workflows/rustfs-validation-heal-sweep.yml").read_text(encoding="utf-8")
        self.assertIn('VALIDATION_HEAL_ALLOW_CONTINUOUS_MAIN: "1"', workflow)


if __name__ == "__main__":
    unittest.main()
