#!/usr/bin/env python3
"""Unit tests for the unified 10-gate pre-release certification aggregator."""

from __future__ import annotations

import datetime
import json
from pathlib import Path
import tempfile
import unittest

from scripts.release_gate import cert_gate


UTC = datetime.timezone.utc
SOURCE_SHA = "0123456789abcdef0123456789abcdef01234567"
PACKAGE_SHA = "a" * 64
REF_NOW = datetime.datetime(2026, 12, 8, 16, 0, 0, tzinfo=UTC)


def _write_json(path: Path, payload: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def _make_manifest(root: Path, *, version: str = "1.0.0-rc.1") -> Path:
    return _write_json(
        root / "candidate-manifest.json",
        {
            "version": version,
            "source_sha": SOURCE_SHA,
            "package_sha256": PACKAGE_SHA,
            "package_url": "https://downloads.example/rustfs.deb",
        },
    )


def _make_v1_verdict(
    gate_id: str,
    *,
    status: str = "PASS",
    generated_at: datetime.datetime = REF_NOW - datetime.timedelta(hours=2),
    source_sha: str | None = SOURCE_SHA,
    package_sha256: str | None = PACKAGE_SHA,
    version: str | None = "1.0.0-rc.1",
    dry_run: bool = False,
) -> dict:
    candidate = {}
    if version is not None:
        candidate["version"] = version
    if source_sha is not None:
        candidate["source_sha"] = source_sha
    if package_sha256 is not None:
        candidate["package_sha256"] = package_sha256
    doc = {
        "schema_version": 1,
        "gate_id": gate_id,
        "suite": gate_id,
        "status": status,
        "dry_run": dry_run,
        "generated_at_utc": generated_at.isoformat(),
        "summary": {"total": 4, "passed": 4 if status == "PASS" else 3, "failed": 0 if status == "PASS" else 1},
        "failure_reasons": [] if status == "PASS" else [f"{gate_id} check failed"],
    }
    if candidate:
        doc["candidate"] = candidate
    return doc


def _make_legacy_soak_verdict(
    *,
    passed: bool = True,
    generated_at: datetime.datetime = REF_NOW - datetime.timedelta(hours=3),
) -> dict:
    gates = {
        "data_integrity": {"passed": True, "detail": "0 corruption events"},
        "availability_error_rate": {"passed": True, "detail": "ok"},
        "no_unexpected_restarts": {"passed": True, "detail": "0 restarts"},
        "rss_memory_stability": {"passed": passed, "detail": "ok" if passed else "rss slope exceeded"},
        "fd_stability": {"passed": True, "detail": "ok"},
        "zero_orphan_accumulation": {"passed": True, "detail": "0 orphans"},
        "disk_space_reclamation": {"passed": True, "detail": "reclaimed 95%"},
    }
    return {
        "verdict": "PASS" if passed else "FAIL",
        "overall_passed": passed,
        "generated_at_iso": generated_at.isoformat(),
        "run_id": "soak-20261208",
        "elapsed_hours": 72.0,
        "total_operations": 500000,
        "gates": gates,
        "reclamation_waves": [{"wave_id": 1, "reclaim_ratio": 0.95}],
    }


def _make_legacy_perf_verdict(
    *,
    passed: bool = True,
    generated_at: datetime.datetime = REF_NOW - datetime.timedelta(hours=1),
) -> dict:
    return {
        "verdict": "PASS" if passed else "FAIL",
        "overall_passed": passed,
        "generated_at_iso": generated_at.isoformat(),
        "baseline_dir": "/tmp/base",
        "candidate_dir": "/tmp/cand",
        "regression_count": 0 if passed else 1,
        "regressions": [] if passed else ["get/1MiB: obj/s dropped 15.00%"],
        "comparisons": [{"method": "get", "size": "1MiB", "status": "PASS" if passed else "REGRESSION"}],
    }


class CertGateTests(unittest.TestCase):
    def _populate_all_10_gates(self, evidence_dir: Path) -> None:
        for gid in cert_gate.ALL_GATES:
            if gid == "gate_6_soak_72h":
                _write_json(evidence_dir / "soak/soak-verdict.json", _make_legacy_soak_verdict(passed=True))
                _write_json(
                    evidence_dir / "soak/deployed-candidate.json",
                    {"version": "1.0.0-rc.1", "source_sha": SOURCE_SHA, "package_sha256": PACKAGE_SHA},
                )
            elif gid == "gate_9_perf_baseline":
                _write_json(evidence_dir / "perf/perf-gate-verdict.json", _make_legacy_perf_verdict(passed=True))
                _write_json(
                    evidence_dir / "perf/deployed-candidate.json",
                    {"version": "1.0.0-rc.1", "source_sha": SOURCE_SHA, "package_sha256": PACKAGE_SHA},
                )
            else:
                _write_json(evidence_dir / f"{gid}.json", _make_v1_verdict(gid))

    def test_rc_full_passes_with_all_10_gates_and_legacy_adapters(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = _make_manifest(root)
            evidence = root / "evidence"
            out = root / "out"
            self._populate_all_10_gates(evidence)

            rc = cert_gate.main(
                [
                    "--candidate-manifest",
                    str(manifest),
                    "--evidence-dir",
                    str(evidence),
                    "--profile",
                    "rc-full",
                    "--require-provenance",
                    "--output-dir",
                    str(out),
                    "--now",
                    REF_NOW.isoformat(),
                ]
            )
            self.assertEqual(rc, 0)
            verdict = json.loads((out / "release-cert-verdict.json").read_text(encoding="utf-8"))
            self.assertEqual(verdict["status"], "PASS")
            self.assertTrue(verdict["overall_passed"])
            self.assertEqual(verdict["summary"]["required_passed"], 10)
            self.assertEqual(verdict["gates"]["gate_6_soak_72h"]["adapter"], "soak-verdict")
            self.assertEqual(verdict["gates"]["gate_6_soak_72h"]["provenance_status"], "VERIFIED")
            self.assertEqual(verdict["gates"]["gate_9_perf_baseline"]["adapter"], "perf-baseline-gate")
            self.assertEqual(verdict["gates"]["gate_9_perf_baseline"]["provenance_status"], "VERIFIED")
            report = (out / "release-cert-report.md").read_text(encoding="utf-8")
            self.assertIn("**PASS**", report)
            self.assertIn("`gate_10_supply_chain`", report)

    def test_nightly_profile_requires_only_gates_1_2_4_8(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = _make_manifest(root)
            evidence = root / "evidence"
            out = root / "out"
            for gid in ("gate_1_dst", "gate_2_crash_fault", "gate_4_protocol_ecosystem", "gate_8_security_worm"):
                _write_json(evidence / f"{gid}.json", _make_v1_verdict(gid))

            rc = cert_gate.main(
                [
                    "--candidate-manifest",
                    str(manifest),
                    "--evidence-dir",
                    str(evidence),
                    "--profile",
                    "nightly",
                    "--output-dir",
                    str(out),
                    "--now",
                    REF_NOW.isoformat(),
                ]
            )
            self.assertEqual(rc, 0)
            verdict = json.loads((out / "release-cert-verdict.json").read_text(encoding="utf-8"))
            self.assertEqual(verdict["summary"]["required_total"], 4)
            self.assertEqual(verdict["gates"]["gate_3_jepsen"]["status"], "NOT_REQUIRED")

    def test_missing_required_gate_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = _make_manifest(root)
            evidence = root / "evidence"
            out = root / "out"
            self._populate_all_10_gates(evidence)
            (evidence / "gate_3_jepsen.json").unlink()

            rc = cert_gate.main(
                [
                    "--candidate-manifest",
                    str(manifest),
                    "--evidence-dir",
                    str(evidence),
                    "--profile",
                    "rc-full",
                    "--output-dir",
                    str(out),
                    "--now",
                    REF_NOW.isoformat(),
                ]
            )
            self.assertEqual(rc, 1)
            verdict = json.loads((out / "release-cert-verdict.json").read_text(encoding="utf-8"))
            self.assertEqual(verdict["status"], "FAIL")
            self.assertEqual(verdict["gates"]["gate_3_jepsen"]["status"], "MISSING")
            self.assertTrue(any("MISSING_EVIDENCE" in r for r in verdict["failure_reasons"]))

    def test_provenance_mismatch_on_source_sha_and_package_sha256_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = _make_manifest(root)
            evidence = root / "evidence"
            out = root / "out"
            _write_json(
                evidence / "gate_1_dst.json",
                _make_v1_verdict("gate_1_dst", source_sha="f" * 40),
            )
            _write_json(
                evidence / "gate_2_crash_fault.json",
                _make_v1_verdict("gate_2_crash_fault", package_sha256="b" * 64),
            )
            _write_json(evidence / "gate_4_protocol_ecosystem.json", _make_v1_verdict("gate_4_protocol_ecosystem"))
            _write_json(evidence / "gate_8_security_worm.json", _make_v1_verdict("gate_8_security_worm"))

            rc = cert_gate.main(
                [
                    "--candidate-manifest",
                    str(manifest),
                    "--evidence-dir",
                    str(evidence),
                    "--profile",
                    "nightly",
                    "--output-dir",
                    str(out),
                    "--now",
                    REF_NOW.isoformat(),
                ]
            )
            self.assertEqual(rc, 1)
            verdict = json.loads((out / "release-cert-verdict.json").read_text(encoding="utf-8"))
            self.assertEqual(verdict["gates"]["gate_1_dst"]["provenance_status"], "MISMATCH")
            self.assertEqual(verdict["gates"]["gate_2_crash_fault"]["provenance_status"], "MISMATCH")
            self.assertTrue(any("PROVENANCE_MISMATCH" in r and "source_sha" in r for r in verdict["failure_reasons"]))
            self.assertTrue(
                any("PROVENANCE_MISMATCH" in r and "package_sha256" in r for r in verdict["failure_reasons"])
            )

    def test_stale_evidence_exceeding_max_age_hours_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = _make_manifest(root)
            evidence = root / "evidence"
            out = root / "out"
            stale_ts = REF_NOW - datetime.timedelta(hours=170)
            _write_json(evidence / "gate_1_dst.json", _make_v1_verdict("gate_1_dst", generated_at=stale_ts))

            rc = cert_gate.main(
                [
                    "--candidate-manifest",
                    str(manifest),
                    "--evidence-dir",
                    str(evidence),
                    "--profile",
                    "custom",
                    "--require-gate",
                    "gate_1_dst",
                    "--max-age-hours",
                    "168",
                    "--output-dir",
                    str(out),
                    "--now",
                    REF_NOW.isoformat(),
                ]
            )
            self.assertEqual(rc, 1)
            verdict = json.loads((out / "release-cert-verdict.json").read_text(encoding="utf-8"))
            self.assertEqual(verdict["status"], "FAIL")
            self.assertTrue(any("STALE_EVIDENCE" in r for r in verdict["failure_reasons"]))

    def test_dry_run_verdict_is_never_accepted_as_passing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = _make_manifest(root)
            evidence = root / "evidence"
            out = root / "out"
            _write_json(
                evidence / "gate_2_crash_fault.json",
                _make_v1_verdict("gate_2_crash_fault", status="DRY_RUN", dry_run=True),
            )
            rc = cert_gate.main(
                [
                    "--candidate-manifest",
                    str(manifest),
                    "--evidence-dir",
                    str(evidence),
                    "--profile",
                    "custom",
                    "--require-gate",
                    "gate_2_crash_fault",
                    "--output-dir",
                    str(out),
                    "--now",
                    REF_NOW.isoformat(),
                ]
            )
            self.assertEqual(rc, 1)
            verdict = json.loads((out / "release-cert-verdict.json").read_text(encoding="utf-8"))
            self.assertTrue(any("DRY_RUN_NOT_CERTIFIED" in r for r in verdict["failure_reasons"]))

    def test_failing_legacy_soak_and_perf_verdicts_fail_certification(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = root / "evidence"
            out = root / "out"
            _write_json(evidence / "soak-verdict.json", _make_legacy_soak_verdict(passed=False))
            _write_json(evidence / "perf-gate-verdict.json", _make_legacy_perf_verdict(passed=False))

            rc = cert_gate.main(
                [
                    "--evidence-dir",
                    str(evidence),
                    "--profile",
                    "custom",
                    "--require-gate",
                    "gate_6_soak_72h,gate_9_perf_baseline",
                    "--output-dir",
                    str(out),
                    "--now",
                    REF_NOW.isoformat(),
                ]
            )
            self.assertEqual(rc, 1)
            verdict = json.loads((out / "release-cert-verdict.json").read_text(encoding="utf-8"))
            self.assertEqual(verdict["gates"]["gate_6_soak_72h"]["status"], "FAIL")
            self.assertEqual(verdict["gates"]["gate_9_perf_baseline"]["status"], "FAIL")

    def test_duplicate_verdicts_for_same_gate_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = root / "evidence"
            out = root / "out"
            _write_json(evidence / "a/dst.json", _make_v1_verdict("gate_1_dst"))
            _write_json(evidence / "b/dst.json", _make_v1_verdict("gate_1_dst"))

            rc = cert_gate.main(
                [
                    "--evidence-dir",
                    str(evidence),
                    "--profile",
                    "custom",
                    "--require-gate",
                    "gate_1_dst",
                    "--output-dir",
                    str(out),
                    "--now",
                    REF_NOW.isoformat(),
                ]
            )
            self.assertEqual(rc, 1)
            verdict = json.loads((out / "release-cert-verdict.json").read_text(encoding="utf-8"))
            self.assertTrue(any("DUPLICATE_GATE_EVIDENCE" in r for r in verdict["failure_reasons"]))

    def test_s3chaos_gate_4_protocol_alias_normalizes_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = _make_manifest(root)
            evidence = root / "evidence"
            out = root / "out"
            payload = _make_v1_verdict("gate_4_protocol")
            payload["producer"] = "rustfs-s3chaos"
            _write_json(evidence / "protocol-cert-verdict.json", payload)

            rc = cert_gate.main(
                [
                    "--candidate-manifest",
                    str(manifest),
                    "--evidence-dir",
                    str(evidence),
                    "--profile",
                    "custom",
                    "--require-gate",
                    "gate_4_protocol_ecosystem",
                    "--output-dir",
                    str(out),
                    "--now",
                    REF_NOW.isoformat(),
                ]
            )
            self.assertEqual(rc, 0)
            verdict = json.loads((out / "release-cert-verdict.json").read_text(encoding="utf-8"))
            self.assertEqual(verdict["status"], "PASS")
            self.assertEqual(verdict["gates"]["gate_4_protocol_ecosystem"]["status"], "PASS")
            self.assertEqual(verdict["gates"]["gate_4_protocol_ecosystem"]["provenance_status"], "VERIFIED")

    def test_corrupt_json_in_evidence_dir_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = root / "evidence"
            out = root / "out"
            _write_json(evidence / "gate_1_dst.json", _make_v1_verdict("gate_1_dst"))
            (evidence / "truncated-verdict.json").write_text("{invalid json", encoding="utf-8")

            rc = cert_gate.main(
                [
                    "--evidence-dir",
                    str(evidence),
                    "--profile",
                    "custom",
                    "--require-gate",
                    "gate_1_dst",
                    "--output-dir",
                    str(out),
                    "--now",
                    REF_NOW.isoformat(),
                ]
            )
            self.assertEqual(rc, 1)
            verdict = json.loads((out / "release-cert-verdict.json").read_text(encoding="utf-8"))
            self.assertEqual(verdict["status"], "FAIL")
            self.assertTrue(any("CORRUPT_JSON" in r for r in verdict["failure_reasons"]))

    def test_same_file_dedup_across_gate_file_and_verdict_while_distinct_files_conflict(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            v1 = _write_json(root / "dst-a.json", _make_v1_verdict("gate_1_dst"))
            v2 = _write_json(root / "dst-b.json", _make_v1_verdict("gate_1_dst"))

            # Same resolved file passed to both --gate-file and --verdict deduplicates cleanly.
            rc_same = cert_gate.main(
                [
                    "--gate-file",
                    f"gate_1_dst={v1}",
                    "--verdict",
                    str(v1),
                    "--profile",
                    "custom",
                    "--require-gate",
                    "gate_1_dst",
                    "--output-dir",
                    str(root / "out-same"),
                    "--now",
                    REF_NOW.isoformat(),
                ]
            )
            self.assertEqual(rc_same, 0)

            # Distinct files claiming the same gate still fail closed with DUPLICATE_GATE_EVIDENCE.
            rc_diff = cert_gate.main(
                [
                    "--gate-file",
                    f"gate_1_dst={v1}",
                    "--verdict",
                    str(v2),
                    "--profile",
                    "custom",
                    "--require-gate",
                    "gate_1_dst",
                    "--output-dir",
                    str(root / "out-diff"),
                    "--now",
                    REF_NOW.isoformat(),
                ]
            )
            self.assertEqual(rc_diff, 1)
            verdict_diff = json.loads((root / "out-diff/release-cert-verdict.json").read_text(encoding="utf-8"))
            self.assertTrue(any("DUPLICATE_GATE_EVIDENCE" in r for r in verdict_diff["failure_reasons"]))

    def test_perf_verdict_malformed_regression_count_fails_closed_without_crash(self):
        for bad_value in ("abc", True, -1, {"bad": 1}):
            with self.subTest(bad_value=bad_value), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                perf_doc = _make_legacy_perf_verdict(passed=True)
                perf_doc["regression_count"] = bad_value
                perf_path = _write_json(root / "perf-gate-verdict.json", perf_doc)

                rc = cert_gate.main(
                    [
                        "--verdict",
                        str(perf_path),
                        "--profile",
                        "custom",
                        "--require-gate",
                        "gate_9_perf_baseline",
                        "--output-dir",
                        str(root / "out"),
                        "--now",
                        REF_NOW.isoformat(),
                    ]
                )
                self.assertEqual(rc, 1)
                verdict = json.loads((root / "out/release-cert-verdict.json").read_text(encoding="utf-8"))
                self.assertEqual(verdict["gates"]["gate_9_perf_baseline"]["status"], "FAIL")
                self.assertTrue(
                    any("MALFORMED_PERF_VERDICT" in r for r in verdict["failure_reasons"])
                )


if __name__ == "__main__":
    unittest.main()
