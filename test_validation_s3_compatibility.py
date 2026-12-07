#!/usr/bin/env python3

import json
import os
import re
from pathlib import Path
import subprocess
import tempfile
import unittest

from scripts.validation_topology import profile_for


ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "rustfs-s3-compat-test.sh"


class S3CompatibilityCatalogTests(unittest.TestCase):
    def test_setup_failure_writes_terminal_evidence_and_attempts_cleanup(self) -> None:
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        case = "s3.compatibility.s3c-804"
        for teardown_exit, cleanup in ((0, "PASS"), (1, "FAIL")):
            with self.subTest(cleanup=cleanup), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                rc = root / "rc"
                rc.write_text("#!/bin/sh\nexit 0\n")
                rc.chmod(0o755)
                manifest = root / "candidate.json"
                manifest.write_text(json.dumps({
                    "package_url": "http://fixture.invalid/pkg.deb",
                    "package_sha256": "a" * 64,
                    "source_sha": "b" * 40,
                }))
                artifacts = root / "artifacts"
                shell = """
                    source "$1"
                    shift
                    need_cmd() { :; }
                    env_setup() { echo "fixture package installation failure" >&2; return 2; }
                    env_teardown() { echo "$1" > "$TEST_DIR/cleanup"; return "$TEARDOWN_EXIT"; }
                    main "$@"
                """
                env = {
                    **os.environ,
                    "PATH": str(root) + os.pathsep + os.environ["PATH"],
                    "TEST_DIR": str(root),
                    "TEARDOWN_EXIT": str(teardown_exit),
                }
                result = subprocess.run(
                    ["bash", "-c", shell, "_", str(SCRIPT), "-y",
                     "--validation-case", case, "--validation-artifacts-dir", str(artifacts),
                     "--candidate-manifest", str(manifest), "--testing-commit", head],
                    env=env, text=True, capture_output=True,
                )
                self.assertNotEqual(result.returncode, 0)
                receipt = json.loads((artifacts / "cases" / (case + ".json")).read_text())
                self.assertEqual(receipt["verdict"], "INFRA_ERROR", result.stderr)
                self.assertEqual(receipt["cleanup_status"], cleanup)
                self.assertEqual(receipt["provenance"]["source_commit"], "b" * 40)
                self.assertIsNone(receipt["provenance"]["binary_sha256"])
                self.assertEqual((root / "cleanup").read_text().strip(), "single-single")
                self.assertIn("fixture package installation failure", (artifacts / receipt["evidence"][0]).read_text())

    def test_package_lock_retry_distinguishes_contention_from_package_errors(self) -> None:
        shell = """
            source "$1"
            mock_dpkg() {
                echo call >> "$ATTEMPTS"
                if [[ "$FAILURE" = transient && $(wc -l < "$ATTEMPTS") -gt 1 ]]; then return 0; fi
                if [[ "$FAILURE" = package ]]; then echo 'dpkg: error: archive is invalid' >&2
                else echo 'dpkg: error: dpkg frontend lock was locked by another process' >&2; fi
                return 2
            }
            retry_dpkg_lock "$2" mock_dpkg
        """
        for failure, wait, status, calls in (("transient", 5, 0, 2), ("package", 5, 2, 1), ("timeout", 0, 2, 1)):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                attempts = Path(directory) / "attempts"
                attempts.touch()
                result = subprocess.run(
                    ["bash", "-c", shell, "_", str(SCRIPT), str(wait)],
                    env={**os.environ, "ATTEMPTS": str(attempts), "FAILURE": failure},
                    text=True, capture_output=True,
                )
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertEqual(len(attempts.read_text().splitlines()), calls)

    def test_private_webhook_origin_requires_explicit_operator_configuration(self) -> None:
        origin = "http://fixture.local:18686"
        env = {**os.environ, "RUSTFS_NOTIFY_WEBHOOK_ENDPOINT": origin + "/notify"}
        env.pop("RUSTFS_OUTBOUND_ALLOW_ORIGINS", None)
        command = ["bash", "-c", 'source "$1"; rustfs_config_body /data/fixture', "_", str(SCRIPT)]
        for allowed in ("", origin):
            with self.subTest(allowed=bool(allowed)):
                configured = {**env, "RUSTFS_OUTBOUND_ALLOW_ORIGINS": allowed} if allowed else env
                result = subprocess.run(command, env=configured, text=True, capture_output=True, check=True)
                actual = [line for line in result.stdout.splitlines() if line.startswith("RUSTFS_OUTBOUND_ALLOW_ORIGINS=")]
                self.assertEqual(actual, ["RUSTFS_OUTBOUND_ALLOW_ORIGINS=" + origin] if allowed else [])

    def test_every_existing_compatibility_case_is_catalogued_and_reusable(self) -> None:
        source = SCRIPT.read_text(encoding="utf-8")
        source_cases = dict(
            re.findall(r'run_test\s+([A-Z0-9-]+)\s+"([^"]+)"', source)
        )
        catalog = json.loads((ROOT / "validation-cases.json").read_text(encoding="utf-8"))
        local = next(
            module for module in catalog["local_modules"]
            if module["id"] == "s3-compatibility-suite"
        )
        cases = {case["id"]: case for case in local["cases"]}
        self.assertEqual(set(cases), {
            f"s3.compatibility.{case_id.lower()}" for case_id in source_cases
        })
        for case_id, case in cases.items():
            source_id = case_id.rsplit(".", 1)[-1].upper()
            self.assertEqual(profile_for(case_id), case["probes"]["topology"])
            self.assertEqual([source_id], case["reuse_candidates"]["case_ids"])
            self.assertEqual("configured-endpoint", case["probes"]["executionMode"])
            self.assertEqual("rustfs-s3-compat-test.sh", case["probes"]["runner"])

    def test_conditional_write_and_bucket_config_delete_dispatch_separately(self) -> None:
        shell = """
            source "$1"
            run_test() {
                case "$1" in S3C-1408|S3C-1420) printf '%s %s %s\\n' "$@";; esac
                return 0
            }
            run_all_tests
            run_s3_regression_cases
            s3_compat_regression_case() { printf 'wire regression %s\\n' "$1"; }
            s3_signed_curl() { printf 000; }
            test_s3c1408
        """
        result = subprocess.run(
            ["bash", "-c", shell, "_", str(SCRIPT)],
            text=True, capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "S3C-1420 BucketConfigurationDelete test_s3c1420",
            "S3C-1408 ConditionalIfMatchOnDeleteMarker test_s3c1408",
            "wire regression S3C-1408",
        ])

    def test_duplicate_case_registration_fails_before_topology_setup(self) -> None:
        shell = """
            source "$1"
            if [ -n "$2" ]; then S3_COMPAT_REGRESSION_ENTRIES+=("$2"); fi
            need_cmd() { :; }
            env_setup() { echo 'setup reached'; exit 0; }
            if main --dry-run --topology single-single --cases S3C-1409; then exit 0; else exit "$?"; fi
        """
        for entry, error in (
            ("", ""),
            ("S3C-1408:UnsupportedBucketConfigDelete:test_s3c1408", "duplicate S3 case ID: S3C-1408"),
            ("S3C-1499:OtherRegression:test_s3c1420", "duplicate S3 case handler: test_s3c1420"),
        ):
            with self.subTest(entry=entry):
                result = subprocess.run(
                    ["bash", "-c", shell, "_", str(SCRIPT), entry],
                    text=True, capture_output=True,
                )
                if error:
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn(error, result.stderr)
                    self.assertNotIn("setup reached", result.stdout)
                else:
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn("setup reached", result.stdout)

    def test_validation_dispatch_accepts_compatibility_case_prefix(self) -> None:
        dispatcher = (ROOT / "scripts/run_validation_case.sh").read_text(encoding="utf-8")
        self.assertIn("s3.compatibility.*", dispatcher)
        self.assertIn("s3.compatibility.*", SCRIPT.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
