"""Unit tests for semantic-filtered S3 conformance runner (`scripts/s3_conformance_runner.py`)."""

from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts.s3_conformance_runner import (
    CATEGORY_EXCLUDED,
    CATEGORY_FAIL,
    CATEGORY_KNOWN_UNSUPPORTED,
    CATEGORY_PASS,
    CATEGORY_REGRESSION,
    DEFAULT_PROFILE_PATH,
    SUITE_CEPH,
    SUITE_MINT,
    ConformanceConfigError,
    RawCaseResult,
    classify_case,
    execute_ceph_s3_tests,
    execute_minio_mint,
    load_profile,
    main as runner_main,
    parse_junit_xml,
    parse_mint_jsonl,
    redact_secrets,
    run_conformance,
    temporary_s3tests_conf,
)


class S3ConformanceRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.profile = load_profile(DEFAULT_PROFILE_PATH)

    def test_current_ceph_package_runs_only_the_selected_modules_and_retains_the_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            suite = root / "s3tests" / "functional"
            suite.mkdir(parents=True)
            selected = [suite / name for name in ("test_s3.py", "test_headers.py")]
            for file in [*selected, suite / "test_unselected.py"]:
                file.touch()
            arguments = dict(s3_tests_dir=root, profile=self.profile, endpoint="http://127.0.0.1:9000",
                             access_key="fixture", secret_key="fixture", region="us-east-1", tls_ca_bundle=None,
                             output_dir=root, secrets=())
            case_id = "s3tests.functional.test_s3::test_bucket_list_empty"

            def pytest_result(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                self.assertEqual(cmd[-2:], [str(file) for file in selected])
                self.assertNotIn(str(root), cmd)
                junit_arg = next(arg for arg in cmd if arg.startswith("--junitxml="))
                Path(junit_arg.split("=", 1)[1]).write_text(
                    '<testsuite><testcase classname="s3tests.functional.test_s3" name="test_bucket_list_empty">'
                    '<failure message="fixture regression"/></testcase></testsuite>'
                )
                return subprocess.CompletedProcess(cmd, 1, "", "")

            with patch("scripts.s3_conformance_runner.subprocess.run", side_effect=pytest_result) as pytest:
                cases = execute_ceph_s3_tests(**arguments)
                self.assertEqual([case.case_id for case in cases], [case_id])
                self.assertEqual(classify_case(cases[0], self.profile).category, CATEGORY_REGRESSION)
                selected[1].unlink()
                with self.assertRaisesRegex(ConformanceConfigError, "test_headers.py"):
                    execute_ceph_s3_tests(**arguments)
                pytest.assert_called_once()

    def test_ceph_requires_fresh_results_from_a_completed_pytest_run(self) -> None:
        passing_xml = (
            '<testsuite><testcase classname="s3tests.functional.test_s3" '
            'name="test_bucket_list_empty"/></testsuite>'
        )
        failing_xml = (
            '<testsuite><testcase classname="s3tests.functional.test_s3" '
            'name="test_bucket_list_empty"><failure message="boom"/></testcase></testsuite>'
        )
        scenarios = (
            ("stale report", 0, None, "did not produce JUnit"),
            ("interrupted report", 2, passing_xml, "pytest exited with status 2"),
            ("inconsistent test failure", 1, passing_xml, "no failure or error results"),
            ("inconsistent zero exit with failure", 0, failing_xml, "exited with status 0 despite reporting failure or error results"),
            ("successful execution", 0, passing_xml, None),
        )
        for name, status, result_xml, error in scenarios:
            with self.subTest(scenario=name), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                suite = root / "s3tests" / "functional"
                suite.mkdir(parents=True)
                for module in ("test_s3.py", "test_headers.py"):
                    (suite / module).touch()

                output = root / "out"
                output.mkdir()
                junit_report = output / "ceph-s3-tests-junit.xml"
                junit_report.write_text(passing_xml, encoding="utf-8")

                def pytest_result(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                    if result_xml is not None:
                        junit_arg = next(arg for arg in cmd if arg.startswith("--junitxml="))
                        Path(junit_arg.split("=", 1)[1]).write_text(result_xml, encoding="utf-8")
                    return subprocess.CompletedProcess(cmd, status, "", "")

                with patch("scripts.s3_conformance_runner.subprocess.run", side_effect=pytest_result):
                    options = dict(mode=SUITE_CEPH, profile_path=DEFAULT_PROFILE_PATH,
                                   s3_tests_dir=root, output_dir=output)
                    if error:
                        with self.assertRaisesRegex(ConformanceConfigError, error):
                            run_conformance(**options)
                    else:
                        exit_code, summary = run_conformance(**options)
                        self.assertEqual(exit_code, 0)
                        self.assertEqual(summary["counts"][CATEGORY_PASS], 1)
                self.assertIn(
                    f"exit_code={status}", (output / "ceph-s3-tests-execution.log").read_text(encoding="utf-8")
                )

    def test_profile_excludes_ceph_rgw_proprietary_markers_and_patterns(self) -> None:
        vendor_cases = [
            RawCaseResult(
                suite=SUITE_CEPH,
                case_id="s3tests_boto3.functional.test_s3::test_rgw_multisite_sync",
                raw_status="fail",
                markers=("ceph",),
            ),
            RawCaseResult(
                suite=SUITE_CEPH,
                case_id="s3tests_boto3.functional.test_s3::test_keystone_swift_auth",
                raw_status="error",
                markers=("keystone", "swift"),
            ),
            RawCaseResult(
                suite=SUITE_CEPH,
                case_id="s3tests_boto3.functional.test_s3::test_tenant$bucket_acl",
                raw_status="fail",
            ),
            RawCaseResult(
                suite=SUITE_CEPH,
                case_id="s3tests_boto3.functional.test_s3::test_rgw_admin_quota",
                raw_status="fail",
            ),
            RawCaseResult(
                suite=SUITE_CEPH,
                case_id="s3tests_boto3.functional.test_s3::test_sse_kms_barbican_key",
                raw_status="fail",
            ),
        ]
        for raw in vendor_cases:
            classified = classify_case(raw, self.profile)
            self.assertEqual(
                classified.category,
                CATEGORY_EXCLUDED,
                msg=f"expected {raw.case_id} to be excluded, got {classified.category}",
            )

    def test_profile_excludes_minio_kes_and_proprietary_mint_targets(self) -> None:
        mint_vendor_cases = [
            RawCaseResult(
                suite=SUITE_MINT,
                case_id="mc::admin_info",
                raw_status="fail",
                target="mc",
            ),
            RawCaseResult(
                suite=SUITE_MINT,
                case_id="kes::create_key",
                raw_status="fail",
                target="kes",
            ),
            RawCaseResult(
                suite=SUITE_MINT,
                case_id="minio-go-kes::PutObjectEncrypted",
                raw_status="fail",
                target="minio-go-kes",
            ),
            RawCaseResult(
                suite=SUITE_MINT,
                case_id="minio-js-admin::listUsers",
                raw_status="fail",
                target="minio-js-admin",
            ),
            RawCaseResult(
                suite=SUITE_MINT,
                case_id="iam-minio::policyAttach",
                raw_status="fail",
                target="iam-minio",
            ),
            RawCaseResult(
                suite=SUITE_MINT,
                case_id="sts-ldap::AssumeRoleWithLDAPIdentity",
                raw_status="fail",
                target="sts-ldap",
            ),
            RawCaseResult(
                suite=SUITE_MINT,
                case_id="aws-sdk-go::PutObjectWithHeader_x-minio-extract",
                raw_status="fail",
                target="aws-sdk-go",
                message="server rejected x-minio-deployment-id extension",
            ),
        ]
        for raw in mint_vendor_cases:
            classified = classify_case(raw, self.profile)
            self.assertEqual(
                classified.category,
                CATEGORY_EXCLUDED,
                msg=f"expected {raw.case_id} to be excluded, got {classified.category}",
            )

    def test_standard_s3_cases_and_known_unsupported_classify_accurately(self) -> None:
        passing = classify_case(
            RawCaseResult(
                suite=SUITE_CEPH,
                case_id="s3tests_boto3.functional.test_s3::test_multipart_upload_small",
                raw_status="pass",
            ),
            self.profile,
        )
        self.assertEqual(passing.category, CATEGORY_PASS)

        known = classify_case(
            RawCaseResult(
                suite=SUITE_CEPH,
                case_id="s3tests_boto3.functional.test_s3::test_object_acl_xml_grant_email",
                raw_status="fail",
            ),
            self.profile,
        )
        self.assertEqual(known.category, CATEGORY_KNOWN_UNSUPPORTED)
        self.assertIn("BucketOwnerEnforced", known.reason)

        unexpected_fail = classify_case(
            RawCaseResult(
                suite=SUITE_MINT,
                case_id="aws-sdk-java::PutObjectConditionalIfNoneMatch",
                raw_status="fail",
                target="aws-sdk-java",
            ),
            self.profile,
        )
        self.assertEqual(unexpected_fail.category, CATEGORY_FAIL)

    def test_baseline_regression_overrides_known_unsupported_and_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline_file = root / "baseline.json"
            baseline_file.write_text(
                json.dumps(
                    {
                        "passing_baseline_cases": [
                            "s3tests_boto3.functional.test_s3::test_range_regression_guard"
                        ],
                        "known_unsupported": [
                            {
                                "id": "s3tests_boto3.functional.test_s3::test_range_regression_guard",
                                "suite": SUITE_CEPH,
                                "reason": "Attempted override should never mask a passing baseline regression.",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            junit_file = root / "junit.xml"
            junit_file.write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<testsuites>
  <testsuite name="pytest" tests="2">
    <testcase classname="s3tests_boto3.functional.test_s3" name="test_bucket_list_empty" time="0.12" />
    <testcase classname="s3tests_boto3.functional.test_s3" name="test_range_regression_guard" time="0.25">
      <failure message="AssertionError: expected 206 Partial Content">Traceback</failure>
    </testcase>
  </testsuite>
</testsuites>
""",
                encoding="utf-8",
            )
            out_dir = root / "out"
            exit_code, summary = run_conformance(
                mode=SUITE_CEPH,
                profile_path=DEFAULT_PROFILE_PATH,
                junit_xml=junit_file,
                baseline_path=baseline_file,
                output_dir=out_dir,
            )
            self.assertEqual(exit_code, 1)
            self.assertFalse(summary["gate_passed"])
            self.assertEqual(summary["counts"][CATEGORY_REGRESSION], 1)
            self.assertEqual(summary["counts"][CATEGORY_PASS], 1)

    def test_junit_parser_rejects_doctype_xml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_xml = Path(tmp) / "xxe-junit.xml"
            bad_xml.write_text(
                '<?xml version="1.0"?><!DOCTYPE testsuite [<!ENTITY e "x">]><testsuite/>',
                encoding="utf-8",
            )
            with self.assertRaises(ConformanceConfigError):
                parse_junit_xml(bad_xml)

    def test_mint_jsonl_parsing_and_green_gate_with_excluded_and_known_unsupported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jsonl = root / "mint.jsonl"
            entries = [
                {
                    "name": "aws-sdk-go: PutObject",
                    "function": "PutObject",
                    "status": "PASS",
                    "duration": 18,
                },
                {
                    "name": "kes: CreateKey",
                    "function": "CreateKey",
                    "status": "FAIL",
                    "error": "kes endpoint unsupported",
                },
                {
                    "name": "aws-sdk-ruby: PutBucketAclGrantEmail",
                    "function": "PutBucketAclGrantEmail",
                    "status": "FAIL",
                    "error": "NotImplemented",
                },
            ]
            jsonl.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")

            parsed = parse_mint_jsonl(jsonl)
            self.assertEqual(len(parsed), 3)

            out_dir = root / "out"
            exit_code, summary = run_conformance(
                mode=SUITE_MINT,
                profile_path=DEFAULT_PROFILE_PATH,
                mint_jsonl=jsonl,
                output_dir=out_dir,
            )
            self.assertEqual(exit_code, 0)
            self.assertTrue(summary["gate_passed"])
            self.assertEqual(summary["counts"][CATEGORY_PASS], 1)
            self.assertEqual(summary["counts"][CATEGORY_EXCLUDED], 1)
            self.assertEqual(summary["counts"][CATEGORY_KNOWN_UNSUPPORTED], 1)
            self.assertTrue((out_dir / "conformance-summary.json").is_file())
            self.assertTrue((out_dir / "conformance-report.md").is_file())

    def test_each_selected_suite_requires_a_passing_conformance_case(self) -> None:
        ceph_empty = '<testsuite tests="0"/>'
        ceph_skipped = (
            '<testsuite><testcase classname="s3tests.functional.test_s3" name="test_rgw_multisite_sync">'
            '<skipped/></testcase></testsuite>'
        )
        ceph_passing = (
            '<testsuite><testcase classname="s3tests.functional.test_s3" '
            'name="test_bucket_list_empty"/></testsuite>'
        )
        mint_skipped = '{"name":"kes: CreateKey","function":"CreateKey","status":"SKIPPED"}'
        mint_passing = '{"name":"aws-sdk-go: PutObject","function":"PutObject","status":"PASS"}'
        mint_unsupported = (
            '{"name":"aws-sdk-ruby: PutBucketAclGrantEmail",'
            '"function":"PutBucketAclGrantEmail","status":"SKIPPED"}'
        )

        scenarios = (
            ("empty Ceph report", SUITE_CEPH, ceph_empty, None, [SUITE_CEPH]),
            ("excluded Ceph skip", SUITE_CEPH, ceph_skipped, None, [SUITE_CEPH]),
            ("Ceph only passes", SUITE_CEPH, ceph_passing, None, []),
            ("empty Mint report", SUITE_MINT, None, "", [SUITE_MINT]),
            ("excluded Mint skip", SUITE_MINT, None, mint_skipped, [SUITE_MINT]),
            ("known unsupported Mint skip", SUITE_MINT, None, mint_unsupported, [SUITE_MINT]),
            ("Mint only passes", SUITE_MINT, None, mint_passing, []),
            ("Mint cannot cover missing Ceph", "all", ceph_empty, mint_passing, [SUITE_CEPH]),
            ("Ceph cannot cover skipped Mint", "all", ceph_passing, mint_skipped, [SUITE_MINT]),
            ("both suites pass", "all", ceph_passing, mint_passing, []),
            ("planning needs no results", "plan", None, None, []),
        )
        for name, mode, ceph, mint, missing_suites in scenarios:
            with self.subTest(scenario=name), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                junit_file = root / "ceph.xml" if ceph is not None else None
                if junit_file is not None:
                    junit_file.write_text(ceph, encoding="utf-8")
                mint_file = root / "mint.jsonl" if mint is not None else None
                if mint_file is not None:
                    mint_file.write_text(mint, encoding="utf-8")

                exit_code, summary = run_conformance(
                    mode=mode,
                    profile_path=DEFAULT_PROFILE_PATH,
                    junit_xml=junit_file,
                    mint_jsonl=mint_file,
                    output_dir=root / "out",
                )

                self.assertEqual(exit_code, 1 if missing_suites else 0)
                self.assertEqual(summary["gate_passed"], not missing_suites)
                self.assertEqual(summary["suites_without_passing_cases"], missing_suites)
                report = (root / "out" / "conformance-report.md").read_text(encoding="utf-8")
                self.assertEqual("**No passing conformance cases**" in report, bool(missing_suites))

    def test_secret_redaction_and_temporary_conf_permissions(self) -> None:
        ak = "AKIAIOSFODNN7EXAMPLE"
        sk = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

        with temporary_s3tests_conf(
            endpoint="https://127.0.0.1:9443",
            access_key=ak,
            secret_key=sk,
            region="us-east-1",
        ) as conf_path:
            self.assertTrue(conf_path.is_file())
            mode = stat.S_IMODE(os.stat(conf_path).st_mode)
            self.assertEqual(mode, 0o600)
            live_content = conf_path.read_text(encoding="utf-8")
            self.assertIn(sk, live_content)
        self.assertFalse(conf_path.exists())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            junit_file = root / "leaking.xml"
            junit_file.write_text(
                f"""<?xml version="1.0" encoding="utf-8"?>
<testsuite name="pytest" tests="1">
  <testcase classname="s3tests_boto3.functional.test_s3" name="test_presigned_url_get_put" time="0.1">
    <failure message="failed with secret_key={sk} and Authorization: AWS4-HMAC-SHA256 Credential={ak}/20261129/us-east-1/s3/aws4_request, Signature=deadbeef">
      https://{ak}:{sk}@127.0.0.1:9443/bucket
    </failure>
  </testcase>
</testsuite>
""",
                encoding="utf-8",
            )
            out_dir = root / "out"
            exit_code = runner_main(
                [
                    "--mode",
                    SUITE_CEPH,
                    "--endpoint",
                    f"https://{ak}:UrlInlineSecret99@127.0.0.1:9443",
                    "--access-key",
                    ak,
                    "--secret-key",
                    sk,
                    "--profile",
                    str(DEFAULT_PROFILE_PATH),
                    "--junit-xml",
                    str(junit_file),
                    "--output-dir",
                    str(out_dir),
                ]
            )
            self.assertEqual(exit_code, 1)
            for artifact in (
                out_dir / "conformance-summary.json",
                out_dir / "conformance-report.md",
                out_dir / "s3tests.redacted.conf",
            ):
                content = artifact.read_text(encoding="utf-8")
                self.assertNotIn(ak, content, f"access key leaked in {artifact.name}")
                self.assertNotIn(sk, content, f"secret key leaked in {artifact.name}")
                self.assertNotIn("UrlInlineSecret99", content, f"URL secret leaked in {artifact.name}")
                self.assertNotIn("deadbeef", content, f"signature leaked in {artifact.name}")

        scrubbed = redact_secrets(f"aws_secret_access_key = {sk}", [ak, sk])
        self.assertNotIn(sk, scrubbed)

    def test_mint_checks_each_runner_exit_and_uses_the_sdk_log_arguments(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            mint = root / "mint"
            out = root / "results"
            out.mkdir()
            targets = ["aws-sdk-go", "aws-sdk-java", "s3cmd", "awscli"]
            scripts = {
                "aws-sdk-go-v2": '''set -eu
[[ "$PWD" == */aws-sdk-go-v2 && $# == 2 && "$SERVER_REGION" == eu-west-1 ]]
echo "$SECRET_KEY" >"$2"
echo "$SECRET_KEY" >"$AWS_SHARED_CREDENTIALS_FILE"
echo '{"name":"aws-sdk-go-v2","function":"PutObject","status":"PASS"}' >"$1"''',
                "aws-sdk-java-v2": "exit 7",
                "s3cmd": "exit 0",
                "awscli": '''echo '{"name":"awscli","function":"GetObject","status":"PASS"}' >"$1"
exit 1''',
            }
            for name, source in scripts.items():
                script = mint / "run" / "core" / name / "run.sh"
                script.parent.mkdir(parents=True)
                script.write_text(source)
            stale = out / "mint-logs" / "s3cmd" / "log.json"
            stale.parent.mkdir(parents=True)
            stale.write_text('{"name":"s3cmd","function":"stale","status":"PASS"}')
            profile = replace(self.profile, mint_allowed_targets=targets)
            rows = execute_minio_mint(mint_dir=mint, profile=profile, endpoint="http://127.0.0.1:9000",
                                      region="eu-west-1", access_key="fixture-access", secret_key="fixture-secret",
                                      tls_ca_bundle=None, output_dir=out, secrets=["fixture-secret"])
            self.assertEqual([r.case_id for r in rows if r.raw_status == "fail"],
                             ["aws-sdk-java::run.sh", "s3cmd::run.sh", "awscli::run.sh"])
            per_target_rows = [
                r
                for target in targets
                for r in parse_mint_jsonl(out / "mint-logs" / target / "log.json", secrets=["fixture-secret"])
            ]
            self.assertEqual([(r.case_id, r.raw_status) for r in per_target_rows],
                             [(r.case_id, r.raw_status) for r in rows])
            self.assertEqual(classify_case(rows[0], profile).category, CATEGORY_PASS)
            self.assertEqual(classify_case(replace(rows[0], raw_status="fail"), profile).category, CATEGORY_REGRESSION)
            self.assertFalse(any("stale" in row.case_id for row in rows))
            self.assertFalse(any("fixture-secret" in f.read_text() for f in out.rglob("*") if f.is_file()))

    def test_execute_minio_mint_runs_only_allowed_targets_and_records_excluded_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mint_dir = root / "mint"
            invoked_marker = root / "invoked-targets.txt"

            for target in (*self.profile.mint_allowed_targets, *self.profile.mint_excluded_targets):
                t_dir = mint_dir / "run" / "core" / target
                t_dir.mkdir(parents=True, exist_ok=True)
                run_sh = t_dir / "run.sh"
                run_sh.write_text(
                    "#!/usr/bin/env bash\n"
                    "set -euo pipefail\n"
                    f"echo '{target}' >> '{invoked_marker}'\n"
                    "cat > \"${MINT_LOG_DIR}/log.json\" <<'JSON'\n"
                    f'{{"name":"{target}:PutObject","function":"PutObject","status":"PASS","duration":5}}\n'
                    "JSON\n",
                    encoding="utf-8",
                )
                run_sh.chmod(0o755)

            out_dir = root / "mint-out"
            exit_code, summary = run_conformance(
                mode=SUITE_MINT,
                profile_path=DEFAULT_PROFILE_PATH,
                endpoint="https://127.0.0.1:9000",
                access_key="mintak123",
                secret_key="mintsecret456",
                mint_dir=mint_dir,
                output_dir=out_dir,
            )
            self.assertEqual(exit_code, 0)
            invoked = invoked_marker.read_text(encoding="utf-8").splitlines()
            self.assertEqual(invoked, self.profile.mint_allowed_targets)
            for forbidden in ("mc", "kes", "minio-go-kes", "minio-js-admin", "iam-minio", "sts-ldap"):
                self.assertNotIn(forbidden, invoked)
            self.assertEqual(
                summary["counts"][CATEGORY_EXCLUDED],
                len(self.profile.mint_excluded_targets),
            )


if __name__ == "__main__":
    unittest.main()
