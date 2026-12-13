#!/usr/bin/env python3

import base64
from pathlib import Path
import tempfile
import unittest

if __package__:
    from . import publish_daily_report as report
else:
    import publish_daily_report as report


ROOT = Path(__file__).resolve().parents[1]
FUNCTIONAL_WORKFLOWS = (
    "rustfs-fault-tolerance-test.yml",
    "rustfs-fault-tolerance-matrix.yml",
    "rustfs-heal-test.yml",
    "rustfs-kms-test.yml",
    "rustfs-pool-expand-test.yml",
    "rustfs-replication-test.yml",
    "rustfs-s3-compat-test.yml",
    "rustfs-scanner-all-in-one.yml",
    "rustfs-security-test.yml",
    "rustfs-storage-test.yml",
    "rustfs-table-test.yml",
    "rustfs-tier-test.yml",
    "rustfs-upgrade-test.yml",
    "rustfs-scanner-perf-gate.yml",
    "rustfs-scanner-soak.yml",
    "rustfs-validation-cases.yml",
    "rustfs-validation-heal-sweep.yml",
    "rustfs-validation-sweep.yml",
)


class DailyReportTest(unittest.TestCase):
    def test_report_date_accepts_utc_day_or_timestamp(self):
        self.assertEqual("2026-12-11", report._date_from_environment("2026-12-11"))
        self.assertEqual(
            "2026-12-10",
            report._date_from_environment("2026-12-11T00:30:00+08:00"),
        )

    def test_merge_keeps_other_content_and_replaces_same_attempt(self):
        identity = "suite=storage run=42 attempt=1"
        section = f"<!-- daily-report-section {identity} -->\n## storage\n<!-- /daily-report-section -->"
        existing = "# Existing report\n\nmanual note\n"
        first = report.merge_daily_report(
            existing, category="ft", date="2026-12-11",
            identity=identity, section=section,
        )
        self.assertIn("manual note", first)
        self.assertIn(section, first)

        updated_section = section.replace("## storage", "## storage updated")
        updated = report.merge_daily_report(
            first, category="ft", date="2026-12-11",
            identity=identity, section=updated_section,
        )
        self.assertIn("manual note", updated)
        self.assertIn("## storage updated", updated)
        self.assertNotIn("## storage\n", updated)

        other = report.merge_daily_report(
            updated, category="ft", date="2026-12-11",
            identity="suite=table run=43 attempt=1",
            section="<!-- daily-report-section suite=table run=43 attempt=1 -->\n## table\n<!-- /daily-report-section -->",
        )
        self.assertIn("## storage updated", other)
        self.assertIn("## table", other)

    def test_case_table_reports_failures_skips_and_missing_rows(self):
        text = (
            "| Case | Name | Status |\n| --- | --- | --- |\n"
            "| T-1 | normal | PASS |\n"
            "| T-2 | failed | FAIL |\n"
            "| T-3 | skipped | SKIPPED |\n"
        )
        status, counts, rows = report.summarize_statuses(text)
        self.assertEqual("FAIL", status)
        self.assertEqual({"PASS": 1, "FAIL": 1, "SKIPPED": 1}, counts)
        self.assertEqual(3, rows)

        incomplete, incomplete_counts, _ = report.summarize_statuses(
            "- PASS: 2\n- NOT_RUN: 1\n"
        )
        self.assertEqual("INCOMPLETE", incomplete)
        self.assertEqual({"PASS": 2, "NOT_RUN": 1}, incomplete_counts)

        unknown, unknown_counts, unknown_rows = report.summarize_statuses(
            "| Case | Status |\n| --- | --- |\n| T-4 | AMBIGUOUS |\n"
        )
        self.assertEqual("INCOMPLETE", unknown)
        self.assertEqual({"UNKNOWN": 1}, unknown_counts)
        self.assertEqual(1, unknown_rows)

    def test_summary_table_is_not_mistaken_for_case_rows(self):
        text = (
            "### Summary\n"
            "| Case outcome | Cases |\n| --- | ---: |\n"
            "| Passed | 2 |\n| Failed | 1 |\n| Total | 3 |\n"
        )
        status, counts, rows = report.summarize_statuses(text)
        self.assertEqual("FAIL", status)
        self.assertEqual({"PASS": 2, "FAIL": 1}, counts)
        self.assertEqual(3, rows)

    def test_missing_report_never_appears_successful(self):
        status, _, _ = report.summarize_statuses("", missing_report=True, suite_outcome="success")
        self.assertEqual("INCOMPLETE", status)
        _, section = report.render_section(
            category="ft", date="2026-12-11", suite="storage", run_id="11", attempt="1",
            report_text="test runner returned success without case output",
            server_url="https://github.com", repository="rustfs/auto-testing",
            commit="a" * 40, trigger="workflow_dispatch", suite_outcome="success",
        )
        self.assertIn("## Storage - INCOMPLETE", section)

    def test_product_summary_counts_preserve_failure_and_skips(self):
        status, counts, _ = report.summarize_statuses(
            "- Product result: 3 passed, 1 failed, 2 skipped\n"
        )
        self.assertEqual("FAIL", status)
        self.assertEqual({"PASS": 3, "FAIL": 1, "SKIPPED": 2}, counts)

    def test_untrusted_report_content_is_redacted_and_escaped(self):
        token = "ghp_" + "a" * 36
        text = (
            "credential=provided-secret\n"
            f"token={token}\n"
            "Authorization: Bearer abc123\n"
            "<script>alert(1)</script>\n"
            "[unsafe](javascript:alert(1))\n"
            "[entity unsafe](javascript&#58;alert(1))\n"
            "[named unsafe](javascript&colon;alert(1))\n"
            "database=postgres://user:password@db.example.internal/name\n"
            "password mismatch during verification\n"
            "status=short\n"
            "| case | detail |\n| --- | --- |\n| pipes | literal &#124; separator |\n"
        )
        sanitized = report.redact_report(text, ["x", "short", "provided-secret"])
        self.assertNotIn("provided-secret", sanitized)
        self.assertNotIn(token, sanitized)
        self.assertNotIn("abc123", sanitized)
        self.assertIn("&lt;script&gt;", sanitized)
        self.assertNotIn("javascript:", sanitized)
        self.assertIn("#blocked-link", sanitized)
        self.assertNotIn("user:password@", sanitized)
        self.assertIn("password mismatch", sanitized)
        self.assertIn("status=short", sanitized)
        self.assertIn("literal &#124; separator", sanitized)
        self.assertNotIn("&amp;#124;", sanitized)

    def test_payload_targets_category_and_base64_encodes_content(self):
        payload = report.build_upload_payload(
            "2026-12-11", "ft", "storage", "case report", sha="blob-sha"
        )
        self.assertEqual("reports/ft/2026-12-11.md", payload["path"])
        self.assertEqual("blob-sha", payload["sha"])
        self.assertEqual("case report", base64.b64decode(payload["content"]).decode())
        self.assertEqual("report(ft/storage): 2026-12-11", payload["message"])

    def test_functional_and_performance_workflows_use_daily_paths(self):
        workflows = ROOT / ".github" / "workflows"
        for name in FUNCTIONAL_WORKFLOWS:
            with self.subTest(workflow=name):
                text = (workflows / name).read_text(encoding="utf-8")
                self.assertIn("name: Publish daily functional report", text)
                self.assertIn("if: ${{ always() }}", text)
                self.assertIn("continue-on-error: true", text)
                self.assertIn("publish_daily_report.py --category ft", text)
                self.assertNotIn("repos/rustfs/dashboard/contents", text)
        performance = (workflows / "rustfs-performance-test.yml").read_text(encoding="utf-8")
        self.assertIn("name: Publish daily performance report", performance)
        self.assertIn("publish_daily_report.py --category pf", performance)
        self.assertIn("name: Upload benchmark report (reports/YYYY-MM-DD.md)", performance)
        self.assertIn("reports/${REPORT_DATE}.md", performance)
        self.assertIn("continue-on-error: true", performance)
        self.assertIn('if [ -z "${GH_TOKEN:-}" ]; then', performance)
        self.assertNotIn("repos/rustfs/dashboard/contents", performance)
        scanner_soak = (workflows / "rustfs-scanner-soak.yml").read_text(encoding="utf-8")
        self.assertIn("SUITE: ${{ steps.mode.outputs.suite_id || 'scanner-soak' }}", scanner_soak)

    def test_publish_retries_conflict_and_reconciles_concurrent_section(self):
        competitor = (
            "# RustFS functional test reports (2026-12-11)\n\n"
            "<!-- daily-report-section suite=table run=10 attempt=1 -->\n"
            "## Table - PASS\n<!-- /daily-report-section -->\n"
        )
        calls = []

        def fake_api(method, path, token, payload=None):
            calls.append((method, path, payload))
            if method == "GET":
                if sum(call[0] == "GET" for call in calls) == 1:
                    return {}
                return {
                    "sha": "latest-sha",
                    "encoding": "base64",
                    "content": base64.b64encode(competitor.encode()).decode(),
                }
            if sum(call[0] == "PUT" for call in calls) == 1:
                raise report.GitHubAPIError(409, "conflict")
            return {"content": {"sha": "saved"}}

        with tempfile.TemporaryDirectory() as tempdir:
            report_file = Path(tempdir) / "report.md"
            report_file.write_text(
                "| Case | Status |\n| --- | --- |\n| FT-1 | PASS |\n",
                encoding="utf-8",
            )
            result = report.publish_report(
                category="ft", suite="storage", report_file=report_file,
                date="2026-12-11", run_id="11", attempt="1",
                server_url="https://github.com", repository="rustfs/auto-testing",
                commit="a" * 40, trigger="workflow_dispatch", suite_outcome="success",
                token="private-token", api_call=fake_api, sleep=lambda _: None,
            )

        self.assertEqual("reports/ft/2026-12-11.md", result)
        self.assertEqual(2, sum(method == "PUT" for method, _, _ in calls))
        final_payload = next(payload for method, _, payload in reversed(calls) if method == "PUT")
        final_content = base64.b64decode(final_payload["content"]).decode()
        self.assertIn("## Table - PASS", final_content)
        self.assertIn("## Storage - PASS", final_content)
        self.assertEqual("latest-sha", final_payload["sha"])

    def test_rendered_summary_uses_a_status_table(self):
        _, section = report.render_section(
            category="ft", date="2026-12-11", suite="storage", run_id="11", attempt="1",
            report_text=(
                "| Case | Status |\n| --- | --- |\n"
                "| FT-1 | PASS |\n| FT-2 | FAIL |\n| FT-3 | UNKNOWN |\n"
            ),
            server_url="https://github.com", repository="rustfs/auto-testing",
            commit="a" * 40, trigger="workflow_dispatch", suite_outcome="failure",
        )
        self.assertIn("### Summary", section)
        self.assertIn("| Case outcome | Cases |", section)
        self.assertIn("| Passed | 1 |", section)
        self.assertIn("| Failed | 1 |", section)
        self.assertIn("| Unknown | 1 |", section)
        self.assertIn("| Total | 3 |", section)
        self.assertNotIn("Case results (3 rows)", section)

    def test_publish_same_run_attempt_is_idempotent(self):
        run_args = {
            "category": "ft",
            "suite": "storage",
            "date": "2026-12-11",
            "run_id": "11",
            "attempt": "1",
            "server_url": "https://github.com",
            "repository": "rustfs/auto-testing",
            "commit": "a" * 40,
            "trigger": "workflow_dispatch",
            "suite_outcome": "success",
            "token": "private-token",
        }
        source = "| Case | Status |\n| --- | --- |\n| FT-1 | PASS |\n"
        identity, section = report.render_section(
            category=run_args["category"], date=run_args["date"], suite=run_args["suite"],
            run_id=run_args["run_id"], attempt=run_args["attempt"], report_text=source,
            server_url=run_args["server_url"], repository=run_args["repository"],
            commit=run_args["commit"], trigger=run_args["trigger"],
            suite_outcome=run_args["suite_outcome"],
        )
        existing = report.merge_daily_report(
            None, category="ft", date=run_args["date"], identity=identity, section=section,
        )
        calls = []

        def fake_api(method, path, token, payload=None):
            calls.append(method)
            return {
                "sha": "existing-sha",
                "encoding": "base64",
                "content": base64.b64encode(existing.encode()).decode(),
            }

        with tempfile.TemporaryDirectory() as tempdir:
            report_file = Path(tempdir) / "report.md"
            report_file.write_text(source, encoding="utf-8")
            result = report.publish_report(
                **run_args, report_file=report_file, api_call=fake_api, sleep=lambda _: None,
            )
        self.assertEqual("reports/ft/2026-12-11.md (unchanged)", result)
        self.assertEqual(["GET"], calls)


if __name__ == "__main__":
    unittest.main()
