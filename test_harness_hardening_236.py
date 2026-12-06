#!/usr/bin/env python3
"""Regression tests for harness hardening fixes in issue #236."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


def _extract_bash_function(script_path: Path, fn_name: str) -> str:
    lines = script_path.read_text(encoding="utf-8").splitlines()
    start = None
    for idx, line in enumerate(lines):
        if line.startswith(f"{fn_name}() {{"):
            start = idx
            break
    if start is None:
        raise AssertionError(f"function {fn_name} not found in {script_path.name}")
    out = []
    for line in lines[start:]:
        out.append(line)
        if line == "}":
            break
    return "\n".join(out) + "\n"


class HarnessHardening236Tests(unittest.TestCase):
    def test_aud103_retries_partial_audit_window_and_catches_duplicates(self):
        fn_src = _extract_bash_function(ROOT / "rustfs-tier-test.sh", "test_aud103")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Scenario 1: first jq check sees a partial JSON line; second check sees complete record -> PASS
            # Scenario 2: duplicate record appears after settle -> FAIL
            for scenario, expect_ok in (("partial-then-valid", True), ("duplicate-after-settle", False)):
                with self.subTest(scenario=scenario):
                    audit_file = tmp_path / f"audit-{scenario}.jsonl"
                    audit_file.write_text("", encoding="utf-8")
                    counter_file = tmp_path / f"jq-calls-{scenario}"
                    counter_file.write_text("0", encoding="utf-8")
                    harness = f"""
set -euo pipefail
TEST_TMP="{tmp_path}"
AUDIT_EVENTS="{audit_file}"
ENDPOINT="http://127.0.0.1:9000"
API_REQUEST_TIMEOUT=5
AUD103_SETTLE_TIMEOUT=4
AUD103_SETTLE_INTERVAL=1
SCENARIO="{scenario}"
COUNTER_FILE="{counter_file}"

new_bucket() {{ :; }}
rm_bucket() {{ :; }}
events_reset() {{ : > "${{AUDIT_EVENTS}}"; }}
aws_run() {{ AWS_CODE=0; AWS_OUT=''; }}
assert_aws_fails() {{ return 0; }}
assert_aws_ok() {{ return 0; }}
audit_grep() {{ echo '{{"api":{{"status_code":404}}}}'; }}
wait_audit() {{
  if [ "$2" = "req-236" ]; then
    if [ "${{SCENARIO}}" = "partial-then-valid" ]; then
      printf '{{"requestID":"req-236","api":' > "${{AUDIT_EVENTS}}"
    else
      printf '{{"requestID":"req-236","api":{{"name":"s3:GetObject","status_code":403}},"requestPath":"/aud103-b1/private%%20key%%2B"}}\\n' > "${{AUDIT_EVENTS}}"
    fi
  fi
  return 0
}}
curl() {{
  local hdr="" prev="" arg=""
  for arg in "$@"; do
    if [ "$prev" = -D ]; then hdr="$arg"; fi
    prev="$arg"
  done
  printf 'HTTP/1.1 403 Forbidden\\r\\nx-amz-request-id: req-236\\r\\n\\r\\n' > "$hdr"
  printf '403'
}}
jq() {{
  local n
  n=$(cat "${{COUNTER_FILE}}")
  n=$((n + 1))
  printf '%s' "$n" > "${{COUNTER_FILE}}"
  if [ "${{SCENARIO}}" = "partial-then-valid" ] && [ "$n" -eq 2 ]; then
    printf '{{"requestID":"req-236","api":{{"name":"s3:GetObject","status_code":403}},"requestPath":"/aud103-b1/private%%20key%%2B"}}\\n' > "${{AUDIT_EVENTS}}"
  elif [ "${{SCENARIO}}" = "duplicate-after-settle" ] && [ "$n" -eq 2 ]; then
    printf '{{"requestID":"req-236","api":{{"name":"s3:GetObject","status_code":403}},"requestPath":"/aud103-b1/private%%20key%%2B"}}\\n' >> "${{AUDIT_EVENTS}}"
  fi
  command jq "$@"
}}
{fn_src}
test_aud103
"""
                    res = subprocess.run(
                        ["bash", "-c", harness],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(res.returncode == 0, expect_ok, res.stdout + res.stderr)

    def test_heal_wait_s3_ready_retries_past_503_and_fails_on_timeout(self):
        fn_src = _extract_bash_function(ROOT / "rustfs_heal_test.sh", "wait_s3_ready")
        with tempfile.TemporaryDirectory() as tmp:
            for mode, expect_ok in (("recover-on-3rd", True), ("always-503", False)):
                with self.subTest(mode=mode):
                    counter = Path(tmp) / f"cnt-{mode}"
                    counter.write_text("0", encoding="utf-8")
                    harness = f"""
set -euo pipefail
DRY_RUN=0
API_ENDPOINT="http://127.0.0.1:9000"
RUSTFS_WARP_READY_TIMEOUT=2
RUSTFS_WARP_READY_INTERVAL=1
COUNTER="{counter}"
MODE="{mode}"
CODE_FILE="{tmp}/code-{mode}"
log() {{ :; }}
warn() {{ :; }}
die() {{ echo "DIE: $*" >&2; exit 1; }}
admin_api() {{
  local n
  n=$(cat "${{COUNTER}}")
  n=$((n + 1))
  printf '%s' "$n" > "${{COUNTER}}"
  if [ "${{MODE}}" = "recover-on-3rd" ] && [ "$n" -ge 3 ]; then
    printf '200' > "${{CODE_FILE}}"
    printf '<ListAllMyBucketsResult/>'
  else
    printf '503' > "${{CODE_FILE}}"
    printf 'Service not ready: waiting for startup_finalization'
  fi
}}
admin_api_code() {{ cat "${{CODE_FILE}}"; }}
{fn_src}
wait_s3_ready
"""
                    res = subprocess.run(
                        ["bash", "-c", harness],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(res.returncode == 0, expect_ok, res.stdout + res.stderr)

    def test_heal_script_calls_wait_s3_ready_and_uses_240s_budgets(self):
        text = (ROOT / "rustfs_heal_test.sh").read_text(encoding="utf-8")
        self.assertIn("RUSTFS_VERIFY_POOLS_ATTEMPTS:-48", text)
        self.assertIn("RUSTFS_WARP_READY_TIMEOUT:-240", text)
        self.assertGreaterEqual(text.count("wait_s3_ready"), 3)

    def test_rc_alias_retry_in_s3_compat_storage_and_kms_suites(self):
        for rel in ("rustfs-s3-compat-test.sh", "rustfs-storage-test.sh", "rustfs-kms-test.sh"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            with self.subTest(script=rel):
                self.assertIn("RC_ALIAS_RETRIES:-24", text)
                self.assertIn("RC_ALIAS_RETRY_DELAY:-5", text)
                self.assertIn("rc alias set local", text)


if __name__ == "__main__":
    unittest.main()
