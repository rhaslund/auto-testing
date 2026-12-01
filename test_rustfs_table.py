#!/usr/bin/env python3
"""Check that table-suite privileged commands are decided on the remote host."""

from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import json
import os
import subprocess
import tempfile
import threading
import unittest

from scripts.prepare_table_smoke import prepare, validate


ROOT = Path(__file__).resolve().parent


class TableRemotePrivilegeTests(unittest.TestCase):
    def test_rest_signer_uses_the_suite_credentials_and_region(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                auth = self.headers.get("Authorization", "")
                matches = "Credential=table-fixture/" in auth and "/ap-south-1/s3/aws4_request" in auth
                self.send_response(204 if matches else 403)
                self.end_headers()

            def log_message(self, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                script = f'''source "{ROOT / 'rustfs-table-test.sh'}"
unset RUSTFS_ACCESS_KEY RUSTFS_SECRET_KEY RUSTFS_REGION
ACCESS_KEY=table-fixture SECRET_KEY=fixture-secret REGION=ap-south-1
API_ENDPOINT=http://127.0.0.1:{server.server_port}
signed_rest GET /iceberg/v1/config
'''
                result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=10,
                                        env={**os.environ, "no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1"})
            finally:
                server.shutdown()
                thread.join()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "204")

    def test_dry_run_performs_no_remote_or_bucket_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root / "calls"
            for name in ("aws", "ssh"):
                binary = root / name
                binary.write_text('#!/bin/sh\necho called >> "$TABLE_CALL_LOG"\nexit 1\n')
                binary.chmod(0o755)
            result = subprocess.run(["bash", str(ROOT / "rustfs-table-test.sh"), "--dry-run"], capture_output=True,
                                    env={**os.environ, "PATH": tmp + os.pathsep + os.environ["PATH"], "TABLE_CALL_LOG": str(log)})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(log.exists())

    def test_package_download_uses_data_backed_staging_path(self):
        script = (ROOT / "rustfs-table-test.sh").read_text()
        self.assertIn('pkg_dir="/data/rustfs1"', script)
        self.assertIn('pkg_tmp="\\${pkg_dir}/.rustfs-table-${RUN_ID}.deb"', script)
        self.assertIn("--retry-all-errors", script)

    def test_generated_config_does_not_escape_quotes(self):
        script = (
            f'source "{ROOT / "rustfs-table-test.sh"}"; '
            'ACCESS_KEY=test-access; SECRET_KEY=test-secret; '
            'rustfs_table_config'
        )
        result = subprocess.run(
            ["bash", "-c", script], capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('RUSTFS_ADDRESS=":9000"', result.stdout)
        self.assertIn(
            'RUSTFS_VOLUMES="http://rustfs-node{1...4}:9000/data/rustfs{1...4}/mnmd"',
            result.stdout,
        )
        self.assertNotIn('\\"', result.stdout)

    def test_remote_root_checks_uid_after_ssh(self):
        script = (
            f'source "{ROOT / "rustfs-table-test.sh"}"; '
            'ssh() { printf "%s" "$*"; }; '
            'remote_root vm000 </dev/null'
        )
        result = subprocess.run(
            ["bash", "-c", script], capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('if [ "$(id -u)" -eq 0 ]', result.stdout)
        self.assertIn("sudo -n bash -s", result.stdout)


class TableSmokePreparationTests(unittest.TestCase):
    def test_complete_product_tree_is_staged_and_bound_to_its_sha(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            tree = source / "scripts/table-catalog"
            tree.mkdir(parents=True)
            (tree / "pyiceberg_smoke.py").write_text("import engine_compatibility\nimport failure_coverage\n")
            (tree / "engine_compatibility.py").write_text("VALUE = 1\n")
            (tree / "failure_coverage.py").write_text("VALUE = 2\n")
            (tree / "README.md").write_text("Supporting source documentation\n")
            for command in (["init", "-q"], ["add", "."],
                            ["-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture"]):
                subprocess.run(["git", "-C", str(source), *command], check=True, capture_output=True)
            sha = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
            destination = root / "staged"
            entry = prepare(source, destination, sha)
            self.assertEqual(len(validate(entry)), 3)
            self.assertTrue((destination / "README.md").is_file())
            manifest = json.loads((destination / "source-manifest.json").read_text())
            self.assertEqual(manifest["source_sha"], sha)
            self.assertEqual(len(manifest["files"]), 4)
            with self.assertRaises(ValueError):
                prepare(source, root / "wrong", "f" * 40)
            self.assertFalse((root / "wrong").exists())
            (tree / "engine_compatibility.py").write_text("VALUE = 99\n")
            with self.assertRaisesRegex(ValueError, "uncommitted"):
                prepare(source, root / "dirty", sha)
            self.assertFalse((root / "dirty").exists())

    def test_missing_module_fails_before_venv_or_s3_actions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = root / "pyiceberg_smoke.py"
            entry.write_text("import engine_compatibility\n")
            command = f'''source "{ROOT / 'rustfs-table-test.sh'}"
SMOKE_SCRIPT="$SMOKE_FIXTURE"
python3() {{
  if [ "${{1:-}}" = -m ]; then echo "unexpected-venv"; return 99; fi
  command python3 "$@"
}}
test_tbl101
'''
            result = subprocess.run(["bash", "-c", command], capture_output=True, text=True,
                                    env={**os.environ, "SMOKE_FIXTURE": str(entry)}, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("[HARNESS-ERROR]", result.stderr)
            self.assertIn("engine_compatibility.py", result.stderr)
            self.assertNotIn("unexpected-venv", result.stdout)

    def test_tbl102_tbl105_tbl106_reject_5xx_and_tbl105_sends_valid_commit(self):
        # TBL-102: 500 on missing bucket must fail
        tbl102_500 = subprocess.run(
            ["bash", "-c", f'''source "{ROOT / 'rustfs-table-test.sh'}"
aws_run() {{ AWS_CODE=0; AWS_OUT=''; }}
signed_rest() {{
  if [[ "$2" == *"-does-not-exist" ]]; then printf '500\\nInternalError'; else printf '200\\n{{}}'; fi
}}
test_tbl102
'''], capture_output=True, text=True, timeout=10)
        self.assertNotEqual(tbl102_500.returncode, 0)

        # TBL-105: sends valid commit first (200), then rejects 500 on bogus token, accepts 409
        for conflict_code, loaded, expect_ok in (("500", "m2", False), ("400", "m2", False), ("409", "m", False), ("409", "m2", True)):
            with self.subTest(conflict_code=conflict_code, loaded=loaded), tempfile.TemporaryDirectory() as td:
                calls = Path(td) / "calls"
                res = subprocess.run(
                    ["bash", "-c", f'''source "{ROOT / 'rustfs-table-test.sh'}"
signed_rest() {{
  printf '%s %s %s\\n' "$1" "$2" "${{3:-}}" >> "{calls}"
  if [[ "$2" == */namespaces ]]; then printf '200\\n{{}}'
  elif [[ "$2" == */tables ]]; then printf '200\\n{{"metadata-location":"s3://b/m.json","version-token":"tok1","metadata":{{"table-uuid":"u-1"}}}}'
  elif [[ "$1" == POST && "$2" == */tables/cas ]]; then
    if [[ "${{3:-}}" == *"bogus-token-000"* ]]; then printf '{conflict_code}\\n{{"error":{{"type":"CommitFailedException"}}}}'
    else printf '200\\n{{"metadata-location":"s3://b/m2.json"}}'; fi
  elif [[ "$1" == GET && "$2" == */tables/cas ]]; then printf '200\\n{{"metadata-location":"s3://b/{loaded}.json"}}'
  else printf '204\\n'; fi
}}
test_tbl105
'''], capture_output=True, text=True, timeout=10)
                if expect_ok:
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                else:
                    self.assertNotEqual(res.returncode, 0)
                post_commits = [line for line in calls.read_text().splitlines() if line.startswith("POST ") and "/tables/cas " in line]
                self.assertEqual(len(post_commits), 2)
                valid = json.loads(post_commits[0].split(" ", 2)[2])
                wrong = json.loads(post_commits[1].split(" ", 2)[2])
                self.assertEqual(valid["requirements"], [{"type": "assert-table-uuid", "uuid": "u-1"}])
                self.assertEqual(valid["expected-version-token"], "tok1")
                self.assertEqual(wrong["identifier"], valid["identifier"])
                self.assertEqual(wrong["expected-version-token"], "bogus-token-000")
                self.assertEqual(wrong["expected-metadata-location"], "s3://b/m2.json")
                self.assertEqual(wrong["new-metadata-location"], "s3://b/m.json")

        # TBL-106: 500 on unauthenticated config must fail
        tbl106_500 = subprocess.run(
            ["bash", "-c", f'''source "{ROOT / 'rustfs-table-test.sh'}"
signed_rest() {{ printf '200\\n{{"overrides":{{}}}}'; }}
curl() {{ printf '500'; }}
test_tbl106
'''], capture_output=True, text=True, timeout=10)
        self.assertNotEqual(tbl106_500.returncode, 0)


if __name__ == "__main__":
    unittest.main()
