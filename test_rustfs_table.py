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

    def test_tbl102_and_tbl106_reject_5xx(self):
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

        # TBL-106: 500 on unauthenticated config must fail
        tbl106_500 = subprocess.run(
            ["bash", "-c", f'''source "{ROOT / 'rustfs-table-test.sh'}"
signed_rest() {{ printf '200\\n{{"overrides":{{}}}}'; }}
curl() {{ printf '500'; }}
test_tbl106
'''], capture_output=True, text=True, timeout=10)
        self.assertNotEqual(tbl106_500.returncode, 0)


    def test_tbl105_requires_one_winner_with_persisted_metadata(self):
        def success(writer, location="s3://b/m2.json"):
            return 200, {"metadata-location": location, "metadata": {"properties": {"rustfs-test-writer": writer}}}

        conflict = 409, {"error": {"type": "CommitFailedException"}}
        other_conflict = 409, {"error": {"type": "AlreadyExistsException"}}
        initial_location = "s3://b/m.json"
        scenarios = (
            ("writer a wins with a version token", success("a"), conflict, "token", 409, success("a"), ""),
            ("writer b wins without a version token", conflict, success("b"), None, 409, success("b"), ""),
            ("both commit", success("a"), success("b"), "token", 409, success("a"), "observed 2"),
            ("neither commits", conflict, conflict, "token", 409, success("a"), "observed 0"),
            ("loser has the wrong error", success("a"), other_conflict, "token", 409, success("a"), "did not return CommitFailedException"),
            ("winner returns a different property", success("b"), conflict, "token", 409, success("a"), "did not return its property"),
            ("winner does not advance metadata", success("a", initial_location), conflict, "token", 409, success("a"), "did not advance"),
            ("bogus token gets 500", success("a"), conflict, "token", 500, success("a"), "wrong token returned 500"),
            ("bogus token gets 400", success("a"), conflict, "token", 400, success("a"), "wrong token returned 400"),
            ("loaded metadata has been reverted", success("a"), conflict, "token", 409, success("a", initial_location), "rejected commit changed"),
            ("loaded property differs from the winner", success("a"), conflict, "token", 409, success("b"), "rejected commit changed"),
        )
        for label, writer_a, writer_b, token, bogus_status, load, expected_error in scenarios:
            with self.subTest(scenario=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                initial = {"metadata-location": initial_location, "metadata": {"table-uuid": "u-1"}}
                if token is not None:
                    initial["config"] = {"version-token": token}
                responses = {
                    "create": (200, initial),
                    "writer-a": writer_a,
                    "writer-b": writer_b,
                    "bogus": (bogus_status, conflict[1]),
                    "load": load,
                }
                for name, (status, body) in responses.items():
                    (root / name).write_text(f"{status}\n{json.dumps(body)}\n")
                command = r"""source "$TABLE_SCRIPT"
signed_rest() {
  case "$1:$2" in
    POST:*/namespaces) printf '200\n{}' ;;
    POST:*/tables) cat "$TEST_TMP/create" ;;
    POST:*/tables/cas)
      if jq -e '."expected-version-token" == "bogus-token-000"' <<<"$3" >/dev/null; then
        printf '%s\n' "$3" > "$TEST_TMP/request-bogus"
        cat "$TEST_TMP/bogus"
      else
        local writer
        writer="$(jq -er '.updates[0].updates["rustfs-test-writer"]' <<<"$3")" || return 1
        case "$writer" in a|b) ;; *) return 1 ;; esac
        printf '%s\n' "$3" > "$TEST_TMP/request-$writer"
        # A sequential launcher cannot get either response.
        for _ in {1..100}; do
          if [[ -s "$TEST_TMP/request-a" && -s "$TEST_TMP/request-b" ]]; then
            cat "$TEST_TMP/writer-$writer"
            return
          fi
          sleep 0.02
        done
        return 1
      fi
      ;;
    GET:*/tables/cas) cat "$TEST_TMP/load" ;;
    DELETE:*) printf '204\n' ;;
    *) return 1 ;;
  esac
}
test_tbl105
"""
                result = subprocess.run(
                    ["bash", "-c", command], capture_output=True, text=True, timeout=10,
                    env={**os.environ, "TABLE_SCRIPT": str(ROOT / "rustfs-table-test.sh"), "TEST_TMP": tmp},
                )
                if expected_error:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(expected_error, result.stdout + result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                for writer in ("a", "b"):
                    payload = json.loads((root / f"request-{writer}").read_text())
                    self.assertEqual(payload["expected-metadata-location"], initial_location)
                    self.assertEqual(payload["requirements"], [{"type": "assert-table-uuid", "uuid": "u-1"}])
                    self.assertEqual(
                        payload["updates"], [{"action": "set-properties", "updates": {"rustfs-test-writer": writer}}],
                    )
                    if token is None:
                        self.assertNotIn("expected-version-token", payload)
                    else:
                        self.assertEqual(payload["expected-version-token"], token)
                bogus = root / "request-bogus"
                if not expected_error or expected_error.startswith(("wrong token", "rejected commit")):
                    rejected = json.loads(bogus.read_text())
                    self.assertEqual(rejected["expected-version-token"], "bogus-token-000")
                    self.assertEqual(rejected["expected-metadata-location"], "s3://b/m2.json")
                    self.assertEqual(rejected["new-metadata-location"], initial_location)
                else:
                    self.assertFalse(bogus.exists())

if __name__ == "__main__":
    unittest.main()
