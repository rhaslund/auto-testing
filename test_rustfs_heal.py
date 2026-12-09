#!/usr/bin/env python3
"""Exercise the nightly heal workflow and its evidence checks."""

import hashlib
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlsplit


ROOT = Path(__file__).resolve().parent


def shell_function(name):
    source = (ROOT / "rustfs_heal_test.sh").read_text()
    return re.search(rf"(?ms)^{name}\(\) \{{.*?^\}}", source).group(0)


class HealNodeUsageTests(unittest.TestCase):
    def test_sums_explicit_bind_mount_usage_and_propagates_probe_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls = root / "calls"
            tools = root / "bin"
            tools.mkdir()
            fake_df = tools / "df"
            fake_df.write_text(r'''#!/usr/bin/env bash
printf 'Used\n'
printf '1342177280\n1610612736\n2147483648\n268435456\n5368709120\n'
[ "${FAIL_PROBE:-0}" -eq 0 ]
''')
            fake_df.chmod(0o755)
            harness = r'''
set -Eeuo pipefail
DRY_RUN=0
SSH_OPTS=(-o BatchMode=yes)
SSH_USER=fixture
PATH="$BIN:$PATH"
ssh() {
  local remote="${*: -1}"
  printf '%s\n' "${remote}" > "$CALLS"
  bash -c "${remote}"
}
'''
            function = shell_function("node_used_gb")
            result = subprocess.run(
                ["bash", "-c", harness + function + '\nnode_used_gb fixture-node'],
                env={**os.environ, "CALLS": str(calls), "BIN": str(tools)},
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "5")
            remote_command = calls.read_text()
            for drive in range(1, 5):
                self.assertIn(f"/data/rustfs{drive}", remote_command)
            self.assertIn("--total", remote_command)

            failed = subprocess.run(
                ["bash", "-c", harness + function + '\nnode_used_gb fixture-node'],
                env={**os.environ, "CALLS": str(calls), "BIN": str(tools), "FAIL_PROBE": "1"},
                capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertEqual(failed.stdout, "")

    def test_verify_data_readable_checks_etag_and_rejects_byte_corruption(self):
        payload = b"rustfs-heal-integrity-payload-bytes" * 64
        good_etag = hashlib.md5(payload).hexdigest()
        mode = {"corrupt": False}

        class Handler(BaseHTTPRequestHandler):
            def do_HEAD(self):
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("ETag", f'"{good_etag}"')
                self.end_headers()

            def do_GET(self):
                if "list-type=2" in self.path:
                    xml = b"<ListBucketResult><Contents><Key>obj1.bin</Key></Contents></ListBucketResult>"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(xml)))
                    self.end_headers()
                    self.wfile.write(xml)
                    return
                body = (b"X" + payload[1:]) if mode["corrupt"] else payload
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("ETag", f'"{good_etag}"')
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                script = (
                    f'RUSTFS_HEAL_SCRIPT_SOURCE_ONLY=1 source "{ROOT / "rustfs_heal_test.sh"}"\n'
                    f'API_ENDPOINT="http://127.0.0.1:{server.server_port}"\n'
                    'WARP_BUCKET="test-bucket"\n'
                    'DRY_RUN=0\n'
                    'verify_data_readable\n'
                )
                env = {**os.environ, "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}
                ok = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
                mode["corrupt"] = True
                bad = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=15)
                self.assertNotEqual(bad.returncode, 0)
                self.assertIn("MD5 corruption", bad.stderr)
        finally:
            server.shutdown()
            server.server_close()
            worker.join()

    def test_head_bucket_region_output_does_not_report_an_mrf_leak(self):
        # The CLI printed this successful result starting with RustFS #10147.
        # A bucket in the v3 task report can be perfectly healthy.
        script = r'''
RUSTFS_HEAL_SCRIPT_SOURCE_ONLY=1 source "$HEAL_SCRIPT"
HEAL_CLIENT_TOKEN=token
NODES=(a b c d)
admin_api() { echo '{"summary":"finished","items":[{"type":"bucket","bucket":"test-10mb"}],"progress":{"objectsFailed":0}}'; }
admin_api_code() { echo 200; }
node_used_gb() { echo 15; }
verify_data_readable() { return 0; }
ssh() { return 0; }
aws() {
  if [[ "$*" == *"s3api head-bucket --bucket test-10mb"* ]]; then
    echo '{"BucketRegion":"us-east-1"}'
    return 0
  fi
  return 2
}
mrf_verify_deleted_fixture() { echo "checked saved fixture identity"; }
step7_analyze_results
'''
        run = subprocess.run(["bash", "-c", script], env={**os.environ, "HEAL_SCRIPT": str(ROOT / "rustfs_heal_test.sh")},
                             capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("checked saved fixture identity", run.stdout)
        self.assertNotIn("MRF intent leak", run.stdout + run.stderr)

    def test_degraded_put_retries_without_overwriting_a_committed_object(self):
        script = r"""
RUSTFS_HEAL_SCRIPT_SOURCE_ONLY=1 source "$HEAL_SCRIPT"
mrf_s3_request() {
  [[ -d $MRF_FIXTURE_DIR/write-started && " $* " == *" --dump-header - "* ]] || return 2
  printf '%s\n' "$*" >> "$MRF_FIXTURE_DIR/$1-calls"
  if [[ $(wc -l < "$MRF_FIXTURE_DIR/$1-calls") -eq 1 ]]; then
    printf 'HTTP/1.1 100 Continue\r\nx-amz-request-id: interim-id\r\n\r\n'
    printf 'HTTP/1.1 503 Service Unavailable\r\nX-RustFS-Error-Cause: storage_write_quorum\r\n'
    printf 'X-Amz-Request-Id: %s-503\r\nSet-Cookie: private-cookie\r\n\r\n503' "$1"
  elif [[ $1 == PUT ]]; then
    printf 'HTTP/1.1 412 Precondition Failed\r\nx-amz-request-id: ignored-412\r\n\r\n412'
  elif [[ $1 == GET ]]; then
    printf '%s' "$STORED_BYTES" > "$3"
    printf 'HTTP/1.1 200 OK\r\nx-rustfs-error-cause: ignored-200\r\n\r\n200'
  else
    return 1
  fi
}
sleep() { :; }
mrf_service_observation() { echo '{"node":"fixture","activeState":"inactive","mainPid":0,"result":"success"}'; }
mrf_write_degraded_fixture
"""
        for resumed, matches in ((False, True), (False, False), (True, True)):
            with self.subTest(resumed=resumed, matches=matches), tempfile.TemporaryDirectory() as directory:
                fixture = Path(directory)
                endpoint = "http://127.0.0.1:9000"
                (fixture / "fixture.json").write_text(json.dumps({
                    "bucket": "heal-mrf-" + "c" * 32, "object": "degraded-object", "endpoint": endpoint}))
                (fixture / "created").touch()
                (fixture / "payload").write_bytes(b"original")
                if resumed:
                    (fixture / "write-started").mkdir()
                env = {**os.environ, "RUSTFS_HEAL_MRF_FIXTURE_DIR": directory, "RUSTFS_API_ENDPOINT": endpoint,
                       "HEAL_SCRIPT": str(ROOT / "rustfs_heal_test.sh"), "STORED_BYTES": "original" if matches else "other"}
                proc = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=10)
                self.assertEqual(proc.returncode == 0, matches, proc.stdout + proc.stderr)
                self.assertEqual((fixture / "written").exists(), matches)
                put_calls = (fixture / "PUT-calls").read_text().lower().splitlines()
                self.assertEqual(len(put_calls), 2)
                self.assertEqual("if-none-match: *" in put_calls[0], resumed)
                self.assertIn("if-none-match: *", put_calls[1])
                self.assertEqual(len((fixture / "GET-calls").read_text().splitlines()), 2)
                observations = (fixture / "put-observation.log").read_text()
                for method in ("PUT", "GET"):
                    self.assertRegex(observations, rf"{method} HTTP=503[^\n]+x-rustfs-error-cause=storage_write_quorum "
                                                   rf"x-amz-request-id={method}-503")
                for excluded in ("interim-id", "ignored-412", "ignored-200", "private-cookie"):
                    self.assertNotIn(excluded, observations)

    def test_interrupted_object_delete_never_removes_a_recreated_bucket(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            endpoint = "http://127.0.0.1:9000"
            (fixture / "fixture.json").write_text(json.dumps({
                "bucket": "heal-mrf-" + "f" * 32, "object": "degraded-object", "endpoint": endpoint}))
            (fixture / "written").touch()
            (fixture / "identity.json").write_text('{"captured":true}')
            (fixture / "object-deletion").mkdir()
            script = r"""
RUSTFS_HEAL_SCRIPT_SOURCE_ONLY=1 source "$HEAL_SCRIPT"
mrf_s3_request() {
  printf '%s %s\n' "$1" "$2" >> "$MRF_FIXTURE_DIR/calls"
  if [[ "$1" == GET && "$2" == "/degraded-object" ]]; then
    printf '<Error><Code>NoSuchKey</Code></Error>' > "$3"; printf 404
  elif [[ "$1" == GET && "$2" == '?location=' ]]; then
    printf '<LocationConstraint/>' > "$3"; printf 200
  else
    printf 204
  fi
}
mrf_responsibility() { echo "MRF:$1"; }
mrf_verify_deleted_fixture
"""
            env = {**os.environ, "RUSTFS_HEAL_MRF_FIXTURE_DIR": directory, "RUSTFS_API_ENDPOINT": endpoint,
                   "HEAL_SCRIPT": str(ROOT / "rustfs_heal_test.sh")}
            result = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            calls = (fixture / "calls").read_text()
            self.assertIn("GET /degraded-object", calls)
            self.assertNotIn("DELETE", calls)

            # Once this run has a deletion receipt, a new bucket with the same name is out of scope.
            (fixture / "bucket-gone").touch()
            (fixture / "calls").unlink()
            checked = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertIn("MRF:verify-absent", checked.stdout)
            self.assertFalse((fixture / "calls").exists())

            busy = subprocess.run(["flock", str(fixture / "verify.lock"), "bash", "-c", script],
                                  env=env, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(busy.returncode, 0)
            self.assertIn("fixture busy", busy.stderr)
            self.assertFalse((fixture / "calls").exists())

    def test_step6_and_step7_reject_stopped_nongrowth_and_residue(self):
        base = f'RUSTFS_HEAL_SCRIPT_SOURCE_ONLY=1 source "{ROOT / "rustfs_heal_test.sh"}"\n'
        common = '''
DRY_RUN=0
HEAL_CLIENT_TOKEN=tok123
API_ENDPOINT="http://rustfs-node1:9000"
NODES=(vm000 vm001 vm002 vm003)
OUTAGE_NODE_INDEX=2
POLL_INTERVAL=1
HEAL_TIMEOUT=5
admin_api_code() { echo 200; }
verify_data_readable() { return 0; }
'''
        # 1) step6 rejects summary=stopped
        stopped = subprocess.run(
            ["bash", "-c", base + common + '''
admin_api() { printf '{"summary":"stopped","progress":{"objectsFailed":0}}'; }
node_used_gb() { echo 10; }
step6_monitor_heal
'''],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(stopped.returncode, 0)

        # 2) step6 rejects non-growing disk usage on outage node
        nongrowth = subprocess.run(
            ["bash", "-c", base + common + '''
admin_api() { printf '{"summary":"finished","progress":{"objectsFailed":0}}'; }
node_used_gb() { echo 10; }
step6_monitor_heal
'''],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(nongrowth.returncode, 0)
        self.assertIn("usage did not grow", nongrowth.stderr)

        # 3) step7 rejects summary=stopped
        step7_stopped = subprocess.run(
            ["bash", "-c", base + common + '''
admin_api() { printf '{"summary":"stopped","progress":{"objectsFailed":0}}'; }
node_used_gb() { echo 15; }
step7_analyze_results
'''],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(step7_stopped.returncode, 0)

        # 4) step 9 rejects a stranded rollback backup after the MRF check succeeds.
        with tempfile.TemporaryDirectory() as directory:
            step7_residue = subprocess.run(
                ["bash", "-c", base + common + f'''
admin_api() {{ printf '{{"summary":"finished","progress":{{"objectsFailed":0}},"items":[{{"bucket":"b1"}}]}}'; }}
node_used_gb() {{ echo 15; }}
mrf_verify_deleted_fixture() {{ return 0; }}
ssh() {{ printf '/data/rustfs1/mnmd/b1/obj/xl.meta.bkp\\n'; }}
step7_analyze_results
'''],
                capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(step7_residue.returncode, 0)
            self.assertIn("HEAL-STEP 9 rollback-backup residue", step7_residue.stderr)

            # 5) step7 HEAL-STEP 9 also searches for and dies on xl.meta.overwrite-aborted residue
            ssh_log = Path(directory) / "ssh.log"
            step7_receipt = subprocess.run(
                ["bash", "-c", base + common + f'''
admin_api() {{ printf '{{"summary":"finished","progress":{{"objectsFailed":0}},"items":[{{"bucket":"b1"}}]}}'; }}
node_used_gb() {{ echo 15; }}
mrf_verify_deleted_fixture() {{ return 0; }}
ssh() {{ printf '%s\\n' "${{*: -1}}" >> "{ssh_log}"; printf '/data/rustfs1/mnmd/b1/obj/dir/xl.meta.overwrite-aborted\\n'; }}
step7_analyze_results
'''],
                capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(step7_receipt.returncode, 0)
            self.assertIn("xl.meta.overwrite-aborted", step7_receipt.stderr)
            self.assertIn("-name 'xl.meta.overwrite-aborted'", ssh_log.read_text())


class MrfIdentityTests(unittest.TestCase):
    bucket = "heal-fixture-test"
    key = "partial.bin"
    source = "8dc1078a-94a8-48b2-9e9d-11f5064de337"
    responsibility = "122ab49a-da97-4df6-a818-a11dee22e7be"
    other_source = "c17bc73c-b5cf-431e-9688-d82602f12c5f"
    owner = "a" * 64
    peer = "b" * 64
    route = "/rustfs/admin/v4/heal/mrf/cluster/responsibilities"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.identity = Path(tmp.name) / "identity.json"
        self.row = {"bucket": self.bucket, "object": self.key, "status": "held_unverified_legacy",
                    "sourceBucketIncarnationId": self.source, "bucketIncarnationId": self.source,
                    "responsibilityId": self.responsibility, "poolIndex": 0, "setIndex": 0, "versionId": None}
        self.rows = [self.row]
        self.lookup = {"responsibility": self.row}
        self.status = 200
        self.complete = True
        self.paths = []
        case = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                url = urlsplit(self.path)
                case.paths.append(self.path)
                page = {"contractVersion": 1, "topologyFingerprint": "f" * 64,
                        "expectedNodes": 2, "pageComplete": case.complete, "nextCursor": None}
                code = 200
                if url.path == case.route:
                    second = parse_qs(url.query).get("cursor") == ["second"]
                    owner = case.owner if second else case.peer
                    page["nextCursor"] = None if second else "second"
                    # Keep an unrelated parked intent even after the target disappears.
                    rows = case.rows if second else [dict(case.row, bucket="unrelated")]
                    reply = {"result": "list", "snapshot": {"contractVersion": 2, "nodeLocal": True,
                                                             "responsibilities": rows}}
                elif url.path == f"{case.route}/{case.owner}/{case.responsibility}":
                    owner = case.owner
                    code = case.status
                    reply = {"result": "get", "observation": {"contractVersion": 1, **case.lookup}}
                else:
                    self.send_error(404)
                    return
                page["nodes"] = [{"nodeId": owner, "state": "ok", "reply": reply}]
                data = json.dumps(page).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.endpoint = f"http://127.0.0.1:{server.server_port}"

    def invoke(self, operation, timeout=1):
        args = [sys.executable, str(ROOT / "scripts/heal_mrf_responsibility.py"), operation,
                "--endpoint", self.endpoint, "--bucket", self.bucket, "--object", self.key,
                "--expected-nodes", "2", "--identity-file", str(self.identity), "--timeout-seconds", str(timeout)]
        env = {**os.environ, "AWS_ACCESS_KEY_ID": "test", "AWS_SECRET_ACCESS_KEY": "test-secret",
               "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}
        return subprocess.run(args, env=env, capture_output=True, text=True, timeout=timeout + 5)

    def capture(self):
        result = self.invoke("capture")
        self.assertEqual(result.returncode, 0, result.stderr)
        ids = json.loads(self.identity.read_text())["responsibilities"]
        self.assertEqual(ids, [{"nodeId": self.owner, "responsibilityId": self.responsibility,
                                "sourceBucketIncarnationId": self.source}])
        self.assertTrue(any("cursor=second" in path for path in self.paths))

    def test_cleanup_follows_saved_owner_id_and_source_across_pages(self):
        # Capture only the intended degraded write, even with another parked key in its bucket.
        self.rows.append(dict(self.row, object="another-key", responsibilityId="21e69c39-c8e0-493f-944c-7e6f6344667b"))
        self.capture()
        # A replacement bucket can have parked responsibilities for both keys.
        self.rows = [dict(self.row, responsibilityId="14689368-c794-41ea-bc9a-cb583df88554",
                          sourceBucketIncarnationId=self.other_source, bucketIncarnationId=self.other_source),
                     dict(self.row, object="another-key", responsibilityId="21e69c39-c8e0-493f-944c-7e6f6344667b",
                          sourceBucketIncarnationId=self.other_source, bucketIncarnationId=self.other_source)]
        self.lookup = {"responsibility": None}
        result = self.invoke("verify-absent", timeout=6)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_empty_list_does_not_hide_active_responsibility_or_missing_evidence(self):
        self.capture()
        self.rows = []
        for label, lookup, status, complete in (
            ("active ID absent from list", {"responsibility": dict(self.row, status="active")}, 200, True),
            ("missing observation field", {}, 200, True),
            ("HTTP 404", {"responsibility": None}, 404, True),
            ("partial cluster page", {"responsibility": None}, 200, False),
        ):
            with self.subTest(label=label):
                self.lookup, self.status, self.complete = lookup, status, complete
                result = self.invoke("verify-absent")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                evidence = json.loads(Path(f"{self.identity}.verify-absent.json").read_text())
                self.assertNotIn(evidence["result"], ("absent", "confirming_absence"))

    def test_captured_id_missing_but_same_source_has_a_new_id(self):
        self.capture()
        self.lookup = {"responsibility": None}
        self.rows = [dict(self.row, responsibilityId="14689368-c794-41ea-bc9a-cb583df88554")]
        result = self.invoke("verify-absent")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        evidence = json.loads(Path(f"{self.identity}.verify-absent.json").read_text())
        self.assertEqual(evidence["result"], "still_present")

    def test_other_key_of_deleted_bucket_requires_a_known_different_source(self):
        self.capture()
        self.lookup = {"responsibility": None}
        for source, expected in ((self.source, "still_present"), (None, "pending")):
            with self.subTest(source=source):
                self.rows = [dict(self.row, object="another-key", responsibilityId="21e69c39-c8e0-493f-944c-7e6f6344667b",
                                  sourceBucketIncarnationId=source)]
                result = self.invoke("verify-absent")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                evidence = json.loads(Path(f"{self.identity}.verify-absent.json").read_text())
                self.assertEqual(evidence["result"], expected)
                self.assertIn("object=another-key", evidence["detail"])

    def test_capture_requires_observed_matching_source_incarnation(self):
        for source, current in ((None, self.source), (self.source, self.other_source)):
            with self.subTest(source=source, current=current):
                self.rows = [dict(self.row, sourceBucketIncarnationId=source, bucketIncarnationId=current)]
                self.assertNotEqual(self.invoke("capture").returncode, 0)
                self.assertFalse(self.identity.exists())


if __name__ == "__main__":
    unittest.main()
