#!/usr/bin/env python3
"""Exercise security case contracts without shared test VMs."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading
import unittest

SCRIPT = Path(__file__).with_name("rustfs-security-test.sh").read_text()

def shell_function(name):
    return re.search(rf"(?ms)^{name}\(\) \{{.*?^\}}", SCRIPT).group(0)


class StsRevocationTest(unittest.TestCase):
    def run_case(self, scenario, response='{"revoked":1}'):
        harness = r'''
set -Eeu -o pipefail
ACCESS_KEY=fixture-root
AWS_CALLS=0
assume_role() { printf 'temporary-key\ttemporary-secret\ttemporary-token\texpiration\n'; }
admin_api() {
  echo revoke >> "$TEST_TMP/steps"
  echo 200 > "$TEST_TMP/code"
  [ "$SCENARIO" != revoke-denied ] || echo 403 > "$TEST_TMP/code"
  printf '%s' "$TEST_RESPONSE"
}
admin_api_code() { cat "$TEST_TMP/code"; }
assert_admin_ok() { [ "$(admin_api_code)" = "$1" ]; }
assert_aws_ok() { [ "$AWS_CODE" -eq 0 ]; }
aws_run_as() {
  AWS_CALLS=$((AWS_CALLS + 1))
  echo "aws-${AWS_CALLS}" >> "$TEST_TMP/steps"
  AWS_CODE=0
  AWS_OUT=''
  if [ "$AWS_CALLS" -eq 1 ]; then
    [ "$SCENARIO" != initial-denied ] || AWS_CODE=255
  elif [ "$SCENARIO" != still-valid ]; then
    AWS_CODE=255
    AWS_OUT='An error occurred (InvalidAccessKeyId) when calling the ListBuckets operation: rejected'
    [ "$SCENARIO" != access-denied ] || AWS_OUT='An error occurred (AccessDenied) when calling the ListBuckets operation: rejected'
    [ "$SCENARIO" != network-error ] || AWS_OUT='Could not connect to the endpoint URL'
  fi
}
'''
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                ["bash", "-c", harness + "\n".join(shell_function(name) for name in
                                     ("aws_error_code", "assert_aws_denied", "case_sts_105_revoke")) +
                 "\nif case_sts_105_revoke; then exit 0; else exit 1; fi"],
                env={**os.environ, "TEST_TMP": directory, "SCENARIO": scenario, "TEST_RESPONSE": response,
                     "STS_DIAGNOSTICS_FILE": str(Path(directory) / "diagnostics")},
                capture_output=True, text=True, timeout=10,
            )
            return result, (Path(directory) / "steps").read_text().splitlines()

    def test_revoked_credentials_are_rejected(self):
        for scenario in ("success", "access-denied"):
            result, steps = self.run_case(scenario)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(steps, ["aws-1", "revoke", "aws-2"])

    def test_does_not_continue_after_a_failed_prerequisite(self):
        for scenario, expected in (("initial-denied", ["aws-1"]), ("revoke-denied", ["aws-1", "revoke"])):
            result, steps = self.run_case(scenario)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(steps, expected)

    def test_requires_a_positive_revocation_count(self):
        for response in ('{"revoked":0}', '{}', 'not JSON', '{"revoked":1.5}', '{"revoked":"1"}'):
            with self.subTest(response=response):
                result, steps = self.run_case("success", response)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(steps, ["aws-1", "revoke"])

    def test_successful_access_and_network_failures_do_not_pass(self):
        for scenario in ("still-valid", "network-error"):
            self.assertNotEqual(self.run_case(scenario)[0].returncode, 0)


class ReadonlyPolicyTest(unittest.TestCase):
    def test_preserves_failures_after_cleanup_and_requires_the_exact_denial(self):
        harness = r"""
set -Eeu -o pipefail
admin_user_add() { :; }
admin_user_remove() { echo user-cleanup >> "$TEST_TMP/steps"; }
admin_policy_attach() { :; }
admin_api_code() { echo 200; }
new_bucket() { :; }
aws_run() {
  AWS_CODE=0 AWS_OUT=""
  case "$2" in
    put-object) cp "${@: -1}" "$TEST_TMP/object" ;;
    get-object)
      cp "$TEST_TMP/object" "${@: -1}"
      if [ "$SCENARIO" = wrong-bytes ]; then echo corrupt > "${@: -1}"; fi
      ;;
    delete-object) rm -f "$TEST_TMP/object" ;;
    delete-bucket)
      echo bucket-cleanup >> "$TEST_TMP/steps"
      if [ "$SCENARIO" = bucket-cleanup-fails ]; then AWS_CODE=254; fi
      ;;
    *) return 99 ;;
  esac
}
aws_run_as() {
  shift 3
  AWS_CODE=0 AWS_OUT=""
  case "$2" in
    get-object)
      if [ "$SCENARIO" = allowed-read-fails ]; then AWS_CODE=254; return; fi
      cp "$TEST_TMP/object" "${@: -1}"
      ;;
    put-object)
      case "$SCENARIO" in
        unexpected-write) cp "${@: -1}" "$TEST_TMP/object" ;;
        missing-fixture) AWS_CODE=255; AWS_OUT="Unable to read file AccessDenied" ;;
        wrong-error) AWS_CODE=254; AWS_OUT="An error occurred (NoSuchBucket) when calling the PutObject operation: AccessDenied" ;;
        *) AWS_CODE=254; AWS_OUT=$'fatal error: An error occurred (AccessDenied) when calling the PutObject operation: denied\nAn error occurred (OtherError) when calling the Retry operation' ;;
      esac
      ;;
    *) return 99 ;;
  esac
  return 0
}
"""
        helpers = "\n".join(shell_function(name) for name in (
            "assert_admin_ok", "assert_aws_ok", "aws_error_code", "assert_aws_denied",
            "case_iam_105_readonly_boundary",
        ))
        for scenario in ("expected", "unexpected-write", "allowed-read-fails", "missing-fixture",
                         "wrong-error", "wrong-bytes", "bucket-cleanup-fails"):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as directory:
                result = subprocess.run(
                    ["bash", "-c", harness + helpers + "\nif case_iam_105_readonly_boundary; then exit 0; else exit 1; fi"],
                    env={**os.environ, "TEST_TMP": directory, "SCENARIO": scenario},
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, int(scenario != "expected"), result.stdout + result.stderr)
                self.assertEqual((Path(directory) / "steps").read_text().splitlines(), ["bucket-cleanup", "user-cleanup"])


class ListBucketsExplicitDenyTest(unittest.TestCase):
    def test_requires_the_exact_account_level_denial_and_preserves_bucket_access(self):
        harness = r"""
set -Eeu -o pipefail
admin_user_add() { :; }
admin_user_remove() { echo user-cleanup >> "$TEST_TMP/steps"; }
admin_policy_add() { :; }
admin_policy_attach() { :; }
admin_api() { echo policy-cleanup >> "$TEST_TMP/steps"; }
admin_api_code() { echo 200; }
new_bucket() { :; }
rm_bucket() { echo bucket-cleanup >> "$TEST_TMP/steps"; }
aws_run_as() {
  shift 3
  AWS_CODE=0 AWS_OUT=""
  case "$2" in
    list-buckets)
      if [ "$SCENARIO" != bug-returns-buckets ]; then
        AWS_CODE=254
        AWS_OUT='An error occurred (AccessDenied) when calling the ListBuckets operation: Access Denied'
      fi
      ;;
    list-objects-v2)
      if [ "$SCENARIO" = deny-leaks ]; then
        AWS_CODE=254
        AWS_OUT='An error occurred (AccessDenied) when calling the ListObjectsV2 operation: Access Denied'
      fi
      ;;
    *) return 99 ;;
  esac
}
"""
        helpers = "\n".join(shell_function(name) for name in (
            "assert_admin_ok", "assert_aws_ok", "aws_error_code", "assert_aws_denied",
            "case_iam_108_list_buckets_explicit_deny",
        ))
        for scenario, expected in (("expected", 0), ("bug-returns-buckets", 1), ("deny-leaks", 1)):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as directory:
                result = subprocess.run(
                    ["bash", "-c", harness + helpers + "\nif case_iam_108_list_buckets_explicit_deny; then exit 0; else exit 1; fi"],
                    env={**os.environ, "TEST_TMP": directory, "SCENARIO": scenario},
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                self.assertEqual(
                    (Path(directory) / "steps").read_text().splitlines(),
                    ["bucket-cleanup", "user-cleanup", "policy-cleanup"],
                )


class SseConditionMultipartTest(unittest.TestCase):
    def test_requires_encrypted_initiation_and_accepts_headerless_parts(self):
        harness = r"""
set -Eeu -o pipefail
admin_user_add() { :; }
admin_user_remove() { echo user-cleanup >> "$TEST_TMP/steps"; }
admin_policy_add() { :; }
admin_policy_attach() { :; }
admin_api() { echo policy-cleanup >> "$TEST_TMP/steps"; }
admin_api_code() { echo 200; }
new_bucket() { :; }
rm_bucket() { echo bucket-cleanup >> "$TEST_TMP/steps"; }
aws_run() { AWS_CODE=0 AWS_OUT=""; }
aws_run_as() {
  shift 3
  AWS_CODE=0 AWS_OUT=""
  local args="$*"
  case "$2" in
    put-object)
      if [ "$SCENARIO" = bug-headerless-put-allowed ] || [[ "$args" == *"--server-side-encryption AES256"* ]]; then
        AWS_OUT='{"ETag":"\"single-etag\""}'
      else
        AWS_CODE=254
        AWS_OUT='An error occurred (AccessDenied) when calling the PutObject operation: Access Denied'
      fi
      ;;
    create-multipart-upload)
      if [[ "$args" == *"--server-side-encryption AES256"* ]]; then
        if [ "$SCENARIO" = bug-encrypted-initiation-denied ]; then
          AWS_CODE=254
          AWS_OUT='An error occurred (AccessDenied) when calling the CreateMultipartUpload operation: Access Denied'
        else
          AWS_OUT='{"UploadId":"upload-115"}'
        fi
      elif [ "$SCENARIO" = bug-headerless-initiation-allowed ]; then
        AWS_OUT='{"UploadId":"unexpected"}'
      else
        AWS_CODE=254
        AWS_OUT='An error occurred (AccessDenied) when calling the CreateMultipartUpload operation: Access Denied'
      fi
      ;;
    upload-part)
      if [ "$SCENARIO" = bug-upload-part-denied ]; then
        AWS_CODE=254
        AWS_OUT='An error occurred (AccessDenied) when calling the UploadPart operation: Access Denied'
      else
        AWS_OUT='{"ETag":"\"part-1\""}'
      fi
      ;;
    upload-part-copy)
      if [ "$SCENARIO" = bug-upload-part-copy-denied ]; then
        AWS_CODE=254
        AWS_OUT='An error occurred (AccessDenied) when calling the UploadPartCopy operation: Access Denied'
      else
        AWS_OUT='{"CopyPartResult":{"ETag":"\"part-2\""}}'
      fi
      ;;
    complete-multipart-upload)
      if [ "$SCENARIO" = bug-complete-denied ]; then
        AWS_CODE=254
        AWS_OUT='An error occurred (AccessDenied) when calling the CompleteMultipartUpload operation: Access Denied'
      else
        AWS_OUT='{"ETag":"\"final-2\""}'
      fi
      ;;
    head-object)
      if [ "$SCENARIO" = bug-head-missing-sse ]; then
        AWS_OUT='{}'
      else
        AWS_OUT='{"ServerSideEncryption":"AES256"}'
      fi
      ;;
    get-object)
      if [ "$SCENARIO" = bug-range-mismatch ]; then
        printf '\0\0\0\0\0\0wrongbytes' > "${@: -1}"
      else
        printf '\0\0\0\0\0\0part-two-b' > "${@: -1}"
      fi
      ;;
    *) return 99 ;;
  esac
}
"""
        helpers = "\n".join(shell_function(name) for name in (
            "assert_admin_ok", "assert_aws_ok", "aws_error_code", "assert_aws_denied",
            "case_iam_115_sse_condition_multipart",
        ))
        scenarios = (
            ("expected", 0),
            ("bug-headerless-put-allowed", 1),
            ("bug-headerless-initiation-allowed", 1),
            ("bug-encrypted-initiation-denied", 1),
            ("bug-upload-part-denied", 1),
            ("bug-upload-part-copy-denied", 1),
            ("bug-complete-denied", 1),
            ("bug-head-missing-sse", 1),
            ("bug-range-mismatch", 1),
        )
        for scenario, expected in scenarios:
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as directory:
                result = subprocess.run(
                    ["bash", "-c", harness + helpers + "\nif case_iam_115_sse_condition_multipart; then exit 0; else exit 1; fi"],
                    env={**os.environ, "TEST_TMP": directory, "SCENARIO": scenario},
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                self.assertEqual(
                    (Path(directory) / "steps").read_text().splitlines(),
                    ["bucket-cleanup", "user-cleanup", "policy-cleanup"],
                )


class AdminResponseDiagnosticsTest(unittest.TestCase):
    def test_preserves_json_xml_and_proxy_response_evidence(self):
        responses = [('{"Code":"AccessDenied","RequestId":"body-request"}', ""),
                     ('<Error><Code>SignatureDoesNotMatch</Code><RequestId>xml-request</RequestId></Error>', "{}"),
                     ('<html>Proxy rejected the request</html>', "")]
        for body, request_body in responses:
            with self.subTest(body=body), tempfile.TemporaryDirectory() as directory:
                requests = []

                class Handler(BaseHTTPRequestHandler):
                    def do_POST(self):
                        data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                        requests.append((self.path, self.headers, data))
                        self.send_response(403)
                        self.send_header("x-amz-request-id", "header-request")
                        self.send_header("x-request-id", "rustfs-request")
                        self.end_headers()
                        self.wfile.write(body.encode())

                    def log_message(self, *_args):
                        pass

                server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
                worker = threading.Thread(target=server.serve_forever, daemon=True)
                worker.start()
                try:
                    functions = "\n".join(shell_function(name) for name in
                                          ("sigv4_uri_encode", "canonical_query", "admin_api"))
                    # The production signing helpers are one-line functions.
                    functions += "\n" + "\n".join(line for line in SCRIPT.splitlines()
                                                   if line.startswith(("sha256_hex()", "hmac_sha256_hex()", "hex_of_ascii()")))
                    result = subprocess.run(
                        ["bash", "-Eeu", "-o", "pipefail", "-c", functions +
                         '\nadmin_api POST "/rustfs/admin/v3/revoke-tokens/builtin?user=fixture-root&fullRevoke=true" "" "$REQUEST_BODY"'],
                        env={**os.environ, "DRY_RUN": "0", "API_REQUEST_TIMEOUT": "3", "ACCESS_KEY": "fixture-root",
                             "SECRET_KEY": "fixture-secret", "SIGV4_REGION": "us-east-1", "SIGV4_SERVICE": "s3",
                             "API_ENDPOINT": f"http://127.0.0.1:{server.server_port}", "REQUEST_BODY": request_body,
                             "ADMIN_API_CODE_FILE": str(Path(directory) / "code"), "TMPDIR": directory,
                             "STS_DIAGNOSTICS_FILE": str(Path(directory) / "diagnostics"),
                             "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"},
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, body)
                    diagnostic = (Path(directory) / "diagnostics").read_text()
                    self.assertIn("http_status=403", diagnostic)
                    self.assertIn("x-amz-request-id: header-request", diagnostic)
                    self.assertIn("x-request-id: rustfs-request", diagnostic)
                    self.assertIn(body, diagnostic)
                    self.assertEqual((Path(directory) / "code").read_text(), "403")
                    self.assertEqual(requests[0][0], "/rustfs/admin/v3/revoke-tokens/builtin?fullRevoke=true&user=fixture-root")
                    self.assertEqual(requests[0][2].decode(), request_body)
                    self.assertTrue(requests[0][1]["Authorization"].startswith("AWS4-HMAC-SHA256 "))
                    self.assertEqual(sorted(p.name for p in Path(directory).iterdir()), ["code", "diagnostics"])
                finally:
                    server.shutdown()
                    server.server_close()
                    worker.join()


class CanonicalQueryEncodingTest(unittest.TestCase):
    """The server re-encodes every query pair for the canonical request; the helper must match it."""

    def canonical_query(self, query):
        functions = "\n".join(shell_function(name) for name in ("sigv4_uri_encode", "canonical_query"))
        result = subprocess.run(["bash", "-Eeu", "-o", "pipefail", "-c", functions + '\ncanonical_query "$QUERY"'],
                                env={**os.environ, "QUERY": query}, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        # admin_api consumes the helper through "$(...)", which drops the trailing newline.
        return result.stdout.rstrip("\n")

    def test_encodes_reserved_characters_and_sorts_pairs(self):
        cases = {
            "user=rustfs@test&fullRevoke=true": "fullRevoke=true&user=rustfs%40test",
            "accessKey=sec104u": "accessKey=sec104u",
            "flag": "flag=",
            "b=2&a=1&flag": "a=1&b=2&flag=",
            "arn=arn:aws:s3:::x/y": "arn=arn%3Aaws%3As3%3A%3A%3Ax%2Fy",
            "k=a b+c%d": "k=a%20b%2Bc%25d",
            "k=x=y": "k=x%3Dy",
            "k=\u00e9": "k=%C3%A9",
            "": "",
        }
        for query, expected in cases.items():
            with self.subTest(query=query):
                self.assertEqual(self.canonical_query(query), expected)

    def test_signed_request_carries_the_encoded_query(self):
        with tempfile.TemporaryDirectory() as directory:
            requests = []

            class Handler(BaseHTTPRequestHandler):
                def do_POST(self):
                    requests.append(self.path)
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"revoked":1}')

                def log_message(self, *_args):
                    pass

            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                functions = "\n".join(shell_function(name) for name in ("sigv4_uri_encode", "canonical_query", "admin_api"))
                functions += "\n" + "\n".join(line for line in SCRIPT.splitlines()
                                               if line.startswith(("sha256_hex()", "hmac_sha256_hex()", "hex_of_ascii()")))
                result = subprocess.run(
                    ["bash", "-Eeu", "-o", "pipefail", "-c", functions +
                     '\nadmin_api POST "/rustfs/admin/v3/revoke-tokens/builtin?user=${ACCESS_KEY}&fullRevoke=true"'],
                    env={**os.environ, "DRY_RUN": "0", "API_REQUEST_TIMEOUT": "3", "ACCESS_KEY": "rustfs@test",
                         "SECRET_KEY": "fixture-secret", "SIGV4_REGION": "us-east-1", "SIGV4_SERVICE": "s3",
                         "API_ENDPOINT": f"http://127.0.0.1:{server.server_port}",
                         "ADMIN_API_CODE_FILE": str(Path(directory) / "code"), "TMPDIR": directory,
                         "STS_DIAGNOSTICS_FILE": str(Path(directory) / "diagnostics"),
                         "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"},
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(requests, ["/rustfs/admin/v3/revoke-tokens/builtin?fullRevoke=true&user=rustfs%40test"])
            finally:
                server.shutdown()
                server.server_close()
                worker.join()


class StsEvidenceRetentionTest(unittest.TestCase):
    def test_collects_failure_logs_and_retains_each_topology(self):
        harness = r'''
set -Eeu -o pipefail
DRY_RUN=0
PASS=0
FAIL=0
CASE_RESULTS=()
FAILED_TESTS=()
fixture_case() {
  echo "response-for-${CURRENT_TOPOLOGY}" >> "$STS_DIAGNOSTICS_FILE"
  [ "$CURRENT_TOPOLOGY" = single-multi ]
}
collect_sts_server_diagnostics() {
  echo "server-before-cleanup-${CURRENT_TOPOLOGY}"
  echo "journal-unavailable-${CURRENT_TOPOLOGY}" >&2
}
'''
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                ["bash", "-c", harness + shell_function("run_test") + "\n" + shell_function("record_topology_results") + r'''
for CURRENT_TOPOLOGY in single-single single-multi; do
  CASE_RESULTS=()
  run_test STS-105 fixture fixture_case
  record_topology_results "$CURRENT_TOPOLOGY"
done
test "$PASS" -eq 1 && test "$FAIL" -eq 1
'''], env={**os.environ, "TEST_TMP": directory, "STS_DIAGNOSTICS_FILE": str(Path(directory) / "diagnostics"),
           "REPORT_SECTIONS_FILE": str(Path(directory) / "report")}, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            for output in (result.stdout, (Path(directory) / "report").read_text()):
                self.assertIn("response-for-single-single", output)
                self.assertIn("response-for-single-multi", output)
                self.assertIn("server-before-cleanup-single-single", output)
                self.assertIn("journal-unavailable-single-single", output)
                self.assertNotIn("server-before-cleanup-single-multi", output)

    def test_unavailable_ssh_does_not_abort_log_collection(self):
        functions = shell_function("collect_sts_server_diagnostics") + r'''
SSH_OPTS=()
SSH_USER=fixture
topology_nodes() { echo 'node1 node2'; }
ssh() { cat >/dev/null; return 255; }
collect_sts_server_diagnostics '2026-09-13T00:00:00Z'
'''
        result = subprocess.run(["bash", "-c", functions], env={**os.environ, "CURRENT_TOPOLOGY": "multi-multi"},
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        for node in ("node1", "node2"):
            self.assertIn(f"server logs unavailable: {node}", result.stdout)


class DryRunTest(unittest.TestCase):
    def test_preview_does_not_require_runtime_dependencies(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tools = root / "bin"
            tools.mkdir()
            # Deliberately omit curl, aws, ssh, openssl, jq, python3, and git.
            for command in ("bash", "cat", "dirname", "head", "mkdir", "mktemp", "rm", "sed", "sort", "tee"):
                (tools / command).symlink_to(shutil.which(command))
            report = root / "report.md"
            log_file = root / "security.log"
            result = subprocess.run(
                [str(tools / "bash"), str(Path(__file__).with_name("rustfs-security-test.sh")),
                 "--dry-run", "--all-topologies", "-y", "--log-file", str(log_file)],
                env={**os.environ, "PATH": str(tools), "TMPDIR": directory, "REPORT_FILE": str(report),
                     "GITHUB_STEP_SUMMARY": str(root / "summary.md"), "RUSTFS_NODES": "fixture-node",
                     "RUSTFS_ACCESS_KEY": "fixture-root", "RUSTFS_SECRET_KEY": "fixture-secret"},
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(result.stdout.count("[DRY-RUN] STS-105"), 3)
            for case_id in range(106, 114):
                self.assertEqual(result.stdout.count(f"[DRY-RUN] STS-{case_id}"), 3)
                self.assertEqual(report.read_text().count(f"| STS-{case_id} |"), 3)
            for topology in ("single-single", "single-multi", "multi-multi"):
                self.assertIn(f"## Topology: {topology}", report.read_text())
            self.assertEqual(result.stdout, log_file.read_text())

    def test_log_capture_failure_is_propagated(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tools = root / "bin"
            tools.mkdir()
            for command in ("bash", "cat", "dirname", "head", "mkdir", "mktemp", "rm", "sed", "sort"):
                (tools / command).symlink_to(shutil.which(command))
            (tools / "tee").write_text("#!/bin/sh\ncat >/dev/null\nexit 1\n")
            (tools / "tee").chmod(0o755)
            result = subprocess.run(
                [str(tools / "bash"), str(Path(__file__).with_name("rustfs-security-test.sh")),
                 "--dry-run", "--all-topologies", "-y", "--log-file", str(root / "security.log")],
                env={**os.environ, "PATH": str(tools), "TMPDIR": directory, "REPORT_FILE": str(root / "report.md"),
                     "GITHUB_STEP_SUMMARY": str(root / "summary.md"), "RUSTFS_NODES": "fixture-node",
                     "RUSTFS_ACCESS_KEY": "fixture-root", "RUSTFS_SECRET_KEY": "fixture-secret"},
                capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)


class AuthDenialContractTest(unittest.TestCase):
    def test_assert_aws_denied_rejects_server_and_transport_errors_without_leaking_body(self):
        helpers = shell_function("aws_error_code") + "\n" + shell_function("assert_aws_denied")
        canary = "canary-secret-token-9988"
        for out, expect_ok in (
            (f"An error occurred (AccessDenied) when calling ListBuckets: {canary}", True),
            (f"An error occurred (InvalidAccessKeyId) when calling ListBuckets: {canary}", True),
            (f"An error occurred (InternalError) when calling ListBuckets: {canary}", False),
            (f"An error occurred (ServiceUnavailable) when calling ListBuckets: {canary}", False),
            (f"Could not connect to the endpoint URL: http://rustfs-node1:9000/ {canary}", False),
        ):
            with self.subTest(out=out):
                res = subprocess.run(
                    ["bash", "-c", helpers + '\nassertion_failed=0; AWS_CODE=255; AWS_OUT="$OUT"; assert_aws_denied test AccessDenied InvalidAccessKeyId'],
                    env={**os.environ, "OUT": out}, capture_output=True, text=True, timeout=10,
                )
                combined = res.stdout + res.stderr
                self.assertNotIn(canary, combined)
                if expect_ok:
                    self.assertEqual(res.returncode, 0, combined)
                else:
                    self.assertNotEqual(res.returncode, 0, combined)

    def test_oidc_102_requires_400_or_403_and_rejects_500(self):
        fn = shell_function("case_oidc_102_validate_rejects_bad_config")
        canary = "canary-oidc-secret-body"
        for code, expect_ok in (("400", True), ("403", True), ("500", False), ("200", False)):
            with self.subTest(code=code):
                res = subprocess.run(
                    ["bash", "-c", f'assertion_failed=0; admin_api() {{ echo "{canary}"; }}; admin_api_code() {{ echo {code}; }};\n' + fn + '\ncase_oidc_102_validate_rejects_bad_config && [ "$assertion_failed" -eq 0 ]'],
                    capture_output=True, text=True, timeout=10,
                )
                combined = res.stdout + res.stderr
                self.assertNotIn(canary, combined)
                if expect_ok:
                    self.assertEqual(res.returncode, 0, combined)
                else:
                    self.assertNotEqual(res.returncode, 0, combined)


class StsPostObjectFormTokenTest(unittest.TestCase):
    """STS-113 (#9730): form-only x-amz-security-token succeeds, 1.0.x header-only behavior fails."""

    def run_sts_113(self, server_mode: str):
        token = "canary-sts113-session-token-secret"
        stored = {}

        with tempfile.TemporaryDirectory() as directory:
            stored_dir = Path(directory) / "stored"
            stored_dir.mkdir()

            def persist(key_name: str, payload: bytes):
                stored[key_name] = payload
                (stored_dir / key_name).write_bytes(payload)

            class Handler(BaseHTTPRequestHandler):
                def do_POST(self):
                    length = int(self.headers.get("Content-Length", "0"))
                    raw = self.rfile.read(length).decode("utf-8", errors="replace")
                    wire_tok = self.headers.get("x-amz-security-token")
                    form_tok = None
                    key = None
                    for chunk in raw.split('Content-Disposition: form-data; name="')[1:]:
                        name, rest = chunk.split('"', 1)
                        value = rest.split("\r\n\r\n", 1)[1].split("\r\n--", 1)[0]
                        if name == "x-amz-security-token":
                            form_tok = value
                        elif name == "key":
                            key = value
                    if server_mode == "legacy-1.0.7":
                        # Reproduces #9730: ignores form token and rejects without header token.
                        if wire_tok != token:
                            self.send_response(400)
                            self.end_headers()
                            self.wfile.write(b"<Error><Code>InvalidRequest</Code><Message>invalid token1</Message></Error>")
                            return
                    elif server_mode == "accepts-tampered-form-token":
                        persist(key, b"hello")
                        self.send_response(204)
                        self.end_headers()
                        return
                    elif server_mode == "falls-back-to-wire-token":
                        # Rejects tampered form token, but falls back to wire header when form field is omitted.
                        effective_tok = form_tok if form_tok is not None else wire_tok
                        if effective_tok != token:
                            self.send_response(403)
                            self.end_headers()
                            self.wfile.write(b"<Error><Code>InvalidAccessKeyId</Code></Error>")
                            return
                    elif server_mode == "unrelated-403-code":
                        if form_tok != token:
                            self.send_response(403)
                            self.end_headers()
                            self.wfile.write(b"<Error><Code>SignatureDoesNotMatch</Code></Error>")
                            return
                    elif server_mode == "persists-tampered-on-403":
                        if form_tok != token:
                            if key == "tampered-token.txt":
                                persist(key, b"hello")
                            self.send_response(403)
                            self.end_headers()
                            self.wfile.write(b"<Error><Code>InvalidAccessKeyId</Code></Error>")
                            return
                    elif server_mode == "persists-missing-on-403":
                        if form_tok != token:
                            if key == "missing-token.txt":
                                persist(key, b"hello")
                            self.send_response(403)
                            self.end_headers()
                            self.wfile.write(b"<Error><Code>InvalidAccessKeyId</Code></Error>")
                            return
                    else:
                        if form_tok != token:
                            self.send_response(403)
                            self.end_headers()
                            self.wfile.write(b"<Error><Code>InvalidAccessKeyId</Code></Error>")
                            return
                    persist(key, b"hello")
                    self.send_response(204)
                    self.end_headers()

                def log_message(self, *_args):
                    pass

            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                harness = f"""
set -Eeu -o pipefail
assertion_failed=0
ENDPOINT="http://127.0.0.1:{server.server_port}"
REGION="us-east-1"
new_bucket() {{ echo create-bucket >> "$TEST_TMP/steps"; }}
assume_role() {{ printf 'ASIASTS113\\tsts113-secret-key\\t{token}\\t2099-01-01T00:00:00Z\\n'; }}
assert_aws_ok() {{ [ "$AWS_CODE" -eq 0 ]; }}
aws_run() {{
  AWS_CODE=0 AWS_OUT=""
  case "$2" in
    get-object)
      if [ -f "$TEST_TMP/stored/$6" ]; then
        cp "$TEST_TMP/stored/$6" "${{@: -1}}"
      else
        AWS_CODE=254
        AWS_OUT="An error occurred (NoSuchKey) when calling the GetObject operation: The specified key does not exist."
      fi
      ;;
    head-object)
      echo "head-object-$6" >> "$TEST_TMP/steps"
      if [ ! -f "$TEST_TMP/stored/$6" ]; then
        AWS_CODE=254
        AWS_OUT="An error occurred (404) when calling the HeadObject operation: Not Found"
      fi
      ;;
    delete-object)
      rm -f "$TEST_TMP/stored/$6"
      echo "delete-object-$6" >> "$TEST_TMP/steps"
      ;;
    delete-bucket) echo delete-bucket >> "$TEST_TMP/steps" ;;
  esac
}}
"""
                helpers = "\n".join(
                    shell_function(name)
                    for name in ("aws_error_code", "assert_aws_denied", "case_sts_113_post_object_form_session_token")
                )
                res = subprocess.run(
                    ["bash", "-c", harness + helpers + "\ncase_sts_113_post_object_form_session_token"],
                    env={**os.environ, "TEST_TMP": directory},
                    capture_output=True, text=True, timeout=15,
                )
                steps = (Path(directory) / "steps").read_text().splitlines()
                return res, steps, stored
            finally:
                server.shutdown()
                server.server_close()
                worker.join()

    def test_accepts_form_token_and_rejects_legacy_1_0_7_and_tampered_tokens(self):
        ok_res, ok_steps, stored = self.run_sts_113("fixed-main")
        self.assertEqual(ok_res.returncode, 0, ok_res.stdout + ok_res.stderr)
        self.assertEqual(stored, {"a.txt": b"hello"})
        self.assertIn("head-object-tampered-token.txt", ok_steps)
        self.assertIn("head-object-missing-token.txt", ok_steps)
        self.assertLess(ok_steps.index("head-object-tampered-token.txt"), ok_steps.index("delete-object-tampered-token.txt"))
        self.assertLess(ok_steps.index("head-object-missing-token.txt"), ok_steps.index("delete-object-missing-token.txt"))
        self.assertIn("delete-bucket", ok_steps)

        for mode in (
            "legacy-1.0.7",
            "accepts-tampered-form-token",
            "falls-back-to-wire-token",
            "unrelated-403-code",
            "persists-tampered-on-403",
            "persists-missing-on-403",
        ):
            with self.subTest(mode=mode):
                bad_res, bad_steps, _ = self.run_sts_113(mode)
                self.assertNotEqual(bad_res.returncode, 0, bad_res.stdout + bad_res.stderr)
                self.assertNotIn("canary-sts113-session-token-secret", bad_res.stdout + bad_res.stderr)
                self.assertIn("delete-bucket", bad_steps)


if __name__ == "__main__":
    unittest.main()
