#!/usr/bin/env python3
"""Mutate S3 responses to verify historical regression assertions, not a server."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("rustfs-s3-compat-test.sh")
HARNESS = r'''
source "$RUNNER"
rc_run() { RC_CODE=0; RC_OUT='s3c103-b1'; }
VERSION_PRESENT=0
MARKER_PRESENT=0
s3_signed_curl() {
  printf 'curl %s\n' "$*" >> "$CALL_LOG"
  local method="$1" path="$2" header="" previous="" argument
  for argument in "$@"; do
    if [ "$previous" = -H ]; then header="$argument"; fi
    previous="$argument"
  done
  : > "${TEST_TMP}/curl.out"
  case "$CASE:$method:$path:$header" in
    106:PUT:*)
      printf '<Error><Code>%s</Code></Error>' "$([ "$SCENARIO" = wrong-code ] && echo InvalidArgument || echo InvalidBucketName)" > "${TEST_TMP}/curl.out"
      printf '400'
      ;;
    1401:PUT:/s3c1401-dst/f:*)
      printf '200'
      ;;
    101:PUT:/s3c101-b2:"x-amz-bucket-namespace: global")
      if [ "$SCENARIO" = rejects-global-ns ]; then
        printf '<Error><Code>InternalError</Code></Error>' > "${TEST_TMP}/curl.out"
        printf '500'
      else
        [ "$SCENARIO" = head-global-ns-fails ] || : > "${TEST_TMP}/created-s3c101-b2"
        printf '200'
      fi
      ;;
    104:DELETE:/s3c104-b3:"x-minio-force-delete: TRUE")
      case "$SCENARIO" in
        accepts-allcaps-true) printf '204' ;;
        wrong-allcaps-error)
          printf '<Error><Code>InternalError</Code></Error>' > "${TEST_TMP}/curl.out"
          printf '400'
          ;;
        *)
          printf '<Error><Code>InvalidArgument</Code></Error>' > "${TEST_TMP}/curl.out"
          printf '400'
          ;;
      esac
      ;;
    104:DELETE:/s3c104-b3:"x-minio-force-delete: False")
      case "$SCENARIO" in
        rejects-cap-false)
          printf '<Error><Code>InvalidArgument</Code></Error>' > "${TEST_TMP}/curl.out"
          printf '400'
          ;;
        false-deletes-nonempty) printf '204' ;;
        *)
          printf '<Error><Code>BucketNotEmpty</Code></Error>' > "${TEST_TMP}/curl.out"
          printf '409'
          ;;
      esac
      ;;
    104:DELETE:/s3c104-b3:"x-minio-force-delete: True")
      if [ "$SCENARIO" = rejects-cap-true ]; then
        printf '<Error><Code>InvalidArgument</Code></Error>' > "${TEST_TMP}/curl.out"
        printf '400'
      else
        [ "$SCENARIO" = true-leaves-bucket ] || : > "${TEST_TMP}/deleted-s3c104-b3"
        printf '204'
      fi
      ;;
    104:DELETE:/s3c104-b4:"x-minio-force-delete: False")
      if [ "$SCENARIO" = rejects-empty-cap-false ]; then
        printf '<Error><Code>InvalidArgument</Code></Error>' > "${TEST_TMP}/curl.out"
        printf '400'
      else
        [ "$SCENARIO" = false-leaves-empty-bucket ] || : > "${TEST_TMP}/deleted-s3c104-b4"
        printf '204'
      fi
      ;;
    *) echo "unexpected curl call: $*" >&2; return 1 ;;
  esac
}
aws_run() {
  printf '%s\n' "$*" >> "$CALL_LOG"
  local method="$2" bucket="" version="" key="" previous="" argument
  for argument in "$@"; do
    if [ "$previous" = --bucket ]; then bucket="$argument"; fi
    if [ "$previous" = --version-id ]; then version="$argument"; fi
    if [ "$previous" = --key ]; then key="$argument"; fi
    previous="$argument"
  done
  AWS_CODE=0
  AWS_OUT='{}'
  if [ "$CASE" = 212 ] && [ "$key" != source ]; then
    case "$method" in
      put-object|copy-object|create-multipart-upload)
        AWS_CODE=254
        AWS_OUT='An error occurred (InvalidArgument): Object key contains a reserved storage filename'
        case "$SCENARIO:$method" in
          accepts-put:put-object|accepts-copy:copy-object|accepts-mpu:create-multipart-upload) AWS_CODE=0 ;;
          wrong-code:*) AWS_OUT='AccessDenied: Object key contains a reserved storage filename' ;;
          wrong-reason:*) AWS_OUT='InvalidArgument: something else is invalid' ;;
        esac
        case "$SCENARIO:$key" in
          accepts-nested:nested/*|accepts-uppercase:XL.META|accepts-parent:nested/Xl.MeTa/child) AWS_CODE=0 ;;
        esac
        return 0
        ;;
    esac
  fi
  case "$method" in
    create-bucket|put-bucket-versioning|upload-part)
      [ "$method" != upload-part ] || AWS_OUT='{"ETag":"\"part\""}'
      if [ "$method" = create-bucket ] && [ "$CASE" = 101 ]; then
        AWS_OUT="{\"Location\":\"/${bucket}\"}"
        [ "$SCENARIO" != missing-location ] || AWS_OUT='{}'
      fi
      ;;
    head-bucket)
      if [ -f "${TEST_TMP}/deleted-${bucket}" ]; then
        AWS_CODE=254
        AWS_OUT='An error occurred (404) when calling the HeadBucket operation: Not Found'
      elif [ "$CASE" = 101 ] && [ "$bucket" = s3c101-b2 ] && [ ! -f "${TEST_TMP}/created-s3c101-b2" ]; then
        AWS_CODE=254
        AWS_OUT='An error occurred (404) when calling the HeadBucket operation: Not Found'
      fi
      ;;
    put-object)
      if [ "$CASE" = 1407 ]; then
        VERSION_PRESENT=1
        AWS_OUT='{"VersionId":"v1"}'
        [ "$SCENARIO" != missing-version ] || AWS_OUT='{}'
      fi
      [ "$SCENARIO" != put-failure ] || { AWS_CODE=255; AWS_OUT='put failed'; }
      ;;
    list-buckets)
      local created
      created="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
      case "$SCENARIO" in
        year-one) created='0001-01-01T00:00:00Z' ;;
        invalid-date) created='2026-99-99T00:00:00Z' ;;
        stale-date) created='2024-01-01T00:00:00Z' ;;
        future-date) created='9999-01-01T00:00:00Z' ;;
        fractional-date) created="${created%Z}.123Z" ;;
        offset-date) created="${created%Z}+00:00" ;;
      esac
      AWS_OUT="$(jq -nc --arg date "$created" '{Buckets:[{Name:"s3c103-b1",CreationDate:$date}]}')"
      [ "$SCENARIO" != missing-date ] || AWS_OUT='{"Buckets":[{"Name":"s3c103-b1"}]}'
      ;;
    create-multipart-upload) AWS_OUT='{"UploadId":"upload"}' ;;
    complete-multipart-upload)
      AWS_OUT='{"ETag":"\"final-3\"","Bucket":"s3c301-b1","Key":"big","Location":"http://example.invalid/s3c301-b1/big"}'
      case "$SCENARIO" in
        missing-location) AWS_OUT='{"ETag":"\"final-3\"","Bucket":"s3c301-b1","Key":"big"}' ;;
        wrong-complete-key) AWS_OUT='{"ETag":"\"final-3\"","Bucket":"s3c301-b1","Key":"other","Location":"http://example.invalid/big"}' ;;
      esac
      ;;
    head-object)
      if [ "$CASE" = 1401 ]; then
        AWS_OUT='{"ContentType":"application/x-rustfs-src","Metadata":{"src":"1"}}'
        [ "$SCENARIO" != copied-request-header ] || AWS_OUT='{"ContentType":"application/x-rustfs-src","Metadata":{"src":"1","request-only":"ignored"}}'
        return 0
      fi
      AWS_OUT='{"ETag":"\"final-3\"","ContentLength":15728640}'
      case "$SCENARIO" in
        wrong-head-etag) AWS_OUT='{"ETag":"\"different-3\"","ContentLength":15728640}' ;;
        wrong-head-size) AWS_OUT='{"ETag":"\"final-3\"","ContentLength":1}' ;;
        head-failure) AWS_CODE=255; AWS_OUT='HEAD failed' ;;
      esac
      ;;
    get-object)
      case "$CASE" in
        104)
          if [ "$bucket" = s3c104-b3 ] && [ "$SCENARIO" = upper-deletes-object ]; then
            AWS_CODE=255; AWS_OUT='NoSuchKey'; return 0
          fi
          cp "${TEST_TMP}/s3c104-source" "${@: -1}"
          ;;
        212) cp "${TEST_TMP}/s3c212-source" "${@: -1}" ;;
        301)
          cp "${TEST_TMP}/s3c-mp" "${@: -1}"
          AWS_OUT='{"ETag":"\"final-3\"","ContentLength":15728640}'
          case "$SCENARIO" in
            wrong-get-etag) AWS_OUT='{"ETag":"\"different-3\"","ContentLength":15728640}' ;;
            wrong-get-size) AWS_OUT='{"ETag":"\"final-3\"","ContentLength":1}' ;;
          esac
          ;;
        401) cp "${TEST_TMP}/s3c401-source" "${@: -1}" ;;
        1407)
          [ "$version" = v1 ] && [ "$VERSION_PRESENT" -eq 1 ] || {
            AWS_CODE=255; AWS_OUT='NoSuchVersion'; return 0;
          }
          cp "${TEST_TMP}/s3c1407-source" "${@: -1}"
          ;;
        *) echo "unexpected case $CASE" >&2; return 1 ;;
      esac
      case "$SCENARIO" in
        corrupt-body) printf 'corrupt\n' > "${@: -1}" ;;
        get-failure) AWS_CODE=255; AWS_OUT='GET failed' ;;
      esac
      ;;
    list-objects|list-objects-v2)
      if [ "$CASE" = 1407 ]; then
        AWS_OUT='{"Contents":[]}'
        [ "$SCENARIO" != visible-marker ] || AWS_OUT='{"Contents":[{"Key":"f"}]}'
      elif [ "$CASE" = 212 ]; then
        AWS_OUT='{"Contents":[{"Key":"source"}]}'
        [ "$SCENARIO" != leaked-object ] || AWS_OUT='{"Contents":[{"Key":"source"},{"Key":"xl.meta"}]}'
      else
        AWS_OUT='{"Contents":[{"Key":"nested/xl.meta.txt"},{"Key":"obj-a"},{"Key":"obj-b"},{"Key":"obj-c"},{"Key":"obj-d"},{"Key":"obj-e"},{"Key":"xl.meta.txt"}]}'
        case "$SCENARIO:$method" in
          missing-v1:list-objects|missing-v2:list-objects-v2)
            AWS_OUT='{"Contents":[{"Key":"obj-a"},{"Key":"obj-b"},{"Key":"obj-c"},{"Key":"obj-d"},{"Key":"obj-e"}]}' ;;
          malformed-list:*) AWS_OUT='not JSON' ;;
          list-failure:*) AWS_CODE=255; AWS_OUT='LIST failed' ;;
          misordered:*) AWS_OUT='{"Contents":[{"Key":"xl.meta.txt"},{"Key":"obj-a"},{"Key":"obj-b"},{"Key":"obj-c"},{"Key":"obj-d"},{"Key":"obj-e"},{"Key":"nested/xl.meta.txt"}]}' ;;
          leaked-sidecar:*) AWS_OUT='{"Contents":[{"Key":"nested/xl.meta.txt"},{"Key":"obj-a"},{"Key":"obj-b"},{"Key":"obj-c"},{"Key":"obj-d"},{"Key":"obj-e"},{"Key":"xl.meta"},{"Key":"xl.meta.txt"}]}' ;;
        esac
      fi
      ;;
    list-multipart-uploads)
      AWS_OUT='{"Uploads":[]}'
      [ "$SCENARIO" != leaked-upload ] || AWS_OUT='{"Uploads":[{"Key":"xl.meta","UploadId":"leaked"}]}'
      ;;
    list-object-versions)
      AWS_OUT='{"Versions":[],"DeleteMarkers":[{"Key":"f","VersionId":"marker"}]}'
      [ "$SCENARIO" != lost-marker ] || AWS_OUT='{"Versions":[],"DeleteMarkers":[]}'
      ;;
    delete-object)
      if [ "$CASE" = 1407 ]; then
        case "$version" in
          v1) VERSION_PRESENT=0 ;;
          marker) MARKER_PRESENT=0 ;;
          "") MARKER_PRESENT=1; AWS_OUT='{"DeleteMarker":true,"VersionId":"marker"}' ;;
          *) echo "unexpected version $version" >&2; return 1 ;;
        esac
      fi
      ;;
    delete-bucket)
      if [ "$CASE" = 104 ] && [[ "$*" == *s3c104-b2* ]] && ! grep -q 'delete-object.*s3c104-b2' "$CALL_LOG"; then
        AWS_CODE=255; AWS_OUT='BucketNotEmpty'
      elif [ "$CASE" = 1407 ] && { [ "$VERSION_PRESENT" -eq 1 ] || [ "$MARKER_PRESENT" -eq 1 ]; }; then
        AWS_CODE=255; AWS_OUT='BucketNotEmpty'
        case "$SCENARIO" in
          accepts-history) AWS_CODE=0 ;;
          accepts-marker) [ "$VERSION_PRESENT" -ne 0 ] || AWS_CODE=0 ;;
          wrong-error) AWS_OUT='AccessDenied' ;;
        esac
      elif [ "$SCENARIO" = cleanup-failure ]; then
        AWS_CODE=255; AWS_OUT='cleanup failed'
      fi
      ;;
    *) echo "unexpected AWS operation $method" >&2; return 1 ;;
  esac
}
if "test_s3c${CASE}"; then exit 0; else exit 1; fi
'''


class HistoricalS3RegressionTest(unittest.TestCase):
    def test_snowball_quota_waits_only_for_retryable_uploads(self):
        harness = r'''
source "$1"
new_bucket() { :; }
rm_bucket() { :; }
rc_run() { RC_CODE=0; }
snw_build_basic_tar() { :; }
sleep() { :; }
attempts=0
aws_run() {
  AWS_CODE=254
  case "$*" in
    *"--key a.tar"*)
      attempts=$((attempts + 1))
      AWS_OUT="An error occurred ($FIRST_CODE) when calling the PutObject operation: retry hint (SlowDown)"
      if [ "$SCENARIO" = recovery ] && [ "$attempts" -eq 2 ]; then AWS_CODE=0; fi ;;
    *"--key b.tar"*) AWS_OUT="${OVER_QUOTA_ERR:-InvalidRequest: quota exceeded}" ;;
    *"--key c.tar"*) AWS_OUT="${IGNORE_ERRORS_ERR:-InvalidRequest: quota exceeded}" ;;
    *"--key big.txt"*) AWS_OUT="404" ;;
    *) return 1 ;;
  esac
}
if test_snw110; then result=0; else result=1; fi
printf 'attempts=%s\n' "$attempts"
exit "$result"
'''
        for code, scenario, expected_exit, attempts in (
            ("SlowDown", "recovery", 0, 2), ("ServiceUnavailable", "recovery", 0, 2),
            ("SlowDown", "persistent", 1, 60), ("InvalidArgument", "persistent", 1, 1),
        ):
            with self.subTest(code=code, scenario=scenario):
                run = subprocess.run(["bash", "-c", harness, "_", str(SCRIPT)],
                                     env={**os.environ, "FIRST_CODE": code, "SCENARIO": scenario},
                                     capture_output=True, text=True, timeout=20)
                self.assertEqual(run.returncode, expected_exit, run.stdout + run.stderr)
                self.assertEqual(run.stdout.splitlines()[-1], f"attempts={attempts}")

        for env_key in ("OVER_QUOTA_ERR", "IGNORE_ERRORS_ERR"):
            with self.subTest(misclassified=env_key):
                run = subprocess.run(
                    ["bash", "-c", harness, "_", str(SCRIPT)],
                    env={
                        **os.environ,
                        "FIRST_CODE": "SlowDown",
                        "SCENARIO": "recovery",
                        env_key: "An error occurred (IncompleteBody) when calling the PutObject operation",
                    },
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
                self.assertIn("misclassified as IncompleteBody", run.stdout + run.stderr)

    def run_case(self, case, scenario):
        with tempfile.TemporaryDirectory() as directory:
            call_log = Path(directory, "calls")
            result = subprocess.run(
                ["bash", "-c", HARNESS],
                env={**os.environ, "RUNNER": str(SCRIPT), "CASE": str(case),
                     "SCENARIO": scenario, "CALL_LOG": str(call_log)},
                capture_output=True, text=True, timeout=60,
            )
            return result, call_log.read_text()

    def assert_case(self, case, scenario, success):
        result, calls = self.run_case(case, scenario)
        if success:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        return calls

    def test_valid_responses(self):
        for case in (101, 103, 104, 212, 301, 401, 1407):
            with self.subTest(case=case):
                self.assert_case(case, "success", True)
        for scenario in ("fractional-date", "offset-date"):
            with self.subTest(scenario=scenario):
                self.assert_case(103, scenario, True)

    def test_create_bucket_requires_the_protocol_error_code(self):
        self.assert_case(106, "success", True)
        self.assert_case(106, "wrong-code", False)

    def test_copy_rejects_the_exact_request_only_metadata_key(self):
        self.assert_case(1401, "success", True)
        self.assert_case(1401, "copied-request-header", False)

    def test_create_bucket_global_namespace_and_location(self):
        for scenario in ("missing-location", "rejects-global-ns", "head-global-ns-fails"):
            with self.subTest(scenario=scenario):
                self.assert_case(101, scenario, False)

    def test_reject_invalid_creation_dates(self):
        for scenario in ("year-one", "invalid-date", "stale-date", "missing-date", "future-date"):
            with self.subTest(scenario=scenario):
                self.assert_case(103, scenario, False)

    def test_rejection_preserves_current_object(self):
        for scenario in (
            "corrupt-body",
            "get-failure",
            "accepts-allcaps-true",
            "wrong-allcaps-error",
            "upper-deletes-object",
            "rejects-cap-false",
            "false-deletes-nonempty",
            "rejects-cap-true",
            "true-leaves-bucket",
            "rejects-empty-cap-false",
            "false-leaves-empty-bucket",
        ):
            with self.subTest(scenario=scenario):
                self.assert_case(104, scenario, False)

    def test_multipart_response_and_bytes(self):
        for scenario in ("missing-location", "wrong-complete-key", "wrong-head-etag",
                         "wrong-head-size", "head-failure", "wrong-get-etag",
                         "wrong-get-size", "get-failure", "corrupt-body"):
            with self.subTest(scenario=scenario):
                self.assert_case(301, scenario, False)

    def test_listing_keeps_ordinary_keys_and_rejects_missing_or_extra_entries(self):
        for scenario in ("missing-v1", "missing-v2", "malformed-list", "list-failure",
                         "put-failure", "get-failure", "corrupt-body", "misordered", "leaked-sidecar"):
            with self.subTest(scenario=scenario):
                self.assert_case(401, scenario, False)

    def test_reserved_names_are_rejected_at_each_new_write_boundary(self):
        calls = self.assert_case(212, "success", True)
        names = {"XL.META", "nested/Xl.MeTa/child"}
        for name in ("xl.meta", "xl.meta.bkp", "delete-prepared", "delete-quorum-committed"):
            names.update((name, "nested/" + name))
        observed = set()
        for line in calls.splitlines():
            args = shlex.split(line)
            if args[1] in ("put-object", "copy-object", "create-multipart-upload"):
                key = args[args.index("--key") + 1]
                if key != "source":
                    observed.add((args[1], key))
        self.assertEqual(observed, {(method, name) for name in names for method in (
            "put-object", "copy-object", "create-multipart-upload")})
        for scenario in ("accepts-put", "accepts-copy", "accepts-mpu", "accepts-nested",
                         "accepts-uppercase", "accepts-parent", "wrong-code", "wrong-reason",
                         "leaked-object", "leaked-upload", "put-failure", "get-failure",
                         "corrupt-body", "cleanup-failure"):
            with self.subTest(scenario=scenario):
                calls = self.assert_case(212, scenario, False)
                self.assertEqual(calls.splitlines()[-1], "s3api delete-bucket --bucket s3c212-b")

    def test_restore_setup_failure_only_cleans_owned_resources(self):
        shell = r'''
source "$RUNNER"
make_test_file() { :; }
aws_run() {
  echo "$*" >> "$CALL_LOG"
  AWS_CODE=0
  AWS_OUT='{}'
  case "$2" in
    list-buckets)
      AWS_OUT='{"Buckets":[]}'
      if [ "$SCENARIO" = foreign ]; then AWS_OUT='{"Buckets":[{"Name":"s3c1206-warm"}]}'; fi
      ;;
    create-bucket)
      if [ "$SCENARIO" = create-failed ] && [ "$4" = s3c1206-warm ]; then AWS_CODE=1; fi
      ;;
    restore-object) AWS_CODE=1; AWS_OUT=InvalidObjectState ;;
  esac
}
rc_run() { echo "$1 $2 $3" >> "$CALL_LOG"; RC_CODE=1; RC_OUT=Conflict; }
test_s3c1206
'''
        for scenario, removed in (
            ("add-conflict", {"s3c1206-b1", "s3c1206-warm"}),
            ("create-failed", {"s3c1206-b1"}),
            ("foreign", set()),
        ):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as directory:
                log = Path(directory, "calls")
                result = subprocess.run(
                    ["bash", "-c", shell],
                    env={**os.environ, "RUNNER": str(SCRIPT), "CALL_LOG": str(log), "SCENARIO": scenario, "TMPDIR": directory},
                    capture_output=True, text=True, timeout=15,
                )
                self.assertNotEqual(result.returncode, 0, result.stdout)
                calls = log.read_text().splitlines()
                self.assertEqual({s.split()[-1] for s in calls if s.startswith("s3api delete-bucket --")}, removed)
                self.assertNotIn("ilm tier remove", calls)
                if scenario == "foreign":
                    self.assertEqual(calls, ["s3api list-buckets"])

    def test_version_only_bucket_and_cleanup(self):
        for scenario in ("accepts-history", "accepts-marker", "wrong-error",
                         "visible-marker", "lost-marker", "corrupt-body",
                         "get-failure", "cleanup-failure"):
            with self.subTest(scenario=scenario):
                calls = self.assert_case(1407, scenario, False)
                self.assertIn("--version-id v1", calls)
                self.assertIn("--version-id marker", calls)
                self.assertEqual(calls.splitlines()[-1], "s3api delete-bucket --bucket s3c1407-b")
        self.assert_case(1407, "missing-version", False)

    def test_registered_in_topology_suite(self):
        self.assertIn('run_test S3C-1407 "VersionOnlyBucketNotEmpty" test_s3c1407',
                      SCRIPT.read_text())
        self.assertIn('run_test S3C-212 "ReservedStorageNames"    test_s3c212', SCRIPT.read_text())

    def test_audit_hardened_s3c_cases_enforce_strict_semantics(self):
        # S3C-305: fails if server accepts out-of-order or small non-final part with 200 OK
        def run_bash(body):
            return subprocess.run(["bash", "-c", f'source "{SCRIPT}"\n' + body], capture_output=True, text=True, timeout=20)

        s3c305_accept = run_bash('''
make_test_file() { printf 'x' > "$1"; }
aws_run() {
  AWS_CODE=0; AWS_OUT='{}'
  case "$2" in
    create-multipart-upload) AWS_OUT='{"UploadId":"u1"}' ;;
    upload-part) AWS_OUT='{"ETag":"\\"e1\\""}' ;;
    get-object) printf 'xx' > "${@: -1}" ;;
  esac
}
s3_signed_curl() {
  printf '<CompleteMultipartUploadResult><Key>out-of-order</Key><ETag>"e"</ETag></CompleteMultipartUploadResult>' > "${TEST_TMP}/curl.out"
  printf '200'
}
test_s3c305
''')
        self.assertNotEqual(s3c305_accept.returncode, 0)

        # S3C-803: fails when PolicyStatus.IsPublic stays false after public policy
        s3c803_false = run_bash('''
aws_run() {
  AWS_CODE=0
  case "$2" in
    get-bucket-policy-status) AWS_OUT='{"PolicyStatus":{"IsPublic":false}}' ;;
    *) AWS_OUT='{}' ;;
  esac
}
test_s3c803
''')
        self.assertNotEqual(s3c803_false.returncode, 0)

        # S3C-1001: exercises skewed --amz-date and --tamper-signature (NOT --no-sign-request)
        s3c1001_ok = run_bash('''
make_test_file() { printf 'x' > "$1"; }
aws_run() { AWS_CODE=0; AWS_OUT='{}'; }
s3_signed_curl() {
  if [[ "$*" == *"--amz-date"* ]]; then
    printf '<Error><Code>RequestTimeTooSkewed</Code></Error>' > "${TEST_TMP}/curl.out"
    printf '403'
  elif [[ "$*" == *"--tamper-signature"* ]]; then
    printf '<Error><Code>SignatureDoesNotMatch</Code></Error>' > "${TEST_TMP}/curl.out"
    printf '403'
  else
    printf '200'
  fi
}
test_s3c1001
''')
        self.assertEqual(s3c1001_ok.returncode, 0, s3c1001_ok.stdout + s3c1001_ok.stderr)

        # S3C-1004: fails if valid SigV4 POST returns 403; passes on 204 + tampered 403
        s3c1004_fail_403 = run_bash('''
make_test_file() { printf 'hello' > "$1"; }
aws_run() { AWS_CODE=0; AWS_OUT='{}'; }
curl() { printf '403'; }
test_s3c1004
''')
        self.assertNotEqual(s3c1004_fail_403.returncode, 0)

        # S3C-1104: requires --checksum-mode ENABLED across PUT/HEAD/GET + corrupted checksum returns 400
        s3c1104_ok = run_bash('''
make_test_file() { printf 'hello' > "$1"; }
aws_run() {
  AWS_CODE=0; AWS_OUT='{}'
  if [ "$2" = put-object ]; then
    AWS_OUT='{"ChecksumCRC32":"c1==","ChecksumCRC32C":"c2==","ChecksumSHA1":"c3==","ChecksumSHA256":"c4==","ChecksumCRC64NVME":"abc123=="}'
  elif [ "$2" = head-object ] && [[ "$*" == *"f-bad-sha256"* ]]; then
    AWS_CODE=254; AWS_OUT='404 Not Found'
  elif [ "$2" = head-object ] && [[ "$*" == *"--checksum-mode ENABLED"* ]]; then
    AWS_OUT='{"ChecksumCRC32":"c1==","ChecksumCRC32C":"c2==","ChecksumSHA1":"c3==","ChecksumSHA256":"c4==","ChecksumCRC64NVME":"abc123=="}'
  elif [ "$2" = get-object ] && [[ "$*" == *"--checksum-mode ENABLED"* ]]; then
    cp "${TEST_TMP}/s3c-v" "${@: -1}"
  fi
}
s3_signed_curl() {
  printf '<Error><Code>BadDigest</Code></Error>' > "${TEST_TMP}/curl.out"
  printf '400'
}
test_s3c1104
''')
        self.assertEqual(s3c1104_ok.returncode, 0, s3c1104_ok.stdout + s3c1104_ok.stderr)

    def test_s3c705_versioned_tag_count_after_restart_and_iam_gating(self):
        harness_body = r'''
source "$RUNNER"
ENDPOINT="http://example.invalid:9000"
new_bucket() { :; }
rm_bucket() { :; }
RESTARTED=0
POLICY_ALLOWS_TAGGING=0
restart_topology_nodes() { RESTARTED=1; }
aws_run() {
  local op="$2" ver="" prev="" arg=""
  for arg in "$@"; do
    if [ "$prev" = --version-id ]; then ver="$arg"; fi
    prev="$arg"
  done
  AWS_CODE=0; AWS_OUT='{}'
  case "$op" in
    put-bucket-versioning) ;;
    put-object)
      if [[ "$*" == *"k1=v1&k2=v2"* ]]; then AWS_OUT='{"VersionId":"ver-1"}'
      else AWS_OUT='{"VersionId":"ver-2"}'; fi
      ;;
    put-bucket-policy)
      if [[ "$*" == *"GetObjectVersionTagging"* ]]; then POLICY_ALLOWS_TAGGING=1
      else POLICY_ALLOWS_TAGGING=0; fi
      ;;
    get-object)
      if [ "$ver" = "ver-1" ]; then
        cp "${TEST_TMP}/s3c705-v1" "${@: -1}"
        if [ "$SCENARIO" = lost-after-restart ] && [ "$RESTARTED" -eq 1 ]; then
          AWS_OUT='{"ETag":"\"e1\""}'
        else
          AWS_OUT='{"ETag":"\"e1\"","TagCount":2}'
        fi
      else
        cp "${TEST_TMP}/s3c705-v2" "${@: -1}"
        AWS_OUT='{"ETag":"\"e2\"","TagCount":1}'
      fi
      ;;
    head-object)
      if [ "$ver" = "ver-1" ]; then
        if [ "$SCENARIO" = lost-after-restart ] && [ "$RESTARTED" -eq 1 ]; then
          AWS_OUT='{"ETag":"\"e1\""}'
        else
          AWS_OUT='{"ETag":"\"e1\"","TagCount":2}'
        fi
      else
        AWS_OUT='{"ETag":"\"e2\"","TagCount":1}'
      fi
      ;;
    get-object-tagging)
      AWS_OUT='{"TagSet":[{"Key":"k2","Value":"v2"},{"Key":"k1","Value":"v1"}]}'
      ;;
    *) echo "unexpected op: $op" >&2; return 1 ;;
  esac
}
curl() {
  local hdr="" out="" prev="" arg=""
  for arg in "$@"; do
    if [ "$prev" = -D ]; then hdr="$arg"; fi
    if [ "$prev" = -o ]; then out="$arg"; fi
    prev="$arg"
  done
  [ -z "$out" ] || cp "${TEST_TMP}/s3c705-v1" "$out"
  if [ "$POLICY_ALLOWS_TAGGING" -eq 1 ] || [ "$SCENARIO" = leak-without-perm ]; then
    printf 'HTTP/1.1 200 OK\r\nx-amz-tagging-count: 2\r\n\r\n' > "$hdr"
  else
    printf 'HTTP/1.1 200 OK\r\nContent-Length: 27\r\n\r\n' > "$hdr"
  fi
  printf '200'
}
test_s3c705
rc=$?
printf 'restarted=%s\n' "$RESTARTED"
exit "$rc"
'''
        for scenario, expect_ok in (("pass", True), ("leak-without-perm", False), ("lost-after-restart", False)):
            with self.subTest(scenario=scenario):
                run = subprocess.run(
                    ["bash", "-c", harness_body],
                    env={**os.environ, "RUNNER": str(SCRIPT), "SCENARIO": scenario},
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(run.returncode == 0, expect_ok, run.stdout + run.stderr)
                if expect_ok:
                    self.assertIn("restarted=1", run.stdout)


if __name__ == "__main__":
    unittest.main()
