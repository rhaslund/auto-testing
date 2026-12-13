#!/usr/bin/env python3
"""Run the real replicated-delete case without a cluster."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent


class ReplicationSetupTests(unittest.TestCase):
    @staticmethod
    def executable(directory, name, body):
        path = directory / name
        path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
        path.chmod(0o755)

    def test_install_passes_noninteractive_to_dpkg_as_root_and_with_sudo(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for command in ("curl", "install", "rm", "systemctl"):
                self.executable(directory, command, "exit 0")
            self.executable(directory, "id", 'echo "$TEST_UID"')
            self.executable(directory, "sudo", '[ "$1" = -n ] || exit 2\nshift\nexec env "$@"')
            self.executable(directory, "dpkg", 'printf "%s %s\\n" "$DEBIAN_FRONTEND" "$*" > "$RECEIPT"')
            package = directory / "fixture.deb"
            package.touch()
            receipt = directory / "receipt"
            script = '''
source "$1/rustfs-replication-test.sh"
run_remote_all() { bash -s; }
PACKAGES_DIR="$2"
PACKAGE_FILE=fixture.deb
PACKAGE_URL=http://127.0.0.1/fixture.deb
install_package_all
'''
            for uid in ("0", "1000"):
                with self.subTest(uid=uid):
                    receipt.unlink(missing_ok=True)
                    env = {**os.environ, "PATH": f"{directory}:{os.environ['PATH']}",
                           "TEST_UID": uid, "RECEIPT": str(receipt)}
                    result = subprocess.run(["bash", "-c", script, "_", str(ROOT), str(directory)],
                                            env=env, capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(receipt.read_text().strip(), f"noninteractive --force-confnew -i {package}")

    def test_failed_install_stops_setup_and_records_teardown_from_every_node(self):
        case = "bucket-replication.source-versioning-required"
        head = subprocess.check_output(["git", "-C", ROOT, "rev-parse", "HEAD"], text=True).strip()
        for fail_cleanup in (False, True):
            with self.subTest(fail_cleanup=fail_cleanup), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                self.executable(directory, "rc", "exit 0")
                self.executable(directory, "ssh", '''
case "$*" in
  *'bash -s')
    body=$(cat)
    case "$body" in
      *'dpkg --force-confnew'*) touch "$TRACE/failed-install"; exit 48 ;;
      *'systemctl stop '*)
        if [ -f "$TRACE/failed-install" ]; then
          printf '%s\\n' "$*" >> "$TRACE/cleanup"
          case "$FAIL_CLEANUP:$*" in 1:*vm000*) exit 49 ;; esac
        fi ;;
    esac ;;
  *) touch "$TRACE/unexpected-service-command"; exit 47 ;;
esac
''')
                manifest = directory / "candidate.json"
                manifest.write_text(json.dumps({"source_sha": "a" * 40, "binary_sha256": "b" * 64,
                                                "package_sha256": "c" * 64, "package_url": "http://127.0.0.1/test.deb"}))
                artifacts = directory / "results"
                env = {**os.environ, "PATH": f"{directory}:{os.environ['PATH']}", "TRACE": str(directory),
                       "FAIL_CLEANUP": str(int(fail_cleanup)), "PYTHONDONTWRITEBYTECODE": "1"}
                result = subprocess.run(
                    ["bash", ROOT / "scripts/validation_replication/run_case.sh", "--validation-case", case,
                     "--candidate-manifest", manifest, "--testing-commit", head, "--validation-artifacts-dir", artifacts],
                    env=env, capture_output=True, text=True, timeout=20)
                self.assertNotEqual(result.returncode, 0)
                record = json.loads((artifacts / "cases" / f"{case}.json").read_text())
                self.assertEqual(record["verdict"], "INFRA_ERROR")
                self.assertEqual(record["cleanup_status"], "FAIL" if fail_cleanup else "PASS")
                self.assertIsNone(record["provenance"]["binary_sha256"])
                self.assertEqual(record["evidence"], [f"evidence/{case}/{step}.log" for step in ("setup", "teardown")])
                self.assertFalse((directory / "unexpected-service-command").exists())
                cleanups = (directory / "cleanup").read_text().splitlines()
                self.assertEqual(len(cleanups), 4)
                for node in ("vm000", "vm001", "vm002", "vm003"):
                    self.assertTrue(any(node in call for call in cleanups))


class ReplicatedDeleteTests(unittest.TestCase):
    def run_case(self, mode):
        source = (ROOT / "rustfs-replication-test.sh").read_text()
        case = source[source.index("test_rep110() {"):source.index("\ntest_rep111() {")]
        harness = r'''
set -u
SITE2_ENDPOINT=http://target:19000
TEST_TMP=/unused
new_versioned_bucket() { :; }
register_replication_target() { echo arn:test; }
put_replication_rule() { :; }
make_test_file() { :; }
rm_bucket_force() { :; }
aws_wait_ep() { [ "$1" = "$SITE2_ENDPOINT" ]; }
wait_for_delete_marker() { [ "$1" = "$SITE2_ENDPOINT" ]; }
assert_aws_ok() { [ "$AWS_CODE" -eq 0 ]; }
aws_run() {
  case "$2" in
    put-object|delete-object) AWS_CODE=0; AWS_OUT='{}' ;;
    *) AWS_CODE=254; AWS_OUT='NoSuchBucket (source endpoint)' ;;
  esac
}
aws_run_site2() {
  case "$2" in
    head-object)
      AWS_CODE=254
      AWS_OUT='Not Found'
      [ "$CASE_MODE" != head_error ] || AWS_OUT='ServiceUnavailable'
      ;;
    list-objects-v2)
      AWS_CODE=0
      AWS_OUT='{}'
      [ "$CASE_MODE" != listed ] || AWS_OUT='{"Contents":[{"Key":"gone.txt"}]}'
      [ "$CASE_MODE" != list_error ] || AWS_CODE=254
      ;;
    *) return 99 ;;
  esac
  return 0
}
'''
        return subprocess.run(["bash", "-c", harness + case + "\ntest_rep110\n"],
                              env={**os.environ, "CASE_MODE": mode}, capture_output=True,
                              text=True, timeout=5)

    def test_checks_the_target_endpoint(self):
        result = self.run_case("deleted")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_rejects_remaining_object(self):
        self.assertNotEqual(self.run_case("listed").returncode, 0)

    def test_rejects_head_failure_other_than_not_found(self):
        self.assertNotEqual(self.run_case("head_error").returncode, 0)

    def test_rejects_failed_listing_even_with_empty_json(self):
        self.assertNotEqual(self.run_case("list_error").returncode, 0)


class ReplicaDeleteMarkerRedeliveryTests(unittest.TestCase):
    def run_case(self, helper_status):
        source = (ROOT / "rustfs-replication-test.sh").read_text()
        case = source[source.index("test_rep114() {"):source.index("\n# ==================== Site replication test cases")]
        harness = r"""
set -u
SCRIPT_DIR=/suite
API_ENDPOINT=http://source:9000
SITE2_ENDPOINT=http://target:19000
ACCESS_KEY=access
SECRET_KEY=secret
REGION=us-east-1
python3() { printf '%s %s\n' "${RUSTFS_ACCESS_KEY}:${RUSTFS_SECRET_KEY}" "$*"; return "${HELPER_STATUS}"; }
"""
        return subprocess.run(["bash", "-c", harness + case + "\ntest_rep114\n"],
                              env={**os.environ, "HELPER_STATUS": str(helper_status)},
                              capture_output=True, text=True, timeout=5)

    def test_plays_the_replica_request_against_the_target_site(self):
        result = self.run_case(0)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            result.stdout.strip(),
            "access:secret /suite/scripts/replica_delete_marker_redelivery.py "
            "--endpoint http://target:19000 --case REP-114")

    def test_every_helper_failure_is_a_failed_case(self):
        # run_test reads exit status 2 as UNSUPPORTED; 64 is the helper's usage error.
        for helper_status in (1, 2, 64):
            with self.subTest(helper_status=helper_status):
                self.assertEqual(self.run_case(helper_status).returncode, 1)

    def test_the_bucket_suite_runs_the_case(self):
        source = (ROOT / "rustfs-replication-test.sh").read_text()
        suite = source[source.index("run_all_bucket_tests() {"):source.index("\ntest_rep101() {")]
        self.assertIn('run_test REP-114 "ReplicaDeleteMarkerRedelivery"', suite)


class SiteReplicationTests(unittest.TestCase):
    SITE101_HARNESS = r"""
API_ENDPOINT=http://first
SITE2_ENDPOINT=http://second
SITE1_NAME=site1
SITE2_NAME=site2
endpoint_host_prefix() { echo site; }
site_add_payload() { echo '{}'; }
signed_request() { echo '{"success":true}'; }
signed_code() { echo 200; }
admin_api() { echo "$FIRST"; }
site2_admin_api() { echo "$SECOND"; }
"""
    SITE101_NAMES = ("site1", "site2")

    def run_site101(self, first, second):
        source = (ROOT / "rustfs-replication-test.sh").read_text()
        case = source[source.index("test_site101() {"):source.index("\n# admin_wait_user")]
        return subprocess.run(
            ["bash", "-c", self.SITE101_HARNESS + case + "\ntest_site101"],
            env={**os.environ, "FIRST": first, "SECOND": second},
            capture_output=True, text=True, timeout=10,
        )

    def site_info(self, own, ids=("a", "b"), names=SITE101_NAMES):
        sites = [{"deploymentID": value, "name": name} for value, name in zip(ids, names)]
        return json.dumps({"enabled": True, "name": own, "sites": sites})

    def test_both_sites_report_exactly_two_distinct_deployments(self):
        valid = ["a", "b"]
        padded_ids, padded_names = [*valid, ""], [*self.SITE101_NAMES, "site3"]
        cases = (
            (self.site_info("site1"), self.site_info("site2"), True),
            (self.site_info("site1", padded_ids, padded_names), self.site_info("site2"), False),
            (self.site_info("site1"), self.site_info("site2", padded_ids, padded_names), False),
            (self.site_info("site1"), self.site_info("site2", ["a", "a"]), False),
        )
        for first, second, passes in cases:
            with self.subTest(first=first, second=second):
                result = self.run_site101(first, second)
                self.assertEqual(result.returncode == 0, passes, result.stdout + result.stderr)

    def test_both_sites_carry_the_names_the_add_request_gave(self):
        # The site that receives `add` kept a name inferred from its endpoint host on itself and on its peer.
        inferred = ("127.0.0.1", "site2")
        cases = (
            ("receiving site keeps an inferred name",
             self.site_info("127.0.0.1", names=inferred), self.site_info("site2", names=inferred)),
            ("only the peer's view lists the inferred name",
             self.site_info("site1"), self.site_info("site2", names=inferred)),
            ("receiving site reports another site's name as its own",
             self.site_info("site2"), self.site_info("site2")),
            ("peer reports another site's name as its own",
             self.site_info("site1"), self.site_info("site1")),
            ("info carries no site names",
             json.dumps({"enabled": True, "sites": [{"deploymentID": "a"}, {"deploymentID": "b"}]}), self.site_info("site2")),
        )
        for label, first, second in cases:
            with self.subTest(label):
                result = self.run_site101(first, second)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("as the add request did", result.stdout)
        swapped = self.site_info("site1", names=("site2", "site1"))
        self.assertEqual(self.run_site101(swapped, self.site_info("site2")).returncode, 0, "site order is not significant")


class ReplicationPollingTests(unittest.TestCase):
    def test_exit_zero_with_false_response_cannot_satisfy_a_predicate(self):
        source = (ROOT / "rustfs-replication-test.sh").read_text()
        wait = source[source.index("aws_wait_ep() {"):source.index("\nwait_for_delete_marker() {")]
        harness = r"""
CONVERGE_TIMEOUT=2
CONVERGE_INTERVAL=1
REGION=us-east-1
timeout() { shift; "$@"; }
aws() { printf '%s\n' "$RESPONSE"; }
"""
        for response, expected in (("False", 1), ("false", 1), ("", 1), ("True", 0), ("true", 0)):
            with self.subTest(response=response):
                result = subprocess.run(
                    ["bash", "-c", harness + wait +
                     '\naws_wait_ep http://target:19000 "predicate" --expect-true s3api fake'],
                    env={**os.environ, "RESPONSE": response}, capture_output=True, text=True, timeout=6,
                )
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)


class JqBatchCompatibilityTests(unittest.TestCase):
    def test_nwise_batches_without_jq_private_builtin(self):
        helper = ROOT / "scripts/lib/jq_nwise.jq"
        result = subprocess.run(
            ["jq", "-nc", "-L", str(helper.parent),
             'include "jq_nwise"; [1,2,3,4,5] | nwise(2)'],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "[[1,2],[3,4],[5]]")

    def test_nwise_callers_stream_each_delete_batch(self):
        helper = ROOT / "scripts/lib/jq_nwise.jq"
        result = subprocess.run(
            ["jq", "-nc", "-L", str(helper.parent),
             'include "jq_nwise"; [1,2,3,4,5] | nwise(2)[] | {Objects: .}'],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.splitlines(),
            ['{"Objects":[1,2]}', '{"Objects":[3,4]}', '{"Objects":[5]}'],
        )


if __name__ == "__main__":
    unittest.main()
