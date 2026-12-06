"""Exercise the real Tier MQTT lifecycle with isolated command fixtures."""

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
CONTAINER_ID = "a" * 64


class TierMqttTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="tier-mqtt-test-")
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.bin = self.path / "bin"
        self.bin.mkdir()
        self.env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "TIER_SOURCE_ONLY": "1",
            "RUSTFS_TIER_TEST_TMP": str(self.path / "tmp"),
            "RUSTFS_TIER_ARTIFACTS_DIR": str(self.path / "artifacts"),
            "RUSTFS_HEAL_IP": "127.0.0.1",
            "RUSTFS_MQTT_PORT": "1883",
            "RUSTFS_TIER_MQTT_MODE": "auto",
            "MQTT_FIXTURE": str(self.path),
            "MQTT_FIXTURE_MODE": "ready",
        }
        self.command("mosquitto_sub", """
import json, os, pathlib, sys, time
root = pathlib.Path(os.environ['MQTT_FIXTURE'])
(root / 'subscriber-pid').write_text(str(os.getpid()))
mode = os.environ['MQTT_FIXTURE_MODE']
if mode == 'exit':
    print('Connection refused', file=sys.stderr, flush=True)
    raise SystemExit(1)
delivered_probe = None
while True:
    probe = root / 'probe'
    if mode == 'ready' and probe.exists():
        topic, payload = json.loads(probe.read_text())
        if delivered_probe is None and os.environ.get('MQTT_FIXTURE_INTERLEAVE'):
            print('rustfs/events early event', flush=True)
        delivered_probe = topic + ' ' + payload
        print(delivered_probe, flush=True)
        probe.unlink()
    release = root / 'deliver-late-probe'
    if delivered_probe and release.exists():
        release.unlink()
        print(delivered_probe, flush=True)
        print('rustfs/events late event', flush=True)
    time.sleep(0.01)
""")
        self.command("mosquitto_pub", """
import json, os, pathlib, sys
root = pathlib.Path(os.environ['MQTT_FIXTURE'])
args = sys.argv[1:]
pending = root / 'probe-writing'
pending.write_text(json.dumps([args[args.index('-t') + 1], args[args.index('-m') + 1]]))
pending.replace(root / 'probe')
""")
        self.command("docker", f"""
import json, os, pathlib, sys
root = pathlib.Path(os.environ['MQTT_FIXTURE'])
args = sys.argv[1:]
with (root / 'docker-calls').open('a') as out:
    out.write(json.dumps(args) + '\\n')
if args[0] == 'run':
    pathlib.Path(args[args.index('--cidfile') + 1]).write_text('{CONTAINER_ID}\\n')
    if os.environ.get('MQTT_FIXTURE_DOCKER_FAIL'):
        print('cannot bind published port', file=sys.stderr)
        raise SystemExit(125)
    (root / 'port-open').touch()
    print('{CONTAINER_ID}')
elif args[0] == 'logs':
    print('broker lifecycle diagnostic')
elif args[0] == 'rm' and os.environ.get('MQTT_FIXTURE_CLEANUP_FAIL'):
    raise SystemExit(1)
""")

    def command(self, name, body):
        path = self.bin / name
        path.write_text(f"#!{sys.executable}\n" + body)
        path.chmod(0o755)

    def run_shell(self, body, **env):
        script = f"""
source {shlex.quote(str(ROOT / 'rustfs-tier-test.sh'))}
init_artifacts
{body}
"""
        return subprocess.run(
            ["bash", "-c", script], env={**self.env, **env}, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=25,
        )

    def docker_calls(self):
        path = self.path / "docker-calls"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def assert_subscriber_stopped(self):
        pid_file = self.path / "subscriber-pid"
        if pid_file.exists():
            with self.assertRaises(ProcessLookupError):
                os.kill(int(pid_file.read_text()), 0)

    def test_readiness_preserves_events_and_excludes_late_probes(self):
        result = self.run_shell("""
mqtt_port_open() { return 0; }
mqtt_prepare
touch "$MQTT_FIXTURE/deliver-late-probe"
wait_mqtt 1 'late event' || exit 1
""", MQTT_FIXTURE_INTERLEAVE="1")
        self.assertEqual(result.returncode, 0, result.stdout)
        events = (self.path / "tmp/rustfs-mqtt-events.jsonl").read_text().splitlines()
        self.assertEqual(events, ["rustfs/events early event", "rustfs/events late event"])
        self.assert_subscriber_stopped()

    def test_existing_broker_requires_delivery_and_is_not_removed(self):
        result = self.run_shell("mqtt_port_open() { return 0; }; mqtt_prepare")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("publish/subscribe readiness passed", result.stdout)
        self.assertEqual(self.docker_calls(), [])
        self.assertEqual((self.path / "tmp/rustfs-mqtt-events.jsonl").read_text(), "")
        self.assert_subscriber_stopped()

    def test_source_procedure_provisions_the_same_mqtt_target_it_enables(self):
        result = self.run_shell("""
for VALIDATION_CASE in source-procedure.tier.tier-102 source-procedure.tier.aud-103; do
  case_uses_mqtt || exit 2
  rustfs_config_body /data/test | grep -qx RUSTFS_NOTIFY_MQTT_ENABLE_PRIMARY=true || exit 3
done
for VALIDATION_CASE in tiering.transition-and-restore events.delivery audit.request-correlation; do
  if case_uses_mqtt; then exit 4; fi
  rustfs_config_body /data/test | grep -qx RUSTFS_NOTIFY_MQTT_ENABLE_PRIMARY=false || exit 5
done
""")
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_interrupted_validation_records_teardown_result(self):
        for outcome in ("PASS", "FAIL"):
            with self.subTest(outcome=outcome):
                result = self.run_shell("""
VALIDATION_ENV_ACTIVE=1
CURRENT_TOPOLOGY=single-single
env_teardown() { test "$TEARDOWN" = PASS; }
validation_write_result() { echo "$1/$3" > "$MQTT_FIXTURE/result"; }
exit 19
""", TEARDOWN=outcome)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual((self.path / "result").read_text().strip(), f"INFRA_ERROR/{outcome}")

    def test_missing_external_broker_fails_before_subscriber_start(self):
        result = self.run_shell(
            "mqtt_port_open() { return 1; }; mqtt_prepare",
            RUSTFS_TIER_MQTT_MODE="external",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("MQTT prerequisite unavailable", result.stdout)
        self.assertFalse((self.path / "subscriber-pid").exists())
        self.assertEqual(self.docker_calls(), [])

    def test_main_rejects_missing_dependency_before_node_setup(self):
        result = self.run_shell("""
need_cmd() { :; }
resolve_rc_binary() { RC_BIN=/bin/true; }
write_provenance() { :; }
verify_rc_digest() { :; }
mqtt_port_open() { return 1; }
env_setup() { touch "$MQTT_FIXTURE/node-was-modified"; exit 99; }
main --topology single-single -y --package-url https://example.invalid/rustfs.deb
""", RUSTFS_TIER_MQTT_MODE="external")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("MQTT prerequisite unavailable", result.stdout)
        self.assertFalse((self.path / "node-was-modified").exists())

    def test_local_missing_broker_is_owned_and_cleaned_by_id(self):
        result = self.run_shell('mqtt_port_open() { test -f "$MQTT_FIXTURE/port-open"; }; mqtt_prepare')
        self.assertEqual(result.returncode, 0, result.stdout)
        calls = self.docker_calls()
        start = next(call for call in calls if call[0] == "run")
        self.assertIn("127.0.0.1:1883:1883", start)
        self.assertIn("eclipse-mosquitto:2", start)
        self.assertEqual([call for call in calls if call[0] == "rm"], [["rm", "-f", CONTAINER_ID]])
        self.assertFalse((self.path / "artifacts/mqtt-container-id").exists())
        self.assertIn("broker lifecycle", (self.path / "artifacts/logs/mqtt-broker.log").read_text())
        self.assert_subscriber_stopped()

    def test_failed_container_start_retains_diagnostic_and_cleans_receipt(self):
        result = self.run_shell(
            "mqtt_port_open() { return 1; }; mqtt_prepare", MQTT_FIXTURE_DOCKER_FAIL="1",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("MQTT broker startup failed", result.stdout)
        self.assertIn(["rm", "-f", CONTAINER_ID], self.docker_calls())
        self.assertIn("cannot bind", (self.path / "artifacts/logs/mqtt-broker-start.log").read_text())

    def test_term_cleans_only_owned_container_and_preserves_exit_status(self):
        result = self.run_shell('mqtt_port_open() { test -f "$MQTT_FIXTURE/port-open"; }; mqtt_prepare; kill -TERM $$')
        self.assertEqual(result.returncode, 143, result.stdout)
        self.assertEqual([call for call in self.docker_calls() if call[0] == "rm"], [["rm", "-f", CONTAINER_ID]])
        self.assert_subscriber_stopped()

    def test_invalid_container_receipt_is_never_used_for_deletion(self):
        result = self.run_shell('MQTT_BROKER_OWNED=1; printf "someone-elses-container" > "$MQTT_CIDFILE"')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing cleanup", result.stdout)
        self.assertEqual(self.docker_calls(), [])

    def test_failed_cleanup_preserves_receipt_for_a_later_recovery(self):
        result = self.run_shell(
            'mqtt_port_open() { test -f "$MQTT_FIXTURE/port-open"; }; mqtt_prepare',
            MQTT_FIXTURE_CLEANUP_FAIL="1",
        )
        self.assertNotEqual(result.returncode, 0)
        receipt = self.path / "artifacts/mqtt-container-id"
        self.assertEqual(receipt.read_text().strip(), CONTAINER_ID)
        recovered = self.run_shell("MQTT_BROKER_OWNED=1; mqtt_broker_stop")
        self.assertEqual(recovered.returncode, 0, recovered.stdout)
        self.assertFalse(receipt.exists())
        self.assertEqual([call for call in self.docker_calls() if call[0] == "rm"], [["rm", "-f", CONTAINER_ID]] * 2)

    def test_subscriber_exit_does_not_report_started(self):
        result = self.run_shell("mqtt_port_open() { return 0; }; mqtt_prepare", MQTT_FIXTURE_MODE="exit")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("subscriber exited before readiness", result.stdout)
        self.assertNotIn("readiness passed", result.stdout)
        self.assertIn("Connection refused", (self.path / "artifacts/logs/mqtt-preflight.log").read_text())
        self.assert_subscriber_stopped()

    def test_live_subscriber_without_delivery_is_not_ready(self):
        result = self.run_shell(
            "sleep() { SECONDS=$((SECONDS + 15)); command sleep 0.02; }; mqtt_start",
            MQTT_FIXTURE_MODE="quiet",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("readiness timed out", result.stdout)
        self.assertNotIn("readiness passed", result.stdout)
        self.assert_subscriber_stopped()

    def test_cleanup_preserves_unrelated_subscriber(self):
        other = subprocess.Popen(
            [str(self.bin / "mosquitto_sub")], env={**self.env, "MQTT_FIXTURE_MODE": "quiet"},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            result = self.run_shell("mqtt_start; mqtt_stop; mqtt_stop")
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertIsNone(other.poll(), "cleanup terminated an unrelated subscriber")
        finally:
            other.terminate()
            other.wait(timeout=5)

    def test_remote_missing_broker_is_not_created_locally(self):
        result = self.run_shell("mqtt_port_open() { return 1; }; mqtt_prepare", RUSTFS_HEAL_IP="192.0.2.1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not a local bind address", result.stdout)
        self.assertEqual(self.docker_calls(), [])

    def test_vm_network_failure_stops_before_destructive_setup(self):
        self.command("ssh", "import sys; print('Connection timed out', file=sys.stderr); raise SystemExit(1)\n")
        result = self.run_shell('cleanup_node() { touch "$MQTT_FIXTURE/node-was-modified"; }; env_setup single-single')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unreachable from", result.stdout)
        self.assertFalse((self.path / "node-was-modified").exists())
        self.assertIn("Connection timed out", next((self.path / "artifacts/logs").glob("mqtt-network-*.log")).read_text())

    def test_module_failure_diagnostics_are_retained_and_filtered(self):
        self.command("ssh", """
print('mqtt target state target_id=primary:mqtt state=connect_timeout')
print('Local notification runtime failed: primary:mqtt: initialization failed')
print('Local notification runtime failed secret=do-not-copy-this')
print('unrelated startup configuration do-not-copy-that')
""")
        result = self.run_shell("CURRENT_TOPOLOGY=single-single; capture_module_startup_diagnostics")
        self.assertEqual(result.returncode, 0, result.stdout)
        files = list((self.path / "artifacts/logs").glob("module-startup-*.log"))
        self.assertEqual(len(files), 2)
        for path in files:
            text = path.read_text()
            self.assertIn("state=connect_timeout", text)
            self.assertIn("primary:mqtt: initialization failed", text)
            self.assertNotIn("do-not-copy", text)

    def test_aud106_waits_for_audit_and_rejects_leaked_presigned_signature(self):
        result = self.run_shell("""
new_bucket() { :; }
rm_bucket() { :; }
make_test_file() { printf 'x' > "$1"; }
aws_run() { AWS_CODE=0; AWS_OUT='{}'; }
aws() { echo "http://source.test:9000/aud106-b1/f1?X-Amz-Signature=0123456789abcdef0123456789abcdef"; }
curl() { printf '200'; }
wait_audit() {
  printf '{"bucket":"aud106-b1","query":"X-Amz-Signature=0123456789abcdef0123456789abcdef"}\\n' > "${AUDIT_EVENTS}"
  return 0
}
test_aud106
""")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("leaks raw X-Amz-Signature", result.stdout)

    def test_tier102_fails_when_bad_credentials_accepted(self):
        result = self.run_shell("""
rc_run() { RC_CODE=0; RC_OUT='{"name":"WARM","secretKey": "REDACTED"}'; }
admin_api() { printf '200' > "${ADMIN_API_CODE_FILE}"; printf '{"secretKey":"REDACTED"}'; }
add_tier() { RC_CODE=0; RC_OUT='added'; }
remove_tier() { return 0; }
test_tier102
""")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid credentials unexpectedly succeeded", result.stdout)

    def run_tier103(self, tiers, health=200):
        return self.run_shell("""
admin_api() {
  printf '200' > "$ADMIN_API_CODE_FILE"
  case "$1 $2" in
    "PUT /rustfs/admin/v3/add-service-accounts")
      printf '%s' '{"credentials":{"accessKey":"rotated-id","secretKey":"fixture-secret"}}' ;;
    "GET /rustfs/admin/v3/tier/WARM") printf '%s' "$HEALTH_CODE" > "$ADMIN_API_CODE_FILE" ;;
    "GET /rustfs/admin/v3/tier") printf '%s' "$TIER_LIST" ;;
    "DELETE /rustfs/admin/v3/delete-service-account") echo 'deleted test account' ;;
    *) return 1 ;;
  esac
}
rc_run() { RC_CODE=0; RC_OUT=''; }
new_bucket() { :; }
make_test_file() { :; }
aws_run() { AWS_CODE=0; AWS_OUT='{"StorageClass":"WARM"}'; }
run_transition() { echo '{"job_id":"transition-103"}'; }
wait_transition_job() { printf '%s' "$1" > "$MQTT_FIXTURE/completed-job"; }
rm_bucket() { :; }
test_tier103
""", TIER_LIST=json.dumps(tiers), HEALTH_CODE=str(health))

    def test_tier103_checks_rotation_and_runs_transition_after_an_empty_health_response(self):
        tier = {"type": "rustfs", "rustfs": {"name": "WARM", "accessKey": "rotated-id", "secretKey": "REDACTED"}}
        result = self.run_tier103([tier])
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual((self.path / "completed-job").read_text(), "transition-103")

    def test_tier103_rejects_unverified_credentials_before_transition(self):
        good = {"name": "WARM", "accessKey": "rotated-id", "secretKey": "REDACTED"}
        for health, entries in (
            (503, [good]),
            (200, []),
            (200, [dict(good, name="COLD")]),
            (200, [dict(good, accessKey="previous-id")]),
            (200, [dict(good, secretKey="fixture-secret")]),
            (200, [good, good]),
        ):
            with self.subTest(health=health, entries=len(entries)):
                result = self.run_tier103([{"type": "rustfs", "rustfs": item} for item in entries], health)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.path / "completed-job").exists())
                self.assertNotIn("rotated-id", result.stdout)
                self.assertNotIn("fixture-secret", result.stdout)

    def test_evt103_verifies_mqtt_delivery_in_full_suite(self):
        result = self.run_shell("""
VALIDATION_CASE=""
new_bucket() { :; }
rm_bucket() { :; }
make_test_file() { printf 'x' > "$1"; }
aws_run() { AWS_CODE=0; AWS_OUT='{}'; }
rc_run() { RC_CODE=0; RC_OUT=''; }
get_first_arn() { echo "arn:rustfs:sqs::primary:webhook"; }
get_mqtt_arn() { echo "arn:rustfs:sqs::primary:mqtt"; }
wait_notify() {
  printf '{"EventName":"s3:ObjectCreated:Put","bucket":"evt103-b1","key":"a/b.txt","etag":"e1"}\\n' > "${NOTIFY_EVENTS}"
  return 0
}
wait_mqtt() {
  printf 'rustfs/events {"bucket":"evt103-b1","key":"mqtt/c.txt"}\\n' > "${MQTT_EVENTS}"
  return 0
}
test_evt103
""")
        self.assertEqual(result.returncode, 0, result.stdout)


if __name__ == "__main__":
    unittest.main()
