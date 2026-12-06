#!/usr/bin/env python3
"""Exercise the heal disk-usage monitor against bind-mounted data paths."""

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import unittest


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

    def test_step6_and_step7_reject_stopped_nongrowth_and_residue_and_use_endpoint(self):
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

        # 4) step7 HEAL-STEP 8 passes --endpoint-url to aws and HEAL-STEP 9 dies on residue
        with tempfile.TemporaryDirectory() as directory:
            aws_log = Path(directory) / "aws.log"
            step7_residue = subprocess.run(
                ["bash", "-c", base + common + f'''
admin_api() {{ printf '{{"summary":"finished","progress":{{"objectsFailed":0}},"items":[{{"bucket":"b1"}}]}}'; }}
node_used_gb() {{ echo 15; }}
aws() {{ printf '%s\\n' "$*" > "{aws_log}"; return 0; }}
ssh() {{ printf '/data/rustfs1/mnmd/b1/obj/xl.meta.bkp\\n'; }}
step7_analyze_results
'''],
                capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(step7_residue.returncode, 0)
            self.assertIn("HEAL-STEP 9 rollback-backup residue", step7_residue.stderr)
            self.assertIn("--endpoint-url http://rustfs-node1:9000", aws_log.read_text())

            # 5) step7 HEAL-STEP 9 also searches for and dies on xl.meta.overwrite-aborted residue
            ssh_log = Path(directory) / "ssh.log"
            step7_receipt = subprocess.run(
                ["bash", "-c", base + common + f'''
admin_api() {{ printf '{{"summary":"finished","progress":{{"objectsFailed":0}},"items":[{{"bucket":"b1"}}]}}'; }}
node_used_gb() {{ echo 15; }}
aws() {{ return 0; }}
ssh() {{ printf '%s\\n' "${{*: -1}}" >> "{ssh_log}"; printf '/data/rustfs1/mnmd/b1/obj/dir/xl.meta.overwrite-aborted\\n'; }}
step7_analyze_results
'''],
                capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(step7_receipt.returncode, 0)
            self.assertIn("xl.meta.overwrite-aborted", step7_receipt.stderr)
            self.assertIn("-name 'xl.meta.overwrite-aborted'", ssh_log.read_text())


if __name__ == "__main__":
    unittest.main()
