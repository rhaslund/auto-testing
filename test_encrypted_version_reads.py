import contextlib
import io
import pathlib
import subprocess
import unittest

from scripts import encrypted_version_reads as reads


class Versions:
    """A versioned endpoint fixture. Store the bytes from each actual test PUT."""

    def __init__(self):
        self.stored = {}
        self.mutation = None

    def request(self, method, path, query="", body=None, headers=None):
        if method == "PUT":
            version = f"id-{len(self.stored) + 1}"
            self.stored[version] = (body, headers)
            return 200, {**reads.sse.projection_kms("key"), "x-amz-version-id": version}, b""
        latest = list(self.stored)[-1]
        version = query.split("=", 1)[1] if query else latest
        data, written = self.stored[latest if self.mutation == "serve-current" else version]
        raw_length = len(data)
        result = {**reads.sse.projection_kms("key"), "x-amz-version-id": version,
                  "x-amz-meta-sample": written["x-amz-meta-sample"]}
        if version == "id-1" and self.mutation != "false-transition":
            result["x-amz-storage-class"] = "ARCHIVE"
        ranged = headers and "range" in headers
        if ranged:
            start, end = map(int, headers["range"].split("=", 1)[1].split("-"))
            data = data[start:end + 1]
            result["content-range"] = f"bytes {start}-{end}/{raw_length}"
            if self.mutation == "range-from-wrong-offset":
                data = self.stored[version][0][start - 1:end]
            if self.mutation == "wrong-range-total":
                result["content-range"] = f"bytes {start}-{end}/{raw_length + 1}"
        if self.mutation == "bad-full-hash" and not ranged:
            data = data[:-1] + bytes([data[-1] ^ 1])
        if self.mutation == "wrong-key":
            result[reads.sse.SSE_KEY_ID] = "other"
        if self.mutation == "wrong-version":
            result["x-amz-version-id"] = latest
        result["content-length"] = str(len(data))
        return 206 if ranged else 200, result, b"" if method == "HEAD" else data


class EncryptedVersionTests(unittest.TestCase):
    def setUp(self):
        self.client = Versions()
        self.old = reads.write(self.client, "bucket", "key", "v1")
        self.new = reads.write(self.client, "bucket", "key", "v2")

    def test_versioned_reads(self):
        self.assertNotEqual(self.old, self.new)
        with contextlib.redirect_stderr(io.StringIO()):
            reads.verify(self.client, "bucket", "key", "v1", self.old, "ARCHIVE")
            reads.verify(self.client, "bucket", "key", "v2", self.new, "STANDARD")
            reads.verify(self.client, "bucket", "key", "v2", self.new, "STANDARD", latest=True)

    def test_read_oracles_reject_counterexamples(self):
        for mutation, reason in (("false-transition", "storage class"), ("serve-current", "user metadata"),
                                 ("bad-full-hash", "plaintext SHA-256"), ("range-from-wrong-offset", "plaintext SHA-256"),
                                 ("wrong-range-total", "Content-Range"), ("wrong-version", "VersionId"),
                                 ("wrong-key", "encryption headers")):
            with self.subTest(mutation=mutation), self.assertRaisesRegex(reads.sse.CaseFailed, reason):
                self.client.mutation = mutation
                reads.verify(self.client, "bucket", "key", "v1", self.old, "ARCHIVE")

    def test_acknowledged_write_requires_non_null_version(self):
        class NoVersion:
            def request(self, *args, **kwargs):
                return 200, {**reads.sse.projection_kms("key"), "x-amz-version-id": "null"}, b""
        with self.assertRaisesRegex(reads.sse.CaseFailed, "VersionId"):
            reads.write(NoVersion(), "bucket", "key", "v1")


ROOT = pathlib.Path(__file__).resolve().parent


class SuiteCounterexamples(unittest.TestCase):
    def shell_case(self, script, expected):
        result = subprocess.run(["bash", "-c", script], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(expected, result.stdout + result.stderr)

    def test_rotate_acknowledged_without_new_generation(self):
        self.shell_case('''
            source ./rustfs-kms-test.sh
            aws_run() { AWS_CODE=0; }
            python3() { echo receipt; }
            kms204_key_generation() { echo 1; }
            admin_api() { echo '{"success":true,"key_id":"key"}'; }
            admin_api_code() { echo 200; }
            kms204_version_roundtrip bucket key
        ''', "generation stayed at 1")

    def test_cold_evidence_rejects_mutations(self):
        script = '''
            export TIER_SOURCE_ONLY=1
            source ./rustfs-tier-test.sh
            new_remote_bucket() { :; }; wait_remote_state() { :; }; add_tier() { :; }; new_bucket() { :; }
            rc_run() { RC_CODE=0; RC_OUT='{"key_id":"key"}'; }; assert_rc_ok() { :; }
            python3() { if [ "$2" = put ]; then echo "id-$6"; fi; }
            aws_run() { AWS_CODE=0; AWS_OUT="$(jq -nc --arg tier "$tier" '{StorageClass:$tier,VersionId:"id-v1"}')"; }
            run_transition() { echo '{"state":"completed","report":{}}'; }
            aws_target_run_with_timeout() {
              local content=remote
              if [ "$mutation" = empty ]; then content=""; fi
              if [ "$mutation" = corrupt ] && [ "$pass" = 2 ]; then content=broken; fi
              printf '%s' "$content" > "${@: -1}"
              AWS_CODE=0; AWS_OUT="$(jq -nc --argjson bytes "${#content}" '{ContentLength:$bytes}')"
            }
            read_remote_tier_keys() { local id=stable; if [ "$mutation" = replace ]; then id=$pass; fi; REMOTE_TIER_KEYS="$(jq -nc --arg id "cold-$id" '[$id]')"; }
            test_tier108
        '''
        for mutation, reason in (("empty", "cold object is empty"), ("corrupt", "retry replaced"), ("replace", "retry replaced")):
            with self.subTest(mutation=mutation):
                self.shell_case(f"mutation={mutation}\n" + script, reason)
