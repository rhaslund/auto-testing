#!/usr/bin/env python3
"""Offline unit tests for ephyra_s3_explorer, MET-103, and obs_shutdown_audit."""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
import urllib.parse
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import ephyra_s3_explorer as explorer
from scripts import metrics_contract_probe as metrics_probe
from scripts import obs_shutdown_audit as obs_audit
from scripts import s3_compat_regressions as compat_regressions
from scripts.lib.s3_sigv4 import (
    CaseFailed,
    SigV4Client,
    crc32_ieee_b64,
    expand_host_pattern,
    resolve_endpoints,
    sha256_b64,
)
from test_s3_compat_regressions import _MockS3State, _QuietHTTPServer, _make_handler


class HostExpansionTests(unittest.TestCase):
    def test_expand_128_node_pattern(self) -> None:
        hosts = expand_host_pattern("http://b601-n{001...128}:9000")
        self.assertEqual(len(hosts), 128)
        self.assertEqual(hosts[0], "http://b601-n001:9000")
        self.assertEqual(hosts[8], "http://b601-n009:9000")
        self.assertEqual(hosts[99], "http://b601-n100:9000")
        self.assertEqual(hosts[-1], "http://b601-n128:9000")

    def test_expand_256_node_pattern(self) -> None:
        hosts = expand_host_pattern("http://n{001...256}:9000")
        self.assertEqual(len(hosts), 256)
        self.assertEqual(len(set(hosts)), 256)
        self.assertEqual(hosts[0], "http://n001:9000")
        self.assertEqual(hosts[99], "http://n100:9000")
        self.assertEqual(hosts[127], "http://n128:9000")
        self.assertEqual(hosts[-1], "http://n256:9000")

        bare = expand_host_pattern("n{001...256}")
        self.assertEqual(len(bare), 256)
        self.assertEqual(len(set(bare)), 256)
        self.assertEqual(bare[0], "n001")
        self.assertEqual(bare[-1], "n256")

    def test_resolve_endpoints_dedup_and_nested_braces(self) -> None:
        urls = resolve_endpoints(
            ["http://n001:9000, http://n002:9000"],
            ["http://n{001...004}:9000"],
        )
        self.assertEqual(
            urls,
            [
                "http://n001:9000",
                "http://n002:9000",
                "http://n003:9000",
                "http://n004:9000",
            ],
        )
        multi = expand_host_pattern("http://b602-n{001...002}:9000/data/rustfs{1...2}")
        self.assertEqual(
            multi,
            [
                "http://b602-n001:9000/data/rustfs1",
                "http://b602-n001:9000/data/rustfs2",
                "http://b602-n002:9000/data/rustfs1",
                "http://b602-n002:9000/data/rustfs2",
            ],
        )
        with self.assertRaises(ValueError):
            expand_host_pattern("http://n{010...001}:9000")


class S3ReferenceOracleTests(unittest.TestCase):
    def test_folded_common_prefixes_before_start_after(self) -> None:
        m = explorer.S3ReferenceModel()
        for k in ("dir/a/b/c/deep", "dir/a/b/c/deep2", "dir/a/d/leaf", "dir/a/z.txt"):
            self.assertEqual(m.put_object(k, k.encode()).status, 200)

        # "dir/a/b/" < "dir/a/b/c/deep" ('/'=47 < 'c'=99), so "dir/a/b/" must be skipped!
        res = m.list_objects_v2(prefix="dir/a/", delimiter="/", start_after="dir/a/b/c/deep", max_keys=100)
        self.assertEqual(res.common_prefixes, ["dir/a/d/"])
        self.assertEqual(res.contents, ["dir/a/z.txt"])

        res2 = m.list_objects_v2(prefix="dir/a/", delimiter="/", start_after="dir/a/a", max_keys=100)
        self.assertEqual(res2.common_prefixes, ["dir/a/b/", "dir/a/d/"])
        self.assertEqual(res2.contents, ["dir/a/z.txt"])

    def test_zero_byte_suffix_range_416_and_slice_rules(self) -> None:
        m = explorer.S3ReferenceModel()
        m.put_object("zero.bin", b"")
        for rng in ("bytes=-1", "bytes=-64", "bytes=0-0"):
            out = m.get_object("zero.bin", range_header=rng)
            self.assertEqual(out.status, 416)
            self.assertEqual(out.error_code, "InvalidRange")

        m.put_object("data.bin", b"0123456789")
        r_suf = m.get_object("data.bin", range_header="bytes=-4")
        self.assertEqual(r_suf.status, 206)
        self.assertEqual(r_suf.body, b"6789")
        self.assertEqual(m.get_object("data.bin", range_header="bytes=10-12").status, 416)

    def test_version_stack_and_delete_markers(self) -> None:
        m = explorer.S3ReferenceModel()
        m.enable_versioning()
        v1 = m.put_object("k", b"first").version_id
        v2 = m.put_object("k", b"second").version_id
        assert v1 and v2
        dm = m.delete_object("k")
        self.assertTrue(dm.is_delete_marker)
        self.assertEqual(m.get_object("k").status, 404)
        self.assertEqual(m.get_object("k", version_id=v1).body, b"first")
        self.assertEqual(m.get_object("k", version_id=dm.version_id).status, 405)
        # Deleting the delete marker restores v2 as latest.
        m.delete_object("k", version_id=dm.version_id)
        self.assertEqual(m.get_object("k").body, b"second")

    def test_ssec_validation_and_mpu_checksum_customer_key_gate(self) -> None:
        m = explorer.S3ReferenceModel()
        key = hashlib.sha256(b"key-1").digest()
        wrong = hashlib.sha256(b"key-2").digest()

        # Bad MD5 rejected
        bad_put = m.put_object("enc", b"secret", ssec_key=key, ssec_md5_override="bad==")
        self.assertEqual(bad_put.status, 400)
        self.assertEqual(m.put_object("enc", b"secret", ssec_key=key).status, 200)
        self.assertEqual(m.get_object("enc").status, 400)
        self.assertEqual(m.get_object("enc", ssec_key=wrong).status, 403)
        self.assertEqual(m.get_object("enc", ssec_key=key).body, b"secret")

        # SSE-C + CRC32 MPU requires customer key on CompleteMultipartUpload
        cr = m.create_multipart_upload("mpu.bin", checksum_algo="CRC32", ssec_key=key)
        uid = cr.upload_id
        assert uid
        p1 = b"A" * 1024
        p2 = b"B" * 1024
        ck1 = crc32_ieee_b64(p1)
        ck2 = crc32_ieee_b64(p2)
        e1 = m.upload_part("mpu.bin", uid, 1, p1, checksum_b64=ck1, ssec_key=key).etag
        e2 = m.upload_part("mpu.bin", uid, 2, p2, checksum_b64=ck2, ssec_key=key).etag
        assert e1 and e2
        # Bad checksum rejected
        self.assertEqual(m.upload_part("mpu.bin", uid, 2, p2, checksum_b64="AAAA", ssec_key=key).status, 400)
        # Keyless complete -> 400 InvalidRequest
        keyless = m.complete_multipart_upload("mpu.bin", uid, [(1, e1, ck1), (2, e2, ck2)], ssec_key=None)
        self.assertEqual(keyless.status, 400)
        self.assertEqual(keyless.error_code, "InvalidRequest")
        # With customer key -> 200
        ok = m.complete_multipart_upload("mpu.bin", uid, [(1, e1, ck1), (2, e2, ck2)], ssec_key=key)
        self.assertEqual(ok.status, 200)
        # Per-part checksum & cross-part seam Range GET
        g2 = m.get_object("mpu.bin", part_number=2, ssec_key=key)
        self.assertEqual(g2.part_checksum, ck2)
        seam = m.get_object("mpu.bin", range_header="bytes=1000-1047", ssec_key=key)
        self.assertEqual(seam.status, 206)
        self.assertEqual(seam.body, (b"A" * 24) + (b"B" * 24))

    def test_unordered_duplicate_delete_objects(self) -> None:
        m = explorer.S3ReferenceModel()
        m.put_object("a", b"1")
        m.put_object("b", b"2")
        m.put_object("keep", b"3")
        res = m.delete_objects([("b", None), ("missing", None), ("a", None), ("b", None), ("a", None)])
        self.assertEqual(res.status, 200)
        self.assertEqual(m.list_objects_v2().contents, ["keep"])

    def test_ssec_rejected_on_unencrypted_object_and_per_version_oracle(self) -> None:
        m = explorer.S3ReferenceModel()
        m.enable_versioning()
        key = hashlib.sha256(b"key-1").digest()

        v1 = m.put_object("v.bin", b"plain-v1").version_id
        v2 = m.put_object("v.bin", b"enc-v2", ssec_key=key).version_id
        assert v1 and v2

        # Sending SSE-C headers on an unencrypted object/version must fail with 400 InvalidRequest.
        bad_get = m.get_object("v.bin", version_id=v1, ssec_key=key)
        self.assertEqual(bad_get.status, 400)
        self.assertEqual(bad_get.error_code, "InvalidRequest")
        bad_head = m.head_object("v.bin", version_id=v1, ssec_key=key)
        self.assertEqual(bad_head.status, 400)
        self.assertEqual(bad_head.error_code, "InvalidRequest")

        # Reading v1 without SSE-C succeeds while v2 still requires SSE-C.
        ok_v1 = m.get_object("v.bin", version_id=v1)
        self.assertEqual(ok_v1.status, 200)
        self.assertEqual(ok_v1.body, b"plain-v1")
        self.assertEqual(m.get_object("v.bin", version_id=v2).status, 400)
        self.assertEqual(m.get_object("v.bin", version_id=v2, ssec_key=key).body, b"enc-v2")

        # Plaintext multipart upload rejects SSE-C headers on upload_part with 400 InvalidRequest.
        plain_up = m.create_multipart_upload("plain-mpu.bin")
        assert plain_up.upload_id
        bad_part = m.upload_part("plain-mpu.bin", plain_up.upload_id, 1, b"abc", ssec_key=key)
        self.assertEqual(bad_part.status, 400)
        self.assertEqual(bad_part.error_code, "InvalidRequest")


class ExplorerShrinkerAndReplayTests(unittest.TestCase):
    def test_ddmin_shrinker_finds_minimal_two_op_failure(self) -> None:
        ops = [explorer.S3Op("put", {"key": f"k{i}"}) for i in range(40)]
        ops[7] = explorer.S3Op("put", {"key": "trigger-a"})
        ops[29] = explorer.S3Op("get", {"key": "trigger-b"})

        def fails(seq: list[explorer.S3Op]) -> bool:
            seen_a = False
            for item in seq:
                if item.kind == "put" and item.params.get("key") == "trigger-a":
                    seen_a = True
                elif seen_a and item.kind == "get" and item.params.get("key") == "trigger-b":
                    return True
            return False

        shrunk = explorer.ddmin_shrink(ops, fails)
        self.assertEqual(len(shrunk), 2)
        self.assertEqual([op.params["key"] for op in shrunk], ["trigger-a", "trigger-b"])

    def test_seed_determinism_and_explorer_against_mock_cluster(self) -> None:
        ops_a = explorer.generate_op_trace(20261208, num_ops=16, mpu_part1_bytes=2048)
        ops_b = explorer.generate_op_trace(20261208, num_ops=16, mpu_part1_bytes=2048)
        self.assertEqual([op.to_dict() for op in ops_a], [op.to_dict() for op in ops_b])

        state = _MockS3State()
        srv1 = _QuietHTTPServer(("127.0.0.1", 0), _make_handler(state))
        srv2 = _QuietHTTPServer(("127.0.0.1", 0), _make_handler(state))
        t1 = threading.Thread(target=srv1.serve_forever, daemon=True)
        t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
        t1.start()
        t2.start()
        try:
            endpoints_arg = f"http://127.0.0.1:{srv1.server_port},http://127.0.0.1:{srv2.server_port}"
            with tempfile.TemporaryDirectory() as tmp:
                json_out = Path(tmp) / "explore.json"
                rc = explorer.main(
                    [
                        "--mode", "explore",
                        "--seed", "4242",
                        "--iterations", "3",
                        "--ops-per-trace", "14",
                        "--mpu-part1-bytes", "2048",
                        "--endpoints", endpoints_arg,
                        "--json-out", str(json_out),
                    ]
                )
                self.assertEqual(rc, 0)
                report = json.loads(json_out.read_text(encoding="utf-8"))
                self.assertEqual(report["status"], "PASS")
                self.assertEqual(report["endpoints_count"], 2)

                # Perf-cliff mode passes with generous gate, fails with strict impossible gate.
                perf_ok = Path(tmp) / "perf_ok.json"
                rc_perf = explorer.main(
                    [
                        "--mode", "perf-cliff",
                        "--endpoints", endpoints_arg,
                        "--prefix-depth", "3",
                        "--fanout-dirs", "4",
                        "--num-live-keys", "8",
                        "--tombstone-ratio-pct", "50",
                        "--max-keys", "2",
                        "--max-ms-per-key", "5000",
                        "--json-out", str(perf_ok),
                    ]
                )
                self.assertEqual(rc_perf, 0)
                perf_report = json.loads(perf_ok.read_text(encoding="utf-8"))
                self.assertTrue(perf_report["perf_cliff"]["gate_passed"])
                self.assertGreater(perf_report["perf_cliff"]["pages"], 1)

                rc_fail = explorer.main(
                    [
                        "--mode", "perf-cliff",
                        "--endpoints", endpoints_arg,
                        "--prefix-depth", "2",
                        "--fanout-dirs", "2",
                        "--num-live-keys", "4",
                        "--tombstone-ratio-pct", "50",
                        "--max-keys", "1",
                        "--max-ms-per-key", "0.0001",
                    ]
                )
                self.assertEqual(rc_fail, 1)
        finally:
            srv1.shutdown(); srv1.server_close(); t1.join(timeout=2)
            srv2.shutdown(); srv2.server_close(); t2.join(timeout=2)

    def test_explorer_shrinks_buggy_stub_and_replays_jsonl(self) -> None:
        state = _MockS3State(defect="zero_byte_suffix_range_200")
        srv = _QuietHTTPServer(("127.0.0.1", 0), _make_handler(state))
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ce_path = Path(tmp) / "counterexample.jsonl"
                rc = explorer.main(
                    [
                        "--mode", "explore",
                        "--seed", "99",
                        "--iterations", "1",
                        "--ops-per-trace", "12",
                        "--mpu-part1-bytes", "2048",
                        "--endpoints", f"http://127.0.0.1:{srv.server_port}",
                        "--counterexample-out", str(ce_path),
                    ]
                )
                self.assertEqual(rc, 1)
                self.assertTrue(ce_path.is_file())
                meta, shrunk_ops = explorer.load_counterexample_jsonl(ce_path)
                self.assertLessEqual(len(shrunk_ops), 3)
                self.assertGreaterEqual(meta["op_count"], 1)

                # Replay reproduces failure against buggy stub
                rc_rep_fail = explorer.main(
                    [
                        "--mode", "replay",
                        "--replay", str(ce_path),
                        "--endpoints", f"http://127.0.0.1:{srv.server_port}",
                    ]
                )
                self.assertEqual(rc_rep_fail, 1)

                # Replay passes once defect is fixed
                state.defect = None
                rc_rep_pass = explorer.main(
                    [
                        "--mode", "replay",
                        "--replay", str(ce_path),
                        "--endpoints", f"http://127.0.0.1:{srv.server_port}",
                    ]
                )
                self.assertEqual(rc_rep_pass, 0)
        finally:
            srv.shutdown(); srv.server_close(); t.join(timeout=2)

    def test_omitted_part_checksum_fails_unconditionally(self) -> None:
        for defect in ("omit_part1_checksum", "omit_part2_checksum"):
            state = _MockS3State(defect=defect)
            srv = _QuietHTTPServer(("127.0.0.1", 0), _make_handler(state))
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                client = SigV4Client(f"http://127.0.0.1:{srv.server_port}", "testak", "testsk")
                with self.subTest(case="S3C-1422", defect=defect):
                    ctx = compat_regressions.S3CompatContext(client=client, mpu_part1_bytes=1024)
                    with self.assertRaisesRegex(CaseFailed, "expected"):
                        compat_regressions.case_s3c_1422(ctx)
                with self.subTest(case="execute_op_trace_mpu_full", defect=defect):
                    pool = explorer.EndpointPool([client])
                    ops = [
                        explorer.S3Op(
                            "mpu_full",
                            {
                                "key": "mpu-ephyra.bin",
                                "algo": "CRC32",
                                "ssec_seed": "mpu-seed",
                                "p1_size": 1024,
                                "p2_size": 1024,
                                "seed": "ck-omit",
                                "sym": "mpu0",
                            },
                        )
                    ]
                    with self.assertRaisesRegex(CaseFailed, "checksum"):
                        explorer.execute_op_trace(pool, ops)
            finally:
                srv.shutdown(); srv.server_close(); t.join(timeout=2)

    def test_execute_op_trace_catches_ssec_on_unencrypted_and_duplicate_common_prefixes(self) -> None:
        # 1. SSE-C headers on unencrypted object must fail when server returns 200.
        ops_ssec = [
            explorer.S3Op("put", {"key": "plain.bin", "size": 32, "seed": "p", "ssec_seed": None, "sym": "v0"}),
            explorer.S3Op("get", {"key": "plain.bin", "ssec_seed": "spurious-key"}),
        ]
        state_ok = _MockS3State()
        srv_ok = _QuietHTTPServer(("127.0.0.1", 0), _make_handler(state_ok))
        t_ok = threading.Thread(target=srv_ok.serve_forever, daemon=True)
        t_ok.start()
        try:
            pool_ok = explorer.EndpointPool([SigV4Client(f"http://127.0.0.1:{srv_ok.server_port}", "testak", "testsk")])
            explorer.execute_op_trace(pool_ok, ops_ssec)
        finally:
            srv_ok.shutdown(); srv_ok.server_close(); t_ok.join(timeout=2)

        state_ssec_bug = _MockS3State(defect="ssec_on_unencrypted_200")
        srv_bug = _QuietHTTPServer(("127.0.0.1", 0), _make_handler(state_ssec_bug))
        t_bug = threading.Thread(target=srv_bug.serve_forever, daemon=True)
        t_bug.start()
        try:
            pool_bug = explorer.EndpointPool([SigV4Client(f"http://127.0.0.1:{srv_bug.server_port}", "testak", "testsk")])
            with self.assertRaisesRegex(CaseFailed, "expected HTTP 400, got 200"):
                explorer.execute_op_trace(pool_bug, ops_ssec)
        finally:
            srv_bug.shutdown(); srv_bug.server_close(); t_bug.join(timeout=2)

        # 2. Duplicate CommonPrefixes returned by server must NOT be masked by deduplication.
        ops_cp = [
            explorer.S3Op("put", {"key": "dir/a/b/c/deep", "size": 8, "seed": "d1", "sym": "v0"}),
            explorer.S3Op("put", {"key": "dir/a/z.txt", "size": 8, "seed": "d2", "sym": "v1"}),
            explorer.S3Op("list_v2", {"prefix": "dir/a/", "delimiter": "/", "start_after": "", "max_keys": 10}),
        ]
        state_dup_cp = _MockS3State(defect="dup_common_prefix")
        srv_cp = _QuietHTTPServer(("127.0.0.1", 0), _make_handler(state_dup_cp))
        t_cp = threading.Thread(target=srv_cp.serve_forever, daemon=True)
        t_cp.start()
        try:
            pool_cp = explorer.EndpointPool([SigV4Client(f"http://127.0.0.1:{srv_cp.server_port}", "testak", "testsk")])
            with self.assertRaisesRegex(CaseFailed, "ListObjectsV2.*mismatch"):
                explorer.execute_op_trace(pool_cp, ops_cp)
        finally:
            srv_cp.shutdown(); srv_cp.server_close(); t_cp.join(timeout=2)

    def test_generate_op_trace_tracks_per_version_and_mpu_encryption_state(self) -> None:
        # Verify explicit multi-version transitions including plain -> SSE-C -> mpu_full (SSE-C -> plain).
        explicit_ops = [
            explorer.S3Op("enable_versioning", {}),
            explorer.S3Op("put", {"key": "alpha.bin", "size": 64, "seed": "a1", "ssec_seed": None, "sym": "v0"}),
            explorer.S3Op("put", {"key": "alpha.bin", "size": 64, "seed": "a2", "ssec_seed": "k-a2", "sym": "v1"}),
            explorer.S3Op("get", {"key": "alpha.bin", "version_sym": "v0", "ssec_seed": None}),
            explorer.S3Op("get", {"key": "alpha.bin", "version_sym": "v0", "ssec_seed": "k-a2"}),
            explorer.S3Op("get", {"key": "alpha.bin", "version_sym": "v1", "ssec_seed": "k-a2"}),
            explorer.S3Op(
                "mpu_full",
                {
                    "key": "mpu-ephyra.bin",
                    "algo": "SHA256",
                    "ssec_seed": "k-mpu0",
                    "p1_size": 1024,
                    "p2_size": 1024,
                    "seed": "m0",
                    "sym": "mpu0",
                },
            ),
            explorer.S3Op(
                "mpu_full",
                {
                    "key": "mpu-ephyra.bin",
                    "algo": "CRC32",
                    "ssec_seed": None,
                    "p1_size": 1024,
                    "p2_size": 1024,
                    "seed": "m1",
                    "sym": "mpu1",
                },
            ),
            explorer.S3Op("get", {"key": "mpu-ephyra.bin", "version_sym": "mpu0", "ssec_seed": "k-mpu0"}),
            explorer.S3Op("get", {"key": "mpu-ephyra.bin", "version_sym": "mpu1", "ssec_seed": None}),
            explorer.S3Op("get", {"key": "mpu-ephyra.bin", "ssec_seed": "k-mpu0"}),
        ]
        state = _MockS3State()
        srv = _QuietHTTPServer(("127.0.0.1", 0), _make_handler(state))
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            pool = explorer.EndpointPool([SigV4Client(f"http://127.0.0.1:{srv.server_port}", "testak", "testsk")])
            explorer.execute_op_trace(pool, explicit_ops)

            # Across deterministic seeds, verify generated traces preserve per-version encryption and track mpu-ephyra.bin.
            saw_mpu_get = False
            for seed in range(1, 20):
                ops = explorer.generate_op_trace(seed, num_ops=28, mpu_part1_bytes=1024)
                explorer.execute_op_trace(pool, ops)
                version_ssec: dict[tuple[str, str], str | None] = {}
                latest_ssec: dict[str, str | None] = {}
                for op in ops:
                    if op.kind in ("put", "mpu_full"):
                        k = op.params["key"]
                        s = op.params.get("ssec_seed")
                        latest_ssec[k] = s
                        if "sym" in op.params:
                            version_ssec[(k, op.params["sym"])] = s
                    elif op.kind == "delete":
                        latest_ssec.pop(op.params["key"], None)
                    elif op.kind == "delete_batch":
                        for dk, _ in op.params.get("items", []):
                            latest_ssec.pop(dk, None)
                    elif op.kind == "get":
                        k = op.params["key"]
                        vsym = op.params.get("version_sym")
                        ssec = op.params.get("ssec_seed")
                        if k == "mpu-ephyra.bin" and latest_ssec.get(k) is not None:
                            saw_mpu_get = True
                        if vsym is not None and version_ssec[(k, vsym)] is None and ssec is not None:
                            # Unencrypted earlier version must never borrow a later version's real SSE-C seed.
                            self.assertTrue(
                                str(ssec).startswith("spurious-ssec-"),
                                f"seed {seed} borrowed non-spurious SSE-C seed {ssec!r} for plain version {vsym}",
                            )
            self.assertTrue(saw_mpu_get)
        finally:
            srv.shutdown(); srv.server_close(); t.join(timeout=2)

    def test_perf_cliff_probe_fails_on_missing_token_exhaustion_and_key_mismatch(self) -> None:
        for mode, pattern in (
            ("missing_token", "without NextContinuationToken"),
            ("infinite_loop", "budget without completing"),
            ("incomplete_keys", "expected 4"),
            ("zero_keys", "returned 0 total entries"),
        ):
            with self.subTest(mode=mode):
                state = _MockS3State()
                base_cls = _make_handler(state)

                class _PerfDefectHandler(base_cls):
                    def do_GET(self):
                        _, key, q, _ = self._parse()
                        if not key and q.get("list-type") == "2":
                            if mode == "missing_token":
                                xml = (
                                    b"<ListBucketResult><IsTruncated>true</IsTruncated>"
                                    b"<Contents><Key>k0</Key></Contents></ListBucketResult>"
                                )
                                self._send(200, xml, {"Content-Type": "application/xml"})
                                return
                            if mode == "infinite_loop":
                                page_idx = int(q.get("continuation-token", "0") or "0") + 1
                                xml = (
                                    f"<ListBucketResult><IsTruncated>true</IsTruncated>"
                                    f"<NextContinuationToken>{page_idx}</NextContinuationToken>"
                                    f"<Contents><Key>k-{page_idx}</Key></Contents></ListBucketResult>"
                                ).encode()
                                self._send(200, xml, {"Content-Type": "application/xml"})
                                return
                            if mode == "incomplete_keys":
                                xml = (
                                    b"<ListBucketResult><IsTruncated>false</IsTruncated>"
                                    b"<Contents><Key>only-one</Key></Contents></ListBucketResult>"
                                )
                                self._send(200, xml, {"Content-Type": "application/xml"})
                                return
                            if mode == "zero_keys":
                                xml = b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"
                                self._send(200, xml, {"Content-Type": "application/xml"})
                                return
                        super().do_GET()

                srv = _QuietHTTPServer(("127.0.0.1", 0), _PerfDefectHandler)
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    pool = explorer.EndpointPool([SigV4Client(f"http://127.0.0.1:{srv.server_port}", "testak", "testsk")])
                    with self.assertRaisesRegex(CaseFailed, pattern):
                        explorer.run_perf_cliff_probe(
                            pool,
                            prefix_depth=2,
                            fanout_dirs=2,
                            num_live_keys=4,
                            tombstone_ratio_pct=0,
                            max_keys=1,
                        )
                finally:
                    srv.shutdown(); srv.server_close(); t.join(timeout=2)


class Met103PrometheusParserTests(unittest.TestCase):
    def test_met_103_rejects_bug_new_3_default_5s_buckets_and_accepts_subsecond(self) -> None:
        buggy_prom = "\n".join([
            'rustfs_http_server_request_duration_seconds_bucket{method="GET",le="0.0001"} 5',
            'rustfs_http_server_request_duration_seconds_bucket{method="GET",le="0.005"} 10',
            'rustfs_http_server_request_duration_seconds_bucket{method="GET",le="+Inf"} 10',
            'rustfs_io_disk_permit_wait_duration_seconds_bucket{le="0"} 0',
            'rustfs_io_disk_permit_wait_duration_seconds_bucket{le="5"} 15410',
            'rustfs_io_disk_permit_wait_duration_seconds_bucket{le="10"} 15410',
            'rustfs_io_disk_permit_wait_duration_seconds_bucket{le="+Inf"} 15410',
        ])
        with self.assertRaisesRegex(CaseFailed, "rustfs_io_disk_permit_wait_duration_seconds_bucket"):
            metrics_probe.verify_all_seconds_histograms(buggy_prom)

        fixed_prom = "\n".join([
            'rustfs_http_server_request_duration_seconds_bucket{method="GET",le="0.0001"} 5',
            'rustfs_http_server_request_duration_seconds_bucket{method="GET",le="0.005"} 10',
            'rustfs_http_server_request_duration_seconds_bucket{method="GET",le="+Inf"} 10',
            'rustfs_io_disk_permit_wait_duration_seconds_bucket{le="0.0001"} 15400',
            'rustfs_io_disk_permit_wait_duration_seconds_bucket{le="0.001"} 15410',
            'rustfs_io_disk_permit_wait_duration_seconds_bucket{le="0.005"} 15410',
            'rustfs_io_disk_permit_wait_duration_seconds_bucket{le="5"} 15410',
            'rustfs_io_disk_permit_wait_duration_seconds_bucket{le="+Inf"} 15410',
        ])
        summary = metrics_probe.verify_all_seconds_histograms(fixed_prom)
        self.assertEqual(summary["metrics_count"], 2)
        self.assertEqual(summary["series_verified"], 2)


class ObsShutdownAuditTests(unittest.TestCase):
    def test_log_classifier_catches_bug_new_2_and_aggregates_128_nodes(self) -> None:
        buggy_log = (
            "Dec 09 02:10:01 b601-n042 rustfs[1234]: ERROR Failed to persist compression total to backend: "
            "Lock error: Lock acquisition timeout for resource '.rustfs.sys/buckets/.compression.json@latest' after 8s\n"
            "Dec 09 02:10:02 b601-n042 rustfs[1234]: ERROR Failed to persist compression total to backend: "
            "Namespace lock quorum unavailable for write lock on .rustfs.sys/buckets/.compression.json: required 3, achieved 0\n"
            "VmRSS: 412672 kB\nopen_fds=512\n"
        )
        cls = obs_audit.classify_log_text("b601-n042", buggy_log)
        self.assertEqual(cls.compression_lock_timeouts, 1)
        self.assertEqual(cls.namespace_lock_quorum_errors, 1)
        self.assertEqual(cls.open_fds, 512)
        self.assertAlmostEqual(cls.rss_mib or 0.0, 403.0, delta=0.1)

        nodes = expand_host_pattern("b601-n{001...128}")
        self.assertEqual(len(nodes), 128)

        def fake_clean_fetcher(node: str) -> obs_audit.NodeLogClassification:
            idx = int(node.split("-n")[1])
            return obs_audit.classify_log_text(
                node,
                f'{{"body":"graceful shutdown complete","attributes":{{"open_fds":{300 + idx},"rss_mib":{350.0 + idx}}}}}',
            )

        clean_report = obs_audit.audit_logs_parallel(nodes, fetcher=fake_clean_fetcher, max_workers=64)
        self.assertEqual(clean_report["status"], "PASS")
        self.assertEqual(clean_report["nodes_audited"], 128)
        self.assertEqual(clean_report["workers_used"], 64)
        self.assertEqual(clean_report["compression_lock_timeouts"], 0)
        self.assertEqual(clean_report["namespace_lock_quorum_errors"], 0)
        self.assertEqual(clean_report["fd_min"], 301)
        self.assertEqual(clean_report["fd_max"], 428)
        self.assertEqual(clean_report["rss_mib_min"], 351.0)
        self.assertEqual(clean_report["rss_mib_max"], 478.0)

        def fake_buggy_fetcher(node: str) -> obs_audit.NodeLogClassification:
            if node == "b601-n064":
                return obs_audit.classify_log_text(node, buggy_log)
            return fake_clean_fetcher(node)

        fail_report = obs_audit.audit_logs_parallel(nodes, fetcher=fake_buggy_fetcher, max_workers=64)
        self.assertEqual(fail_report["status"], "FAIL")
        self.assertEqual(fail_report["compression_lock_timeouts"], 1)
        self.assertEqual(fail_report["namespace_lock_quorum_errors"], 1)
        self.assertEqual(len(fail_report["violations"]), 1)

    def test_multipool_presets_and_256_node_1024_drive_parallel_audit(self) -> None:
        exp_32 = obs_audit.expand_multipool_preset("32x2_expand", host_prefix="b701-n")
        self.assertEqual(exp_32.topology, "32x2+32x2+64x2")
        self.assertEqual(exp_32.nodes_count, 128)
        self.assertEqual(exp_32.total_drives, 256)
        self.assertEqual([p.nodes_count for p in exp_32.pools], [32, 32, 64])

        exp_128x4 = obs_audit.expand_multipool_preset("128x4", host_prefix="b701-n")
        self.assertEqual(exp_128x4.nodes_count, 128)
        self.assertEqual(exp_128x4.total_drives, 512)

        exp_64_expand = obs_audit.expand_multipool_preset("64x2_expand")
        self.assertEqual(exp_64_expand.topology, "64x2+64x2+128x2")
        self.assertEqual(exp_64_expand.nodes_count, 256)
        self.assertEqual(exp_64_expand.total_drives, 512)
        self.assertEqual([p.nodes_count for p in exp_64_expand.pools], [64, 64, 128])
        self.assertEqual(exp_64_expand.pools[0].nodes[0], "n001")
        self.assertEqual(exp_64_expand.pools[1].nodes[0], "n065")
        self.assertEqual(exp_64_expand.pools[2].nodes[0], "n129")
        self.assertEqual(exp_64_expand.pools[2].nodes[-1], "n256")
        self.assertEqual(len(set(exp_64_expand.hosts)), 256)

        exp_256x2 = obs_audit.expand_multipool_preset("256x2")
        self.assertEqual(exp_256x2.nodes_count, 256)
        self.assertEqual(exp_256x2.total_drives, 512)

        exp_256x4 = obs_audit.expand_multipool_preset("256x4", host_prefix="b702-n")
        self.assertEqual(exp_256x4.topology, "256x4")
        self.assertEqual(exp_256x4.nodes_count, 256)
        self.assertEqual(exp_256x4.total_drives, 1024)
        self.assertEqual(exp_256x4.hosts[0], "b702-n001")
        self.assertEqual(exp_256x4.hosts[-1], "b702-n256")
        self.assertEqual(len(set(exp_256x4.hosts)), 256)

        args = obs_audit.parse_args(
            ["--mode", "audit-logs", "--topology-preset", "256x4", "--host-prefix", "b702-n"]
        )
        self.assertEqual(args.workers, 96)
        self.assertEqual(args.topology_preset, "256x4")
        self.assertEqual(args.host_prefix, "b702-n")

        with self.assertRaises(CaseFailed):
            obs_audit.expand_multipool_preset("unknown-preset")

        def fake_256_clean_fetcher(node: str) -> obs_audit.NodeLogClassification:
            idx = int(node.split("-n")[1])
            return obs_audit.classify_log_text(
                node,
                f'{{"body":"graceful shutdown complete","attributes":{{"open_fds":{400 + idx},"rss_mib":{300.0 + idx}}}}}',
            )

        clean_256 = obs_audit.audit_logs_parallel(exp_256x4.hosts, fetcher=fake_256_clean_fetcher)
        self.assertEqual(clean_256["status"], "PASS")
        self.assertEqual(clean_256["nodes_audited"], 256)
        self.assertEqual(clean_256["workers_used"], 96)
        self.assertEqual(clean_256["compression_lock_timeouts"], 0)
        self.assertEqual(clean_256["namespace_lock_quorum_errors"], 0)
        self.assertEqual(clean_256["panic_or_oom_count"], 0)
        self.assertEqual(clean_256["fd_min"], 401)
        self.assertEqual(clean_256["fd_max"], 656)
        self.assertEqual(clean_256["rss_mib_min"], 301.0)
        self.assertEqual(clean_256["rss_mib_max"], 556.0)

        injected_lock_log = (
            "Dec 09 07:12:04 b702-n193 rustfs[4321]: ERROR Failed to persist compression total to backend: "
            "Lock error: Lock acquisition timeout for resource '.rustfs.sys/buckets/.compression.json@latest' after 8s\n"
            "VmRSS: 524288 kB\nopen_fds=620\n"
        )

        def fake_256_lock_timeout_fetcher(node: str) -> obs_audit.NodeLogClassification:
            if node == "b702-n193":
                return obs_audit.classify_log_text(node, injected_lock_log)
            return fake_256_clean_fetcher(node)

        fail_256 = obs_audit.audit_logs_parallel(exp_256x4.hosts, fetcher=fake_256_lock_timeout_fetcher)
        self.assertEqual(fail_256["status"], "FAIL")
        self.assertEqual(fail_256["nodes_audited"], 256)
        self.assertEqual(fail_256["workers_used"], 96)
        self.assertEqual(fail_256["compression_lock_timeouts"], 1)
        self.assertEqual(len(fail_256["violations"]), 1)
        self.assertEqual(fail_256["violations"][0]["node"], "b702-n193")

    def test_degraded_delete_marker_heal_against_multi_endpoint_stub(self) -> None:
        state = _MockS3State()
        srv1 = _QuietHTTPServer(("127.0.0.1", 0), _make_handler(state))
        srv2 = _QuietHTTPServer(("127.0.0.1", 0), _make_handler(state))
        t1 = threading.Thread(target=srv1.serve_forever, daemon=True)
        t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
        t1.start()
        t2.start()
        try:
            events: list[tuple[bool, list[str]]] = []
            c1 = SigV4Client(f"http://127.0.0.1:{srv1.server_port}", "testak", "testsk")
            c2 = SigV4Client(f"http://127.0.0.1:{srv2.server_port}", "testak", "testsk")
            res = obs_audit.run_degraded_delete_marker_heal(
                [c1, c2],
                fault_nodes=["node-2"],
                fault_hook=lambda stop, nodes: events.append((stop, list(nodes))),
                rejoin_wait_secs=0.0,
            )
            self.assertEqual(res["status"], "PASS")
            self.assertEqual(res["endpoints_verified"], 2)
            self.assertEqual(events, [(True, ["node-2"]), (False, ["node-2"])])
        finally:
            srv1.shutdown(); srv1.server_close(); t1.join(timeout=2)
            srv2.shutdown(); srv2.server_close(); t2.join(timeout=2)

    def test_ssh_fetch_uses_shlex_quote_and_fails_closed_on_journalctl_error(self) -> None:
        unit = "rustfs; touch /tmp/pwn"
        since = "10 minutes ago; id"

        # 1. Verify shlex.quote is used for both unit and since, no 2>&1 before pgrep, and journalctl exit != 0 fails closed.
        failed_proc = subprocess.CompletedProcess(
            args=["ssh"],
            returncode=0,
            stdout="\n__OBS_AUDIT_JOURNALCTL_RC__=1\nVmRSS: 102400 kB\nopen_fds=64\n",
            stderr="Failed to parse timestamp: 10 minutes ago; id\n",
        )
        with mock.patch.object(obs_audit.subprocess, "run", return_value=failed_proc) as run_mock:
            cls = obs_audit._ssh_fetch_node_logs_and_sysinfo(
                "node1:9000",
                ssh_user="root",
                ssh_port=22,
                unit=unit,
                since=since,
                timeout=5.0,
            )
        ssh_cmd = run_mock.call_args.args[0]
        self.assertEqual(ssh_cmd[-2], "root@node1")
        remote_cmd = ssh_cmd[-1]
        self.assertIn(f"-u {shlex.quote(unit)}", remote_cmd)
        self.assertIn(f"--since {shlex.quote(since)}", remote_cmd)
        self.assertNotIn("2>&1;", remote_cmd)
        self.assertIsNotNone(cls.error)
        self.assertIn("journalctl exit 1", cls.error or "")

        report = obs_audit.audit_logs_parallel(["node1:9000"], fetcher=lambda _n: cls)
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["ssh_errors"], ["node1"])

        # 2. Missing sentinel marker or non-zero SSH exit with stdout must also fail closed.
        missing_marker_proc = subprocess.CompletedProcess(
            args=["ssh"], returncode=0, stdout="some unrelated stderr\n", stderr=""
        )
        with mock.patch.object(obs_audit.subprocess, "run", return_value=missing_marker_proc):
            cls_missing = obs_audit._ssh_fetch_node_logs_and_sysinfo(
                "http://[::1]:9000",
                ssh_user="root",
                ssh_port=22,
                unit="rustfs",
                since=None,
                timeout=5.0,
            )
        self.assertEqual(cls_missing.node, "::1")
        self.assertIsNotNone(cls_missing.error)

        ssh_fail_with_stdout = subprocess.CompletedProcess(
            args=["ssh"], returncode=255, stdout="partial output\n", stderr="Connection closed"
        )
        with mock.patch.object(obs_audit.subprocess, "run", return_value=ssh_fail_with_stdout):
            cls_ssh_fail = obs_audit._ssh_fetch_node_logs_and_sysinfo(
                "b601-n001",
                ssh_user="root",
                ssh_port=22,
                unit="rustfs",
                since=None,
                timeout=5.0,
            )
        self.assertIsNotNone(cls_ssh_fail.error)

        # 3. Clean journalctl exit 0 succeeds and extracts RSS/FD stats.
        ok_proc = subprocess.CompletedProcess(
            args=["ssh"],
            returncode=0,
            stdout="Dec 09 10:00:00 node1 rustfs[1]: graceful shutdown\n__OBS_AUDIT_JOURNALCTL_RC__=0\nVmRSS: 204800 kB\nopen_fds=128\n",
            stderr="",
        )
        with mock.patch.object(obs_audit.subprocess, "run", return_value=ok_proc):
            cls_ok = obs_audit._ssh_fetch_node_logs_and_sysinfo(
                "node1:9000",
                ssh_user="root",
                ssh_port=22,
                unit="rustfs",
                since="5 minutes ago",
                timeout=5.0,
            )
        self.assertIsNone(cls_ok.error)
        self.assertEqual(cls_ok.open_fds, 128)
        self.assertAlmostEqual(cls_ok.rss_mib or 0.0, 200.0, delta=0.1)

    def test_heal_requires_fault_and_normalizes_bare_host_port_and_ipv6(self) -> None:
        self.assertEqual(obs_audit._extract_hostname("node1"), "node1")
        self.assertEqual(obs_audit._extract_hostname("node1:9000"), "node1")
        self.assertEqual(obs_audit._extract_hostname("http://node1:9000"), "node1")
        self.assertEqual(obs_audit._extract_hostname("[::1]:9000"), "::1")
        self.assertEqual(obs_audit._extract_hostname("http://[::1]:9000"), "::1")
        self.assertEqual(obs_audit._extract_hostname("::1"), "::1")

        state = _MockS3State()
        srv1 = _QuietHTTPServer(("127.0.0.1", 0), _make_handler(state))
        srv2 = _QuietHTTPServer(("127.0.0.1", 0), _make_handler(state))
        t1 = threading.Thread(target=srv1.serve_forever, daemon=True)
        t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
        t1.start()
        t2.start()
        try:
            c1 = SigV4Client(f"http://127.0.0.1:{srv1.server_port}", "testak", "testsk")
            c2 = SigV4Client(f"http://127.0.0.1:{srv2.server_port}", "testak", "testsk")

            # Omitting fault_hook / fault_nodes / stop_cmd must fail closed (never zero-fault PASS).
            with self.assertRaisesRegex(CaseFailed, "fault"):
                obs_audit.run_degraded_delete_marker_heal([c1, c2], rejoin_wait_secs=0.0)
            with self.assertRaisesRegex(CaseFailed, "fault"):
                obs_audit.run_degraded_delete_marker_heal([c1, c2], fault_nodes=["node-2"], rejoin_wait_secs=0.0)
            with self.assertRaisesRegex(CaseFailed, "fault"):
                obs_audit.run_degraded_delete_marker_heal([c1, c2], stop_cmd="echo {node}", rejoin_wait_secs=0.0)

            rc_cli_fail = obs_audit.main(
                [
                    "--mode", "degraded-delete-marker-heal",
                    "--endpoints", f"http://127.0.0.1:{srv1.server_port},http://127.0.0.1:{srv2.server_port}",
                    "--rejoin-wait-secs", "0",
                ]
            )
            self.assertEqual(rc_cli_fail, 1)

            # Bare host:port fault target must exclude the matching client when selecting writer.
            node1_client = SigV4Client("http://node1:9000", "testak", "testsk")
            node2_client = SigV4Client("http://node2:9000", "testak", "testsk")
            writer_requests: list[str] = []

            orig_request = SigV4Client.request

            def fake_request(self_client, method, path, **kwargs):
                writer_requests.append(f"{self_client.hostname}:{method}:{path}")
                target = c1 if self_client.hostname == "node1" else c2
                return orig_request(target, method, path, **kwargs)

            with mock.patch.object(SigV4Client, "request", fake_request):
                res = obs_audit.run_degraded_delete_marker_heal(
                    [node1_client, node2_client],
                    fault_nodes=["node1:9000"],
                    fault_hook=lambda _stop, _nodes: None,
                    rejoin_wait_secs=0.0,
                )
            self.assertEqual(res["status"], "PASS")
            # Initial CreateBucket & degraded writes must go to node2, never faulted node1:9000.
            self.assertTrue(writer_requests[0].startswith("node2:PUT:/"))
            self.assertFalse(any(r.startswith("node1:PUT:") or r.startswith("node1:DELETE:") for r in writer_requests))

            # IPv6 bracketed host:port fault target must also exclude the matching IPv6 client.
            ipv6_1 = SigV4Client("http://[::1]:9000", "testak", "testsk")
            ipv6_2 = SigV4Client("http://[::2]:9000", "testak", "testsk")
            ipv6_requests: list[str] = []

            def fake_ipv6_request(self_client, method, path, **kwargs):
                ipv6_requests.append(f"{self_client.hostname}:{method}:{path}")
                target = c1 if self_client.hostname == "::1" else c2
                return orig_request(target, method, path, **kwargs)

            with mock.patch.object(SigV4Client, "request", fake_ipv6_request):
                res_v6 = obs_audit.run_degraded_delete_marker_heal(
                    [ipv6_1, ipv6_2],
                    fault_nodes=["[::1]:9000"],
                    fault_hook=lambda _stop, _nodes: None,
                    rejoin_wait_secs=0.0,
                )
            self.assertEqual(res_v6["status"], "PASS")
            self.assertTrue(ipv6_requests[0].startswith("::2:PUT:/"))
            self.assertFalse(any(r.startswith("::1:PUT:") or r.startswith("::1:DELETE:") for r in ipv6_requests))
        finally:
            srv1.shutdown(); srv1.server_close(); t1.join(timeout=2)
            srv2.shutdown(); srv2.server_close(); t2.join(timeout=2)

    def test_s3_compat_regressions_dry_run_includes_new_cases(self) -> None:
        proc = subprocess.run(
            [
                str(ROOT / "rustfs-s3-compat-test.sh"),
                "--suite", "regressions",
                "--topology", "single-single",
                "--dry-run",
                "-y",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        for cid in ("S3C-1421", "S3C-1422", "S3C-1423", "S3C-1424"):
            self.assertIn(f"[DRY-RUN] {cid} ", proc.stdout)


if __name__ == "__main__":
    unittest.main()
