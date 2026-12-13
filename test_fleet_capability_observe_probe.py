#!/usr/bin/env python3
"""Offline unit, ledger-invariant, mutation, and loopback cluster tests for PR #9973.

Exercises `scripts/fleet_capability_observe_probe.py` against all invariants of
`rustfs/rustfs#9973` (Fleet Capability Protocol PR 1: bitset wire format, HMAC-SHA256
proof, `1.0.x` missing-header compatibility, `ClusterCapabilityManifest` schema-v1 and
monotonic CAS transitions, A4 reversibility, and S3/Admin/health non-interference).
"""

from __future__ import annotations

import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
import urllib.parse
import uuid

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import fleet_capability_observe_probe as fcap
from scripts import rolling_upgrade_rollback as rur
from scripts.lib.s3_sigv4 import CaseFailed, EndpointUnavailable, SigV4Client
from test_rolling_upgrade_rollback import SimulatedClusterController, SimulatedRustfsCluster


TEST_SECRET = "unit-test-shared-hmac-secret"
TEST_AUDIENCE = "rustfs-node-1:9000"
TEST_CHALLENGE = uuid.UUID("12345678-1234-4234-8234-1234567890ab")
TEST_BOOT_EPOCH = uuid.UUID("abcdef01-2345-4678-89ab-cdef01234567")
TEST_TOPOLOGY = "topology-fingerprint-sha256-a"


class _LoopbackClusterState:
    """Configurable loopback S3/Admin/health server simulating 1.0.x and 1.1.0+ nodes."""

    def __init__(self, defect: str | None = None, emit_valid_header: bool = False) -> None:
        self.defect = defect
        self.emit_valid_header = emit_valid_header
        self.lock = threading.Lock()
        self.buckets: set[str] = set()
        self.objects: dict[tuple[str, str], bytes] = {}
        self.requests_seen: int = 0


def _make_loopback_handler(state: _LoopbackClusterState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args) -> None:
            return

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0") or "0")
            return self.rfile.read(length) if length > 0 else b""

        def _send(self, status: int, body: bytes = b"", content_type: str = "application/json") -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if state.defect == "emit_malformed_response_header":
                self.send_header(fcap.RPC_CAPABILITY_BITSET_HEADER, "v1:BADHEX:0000000000000000")
            elif state.defect == "emit_duplicate_response_header":
                self.send_header(fcap.RPC_CAPABILITY_BITSET_HEADER, "v1:0000000000000055:00000000000300aa")
                self.send_header(fcap.RPC_CAPABILITY_BITSET_HEADER, "v1:0000000000000055:00000000000300aa")
            elif state.emit_valid_header:
                self.send_header(
                    fcap.RPC_CAPABILITY_BITSET_HEADER,
                    fcap.format_capability_bitset_header(
                        fcap.RPC_CAPABILITY_BITSET_VERSION_V1,
                        fcap.LOCAL_SUPPORTED_READER_MASK,
                        fcap.FRESH_DEFAULT_ACTIVATED_MASK,
                    ),
                )
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)

        def _has_any_cap_header(self) -> bool:
            return any(
                k.lower() in (fcap.RPC_CAPABILITY_BITSET_HEADER, fcap.RPC_CAPABILITY_BITSET_PROOF_HEADER)
                for k in self.headers.keys()
            )

        def _dispatch(self) -> None:
            body = self._read_body()
            with state.lock:
                state.requests_seen += 1
                has_cap = self._has_any_cap_header()
                if has_cap and state.defect == "drop_on_cap_header":
                    self.close_connection = True
                    return
                if has_cap and state.defect == "reject_health_on_cap_header" and self.path.startswith("/minio/health/"):
                    self._send(400, b"Bad capability header", content_type="text/plain")
                    return
                if has_cap and state.defect == "diverge_admin_on_cap_header" and self.path == "/rustfs/admin/v3/info":
                    self._send(500, b'{"error":"unexpected"}')
                    return

                parsed = urllib.parse.urlsplit(self.path)
                raw_path = urllib.parse.unquote(parsed.path)
                if raw_path in ("/minio/health/ready", "/health/ready"):
                    self._send(200, b"OK", content_type="text/plain")
                    return
                if raw_path == "/minio/health/cluster":
                    self._send(200, b'{"ready":true}')
                    return
                if raw_path == "/rustfs/admin/v3/info":
                    self._send(200, b'{"mode":"distributed","pools":2}')
                    return

                parts = raw_path.lstrip("/").split("/", 1)
                bucket = parts[0] if parts else ""
                key = parts[1] if len(parts) > 1 else ""
                if not key:
                    if self.command == "PUT":
                        state.buckets.add(bucket)
                        self._send(200)
                    elif self.command == "DELETE":
                        state.buckets.discard(bucket)
                        self._send(204)
                    else:
                        self._send(404)
                    return

                if bucket not in state.buckets:
                    self._send(404, b"<Error><Code>NoSuchBucket</Code></Error>", content_type="application/xml")
                    return
                if self.command == "PUT":
                    state.objects[(bucket, key)] = body
                    self._send(200)
                elif self.command == "GET":
                    data = state.objects.get((bucket, key))
                    if data is None:
                        self._send(404, b"<Error><Code>NoSuchKey</Code></Error>", content_type="application/xml")
                    else:
                        self._send(200, data, content_type="application/octet-stream")
                elif self.command == "DELETE":
                    state.objects.pop((bucket, key), None)
                    self._send(204)
                else:
                    self._send(405)

        def do_GET(self) -> None:
            self._dispatch()

        def do_PUT(self) -> None:
            self._dispatch()

        def do_DELETE(self) -> None:
            self._dispatch()

    return Handler


class BitsetConstantsAndWireFormatTests(unittest.TestCase):
    """Verify PR #9973 capability bitset constants, wire encoding/decoding, and HMAC proofs."""

    def test_pinned_bitmask_constants_match_rustfs_protocol(self) -> None:
        self.assertEqual(fcap.PERSISTENT_FORMAT_WRITE_MASK, 42)
        self.assertEqual(fcap.required_reader_floor_for_format_bits(fcap.PERSISTENT_FORMAT_WRITE_MASK), 21)
        self.assertEqual(fcap.FRESH_DEFAULT_ACTIVATED_MASK, 196_778)
        self.assertEqual(fcap.LOCAL_SUPPORTED_READER_MASK, 85)
        self.assertEqual(fcap.PERSISTENT_FORMAT_WRITE_MASK & fcap.CAP_RPC_BODY_DIGEST_STRICT_V1, 0)
        self.assertEqual(fcap.FRESH_DEFAULT_ACTIVATED_MASK & fcap.CAP_POLICY_KMS_ENFORCE_SSE_KEY_POLICY, 0)

    def test_wire_format_roundtrips_edge_u64_values(self) -> None:
        pairs = [
            (0, 0),
            (1, 0),
            (fcap.LOCAL_SUPPORTED_READER_MASK, fcap.FRESH_DEFAULT_ACTIVATED_MASK),
            (0xFFFFFFFFFFFFFFFF, 0x0123456789ABCDEF),
        ]
        for reader, writer in pairs:
            encoded = fcap.format_capability_bitset_header(fcap.RPC_CAPABILITY_BITSET_VERSION_V1, reader, writer)
            ver, dec_r, dec_w = fcap.parse_capability_bitset_header(encoded)
            self.assertEqual((ver, dec_r, dec_w), (1, reader, writer))

    def test_wire_parser_rejects_malformed_uppercase_partial_and_unknown_versions(self) -> None:
        malformed_values = [
            "",
            "v1",
            "v1:0000000000000055",
            "v1:0000000000000055:000000000000002a:extra",
            "v0:0000000000000055:000000000000002a",
            "v2:0000000000000055:000000000000002a",
            "v1:0000000000000055:000000000000002A",  # uppercase rejected
            "v1:000000000000055:000000000000002a",  # 15 chars
            "v1:00000000000000055:000000000000002a",  # 17 chars
            "v1:0x00000000000055:000000000000002a",
            "v1: 000000000000055:000000000000002a",
            "v1:zzzzzzzzzzzzzzzz:000000000000002a",
        ]
        for raw in malformed_values:
            with self.subTest(raw=raw):
                with self.assertRaises(fcap.CapabilityProtocolError):
                    fcap.parse_capability_bitset_header(raw)

    def test_authenticated_proof_and_1_0_x_observe_only_compatibility(self) -> None:
        # 1.0.x peer omits both headers -> Unsupported without RPC error
        legacy = fcap.verify_peer_capability_bitset_headers(
            TEST_SECRET, TEST_AUDIENCE, TEST_CHALLENGE, TEST_BOOT_EPOCH, TEST_TOPOLOGY, []
        )
        self.assertEqual(legacy.status, "Unsupported")
        self.assertEqual(legacy.boot_epoch, TEST_BOOT_EPOCH)
        self.assertIsNone(legacy.supported_reader_bits)

        # 1.1.0+ peer emits signed v1 bitset + proof
        wire = fcap.format_capability_bitset_header(
            fcap.RPC_CAPABILITY_BITSET_VERSION_V1,
            fcap.LOCAL_SUPPORTED_READER_MASK,
            fcap.FRESH_DEFAULT_ACTIVATED_MASK,
        )
        proof = fcap.generate_capability_bitset_proof(
            TEST_SECRET,
            TEST_AUDIENCE,
            TEST_CHALLENGE,
            TEST_BOOT_EPOCH,
            fcap.RPC_CAPABILITY_BITSET_VERSION_V1,
            fcap.LOCAL_SUPPORTED_READER_MASK,
            fcap.FRESH_DEFAULT_ACTIVATED_MASK,
            TEST_TOPOLOGY,
        )
        hdrs = [
            ("X-Rustfs-Rpc-Capability-Bitset", wire),
            ("X-Rustfs-Rpc-Capability-Bitset-Proof", proof),
        ]
        obs = fcap.verify_peer_capability_bitset_headers(
            TEST_SECRET, TEST_AUDIENCE, TEST_CHALLENGE, TEST_BOOT_EPOCH, TEST_TOPOLOGY, hdrs
        )
        self.assertEqual(obs.status, "Supported")
        self.assertEqual(obs.bitset_version, 1)
        self.assertEqual(obs.supported_reader_bits, fcap.LOCAL_SUPPORTED_READER_MASK)
        self.assertEqual(obs.active_writer_bits, fcap.FRESH_DEFAULT_ACTIVATED_MASK)

        # Fail-closed rejections + observe-only non-throwing classification
        bad_cases = [
            ("partial_missing_proof", [(fcap.RPC_CAPABILITY_BITSET_HEADER, wire)], TEST_AUDIENCE, TEST_CHALLENGE, TEST_BOOT_EPOCH, TEST_TOPOLOGY, TEST_SECRET),
            ("partial_missing_bitset", [(fcap.RPC_CAPABILITY_BITSET_PROOF_HEADER, proof)], TEST_AUDIENCE, TEST_CHALLENGE, TEST_BOOT_EPOCH, TEST_TOPOLOGY, TEST_SECRET),
            ("duplicate_bitset", [(fcap.RPC_CAPABILITY_BITSET_HEADER, wire), (fcap.RPC_CAPABILITY_BITSET_HEADER, wire), (fcap.RPC_CAPABILITY_BITSET_PROOF_HEADER, proof)], TEST_AUDIENCE, TEST_CHALLENGE, TEST_BOOT_EPOCH, TEST_TOPOLOGY, TEST_SECRET),
            ("duplicate_proof", [(fcap.RPC_CAPABILITY_BITSET_HEADER, wire), (fcap.RPC_CAPABILITY_BITSET_PROOF_HEADER, proof), (fcap.RPC_CAPABILITY_BITSET_PROOF_HEADER, proof)], TEST_AUDIENCE, TEST_CHALLENGE, TEST_BOOT_EPOCH, TEST_TOPOLOGY, TEST_SECRET),
            ("tampered_writer_bits", [(fcap.RPC_CAPABILITY_BITSET_HEADER, "v1:0000000000000055:00000000000300ab"), (fcap.RPC_CAPABILITY_BITSET_PROOF_HEADER, proof)], TEST_AUDIENCE, TEST_CHALLENGE, TEST_BOOT_EPOCH, TEST_TOPOLOGY, TEST_SECRET),
            ("forged_proof_not_b64", [(fcap.RPC_CAPABILITY_BITSET_HEADER, wire), (fcap.RPC_CAPABILITY_BITSET_PROOF_HEADER, "not!valid!b64")], TEST_AUDIENCE, TEST_CHALLENGE, TEST_BOOT_EPOCH, TEST_TOPOLOGY, TEST_SECRET),
            ("forged_proof_wrong_hmac", [(fcap.RPC_CAPABILITY_BITSET_HEADER, wire), (fcap.RPC_CAPABILITY_BITSET_PROOF_HEADER, "AAAA")], TEST_AUDIENCE, TEST_CHALLENGE, TEST_BOOT_EPOCH, TEST_TOPOLOGY, TEST_SECRET),
            ("wrong_secret", hdrs, TEST_AUDIENCE, TEST_CHALLENGE, TEST_BOOT_EPOCH, TEST_TOPOLOGY, "other-secret"),
            ("wrong_audience", hdrs, "rustfs-node-2:9000", TEST_CHALLENGE, TEST_BOOT_EPOCH, TEST_TOPOLOGY, TEST_SECRET),
            ("wrong_challenge", hdrs, TEST_AUDIENCE, uuid.UUID("99999999-1234-4234-8234-1234567890ab"), TEST_BOOT_EPOCH, TEST_TOPOLOGY, TEST_SECRET),
            ("wrong_boot_epoch", hdrs, TEST_AUDIENCE, TEST_CHALLENGE, uuid.UUID("99999999-2345-4678-89ab-cdef01234567"), TEST_TOPOLOGY, TEST_SECRET),
            ("wrong_topology", hdrs, TEST_AUDIENCE, TEST_CHALLENGE, TEST_BOOT_EPOCH, "topology-fingerprint-sha256-b", TEST_SECRET),
            ("blank_topology", hdrs, TEST_AUDIENCE, TEST_CHALLENGE, TEST_BOOT_EPOCH, "   ", TEST_SECRET),
            ("nil_boot_epoch", hdrs, TEST_AUDIENCE, TEST_CHALLENGE, fcap.NIL_UUID, TEST_TOPOLOGY, TEST_SECRET),
        ]
        for label, h, aud, ch, ep, topo, sec in bad_cases:
            with self.subTest(case=label):
                with self.assertRaises(fcap.CapabilityProtocolError):
                    fcap.verify_peer_capability_bitset_headers(sec, aud, ch, ep, topo, h)
                observed = fcap.observe_peer_capability_bitset_headers(sec, aud, ch, ep, topo, h)
                self.assertEqual(observed.status, "Rejected")
                self.assertIsNotNone(observed.error)


class ClusterCapabilityManifestLedgerTests(unittest.TestCase):
    """Verify ClusterCapabilityManifest schema-v1 invariants and CAS transitions."""

    def test_fresh_manifest_roundtrip_and_fail_closed_deserialization(self) -> None:
        m1 = fcap.new_fresh_manifest("cluster-9973", TEST_TOPOLOGY, 1_765_000_000)
        raw = json.dumps(m1).encode("utf-8")
        self.assertEqual(fcap.parse_and_validate_manifest_bytes(raw), m1)

        # Reject duplicate JSON keys
        dup_json = b'{"schema_version":1,"schema_version":1}'
        with self.assertRaises(fcap.ManifestValidationError):
            fcap.parse_and_validate_manifest_bytes(dup_json)

        # Reject unknown schema_version (even with extra future fields)
        bad_ver = copy.deepcopy(m1)
        bad_ver["schema_version"] = 2
        bad_ver["future_field"] = "v2"
        with self.assertRaisesRegex(fcap.ManifestValidationError, "schema_version"):
            fcap.parse_and_validate_manifest_bytes(json.dumps(bad_ver).encode("utf-8"))

        # Reject unknown top-level and history entry fields
        unknown_top = copy.deepcopy(m1)
        unknown_top["unexpected"] = True
        with self.assertRaises(fcap.ManifestValidationError):
            fcap.parse_and_validate_manifest_bytes(json.dumps(unknown_top).encode("utf-8"))

        unknown_hist = copy.deepcopy(m1)
        unknown_hist["history"][0]["unexpected"] = 1
        with self.assertRaises(fcap.ManifestValidationError):
            fcap.parse_and_validate_manifest_bytes(json.dumps(unknown_hist).encode("utf-8"))

        # Reject A4 in ever_activated_format_bits
        a4_in_ever = copy.deepcopy(m1)
        a4_in_ever["ever_activated_format_bits"] |= fcap.CAP_RPC_BODY_DIGEST_STRICT_V1
        with self.assertRaises(fcap.ManifestValidationError):
            fcap.validate_manifest(a4_in_ever)

        # Reject missing reader floor bits
        low_floor = copy.deepcopy(m1)
        low_floor["min_reader_floor_bits"] = 0
        with self.assertRaises(fcap.ManifestValidationError):
            fcap.validate_manifest(low_floor)

    def test_copilot_r4812502933_rejects_cleared_bits_when_history_recorded_formats(self) -> None:
        m1 = fcap.new_fresh_manifest("cluster-9973", TEST_TOPOLOGY, 1_765_000_000)
        cleared = copy.deepcopy(m1)
        cleared["activated_bits"] = 0
        cleared["ever_activated_format_bits"] = 0
        cleared["min_reader_floor_bits"] = 0
        with self.assertRaises(fcap.ManifestValidationError):
            fcap.validate_manifest(cleared)
        with self.assertRaises(fcap.ManifestValidationError):
            fcap.parse_and_validate_manifest_bytes(json.dumps(cleared).encode("utf-8"))

    def test_copilot_r4812502980_cas_history_preservation_and_a4_reversibility(self) -> None:
        m1 = fcap.new_fresh_manifest("cluster-9973", TEST_TOPOLOGY, 1_765_000_000)

        # Disable A4 via kill_switch: ever_activated_format_bits & min_reader_floor_bits remain unchanged
        m2 = copy.deepcopy(m1)
        m2["generation"] = 2
        m2["activated_bits"] = fcap.FRESH_DEFAULT_ACTIVATED_MASK & ~fcap.CAP_RPC_BODY_DIGEST_STRICT_V1
        m2["history"].append(
            {
                "generation": 2,
                "trigger": "kill_switch",
                "added_bits": 0,
                "topology_fingerprint": TEST_TOPOLOGY,
                "timestamp_unix": 1_765_000_010,
            }
        )
        fcap.validate_manifest_transition(m1, m2)
        self.assertEqual(m2["ever_activated_format_bits"], fcap.PERSISTENT_FORMAT_WRITE_MASK)
        self.assertEqual(m2["min_reader_floor_bits"], 21)

        # Re-enable A4 via manual_env
        m3 = copy.deepcopy(m2)
        m3["generation"] = 3
        m3["activated_bits"] = fcap.FRESH_DEFAULT_ACTIVATED_MASK
        m3["history"].append(
            {
                "generation": 3,
                "trigger": "manual_env",
                "added_bits": fcap.CAP_RPC_BODY_DIGEST_STRICT_V1,
                "topology_fingerprint": TEST_TOPOLOGY,
                "timestamp_unix": 1_765_000_020,
            }
        )
        fcap.validate_manifest_transition(m2, m3)

        # Reject cleared history
        cleared_hist = copy.deepcopy(m2)
        cleared_hist["history"] = []
        with self.assertRaises(fcap.ManifestValidationError):
            fcap.validate_manifest_transition(m1, cleared_hist)

        # Reject rewritten earlier history entry
        rewritten_hist = copy.deepcopy(m2)
        rewritten_hist["history"][0]["timestamp_unix"] = 42
        with self.assertRaises(fcap.ManifestValidationError):
            fcap.validate_manifest_transition(m1, rewritten_hist)

        # Reject inconsistent added_bits in new entry
        bad_added = copy.deepcopy(m3)
        bad_added["history"][-1]["added_bits"] = 0
        with self.assertRaises(fcap.ManifestValidationError):
            fcap.validate_manifest_transition(m2, bad_added)

        # Reject regression of ever_activated_format_bits even if activated_bits tries to drop A1
        regressed_ever = copy.deepcopy(m2)
        regressed_ever["activated_bits"] &= ~fcap.CAP_SHARD_INTEGRITY_WRITE_V1
        regressed_ever["ever_activated_format_bits"] &= ~fcap.CAP_SHARD_INTEGRITY_WRITE_V1
        with self.assertRaises(fcap.ManifestValidationError):
            fcap.validate_manifest_transition(m1, regressed_ever)


class LiveProbeAndMixedVersionNonInterferenceTests(unittest.TestCase):
    """Verify FCAP-101..103 CLI probe, loopback mutation detection, and 1.0.x mixed-version safety."""

    def _start_loopback(self, defect: str | None = None, emit_valid_header: bool = False) -> tuple[ThreadingHTTPServer, str]:
        state = _LoopbackClusterState(defect=defect, emit_valid_header=emit_valid_header)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_loopback_handler(state))
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        self.addCleanup(t.join, 2.0)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv, f"http://127.0.0.1:{srv.server_port}"

    def test_cli_probe_passes_against_1_0_x_and_1_1_0_loopback_clusters(self) -> None:
        for emit_hdr in (False, True):
            with self.subTest(emit_valid_header=emit_hdr):
                _, endpoint = self._start_loopback(emit_valid_header=emit_hdr)
                with tempfile.TemporaryDirectory() as tmp:
                    out_json = Path(tmp) / "fcap-report.json"
                    rc = fcap.main(
                        [
                            "--endpoint",
                            endpoint,
                            "--access-key",
                            "test-ak",
                            "--secret-key",
                            "test-sk",
                            "--json-out",
                            str(out_json),
                        ]
                    )
                    self.assertEqual(rc, 0)
                    report = json.loads(out_json.read_text(encoding="utf-8"))
                    self.assertEqual(report["passed"], 3)
                    self.assertEqual(report["failed"], 0)
                    self.assertEqual([c["case_id"] for c in report["cases"]], ["FCAP-101", "FCAP-102", "FCAP-103"])

    def test_mutations_fail_non_interference_oracles(self) -> None:
        for defect, expected_exc in (
            ("drop_on_cap_header", EndpointUnavailable),
            ("reject_health_on_cap_header", CaseFailed),
            ("diverge_admin_on_cap_header", CaseFailed),
            ("emit_malformed_response_header", CaseFailed),
            ("emit_duplicate_response_header", CaseFailed),
        ):
            with self.subTest(defect=defect):
                _, endpoint = self._start_loopback(defect=defect)
                client = SigV4Client(endpoint, "test-ak", "test-sk")
                with self.assertRaises(expected_exc):
                    fcap.case_fcap_102(client)

    def test_mixed_version_rolling_upgrade_and_rollback_non_interference(self) -> None:
        """Ensure unsolicited/malformed capability headers never disrupt 1.0.x mixed-version rollback."""
        sim = SimulatedRustfsCluster()
        self.addCleanup(sim.close)
        ctrl = SimulatedClusterController(sim)

        # 1. Enter 50/50 mixed-version window (2x 1.0.4 OLD + 2x 1.0.5 NEW) and verify FCAP-102/103 on every node
        ctrl.switch_node_binary(0, "NEW", wait_ready=True)
        ctrl.switch_node_binary(1, "NEW", wait_ready=True)
        self.assertEqual(sim.node_versions, ["1.0.5", "1.0.5", "1.0.4", "1.0.4"])
        for ep in sim.endpoints:
            client = SigV4Client(ep, "sim-admin", "sim-secret-canary-key")
            res = fcap.case_fcap_102(client)
            self.assertEqual(res["health_batches_passed"], 5)
            res_ka = fcap.case_fcap_103(client)
            self.assertEqual(res_ka["statuses"], [200, 200, 200, 200, 200])

        # Reset back to 1.0.4 OLD and execute full 5-phase rolling upgrade + SIGKILL + rollback to 1.0.4
        ctrl.switch_node_binary(0, "OLD", wait_ready=True)
        ctrl.switch_node_binary(1, "OLD", wait_ready=True)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            cfg = rur.EngineConfig(
                output_dir=out_dir,
                phase="all",
                enable_kms=True,
                prober_interval_secs=0.01,
                prober_burst_per_step=4,
                crash_delay_ms=5,
                cluster_mode="simulator",
            )
            verdict = rur.RollingUpgradeEngine(cfg, ctrl).run()
            self.assertEqual(verdict["verdict"], "PASS", json.dumps(verdict, indent=2))
            self.assertEqual(sim.node_versions, ["1.0.4", "1.0.4", "1.0.4", "1.0.4"])

            # Verify FCAP-102/103 remain green post-rollback
            for ep in sim.endpoints:
                client = SigV4Client(ep, "sim-admin", "sim-secret-canary-key")
                self.assertEqual(fcap.case_fcap_102(client)["health_batches_passed"], 5)
                self.assertEqual(fcap.case_fcap_103(client)["statuses"], [200, 200, 200, 200, 200])


if __name__ == "__main__":
    unittest.main()
