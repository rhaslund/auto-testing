#!/usr/bin/env python3
"""Unit & mutation tests for scripts/ft_degraded_probes.py (FT-HEALTH-01..FT-COPY-DEGRADED-01)."""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
import threading
import unittest
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.lib.s3_sigv4 import CaseFailed, SigV4Client, sha256_hex
from scripts import ft_degraded_probes as mod


class _MockFtCluster:
    def __init__(self, defect: str | None = None) -> None:
        self.defect = defect
        self.lock = threading.Lock()
        self.state = "healthy"
        self.objects: dict[str, bytes] = {
            "/degraded-1x2/seed.bin": b"1x2-readonly-seed-bytes",
        }
        self.parity_upgraded_keys: set[str] = set()
        self.parity_upgrade_enabled = False
        self.double_outage = False
        self.ec1_degraded = False


def _make_handler(cluster: _MockFtCluster):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            pass

        def _send(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None):
            self.send_response(status)
            hdrs = dict(headers or {})
            hdrs["Content-Length"] = str(len(body))
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_GET(self):
            with cluster.lock:
                if self.path == "/health/ready":
                    if cluster.state == "pre_init":
                        self._send(200 if cluster.defect == "pre_init_200" else 503)
                        return
                    if cluster.state == "enospc_full":
                        self._send(200 if cluster.defect == "enospc_ready_200" else 503)
                        return
                    self._send(200)
                    return
                if self.path in ("/minio/health/cluster", "/minio/health/cluster/read"):
                    if cluster.state == "one_peer_down_quorum_ok":
                        self._send(503 if cluster.defect == "cluster_health_503" else 200)
                        return
                    self._send(200)
                    return
                if self.path not in cluster.objects:
                    self._send(404, b"<Error><Code>NoSuchKey</Code></Error>")
                    return
                if cluster.double_outage:
                    upgraded = self.path in cluster.parity_upgraded_keys
                    if upgraded and cluster.defect == "parity_upgrade_fails_double_outage":
                        self._send(503)
                        return
                    if not upgraded and cluster.defect != "control_survives_double_outage":
                        self._send(503)
                        return
                data = cluster.objects[self.path]
                if cluster.defect == "corrupt_copy" and self.path.endswith("/dst.bin"):
                    data = b"wrong-copy-bytes"
                self._send(200, data)

        def do_PUT(self):
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length > 0 else b""
            with cluster.lock:
                if "/" not in self.path.lstrip("/"):
                    self._send(200)
                    return
                if cluster.state == "enospc_full":
                    self._send(200 if cluster.defect == "enospc_put_200" else 507)
                    return
                if self.path.startswith("/degraded-1x2/"):
                    self._send(200 if cluster.defect == "1x2_accepts_put" else 503)
                    return
                copy_src = self.headers.get("x-amz-copy-source")
                if copy_src:
                    if cluster.state == "one_peer_down_quorum_ok" and cluster.defect == "degraded_copy_503":
                        self._send(503, b"<Error><Code>ServiceUnavailable</Code></Error>")
                        return
                    src_path = "/" + copy_src.lstrip("/")
                    src_data = cluster.objects.get(src_path)
                    if src_data is None:
                        self._send(404)
                        return
                    cluster.objects[self.path] = src_data
                    etag = f'"{hashlib.md5(src_data).hexdigest()}"'
                    self._send(200, f"<CopyObjectResult><ETag>{etag}</ETag></CopyObjectResult>".encode())
                    return
                cluster.objects[self.path] = body
                if cluster.parity_upgrade_enabled:
                    cluster.parity_upgraded_keys.add(self.path)
                self._send(200)

        def do_DELETE(self):
            with cluster.lock:
                if cluster.state == "enospc_full" and cluster.defect == "enospc_delete_fails":
                    self._send(507)
                    return
                if cluster.ec1_degraded and self.path not in cluster.objects:
                    if cluster.defect == "ec1_delete_missing_500":
                        self._send(500, b"<Error><Code>InternalError</Code></Error>")
                        return
                    self._send(204)
                    return
                cluster.objects.pop(self.path, None)
                self._send(204)

    return Handler


class _MockFaultController:
    def __init__(self, cluster: _MockFtCluster, endpoint: str) -> None:
        self.cluster = cluster
        self.endpoint = endpoint

    def inject_fault(self, action: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        p = dict(params or {})
        with self.cluster.lock:
            if action == "set_state":
                self.cluster.state = str(p["state"])
                if self.cluster.state == "healthy":
                    self.cluster.double_outage = False
                    self.cluster.ec1_degraded = False
                return {"state": self.cluster.state}
            if action == "degraded_startup":
                topo = p["topology"]
                if self.cluster.defect == f"fail_start_{topo}":
                    return {"started": False, "endpoint": self.endpoint}
                return {
                    "started": True,
                    "endpoint": self.endpoint,
                    "expected_sha256": sha256_hex(b"1x2-readonly-seed-bytes") if topo == "1x2" else None,
                }
            if action == "ec1_offline_node":
                self.cluster.ec1_degraded = True
                return {"offline": p["node"]}
            if action == "ec1_stale_poolbin_rejoin_and_replace":
                if self.cluster.defect == "ec1_poolbin_not_synced":
                    return {"pool_bin_synced": False, "cluster_alive": True}
                if self.cluster.defect == "ec1_cluster_died":
                    return {"pool_bin_synced": True, "cluster_alive": False}
                return {"pool_bin_synced": True, "cluster_alive": True}
            if action == "parity_setup":
                self.cluster.parity_upgrade_enabled = bool(p.get("upgrade_enabled"))
                return {"upgrade_enabled": self.cluster.parity_upgrade_enabled}
            if action == "parity_second_node_outage":
                self.cluster.double_outage = True
                return {"double_outage": True}
            return {}


class FtDegradedProbesTests(unittest.TestCase):
    def _run(self, case_id: str, defect: str | None = None):
        cluster = _MockFtCluster(defect=defect)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(cluster))
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            ep = f"http://127.0.0.1:{srv.server_port}"
            ctx = mod.FtProbeContext(
                client=SigV4Client(ep, "ak", "sk"),
                controller=_MockFaultController(cluster, ep),
            )
            _, fn = mod.CASES[case_id]
            return fn(ctx)
        finally:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=2)

    def test_all_five_ft_cases_pass_against_compliant_stub(self):
        for cid in mod.CASES:
            with self.subTest(case=cid):
                res = self._run(cid)
                self.assertIsInstance(res, dict)

    def test_mutations_fail_every_ft_oracle(self):
        mutations = [
            ("FT-HEALTH-01", "pre_init_200"),
            ("FT-HEALTH-01", "cluster_health_503"),
            ("FT-HEALTH-01", "enospc_ready_200"),
            ("FT-HEALTH-01", "enospc_put_200"),
            ("FT-HEALTH-01", "enospc_delete_fails"),
            ("FT-DEGRADED-START-01", "fail_start_1x2"),
            ("FT-DEGRADED-START-01", "1x2_accepts_put"),
            ("FT-DEGRADED-START-01", "fail_start_1x4"),
            ("FT-DEGRADED-START-01", "fail_start_4x4"),
            ("FT-EC1-01", "ec1_delete_missing_500"),
            ("FT-EC1-01", "ec1_poolbin_not_synced"),
            ("FT-EC1-01", "ec1_cluster_died"),
            ("FT-PARITY-UPGRADE-01", "parity_upgrade_fails_double_outage"),
            ("FT-PARITY-UPGRADE-01", "control_survives_double_outage"),
            ("FT-COPY-DEGRADED-01", "degraded_copy_503"),
            ("FT-COPY-DEGRADED-01", "corrupt_copy"),
        ]
        for cid, defect in mutations:
            with self.subTest(case=cid, defect=defect):
                with self.assertRaises(CaseFailed):
                    self._run(cid, defect=defect)


if __name__ == "__main__":
    unittest.main()
