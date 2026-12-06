#!/usr/bin/env python3
"""Fault-tolerance and degraded-startup probe suite (FT-HEALTH-01..FT-COPY-DEGRADED-01).

Covers:
- FT-HEALTH-01 (#9815): /minio/health/cluster & /minio/health/cluster/read return 200
  with 1 peer down while quorum holds; /health/ready rejects pre-init and 100%-ENOSPC
  while DELETE still reclaims space.
- FT-DEGRADED-START-01 (#9350): 1x2 (data==parity) 1-drive loss read-only startup,
  single-node 4-drive 1 missing path startup, 4x4 1 missing local drive startup.
- FT-EC1-01 (#9474, #9480): 3x1 (EC:1) degraded missing-key DELETE never returns 500;
  stale pool.bin rejoin + second drive replacement recovery.
- FT-PARITY-UPGRADE-01 (#9675): opt-in write-time parity upgrade on offline drive
  survives a second node outage.
- FT-COPY-DEGRADED-01 (#8025): server-side CopyObject succeeds while 1 of 4 nodes is offline.

Standard library only with pluggable fault-injection controller for both live
clusters and deterministic local mock verification.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Mapping, Protocol, Sequence

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.s3_sigv4 import (
    CaseFailed,
    SigV4Client,
    deterministic_bytes,
    require_status,
    run_case_suite,
    sha256_hex,
    unique_bucket,
    xml_find_text,
)


class FaultController(Protocol):
    """Abstract fault injection & topology lifecycle controller."""

    def inject_fault(self, action: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]: ...


@dataclass
class CommandFaultController:
    """Executes an operator-supplied fault-injection hook returning JSON."""

    hook_cmd: str | None = None

    def inject_fault(self, action: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        if not self.hook_cmd:
            raise CaseFailed(f"live fault action {action!r} requires --fault-hook-cmd")
        proc = subprocess.run(
            self.hook_cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=120,
            env={
                **os.environ,
                "FT_ACTION": action,
                "FT_PARAMS_JSON": json.dumps(dict(params or {})),
            },
        )
        if proc.returncode != 0:
            raise CaseFailed(f"fault hook failed for {action}: {proc.stderr.strip()}")
        return json.loads(proc.stdout) if proc.stdout.strip() else {}


@dataclass
class FtProbeContext:
    client: SigV4Client
    controller: FaultController


def case_ft_health_01(ctx: FtProbeContext) -> dict[str, Any]:
    """FT-HEALTH-01: cluster health 200 on 1-peer outage; /health/ready rejects pre-init & ENOSPC while DELETE works (#9815)."""
    client = ctx.client
    bucket = unique_bucket("ft-health")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket ft-health")
    require_status(client.request("PUT", f"/{bucket}/reclaim.bin", body=b"space-holder"), 200, "PUT reclaim.bin")

    try:
        # 1. Pre-init readiness check must NOT prematurely return 200.
        ctx.controller.inject_fault("set_state", {"state": "pre_init"})
        pre_ready = client.request("GET", "/health/ready", sign=False)
        if pre_ready.status == 200:
            raise CaseFailed("pre-init /health/ready prematurely returned HTTP 200")
        require_status(pre_ready, (503, 500), "pre-init /health/ready")

        # 2. Single peer down while quorum holds -> /minio/health/cluster & /minio/health/cluster/read return 200 (#9815).
        ctx.controller.inject_fault("set_state", {"state": "one_peer_down_quorum_ok"})
        hc = client.request("GET", "/minio/health/cluster", sign=False)
        require_status(hc, 200, "/minio/health/cluster with 1 peer down & quorum ok")
        hcr = client.request("GET", "/minio/health/cluster/read", sign=False)
        require_status(hcr, 200, "/minio/health/cluster/read with 1 peer down & quorum ok")

        # 3. 100%-ENOSPC -> /health/ready rejects (503), PUT fails, DELETE still succeeds to free space.
        ctx.controller.inject_fault("set_state", {"state": "enospc_full"})
        enospc_ready = client.request("GET", "/health/ready", sign=False)
        if enospc_ready.status == 200:
            raise CaseFailed("100%-ENOSPC /health/ready returned 200 instead of 503")
        require_status(enospc_ready, 503, "ENOSPC /health/ready")

        put_full = client.request("PUT", f"/{bucket}/overflow.bin", body=b"too-full")
        if put_full.status == 200:
            raise CaseFailed("PUT succeeded despite 100%-ENOSPC state")

        del_reclaim = client.request("DELETE", f"/{bucket}/reclaim.bin")
        require_status(del_reclaim, (200, 204), "DELETE under ENOSPC must still reclaim space")
    finally:
        ctx.controller.inject_fault("set_state", {"state": "healthy"})

    return {
        "pre_init_status": pre_ready.status,
        "cluster_health_status": hc.status,
        "cluster_read_status": hcr.status,
        "enospc_ready_status": enospc_ready.status,
        "enospc_delete_status": del_reclaim.status,
    }


def case_ft_degraded_start_01(ctx: FtProbeContext) -> dict[str, Any]:
    """FT-DEGRADED-START-01: 1x2 read-only startup, 1x4 missing path startup, and 4x4 missing local drive startup (#9350)."""
    results: dict[str, Any] = {}

    # A: 1x2 (data==parity) with 1 drive lost starts read-only (GET 200, PUT rejected, no crash-loop).
    st_1x2 = ctx.controller.inject_fault("degraded_startup", {"topology": "1x2", "missing_drives": 1})
    if not st_1x2.get("started"):
        raise CaseFailed(f"1x2 degraded startup failed to start: {st_1x2!r}")
    ep_1x2 = st_1x2.get("endpoint") or ctx.client.endpoint
    c1 = SigV4Client(ep_1x2, ctx.client.access_key, ctx.client.secret_key, region=ctx.client.region)
    r_get = c1.request("GET", "/degraded-1x2/seed.bin")
    require_status(r_get, 200, "1x2 degraded startup read-only GET")
    if st_1x2.get("expected_sha256") and sha256_hex(r_get.body) != st_1x2["expected_sha256"]:
        raise CaseFailed("1x2 degraded GET returned corrupted bytes")
    r_put = c1.request("PUT", "/degraded-1x2/should-reject.bin", body=b"no-write-quorum")
    if r_put.status == 200:
        raise CaseFailed("1x2 with 1/2 drives lost accepted PUT instead of read-only refusal")
    results["1x2"] = {"started": True, "get": r_get.status, "put": r_put.status}

    # B: single-node 4-drive with 1 missing path starts cleanly and serves read+write.
    st_1x4 = ctx.controller.inject_fault("degraded_startup", {"topology": "1x4", "missing_drives": 1})
    if not st_1x4.get("started"):
        raise CaseFailed(f"1x4 missing-path startup failed: {st_1x4!r}")
    c2 = SigV4Client(st_1x4.get("endpoint") or ctx.client.endpoint, ctx.client.access_key, ctx.client.secret_key, region=ctx.client.region)
    payload_1x4 = deterministic_bytes("ft-1x4", 512)
    require_status(c2.request("PUT", "/degraded-1x4/write.bin", body=payload_1x4), 200, "1x4 degraded PUT")
    g_1x4 = c2.request("GET", "/degraded-1x4/write.bin")
    require_status(g_1x4, 200, "1x4 degraded GET")
    if sha256_hex(g_1x4.body) != sha256_hex(payload_1x4):
        raise CaseFailed("1x4 degraded readback mismatch")
    results["1x4"] = {"started": True, "put": 200, "get": 200}

    # C: 4x4 with 1 missing local drive starts cleanly and serves read+write.
    st_4x4 = ctx.controller.inject_fault("degraded_startup", {"topology": "4x4", "missing_drives": 1})
    if not st_4x4.get("started"):
        raise CaseFailed(f"4x4 missing local drive startup failed: {st_4x4!r}")
    c3 = SigV4Client(st_4x4.get("endpoint") or ctx.client.endpoint, ctx.client.access_key, ctx.client.secret_key, region=ctx.client.region)
    payload_4x4 = deterministic_bytes("ft-4x4", 512)
    require_status(c3.request("PUT", "/degraded-4x4/write.bin", body=payload_4x4), 200, "4x4 degraded PUT")
    g_4x4 = c3.request("GET", "/degraded-4x4/write.bin")
    require_status(g_4x4, 200, "4x4 degraded GET")
    if sha256_hex(g_4x4.body) != sha256_hex(payload_4x4):
        raise CaseFailed("4x4 degraded readback mismatch")
    results["4x4"] = {"started": True, "put": 200, "get": 200}

    return results


def case_ft_ec1_01(ctx: FtProbeContext) -> dict[str, Any]:
    """FT-EC1-01: 3x1 (EC:1) degraded missing-key DELETE never returns 500; stale pool.bin rejoin + 2nd drive replace (#9474, #9480)."""
    client = ctx.client
    bucket = unique_bucket("ft-ec1")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket ft-ec1")
    payload = deterministic_bytes("ft-ec1-seed", 2048)
    require_status(client.request("PUT", f"/{bucket}/persist.bin", body=payload), 200, "PUT persist.bin")

    # 1. Take 1 drive offline in 3x1 (EC:1); DELETE missing key must NEVER return 500 (#9474).
    ctx.controller.inject_fault("ec1_offline_node", {"node": 2})
    del_missing = client.request("DELETE", f"/{bucket}/never-existed-key.txt")
    if del_missing.status >= 500:
        raise CaseFailed(f"3x1 EC:1 degraded missing-key DELETE returned HTTP {del_missing.status}")
    require_status(del_missing, (200, 204, 404), "3x1 EC:1 degraded missing-key DELETE")

    # 2. Advance pool.bin while node 2 is offline, rejoin node 2 with stale pool.bin, verify pool.bin sync,
    #    then replace/format node 3 drive and verify cluster survival + object readability (#9480).
    rejoin = ctx.controller.inject_fault("ec1_stale_poolbin_rejoin_and_replace", {"stale_node": 2, "replace_node": 3})
    if not rejoin.get("pool_bin_synced"):
        raise CaseFailed(f"stale pool.bin rejoin did not sync pool.bin before second drive replacement: {rejoin!r}")
    if not rejoin.get("cluster_alive"):
        raise CaseFailed(f"3x1 cluster died during second drive replacement after stale rejoin: {rejoin!r}")

    after_get = client.request("GET", f"/{bucket}/persist.bin")
    require_status(after_get, 200, "GET persist.bin after stale rejoin + second drive replace")
    if sha256_hex(after_get.body) != sha256_hex(payload):
        raise CaseFailed("object corrupted after EC:1 stale pool.bin rejoin + drive replacement")
    return {"missing_delete_status": del_missing.status, "rejoin": rejoin}


def case_ft_parity_upgrade_01(ctx: FtProbeContext) -> dict[str, Any]:
    """FT-PARITY-UPGRADE-01: Opt-in write-time parity upgrade on offline drive survives second node outage (#9675)."""
    client = ctx.client
    bucket = unique_bucket("ft-parity")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket ft-parity")
    upgraded_payload = deterministic_bytes("parity-upgraded", 4096)
    control_payload = deterministic_bytes("parity-control", 4096)

    # First drive offline; write control object WITHOUT parity upgrade, and upgraded object WITH opt-in upgrade.
    ctx.controller.inject_fault("parity_setup", {"offline_drives": 1, "upgrade_enabled": False})
    require_status(client.request("PUT", f"/{bucket}/control.bin", body=control_payload), 200, "PUT control object")

    ctx.controller.inject_fault("parity_setup", {"offline_drives": 1, "upgrade_enabled": True})
    require_status(client.request("PUT", f"/{bucket}/upgraded.bin", body=upgraded_payload), 200, "PUT parity-upgraded object")

    # Induce second node outage exceeding baseline parity.
    ctx.controller.inject_fault("parity_second_node_outage", {"total_offline_drives": 5})
    try:
        up_get = client.request("GET", f"/{bucket}/upgraded.bin")
        require_status(up_get, 200, "GET parity-upgraded object under second node outage")
        if sha256_hex(up_get.body) != sha256_hex(upgraded_payload):
            raise CaseFailed("parity-upgraded object readback SHA-256 mismatch")

        ctrl_get = client.request("GET", f"/{bucket}/control.bin")
        if ctrl_get.status == 200:
            raise CaseFailed("control object without parity upgrade unexpectedly succeeded under double outage (vacuous fault)")
    finally:
        ctx.controller.inject_fault("set_state", {"state": "healthy"})

    return {"upgraded_get": up_get.status, "control_get": ctrl_get.status}


def case_ft_copy_degraded_01(ctx: FtProbeContext) -> dict[str, Any]:
    """FT-COPY-DEGRADED-01: Server-side CopyObject succeeds while 1 of 4 nodes is offline (#8025)."""
    client = ctx.client
    bucket = unique_bucket("ft-copy")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket ft-copy")
    payload = deterministic_bytes("ft-copy-src", 8192)
    require_status(client.request("PUT", f"/{bucket}/src.bin", body=payload), 200, "PUT copy source")

    ctx.controller.inject_fault("set_state", {"state": "one_peer_down_quorum_ok"})
    try:
        copy_resp = client.request(
            "PUT",
            f"/{bucket}/dst.bin",
            headers={"x-amz-copy-source": f"/{bucket}/src.bin"},
        )
        require_status(copy_resp, 200, "server-side CopyObject with 1 of 4 nodes offline")
        etag = xml_find_text(copy_resp.xml(), "ETag")
        if not etag:
            raise CaseFailed("CopyObject under 1-node outage returned empty ETag")

        get_dst = client.request("GET", f"/{bucket}/dst.bin")
        require_status(get_dst, 200, "GET copied destination under 1-node outage")
        if sha256_hex(get_dst.body) != sha256_hex(payload):
            raise CaseFailed("copied object SHA-256 mismatch under 1-node outage")
    finally:
        ctx.controller.inject_fault("set_state", {"state": "healthy"})

    return {"bucket": bucket, "copy_etag": etag}


CASES = {
    "FT-HEALTH-01": ("ClusterHealthQuorumAndEnospcReadiness", case_ft_health_01),
    "FT-DEGRADED-START-01": ("DegradedDriveLossStartupMatrix", case_ft_degraded_start_01),
    "FT-EC1-01": ("Ec1DegradedDeleteAndStalePoolbinRejoin", case_ft_ec1_01),
    "FT-PARITY-UPGRADE-01": ("WriteTimeParityUpgradeSurvivesSecondOutage", case_ft_parity_upgrade_01),
    "FT-COPY-DEGRADED-01": ("ServerSideCopyObjectWithOneNodeOffline", case_ft_copy_degraded_01),
}


def _extra_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--fault-hook-cmd", default=os.environ.get("RUSTFS_FT_FAULT_HOOK_CMD"))


def _build_ctx(args: argparse.Namespace, client: SigV4Client) -> FtProbeContext:
    return FtProbeContext(client=client, controller=CommandFaultController(hook_cmd=args.fault_hook_cmd))


def main(argv: Sequence[str] | None = None) -> int:
    return run_case_suite("ft-degraded-probes", CASES, argv, extra_args=_extra_args, build_context=_build_ctx)


if __name__ == "__main__":
    raise SystemExit(main())
