"""Deploy the verified candidate over Session Manager and run the selected suite."""

from __future__ import annotations

import base64
from contextlib import ExitStack, contextmanager
from datetime import datetime
import http.client
from importlib.resources import as_file, files
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import socket
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, build_opener

from .expansion import (
    SpotS3Client,
    expansion_bucket_name,
    sanitize_dataset_manifest,
    stage_dataset,
    verify_dataset_integrity,
    write_and_verify_stage_batch,
)
from .journal import write_json
from .lifecycle import wait_for
from .plan import entries, now
from .process import bounded
from .protocol import run_protocol
from .run_config import session_profile
from .topology import (
    default_stripe_width,
    format_multipool_rustfs_volumes,
    format_pool_volume_expression,
)


SCANNER_CASES = {"scanner.usage-01-static-accounting", "scanner.usage-20-versions-and-prefix-keys"}
SPOT_RELEASE_CERT_GATES: tuple[str, ...] = (
    "gate_2_crash_fault",
    "gate_4_protocol_ecosystem",
    "gate_6_soak_72h",
)
REMOTE_CRASH_DIR = "/home/spotrun/crash-consistency"


def _int_attr(obj: object, name: str, default: int) -> int:
    value = getattr(obj, name, default)
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def local_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def user_data(key: Path) -> str:
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True, timeout=15)
    public = key.with_suffix(".pub").read_text(encoding="utf-8").split()[:2]
    body = (
        "#cloud-config\nusers:\n  - default\n  - name: spotrun\n    shell: /bin/bash\n"
        '    sudo: ["ALL=(ALL) NOPASSWD:ALL"]\n    lock_passwd: true\n'
        f"    ssh_authorized_keys:\n      - {' '.join(public)}\n"
    )
    return base64.b64encode(body.encode()).decode()


def extract_private_ip(row: dict) -> str:
    vpc_ips = row.get("VpcAttributes", {}).get("PrivateIpAddress", {}).get("IpAddress", [])
    if isinstance(vpc_ips, list) and vpc_ips:
        return str(vpc_ips[0])
    inner_ips = row.get("InnerIpAddress", {}).get("IpAddress", [])
    if isinstance(inner_ips, list) and inner_ips:
        return str(inner_ips[0])
    return "127.0.0.1"


def build_rustfs_volumes(nodes: list[dict], disks_per_node: int) -> str:
    """Build the RUSTFS_VOLUMES expression for single-node or multi-node clusters."""
    disk_expr = "/mnt/rustfs-spot/disk1" if disks_per_node == 1 else f"/mnt/rustfs-spot/disk{{1...{disks_per_node}}}"
    if len(nodes) <= 1:
        return disk_expr
    return " ".join(f"http://{node['private_ip']}:9000{disk_expr}" for node in nodes)


def build_cluster_inventory(
    *,
    run_id: str,
    region: str,
    zone: str,
    vpc_id: str | None,
    vswitch_id: str | None,
    security_group_id: str | None,
    auto_release_time_utc: str | None,
    disks_per_node: int,
    candidate: dict | None,
    nodes: list[dict],
    ssh_user: str = "spotrun",
    ssh_key_path: str | None = None,
    pools: list[dict] | None = None,
    topology_expression: str | None = None,
    rustfs_volumes: str | None = None,
    stripe_contract: dict | None = None,
    staged_expansion: bool = False,
    expansion_stage: int | None = None,
) -> dict:
    """Build machine-readable cluster-inventory.json for Jepsen, Soak, Crash, and Pool Expansion runners."""
    node_count = len(nodes)
    pool_entries: list[dict] = []
    if pools:
        for fallback_idx, pool in enumerate(pools):
            p_idx = int(pool.get("pool_index", fallback_idx))
            p_nodes_list = [node for node in nodes if node.get("pool_index", 0) == p_idx]
            p_node_count = int(pool.get("nodes") or len(p_nodes_list))
            p_disks = int(pool.get("disks_per_node") or disks_per_node)
            total_drives = p_node_count * p_disks
            width = int(pool.get("stripe_width") or default_stripe_width(total_drives))
            pool_entries.append(
                {
                    "pool_index": p_idx,
                    "nodes": p_node_count,
                    "disks_per_node": p_disks,
                    "total_drives": total_drives,
                    "stripe_width": width,
                    "erasure_sets": int(pool.get("erasure_sets") or (total_drives // width)),
                    "instance_type": pool.get("instance_type"),
                    "volume_expression": format_pool_volume_expression(p_idx, p_node_count, p_disks),
                    "node_names": [node["name"] for node in p_nodes_list],
                    "instance_ids": [node["instance_id"] for node in p_nodes_list],
                    "endpoints": [node["s3_endpoint"] for node in p_nodes_list],
                    "local_endpoints": [
                        node["local_s3_endpoint"] for node in p_nodes_list if node.get("local_s3_endpoint")
                    ],
                }
            )
    else:
        total_drives = max(1, node_count) * max(1, disks_per_node)
        width = default_stripe_width(total_drives)
        pool_entries.append(
            {
                "pool_index": 0,
                "nodes": node_count,
                "disks_per_node": disks_per_node,
                "total_drives": node_count * disks_per_node,
                "stripe_width": width,
                "erasure_sets": (node_count * disks_per_node) // width if node_count > 0 else 0,
                "instance_type": None,
                "volume_expression": (
                    format_pool_volume_expression(0, node_count, disks_per_node) if node_count > 0 else ""
                ),
                "node_names": [node["name"] for node in nodes],
                "instance_ids": [node["instance_id"] for node in nodes],
                "endpoints": [node["s3_endpoint"] for node in nodes],
                "local_endpoints": [node["local_s3_endpoint"] for node in nodes if node.get("local_s3_endpoint")],
            }
        )

    is_multipool = len(pool_entries) > 1
    resolved_topology = topology_expression or (
        "+".join(f"{entry['nodes']}x{entry['disks_per_node']}" for entry in pool_entries)
        if is_multipool
        else f"{node_count}x{disks_per_node}"
    )
    resolved_volumes = rustfs_volumes or (
        format_multipool_rustfs_volumes(pool_entries)
        if is_multipool
        else build_rustfs_volumes(nodes, disks_per_node)
    )
    total_data_disks = sum(entry["total_drives"] for entry in pool_entries)
    inventory: dict = {
        "schema_version": 1,
        "generated_at_utc": now(),
        "run_id": run_id,
        "region": region,
        "zone": zone,
        "vpc_id": vpc_id,
        "vswitch_id": vswitch_id,
        "security_group_id": security_group_id,
        "topology": resolved_topology,
        "node_count": node_count,
        "disks_per_node": disks_per_node,
        "pool_count": len(pool_entries),
        "total_data_disks": total_data_disks,
        "pools": pool_entries,
        "auto_release_time_utc": auto_release_time_utc,
        "candidate": dict(candidate) if candidate is not None else {},
        "ssh_user": ssh_user,
        "ssh_port": 22,
        "s3_port": 9000,
        "data_glob": "/mnt/rustfs-spot/disk*",
        "rustfs_volumes": resolved_volumes,
        "endpoints": [node["s3_endpoint"] for node in nodes],
        "local_endpoints": [node["local_s3_endpoint"] for node in nodes if node.get("local_s3_endpoint")],
        "nodes": nodes,
    }
    if stripe_contract is not None:
        inventory["stripe_contract"] = stripe_contract
    if staged_expansion:
        inventory["staged_expansion"] = True
        inventory["expansion_stage"] = expansion_stage
    if ssh_key_path is not None:
        inventory["ssh_key_path"] = ssh_key_path
    return inventory


def _is_loopback_endpoint(endpoint: str) -> bool:
    parsed = urlsplit(endpoint)
    return parsed.scheme in ("http", "https") and parsed.hostname in ("127.0.0.1", "localhost", "::1") and bool(parsed.port)


def _is_loopback_ssh_node(node: str) -> bool:
    raw = node.strip()
    if "@" in raw:
        _, raw = raw.split("@", 1)
    if ":" not in raw:
        return False
    host, port = raw.rsplit(":", 1)
    return host in ("127.0.0.1", "localhost") and port.isdigit() and int(port) > 0


def build_remote_crash_consistency_command(
    ssh: list[str],
    *,
    remote_dir: str = REMOTE_CRASH_DIR,
    remote_endpoint: str = "http://127.0.0.1:9000",
    has_inventory: bool = True,
) -> list[str]:
    """Construct the remote SSH command to execute crash_consistency_runner.py on the Spot node."""
    if not ssh:
        raise ValueError("crash-consistency must execute over SSH on the target Spot node.")
    runner_args = [
        "python3",
        f"{remote_dir}/scripts/release_gate/crash_consistency_runner.py",
        "--endpoint",
        remote_endpoint,
        "--candidate-manifest",
        f"{remote_dir}/deployed-candidate.json",
        "--output-dir",
        f"{remote_dir}/out",
    ]
    if has_inventory:
        runner_args.extend(["--inventory", f"{remote_dir}/cluster-inventory.json"])
    inner_script = (
        "set -euo pipefail; "
        f"set -a; . {shlex.quote(remote_dir + '/creds.env')}; set +a; "
        + shlex.join(runner_args)
    )
    return [*ssh, f"sudo -E bash -lc {shlex.quote(inner_script)}"]


def build_suite_command(
    suite: str,
    *,
    settings,
    preflight: dict,
    logs: Path,
    candidate_manifest_path: Path,
    endpoints: list[str],
    ssh_nodes: list[str],
    inventory_path: Path | None = None,
    ssh_key_path: Path | None = None,
    ssh: list[str] | None = None,
    executed_gates: tuple[str, ...] | list[str] | None = None,
) -> list[str]:
    """Construct the deterministic CLI command for a supported certification suite."""
    primary_endpoint = endpoints[0]
    python_bin = preflight.get("python") or getattr(settings, "python_bin", "python3")
    scripts = preflight.get("scripts") or {}

    if suite == "scanner":
        runner = settings.testing_repo / "rustfs-scanner-usage-test.sh"
        return [
            "bash",
            str(runner),
            "--endpoint",
            primary_endpoint,
            "--admin-endpoint",
            primary_endpoint,
            "--candidate-manifest",
            str(candidate_manifest_path),
            "--artifacts-dir",
            str(logs / "scanner"),
            "--cases",
            "blackbox",
            "--testing-commit",
            preflight["testing_commit"],
            "--aws-bin",
            preflight["aws"],
            "--rc-bin",
            preflight["rc"],
            "--yes",
        ]

    if suite == "jepsen":
        jepsen_runner = preflight.get("jepsen_runner")
        if not jepsen_runner:
            raise ValueError("Missing jepsen_runner in preflight metadata.")
        cmd = [
            "bash",
            str(jepsen_runner),
            "--output-dir",
            str(logs / "jepsen"),
            "--candidate-manifest",
            str(candidate_manifest_path),
        ]
        if inventory_path is not None:
            cmd.extend(["--inventory", str(inventory_path)])
        return cmd

    if suite == "soak":
        if not endpoints or not all(_is_loopback_endpoint(ep) for ep in endpoints):
            raise ValueError(
                "Soak endpoints must use local loopback SSH forwards (http://127.0.0.1:<port>), not raw VPC IPs."
            )
        if not ssh_nodes or not all(_is_loopback_ssh_node(node) for node in ssh_nodes):
            raise ValueError(
                "Soak SSH nodes must use loopback Session Manager forwards (127.0.0.1:<local_ssh_port>), not raw VPC IPs."
            )
        soak_script = scripts.get("soak_runner.py") or str(
            settings.testing_repo / "scripts/release_gate/soak_runner.py"
        )
        duration_hours = float(getattr(settings, "soak_duration_hours", 0.25))
        cmd = [
            str(python_bin),
            str(soak_script),
            "--endpoints",
            ",".join(endpoints),
            "--nodes",
            ",".join(ssh_nodes),
            "--output-dir",
            str(logs / "soak"),
            "--duration-hours",
            str(duration_hours),
            "--data-glob",
            "/mnt/rustfs-spot/disk*",
            "--ssh-user",
            "spotrun",
        ]
        if ssh_key_path is not None:
            cmd.extend(["--ssh-key", str(ssh_key_path)])
        return cmd

    if suite == "crash-consistency":
        if not ssh:
            raise ValueError(
                "crash-consistency requires an SSH command handle to execute remotely on the target Spot node."
            )
        return build_remote_crash_consistency_command(
            ssh,
            remote_dir=REMOTE_CRASH_DIR,
            remote_endpoint="http://127.0.0.1:9000",
            has_inventory=inventory_path is not None,
        )

    if suite == "ecosystem":
        eco_script = scripts.get("ecosystem_cert_runner.py") or str(
            settings.testing_repo / "scripts/release_gate/ecosystem_cert_runner.py"
        )
        return [
            str(python_bin),
            str(eco_script),
            "--endpoint",
            primary_endpoint,
            "--output-dir",
            str(logs / "ecosystem"),
            "--candidate-manifest",
            str(candidate_manifest_path),
        ]

    if suite == "release-cert":
        cert_script = scripts.get("cert_gate.py") or str(
            settings.testing_repo / "scripts/release_gate/cert_gate.py"
        )
        profile = str(getattr(settings, "cert_profile", "custom"))
        cmd = [
            str(python_bin),
            str(cert_script),
            "--candidate-manifest",
            str(candidate_manifest_path),
            "--require-provenance",
            "--evidence-dir",
            str(logs),
            "--output-dir",
            str(logs / "release-cert"),
            "--profile",
            profile,
        ]
        if profile == "custom":
            gates = tuple(executed_gates) if executed_gates else SPOT_RELEASE_CERT_GATES
            cmd.extend(["--require-gate", ",".join(gates)])
        return cmd

    raise ValueError(f"Unsupported suite command requested: {suite!r}")


@contextmanager
def background(command, logfile, *, cwd=None, append=False):
    with logfile.open("a" if append else "w") as log:
        child = subprocess.Popen(
            command,
            stdout=log,
            stderr=subprocess.STDOUT,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            yield child
        finally:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(5)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()


class DeploymentRunner:
    def __init__(self, lifecycle, settings, disks, private, candidate, preflight, deadline):
        self.life = lifecycle
        self.settings = settings
        self.disk_config = disks
        self.private = private
        self.candidate = candidate
        self.preflight = preflight
        self.deadline = deadline
        self.logs = lifecycle.journal.directory
        raw_instances = lifecycle.resources.get("instances")
        if isinstance(raw_instances, list) and raw_instances:
            self.instances = list(raw_instances)
        else:
            self.instances = [lifecycle.resources["instance"]]
        self.instance = self.instances[0]
        self.disks_per_node = _int_attr(lifecycle, "disks_per_node", 4)
        raw_pools = lifecycle.state.get("pools") if isinstance(getattr(lifecycle, "state", None), dict) else None
        if isinstance(raw_pools, list) and raw_pools:
            self.pool_specs = list(raw_pools)
        else:
            self.pool_specs = [{"pool_index": 0, "nodes": len(self.instances), "disks_per_node": self.disks_per_node}]
        self.pool_count = len(self.pool_specs)

    def remaining(self, maximum: int) -> int:
        available = int(self.deadline - time.monotonic())
        if available <= 0:
            raise TimeoutError("The active run deadline has elapsed.")
        return min(available, maximum)

    def run_command(self, command, logfile, seconds, **extra):
        bounded(command, self.logs / logfile, self.remaining(seconds), **extra)

    def available_disks(self, instance_id: str | None = None, *, expected_disks: int | None = None):
        target = instance_id or self.instance
        disks_expected = self.disks_per_node if expected_disks is None else expected_disks
        rows = self.life.disks(InstanceId=target, PageSize=100)
        self.life.record_disks(rows)
        system = [disk for disk in rows if disk.get("Type") == "system"]
        data = [disk for disk in rows if disk.get("Type") == "data"]
        if len(system) != 1 or len(data) != disks_expected or any(not disk.get("Device") for disk in data):
            return None
        is_owned = getattr(self.life, "is_owned_disk_name", None)
        if callable(is_owned):
            if not all(is_owned(disk.get("DiskName")) for disk in rows):
                raise ValueError("The attached disks do not match this run's named disks.")
        elif {disk.get("DiskName") for disk in rows} != set(self.life.disk_names()):
            raise ValueError("The attached disks do not match this run's named disks.")
        if not all(disk.get("DeleteWithInstance") is True for disk in rows):
            raise ValueError(f"All {disks_expected + 1} ECS disks must be set to release with the instance.")
        mapping = [f"{disk['DiskId']}:{disk['Device']}" for disk in sorted(data, key=lambda row: row["Device"])]
        if not all(re.fullmatch(r"d-[a-z0-9]+:/dev/[a-z0-9]+", entry) for entry in mapping):
            raise ValueError("ECS returned an unexpected disk device mapping.")
        return mapping

    def cloud_assistant_ready(self, instance_id: str | None = None) -> bool:
        target = instance_id or self.instance
        response = self.life.query("ecs", "DescribeCloudAssistantStatus", **{"InstanceId.1": target})
        return any(
            item.get("CloudAssistantStatus") in (True, "true") and item.get("SupportSessionManager") is True
            for item in entries(response, "InstanceCloudAssistantStatusSet", "InstanceCloudAssistantStatus")
        )

    def instance_status(self, instance_id: str | None = None) -> dict:
        target = instance_id or self.instance
        rows = self.life.rows("instance", target)
        return rows[0] if rows else {}

    def zero_public(self, instance_id: str | None = None) -> bool:
        row = self.instance_status(instance_id)
        if not row:
            raise ValueError("The managed instance is unavailable.")
        return row.get("InternetMaxBandwidthOut") == 0 and not row.get("PublicIpAddress", {}).get("IpAddress", [])

    def change_public(self, bandwidth: int, allocate: bool, instance_id: str | None = None) -> None:
        target = instance_id or self.instance
        self.life.query(
            "ecs",
            "ModifyInstanceNetworkSpec",
            InstanceId=target,
            NetworkChargeType="PayByTraffic",
            InternetMaxBandwidthOut=bandwidth,
            AllocatePublicIp=str(allocate).lower(),
        )

    def download(self, ssh, instance_id: str | None = None) -> None:
        security = self.life.query(
            "ecs",
            "DescribeSecurityGroupAttribute",
            SecurityGroupId=self.life.resources["security_group"],
        )
        rules = entries(security, "Permissions", "Permission")
        if any(
            rule.get("Direction", "").lower() == "ingress"
            and rule.get("Policy", "").lower() == "accept"
            and rule.get("SourceGroupId") != self.life.resources["security_group"]
            for rule in rules
        ):
            raise ValueError("Temporary artifact download requires a security group without inbound allow rules.")
        if not self.zero_public(instance_id):
            raise ValueError("Expected zero public bandwidth before downloading the candidate.")
        if self.remaining(self.settings.public_window) < self.settings.public_window:
            raise TimeoutError("The remaining time is too short for the approved public download window.")
        self.life.state["public_download_pending"] = True
        self.life.journal.save()
        started = time.monotonic()
        try:
            if instance_id is None:
                self.change_public(1, True)
            else:
                self.change_public(1, True, instance_id)
            wait_for(
                lambda: self.instance_status(instance_id).get("PublicIpAddress", {}).get("IpAddress"),
                22,
                "public IP assignment",
            )
            url = shlex.quote(self.candidate["package_url"])
            command = (
                f"umask 077; curl --proto =https --tlsv1.2 -fLsS --connect-timeout 12 "
                f"--max-time {self.settings.download_seconds} -o rustfs.deb {url}"
            )
            self.run_command([*ssh, command], "public-download.log", self.settings.download_seconds + 15)
        finally:
            if not self.zero_public(instance_id):
                if instance_id is None:
                    self.change_public(0, False)
                else:
                    self.change_public(0, False, instance_id)
                wait_for(
                    lambda: self.zero_public(instance_id),
                    30,
                    "removal of the temporary public IP and bandwidth",
                )
            self.life.state.update(
                public_download_pending=False,
                public_bandwidth_restored=True,
                temporary_public_seconds=round(time.monotonic() - started, 3),
            )
            self.life.journal.save()

    def _verify_auto_release(self, status_row: dict) -> str:
        release = status_row.get("AutoReleaseTime")
        expected = self.life.state["automatic_release_utc"]
        if not release or datetime.fromisoformat(release.replace("Z", "+00:00")) > datetime.fromisoformat(
            expected.replace("Z", "+00:00")
        ):
            raise ValueError("ECS did not confirm the configured auto-release deadline.")
        return release

    def _write_inventories(
        self,
        nodes: list[dict],
        *,
        pools: list[dict] | None = None,
        rustfs_volumes: str | None = None,
        staged_expansion: bool = False,
        expansion_stage: int | None = None,
    ) -> tuple[Path, Path]:
        active_pools = pools if pools is not None else (self.pool_specs if self.pool_count > 1 else None)
        topology_expr = (
            "+".join(f"{p['nodes']}x{p['disks_per_node']}" for p in active_pools)
            if active_pools and len(active_pools) > 1
            else (
                f"{active_pools[0]['nodes']}x{active_pools[0]['disks_per_node']}"
                if active_pools and len(active_pools) == 1
                else None
            )
        )
        public_inventory = build_cluster_inventory(
            run_id=str(self.life.state.get("run_id", "")),
            region=str(self.life.state.get("region", self.settings.region)),
            zone=str(self.life.state.get("zone", getattr(self.settings, "zone", ""))),
            vpc_id=self.life.resources.get("vpc"),
            vswitch_id=self.life.resources.get("vswitch"),
            security_group_id=self.life.resources.get("security_group"),
            auto_release_time_utc=self.life.state.get("automatic_release_utc"),
            disks_per_node=self.disks_per_node,
            candidate=self.candidate,
            nodes=nodes,
            pools=active_pools,
            topology_expression=topology_expr,
            rustfs_volumes=rustfs_volumes,
            stripe_contract=self.life.state.get("stripe_contract"),
            staged_expansion=staged_expansion,
            expansion_stage=expansion_stage,
        )
        public_path = self.logs / "cluster-inventory.json"
        write_json(public_path, public_inventory)

        private_inventory = {**public_inventory, "ssh_key_path": str(self.private / "ssh-key")}
        private_path = self.private / "cluster-inventory.json"
        write_json(private_path, private_inventory)
        return public_path, private_path

    def _pool_node_plan(self) -> list[dict]:
        """Resolve ordered per-node placement metadata across all pools."""
        plan: list[dict] = []
        is_multipool = self.pool_count > 1
        pool_instances = self.life.resources.get("pool_instances")
        if is_multipool and isinstance(pool_instances, dict) and pool_instances:
            global_index = 0
            for fallback_idx, pool in enumerate(self.pool_specs):
                p_idx = int(pool.get("pool_index", fallback_idx))
                p_disks = int(pool.get("disks_per_node") or self.disks_per_node)
                p_ids = list(pool_instances.get(str(p_idx), []))
                for local_idx, iid in enumerate(p_ids, 1):
                    global_index += 1
                    plan.append(
                        {
                            "index": global_index,
                            "pool_index": p_idx,
                            "pool_node_index": local_idx,
                            "name": f"p{p_idx}n{local_idx}",
                            "instance_id": iid,
                            "disks_per_node": p_disks,
                            "instance_type": pool.get("instance_type"),
                        }
                    )
            if plan:
                return plan
        if is_multipool:
            cursor = 0
            global_index = 0
            for fallback_idx, pool in enumerate(self.pool_specs):
                p_idx = int(pool.get("pool_index", fallback_idx))
                p_nodes = int(pool.get("nodes", 1))
                p_disks = int(pool.get("disks_per_node") or self.disks_per_node)
                for local_idx in range(1, p_nodes + 1):
                    if cursor >= len(self.instances):
                        break
                    global_index += 1
                    plan.append(
                        {
                            "index": global_index,
                            "pool_index": p_idx,
                            "pool_node_index": local_idx,
                            "name": f"p{p_idx}n{local_idx}",
                            "instance_id": self.instances[cursor],
                            "disks_per_node": p_disks,
                            "instance_type": pool.get("instance_type"),
                        }
                    )
                    cursor += 1
            if plan:
                return plan
        for idx, iid in enumerate(self.instances, 1):
            plan.append(
                {
                    "index": idx,
                    "pool_index": 0,
                    "pool_node_index": idx,
                    "name": f"node-{idx}",
                    "instance_id": iid,
                    "disks_per_node": self.disks_per_node,
                    "instance_type": self.pool_specs[0].get("instance_type") if self.pool_specs else None,
                }
            )
        return plan

    def _sync_cluster_hosts(self, active_handles: list[dict], *, stage_suffix: str = "") -> None:
        """Write deterministic /etc/hosts entries for multi-pool symbolic hostnames (p{pool}n{idx})."""
        hosts_block = "\n".join(
            [
                "# BEGIN rustfs-spot-hosts",
                *(f"{h['meta']['private_ip']} {h['meta']['name']}" for h in active_handles),
                "# END rustfs-spot-hosts",
                "",
            ]
        )
        for handle in active_handles:
            name = handle["meta"]["name"]
            idx = handle["meta"]["index"]
            cmd_body = (
                "set -euo pipefail; "
                "tmp=$(mktemp); "
                "awk '/^# BEGIN rustfs-spot-hosts$/{skip=1;next}/^# END rustfs-spot-hosts$/{skip=0;next}!skip{print}' "
                "/etc/hosts > \"$tmp\"; "
                "cat >> \"$tmp\"; "
                "sudo install -m 644 \"$tmp\" /etc/hosts; "
                "rm -f \"$tmp\"; "
                f"(sudo hostnamectl set-hostname {shlex.quote(name)} 2>/dev/null || "
                f"sudo hostname {shlex.quote(name)} 2>/dev/null || true)"
            )
            self.run_command(
                [*handle["ssh"], f"bash -lc {shlex.quote(cmd_body)}"],
                f"hosts-node{idx}{stage_suffix}.log",
                30,
                stdin=hosts_block,
            )

    def _deploy_cluster_node(
        self,
        handle: dict,
        script: Path,
        service_env: str,
        *,
        reconfigure: bool = False,
        stage_suffix: str = "",
    ) -> None:
        idx = handle["meta"]["index"]
        iid = handle["meta"]["instance_id"]
        ssh = handle["ssh"]
        scp = handle["scp"]
        target = "spotrun@127.0.0.1"
        if not reconfigure:
            if self.settings.bootstrap == "public-download":
                self.download(ssh, instance_id=iid)
            else:
                self.run_command(
                    [*scp, str(self.settings.artifact), f"{target}:/home/spotrun/rustfs.deb"],
                    f"package-upload-node{idx}{stage_suffix}.log",
                    self.settings.download_seconds,
                )
            self.run_command(
                [*scp, str(script), f"{target}:/home/spotrun/deploy.sh"],
                f"script-upload-node{idx}{stage_suffix}.log",
                35,
            )
        self.run_command(
            [*ssh, "umask 077; cat > service.env"],
            f"service-config-node{idx}{stage_suffix}.log",
            30,
            stdin=service_env,
        )
        if reconfigure:
            self.run_command(
                [*ssh, "sudo bash /home/spotrun/deploy.sh --reconfigure"],
                f"reconfigure-node{idx}{stage_suffix}.log",
                120,
            )
            return
        arguments = (
            self.candidate["package_sha256"],
            self.candidate["binary_sha256"],
            str(self.disk_config.size_gib * 1024**3),
            *handle["meta"]["disks"],
        )
        self.run_command(
            [*ssh, "sudo bash /home/spotrun/deploy.sh " + shlex.join(arguments)],
            f"deploy-node{idx}{stage_suffix}.log",
            240,
        )

    def _wait_nodes_ready(
        self,
        handles: list[dict],
        *,
        s3_client: SpotS3Client | None = None,
        health_path: str = "/health/ready",
    ) -> list[str]:
        opener = build_opener(ProxyHandler({}))
        checked: list[str] = []
        for handle in handles:
            endpoint = handle["meta"]["local_s3_endpoint"]
            master = handle["master"]

            def healthy(ep=endpoint, m=master):
                if m is not None and m.poll() is not None:
                    raise ValueError("A cluster SSH forward exited unexpectedly.")
                if s3_client is not None and health_path == "/health/ready":
                    return s3_client.check_health_ready(ep)
                try:
                    with opener.open(ep + health_path, timeout=3) as response:
                        return response.status == 200
                except (OSError, http.client.HTTPException):
                    return False

            wait_for(healthy, self.remaining(120), f"RustFS readiness ({health_path}) on {handle['meta']['name']}")
            checked.append(endpoint)
        return checked

    def _run_staged_expansion(
        self,
        node_handles: list[dict],
        script: Path,
        access: str,
        secret: str,
    ) -> tuple[Path, dict]:
        """Deploy Pool 0, then expand Pools 1..P-1 in stages with zero-loss SHA-256 verification."""
        if self.pool_count < 2:
            raise ValueError("Staged pool expansion requires at least 2 pools.")
        expansion_dir = self.logs / "pool-expansion"
        expansion_dir.mkdir(parents=True, exist_ok=True)
        run_id = str(self.life.state.get("run_id", "spot-run"))
        bucket = expansion_bucket_name(run_id)
        objects_per_stage = max(1, int(getattr(self.settings, "expansion_objects_per_stage", 16)))
        client = SpotS3Client(access, secret)
        committed_objects: list[dict] = []
        stage_reports: list[dict] = []
        private_inventory: Path = self.private / "cluster-inventory.json"

        self.life.state["test"] = "running"
        self.life.journal.save()

        for stage in range(self.pool_count):
            stage_suffix = f"-stage{stage}"
            active_pools = self.pool_specs[: stage + 1]
            active_handles = [h for h in node_handles if h["meta"]["pool_index"] <= stage]
            new_handles = [h for h in node_handles if h["meta"]["pool_index"] == stage]
            existing_handles = [h for h in node_handles if h["meta"]["pool_index"] < stage]
            stage_volumes = format_multipool_rustfs_volumes(active_pools)

            self._sync_cluster_hosts(active_handles, stage_suffix=stage_suffix)
            service_env = (
                f"RUSTFS_ACCESS_KEY={access}\n"
                f"RUSTFS_SECRET_KEY={secret}\n"
                "RUSTFS_ADDRESS=0.0.0.0:9000\n"
                "RUSTFS_CONSOLE_ENABLE=false\n"
                f"RUSTFS_VOLUMES={stage_volumes}\n"
                "RUSTFS_OBS_LOGGER_LEVEL=warn\n"
            )
            for handle in new_handles:
                self._deploy_cluster_node(handle, script, service_env, reconfigure=False, stage_suffix=stage_suffix)
            for handle in existing_handles:
                self._deploy_cluster_node(handle, script, service_env, reconfigure=True, stage_suffix=stage_suffix)

            checked_endpoints = self._wait_nodes_ready(active_handles, s3_client=client, health_path="/health/ready")
            active_nodes_meta = [h["meta"] for h in active_handles]
            _, private_inventory = self._write_inventories(
                active_nodes_meta,
                pools=active_pools,
                rustfs_volumes=stage_volumes,
                staged_expansion=True,
                expansion_stage=stage,
            )
            self._private_inventory_path = private_inventory

            if stage == 0:
                write_json(self.logs / "deployed-candidate.json", self.candidate)
                client.ensure_bucket(checked_endpoints[0], bucket)
                prior_check = {"checked": 0, "verified": 0, "missing": 0, "corrupted": 0, "failures": []}
            else:
                # Start reading from the newly added pool's first endpoint to exercise cross-pool routing.
                new_pool_offset = len(existing_handles)
                prior_check = verify_dataset_integrity(
                    client,
                    checked_endpoints,
                    bucket,
                    committed_objects,
                    endpoint_offset=new_pool_offset,
                )

            batch = stage_dataset(run_id, stage, count=objects_per_stage)
            if prior_check["missing"] == 0 and prior_check["corrupted"] == 0:
                new_check = write_and_verify_stage_batch(client, checked_endpoints, bucket, batch)
            else:
                new_check = {"written": 0, "checked": 0, "verified": 0, "missing": 0, "corrupted": 0, "failures": []}

            stage_passed = (
                prior_check["missing"] == 0
                and prior_check["corrupted"] == 0
                and new_check["written"] == len(batch)
                and new_check["verified"] == len(batch)
                and new_check["missing"] == 0
                and new_check["corrupted"] == 0
            )
            if stage_passed:
                committed_objects.extend(batch)

            stage_report = {
                "stage": stage,
                "pool_index": stage,
                "active_pools": len(active_pools),
                "active_nodes": len(active_handles),
                "active_drives": sum(int(p["nodes"]) * int(p["disks_per_node"]) for p in active_pools),
                "rustfs_volumes": stage_volumes,
                "health_ready_verified": True,
                "health_checked_endpoints": checked_endpoints,
                "prior_objects_checked": prior_check["checked"],
                "prior_objects_verified": prior_check["verified"],
                "prior_objects_missing": prior_check["missing"],
                "prior_objects_corrupted": prior_check["corrupted"],
                "prior_failures": prior_check["failures"],
                "new_objects_written": new_check["written"],
                "new_objects_verified": new_check["verified"],
                "new_objects_missing": new_check["missing"],
                "new_objects_corrupted": new_check["corrupted"],
                "new_failures": new_check["failures"],
                "total_dataset_objects": len(committed_objects),
                "dataset_manifest": sanitize_dataset_manifest(batch),
                "status": "passed" if stage_passed else "failed",
                "completed_at_utc": now(),
            }
            stage_reports.append(stage_report)
            write_json(expansion_dir / f"stage-{stage}.json", stage_report)

            if not stage_passed:
                evidence = {
                    "schema_version": 1,
                    "run_id": run_id,
                    "topology": self.life.state.get("topology"),
                    "pool_count": self.pool_count,
                    "bucket": bucket,
                    "stages": stage_reports,
                    "zero_loss_verified": False,
                    "bit_exact_sha256_verified": False,
                    "status": "failed",
                    "completed_at_utc": now(),
                }
                write_json(expansion_dir / "expansion-evidence.json", evidence)
                self.life.state["pool_expansion"] = evidence
                self.life.journal.save()
                raise ValueError(
                    f"Staged pool expansion failed integrity verification at stage {stage}: "
                    f"prior_missing={prior_check['missing']}, prior_corrupted={prior_check['corrupted']}, "
                    f"new_missing={new_check['missing']}, new_corrupted={new_check['corrupted']}."
                )

        evidence = {
            "schema_version": 1,
            "run_id": run_id,
            "topology": self.life.state.get("topology"),
            "pool_count": self.pool_count,
            "total_nodes": len(node_handles),
            "total_data_disks": sum(int(p["nodes"]) * int(p["disks_per_node"]) for p in self.pool_specs),
            "stripe_contract": self.life.state.get("stripe_contract"),
            "bucket": bucket,
            "final_rustfs_volumes": format_multipool_rustfs_volumes(self.pool_specs),
            "stages": stage_reports,
            "total_objects_verified": len(committed_objects),
            "zero_loss_verified": True,
            "bit_exact_sha256_verified": True,
            "status": "passed",
            "completed_at_utc": now(),
        }
        write_json(expansion_dir / "expansion-evidence.json", evidence)
        self.life.state["pool_expansion"] = {
            "status": "passed",
            "bucket": bucket,
            "stages_completed": len(stage_reports),
            "total_objects_verified": len(committed_objects),
            "zero_loss_verified": True,
            "bit_exact_sha256_verified": True,
            "evidence_path": str(expansion_dir / "expansion-evidence.json"),
        }
        self.life.journal.save()
        return private_inventory, evidence

    def run(self):
        if len(self.instances) > 1 or self.pool_count > 1:
            self._run_multi_node()
            return
        mapping = wait_for(self.available_disks, self.remaining(120), "data disks and their release flags")
        wait_for(lambda: self.instance_status().get("Status") == "Running", self.remaining(180), "running instance")
        status_row = self.instance_status()
        release = self._verify_auto_release(status_row)
        self.life.state["automatic_release_observed_utc"] = release
        self.life.journal.save()
        wait_for(self.cloud_assistant_ready, self.remaining(240), "Cloud Assistant agent readiness")
        profile_name = self.life.api.profile
        profile = session_profile(profile_name)
        auth = self.private / "session-profile.json"
        write_json(auth, {"current": profile_name, "profiles": [profile]})
        port, endpoint_port = local_port(), local_port()
        tunnel_command = [
            self.preflight["session_cli"],
            "portforward",
            "-i",
            self.instance,
            "-r",
            "22",
            "-l",
            str(port),
            "--config-path",
            str(auth),
            "--profile",
            profile_name,
            "--region",
            self.settings.region,
        ]
        options = [
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=6",
            "-o",
            "ServerAliveInterval=10",
            "-o",
            "ServerAliveCountMax=2",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"UserKnownHostsFile={self.private / 'known_hosts'}",
            "-i",
            str(self.private / "ssh-key"),
        ]
        target = "spotrun@127.0.0.1"
        private_ip = extract_private_ip(status_row)
        endpoint = f"http://127.0.0.1:{endpoint_port}"
        raw_disk_names = self.life.disk_names(1) if callable(getattr(self.life, "disk_names", None)) else []
        disk_names = [str(name) for name in raw_disk_names] if isinstance(raw_disk_names, list) else []
        node_entry = {
            "index": 1,
            "name": "node-1",
            "instance_id": self.instance,
            "private_ip": private_ip,
            "s3_endpoint": f"http://{private_ip}:9000",
            "local_ssh_port": port,
            "local_s3_port": endpoint_port,
            "local_s3_endpoint": endpoint,
            "disks": mapping,
            "disk_names": disk_names,
        }
        _, private_inventory = self._write_inventories([node_entry])
        with ExitStack() as stack:
            # OpenSSH requires a short Unix socket path, even when the evidence path is long.
            socket_dir = stack.enter_context(tempfile.TemporaryDirectory(prefix="rustfs-spot-", dir="/tmp"))
            control = str(Path(socket_dir) / "ssh")
            master_command = [
                "ssh",
                *options,
                "-M",
                "-S",
                control,
                "-p",
                str(port),
                "-N",
                "-o",
                "ExitOnForwardFailure=yes",
                "-L",
                f"127.0.0.1:{endpoint_port}:127.0.0.1:9000",
                target,
            ]
            mux_options = ["-o", f"ControlPath={control}", "-o", "ControlMaster=no", "-o", "ProxyCommand=false"]
            ssh = ["ssh", *mux_options, "-p", str(port), target]
            scp = ["scp", *mux_options, "-P", str(port)]
            tunnel = stack.enter_context(background(tunnel_command, self.logs / "session-tunnel.log", cwd=self.private))
            master = None

            def ready():
                nonlocal master
                if tunnel.poll() is not None:
                    raise ValueError(f"Session Manager tunnel exited. See {self.logs / 'session-tunnel.log'}.")
                # Use one physical SSH connection across the Session Manager port-forward.
                if master is None or master.poll() is not None:
                    master = stack.enter_context(
                        background(master_command, self.logs / "ssh-forward.log", append=True)
                    )
                result = subprocess.run(
                    ["ssh", "-S", control, "-O", "check", target],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
                return result.returncode == 0

            wait_for(ready, self.remaining(150), "shared SSH connection over Session Manager")
            if self.settings.suite == "upgrade-expansion":
                from .upgrade import run_upgrade

                run_upgrade(self, ssh, scp, target)
                return
            try:
                if self.settings.bootstrap == "public-download":
                    self.download(ssh)
                else:
                    self.run_command(
                        [*scp, str(self.settings.artifact), f"{target}:/home/spotrun/rustfs.deb"],
                        "package-upload.log",
                        self.settings.download_seconds,
                    )
                script = stack.enter_context(as_file(files("rustfs_spot") / "deploy.sh"))
                self.run_command([*scp, str(script), f"{target}:/home/spotrun/deploy.sh"], "script-upload.log", 35)
                self._private_inventory_path = private_inventory
                self._primary_ssh_port = port
                self._primary_scp = scp
                self.launch_and_test(ssh, master, endpoint, mapping)
            finally:
                try:
                    bounded(
                        [*ssh, "sudo journalctl -u rustfs-spot-test -n 250 --no-pager"],
                        self.logs / "rustfs-journal.log",
                        12,
                    )
                except (ValueError, OSError, subprocess.SubprocessError):
                    pass

    def _run_multi_node(self) -> None:
        node_plan = self._pool_node_plan()
        node_mappings: dict[str, list[str]] = {}
        node_statuses: dict[str, dict] = {}
        observed_releases: dict[str, str] = {}
        for spec in node_plan:
            iid = spec["instance_id"]
            expected_disks = int(spec["disks_per_node"])
            node_mappings[iid] = wait_for(
                lambda iid=iid, exp=expected_disks: self.available_disks(iid, expected_disks=exp),
                self.remaining(120),
                f"data disks for {iid}",
            )
            wait_for(
                lambda iid=iid: self.instance_status(iid).get("Status") == "Running",
                self.remaining(180),
                f"running instance {iid}",
            )
            row = self.instance_status(iid)
            node_statuses[iid] = row
            observed_releases[iid] = self._verify_auto_release(row)
        self.life.state["automatic_release_observed_utc"] = observed_releases
        self.life.journal.save()

        for spec in node_plan:
            iid = spec["instance_id"]
            wait_for(
                lambda iid=iid: self.cloud_assistant_ready(iid),
                self.remaining(240),
                f"Cloud Assistant readiness on {iid}",
            )

        profile_name = self.life.api.profile
        profile = session_profile(profile_name)
        auth = self.private / "session-profile.json"
        write_json(auth, {"current": profile_name, "profiles": [profile]})

        options = [
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=6",
            "-o",
            "ServerAliveInterval=10",
            "-o",
            "ServerAliveCountMax=2",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"UserKnownHostsFile={self.private / 'known_hosts'}",
            "-i",
            str(self.private / "ssh-key"),
        ]
        target = "spotrun@127.0.0.1"
        nodes_meta: list[dict] = []
        node_handles: list[dict] = []

        with ExitStack() as stack:
            socket_dir = stack.enter_context(tempfile.TemporaryDirectory(prefix="rustfs-spot-", dir="/tmp"))
            script = stack.enter_context(as_file(files("rustfs_spot") / "deploy.sh"))
            for spec in node_plan:
                idx = spec["index"]
                p_idx = spec["pool_index"]
                local_idx = spec["pool_node_index"]
                iid = spec["instance_id"]
                p_disks = int(spec["disks_per_node"])
                ssh_port, s3_port = local_port(), local_port()
                private_ip = extract_private_ip(node_statuses[iid])
                local_endpoint = f"http://127.0.0.1:{s3_port}"
                control = str(Path(socket_dir) / f"ssh-{idx}")
                tunnel_cmd = [
                    self.preflight["session_cli"],
                    "portforward",
                    "-i",
                    iid,
                    "-r",
                    "22",
                    "-l",
                    str(ssh_port),
                    "--config-path",
                    str(auth),
                    "--profile",
                    profile_name,
                    "--region",
                    self.settings.region,
                ]
                master_cmd = [
                    "ssh",
                    *options,
                    "-M",
                    "-S",
                    control,
                    "-p",
                    str(ssh_port),
                    "-N",
                    "-o",
                    "ExitOnForwardFailure=yes",
                    "-L",
                    f"127.0.0.1:{s3_port}:{private_ip}:9000",
                    target,
                ]
                mux_options = ["-o", f"ControlPath={control}", "-o", "ControlMaster=no", "-o", "ProxyCommand=false"]
                ssh = ["ssh", *mux_options, "-p", str(ssh_port), target]
                scp = ["scp", *mux_options, "-P", str(ssh_port)]
                tunnel = stack.enter_context(
                    background(tunnel_cmd, self.logs / f"session-tunnel-node{idx}.log", cwd=self.private)
                )
                master = None

                def ready(t=tunnel, m_cmd=master_cmd, ctrl=control, node_idx=idx):
                    nonlocal master
                    if t.poll() is not None:
                        raise ValueError(f"Session Manager tunnel exited for node {node_idx}.")
                    if master is None or master.poll() is not None:
                        master = stack.enter_context(
                            background(m_cmd, self.logs / f"ssh-forward-node{node_idx}.log", append=True)
                        )
                    res = subprocess.run(
                        ["ssh", "-S", ctrl, "-O", "check", target],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=5,
                    )
                    return res.returncode == 0

                wait_for(ready, self.remaining(150), f"SSH over Session Manager for node {idx}")
                if self.pool_count > 1:
                    disk_names = self.life.disk_names(local_idx, pool_index=p_idx, disks_per_node=p_disks)
                else:
                    disk_names = self.life.disk_names(idx)
                node_meta = {
                    "index": idx,
                    "pool_index": p_idx,
                    "pool_node_index": local_idx,
                    "name": spec["name"],
                    "instance_id": iid,
                    "instance_type": spec.get("instance_type"),
                    "private_ip": private_ip,
                    "s3_endpoint": f"http://{private_ip}:9000",
                    "local_ssh_port": ssh_port,
                    "local_s3_port": s3_port,
                    "local_s3_endpoint": local_endpoint,
                    "disks_per_node": p_disks,
                    "disks": node_mappings[iid],
                    "disk_names": disk_names,
                }
                nodes_meta.append(node_meta)
                node_handles.append({"meta": node_meta, "ssh": ssh, "scp": scp, "master": master})

            access, secret = "rustfs" + secrets.token_hex(8), secrets.token_hex(22)
            staged = bool(getattr(self.settings, "staged_expansion", False) or self.settings.suite == "pool-expansion")
            try:
                if staged:
                    private_inventory, _ = self._run_staged_expansion(node_handles, script, access, secret)
                    if self.settings.suite != "pool-expansion":
                        endpoints = [h["meta"]["local_s3_endpoint"] for h in node_handles]
                        ssh_nodes = [f"127.0.0.1:{h['meta']['local_ssh_port']}" for h in node_handles]
                        self.dispatch_suite(
                            endpoints,
                            ssh_nodes,
                            access,
                            secret,
                            private_inventory,
                            ssh=node_handles[0]["ssh"],
                            scp=node_handles[0]["scp"],
                        )
                    self.life.state["test"] = "passed"
                    self.life.journal.save()
                else:
                    volumes_expr = (
                        format_multipool_rustfs_volumes(self.pool_specs)
                        if self.pool_count > 1
                        else build_rustfs_volumes(nodes_meta, self.disks_per_node)
                    )
                    _, private_inventory = self._write_inventories(nodes_meta, rustfs_volumes=volumes_expr)
                    self._private_inventory_path = private_inventory
                    if self.pool_count > 1:
                        self._sync_cluster_hosts(node_handles)
                    service_env = (
                        f"RUSTFS_ACCESS_KEY={access}\n"
                        f"RUSTFS_SECRET_KEY={secret}\n"
                        "RUSTFS_ADDRESS=0.0.0.0:9000\n"
                        "RUSTFS_CONSOLE_ENABLE=false\n"
                        f"RUSTFS_VOLUMES={volumes_expr}\n"
                        "RUSTFS_OBS_LOGGER_LEVEL=warn\n"
                    )
                    for handle in node_handles:
                        self._deploy_cluster_node(handle, script, service_env, reconfigure=False)

                    health_path = "/health/ready" if self.pool_count > 1 else "/minio/health/live"
                    self._wait_nodes_ready(node_handles, health_path=health_path)

                    write_json(self.logs / "deployed-candidate.json", self.candidate)
                    self.life.state["test"] = "running"
                    self.life.journal.save()
                    endpoints = [h["meta"]["local_s3_endpoint"] for h in node_handles]
                    ssh_nodes = [f"127.0.0.1:{h['meta']['local_ssh_port']}" for h in node_handles]
                    self.dispatch_suite(
                        endpoints,
                        ssh_nodes,
                        access,
                        secret,
                        private_inventory,
                        ssh=node_handles[0]["ssh"],
                        scp=node_handles[0]["scp"],
                    )
                    self.life.state["test"] = "passed"
                    self.life.journal.save()
            finally:
                for handle in node_handles:
                    idx = handle["meta"]["index"]
                    try:
                        bounded(
                            [*handle["ssh"], "sudo journalctl -u rustfs-spot-test -n 250 --no-pager"],
                            self.logs / f"rustfs-journal-node{idx}.log",
                            12,
                        )
                    except (ValueError, OSError, subprocess.SubprocessError):
                        pass

    def launch_and_test(self, ssh, master, endpoint, mapping):
        access, secret = "rustfs" + secrets.token_hex(8), secrets.token_hex(22)
        disk_expr = (
            "/mnt/rustfs-spot/disk1"
            if self.disks_per_node == 1
            else f"/mnt/rustfs-spot/disk{{1...{self.disks_per_node}}}"
        )
        service_env = (
            f"RUSTFS_ACCESS_KEY={access}\nRUSTFS_SECRET_KEY={secret}\nRUSTFS_ADDRESS=127.0.0.1:9000\n"
            f"RUSTFS_CONSOLE_ENABLE=false\nRUSTFS_VOLUMES={disk_expr}\n"
            "RUSTFS_OBS_LOGGER_LEVEL=warn\n"
        )
        self.run_command([*ssh, "umask 077; cat > service.env"], "service-config.log", 30, stdin=service_env)
        arguments = (
            self.candidate["package_sha256"],
            self.candidate["binary_sha256"],
            str(self.disk_config.size_gib * 1024**3),
            *mapping,
        )
        self.run_command([*ssh, "sudo bash /home/spotrun/deploy.sh " + shlex.join(arguments)], "deploy.log", 240)
        opener = build_opener(ProxyHandler({}))

        def healthy():
            if master.poll() is not None:
                raise ValueError(f"The shared SSH connection exited. See {self.logs / 'ssh-forward.log'}.")
            try:
                with opener.open(endpoint + "/minio/health/live", timeout=3) as response:
                    return response.status == 200
            except (OSError, http.client.HTTPException):
                return False

        wait_for(healthy, self.remaining(90), "RustFS health")
        write_json(self.logs / "deployed-candidate.json", self.candidate)
        self.life.state["test"] = "running"
        self.life.journal.save()
        inventory_path = getattr(self, "_private_inventory_path", None)
        ssh_port = getattr(self, "_primary_ssh_port", 22)
        scp = getattr(self, "_primary_scp", None)
        self.dispatch_suite(
            [endpoint],
            [f"127.0.0.1:{ssh_port}"],
            access,
            secret,
            inventory_path,
            ssh=ssh,
            scp=scp,
        )
        self.life.state["test"] = "passed"
        self.life.journal.save()

    def stage_soak_provenance(self) -> Path:
        """Write deployed-candidate.json beside soak-verdict.json for cert_gate provenance verification."""
        soak_dir = self.logs / "soak"
        soak_dir.mkdir(parents=True, exist_ok=True)
        sidecar = soak_dir / "deployed-candidate.json"
        write_json(sidecar, self.candidate)
        return sidecar

    def run_remote_crash_consistency(
        self,
        ssh: list[str] | None,
        scp: list[str] | None,
        access: str,
        secret: str,
        inventory_path: Path | None,
    ) -> None:
        """Transfer crash_consistency_runner.py to the target Spot node, run via SSH, and retrieve verdicts."""
        if not ssh or not scp:
            raise ValueError("crash-consistency requires SSH and SCP handles to run on the target Spot node.")
        target = ssh[-1]
        remote_dir = REMOTE_CRASH_DIR
        local_out = self.logs / "crash-consistency"
        local_out.mkdir(parents=True, exist_ok=True)

        runner_src = self.settings.testing_repo / "scripts/release_gate/crash_consistency_runner.py"
        sigv4_src = self.settings.testing_repo / "scripts/lib/s3_sigv4.py"
        candidate_path = self.logs / "deployed-candidate.json"

        self.run_command(
            [
                *ssh,
                f"mkdir -p {shlex.quote(remote_dir)}/scripts/release_gate "
                f"{shlex.quote(remote_dir)}/scripts/lib {shlex.quote(remote_dir)}/out && "
                f": > {shlex.quote(remote_dir)}/scripts/__init__.py && "
                f": > {shlex.quote(remote_dir)}/scripts/release_gate/__init__.py && "
                f": > {shlex.quote(remote_dir)}/scripts/lib/__init__.py",
            ],
            "crash-consistency-prep.log",
            30,
        )
        self.run_command(
            [*scp, str(runner_src), f"{target}:{remote_dir}/scripts/release_gate/crash_consistency_runner.py"],
            "crash-consistency-upload-runner.log",
            60,
        )
        self.run_command(
            [*scp, str(sigv4_src), f"{target}:{remote_dir}/scripts/lib/s3_sigv4.py"],
            "crash-consistency-upload-lib.log",
            60,
        )
        self.run_command(
            [*scp, str(candidate_path), f"{target}:{remote_dir}/deployed-candidate.json"],
            "crash-consistency-upload-candidate.log",
            30,
        )
        if inventory_path is not None and inventory_path.is_file():
            self.run_command(
                [*scp, str(inventory_path), f"{target}:{remote_dir}/cluster-inventory.json"],
                "crash-consistency-upload-inventory.log",
                30,
            )
        creds_env = f"RUSTFS_ACCESS_KEY={access}\nRUSTFS_SECRET_KEY={secret}\n"
        self.run_command(
            [*ssh, f"umask 077; cat > {shlex.quote(remote_dir + '/creds.env')}"],
            "crash-consistency-creds.log",
            30,
            stdin=creds_env,
        )
        remote_cmd = build_remote_crash_consistency_command(
            ssh,
            remote_dir=remote_dir,
            remote_endpoint="http://127.0.0.1:9000",
            has_inventory=inventory_path is not None and inventory_path.is_file(),
        )
        try:
            self.run_command(remote_cmd, "crash-consistency.log", self.remaining(3600))
        finally:
            try:
                self.run_command(
                    [*ssh, f"rm -f {shlex.quote(remote_dir + '/creds.env')}"],
                    "crash-consistency-cleanup-creds.log",
                    15,
                )
            except (ValueError, OSError, subprocess.SubprocessError):
                pass
            for artifact in (
                "crash-consistency-verdict.json",
                "crash-consistency-report.md",
                "crash-consistency-plan.json",
                "lazyfs.toml",
            ):
                try:
                    self.run_command(
                        [*scp, f"{target}:{remote_dir}/out/{artifact}", str(local_out / artifact)],
                        f"crash-consistency-fetch-{artifact}.log",
                        30,
                    )
                except (ValueError, OSError, subprocess.SubprocessError):
                    pass

    def dispatch_suite(
        self,
        endpoints: list[str],
        ssh_nodes: list[str],
        access: str,
        secret: str,
        inventory_path: Path | None,
        *,
        ssh: list[str] | None = None,
        scp: list[str] | None = None,
    ) -> None:
        suite = self.settings.suite
        endpoint = endpoints[0]
        env = {**os.environ, "RUSTFS_ACCESS_KEY": access, "RUSTFS_SECRET_KEY": secret}
        candidate_path = self.logs / "deployed-candidate.json"
        ssh_key = (self.private / "ssh-key") if self.private is not None else None

        if suite == "s3chaos-protocol":
            self.life.state["protocol"] = run_protocol(
                self.preflight["s3chaos"], endpoint, access, secret, self.logs / "protocol", self.remaining
            )
            return

        if suite == "scanner":
            self.run_scanner(endpoint, access, secret)
            return

        if suite == "crash-consistency":
            self.run_remote_crash_consistency(ssh, scp, access, secret, inventory_path)
            return

        if suite == "soak":
            self.stage_soak_provenance()
            command = build_suite_command(
                "soak",
                settings=self.settings,
                preflight=self.preflight,
                logs=self.logs,
                candidate_manifest_path=candidate_path,
                endpoints=endpoints,
                ssh_nodes=ssh_nodes,
                inventory_path=inventory_path,
                ssh_key_path=ssh_key,
            )
            self.run_command(command, "soak.log", self.remaining(3600), env=env)
            return

        if suite == "release-cert":
            executed_gates: list[str] = ["gate_2_crash_fault", "gate_4_protocol_ecosystem", "gate_6_soak_72h"]
            eco_cmd = build_suite_command(
                "ecosystem",
                settings=self.settings,
                preflight=self.preflight,
                logs=self.logs,
                candidate_manifest_path=candidate_path,
                endpoints=endpoints,
                ssh_nodes=ssh_nodes,
                inventory_path=inventory_path,
                ssh_key_path=ssh_key,
            )
            self.run_command(eco_cmd, "ecosystem.log", self.remaining(3600), env=env)
            self.run_remote_crash_consistency(ssh, scp, access, secret, inventory_path)
            self.stage_soak_provenance()
            soak_cmd = build_suite_command(
                "soak",
                settings=self.settings,
                preflight=self.preflight,
                logs=self.logs,
                candidate_manifest_path=candidate_path,
                endpoints=endpoints,
                ssh_nodes=ssh_nodes,
                inventory_path=inventory_path,
                ssh_key_path=ssh_key,
            )
            self.run_command(soak_cmd, "soak.log", self.remaining(3600), env=env)
            if self.preflight.get("jepsen_runner"):
                jepsen_cmd = build_suite_command(
                    "jepsen",
                    settings=self.settings,
                    preflight=self.preflight,
                    logs=self.logs,
                    candidate_manifest_path=candidate_path,
                    endpoints=endpoints,
                    ssh_nodes=ssh_nodes,
                    inventory_path=inventory_path,
                    ssh_key_path=ssh_key,
                )
                self.run_command(jepsen_cmd, "jepsen.log", self.remaining(3600), env=env)
                executed_gates.append("gate_3_jepsen")
            cert_cmd = build_suite_command(
                "release-cert",
                settings=self.settings,
                preflight=self.preflight,
                logs=self.logs,
                candidate_manifest_path=candidate_path,
                endpoints=endpoints,
                ssh_nodes=ssh_nodes,
                inventory_path=inventory_path,
                ssh_key_path=ssh_key,
                executed_gates=executed_gates,
            )
            self.run_command(cert_cmd, "release-cert.log", self.remaining(300), env=env)
            return

        command = build_suite_command(
            suite,
            settings=self.settings,
            preflight=self.preflight,
            logs=self.logs,
            candidate_manifest_path=candidate_path,
            endpoints=endpoints,
            ssh_nodes=ssh_nodes,
            inventory_path=inventory_path,
            ssh_key_path=ssh_key,
        )
        self.run_command(command, f"{suite}.log", self.remaining(3600), env=env)

    def run_scanner(self, endpoint, access, secret):
        runner = self.settings.testing_repo / "rustfs-scanner-usage-test.sh"
        command = [
            "bash",
            str(runner),
            "--endpoint",
            endpoint,
            "--admin-endpoint",
            endpoint,
            "--candidate-manifest",
            str(self.logs / "deployed-candidate.json"),
            "--artifacts-dir",
            str(self.logs / "scanner"),
            "--cases",
            "blackbox",
            "--testing-commit",
            self.preflight["testing_commit"],
            "--aws-bin",
            self.preflight["aws"],
            "--rc-bin",
            self.preflight["rc"],
            "--yes",
        ]
        self.run_command(
            command,
            "scanner.log",
            self.remaining(3600),
            env={**os.environ, "RUSTFS_ACCESS_KEY": access, "RUSTFS_SECRET_KEY": secret},
        )
        cases = {
            row["case_id"]: row
            for path in (self.logs / "scanner/cases").glob("*.json")
            for row in [json.loads(path.read_text(encoding="utf-8"))]
        }
        if set(cases) != SCANNER_CASES or any(
            row.get("verdict") != "PASS" or row.get("cleanup_status") != "PASS" for row in cases.values()
        ):
            raise ValueError("Scanner did not produce passing results and cleanup for both blackbox cases.")
