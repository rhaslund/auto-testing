"""Offline unit tests for multi-pool Spot planning, budgeting, staged expansion, and zero-residual teardown."""

from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
from decimal import Decimal
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from rustfs_spot.aliyun import CloudError
from rustfs_spot.cli import main, parser
from rustfs_spot.config import Budget, Disk, Limits, Search
from rustfs_spot.deployment import (
    DeploymentRunner,
    build_cluster_inventory,
    format_multipool_rustfs_volumes,
)
from rustfs_spot.expansion import SpotS3Client, stage_dataset, verify_dataset_integrity, write_and_verify_stage_batch
from rustfs_spot.journal import Journal
from rustfs_spot.lifecycle import (
    MANAGED_BY_TAG_KEY,
    MANAGED_BY_TAG_VALUE,
    POOL_INDEX_TAG_KEY,
    RUN_ID_TAG_KEY,
    Lifecycle,
)
from rustfs_spot.plan import Deployment, Offer, zone_plans
from rustfs_spot.run import (
    approved_quote,
    build_pool_instance_parameters,
    execute_run,
    instance_parameters,
    validate_run_topology,
)
from rustfs_spot.run_config import RunSettings, check_programs
from rustfs_spot.topology import (
    default_stripe_width,
    format_pool_volume_expression,
    parse_topology,
    validate_multipool_stripe_contract,
)


REGION = "cn-hongkong"
ZONE = "cn-hongkong-b"
ACCOUNT = "123456789"
IDENTITY = {"account": ACCOUNT, "arn": f"acs:ram::{ACCOUNT}:user/test-operator"}


class InMemoryS3Server:
    """Loopback HTTP server emulating RustFS /health/ready and S3 PUT/GET for offline staged expansion tests."""

    def __init__(self) -> None:
        self.buckets: set[str] = set()
        self.objects: dict[tuple[str, str], bytes] = {}
        self.health_hits: int = 0
        self.put_hits: int = 0
        self.get_hits: int = 0
        self.corrupt_key: str | None = None
        self.missing_key: str | None = None
        self._lock = threading.Lock()
        store = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, _format, *_args):
                return

            def do_GET(self):
                if self.path == "/health/ready":
                    with store._lock:
                        store.health_hits += 1
                    self.send_response(200)
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.write(b"OK")
                    return
                parts = self.path.lstrip("/").split("/", 1)
                if len(parts) != 2:
                    self.send_response(404)
                    self.end_headers()
                    return
                bucket, key = parts
                with store._lock:
                    store.get_hits += 1
                    if store.missing_key == key:
                        data = None
                    else:
                        data = store.objects.get((bucket, key))
                        if data is not None and store.corrupt_key == key:
                            data = bytes([data[0] ^ 0xFF]) + data[1:]
                if data is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_PUT(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else b""
                parts = self.path.lstrip("/").split("/", 1)
                if len(parts) == 1:
                    bucket = parts[0]
                    with store._lock:
                        store.buckets.add(bucket)
                    self.send_response(200)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                bucket, key = parts
                with store._lock:
                    if bucket not in store.buckets:
                        self.send_response(404)
                        self.end_headers()
                        return
                    store.put_hits += 1
                    store.objects[(bucket, key)] = body
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.endpoint = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "InMemoryS3Server":
        self._thread.start()
        return self

    def __exit__(self, *_exc) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


class MultiPoolCloudFixture:
    """Offline mock Aliyun ECS/VPC API supporting multi-pool launches, >100 disks, and fault injection."""

    profile = "rustfs-spot"

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str | None, dict]] = []
        self.vpc: dict | None = None
        self.vswitch: dict | None = None
        self.sg: dict | None = None
        self.sg_rules: list[dict] = []
        self.instances: dict[str, dict] = {}
        self.disks: dict[str, dict] = {}
        self.session = {REGION: True}
        self.fail_pool_index: int | None = None
        self.fail_pool_error: str = "OperationDenied.NoStock"
        self.timeout_pool_index: int | None = None
        self.delayed_discovery_polls: int = 0
        self._pending_pool_instances: dict[int, list[dict]] = {}
        self._ip_cursor = 11

    def _next_ip(self) -> str:
        ip = f"172.30.0.{self._ip_cursor}"
        self._ip_cursor += 1
        return ip

    def query(self, service: str, operation: str, region: str | None = None, **params) -> dict:
        self.calls.append((service, operation, region, params))
        if operation == "GetCallerIdentity":
            return {"IdentityType": "RAMUser", "AccountId": ACCOUNT, "Arn": IDENTITY["arn"]}
        if operation == "DescribeImages":
            return {"Images": {"Image": [{"ImageId": "image-ubuntu-2404", "Platform": "Ubuntu", "Architecture": "x86_64", "Size": 20}]}}
        if operation == "DescribeCloudAssistantSettings":
            return {"SessionManagerConfig": {"SessionManagerEnabled": self.session.get(region, True)}}
        if operation == "DescribeCloudAssistantStatus":
            iid = params["InstanceId.1"]
            return {
                "InstanceCloudAssistantStatusSet": {
                    "InstanceCloudAssistantStatus": [
                        {"InstanceId": iid, "CloudAssistantStatus": "true", "SupportSessionManager": True}
                    ]
                }
            }
        if operation == "CreateVpc":
            self.vpc = {"VpcId": "vpc-mp1", "VpcName": params["VpcName"], "Status": "Available"}
            return {"VpcId": "vpc-mp1"}
        if operation == "DescribeVpcs":
            return {"Vpcs": {"Vpc": [self.vpc] if self.vpc else []}}
        if operation == "DeleteVpc":
            self.vpc = None
            return {"RequestId": "del-vpc"}
        if operation == "CreateVSwitch":
            self.vswitch = {
                "VSwitchId": "vsw-mp1",
                "VSwitchName": params["VSwitchName"],
                "VpcId": params["VpcId"],
                "Status": "Available",
            }
            return {"VSwitchId": "vsw-mp1"}
        if operation == "DescribeVSwitches":
            return {"VSwitches": {"VSwitch": [self.vswitch] if self.vswitch else []}}
        if operation == "DeleteVSwitch":
            self.vswitch = None
            return {"RequestId": "del-vsw"}
        if operation == "CreateSecurityGroup":
            self.sg = {
                "SecurityGroupId": "sg-mp1",
                "SecurityGroupName": params["SecurityGroupName"],
                "VpcId": params["VpcId"],
            }
            return {"SecurityGroupId": "sg-mp1"}
        if operation == "AuthorizeSecurityGroup":
            self.sg_rules.append(dict(params))
            return {"RequestId": "auth-sg"}
        if operation == "DescribeSecurityGroups":
            return {"SecurityGroups": {"SecurityGroup": [self.sg] if self.sg else []}}
        if operation == "DeleteSecurityGroup":
            self.sg = None
            return {"RequestId": "del-sg"}
        if operation == "RunInstances":
            amount = int(params["Amount"])
            run_id = params["Tag.2.Value"]
            pool_idx = int(params.get("Tag.5.Value", "0"))
            if self.fail_pool_index == pool_idx:
                raise CloudError(operation, self.fail_pool_error)
            data_disk_keys = sorted(
                (k for k in params if k.startswith("DataDisk.") and k.endswith(".DiskName")),
                key=lambda k: int(k.split(".")[1]),
            )
            created_rows: list[dict] = []
            ids: list[str] = []
            for local_idx in range(1, amount + 1):
                iid = f"i-p{pool_idx}n{local_idx:02d}"
                ids.append(iid)
                inst_name = (
                    f"{params['InstanceName']}{local_idx:03d}" if amount > 1 else params["InstanceName"]
                )
                row = {
                    "InstanceId": iid,
                    "InstanceName": inst_name,
                    "InstanceType": params["InstanceType"],
                    "VpcAttributes": {
                        "VpcId": self.vpc["VpcId"] if self.vpc else "vpc-mp1",
                        "PrivateIpAddress": {"IpAddress": [self._next_ip()]},
                    },
                    "Status": "Running",
                    "AutoReleaseTime": params["AutoReleaseTime"],
                    "Tags": {
                        "Tag": [
                            {"TagKey": MANAGED_BY_TAG_KEY, "TagValue": MANAGED_BY_TAG_VALUE},
                            {"TagKey": RUN_ID_TAG_KEY, "TagValue": run_id},
                            {"TagKey": POOL_INDEX_TAG_KEY, "TagValue": str(pool_idx)},
                        ]
                    },
                }
                created_rows.append(row)
                sys_disk_id = f"d-p{pool_idx}n{local_idx:02d}sys"
                self.disks[sys_disk_id] = {
                    "DiskId": sys_disk_id,
                    "DiskName": params["SystemDisk.DiskName"],
                    "InstanceId": iid,
                    "Type": "system",
                    "Status": "InUse",
                    "DeleteWithInstance": True,
                    "Tags": {
                        "Tag": [
                            {"TagKey": RUN_ID_TAG_KEY, "TagValue": run_id},
                            {"TagKey": POOL_INDEX_TAG_KEY, "TagValue": str(pool_idx)},
                        ]
                    },
                }
                for d_idx, key in enumerate(data_disk_keys, 1):
                    did = f"d-p{pool_idx}n{local_idx:02d}d{d_idx:02d}"
                    self.disks[did] = {
                        "DiskId": did,
                        "DiskName": params[key],
                        "InstanceId": iid,
                        "Device": f"/dev/vd{chr(ord('a') + d_idx)}",
                        "Type": "data",
                        "Status": "InUse",
                        "DeleteWithInstance": True,
                        "Tags": {
                            "Tag": [
                                {"TagKey": RUN_ID_TAG_KEY, "TagValue": run_id},
                                {"TagKey": POOL_INDEX_TAG_KEY, "TagValue": str(pool_idx)},
                            ]
                        },
                    }
            if self.timeout_pool_index == pool_idx:
                if self.delayed_discovery_polls > 0:
                    self._pending_pool_instances[pool_idx] = list(created_rows)
                else:
                    for row in created_rows:
                        self.instances[row["InstanceId"]] = row
                raise CloudError(operation, "CLITimeout")
            for row in created_rows:
                self.instances[row["InstanceId"]] = row
            return {"InstanceIdSets": {"InstanceIdSet": ids}}
        if operation == "DescribeInstances":
            # Reveal pending delayed instances gradually to simulate eventual ECS visibility.
            for p_idx, pending in list(self._pending_pool_instances.items()):
                if pending:
                    reveal = pending.pop(0)
                    self.instances[reveal["InstanceId"]] = reveal
            rows = list(self.instances.values())
            if "InstanceIds" in params:
                wanted = set(json.loads(params["InstanceIds"]))
                rows = [r for r in rows if r["InstanceId"] in wanted]
            return {"Instances": {"Instance": rows}, "TotalCount": len(rows)}
        if operation == "DeleteInstances":
            ids = [v for k, v in params.items() if k.startswith("InstanceId.")]
            for iid in ids:
                self.instances.pop(iid, None)
                for did, disk in list(self.disks.items()):
                    if disk.get("InstanceId") == iid:
                        if did.endswith("d01"):
                            # Leave one detached data disk per node to prove release_disks cleans every pool.
                            disk["Status"] = "Available"
                            disk["InstanceId"] = ""
                        else:
                            self.disks.pop(did, None)
            return {"RequestId": "del-inst"}
        if operation == "DescribeDisks":
            rows = list(self.disks.values())
            if "InstanceId" in params:
                rows = [d for d in rows if d.get("InstanceId") == params["InstanceId"]]
            elif "DiskIds" in params:
                wanted = json.loads(params["DiskIds"])
                assert len(wanted) <= 100, f"DescribeDisks DiskIds batch exceeded Aliyun 100-ID limit: {len(wanted)}"
                wanted_set = set(wanted)
                rows = [d for d in rows if d.get("DiskId") in wanted_set]
            elif "DiskName" in params:
                rows = [d for d in rows if d.get("DiskName") == params["DiskName"]]
            page_size = int(params.get("PageSize", 100))
            page_num = int(params.get("PageNumber", 1))
            start = (page_num - 1) * page_size
            return {"Disks": {"Disk": rows[start : start + page_size]}, "TotalCount": len(rows)}
        if operation == "DeleteDisk":
            self.disks.pop(params["DiskId"], None)
            return {"RequestId": "del-disk"}
        raise AssertionError(f"Unexpected cloud call: {service} {operation} {params}")

    def dry_run(self, service: str, operation: str, region: str, parameters: dict) -> dict:
        self.calls.append((service, operation, region, {**parameters, "DryRun": "true"}))
        return {"code": "DryRunOperation", "request_id": f"dry-{operation}-{parameters.get('Tag.5.Value', '0')}"}


class HeterogeneousPricingAPI:
    """Offline mock pricing API with ecs.c7.large (up to 4 data disks) and ecs.g7.xlarge (up to 8 data disks)."""

    def query(self, service: str, operation: str, region: str, **params) -> dict:
        if operation == "DescribeImages":
            return {
                "Images": {
                    "Image": [{"ImageId": "image-ubuntu-2404", "Architecture": "x86_64", "Size": 20, "Platform": "Ubuntu"}]
                }
            }
        if operation == "DescribeAvailableResource":
            kind = params["DestinationResource"]
            resource = {"Value": "cloud_essd", "Status": "Available", "Min": 20, "Max": 2000}
            group = {"Type": kind, "SupportedResources": {"SupportedResource": [resource]}}
            zone = {"ZoneId": params["ZoneId"], "AvailableResources": {"AvailableResource": [group]}}
            return {"AvailableZones": {"AvailableZone": [zone]}, "RequestId": "inv-1"}
        if operation == "DescribePrice":
            amount = sum(key.startswith("DataDisk.") and key.endswith(".Size") for key in params)
            compute = "0.10" if params["InstanceType"] == "ecs.c7.large" else "0.22"
            lines = [
                {"Resource": "instanceType", "TradePrice": compute},
                {"Resource": "systemDisk", "TradePrice": "0.03"},
            ] + [{"Resource": "dataDisk", "TradePrice": "0.02"}] * amount
            total = sum(Decimal(line["TradePrice"]) for line in lines)
            return {
                "PriceInfo": {"Price": {"Currency": "CNY", "TradePrice": total, "DetailInfos": {"DetailInfo": lines}}},
                "RequestId": "quote-mp-1",
            }
        raise AssertionError(f"Unexpected pricing op: {service} {operation}")


def multipool_config(
    *,
    max_nodes: int = 16,
    hourly: str = "20.00",
    run_cost: str = "20.00",
    instance_types: list[str] | None = None,
    price_limits: dict[str, str] | None = None,
) -> dict:
    itypes = instance_types or ["ecs.c7.large", "ecs.g7.xlarge"]
    limits = price_limits or {"ecs.c7.large": "0.15", "ecs.g7.xlarge": "0.30"}
    return {
        "cloud": {
            "profile": "rustfs-spot",
            "regions": [REGION],
            "spot": {
                "duration_hours": 0,
                "bid_strategy": "SpotWithPriceLimit",
                "price_limit_per_type": limits,
            },
        },
        "deployment": {
            "architecture": "x86_64",
            "instance_types": itypes,
            "image_name": "ubuntu_*",
            "system_disk": {"category": "cloud_essd", "size_gib": 40, "performance_level": "PL0"},
            "data_disks": {"category": "cloud_essd", "size_gib": 20, "performance_level": "PL0"},
        },
        "budget": {
            "currency": "CNY",
            "max_estimated_hourly_cost": hourly,
            "max_estimated_run_cost": run_cost,
            "max_lifetime_minutes": 60,
        },
        "limits": {
            "max_nodes": max_nodes,
            "max_disks_per_node": 16,
        },
        "run": {
            "zone": ZONE,
            "manage_cloud_assistant": False,
            "expansion_objects_per_stage": 4,
        },
    }


class MultiPoolTopologyAndContractTests(unittest.TestCase):
    def test_parse_and_validate_uniform_stripe_width_topologies(self):
        cases = [
            ("3x2+3x2", 6, 12, 2, 6, [1, 1]),
            ("4x4+4x4", 8, 32, 2, 16, [1, 1]),
            ("4x4+4x8", 8, 48, 2, 16, [1, 2]),
            ("4x4+4x8+8x8", 16, 112, 3, 16, [1, 2, 4]),
            ("1x4+2x2", 3, 8, 2, 4, [1, 1]),
        ]
        limits = Limits(max_nodes=16, max_disks_per_node=16)
        for expr, exp_nodes, exp_disks, exp_pools, exp_width, exp_sets in cases:
            with self.subTest(expr=expr):
                topo = parse_topology(expr)
                self.assertEqual(topo.expression, expr)
                self.assertEqual(topo.nodes, exp_nodes)
                self.assertEqual(topo.data_disks, exp_disks)
                self.assertEqual(topo.pool_count, exp_pools)
                self.assertTrue(topo.is_multipool)

                contract = validate_multipool_stripe_contract(topo)
                self.assertTrue(contract["uniform"])
                self.assertEqual(contract["stripe_width"], exp_width)
                self.assertEqual([p["erasure_sets"] for p in contract["pools"]], exp_sets)

                validated_nodes, max_disks = validate_run_topology(topo, limits)
                self.assertEqual(validated_nodes, exp_nodes)
                self.assertEqual(max_disks, max(p.disks_per_node for p in topo.pools))

    def test_reject_mixed_stripe_width_topologies_unless_explicitly_overridden(self):
        mixed_cases = [
            ("1x4+2x4", [4, 8]),
            ("2x4+1x4", [4, 8]),
            ("1x1+1x4", [1, 4]),
            ("3x2+4x4", [6, 16]),
            ("4x4+4x6", [12, 16]),
        ]
        for expr, expected_widths in mixed_cases:
            with self.subTest(expr=expr):
                topo = parse_topology(expr)
                with self.assertRaisesRegex(ValueError, "Mixed erasure stripe widths"):
                    validate_multipool_stripe_contract(topo)
                with self.assertRaisesRegex(ValueError, "Mixed erasure stripe widths"):
                    validate_run_topology(topo, Limits(max_nodes=16))

                overridden = validate_multipool_stripe_contract(topo, allow_mixed_stripe_width=True)
                self.assertFalse(overridden["uniform"])
                self.assertTrue(overridden["overridden"])
                self.assertEqual(overridden["observed_stripe_widths"], expected_widths)
                self.assertEqual(
                    validate_run_topology(topo, Limits(max_nodes=16), allow_mixed_stripe_width=True)[0],
                    topo.nodes,
                )

    def test_default_stripe_width_matches_rustfs_erasure_contract(self):
        self.assertEqual(default_stripe_width(4), 4)
        self.assertEqual(default_stripe_width(6), 6)
        self.assertEqual(default_stripe_width(8), 8)
        self.assertEqual(default_stripe_width(16), 16)
        self.assertEqual(default_stripe_width(32), 16)
        self.assertEqual(default_stripe_width(48), 16)
        self.assertEqual(default_stripe_width(64), 16)

    def test_format_multipool_rustfs_volumes_and_progressive_stages(self):
        topo = parse_topology("4x4+4x8+8x8")
        self.assertEqual(
            format_multipool_rustfs_volumes(topo.pools, mount_prefix="/data/rustfs"),
            "http://p0n{1...4}:9000/data/rustfs{1...4} "
            "http://p1n{1...4}:9000/data/rustfs{1...8} "
            "http://p2n{1...8}:9000/data/rustfs{1...8}",
        )
        self.assertEqual(
            format_multipool_rustfs_volumes(topo.pools, active_pool_count=1),
            "http://p0n{1...4}:9000/mnt/rustfs-spot/disk{1...4}",
        )
        self.assertEqual(
            format_multipool_rustfs_volumes(topo.pools, active_pool_count=2),
            "http://p0n{1...4}:9000/mnt/rustfs-spot/disk{1...4} "
            "http://p1n{1...4}:9000/mnt/rustfs-spot/disk{1...8}",
        )
        self.assertEqual(
            format_multipool_rustfs_volumes(parse_topology("3x2+3x2").pools),
            "http://p0n{1...3}:9000/mnt/rustfs-spot/disk{1...2} "
            "http://p1n{1...3}:9000/mnt/rustfs-spot/disk{1...2}",
        )
        self.assertEqual(
            format_multipool_rustfs_volumes(parse_topology("4x4+4x4").pools),
            "http://p0n{1...4}:9000/mnt/rustfs-spot/disk{1...4} "
            "http://p1n{1...4}:9000/mnt/rustfs-spot/disk{1...4}",
        )
        self.assertEqual(
            format_multipool_rustfs_volumes(parse_topology("1x4+1x4").pools),
            "http://p0n1:9000/mnt/rustfs-spot/disk{1...4} "
            "http://p1n1:9000/mnt/rustfs-spot/disk{1...4}",
        )
        self.assertEqual(
            format_pool_volume_expression(2, 1, 1, mount_prefix="/data/rustfs"),
            "http://p2n1:9000/data/rustfs1",
        )

    def test_offline_parse_and_plan_emit_stripe_contract_for_heterogeneous_3pool(self):
        output = io.StringIO()
        with patch("rustfs_spot.cli.load_config", return_value={}), patch("rustfs_spot.cli.Aliyun") as api:
            with patch("sys.stdout", output):
                code = main(["plan", "--offline", "-t", "4x4+4x8+8x8"])
        self.assertEqual(code, 0)
        api.assert_not_called()
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["topology"]["total_nodes"], 16)
        self.assertEqual(payload["topology"]["total_data_disks"], 112)
        self.assertEqual(payload["topology"]["pool_count"], 3)
        self.assertTrue(payload["stripe_contract"]["uniform"])
        self.assertEqual(payload["stripe_contract"]["stripe_width"], 16)


class MultiPoolPlanningBudgetAndParamsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pricing_api = HeterogeneousPricingAPI()
        self.search = Search(
            "rustfs-spot",
            (REGION,),
            ("ecs.c7.large", "ecs.g7.xlarge"),
            "x86_64",
            "SpotWithPriceLimit",
            0,
        )
        self.deployment = Deployment(
            Disk("cloud_essd", 40, "PL0"),
            Disk("cloud_essd", 20, "PL0"),
            None,
            {REGION: "image-ubuntu-2404"},
        )
        self.offers = [
            Offer(REGION, ZONE, "ecs.c7.large", 2, 4, 4, "Available", "WithStock", "stock-c7"),
            Offer(REGION, ZONE, "ecs.g7.xlarge", 4, 16, 8, "Available", "WithStock", "stock-g7"),
        ]

    def test_heterogeneous_4x4_4x8_8x8_planning_budgeting_and_pool_instance_parameters(self):
        topo = parse_topology("4x4+4x8+8x8")
        tight_budget = Budget("CNY", Decimal("5.00"), Decimal("5.00"), 60)
        ok_budget = Budget("CNY", Decimal("8.00"), Decimal("8.00"), 60)

        problems: list[dict] = []
        plans = zone_plans(self.pricing_api, self.search, self.deployment, topo, self.offers, ok_budget, problems)
        self.assertEqual(problems, [])
        self.assertEqual(len(plans), 1)
        plan = plans[0]
        self.assertEqual(
            [p["instance_type"] for p in plan["pools"]],
            ["ecs.c7.large", "ecs.g7.xlarge", "ecs.g7.xlarge"],
        )
        self.assertEqual([p["data_disks_per_node"] for p in plan["pools"]], [4, 8, 8])
        self.assertEqual([p["nodes_per_cluster"] for p in plan["pools"]], [4, 4, 8])
        # Pool 0: 4*(0.10+0.03+0.08)=0.84; Pool 1: 4*(0.22+0.03+0.16)=1.64; Pool 2: 8*(0.22+0.03+0.16)=3.28 => 5.76
        self.assertEqual(plan["hourly_cost"], Decimal("5.76"))

        settings = argparse.Namespace(
            region=REGION,
            zone=ZONE,
            public_window=0,
            bid=Decimal("0.15"),
            price_limits={"ecs.c7.large": Decimal("0.15"), "ecs.g7.xlarge": Decimal("0.30")},
            budget=tight_budget,
        )
        with patch("rustfs_spot.run.inventory", return_value=(self.offers, [])), patch(
            "rustfs_spot.run.zone_plans",
            side_effect=lambda api, s, d, t, o, b, p: zone_plans(self.pricing_api, s, d, t, o, b, p),
        ):
            with self.assertRaisesRegex(ValueError, "exceed the configured budgets"):
                approved_quote(self.pricing_api, settings, self.deployment, self.search, topo)

            settings.budget = ok_budget
            approved = approved_quote(self.pricing_api, settings, self.deployment, self.search, topo)

        self.assertEqual(approved["node_count"], 16)
        self.assertEqual(approved["pool_count"], 3)
        self.assertEqual(len(approved["pool_envelopes"]), 3)
        # Bid-capped compute + storage:
        # Pool 0: 4*(0.15+0.11)=1.04; Pool 1: 4*(0.30+0.19)=1.96; Pool 2: 8*(0.30+0.19)=3.92 => 6.92 + disk reserves
        self.assertGreater(approved["hourly_envelope"], Decimal("6.92"))
        self.assertLessEqual(approved["hourly_envelope"], Decimal("8.00"))
        self.assertEqual(approved["bids_by_type"]["ecs.c7.large"], Decimal("0.15"))
        self.assertEqual(approved["bids_by_type"]["ecs.g7.xlarge"], Decimal("0.30"))

        with tempfile.TemporaryDirectory() as tmp:
            journal = Journal(
                Path(tmp),
                {
                    "schema": 1,
                    "run_id": "rustfs-spot-20261209-040000-hetero1234",
                    "region": REGION,
                    "zone": ZONE,
                    "node_count": 16,
                    "disks_per_node": 8,
                    "pool_count": 3,
                    "resources": {},
                    "creation": {},
                    "cleanup": {},
                },
            )
            life = Lifecycle(Mock(), journal)
            network = {"VSwitchId": "vsw-1", "SecurityGroupId": "sg-1"}
            release = "2026-12-09T05:00:00Z"

            all_params = [
                build_pool_instance_parameters(
                    life,
                    settings,
                    self.search,
                    self.deployment,
                    approved["quote"]["pools"][idx],
                    network,
                    release,
                    "cloud-init-b64",
                    pool_index=idx,
                    multi_pool=True,
                )
                for idx in range(3)
            ]

            expected_spec = [
                (0, 4, 4, "ecs.c7.large", Decimal("0.15")),
                (1, 4, 8, "ecs.g7.xlarge", Decimal("0.30")),
                (2, 8, 8, "ecs.g7.xlarge", Decimal("0.30")),
            ]
            total_data_disks = 0
            for (p_idx, exp_nodes, exp_disks, exp_itype, exp_bid), params in zip(expected_spec, all_params):
                self.assertEqual(params["Amount"], exp_nodes)
                self.assertEqual(params["MinAmount"], exp_nodes)
                self.assertEqual(params["InstanceType"], exp_itype)
                self.assertEqual(params["SpotPriceLimit"], exp_bid)
                self.assertEqual(params["AutoReleaseTime"], release)
                self.assertEqual(params["UniqueSuffix"], "true")
                self.assertEqual(params["InstanceName"], f"{life.run_id}-p{p_idx}n")
                self.assertEqual(params["HostName"], f"p{p_idx}n")
                self.assertEqual(params["Tag.1.Key"], MANAGED_BY_TAG_KEY)
                self.assertEqual(params["Tag.1.Value"], MANAGED_BY_TAG_VALUE)
                self.assertEqual(params["Tag.2.Key"], RUN_ID_TAG_KEY)
                self.assertEqual(params["Tag.2.Value"], life.run_id)
                self.assertEqual(params["Tag.5.Key"], POOL_INDEX_TAG_KEY)
                self.assertEqual(params["Tag.5.Value"], str(p_idx))
                for d in range(1, exp_disks + 1):
                    self.assertEqual(params[f"DataDisk.{d}.DeleteWithInstance"], "true")
                    self.assertEqual(params[f"DataDisk.{d}.DiskName"], f"{life.run_id}-p{p_idx}-data{d}")
                self.assertNotIn(f"DataDisk.{exp_disks + 1}.DiskName", params)
                total_data_disks += exp_nodes * exp_disks
            self.assertEqual(total_data_disks, 112)

            # Reject an instance type incapable of attaching the pool's requested data disks.
            under_provisioned_pool = {**approved["quote"]["pools"][1], "max_data_disks": 4}
            with self.assertRaisesRegex(ValueError, "supports at most 4 data disks"):
                build_pool_instance_parameters(
                    life,
                    settings,
                    self.search,
                    self.deployment,
                    under_provisioned_pool,
                    network,
                    release,
                    "cloud-init-b64",
                    pool_index=1,
                    multi_pool=True,
                )

            # Verify instance_parameters routes by pool_index cleanly.
            p2 = instance_parameters(life, settings, self.search, self.deployment, approved, network, release, "b64", pool_index=2)
            self.assertEqual(p2["Amount"], 8)
            self.assertEqual(p2["Tag.5.Value"], "2")

    def test_3x2_plus_3x2_and_4x4_plus_4x4_planning_budgeting_and_parameters(self):
        for expr, exp_nodes, exp_disks, exp_hourly in (
            ("3x2+3x2", 6, 12, Decimal("1.02")),
            ("4x4+4x4", 8, 32, Decimal("1.68")),
        ):
            with self.subTest(expr=expr):
                topo = parse_topology(expr)
                budget = Budget("CNY", Decimal("4.00"), Decimal("4.00"), 60)
                problems: list[dict] = []
                plans = zone_plans(
                    self.pricing_api, self.search, self.deployment, topo, self.offers, budget, problems
                )
                self.assertEqual(problems, [])
                self.assertEqual(len(plans), 1)
                self.assertEqual(plans[0]["hourly_cost"], exp_hourly)
                self.assertEqual([p["instance_type"] for p in plans[0]["pools"]], ["ecs.c7.large", "ecs.c7.large"])

                settings = argparse.Namespace(
                    region=REGION,
                    zone=ZONE,
                    public_window=0,
                    bid=Decimal("0.15"),
                    price_limits={"ecs.c7.large": Decimal("0.15"), "ecs.g7.xlarge": Decimal("0.30")},
                    budget=budget,
                )
                with patch("rustfs_spot.run.inventory", return_value=(self.offers, [])), patch(
                    "rustfs_spot.run.zone_plans",
                    side_effect=lambda api, s, d, t, o, b, p: zone_plans(self.pricing_api, s, d, t, o, b, p),
                ):
                    approved = approved_quote(self.pricing_api, settings, self.deployment, self.search, topo)
                self.assertEqual(approved["node_count"], exp_nodes)
                self.assertEqual(approved["pool_count"], 2)

                with tempfile.TemporaryDirectory() as tmp:
                    journal = Journal(
                        Path(tmp),
                        {
                            "schema": 1,
                            "run_id": f"rustfs-spot-20261209-040000-{exp_nodes}n",
                            "region": REGION,
                            "zone": ZONE,
                            "node_count": exp_nodes,
                            "disks_per_node": exp_disks // exp_nodes,
                            "pool_count": 2,
                            "resources": {},
                            "creation": {},
                            "cleanup": {},
                        },
                    )
                    life = Lifecycle(Mock(), journal)
                    total_disks = 0
                    for idx, pool in enumerate(topo.pools):
                        params = build_pool_instance_parameters(
                            life,
                            settings,
                            self.search,
                            self.deployment,
                            approved["quote"]["pools"][idx],
                            {"VSwitchId": "vsw-1", "SecurityGroupId": "sg-1"},
                            "2026-12-09T06:00:00Z",
                            "cloud-init-b64",
                            pool_index=idx,
                            multi_pool=True,
                        )
                        self.assertEqual(params["Amount"], pool.nodes)
                        self.assertEqual(params["InstanceType"], "ecs.c7.large")
                        self.assertEqual(params["Tag.5.Value"], str(idx))
                        self.assertIn(f"DataDisk.{pool.disks_per_node}.DiskName", params)
                        self.assertNotIn(f"DataDisk.{pool.disks_per_node + 1}.DiskName", params)
                        total_disks += pool.nodes * pool.disks_per_node
                    self.assertEqual(total_disks, exp_disks)

    def test_cli_flags_and_single_pool_staged_expansion_guard(self):
        cli_parser = parser()
        args = cli_parser.parse_args(
            [
                "run",
                "-t",
                "4x4+4x8+8x8",
                "--suite",
                "pool-expansion",
                "--staged-expansion",
                "--allow-mixed-stripe-width",
                "--dry-run",
            ]
        )
        self.assertEqual(args.suite, "pool-expansion")
        self.assertTrue(args.staged_expansion)
        self.assertTrue(args.allow_mixed_stripe_width)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = multipool_config(max_nodes=8)
            run_args = argparse.Namespace(
                region=[REGION],
                zone=ZONE,
                profile=None,
                testing_repo=root,
                jepsen_repo=None,
                artifact=root / "rustfs.deb",
                candidate_manifest=root / "candidate.json",
                results_dir=root / "results",
                dry_run=True,
                suite="pool-expansion",
                staged_expansion=True,
                allow_mixed_stripe_width=False,
            )
            with self.assertRaisesRegex(ValueError, "requires a multi-pool topology"):
                execute_run(cfg, run_args, parse_topology("4x4"))

            settings = RunSettings.load(cfg, self.search, run_args)
            with patch("rustfs_spot.run_config.shutil.which", side_effect=lambda name: f"/usr/bin/{name}"), patch(
                "rustfs_spot.run_config.session_profile", return_value={"name": "rustfs-spot"}
            ):
                preflight = check_programs(settings, "rustfs-spot")
            self.assertEqual(preflight["suite"], "pool-expansion")
            self.assertTrue(preflight["staged_expansion"])


class MultiPoolLifecycleAndStagedExpansionTests(unittest.TestCase):
    def _build_mock_quote(self, topology_expr: str) -> dict:
        topo = parse_topology(topology_expr)
        pools = []
        for idx, pool in enumerate(topo.pools):
            itype = "ecs.c7.large" if pool.disks_per_node <= 4 else "ecs.g7.xlarge"
            pools.append(
                {
                    "pool_index": idx,
                    "nodes_per_cluster": pool.nodes,
                    "data_disks_per_node": pool.disks_per_node,
                    "max_data_disks": 4 if itype == "ecs.c7.large" else 8,
                    "image_id": "image-ubuntu-2404",
                    "instance_type": itype,
                }
            )
        return {"quote": {"zone": ZONE, "currency": "CNY", "pools": pools}}

    def test_full_4x4_4x8_8x8_staged_expansion_lifecycle_with_sha256_and_zero_residual_teardown(self):
        topo = parse_topology("4x4+4x8+8x8")
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            s3 = stack.enter_context(InMemoryS3Server())
            api = MultiPoolCloudFixture()
            cfg = multipool_config(max_nodes=16)
            args = argparse.Namespace(
                region=[REGION],
                zone=ZONE,
                profile=None,
                testing_repo=root,
                jepsen_repo=None,
                artifact=root / "rustfs.deb",
                candidate_manifest=root / "candidate.json",
                results_dir=root / "results",
                dry_run=False,
                suite="pool-expansion",
                staged_expansion=True,
                allow_mixed_stripe_width=False,
            )

            deployed_commands: list[tuple[str, list[str], str | None]] = []
            fake_proc = Mock()
            fake_proc.poll.return_value = None

            @contextmanager
            def fake_background(_cmd, _log, **_opts):
                yield fake_proc

            def record_run_command(self_runner, cmd, logfile, _seconds, **extra):
                deployed_commands.append((logfile, list(cmd), extra.get("stdin")))

            stack.enter_context(patch("rustfs_spot.run.LifecycleAPI", return_value=api))
            stack.enter_context(
                patch("rustfs_spot.run.check_programs", return_value={"session_cli": "ali-instance-cli", "suite": "pool-expansion"})
            )
            stack.enter_context(
                patch(
                    "rustfs_spot.run.checked_candidate",
                    return_value={"source_sha": "a" * 40, "package_sha256": "b" * 64, "binary_sha256": "c" * 64},
                )
            )
            stack.enter_context(patch("rustfs_spot.run.user_data", return_value="cloud-config"))
            stack.enter_context(
                patch("rustfs_spot.run.approved_quote", return_value=self._build_mock_quote("4x4+4x8+8x8"))
            )
            stack.enter_context(patch("rustfs_spot.journal.Path.home", return_value=root))
            stack.enter_context(
                patch("rustfs_spot.lifecycle.wait_for", side_effect=lambda probe, *_, **__: probe() or probe())
            )
            stack.enter_context(patch("rustfs_spot.lifecycle.time.sleep"))
            stack.enter_context(patch("rustfs_spot.deployment.session_profile", return_value={"name": "rustfs-spot"}))
            stack.enter_context(patch("rustfs_spot.deployment.background", side_effect=fake_background))
            stack.enter_context(
                patch("rustfs_spot.deployment.wait_for", side_effect=lambda probe, *_, **__: probe())
            )
            stack.enter_context(patch("rustfs_spot.deployment.subprocess.run", return_value=Mock(returncode=0)))
            stack.enter_context(patch("rustfs_spot.deployment.bounded"))
            # Route all local_s3_port values to the loopback in-memory S3 server while giving distinct SSH ports.
            port_counter = iter(range(30000, 31000))
            port_toggle = {"s3": False}

            def fake_local_port():
                if not port_toggle["s3"]:
                    port_toggle["s3"] = True
                    return next(port_counter)
                port_toggle["s3"] = False
                return s3.port

            stack.enter_context(patch("rustfs_spot.deployment.local_port", side_effect=fake_local_port))
            stack.enter_context(patch.object(DeploymentRunner, "run_command", record_run_command))

            code, result = execute_run(cfg, args, topo)

            self.assertEqual(code, 0, msg=f"Run failed: {result.get('error')}")
            self.assertEqual(result["topology"], "4x4+4x8+8x8")
            self.assertEqual(result["pool_count"], 3)
            self.assertEqual(result["node_count"], 16)
            self.assertTrue(result["staged_expansion"])
            self.assertEqual(result["test"], "passed")
            self.assertTrue(result["cleanup_verified"])
            self.assertEqual(result["cleanup_proof"]["residual_instances"], 0)
            self.assertEqual(result["cleanup_proof"]["residual_disks"], 0)
            self.assertTrue(result["cleanup_proof"]["zero_residual_verified"])

            # Verify 3 dry-run + 3 live RunInstances calls (4 + 4 + 8 = 16 instances, 112 data disks).
            dry_calls = [p for _, op, _, p in api.calls if op == "RunInstances" and p.get("DryRun") == "true"]
            live_calls = [p for _, op, _, p in api.calls if op == "RunInstances" and "DryRun" not in p]
            self.assertEqual(len(dry_calls), 3)
            self.assertEqual(len(live_calls), 3)
            self.assertEqual([c["Amount"] for c in live_calls], [4, 4, 8])
            self.assertEqual([c["InstanceType"] for c in live_calls], ["ecs.c7.large", "ecs.g7.xlarge", "ecs.g7.xlarge"])
            self.assertEqual([c["Tag.5.Value"] for c in live_calls], ["0", "1", "2"])
            self.assertTrue(all(c["AutoReleaseTime"].endswith("Z") for c in live_calls))

            # Verify staged RUSTFS_VOLUMES progression & --reconfigure on prior pools (never reformatting existing pools!).
            stage0_envs = [stdin for log, _, stdin in deployed_commands if log.startswith("service-config-") and log.endswith("-stage0.log")]
            stage1_envs = [stdin for log, _, stdin in deployed_commands if log.startswith("service-config-") and log.endswith("-stage1.log")]
            stage2_envs = [stdin for log, _, stdin in deployed_commands if log.startswith("service-config-") and log.endswith("-stage2.log")]
            self.assertEqual(len(stage0_envs), 4)
            self.assertEqual(len(stage1_envs), 8)
            self.assertEqual(len(stage2_envs), 16)
            self.assertTrue(
                all("RUSTFS_VOLUMES=http://p0n{1...4}:9000/mnt/rustfs-spot/disk{1...4}\n" in env for env in stage0_envs)
            )
            self.assertTrue(
                all(
                    "RUSTFS_VOLUMES=http://p0n{1...4}:9000/mnt/rustfs-spot/disk{1...4} "
                    "http://p1n{1...4}:9000/mnt/rustfs-spot/disk{1...8}\n" in env
                    for env in stage1_envs
                )
            )
            self.assertTrue(
                all(
                    "RUSTFS_VOLUMES=http://p0n{1...4}:9000/mnt/rustfs-spot/disk{1...4} "
                    "http://p1n{1...4}:9000/mnt/rustfs-spot/disk{1...8} "
                    "http://p2n{1...8}:9000/mnt/rustfs-spot/disk{1...8}\n" in env
                    for env in stage2_envs
                )
            )
            reconfig_stage1 = [log for log, _, _ in deployed_commands if log.startswith("reconfigure-") and log.endswith("-stage1.log")]
            reconfig_stage2 = [log for log, _, _ in deployed_commands if log.startswith("reconfigure-") and log.endswith("-stage2.log")]
            deploy_stage1 = [log for log, _, _ in deployed_commands if log.startswith("deploy-") and log.endswith("-stage1.log")]
            deploy_stage2 = [log for log, _, _ in deployed_commands if log.startswith("deploy-") and log.endswith("-stage2.log")]
            self.assertEqual((len(reconfig_stage1), len(deploy_stage1)), (4, 4))
            self.assertEqual((len(reconfig_stage2), len(deploy_stage2)), (8, 8))

            # Verify structured expansion evidence & cluster-inventory.json on disk.
            run_dir = Path(result["run_directory"])
            evidence = json.loads((run_dir / "pool-expansion/expansion-evidence.json").read_text(encoding="utf-8"))
            self.assertEqual(evidence["status"], "passed")
            self.assertTrue(evidence["zero_loss_verified"])
            self.assertTrue(evidence["bit_exact_sha256_verified"])
            self.assertEqual(len(evidence["stages"]), 3)
            self.assertEqual([st["active_nodes"] for st in evidence["stages"]], [4, 8, 16])
            self.assertEqual([st["active_drives"] for st in evidence["stages"]], [16, 48, 112])
            self.assertEqual([st["prior_objects_verified"] for st in evidence["stages"]], [0, 4, 8])
            self.assertEqual([st["new_objects_verified"] for st in evidence["stages"]], [4, 4, 4])
            self.assertEqual(evidence["total_objects_verified"], 12)
            # /health/ready checked 4 + 8 + 16 = 28 times!
            self.assertEqual(s3.health_hits, 28)

            inventory = json.loads((run_dir / "cluster-inventory.json").read_text(encoding="utf-8"))
            self.assertEqual(inventory["topology"], "4x4+4x8+8x8")
            self.assertEqual(inventory["pool_count"], 3)
            self.assertEqual(inventory["node_count"], 16)
            self.assertEqual(inventory["total_data_disks"], 112)
            self.assertEqual(inventory["expansion_stage"], 2)
            self.assertEqual(len(inventory["pools"]), 3)
            self.assertEqual([p["stripe_width"] for p in inventory["pools"]], [16, 16, 16])
            self.assertEqual([p["erasure_sets"] for p in inventory["pools"]], [1, 2, 4])
            self.assertEqual(inventory["pools"][0]["node_names"], ["p0n1", "p0n2", "p0n3", "p0n4"])
            self.assertEqual(inventory["pools"][2]["node_names"][-1], "p2n8")

            # Verify complete zero-residual cleanup in mock cloud (all 16 instances & all 128 disks gone).
            self.assertEqual(api.instances, {})
            self.assertEqual(api.disks, {})
            self.assertIsNone(api.sg)
            self.assertIsNone(api.vswitch)
            self.assertIsNone(api.vpc)

    def test_staged_expansion_fails_closed_on_sha256_corruption_and_cleans_up(self):
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            s3 = stack.enter_context(InMemoryS3Server())
            api = MultiPoolCloudFixture()
            cfg = multipool_config(max_nodes=8)
            args = argparse.Namespace(
                region=[REGION],
                zone=ZONE,
                profile=None,
                testing_repo=root,
                jepsen_repo=None,
                artifact=root / "rustfs.deb",
                candidate_manifest=root / "candidate.json",
                results_dir=root / "results",
                dry_run=False,
                suite="pool-expansion",
                staged_expansion=True,
                allow_mixed_stripe_width=False,
            )

            fake_proc = Mock()
            fake_proc.poll.return_value = None

            @contextmanager
            def fake_background(_cmd, _log, **_opts):
                yield fake_proc

            def corrupt_before_stage1(self_runner, _cmd, logfile, _seconds, **_extra):
                if logfile.startswith("deploy-") and logfile.endswith("-stage1.log"):
                    # Corrupt one Stage 0 object right as Pool 1 comes online.
                    s3.corrupt_key = "stage-0/obj-000.bin"

            stack.enter_context(patch("rustfs_spot.run.LifecycleAPI", return_value=api))
            stack.enter_context(
                patch("rustfs_spot.run.check_programs", return_value={"session_cli": "ali-instance-cli"})
            )
            stack.enter_context(
                patch(
                    "rustfs_spot.run.checked_candidate",
                    return_value={"source_sha": "a" * 40, "package_sha256": "b" * 64, "binary_sha256": "c" * 64},
                )
            )
            stack.enter_context(patch("rustfs_spot.run.user_data", return_value="cloud-config"))
            stack.enter_context(
                patch("rustfs_spot.run.approved_quote", return_value=self._build_mock_quote("3x2+3x2"))
            )
            stack.enter_context(patch("rustfs_spot.journal.Path.home", return_value=root))
            stack.enter_context(
                patch("rustfs_spot.lifecycle.wait_for", side_effect=lambda probe, *_, **__: probe() or probe())
            )
            stack.enter_context(patch("rustfs_spot.lifecycle.time.sleep"))
            stack.enter_context(patch("rustfs_spot.deployment.session_profile", return_value={"name": "rustfs-spot"}))
            stack.enter_context(patch("rustfs_spot.deployment.background", side_effect=fake_background))
            stack.enter_context(patch("rustfs_spot.deployment.wait_for", side_effect=lambda probe, *_, **__: probe()))
            stack.enter_context(patch("rustfs_spot.deployment.subprocess.run", return_value=Mock(returncode=0)))
            stack.enter_context(patch("rustfs_spot.deployment.bounded"))
            port_counter = iter(range(32000, 33000))
            port_toggle = {"s3": False}

            def fake_local_port():
                if not port_toggle["s3"]:
                    port_toggle["s3"] = True
                    return next(port_counter)
                port_toggle["s3"] = False
                return s3.port

            stack.enter_context(patch("rustfs_spot.deployment.local_port", side_effect=fake_local_port))
            stack.enter_context(patch.object(DeploymentRunner, "run_command", corrupt_before_stage1))

            code, result = execute_run(cfg, args, parse_topology("3x2+3x2"))

            self.assertEqual(code, 1)
            self.assertIn("failed integrity verification at stage 1", result["error"])
            self.assertEqual(result["test"], "failed")
            self.assertTrue(result["cleanup_verified"])
            self.assertEqual(api.instances, {})
            self.assertEqual(api.disks, {})
            run_dir = Path(result["run_directory"])
            evidence = json.loads((run_dir / "pool-expansion/expansion-evidence.json").read_text(encoding="utf-8"))
            self.assertEqual(evidence["status"], "failed")
            self.assertFalse(evidence["bit_exact_sha256_verified"])
            self.assertEqual(evidence["stages"][1]["prior_objects_corrupted"], 1)

    def test_partial_pool_launch_reconciliation_and_pool_failure_zero_residual_cleanup(self):
        # Case 1: Pool 1 hits CLITimeout while ECS reveals Pool 1 instances across delayed polls -> reconciles all 6!
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            api = MultiPoolCloudFixture()
            api.timeout_pool_index = 1
            api.delayed_discovery_polls = 3
            cfg = multipool_config(max_nodes=8)
            args = argparse.Namespace(
                region=[REGION],
                zone=ZONE,
                profile=None,
                testing_repo=root,
                jepsen_repo=None,
                artifact=root / "rustfs.deb",
                candidate_manifest=root / "candidate.json",
                results_dir=root / "results",
                dry_run=False,
                suite="jepsen",
                staged_expansion=False,
                allow_mixed_stripe_width=False,
            )

            def fake_runner(life, *_):
                mock_r = Mock()

                def run():
                    self.assertEqual(len(life.resources["instances"]), 6)
                    self.assertEqual(len(life.resources["pool_instances"]["0"]), 3)
                    self.assertEqual(len(life.resources["pool_instances"]["1"]), 3)
                    life.state["test"] = "passed"
                    life.journal.save()

                mock_r.run.side_effect = run
                return mock_r

            def stepping_wait(probe, _seconds, description, **_):
                for _ in range(10):
                    val = probe()
                    if val:
                        return val
                raise TimeoutError(description)

            stack.enter_context(patch("rustfs_spot.run.DeploymentRunner", side_effect=fake_runner))
            stack.enter_context(patch("rustfs_spot.run.LifecycleAPI", return_value=api))
            stack.enter_context(patch("rustfs_spot.run.check_programs", return_value={"jepsen_runner": "/bin/j.sh"}))
            stack.enter_context(patch("rustfs_spot.run.checked_candidate", return_value={"source_sha": "a" * 40}))
            stack.enter_context(patch("rustfs_spot.run.user_data", return_value="cloud-config"))
            stack.enter_context(
                patch("rustfs_spot.run.approved_quote", return_value=self._build_mock_quote("3x2+3x2"))
            )
            stack.enter_context(patch("rustfs_spot.journal.Path.home", return_value=root))
            stack.enter_context(patch("rustfs_spot.lifecycle.wait_for", side_effect=stepping_wait))
            stack.enter_context(patch("rustfs_spot.lifecycle.time.sleep"))

            code, result = execute_run(cfg, args, parse_topology("3x2+3x2"))

        self.assertEqual(code, 0)
        self.assertEqual(len(result["resources"]["instances"]), 6)
        self.assertTrue(result["cleanup_verified"])
        self.assertEqual(result["cleanup_proof"]["residual_instances"], 0)
        self.assertEqual(result["cleanup_proof"]["residual_disks"], 0)
        self.assertEqual(api.instances, {})
        self.assertEqual(api.disks, {})

        # Case 2: Pool 0 succeeds (4 nodes), Pool 1 rejected (OperationDenied.NoStock) -> Pool 0 fully released!
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            api = MultiPoolCloudFixture()
            api.fail_pool_index = 1
            cfg = multipool_config(max_nodes=8)
            args = argparse.Namespace(
                region=[REGION],
                zone=ZONE,
                profile=None,
                testing_repo=root,
                jepsen_repo=None,
                artifact=root / "rustfs.deb",
                candidate_manifest=root / "candidate.json",
                results_dir=root / "results",
                dry_run=False,
                suite="jepsen",
                staged_expansion=False,
                allow_mixed_stripe_width=False,
            )

            stack.enter_context(patch("rustfs_spot.run.LifecycleAPI", return_value=api))
            stack.enter_context(patch("rustfs_spot.run.check_programs", return_value={"jepsen_runner": "/bin/j.sh"}))
            stack.enter_context(patch("rustfs_spot.run.checked_candidate", return_value={"source_sha": "a" * 40}))
            stack.enter_context(patch("rustfs_spot.run.user_data", return_value="cloud-config"))
            stack.enter_context(
                patch("rustfs_spot.run.approved_quote", return_value=self._build_mock_quote("4x4+4x4"))
            )
            stack.enter_context(patch("rustfs_spot.journal.Path.home", return_value=root))
            stack.enter_context(
                patch("rustfs_spot.lifecycle.wait_for", side_effect=lambda probe, *_, **__: probe() or probe())
            )
            stack.enter_context(patch("rustfs_spot.lifecycle.time.sleep"))

            code, result = execute_run(cfg, args, parse_topology("4x4+4x4"))

        self.assertEqual(code, 1)
        self.assertIn("OperationDenied.NoStock", result["error"])
        self.assertTrue(result["cleanup_verified"])
        self.assertEqual(result["cleanup_proof"]["residual_instances"], 0)
        self.assertEqual(result["cleanup_proof"]["residual_disks"], 0)
        self.assertEqual(api.instances, {})
        self.assertEqual(api.disks, {})
        self.assertIsNone(api.sg)
        self.assertIsNone(api.vswitch)
        self.assertIsNone(api.vpc)

    def test_multipool_dry_run_validates_all_pools_without_creating_instances(self):
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            api = MultiPoolCloudFixture()
            cfg = multipool_config(max_nodes=8)
            args = argparse.Namespace(
                region=[REGION],
                zone=ZONE,
                profile=None,
                testing_repo=root,
                jepsen_repo=None,
                artifact=root / "rustfs.deb",
                candidate_manifest=root / "candidate.json",
                results_dir=root / "results",
                dry_run=True,
                suite="pool-expansion",
                staged_expansion=True,
                allow_mixed_stripe_width=False,
            )
            stack.enter_context(patch("rustfs_spot.run.LifecycleAPI", return_value=api))
            stack.enter_context(patch("rustfs_spot.run.check_programs", return_value={"suite": "pool-expansion"}))
            stack.enter_context(patch("rustfs_spot.run.checked_candidate", return_value={"source_sha": "a" * 40}))
            stack.enter_context(patch("rustfs_spot.run.user_data", return_value="cloud-config"))
            stack.enter_context(
                patch("rustfs_spot.run.approved_quote", return_value=self._build_mock_quote("4x4+4x4"))
            )
            stack.enter_context(patch("rustfs_spot.journal.Path.home", return_value=root))
            stack.enter_context(
                patch("rustfs_spot.lifecycle.wait_for", side_effect=lambda probe, *_, **__: probe() or probe())
            )
            stack.enter_context(patch("rustfs_spot.lifecycle.time.sleep"))

            code, result = execute_run(cfg, args, parse_topology("4x4+4x4"))

        self.assertEqual(code, 0)
        self.assertEqual(len(result["ecs_dry_runs"]), 2)
        self.assertEqual([d["pool_index"] for d in result["ecs_dry_runs"]], [0, 1])
        self.assertFalse(any(op == "RunInstances" and "DryRun" not in p for _, op, _, p in api.calls))
        self.assertTrue(result["cleanup_verified"])
        self.assertEqual(api.instances, {})
        self.assertIsNone(api.vpc)

    def test_cluster_inventory_multipool_metadata_and_s3_client_helpers(self):
        pools = [
            {"pool_index": 0, "nodes": 3, "disks_per_node": 2, "instance_type": "ecs.c7.large"},
            {"pool_index": 1, "nodes": 3, "disks_per_node": 2, "instance_type": "ecs.c7.large"},
        ]
        nodes = [
            {
                "index": p_idx * 3 + n_idx,
                "pool_index": p_idx,
                "pool_node_index": n_idx,
                "name": f"p{p_idx}n{n_idx}",
                "instance_id": f"i-p{p_idx}n{n_idx}",
                "private_ip": f"172.30.0.{10 + p_idx * 3 + n_idx}",
                "s3_endpoint": f"http://172.30.0.{10 + p_idx * 3 + n_idx}:9000",
                "local_s3_endpoint": f"http://127.0.0.1:{19000 + p_idx * 3 + n_idx}",
            }
            for p_idx in range(2)
            for n_idx in range(1, 4)
        ]
        inv = build_cluster_inventory(
            run_id="rustfs-spot-20261209-040000-invtest123",
            region=REGION,
            zone=ZONE,
            vpc_id="vpc-1",
            vswitch_id="vsw-1",
            security_group_id="sg-1",
            auto_release_time_utc="2026-12-09T06:00:00Z",
            disks_per_node=2,
            candidate={"source_sha": "a" * 40},
            nodes=nodes,
            pools=pools,
            staged_expansion=True,
            expansion_stage=1,
        )
        self.assertEqual(inv["topology"], "3x2+3x2")
        self.assertEqual(inv["pool_count"], 2)
        self.assertEqual(inv["total_data_disks"], 12)
        self.assertEqual(
            inv["rustfs_volumes"],
            "http://p0n{1...3}:9000/mnt/rustfs-spot/disk{1...2} "
            "http://p1n{1...3}:9000/mnt/rustfs-spot/disk{1...2}",
        )
        self.assertEqual([p["stripe_width"] for p in inv["pools"]], [6, 6])

        with InMemoryS3Server() as s3:
            client = SpotS3Client("ak-test", "sk-test")
            self.assertTrue(client.check_health_ready(s3.endpoint))
            client.ensure_bucket(s3.endpoint, "exp-unit")
            batch = stage_dataset("run-unit", 0, count=3)
            res = write_and_verify_stage_batch(client, [s3.endpoint], "exp-unit", batch)
            self.assertEqual((res["written"], res["verified"], res["missing"], res["corrupted"]), (3, 3, 0, 0))
            s3.missing_key = batch[1]["key"]
            missing_check = verify_dataset_integrity(client, [s3.endpoint], "exp-unit", batch)
            self.assertEqual((missing_check["verified"], missing_check["missing"]), (2, 1))

    def test_cleanup_reconciles_partial_journal_across_pools_and_flags_residual_disks(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = MultiPoolCloudFixture()
            run_id = "rustfs-spot-20261209-040000-recovermp1"
            api.vpc = {"VpcId": "vpc-mp1", "VpcName": run_id, "Status": "Available"}
            api.vswitch = {"VSwitchId": "vsw-mp1", "VSwitchName": run_id, "VpcId": "vpc-mp1", "Status": "Available"}
            api.sg = {"SecurityGroupId": "sg-mp1", "SecurityGroupName": run_id, "VpcId": "vpc-mp1"}
            for p_idx in (0, 1):
                for n_idx in range(1, 4):
                    iid = f"i-p{p_idx}n0{n_idx}"
                    api.instances[iid] = {
                        "InstanceId": iid,
                        "InstanceName": f"{run_id}-p{p_idx}n00{n_idx}",
                        "VpcAttributes": {"VpcId": "vpc-mp1"},
                        "Status": "Running",
                        "Tags": {
                            "Tag": [
                                {"TagKey": MANAGED_BY_TAG_KEY, "TagValue": MANAGED_BY_TAG_VALUE},
                                {"TagKey": RUN_ID_TAG_KEY, "TagValue": run_id},
                                {"TagKey": POOL_INDEX_TAG_KEY, "TagValue": str(p_idx)},
                            ]
                        },
                    }
                    did = f"d-p{p_idx}n0{n_idx}d01"
                    api.disks[did] = {
                        "DiskId": did,
                        "DiskName": f"{run_id}-p{p_idx}-data1",
                        "InstanceId": iid,
                        "Type": "data",
                        "Status": "InUse",
                        "Tags": {"Tag": [{"TagKey": RUN_ID_TAG_KEY, "TagValue": run_id}]},
                    }
            journal = Journal(
                Path(tmp),
                {
                    "schema": 1,
                    "run_id": run_id,
                    "identity": IDENTITY,
                    "region": REGION,
                    "zone": ZONE,
                    "topology": "3x2+3x2",
                    "node_count": 6,
                    "disks_per_node": 2,
                    "pool_count": 2,
                    "pools": [
                        {"pool_index": 0, "nodes": 3, "disks_per_node": 2},
                        {"pool_index": 1, "nodes": 3, "disks_per_node": 2},
                    ],
                    "resources": {
                        "vpc": "vpc-mp1",
                        "vswitch": "vsw-mp1",
                        "security_group": "sg-mp1",
                        "instance": "i-p0n01",
                        "instances": ["i-p0n01", "i-p0n02", "i-p0n03"],
                        "pool_instances": {"0": ["i-p0n01", "i-p0n02", "i-p0n03"]},
                    },
                    "creation": {
                        "instance": {"client_token": "tok", "state": "pending", "expected_count": 6},
                        "pools": {
                            "0": {"client_token": "tok0", "state": "identified", "expected_count": 3},
                            "1": {"client_token": "tok1", "state": "pending", "expected_count": 3},
                        },
                    },
                    "cleanup": {},
                },
            )
            life = Lifecycle(api, journal)
            with patch("rustfs_spot.lifecycle.wait_for", side_effect=lambda probe, *_, **__: probe() or probe()), patch(
                "rustfs_spot.lifecycle.time.sleep"
            ):
                verified = life.cleanup()

            self.assertTrue(verified)
            self.assertEqual(len(life.resources["instances"]), 6)
            self.assertEqual(life.state["cleanup_proof"]["residual_instances"], 0)
            self.assertEqual(life.state["cleanup_proof"]["residual_disks"], 0)
            self.assertTrue(life.state["cleanup_proof"]["zero_residual_verified"])
            self.assertEqual(api.instances, {})
            self.assertEqual(api.disks, {})

            # Verify zero_residual fails closed if an orphan disk tagged with run_id remains.
            api.disks["d-orphan99"] = {
                "DiskId": "d-orphan99",
                "DiskName": f"{run_id}-p1-data2",
                "InstanceId": "",
                "Type": "data",
                "Status": "Available",
                "Tags": {"Tag": [{"TagKey": RUN_ID_TAG_KEY, "TagValue": run_id}]},
            }
            with self.assertRaisesRegex(ValueError, "Residual ECS resources remain.*d-orphan99"):
                life.verify_zero_residual()

    def test_staged_expansion_chains_into_follow_on_suite_after_final_stage(self):
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            s3 = stack.enter_context(InMemoryS3Server())
            api = MultiPoolCloudFixture()
            cfg = multipool_config(max_nodes=8)
            args = argparse.Namespace(
                region=[REGION],
                zone=ZONE,
                profile=None,
                testing_repo=root,
                jepsen_repo=root,
                artifact=root / "rustfs.deb",
                candidate_manifest=root / "candidate.json",
                results_dir=root / "results",
                dry_run=False,
                suite="jepsen",
                staged_expansion=True,
                allow_mixed_stripe_width=False,
            )
            fake_proc = Mock()
            fake_proc.poll.return_value = None

            @contextmanager
            def fake_background(_cmd, _log, **_opts):
                yield fake_proc

            dispatched: list[tuple[list[str], Path | None]] = []

            def record_dispatch(self_runner, endpoints, _ssh_nodes, _ak, _sk, inv_path, **_kw):
                dispatched.append((list(endpoints), inv_path))

            stack.enter_context(patch("rustfs_spot.run.LifecycleAPI", return_value=api))
            stack.enter_context(
                patch(
                    "rustfs_spot.run.check_programs",
                    return_value={"session_cli": "ali-instance-cli", "jepsen_runner": "/bin/jepsen.sh"},
                )
            )
            stack.enter_context(
                patch(
                    "rustfs_spot.run.checked_candidate",
                    return_value={"source_sha": "a" * 40, "package_sha256": "b" * 64, "binary_sha256": "c" * 64},
                )
            )
            stack.enter_context(patch("rustfs_spot.run.user_data", return_value="cloud-config"))
            stack.enter_context(
                patch("rustfs_spot.run.approved_quote", return_value=self._build_mock_quote("3x2+3x2"))
            )
            stack.enter_context(patch("rustfs_spot.journal.Path.home", return_value=root))
            stack.enter_context(
                patch("rustfs_spot.lifecycle.wait_for", side_effect=lambda probe, *_, **__: probe() or probe())
            )
            stack.enter_context(patch("rustfs_spot.lifecycle.time.sleep"))
            stack.enter_context(patch("rustfs_spot.deployment.session_profile", return_value={"name": "rustfs-spot"}))
            stack.enter_context(patch("rustfs_spot.deployment.background", side_effect=fake_background))
            stack.enter_context(patch("rustfs_spot.deployment.wait_for", side_effect=lambda probe, *_, **__: probe()))
            stack.enter_context(patch("rustfs_spot.deployment.subprocess.run", return_value=Mock(returncode=0)))
            stack.enter_context(patch("rustfs_spot.deployment.bounded"))
            port_counter = iter(range(34000, 35000))
            port_toggle = {"s3": False}

            def fake_local_port():
                if not port_toggle["s3"]:
                    port_toggle["s3"] = True
                    return next(port_counter)
                port_toggle["s3"] = False
                return s3.port

            stack.enter_context(patch("rustfs_spot.deployment.local_port", side_effect=fake_local_port))
            stack.enter_context(patch.object(DeploymentRunner, "run_command"))
            stack.enter_context(patch.object(DeploymentRunner, "dispatch_suite", record_dispatch))

            code, result = execute_run(cfg, args, parse_topology("3x2+3x2"))

        self.assertEqual(code, 0)
        self.assertEqual(result["pool_expansion"]["status"], "passed")
        self.assertEqual(result["pool_expansion"]["stages_completed"], 2)
        self.assertEqual(len(dispatched), 1)
        self.assertEqual(len(dispatched[0][0]), 6)
        self.assertTrue(result["cleanup_verified"])

    def test_available_disks_passes_page_size_100_for_16_disk_node(self):
        run_id = "rustfs-spot-20261209-103000-disks16node"
        instance_id = "i-p0n01"
        disk_calls: list[dict] = []
        all_disks = [
            {
                "DiskId": "d-sys00",
                "DiskName": f"{run_id}-p0-system",
                "InstanceId": instance_id,
                "Type": "system",
                "Status": "InUse",
                "DeleteWithInstance": True,
                "Tags": {"Tag": [{"TagKey": RUN_ID_TAG_KEY, "TagValue": run_id}]},
            }
        ]
        for idx in range(1, 17):
            all_disks.append(
                {
                    "DiskId": f"d-data{idx:02d}",
                    "DiskName": f"{run_id}-p0-data{idx}",
                    "InstanceId": instance_id,
                    "Device": f"/dev/vd{chr(ord('a') + idx)}",
                    "Type": "data",
                    "Status": "InUse",
                    "DeleteWithInstance": True,
                    "Tags": {"Tag": [{"TagKey": RUN_ID_TAG_KEY, "TagValue": run_id}]},
                }
            )

        class DefaultPageSizeTenAPI:
            profile = "rustfs-spot"

            def query(self, service: str, operation: str, region: str | None = None, **params) -> dict:
                if operation != "DescribeDisks":
                    raise AssertionError(f"Unexpected call: {service} {operation}")
                disk_calls.append(dict(params))
                # Emulate Aliyun ECS default PageSize=10 when PageSize is omitted.
                page_size = int(params.get("PageSize", 10))
                page_num = int(params.get("PageNumber", 1))
                rows = [d for d in all_disks if d.get("InstanceId") == params.get("InstanceId")]
                start = (page_num - 1) * page_size
                return {"Disks": {"Disk": rows[start : start + page_size]}, "TotalCount": len(rows)}

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            journal = Journal(
                root,
                {
                    "schema": 1,
                    "run_id": run_id,
                    "region": REGION,
                    "zone": ZONE,
                    "node_count": 1,
                    "disks_per_node": 16,
                    "pool_count": 1,
                    "pools": [{"pool_index": 0, "nodes": 1, "disks_per_node": 16}],
                    "resources": {"instance": instance_id, "instances": [instance_id]},
                    "creation": {},
                    "cleanup": {},
                },
            )
            life = Lifecycle(DefaultPageSizeTenAPI(), journal)
            runner = DeploymentRunner(
                life,
                argparse.Namespace(region=REGION, zone=ZONE, suite="scanner"),
                Disk("cloud_essd", 20, "PL0"),
                root,
                {},
                {},
                time.monotonic() + 600,
            )
            mapping = runner.available_disks(instance_id, expected_disks=16)

        self.assertIsNotNone(mapping)
        self.assertEqual(len(mapping), 16)
        self.assertEqual(len(disk_calls), 1)
        self.assertEqual(disk_calls[0]["InstanceId"], instance_id)
        self.assertEqual(disk_calls[0]["PageSize"], 100)
        self.assertEqual(len(life.resources["disks"]), 17)

    def test_wait_nodes_ready_retries_on_http_remote_disconnected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            journal = Journal(
                root,
                {
                    "schema": 1,
                    "run_id": "rustfs-spot-20261209-103000-readyretry",
                    "region": REGION,
                    "zone": ZONE,
                    "node_count": 1,
                    "disks_per_node": 4,
                    "resources": {"instance": "i-p0n01", "instances": ["i-p0n01"]},
                    "creation": {},
                    "cleanup": {},
                },
            )
            life = Lifecycle(Mock(), journal)
            runner = DeploymentRunner(
                life,
                argparse.Namespace(region=REGION, zone=ZONE, suite="scanner"),
                Disk("cloud_essd", 20, "PL0"),
                root,
                {},
                {},
                time.monotonic() + 600,
            )

            master = Mock()
            master.poll.return_value = None
            endpoint = "http://127.0.0.1:19901"
            handles = [{"meta": {"name": "p0n1", "local_s3_endpoint": endpoint}, "master": master}]

            attempts = {"count": 0}

            class FakeResponse:
                status = 200

                def __enter__(self):
                    return self

                def __exit__(self, *_exc):
                    return False

            class FlakyOpener:
                def open(self, url: str, timeout: int = 3):
                    attempts["count"] += 1
                    if attempts["count"] == 1:
                        raise http.client.RemoteDisconnected("Remote end closed connection without response")
                    self.last_url = url
                    return FakeResponse()

            flaky = FlakyOpener()

            def stepping_wait(probe, _seconds, description, **_):
                for _ in range(5):
                    val = probe()
                    if val:
                        return val
                raise TimeoutError(description)

            with patch("rustfs_spot.deployment.build_opener", return_value=flaky), patch(
                "rustfs_spot.deployment.wait_for", side_effect=stepping_wait
            ):
                checked = runner._wait_nodes_ready(handles, s3_client=None, health_path="/health/ready")

        self.assertEqual(checked, [endpoint])
        self.assertEqual(attempts["count"], 2)
        self.assertEqual(flaky.last_url, f"{endpoint}/health/ready")

    def test_cleanup_recover_instances_waits_for_delayed_pool1_straggler_when_pool0_already_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = MultiPoolCloudFixture()
            run_id = "rustfs-spot-20261209-103000-p1straggler"
            api.vpc = {"VpcId": "vpc-mp1", "VpcName": run_id, "Status": "Available"}
            api.vswitch = {"VSwitchId": "vsw-mp1", "VSwitchName": run_id, "VpcId": "vpc-mp1", "Status": "Available"}
            api.sg = {"SecurityGroupId": "sg-mp1", "SecurityGroupName": run_id, "VpcId": "vpc-mp1"}

            # Pool 0 has 4 recorded instances already visible on ECS.
            pool0_ids = [f"i-p0n0{idx}" for idx in range(1, 5)]
            for idx, iid in enumerate(pool0_ids, 1):
                api.instances[iid] = {
                    "InstanceId": iid,
                    "InstanceName": f"{run_id}-p0n00{idx}",
                    "VpcAttributes": {"VpcId": "vpc-mp1"},
                    "Status": "Running",
                    "Tags": {
                        "Tag": [
                            {"TagKey": MANAGED_BY_TAG_KEY, "TagValue": MANAGED_BY_TAG_VALUE},
                            {"TagKey": RUN_ID_TAG_KEY, "TagValue": run_id},
                            {"TagKey": POOL_INDEX_TAG_KEY, "TagValue": "0"},
                        ]
                    },
                }
                did = f"d-p0n0{idx}d01"
                api.disks[did] = {
                    "DiskId": did,
                    "DiskName": f"{run_id}-p0-data1",
                    "InstanceId": iid,
                    "Type": "data",
                    "Status": "InUse",
                    "Tags": {"Tag": [{"TagKey": RUN_ID_TAG_KEY, "TagValue": run_id}]},
                }

            # Pool 1 launch failed partially/transiently: 1 straggler appears only on the 3rd DescribeInstances poll.
            straggler_id = "i-p1n01"
            straggler_row = {
                "InstanceId": straggler_id,
                "InstanceName": f"{run_id}-p1n001",
                "VpcAttributes": {"VpcId": "vpc-mp1"},
                "Status": "Running",
                "Tags": {
                    "Tag": [
                        {"TagKey": MANAGED_BY_TAG_KEY, "TagValue": MANAGED_BY_TAG_VALUE},
                        {"TagKey": RUN_ID_TAG_KEY, "TagValue": run_id},
                        {"TagKey": POOL_INDEX_TAG_KEY, "TagValue": "1"},
                    ]
                },
            }
            straggler_disk = {
                "DiskId": "d-p1n01d01",
                "DiskName": f"{run_id}-p1-data1",
                "InstanceId": straggler_id,
                "Type": "data",
                "Status": "InUse",
                "Tags": {"Tag": [{"TagKey": RUN_ID_TAG_KEY, "TagValue": run_id}]},
            }
            orig_query = api.query
            describe_polls = {"count": 0}

            def delayed_query(service: str, operation: str, region: str | None = None, **params) -> dict:
                if operation == "DescribeInstances" and "InstanceIds" not in params:
                    describe_polls["count"] += 1
                    if describe_polls["count"] == 3 and straggler_id not in api.instances:
                        api.instances[straggler_id] = straggler_row
                        api.disks[straggler_disk["DiskId"]] = straggler_disk
                return orig_query(service, operation, region, **params)

            api.query = delayed_query  # type: ignore[method-assign]

            journal = Journal(
                Path(tmp),
                {
                    "schema": 1,
                    "run_id": run_id,
                    "identity": IDENTITY,
                    "region": REGION,
                    "zone": ZONE,
                    "topology": "4x4+4x4",
                    "node_count": 8,
                    "disks_per_node": 4,
                    "pool_count": 2,
                    "pools": [
                        {"pool_index": 0, "nodes": 4, "disks_per_node": 4},
                        {"pool_index": 1, "nodes": 4, "disks_per_node": 4},
                    ],
                    "resources": {
                        "vpc": "vpc-mp1",
                        "vswitch": "vsw-mp1",
                        "security_group": "sg-mp1",
                        "instance": pool0_ids[0],
                        "instances": list(pool0_ids),
                        "pool_instances": {"0": list(pool0_ids)},
                    },
                    "creation": {
                        "instance": {"client_token": "tok", "state": "pending", "expected_count": 8},
                        "pools": {
                            "0": {"client_token": "tok0", "state": "identified", "expected_count": 4},
                            "1": {"client_token": "tok1", "state": "pending", "expected_count": 4},
                        },
                    },
                    "cleanup": {},
                },
            )
            life = Lifecycle(api, journal)
            wait_descriptions: list[str] = []

            def stepping_wait(probe, _seconds, description, **_):
                wait_descriptions.append(description)
                for _ in range(4):
                    val = probe()
                    if val:
                        return val
                raise TimeoutError(description)

            with patch("rustfs_spot.lifecycle.wait_for", side_effect=stepping_wait), patch(
                "rustfs_spot.lifecycle.time.sleep"
            ):
                verified = life.cleanup()

            self.assertTrue(verified)
            self.assertIn("recovery of uncertain instance creation", wait_descriptions)
            self.assertIn(straggler_id, life.resources["instances"])
            self.assertEqual(len(life.resources["instances"]), 5)
            self.assertEqual(life.state["cleanup"]["reconcile_instance"]["status"], "verified")
            self.assertEqual(life.state["cleanup_proof"]["residual_instances"], 0)
            self.assertEqual(life.state["cleanup_proof"]["residual_disks"], 0)
            self.assertTrue(life.state["cleanup_proof"]["zero_residual_verified"])
            self.assertEqual(api.instances, {})
            self.assertEqual(api.disks, {})
            self.assertIsNone(api.sg)
            self.assertIsNone(api.vswitch)
            self.assertIsNone(api.vpc)


if __name__ == "__main__":
    unittest.main()
