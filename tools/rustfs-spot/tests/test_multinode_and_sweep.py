from __future__ import annotations

import argparse
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import fcntl
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from rustfs_spot.aliyun import CloudError
from rustfs_spot.cli import main, parser
from rustfs_spot.config import Budget, Disk, Limits, Search
from rustfs_spot.deployment import (
    DeploymentRunner,
    build_cluster_inventory,
    build_remote_crash_consistency_command,
    build_rustfs_volumes,
    build_suite_command,
)
from rustfs_spot.journal import Journal, active_locked_run_ids, write_json
from rustfs_spot.lifecycle import MANAGED_BY_TAG_KEY, MANAGED_BY_TAG_VALUE, RUN_ID_TAG_KEY, Lifecycle
from rustfs_spot.plan import Deployment
from rustfs_spot.run import approved_quote, execute_run, instance_parameters, validate_run_topology
from rustfs_spot.run_config import SUPPORTED_SUITES, RunSettings, check_programs
from rustfs_spot.sweep import execute_sweep
from rustfs_spot.topology import parse_topology


REGION = "cn-hongkong"
ZONE = "cn-hongkong-b"
ACCOUNT = "123456789"
IDENTITY = {"account": ACCOUNT, "arn": f"acs:ram::{ACCOUNT}:user/test-operator"}


class MultiNodeCloudFixture:
    profile = "rustfs-spot"

    def __init__(self):
        self.calls: list[tuple[str, str, str | None, dict]] = []
        self.vpc: dict | None = None
        self.vswitch: dict | None = None
        self.sg: dict | None = None
        self.sg_rules: list[dict] = []
        self.instances: dict[str, dict] = {}
        self.disks: dict[str, dict] = {}
        self.session = {REGION: True}
        self._next_disk = 1

    def query(self, service: str, operation: str, region: str | None = None, **params) -> dict:
        self.calls.append((service, operation, region, params))
        if operation == "GetCallerIdentity":
            return {"IdentityType": "RAMUser", "AccountId": ACCOUNT, "Arn": IDENTITY["arn"]}
        if operation == "DescribeImages":
            return {"Images": {"Image": [{"ImageId": "image-1", "Platform": "Ubuntu"}]}}
        if operation == "DescribeCloudAssistantSettings":
            return {"SessionManagerConfig": {"SessionManagerEnabled": self.session.get(region, True)}}
        if operation == "CreateVpc":
            self.vpc = {"VpcId": "vpc-multi1", "VpcName": params["VpcName"], "Status": "Available"}
            return {"VpcId": "vpc-multi1"}
        if operation == "DescribeVpcs":
            return {"Vpcs": {"Vpc": [self.vpc] if self.vpc else []}}
        if operation == "DeleteVpc":
            self.vpc = None
            return {"RequestId": "del-vpc"}
        if operation == "CreateVSwitch":
            self.vswitch = {
                "VSwitchId": "vsw-multi1",
                "VSwitchName": params["VSwitchName"],
                "VpcId": params["VpcId"],
                "Status": "Available",
            }
            return {"VSwitchId": "vsw-multi1"}
        if operation == "DescribeVSwitches":
            return {"VSwitches": {"VSwitch": [self.vswitch] if self.vswitch else []}}
        if operation == "DeleteVSwitch":
            self.vswitch = None
            return {"RequestId": "del-vsw"}
        if operation == "CreateSecurityGroup":
            self.sg = {
                "SecurityGroupId": "sg-multi1",
                "SecurityGroupName": params["SecurityGroupName"],
                "VpcId": params["VpcId"],
            }
            return {"SecurityGroupId": "sg-multi1"}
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
            ids: list[str] = []
            data_disk_keys = sorted(
                k for k in params if k.startswith("DataDisk.") and k.endswith(".DiskName")
            )
            for idx in range(1, amount + 1):
                iid = f"i-node{idx:02d}"
                ids.append(iid)
                self.instances[iid] = {
                    "InstanceId": iid,
                    "InstanceName": f"{params['InstanceName']}{idx:03d}" if amount > 1 else params["InstanceName"],
                    "VpcAttributes": {
                        "VpcId": self.vpc["VpcId"] if self.vpc else "vpc-multi1",
                        "PrivateIpAddress": {"IpAddress": [f"172.30.0.{10 + idx}"]},
                    },
                    "Status": "Running",
                    "AutoReleaseTime": params["AutoReleaseTime"],
                    "Tags": {
                        "Tag": [
                            {"TagKey": MANAGED_BY_TAG_KEY, "TagValue": MANAGED_BY_TAG_VALUE},
                            {"TagKey": RUN_ID_TAG_KEY, "TagValue": run_id},
                        ]
                    },
                }
                sys_disk_id = f"d-sys{idx:02d}"
                self.disks[sys_disk_id] = {
                    "DiskId": sys_disk_id,
                    "DiskName": params["SystemDisk.DiskName"],
                    "InstanceId": iid,
                    "Type": "system",
                    "Status": "InUse",
                    "DeleteWithInstance": True,
                    "Tags": {"Tag": [{"TagKey": RUN_ID_TAG_KEY, "TagValue": run_id}]},
                }
                for d_idx, key in enumerate(data_disk_keys, 1):
                    did = f"d-n{idx:02d}d{d_idx:02d}"
                    self.disks[did] = {
                        "DiskId": did,
                        "DiskName": params[key],
                        "InstanceId": iid,
                        "Device": f"/dev/vd{chr(ord('a') + d_idx)}",
                        "Type": "data",
                        "Status": "InUse",
                        "DeleteWithInstance": True,
                        "Tags": {"Tag": [{"TagKey": RUN_ID_TAG_KEY, "TagValue": run_id}]},
                    }
            return {"InstanceIdSets": {"InstanceIdSet": ids}}
        if operation == "DescribeInstances":
            rows = list(self.instances.values())
            if "InstanceIds" in params:
                wanted = set(json.loads(params["InstanceIds"]))
                rows = [r for r in rows if r["InstanceId"] in wanted]
            return {"Instances": {"Instance": rows}}
        if operation == "DeleteInstances":
            ids = [v for k, v in params.items() if k.startswith("InstanceId.")]
            for iid in ids:
                self.instances.pop(iid, None)
                for did, disk in list(self.disks.items()):
                    if disk.get("InstanceId") == iid:
                        if did.endswith("d01"):
                            # Leave one detached disk per node to prove release_disks cleans it.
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
                wanted = set(json.loads(params["DiskIds"]))
                rows = [d for d in rows if d.get("DiskId") in wanted]
            elif "DiskName" in params:
                rows = [d for d in rows if d.get("DiskName") == params["DiskName"]]
            return {"Disks": {"Disk": rows}}
        if operation == "DeleteDisk":
            self.disks.pop(params["DiskId"], None)
            return {"RequestId": "del-disk"}
        raise AssertionError(f"Unexpected cloud call: {service} {operation} {params}")

    def dry_run(self, service: str, operation: str, region: str, parameters: dict) -> dict:
        self.calls.append((service, operation, region, {**parameters, "DryRun": "true"}))
        return {"code": "DryRunOperation", "request_id": "dry-multi-1"}


def multi_config(max_nodes: int = 8) -> dict:
    return {
        "cloud": {
            "profile": "rustfs-spot",
            "regions": [REGION],
            "spot": {
                "duration_hours": 0,
                "bid_strategy": "SpotWithPriceLimit",
                "price_limit_per_type": {"ecs.c7.large": "0.16"},
            },
        },
        "deployment": {
            "architecture": "x86_64",
            "instance_types": ["ecs.c7.large"],
            "image_name": "ubuntu_*",
            "system_disk": {"category": "cloud_essd", "size_gib": 40, "performance_level": "PL0"},
            "data_disks": {"category": "cloud_essd", "size_gib": 20, "performance_level": "PL0"},
        },
        "budget": {
            "currency": "CNY",
            "max_estimated_hourly_cost": "4.00",
            "max_estimated_run_cost": "4.00",
            "max_lifetime_minutes": 60,
        },
        "limits": {
            "max_nodes": max_nodes,
            "max_disks_per_node": 16,
        },
        "run": {
            "manage_cloud_assistant": False,
        },
    }


class MultiNodeSpotTests(unittest.TestCase):
    def test_validate_supported_single_pool_topologies(self):
        limits = Limits(max_nodes=8, max_disks_per_node=8)
        for expr, expected in (
            ("1x4", (1, 4)),
            ("3x2", (3, 2)),
            ("4x2", (4, 2)),
            ("3x4", (3, 4)),
            ("4x4", (4, 4)),
        ):
            with self.subTest(expr=expr):
                self.assertEqual(validate_run_topology(parse_topology(expr), limits), expected)

        with self.assertRaisesRegex(ValueError, "exceeds the configured limit"):
            validate_run_topology(parse_topology("12x4"), Limits(max_nodes=8))
        self.assertEqual(validate_run_topology(parse_topology("2x4+2x4"), Limits(max_nodes=8)), (4, 4))
        with self.assertRaisesRegex(ValueError, "Mixed erasure stripe widths"):
            validate_run_topology(parse_topology("2x4+1x4"), Limits(max_nodes=8))
        with self.assertRaisesRegex(ValueError, "single-cluster topology"):
            validate_run_topology(parse_topology("2*4x4"), Limits(max_nodes=16))
        with self.assertRaisesRegex(ValueError, "up to 16 data disks"):
            validate_run_topology(parse_topology("4x24"), Limits(max_nodes=8))

    def test_multi_node_instance_parameters_include_amount_autorelease_and_tags(self):
        with tempfile.TemporaryDirectory() as tmp:
            from rustfs_spot.journal import Journal

            journal = Journal(
                Path(tmp),
                {
                    "schema": 1,
                    "run_id": "rustfs-spot-20261208-140000-abcdef1234",
                    "region": REGION,
                    "zone": ZONE,
                    "node_count": 4,
                    "disks_per_node": 2,
                    "resources": {},
                    "creation": {},
                    "cleanup": {},
                },
            )
            life = Lifecycle(Mock(), journal)
            settings = argparse.Namespace(zone=ZONE, bid=Decimal("0.16"))
            search = Search("rustfs-spot", (REGION,), ("ecs.c7.large",), "x86_64", "SpotWithPriceLimit", 0)
            deployment = Deployment(
                Disk("cloud_essd", 40, "PL0"),
                Disk("cloud_essd", 20, "PL0"),
                None,
                {REGION: "image-1"},
            )
            quote = {"quote": {"pools": [{"image_id": "image-1", "instance_type": "ecs.c7.large"}]}}
            params = instance_parameters(
                life,
                settings,
                search,
                deployment,
                quote,
                {"VSwitchId": "vsw-1", "SecurityGroupId": "sg-1"},
                "2026-12-08T16:00:00Z",
                "cloud-init-b64",
            )
            self.assertEqual(params["Amount"], 4)
            self.assertEqual(params["MinAmount"], 4)
            self.assertEqual(params["UniqueSuffix"], "true")
            self.assertEqual(params["AutoReleaseTime"], "2026-12-08T16:00:00Z")
            self.assertEqual(params["Tag.1.Key"], MANAGED_BY_TAG_KEY)
            self.assertEqual(params["Tag.1.Value"], MANAGED_BY_TAG_VALUE)
            self.assertEqual(params["Tag.2.Key"], RUN_ID_TAG_KEY)
            self.assertEqual(params["Tag.2.Value"], life.run_id)
            self.assertIn("DataDisk.1.DiskName", params)
            self.assertIn("DataDisk.2.DiskName", params)
            self.assertNotIn("DataDisk.3.DiskName", params)
            self.assertEqual(params["DataDisk.1.DeleteWithInstance"], "true")
            self.assertEqual(params["DataDisk.2.DeleteWithInstance"], "true")
            self.assertEqual(
                life.disk_names(2),
                [
                    f"{life.run_id}-n02-system",
                    f"{life.run_id}-n02-data1",
                    f"{life.run_id}-n02-data2",
                ],
            )

    def test_multi_node_budget_scales_by_node_count(self):
        settings = argparse.Namespace(
            zone=ZONE,
            region=REGION,
            public_window=0,
            bid=Decimal("0.15"),
            budget=Budget("CNY", Decimal("0.50"), Decimal("0.50"), 60),
        )
        quote = {
            "zone": ZONE,
            "currency": "CNY",
            "budget_status": "within_limits",
            "pools": [
                {
                    "vcpus": 2,
                    "nodes_per_cluster": 4,
                    "per_node_hourly_cost": Decimal("0.20"),
                    "per_node_hourly_breakdown": {
                        "instanceType": Decimal("0.10"),
                        "systemDisk": Decimal("0.04"),
                        "dataDisk": Decimal("0.06"),
                    },
                }
            ],
        }
        with patch("rustfs_spot.run.inventory", return_value=([], [])), patch(
            "rustfs_spot.run.zone_plans", return_value=[quote]
        ):
            with self.assertRaisesRegex(ValueError, "exceed the configured budgets"):
                approved_quote(Mock(), settings, None, None, parse_topology("4x2"))
            settings.budget = Budget("CNY", Decimal("1.50"), Decimal("1.50"), 60)
            approved = approved_quote(Mock(), settings, None, None, parse_topology("4x2"))
        self.assertEqual(approved["node_count"], 4)
        self.assertGreater(approved["hourly_envelope"], Decimal("1.00"))

    def test_multi_node_run_provisions_4x4_and_verifies_zero_residual_cleanup(self):
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            api = MultiNodeCloudFixture()
            cfg = multi_config(max_nodes=8)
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
            )

            def fake_runner(life, *_):
                mock_r = Mock()

                def run():
                    self.assertEqual(len(life.resources["instances"]), 4)
                    life.state["test"] = "passed"
                    life.journal.save()

                mock_r.run.side_effect = run
                return mock_r

            stack.enter_context(patch("rustfs_spot.run.DeploymentRunner", side_effect=fake_runner))
            stack.enter_context(patch("rustfs_spot.run.LifecycleAPI", return_value=api))
            stack.enter_context(patch("rustfs_spot.run.check_programs", return_value={"jepsen_runner": "/bin/j.sh"}))
            stack.enter_context(patch("rustfs_spot.run.checked_candidate", return_value={"source_sha": "a" * 40}))
            stack.enter_context(patch("rustfs_spot.run.user_data", return_value="cloud-config"))
            stack.enter_context(
                patch(
                    "rustfs_spot.run.approved_quote",
                    return_value={
                        "quote": {
                            "zone": ZONE,
                            "pools": [{"image_id": "image-1", "instance_type": "ecs.c7.large", "nodes_per_cluster": 4}],
                        }
                    },
                )
            )
            stack.enter_context(patch("rustfs_spot.journal.Path.home", return_value=root))
            stack.enter_context(patch("rustfs_spot.lifecycle.wait_for", side_effect=lambda probe, *_, **__: probe() or probe()))
            stack.enter_context(patch("rustfs_spot.lifecycle.time.sleep"))

            code, result = execute_run(cfg, args, parse_topology("4x4"))

        self.assertEqual(code, 0)
        self.assertEqual(result["topology"], "4x4")
        self.assertEqual(result["node_count"], 4)
        self.assertEqual(result["disks_per_node"], 4)
        self.assertEqual(len(result["resources"]["instances"]), 4)
        self.assertTrue(result["cleanup_verified"])
        self.assertEqual(result["cleanup_proof"]["residual_instances"], 0)
        self.assertTrue(result["cleanup_proof"]["zero_residual_verified"])
        # Verify strictly intra-SG peer rules (no 0.0.0.0/0 CIDR allowed).
        self.assertEqual(len(api.sg_rules), 2)
        self.assertTrue(all(rule.get("SourceGroupId") == "sg-multi1" for rule in api.sg_rules))
        self.assertTrue(all("SourceCidrIp" not in rule for rule in api.sg_rules))
        # Verify zero residual resources in mock cloud.
        self.assertEqual(api.instances, {})
        self.assertEqual(api.disks, {})
        self.assertIsNone(api.sg)
        self.assertIsNone(api.vswitch)
        self.assertIsNone(api.vpc)

    def test_cluster_inventory_manifest_format_for_jepsen_and_soak(self):
        nodes = [
            {
                "index": idx,
                "name": f"node-{idx}",
                "instance_id": f"i-n{idx}",
                "private_ip": f"172.30.0.{10 + idx}",
                "s3_endpoint": f"http://172.30.0.{10 + idx}:9000",
                "local_ssh_port": 22000 + idx,
                "local_s3_port": 19000 + idx,
                "local_s3_endpoint": f"http://127.0.0.1:{19000 + idx}",
                "disks": [f"d-{idx}a:/dev/vdb", f"d-{idx}b:/dev/vdc"],
                "disk_names": [f"run-n0{idx}-system", f"run-n0{idx}-data1", f"run-n0{idx}-data2"],
            }
            for idx in range(1, 4)
        ]
        inv = build_cluster_inventory(
            run_id="rustfs-spot-20261208-140000-1234567890",
            region=REGION,
            zone=ZONE,
            vpc_id="vpc-1",
            vswitch_id="vsw-1",
            security_group_id="sg-1",
            auto_release_time_utc="2026-12-08T16:00:00Z",
            disks_per_node=2,
            candidate={"source_sha": "a" * 40, "package_sha256": "b" * 64},
            nodes=nodes,
            ssh_key_path="/tmp/private/ssh-key",
        )
        self.assertEqual(inv["schema_version"], 1)
        self.assertEqual(inv["topology"], "3x2")
        self.assertEqual(inv["node_count"], 3)
        self.assertEqual(inv["disks_per_node"], 2)
        self.assertEqual(len(inv["endpoints"]), 3)
        self.assertEqual(len(inv["local_endpoints"]), 3)
        self.assertEqual(
            inv["rustfs_volumes"],
            "http://172.30.0.11:9000/mnt/rustfs-spot/disk{1...2} "
            "http://172.30.0.12:9000/mnt/rustfs-spot/disk{1...2} "
            "http://172.30.0.13:9000/mnt/rustfs-spot/disk{1...2}",
        )
        self.assertEqual(build_rustfs_volumes([nodes[0]], 4), "/mnt/rustfs-spot/disk{1...4}")

    def test_cluster_inventory_accepts_an_upgrade_plan_without_a_deployment_candidate(self):
        inventory = build_cluster_inventory(
            run_id="upgrade",
            region=REGION,
            zone=ZONE,
            vpc_id=None,
            vswitch_id=None,
            security_group_id=None,
            auto_release_time_utc=None,
            disks_per_node=4,
            candidate=None,
            nodes=[
                {
                    "name": "node-1",
                    "instance_id": "i-upgrade",
                    "s3_endpoint": "http://172.30.0.11:9000",
                }
            ],
        )

        self.assertEqual(inventory["candidate"], {})
        self.assertEqual(inventory["topology"], "1x4")

    def test_create_instances_waits_for_full_expected_count_on_partial_discovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            journal = Journal(
                Path(tmp),
                {
                    "schema": 1,
                    "run_id": "rustfs-spot-20261208-140000-partial123",
                    "region": REGION,
                    "zone": ZONE,
                    "node_count": 4,
                    "disks_per_node": 2,
                    "resources": {"vpc": "vpc-1"},
                    "creation": {},
                    "cleanup": {},
                },
            )
            api = Mock()
            api.query.side_effect = CloudError("RunInstances", "CLITimeout")
            life = Lifecycle(api, journal)

            discover_waves = [
                ["i-n01"],
                ["i-n01", "i-n02"],
                ["i-n01", "i-n02", "i-n03", "i-n04"],
            ]
            poll_count = 0

            def fake_discover():
                nonlocal poll_count
                idx = min(poll_count, len(discover_waves) - 1)
                poll_count += 1
                return list(discover_waves[idx])

            def stepping_wait(probe, _seconds, description, **_):
                for _ in range(5):
                    val = probe()
                    if val:
                        return val
                raise TimeoutError(description)

            with patch.object(life, "discover_instances", side_effect=fake_discover), patch(
                "rustfs_spot.lifecycle.wait_for", side_effect=stepping_wait
            ):
                ids = life.create_instances({"Amount": 4}, expected_count=4)

            self.assertEqual(ids, ["i-n01", "i-n02", "i-n03", "i-n04"])
            self.assertEqual(poll_count, 3)
            self.assertEqual(life.resources["instances"], ["i-n01", "i-n02", "i-n03", "i-n04"])

    def test_cleanup_reconciles_all_ecs_nodes_when_local_journal_has_partial_subset(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = MultiNodeCloudFixture()
            run_id = "rustfs-spot-20261208-140000-partial456"
            api.vpc = {"VpcId": "vpc-multi1", "VpcName": run_id, "Status": "Available"}
            api.vswitch = {"VSwitchId": "vsw-multi1", "VSwitchName": run_id, "VpcId": "vpc-multi1", "Status": "Available"}
            api.sg = {"SecurityGroupId": "sg-multi1", "SecurityGroupName": run_id, "VpcId": "vpc-multi1"}
            # Simulate 4 instances actually created on ECS while only 1 was recorded in local journal!
            for idx in range(1, 5):
                iid = f"i-node0{idx}"
                api.instances[iid] = {
                    "InstanceId": iid,
                    "InstanceName": f"{run_id}{idx:03d}",
                    "VpcAttributes": {"VpcId": "vpc-multi1"},
                    "Status": "Running",
                    "Tags": {
                        "Tag": [
                            {"TagKey": MANAGED_BY_TAG_KEY, "TagValue": MANAGED_BY_TAG_VALUE},
                            {"TagKey": RUN_ID_TAG_KEY, "TagValue": run_id},
                        ]
                    },
                }
                did = f"d-n0{idx}d01"
                api.disks[did] = {
                    "DiskId": did,
                    "DiskName": f"{run_id}-data1",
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
                    "node_count": 4,
                    "disks_per_node": 2,
                    "resources": {
                        "vpc": "vpc-multi1",
                        "vswitch": "vsw-multi1",
                        "security_group": "sg-multi1",
                        "instance": "i-node01",
                        "instances": ["i-node01"],
                    },
                    "creation": {"instance": {"client_token": "tok", "state": "pending", "expected_count": 4}},
                    "cleanup": {},
                },
            )
            life = Lifecycle(api, journal)
            with patch("rustfs_spot.lifecycle.wait_for", side_effect=lambda probe, *_, **__: probe() or probe()), patch(
                "rustfs_spot.lifecycle.time.sleep"
            ):
                verified = life.cleanup()

            self.assertTrue(verified)
            self.assertEqual(sorted(life.resources["instances"]), ["i-node01", "i-node02", "i-node03", "i-node04"])
            self.assertEqual(life.state["cleanup"]["reconcile_instance"]["status"], "verified")
            self.assertEqual(life.state["cleanup_proof"]["residual_instances"], 0)
            self.assertEqual(api.instances, {})
            self.assertEqual(api.disks, {})
            self.assertIsNone(api.sg)
            self.assertIsNone(api.vswitch)
            self.assertIsNone(api.vpc)


class SuiteDispatchTests(unittest.TestCase):
    def test_cli_accepts_all_certification_suites(self):
        p = parser()
        for suite in SUPPORTED_SUITES:
            with self.subTest(suite=suite):
                args = p.parse_args(["run", "-t", "3x2", "--suite", suite, "--dry-run"])
                self.assertEqual(args.suite, suite)
        with self.assertRaises(SystemExit):
            p.parse_args(["run", "-t", "3x2", "--suite", "invalid-suite"])

    def test_check_programs_and_suite_commands_for_new_suites(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gate_dir = root / "scripts/release_gate"
            gate_dir.mkdir(parents=True)
            for name in (
                "cert_gate.py",
                "soak_runner.py",
                "crash_consistency_runner.py",
                "ecosystem_cert_runner.py",
            ):
                (gate_dir / name).write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            jepsen_dir = root / "Jepsen/scripts"
            jepsen_dir.mkdir(parents=True)
            (jepsen_dir / "run-spot-jepsen.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")

            for suite in ("jepsen", "soak", "crash-consistency", "ecosystem", "release-cert"):
                with self.subTest(suite=suite):
                    settings = RunSettings(
                        region=REGION,
                        zone=ZONE,
                        budget=Budget("CNY", Decimal("1"), Decimal("1"), 60),
                        bid=Decimal("0.16"),
                        cleanup_minutes=15,
                        assistant_regions=(REGION,),
                        manage_assistant=False,
                        bootstrap="ssh-upload",
                        download_seconds=190,
                        suite=suite,
                        s3chaos="s3chaos",
                        aws="aws",
                        rc="rc",
                        session_cli="ali-instance-cli",
                        testing_repo=root,
                        manifest=root / "candidate.json",
                        artifact=root / "rustfs.deb",
                        results=root / "results",
                        jepsen_repo=root / "Jepsen",
                        python_bin="python3",
                        soak_duration_hours=0.5,
                        cert_profile="custom",
                    )
                    with patch("rustfs_spot.run_config.shutil.which", side_effect=lambda x: f"/usr/bin/{x}"), patch(
                        "rustfs_spot.run_config.session_profile", return_value={"name": "rustfs-spot"}
                    ):
                        preflight = check_programs(settings, "rustfs-spot")
                    cmd = build_suite_command(
                        suite,
                        settings=settings,
                        preflight=preflight,
                        logs=root / "logs",
                        candidate_manifest_path=root / "logs/deployed-candidate.json",
                        endpoints=["http://127.0.0.1:19001", "http://127.0.0.1:19002"],
                        ssh_nodes=["127.0.0.1:22001", "127.0.0.1:22002"],
                        inventory_path=root / "logs/cluster-inventory.json",
                        ssh_key_path=root / "private/ssh-key",
                        ssh=["ssh", "-p", "22001", "spotrun@127.0.0.1"],
                    )
                    self.assertTrue(len(cmd) >= 4)
                    if suite == "jepsen":
                        self.assertIn("--inventory", cmd)
                        self.assertTrue(cmd[1].endswith("run-spot-jepsen.sh"))
                    elif suite == "soak":
                        self.assertIn("--endpoints", cmd)
                        self.assertIn("http://127.0.0.1:19001,http://127.0.0.1:19002", cmd)
                        self.assertIn("127.0.0.1:22001,127.0.0.1:22002", cmd)
                    elif suite == "crash-consistency":
                        self.assertEqual(cmd[0], "ssh")
                        self.assertIn("crash_consistency_runner.py", cmd[-1])
                        self.assertIn("http://127.0.0.1:9000", cmd[-1])
                    elif suite == "ecosystem":
                        self.assertTrue(cmd[1].endswith("ecosystem_cert_runner.py"))
                    elif suite == "release-cert":
                        self.assertTrue(cmd[1].endswith("cert_gate.py"))
                        self.assertIn("--require-provenance", cmd)
                        self.assertIn("--profile", cmd)
                        self.assertEqual(cmd[cmd.index("--profile") + 1], "custom")
                        self.assertIn("--require-gate", cmd)
                        self.assertEqual(
                            cmd[cmd.index("--require-gate") + 1],
                            "gate_2_crash_fault,gate_4_protocol_ecosystem,gate_6_soak_72h",
                        )

    def test_soak_rejects_raw_vpc_ips_and_crash_requires_ssh(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings = argparse.Namespace(
                testing_repo=root, python_bin="python3", soak_duration_hours=0.25, cert_profile="custom"
            )
            with self.assertRaisesRegex(ValueError, "loopback Session Manager forwards"):
                build_suite_command(
                    "soak",
                    settings=settings,
                    preflight={},
                    logs=root,
                    candidate_manifest_path=root / "deployed-candidate.json",
                    endpoints=["http://127.0.0.1:19001"],
                    ssh_nodes=["172.30.0.11"],
                )
            with self.assertRaisesRegex(ValueError, "local loopback SSH forwards"):
                build_suite_command(
                    "soak",
                    settings=settings,
                    preflight={},
                    logs=root,
                    candidate_manifest_path=root / "deployed-candidate.json",
                    endpoints=["http://172.30.0.11:9000"],
                    ssh_nodes=["127.0.0.1:22001"],
                )
            with self.assertRaisesRegex(ValueError, "SSH command handle"):
                build_suite_command(
                    "crash-consistency",
                    settings=settings,
                    preflight={},
                    logs=root,
                    candidate_manifest_path=root / "deployed-candidate.json",
                    endpoints=["http://127.0.0.1:19001"],
                    ssh_nodes=["127.0.0.1:22001"],
                )

    def test_dispatch_release_cert_stages_soak_provenance_and_runs_remote_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs = root / "logs"
            private = root / "private"
            logs.mkdir()
            private.mkdir()
            candidate = {"version": "1.0.0-rc.1", "source_sha": "a" * 40, "package_sha256": "b" * 64}
            write_json(logs / "deployed-candidate.json", candidate)
            inv = private / "cluster-inventory.json"
            write_json(inv, {"topology": "3x2"})

            life = Mock(resources={"instances": ["i-1", "i-2", "i-3"]}, state={})
            life.journal.directory = logs
            settings = argparse.Namespace(
                suite="release-cert",
                testing_repo=root,
                python_bin="python3",
                soak_duration_hours=0.25,
                cert_profile="custom",
            )
            runner = DeploymentRunner(life, settings, None, private, candidate, {}, 1e18)
            invoked_cmds: list[tuple[list[str], str]] = []

            def record_cmd(cmd, logfile, _seconds, **_extra):
                invoked_cmds.append((list(cmd), logfile))

            with patch.object(runner, "run_command", side_effect=record_cmd):
                runner.dispatch_suite(
                    ["http://127.0.0.1:19001", "http://127.0.0.1:19002"],
                    ["127.0.0.1:22001", "127.0.0.1:22002"],
                    "ak",
                    "sk",
                    inv,
                    ssh=["ssh", "-p", "22001", "spotrun@127.0.0.1"],
                    scp=["scp", "-P", "22001"],
                )

            # Soak sidecar provenance file must exist beside soak-verdict.json.
            soak_sidecar = json.loads((logs / "soak/deployed-candidate.json").read_text(encoding="utf-8"))
            self.assertEqual(soak_sidecar["source_sha"], "a" * 40)

            # Crash consistency ran remotely via SSH, NOT locally.
            crash_cmds = [cmd for cmd, log in invoked_cmds if log == "crash-consistency.log"]
            self.assertEqual(len(crash_cmds), 1)
            self.assertEqual(crash_cmds[0][0], "ssh")
            self.assertIn("crash_consistency_runner.py", crash_cmds[0][-1])

            # Soak received loopback SSH forward endpoints and loopback SSH port targets.
            soak_cmds = [cmd for cmd, log in invoked_cmds if log == "soak.log"]
            self.assertEqual(len(soak_cmds), 1)
            self.assertIn("http://127.0.0.1:19001,http://127.0.0.1:19002", soak_cmds[0])
            self.assertIn("127.0.0.1:22001,127.0.0.1:22002", soak_cmds[0])

            # cert_gate invoked with --profile custom, exact executed gates, and --require-provenance.
            cert_cmds = [cmd for cmd, log in invoked_cmds if log == "release-cert.log"]
            self.assertEqual(len(cert_cmds), 1)
            self.assertIn("--require-provenance", cert_cmds[0])
            self.assertEqual(cert_cmds[0][cert_cmds[0].index("--profile") + 1], "custom")
            self.assertEqual(
                cert_cmds[0][cert_cmds[0].index("--require-gate") + 1],
                "gate_2_crash_fault,gate_4_protocol_ecosystem,gate_6_soak_72h",
            )


class SweepFixtureAPI:
    def __init__(self, *, fail_delete_instance: bool = False):
        self.calls: list[tuple[str, str, str | None, dict]] = []
        self.fail_delete_instance = fail_delete_instance
        self.instances: dict[str, list[dict]] = {}
        self.disks: dict[str, list[dict]] = {}
        self.sgs: dict[str, list[dict]] = {}
        self.vswitches: dict[str, list[dict]] = {}
        self.vpcs: dict[str, list[dict]] = {}
        self.disk_poll_transitions: dict[str, list[str]] = {}

    def _paginate(self, rows: list[dict], params: dict) -> tuple[list[dict], int]:
        page_num = int(params.get("PageNumber", 1))
        page_size = int(params.get("PageSize", 100))
        start = (page_num - 1) * page_size
        return rows[start : start + page_size], len(rows)

    def query(self, service: str, operation: str, region: str | None = None, **params) -> dict:
        self.calls.append((service, operation, region, params))
        if operation == "GetCallerIdentity":
            return {"IdentityType": "RAMUser", "AccountId": ACCOUNT, "Arn": IDENTITY["arn"]}
        if operation == "DescribeInstances":
            self.assert_tag_filter(params)
            page, total = self._paginate(list(self.instances.get(region or "", [])), params)
            return {"Instances": {"Instance": page}, "TotalCount": total}
        if operation == "DescribeDisks":
            self.assert_tag_filter(params)
            disk_list = list(self.disks.get(region or "", []))
            for disk in disk_list:
                did = disk["DiskId"]
                if did in self.disk_poll_transitions and self.disk_poll_transitions[did]:
                    next_status = self.disk_poll_transitions[did].pop(0)
                    disk["Status"] = next_status
                    if next_status == "Available":
                        disk["InstanceId"] = ""
            page, total = self._paginate(disk_list, params)
            return {"Disks": {"Disk": page}, "TotalCount": total}
        if operation == "DescribeSecurityGroups":
            self.assert_tag_filter(params)
            page, total = self._paginate(list(self.sgs.get(region or "", [])), params)
            return {"SecurityGroups": {"SecurityGroup": page}, "TotalCount": total}
        if operation == "DescribeVSwitches":
            self.assert_tag_filter(params)
            page, total = self._paginate(list(self.vswitches.get(region or "", [])), params)
            return {"VSwitches": {"VSwitch": page}, "TotalCount": total}
        if operation == "DescribeVpcs":
            self.assert_tag_filter(params)
            page, total = self._paginate(list(self.vpcs.get(region or "", [])), params)
            return {"Vpcs": {"Vpc": page}, "TotalCount": total}
        if operation == "DeleteInstances":
            if self.fail_delete_instance:
                raise CloudError("DeleteInstances", "Forbidden.RAM")
            victim_ids = {v for k, v in params.items() if k.startswith("InstanceId.")}
            self.instances[region] = [r for r in self.instances.get(region, []) if r["InstanceId"] not in victim_ids]
            return {"RequestId": "sweep-del-i"}
        if operation == "DeleteDisk":
            for row in self.disks.get(region, []):
                if row["DiskId"] == params["DiskId"] and row.get("Status") != "Available":
                    raise CloudError("DeleteDisk", "IncorrectDiskStatus")
            self.disks[region] = [r for r in self.disks.get(region, []) if r["DiskId"] != params["DiskId"]]
            return {"RequestId": "sweep-del-d"}
        if operation == "DeleteSecurityGroup":
            self.sgs[region] = [r for r in self.sgs.get(region, []) if r["SecurityGroupId"] != params["SecurityGroupId"]]
            return {"RequestId": "sweep-del-sg"}
        if operation == "DeleteVSwitch":
            self.vswitches[region] = [r for r in self.vswitches.get(region, []) if r["VSwitchId"] != params["VSwitchId"]]
            return {"RequestId": "sweep-del-vsw"}
        if operation == "DeleteVpc":
            self.vpcs[region] = [r for r in self.vpcs.get(region, []) if r["VpcId"] != params["VpcId"]]
            return {"RequestId": "sweep-del-vpc"}
        raise AssertionError(f"Unexpected sweep API call: {service} {operation}")

    @staticmethod
    def assert_tag_filter(params: dict) -> None:
        if params.get("Tag.1.Key") != MANAGED_BY_TAG_KEY or params.get("Tag.1.Value") != MANAGED_BY_TAG_VALUE:
            raise AssertionError(f"Missing managed_by=rustfs-spot tag filter in {params}")


class OrphanSweepTests(unittest.TestCase):
    def _make_tagged_fixture(self, now_utc: datetime) -> SweepFixtureAPI:
        api = SweepFixtureAPI()
        old_time = (now_utc - timedelta(minutes=180)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fresh_time = (now_utc - timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
        expired_release = (now_utc - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        future_release = (now_utc + timedelta(minutes=45)).strftime("%Y-%m-%dT%H:%M:%SZ")

        api.instances[REGION] = [
            {
                "InstanceId": "i-orphan-aged",
                "InstanceName": "rustfs-spot-old",
                "Status": "Running",
                "CreationTime": old_time,
                "AutoReleaseTime": future_release,
                "Tags": {
                    "Tag": [
                        {"TagKey": MANAGED_BY_TAG_KEY, "TagValue": MANAGED_BY_TAG_VALUE},
                        {"TagKey": RUN_ID_TAG_KEY, "TagValue": "rustfs-spot-old"},
                    ]
                },
            },
            {
                "InstanceId": "i-orphan-expired",
                "InstanceName": "rustfs-spot-expired",
                "Status": "Running",
                "CreationTime": fresh_time,
                "AutoReleaseTime": expired_release,
                "Tags": {
                    "Tag": [
                        {"TagKey": MANAGED_BY_TAG_KEY, "TagValue": MANAGED_BY_TAG_VALUE},
                        {"TagKey": RUN_ID_TAG_KEY, "TagValue": "rustfs-spot-expired"},
                    ]
                },
            },
            {
                "InstanceId": "i-active-protected",
                "InstanceName": "rustfs-spot-active",
                "Status": "Running",
                "CreationTime": old_time,
                "AutoReleaseTime": future_release,
                "Tags": {
                    "Tag": [
                        {"TagKey": MANAGED_BY_TAG_KEY, "TagValue": MANAGED_BY_TAG_VALUE},
                        {"TagKey": RUN_ID_TAG_KEY, "TagValue": "rustfs-spot-active"},
                    ]
                },
            },
        ]
        api.disks[REGION] = [
            {
                "DiskId": "d-orphan1",
                "DiskName": "rustfs-spot-old-data1",
                "Status": "Available",
                "CreationTime": old_time,
                "Tags": {
                    "Tag": [
                        {"TagKey": MANAGED_BY_TAG_KEY, "TagValue": MANAGED_BY_TAG_VALUE},
                        {"TagKey": RUN_ID_TAG_KEY, "TagValue": "rustfs-spot-old"},
                    ]
                },
            }
        ]
        api.sgs[REGION] = [
            {
                "SecurityGroupId": "sg-orphan1",
                "SecurityGroupName": "rustfs-spot-old",
                "CreationTime": old_time,
                "Tags": {
                    "Tag": [
                        {"TagKey": MANAGED_BY_TAG_KEY, "TagValue": MANAGED_BY_TAG_VALUE},
                        {"TagKey": RUN_ID_TAG_KEY, "TagValue": "rustfs-spot-old"},
                    ]
                },
            }
        ]
        api.vswitches[REGION] = [
            {
                "VSwitchId": "vsw-orphan1",
                "VSwitchName": "rustfs-spot-old",
                "CreationTime": old_time,
                "Tags": {
                    "Tag": [
                        {"TagKey": MANAGED_BY_TAG_KEY, "TagValue": MANAGED_BY_TAG_VALUE},
                        {"TagKey": RUN_ID_TAG_KEY, "TagValue": "rustfs-spot-old"},
                    ]
                },
            }
        ]
        api.vpcs[REGION] = [
            {
                "VpcId": "vpc-orphan1",
                "VpcName": "rustfs-spot-old",
                "CreationTime": old_time,
                "Tags": {
                    "Tag": [
                        {"TagKey": MANAGED_BY_TAG_KEY, "TagValue": MANAGED_BY_TAG_VALUE},
                        {"TagKey": RUN_ID_TAG_KEY, "TagValue": "rustfs-spot-old"},
                    ]
                },
            }
        ]
        return api

    def test_sweep_dry_run_emits_proof_without_deleting(self):
        now_utc = datetime(2026, 12, 8, 15, 0, 0, tzinfo=timezone.utc)
        api = self._make_tagged_fixture(now_utc)
        with tempfile.TemporaryDirectory() as tmp:
            proof_path = Path(tmp) / "proof.json"
            with patch("rustfs_spot.sweep.active_locked_run_ids", return_value={"rustfs-spot-active"}):
                code, proof = execute_sweep(
                    {"cloud": {"profile": "rustfs-spot", "regions": [REGION]}},
                    max_age_minutes=120,
                    dry_run=True,
                    proof_out=proof_path,
                    api=api,
                    now_utc=now_utc,
                    lock_root=Path(tmp),
                )
            self.assertEqual(code, 0)
            self.assertTrue(proof["dry_run"])
            self.assertEqual(proof["residual_instances"], 2)
            self.assertFalse(proof["zero_residual_verified"])
            self.assertEqual(proof["terminated"]["instances"], [])
            # No Delete* calls executed in dry-run!
            self.assertFalse(any(op.startswith("Delete") for _, op, _, _ in api.calls))
            saved = json.loads(proof_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["residual_instances"], 2)
            self.assertEqual(len(api.instances[REGION]), 3)

    def test_sweep_live_terminates_orphans_protects_locked_and_verifies_zero_residual(self):
        now_utc = datetime(2026, 12, 8, 15, 0, 0, tzinfo=timezone.utc)
        api = self._make_tagged_fixture(now_utc)
        with tempfile.TemporaryDirectory() as tmp:
            proof_path = Path(tmp) / "zero-residual-proof.json"
            with patch("rustfs_spot.sweep.active_locked_run_ids", return_value={"rustfs-spot-active"}), patch(
                "rustfs_spot.sweep.wait_for", side_effect=lambda probe, *_, **__: probe()
            ):
                code, proof = execute_sweep(
                    {"cloud": {"profile": "rustfs-spot", "regions": [REGION]}},
                    max_age_minutes=120,
                    dry_run=False,
                    proof_out=proof_path,
                    api=api,
                    now_utc=now_utc,
                    lock_root=Path(tmp),
                )
            self.assertEqual(code, 0)
            self.assertTrue(proof["zero_residual_verified"])
            self.assertEqual(proof["residual_instances"], 0)
            self.assertEqual(proof["residual_disks"], 0)
            self.assertEqual(proof["residual_security_groups"], 0)
            self.assertEqual(proof["residual_vswitches"], 0)
            self.assertEqual(proof["residual_vpcs"], 0)
            self.assertEqual(proof["lock_scope"], "local_controller_only")
            self.assertEqual(
                sorted(item["id"] for item in proof["terminated"]["instances"]),
                ["i-orphan-aged", "i-orphan-expired"],
            )
            # Verify strict teardown order: Instances -> Disk -> SecurityGroup -> VSwitch -> VPC
            delete_ops = [op for _, op, _, _ in api.calls if op.startswith("Delete")]
            self.assertEqual(
                delete_ops,
                ["DeleteInstances", "DeleteDisk", "DeleteSecurityGroup", "DeleteVSwitch", "DeleteVpc"],
            )
            # Active locked instance must still exist!
            self.assertEqual([r["InstanceId"] for r in api.instances[REGION]], ["i-active-protected"])
            self.assertEqual(api.disks[REGION], [])
            self.assertEqual(api.sgs[REGION], [])
            self.assertEqual(api.vswitches[REGION], [])
            self.assertEqual(api.vpcs[REGION], [])
            saved = json.loads(proof_path.read_text(encoding="utf-8"))
            self.assertTrue(saved["zero_residual_verified"])

    def test_sweep_paginates_across_multiple_pages(self):
        now_utc = datetime(2026, 12, 8, 15, 0, 0, tzinfo=timezone.utc)
        old_time = (now_utc - timedelta(minutes=200)).strftime("%Y-%m-%dT%H:%M:%SZ")
        api = SweepFixtureAPI()
        api.instances[REGION] = [
            {
                "InstanceId": f"i-pg{idx:03d}",
                "InstanceName": f"rustfs-spot-pg-{idx}",
                "Status": "Running",
                "CreationTime": old_time,
                "Tags": {
                    "Tag": [
                        {"TagKey": MANAGED_BY_TAG_KEY, "TagValue": MANAGED_BY_TAG_VALUE},
                        {"TagKey": RUN_ID_TAG_KEY, "TagValue": f"rustfs-spot-pg-{idx}"},
                    ]
                },
            }
            for idx in range(125)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            with patch("rustfs_spot.sweep.wait_for", side_effect=lambda probe, *_, **__: probe()):
                code, proof = execute_sweep(
                    {"cloud": {"profile": "rustfs-spot", "regions": [REGION]}},
                    max_age_minutes=120,
                    dry_run=False,
                    api=api,
                    now_utc=now_utc,
                    lock_root=Path(tmp),
                )
        self.assertEqual(code, 0)
        self.assertTrue(proof["zero_residual_verified"])
        self.assertEqual(len(proof["terminated"]["instances"]), 125)
        page_numbers = [
            params.get("PageNumber")
            for _, op, _, params in api.calls
            if op == "DescribeInstances"
        ]
        self.assertIn(1, page_numbers)
        self.assertIn(2, page_numbers)

    def test_sweep_waits_for_detaching_disk_before_delete_and_fails_if_stuck(self):
        now_utc = datetime(2026, 12, 8, 15, 0, 0, tzinfo=timezone.utc)
        old_time = (now_utc - timedelta(minutes=200)).strftime("%Y-%m-%dT%H:%M:%SZ")
        api = SweepFixtureAPI()
        api.disks[REGION] = [
            {
                "DiskId": "d-detaching",
                "DiskName": "rustfs-spot-old-data1",
                "Status": "Detaching",
                "InstanceId": "i-gone",
                "CreationTime": old_time,
                "Tags": {
                    "Tag": [
                        {"TagKey": MANAGED_BY_TAG_KEY, "TagValue": MANAGED_BY_TAG_VALUE},
                        {"TagKey": RUN_ID_TAG_KEY, "TagValue": "rustfs-spot-old"},
                    ]
                },
            }
        ]
        # Phase 1 DescribeDisks sees Detaching; poll 1 sees Detaching; poll 2 sees Available.
        api.disk_poll_transitions["d-detaching"] = ["Detaching", "Detaching", "Available"]

        def stepping_wait(probe, _seconds, description, **_):
            for _ in range(5):
                val = probe()
                if val:
                    return val
            raise TimeoutError(description)

        with tempfile.TemporaryDirectory() as tmp:
            with patch("rustfs_spot.sweep.wait_for", side_effect=stepping_wait):
                code, proof = execute_sweep(
                    {"cloud": {"profile": "rustfs-spot", "regions": [REGION]}},
                    max_age_minutes=120,
                    dry_run=False,
                    api=api,
                    now_utc=now_utc,
                    lock_root=Path(tmp),
                )
        self.assertEqual(code, 0)
        self.assertTrue(proof["zero_residual_verified"])
        self.assertEqual([item["id"] for item in proof["terminated"]["disks"]], ["d-detaching"])

        # Permanently stuck Detaching disk must NOT call DeleteDisk and must exit 4.
        api_stuck = SweepFixtureAPI()
        api_stuck.disks[REGION] = [
            {
                "DiskId": "d-stuck",
                "DiskName": "rustfs-spot-old-data2",
                "Status": "Detaching",
                "InstanceId": "i-gone",
                "CreationTime": old_time,
                "Tags": {
                    "Tag": [
                        {"TagKey": MANAGED_BY_TAG_KEY, "TagValue": MANAGED_BY_TAG_VALUE},
                        {"TagKey": RUN_ID_TAG_KEY, "TagValue": "rustfs-spot-old"},
                    ]
                },
            }
        ]
        with tempfile.TemporaryDirectory() as tmp:
            with patch("rustfs_spot.sweep.wait_for", side_effect=TimeoutError("stuck detaching")):
                code_stuck, proof_stuck = execute_sweep(
                    {"cloud": {"profile": "rustfs-spot", "regions": [REGION]}},
                    max_age_minutes=120,
                    dry_run=False,
                    api=api_stuck,
                    now_utc=now_utc,
                    lock_root=Path(tmp),
                )
        self.assertEqual(code_stuck, 4)
        self.assertFalse(proof_stuck["zero_residual_verified"])
        self.assertEqual(proof_stuck["residual_disks"], 1)
        self.assertFalse(any(op == "DeleteDisk" for _, op, _, _ in api_stuck.calls))

    def test_sweep_enforces_multi_controller_safety_floor_unless_include_young(self):
        api = SweepFixtureAPI()
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "multi-controller safety floor"):
                execute_sweep(
                    {"cloud": {"profile": "rustfs-spot", "regions": [REGION]}},
                    max_age_minutes=5,
                    include_young=False,
                    dry_run=True,
                    api=api,
                    lock_root=Path(tmp),
                )
            code, proof = execute_sweep(
                {"cloud": {"profile": "rustfs-spot", "regions": [REGION]}},
                max_age_minutes=5,
                include_young=True,
                dry_run=True,
                api=api,
                lock_root=Path(tmp),
            )
            self.assertEqual(code, 0)
            self.assertTrue(proof["include_young"])

    def test_active_locked_run_ids_handles_concurrent_lock_unlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / f"{ACCOUNT}.lock").write_text("", encoding="utf-8")
            (root / f"{ACCOUNT}.json").write_text('{"run_directory": "/tmp/run"}', encoding="utf-8")
            with patch("rustfs_spot.journal.os.open", side_effect=FileNotFoundError("unlinked")):
                result = active_locked_run_ids(ACCOUNT, lock_root=root)
            self.assertEqual(result, set())

    def test_sweep_fails_closed_when_residual_instances_remain(self):
        now_utc = datetime(2026, 12, 8, 15, 0, 0, tzinfo=timezone.utc)
        api = self._make_tagged_fixture(now_utc)
        api.fail_delete_instance = True
        with tempfile.TemporaryDirectory() as tmp:
            with patch("rustfs_spot.sweep.active_locked_run_ids", return_value={"rustfs-spot-active"}), patch(
                "rustfs_spot.sweep.wait_for", side_effect=TimeoutError("still present")
            ):
                code, proof = execute_sweep(
                    {"cloud": {"profile": "rustfs-spot", "regions": [REGION]}},
                    max_age_minutes=120,
                    dry_run=False,
                    api=api,
                    now_utc=now_utc,
                    lock_root=Path(tmp),
                )
            self.assertEqual(code, 4)
            self.assertFalse(proof["zero_residual_verified"])
            self.assertEqual(proof["residual_instances"], 2)
            self.assertTrue(len(proof["errors"]) >= 1)

    def test_cli_sweep_subcommand_invokes_execute_sweep(self):
        output = io.StringIO()
        fake_proof = {"schema_version": 1, "residual_instances": 0, "zero_residual_verified": True}
        with patch("rustfs_spot.cli.load_config", return_value={"cloud": {"profile": "rustfs-spot", "regions": [REGION]}}), patch(
            "rustfs_spot.sweep.execute_sweep", return_value=(0, fake_proof)
        ) as mocked:
            import contextlib

            with contextlib.redirect_stdout(output):
                rc = main(["sweep", "--region", REGION, "--max-age-minutes", "60", "--dry-run"])
        self.assertEqual(rc, 0)
        mocked.assert_called_once()
        self.assertEqual(json.loads(output.getvalue())["residual_instances"], 0)


if __name__ == "__main__":
    unittest.main()
