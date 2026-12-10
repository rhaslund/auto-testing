import argparse
from contextlib import ExitStack, contextmanager
from decimal import Decimal
import json
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, call, patch

from rustfs_spot.aliyun import CloudError, LifecycleAPI
from rustfs_spot.config import Budget
from rustfs_spot.deployment import DeploymentRunner
from rustfs_spot.journal import account_lock
from rustfs_spot.lifecycle import RESOURCE
from rustfs_spot.run import approved_quote, destroy, execute_run
from rustfs_spot.run_config import check_programs
from rustfs_spot.topology import parse_topology
from rustfs_spot.upgrade import collect_evidence


REGION = "cn-hongkong"
ZONE = "cn-hongkong-b"
ACCOUNT = "123456789"
IDENTITY = {"account": ACCOUNT, "arn": f"acs:ram::{ACCOUNT}:user/test-operator"}


class CloudFixture:
    profile = "rustfs-spot"

    def __init__(self):
        self.calls = []
        self.resources = {}
        self.disk_rows = {}
        self.session = {REGION: False, "cn-hangzhou": False}
        self.fail_dry_run = False
        self.create_reply_lost = False
        self.fail_instance_delete = False

    def query(self, service, operation, region=None, **params):
        self.calls.append((service, operation, region, params))
        if operation == "GetCallerIdentity":
            return {"IdentityType": "RAMUser", "AccountId": ACCOUNT, "Arn": IDENTITY["arn"]}
        if operation == "DescribeImages":
            return {"Images": {"Image": [{"ImageId": "image-1", "Platform": "Ubuntu"}]}}
        if operation == "DescribeCloudAssistantSettings":
            return {"SessionManagerConfig": {"SessionManagerEnabled": self.session[region]}}
        if operation == "modify-cloud-assistant-settings":
            self.session[region] = json.loads(params["session-manager-config"])["SessionManagerEnabled"]
            return {"RequestId": "setting-1"}
        if operation == "DescribeDisks":
            items = list(self.disk_rows.values())
            if "DiskName" in params:
                items = [row for row in items if row["DiskName"] == params["DiskName"]]
            return {"Disks": {"Disk": items}}
        if operation == "DeleteDisk":
            self.disk_rows.pop(params["DiskId"], None)
            return {"RequestId": "disk-delete"}
        for kind, (_, label, wrapper, prefix) in RESOURCE.items():
            if operation == f"Describe{wrapper}":
                row = self.resources.get(kind)
                return {wrapper: {label: [row] if row else []}}
            if operation == ("RunInstances" if kind == "instance" else f"Create{label}"):
                resource_id = prefix + "1234"
                vpc = params.get("VpcId") or self.resources.get("vpc", {}).get("VpcId")
                self.resources[kind] = {f"{label}Name": params[f"{label}Name"], f"{label}Id": resource_id,
                                        "VpcId": resource_id if kind == "vpc" else vpc, "Status": "Available"}
                if kind != "instance":
                    return {f"{label}Id": resource_id}
                self.resources[kind]["Status"] = "Running"
                names = [params["SystemDisk.DiskName"], *(params[f"DataDisk.{i}.DiskName"] for i in range(1, 5))]
                self.disk_rows = {f"d-{index}": {"DiskId": f"d-{index}", "DiskName": name, "InstanceId": resource_id,
                                                "Type": "system" if index == 0 else "data", "Status": "InUse"}
                                  for index, name in enumerate(names)}
                if self.create_reply_lost:
                    raise CloudError(operation, "CLITimeout")
                return {"InstanceIdSets": {"InstanceIdSet": [resource_id]}}
            if operation == ("DeleteInstances" if kind == "instance" else f"Delete{label}"):
                if kind == "instance" and self.fail_instance_delete:
                    raise CloudError(operation, "Forbidden.RAM")
                self.resources.pop(kind, None)
                if kind == "instance":
                    # Simulate a detached data disk requiring independent recovery.
                    self.disk_rows = {"d-4": {**self.disk_rows["d-4"], "Status": "Available", "InstanceId": ""}}
                return {"RequestId": "delete-1"}
        raise AssertionError(f"Unexpected cloud operation: {service} {operation}")

    def dry_run(self, service, operation, region, parameters):
        self.calls.append((service, operation, region, {**parameters, "DryRun": "true"}))
        if operation == "RunInstances" and self.fail_dry_run:
            raise CloudError(operation, "InvalidSecurityGroupId")
        return {"code": "DryRunOperation", "request_id": "validate-1"}


def demo_config():
    return {"cloud": {"profile": "rustfs-spot", "regions": [REGION], "spot": {"duration_hours": 0,
            "bid_strategy": "SpotWithPriceLimit", "price_limit_per_type": {"ecs.c7.large": "0.16"}}},
            "deployment": {"architecture": "x86_64", "instance_types": ["ecs.c7.large"], "image_name": "ubuntu_*",
                           "system_disk": {"category": "cloud_essd", "size_gib": 40, "performance_level": "PL0"},
                           "data_disks": {"category": "cloud_essd", "size_gib": 20, "performance_level": "PL0"}},
            "budget": {"currency": "CNY", "max_estimated_hourly_cost": "0.35", "max_estimated_run_cost": "0.40",
                       "max_lifetime_minutes": 60},
            "run": {"manage_cloud_assistant": True, "assistant_readback_regions": ["cn-hangzhou"]}}


def demo_quote():
    return {"quote": {"zone": ZONE, "pools": [{"image_id": "image-1", "instance_type": "ecs.c7.large"}]}}


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.api = CloudFixture()
        self.fixture = demo_config()
        self.args = argparse.Namespace(region=[REGION], zone=ZONE, profile=None, testing_repo=self.root,
                                       artifact=self.root / "rustfs.deb", candidate_manifest=self.root / "candidate.json",
                                       results_dir=self.root / "results", dry_run=False, suite="scanner")
        self.workload = stack.enter_context(patch("rustfs_spot.run.DeploymentRunner"))

        def mark_test(life, *_):
            mock_runner = Mock()
            def run():
                life.state["test"] = "passed"
                life.journal.save()
            mock_runner.run.side_effect = run
            return mock_runner
        self.workload.side_effect = mark_test
        stack.enter_context(patch("rustfs_spot.run.LifecycleAPI", return_value=self.api))
        stack.enter_context(patch("rustfs_spot.run.check_programs", return_value={"aws_cli_version": "aws-cli/2.0"}))
        stack.enter_context(patch("rustfs_spot.run.checked_candidate", return_value={}))
        stack.enter_context(patch("rustfs_spot.run.user_data", return_value="public-cloud-config"))
        stack.enter_context(patch("rustfs_spot.run.approved_quote", return_value=demo_quote()))
        stack.enter_context(patch("rustfs_spot.journal.Path.home", return_value=self.root))
        def immediate_wait(probe, _seconds, description, **_):
            for _ in range(4):
                if value := probe():
                    return value
            raise TimeoutError(description)
        stack.enter_context(patch("rustfs_spot.lifecycle.wait_for", side_effect=immediate_wait))
        stack.enter_context(patch("rustfs_spot.lifecycle.time.sleep"))

    def execute(self):
        return execute_run(self.fixture, self.args, parse_topology("1x4"))

    def assert_empty(self):
        self.assertEqual(self.api.resources, {})
        self.assertEqual(self.api.disk_rows, {})
        self.assertEqual(self.api.session, {REGION: False, "cn-hangzhou": False})

    def test_success_uses_identical_dry_run_and_launch_parameters(self):
        code, result = self.execute()
        self.assertEqual(code, 0)
        self.assertEqual(result["test"], "passed")
        self.assertTrue(result["cleanup_verified"])
        dry_parameters, real_parameters = [params for _, action, _, params in self.api.calls if action == "RunInstances"]
        self.assertEqual(dry_parameters.pop("DryRun"), "true")
        self.assertEqual(dry_parameters, real_parameters)
        self.assertEqual(real_parameters["InternetMaxBandwidthOut"], 0)
        self.assertTrue(all(real_parameters[f"DataDisk.{i}.DeleteWithInstance"] == "true" for i in range(1, 5)))
        self.assertEqual(len(result["resources"]["disks"]), 5)
        self.assert_empty()
        self.assertFalse((Path(result["run_directory"]) / ".private").exists())

    def test_validation_only_leaves_no_instance_or_assistant_change(self):
        self.args.dry_run = True
        code, result = self.execute()
        self.assertEqual(code, 0)
        self.assertNotIn("instance", result["resources"])
        self.assertEqual(result["ecs_dry_run"]["code"], "DryRunOperation")
        self.assertFalse(any(action == "modify-cloud-assistant-settings" for _, action, _, _ in self.api.calls))
        self.assert_empty()

    def test_protocol_uses_existing_dry_run_and_release_path(self):
        self.args.suite = "s3chaos-protocol"
        code, result = self.execute()
        self.assertEqual(code, 0)
        self.assertEqual(result["suite"], "s3chaos-protocol")
        self.assertEqual(self.workload.call_args.args[1].suite, "s3chaos-protocol")
        self.assertEqual(result["ecs_dry_run"]["code"], "DryRunOperation")
        self.assertTrue(result["cleanup_verified"])
        self.assert_empty()

    def test_upgrade_plan_uses_existing_dry_run_and_release_path(self):
        self.args.suite = "upgrade-expansion"
        self.args.upgrade_plan = self.root / "upgrade-plan.json"
        self.args.upgrade_plan.write_text("{}")
        self.args.artifact = None
        self.args.candidate_manifest = None
        self.fixture["run"]["artifact_transport"] = "public-download"
        code, result = self.execute()
        self.assertEqual(code, 0)
        self.assertEqual(self.workload.call_args.args[1].upgrade_plan, self.args.upgrade_plan)
        self.assertIsNone(self.workload.call_args.args[4])
        self.assertEqual(result["ecs_dry_run"]["code"], "DryRunOperation")
        self.assertTrue(result["cleanup_verified"])
        self.assert_empty()

    def test_dry_run_failure_releases_partial_network(self):
        self.api.fail_dry_run = True
        code, result = self.execute()
        self.assertEqual(code, 1)
        self.assertIn("InvalidSecurityGroupId", result["error"])
        self.assertNotIn("instance", result["resources"])
        self.assertTrue(result["cleanup_verified"])
        self.assert_empty()

    def test_lost_creation_response_recovers_the_named_instance(self):
        self.api.create_reply_lost = True
        code, result = self.execute()
        self.assertEqual(code, 0)
        self.assertEqual(result["resources"]["instance"], "i-1234")
        self.assert_empty()

    def test_failed_workload_still_verifies_release_and_assistant_restore(self):
        self.workload.side_effect = ValueError("injected deployment failure")
        code, result = self.execute()
        self.assertEqual(code, 1)
        self.assertTrue(result["cleanup_verified"])
        self.assert_empty()

    def test_interrupted_running_test_is_recorded_and_released(self):
        def interrupt_workload(life, *_):
            def run():
                life.state["test"] = "running"
                life.journal.save()
                raise KeyboardInterrupt
            return Mock(run=run)

        self.workload.side_effect = interrupt_workload
        code, result = self.execute()
        self.assertEqual(code, 1)
        self.assertEqual(result["test"], "failed")
        self.assertEqual(result["error"], "Interrupted.")
        self.assertTrue(result["cleanup_verified"])
        self.assert_empty()

    def test_recovery_of_a_completed_run_preserves_later_assistant_changes(self):
        code, result = self.execute()
        self.assertEqual(code, 0)
        self.assert_empty()
        self.api.session = dict.fromkeys(self.api.session, True)
        previous_calls = self.api.calls.copy()
        code, result = destroy(Path(result["run_directory"]), None)
        self.assertEqual(code, 0)
        self.assertTrue(result["cleanup_verified"])
        self.assertEqual(self.api.calls, previous_calls)
        self.assertTrue(all(self.api.session.values()))

    def test_cleanup_failure_keeps_journal_for_destroy(self):
        self.api.fail_instance_delete = True
        with patch("rustfs_spot.lifecycle.Lifecycle.release_disks", side_effect=TimeoutError("attached disks")):
            code, result = self.execute()
        self.assertEqual(code, 4)
        self.assertFalse(result["cleanup_verified"])
        self.assertFalse(any(self.api.session.values()))
        self.api.fail_instance_delete = False
        code, result = destroy(Path(result["run_directory"]), None)
        self.assertEqual(code, 0)
        self.assertTrue(result["cleanup_verified"])
        self.assert_empty()

    def test_shared_account_lock_blocks_an_unreconciled_run(self):
        first, second = self.root / "first", self.root / "second"
        with account_lock(ACCOUNT, first):
            pass
        with self.assertRaisesRegex(ValueError, "Recover the previous run"):
            with account_lock(ACCOUNT, second):
                self.fail("Unreconciled account lock was ignored")


class BootstrapTests(unittest.TestCase):
    def test_protocol_runs_on_the_deployed_endpoint(self):
        life = Mock(resources={"instance": "i-1234"}, state={})
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            life.journal.directory = directory
            settings = argparse.Namespace(suite="s3chaos-protocol")
            candidate = {"package_sha256": "pkg", "binary_sha256": "bin"}
            runner = DeploymentRunner(life, settings, argparse.Namespace(size_gib=20), directory, candidate,
                                      {"s3chaos": "/bin/s3chaos"}, time.monotonic() + 600)
            endpoint = "http://127.0.0.1:19000"
            result = {"status": "passed", "cleanup_verified": True}
            with patch.object(runner, "run_command") as command, patch.object(runner, "run_scanner") as scanner, patch(
                "rustfs_spot.deployment.wait_for",
            ), patch("rustfs_spot.deployment.run_protocol", return_value=result) as protocol:
                runner.launch_and_test(["ssh"], Mock(), endpoint, [])

        executable, target, access, secret, evidence, _ = protocol.call_args.args
        self.assertEqual((executable, target, evidence), ("/bin/s3chaos", endpoint, directory / "protocol"))
        server_env = command.call_args_list[0].kwargs["stdin"]
        self.assertIn(f"RUSTFS_ACCESS_KEY={access}\n", server_env)
        self.assertIn(f"RUSTFS_SECRET_KEY={secret}\n", server_env)
        self.assertEqual(life.state, {"test": "passed", "protocol": result})
        scanner.assert_not_called()

    def test_deployment_reuses_one_ssh_connection_for_upload_and_forwarding(self):
        release = "2026-12-05T15:10Z"
        life = Mock(resources={"instance": "i-1234"}, state={"automatic_release_utc": release})
        life.api.profile = "rustfs-spot"
        started = []
        process = Mock()
        process.poll.return_value = None

        @contextmanager
        def fake_background(command, _logfile, **_options):
            started.append(command)
            yield process

        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            life.journal.directory = root
            settings = argparse.Namespace(region=REGION, suite="scanner", bootstrap="ssh-upload", artifact=root / "rustfs.deb",
                                          download_seconds=190)
            preflight = {"session_cli": "ali-instance-cli"}
            runner = DeploymentRunner(life, settings, None, root, {}, preflight, time.monotonic() + 600)
            stack.enter_context(patch.object(runner, "available_disks", return_value=["disk-mapping"]))
            stack.enter_context(patch.object(runner, "instance_status", return_value={"Status": "Running",
                                                                                       "AutoReleaseTime": release}))
            stack.enter_context(patch.object(runner, "cloud_assistant_ready", return_value=True))
            stack.enter_context(patch("rustfs_spot.deployment.session_profile", return_value={}))
            stack.enter_context(patch("rustfs_spot.deployment.background", side_effect=fake_background))
            stack.enter_context(patch("rustfs_spot.deployment.wait_for", side_effect=lambda probe, *_: probe()))
            stack.enter_context(patch("rustfs_spot.deployment.subprocess.run", return_value=Mock(returncode=0)))
            stack.enter_context(patch("rustfs_spot.deployment.bounded"))
            upload = stack.enter_context(patch.object(runner, "run_command"))
            launch = stack.enter_context(patch.object(runner, "launch_and_test"))
            runner.run()

        self.assertEqual([command[0] for command in started], ["ali-instance-cli", "ssh"])
        _, master = started
        self.assertIn("-M", master)
        self.assertIn("-L", master)
        control_option = f"ControlPath={master[master.index('-S') + 1]}"
        for invocation in [*upload.call_args_list, launch.call_args]:
            self.assertIn(control_option, invocation.args[0])
            self.assertIn("ProxyCommand=false", invocation.args[0])

    def test_upgrade_evidence_downloads_report_before_archive(self):
        runner = Mock(logs=Path("output"))
        report = collect_evidence(runner, ["ssh"], ["scp"], "host", "/suite")
        self.assertEqual(report, Path("output/upgrade-report.json"))
        calls = [call.args[0] for call in runner.run_command.call_args_list]
        self.assertEqual(calls[0][1], "host:/suite/evidence/report.json")
        self.assertIn("tar -czf", calls[1][1])
        self.assertEqual(calls[2][1], "host:/suite/evidence.tar.gz")

    def test_failed_artifact_download_resets_public_bandwidth(self):
        life = Mock(resources={"instance": "i-1234", "security_group": "sg-1234"}, state={})
        life.query.return_value = {"Permissions": {"Permission": []}}
        settings = argparse.Namespace(public_window=270, download_seconds=190)
        manifest = {"package_url": "https://downloads.example/rustfs.deb"}
        runner = DeploymentRunner(life, settings, None, None, manifest, {}, time.monotonic() + 600)
        with patch.object(runner, "zero_public", side_effect=[True, False, True]), patch.object(
            runner, "instance_status", return_value={"PublicIpAddress": {"IpAddress": ["192.0.2.1"]}},
        ), patch.object(runner, "change_public") as change, patch.object(
            runner, "run_command", side_effect=ValueError("injected download failure"),
        ), self.assertRaisesRegex(ValueError, "injected download failure"):
            runner.download(["ssh"])
        self.assertEqual(change.call_args_list, [call(1, True), call(0, False)])
        self.assertFalse(life.state["public_download_pending"])
        self.assertTrue(life.state["public_bandwidth_restored"])


class PreflightTests(unittest.TestCase):
    def test_aws_cli_v1_fails_before_other_local_setup(self):
        response = subprocess.CompletedProcess([], 255, "", "Unknown options: --no-cli-pager")
        with patch("rustfs_spot.run_config.shutil.which", return_value="/usr/bin/aws"), patch(
            "rustfs_spot.run_config.subprocess.run", return_value=response,
        ) as child, self.assertRaisesRegex(ValueError, "AWS CLI v2"):
            settings = argparse.Namespace(aws="aws", rc="rc", session_cli="ali-instance-cli", suite="scanner")
            check_programs(settings, "rustfs-spot")
        child.assert_called_once_with(["aws", "--no-cli-pager", "--version"], capture_output=True, text=True, timeout=12)

    def test_protocol_preflight_does_not_require_scanner_programs(self):
        settings = argparse.Namespace(s3chaos="s3chaos", session_cli="ali-instance-cli", suite="s3chaos-protocol")
        with patch("rustfs_spot.run_config.shutil.which", side_effect=lambda name: f"/bin/{name}") as which, patch(
            "rustfs_spot.run_config.check_protocol", return_value={"s3chaos": "/bin/s3chaos"},
        ) as check, patch("rustfs_spot.run_config.session_profile"):
            result = check_programs(settings, "rustfs-spot")
        check.assert_called_once_with("s3chaos")
        self.assertEqual(result["s3chaos"], "/bin/s3chaos")
        self.assertTrue({"aws", "rc"}.isdisjoint(invocation.args[0] for invocation in which.call_args_list))

    def test_ecs_dry_run_requires_the_explicit_success_code(self):
        api = LifecycleAPI("rustfs-spot")
        with patch.object(api, "query", return_value={}), self.assertRaisesRegex(CloudError, "MissingDryRunOperation"):
            api.dry_run("ecs", "RunInstances", REGION, {"DryRun": "false"})
        with patch.object(api, "query", side_effect=CloudError("RunInstances", "DryRunOperation", "1")) as request:
            receipt = api.dry_run("ecs", "RunInstances", REGION, {"DryRun": "false"})
        self.assertEqual(receipt["request_id"], "1")
        request.assert_called_once_with("ecs", "RunInstances", REGION, DryRun="true")

    def test_budget_includes_compute_bid_disk_and_public_transfer(self):
        settings = argparse.Namespace(zone=ZONE, region=REGION, public_window=270, bid=Decimal("0.23"),
                                      budget=Budget("CNY", Decimal("0.35"), Decimal("0.40"), 60))
        quote = {"zone": ZONE, "currency": "CNY", "budget_status": "within_limits", "pools": [{"vcpus": 2,
                 "per_node_hourly_cost": Decimal("0.22545"), "per_node_hourly_breakdown": {
                     "instanceType": Decimal("0.11510"), "systemDisk": Decimal("0.03678"), "dataDisk": Decimal("0.07357")}}]}
        api = Mock()
        api.query.return_value = {"PriceInfo": {"Price": {"Currency": "CNY", "TradePrice": "1"}}}
        with patch("rustfs_spot.run.inventory", return_value=([], [])), patch("rustfs_spot.run.zone_plans", return_value=[quote]):
            with self.assertRaisesRegex(ValueError, "exceed the configured budgets"):
                approved_quote(api, settings, None, None, None)
            settings.bid = Decimal("0.16")
            result = approved_quote(api, settings, None, None, None)
        self.assertEqual(result["temporary_traffic"], Decimal("0.03375"))
        self.assertLess(result["hourly_envelope"], settings.budget.hourly)
