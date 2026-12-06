import contextlib
from decimal import Decimal
import io
import json
import unittest
from unittest.mock import patch

from rustfs_spot.aliyun import Aliyun
from rustfs_spot.cli import check_topology, main
from rustfs_spot.config import Budget, Disk, Limits, Search
from rustfs_spot.plan import Deployment, Offer, price_offer, zone_plans
from rustfs_spot.topology import parse_topology


class TopologyTests(unittest.TestCase):
    def test_repeated_mixed_pools(self):
        result = parse_topology("4*(16x24 + 8n4d)")
        self.assertEqual((result.clusters, result.nodes, result.data_disks), (4, 96, 1664))
        self.assertEqual([(p.nodes, p.disks_per_node) for p in result.pools], [(16, 24), (8, 4)])

    def test_bare_node_count_requires_explicit_disk_default(self):
        topology = parse_topology("4*100n")
        self.assertEqual(topology.nodes, 400)
        self.assertIsNone(topology.data_disks)
        self.assertEqual(parse_topology("4*100n", default_disks=4).data_disks, 1600)
        self.assertTrue(check_topology(topology, Limits())[0])
        self.assertTrue(check_topology(parse_topology("4x100"), Limits())[0])

    def test_malformed_expression(self):
        for text in ("0x4", "1x0", "1 0x4", "2*(1x4+)", "2*3*1x4"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_topology(text)

    def test_offline_plan_does_not_invoke_the_cloud(self):
        output = io.StringIO()
        with patch("rustfs_spot.cli.load_config", return_value={}), patch("rustfs_spot.cli.Aliyun") as api:
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["plan", "--offline", "-t", "32x16"]), 0)
        api.assert_not_called()
        self.assertEqual(json.loads(output.getvalue())["topology"]["total_data_disks"], 512)


class ReadOnlyClientTests(unittest.TestCase):
    def test_cloud_mutations_are_outside_the_allowlist(self):
        with patch("rustfs_spot.aliyun.subprocess.run") as child:
            for operation in ("RunInstances", "DeleteInstances", "CreateDisk"):
                with self.subTest(operation=operation), self.assertRaises(ValueError):
                    Aliyun("rustfs-spot").query("ecs", operation, "ap-northeast-1")
            child.assert_not_called()


class PricingAPI:
    def __init__(self):
        self.calls = []

    def query(self, service, operation, region, **params):
        self.calls.append((operation, params))
        if operation == "DescribeImages":
            return {"Images": {"Image": [{"ImageId": "image-1", "Architecture": "x86_64", "Size": 20}]}}
        if operation == "DescribeAvailableResource":
            kind = params["DestinationResource"]
            resource = {"Value": "cloud_essd", "Status": "Available", "Min": 20, "Max": 2000}
            group = {"Type": kind, "SupportedResources": {"SupportedResource": [resource]}}
            zone = {"ZoneId": params["ZoneId"], "AvailableResources": {"AvailableResource": [group]}}
            return {"AvailableZones": {"AvailableZone": [zone]}, "RequestId": "inventory-1"}
        if operation != "DescribePrice":
            raise AssertionError(operation)
        price = {"Currency": "CNY", "TradePrice": "0.02"}
        if params["ResourceType"] == "instance":
            amount = sum(key.startswith("DataDisk.") and key.endswith(".Size") for key in params)
            compute = "0.10" if params["InstanceType"] == "ecs.c7.large" else "0.20"
            lines = [{"Resource": "instanceType", "TradePrice": compute}, {"Resource": "systemDisk", "TradePrice": "0.03"}]
            lines += [{"Resource": "dataDisk", "TradePrice": "0.02"}] * amount
            price["DetailInfos"] = {"DetailInfo": lines}
            price["TradePrice"] = sum(Decimal(line["TradePrice"]) for line in lines)
        return {"PriceInfo": {"Price": price}, "RequestId": "quote-1"}


class PricingTests(unittest.TestCase):
    def setUp(self):
        self.api = PricingAPI()
        self.search = Search(
            "rustfs-spot", ("ap-northeast-1",), ("ecs.c7.large", "ecs.g7.large"), "x86_64", "SpotAsPriceGo", 0,
        )
        self.deployment = Deployment(
            Disk("cloud_essd", 40, "PL0"), Disk("cloud_essd", 20, "PL0"), None, {"ap-northeast-1": "image-1"},
        )
        self.budget = Budget("CNY", Decimal("3"), Decimal("2.1"), 120)

    def offer(self, zone, instance_type, max_disks, status="WithStock"):
        return Offer("ap-northeast-1", zone, instance_type, 2, 8, max_disks, "Available", status, "stock-1")

    def test_separately_attached_disks_are_included_once(self):
        offer = self.offer("ap-northeast-1b", "ecs.g7.large", 32)
        quote = price_offer(self.api, self.search, self.deployment, offer, 24, "image-1", ["inventory-1"])
        self.assertEqual(quote["disks_at_creation"], 16)
        self.assertEqual(quote["disks_to_attach"], 8)
        self.assertEqual(quote["per_node_hourly_breakdown"]["separatelyAttachedDataDisk"], Decimal("0.16"))
        self.assertEqual(quote["per_node_hourly_cost"], Decimal("0.71"))
        self.assertEqual([params["ResourceType"] for _, params in self.api.calls], ["instance", "disk"])

    def test_closed_offers_do_not_enter_quotes_and_all_pools_are_priced(self):
        offers = [
            self.offer("ap-northeast-1b", "ecs.c7.large", 8),
            self.offer("ap-northeast-1b", "ecs.g7.large", 16),
            self.offer("ap-northeast-1c", "ecs.g7.large", 16, "ClosedWithStock"),
        ]
        problems = []
        plans = zone_plans(
            self.api, self.search, self.deployment, parse_topology("2*(1x4+1x12)"), offers, self.budget, problems,
        )
        self.assertEqual(problems, [])
        self.assertEqual(len(plans), 1)
        quote = plans[0]
        self.assertEqual(quote["zone"], "ap-northeast-1b")
        self.assertEqual([pool["instance_type"] for pool in quote["pools"]], ["ecs.c7.large", "ecs.g7.large"])
        self.assertEqual(quote["hourly_cost"], Decimal("1.36"))
        self.assertEqual(quote["estimated_run_cost"], Decimal("2.72"))
        self.assertEqual(quote["budget_status"], "outside_limits")


if __name__ == "__main__":
    unittest.main()
