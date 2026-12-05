import unittest
from unittest.mock import Mock

from scripts.multi_cluster_replication_chaos import HttpResponse
from scripts.site_replication_warp_partition import (
    CASE_ID,
    ObjectEntry,
    PartitionTestConfig,
    build_warp_put_command,
    compare_manifests,
    list_objects_v2,
    run_site_replication_warp_partition,
)


def _list_xml(entries, *, truncated=False, next_token=""):
    items = "".join(
        f"<Contents><Key>{k}</Key><Size>{s}</Size><ETag>\"{e}\"</ETag></Contents>"
        for k, s, e in entries
    )
    token_xml = f"<NextContinuationToken>{next_token}</NextContinuationToken>" if next_token else ""
    body = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        f"<IsTruncated>{'true' if truncated else 'false'}</IsTruncated>"
        f"{token_xml}{items}</ListBucketResult>"
    ).encode("utf-8")
    return HttpResponse(status=200, headers={}, body=body)


class SiteReplicationWarpPartitionTests(unittest.TestCase):
    def test_build_warp_put_command_local_and_ssh(self):
        local_cmd = build_warp_put_command(
            warp_bin="/usr/local/bin/warp",
            host="127.0.0.1:9000",
            access_key="ak",
            secret_key="sk",
            bucket="warp-partition-test",
            prefix="site1",
            obj_size="1KiB",
            concurrent=4,
            rps_limit=50,
            duration="10m",
        )
        self.assertEqual(local_cmd[:2], ["/usr/local/bin/warp", "put"])
        self.assertIn("--noclear", local_cmd)
        self.assertIn("--obj.size=1KiB", local_cmd)
        self.assertIn("--duration=10m", local_cmd)

        ssh_cmd = build_warp_put_command(
            warp_bin="warp",
            host="127.0.0.1:9000",
            access_key="ak",
            secret_key="sk",
            bucket="warp-partition-test",
            prefix="site2",
            obj_size="1KiB",
            concurrent=4,
            rps_limit=50,
            duration="5m",
            ssh_target="rdma2",
        )
        self.assertEqual(ssh_cmd[0], "ssh")
        self.assertIn("rdma2", ssh_cmd)
        self.assertIn("--prefix=site2", ssh_cmd[-1])
        self.assertIn("--noclear", ssh_cmd[-1])

    def test_list_objects_v2_paginates_and_sorts(self):
        client = Mock()
        client.endpoint = "http://10.0.0.1:9000"
        client.request.side_effect = [
            _list_xml([("site2/b", 1024, "etag-b")], truncated=True, next_token="tok/1"),
            _list_xml([("site1/a", 1024, "etag-a")], truncated=False),
        ]
        entries = list_objects_v2(client, "warp-partition-test")
        self.assertEqual(
            entries,
            [
                ObjectEntry(key="site1/a", size=1024, etag="etag-a"),
                ObjectEntry(key="site2/b", size=1024, etag="etag-b"),
            ],
        )
        self.assertEqual(client.request.call_count, 2)
        self.assertIn("continuation-token=tok%2F1", client.request.call_args_list[1].kwargs["query"])

    def test_compare_manifests_detects_exact_match_missing_and_mismatch(self):
        s1 = [
            ObjectEntry("site1/1", 1024, "aaa"),
            ObjectEntry("site2/1", 1024, "bbb"),
        ]
        s2 = [
            ObjectEntry("site1/1", 1024, "aaa"),
            ObjectEntry("site2/1", 1024, "bbb"),
        ]
        exact = compare_manifests(s1, s2, site1_prefix="site1", site2_prefix="site2")
        self.assertTrue(exact.exact_match)
        self.assertEqual(exact.site1_sha256, exact.site2_sha256)
        self.assertEqual(exact.missing_on_site1_count, 0)
        self.assertEqual(exact.missing_on_site2_count, 0)
        self.assertEqual(exact.mismatched_count, 0)

        missing = compare_manifests(
            s1, [ObjectEntry("site2/1", 1024, "bbb")], site1_prefix="site1", site2_prefix="site2"
        )
        self.assertFalse(missing.exact_match)
        self.assertEqual(missing.missing_on_site2_count, 1)
        self.assertEqual(missing.missing_on_site2_sample, ["site1/1"])

        mismatch = compare_manifests(
            s1,
            [ObjectEntry("site1/1", 1024, "corrupt"), ObjectEntry("site2/1", 1024, "bbb")],
            site1_prefix="site1",
            site2_prefix="site2",
        )
        self.assertFalse(mismatch.exact_match)
        self.assertEqual(mismatch.mismatched_count, 1)
        self.assertEqual(mismatch.mismatched_sample[0]["key"], "site1/1")

        # Empty site2 prefix must not pass even if both sites match.
        one_sided = compare_manifests(
            [ObjectEntry("site1/1", 1024, "aaa")],
            [ObjectEntry("site1/1", 1024, "aaa")],
            site1_prefix="site1",
            site2_prefix="site2",
        )
        self.assertFalse(one_sided.exact_match)

    def test_orchestration_order_convergence_and_restore_on_failure(self):
        events = []
        now = [0.0]

        def fake_sleep(sec):
            events.append(("sleep", sec))
            now[0] += sec

        def fake_monotonic():
            return now[0]

        class FakeHandle:
            def __init__(self, label):
                self.label = label

            def wait(self, timeout=None):
                events.append(("wait", self.label))
                return 0

        class FakeRunner:
            def start(self, label, cmd):
                events.append(("start", label))
                return FakeHandle(label)

        class FakePartitioner:
            def partition(self):
                events.append(("partition",))

            def restore(self):
                events.append(("restore",))

        site1 = Mock()
        site1.endpoint = "http://10.128.16.1:9000"
        site1.check_live.return_value = True
        site1.request.side_effect = [
            _list_xml([("site1/1", 1024, "e1")]),
            _list_xml([("site1/1", 1024, "e1"), ("site2/1", 1024, "e2")]),
        ]

        site2 = Mock()
        site2.endpoint = "http://10.128.16.2:9000"
        site2.check_live.return_value = True
        site2.request.side_effect = [
            HttpResponse(status=200, headers={}, body=b""),  # HEAD bucket
            _list_xml([("site2/1", 1024, "e2")]),
            _list_xml([("site1/1", 1024, "e1"), ("site2/1", 1024, "e2")]),
        ]

        cfg = PartitionTestConfig(
            site1_endpoint=site1.endpoint,
            site2_endpoint=site2.endpoint,
            access_key="ak",
            secret_key="sk",
            partition_delay_sec=60.0,
            partition_duration_sec=300.0,
            converge_timeout_sec=120.0,
            poll_interval_sec=10.0,
        )
        result = run_site_replication_warp_partition(
            cfg,
            site1_client=site1,
            site2_client=site2,
            runner=FakeRunner(),
            partitioner=FakePartitioner(),
            sleep_fn=fake_sleep,
            monotonic_fn=fake_monotonic,
        )
        self.assertEqual(result["case_id"], CASE_ID)
        self.assertEqual(result["verdict"], "PASS")
        self.assertTrue(result["comparison"]["exact_match"])
        self.assertEqual(len(result["convergence_samples"]), 2)
        self.assertEqual(
            events,
            [
                ("start", "site1"),
                ("sleep", 60.0),
                ("partition",),
                ("start", "site2"),
                ("sleep", 300.0),
                ("restore",),
                ("wait", "site2"),
                ("wait", "site1"),
                ("sleep", 10.0),
            ],
        )

    def test_restore_runs_even_if_site2_warp_start_fails(self):
        restored = []

        class FailingRunner:
            def start(self, label, cmd):
                if label == "site2":
                    raise RuntimeError("boom")
                return Mock(wait=Mock(return_value=0))

        class TrackingPartitioner:
            def partition(self):
                restored.append("partition")

            def restore(self):
                restored.append("restore")

        site1 = Mock(endpoint="http://10.128.16.1:9000")
        site1.check_live.return_value = True
        site2 = Mock(endpoint="http://10.128.16.2:9000")
        site2.check_live.return_value = True
        site2.request.return_value = HttpResponse(status=200, headers={}, body=b"")

        cfg = PartitionTestConfig(
            site1_endpoint=site1.endpoint,
            site2_endpoint=site2.endpoint,
            access_key="ak",
            secret_key="sk",
            partition_delay_sec=0.0,
            partition_duration_sec=0.0,
        )
        with self.assertRaisesRegex(RuntimeError, "boom"):
            run_site_replication_warp_partition(
                cfg,
                site1_client=site1,
                site2_client=site2,
                runner=FailingRunner(),
                partitioner=TrackingPartitioner(),
                sleep_fn=lambda _: None,
            )
        self.assertEqual(restored, ["partition", "restore"])

    def test_timeout_returns_fail_verdict_with_diff(self):
        now = [0.0]

        def fake_sleep(sec):
            now[0] += sec

        site1 = Mock(endpoint="http://10.128.16.1:9000")
        site1.check_live.return_value = True
        site1.request.return_value = _list_xml([("site1/1", 1024, "e1")])

        site2 = Mock(endpoint="http://10.128.16.2:9000")
        site2.check_live.return_value = True
        site2.request.side_effect = [
            HttpResponse(status=200, headers={}, body=b""),  # HEAD bucket
            _list_xml([("site2/1", 1024, "e2")]),
            _list_xml([("site2/1", 1024, "e2")]),
        ]

        runner = Mock()
        runner.start.return_value = Mock(wait=Mock(return_value=0))
        partitioner = Mock()

        cfg = PartitionTestConfig(
            site1_endpoint=site1.endpoint,
            site2_endpoint=site2.endpoint,
            access_key="ak",
            secret_key="sk",
            partition_delay_sec=0.0,
            partition_duration_sec=0.0,
            converge_timeout_sec=5.0,
            poll_interval_sec=5.0,
        )
        result = run_site_replication_warp_partition(
            cfg,
            site1_client=site1,
            site2_client=site2,
            runner=runner,
            partitioner=partitioner,
            sleep_fn=fake_sleep,
            monotonic_fn=lambda: now[0],
        )
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["comparison"]["missing_on_site2_count"], 1)
        self.assertEqual(result["comparison"]["missing_on_site1_count"], 1)


if __name__ == "__main__":
    unittest.main()
