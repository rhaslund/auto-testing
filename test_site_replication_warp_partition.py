import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from scripts.multi_cluster_replication_chaos import HttpResponse
from scripts.site_replication_warp_partition import (
    CASE_ID,
    ObjectEntry,
    PartitionTestConfig,
    SignalTerminated,
    SubprocessWarpRunner,
    build_warp_put_command,
    compare_manifests,
    install_termination_handlers,
    list_objects_v2,
    parse_duration_sec,
    parse_warp_output,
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


def _empty_list_xml():
    return _list_xml([])


class _FakeHandle:
    def __init__(self, label, events, *, rc=0, output="", timeout_on_wait=False):
        self.label = label
        self.events = events
        self.rc = rc
        self.output = output
        self.timeout_on_wait = timeout_on_wait
        self.wait_timeouts = []

    def wait(self, timeout=None):
        self.wait_timeouts.append(timeout)
        self.events.append(("wait", self.label))
        if self.timeout_on_wait:
            raise subprocess.TimeoutExpired(cmd=["warp"], timeout=timeout or 0)
        return self.rc

    def terminate(self):
        self.events.append(("terminate", self.label))

    def read_output(self, max_bytes=65536):
        return self.output[-max_bytes:]

    def close(self):
        self.events.append(("close", self.label))


class SiteReplicationWarpPartitionTests(unittest.TestCase):
    def test_build_warp_put_command_local_and_ssh_includes_no_color(self):
        local_cmd = build_warp_put_command(
            warp_bin="/usr/local/bin/warp",
            host="127.0.0.1:9000",
            access_key="ak",
            secret_key="sk",
            bucket="warp-partition-test",
            prefix="site1/run-1",
            obj_size="1KiB",
            concurrent=4,
            rps_limit=50,
            duration="10m",
        )
        self.assertEqual(local_cmd[:2], ["/usr/local/bin/warp", "put"])
        self.assertIn("--no-color", local_cmd)
        self.assertIn("--noclear", local_cmd)
        self.assertIn("--obj.size=1KiB", local_cmd)
        self.assertIn("--duration=10m", local_cmd)

        ssh_cmd = build_warp_put_command(
            warp_bin="warp",
            host="127.0.0.1:9000",
            access_key="ak",
            secret_key="sk",
            bucket="warp-partition-test",
            prefix="site2/run-1",
            obj_size="1KiB",
            concurrent=4,
            rps_limit=50,
            duration="5m",
            ssh_target="rdma2",
        )
        self.assertEqual(ssh_cmd[0], "ssh")
        self.assertIn("rdma2", ssh_cmd)
        self.assertIn("--no-color", ssh_cmd[-1])
        self.assertIn("--prefix=site2/run-1", ssh_cmd[-1])
        self.assertIn("--noclear", ssh_cmd[-1])

    def test_parse_duration_sec(self):
        self.assertEqual(parse_duration_sec("10m"), 600.0)
        self.assertEqual(parse_duration_sec("5m"), 300.0)
        self.assertEqual(parse_duration_sec("1h30m15s"), 5415.0)
        self.assertEqual(parse_duration_sec("500ms"), 0.5)
        self.assertEqual(parse_duration_sec("42"), 42.0)
        with self.assertRaises(ValueError):
            parse_duration_sec("not-a-duration")

    def test_parse_warp_output_detects_errors_and_accepts_clean_report(self):
        clean = (
            "Report: PUT. Concurrency: 4. Ran: 4m57s\n"
            " * Average: 0.05 MiB/s, 49.87 obj/s\n"
            " * Errors: 0\n"
        )
        self.assertEqual(parse_warp_output(clean)["error_count"], 0)

        with_counter = "Report: PUT.\n * Errors: 12\n"
        parsed = parse_warp_output(with_counter)
        self.assertEqual(parsed["error_count"], 12)
        self.assertEqual(parsed["reported_errors"], 12)

        with_503 = "PUT failed: 503 ServiceUnavailable\n"
        parsed_503 = parse_warp_output(with_503)
        self.assertGreater(parsed_503["error_count"], 0)

    def test_subprocess_runner_handles_large_output_without_pipe_deadlock(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = SubprocessWarpRunner(log_dir=Path(tmp))
            # Write >256 KiB (far exceeding the 64 KiB OS pipe buffer) to stdout & stderr.
            handle = runner.start(
                "flood",
                [
                    sys.executable,
                    "-c",
                    "import sys; sys.stdout.write('A' * 200000); sys.stderr.write('B' * 100000 + 'TAIL\\n')",
                ],
            )
            try:
                rc = handle.wait(timeout=10.0)
                self.assertEqual(rc, 0)
                tail = handle.read_output(max_bytes=1024)
                self.assertTrue(tail.endswith("TAIL\n"))
            finally:
                handle.close()

    def test_install_termination_handlers_converts_sigterm_and_restores_previous(self):
        original = signal.getsignal(signal.SIGTERM)
        with self.assertRaises(SignalTerminated) as ctx:
            with install_termination_handlers():
                os.kill(os.getpid(), signal.SIGTERM)
        self.assertEqual(ctx.exception.signum, signal.SIGTERM)
        self.assertIs(signal.getsignal(signal.SIGTERM), original)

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
            ObjectEntry("site1/run-1/1", 1024, "aaa"),
            ObjectEntry("site2/run-1/1", 1024, "bbb"),
        ]
        s2 = [
            ObjectEntry("site1/run-1/1", 1024, "aaa"),
            ObjectEntry("site2/run-1/1", 1024, "bbb"),
        ]
        exact = compare_manifests(s1, s2, site1_prefix="site1/run-1", site2_prefix="site2/run-1")
        self.assertTrue(exact.exact_match)
        self.assertEqual(exact.site1_sha256, exact.site2_sha256)

        missing = compare_manifests(
            s1,
            [ObjectEntry("site2/run-1/1", 1024, "bbb")],
            site1_prefix="site1/run-1",
            site2_prefix="site2/run-1",
        )
        self.assertFalse(missing.exact_match)
        self.assertEqual(missing.missing_on_site2_count, 1)

        mismatch = compare_manifests(
            s1,
            [ObjectEntry("site1/run-1/1", 1024, "corrupt"), ObjectEntry("site2/run-1/1", 1024, "bbb")],
            site1_prefix="site1/run-1",
            site2_prefix="site2/run-1",
        )
        self.assertFalse(mismatch.exact_match)
        self.assertEqual(mismatch.mismatched_count, 1)

        one_sided = compare_manifests(
            [ObjectEntry("site1/run-1/1", 1024, "aaa")],
            [ObjectEntry("site1/run-1/1", 1024, "aaa")],
            site1_prefix="site1/run-1",
            site2_prefix="site2/run-1",
        )
        self.assertFalse(one_sided.exact_match)

    def test_orchestration_order_isolation_and_convergence(self):
        events = []
        now = [0.0]
        handles = {}

        def fake_sleep(sec):
            events.append(("sleep", sec))
            now[0] += sec

        class FakeRunner:
            def start(self, label, cmd):
                events.append(("start", label))
                handle = _FakeHandle(label, events, output="Report: PUT.\n * Errors: 0\n")
                handles[label] = handle
                return handle

        class FakePartitioner:
            def partition(self):
                events.append(("partition",))

            def restore(self):
                events.append(("restore",))

        site1 = Mock(endpoint="http://10.128.16.1:9000")
        site1.check_live.return_value = True
        site1.request.side_effect = [
            # Preflight empty check for site1/run-1/ and site2/run-1/
            _empty_list_xml(),
            _empty_list_xml(),
            # Poll 1: site1 has site1/run-1/1, missing site2/run-1/1
            _list_xml([("site1/run-1/1", 1024, "e1")]),
            _empty_list_xml(),
            # Poll 2: converged
            _list_xml([("site1/run-1/1", 1024, "e1")]),
            _list_xml([("site2/run-1/1", 1024, "e2")]),
        ]

        site2 = Mock(endpoint="http://10.128.16.2:9000")
        site2.check_live.return_value = True
        site2.request.side_effect = [
            HttpResponse(status=200, headers={}, body=b""),  # HEAD bucket
            # Preflight empty check
            _empty_list_xml(),
            _empty_list_xml(),
            # Poll 1: site2 has site2/run-1/1, missing site1/run-1/1
            _empty_list_xml(),
            _list_xml([("site2/run-1/1", 1024, "e2")]),
            # Poll 2: converged
            _list_xml([("site1/run-1/1", 1024, "e1")]),
            _list_xml([("site2/run-1/1", 1024, "e2")]),
        ]

        cfg = PartitionTestConfig(
            site1_endpoint=site1.endpoint,
            site2_endpoint=site2.endpoint,
            access_key="ak",
            secret_key="sk",
            run_id="run-1",
            site1_duration="10m",
            site2_duration="5m",
            warp_wait_grace_sec=120.0,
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
            monotonic_fn=lambda: now[0],
        )
        self.assertEqual(result["case_id"], CASE_ID)
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(result["run_id"], "run-1")
        self.assertEqual(result["site1_prefix"], "site1/run-1")
        self.assertEqual(result["site2_prefix"], "site2/run-1")
        self.assertEqual(handles["site1"].wait_timeouts, [720.0])
        self.assertEqual(handles["site2"].wait_timeouts, [420.0])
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
                ("terminate", "site2"),
                ("close", "site2"),
                ("terminate", "site1"),
                ("close", "site1"),
                ("sleep", 10.0),
            ],
        )

    def test_cleans_up_site1_proc_if_partition_raises(self):
        events = []

        class FakeRunner:
            def start(self, label, cmd):
                events.append(("start", label))
                return _FakeHandle(label, events)

        class BrokenPartitioner:
            def partition(self):
                raise RuntimeError("iptables failed")

            def restore(self):
                events.append(("restore",))

        site1 = Mock(endpoint="http://10.128.16.1:9000")
        site1.check_live.return_value = True
        site1.request.return_value = _empty_list_xml()
        site2 = Mock(endpoint="http://10.128.16.2:9000")
        site2.check_live.return_value = True
        site2.request.side_effect = [
            HttpResponse(status=200, headers={}, body=b""),
            _empty_list_xml(),
            _empty_list_xml(),
        ]

        cfg = PartitionTestConfig(
            site1_endpoint=site1.endpoint,
            site2_endpoint=site2.endpoint,
            access_key="ak",
            secret_key="sk",
            run_id="run-fail-part",
            partition_delay_sec=0.0,
            partition_duration_sec=0.0,
        )
        with self.assertRaisesRegex(RuntimeError, "iptables failed"):
            run_site_replication_warp_partition(
                cfg,
                site1_client=site1,
                site2_client=site2,
                runner=FakeRunner(),
                partitioner=BrokenPartitioner(),
                sleep_fn=lambda _: None,
            )
        self.assertEqual(events, [("start", "site1"), ("terminate", "site1"), ("close", "site1")])

    def test_sigterm_mid_partition_restores_firewall_and_terminates_both_procs(self):
        events = []

        class FakeRunner:
            def start(self, label, cmd):
                events.append(("start", label))
                return _FakeHandle(label, events)

        class TrackingPartitioner:
            def partition(self):
                events.append(("partition",))

            def restore(self):
                events.append(("restore",))

        def sleep_that_gets_sigterm(sec):
            if sec == 300.0:
                raise SignalTerminated(signal.SIGTERM)

        site1 = Mock(endpoint="http://10.128.16.1:9000")
        site1.check_live.return_value = True
        site1.request.return_value = _empty_list_xml()
        site2 = Mock(endpoint="http://10.128.16.2:9000")
        site2.check_live.return_value = True
        site2.request.side_effect = [
            HttpResponse(status=200, headers={}, body=b""),
            _empty_list_xml(),
            _empty_list_xml(),
        ]

        cfg = PartitionTestConfig(
            site1_endpoint=site1.endpoint,
            site2_endpoint=site2.endpoint,
            access_key="ak",
            secret_key="sk",
            run_id="run-sigterm",
            partition_delay_sec=0.0,
            partition_duration_sec=300.0,
        )
        with self.assertRaises(SignalTerminated):
            run_site_replication_warp_partition(
                cfg,
                site1_client=site1,
                site2_client=site2,
                runner=FakeRunner(),
                partitioner=TrackingPartitioner(),
                sleep_fn=sleep_that_gets_sigterm,
            )
        self.assertEqual(
            events,
            [
                ("start", "site1"),
                ("partition",),
                ("start", "site2"),
                ("restore",),
                ("terminate", "site2"),
                ("close", "site2"),
                ("terminate", "site1"),
                ("close", "site1"),
            ],
        )

    def test_warp_zero_exit_with_put_errors_fails_instead_of_false_pass(self):
        events = []

        class ErrorReportingRunner:
            def start(self, label, cmd):
                out = "PUT: 503 ServiceUnavailable\n * Errors: 5\n" if label == "site2" else " * Errors: 0\n"
                return _FakeHandle(label, events, rc=0, output=out)

        site1 = Mock(endpoint="http://10.128.16.1:9000")
        site1.check_live.return_value = True
        site1.request.return_value = _empty_list_xml()
        site2 = Mock(endpoint="http://10.128.16.2:9000")
        site2.check_live.return_value = True
        site2.request.side_effect = [
            HttpResponse(status=200, headers={}, body=b""),
            _empty_list_xml(),
            _empty_list_xml(),
        ]

        cfg = PartitionTestConfig(
            site1_endpoint=site1.endpoint,
            site2_endpoint=site2.endpoint,
            access_key="ak",
            secret_key="sk",
            run_id="run-err",
            partition_delay_sec=0.0,
            partition_duration_sec=0.0,
        )
        with self.assertRaisesRegex(RuntimeError, r"site2 warp reported 5 error\(s\)"):
            run_site_replication_warp_partition(
                cfg,
                site1_client=site1,
                site2_client=site2,
                runner=ErrorReportingRunner(),
                partitioner=Mock(),
                sleep_fn=lambda _: None,
            )

    def test_refuses_dirty_run_prefix_before_starting_warp(self):
        site1 = Mock(endpoint="http://10.128.16.1:9000")
        site1.check_live.return_value = True
        site1.request.side_effect = [
            _list_xml([("site1/reused/stale", 1024, "old")]),
            _empty_list_xml(),
        ]
        site2 = Mock(endpoint="http://10.128.16.2:9000")
        site2.check_live.return_value = True
        site2.request.return_value = HttpResponse(status=200, headers={}, body=b"")

        runner = Mock()
        cfg = PartitionTestConfig(
            site1_endpoint=site1.endpoint,
            site2_endpoint=site2.endpoint,
            access_key="ak",
            secret_key="sk",
            run_id="reused",
        )
        with self.assertRaisesRegex(RuntimeError, "clean prefix isolation"):
            run_site_replication_warp_partition(
                cfg,
                site1_client=site1,
                site2_client=site2,
                runner=runner,
                partitioner=Mock(),
                sleep_fn=lambda _: None,
            )
        runner.start.assert_not_called()

    def test_warp_wait_timeout_terminates_process_and_raises(self):
        events = []

        class HangingRunner:
            def start(self, label, cmd):
                return _FakeHandle(label, events, timeout_on_wait=(label == "site2"), output="hung")

        site1 = Mock(endpoint="http://10.128.16.1:9000")
        site1.check_live.return_value = True
        site1.request.return_value = _empty_list_xml()
        site2 = Mock(endpoint="http://10.128.16.2:9000")
        site2.check_live.return_value = True
        site2.request.side_effect = [
            HttpResponse(status=200, headers={}, body=b""),
            _empty_list_xml(),
            _empty_list_xml(),
        ]

        cfg = PartitionTestConfig(
            site1_endpoint=site1.endpoint,
            site2_endpoint=site2.endpoint,
            access_key="ak",
            secret_key="sk",
            run_id="run-timeout",
            partition_delay_sec=0.0,
            partition_duration_sec=0.0,
        )
        with self.assertRaisesRegex(RuntimeError, "site2 warp timed out"):
            run_site_replication_warp_partition(
                cfg,
                site1_client=site1,
                site2_client=site2,
                runner=HangingRunner(),
                partitioner=Mock(),
                sleep_fn=lambda _: None,
            )
        self.assertIn(("terminate", "site2"), events)
        self.assertIn(("terminate", "site1"), events)


if __name__ == "__main__":
    unittest.main()
