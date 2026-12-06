#!/usr/bin/env python3
"""Unit tests for the scanner performance impact, speed-budget, and soak gate suite."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.perf_gate.gates import (
    SPEED_PROFILES,
    PerfGateThresholds,
    abba_schedule,
    compare_historical_baseline,
    evaluate_abba_matrix,
    evaluate_extended_perf_budgets,
    evaluate_soak_stability,
    evaluate_speed_budget_compliance,
    linear_regression_slope,
)
from scripts.perf_gate.report import PERF_CASES
from scripts.perf_gate.runner import LivePerfGateDriver, main as perf_runner_main
from scripts.perf_gate.telemetry import (
    SCANNER_WORK_SOURCES,
    TelemetryCollector,
    compute_diskstats_delta,
    compute_net_dev_delta,
    compute_process_delta,
    parse_datausageinfo,
    parse_proc_diskstats,
    parse_proc_io,
    parse_proc_net_dev,
    parse_proc_stat,
    parse_proc_status,
    parse_prometheus_text,
    parse_scanner_status,
)
from scripts.perf_gate.warp_runner import (
    WORKLOAD_PROFILES,
    _extract_sample_duration_ms,
    _extract_sample_ttfb_ms,
    build_deep_namespace_seed_plan,
    build_warp_command,
    compute_percentiles,
    load_warp_samples_file,
    parse_duration_ms,
    parse_size_bytes,
    parse_warp_csv_samples,
    parse_warp_json_samples,
    parse_warp_summary_json,
    parse_warp_text_report,
    run_warp_workload,
)
from scripts.validation_report import validate_results


def _scanner_status_fixture(
    *,
    multiplier: int = 1,
    zero_source: str | None = None,
    sleep_events: int = 15,
    wait_events: int = 12,
    disk_iops_obs: float = 40.0,
    disk_iops_lim: float = 50.0,
    disk_bps_obs: float = 20_000_000.0,
    disk_bps_lim: float = 25_000_000.0,
    wait_ratio: float = 0.08,
    sleep_ratio: float = 0.12,
) -> dict:
    sources = {}
    for src in SCANNER_WORK_SOURCES:
        if src == zero_source:
            sources[src] = {"checked": 0, "queued": 0, "executed": 0, "failed": 0, "skipped": 0, "missed": 0}
        else:
            sources[src] = {
                "checked": 100 * multiplier,
                "queued": 25 * multiplier,
                "executed": 25 * multiplier,
                "failed": 0,
                "skipped": 0,
                "missed": 0,
            }
    return {
        "scanner_cycle": 5 * multiplier,
        "leader_epoch": 1,
        "last_cycle_duration_seconds": 12.5,
        "objects_scanned": 600 * multiplier if zero_source is None else 500 * multiplier,
        "work_sources": sources,
        "pacing_pressure": {
            "throttle_sleep_events": sleep_events,
            "disk_io_budget_wait_events": wait_events,
            "yield_events": 10,
            "last_cycle_throttle_sleep_ratio": sleep_ratio,
            "last_cycle_disk_io_budget_wait_ratio": wait_ratio,
            "concurrency": 4,
        },
        "disk_io_budget": [
            {
                "disk": "nvme0n1",
                "media": "flash",
                "iops_limit": disk_iops_lim,
                "bytes_per_sec_limit": disk_bps_lim,
                "charged_ops": 1200,
                "charged_bytes": 600_000_000,
                "wait_events": wait_events,
                "wait_seconds": 1.2,
                "observed_iops": disk_iops_obs,
                "observed_bytes_per_sec": disk_bps_obs,
            }
        ],
    }


def _workload_entry(
    method: str,
    size: str,
    *,
    tput: float,
    ops: float,
    p95: float,
    p99: float,
    p999: float,
    errors: int = 0,
) -> dict:
    return {
        "method": method,
        "object_size": size,
        "concurrency": 64,
        "sample_count": 1000,
        "error_count": errors,
        "http_503_count": 0,
        "error_rate": errors / 1000.0,
        "throughput_mib_s": tput,
        "ops_per_sec": ops,
        "latency_ms": {
            "avg": p95 * 0.5,
            "min": 0.5,
            "p50": p95 * 0.45,
            "p90": p95 * 0.85,
            "p95": p95,
            "p99": p99,
            "p999": p999,
            "max": p999 * 1.1,
        },
    }


def _healthy_abba_phases(
    *,
    groups: int = 2,
    c_tput_scale: float = 0.96,
    c_p99_scale: float = 1.08,
    c_p999_scale: float = 1.15,
    b_tput_scale: float = 0.99,
    b_p99_scale: float = 1.02,
    zero_source: str | None = None,
    c_sleep_events: int = 15,
    c_wait_events: int = 12,
    c_cpu_pct: float = 36.0,
    c_rss_mib: float = 1350.0,
    c_disk_iops_obs: float = 42.0,
) -> list[dict]:
    phases = []
    for spec in abba_schedule(groups):
        mode = spec["mode"]
        if mode == "A":
            ts, ps, p999s, cpu, rss = 1.0, 1.0, 1.0, 30.0, 1024.0
        elif mode == "B":
            ts, ps, p999s, cpu, rss = b_tput_scale, b_p99_scale, 1.04, 31.5, 1080.0
        else:
            ts, ps, p999s, cpu, rss = c_tput_scale, c_p99_scale, c_p999_scale, c_cpu_pct, c_rss_mib

        workloads = [
            _workload_entry("put", "4KiB", tput=120.0 * ts, ops=30000.0 * ts, p95=4.0 * ps, p99=6.0 * ps, p999=10.0 * p999s),
            _workload_entry("get", "256KiB", tput=850.0 * ts, ops=3400.0 * ts, p95=8.0 * ps, p99=12.0 * ps, p999=18.0 * p999s),
            _workload_entry("mixed", "4MiB", tput=920.0 * ts, ops=230.0 * ts, p95=20.0 * ps, p99=30.0 * ps, p999=45.0 * p999s),
            _workload_entry("list", "4KiB", tput=0.0, ops=1500.0 * ts, p95=5.0 * ps, p99=8.0 * ps, p999=12.0 * p999s),
        ]
        phase = {
            **spec,
            "workloads": workloads,
            "host_telemetry": {"cpu_pct_of_host": cpu, "rss_mib": rss},
        }
        if mode == "C":
            phase["scanner_status_before"] = _scanner_status_fixture(
                multiplier=1, sleep_events=0, wait_events=0, disk_iops_obs=c_disk_iops_obs
            )
            phase["scanner_status_after"] = _scanner_status_fixture(
                multiplier=2,
                zero_source=zero_source,
                sleep_events=c_sleep_events,
                wait_events=c_wait_events,
                disk_iops_obs=c_disk_iops_obs,
            )
        phases.append(phase)
    return phases


def _healthy_speed_runs() -> list[dict]:
    rates = {
        "slowest": 250.0,
        "slow": 600.0,
        "default": 1400.0,
        "fast": 2800.0,
        "fastest": 5200.0,
    }
    runs = []
    for speed in SPEED_PROFILES:
        runs.append(
            {
                "speed": speed,
                "scan_objects_per_sec": rates[speed],
                "foreground_p99_ratio": 1.06 if speed in {"slow", "default"} else 1.12,
                "scanner_status": _scanner_status_fixture(
                    disk_iops_obs=45.0,
                    disk_iops_lim=50.0,
                    wait_ratio=0.05 if speed in {"slow", "default"} else 0.01,
                    sleep_ratio=0.10 if speed in {"slow", "default"} else 0.0,
                ),
                "diskstats_delta": {"nvme0n1": {"total_iops": 120.0}},
            }
        )
    return runs


def _healthy_soak_data(
    *,
    rss_slope_per_hour: float = 0.25,
    certified: bool = True,
    zero_source: str | None = None,
    duration_hours: float = 6.0,
) -> dict:
    samples = []
    for idx in range(12):
        hour = idx * (duration_hours / 11.0)
        samples.append(
            {
                "elapsed_hours": hour,
                "nodes": {
                    "vm000": {"rss_mib": 1024.0 + rss_slope_per_hour * hour, "fd_count": 320 + (idx % 4)},
                    "vm001": {"rss_mib": 1030.0 + rss_slope_per_hour * hour, "fd_count": 318 + (idx % 3)},
                },
                "cycle_duration_seconds": 14.0 + (idx % 3) * 0.2,
                "p99_ms": 11.5 + (idx % 2) * 0.2,
                "p999_ms": 18.0 + (idx % 2) * 0.3,
                "foreground_errors": 0,
                "queues": {"mrf_depth": 5, "ilm_depth": 12, "replication_depth": 8},
            }
        )
    return {
        "samples": samples,
        "scanner_status_before": _scanner_status_fixture(multiplier=1),
        "scanner_status_after": _scanner_status_fixture(multiplier=5, zero_source=zero_source),
        "final_datausageinfo": {
            "scanner_cycle": 120,
            "scanner_epoch": 1,
            "usage_snapshot_complete": True,
            "usage_snapshot_converged": True,
            "buckets_usage": {
                "soak-bucket-a": {
                    "objects_count": 50000,
                    "versions_count": 65000,
                    "delete_markers_count": 1200,
                    "size": 50000 * 4096,
                    "usage_value_state": "certified" if certified else "carried",
                }
            },
        },
        "cleanup": {"status": "PASS"},
    }


class WarpRunnerTests(unittest.TestCase):
    def test_warp_commands_cover_all_four_methods_without_cli_secrets(self) -> None:
        for method in ("put", "get", "mixed", "list"):
            cmd = build_warp_command(
                method,
                hosts=["vm000:9000", "vm001:9000"],
                bucket="perf-bkt",
                object_size="256KiB",
                concurrency=64,
                duration="2m",
            )
            self.assertEqual(cmd[0], "warp")
            self.assertEqual(cmd[1], method)
            self.assertNotIn("--access-key", cmd)
            self.assertNotIn("--secret-key", cmd)
            self.assertIn("--noclear", cmd)
            if method == "mixed":
                self.assertIn("--get-distrib", cmd)
                self.assertIn("45", cmd)
            if method == "list":
                self.assertIn("--max-objects", cmd)

    def test_size_duration_and_exact_percentiles(self) -> None:
        self.assertEqual(parse_size_bytes("4KiB"), 4096)
        self.assertEqual(parse_size_bytes("256KiB"), 262144)
        self.assertEqual(parse_size_bytes("4MiB"), 4 * 1024 * 1024)
        self.assertAlmostEqual(parse_duration_ms("500µs"), 0.5)
        self.assertAlmostEqual(parse_duration_ms("1.5s"), 1500.0)

        samples = [float(i) for i in range(1, 1001)]
        pct = compute_percentiles(samples)
        self.assertEqual(pct["min"], 1.0)
        self.assertEqual(pct["p50"], 500.0)
        self.assertEqual(pct["p90"], 900.0)
        self.assertEqual(pct["p95"], 950.0)
        self.assertEqual(pct["p99"], 990.0)
        self.assertEqual(pct["p999"], 999.0)
        self.assertEqual(pct["max"], 1000.0)

    def test_deep_namespace_seed_plans(self) -> None:
        nightly = build_deep_namespace_seed_plan(50_000, depth=4, fanout=8)
        weekly = build_deep_namespace_seed_plan(200_000, depth=5, fanout=10)
        self.assertEqual(nightly["total_objects"], 50_000)
        self.assertEqual(weekly["total_objects"], 200_000)
        self.assertEqual(len(nightly["sample_keys"]), 16)
        self.assertTrue(all(key.count("/") == 4 for key in nightly["sample_keys"]))

    def test_parse_warp_json_csv_and_text_reports(self) -> None:
        json_rows = [
            {"duration_ms": float(i), "ttfb_ms": float(i) * 0.5, "bytes": 4096, "http_status": 200}
            for i in range(1, 101)
        ]
        parsed_json = parse_warp_json_samples(
            json.dumps({"duration_seconds": 2.0, "samples": json_rows}),
            method="put",
            object_size="4KiB",
            concurrency=64,
        )
        self.assertEqual(parsed_json["sample_count"], 100)
        self.assertEqual(parsed_json["error_count"], 0)
        self.assertEqual(parsed_json["latency_ms"]["p95"], 95.0)
        self.assertEqual(parsed_json["latency_ms"]["p99"], 99.0)
        self.assertEqual(parsed_json["latency_ms"]["p999"], 100.0)
        self.assertAlmostEqual(parsed_json["ops_per_sec"], 50.0)

        csv_lines = ["duration_ms,ttfb_ms,bytes,http_status,error"]
        for i in range(1, 201):
            csv_lines.append(f"{i * 0.5},{i * 0.2},262144,200,")
        parsed_csv = parse_warp_csv_samples(
            "\n".join(csv_lines),
            method="get",
            object_size="256KiB",
            concurrency=64,
            duration_seconds=4.0,
        )
        self.assertEqual(parsed_csv["sample_count"], 200)
        self.assertEqual(parsed_csv["latency_ms"]["p99"], 99.0)
        self.assertEqual(parsed_csv["latency_ms"]["p999"], 100.0)

        text_report = (
            "Report: LIST. Concurrency: 64. Ran: 2m\n"
            " * Average: 0.50 MiB/s, 1450.0 obj/s\n"
            " * Reqs: Avg: 4.1ms, 50%: 3.5ms, 90%: 6.2ms, 99%: 9.8ms, Fastest: 1.0ms, Slowest: 14.5ms\n"
        )
        parsed_text = parse_warp_text_report(text_report, method="list", object_size="4KiB")
        self.assertAlmostEqual(parsed_text["ops_per_sec"], 1450.0)
        self.assertAlmostEqual(parsed_text["latency_ms"]["p99"], 9.8)

    def test_unit_accurate_sample_duration_and_summary_json_and_benchdata(self) -> None:
        self.assertIn("monthly", WORKLOAD_PROFILES)
        self.assertGreaterEqual(WORKLOAD_PROFILES["monthly"].seed_objects, 200_000)

        # Explicit unit-typed fields without broken >= 10_000 heuristic!
        self.assertAlmostEqual(_extract_sample_duration_ms({"duration_ns": 5_000}) or 0.0, 0.005)
        self.assertAlmostEqual(_extract_sample_duration_ms({"latency_us": 2_500}) or 0.0, 2.5)
        self.assertAlmostEqual(_extract_sample_duration_ms({"duration_ms": 15_000}) or 0.0, 15_000.0)
        self.assertAlmostEqual(_extract_sample_duration_ms({"latency_s": 1.25}) or 0.0, 1_250.0)
        self.assertAlmostEqual(_extract_sample_duration_ms({"duration": "750µs"}) or 0.0, 0.75)
        self.assertAlmostEqual(
            _extract_sample_duration_ms({"start_ns": 1_000_000, "end_ns": 3_500_000}) or 0.0,
            2.5,
        )
        self.assertIsNone(_extract_sample_duration_ms({"start_ns": None, "end_ns": ""}))
        with self.assertRaises(ValueError):
            _extract_sample_duration_ms({"duration": 12_345})
        with self.assertRaises(ValueError):
            _extract_sample_duration_ms({"start_ns": True, "end_ns": 100})
        with self.assertRaises(ValueError):
            _extract_sample_duration_ms({"start_ns": "bad", "end_ns": 100})

        self.assertAlmostEqual(_extract_sample_ttfb_ms({"first_byte_ms": "1.5ms"}) or 0.0, 1.5)
        self.assertAlmostEqual(_extract_sample_ttfb_ms({"first_byte_us": 400}) or 0.0, 0.4)

        summary_payload = json.dumps(
            {
                "total": {
                    "throughput": {
                        "bytes_per_sec": 104_857_600.0,
                        "obj_per_sec": 400.0,
                        "measure_duration_millis": 60_000,
                    },
                    "latencies": {
                        "avg_ms": 3.2,
                        "median_ms": 2.8,
                        "p90_ms": 5.1,
                        "p95_ms": 6.4,
                        "99th_ms": 8.9,
                        "p99.9": "12.4ms",
                    },
                    "requests_by_client": {"client-0": 24_000},
                    "errors": 0,
                }
            }
        )
        parsed_sum = parse_warp_summary_json(
            summary_payload, method="mixed", object_size="256KiB", concurrency=64
        )
        self.assertAlmostEqual(parsed_sum["throughput_mib_s"], 100.0)
        self.assertAlmostEqual(parsed_sum["ops_per_sec"], 400.0)
        self.assertAlmostEqual(parsed_sum["latency_ms"]["p50"], 2.8)
        self.assertAlmostEqual(parsed_sum["latency_ms"]["p99"], 8.9)
        self.assertAlmostEqual(parsed_sum["latency_ms"]["p999"], 12.4)
        self.assertEqual(parsed_sum["sample_count"], 24_000)

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            csv_file = tdir / "samples.csv"
            csv_file.write_text("duration_ms,first_byte_ms,bytes,http_status\n2.0,0.5,4096,200\n4.0,1.0,4096,200\n")
            loaded_csv = load_warp_samples_file(csv_file, method="put", object_size="4KiB")
            self.assertEqual(loaded_csv["sample_count"], 2)
            self.assertEqual(loaded_csv["latency_ms"]["p99"], 4.0)

            json_file = tdir / "samples.json"
            json_file.write_text(json.dumps([{"latency_us": 1500, "bytes": 4096, "http_status": 200}]))
            loaded_json = load_warp_samples_file(json_file, method="put", object_size="4KiB", duration_seconds=1.0)
            self.assertAlmostEqual(loaded_json["latency_ms"]["p50"], 1.5)

            zst_file = tdir / "samples.csv.zst"
            zst_file.write_bytes(b"fake-zst")
            from unittest import mock

            with mock.patch("scripts.perf_gate.warp_runner.subprocess.run") as m_run:
                m_run.return_value = subprocess.CompletedProcess(
                    ["zstd", "-dc", str(zst_file)],
                    0,
                    stdout="duration_ns,bytes,http_status\n3000000,4096,200\n5000000,4096,200\n",
                    stderr="",
                )
                loaded_zst = load_warp_samples_file(zst_file, method="get", object_size="4KiB", duration_seconds=1.0)
                self.assertAlmostEqual(loaded_zst["latency_ms"]["p99"], 5.0)

            # Verify run_warp_workload combines benchdata .csv + stdout --json summary!
            fake_warp_script = tdir / "fake-warp.sh"
            fake_warp_script.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "BENCH=\"\"\n"
                "while [ $# -gt 0 ]; do\n"
                "  if [ \"$1\" = \"--benchdata\" ]; then BENCH=\"$2\"; shift 2; else shift; fi\n"
                "done\n"
                "printf 'duration_ms,bytes,http_status\\n1.5,4096,200\\n3.5,4096,200\\n' > \"${BENCH}.csv\"\n"
                f"cat <<'JSON'\n{summary_payload}\nJSON\n",
                encoding="utf-8",
            )
            fake_warp_script.chmod(0o755)
            wl_out = run_warp_workload(
                "mixed",
                hosts=["127.0.0.1:9000"],
                bucket="bkt",
                output_dir=tdir / "wl-out",
                object_size="4KiB",
                warp_bin=str(fake_warp_script),
            )
            self.assertEqual(wl_out["source_format"], "benchdata+summary-json")
            self.assertAlmostEqual(wl_out["latency_ms"]["p99"], 3.5)
            self.assertAlmostEqual(wl_out["ops_per_sec"], 400.0)


class TelemetryParsingTests(unittest.TestCase):
    def test_proc_stat_status_io_and_delta(self) -> None:
        # Process name intentionally contains spaces and parentheses.
        stat1 = "4242 (rustfs (io)) S 1 4242 4242 0 -1 4194560 0 0 0 0 1000 500 0 0 20 0 32 0 100 0 262144"
        stat2 = "4242 (rustfs (io)) S 1 4242 4242 0 -1 4194560 0 0 0 0 1400 700 0 0 20 0 32 0 100 0 270000"
        p1 = parse_proc_stat(stat1, clk_tck=100)
        p2 = parse_proc_stat(stat2, clk_tck=100)
        self.assertEqual(p1["comm"], "rustfs (io)")
        self.assertEqual(p1["total_ticks"], 1500)
        self.assertEqual(p2["total_ticks"], 2100)

        status1 = parse_proc_status("Name:\trustfs\nVmSize:\t4096000 kB\nVmRSS:\t1048576 kB\nVmHWM:\t1100000 kB\nThreads:\t32\n")
        status2 = parse_proc_status("Name:\trustfs\nVmSize:\t4196000 kB\nVmRSS:\t1179648 kB\nVmHWM:\t1200000 kB\nThreads:\t32\n")
        io1 = parse_proc_io("rchar: 1000\nwchar: 2000\nsyscr: 10\nsyscw: 20\nread_bytes: 4096\nwrite_bytes: 8192\n")
        io2 = parse_proc_io("rchar: 5000\nwchar: 6000\nsyscr: 50\nsyscw: 60\nread_bytes: 20480\nwrite_bytes: 40960\n")

        delta = compute_process_delta(
            {**p1, **status1, "io": io1, "fd_count": 200},
            {**p2, **status2, "io": io2, "fd_count": 210},
            elapsed_seconds=10.0,
            total_host_cores=16,
        )
        self.assertAlmostEqual(delta["cpu_cores"], 0.6)
        self.assertAlmostEqual(delta["cpu_pct_of_host"], 3.75)
        self.assertAlmostEqual(delta["rss_delta_mib"], 128.0)
        self.assertEqual(delta["io_delta"]["write_bytes"], 32768)

    def test_proc_diskstats_and_net_dev_deltas(self) -> None:
        disk_before = " 259 0 nvme0n1 1000 0 8000 100 500 0 4000 50 0 200 150\n"
        disk_after = " 259 0 nvme0n1 1500 0 16192 200 750 0 12192 100 0 2200 350\n"
        d0 = parse_proc_diskstats(disk_before, devices=["nvme0n1"])
        d1 = parse_proc_diskstats(disk_after, devices=["nvme0n1"])
        dd = compute_diskstats_delta(d0, d1, elapsed_seconds=10.0)["nvme0n1"]
        self.assertAlmostEqual(dd["read_iops"], 50.0)
        self.assertAlmostEqual(dd["write_iops"], 25.0)
        self.assertAlmostEqual(dd["read_mib_s"], 0.4)
        self.assertAlmostEqual(dd["utilization_pct"], 20.0)

        net_before = "  eth0: 1048576 100 0 0 0 0 0 0 2097152 200 0 0 0 0 0 0\n"
        net_after = "  eth0: 11534336 1000 0 0 0 0 0 0 23068672 2000 0 0 0 0 0 0\n"
        nd = compute_net_dev_delta(
            parse_proc_net_dev(net_before, interfaces=["eth0"]),
            parse_proc_net_dev(net_after, interfaces=["eth0"]),
            elapsed_seconds=10.0,
        )["eth0"]
        self.assertAlmostEqual(nd["rx_mib_s"], 1.0)
        self.assertAlmostEqual(nd["tx_mib_s"], 2.0)

    def test_scanner_status_usage_prometheus_and_collector(self) -> None:
        parsed_st = parse_scanner_status(_scanner_status_fixture())
        self.assertEqual(parsed_st["objects_scanned"], 600)
        self.assertEqual(parsed_st["work_sources"]["bitrot"]["checked"], 100)
        self.assertEqual(len(parsed_st["disk_io_budget"]), 1)

        prom_text = (
            "# HELP rustfs_scanner_objects_scanned Total scanned\n"
            "# TYPE rustfs_scanner_objects_scanned counter\n"
            'rustfs_scanner_objects_scanned{source="bitrot",node="vm000"} 1234\n'
            'rustfs_process_rss_bytes{node="vm000"} 1.073741824e+09\n'
        )
        metrics = parse_prometheus_text(prom_text)
        self.assertEqual(len(metrics), 2)
        self.assertEqual(metrics[0]["labels"]["source"], "bitrot")
        self.assertEqual(metrics[0]["value"], 1234.0)

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "telemetry.jsonl"
            collector = TelemetryCollector(
                ["vm000"],
                out,
                interval_seconds=0.05,
                node_fetcher=lambda node: {"fd_count": 200},
                admin_fetcher=lambda: {"scanner_status": _scanner_status_fixture()},
                prom_fetcher=lambda node: prom_text,
            )
            sample = collector.collect_once()
            self.assertIn("vm000", sample["nodes"])
            self.assertEqual(sample["admin"]["scanner_status"]["objects_scanned"], 600)
            self.assertTrue(out.is_file())


class PerformanceGateEvaluatorTests(unittest.TestCase):
    def test_abba_passes_flash_and_hdd_and_warns_between_92_and_95(self) -> None:
        res_flash = evaluate_abba_matrix(_healthy_abba_phases(), media="flash")
        self.assertTrue(res_flash["passed"], res_flash["failures"])
        self.assertEqual(res_flash["warnings"], [])

        # Between 0.92 hard gate and 0.95 warning threshold: PASS with warnings.
        res_warn = evaluate_abba_matrix(_healthy_abba_phases(c_tput_scale=0.935), media="flash")
        self.assertTrue(res_warn["passed"], res_warn["failures"])
        self.assertTrue(len(res_warn["warnings"]) > 0)

        # HDD allows up to 1.25x P99 and 1.40x P99.9.
        res_hdd = evaluate_abba_matrix(
            _healthy_abba_phases(c_p99_scale=1.22, c_p999_scale=1.35), media="hdd"
        )
        self.assertTrue(res_hdd["passed"], res_hdd["failures"])
        res_flash_strict = evaluate_abba_matrix(
            _healthy_abba_phases(c_p99_scale=1.22, c_p999_scale=1.35), media="flash"
        )
        self.assertFalse(res_flash_strict["passed"])

    def test_abba_anti_vacuity_fails_if_any_work_source_is_zero(self) -> None:
        for src in SCANNER_WORK_SOURCES:
            with self.subTest(zero_source=src):
                res = evaluate_abba_matrix(_healthy_abba_phases(zero_source=src))
                self.assertFalse(res["passed"])
                self.assertIn(src, res["anti_vacuity"]["vacuous_sources"])
                self.assertTrue(any("vacuous-idle-scanner" in f for f in res["failures"]))

    def test_abba_failure_modes(self) -> None:
        # Throughput hard gate breach
        self.assertFalse(evaluate_abba_matrix(_healthy_abba_phases(c_tput_scale=0.90))["passed"])
        self.assertFalse(evaluate_abba_matrix(_healthy_abba_phases(b_tput_scale=0.96))["passed"])
        # CPU & RSS delta breaches
        self.assertFalse(evaluate_abba_matrix(_healthy_abba_phases(c_cpu_pct=45.0))["passed"])
        self.assertFalse(evaluate_abba_matrix(_healthy_abba_phases(c_rss_mib=1600.0))["passed"])
        # Disk I/O budget violation (> 1.15x of 50 IOPS = 57.5)
        self.assertFalse(evaluate_abba_matrix(_healthy_abba_phases(c_disk_iops_obs=65.0))["passed"])
        # Missing throttling activity proof
        res_no_throttle = evaluate_abba_matrix(_healthy_abba_phases(c_sleep_events=0, c_wait_events=0))
        self.assertFalse(res_no_throttle["passed"])
        self.assertTrue(any("throttling proof" in f for f in res_no_throttle["failures"]))
        # Reordered ABBA schedule
        reordered = _healthy_abba_phases()
        reordered[0], reordered[1] = reordered[1], reordered[0]
        self.assertFalse(evaluate_abba_matrix(reordered)["passed"])

    def test_historical_baseline_comparison(self) -> None:
        baseline = {
            "release": "v1.0.0",
            "mode_c_workloads": {
                "put:4KiB": {"throughput": 115.0, "p99_ms": 6.5},
            },
        }
        res_ok = evaluate_abba_matrix(_healthy_abba_phases(), historical_baseline=baseline)
        self.assertTrue(res_ok["passed"], res_ok["failures"])
        res_reg = compare_historical_baseline(
            {"put:4KiB": {"throughput": 90.0, "p99_ms": 9.0}},
            baseline,
        )
        self.assertFalse(res_reg["passed"])
        self.assertEqual(len(res_reg["failures"]), 2)

    def test_speed_sweep_monotonicity_and_budget_compliance(self) -> None:
        ok = evaluate_speed_budget_compliance(_healthy_speed_runs())
        self.assertTrue(ok["passed"], ok["failures"])

        non_mono = _healthy_speed_runs()
        non_mono[3]["scan_objects_per_sec"] = 1200.0  # fast < default
        bad_mono = evaluate_speed_budget_compliance(non_mono)
        self.assertFalse(bad_mono["passed"])
        self.assertTrue(any("non-monotonic" in f for f in bad_mono["failures"]))

        no_yield = _healthy_speed_runs()
        no_yield[2]["scanner_status"]["pacing_pressure"]["last_cycle_disk_io_budget_wait_ratio"] = 0.0
        no_yield[2]["scanner_status"]["pacing_pressure"]["last_cycle_throttle_sleep_ratio"] = 0.0
        bad_yield = evaluate_speed_budget_compliance(no_yield)
        self.assertFalse(bad_yield["passed"])
        self.assertTrue(any("did not yield" in f for f in bad_yield["failures"]))

    def test_soak_linear_regression_rss_leak_and_certification(self) -> None:
        reg = linear_regression_slope([0.0, 1.0, 2.0, 3.0], [100.0, 105.0, 110.0, 115.0])
        self.assertAlmostEqual(reg["slope"], 5.0)
        self.assertAlmostEqual(reg["r_squared"], 1.0)

        ok = evaluate_soak_stability(_healthy_soak_data(rss_slope_per_hour=0.25), duration_hours_target=6.0)
        self.assertTrue(ok["passed"], ok["failures"])

        leaking = evaluate_soak_stability(_healthy_soak_data(rss_slope_per_hour=4.5), duration_hours_target=6.0)
        self.assertFalse(leaking["passed"])
        self.assertTrue(any("RSS leak slope" in f for f in leaking["failures"]))

        uncert = evaluate_soak_stability(
            _healthy_soak_data(certified=False, duration_hours=24.0), duration_hours_target=24.0
        )
        self.assertFalse(uncert["passed"])
        self.assertTrue(any("without certified usage" in f for f in uncert["failures"]))

        vacuous = evaluate_soak_stability(_healthy_soak_data(zero_source="heal"), duration_hours_target=6.0)
        self.assertFalse(vacuous["passed"])
        self.assertTrue(any("vacuous-soak" in f for f in vacuous["failures"]))

        # Short observed soak duration (< 95% of target) fails closed.
        short_soak = _healthy_soak_data(duration_hours=2.0)
        res_short = evaluate_soak_stability(short_soak, duration_hours_target=6.0)
        self.assertFalse(res_short["passed"])
        self.assertTrue(any("observed duration" in f for f in res_short["failures"]))

        # Node scrape errors or < 4 valid samples fail closed without 0.0 RSS skew.
        err_soak = _healthy_soak_data(duration_hours=6.0)
        err_soak["samples"][2]["node_errors"] = {"vm001": "SSH timeout"}
        del err_soak["samples"][2]["nodes"]["vm001"]
        res_err = evaluate_soak_stability(err_soak, duration_hours_target=6.0)
        self.assertFalse(res_err["passed"])
        self.assertTrue(any("node scrape error" in f for f in res_err["failures"]))

    def test_nan_inf_and_empty_telemetry_fail_closed_across_gates(self) -> None:
        import math
        from scripts.perf_gate.telemetry import _as_float

        # Prometheus parser still accepts +Inf/NaN buckets, while telemetry/gates reject non-finite values.
        prom = parse_prometheus_text('http_bucket{le="+Inf"} 42\ngauge_nan NaN\n')
        self.assertEqual(prom[0]["value"], 42.0)
        self.assertTrue(math.isnan(prom[1]["value"]))
        with self.assertRaises(ValueError):
            _as_float(float("nan"))
        with self.assertRaises(ValueError):
            _as_float("Inf")

        # NaN in ABBA workload latency fails closed.
        nan_phases = _healthy_abba_phases()
        nan_phases[2]["workloads"][0]["latency_ms"]["p99"] = float("nan")
        res_nan = evaluate_abba_matrix(nan_phases)
        self.assertFalse(res_nan["passed"])
        self.assertTrue(any("non-finite" in f for f in res_nan["failures"]))

        # Missing host CPU/RSS telemetry or empty disk_io_budget or non-zero failed/missed fails closed.
        no_host = _healthy_abba_phases()
        for p in no_host:
            if p["mode"] == "B":
                p["host_telemetry"] = {}
        self.assertFalse(evaluate_abba_matrix(no_host)["passed"])

        empty_budget = _healthy_abba_phases()
        empty_budget[2]["scanner_status_after"]["disk_io_budget"] = []
        self.assertFalse(evaluate_abba_matrix(empty_budget)["passed"])

        failed_src = _healthy_abba_phases()
        failed_src[2]["scanner_status_after"]["work_sources"]["heal"]["failed"] = 1
        self.assertFalse(evaluate_abba_matrix(failed_src)["passed"])

        # Speed budget rejects invalid media, empty disk_io_budget, and Inf rates.
        with self.assertRaises(ValueError):
            evaluate_speed_budget_compliance(_healthy_speed_runs(), media="tape")
        inf_speed = _healthy_speed_runs()
        inf_speed[0]["scan_objects_per_sec"] = float("inf")
        self.assertFalse(evaluate_speed_budget_compliance(inf_speed)["passed"])

        # Historical baseline fails closed when zero workload keys match or baseline is NaN.
        empty_hist = compare_historical_baseline(
            {"put:4KiB": {"throughput": 100.0, "p99_ms": 5.0}},
            {"release": "v1.0.0", "mode_c_workloads": {"other:1MiB": {"throughput": 100.0, "p99_ms": 5.0}}},
        )
        self.assertFalse(empty_hist["passed"])
        self.assertTrue(any("zero workload keys" in f for f in empty_hist["failures"]))


class PerfGateReceiptAndCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.rc_bin = self.root / "rc"
        self.rc_bin.write_bytes(b"fake-rc-binary")
        self.head = subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True
        ).strip()
        self.manifest = self.root / "candidate.json"
        self.manifest.write_text(
            json.dumps(
                {
                    "package_url": "https://example.invalid/rustfs.deb",
                    "package_sha256": "a" * 64,
                    "binary_sha256": "b" * 64,
                    "source_sha": "c" * 40,
                }
            ),
            encoding="utf-8",
        )
        self.catalog = json.loads((ROOT / "validation-cases.json").read_text(encoding="utf-8"))

    def test_all_four_perf_cases_pass_validation_report_and_dashboard_schema(self) -> None:
        obs_map = {
            "perf.scanner-impact-abba": {"phases": _healthy_abba_phases(), "cleanup": {"status": "PASS"}},
            "perf.scanner-speed-budget-compliance": {"speed_runs": _healthy_speed_runs(), "cleanup": {"status": "PASS"}},
            "perf.scanner-soak-6h": _healthy_soak_data(duration_hours=6.0),
            "perf.scanner-soak-24h": _healthy_soak_data(duration_hours=24.0),
        }
        obs_file = self.root / "perf-obs.json"
        obs_file.write_text(json.dumps(obs_map), encoding="utf-8")
        artifacts = self.root / "perf-artifacts"

        rc = perf_runner_main(
            [
                "--cases",
                "all",
                "--candidate-manifest",
                str(self.manifest),
                "--testing-commit",
                self.head,
                "--validation-artifacts-dir",
                str(artifacts),
                "--rc-bin",
                str(self.rc_bin),
                "--observations-file",
                str(obs_file),
                "-y",
            ]
        )
        self.assertEqual(rc, 0)
        self.assertTrue((artifacts / "dashboard-report.json").is_file())
        agg_dash = json.loads((artifacts / "dashboard-report.json").read_text(encoding="utf-8"))
        self.assertEqual(set(agg_dash["cases"].keys()), set(PERF_CASES))
        for cid in PERF_CASES:
            self.assertTrue((artifacts / f"dashboard-report-{cid}.json").is_file())
        self.assertTrue((artifacts / "summary.md").is_file())

        for case_id in PERF_CASES:
            _, errors = validate_results(
                self.catalog,
                artifacts / "cases",
                gate_statuses=set(),
                gate_cases={case_id},
            )
            self.assertEqual(errors, [], f"validation_report errors for {case_id}: {errors}")

        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "scripts/validation_report.py"),
                "--catalog",
                str(ROOT / "validation-cases.json"),
                "--results-dir",
                str(artifacts / "cases"),
                "--output",
                str(self.root / "perf-gate-report.md"),
                "--gate-case",
                "perf.scanner-impact-abba",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

        verify_proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "scripts/functional_chain_evidence.py"),
                "verify-report",
                "--suite",
                "scanner-perf-gate",
                "--report",
                str(artifacts / "report.md"),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(verify_proc.returncode, 0, verify_proc.stderr)

    def test_failed_perf_gate_fails_validation_report_gate(self) -> None:
        obs_file = self.root / "perf-fail.json"
        obs_file.write_text(
            json.dumps({"phases": _healthy_abba_phases(zero_source="lifecycle"), "cleanup": {"status": "PASS"}}),
            encoding="utf-8",
        )
        artifacts = self.root / "perf-artifacts-fail"
        rc = perf_runner_main(
            [
                "--validation-case",
                "perf.scanner-impact-abba",
                "--candidate-manifest",
                str(self.manifest),
                "--testing-commit",
                self.head,
                "--validation-artifacts-dir",
                str(artifacts),
                "--rc-bin",
                str(self.rc_bin),
                "--observations-file",
                str(obs_file),
                "-y",
            ]
        )
        self.assertEqual(rc, 1)
        _, errors = validate_results(
            self.catalog,
            artifacts / "cases",
            gate_statuses=set(),
            gate_cases={"perf.scanner-impact-abba"},
        )
        self.assertTrue(any("gate verdict is 'FAIL'" in err for err in errors))

    def test_shell_entrypoint_dry_run_exits_zero(self) -> None:
        proc = subprocess.run(
            [
                "bash",
                str(ROOT / "rustfs-scanner-perf-gate.sh"),
                "--validation-case",
                "perf.scanner-impact-abba",
                "--profile",
                "nightly",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["seed_plan"]["total_objects"], 50_000)
        self.assertEqual(len(parsed["abba_schedule"]), 12)

    def test_live_perf_driver_supports_abba_speed_and_soak(self) -> None:
        from scripts.validation_scanner_usage.client import Evidence, ProbeError

        clock = {"now": 1000.0}

        def fake_clock() -> float:
            return clock["now"]

        class FakeAdmin:
            def __init__(self) -> None:
                self.step = 0
                self.deleted_buckets: list[str] = []

            def admin(self, path: str, **_kwargs: object) -> dict:
                self.step += 1
                if path.endswith("/scanner/status"):
                    st = _scanner_status_fixture(
                        multiplier=self.step,
                        sleep_events=15 * self.step,
                        wait_events=12 * self.step,
                    )
                    # Cubic growth ensures scan_objects_per_sec increases strictly across speed profiles.
                    st["objects_scanned"] = (self.step ** 3) * 100
                    return st
                return {
                    "scanner_cycle": 10,
                    "scanner_epoch": 1,
                    "usage_snapshot_complete": True,
                    "usage_snapshot_converged": True,
                    "buckets_usage": {
                        "perf-soak-mixed": {
                            "objects_count": 100,
                            "versions_count": 100,
                            "delete_markers_count": 0,
                            "size": 409600,
                            "usage_value_state": "certified",
                        }
                    },
                }

            def s3(self, op: str, *args: object, **_kwargs: object) -> dict:
                tokens = [str(a) for a in args]
                if op == "list-object-versions":
                    return {"Versions": [], "DeleteMarkers": []}
                if op == "delete-bucket" and "--bucket" in tokens:
                    self.deleted_buckets.append(tokens[tokens.index("--bucket") + 1])
                return {}

        tick = {"n": 0}

        def fake_node_fetch(_node: str) -> dict:
            tick["n"] += 1
            return {
                "pid": 4242,
                "nproc": 16,
                "proc_stat": {"total_ticks": tick["n"] * 20, "clk_tck": 100},
                "proc_status": {"vm_rss_bytes": 120 * 1024 * 1024},
                "proc_io": {},
                "fd_count": 64,
                "diskstats": {
                    "nvme0n1": {
                        "reads_completed": tick["n"] * 600,
                        "writes_completed": tick["n"] * 400,
                        "sectors_read": tick["n"] * 8000,
                        "sectors_written": tick["n"] * 4000,
                        "io_ticks_ms": tick["n"] * 100,
                        "sector_bytes": 512,
                    }
                },
                "net_dev": {},
            }

        def fake_collector(path: Path) -> TelemetryCollector:
            return TelemetryCollector(
                ["vm000"], path, interval_seconds=60.0, node_fetcher=fake_node_fetch, clock_fn=fake_clock
            )

        warp_step = {"step_s": 15.0}

        def fake_warp(method: str, **_kwargs: object) -> dict:
            clock["now"] += warp_step["step_s"]
            return {
                "method": method,
                "object_size": "4KiB",
                "throughput_mib_s": 100.0,
                "ops_per_sec": 25000.0,
                "error_count": 0,
                "error_rate": 0.0,
                "http_503_count": 0,
                "latency_ms": {"p50": 1.0, "p90": 2.0, "p95": 2.5, "p99": 3.0, "p999": 4.5},
            }

        modes_seen: list[dict[str, str]] = []
        readiness_checks = {"count": 0}
        fake_admin = FakeAdmin()
        ev = Evidence(self.root / "live-perf-ev")
        driver = LivePerfGateDriver(
            hosts=["127.0.0.1:9000"],
            nodes=["vm000"],
            workload_profile="smoke",
            ssh_user="azureuser",
            evidence=ev,
            admin_client=fake_admin,
            mode_switcher=lambda env: modes_seen.append(dict(env)),
            warp_executor=fake_warp,
            collector_factory=fake_collector,
            clock_fn=fake_clock,
            sleep_fn=lambda s: None,
            readiness_waiter=lambda: readiness_checks.__setitem__("count", readiness_checks["count"] + 1),
        )
        abba_obs = driver.run_case("perf.scanner-impact-abba")
        self.assertTrue(modes_seen)
        self.assertGreater(readiness_checks["count"], 0)
        self.assertEqual(abba_obs["cleanup"]["status"], "PASS")
        self.assertTrue(fake_admin.deleted_buckets)
        abba_eval = evaluate_abba_matrix(abba_obs["phases"])
        self.assertTrue(abba_eval["passed"], abba_eval["failures"])

        # Speed-budget compliance live driver path (verifying diskstats_delta & cleanup).
        speed_obs = driver.run_case("perf.scanner-speed-budget-compliance")
        self.assertEqual(speed_obs["cleanup"]["status"], "PASS")
        self.assertTrue(all("nvme0n1" in r["diskstats_delta"] for r in speed_obs["speed_runs"]))
        speed_eval = evaluate_speed_budget_compliance(speed_obs["speed_runs"])
        self.assertTrue(speed_eval["passed"], speed_eval["failures"])

        # 6h soak live driver path with advancing monotonic clock (3600s per window).
        warp_step["step_s"] = 3600.0
        soak_obs = driver.run_case("perf.scanner-soak-6h")
        self.assertEqual(soak_obs["cleanup"]["status"], "PASS")
        soak_eval = evaluate_soak_stability(soak_obs, duration_hours_target=6.0)
        self.assertTrue(soak_eval["passed"], soak_eval["failures"])

        # Node scrape error during soak is recorded in node_errors (never masked as 0.0) and fails closed.
        def broken_node_fetch(_node: str) -> dict:
            raise RuntimeError("SSH connection reset")

        broken_driver = LivePerfGateDriver(
            hosts=["127.0.0.1:9000"],
            nodes=["vm000"],
            workload_profile="smoke",
            ssh_user="azureuser",
            evidence=Evidence(self.root / "live-perf-broken"),
            admin_client=FakeAdmin(),
            mode_switcher=lambda _env: None,
            warp_executor=fake_warp,
            collector_factory=lambda p: TelemetryCollector(
                ["vm000"], p, interval_seconds=60.0, node_fetcher=broken_node_fetch, clock_fn=fake_clock
            ),
            clock_fn=fake_clock,
            sleep_fn=lambda s: None,
            readiness_waiter=lambda: None,
        )
        broken_soak = broken_driver.run_case("perf.scanner-soak-6h")
        self.assertTrue(all("vm000" in s["node_errors"] for s in broken_soak["samples"]))
        self.assertTrue(all("vm000" not in s["nodes"] for s in broken_soak["samples"]))
        self.assertFalse(evaluate_soak_stability(broken_soak, duration_hours_target=6.0)["passed"])

        # Missing cleanup status in observations defaults to FAIL in execute_perf_case.
        missing_cleanup_file = self.root / "no-cleanup.json"
        missing_cleanup_file.write_text(json.dumps({"phases": _healthy_abba_phases()}), encoding="utf-8")
        no_cleanup_art = self.root / "no-cleanup-artifacts"
        rc_nc = perf_runner_main(
            [
                "--validation-case",
                "perf.scanner-impact-abba",
                "--candidate-manifest",
                str(self.manifest),
                "--testing-commit",
                self.head,
                "--validation-artifacts-dir",
                str(no_cleanup_art),
                "--rc-bin",
                str(self.rc_bin),
                "--observations-file",
                str(missing_cleanup_file),
                "-y",
            ]
        )
        self.assertEqual(rc_nc, 1)
        nc_receipt = json.loads((no_cleanup_art / "cases/perf.scanner-impact-abba.json").read_text(encoding="utf-8"))
        self.assertEqual(nc_receipt["cleanup_status"], "FAIL")


class ExtendedPerfBudgetGatesTest(unittest.TestCase):
    def test_optional_delete_ttfb_and_stall_budgets_pass_and_fail(self):
        strict = PerfGateThresholds(
            min_delete_obj_per_s=500.0,
            max_p50_to_ttfb_ratio=2.0,
            max_stall_secs=120.0,
        )
        ok = evaluate_extended_perf_budgets(
            delete_obj_per_s=750.0,
            get_1kib_p50_ms=3.0,
            get_1kib_ttfb_ms=2.0,
            soak_progress_samples=[
                {"elapsed_secs": 0.0, "completed_ops": 100},
                {"elapsed_secs": 60.0, "completed_ops": 250},
                {"elapsed_secs": 120.0, "completed_ops": 410},
            ],
            thresholds=strict,
        )
        self.assertTrue(ok["passed"], ok["failures"])

        bad_delete = evaluate_extended_perf_budgets(
            delete_obj_per_s=120.0,
            get_1kib_p50_ms=3.0,
            get_1kib_ttfb_ms=2.0,
            soak_progress_samples=[{"elapsed_secs": 0.0, "completed_ops": 1}, {"elapsed_secs": 30.0, "completed_ops": 2}],
            thresholds=strict,
        )
        self.assertFalse(bad_delete["passed"])
        self.assertTrue(any("bulk-delete throughput" in f for f in bad_delete["failures"]))

        bad_ttfb = evaluate_extended_perf_budgets(
            delete_obj_per_s=750.0,
            get_1kib_p50_ms=15.0,
            get_1kib_ttfb_ms=2.0,
            soak_progress_samples=[{"elapsed_secs": 0.0, "completed_ops": 1}, {"elapsed_secs": 30.0, "completed_ops": 2}],
            thresholds=strict,
        )
        self.assertFalse(bad_ttfb["passed"])
        self.assertTrue(any("P50/TTFB" in f for f in bad_ttfb["failures"]))

        bad_stall = evaluate_extended_perf_budgets(
            delete_obj_per_s=750.0,
            get_1kib_p50_ms=3.0,
            get_1kib_ttfb_ms=2.0,
            soak_progress_samples=[
                {"elapsed_secs": 0.0, "completed_ops": 500},
                {"elapsed_secs": 180.0, "completed_ops": 500},
            ],
            thresholds=strict,
        )
        self.assertFalse(bad_stall["passed"])
        self.assertTrue(any("stalled" in f for f in bad_stall["failures"]))

    def test_abba_and_soak_enforce_optional_extended_budgets(self):
        phases = _healthy_abba_phases()
        for p in phases:
            p["workloads"].append(
                {
                    **_workload_entry("delete", "1KiB", tput=0.0, ops=150.0, p95=10.0, p99=12.0, p999=15.0),
                    "delete_obj_per_s": 150.0,
                }
            )
            for wl in p["workloads"]:
                if wl["method"] == "get":
                    wl["ttfb_p50_ms"] = 1.0  # makes p50/ttfb > 3x
        res = evaluate_abba_matrix(
            phases,
            thresholds=PerfGateThresholds(min_delete_obj_per_s=400.0, max_p50_to_ttfb_ratio=2.0),
        )
        self.assertFalse(res["passed"])
        self.assertTrue(any("bulk-delete throughput" in f for f in res["failures"]))
        self.assertTrue(any("P50/TTFB" in f for f in res["failures"]))

        soak = _healthy_soak_data()
        for sample in soak["samples"]:
            sample["completed_ops"] = 1000  # frozen across entire 6h soak
        soak_res = evaluate_soak_stability(
            soak,
            duration_hours_target=6.0,
            thresholds=PerfGateThresholds(max_stall_secs=600.0),
        )
        self.assertFalse(soak_res["passed"])
        self.assertTrue(any("stalled" in f for f in soak_res["failures"]))


if __name__ == "__main__":
    unittest.main()
