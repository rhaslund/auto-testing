#!/usr/bin/env python3
"""Unit tests for the RustFS high-concurrency 503 stress gate and warp 503 parser fixes."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:
    tomllib = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.perf_gate.warp_runner import parse_warp_csv_samples, parse_warp_text_report


class Stress503GateTests(unittest.TestCase):
    def test_warp_tsv_benchdata_detects_503_without_http_status_column(self) -> None:
        """Real MinIO warp v1.8+ benchdata uses #-prefixed TSV without an http_status column."""
        raw_tsv = (
            "# warp v1.8.2 raw benchmark data\n"
            "thread\top\tn_objects\tbytes\tendpoint\terror\tstart\tend\tduration_ns\n"
            "0\tPUT\t1\t4096\thttp://n1:9000\t\t1000000000\t1005000000\t5000000\n"
            "1\tPUT\t1\t4096\thttp://n2:9000\t503 SlowDown: write concurrency limit reached\t1005000000\t1255000000\t250000000\n"
            "2\tPUT\t1\t4096\thttp://n3:9000\tServiceUnavailable: The service is unavailable. Please retry.\t1255000000\t6255000000\t5000000000\n"
        )
        summary = parse_warp_csv_samples(raw_tsv, method="put", object_size="4KiB", concurrency=16)
        self.assertEqual(summary["sample_count"], 3)
        self.assertEqual(summary["error_count"], 2)
        self.assertEqual(summary["http_503_count"], 2)

    def test_warp_text_report_counts_503_and_slowdown_lines(self) -> None:
        """Text fallback must not hardcode http_503_count=0 when 503/SlowDown errors appear."""
        report_text = """
warp: <ERROR> Operation failed: SlowDown: write concurrency limit reached, please reduce your request rate
warp: <ERROR> PutObject failed: 503 Service Unavailable (ServiceUnavailable)
Report: PUT. Concurrency: 64. Ran 10s.
 * Average: 12.50 MiB/s, 3200.00 obj/s
 * Reqs: Avg: 18.2ms, 50%: 12.0ms, 90%: 35.0ms, 95%: 48.0ms, 99%: 5012.0ms, Fastest: 2.1ms, Slowest: 5040.0ms
"""
        parsed = parse_warp_text_report(report_text, method="put", object_size="4KiB", concurrency=64)
        self.assertEqual(parsed["error_count"], 2)
        self.assertEqual(parsed["http_503_count"], 2)

    def test_stress_503_gate_toml_schema_and_scenarios(self) -> None:
        cfg_path = REPO_ROOT / "configs" / "stress_503_gate.toml"
        self.assertTrue(cfg_path.is_file())
        raw = cfg_path.read_text(encoding="utf-8")
        if tomllib is not None:
            data = tomllib.loads(raw)
            self.assertEqual(data["profile_name"], "release-gate")
            self.assertEqual(data["gate_policy"]["max_http_500_count"], 0)
            kinds = [sc["kind"] for sc in data["scenarios"]]
        else:
            self.assertIn('profile_name = "release-gate"', raw)
            self.assertIn("max_http_500_count = 0", raw)
            kinds = [
                line.split("=", 1)[1].strip().strip('"')
                for line in raw.splitlines()
                if line.strip().startswith("kind = ")
            ]
        self.assertEqual(
            kinds,
            [
                "small-put-storm",
                "hot-key-contention",
                "multipart-blitz",
                "read-list-saturation",
                "mixed-release-gate",
                "readiness-recovery",
            ],
        )

    def test_stress_gate_shell_help_and_compare_cli(self) -> None:
        gate_script = REPO_ROOT / "rustfs-stress-503-gate.sh"
        res = subprocess.run(["bash", str(gate_script), "--help"], capture_output=True, text=True, check=True)
        self.assertIn("--cluster-mode", res.stdout)

        stress_bin = REPO_ROOT / "tools" / "rustfs-stress" / "target" / "release" / "rustfs-stress"
        self.assertTrue(stress_bin.is_file())

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            base = {
                "profile_name": "release-gate",
                "generated_at_utc": "2026-12-02T00:00:00Z",
                "cluster_mode": "spawn-local-4x4",
                "endpoints": ["http://127.0.0.1:9000"],
                "otlp_batches_received": 4,
                "total_requests": 1000,
                "total_503": 45,
                "total_500": 0,
                "overall_503_rate": 0.045,
                "gate_evaluation": {"passed": False, "violations": ["503 spike"]},
                "ranked_root_causes": [],
                "scenarios": [
                    {
                        "scenario": "multipart-blitz",
                        "description": "test",
                        "first_503_concurrency_knee": 64,
                        "max_zero_503_concurrency": 32,
                        "total_requests": 1000,
                        "total_503": 45,
                        "total_500": 0,
                        "steps": [
                            {
                                "concurrency": 64,
                                "duration_secs": 5.0,
                                "total_requests": 1000,
                                "qps": 200.0,
                                "ok_2xx_count": 955,
                                "http_4xx_count": 0,
                                "http_500_count": 0,
                                "http_503_count": 45,
                                "embedded_200_503_count": 0,
                                "transport_error_count": 0,
                                "connection_close_on_503_count": 10,
                                "false_readiness_503_count": 0,
                                "sdk_shadow_masked_503_count": 40,
                                "error_503_rate": 0.045,
                                "causes_breakdown": {"foreground_write_large_put_admission": 45},
                                "s3_codes_breakdown": {"SlowDown": 45},
                                "operations_503_breakdown": {"PutObject": 45},
                                "endpoint_503_skew": {},
                                "ok_latency": {
                                    "count": 955,
                                    "avg_ms": 12.0,
                                    "p50_ms": 10.0,
                                    "p95_ms": 20.0,
                                    "p99_ms": 30.0,
                                    "p999_ms": 35.0,
                                    "max_ms": 40.0,
                                    "cliff_buckets": {},
                                },
                                "err_503_latency": {
                                    "count": 45,
                                    "avg_ms": 252.0,
                                    "p50_ms": 251.0,
                                    "p95_ms": 255.0,
                                    "p99_ms": 260.0,
                                    "p999_ms": 260.0,
                                    "max_ms": 262.0,
                                    "cliff_buckets": {},
                                },
                                "otlp_metric_deltas": {},
                            }
                        ],
                    }
                ],
                "admin_spike_snapshots_captured": 1,
            }
            cand = json.loads(json.dumps(base))
            cand["total_503"] = 0
            cand["overall_503_rate"] = 0.0
            cand["gate_evaluation"] = {"passed": True, "violations": []}
            cand["scenarios"][0]["total_503"] = 0
            cand["scenarios"][0]["steps"][0]["http_503_count"] = 0
            cand["scenarios"][0]["steps"][0]["error_503_rate"] = 0.0

            b_file = tmp_path / "base.json"
            c_file = tmp_path / "cand.json"
            out_md = tmp_path / "compare.md"
            b_file.write_text(json.dumps(base), encoding="utf-8")
            c_file.write_text(json.dumps(cand), encoding="utf-8")

            subprocess.run(
                [
                    str(stress_bin),
                    "compare",
                    "--baseline",
                    str(b_file),
                    "--candidate",
                    str(c_file),
                    "--output",
                    str(out_md),
                ],
                check=True,
            )
            rendered = out_md.read_text(encoding="utf-8")
            self.assertIn("45 (4.50%)", rendered)
            self.assertIn("0 (0.00%)", rendered)

            command = [str(stress_bin), "compare", "--baseline", str(b_file), "--candidate", str(c_file),
                       "--min-overload-goodput-ratio", "0.90", "--max-overload-p99-ratio", "1.20"]
            # Historical reports still render above, but cannot substantiate a strict comparison.
            legacy = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(legacy.returncode, 0)
            self.assertIn("ceiling", legacy.stderr)
            base["safe_concurrency_ceiling"] = 32
            base["comparison_workload"] = {
                "scenarios": [{"kind": "multipart-blitz", "concurrency_steps": [64], "step_duration_secs": 5}],
                "protocol": "http1", "request_timeout_secs": 35, "unsigned_payload": True, "sdk_retry_shadow": False,
            }
            step = base["scenarios"][0]["steps"][0]
            step["first_attempts"] = {
                "operations": {"PutObject": {"success": 955, "expected_not_found": 0, "transport": 0,
                                             "unexpected_response": 0, "service_unavailable": {"admission": 45}}},
                "restart_target": {}, "missing_subcause_headers": 0,
                "post_ready_probes": 0, "post_ready_successes": 0, "post_ready_unexpected": 0,
                "cluster_only_probes": 0, "recovery_verified": None,
            }
            b_file.write_text(json.dumps(base), encoding="utf-8")
            c_file.write_text(json.dumps(base), encoding="utf-8")
            same = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn("PASS (minimum successful", same.stdout)
            for duration, p99 in [(10.0, 30.0), (5.0, 45.0)]:
                with self.subTest(duration=duration, p99=p99):
                    step["duration_secs"] = duration
                    step["ok_latency"]["p99_ms"] = p99
                    c_file.write_text(json.dumps(base), encoding="utf-8")
                    slower = subprocess.run(command, capture_output=True, text=True)
                    self.assertEqual(slower.returncode, 2, slower.stderr)
                    self.assertIn("multipart-blitz c=64", slower.stdout)
            step["concurrency"] = 96
            c_file.write_text(json.dumps(base), encoding="utf-8")
            missing = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("overload steps differ", missing.stderr)
            step["concurrency"] = 64
            base["comparison_workload"]["scenarios"][0]["large_object_bytes"] = 8192
            c_file.write_text(json.dumps(base), encoding="utf-8")
            mismatched = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(mismatched.returncode, 0)
            self.assertIn("effective workload", mismatched.stderr)


if __name__ == "__main__":
    unittest.main()
