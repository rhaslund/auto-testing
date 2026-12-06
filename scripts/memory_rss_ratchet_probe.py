#!/usr/bin/env python3
"""Multi-round memory RSS ratchet & idle-recovery probe (#9145, #8271, #9086, #9141).

Executes repeated rounds of ListObjectsV2, PUT, DeleteObjects, and 5-way
concurrent UploadPart against an S3 endpoint while sampling server RSS.
Verifies:
1. Peak RSS never exceeds the configured ceiling (default 1536 MiB / 1.5 GiB).
2. Post-round idle RSS does not ratchet monotonically upward beyond tolerance.
3. The target process stays alive (no OOM kill / connection collapse).

Standard library only.
"""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import threading
import sys
import time
from typing import Any, Callable, Sequence

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.s3_sigv4 import (
    CaseFailed,
    SigV4Client,
    deterministic_bytes,
    require_status,
    unique_bucket,
    xml_find_text,
)


def sample_rss_from_pid(pid: int) -> float:
    """Return process RSS in MiB from /proc/<pid>/status (Linux) or ps (macOS/POSIX)."""
    proc_status = Path(f"/proc/{pid}/status")
    if proc_status.is_file():
        text = proc_status.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"^VmRSS:\s+(\d+)\s+kB", text, re.M)
        if m:
            return int(m.group(1)) / 1024.0
    out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True, timeout=5).strip()
    if not out:
        raise CaseFailed(f"process {pid} exited (possible OOM)")
    return int(out) / 1024.0


def sample_rss_from_cgroup(cgroup_memory_current: Path) -> float:
    raw = cgroup_memory_current.read_text(encoding="utf-8").strip()
    return int(raw) / (1024.0 * 1024.0)


def sample_rss_from_metrics(client: SigV4Client, metrics_path: str = "/minio/v2/metrics/cluster") -> float:
    resp = client.request("GET", metrics_path, sign=False)
    require_status(resp, 200, f"GET {metrics_path}")
    for line in resp.text().splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if line.startswith(("process_resident_memory_bytes", "rustfs_process_resident_memory_bytes")):
            val = float(line.split()[-1])
            return val / (1024.0 * 1024.0)
    raise CaseFailed(f"metrics endpoint {metrics_path} omitted process_resident_memory_bytes")


@dataclass
class RssRatchetBudgets:
    rss_ceiling_mib: float = 1536.0
    max_ratchet_delta_mib: float = 128.0
    max_idle_slope_mib_per_round: float = 32.0
    min_rounds: int = 3


def evaluate_rss_ratchet(
    round_samples: Sequence[dict[str, float]],
    budgets: RssRatchetBudgets | None = None,
) -> dict[str, Any]:
    """Evaluate per-round peak & idle RSS samples for ceiling breach or monotonic ratchet."""
    limits = budgets or RssRatchetBudgets()
    if len(round_samples) < limits.min_rounds:
        raise CaseFailed(f"expected at least {limits.min_rounds} rounds, got {len(round_samples)}")

    peaks = [float(s["peak_mib"]) for s in round_samples]
    idles = [float(s["idle_mib"]) for s in round_samples]
    max_peak = max(peaks)
    if max_peak > limits.rss_ceiling_mib:
        raise CaseFailed(f"peak RSS {max_peak:.1f} MiB exceeded ceiling {limits.rss_ceiling_mib:.1f} MiB")

    # Measure net idle RSS growth from round 1 baseline to final round.
    baseline_idle = idles[0]
    final_idle = idles[-1]
    net_delta = final_idle - baseline_idle

    # Ordinary least-squares slope over round indices 0..n-1.
    n = float(len(idles))
    mean_x = (n - 1.0) / 2.0
    mean_y = sum(idles) / n
    ss_xx = sum((i - mean_x) ** 2 for i in range(len(idles)))
    slope = sum((i - mean_x) * (y - mean_y) for i, y in enumerate(idles)) / ss_xx if ss_xx > 0 else 0.0

    strictly_increasing = all(idles[i] > idles[i - 1] for i in range(1, len(idles)))
    if net_delta > limits.max_ratchet_delta_mib:
        raise CaseFailed(
            f"idle RSS ratcheted by +{net_delta:.1f} MiB ({baseline_idle:.1f} -> {final_idle:.1f} MiB, "
            f"limit +{limits.max_ratchet_delta_mib:.1f} MiB)"
        )
    if slope > limits.max_idle_slope_mib_per_round:
        raise CaseFailed(
            f"idle RSS growth slope {slope:.2f} MiB/round exceeded budget {limits.max_idle_slope_mib_per_round:.2f} MiB/round"
        )
    if strictly_increasing and net_delta > (limits.max_ratchet_delta_mib * 0.5):
        raise CaseFailed(
            f"monotonic idle RSS ratchet detected across all {len(idles)} rounds: {idles}"
        )

    return {
        "rounds": len(round_samples),
        "max_peak_mib": round(max_peak, 2),
        "baseline_idle_mib": round(baseline_idle, 2),
        "final_idle_mib": round(final_idle, 2),
        "net_idle_delta_mib": round(net_delta, 2),
        "idle_slope_mib_per_round": round(slope, 3),
        "strictly_increasing": strictly_increasing,
        "samples": list(round_samples),
    }


def run_rss_ratchet_probe(
    client: SigV4Client,
    rss_sampler: Callable[[], float],
    *,
    rounds: int = 4,
    objects_per_round: int = 20,
    object_bytes: int = 4096,
    upload_part_bytes: int = 8192,
    upload_concurrency: int = 5,
    idle_settle_s: float = 0.05,
    budgets: RssRatchetBudgets | None = None,
) -> dict[str, Any]:
    bucket = unique_bucket("rss-ratchet")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), "CreateBucket rss-ratchet")
    samples: list[dict[str, float]] = []
    try:
        for r_idx in range(rounds):
            peak = rss_sampler()
            keys: list[str] = []
            # 1. PUT batch
            payload = deterministic_bytes(f"rss-{r_idx}", object_bytes)
            for i in range(objects_per_round):
                key = f"r{r_idx}/obj-{i:04d}.bin"
                require_status(client.request("PUT", f"/{bucket}/{key}", body=payload), 200, f"PUT {key}")
                keys.append(key)
            peak = max(peak, rss_sampler())

            # 2. ListObjectsV2
            lst = client.request("GET", f"/{bucket}", query={"list-type": "2", "prefix": f"r{r_idx}/"})
            require_status(lst, 200, f"ListObjectsV2 round {r_idx}")
            peak = max(peak, rss_sampler())

            # 3. 5-way concurrent UploadPart
            init = client.request("POST", f"/{bucket}/r{r_idx}/mpu.bin", query={"uploads": ""})
            require_status(init, 200, f"CreateMultipartUpload round {r_idx}")
            uid = xml_find_text(init.xml(), "UploadId") or ""
            part_payload = deterministic_bytes(f"rss-part-{r_idx}", upload_part_bytes)

            def _upload(pnum: int) -> None:
                c = SigV4Client(
                    client.endpoint, client.access_key, client.secret_key,
                    region=client.region, timeout=client.timeout, insecure=client.insecure, ca_file=client.ca_file,
                )
                resp = c.request(
                    "PUT",
                    f"/{bucket}/r{r_idx}/mpu.bin",
                    query={"partNumber": str(pnum), "uploadId": uid},
                    body=part_payload,
                )
                require_status(resp, 200, f"UploadPart {pnum}")

            concurrent_peaks: list[float] = []
            stop_sampling = threading.Event()

            def _sample_loop() -> None:
                while not stop_sampling.is_set():
                    try:
                        concurrent_peaks.append(rss_sampler())
                    except Exception:
                        break
                    stop_sampling.wait(0.05)

            sampler_thread = threading.Thread(target=_sample_loop, daemon=True)
            sampler_thread.start()
            try:
                with ThreadPoolExecutor(max_workers=upload_concurrency) as pool:
                    futs = [pool.submit(_upload, p) for p in range(1, upload_concurrency + 1)]
                    for f in futs:
                        f.result()
            finally:
                stop_sampling.set()
                sampler_thread.join(timeout=2.0)
            if concurrent_peaks:
                peak = max(peak, max(concurrent_peaks))
            peak = max(peak, rss_sampler())
            require_status(
                client.request("DELETE", f"/{bucket}/r{r_idx}/mpu.bin", query={"uploadId": uid}),
                (200, 204),
                f"AbortMultipartUpload round {r_idx}",
            )

            # 4. Bulk DeleteObjects
            del_xml = ("<Delete>" + "".join(f"<Object><Key>{k}</Key></Object>" for k in keys) + "</Delete>").encode()
            md5_b64 = base64.b64encode(hashlib.md5(del_xml).digest()).decode("ascii")
            del_resp = client.request(
                "POST", f"/{bucket}", query={"delete": ""},
                headers={"Content-Type": "application/xml", "Content-MD5": md5_b64}, body=del_xml,
            )
            require_status(del_resp, 200, f"DeleteObjects round {r_idx}")
            if del_resp.body.strip():
                del_root = del_resp.xml()
                del_errors = [
                    el for el in del_root.iter()
                    if (el.tag.rsplit("}", 1)[-1] == "Error")
                ]
                if del_errors:
                    raise CaseFailed(f"DeleteObjects round {r_idx} reported {len(del_errors)} per-object error(s)")
            peak = max(peak, rss_sampler())

            if idle_settle_s > 0:
                time.sleep(idle_settle_s)
            idle = rss_sampler()
            peak = max(peak, idle)
            samples.append({"round": float(r_idx + 1), "peak_mib": round(peak, 2), "idle_mib": round(idle, 2)})

        return evaluate_rss_ratchet(samples, budgets=budgets)
    finally:
        try:
            client.request("DELETE", f"/{bucket}")
        except Exception:
            pass


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", default=os.environ.get("RUSTFS_ENDPOINT", "http://127.0.0.1:9000"))
    parser.add_argument("--access-key", default=os.environ.get("RUSTFS_ACCESS_KEY", "rustfsadmin"))
    parser.add_argument("--secret-key", default=os.environ.get("RUSTFS_SECRET_KEY", "rustfsadmin"))
    parser.add_argument("--region", default=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"))
    parser.add_argument("--pid", type=int, default=None, help="Target RustFS server PID for /proc or ps RSS sampling")
    parser.add_argument("--cgroup-memory-file", type=Path, default=None, help="Path to cgroup v2 memory.current")
    parser.add_argument("--metrics-path", default="/minio/v2/metrics/cluster")
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--objects-per-round", type=int, default=20)
    parser.add_argument("--rss-ceiling-mib", type=float, default=1536.0)
    parser.add_argument("--max-ratchet-delta-mib", type=float, default=128.0)
    parser.add_argument("--idle-settle-secs", type=float, default=0.5)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(list(argv) if argv is not None else None)

    client = SigV4Client(args.endpoint, args.access_key, args.secret_key, region=args.region)
    if args.cgroup_memory_file is not None:
        sampler: Callable[[], float] = lambda: sample_rss_from_cgroup(args.cgroup_memory_file)
    elif args.pid is not None:
        sampler = lambda: sample_rss_from_pid(args.pid)
    else:
        sampler = lambda: sample_rss_from_metrics(client, args.metrics_path)

    budgets = RssRatchetBudgets(
        rss_ceiling_mib=args.rss_ceiling_mib,
        max_ratchet_delta_mib=args.max_ratchet_delta_mib,
        min_rounds=min(3, args.rounds),
    )
    try:
        report = run_rss_ratchet_probe(
            client,
            sampler,
            rounds=args.rounds,
            objects_per_round=args.objects_per_round,
            idle_settle_s=args.idle_settle_secs,
            budgets=budgets,
        )
        out = {"case_id": "PERF-RSS-RATCHET", "status": "PASS", **report}
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(out))
        return 0
    except Exception as exc:
        print(f"[FAIL] PERF-RSS-RATCHET: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
