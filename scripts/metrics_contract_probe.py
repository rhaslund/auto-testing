#!/usr/bin/env python3
"""Prometheus metrics contract probe (MET-101..MET-103).

Covers:
- MET-101 (#9499): `rustfs_http_server_request_duration_seconds_bucket` exposes
  sub-second millisecond histogram `le` boundaries (<= 5ms, <= 10ms, <= 50ms, <= 100ms, +Inf)
  with monotonically non-decreasing cumulative counts.
- MET-102 (#9119): `cluster_servers_offline_total` (or `rustfs_cluster_servers_offline_total`)
  reflects a peer outage (>= 1) and resets cleanly back to 0 after peer recovery.
- MET-103 (BUG-NEW-3): Every exported `rustfs_*_seconds_bucket` latency histogram
  exposes sub-second bucket boundaries (`0 < le <= 0.005`), catching OTel Views
  that omit `*_seconds` histograms and fall back to default `le="5"` coarse buckets.

Standard library only.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import math
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Mapping, Protocol, Sequence

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.s3_sigv4 import CaseFailed, SigV4Client, require_status, run_case_suite

_METRIC_LINE_RE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?|[+-]?Inf|NaN)')
_LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"')


def parse_prometheus_samples(text: str) -> list[tuple[str, dict[str, str], float]]:
    samples: list[tuple[str, dict[str, str], float]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = _METRIC_LINE_RE.match(stripped)
        if not m:
            continue
        name, raw_labels, raw_val = m.groups()
        labels = dict(_LABEL_RE.findall(raw_labels or ""))
        try:
            val = float(raw_val)
        except ValueError:
            continue
        samples.append((name, labels, val))
    return samples


class PeerFaultHook(Protocol):
    def set_peer_offline(self, offline: bool) -> None: ...


@dataclass
class CommandPeerFaultHook:
    hook_cmd: str | None = None

    def set_peer_offline(self, offline: bool) -> None:
        if not self.hook_cmd:
            return
        proc = subprocess.run(
            self.hook_cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=60,
            env={**os.environ, "PEER_OFFLINE": "1" if offline else "0"},
        )
        if proc.returncode != 0:
            raise CaseFailed(f"peer fault hook failed (offline={offline}): {proc.stderr.strip()}")


@dataclass
class MetricsContext:
    client: SigV4Client
    metrics_path: str = "/minio/v2/metrics/cluster"
    peer_hook: PeerFaultHook | None = None
    require_outage_transition: bool = False
    metrics_file: Path | None = None


def verify_millisecond_histogram_buckets(metrics_text: str) -> dict[str, Any]:
    """Validate `rustfs_http_server_request_duration_seconds_bucket` millisecond resolution."""
    samples = parse_prometheus_samples(metrics_text)
    series: dict[tuple[tuple[str, str], ...], list[tuple[float, float]]] = {}
    for name, labels, val in samples:
        if name != "rustfs_http_server_request_duration_seconds_bucket":
            continue
        le_raw = labels.get("le")
        if le_raw is None:
            continue
        le_val = math.inf if le_raw == "+Inf" else float(le_raw)
        key = tuple(sorted((k, v) for k, v in labels.items() if k != "le"))
        series.setdefault(key, []).append((le_val, val))

    if not series:
        raise CaseFailed("metrics missing rustfs_http_server_request_duration_seconds_bucket")

    required_ms_ceilings = (0.005, 0.01, 0.05, 0.1)
    checked_series = 0
    for key, buckets in series.items():
        buckets.sort(key=lambda item: item[0])
        bounds = [b[0] for b in buckets]
        if math.inf not in bounds:
            raise CaseFailed(f"histogram series {dict(key)} missing +Inf bucket")
        # Must include fine millisecond buckets (not only coarse >= 1s buckets).
        for ceiling in required_ms_ceilings:
            if not any(0.0 < b <= ceiling for b in bounds):
                raise CaseFailed(
                    f"histogram series {dict(key)} lacks millisecond bucket <= {ceiling}s (observed le={bounds})"
                )
        # Cumulative bucket counts must be monotonically non-decreasing.
        prev = -1.0
        for le_val, count in buckets:
            if count < prev:
                raise CaseFailed(f"histogram series {dict(key)} bucket count decreased at le={le_val}: {count} < {prev}")
            prev = count
        checked_series += 1

    return {"series_verified": checked_series, "sample_bounds": sorted({b for bs in series.values() for b, _ in bs})}


def extract_offline_servers_gauge(metrics_text: str) -> float:
    samples = parse_prometheus_samples(metrics_text)
    for name, _labels, val in samples:
        if name in ("cluster_servers_offline_total", "rustfs_cluster_servers_offline_total", "minio_cluster_nodes_offline_total"):
            return val
    raise CaseFailed("metrics missing cluster_servers_offline_total gauge")


def case_met_101(ctx: MetricsContext) -> dict[str, Any]:
    """MET-101: rustfs_http_server_request_duration_seconds_bucket exposes millisecond histogram buckets (#9499)."""
    # Issue a quick request so at least one HTTP duration observation is recorded.
    ctx.client.request("GET", "/minio/health/live", sign=False)
    resp = ctx.client.request("GET", ctx.metrics_path, sign=False)
    require_status(resp, 200, f"scrape {ctx.metrics_path}")
    return verify_millisecond_histogram_buckets(resp.text())


def case_met_102(ctx: MetricsContext) -> dict[str, Any]:
    """MET-102: cluster_servers_offline_total resets to 0 after peer recovery (#9119)."""
    before_resp = ctx.client.request("GET", ctx.metrics_path, sign=False)
    require_status(before_resp, 200, "scrape baseline metrics")
    baseline = extract_offline_servers_gauge(before_resp.text())
    if baseline != 0.0:
        raise CaseFailed(f"expected baseline cluster_servers_offline_total == 0, got {baseline}")

    during: float | None = None
    if ctx.peer_hook is not None and ctx.require_outage_transition:
        ctx.peer_hook.set_peer_offline(True)
        try:
            mid_resp = ctx.client.request("GET", ctx.metrics_path, sign=False)
            require_status(mid_resp, 200, "scrape during-outage metrics")
            during = extract_offline_servers_gauge(mid_resp.text())
            if during < 1.0:
                raise CaseFailed(f"cluster_servers_offline_total did not rise during peer outage (got {during})")
        finally:
            ctx.peer_hook.set_peer_offline(False)

        after_resp = ctx.client.request("GET", ctx.metrics_path, sign=False)
        require_status(after_resp, 200, "scrape post-recovery metrics")
        after = extract_offline_servers_gauge(after_resp.text())
        if after != 0.0:
            raise CaseFailed(f"cluster_servers_offline_total stuck at {after} after peer recovery (expected 0)")
    else:
        after = baseline

    return {"baseline": baseline, "during_outage": during, "after_recovery": after}


def verify_all_seconds_histograms(
    metrics_text: str,
    *,
    max_subsecond_le: float = 0.005,
) -> dict[str, Any]:
    """MET-103: verify every exported `rustfs_*_seconds_bucket` histogram exposes `0 < le <= 0.005`."""
    samples = parse_prometheus_samples(metrics_text)
    series: dict[tuple[str, tuple[tuple[str, str], ...]], list[tuple[float, float]]] = {}
    for name, labels, val in samples:
        if not (name.startswith("rustfs_") and name.endswith("_seconds_bucket")):
            continue
        le_raw = labels.get("le")
        if le_raw is None:
            continue
        le_val = math.inf if le_raw == "+Inf" else float(le_raw)
        key = (name, tuple(sorted((k, v) for k, v in labels.items() if k != "le")))
        series.setdefault(key, []).append((le_val, val))

    if not series:
        raise CaseFailed("metrics missing any rustfs_*_seconds_bucket histograms")

    metric_names: set[str] = set()
    checked_series = 0
    offending: list[str] = []
    for (name, label_key), buckets in sorted(series.items()):
        buckets.sort(key=lambda item: item[0])
        bounds = [b[0] for b in buckets]
        if math.inf not in bounds:
            raise CaseFailed(f"{name} series {dict(label_key)} missing +Inf bucket")
        if not any(0.0 < b <= max_subsecond_le for b in bounds):
            offending.append(f"{name}{dict(label_key)} le={bounds}")
        prev = -1.0
        for le_val, count in buckets:
            if count < prev:
                raise CaseFailed(f"{name} series {dict(label_key)} bucket count decreased at le={le_val}: {count} < {prev}")
            prev = count
        metric_names.add(name)
        checked_series += 1

    if offending:
        raise CaseFailed(
            f"MET-103 sub-second bucket violation (expected 0 < le <= {max_subsecond_le}s, BUG-NEW-3): "
            + "; ".join(offending[:5])
        )

    return {
        "metrics_verified": sorted(metric_names),
        "metrics_count": len(metric_names),
        "series_verified": checked_series,
        "subsecond_le_ceiling": max_subsecond_le,
    }


def case_met_103(ctx: MetricsContext) -> dict[str, Any]:
    """MET-103: every exported rustfs_*_seconds histogram exposes sub-second bucket boundaries (le <= 0.005)."""
    if ctx.metrics_file is not None:
        text = ctx.metrics_file.read_text(encoding="utf-8")
    else:
        ctx.client.request("GET", "/minio/health/live", sign=False)
        resp = ctx.client.request("GET", ctx.metrics_path, sign=False)
        require_status(resp, 200, f"scrape {ctx.metrics_path}")
        text = resp.text()
    return verify_all_seconds_histograms(text)


CASES = {
    "MET-101": ("HttpRequestDurationMillisecondBuckets", case_met_101),
    "MET-102": ("OfflineServerGaugeResetsAfterRecovery", case_met_102),
    "MET-103": ("AllSecondsHistogramsHaveSubSecondBuckets", case_met_103),
}


def _extra_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--metrics-path", default=os.environ.get("RUSTFS_METRICS_PATH", "/minio/v2/metrics/cluster"))
    parser.add_argument("--peer-fault-hook", default=os.environ.get("RUSTFS_PEER_FAULT_HOOK"))
    parser.add_argument("--metrics-file", type=Path, default=None, help="Optional local Prometheus text file for MET-103 offline audit")


def _build_ctx(args: argparse.Namespace, client: SigV4Client) -> MetricsContext:
    has_hook = bool(args.peer_fault_hook)
    return MetricsContext(
        client=client,
        metrics_path=args.metrics_path,
        peer_hook=CommandPeerFaultHook(hook_cmd=args.peer_fault_hook) if has_hook else None,
        require_outage_transition=has_hook,
        metrics_file=args.metrics_file,
    )


def main(argv: Sequence[str] | None = None) -> int:
    return run_case_suite("metrics-contract-probe", CASES, argv, extra_args=_extra_args, build_context=_build_ctx)


if __name__ == "__main__":
    raise SystemExit(main())
