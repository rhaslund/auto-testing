"""Preregistered acceptance gates for ABBA impact, speed budgets, and soak stability."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import math
from typing import Any, Mapping, Sequence

from .telemetry import (
    SCANNER_WORK_SOURCES,
    _is_finite_number,
    parse_datausageinfo,
    parse_scanner_status,
)

ABBA_GROUP_ORDER: tuple[str, ...] = ("A", "B", "C", "C", "B", "A")
SPEED_PROFILES: tuple[str, ...] = ("slowest", "slow", "default", "fast", "fastest")


@dataclass(frozen=True)
class PerfGateThresholds:
    """Preregistered scanner performance acceptance gates."""

    # Throughput retention ratios
    min_tput_ratio_b_over_a: float = 0.98
    warn_tput_ratio_c_over_a: float = 0.95
    min_tput_ratio_c_over_a: float = 0.92

    # Latency expansion ratios (Flash default / HDD relaxed)
    max_p95_ratio_b_over_a: float = 1.05
    max_p99_ratio_b_over_a: float = 1.05
    max_p999_ratio_b_over_a: float = 1.10
    max_p95_ratio_c_over_a_flash: float = 1.15
    max_p99_ratio_c_over_a_flash: float = 1.15
    max_p999_ratio_c_over_a_flash: float = 1.25
    max_p95_ratio_c_over_a_hdd: float = 1.25
    max_p99_ratio_c_over_a_hdd: float = 1.25
    max_p999_ratio_c_over_a_hdd: float = 1.40

    # Errors & host resource overheads
    max_error_rate: float = 0.0
    max_cpu_delta_pct_idle: float = 3.0
    max_cpu_delta_pct_active: float = 10.0
    max_rss_delta_mib_idle: float = 128.0
    max_rss_delta_mib_active: float = 512.0

    # Per-disk scanner I/O budget compliance
    max_disk_io_budget_ratio: float = 1.15

    # Soak drift & leak limits
    max_soak_rss_slope_mib_per_hour: float = 2.0
    max_soak_fd_count: int = 4096
    max_soak_fd_drift_ratio: float = 1.25
    max_soak_cycle_drift_ratio: float = 1.50
    max_soak_p99_drift_ratio: float = 1.15
    max_soak_p999_drift_ratio: float = 1.25
    max_soak_queue_depth: int = 10_000

    # Historical release regression guard
    max_historical_tput_drop: float = 0.05
    max_historical_p99_ratio: float = 1.15

    # Optional extended workload & soak liveness budgets (None = opt-in)
    min_delete_obj_per_s: float | None = None
    max_p50_to_ttfb_ratio: float | None = None
    max_stall_secs: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def abba_schedule(groups: int = 2) -> list[dict[str, Any]]:
    """Return the exact interleaved A-B-C-C-B-A phase schedule."""

    if groups <= 0:
        raise ValueError("abba_schedule requires at least 1 group")
    rows: list[dict[str, Any]] = []
    for group in range(1, groups + 1):
        for phase_idx, mode in enumerate(ABBA_GROUP_ORDER, 1):
            rows.append({"group": group, "phase": phase_idx, "mode": mode})
    return rows


def linear_regression_slope(xs: Sequence[float], ys: Sequence[float]) -> dict[str, float]:
    """Compute ordinary least-squares slope, intercept, and R^2 for drift/leak detection."""

    if len(xs) != len(ys) or len(xs) < 2:
        raise ValueError("linear regression requires at least two (x, y) points")
    if any(not math.isfinite(v) for v in (*xs, *ys)):
        raise ValueError("linear regression inputs must be finite")
    n = float(len(xs))
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    ss_xx = sum((x - mean_x) ** 2 for x in xs)
    if ss_xx <= 0.0:
        raise ValueError("linear regression requires non-constant x values")
    ss_xy = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    ss_yy = sum((y - mean_y) ** 2 for y in ys)
    slope = ss_xy / ss_xx
    intercept = mean_y - slope * mean_x
    r_squared = (ss_xy**2 / (ss_xx * ss_yy)) if ss_yy > 0 else 1.0
    return {"slope": slope, "intercept": intercept, "r_squared": r_squared}


def _finite_float(
    value: Any,
    label: str,
    failures: list[str],
    *,
    allow_negative: bool = False,
) -> float | None:
    if isinstance(value, bool) or value is None:
        failures.append(f"{label}: missing or invalid metric {value!r}")
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        failures.append(f"{label}: non-numeric metric {value!r}")
        return None
    if not math.isfinite(parsed):
        failures.append(f"{label}: non-finite metric {value!r}")
        return None
    if not allow_negative and parsed < 0.0:
        failures.append(f"{label}: negative metric {parsed}")
        return None
    return parsed


def _workload_key(item: Mapping[str, Any]) -> str:
    return f"{item.get('method', 'unknown')}:{item.get('object_size', 'default')}"


def _throughput_value(item: Mapping[str, Any], failures: list[str], context: str) -> float | None:
    # LIST workloads have negligible payload bytes so ops/s is the primary throughput metric.
    ops = _finite_float(item.get("ops_per_sec", 0.0), f"{context} ops_per_sec", failures)
    if str(item.get("method", "")).lower() == "list":
        return ops
    mib_s = _finite_float(item.get("throughput_mib_s", 0.0), f"{context} throughput_mib_s", failures)
    if mib_s is None or ops is None:
        return None
    return mib_s if mib_s > 0 else ops


def _check_disk_io_budgets(
    disk_budgets: Sequence[Mapping[str, Any]],
    max_ratio: float,
    *,
    context: str,
) -> tuple[list[str], list[dict[str, Any]]]:
    failures: list[str] = []
    checks: list[dict[str, Any]] = []
    if not disk_budgets:
        failures.append(f"{context}: missing per-disk ScannerDiskIoBudgetStatus entries (empty disk_io_budget)")
        return failures, checks
    for disk in disk_budgets:
        name = str(disk.get("disk", "unknown"))
        iops_lim = _finite_float(disk.get("iops_limit", 0.0), f"{context} disk {name} iops_limit", failures)
        iops_obs = _finite_float(disk.get("observed_iops", 0.0), f"{context} disk {name} observed_iops", failures)
        bps_lim = _finite_float(
            disk.get("bytes_per_sec_limit", 0.0), f"{context} disk {name} bytes_per_sec_limit", failures
        )
        bps_obs = _finite_float(
            disk.get("observed_bytes_per_sec", 0.0), f"{context} disk {name} observed_bytes_per_sec", failures
        )
        if None in (iops_lim, iops_obs, bps_lim, bps_obs):
            checks.append({"disk": name, "passed": False})
            continue
        assert iops_lim is not None and iops_obs is not None and bps_lim is not None and bps_obs is not None
        iops_ratio = (iops_obs / iops_lim) if iops_lim > 0 else 0.0
        bps_ratio = (bps_obs / bps_lim) if bps_lim > 0 else 0.0
        ok = True
        if iops_lim > 0 and iops_ratio > max_ratio:
            ok = False
            failures.append(
                f"{context}: disk {name} IOPS budget exceeded "
                f"({iops_obs:.1f}/{iops_lim:.1f} = {iops_ratio:.2f}x > {max_ratio:.2f}x)"
            )
        if bps_lim > 0 and bps_ratio > max_ratio:
            ok = False
            failures.append(
                f"{context}: disk {name} bytes/s budget exceeded "
                f"({bps_obs:.0f}/{bps_lim:.0f} = {bps_ratio:.2f}x > {max_ratio:.2f}x)"
            )
        checks.append(
            {
                "disk": name,
                "iops_limit": iops_lim,
                "observed_iops": iops_obs,
                "iops_ratio": iops_ratio,
                "bytes_per_sec_limit": bps_lim,
                "observed_bytes_per_sec": bps_obs,
                "bytes_ratio": bps_ratio,
                "passed": ok,
            }
        )
    return failures, checks


def compare_historical_baseline(
    current_mode_c: Mapping[str, Mapping[str, Any]],
    historical_baseline: Mapping[str, Any],
    *,
    max_tput_drop: float = 0.05,
    max_p99_ratio: float = 1.15,
) -> dict[str, Any]:
    """Compare current Mode C workload aggregates against a pinned release baseline JSON."""

    base_workloads = (
        historical_baseline.get("mode_c_workloads")
        or historical_baseline.get("workloads")
        or historical_baseline
    )
    failures: list[str] = []
    comparisons: dict[str, dict[str, Any]] = {}
    matched_keys = 0
    for key, curr in current_mode_c.items():
        ref = base_workloads.get(key) if isinstance(base_workloads, Mapping) else None
        if not isinstance(ref, Mapping):
            continue
        matched_keys += 1
        ref_tput = _finite_float(
            ref.get("throughput", ref.get("throughput_mib_s")),
            f"historical baseline {key} throughput",
            failures,
        )
        curr_tput = _finite_float(curr.get("throughput"), f"current Mode C {key} throughput", failures)
        ref_p99 = _finite_float(ref.get("p99_ms"), f"historical baseline {key} p99_ms", failures)
        curr_p99 = _finite_float(curr.get("p99_ms"), f"current Mode C {key} p99_ms", failures)
        if None in (ref_tput, curr_tput, ref_p99, curr_p99):
            comparisons[key] = {"passed": False}
            continue
        assert ref_tput is not None and curr_tput is not None and ref_p99 is not None and curr_p99 is not None
        ok = True
        if ref_tput <= 0 or ref_p99 <= 0:
            ok = False
            failures.append(f"historical baseline {key}: non-positive reference throughput or p99_ms")
            tput_ratio = 0.0
            p99_ratio = float("inf")
        else:
            tput_ratio = curr_tput / ref_tput
            p99_ratio = curr_p99 / ref_p99
            if tput_ratio < (1.0 - max_tput_drop):
                ok = False
                failures.append(
                    f"historical regression on {key}: throughput ratio {tput_ratio:.3f} < {1.0 - max_tput_drop:.3f}"
                )
            if p99_ratio > max_p99_ratio:
                ok = False
                failures.append(
                    f"historical regression on {key}: P99 ratio {p99_ratio:.3f}x > {max_p99_ratio:.3f}x"
                )
        comparisons[key] = {
            "baseline_throughput": ref_tput,
            "current_throughput": curr_tput,
            "throughput_ratio": tput_ratio if _is_finite_number(tput_ratio) else None,
            "baseline_p99_ms": ref_p99,
            "current_p99_ms": curr_p99,
            "p99_ratio": p99_ratio if _is_finite_number(p99_ratio) else None,
            "passed": ok,
        }
    if matched_keys == 0:
        failures.append("historical baseline matched zero workload keys")
    return {
        "baseline_release": historical_baseline.get("release", "unknown"),
        "passed": not failures,
        "failures": failures,
        "comparisons": comparisons,
    }


def evaluate_abba_matrix(
    phases: Sequence[Mapping[str, Any]],
    *,
    thresholds: PerfGateThresholds | None = None,
    media: str = "flash",
    historical_baseline: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate 3-way interleaved A-B-C-C-B-A impact matrix with strict Anti-Vacuity."""

    limits = thresholds or PerfGateThresholds()
    media_norm = media.strip().lower()
    if media_norm not in {"flash", "hdd"}:
        raise ValueError(f"unsupported media class: {media!r}; expected 'flash' or 'hdd'")

    max_p95_c = limits.max_p95_ratio_c_over_a_hdd if media_norm == "hdd" else limits.max_p95_ratio_c_over_a_flash
    max_p99_c = limits.max_p99_ratio_c_over_a_hdd if media_norm == "hdd" else limits.max_p99_ratio_c_over_a_flash
    max_p999_c = limits.max_p999_ratio_c_over_a_hdd if media_norm == "hdd" else limits.max_p999_ratio_c_over_a_flash

    throughput_failures: list[str] = []
    latency_failures: list[str] = []
    telemetry_failures: list[str] = []
    warnings: list[str] = []

    # 1. Verify exact interleaved A-B-C-C-B-A phase ordering.
    if not phases or len(phases) % len(ABBA_GROUP_ORDER) != 0:
        throughput_failures.append(
            f"ABBA matrix requires a positive multiple of 6 phases (A-B-C-C-B-A); got {len(phases)}"
        )
    else:
        groups = len(phases) // len(ABBA_GROUP_ORDER)
        expected_seq = abba_schedule(groups)
        observed_seq = [
            {"group": p.get("group"), "phase": p.get("phase"), "mode": p.get("mode")}
            for p in phases
        ]
        if observed_seq != expected_seq:
            throughput_failures.append(
                "ABBA phase ordering violated preregistered A-B-C-C-B-A schedule"
            )

    by_mode_workloads: dict[str, dict[str, list[Mapping[str, Any]]]] = {"A": {}, "B": {}, "C": {}}
    by_mode_cpu: dict[str, list[float]] = {"A": [], "B": [], "C": []}
    by_mode_rss: dict[str, list[float]] = {"A": [], "B": [], "C": []}

    mode_c_source_totals: dict[str, dict[str, int]] = {
        src: {"checked": 0, "queued": 0, "executed": 0, "failed": 0, "missed": 0}
        for src in SCANNER_WORK_SOURCES
    }
    mode_c_objects_scanned = 0
    mode_c_throttle_events = 0
    mode_c_disk_checks: list[dict[str, Any]] = []

    for idx, phase in enumerate(phases):
        mode = str(phase.get("mode", "")).upper()
        if mode not in by_mode_workloads:
            throughput_failures.append(f"phase #{idx + 1}: unknown mode {mode!r}")
            continue
        for wl in phase.get("workloads") or []:
            key = _workload_key(wl)
            ctx = f"Mode {mode} phase {phase.get('phase')} {key}"
            err_rate = _finite_float(wl.get("error_rate", 0.0), f"{ctx} error_rate", throughput_failures)
            err_cnt_f = _finite_float(wl.get("error_count", 0), f"{ctx} error_count", throughput_failures)
            http_503_f = _finite_float(wl.get("http_503_count", 0), f"{ctx} http_503_count", throughput_failures)
            tput_check = _throughput_value(wl, throughput_failures, ctx)
            lat_map = wl.get("latency_ms") if isinstance(wl.get("latency_ms"), Mapping) else {}
            lat_vals = [
                _finite_float(lat_map.get(pk), f"{ctx} latency_ms.{pk}", latency_failures)
                for pk in ("p50", "p90", "p95", "p99", "p999")
            ]
            if err_rate is not None and err_cnt_f is not None:
                err_cnt = int(err_cnt_f)
                if err_rate > limits.max_error_rate or err_cnt > 0:
                    throughput_failures.append(
                        f"{ctx}: non-zero error rate (errors={err_cnt}, rate={err_rate:.4f})"
                    )
            if http_503_f is not None and int(http_503_f) > 0:
                throughput_failures.append(
                    f"{ctx}: namespace_lock_timeout/HTTP 503 observed"
                )
            if limits.min_delete_obj_per_s is not None:
                method_lc = str(wl.get("method", "")).strip().lower()
                raw_del = wl.get("delete_obj_per_s", wl.get("ops_per_sec") if method_lc in ("delete", "bulk_delete") else None)
                if raw_del is not None:
                    del_rate = _finite_float(raw_del, f"{ctx} delete_obj_per_s", throughput_failures)
                    if del_rate is not None and del_rate < limits.min_delete_obj_per_s:
                        throughput_failures.append(
                            f"{ctx}: bulk-delete throughput {del_rate:.1f} obj/s < min {limits.min_delete_obj_per_s:.1f} obj/s"
                        )
            if limits.max_p50_to_ttfb_ratio is not None:
                raw_ttfb = wl.get("ttfb_p50_ms", lat_map.get("ttfb_p50"))
                if raw_ttfb is not None and lat_vals[0] is not None:
                    ttfb_v = _finite_float(raw_ttfb, f"{ctx} ttfb_p50_ms", latency_failures)
                    if ttfb_v is not None:
                        if ttfb_v <= 0.0:
                            latency_failures.append(f"{ctx}: non-positive ttfb_p50_ms {ttfb_v}")
                        else:
                            ratio = lat_vals[0] / ttfb_v
                            if ratio > limits.max_p50_to_ttfb_ratio:
                                latency_failures.append(
                                    f"{ctx}: GET P50/TTFB ratio {ratio:.2f}x > max {limits.max_p50_to_ttfb_ratio:.2f}x "
                                    f"(p50={lat_vals[0]:.2f}ms, ttfb={ttfb_v:.2f}ms)"
                                )
            if tput_check is not None and all(v is not None for v in lat_vals):
                by_mode_workloads[mode].setdefault(key, []).append(wl)

        host = phase.get("host_telemetry") or {}
        if "cpu_pct_of_host" in host:
            cpu_v = _finite_float(
                host["cpu_pct_of_host"],
                f"Mode {mode} phase {phase.get('phase')} cpu_pct_of_host",
                telemetry_failures,
            )
            if cpu_v is not None:
                by_mode_cpu[mode].append(cpu_v)
        if "rss_mib" in host:
            rss_v = _finite_float(
                host["rss_mib"],
                f"Mode {mode} phase {phase.get('phase')} rss_mib",
                telemetry_failures,
            )
            if rss_v is not None and rss_v > 0:
                by_mode_rss[mode].append(rss_v)
            elif rss_v == 0.0:
                telemetry_failures.append(
                    f"Mode {mode} phase {phase.get('phase')}: non-positive host rss_mib (0.0)"
                )

        if mode == "C":
            before_raw = phase.get("scanner_status_before") or {}
            after_raw = phase.get("scanner_status_after") or phase.get("scanner_status") or {}
            try:
                before_st = parse_scanner_status(before_raw) if before_raw else None
                after_st = parse_scanner_status(after_raw)
            except ValueError as exc:
                telemetry_failures.append(
                    f"Mode C group={phase.get('group')} phase={phase.get('phase')}: invalid scanner status ({exc})"
                )
                continue
            obj_delta = after_st["objects_scanned"] - (before_st["objects_scanned"] if before_st else 0)
            mode_c_objects_scanned += max(0, obj_delta)

            for src in SCANNER_WORK_SOURCES:
                a_src = after_st["work_sources"][src]
                b_src = before_st["work_sources"][src] if before_st else {"checked": 0, "queued": 0, "executed": 0, "failed": 0, "missed": 0}
                for field in ("checked", "queued", "executed", "failed", "missed"):
                    diff = a_src[field] - b_src[field]
                    if diff < 0:
                        telemetry_failures.append(
                            f"Mode C group={phase.get('group')} phase={phase.get('phase')}: "
                            f"ScannerWorkSource '{src}' {field} regressed ({b_src[field]} -> {a_src[field]})"
                        )
                    else:
                        mode_c_source_totals[src][field] += diff

            pacing = after_st["pacing_pressure"]
            b_pacing = before_st["pacing_pressure"] if before_st else {"throttle_sleep_events": 0, "disk_io_budget_wait_events": 0}
            sleep_delta = max(0, pacing["throttle_sleep_events"] - b_pacing["throttle_sleep_events"])
            wait_delta = max(0, pacing["disk_io_budget_wait_events"] - b_pacing["disk_io_budget_wait_events"])
            disk_wait_delta = sum(
                max(0, int(d.get("wait_events", 0))) for d in after_st["disk_io_budget"]
            ) - (
                sum(max(0, int(d.get("wait_events", 0))) for d in before_st["disk_io_budget"])
                if before_st
                else 0
            )
            mode_c_throttle_events += sleep_delta + wait_delta + max(0, disk_wait_delta)

            budget_fails, budget_rows = _check_disk_io_budgets(
                after_st["disk_io_budget"],
                limits.max_disk_io_budget_ratio,
                context=f"Mode C group={phase.get('group')} phase={phase.get('phase')}",
            )
            telemetry_failures.extend(budget_fails)
            mode_c_disk_checks.extend(budget_rows)

    # 2. Compute paired Mode B/A and Mode C/A workload comparisons.
    all_keys = sorted(set(by_mode_workloads["A"]) | set(by_mode_workloads["B"]) | set(by_mode_workloads["C"]))
    if not all_keys:
        throughput_failures.append("no workload measurements recorded across ABBA phases")

    comparisons: dict[str, dict[str, Any]] = {}
    mode_c_summary: dict[str, dict[str, Any]] = {}
    for key in all_keys:
        rows_a = by_mode_workloads["A"].get(key, [])
        rows_b = by_mode_workloads["B"].get(key, [])
        rows_c = by_mode_workloads["C"].get(key, [])
        if not rows_a or not rows_b or not rows_c:
            throughput_failures.append(
                f"workload {key} missing measurements in one or more modes "
                f"(A={len(rows_a)}, B={len(rows_b)}, C={len(rows_c)})"
            )
            continue

        def _agg(rows: Sequence[Mapping[str, Any]]) -> dict[str, float]:
            n = float(len(rows))
            return {
                "throughput": sum(_throughput_value(r, [], key) or 0.0 for r in rows) / n,
                "ops_per_sec": sum(float(r.get("ops_per_sec", 0.0)) for r in rows) / n,
                "p50_ms": sum(float(r["latency_ms"]["p50"]) for r in rows) / n,
                "p90_ms": sum(float(r["latency_ms"]["p90"]) for r in rows) / n,
                "p95_ms": sum(float(r["latency_ms"]["p95"]) for r in rows) / n,
                "p99_ms": sum(float(r["latency_ms"]["p99"]) for r in rows) / n,
                "p999_ms": sum(float(r["latency_ms"]["p999"]) for r in rows) / n,
            }

        agg_a, agg_b, agg_c = _agg(rows_a), _agg(rows_b), _agg(rows_c)
        mode_c_summary[key] = agg_c

        if agg_a["throughput"] <= 0 or agg_a["p99_ms"] <= 0 or agg_a["p999_ms"] <= 0:
            throughput_failures.append(f"Mode A baseline for {key} has non-positive throughput or latency")
            continue

        tput_b_a = agg_b["throughput"] / agg_a["throughput"]
        tput_c_a = agg_c["throughput"] / agg_a["throughput"]
        p95_b_a = agg_b["p95_ms"] / agg_a["p95_ms"] if agg_a["p95_ms"] > 0 else 1.0
        p99_b_a = agg_b["p99_ms"] / agg_a["p99_ms"]
        p999_b_a = agg_b["p999_ms"] / agg_a["p999_ms"]
        p95_c_a = agg_c["p95_ms"] / agg_a["p95_ms"] if agg_a["p95_ms"] > 0 else 1.0
        p99_c_a = agg_c["p99_ms"] / agg_a["p99_ms"]
        p999_c_a = agg_c["p999_ms"] / agg_a["p999_ms"]

        if tput_b_a < limits.min_tput_ratio_b_over_a:
            throughput_failures.append(
                f"{key}: Mode B/A throughput retention {tput_b_a:.3f} < {limits.min_tput_ratio_b_over_a:.2f}"
            )
        if tput_c_a < limits.min_tput_ratio_c_over_a:
            throughput_failures.append(
                f"{key}: Mode C/A throughput retention {tput_c_a:.3f} < {limits.min_tput_ratio_c_over_a:.2f} (hard gate)"
            )
        elif tput_c_a < limits.warn_tput_ratio_c_over_a:
            warnings.append(
                f"{key}: Mode C/A throughput retention {tput_c_a:.3f} below warning threshold {limits.warn_tput_ratio_c_over_a:.2f}"
            )

        if p95_b_a > limits.max_p95_ratio_b_over_a:
            latency_failures.append(f"{key}: Mode B/A P95 ratio {p95_b_a:.3f}x > {limits.max_p95_ratio_b_over_a:.2f}x")
        if p99_b_a > limits.max_p99_ratio_b_over_a:
            latency_failures.append(f"{key}: Mode B/A P99 ratio {p99_b_a:.3f}x > {limits.max_p99_ratio_b_over_a:.2f}x")
        if p999_b_a > limits.max_p999_ratio_b_over_a:
            latency_failures.append(f"{key}: Mode B/A P99.9 ratio {p999_b_a:.3f}x > {limits.max_p999_ratio_b_over_a:.2f}x")
        if p95_c_a > max_p95_c:
            latency_failures.append(f"{key}: Mode C/A P95 ratio {p95_c_a:.3f}x > {max_p95_c:.2f}x ({media_norm})")
        if p99_c_a > max_p99_c:
            latency_failures.append(f"{key}: Mode C/A P99 ratio {p99_c_a:.3f}x > {max_p99_c:.2f}x ({media_norm})")
        if p999_c_a > max_p999_c:
            latency_failures.append(f"{key}: Mode C/A P99.9 ratio {p999_c_a:.3f}x > {max_p999_c:.2f}x ({media_norm})")

        comparisons[key] = {
            "mode_a": agg_a,
            "mode_b": agg_b,
            "mode_c": agg_c,
            "ratios": {
                "tput_b_over_a": tput_b_a,
                "tput_c_over_a": tput_c_a,
                "p95_b_over_a": p95_b_a,
                "p99_b_over_a": p99_b_a,
                "p999_b_over_a": p999_b_a,
                "p95_c_over_a": p95_c_a,
                "p99_c_over_a": p99_c_a,
                "p999_c_over_a": p999_c_a,
            },
        }

    # 3. Host CPU and RSS overhead checks (Mode B vs A, Mode C vs A).
    resource_summary: dict[str, Any] = {}
    for req_mode in ("A", "B", "C"):
        if not by_mode_cpu[req_mode]:
            telemetry_failures.append(f"missing host CPU telemetry for Mode {req_mode}")
        if not by_mode_rss[req_mode]:
            telemetry_failures.append(f"missing host RSS telemetry for Mode {req_mode}")
    if by_mode_cpu["A"] and by_mode_cpu["B"]:
        cpu_b_delta = (sum(by_mode_cpu["B"]) / len(by_mode_cpu["B"])) - (sum(by_mode_cpu["A"]) / len(by_mode_cpu["A"]))
        resource_summary["cpu_delta_pct_b_vs_a"] = cpu_b_delta
        if cpu_b_delta > limits.max_cpu_delta_pct_idle:
            telemetry_failures.append(
                f"Mode B idle CPU delta {cpu_b_delta:.2f}% > {limits.max_cpu_delta_pct_idle:.1f}%"
            )
    if by_mode_cpu["A"] and by_mode_cpu["C"]:
        cpu_c_delta = (sum(by_mode_cpu["C"]) / len(by_mode_cpu["C"])) - (sum(by_mode_cpu["A"]) / len(by_mode_cpu["A"]))
        resource_summary["cpu_delta_pct_c_vs_a"] = cpu_c_delta
        if cpu_c_delta > limits.max_cpu_delta_pct_active:
            telemetry_failures.append(
                f"Mode C active CPU delta {cpu_c_delta:.2f}% > {limits.max_cpu_delta_pct_active:.1f}%"
            )
    if by_mode_rss["A"] and by_mode_rss["B"]:
        rss_b_delta = (sum(by_mode_rss["B"]) / len(by_mode_rss["B"])) - (sum(by_mode_rss["A"]) / len(by_mode_rss["A"]))
        resource_summary["rss_delta_mib_b_vs_a"] = rss_b_delta
        if rss_b_delta > limits.max_rss_delta_mib_idle:
            telemetry_failures.append(
                f"Mode B idle RSS delta {rss_b_delta:.1f} MiB > {limits.max_rss_delta_mib_idle:.1f} MiB"
            )
    if by_mode_rss["A"] and by_mode_rss["C"]:
        rss_c_delta = (sum(by_mode_rss["C"]) / len(by_mode_rss["C"])) - (sum(by_mode_rss["A"]) / len(by_mode_rss["A"]))
        resource_summary["rss_delta_mib_c_vs_a"] = rss_c_delta
        if rss_c_delta > limits.max_rss_delta_mib_active:
            telemetry_failures.append(
                f"Mode C active RSS delta {rss_c_delta:.1f} MiB > {limits.max_rss_delta_mib_active:.1f} MiB"
            )

    # 4. Anti-Vacuity Gate: ALL 6 ScannerWorkSources MUST perform real work in Mode C with zero failed/missed!
    vacuous_sources: list[str] = []
    if mode_c_objects_scanned <= 0:
        telemetry_failures.append("vacuous-idle-scanner: Mode C scanned 0 objects")
    if not mode_c_disk_checks:
        telemetry_failures.append("missing per-disk I/O budget checks across Mode C phases")
    for src in SCANNER_WORK_SOURCES:
        row = mode_c_source_totals[src]
        if row["checked"] <= 0 or (row["queued"] + row["executed"]) <= 0:
            vacuous_sources.append(src)
            telemetry_failures.append(
                f"vacuous-idle-scanner: Mode C ScannerWorkSource '{src}' had no active work "
                f"(checked={row['checked']}, queued={row['queued']}, executed={row['executed']})"
            )
        if row["failed"] != 0:
            telemetry_failures.append(
                f"Mode C ScannerWorkSource '{src}' recorded failed={row['failed']} (expected 0)"
            )
        if row["missed"] != 0:
            telemetry_failures.append(
                f"Mode C ScannerWorkSource '{src}' recorded missed={row['missed']} (expected 0)"
            )

    # 5. Throttling activity proof under foreground load.
    if mode_c_throttle_events <= 0:
        telemetry_failures.append(
            "missing throttling proof: Mode C recorded wait_events + throttle_sleep_events == 0 under foreground load"
        )

    # 6. Optional historical release baseline regression comparison.
    historical_report = None
    if historical_baseline is not None:
        historical_report = compare_historical_baseline(
            mode_c_summary,
            historical_baseline,
            max_tput_drop=limits.max_historical_tput_drop,
            max_p99_ratio=limits.max_historical_p99_ratio,
        )
        throughput_failures.extend(historical_report["failures"])

    all_failures = throughput_failures + latency_failures + telemetry_failures
    return {
        "gate": "perf.scanner-impact-abba",
        "media": media_norm,
        "thresholds": limits.to_dict(),
        "passed": not all_failures,
        "warnings": warnings,
        "failures": all_failures,
        "assertion_groups": {
            "throughput_and_errors": {"passed": not throughput_failures, "failures": throughput_failures},
            "tail_latency": {"passed": not latency_failures, "failures": latency_failures},
            "anti_vacuity_and_pacing": {"passed": not telemetry_failures, "failures": telemetry_failures},
        },
        "comparisons": comparisons,
        "resources": resource_summary,
        "anti_vacuity": {
            "passed": mode_c_objects_scanned > 0 and not vacuous_sources,
            "mode_c_objects_scanned": mode_c_objects_scanned,
            "vacuous_sources": vacuous_sources,
            "source_totals": mode_c_source_totals,
        },
        "throttling": {
            "mode_c_wait_and_sleep_events": mode_c_throttle_events,
            "passed": mode_c_throttle_events > 0,
        },
        "disk_io_budgets": mode_c_disk_checks,
        "historical_comparison": historical_report,
    }


def evaluate_speed_budget_compliance(
    speed_runs: Sequence[Mapping[str, Any]],
    *,
    thresholds: PerfGateThresholds | None = None,
    media: str = "flash",
) -> dict[str, Any]:
    """Evaluate monotonicity across slowest..fastest and explicit per-disk I/O budget compliance."""

    limits = thresholds or PerfGateThresholds()
    media_norm = media.strip().lower()
    if media_norm not in {"flash", "hdd"}:
        raise ValueError(f"unsupported media class: {media!r}; expected 'flash' or 'hdd'")
    max_p99_c = limits.max_p99_ratio_c_over_a_hdd if media_norm == "hdd" else limits.max_p99_ratio_c_over_a_flash

    monotonicity_failures: list[str] = []
    budget_failures: list[str] = []
    yield_failures: list[str] = []

    by_speed: dict[str, Mapping[str, Any]] = {}
    for row in speed_runs:
        profile = str(row.get("speed", "")).strip().lower()
        if profile:
            by_speed[profile] = row

    missing = [profile for profile in SPEED_PROFILES if profile not in by_speed]
    if missing:
        monotonicity_failures.append(f"missing RUSTFS_SCANNER_SPEED profile runs: {', '.join(missing)}")

    rates: list[dict[str, Any]] = []
    prev_rate: float | None = None
    prev_name: str | None = None
    for profile in SPEED_PROFILES:
        row = by_speed.get(profile)
        if row is None:
            continue
        rate = _finite_float(
            row.get("scan_objects_per_sec"), f"speed '{profile}' scan_objects_per_sec", monotonicity_failures
        )
        if rate is not None:
            if rate <= 0:
                monotonicity_failures.append(f"speed '{profile}' recorded non-positive scan rate {rate}")
            elif prev_rate is not None and rate <= prev_rate:
                monotonicity_failures.append(
                    f"non-monotonic scanner throughput: {prev_name} ({prev_rate:.2f} obj/s) >= "
                    f"{profile} ({rate:.2f} obj/s)"
                )
            rates.append({"speed": profile, "scan_objects_per_sec": rate})
            prev_rate, prev_name = rate, profile

        try:
            status = parse_scanner_status(row.get("scanner_status") or {})
        except ValueError as exc:
            budget_failures.append(f"speed={profile}: invalid scanner_status ({exc})")
            continue
        b_fails, _ = _check_disk_io_budgets(
            status["disk_io_budget"],
            limits.max_disk_io_budget_ratio,
            context=f"speed={profile}",
        )
        budget_failures.extend(b_fails)

        # Cross-check against /proc/diskstats when explicit budget & diskstats are supplied.
        diskstats = row.get("diskstats_delta") or {}
        for disk_entry in status["disk_io_budget"]:
            dev = disk_entry["disk"]
            if dev in diskstats and disk_entry["iops_limit"] > 0:
                host_iops = _finite_float(
                    diskstats[dev].get("total_iops", 0.0),
                    f"speed={profile} disk {dev} diskstats total_iops",
                    budget_failures,
                )
                if host_iops is not None and host_iops > 0 and disk_entry["observed_iops"] > 0:
                    # Background scanner IOPS must never exceed host total IOPS by more than measurement slack.
                    if disk_entry["observed_iops"] > host_iops * 1.25:
                        budget_failures.append(
                            f"speed={profile} disk {dev}: reported scanner IOPS ({disk_entry['observed_iops']:.1f}) "
                            f"inconsistent with host /proc/diskstats ({host_iops:.1f})"
                        )

        if profile in {"slow", "default"}:
            pacing = status["pacing_pressure"]
            throttle_ratio = (
                pacing["last_cycle_disk_io_budget_wait_ratio"]
                + pacing["last_cycle_throttle_sleep_ratio"]
            )
            if not _is_finite_number(throttle_ratio) or throttle_ratio <= 0.0:
                yield_failures.append(
                    f"speed='{profile}' did not yield under foreground load "
                    f"(wait_ratio + sleep_ratio == {throttle_ratio})"
                )
            fg_p99_ratio = _finite_float(
                row.get("foreground_p99_ratio"),
                f"speed='{profile}' foreground_p99_ratio",
                yield_failures,
            )
            if fg_p99_ratio is not None:
                if fg_p99_ratio <= 0.0:
                    yield_failures.append(f"speed='{profile}' missing foreground_p99_ratio observation")
                elif fg_p99_ratio > max_p99_c:
                    yield_failures.append(
                        f"speed='{profile}' foreground P99 ratio {fg_p99_ratio:.3f}x > {max_p99_c:.2f}x ({media_norm})"
                    )

    all_failures = monotonicity_failures + budget_failures + yield_failures
    return {
        "gate": "perf.scanner-speed-budget-compliance",
        "media": media_norm,
        "thresholds": limits.to_dict(),
        "passed": not all_failures,
        "failures": all_failures,
        "assertion_groups": {
            "monotonicity": {"passed": not monotonicity_failures, "failures": monotonicity_failures},
            "disk_io_budget": {"passed": not budget_failures, "failures": budget_failures},
            "foreground_yield": {"passed": not yield_failures, "failures": yield_failures},
        },
        "speed_rates": rates,
    }


def evaluate_soak_stability(
    soak_data: Mapping[str, Any],
    *,
    duration_hours_target: float = 6.0,
    thresholds: PerfGateThresholds | None = None,
) -> dict[str, Any]:
    """Evaluate 6h/24h soak RSS slope, FD stability, cycle/latency drift, and certified usage."""

    limits = thresholds or PerfGateThresholds()
    leak_failures: list[str] = []
    drift_failures: list[str] = []
    certification_failures: list[str] = []

    samples = soak_data.get("samples") or []
    if len(samples) < 4:
        leak_failures.append(f"soak requires at least 4 periodic telemetry samples; got {len(samples)}")
        return {
            "gate": f"perf.scanner-soak-{int(duration_hours_target)}h",
            "passed": False,
            "failures": leak_failures,
            "assertion_groups": {
                "resource_leaks": {"passed": False, "failures": leak_failures},
                "drift_and_errors": {"passed": False, "failures": ["insufficient soak samples"]},
                "certification_and_anti_vacuity": {"passed": False, "failures": ["insufficient soak samples"]},
            },
        }

    # 1. Per-node RSS linear regression slope (MiB/h) and FD stability.
    node_series: dict[str, list[tuple[float, float, int]]] = {}
    sample_hours: list[float] = []
    cycle_durations: list[float] = []
    p99_series: list[float] = []
    p999_series: list[float] = []
    total_fg_errors = 0
    max_queue_depths = {"mrf_depth": 0, "ilm_depth": 0, "replication_depth": 0}

    for sample_idx, row in enumerate(samples):
        hour = _finite_float(row.get("elapsed_hours"), f"soak sample #{sample_idx} elapsed_hours", drift_failures)
        if hour is None:
            continue
        sample_hours.append(hour)
        node_errors = row.get("node_errors")
        if node_errors:
            leak_failures.append(
                f"soak sample #{sample_idx} ({hour:.2f}h) recorded node scrape error(s): {node_errors}"
            )
        raw_nodes = row.get("nodes") or {}
        if not isinstance(raw_nodes, Mapping) or not raw_nodes:
            if not node_errors:
                leak_failures.append(f"soak sample #{sample_idx} ({hour:.2f}h) missing per-node telemetry")
        else:
            for node, metrics in raw_nodes.items():
                if not isinstance(metrics, Mapping) or "error" in metrics:
                    leak_failures.append(
                        f"node {node} sample #{sample_idx} ({hour:.2f}h) scrape error: "
                        f"{(metrics or {}).get('error') if isinstance(metrics, Mapping) else metrics!r}"
                    )
                    continue
                rss_v = _finite_float(
                    metrics.get("rss_mib"), f"node {node} sample #{sample_idx} rss_mib", leak_failures
                )
                fd_v = _finite_float(
                    metrics.get("fd_count"), f"node {node} sample #{sample_idx} fd_count", leak_failures
                )
                if rss_v is None or fd_v is None:
                    continue
                if rss_v <= 0.0:
                    leak_failures.append(
                        f"node {node} sample #{sample_idx} ({hour:.2f}h) recorded non-positive rss_mib={rss_v}"
                    )
                    continue
                node_series.setdefault(str(node), []).append((hour, rss_v, int(fd_v)))
        if "cycle_duration_seconds" in row:
            cyc_v = _finite_float(
                row["cycle_duration_seconds"], f"soak sample #{sample_idx} cycle_duration_seconds", drift_failures
            )
            if cyc_v is not None:
                cycle_durations.append(cyc_v)
        if "p99_ms" in row:
            p99_v = _finite_float(row["p99_ms"], f"soak sample #{sample_idx} p99_ms", drift_failures)
            if p99_v is not None:
                p99_series.append(p99_v)
        if "p999_ms" in row:
            p999_v = _finite_float(row["p999_ms"], f"soak sample #{sample_idx} p999_ms", drift_failures)
            if p999_v is not None:
                p999_series.append(p999_v)
        fg_err_v = _finite_float(
            row.get("foreground_errors", 0), f"soak sample #{sample_idx} foreground_errors", drift_failures
        )
        if fg_err_v is not None:
            total_fg_errors += int(fg_err_v)
        queues = row.get("queues") or {}
        for qk in max_queue_depths:
            q_v = _finite_float(queues.get(qk, 0), f"soak sample #{sample_idx} queues.{qk}", drift_failures)
            if q_v is not None:
                max_queue_depths[qk] = max(max_queue_depths[qk], int(q_v))

    observed_duration_hours = (max(sample_hours) - min(sample_hours)) if len(sample_hours) >= 2 else 0.0
    min_required_hours = duration_hours_target * 0.95
    if observed_duration_hours < min_required_hours:
        drift_failures.append(
            f"soak observed duration {observed_duration_hours:.2f}h < required {min_required_hours:.2f}h "
            f"(95% of {duration_hours_target:.1f}h target)"
        )

    rss_slopes: dict[str, dict[str, float]] = {}
    fd_summary: dict[str, dict[str, float]] = {}
    for node, points in sorted(node_series.items()):
        if len(points) < 4:
            leak_failures.append(f"node {node}: insufficient valid soak samples ({len(points)} < 4)")
            continue
        xs = [pt[0] for pt in points]
        ys_rss = [pt[1] for pt in points]
        fds = [pt[2] for pt in points]
        try:
            reg = linear_regression_slope(xs, ys_rss)
        except ValueError as exc:
            leak_failures.append(f"node {node}: RSS linear regression failed ({exc})")
            continue
        rss_slopes[node] = reg
        if reg["slope"] > limits.max_soak_rss_slope_mib_per_hour:
            leak_failures.append(
                f"node {node}: RSS leak slope {reg['slope']:.2f} MiB/h > "
                f"{limits.max_soak_rss_slope_mib_per_hour:.2f} MiB/h"
            )
        max_fd = max(fds)
        early_fd = sum(fds[: max(1, len(fds) // 4)]) / max(1, len(fds) // 4)
        late_fd = sum(fds[-max(1, len(fds) // 4) :]) / max(1, len(fds) // 4)
        fd_drift = (late_fd / early_fd) if early_fd > 0 else 1.0
        fd_summary[node] = {"max_fd": float(max_fd), "early_mean_fd": early_fd, "late_mean_fd": late_fd, "drift_ratio": fd_drift}
        if max_fd > limits.max_soak_fd_count:
            leak_failures.append(f"node {node}: FD count {max_fd} exceeded limit {limits.max_soak_fd_count}")
        if fd_drift > limits.max_soak_fd_drift_ratio:
            leak_failures.append(
                f"node {node}: FD leak drift ratio {fd_drift:.2f}x > {limits.max_soak_fd_drift_ratio:.2f}x"
            )

    if not node_series:
        leak_failures.append("soak samples contained no per-node RSS/FD telemetry")

    # 2. Cycle duration, queue depths, and P99/P99.9 drift.
    def _window_drift(values: Sequence[float]) -> float:
        q = max(1, len(values) // 4)
        early = sum(values[:q]) / q
        late = sum(values[-q:]) / q
        return (late / early) if early > 0 else 1.0

    cycle_drift = _window_drift(cycle_durations) if len(cycle_durations) >= 4 else 1.0
    p99_drift = _window_drift(p99_series) if len(p99_series) >= 4 else 1.0
    p999_drift = _window_drift(p999_series) if len(p999_series) >= 4 else 1.0

    if cycle_drift > limits.max_soak_cycle_drift_ratio:
        drift_failures.append(
            f"scanner cycle duration drifted {cycle_drift:.2f}x > {limits.max_soak_cycle_drift_ratio:.2f}x"
        )
    if p99_drift > limits.max_soak_p99_drift_ratio:
        drift_failures.append(f"soak P99 latency drifted {p99_drift:.2f}x > {limits.max_soak_p99_drift_ratio:.2f}x")
    if p999_drift > limits.max_soak_p999_drift_ratio:
        drift_failures.append(
            f"soak P99.9 latency drifted {p999_drift:.2f}x > {limits.max_soak_p999_drift_ratio:.2f}x"
        )
    if total_fg_errors > 0:
        drift_failures.append(f"soak recorded {total_fg_errors} non-fault foreground error(s)")
    for qk, depth in max_queue_depths.items():
        if depth > limits.max_soak_queue_depth:
            drift_failures.append(f"soak queue {qk} grew unbounded ({depth} > {limits.max_soak_queue_depth})")

    # 2b. Optional soak progress stall detection (max_stall_secs).
    max_observed_stall_secs = 0.0
    if limits.max_stall_secs is not None:
        last_progress_val: float | None = None
        stall_start_hour: float | None = None
        for sample_idx, row in enumerate(samples):
            explicit_stall = row.get("stall_secs")
            if explicit_stall is not None:
                st_v = _finite_float(explicit_stall, f"soak sample #{sample_idx} stall_secs", drift_failures)
                if st_v is not None:
                    max_observed_stall_secs = max(max_observed_stall_secs, st_v)
            prog_raw = row.get("completed_ops", row.get("progress_count"))
            hour_raw = row.get("elapsed_hours")
            if prog_raw is not None and hour_raw is not None:
                prog_v = _finite_float(prog_raw, f"soak sample #{sample_idx} completed_ops", drift_failures)
                hr_v = _finite_float(hour_raw, f"soak sample #{sample_idx} elapsed_hours", drift_failures)
                if prog_v is not None and hr_v is not None:
                    if last_progress_val is None or prog_v > last_progress_val:
                        last_progress_val = prog_v
                        stall_start_hour = hr_v
                    elif stall_start_hour is not None:
                        stall_s = max(0.0, (hr_v - stall_start_hour) * 3600.0)
                        max_observed_stall_secs = max(max_observed_stall_secs, stall_s)
        if max_observed_stall_secs > limits.max_stall_secs:
            drift_failures.append(
                f"soak progress stalled for {max_observed_stall_secs:.1f}s > max_stall_secs {limits.max_stall_secs:.1f}s"
            )

    # 3. Anti-Vacuity across all 6 sources & final certified usage.
    try:
        before_st = parse_scanner_status(soak_data.get("scanner_status_before") or {})
        after_st = parse_scanner_status(soak_data.get("scanner_status_after") or {})
    except ValueError as exc:
        certification_failures.append(f"invalid soak scanner_status telemetry: {exc}")
        before_st = None
        after_st = None

    if before_st is not None and after_st is not None:
        for src in SCANNER_WORK_SOURCES:
            c_delta = after_st["work_sources"][src]["checked"] - before_st["work_sources"][src]["checked"]
            act_delta = (
                (after_st["work_sources"][src]["queued"] + after_st["work_sources"][src]["executed"])
                - (before_st["work_sources"][src]["queued"] + before_st["work_sources"][src]["executed"])
            )
            failed_delta = after_st["work_sources"][src]["failed"] - before_st["work_sources"][src]["failed"]
            missed_delta = after_st["work_sources"][src]["missed"] - before_st["work_sources"][src]["missed"]
            if c_delta <= 0 or act_delta <= 0:
                certification_failures.append(
                    f"vacuous-soak: ScannerWorkSource '{src}' did not advance during soak "
                    f"(checked_delta={c_delta}, active_delta={act_delta})"
                )
            if failed_delta != 0:
                certification_failures.append(
                    f"soak ScannerWorkSource '{src}' recorded failed_delta={failed_delta} (expected 0)"
                )
            if missed_delta != 0:
                certification_failures.append(
                    f"soak ScannerWorkSource '{src}' recorded missed_delta={missed_delta} (expected 0)"
                )

    try:
        final_usage = parse_datausageinfo(soak_data.get("final_datausageinfo") or {})
    except ValueError as exc:
        certification_failures.append(f"invalid final /datausageinfo payload: {exc}")
        final_usage = {"buckets": {}, "all_certified": False, "complete": False, "converged": False}
    if not final_usage["buckets"]:
        certification_failures.append("missing final /datausageinfo bucket certification snapshot")
    elif not final_usage["all_certified"] or not final_usage["complete"] or not final_usage["converged"]:
        uncertified = [
            name for name, info in final_usage["buckets"].items() if not info["certified"]
        ]
        certification_failures.append(
            f"soak finished without certified usage across all buckets (uncertified={uncertified})"
        )

    all_failures = leak_failures + drift_failures + certification_failures
    return {
        "gate": f"perf.scanner-soak-{int(duration_hours_target)}h",
        "duration_hours_target": duration_hours_target,
        "thresholds": limits.to_dict(),
        "passed": not all_failures,
        "failures": all_failures,
        "assertion_groups": {
            "resource_leaks": {"passed": not leak_failures, "failures": leak_failures},
            "drift_and_errors": {"passed": not drift_failures, "failures": drift_failures},
            "certification_and_anti_vacuity": {
                "passed": not certification_failures,
                "failures": certification_failures,
            },
        },
        "rss_slopes": rss_slopes,
        "fd_summary": fd_summary,
        "drift": {
            "cycle_duration_ratio": cycle_drift,
            "p99_ratio": p99_drift,
            "p999_ratio": p999_drift,
            "foreground_errors": total_fg_errors,
            "max_queue_depths": max_queue_depths,
            "max_observed_stall_secs": max_observed_stall_secs,
        },
        "final_usage": final_usage,
    }


def evaluate_extended_perf_budgets(
    *,
    delete_obj_per_s: float | None = None,
    get_1kib_p50_ms: float | None = None,
    get_1kib_ttfb_ms: float | None = None,
    soak_progress_samples: Sequence[Mapping[str, Any]] | None = None,
    thresholds: PerfGateThresholds | None = None,
) -> dict[str, Any]:
    """Evaluate opt-in bulk-delete throughput, 1KiB GET P50/TTFB ratio, and soak stall budgets."""
    limits = thresholds or PerfGateThresholds()
    failures: list[str] = []
    details: dict[str, Any] = {}

    if limits.min_delete_obj_per_s is not None:
        del_v = _finite_float(delete_obj_per_s, "delete_obj_per_s", failures)
        if del_v is not None:
            details["delete_obj_per_s"] = del_v
            if del_v < limits.min_delete_obj_per_s:
                failures.append(
                    f"bulk-delete throughput {del_v:.1f} obj/s < min_delete_obj_per_s {limits.min_delete_obj_per_s:.1f}"
                )

    if limits.max_p50_to_ttfb_ratio is not None:
        p50_v = _finite_float(get_1kib_p50_ms, "get_1kib_p50_ms", failures)
        ttfb_v = _finite_float(get_1kib_ttfb_ms, "get_1kib_ttfb_ms", failures)
        if p50_v is not None and ttfb_v is not None:
            if ttfb_v <= 0.0:
                failures.append(f"non-positive get_1kib_ttfb_ms {ttfb_v}")
            else:
                ratio = p50_v / ttfb_v
                details["p50_to_ttfb_ratio"] = ratio
                if ratio > limits.max_p50_to_ttfb_ratio:
                    failures.append(
                        f"1KiB GET P50/TTFB ratio {ratio:.2f}x > max_p50_to_ttfb_ratio {limits.max_p50_to_ttfb_ratio:.2f}x"
                    )

    if limits.max_stall_secs is not None:
        max_stall = 0.0
        last_ops: float | None = None
        stall_start_s: float | None = None
        for idx, pt in enumerate(soak_progress_samples or ()):
            if "stall_secs" in pt:
                st_v = _finite_float(pt["stall_secs"], f"soak sample #{idx} stall_secs", failures)
                if st_v is not None:
                    max_stall = max(max_stall, st_v)
            if "completed_ops" in pt and "elapsed_secs" in pt:
                ops_v = _finite_float(pt["completed_ops"], f"soak sample #{idx} completed_ops", failures)
                ts_v = _finite_float(pt["elapsed_secs"], f"soak sample #{idx} elapsed_secs", failures)
                if ops_v is not None and ts_v is not None:
                    if last_ops is None or ops_v > last_ops:
                        last_ops = ops_v
                        stall_start_s = ts_v
                    elif stall_start_s is not None:
                        max_stall = max(max_stall, max(0.0, ts_v - stall_start_s))
        details["max_stall_secs"] = max_stall
        if max_stall > limits.max_stall_secs:
            failures.append(f"soak progress stalled for {max_stall:.1f}s > max_stall_secs {limits.max_stall_secs:.1f}s")

    return {"passed": not failures, "failures": failures, "details": details}
