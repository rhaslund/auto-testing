"""Warp command orchestration and exact P50/P90/P95/P99/P99.9 sample parser."""

from __future__ import annotations

import csv
from dataclasses import asdict, dataclass
import io
import json
import math
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Mapping, Sequence

SUPPORTED_METHODS: tuple[str, ...] = ("put", "get", "mixed", "list")
DEFAULT_OBJECT_SIZES: tuple[str, ...] = ("4KiB", "256KiB", "4MiB")
DEFAULT_MIXED_WEIGHTS: tuple[int, int, int, int] = (45, 35, 10, 10)  # GET, PUT, STAT, DELETE


@dataclass(frozen=True)
class WorkloadProfile:
    """Preregistered workload matrix parameters for one cadence tier."""

    name: str
    seed_objects: int
    object_sizes: tuple[str, ...]
    methods: tuple[str, ...]
    concurrency: int
    duration: str
    get_objects: int
    abba_groups: int
    namespace_depth: int
    namespace_fanout: int


WORKLOAD_PROFILES: dict[str, WorkloadProfile] = {
    "smoke": WorkloadProfile(
        name="smoke",
        seed_objects=2_000,
        object_sizes=("4KiB", "256KiB"),
        methods=("put", "get", "mixed", "list"),
        concurrency=16,
        duration="15s",
        get_objects=500,
        abba_groups=1,
        namespace_depth=3,
        namespace_fanout=4,
    ),
    "nightly": WorkloadProfile(
        name="nightly",
        seed_objects=50_000,
        object_sizes=("4KiB", "256KiB", "4MiB"),
        methods=("put", "get", "mixed", "list"),
        concurrency=64,
        duration="2m",
        get_objects=2_500,
        abba_groups=2,
        namespace_depth=4,
        namespace_fanout=8,
    ),
    "weekly": WorkloadProfile(
        name="weekly",
        seed_objects=200_000,
        object_sizes=("4KiB", "256KiB", "4MiB"),
        methods=("put", "get", "mixed", "list"),
        concurrency=64,
        duration="5m",
        get_objects=5_000,
        abba_groups=2,
        namespace_depth=5,
        namespace_fanout=10,
    ),
    "monthly": WorkloadProfile(
        name="monthly",
        seed_objects=250_000,
        object_sizes=("4KiB", "256KiB", "4MiB"),
        methods=("put", "get", "mixed", "list"),
        concurrency=64,
        duration="10m",
        get_objects=10_000,
        abba_groups=2,
        namespace_depth=5,
        namespace_fanout=10,
    ),
}

_SIZE_UNITS: dict[str, int] = {
    "b": 1,
    "kb": 1000,
    "kib": 1024,
    "mb": 1000**2,
    "mib": 1024**2,
    "gb": 1000**3,
    "gib": 1024**3,
}

_SIZE_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]*)\s*$")
_DURATION_PART_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*(ns|us|µs|μs|ms|s|m|h)")
_ERROR_LINE_RE = re.compile(
    r"(<error>|serviceunavailable|the service is unavailable|slowdown|slowdownread|503 service unavailable|errors:\s*[1-9][0-9]*)",
    re.IGNORECASE,
)
_HTTP_503_TOKEN_RE = re.compile(
    r"(503|serviceunavailable|the service is unavailable|slowdown|slowdownread|reduce your request rate|write concurrency limit reached|disk read concurrency limit reached)",
    re.IGNORECASE,
)


def parse_size_bytes(size_text: str) -> int:
    """Parse human-readable byte sizes such as 4KiB, 256KiB, 4MiB into integer bytes."""

    match = _SIZE_RE.fullmatch(str(size_text))
    if not match:
        raise ValueError(f"invalid object size: {size_text!r}")
    magnitude = float(match.group(1))
    unit = (match.group(2) or "b").lower()
    if unit not in _SIZE_UNITS or not math.isfinite(magnitude) or magnitude < 0:
        raise ValueError(f"unsupported object size unit: {size_text!r}")
    return int(round(magnitude * _SIZE_UNITS[unit]))


def parse_duration_ms(token: str | int | float) -> float:
    """Parse Go/warp duration tokens (e.g. 1.2ms, 450µs, 1m2.5s) into milliseconds."""

    if isinstance(token, (int, float)) and not isinstance(token, bool):
        value = float(token)
        if not math.isfinite(value) or value < 0:
            raise ValueError(f"invalid numeric duration: {token!r}")
        return value
    text = str(token).strip()
    if not text:
        raise ValueError("empty duration token")
    pos = 0
    total_ms = 0.0
    multipliers = {
        "ns": 1e-6,
        "us": 1e-3,
        "µs": 1e-3,
        "μs": 1e-3,
        "ms": 1.0,
        "s": 1000.0,
        "m": 60_000.0,
        "h": 3_600_000.0,
    }
    for match in _DURATION_PART_RE.finditer(text):
        if match.start() != pos:
            raise ValueError(f"malformed duration token: {token!r}")
        pos = match.end()
        total_ms += float(match.group(1)) * multipliers[match.group(2)]
    if pos != len(text):
        raise ValueError(f"unrecognized duration token: {token!r}")
    return total_ms


def compute_percentiles(samples_ms: Sequence[float]) -> dict[str, float]:
    """Compute exact avg/min/max and nearest-rank P50/P90/P95/P99/P99.9 latencies."""

    if not samples_ms:
        raise ValueError("cannot compute percentiles from an empty sample sequence")
    cleaned: list[float] = []
    for raw in samples_ms:
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise ValueError(f"non-numeric latency sample: {raw!r}")
        val = float(raw)
        if not math.isfinite(val) or val < 0:
            raise ValueError(f"invalid latency sample: {raw!r}")
        cleaned.append(val)
    ordered = sorted(cleaned)
    n = len(ordered)

    def _rank(fraction: float) -> float:
        index = max(0, min(n - 1, math.ceil(n * fraction) - 1))
        return ordered[index]

    return {
        "avg": sum(ordered) / n,
        "min": ordered[0],
        "p50": _rank(0.50),
        "p90": _rank(0.90),
        "p95": _rank(0.95),
        "p99": _rank(0.99),
        "p999": _rank(0.999),
        "max": ordered[-1],
    }


def build_deep_namespace_seed_plan(
    total_objects: int,
    *,
    depth: int = 4,
    fanout: int = 8,
    bucket: str = "scanner-perf-seed",
    object_size: str = "4KiB",
    versions_per_key: int = 2,
) -> dict[str, Any]:
    """Build deterministic deep-namespace prefix plan for realistic scanner traversal."""

    if total_objects <= 0 or depth <= 0 or fanout <= 0 or versions_per_key <= 0:
        raise ValueError("seed plan dimensions must all be positive")
    leaf_prefixes = fanout ** min(depth, 3)
    per_prefix = max(1, math.ceil(total_objects / leaf_prefixes))
    sample_keys: list[str] = []
    for idx in range(min(16, total_objects)):
        segments = [f"l{lvl}-{(idx // (fanout ** lvl)) % fanout:02d}" for lvl in range(depth)]
        sample_keys.append("/".join(segments) + f"/obj-{idx:07d}.bin")
    return {
        "bucket": bucket,
        "total_objects": total_objects,
        "versions_per_key": versions_per_key,
        "total_versions": total_objects * versions_per_key,
        "object_size": object_size,
        "object_bytes": parse_size_bytes(object_size),
        "depth": depth,
        "fanout": fanout,
        "leaf_prefixes": leaf_prefixes,
        "objects_per_prefix": per_prefix,
        "sample_keys": sample_keys,
    }


def build_warp_command(
    method: str,
    *,
    hosts: Sequence[str] | str,
    bucket: str,
    object_size: str = "256KiB",
    concurrency: int = 64,
    duration: str = "2m",
    objects: int = 2_500,
    benchdata_path: Path | str | None = None,
    json_output: bool = False,
    mixed_weights: tuple[int, int, int, int] = DEFAULT_MIXED_WEIGHTS,
    list_max_keys: int = 1000,
    warp_bin: str = "warp",
    extra_args: Sequence[str] = (),
) -> list[str]:
    """Construct a safe warp CLI invocation without leaking credentials in argv."""

    op = method.strip().lower()
    if op not in SUPPORTED_METHODS:
        raise ValueError(f"unsupported warp method: {method!r}")
    host_str = hosts if isinstance(hosts, str) else ",".join(hosts)
    if not host_str.strip():
        raise ValueError("warp requires at least one host")
    if concurrency <= 0:
        raise ValueError("warp concurrency must be positive")
    parse_size_bytes(object_size)

    cmd = [
        warp_bin,
        op,
        "--host",
        host_str,
        "--bucket",
        bucket,
        "--noclear",
        "--concurrent",
        str(concurrency),
        "--duration",
        duration,
        "--no-color",
    ]
    if benchdata_path is not None:
        cmd.extend(["--benchdata", str(benchdata_path)])
    if json_output:
        cmd.append("--json")

    if op in {"put", "get", "mixed"}:
        cmd.extend(["--obj.size", object_size])
    if op in {"get", "mixed", "list"}:
        cmd.extend(["--objects", str(objects)])
    if op == "mixed":
        get_w, put_w, stat_w, del_w = mixed_weights
        if get_w + put_w + stat_w + del_w != 100:
            raise ValueError(f"mixed weights must sum to 100; got {mixed_weights}")
        cmd.extend(
            [
                "--get-distrib",
                str(get_w),
                "--put-distrib",
                str(put_w),
                "--stat-distrib",
                str(stat_w),
                "--delete-distrib",
                str(del_w),
            ]
        )
    if op == "list":
        cmd.extend(["--max-objects", str(list_max_keys)])
    cmd.extend(str(item) for item in extra_args)
    return cmd


def _coerce_finite_nonneg_float(raw: Any, *, field_name: str) -> float | None:
    if raw is None or raw == "":
        return None
    if isinstance(raw, bool):
        raise ValueError(f"boolean value not allowed for {field_name}: {raw!r}")
    if isinstance(raw, (int, float)):
        val = float(raw)
    elif isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        try:
            val = float(text)
        except ValueError as exc:
            raise ValueError(f"non-numeric value for {field_name}: {raw!r}") from exc
    else:
        raise ValueError(f"unsupported value type for {field_name}: {raw!r}")
    if not math.isfinite(val) or val < 0:
        raise ValueError(f"non-finite or negative value for {field_name}: {raw!r}")
    return val


def _extract_scaled_duration_ms(
    row: Mapping[str, Any],
    field_scales: Sequence[tuple[str, float]],
    *,
    string_fields: Sequence[str] = (),
) -> float | None:
    for field_name, scale_to_ms in field_scales:
        if field_name not in row:
            continue
        raw = row[field_name]
        if raw is None or raw == "":
            continue
        if isinstance(raw, bool):
            raise ValueError(f"boolean duration value in {field_name}: {raw!r}")
        if isinstance(raw, (int, float)):
            val = float(raw)
            if not math.isfinite(val) or val < 0:
                raise ValueError(f"invalid numeric duration in {field_name}: {raw!r}")
            return val * scale_to_ms
        if isinstance(raw, str):
            text = raw.strip()
            if not text:
                continue
            try:
                val = float(text)
            except ValueError:
                return parse_duration_ms(text)
            if not math.isfinite(val) or val < 0:
                raise ValueError(f"invalid numeric duration in {field_name}: {raw!r}")
            return val * scale_to_ms
        raise ValueError(f"unsupported duration value in {field_name}: {raw!r}")

    for sfield in string_fields:
        if sfield not in row:
            continue
        raw = row[sfield]
        if raw is None or raw == "":
            continue
        if not isinstance(raw, str):
            raise ValueError(
                f"unitless numeric {sfield!r} is ambiguous; use explicit *_ns/*_us/*_ms/*_s field or string unit"
            )
        text = raw.strip()
        if not text:
            continue
        try:
            float(text)
        except ValueError:
            return parse_duration_ms(text)
        raise ValueError(
            f"unitless numeric string {sfield!r}={raw!r} is ambiguous; include an explicit unit suffix"
        )
    return None


def _extract_sample_duration_ms(row: Mapping[str, Any]) -> float | None:
    explicit = _extract_scaled_duration_ms(
        row,
        (
            ("duration_ms", 1.0),
            ("latency_ms", 1.0),
            ("duration_us", 1e-3),
            ("latency_us", 1e-3),
            ("duration_ns", 1e-6),
            ("latency_ns", 1e-6),
            ("duration_s", 1e3),
            ("latency_s", 1e3),
        ),
        string_fields=("duration", "latency"),
    )
    if explicit is not None:
        return explicit
    start_ns = _coerce_finite_nonneg_float(
        row.get("start_ns") if row.get("start_ns") not in (None, "") else row.get("start"),
        field_name="start_ns",
    )
    end_ns = _coerce_finite_nonneg_float(
        row.get("end_ns") if row.get("end_ns") not in (None, "") else row.get("end"),
        field_name="end_ns",
    )
    if start_ns is not None and end_ns is not None:
        if end_ns < start_ns:
            raise ValueError(f"end_ns ({end_ns}) preceded start_ns ({start_ns})")
        return (end_ns - start_ns) / 1e6
    return None


def _extract_sample_ttfb_ms(row: Mapping[str, Any]) -> float | None:
    return _extract_scaled_duration_ms(
        row,
        (
            ("ttfb_ms", 1.0),
            ("first_byte_ms", 1.0),
            ("ttfb_us", 1e-3),
            ("first_byte_us", 1e-3),
            ("ttfb_ns", 1e-6),
            ("first_byte_ns", 1e-6),
            ("ttfb_s", 1e3),
            ("first_byte_s", 1e3),
        ),
        string_fields=("ttfb", "first_byte"),
    )


def _is_error_sample(row: Mapping[str, Any]) -> bool:
    err = row.get("error") or row.get("err")
    if err not in (None, "", False, "false", "0"):
        return True
    status = row.get("http_status") or row.get("status_code")
    if status not in (None, ""):
        try:
            code = int(status)
            if code >= 400:
                return True
        except (TypeError, ValueError):
            return True
    return False


def _summarize_raw_samples(
    records: Sequence[Mapping[str, Any]],
    *,
    method: str,
    object_size: str,
    concurrency: int,
    duration_seconds: float | None = None,
) -> dict[str, Any]:
    if not records:
        raise ValueError("no warp samples found")

    latencies: list[float] = []
    ttfbs: list[float] = []
    total_bytes = 0
    errors = 0
    status_503 = 0
    timestamps_s: list[float] = []

    for row in records:
        dur = _extract_sample_duration_ms(row)
        if dur is not None:
            latencies.append(dur)
        ttfb = _extract_sample_ttfb_ms(row)
        if ttfb is not None:
            ttfbs.append(ttfb)
        size_val = row.get("bytes")
        if size_val is None:
            size_val = row.get("size")
        coerced_size = _coerce_finite_nonneg_float(size_val, field_name="bytes")
        if coerced_size is not None:
            total_bytes += int(coerced_size)
        if _is_error_sample(row):
            errors += 1
        code = row.get("http_status") or row.get("status_code")
        err_text = str(row.get("error") or row.get("err") or "")
        if str(code) == "503" or (not code and err_text and _HTTP_503_TOKEN_RE.search(err_text)):
            status_503 += 1
        for ts_field, scale in (
            ("start_ns", 1e-9),
            ("end_ns", 1e-9),
            ("start", 1e-9),
            ("end", 1e-9),
            ("timestamp_ms", 1e-3),
            ("timestamp_s", 1.0),
        ):
            ts_val = _coerce_finite_nonneg_float(row.get(ts_field), field_name=ts_field)
            if ts_val is not None:
                timestamps_s.append(ts_val * scale)

    if not latencies:
        raise ValueError("warp sample payload contained no valid latency measurements")

    elapsed = duration_seconds
    if elapsed is None:
        if len(timestamps_s) >= 2 and max(timestamps_s) > min(timestamps_s):
            elapsed = max(timestamps_s) - min(timestamps_s)
        else:
            # Fall back to effective active wall duration implied by concurrency.
            elapsed = max(1e-3, sum(latencies) / 1000.0 / max(1, concurrency))

    total_ops = len(records)
    successful_ops = total_ops - errors
    if total_bytes == 0 and method != "list":
        total_bytes = successful_ops * parse_size_bytes(object_size)

    return {
        "method": method,
        "object_size": object_size,
        "concurrency": concurrency,
        "duration_seconds": elapsed,
        "sample_count": total_ops,
        "error_count": errors,
        "http_503_count": status_503,
        "error_rate": errors / total_ops,
        "ops_per_sec": successful_ops / elapsed,
        "throughput_mib_s": (total_bytes / (1024.0 * 1024.0)) / elapsed,
        "latency_ms": compute_percentiles(latencies),
        "ttfb_ms": compute_percentiles(ttfbs) if ttfbs else None,
        "source_format": "raw-samples",
    }


def parse_warp_json_samples(
    raw_text: str,
    *,
    method: str,
    object_size: str,
    concurrency: int = 64,
    duration_seconds: float | None = None,
) -> dict[str, Any]:
    """Parse warp JSON or JSONL raw operation samples into exact percentiles and rates."""

    stripped = raw_text.strip()
    if not stripped:
        raise ValueError("empty warp JSON payload")

    records: list[Mapping[str, Any]] = []
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            records = [item for item in parsed if isinstance(item, Mapping)]
        elif isinstance(parsed, Mapping):
            if isinstance(parsed.get("samples"), list):
                records = [item for item in parsed["samples"] if isinstance(item, Mapping)]
                if duration_seconds is None and isinstance(parsed.get("duration_seconds"), (int, float)):
                    duration_seconds = float(parsed["duration_seconds"])
            elif isinstance(parsed.get("operations"), list):
                records = [item for item in parsed["operations"] if isinstance(item, Mapping)]
            else:
                records = [parsed]
    except json.JSONDecodeError:
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            if isinstance(item, Mapping):
                records.append(item)

    return _summarize_raw_samples(
        records,
        method=method,
        object_size=object_size,
        concurrency=concurrency,
        duration_seconds=duration_seconds,
    )


def parse_warp_csv_samples(
    raw_text: str,
    *,
    method: str,
    object_size: str,
    concurrency: int = 64,
    duration_seconds: float | None = None,
) -> dict[str, Any]:
    """Parse raw warp CSV or tab-delimited benchdata sample records into exact P50/P90/P95/P99/P99.9 metrics."""

    non_comment_lines = [
        line for line in raw_text.splitlines() if line.strip() and not line.lstrip().startswith("#")
    ]
    if not non_comment_lines:
        raise ValueError("warp CSV sample file has no header")
    delimiter = "\t" if "\t" in non_comment_lines[0] and "," not in non_comment_lines[0] else ","
    reader = csv.DictReader(io.StringIO("\n".join(non_comment_lines)), delimiter=delimiter)
    if not reader.fieldnames:
        raise ValueError("warp CSV sample file has no header")
    records = [row for row in reader if any(val not in (None, "") for val in row.values())]
    return _summarize_raw_samples(
        records,
        method=method,
        object_size=object_size,
        concurrency=concurrency,
        duration_seconds=duration_seconds,
    )


def parse_warp_text_report(
    text: str,
    *,
    method: str,
    object_size: str,
    concurrency: int = 64,
) -> dict[str, Any]:
    """Parse warp text summary report when raw sample exports are unavailable."""

    target_section = "Total" if method == "mixed" else method.upper()
    current = None
    avg_line = None
    reqs_line = None
    ttfb_line = None
    error_lines = 0
    http_503_lines = 0

    for line in text.splitlines():
        if _ERROR_LINE_RE.search(line):
            error_lines += 1
            if _HTTP_503_TOKEN_RE.search(line):
                http_503_lines += 1
        if line.startswith("Report: "):
            current = line.split()[1].rstrip(".")
            continue
        if current == target_section:
            if "* Average:" in line:
                avg_line = line
            elif "* Reqs:" in line:
                reqs_line = line
            elif "* TTFB:" in line:
                ttfb_line = line

    if not avg_line or not reqs_line:
        raise ValueError(f"missing warp text summary metrics for section {target_section!r}")

    tp_match = re.search(r"Average:\s*([0-9.]+)\s*([A-Za-z]+)/s,\s*([0-9.]+)\s*obj/s", avg_line)
    if not tp_match:
        raise ValueError(f"unparseable warp Average line: {avg_line!r}")
    tp_val = float(tp_match.group(1))
    tp_unit = tp_match.group(2).lower()
    mib_scale = {
        "b": 1.0 / (1024.0 * 1024.0),
        "kib": 1.0 / 1024.0,
        "kb": 1000.0 / (1024.0 * 1024.0),
        "mib": 1.0,
        "mb": (1000.0 * 1000.0) / (1024.0 * 1024.0),
        "gib": 1024.0,
        "gb": (1000.0**3) / (1024.0 * 1024.0),
    }.get(tp_unit, 1.0)
    throughput_mib_s = tp_val * mib_scale
    ops_per_sec = float(tp_match.group(3))

    def _extract_metric(line: str, label: str) -> float | None:
        m = re.search(rf"{re.escape(label)}:\s*([^,\s]+)", line)
        return parse_duration_ms(m.group(1)) if m else None

    avg_ms = _extract_metric(reqs_line, "Avg")
    p50_ms = _extract_metric(reqs_line, "50%")
    p90_ms = _extract_metric(reqs_line, "90%")
    p95_ms = _extract_metric(reqs_line, "95%")
    p99_ms = _extract_metric(reqs_line, "99%")
    p999_ms = _extract_metric(reqs_line, "99.9%")
    fastest_ms = _extract_metric(reqs_line, "Fastest")
    slowest_ms = _extract_metric(reqs_line, "Slowest")
    if None in (avg_ms, p50_ms, p90_ms, p99_ms):
        raise ValueError(f"incomplete warp Reqs line: {reqs_line!r}")

    latency = {
        "avg": avg_ms,
        "min": fastest_ms if fastest_ms is not None else p50_ms,
        "p50": p50_ms,
        "p90": p90_ms,
        "p95": p95_ms if p95_ms is not None else (p90_ms + p99_ms) / 2.0,
        "p99": p99_ms,
        "p999": p999_ms if p999_ms is not None else (slowest_ms if slowest_ms is not None else p99_ms),
        "max": slowest_ms if slowest_ms is not None else p99_ms,
    }
    ttfb = None
    if ttfb_line:
        t_avg = _extract_metric(ttfb_line, "Avg")
        t_p99 = _extract_metric(ttfb_line, "99th") or _extract_metric(ttfb_line, "99%")
        t_worst = _extract_metric(ttfb_line, "Worst")
        if t_avg is not None:
            ttfb = {"avg": t_avg, "p99": t_p99 or t_avg, "max": t_worst or t_p99 or t_avg}

    return {
        "method": method,
        "object_size": object_size,
        "concurrency": concurrency,
        "sample_count": 0,
        "error_count": error_lines,
        "http_503_count": http_503_lines,
        "error_rate": 1.0 if error_lines > 0 else 0.0,
        "ops_per_sec": ops_per_sec,
        "throughput_mib_s": throughput_mib_s,
        "latency_ms": latency,
        "ttfb_ms": ttfb,
        "source_format": "text-summary",
    }


def _summary_latency_value_ms(
    container: Mapping[str, Any],
    candidates: Sequence[tuple[str, float]],
) -> float | None:
    for key, scale in candidates:
        if key not in container:
            continue
        raw = container[key]
        if raw is None or raw == "":
            continue
        if isinstance(raw, bool):
            raise ValueError(f"boolean latency metric {key!r} in warp summary JSON")
        if isinstance(raw, (int, float)):
            val = float(raw)
            if not math.isfinite(val) or val < 0:
                raise ValueError(f"invalid latency metric {key!r}={raw!r} in warp summary JSON")
            return val * scale
        if isinstance(raw, str):
            text = raw.strip()
            if not text:
                continue
            try:
                val = float(text)
            except ValueError:
                return parse_duration_ms(text)
            if not math.isfinite(val) or val < 0:
                raise ValueError(f"invalid latency metric {key!r}={raw!r} in warp summary JSON")
            return val * scale
    return None


def parse_warp_summary_json(
    stdout_text: str,
    *,
    method: str,
    object_size: str,
    concurrency: int = 64,
) -> dict[str, Any]:
    """Parse real `warp --json` aggregate summary JSON output from stdout."""

    stripped = stdout_text.strip()
    if not stripped:
        raise ValueError("empty warp stdout JSON")

    summary_candidates: list[Mapping[str, Any]] = []
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, Mapping):
            summary_candidates.append(parsed)
    except json.JSONDecodeError:
        for line in stripped.splitlines():
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, Mapping):
                summary_candidates.append(item)

    summary_obj: Mapping[str, Any] | None = None
    summary_markers = {"total", "total_Gate", "by_op_type", "throughput", "latencies", "requests_by_client"}
    for item in reversed(summary_candidates):
        if any(k in item for k in summary_markers):
            summary_obj = item
            break
    if summary_obj is None:
        raise ValueError("stdout JSON is not a warp aggregate summary object")

    section: Mapping[str, Any] = summary_obj
    by_op = summary_obj.get("by_op_type")
    if method.lower() != "mixed" and isinstance(by_op, Mapping):
        for k, v in by_op.items():
            if str(k).lower() == method.lower() and isinstance(v, Mapping):
                section = v
                break
        else:
            if isinstance(summary_obj.get("total"), Mapping):
                section = summary_obj["total"]
            elif isinstance(summary_obj.get("total_Gate"), Mapping):
                section = summary_obj["total_Gate"]
    else:
        if isinstance(summary_obj.get("total"), Mapping):
            section = summary_obj["total"]
        elif isinstance(summary_obj.get("total_Gate"), Mapping):
            section = summary_obj["total_Gate"]
        elif isinstance(by_op, Mapping):
            for k, v in by_op.items():
                if str(k).lower() in {"total", method.lower()} and isinstance(v, Mapping):
                    section = v
                    break

    tp_block = section.get("throughput") if isinstance(section.get("throughput"), Mapping) else section
    ops_per_sec: float | None = None
    for ops_key in ("obj_per_sec", "ops_per_sec", "objects_per_sec"):
        if ops_key in tp_block and tp_block[ops_key] not in (None, ""):
            ops_per_sec = _coerce_finite_nonneg_float(tp_block[ops_key], field_name=ops_key)
            break
        if ops_key in section and section[ops_key] not in (None, ""):
            ops_per_sec = _coerce_finite_nonneg_float(section[ops_key], field_name=ops_key)
            break

    throughput_mib_s: float | None = None
    for bps_key, scale in (
        ("bytes_per_sec", 1.0 / (1024.0 * 1024.0)),
        ("bps", 1.0 / (1024.0 * 1024.0)),
        ("throughput_mib_s", 1.0),
    ):
        for src in (tp_block, section, summary_obj):
            if isinstance(src, Mapping) and bps_key in src and src[bps_key] not in (None, ""):
                val = _coerce_finite_nonneg_float(src[bps_key], field_name=bps_key)
                if val is not None:
                    throughput_mib_s = val * scale
                    break
        if throughput_mib_s is not None:
            break

    duration_seconds: float | None = None
    for d_key, d_scale in (
        ("measure_duration_millis", 1e-3),
        ("duration_millis", 1e-3),
        ("duration_ms", 1e-3),
        ("duration_ns", 1e-9),
        ("duration_seconds", 1.0),
        ("elapsed_seconds", 1.0),
    ):
        for src in (tp_block, section, summary_obj):
            if isinstance(src, Mapping) and d_key in src and src[d_key] not in (None, ""):
                val = _coerce_finite_nonneg_float(src[d_key], field_name=d_key)
                if val is not None and val > 0:
                    duration_seconds = val * d_scale
                    break
        if duration_seconds is not None:
            break

    lat_block: Mapping[str, Any] = (
        section.get("latencies")
        if isinstance(section.get("latencies"), Mapping)
        else (
            section.get("requests")
            if isinstance(section.get("requests"), Mapping)
            else (
                summary_obj.get("latencies")
                if isinstance(summary_obj.get("latencies"), Mapping)
                else section
            )
        )
    )
    avg_ms = _summary_latency_value_ms(
        lat_block, (("avg_ms", 1.0), ("avg_ns", 1e-6), ("avg_us", 1e-3), ("avg_s", 1e3), ("avg", 1.0))
    )
    p50_ms = _summary_latency_value_ms(
        lat_block,
        (("p50_ms", 1.0), ("median_ms", 1.0), ("p50_ns", 1e-6), ("p50", 1.0), ("50%", 1.0), ("median", 1.0)),
    )
    p90_ms = _summary_latency_value_ms(
        lat_block, (("p90_ms", 1.0), ("90th_ms", 1.0), ("p90_ns", 1e-6), ("p90", 1.0), ("90%", 1.0), ("90th", 1.0))
    )
    p95_ms = _summary_latency_value_ms(
        lat_block, (("p95_ms", 1.0), ("95th_ms", 1.0), ("p95_ns", 1e-6), ("p95", 1.0), ("95%", 1.0), ("95th", 1.0))
    )
    p99_ms = _summary_latency_value_ms(
        lat_block, (("p99_ms", 1.0), ("99th_ms", 1.0), ("p99_ns", 1e-6), ("p99", 1.0), ("99%", 1.0), ("99th", 1.0))
    )
    p999_ms = _summary_latency_value_ms(
        lat_block,
        (
            ("p999_ms", 1.0),
            ("999th_ms", 1.0),
            ("p99.9_ms", 1.0),
            ("p999_ns", 1e-6),
            ("p99.9", 1.0),
            ("p999", 1.0),
            ("99.9%", 1.0),
        ),
    )
    min_ms = _summary_latency_value_ms(
        lat_block, (("min_ms", 1.0), ("fastest_ms", 1.0), ("min_ns", 1e-6), ("min", 1.0), ("fastest", 1.0))
    )
    max_ms = _summary_latency_value_ms(
        lat_block, (("max_ms", 1.0), ("slowest_ms", 1.0), ("max_ns", 1e-6), ("max", 1.0), ("slowest", 1.0))
    )

    if ops_per_sec is None or None in (p50_ms, p90_ms, p99_ms):
        raise ValueError("incomplete warp summary JSON metrics (missing ops_per_sec or p50/p90/p99)")
    assert p50_ms is not None and p90_ms is not None and p99_ms is not None

    if throughput_mib_s is None:
        throughput_mib_s = (
            0.0
            if method.lower() == "list"
            else (ops_per_sec * parse_size_bytes(object_size)) / (1024.0 * 1024.0)
        )

    total_reqs = 0
    for r_src in (section, summary_obj):
        if isinstance(r_src.get("total_requests"), int) and not isinstance(r_src.get("total_requests"), bool):
            total_reqs = max(total_reqs, int(r_src["total_requests"]))
        rbc = r_src.get("requests_by_client")
        if isinstance(rbc, Mapping):
            for v in rbc.values():
                if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
                    total_reqs += v
                elif isinstance(v, Sequence) and not isinstance(v, (str, bytes)):
                    total_reqs += len(v)

    errors = 0
    status_503 = 0
    for e_src in (section, tp_block, summary_obj):
        if not isinstance(e_src, Mapping):
            continue
        raw_err = e_src.get("errors")
        if isinstance(raw_err, int) and not isinstance(raw_err, bool):
            errors = max(errors, raw_err)
        elif isinstance(raw_err, list):
            errors = max(errors, len(raw_err))
            status_503 += sum(1 for item in raw_err if "503" in str(item) or "serviceunavailable" in str(item).lower())
        elif isinstance(raw_err, Mapping):
            cnt = _coerce_finite_nonneg_float(raw_err.get("count", raw_err.get("total")), field_name="errors.count")
            if cnt is not None:
                errors = max(errors, int(cnt))
            s503 = _coerce_finite_nonneg_float(raw_err.get("503", raw_err.get("http_503_count")), field_name="errors.503")
            if s503 is not None:
                status_503 = max(status_503, int(s503))
        if "http_503_count" in e_src and e_src["http_503_count"] not in (None, ""):
            c503 = _coerce_finite_nonneg_float(e_src["http_503_count"], field_name="http_503_count")
            if c503 is not None:
                status_503 = max(status_503, int(c503))

    ttfb_block = section.get("ttfb") or section.get("first_byte") or summary_obj.get("ttfb")
    ttfb_ms = None
    if isinstance(ttfb_block, Mapping):
        t_avg = _summary_latency_value_ms(ttfb_block, (("avg_ms", 1.0), ("avg", 1.0)))
        t_p99 = _summary_latency_value_ms(ttfb_block, (("p99_ms", 1.0), ("99th_ms", 1.0), ("p99", 1.0), ("99%", 1.0)))
        t_max = _summary_latency_value_ms(ttfb_block, (("max_ms", 1.0), ("worst_ms", 1.0), ("max", 1.0), ("worst", 1.0)))
        if t_avg is not None:
            ttfb_ms = {"avg": t_avg, "p99": t_p99 if t_p99 is not None else t_avg, "max": t_max if t_max is not None else (t_p99 or t_avg)}

    denom = max(1, total_reqs) if total_reqs > 0 else (errors if errors > 0 else 1)
    return {
        "method": method,
        "object_size": object_size,
        "concurrency": concurrency,
        "duration_seconds": duration_seconds,
        "sample_count": total_reqs,
        "error_count": errors,
        "http_503_count": status_503,
        "error_rate": (errors / denom) if errors > 0 else 0.0,
        "ops_per_sec": ops_per_sec,
        "throughput_mib_s": throughput_mib_s,
        "latency_ms": {
            "avg": avg_ms if avg_ms is not None else p50_ms,
            "min": min_ms if min_ms is not None else p50_ms,
            "p50": p50_ms,
            "p90": p90_ms,
            "p95": p95_ms if p95_ms is not None else (p90_ms + p99_ms) / 2.0,
            "p99": p99_ms,
            "p999": p999_ms if p999_ms is not None else (max_ms if max_ms is not None else p99_ms),
            "max": max_ms if max_ms is not None else (p999_ms if p999_ms is not None else p99_ms),
        },
        "ttfb_ms": ttfb_ms,
        "source_format": "warp-summary-json",
    }


def load_warp_samples_file(
    path: Path,
    *,
    method: str,
    object_size: str,
    concurrency: int = 64,
    duration_seconds: float | None = None,
) -> dict[str, Any]:
    """Load and parse a warp output file (.json, .jsonl, .csv, .csv.zst, or .txt)."""

    path = Path(path)
    name = path.name.lower()
    if name.endswith(".csv.zst"):
        completed = subprocess.run(
            ["zstd", "-dc", str(path)],
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
        return parse_warp_csv_samples(
            completed.stdout,
            method=method,
            object_size=object_size,
            concurrency=concurrency,
            duration_seconds=duration_seconds,
        )
    text = path.read_text(encoding="utf-8")
    if name.endswith((".json", ".jsonl")):
        try:
            return parse_warp_json_samples(
                text,
                method=method,
                object_size=object_size,
                concurrency=concurrency,
                duration_seconds=duration_seconds,
            )
        except ValueError:
            return parse_warp_summary_json(
                text,
                method=method,
                object_size=object_size,
                concurrency=concurrency,
            )
    if name.endswith(".csv"):
        return parse_warp_csv_samples(
            text,
            method=method,
            object_size=object_size,
            concurrency=concurrency,
            duration_seconds=duration_seconds,
        )
    return parse_warp_text_report(
        text,
        method=method,
        object_size=object_size,
        concurrency=concurrency,
    )


def run_warp_workload(
    method: str,
    *,
    hosts: Sequence[str] | str,
    bucket: str,
    output_dir: Path,
    object_size: str = "256KiB",
    concurrency: int = 64,
    duration: str = "2m",
    objects: int = 2_500,
    timeout_seconds: int = 900,
    warp_bin: str = "warp",
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Execute one live warp workload and parse benchdata samples and/or summary JSON."""

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    stem = f"warp-{method}-{object_size}"
    benchdata = output_dir / f"{stem}.benchdata"
    stdout_path = output_dir / f"{stem}.out"
    cmd = build_warp_command(
        method,
        hosts=hosts,
        bucket=bucket,
        object_size=object_size,
        concurrency=concurrency,
        duration=duration,
        objects=objects,
        benchdata_path=benchdata,
        json_output=True,
        warp_bin=warp_bin,
    )
    run_env = dict(os.environ if env is None else env)
    completed = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        env=run_env,
        timeout=timeout_seconds,
    )
    stdout_path.write_text(completed.stdout, encoding="utf-8")
    if completed.returncode != 0:
        raise RuntimeError(
            f"warp {method} ({object_size}) exited with code {completed.returncode}: "
            f"{completed.stderr.strip()[:400]}"
        )

    bench_candidates = (
        Path(f"{benchdata}.csv.zst"),
        Path(f"{benchdata}.csv"),
        Path(f"{benchdata}.json"),
        Path(f"{benchdata}.jsonl"),
        benchdata,
    )
    bench_metrics: dict[str, Any] | None = None
    bench_file_used: Path | None = None
    for candidate in bench_candidates:
        if candidate.is_file() and candidate.stat().st_size > 0:
            bench_metrics = load_warp_samples_file(
                candidate,
                method=method,
                object_size=object_size,
                concurrency=concurrency,
            )
            bench_file_used = candidate
            break

    summary_metrics: dict[str, Any] | None = None
    if completed.stdout.strip():
        try:
            summary_metrics = parse_warp_summary_json(
                completed.stdout,
                method=method,
                object_size=object_size,
                concurrency=concurrency,
            )
        except (ValueError, json.JSONDecodeError):
            summary_metrics = None

    if bench_metrics is not None and summary_metrics is not None:
        merged = dict(bench_metrics)
        if summary_metrics.get("ops_per_sec", 0.0) > 0:
            merged["ops_per_sec"] = summary_metrics["ops_per_sec"]
        if summary_metrics.get("throughput_mib_s", 0.0) > 0:
            merged["throughput_mib_s"] = summary_metrics["throughput_mib_s"]
        if summary_metrics.get("duration_seconds"):
            merged["duration_seconds"] = summary_metrics["duration_seconds"]
        err_cnt = max(int(bench_metrics.get("error_count", 0)), int(summary_metrics.get("error_count", 0)))
        http_503 = max(int(bench_metrics.get("http_503_count", 0)), int(summary_metrics.get("http_503_count", 0)))
        sample_cnt = max(1, int(bench_metrics.get("sample_count", 0)))
        merged["error_count"] = err_cnt
        merged["http_503_count"] = http_503
        merged["error_rate"] = err_cnt / sample_cnt if err_cnt > 0 else 0.0
        merged["source_format"] = "benchdata+summary-json"
        metrics = merged
    elif bench_metrics is not None:
        metrics = bench_metrics
    elif summary_metrics is not None:
        metrics = summary_metrics
    else:
        try:
            metrics = parse_warp_json_samples(
                completed.stdout,
                method=method,
                object_size=object_size,
                concurrency=concurrency,
            )
        except (ValueError, json.JSONDecodeError):
            metrics = parse_warp_text_report(
                completed.stdout,
                method=method,
                object_size=object_size,
                concurrency=concurrency,
            )

    metrics["command"] = cmd
    metrics["stdout_file"] = str(stdout_path)
    if bench_file_used is not None:
        metrics["benchdata_file"] = str(bench_file_used)
    return metrics


def profile_summary(profile_name: str) -> dict[str, Any]:
    if profile_name not in WORKLOAD_PROFILES:
        raise ValueError(f"unknown workload profile: {profile_name!r}")
    return asdict(WORKLOAD_PROFILES[profile_name])
