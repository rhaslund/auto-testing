#!/usr/bin/env python3
"""Pre-Release `warp` Performance Regression Gate for RustFS.

Compares two `rustfs_performance_testing.sh` output directories (`--baseline-dir`
vs `--candidate-dir`), validating `summary.tsv`, `rounds.tsv`, raw `<method>_<size>.txt`
metrics, and `.s3.json` cleanup receipts. Emits `perf-gate-verdict.json` and
`perf-gate-report.md`, exiting 1 on any throughput drop, P99 latency spike,
round failure, or sticky cleanup error.
"""

from __future__ import annotations

import argparse
import csv
import datetime
import json
import math
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

UTC = datetime.timezone.utc

THROUGHPUT_UNITS_TO_MIB = {
    "b/s": 1.0 / (1024.0 * 1024.0),
    "kib/s": 1.0 / 1024.0,
    "kb/s": 1000.0 / (1024.0 * 1024.0),
    "mib/s": 1.0,
    "mb/s": (1000.0 * 1000.0) / (1024.0 * 1024.0),
    "gib/s": 1024.0,
    "gb/s": (1000.0 ** 3) / (1024.0 * 1024.0),
    "tib/s": 1024.0 * 1024.0,
}

SIZE_ORDER_RANK = {
    "b": 1,
    "kib": 1024,
    "kb": 1000,
    "mib": 1024 ** 2,
    "mb": 1000 ** 2,
    "gib": 1024 ** 3,
    "gb": 1000 ** 3,
}


def parse_throughput_mib_s(raw: str) -> Optional[float]:
    """Parse warp throughput string (e.g. '845.2 MiB/s', '1.25 GiB/s') into MiB/s."""
    text = (raw or "").strip()
    if not text:
        return None
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z/]+)?", text)
    if not m:
        return None
    val = float(m.group(1))
    unit = (m.group(2) or "mib/s").lower()
    factor = THROUGHPUT_UNITS_TO_MIB.get(unit)
    if factor is None or not math.isfinite(val):
        return None
    return val * factor


def parse_duration_ms(raw: str) -> Optional[float]:
    """Parse warp latency duration (e.g. '450µs', '1.25ms', '1.05s', '1m2.5s') into milliseconds."""
    text = (raw or "").strip()
    if not text or text.lower() in ("unknown", "n/a", "-"):
        return None
    # Normalize Greek mu (U+03BC) and micro sign (U+00B5) to 'us'
    normalized = text.replace("\u00b5", "u").replace("\u03bc", "u")
    parts = re.findall(r"([0-9]+(?:\.[0-9]+)?)(ns|us|ms|s|m|h)", normalized)
    if not parts:
        return None
    reconstructed = "".join(f"{num}{unit}" for num, unit in parts)
    if reconstructed != re.sub(r"\s+", "", normalized):
        return None
    total_ms = 0.0
    unit_to_ms = {
        "ns": 1e-6,
        "us": 1e-3,
        "ms": 1.0,
        "s": 1000.0,
        "m": 60_000.0,
        "h": 3_600_000.0,
    }
    for num_s, unit in parts:
        total_ms += float(num_s) * unit_to_ms[unit]
    return total_ms if math.isfinite(total_ms) else None


def _size_sort_key(size_str: str) -> Tuple[int, str]:
    m = re.fullmatch(r"([0-9]+)\s*([A-Za-z]+)?", size_str.strip())
    if not m:
        return (10 ** 18, size_str)
    n = int(m.group(1))
    u = (m.group(2) or "b").lower()
    return (n * SIZE_ORDER_RANK.get(u, 1), size_str)


def _extract_raw_round_latencies(
    round_txt: Path, section_name: str
) -> Dict[str, Optional[float]]:
    """Extract P50, P99, and P99.9/Slowest/Worst from raw `<method>_<size>.txt` if available."""
    out: Dict[str, Optional[float]] = {"p50_ms": None, "p99_ms": None, "worst_ms": None}
    if not round_txt.is_file():
        return out
    cur_sec = ""
    reqs_line = ""
    ttfb_line = ""
    for line in round_txt.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("Report: "):
            tokens = line.split()
            if len(tokens) >= 2:
                cur_sec = tokens[1].rstrip(".")
        elif cur_sec == section_name:
            stripped = line.strip()
            if stripped.startswith("* Reqs:"):
                reqs_line = stripped
            elif stripped.startswith("* TTFB:"):
                ttfb_line = stripped

    if reqs_line:
        m50 = re.search(r"50%:\s*([^,\s]+)", reqs_line)
        m99 = re.search(r"99%:\s*([^,\s]+)", reqs_line)
        m999 = re.search(r"99\.9%:\s*([^,\s]+)", reqs_line)
        mslow = re.search(r"Slowest:\s*([^,\s]+)", reqs_line)
        if m50:
            out["p50_ms"] = parse_duration_ms(m50.group(1))
        if m99:
            out["p99_ms"] = parse_duration_ms(m99.group(1))
        if m999:
            out["worst_ms"] = parse_duration_ms(m999.group(1))
        elif mslow:
            out["worst_ms"] = parse_duration_ms(mslow.group(1))
    if out["worst_ms"] is None and ttfb_line:
        mworst = re.search(r"Worst:\s*([^,\s]+)", ttfb_line)
        if mworst:
            out["worst_ms"] = parse_duration_ms(mworst.group(1))
    return out


def load_perf_directory(
    result_dir: Path, allow_legacy_receipts: bool = False
) -> Dict[str, Any]:
    """Parse `summary.tsv`, `rounds.tsv`, `.s3.json` receipts, and raw `.txt` logs."""
    summary_path = result_dir / "summary.tsv"
    if not summary_path.is_file():
        raise FileNotFoundError(f"missing summary.tsv in {result_dir}")

    metrics: Dict[Tuple[str, str], Dict[str, Any]] = {}
    raw_lines = summary_path.read_text(encoding="utf-8").splitlines()
    if not raw_lines:
        raise ValueError(f"empty summary.tsv in {result_dir}")

    header = raw_lines[0].split("\t")
    col_idx = {name.strip(): idx for idx, name in enumerate(header)}

    for line_no, line in enumerate(raw_lines[1:], start=2):
        if not line.strip():
            continue
        cols = line.split("\t")
        if len(cols) < 4:
            raise ValueError(f"malformed row at {summary_path}:{line_no}")
        method = cols[0].strip().lower()
        size = cols[1].strip()
        tp_mib_s = parse_throughput_mib_s(cols[2])
        try:
            obj_per_s = float(cols[3].strip())
        except ValueError as exc:
            raise ValueError(f"invalid obj_per_s at {summary_path}:{line_no}") from exc
        if tp_mib_s is None or not math.isfinite(obj_per_s):
            raise ValueError(f"invalid throughput metrics at {summary_path}:{line_no}")

        round_txt = result_dir / f"{method}_{size}.txt"
        sec = "Total" if method == "mixed" else method.upper()
        raw_lat = _extract_raw_round_latencies(round_txt, sec)

        if method == "mixed":
            # Native rustfs_performance_testing.sh mixed row:
            # - Legacy 6-column: mixed, size, total_tp, total_objs, mixed_get_avg, mixed_put_avg
            # - Current 17-column (#178): cols[4..5] = get/put avg, cols[11..13] = get p50/p90/p99, cols[14..16] = put p50/p90/p99
            def _mcol(name: str, fallback_idx: int) -> str:
                idx = col_idx.get(name, fallback_idx)
                return cols[idx].strip() if idx < len(cols) else ""

            get_avg_ms = parse_duration_ms(cols[4]) if len(cols) > 4 else None
            put_avg_ms = parse_duration_ms(cols[5]) if len(cols) > 5 else None
            tsv_p50_candidates = [
                v for v in (
                    parse_duration_ms(_mcol("mixed_get_p50", 11)),
                    parse_duration_ms(_mcol("mixed_put_p50", 14)),
                ) if v is not None
            ]
            tsv_p99_candidates = [
                v for v in (
                    parse_duration_ms(_mcol("mixed_get_p99", 13)),
                    parse_duration_ms(_mcol("mixed_put_p99", 16)),
                ) if v is not None
            ]
            p50_ms = raw_lat["p50_ms"] if raw_lat["p50_ms"] is not None else (max(tsv_p50_candidates) if tsv_p50_candidates else None)
            p99_ms = raw_lat["p99_ms"] if raw_lat["p99_ms"] is not None else (max(tsv_p99_candidates) if tsv_p99_candidates else None)
            worst_ms = raw_lat["worst_ms"]
            avg_ms = (
                max(v for v in (get_avg_ms, put_avg_ms) if v is not None)
                if (get_avg_ms is not None or put_avg_ms is not None)
                else None
            )
            metrics[(method, size)] = {
                "method": method,
                "size": size,
                "mib_per_s": tp_mib_s,
                "obj_per_s": obj_per_s,
                "avg_ms": avg_ms,
                "mixed_get_avg_ms": get_avg_ms,
                "mixed_put_avg_ms": put_avg_ms,
                "p50_ms": p50_ms,
                "p99_ms": p99_ms,
                "worst_ms": worst_ms,
            }
        else:
            def _col(name: str, fallback_idx: int) -> str:
                idx = col_idx.get(name, fallback_idx)
                return cols[idx].strip() if idx < len(cols) else ""

            avg_ms = parse_duration_ms(_col("req_avg", 4))
            p50_ms = parse_duration_ms(_col("req_p50", 5)) or raw_lat["p50_ms"]
            p99_ms = parse_duration_ms(_col("req_p99", 7)) or raw_lat["p99_ms"]
            p999_col = parse_duration_ms(_col("req_p999", 999))
            ttfb_worst = parse_duration_ms(_col("ttfb_worst", 10))
            worst_ms = p999_col or ttfb_worst or raw_lat["worst_ms"]
            metrics[(method, size)] = {
                "method": method,
                "size": size,
                "mib_per_s": tp_mib_s,
                "obj_per_s": obj_per_s,
                "avg_ms": avg_ms,
                "mixed_get_avg_ms": None,
                "mixed_put_avg_ms": None,
                "p50_ms": p50_ms,
                "p99_ms": p99_ms,
                "worst_ms": worst_ms,
            }

    hygiene_errors: List[str] = []
    rounds_path = result_dir / "rounds.tsv"
    rounds_rows: List[Dict[str, str]] = []
    if rounds_path.is_file():
        with rounds_path.open("r", encoding="utf-8") as stream:
            rounds_rows = list(csv.DictReader(stream, delimiter="\t"))
        for row in rounds_rows:
            r_id = f"{row.get('method', '?')}_{row.get('size', '?')}"
            if row.get("verdict") != "PASS":
                hygiene_errors.append(
                    f"rounds.tsv {r_id}: verdict={row.get('verdict')} reason={row.get('reason')}"
                )
            if row.get("warp_exit") not in ("0", None) or row.get("capture_exit") not in ("0", None):
                hygiene_errors.append(
                    f"rounds.tsv {r_id}: warp_exit={row.get('warp_exit')} capture_exit={row.get('capture_exit')}"
                )
            if str(row.get("error_lines", "0")) != "0":
                hygiene_errors.append(
                    f"rounds.tsv {r_id}: error_lines={row.get('error_lines')}"
                )
            had_err = str(row.get("cleanup_had_errors", "False"))
            cleanup_state = str(row.get("cleanup", "PASS"))
            if had_err == "True" or cleanup_state == "FAIL":
                hygiene_errors.append(
                    f"rounds.tsv {r_id}: cleanup={cleanup_state} cleanup_had_errors={had_err}"
                )
            elif not allow_legacy_receipts and cleanup_state == "unknown":
                hygiene_errors.append(
                    f"rounds.tsv {r_id}: unverified unknown cleanup state"
                )
            for zero_col in (
                "cleanup_error_entries",
                "remaining_objects",
                "cleanup_http_503_attempts",
                "cleanup_request_failures",
            ):
                val_str = str(row.get(zero_col, "0"))
                if val_str not in ("0", "unknown" if allow_legacy_receipts else "0"):
                    hygiene_errors.append(f"rounds.tsv {r_id}: {zero_col}={val_str}")

    for receipt_path in sorted(result_dir.glob("*.s3.json")):
        try:
            doc = json.loads(receipt_path.read_text(encoding="utf-8"))
        except Exception as exc:
            hygiene_errors.append(f"{receipt_path.name}: invalid JSON ({exc})")
            continue
        had_errors = bool(
            doc.get("cleanup_had_errors")
            or doc.get("cleanup_error_code")
            or doc.get("cleanup_in_progress")
            or doc.get("cleanup") != "PASS"
        )
        if doc.get("prepare") != "PASS":
            hygiene_errors.append(f"{receipt_path.name}: prepare={doc.get('prepare')}")
        if had_errors:
            hygiene_errors.append(
                f"{receipt_path.name}: sticky cleanup failure (cleanup={doc.get('cleanup')}, "
                f"cleanup_had_errors={doc.get('cleanup_had_errors')}, "
                f"error_code={doc.get('cleanup_error_code')})"
            )
        for num_field in (
            "cleanup_error_entries",
            "remaining_objects",
            "cleanup_http_503_attempts",
            "cleanup_request_failures",
        ):
            if int(doc.get(num_field, 0) or 0) != 0:
                hygiene_errors.append(
                    f"{receipt_path.name}: {num_field}={doc.get(num_field)}"
                )

    return {
        "dir": str(result_dir),
        "metrics": metrics,
        "rounds_count": len(rounds_rows),
        "hygiene_errors": hygiene_errors,
    }


def _pct_drop(base_val: Optional[float], cand_val: Optional[float]) -> Optional[float]:
    if base_val is None or cand_val is None or base_val <= 0:
        return None
    return ((base_val - cand_val) / base_val) * 100.0


def _pct_increase(base_val: Optional[float], cand_val: Optional[float]) -> Optional[float]:
    if base_val is None or cand_val is None or base_val <= 0:
        return None
    return ((cand_val - base_val) / base_val) * 100.0


def compare_perf_runs(
    baseline_dir: Path,
    candidate_dir: Path,
    max_throughput_drop_pct: float = 10.0,
    max_p99_increase_pct: float = 20.0,
    max_p50_increase_pct: Optional[float] = None,
    max_worst_increase_pct: Optional[float] = None,
    allow_legacy_receipts: bool = False,
) -> Dict[str, Any]:
    """Compare baseline vs candidate warp benchmark directories and evaluate regressions."""
    base = load_perf_directory(baseline_dir, allow_legacy_receipts=True)
    cand = load_perf_directory(candidate_dir, allow_legacy_receipts=allow_legacy_receipts)

    regressions: List[str] = []
    for err in cand["hygiene_errors"]:
        regressions.append(f"candidate_hygiene: {err}")

    if not base["metrics"]:
        regressions.append("baseline summary.tsv contains 0 parsed rounds")
    if not cand["metrics"]:
        regressions.append("candidate summary.tsv contains 0 parsed rounds")

    method_order = {"get": 0, "put": 1, "mixed": 2}
    all_keys = sorted(
        set(base["metrics"].keys()) | set(cand["metrics"].keys()),
        key=lambda k: (method_order.get(k[0], 99), _size_sort_key(k[1])),
    )

    comparisons: List[Dict[str, Any]] = []
    for key in all_keys:
        method, size = key
        b_row = base["metrics"].get(key)
        c_row = cand["metrics"].get(key)
        if b_row is None:
            # Extra round in candidate is recorded as informational PASS
            comparisons.append(
                {
                    "method": method,
                    "size": size,
                    "status": "NEW_IN_CANDIDATE",
                    "passed": True,
                    "reasons": [],
                    "candidate": c_row,
                    "baseline": None,
                }
            )
            continue
        if c_row is None:
            msg = f"{method}/{size}: missing in candidate summary.tsv"
            regressions.append(msg)
            comparisons.append(
                {
                    "method": method,
                    "size": size,
                    "status": "MISSING_IN_CANDIDATE",
                    "passed": False,
                    "reasons": [msg],
                    "baseline": b_row,
                    "candidate": None,
                }
            )
            continue

        objs_drop = _pct_drop(b_row["obj_per_s"], c_row["obj_per_s"])
        mib_drop = _pct_drop(b_row["mib_per_s"], c_row["mib_per_s"])
        p50_inc = _pct_increase(b_row["p50_ms"], c_row["p50_ms"])
        p99_inc = _pct_increase(b_row["p99_ms"], c_row["p99_ms"])
        worst_inc = _pct_increase(b_row["worst_ms"], c_row["worst_ms"])
        avg_inc = _pct_increase(b_row["avg_ms"], c_row["avg_ms"])

        row_reasons: List[str] = []
        if objs_drop is not None and objs_drop > max_throughput_drop_pct:
            row_reasons.append(
                f"obj/s dropped {objs_drop:.2f}% ({b_row['obj_per_s']:.1f} -> {c_row['obj_per_s']:.1f}, max {max_throughput_drop_pct:.1f}%)"
            )
        if mib_drop is not None and mib_drop > max_throughput_drop_pct:
            row_reasons.append(
                f"MiB/s dropped {mib_drop:.2f}% ({b_row['mib_per_s']:.2f} -> {c_row['mib_per_s']:.2f}, max {max_throughput_drop_pct:.1f}%)"
            )
        if p99_inc is not None and p99_inc > max_p99_increase_pct:
            row_reasons.append(
                f"P99 increased {p99_inc:.2f}% ({b_row['p99_ms']:.3f}ms -> {c_row['p99_ms']:.3f}ms, max {max_p99_increase_pct:.1f}%)"
            )
        elif (
            p99_inc is None
            and method == "mixed"
            and avg_inc is not None
            and avg_inc > max_p99_increase_pct
        ):
            row_reasons.append(
                f"mixed avg latency increased {avg_inc:.2f}% ({b_row['avg_ms']:.3f}ms -> {c_row['avg_ms']:.3f}ms, max {max_p99_increase_pct:.1f}%)"
            )
        if (
            max_p50_increase_pct is not None
            and p50_inc is not None
            and p50_inc > max_p50_increase_pct
        ):
            row_reasons.append(
                f"P50 increased {p50_inc:.2f}% (max {max_p50_increase_pct:.1f}%)"
            )
        if (
            max_worst_increase_pct is not None
            and worst_inc is not None
            and worst_inc > max_worst_increase_pct
        ):
            row_reasons.append(
                f"P99.9/Worst increased {worst_inc:.2f}% (max {max_worst_increase_pct:.1f}%)"
            )

        for r in row_reasons:
            regressions.append(f"{method}/{size}: {r}")

        comparisons.append(
            {
                "method": method,
                "size": size,
                "status": "PASS" if not row_reasons else "REGRESSION",
                "passed": len(row_reasons) == 0,
                "reasons": row_reasons,
                "baseline_obj_per_s": round(b_row["obj_per_s"], 3),
                "candidate_obj_per_s": round(c_row["obj_per_s"], 3),
                "obj_per_s_drop_pct": round(objs_drop, 3) if objs_drop is not None else None,
                "baseline_mib_per_s": round(b_row["mib_per_s"], 4),
                "candidate_mib_per_s": round(c_row["mib_per_s"], 4),
                "mib_per_s_drop_pct": round(mib_drop, 3) if mib_drop is not None else None,
                "baseline_p50_ms": round(b_row["p50_ms"], 4) if b_row["p50_ms"] is not None else None,
                "candidate_p50_ms": round(c_row["p50_ms"], 4) if c_row["p50_ms"] is not None else None,
                "p50_increase_pct": round(p50_inc, 3) if p50_inc is not None else None,
                "baseline_p99_ms": round(b_row["p99_ms"], 4) if b_row["p99_ms"] is not None else None,
                "candidate_p99_ms": round(c_row["p99_ms"], 4) if c_row["p99_ms"] is not None else None,
                "p99_increase_pct": round(p99_inc, 3) if p99_inc is not None else None,
                "baseline_worst_ms": round(b_row["worst_ms"], 4) if b_row["worst_ms"] is not None else None,
                "candidate_worst_ms": round(c_row["worst_ms"], 4) if c_row["worst_ms"] is not None else None,
                "worst_increase_pct": round(worst_inc, 3) if worst_inc is not None else None,
            }
        )

    passed = len(regressions) == 0
    return {
        "verdict": "PASS" if passed else "FAIL",
        "overall_passed": passed,
        "generated_at_iso": datetime.datetime.now(UTC).isoformat(),
        "baseline_dir": str(baseline_dir),
        "candidate_dir": str(candidate_dir),
        "thresholds": {
            "max_throughput_drop_pct": max_throughput_drop_pct,
            "max_p99_increase_pct": max_p99_increase_pct,
            "max_p50_increase_pct": max_p50_increase_pct,
            "max_worst_increase_pct": max_worst_increase_pct,
        },
        "candidate_hygiene_errors": cand["hygiene_errors"],
        "regression_count": len(regressions),
        "regressions": regressions,
        "comparisons": comparisons,
    }


def _fmt_num(val: Optional[float], unit: str = "", precision: int = 2) -> str:
    if val is None:
        return "N/A"
    return f"{val:.{precision}f}{unit}"


def _fmt_signed_delta(drop_or_inc: Optional[float], invert_sign: bool = False) -> str:
    if drop_or_inc is None:
        return "N/A"
    # For throughput drop_pct, positive drop means slower (-X% change); invert_sign makes slower negative.
    val = -drop_or_inc if invert_sign else drop_or_inc
    return f"{val:+.2f}%"


def render_perf_gate_markdown(verdict_doc: Dict[str, Any]) -> str:
    """Render Markdown comparison table for `perf-gate-report.md`."""
    th = verdict_doc["thresholds"]
    lines = [
        f"# RustFS Pre-Release `warp` Performance Regression Gate — **{verdict_doc['verdict']}**",
        "",
        f"- **Generated At**: `{verdict_doc['generated_at_iso']}`",
        f"- **Baseline Directory**: `{verdict_doc['baseline_dir']}`",
        f"- **Candidate Directory**: `{verdict_doc['candidate_dir']}`",
        f"- **Thresholds**: throughput drop <= `{th['max_throughput_drop_pct']}%`, "
        f"P99 increase <= `{th['max_p99_increase_pct']}%`, `cleanup_had_errors == False`",
        f"- **Regressions / Hygiene Violations**: `{verdict_doc['regression_count']}`",
        "",
        "## Pairwise `(method, object_size)` Comparison",
        "",
        "| Method | Size | Base obj/s | Cand obj/s | obj/s Δ | Base MiB/s | Cand MiB/s | MiB/s Δ | Base P50 | Cand P50 | Base P99 | Cand P99 | P99 Δ | Base Worst | Cand Worst | Status |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for row in verdict_doc["comparisons"]:
        if row["status"] in ("MISSING_IN_CANDIDATE", "NEW_IN_CANDIDATE"):
            lines.append(
                f"| `{row['method']}` | `{row['size']}` | - | - | - | - | - | - | - | - | - | - | - | - | - | **{row['status']}** |"
            )
            continue
        lines.append(
            f"| `{row['method']}` | `{row['size']}` | "
            f"{_fmt_num(row['baseline_obj_per_s'], '', 1)} | "
            f"{_fmt_num(row['candidate_obj_per_s'], '', 1)} | "
            f"{_fmt_signed_delta(row['obj_per_s_drop_pct'], invert_sign=True)} | "
            f"{_fmt_num(row['baseline_mib_per_s'], '', 2)} | "
            f"{_fmt_num(row['candidate_mib_per_s'], '', 2)} | "
            f"{_fmt_signed_delta(row['mib_per_s_drop_pct'], invert_sign=True)} | "
            f"{_fmt_num(row['baseline_p50_ms'], 'ms', 2)} | "
            f"{_fmt_num(row['candidate_p50_ms'], 'ms', 2)} | "
            f"{_fmt_num(row['baseline_p99_ms'], 'ms', 2)} | "
            f"{_fmt_num(row['candidate_p99_ms'], 'ms', 2)} | "
            f"{_fmt_signed_delta(row['p99_increase_pct'], invert_sign=False)} | "
            f"{_fmt_num(row['baseline_worst_ms'], 'ms', 2)} | "
            f"{_fmt_num(row['candidate_worst_ms'], 'ms', 2)} | "
            f"**{row['status']}** |"
        )

    if verdict_doc["regressions"]:
        lines.extend(["", "## Detected Regressions & Cleanup Violations", ""])
        for reg in verdict_doc["regressions"]:
            lines.append(f"- {reg}")

    lines.append("")
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Compare baseline vs candidate `warp` results for RustFS pre-release gate"
    )
    p.add_argument("--baseline-dir", type=Path, required=True)
    p.add_argument("--candidate-dir", type=Path, required=True)
    p.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Directory for perf-gate-verdict.json and perf-gate-report.md (defaults to --candidate-dir)",
    )
    p.add_argument("--max-throughput-drop-pct", type=float, default=10.0)
    p.add_argument("--max-p99-increase-pct", type=float, default=20.0)
    p.add_argument("--max-p50-increase-pct", type=float, default=None)
    p.add_argument("--max-worst-increase-pct", type=float, default=None)
    p.add_argument(
        "--allow-legacy-receipts",
        action="store_true",
        help="Allow missing .s3.json cleanup receipts on legacy benchmark runs",
    )
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    out_dir = args.output_dir or args.candidate_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    verdict = compare_perf_runs(
        baseline_dir=args.baseline_dir,
        candidate_dir=args.candidate_dir,
        max_throughput_drop_pct=args.max_throughput_drop_pct,
        max_p99_increase_pct=args.max_p99_increase_pct,
        max_p50_increase_pct=args.max_p50_increase_pct,
        max_worst_increase_pct=args.max_worst_increase_pct,
        allow_legacy_receipts=args.allow_legacy_receipts,
    )
    verdict_path = out_dir / "perf-gate-verdict.json"
    report_path = out_dir / "perf-gate-report.md"
    verdict_path.write_text(
        json.dumps(verdict, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    report_path.write_text(render_perf_gate_markdown(verdict), encoding="utf-8")
    return 0 if verdict["overall_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
