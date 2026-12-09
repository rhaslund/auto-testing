#!/usr/bin/env python3
"""Fail-Closed 10-Gate Pre-Release Certification Aggregator for RustFS.

Aggregates evidence verdicts across all 10 RustFS Release Certification Gates
into a single auditable `release-cert-verdict.json` and human-readable
`release-cert-report.md`.

Natively consumes:
  - Unified `schema_version: 1` gate verdict JSON files emitted by
    `rustfs-dst`, `rustfs-jepsen`, `rustfs-s3chaos`,
    `crash_consistency_runner.py`, and `ecosystem_cert_runner.py`;
  - Legacy `soak-verdict.json` from `scripts/release_gate/soak_runner.py`
    (auto-adapted to `gate_6_soak_72h`);
  - Legacy `perf-gate-verdict.json` from `scripts/release_gate/perf_baseline_gate.py`
    (auto-adapted to `gate_9_perf_baseline`).

Enforces fail-closed certification rules:
  - Immutable candidate provenance binding (`source_sha` & `package_sha256` -> `PROVENANCE_MISMATCH`);
  - Evidence freshness bounds (`--max-age-hours`, default 168h -> `STALE_EVIDENCE`);
  - Profile completeness (`rc-full` requires all 10 gates; `nightly` requires gates 1, 2, 4, 8);
  - Dry-run rejection, duplicate gate conflict detection, and zero-tolerance on any non-PASS gate.

Zero third-party dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
import datetime
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

UTC = datetime.timezone.utc
SCHEMA_VERSION = 1
DEFAULT_MAX_AGE_HOURS = 168.0
MAX_FUTURE_SKEW_MINUTES = 15.0

ALL_GATES: Tuple[str, ...] = (
    "gate_1_dst",
    "gate_2_crash_fault",
    "gate_3_jepsen",
    "gate_4_protocol_ecosystem",
    "gate_5_rolling_upgrade",
    "gate_6_soak_72h",
    "gate_7_scale_edge",
    "gate_8_security_worm",
    "gate_9_perf_baseline",
    "gate_10_supply_chain",
)

GATE_METADATA: Dict[str, Dict[str, str]] = {
    "gate_1_dst": {
        "number": "1",
        "title": "Deterministic Simulation Testing (DST & Bug-to-Seed Regressions)",
    },
    "gate_2_crash_fault": {
        "number": "2",
        "title": "Crash Consistency & Media Faults (LazyFS / dm-flakey / dm-dust / dm-delay)",
    },
    "gate_3_jepsen": {
        "number": "3",
        "title": "Jepsen Distributed Linearizability & Partition Certification",
    },
    "gate_4_protocol_ecosystem": {
        "number": "4",
        "title": "S3 Protocol Conformance & Real Ecosystem Compatibility",
    },
    "gate_5_rolling_upgrade": {
        "number": "5",
        "title": "Mixed-Version Rolling Upgrade, Rollback & Legacy Interop",
    },
    "gate_6_soak_72h": {
        "number": "6",
        "title": "72-Hour Endurance Soak, Controlled Chaos & Leak Acceptance",
    },
    "gate_7_scale_edge": {
        "number": "7",
        "title": "Extreme Scale, Boundary Objects & Disk-Full (ENOSPC) Recovery",
    },
    "gate_8_security_worm": {
        "number": "8",
        "title": "Security, WORM Object Lock Compliance & Encryption Red-Team",
    },
    "gate_9_perf_baseline": {
        "number": "9",
        "title": "warp Performance Baseline Non-Regression Gate",
    },
    "gate_10_supply_chain": {
        "number": "10",
        "title": "Observability, Reproducible Artifacts, Vulnerability & SBOM Audit",
    },
}

PROFILES: Dict[str, Tuple[str, ...]] = {
    "rc-full": ALL_GATES,
    "nightly": (
        "gate_1_dst",
        "gate_2_crash_fault",
        "gate_4_protocol_ecosystem",
        "gate_8_security_worm",
    ),
    "weekly": (
        "gate_1_dst",
        "gate_2_crash_fault",
        "gate_3_jepsen",
        "gate_4_protocol_ecosystem",
        "gate_6_soak_72h",
        "gate_8_security_worm",
        "gate_9_perf_baseline",
    ),
    "custom": (),
}

GATE_ALIASES: Dict[str, str] = {
    "gate_1": "gate_1_dst",
    "gate-1": "gate_1_dst",
    "gate-1-dst": "gate_1_dst",
    "dst": "gate_1_dst",
    "rustfs-dst": "gate_1_dst",
    "gate_2": "gate_2_crash_fault",
    "gate-2": "gate_2_crash_fault",
    "gate-2-crash-fault": "gate_2_crash_fault",
    "crash": "gate_2_crash_fault",
    "crash-consistency": "gate_2_crash_fault",
    "crash_fault": "gate_2_crash_fault",
    "gate_3": "gate_3_jepsen",
    "gate-3": "gate_3_jepsen",
    "gate-3-jepsen": "gate_3_jepsen",
    "jepsen": "gate_3_jepsen",
    "rustfs-jepsen": "gate_3_jepsen",
    "gate_4": "gate_4_protocol_ecosystem",
    "gate-4": "gate_4_protocol_ecosystem",
    "gate_4_protocol": "gate_4_protocol_ecosystem",
    "gate-4-protocol": "gate_4_protocol_ecosystem",
    "gate-4-protocol-ecosystem": "gate_4_protocol_ecosystem",
    "protocol": "gate_4_protocol_ecosystem",
    "ecosystem": "gate_4_protocol_ecosystem",
    "s3-ecosystem": "gate_4_protocol_ecosystem",
    "gate_5": "gate_5_rolling_upgrade",
    "gate-5": "gate_5_rolling_upgrade",
    "gate-5-rolling-upgrade": "gate_5_rolling_upgrade",
    "rolling-upgrade": "gate_5_rolling_upgrade",
    "upgrade": "gate_5_rolling_upgrade",
    "gate_6": "gate_6_soak_72h",
    "gate-6": "gate_6_soak_72h",
    "gate-6-soak-72h": "gate_6_soak_72h",
    "soak": "gate_6_soak_72h",
    "soak-72h": "gate_6_soak_72h",
    "gate_7": "gate_7_scale_edge",
    "gate-7": "gate_7_scale_edge",
    "gate-7-scale-edge": "gate_7_scale_edge",
    "scale": "gate_7_scale_edge",
    "scale-edge": "gate_7_scale_edge",
    "gate_8": "gate_8_security_worm",
    "gate-8": "gate_8_security_worm",
    "gate-8-security-worm": "gate_8_security_worm",
    "security": "gate_8_security_worm",
    "worm": "gate_8_security_worm",
    "gate_9": "gate_9_perf_baseline",
    "gate-9": "gate_9_perf_baseline",
    "gate-9-perf-baseline": "gate_9_perf_baseline",
    "perf": "gate_9_perf_baseline",
    "perf-baseline": "gate_9_perf_baseline",
    "gate_10": "gate_10_supply_chain",
    "gate-10": "gate_10_supply_chain",
    "gate-10-supply-chain": "gate_10_supply_chain",
    "supply-chain": "gate_10_supply_chain",
}

IGNORED_DISCOVERY_FILENAMES = frozenset(
    {
        "release-cert-verdict.json",
        "release-gate-summary.json",
        "candidate-manifest.json",
        "deployed-candidate.json",
        "cluster-inventory.json",
        "soak-checkpoint.json",
        "launcher-meta.json",
        "plan.json",
        "preflight.json",
        "run-state.json",
        "crash-consistency-plan.json",
        "ecosystem-cert-plan.json",
    }
)


def canonicalize_gate_id(raw: object) -> Optional[str]:
    """Normalize a gate identifier or alias into one of ALL_GATES."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().lower()
    if cleaned in ALL_GATES:
        return cleaned
    normalized = cleaned.replace("-", "_")
    if normalized in ALL_GATES:
        return normalized
    return GATE_ALIASES.get(cleaned) or GATE_ALIASES.get(normalized)


def parse_iso_utc(raw: object) -> Optional[datetime.datetime]:
    """Parse an ISO-8601 timestamp string into timezone-aware UTC datetime."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def load_candidate_manifest(path: Path) -> Dict[str, str]:
    """Load and validate an immutable candidate manifest JSON."""
    if not path.is_file():
        raise FileNotFoundError(f"candidate manifest not found: {path}")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid candidate manifest JSON at {path}: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"candidate manifest must be a JSON object: {path}")

    source_sha = str(doc.get("source_sha") or "").strip().lower()
    package_sha256 = str(doc.get("package_sha256") or "").strip().lower()
    version = str(doc.get("version") or "").strip()

    if not re.fullmatch(r"[0-9a-f]{7,64}", source_sha):
        raise ValueError(f"candidate manifest missing valid hex source_sha: {path}")
    if not re.fullmatch(r"[0-9a-f]{64}", package_sha256):
        raise ValueError(f"candidate manifest missing valid 64-hex package_sha256: {path}")

    manifest: Dict[str, str] = {
        "source_sha": source_sha,
        "package_sha256": package_sha256,
    }
    if version:
        manifest["version"] = version
    if isinstance(doc.get("binary_sha256"), str) and doc["binary_sha256"].strip():
        manifest["binary_sha256"] = doc["binary_sha256"].strip().lower()
    if isinstance(doc.get("package_url"), str) and doc["package_url"].strip():
        manifest["package_url"] = doc["package_url"].strip()
    return manifest


def _extract_provenance(doc: Dict[str, Any], source_path: Optional[Path] = None) -> Dict[str, Optional[str]]:
    """Extract recorded candidate provenance from verdict JSON or sibling candidate file."""
    cand = doc.get("candidate") if isinstance(doc.get("candidate"), dict) else {}
    version = cand.get("version") or doc.get("version") or doc.get("candidate_version")
    source_sha = cand.get("source_sha") or doc.get("source_sha") or doc.get("git_sha")
    package_sha256 = cand.get("package_sha256") or doc.get("package_sha256")

    if (not source_sha or not package_sha256) and source_path is not None:
        for sidecar_name in ("deployed-candidate.json", "candidate-manifest.json"):
            sidecar = source_path.parent / sidecar_name
            if sidecar.is_file() and sidecar.resolve() != source_path.resolve():
                try:
                    side_doc = json.loads(sidecar.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if isinstance(side_doc, dict):
                    if not version and side_doc.get("version"):
                        version = side_doc.get("version")
                    if not source_sha and side_doc.get("source_sha"):
                        source_sha = side_doc.get("source_sha")
                    if not package_sha256 and side_doc.get("package_sha256"):
                        package_sha256 = side_doc.get("package_sha256")

    return {
        "version": str(version).strip() if isinstance(version, str) and version.strip() else None,
        "source_sha": str(source_sha).strip().lower() if isinstance(source_sha, str) and source_sha.strip() else None,
        "package_sha256": (
            str(package_sha256).strip().lower() if isinstance(package_sha256, str) and package_sha256.strip() else None
        ),
    }


def _extract_timestamp_raw(doc: Dict[str, Any]) -> Optional[str]:
    for key in ("generated_at_utc", "generated_at_iso", "generated_at", "timestamp", "completed_at"):
        val = doc.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _is_soak_verdict(doc: Dict[str, Any], path: Optional[Path]) -> bool:
    if path is not None and path.name == "soak-verdict.json":
        return True
    gates = doc.get("gates")
    return (
        isinstance(gates, dict)
        and "data_integrity" in gates
        and "rss_memory_stability" in gates
        and "verdict" in doc
    )


def _parse_non_negative_int(raw: object, *, default: int) -> Tuple[Optional[int], Optional[str]]:
    """Safely parse a non-negative integer field without accepting booleans or garbage."""
    if raw is None:
        return default, None
    if isinstance(raw, bool):
        return None, f"invalid boolean value {raw!r}"
    if isinstance(raw, int):
        if raw < 0:
            return None, f"negative integer value {raw}"
        return raw, None
    if isinstance(raw, str):
        stripped = raw.strip()
        if stripped.isdigit():
            return int(stripped), None
        return None, f"non-numeric string value {raw!r}"
    return None, f"unsupported type {type(raw).__name__} ({raw!r})"


def _is_perf_verdict(doc: Dict[str, Any], path: Optional[Path]) -> bool:
    if path is not None and path.name == "perf-gate-verdict.json":
        return True
    return (
        isinstance(doc.get("comparisons"), list)
        and isinstance(doc.get("regressions"), list)
        and "baseline_dir" in doc
        and "candidate_dir" in doc
    )


def adapt_verdict_document(
    doc: Dict[str, Any],
    *,
    source_path: Optional[Path] = None,
    explicit_gate_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Normalize a unified schema_version=1, soak-verdict, or perf-gate-verdict JSON."""
    if not isinstance(doc, dict):
        return None

    # 1. Auto-adapt legacy soak-verdict.json -> gate_6_soak_72h
    if _is_soak_verdict(doc, source_path) and doc.get("schema_version") != 1:
        gate_id = canonicalize_gate_id(explicit_gate_id) if explicit_gate_id else "gate_6_soak_72h"
        inner_gates = doc.get("gates") if isinstance(doc.get("gates"), dict) else {}
        failed_subgates = [
            f"{name}: {info.get('detail', 'failed')}"
            for name, info in inner_gates.items()
            if not (isinstance(info, dict) and info.get("passed") is True)
        ]
        verdict_upper = str(doc.get("verdict") or "").strip().upper()
        overall_ok = (
            verdict_upper == "PASS"
            and doc.get("overall_passed") is True
            and len(inner_gates) > 0
            and not failed_subgates
        )
        return {
            "gate_id": gate_id,
            "adapter": "soak-verdict",
            "suite": "soak-72h",
            "raw_status": "PASS" if overall_ok else "FAIL",
            "dry_run": False,
            "generated_at_raw": _extract_timestamp_raw(doc),
            "provenance": _extract_provenance(doc, source_path),
            "source_path": str(source_path) if source_path else None,
            "detail": (
                f"soak 7/7 sub-gates passed (ops={doc.get('total_operations', 0)}, "
                f"elapsed={doc.get('elapsed_hours', 0)}h)"
                if overall_ok
                else f"soak failed sub-gates: {'; '.join(failed_subgates) or verdict_upper}"
            ),
            "failure_reasons": [] if overall_ok else (failed_subgates or [f"soak verdict={verdict_upper}"]),
        }

    # 2. Auto-adapt legacy perf-gate-verdict.json -> gate_9_perf_baseline
    if _is_perf_verdict(doc, source_path) and doc.get("schema_version") != 1:
        gate_id = canonicalize_gate_id(explicit_gate_id) if explicit_gate_id else "gate_9_perf_baseline"
        regressions = doc.get("regressions") if isinstance(doc.get("regressions"), list) else []
        reg_count, reg_err = _parse_non_negative_int(doc.get("regression_count"), default=len(regressions))
        verdict_upper = str(doc.get("verdict") or "").strip().upper()
        if reg_err is not None:
            return {
                "gate_id": gate_id,
                "adapter": "perf-baseline-gate",
                "suite": "warp-perf-baseline",
                "raw_status": "FAIL",
                "dry_run": False,
                "generated_at_raw": _extract_timestamp_raw(doc),
                "provenance": _extract_provenance(doc, source_path),
                "source_path": str(source_path) if source_path else None,
                "detail": f"malformed perf verdict regression_count: {reg_err}",
                "failure_reasons": [f"MALFORMED_PERF_VERDICT: invalid regression_count ({reg_err})"],
            }
        assert reg_count is not None
        overall_ok = verdict_upper == "PASS" and doc.get("overall_passed") is True and reg_count == 0 and not regressions
        return {
            "gate_id": gate_id,
            "adapter": "perf-baseline-gate",
            "suite": "warp-perf-baseline",
            "raw_status": "PASS" if overall_ok else "FAIL",
            "dry_run": False,
            "generated_at_raw": _extract_timestamp_raw(doc),
            "provenance": _extract_provenance(doc, source_path),
            "source_path": str(source_path) if source_path else None,
            "detail": (
                f"warp perf gate passed ({len(doc.get('comparisons', []))} pairwise comparison(s), 0 regressions)"
                if overall_ok
                else f"warp perf gate failed ({reg_count} regression(s))"
            ),
            "failure_reasons": [] if overall_ok else [str(r) for r in regressions] or [f"perf verdict={verdict_upper}"],
        }

    # 3. Unified schema_version: 1 verdict JSON (rustfs-dst, rustfs-jepsen, rustfs-s3chaos, new runners)
    raw_gate = explicit_gate_id or doc.get("gate_id") or doc.get("gate")
    gate_id = canonicalize_gate_id(raw_gate)
    if gate_id is None:
        return None

    schema_ver = doc.get("schema_version")
    if schema_ver is not None and schema_ver != 1:
        return {
            "gate_id": gate_id,
            "adapter": "schema-v1",
            "suite": str(doc.get("suite") or gate_id),
            "raw_status": "FAIL",
            "dry_run": bool(doc.get("dry_run", False)),
            "generated_at_raw": _extract_timestamp_raw(doc),
            "provenance": _extract_provenance(doc, source_path),
            "source_path": str(source_path) if source_path else None,
            "detail": f"unsupported verdict schema_version={schema_ver!r} (expected 1)",
            "failure_reasons": [f"UNSUPPORTED_SCHEMA_VERSION:{schema_ver}"],
        }

    raw_status_field = doc.get("status")
    if raw_status_field is None:
        raw_status_field = doc.get("verdict")
    status_str = str(raw_status_field or "").strip().upper()
    if status_str == "PASSED":
        status_str = "PASS"
    elif status_str == "FAILED":
        status_str = "FAIL"
    elif not status_str and isinstance(doc.get("overall_passed"), bool):
        status_str = "PASS" if doc["overall_passed"] else "FAIL"
    elif not status_str:
        status_str = "UNKNOWN"

    # Fail-closed contradiction check between status and overall_passed
    if status_str == "PASS" and doc.get("overall_passed") is False:
        status_str = "FAIL"

    is_dry_run = bool(doc.get("dry_run", False)) or status_str == "DRY_RUN" or str(doc.get("mode", "")).lower() == "dry-run"
    raw_failures = doc.get("failure_reasons")
    failure_list = [str(item) for item in raw_failures] if isinstance(raw_failures, list) else []

    summary = doc.get("summary") if isinstance(doc.get("summary"), dict) else {}
    if summary:
        detail = (
            f"suite={doc.get('suite', gate_id)} "
            f"(passed={summary.get('passed', 0)}/{summary.get('total', 0)}, "
            f"failed={summary.get('failed', 0)})"
        )
    else:
        detail = str(doc.get("detail") or f"suite={doc.get('suite', gate_id)} status={status_str}")

    return {
        "gate_id": gate_id,
        "adapter": "schema-v1",
        "suite": str(doc.get("suite") or gate_id),
        "raw_status": status_str,
        "dry_run": is_dry_run,
        "generated_at_raw": _extract_timestamp_raw(doc),
        "provenance": _extract_provenance(doc, source_path),
        "source_path": str(source_path) if source_path else None,
        "detail": detail,
        "failure_reasons": failure_list,
    }


def discover_verdict_files(evidence_dirs: Sequence[Path]) -> List[Path]:
    """Recursively locate candidate JSON verdict files under evidence directories."""
    found: List[Path] = []
    seen: set[Path] = set()
    for root in evidence_dirs:
        if not root.exists():
            raise FileNotFoundError(f"evidence directory not found: {root}")
        for path in sorted(root.rglob("*.json")):
            if not path.is_file():
                continue
            if path.name in IGNORED_DISCOVERY_FILENAMES or path.name.endswith(".s3.json"):
                continue
            resolved = path.resolve()
            if resolved not in seen:
                seen.add(resolved)
                found.append(path)
    return found


def resolve_required_gates(profile: str, extra_gates: Sequence[str] = ()) -> List[str]:
    """Compute ordered required gates from profile and optional --require-gate overrides."""
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}; expected one of: {', '.join(PROFILES)}")
    required: List[str] = list(PROFILES[profile])
    for raw in extra_gates:
        for token in raw.split(","):
            item = token.strip()
            if not item:
                continue
            canonical = canonicalize_gate_id(item)
            if canonical is None:
                raise ValueError(f"unknown gate identifier: {item!r}")
            if canonical not in required:
                required.append(canonical)
    if not required:
        raise ValueError("at least one required gate must be selected (use --profile or --require-gate)")
    order = {gid: idx for idx, gid in enumerate(ALL_GATES)}
    return sorted(required, key=lambda gid: order[gid])


def evaluate_certification(
    *,
    profile: str = "rc-full",
    required_gates_override: Sequence[str] = (),
    candidate_manifest: Optional[Dict[str, str]] = None,
    evidence_dirs: Sequence[Path] = (),
    verdict_files: Sequence[Path] = (),
    explicit_gate_files: Optional[Dict[str, Path]] = None,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    require_provenance: bool = False,
    now_utc: Optional[datetime.datetime] = None,
) -> Dict[str, Any]:
    """Aggregate and validate all release certification gates in fail-closed mode."""
    if max_age_hours <= 0:
        raise ValueError("max_age_hours must be > 0")
    ref_now = now_utc or datetime.datetime.now(UTC)
    required_gates = resolve_required_gates(profile, required_gates_override)
    required_set = set(required_gates)

    collected: Dict[str, List[Dict[str, Any]]] = {}
    parse_errors: List[str] = []

    def _append_unique(adapted: Dict[str, Any], path: Path) -> None:
        resolved = path.resolve()
        existing = collected.get(adapted["gate_id"], [])
        if any(
            item.get("source_path") and Path(item["source_path"]).resolve() == resolved
            for item in existing
        ):
            return
        collected.setdefault(adapted["gate_id"], []).append(adapted)

    def _ingest(path: Path, explicit_gate: Optional[str] = None, *, must_be_verdict: bool = False) -> None:
        if not path.is_file():
            parse_errors.append(f"MISSING_VERDICT_FILE: {path}")
            return
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            parse_errors.append(f"INVALID_JSON({path}): {exc}")
            return
        adapted = adapt_verdict_document(doc, source_path=path, explicit_gate_id=explicit_gate)
        if adapted is None:
            if must_be_verdict:
                parse_errors.append(f"UNRECOGNIZED_VERDICT({path}): missing gate_id or recognized schema")
            return
        _append_unique(adapted, path)

    # Explicit --gate-file bindings take priority for their gate_id.
    explicit_bound_gates: set[str] = set()
    if explicit_gate_files:
        for raw_gid, path in explicit_gate_files.items():
            gid = canonicalize_gate_id(raw_gid)
            if gid is None:
                raise ValueError(f"unknown gate identifier in --gate-file: {raw_gid!r}")
            explicit_bound_gates.add(gid)
            _ingest(path, explicit_gate=gid, must_be_verdict=True)

    for path in verdict_files:
        _ingest(path, must_be_verdict=True)

    for path in discover_verdict_files(evidence_dirs):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            parse_errors.append(f"CORRUPT_JSON({path}): {exc}")
            continue
        adapted = adapt_verdict_document(doc, source_path=path)
        if adapted is None:
            continue
        if adapted["gate_id"] in explicit_bound_gates:
            continue
        _append_unique(adapted, path)

    gate_results: Dict[str, Dict[str, Any]] = {}
    global_failures: List[str] = list(parse_errors)

    for gid in ALL_GATES:
        is_required = gid in required_set
        meta = GATE_METADATA[gid]
        entries = collected.get(gid, [])

        if not entries:
            status = "MISSING" if is_required else "NOT_REQUIRED"
            reasons = [f"MISSING_EVIDENCE:{gid}"] if is_required else []
            if is_required:
                global_failures.append(f"{gid}: MISSING_EVIDENCE (required by profile {profile})")
            gate_results[gid] = {
                "gate_id": gid,
                "number": meta["number"],
                "title": meta["title"],
                "required": is_required,
                "status": status,
                "passed": not is_required,
                "adapter": None,
                "source_path": None,
                "generated_at_utc": None,
                "age_hours": None,
                "provenance_status": "NONE",
                "recorded_candidate": None,
                "detail": "no evidence verdict supplied",
                "failure_reasons": reasons,
            }
            continue

        if len(entries) > 1:
            sources = [str(item.get("source_path")) for item in entries]
            reason = f"DUPLICATE_GATE_EVIDENCE:{gid} ({', '.join(sources)})"
            global_failures.append(f"{gid}: {reason}")
            gate_results[gid] = {
                "gate_id": gid,
                "number": meta["number"],
                "title": meta["title"],
                "required": is_required,
                "status": "FAIL",
                "passed": False,
                "adapter": "conflict",
                "source_path": ", ".join(sources),
                "generated_at_utc": None,
                "age_hours": None,
                "provenance_status": "CONFLICT",
                "recorded_candidate": None,
                "detail": f"conflicting duplicate verdicts ({len(entries)} files)",
                "failure_reasons": [reason],
            }
            continue

        entry = entries[0]
        reasons: List[str] = []

        # 1. Dry-run rejection
        if entry["dry_run"]:
            reasons.append("DRY_RUN_NOT_CERTIFIED: dry-run output cannot certify a release gate")

        # 2. Inner verdict status check
        if entry["raw_status"] != "PASS":
            reasons.append(f"GATE_STATUS_{entry['raw_status']}: {entry['detail']}")
            for inner_reason in entry["failure_reasons"]:
                if inner_reason not in reasons:
                    reasons.append(inner_reason)

        # 3. Freshness check
        ts_dt = parse_iso_utc(entry["generated_at_raw"])
        age_hours: Optional[float] = None
        if ts_dt is None:
            reasons.append(f"INVALID_TIMESTAMP: missing or unparseable timestamp ({entry['generated_at_raw']!r})")
        else:
            delta_hours = (ref_now - ts_dt).total_seconds() / 3600.0
            age_hours = round(delta_hours, 4)
            if delta_hours < -(MAX_FUTURE_SKEW_MINUTES / 60.0):
                reasons.append(
                    f"FUTURE_TIMESTAMP: verdict timestamp {ts_dt.isoformat()} is {abs(delta_hours):.2f}h ahead of clock"
                )
            elif delta_hours > max_age_hours:
                reasons.append(
                    f"STALE_EVIDENCE: evidence age {delta_hours:.2f}h exceeds max_age_hours={max_age_hours:.2f}h"
                )

        # 4. Candidate provenance binding
        prov = entry["provenance"]
        prov_status = "UNPINNED"
        if candidate_manifest is not None:
            mismatches: List[str] = []
            has_any_recorded = False

            rec_sha = prov.get("source_sha")
            if rec_sha is not None:
                has_any_recorded = True
                if rec_sha != candidate_manifest["source_sha"]:
                    mismatches.append(
                        f"source_sha mismatch (verdict={rec_sha} != manifest={candidate_manifest['source_sha']})"
                    )

            rec_pkg = prov.get("package_sha256")
            if rec_pkg is not None:
                has_any_recorded = True
                if rec_pkg != candidate_manifest["package_sha256"]:
                    mismatches.append(
                        f"package_sha256 mismatch (verdict={rec_pkg} != manifest={candidate_manifest['package_sha256']})"
                    )

            rec_ver = prov.get("version")
            exp_ver = candidate_manifest.get("version")
            if rec_ver is not None and exp_ver is not None and rec_ver != exp_ver:
                mismatches.append(f"version mismatch (verdict={rec_ver} != manifest={exp_ver})")

            if mismatches:
                prov_status = "MISMATCH"
                reasons.append("PROVENANCE_MISMATCH: " + "; ".join(mismatches))
            elif rec_sha is not None and rec_pkg is not None:
                prov_status = "VERIFIED"
            elif has_any_recorded:
                prov_status = "PARTIAL"
                if require_provenance:
                    reasons.append("PROVENANCE_MISSING: verdict omitted source_sha or package_sha256")
            else:
                prov_status = "UNATTESTED"
                if require_provenance:
                    reasons.append("PROVENANCE_MISSING: verdict recorded neither source_sha nor package_sha256")

        gate_passed = len(reasons) == 0
        final_status = "PASS" if gate_passed else "FAIL"
        if not gate_passed:
            for r in reasons:
                global_failures.append(f"{gid}: {r}")

        gate_results[gid] = {
            "gate_id": gid,
            "number": meta["number"],
            "title": meta["title"],
            "required": is_required,
            "status": final_status,
            "passed": gate_passed,
            "adapter": entry["adapter"],
            "suite": entry["suite"],
            "source_path": entry["source_path"],
            "generated_at_utc": ts_dt.isoformat() if ts_dt else entry["generated_at_raw"],
            "age_hours": age_hours,
            "provenance_status": prov_status,
            "recorded_candidate": prov,
            "detail": entry["detail"],
            "failure_reasons": reasons,
        }

    overall_passed = len(global_failures) == 0 and all(
        gate_results[gid]["status"] == "PASS" for gid in required_gates
    )
    required_passed = sum(1 for gid in required_gates if gate_results[gid]["status"] == "PASS")
    required_failed = sum(1 for gid in required_gates if gate_results[gid]["status"] == "FAIL")
    required_missing = sum(1 for gid in required_gates if gate_results[gid]["status"] == "MISSING")

    return {
        "schema_version": SCHEMA_VERSION,
        "status": "PASS" if overall_passed else "FAIL",
        "verdict": "PASS" if overall_passed else "FAIL",
        "overall_passed": overall_passed,
        "generated_at_utc": ref_now.isoformat(),
        "profile": profile,
        "max_age_hours": max_age_hours,
        "require_provenance": require_provenance,
        "candidate": candidate_manifest,
        "required_gates": required_gates,
        "summary": {
            "total_gates": len(ALL_GATES),
            "required_total": len(required_gates),
            "required_passed": required_passed,
            "required_failed": required_failed,
            "required_missing": required_missing,
            "failure_count": len(global_failures),
        },
        "gates": gate_results,
        "failure_reasons": global_failures,
    }


def render_certification_markdown(verdict: Dict[str, Any]) -> str:
    """Render human-readable Markdown release certification sign-off report."""
    summary = verdict["summary"]
    cand = verdict.get("candidate") or {}
    lines = [
        f"# RustFS Pre-Release 10-Gate Certification Report — **{verdict['status']}**",
        "",
        f"- **Generated At (UTC)**: `{verdict['generated_at_utc']}`",
        f"- **Certification Profile**: `{verdict['profile']}` ({summary['required_passed']}/{summary['required_total']} required gates passed)",
        f"- **Evidence Freshness Limit**: `{verdict['max_age_hours']} hours`",
        f"- **Candidate Version**: `{cand.get('version', 'UNSPECIFIED')}`",
        f"- **Candidate `source_sha`**: `{cand.get('source_sha', 'UNPINNED')}`",
        f"- **Candidate `package_sha256`**: `{cand.get('package_sha256', 'UNPINNED')}`",
        "",
        "## Release Gate Matrix",
        "",
        "| # | Gate ID | Gate Name | Required | Status | Provenance | Age (h) | Detail |",
        "|---:|---|---|---|---|---|---:|---|",
    ]
    for gid in ALL_GATES:
        g = verdict["gates"][gid]
        req_label = "YES" if g["required"] else "no"
        age_label = f"{g['age_hours']:.2f}" if isinstance(g.get("age_hours"), (int, float)) else "-"
        detail = str(g.get("detail") or "").replace("|", "\\|")
        lines.append(
            f"| {g['number']} | `{gid}` | {g['title']} | {req_label} | "
            f"**{g['status']}** | `{g['provenance_status']}` | {age_label} | {detail} |"
        )

    if verdict["failure_reasons"]:
        lines.extend(["", "## Blocking Failure Reasons", ""])
        for reason in verdict["failure_reasons"]:
            lines.append(f"- {reason}")
    else:
        lines.extend(
            [
                "",
                "## Sign-Off Decision",
                "",
                "All required release certification gates passed provenance, freshness, and completeness checks.",
            ]
        )

    lines.append("")
    return "\n".join(lines)


def _parse_gate_file_bindings(raw_items: Sequence[str]) -> Dict[str, Path]:
    bindings: Dict[str, Path] = {}
    for item in raw_items:
        if "=" not in item:
            raise ValueError(f"--gate-file must use <gate_id>=<path> syntax; got {item!r}")
        raw_gid, raw_path = item.split("=", 1)
        gid = canonicalize_gate_id(raw_gid)
        if gid is None:
            raise ValueError(f"unknown gate identifier in --gate-file: {raw_gid!r}")
        bindings[gid] = Path(raw_path).expanduser().resolve()
    return bindings


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="RustFS Fail-Closed 10-Gate Pre-Release Certification Aggregator"
    )
    p.add_argument(
        "--candidate-manifest",
        type=Path,
        default=None,
        help="Path to candidate manifest JSON containing version, source_sha, and package_sha256",
    )
    p.add_argument(
        "--evidence-dir",
        type=Path,
        action="append",
        default=[],
        help="Directory to scan recursively for gate verdict JSON files (repeatable)",
    )
    p.add_argument(
        "--verdict",
        type=Path,
        action="append",
        default=[],
        help="Explicit gate verdict JSON file path (repeatable)",
    )
    p.add_argument(
        "--gate-file",
        action="append",
        default=[],
        help="Explicit gate binding in <gate_id>=<path> format (repeatable)",
    )
    p.add_argument(
        "--profile",
        choices=tuple(PROFILES.keys()),
        default="rc-full",
        help="Gate completeness profile (default: rc-full)",
    )
    p.add_argument(
        "--require-gate",
        action="append",
        default=[],
        help="Additional required gate ID(s), repeatable or comma-separated",
    )
    p.add_argument(
        "--max-age-hours",
        type=float,
        default=DEFAULT_MAX_AGE_HOURS,
        help="Maximum allowed evidence age in hours (default: 168)",
    )
    p.add_argument(
        "--require-provenance",
        action="store_true",
        help="Fail if any required gate omits recorded source_sha or package_sha256",
    )
    p.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="Directory where release-cert-verdict.json and release-cert-report.md are written",
    )
    p.add_argument(
        "--now",
        default=None,
        help="Optional ISO-8601 UTC reference clock override for deterministic verification",
    )
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        manifest = load_candidate_manifest(args.candidate_manifest) if args.candidate_manifest else None
        gate_files = _parse_gate_file_bindings(args.gate_file)
        ref_now = parse_iso_utc(args.now) if args.now else None
        if args.now and ref_now is None:
            raise ValueError(f"invalid --now UTC timestamp: {args.now!r}")
        verdict = evaluate_certification(
            profile=args.profile,
            required_gates_override=args.require_gate,
            candidate_manifest=manifest,
            evidence_dirs=args.evidence_dir,
            verdict_files=args.verdict,
            explicit_gate_files=gate_files,
            max_age_hours=args.max_age_hours,
            require_provenance=args.require_provenance,
            now_utc=ref_now,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"cert_gate: {exc}", file=sys.stderr)
        return 2

    args.output_dir.mkdir(parents=True, exist_ok=True)
    verdict_path = args.output_dir / "release-cert-verdict.json"
    report_path = args.output_dir / "release-cert-report.md"
    verdict_path.write_text(json.dumps(verdict, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    report_path.write_text(render_certification_markdown(verdict), encoding="utf-8")
    return 0 if verdict["overall_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
