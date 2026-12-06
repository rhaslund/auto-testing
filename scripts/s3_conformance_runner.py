#!/usr/bin/env python3
"""Semantic-filtered AWS S3 conformance runner for RustFS (Ceph s3-tests + MinIO mint).

Executes or plans standard S3 RFC conformance suites while filtering out vendor-specific
Ceph RGW (multi-tenancy, RGW admin, Keystone, Swift, RGW KMS) and MinIO/KES extensions,
enforcing zero baseline regressions, and redacting credentials across all output artifacts.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Iterator, Sequence
from urllib.parse import urlparse
import xml.etree.ElementTree as ET


CATEGORY_PASS = "PASS"
CATEGORY_FAIL = "FAIL"
CATEGORY_EXCLUDED = "EXCLUDED_VENDOR_SEMANTICS"
CATEGORY_KNOWN_UNSUPPORTED = "KNOWN_UNSUPPORTED"
CATEGORY_REGRESSION = "REGRESSION"

ALL_CATEGORIES = (
    CATEGORY_PASS,
    CATEGORY_FAIL,
    CATEGORY_EXCLUDED,
    CATEGORY_KNOWN_UNSUPPORTED,
    CATEGORY_REGRESSION,
)

SUITE_CEPH = "ceph-s3-tests"
SUITE_MINT = "minio-mint"
CEPH_PACKAGES = ("s3tests", "s3tests_boto3")
MINT_SDK_V2 = {"aws-sdk-go": "aws-sdk-go-v2", "aws-sdk-java": "aws-sdk-java-v2"}

DEFAULT_PROFILE_PATH = (
    Path(__file__).resolve().parent.parent / "configs" / "s3-conformance-rustfs-profile.json"
)

_SENSITIVE_KV_RE = re.compile(
    r"(?i)(\b(?:aws_secret_access_key|secret_key|secretkey|aws_access_key_id|access_key|accesskey|"
    r"session_token|password|x-amz-signature|x-amz-security-token)\b\s*(?:=|:)\s*)([^\s\"',;&]+)"
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)(authorization\s*:\s*AWS4-HMAC-SHA256\s+[^\r\n]+)"
)
_URL_USERINFO_RE = re.compile(r"(https?://)([^@\s]+:[^@\s]+)@")
_VENDOR_SKIP_HINT_RE = re.compile(
    r"(?i)\b(ceph|radosgw|rgw|rgw_admin|keystone|swift|tenant|kes|x-minio-|madmin|sts-ldap|iam-minio)\b"
)


class ConformanceConfigError(ValueError):
    """Raised when conformance profile, baseline, or input artifacts are invalid."""


@dataclass(frozen=True)
class RawCaseResult:
    """Normalized raw test outcome parsed from pytest JUnit XML or MinIO Mint JSONL."""

    suite: str
    case_id: str
    raw_status: str  # "pass" | "fail" | "error" | "skip"
    target: str = ""
    markers: tuple[str, ...] = ()
    duration_ms: float = 0.0
    message: str = ""


@dataclass(frozen=True)
class ClassifiedCaseResult:
    """Classified conformance case outcome after applying RustFS semantic profile and baseline."""

    suite: str
    case_id: str
    category: str
    raw_status: str
    target: str = ""
    duration_ms: float = 0.0
    reason: str = ""
    message: str = ""


@dataclass
class LoadedProfile:
    """Validated RustFS S3 conformance profile + merged baseline tracking rules."""

    profile_id: str
    schema_version: str
    description: str
    pytest_marker_expression: str
    selected_rfc_capabilities: list[str]
    selected_modules: list[str]
    ceph_include_patterns: list[re.Pattern[str]]
    ceph_exclude_markers: set[str]
    ceph_exclude_patterns: list[re.Pattern[str]]
    mint_allowed_targets: list[str]
    mint_excluded_targets: list[str]
    mint_exclude_patterns: list[re.Pattern[str]]
    zero_regression_policy: bool
    passing_baseline_cases: set[str]
    known_unsupported: list[dict[str, Any]] = field(default_factory=list)


def redact_secrets(text: str, secrets: Sequence[str] = ()) -> str:
    """Scrub explicit credential values and common S3/HTTP secret patterns from text."""
    if not text:
        return text
    redacted = text
    candidates = sorted(
        {s for s in secrets if isinstance(s, str) and len(s) >= 3},
        key=len,
        reverse=True,
    )
    for token in candidates:
        redacted = redacted.replace(token, "<REDACTED>")
    redacted = _URL_USERINFO_RE.sub(r"\1<REDACTED>@", redacted)
    redacted = _AUTH_HEADER_RE.sub("Authorization: <REDACTED>", redacted)
    redacted = _SENSITIVE_KV_RE.sub(r"\1<REDACTED>", redacted)
    return redacted


def redact_structure(value: Any, secrets: Sequence[str] = ()) -> Any:
    """Recursively scrub secrets from JSON-serializable structures."""
    if isinstance(value, str):
        return redact_secrets(value, secrets)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if re.search(r"(?i)(secret|password|signature|session_token)", key_str) and isinstance(v, str) and v:
                out[key_str] = "<REDACTED>"
            elif re.search(r"(?i)(access[_-]?key)", key_str) and isinstance(v, str) and v:
                out[key_str] = "<REDACTED>"
            else:
                out[key_str] = redact_structure(v, secrets)
        return out
    if isinstance(value, (list, tuple)):
        return [redact_structure(item, secrets) for item in value]
    return value


def _compile_patterns(patterns: Sequence[str], field_name: str) -> list[re.Pattern[str]]:
    compiled: list[re.Pattern[str]] = []
    for raw in patterns:
        if not isinstance(raw, str) or not raw.strip():
            raise ConformanceConfigError(f"{field_name} entries must be non-empty strings")
        try:
            compiled.append(re.compile(raw))
        except re.error as exc:
            raise ConformanceConfigError(f"invalid regex in {field_name} ({raw!r}): {exc}") from exc
    return compiled


def load_profile(profile_path: Path, baseline_path: Path | None = None) -> LoadedProfile:
    """Load and validate RustFS conformance profile JSON and optional external baseline JSON."""
    if not profile_path.is_file():
        raise ConformanceConfigError(f"profile file not found: {profile_path}")
    try:
        raw = json.loads(profile_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConformanceConfigError(f"invalid JSON in profile {profile_path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConformanceConfigError("profile root must be a JSON object")

    ceph = raw.get(SUITE_CEPH) or raw.get("ceph_s3_tests")
    mint = raw.get(SUITE_MINT) or raw.get("minio_mint")
    baseline = raw.get("baseline") or {}
    if not isinstance(ceph, dict) or not isinstance(mint, dict) or not isinstance(baseline, dict):
        raise ConformanceConfigError("profile must define 'ceph-s3-tests', 'minio-mint', and 'baseline' objects")

    passing_cases = set(baseline.get("passing_baseline_cases") or [])
    known_unsupported: list[dict[str, Any]] = list(baseline.get("known_unsupported") or [])

    if baseline_path is not None:
        if not baseline_path.is_file():
            raise ConformanceConfigError(f"baseline file not found: {baseline_path}")
        try:
            ext = json.loads(baseline_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ConformanceConfigError(f"invalid JSON in baseline {baseline_path}: {exc}") from exc
        if not isinstance(ext, dict):
            raise ConformanceConfigError("baseline root must be a JSON object")
        extra_passing = ext.get("passing_baseline_cases") or ext.get("passing_cases") or []
        if not isinstance(extra_passing, list):
            raise ConformanceConfigError("baseline passing_baseline_cases must be a list")
        passing_cases.update(str(item) for item in extra_passing if str(item).strip())
        extra_known = ext.get("known_unsupported") or []
        if not isinstance(extra_known, list):
            raise ConformanceConfigError("baseline known_unsupported must be a list")
        known_unsupported.extend(extra_known)

    normalized_known: list[dict[str, Any]] = []
    for idx, entry in enumerate(known_unsupported):
        if not isinstance(entry, dict):
            raise ConformanceConfigError(f"known_unsupported[{idx}] must be an object")
        reason = str(entry.get("reason") or "").strip()
        if not reason:
            raise ConformanceConfigError(f"known_unsupported[{idx}] must include a non-empty 'reason'")
        pattern_raw = entry.get("pattern")
        compiled_pat = None
        if pattern_raw:
            compiled_pat = _compile_patterns([str(pattern_raw)], f"known_unsupported[{idx}].pattern")[0]
        normalized_known.append(
            {
                "id": str(entry.get("id") or "").strip(),
                "suite": str(entry.get("suite") or "").strip(),
                "pattern": str(pattern_raw or ""),
                "compiled_pattern": compiled_pat,
                "reason": reason,
            }
        )

    return LoadedProfile(
        profile_id=str(raw.get("profile_id") or "rustfs-s3-conformance"),
        schema_version=str(raw.get("schema_version") or "1.0"),
        description=str(raw.get("description") or ""),
        pytest_marker_expression=str(ceph.get("pytest_marker_expression") or "").strip(),
        selected_rfc_capabilities=[str(x) for x in (ceph.get("selected_rfc_capabilities") or [])],
        selected_modules=[str(x) for x in (ceph.get("selected_modules") or [])],
        ceph_include_patterns=_compile_patterns(
            ceph.get("include_patterns") or [], "ceph-s3-tests.include_patterns"
        ),
        ceph_exclude_markers={str(m).strip().lower() for m in (ceph.get("exclude_markers") or []) if str(m).strip()},
        ceph_exclude_patterns=_compile_patterns(
            ceph.get("exclude_patterns") or [], "ceph-s3-tests.exclude_patterns"
        ),
        mint_allowed_targets=[str(x) for x in (mint.get("allowed_targets") or [])],
        mint_excluded_targets=[str(x) for x in (mint.get("excluded_targets") or [])],
        mint_exclude_patterns=_compile_patterns(
            mint.get("exclude_patterns") or [], "minio-mint.exclude_patterns"
        ),
        zero_regression_policy=bool(baseline.get("zero_regression_policy", True)),
        passing_baseline_cases=passing_cases,
        known_unsupported=normalized_known,
    )


def parse_endpoint_components(endpoint: str) -> tuple[str, int, bool]:
    """Return (host, port, is_secure) from an HTTP(S) S3 endpoint URL."""
    parsed = urlparse(endpoint if "://" in endpoint else f"http://{endpoint}")
    scheme = (parsed.scheme or "http").lower()
    if scheme not in ("http", "https"):
        raise ConformanceConfigError(f"unsupported endpoint scheme {scheme!r} in {endpoint!r}")
    is_secure = scheme == "https"
    host = parsed.hostname or "127.0.0.1"
    try:
        port = parsed.port or (443 if is_secure else 80)
    except ValueError as exc:
        raise ConformanceConfigError(f"invalid endpoint port in {endpoint!r}: {exc}") from exc
    return host, port, is_secure


def render_s3tests_conf(
    *,
    endpoint: str,
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
    tls_ca_bundle: Path | None = None,
    alt_access_key: str | None = None,
    alt_secret_key: str | None = None,
    bucket_prefix: str = "rustfs-conf-{random}-",
) -> str:
    """Render a Ceph s3-tests INI configuration targeting RustFS."""
    host, port, is_secure = parse_endpoint_components(endpoint)
    alt_ak = alt_access_key or access_key
    alt_sk = alt_secret_key or secret_key
    ca_line = f"ca_certs_file = {tls_ca_bundle}\n" if tls_ca_bundle is not None else ""
    return (
        "[DEFAULT]\n"
        f"host = {host}\n"
        f"port = {port}\n"
        f"is_secure = {'True' if is_secure else 'False'}\n"
        "ssl_verify = True\n"
        f"{ca_line}"
        "api_name = default\n\n"
        "[fixtures]\n"
        f"bucket prefix = {bucket_prefix}\n\n"
        "[s3 main]\n"
        f"host = {host}\n"
        f"port = {port}\n"
        f"is_secure = {'True' if is_secure else 'False'}\n"
        f"region = {region}\n"
        " user_id = rustfs-main\n".lstrip(" ")
        + "display_name = RustFS Conformance Main\n"
        "email = main@rustfs.local\n"
        f"access_key = {access_key}\n"
        f"secret_key = {secret_key}\n\n"
        "[s3 alt]\n"
        f"host = {host}\n"
        f"port = {port}\n"
        f"is_secure = {'True' if is_secure else 'False'}\n"
        f"region = {region}\n"
        "user_id = rustfs-alt\n"
        "display_name = RustFS Conformance Alt\n"
        "email = alt@rustfs.local\n"
        f"access_key = {alt_ak}\n"
        f"secret_key = {alt_sk}\n"
    )


@contextmanager
def temporary_s3tests_conf(
    *,
    endpoint: str,
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
    tls_ca_bundle: Path | None = None,
) -> Iterator[Path]:
    """Create a mode-0600 temporary s3tests.conf and delete it immediately after suite execution."""
    temp_dir = Path(tempfile.mkdtemp(prefix="rustfs-s3tests-conf-"))
    os.chmod(temp_dir, 0o700)
    conf_path = temp_dir / "s3tests.conf"
    try:
        content = render_s3tests_conf(
            endpoint=endpoint,
            access_key=access_key,
            secret_key=secret_key,
            region=region,
            tls_ca_bundle=tls_ca_bundle,
        )
        fd = os.open(str(conf_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        yield conf_path
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def _match_vendor_exclusion(case: RawCaseResult, profile: LoadedProfile) -> str | None:
    """Return human-readable vendor exclusion reason if case targets Ceph RGW or MinIO/KES semantics."""
    if case.suite == SUITE_CEPH:
        lowered_markers = {m.lower() for m in case.markers}
        overlap = sorted(lowered_markers & profile.ceph_exclude_markers)
        if overlap:
            return f"Excluded Ceph/RGW pytest marker(s): {', '.join(overlap)}"
        for pat in profile.ceph_exclude_patterns:
            if pat.search(case.case_id):
                return f"Excluded Ceph/RGW test identifier matching {pat.pattern!r}"
        if case.raw_status == "skip" and _VENDOR_SKIP_HINT_RE.search(case.message):
            return f"Excluded vendor-skipped test: {case.message[:160]}"
        return None

    if case.suite == SUITE_MINT:
        target = case.target.strip()
        if target and target in profile.mint_excluded_targets:
            return f"Excluded MinIO/KES proprietary Mint target: {target}"
        allowed = set(profile.mint_allowed_targets)
        allowed.update(MINT_SDK_V2[name] for name in profile.mint_allowed_targets if name in MINT_SDK_V2)
        if target and allowed and target not in allowed:
            return f"Target {target!r} is outside allowed AWS S3 SDK Mint targets"
        probe_text = f"{target}::{case.case_id} {case.message}"
        for pat in profile.mint_exclude_patterns:
            if pat.search(probe_text):
                return f"Excluded MinIO/KES extension matching {pat.pattern!r}"
        return None

    return None


def _ceph_package_names(value: str, separator: str) -> tuple[str, ...]:
    package, delim, tail = value.partition(separator)
    if delim and package in CEPH_PACKAGES:
        other = CEPH_PACKAGES[1] if package == CEPH_PACKAGES[0] else CEPH_PACKAGES[0]
        return value, other + delim + tail
    return (value,)


def _match_known_unsupported(case: RawCaseResult, profile: LoadedProfile) -> str | None:
    names = _ceph_package_names(case.case_id, ".") if case.suite == SUITE_CEPH else (case.case_id,)
    for entry in profile.known_unsupported:
        suite = entry["suite"]
        if suite and suite != case.suite:
            continue
        if entry["id"] and (entry["id"] in names or case.case_id.endswith(f"::{entry['id']}")):
            return str(entry["reason"])
        compiled = entry["compiled_pattern"]
        if compiled is not None and compiled.search(case.case_id):
            return str(entry["reason"])
    return None


def _is_in_passing_baseline(case: RawCaseResult, profile: LoadedProfile) -> bool:
    if not profile.zero_regression_policy:
        return False
    names = _ceph_package_names(case.case_id, ".") if case.suite == SUITE_CEPH else (case.case_id,)
    candidates = set(names) | {f"{case.suite}::{name}" for name in names}
    if case.target and not case.case_id.startswith(f"{case.target}::"):
        candidates.add(f"{case.target}::{case.case_id}")
    if case.suite == SUITE_MINT:
        for name, versioned in MINT_SDK_V2.items():
            if case.case_id.startswith(versioned + "::"):
                alias = name + case.case_id[len(versioned):]
                candidates.update((alias, f"{case.suite}::{alias}"))
    return bool(candidates & profile.passing_baseline_cases)


def classify_case(
    case: RawCaseResult,
    profile: LoadedProfile,
    secrets: Sequence[str] = (),
) -> ClassifiedCaseResult:
    """Classify a single raw test result into PASS, FAIL, EXCLUDED_VENDOR_SEMANTICS, KNOWN_UNSUPPORTED, or REGRESSION."""
    clean_msg = redact_secrets(case.message, secrets)

    vendor_reason = _match_vendor_exclusion(case, profile)
    if vendor_reason is not None:
        return ClassifiedCaseResult(
            suite=case.suite,
            case_id=case.case_id,
            category=CATEGORY_EXCLUDED,
            raw_status=case.raw_status,
            target=case.target,
            duration_ms=case.duration_ms,
            reason=vendor_reason,
            message=clean_msg,
        )

    in_baseline = _is_in_passing_baseline(case, profile)
    if in_baseline and case.raw_status != "pass":
        return ClassifiedCaseResult(
            suite=case.suite,
            case_id=case.case_id,
            category=CATEGORY_REGRESSION,
            raw_status=case.raw_status,
            target=case.target,
            duration_ms=case.duration_ms,
            reason="Case is locked in passing baseline (zero regressions permitted)",
            message=clean_msg,
        )

    if case.raw_status == "pass":
        return ClassifiedCaseResult(
            suite=case.suite,
            case_id=case.case_id,
            category=CATEGORY_PASS,
            raw_status=case.raw_status,
            target=case.target,
            duration_ms=case.duration_ms,
            reason="Passed standard AWS S3 RFC conformance assertion",
            message=clean_msg,
        )

    known_reason = _match_known_unsupported(case, profile)
    if known_reason is not None:
        return ClassifiedCaseResult(
            suite=case.suite,
            case_id=case.case_id,
            category=CATEGORY_KNOWN_UNSUPPORTED,
            raw_status=case.raw_status,
            target=case.target,
            duration_ms=case.duration_ms,
            reason=known_reason,
            message=clean_msg,
        )

    return ClassifiedCaseResult(
        suite=case.suite,
        case_id=case.case_id,
        category=CATEGORY_FAIL,
        raw_status=case.raw_status,
        target=case.target,
        duration_ms=case.duration_ms,
        reason="Unexpected S3 conformance failure or unapproved skip",
        message=clean_msg,
    )


def parse_junit_xml(xml_path: Path, secrets: Sequence[str] = ()) -> list[RawCaseResult]:
    """Safely parse pytest JUnit XML results without allowing DOCTYPE/ENTITY declarations."""
    if not xml_path.is_file():
        raise ConformanceConfigError(f"JUnit XML file not found: {xml_path}")
    raw_text = xml_path.read_text(encoding="utf-8", errors="replace")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", raw_text, re.IGNORECASE):
        raise ConformanceConfigError(f"JUnit XML {xml_path} contains disallowed DOCTYPE/ENTITY declaration")
    try:
        root = ET.fromstring(raw_text)
    except ET.ParseError as exc:
        raise ConformanceConfigError(f"invalid JUnit XML in {xml_path}: {exc}") from exc

    root_tag = root.tag.rsplit("}", 1)[-1]
    if root_tag == "testcase":
        testcases = [root]
    else:
        testcases = list(root.iterfind(".//testcase"))

    results: list[RawCaseResult] = []
    for tc in testcases:
        classname = (tc.attrib.get("classname") or "").strip()
        name = (tc.attrib.get("name") or "").strip()
        if not name and not classname:
            continue
        case_id = f"{classname}::{name}" if classname else name
        try:
            duration_ms = float(tc.attrib.get("time") or 0.0) * 1000.0
        except ValueError:
            duration_ms = 0.0

        markers: list[str] = []
        for prop in tc.iterfind("./properties/property"):
            prop_name = (prop.attrib.get("name") or "").strip().lower()
            prop_val = (prop.attrib.get("value") or "").strip()
            if prop_name in ("marker", "markers", "pytest_marker") and prop_val:
                markers.extend(p.strip() for p in prop_val.split(",") if p.strip())

        failure = tc.find("failure")
        error = tc.find("error")
        skipped = tc.find("skipped")
        raw_status = "pass"
        msg_parts: list[str] = []
        if failure is not None:
            raw_status = "fail"
            msg_parts = [failure.attrib.get("message") or "", (failure.text or "").strip()]
        elif error is not None:
            raw_status = "error"
            msg_parts = [error.attrib.get("message") or "", (error.text or "").strip()]
        elif skipped is not None:
            raw_status = "skip"
            msg_parts = [
                skipped.attrib.get("type") or "",
                skipped.attrib.get("message") or "",
                (skipped.text or "").strip(),
            ]

        combined_msg = redact_secrets(
            " | ".join(part for part in msg_parts if part)[:1000],
            secrets,
        )
        results.append(
            RawCaseResult(
                suite=SUITE_CEPH,
                case_id=case_id,
                raw_status=raw_status,
                target="pytest",
                markers=tuple(markers),
                duration_ms=round(duration_ms, 3),
                message=combined_msg,
            )
        )
    return results


def parse_mint_jsonl(jsonl_path: Path, secrets: Sequence[str] = ()) -> list[RawCaseResult]:
    """Parse MinIO Mint JSONL output entries into normalized RawCaseResult records."""
    if not jsonl_path.is_file():
        raise ConformanceConfigError(f"Mint JSONL file not found: {jsonl_path}")

    results: list[RawCaseResult] = []
    for line_no, raw_line in enumerate(jsonl_path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            entry = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ConformanceConfigError(f"invalid JSON on Mint log line {line_no}: {exc}") from exc
        if not isinstance(entry, dict):
            raise ConformanceConfigError(f"Mint log line {line_no} is not a JSON object")

        raw_name = str(entry.get("name") or "").strip()
        target = str(entry.get("target") or entry.get("sdk") or "").strip()
        func = str(entry.get("function") or "").strip()

        if not target and ":" in raw_name:
            prefix, rest = raw_name.split(":", 1)
            target = prefix.strip()
            if not func:
                func = rest.strip()

        if not target:
            target = raw_name or "unknown-sdk"
        case_suffix = func or raw_name or f"line-{line_no}"
        case_id = f"{target}::{case_suffix}" if not case_suffix.startswith(f"{target}::") else case_suffix

        status_upper = str(entry.get("status") or "FAIL").strip().upper()
        if status_upper == "PASS":
            raw_status = "pass"
        elif status_upper in ("NA", "SKIP", "SKIPPED"):
            raw_status = "skip"
        else:
            raw_status = "fail"

        try:
            duration_ms = float(entry.get("duration") or 0.0)
        except (TypeError, ValueError):
            duration_ms = 0.0

        msg_candidates = [
            str(entry.get("message") or "").strip(),
            str(entry.get("error") or "").strip(),
            str(entry.get("alert") or "").strip(),
        ]
        if entry.get("args"):
            msg_candidates.append(json.dumps(entry["args"], sort_keys=True))
        combined_msg = redact_secrets(
            " | ".join(m for m in msg_candidates if m)[:1000],
            secrets,
        )

        results.append(
            RawCaseResult(
                suite=SUITE_MINT,
                case_id=case_id,
                raw_status=raw_status,
                target=target,
                duration_ms=round(duration_ms, 3),
                message=combined_msg,
            )
        )
    return results


def build_synthetic_excluded_mint_targets(profile: LoadedProfile) -> list[ClassifiedCaseResult]:
    """Emit explicit EXCLUDED_VENDOR_SEMANTICS audit records for skipped proprietary Mint targets."""
    records: list[ClassifiedCaseResult] = []
    for target in profile.mint_excluded_targets:
        records.append(
            ClassifiedCaseResult(
                suite=SUITE_MINT,
                case_id=f"{target}::<target-excluded>",
                category=CATEGORY_EXCLUDED,
                raw_status="skip",
                target=target,
                duration_ms=0.0,
                reason=f"Excluded MinIO/KES proprietary Mint target: {target}",
                message="",
            )
        )
    return records


def execute_ceph_s3_tests(
    *,
    s3_tests_dir: Path,
    profile: LoadedProfile,
    endpoint: str,
    access_key: str,
    secret_key: str,
    region: str,
    tls_ca_bundle: Path | None,
    output_dir: Path,
    secrets: Sequence[str],
) -> list[RawCaseResult]:
    """Execute pytest against Ceph s3-tests using a temporary 0600 s3tests.conf."""
    if not s3_tests_dir.is_dir():
        raise ConformanceConfigError(f"--s3-tests-dir does not exist: {s3_tests_dir}")

    junit_out = output_dir.resolve() / "ceph-s3-tests-junit.xml"
    pytest_bin = shutil.which("pytest")
    cmd_prefix = [pytest_bin] if pytest_bin else [sys.executable, "-m", "pytest"]

    if not profile.selected_modules:
        raise ConformanceConfigError("Ceph execution requires at least one selected module")
    selected_paths = []
    for module in profile.selected_modules:
        candidates = (s3_tests_dir / name for name in _ceph_package_names(module, "/"))
        path = next((candidate for candidate in candidates if candidate.is_file()), None)
        if path is None:
            raise ConformanceConfigError(f"Selected Ceph module is missing: {module}")
        selected_paths.append(str(path))

    with temporary_s3tests_conf(
        endpoint=endpoint,
        access_key=access_key,
        secret_key=secret_key,
        region=region,
        tls_ca_bundle=tls_ca_bundle,
    ) as conf_path, tempfile.TemporaryDirectory(dir=junit_out.parent) as result_dir:
        current_junit = Path(result_dir) / junit_out.name
        cmd = [
            *cmd_prefix,
            "-q",
            f"--junitxml={current_junit}",
        ]
        if profile.pytest_marker_expression:
            cmd.extend(["-m", profile.pytest_marker_expression])
        cmd.extend(selected_paths)

        env = {
            **os.environ,
            "S3TEST_CONF": str(conf_path),
            "AWS_DEFAULT_REGION": region,
        }
        if tls_ca_bundle is not None:
            env["AWS_CA_BUNDLE"] = str(tls_ca_bundle)
            env["REQUESTS_CA_BUNDLE"] = str(tls_ca_bundle)

        completed = subprocess.run(
            cmd,
            cwd=str(s3_tests_dir),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        log_text = redact_secrets(
            f"exit_code={completed.returncode}\nstdout:\n{completed.stdout}\nstderr:\n{completed.stderr}\n",
            secrets,
        )
        (output_dir / "ceph-s3-tests-execution.log").write_text(log_text, encoding="utf-8")

        if not current_junit.is_file():
            raise ConformanceConfigError(
                "pytest did not produce JUnit XML output. Inspect ceph-s3-tests-execution.log."
            )
        cases = parse_junit_xml(current_junit, secrets=secrets)
        current_junit.replace(junit_out)

    if completed.returncode not in (0, 1):
        raise ConformanceConfigError(
            f"pytest exited with status {completed.returncode}. Inspect ceph-s3-tests-execution.log."
        )
    has_failure_or_error = any(case.raw_status in ("fail", "error") for case in cases)
    if completed.returncode == 1 and not has_failure_or_error:
        raise ConformanceConfigError(
            "pytest exited with status 1 but reported no failure or error results. "
            "Inspect ceph-s3-tests-execution.log."
        )
    if completed.returncode == 0 and has_failure_or_error:
        raise ConformanceConfigError(
            "pytest exited with status 0 despite reporting failure or error results. "
            "Inspect ceph-s3-tests-execution.log."
        )
    return cases


def execute_minio_mint(
    *,
    mint_dir: Path,
    profile: LoadedProfile,
    endpoint: str,
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
    tls_ca_bundle: Path | None,
    output_dir: Path,
    secrets: Sequence[str],
) -> list[RawCaseResult]:
    """Execute allowed AWS S3 SDK targets inside a MinIO Mint directory."""
    if not mint_dir.is_dir():
        raise ConformanceConfigError(f"--mint-dir does not exist: {mint_dir}")

    host, port, is_secure = parse_endpoint_components(endpoint)
    mint_dir = mint_dir.resolve()
    mint_log_dir = (output_dir / "mint-logs").resolve()
    mint_log_dir.mkdir(parents=True, exist_ok=True)
    combined_jsonl = output_dir / "mint-results.jsonl"
    collected_lines: list[str] = []

    for target in profile.mint_allowed_targets:
        target_script = mint_dir / "run" / "core" / target / "run.sh"
        if not target_script.is_file() and target in MINT_SDK_V2:
            target_script = mint_dir / "run" / "core" / MINT_SDK_V2[target] / "run.sh"
        mint_entrypoint = mint_dir / "entrypoint.sh"
        target_log_dir = mint_log_dir / target
        target_log_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=target_log_dir) as scratch:
            work = Path(scratch)
            raw_log, error_log = work / "log.json", work / "error.log"
            if target_script.is_file():
                cmd = ["bash", str(target_script), str(raw_log), str(error_log)]
                cwd = target_script.parent
            elif mint_entrypoint.is_file():
                cmd = ["bash", str(mint_entrypoint), target]
                cwd = mint_dir
            else:
                raise ConformanceConfigError(f"Mint target runner not found for {target!r} under {mint_dir}")
            env = {
                **os.environ,
                "SERVER_ENDPOINT": f"{host}:{port}", "SERVER_REGION": region,
                "ACCESS_KEY": access_key, "SECRET_KEY": secret_key,
                "ENABLE_HTTPS": "1" if is_secure else "0",
                "ENABLE_VIRTUAL_STYLE": os.environ.get("ENABLE_VIRTUAL_STYLE", "0"),
                "MINT_MODE": "core", "MINT_LOG_DIR": scratch,
                "MINT_DATA_DIR": os.environ.get("MINT_DATA_DIR", str(mint_dir / "data")),
                "AWS_CONFIG_FILE": str(work / "aws-config"),
                "AWS_SHARED_CREDENTIALS_FILE": str(work / "aws-credentials"),
            }
            if tls_ca_bundle is not None:
                env["SSL_CERT_FILE"] = str(tls_ca_bundle.resolve())
                env["AWS_CA_BUNDLE"] = str(tls_ca_bundle.resolve())
            completed = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False)
            if raw_log.is_file():
                lines = raw_log.read_text(encoding="utf-8", errors="replace").splitlines()
            else:
                lines = [line.strip() for line in completed.stdout.splitlines() if line.strip().startswith("{")]
            lines = [redact_secrets(line, secrets) for line in lines if line.strip()]
            diagnostic = error_log.read_text(encoding="utf-8", errors="replace") if error_log.is_file() else completed.stderr
        log_file = target_log_dir / "log.json"
        log_file.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        (target_log_dir / "error.log").write_text(redact_secrets(diagnostic, secrets), encoding="utf-8")
        cases = parse_mint_jsonl(log_file, secrets=secrets)
        if not cases or (completed.returncode and all(case.raw_status != "fail" for case in cases)):
            lines.append(json.dumps({"target": target, "function": "run.sh", "status": "FAIL",
                                     "error": f"runner exit {completed.returncode}, parsed {len(cases)} cases"}))
            log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
        collected_lines.extend(lines)

    combined_jsonl.write_text("\n".join(collected_lines) + ("\n" if collected_lines else ""), encoding="utf-8")
    return parse_mint_jsonl(combined_jsonl, secrets=secrets)


def build_execution_plan(
    *,
    profile: LoadedProfile,
    endpoint: str,
    region: str,
    tls_ca_bundle: Path | None,
) -> dict[str, Any]:
    """Construct deterministic, secret-free execution plan metadata."""
    host, port, is_secure = parse_endpoint_components(endpoint)
    return {
        "profile_id": profile.profile_id,
        "schema_version": profile.schema_version,
        "description": profile.description,
        "target_endpoint": {
            "endpoint": redact_secrets(endpoint),
            "host": host,
            "port": port,
            "https": is_secure,
            "region": region,
            "tls_ca_bundle": str(tls_ca_bundle) if tls_ca_bundle else None,
        },
        SUITE_CEPH: {
            "pytest_marker_expression": profile.pytest_marker_expression,
            "selected_rfc_capabilities": profile.selected_rfc_capabilities,
            "selected_modules": profile.selected_modules,
            "excluded_markers": sorted(profile.ceph_exclude_markers),
            "exclude_patterns": [p.pattern for p in profile.ceph_exclude_patterns],
            "pytest_command_preview": [
                "pytest",
                "-q",
                "--junitxml=<output-dir>/ceph-s3-tests-junit.xml",
                "-m",
                profile.pytest_marker_expression,
                *profile.selected_modules,
            ],
        },
        SUITE_MINT: {
            "allowed_targets": profile.mint_allowed_targets,
            "excluded_targets": profile.mint_excluded_targets,
            "exclude_patterns": [p.pattern for p in profile.mint_exclude_patterns],
        },
        "baseline": {
            "zero_regression_policy": profile.zero_regression_policy,
            "passing_baseline_count": len(profile.passing_baseline_cases),
            "known_unsupported_count": len(profile.known_unsupported),
            "known_unsupported": [
                {
                    "id": item["id"],
                    "suite": item["suite"],
                    "pattern": item["pattern"],
                    "reason": item["reason"],
                }
                for item in profile.known_unsupported
            ],
        },
    }


def summarize_results(
    *,
    mode: str,
    profile: LoadedProfile,
    endpoint: str,
    region: str,
    tls_ca_bundle: Path | None,
    classified: Sequence[ClassifiedCaseResult],
    secrets: Sequence[str] = (),
) -> dict[str, Any]:
    """Build structured JSON summary and enforce exit gate semantics."""
    counts = {category: 0 for category in ALL_CATEGORIES}
    for item in classified:
        counts[item.category] = counts.get(item.category, 0) + 1

    passing_suites = {item.suite for item in classified if item.category == CATEGORY_PASS}
    suites_without_passing_cases = [
        suite for suite in (SUITE_CEPH, SUITE_MINT)
        if mode in ("all", suite) and suite not in passing_suites
    ]
    gate_passed = (
        not suites_without_passing_cases
        and counts[CATEGORY_FAIL] == 0
        and counts[CATEGORY_REGRESSION] == 0
    )
    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "profile_id": profile.profile_id,
        "gate_passed": gate_passed,
        "exit_code": 0 if gate_passed else 1,
        "counts": counts,
        "total_cases": len(classified),
        "suites_without_passing_cases": suites_without_passing_cases,
        "plan": build_execution_plan(
            profile=profile,
            endpoint=endpoint,
            region=region,
            tls_ca_bundle=tls_ca_bundle,
        ),
        "cases": [asdict(item) for item in classified],
    }
    return redact_structure(summary, secrets)


def render_markdown_report(summary: dict[str, Any]) -> str:
    """Render human-readable Markdown conformance report from a redacted summary dictionary."""
    counts = summary["counts"]
    status_label = "PASS" if summary["gate_passed"] else "FAIL"
    lines = [
        "# RustFS S3 Conformance Report",
        "",
        f"- **Status**: `{status_label}`",
        f"- **Mode**: `{summary['mode']}`",
        f"- **Profile**: `{summary['profile_id']}`",
        f"- **Generated At (UTC)**: `{summary['generated_at']}`",
        f"- **Endpoint**: `{summary['plan']['target_endpoint']['endpoint']}`",
        "",
        "## Category Summary",
        "",
        "| Category | Count | Gate Impact |",
        "| --- | ---: | --- |",
        f"| `{CATEGORY_PASS}` | {counts[CATEGORY_PASS]} | Compliant |",
        f"| `{CATEGORY_FAIL}` | {counts[CATEGORY_FAIL]} | Blocks release (`exit 1`) |",
        f"| `{CATEGORY_REGRESSION}` | {counts[CATEGORY_REGRESSION]} | Blocks release (`exit 1`) |",
        f"| `{CATEGORY_KNOWN_UNSUPPORTED}` | {counts[CATEGORY_KNOWN_UNSUPPORTED]} | Tracked non-goal allowlist |",
        f"| `{CATEGORY_EXCLUDED}` | {counts[CATEGORY_EXCLUDED]} | Filtered vendor-proprietary semantics |",
        "",
        "## Semantic Filter Configuration",
        "",
        f"- **Ceph `s3-tests` marker filter**: `{summary['plan'][SUITE_CEPH]['pytest_marker_expression']}`",
        f"- **Selected S3 RFC capabilities**: {', '.join(f'`{c}`' for c in summary['plan'][SUITE_CEPH]['selected_rfc_capabilities'])}",
        f"- **Allowed MinIO `mint` SDK targets**: {', '.join(f'`{t}`' for t in summary['plan'][SUITE_MINT]['allowed_targets'])}",
        f"- **Excluded proprietary `mint` targets**: {', '.join(f'`{t}`' for t in summary['plan'][SUITE_MINT]['excluded_targets'])}",
        "",
    ]

    suites_without_passing_cases = summary.get("suites_without_passing_cases", [])
    if suites_without_passing_cases:
        suites = ", ".join(f"`{suite}`" for suite in suites_without_passing_cases)
        lines.extend([f"- **No passing conformance cases**: {suites}", ""])

    cases = summary.get("cases") or []
    if cases:
        lines.extend(
            [
                "## Classified Case Outcomes",
                "",
                "| Suite | Case ID | Category | Raw Status | Reason |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for item in cases:
            reason = str(item.get("reason") or "").replace("|", "\\|")
            lines.append(
                f"| `{item['suite']}` | `{item['case_id']}` | `{item['category']}` | "
                f"`{item['raw_status']}` | {reason} |"
            )
        lines.append("")
    return "\n".join(lines)


def run_conformance(
    *,
    mode: str,
    profile_path: Path,
    endpoint: str = "http://127.0.0.1:9000",
    access_key: str = "rustfsadmin",
    secret_key: str = "rustfsadmin",
    region: str = "us-east-1",
    tls_ca_bundle: Path | None = None,
    s3_tests_dir: Path | None = None,
    mint_dir: Path | None = None,
    junit_xml: Path | None = None,
    mint_jsonl: Path | None = None,
    baseline_path: Path | None = None,
    output_dir: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run or plan S3 conformance evaluation, write redacted artifacts, and return (exit_code, summary)."""
    secrets = [s for s in (access_key, secret_key) if s]
    profile = load_profile(profile_path, baseline_path=baseline_path)

    resolved_output = (
        output_dir
        if output_dir is not None
        else Path(tempfile.gettempdir()) / "rustfs-s3-conformance"
    )
    resolved_output.mkdir(parents=True, exist_ok=True)

    redacted_conf = redact_secrets(
        render_s3tests_conf(
            endpoint=endpoint,
            access_key=access_key,
            secret_key=secret_key,
            region=region,
            tls_ca_bundle=tls_ca_bundle,
        ),
        secrets,
    )
    (resolved_output / "s3tests.redacted.conf").write_text(redacted_conf, encoding="utf-8")

    classified: list[ClassifiedCaseResult] = []
    if mode in ("all", SUITE_CEPH):
        if junit_xml is not None:
            raw_ceph = parse_junit_xml(junit_xml, secrets=secrets)
        elif s3_tests_dir is not None:
            raw_ceph = execute_ceph_s3_tests(
                s3_tests_dir=s3_tests_dir,
                profile=profile,
                endpoint=endpoint,
                access_key=access_key,
                secret_key=secret_key,
                region=region,
                tls_ca_bundle=tls_ca_bundle,
                output_dir=resolved_output,
                secrets=secrets,
            )
        else:
            raise ConformanceConfigError(
                f"--mode {mode} requires --s3-tests-dir (or --junit-xml for offline JUnit evaluation)"
            )
        classified.extend(classify_case(item, profile, secrets=secrets) for item in raw_ceph)

    if mode in ("all", SUITE_MINT):
        if mint_jsonl is not None:
            raw_mint = parse_mint_jsonl(mint_jsonl, secrets=secrets)
        elif mint_dir is not None:
            raw_mint = execute_minio_mint(
                mint_dir=mint_dir,
                profile=profile,
                endpoint=endpoint,
                access_key=access_key,
                secret_key=secret_key,
                region=region,
                tls_ca_bundle=tls_ca_bundle,
                output_dir=resolved_output,
                secrets=secrets,
            )
            classified.extend(build_synthetic_excluded_mint_targets(profile))
        else:
            raise ConformanceConfigError(
                f"--mode {mode} requires --mint-dir (or --mint-jsonl for offline Mint evaluation)"
            )
        classified.extend(classify_case(item, profile, secrets=secrets) for item in raw_mint)

    summary = summarize_results(
        mode=mode,
        profile=profile,
        endpoint=endpoint,
        region=region,
        tls_ca_bundle=tls_ca_bundle,
        classified=classified,
        secrets=secrets,
    )
    summary_path = resolved_output / "conformance-summary.json"
    report_path = resolved_output / "conformance-report.md"
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    report_path.write_text(render_markdown_report(summary), encoding="utf-8")

    return int(summary["exit_code"]), summary


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode",
        choices=("all", SUITE_CEPH, SUITE_MINT, "plan"),
        default="plan",
        help="Execution mode: run both suites, a single suite, or emit a semantic filter plan.",
    )
    parser.add_argument(
        "--endpoint",
        default=os.environ.get("RUSTFS_ENDPOINT", "http://127.0.0.1:9000"),
        help="Target RustFS S3 endpoint URL.",
    )
    parser.add_argument(
        "--access-key",
        default=os.environ.get("RUSTFS_ACCESS_KEY", "rustfsadmin"),
        help="S3 access key (redacted in all artifacts).",
    )
    parser.add_argument(
        "--secret-key",
        default=os.environ.get("RUSTFS_SECRET_KEY", "rustfsadmin"),
        help="S3 secret key (redacted in all artifacts).",
    )
    parser.add_argument(
        "--region",
        default=os.environ.get("RUSTFS_REGION", "us-east-1"),
        help="AWS S3 signing region.",
    )
    parser.add_argument(
        "--tls-ca-bundle",
        type=Path,
        default=None,
        help="Custom Root CA PEM bundle for HTTPS endpoint verification.",
    )
    parser.add_argument(
        "--profile",
        type=Path,
        default=DEFAULT_PROFILE_PATH,
        help="Path to RustFS S3 semantic conformance profile JSON.",
    )
    parser.add_argument(
        "--s3-tests-dir",
        type=Path,
        default=None,
        help="Path to Ceph s3-tests checkout.",
    )
    parser.add_argument(
        "--mint-dir",
        type=Path,
        default=None,
        help="Path to MinIO mint directory.",
    )
    parser.add_argument(
        "--junit-xml",
        type=Path,
        default=None,
        help="Optional pre-generated pytest JUnit XML file to classify.",
    )
    parser.add_argument(
        "--mint-jsonl",
        type=Path,
        default=None,
        help="Optional pre-generated Mint JSONL log file to classify.",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional baseline JSON file overriding/extending passing cases and known_unsupported.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Directory for conformance-summary.json and conformance-report.md.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        exit_code, summary = run_conformance(
            mode=args.mode,
            profile_path=args.profile,
            endpoint=args.endpoint,
            access_key=args.access_key,
            secret_key=args.secret_key,
            region=args.region,
            tls_ca_bundle=args.tls_ca_bundle,
            s3_tests_dir=args.s3_tests_dir,
            mint_dir=args.mint_dir,
            junit_xml=args.junit_xml,
            mint_jsonl=args.mint_jsonl,
            baseline_path=args.baseline,
            output_dir=args.output_dir,
        )
    except (ConformanceConfigError, OSError) as exc:
        print(f"s3 conformance error: {exc}", file=sys.stderr)
        return 1

    if args.mode == "plan":
        print(json.dumps(summary["plan"], indent=2, sort_keys=True))
    else:
        print(
            json.dumps(
                {
                    "mode": summary["mode"],
                    "gate_passed": summary["gate_passed"],
                    "counts": summary["counts"],
                },
                sort_keys=True,
            )
        )
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
