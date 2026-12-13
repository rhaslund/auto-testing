#!/usr/bin/env python3
"""Publish idempotent daily performance or functional reports to rustfs/performance."""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import html
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


API_ROOT = "https://api.github.com"
TARGET_REPOSITORY = "rustfs/performance"
MAX_ATTEMPTS = 5
STATUS_COLUMN_NAMES = {"status", "result", "verdict", "outcome"}
SUMMARY_COUNT_RE = re.compile(
    r"(?im)^\s*(?:[-*]\s*)?(PASS|FAIL|FAILED|SKIPPED|NOT_RUN|UNSUPPORTED|"
    r"RUNNING|BLOCKED|INCOMPLETE|INFRA_ERROR|TIMEOUT|UNKNOWN)\s*:\s*(\d+)\b"
)
PRODUCT_COUNT_RE = re.compile(r"(?i)\b(\d+)\s+(passed|pass|failed|failures|skipped|not run|unsupported)\b")
ASSIGNMENT_RE = re.compile(
    r"(?i)\b(password|passwd|secret(?:[_ -]?key)?|access[_ -]?key|token|api[_ -]?key)"
    r"(\s*[:=]\s*)(\"[^\r\n\"]*\"|'[^\r\n']*'|[^\s,;]+)"
)
AUTHORIZATION_RE = re.compile(r"(?i)\b(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;]+")
TOKEN_RE = re.compile(r"(?i)\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b")
URL_SECRET_RE = re.compile(
    r"(?i)([?&](?:access_token|token|password|secret|signature|x-amz-signature|"
    r"credential|client_secret)=)[^&\s]+"
)
URL_CREDENTIAL_RE = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^:/@\s]+:[^@\s]+@")
UNSAFE_LINK_RE = re.compile(
    r"(?i)(\]\(\s*)(?:javascript|data|vbscript)(?::|&colon;|&#0*58;|&#x0*3a;)[^)]*(\))"
)
TABLE_ROW_RE = re.compile(r"^\s*\|(.+)\|\s*$")
CASE_MISSING_RE = re.compile(r"(?i)\b(?:missing case results|execution not recorded|no case execution was recorded)\b")
SUMMARY_STATUS_LABELS = {
    "PASS": "Passed",
    "FAIL": "Failed",
    "SKIPPED": "Skipped",
    "NOT_RUN": "Not run",
    "UNSUPPORTED": "Unsupported",
    "RUNNING": "Running",
    "BLOCKED": "Blocked",
    "INCOMPLETE": "Incomplete",
    "INFRA_ERROR": "Infrastructure error",
    "TIMEOUT": "Timed out",
    "UNKNOWN": "Unknown",
}


class GitHubAPIError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def _date_from_environment(value: str | None) -> str:
    if value:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            try:
                return datetime.strptime(value, "%Y-%m-%d").date().isoformat()
            except ValueError as exc:
                raise ValueError("REPORT_DATE must be a real calendar date") from exc
        try:
            started_at = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("REPORT_DATE must be an ISO-8601 timestamp") from exc
        if started_at.tzinfo is None:
            raise ValueError("REPORT_DATE must include a timezone")
        return started_at.astimezone(timezone.utc).date().isoformat()
    return datetime.now(timezone.utc).date().isoformat()


def _validate_identity(suite: str, run_id: str, attempt: str) -> None:
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", suite):
        raise ValueError("suite must contain only lowercase letters, digits, and hyphens")
    if not re.fullmatch(r"[1-9][0-9]*", run_id):
        raise ValueError("GITHUB_RUN_ID must be a positive integer")
    if not re.fullmatch(r"[1-9][0-9]*", attempt):
        raise ValueError("GITHUB_RUN_ATTEMPT must be a positive integer")


def redact_report(content: str, secrets: list[str] | tuple[str, ...] = ()) -> str:
    """Redact credentials and neutralize raw HTML or active Markdown links."""
    for secret in sorted({value for value in secrets if len(value) >= 8}, key=len, reverse=True):
        content = content.replace(secret, "[REDACTED]")
    content = AUTHORIZATION_RE.sub(r"\1[REDACTED]", content)
    content = ASSIGNMENT_RE.sub(r"\1\2[REDACTED]", content)
    content = TOKEN_RE.sub("[REDACTED]", content)
    content = URL_SECRET_RE.sub(r"\1[REDACTED]", content)
    content = URL_CREDENTIAL_RE.sub(r"\1[REDACTED]@", content)
    content = UNSAFE_LINK_RE.sub(r"\1#blocked-link\2", content)
    return html.escape(content, quote=False).replace("&amp;#124;", "&#124;")


def _markdown_cells(line: str) -> list[str] | None:
    match = TABLE_ROW_RE.match(line)
    if not match:
        return None
    return [cell.strip() for cell in match[1].split("|")]


def _status_from_cell(value: str) -> str | None:
    value = html.unescape(value).strip().upper()
    match = re.match(r"(PASSED|PASS|FAILED|FAILURE|FAIL|SKIPPED|SKIP|NOT[_ ]RUN|MISSING|UNSUPPORTED|"
                     r"RUNNING|BLOCKED|INCOMPLETE|INFRA[_ ]ERROR|TIMEOUT|UNRECOGNIZED|UNKNOWN)\b", value)
    if not match:
        return None
    return {
        "PASSED": "PASS", "FAILED": "FAIL", "FAILURE": "FAIL", "SKIP": "SKIPPED",
        "MISSING": "NOT_RUN", "UNRECOGNIZED": "UNKNOWN",
    }.get(match[1], match[1].replace(" ", "_"))


def _summary_table_counts(content: str) -> tuple[dict[str, int], int | None]:
    match = re.search(r"(?ims)^### Summary\s*\n(.*?)(?=^#{2,3}\s|\Z)", content)
    if not match:
        return {}, None
    counts: dict[str, int] = {}
    total = None
    headers: list[str] | None = None
    for line in match[1].splitlines():
        cells = _markdown_cells(line)
        if cells is None:
            headers = None
            continue
        normalized = [cell.strip().lower() for cell in cells]
        outcome_index = next(
            (index for index, name in enumerate(normalized) if name in {"outcome", "case outcome"}),
            None,
        )
        if outcome_index is not None and ({"cases", "count"} & set(normalized)):
            headers = normalized
            continue
        if headers is None or len(cells) != len(headers):
            continue
        if all(re.fullmatch(r":?-+:?", cell) for cell in cells):
            continue
        outcome_index = next(index for index, name in enumerate(headers) if name in {"outcome", "case outcome"})
        outcome = cells[outcome_index].strip()
        value = cells[next(index for index, name in enumerate(headers) if name in {"cases", "count"})].strip()
        if not value.isdigit():
            continue
        if outcome.lower() == "total":
            total = int(value)
            continue
        status = _status_from_cell(outcome)
        if status:
            counts[status] = int(value)
    return counts, total


def summarize_statuses(content: str, *, missing_report: bool = False,
                       suite_outcome: str = "") -> tuple[str, dict[str, int], int]:
    """Summarize case-level table rows, falling back to explicit summary counts."""
    counts: dict[str, int] = {}
    case_rows = 0
    headers: list[str] | None = None
    for line in content.splitlines():
        cells = _markdown_cells(line)
        if cells is None:
            headers = None
            continue
        normalized = [html.unescape(cell).strip().lower() for cell in cells]
        if set(normalized) & STATUS_COLUMN_NAMES:
            headers = normalized
            continue
        if headers is not None and len(cells) == len(headers):
            if all(re.fullmatch(r":?-+:?", cell) for cell in cells):
                continue
            status_columns = [index for index, name in enumerate(headers) if name in STATUS_COLUMN_NAMES]
            row_statuses = [_status_from_cell(cells[index]) for index in status_columns]
            status = next((value for value in row_statuses if value), None)
            status = status or "UNKNOWN"
            counts[status] = counts.get(status, 0) + 1
            case_rows += 1
    if not case_rows:
        for status, value in SUMMARY_COUNT_RE.findall(content):
            normalized = {"FAILED": "FAIL", "UNRECOGNIZED": "UNKNOWN"}.get(status.upper(), status.upper())
            counts[normalized] = max(counts.get(normalized, 0), int(value))
        if not counts:
            table_counts, table_total = _summary_table_counts(content)
            counts.update(table_counts)
            if table_counts:
                case_rows = table_total if table_total is not None else sum(table_counts.values())
        if not counts:
            for value, label in PRODUCT_COUNT_RE.findall(content):
                normalized = {
                    "passed": "PASS", "pass": "PASS", "failed": "FAIL", "failures": "FAIL",
                    "skipped": "SKIPPED", "not run": "NOT_RUN", "unsupported": "UNSUPPORTED",
                }[label.lower()]
                counts[normalized] = max(counts.get(normalized, 0), int(value))
        if not case_rows:
            case_rows = sum(counts.values())

    outcome = suite_outcome.strip().lower()
    if counts.get("FAIL", 0) or outcome in {"failure", "failed", "cancelled", "timed_out"}:
        status = "FAIL"
    elif missing_report or CASE_MISSING_RE.search(content):
        status = "INCOMPLETE"
    elif any(count for key, count in counts.items() if key != "PASS"):
        status = "INCOMPLETE"
    elif case_rows and counts.get("PASS", 0) == case_rows:
        status = "PASS"
    elif outcome in {"success", "successful"}:
        status = "PASS"
    else:
        status = "INCOMPLETE"
    return status, counts, case_rows


def _case_summary(counts: dict[str, int], case_rows: int) -> list[str]:
    rows = ["| Case outcome | Cases |", "| --- | ---: |"]
    if not counts:
        rows.append("| Not reported | — |")
        return rows
    for status in SUMMARY_STATUS_LABELS:
        if counts.get(status):
            rows.append(f"| {SUMMARY_STATUS_LABELS[status]} | {counts[status]} |")
    rows.append(f"| Total | {case_rows} |")
    return rows


def _run_url(server_url: str, repository: str, run_id: str, attempt: str) -> str:
    parsed = urlparse(server_url)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise ValueError("GITHUB_SERVER_URL must be an HTTPS URL without embedded credentials")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("GITHUB_REPOSITORY must be owner/repository")
    return f"{server_url.rstrip('/')}/{repository}/actions/runs/{run_id}/attempts/{attempt}"


def render_section(*, category: str, date: str, suite: str, run_id: str, attempt: str,
                   report_text: str, server_url: str, repository: str, commit: str,
                   trigger: str, suite_outcome: str = "", secrets: list[str] | tuple[str, ...] = (),
                   missing_report: bool = False) -> tuple[str, str]:
    _validate_identity(suite, run_id, attempt)
    if category not in {"ft", "pf"}:
        raise ValueError("category must be ft or pf")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        raise ValueError("date must be YYYY-MM-DD")
    status, counts, case_rows = summarize_statuses(
        report_text, missing_report=missing_report, suite_outcome=suite_outcome
    )
    if category == "ft" and not case_rows and status == "PASS":
        status = "INCOMPLETE"
    run_url = _run_url(server_url, repository, run_id, attempt)
    safe_report = redact_report(report_text, secrets)
    identity = f"suite={suite} run={run_id} attempt={attempt}"
    section = [
        f"<!-- daily-report-section {identity} -->",
        f"## {suite.replace('-', ' ').title()} - {status}",
        "",
        "### Summary",
        "",
        f"- **Result**: {status}",
        "",
        *_case_summary(counts, case_rows),
        "",
        "### Run metadata",
        "",
        f"- **Run**: [{repository} run {run_id}, attempt {attempt}]({run_url})",
        f"- **Commit**: `{commit if re.fullmatch(r'[0-9a-fA-F]{40,64}', commit) else 'unknown'}`",
        f"- **Trigger**: `{trigger if re.fullmatch(r'[A-Za-z0-9_-]{1,64}', trigger) else 'unknown'}`",
        "",
        "### Case details",
        "",
        safe_report if safe_report.strip() else (
            "No report file was produced; case results are missing." if missing_report
            else "The report file was empty; case results are missing."
        ),
        "",
        "<!-- /daily-report-section -->",
    ]
    return identity, "\n".join(section)


def merge_daily_report(existing: str | None, *, category: str, date: str,
                       identity: str, section: str) -> str:
    header = f"# RustFS {('functional test' if category == 'ft' else 'performance')} reports ({date})"
    block_start = f"<!-- daily-report-section {identity} -->"
    pattern = re.compile(re.escape(block_start) + r".*?<!-- /daily-report-section -->", re.DOTALL)
    if existing is None or existing == "":
        return f"{header}\n\n{section}\n"
    matches = list(pattern.finditer(existing))
    if matches:
        parts = []
        cursor = 0
        for index, match in enumerate(matches):
            parts.append(existing[cursor:match.start()])
            if index == 0:
                parts.append(section)
            cursor = match.end()
        parts.append(existing[cursor:])
        return "".join(parts)
    separator = "" if existing.endswith("\n\n") else ("\n" if existing.endswith("\n") else "\n\n")
    return f"{existing}{separator}{section}\n"


def build_upload_payload(date: str, category: str, suite: str, content: str,
                         sha: str | None = None) -> dict[str, str]:
    _validate_identity(suite, "1", "1")
    path = f"reports/{category}/{date}.md"
    if category not in {"ft", "pf"}:
        raise ValueError("category must be ft or pf")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        raise ValueError("date must be YYYY-MM-DD")
    payload = {
        "message": f"report({category}/{suite}): {date}",
        "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
    }
    if sha:
        payload["sha"] = sha
    return {"path": path, **payload}


def _api_call(method: str, path: str, token: str,
              payload: dict[str, str] | None = None) -> dict:
    url = f"{API_ROOT}/{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = Request(
        url,
        data=data,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        if method == "GET" and exc.code == 404:
            return {}
        raise GitHubAPIError(exc.code, f"GitHub Contents API returned HTTP {exc.code}") from None
    except (URLError, TimeoutError) as exc:
        raise RuntimeError(f"GitHub Contents API request failed: {type(exc).__name__}") from None


def _decode_remote_content(response: dict) -> str:
    if not response:
        return ""
    if response.get("encoding") != "base64" or not isinstance(response.get("content"), str):
        raise RuntimeError("GitHub Contents API did not return base64 file content")
    try:
        return base64.b64decode(response["content"], validate=False).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        raise RuntimeError("existing daily report is not valid UTF-8 base64 content") from None


def publish_report(*, category: str, suite: str, report_file: Path | None, date: str,
                   run_id: str, attempt: str, server_url: str, repository: str,
                   commit: str, trigger: str, suite_outcome: str, token: str,
                   api_call=_api_call, sleep=time.sleep) -> str:
    if not token:
        raise ValueError("GH_TOKEN is required to publish daily reports")
    _validate_identity(suite, run_id, attempt)
    if category not in {"ft", "pf"}:
        raise ValueError("category must be ft or pf")
    missing_report = report_file is None or not report_file.is_file()
    report_text = ""
    if not missing_report and report_file is not None:
        try:
            report_text = report_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise RuntimeError(f"cannot read report file: {exc.__class__.__name__}") from None
    elif report_file is None:
        missing_report = True
    secrets = [
        value for key, value in os.environ.items()
        if re.search(r"(?:TOKEN|SECRET|PASSWORD|ACCESS_KEY|PRIVATE_KEY)", key, re.IGNORECASE)
    ]
    identity, section = render_section(
        category=category, date=date, suite=suite, run_id=run_id, attempt=attempt,
        report_text=report_text, server_url=server_url, repository=repository,
        commit=commit, trigger=trigger, suite_outcome=suite_outcome, secrets=secrets,
        missing_report=missing_report,
    )
    path = f"repos/{TARGET_REPOSITORY}/contents/reports/{category}/{date}.md"
    for retry in range(MAX_ATTEMPTS):
        remote = api_call("GET", path, token)
        sha = remote.get("sha") if remote else None
        current = _decode_remote_content(remote) if remote else None
        updated = merge_daily_report(current, category=category, date=date,
                                     identity=identity, section=section)
        if current == updated:
            return f"reports/{category}/{date}.md (unchanged)"
        payload = build_upload_payload(date, category, suite, updated, sha)
        body = {key: value for key, value in payload.items() if key != "path"}
        try:
            api_call("PUT", path, token, body)
            return f"reports/{category}/{date}.md"
        except GitHubAPIError as exc:
            if exc.status not in {409, 422} or retry == MAX_ATTEMPTS - 1:
                raise
            sleep(min(0.25 * (2 ** retry), 2.0))
    raise RuntimeError("could not update daily report after concurrent changes")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--category", choices=("ft", "pf"), required=True)
    parser.add_argument("--suite", default=os.environ.get("SUITE", ""))
    parser.add_argument("--report-file", default=os.environ.get("REPORT_FILE", ""))
    args = parser.parse_args()
    try:
        date = _date_from_environment(os.environ.get("REPORT_DATE"))
        published = publish_report(
            category=args.category,
            suite=args.suite,
            report_file=Path(args.report_file) if args.report_file else None,
            date=date,
            run_id=os.environ.get("GITHUB_RUN_ID", ""),
            attempt=os.environ.get("GITHUB_RUN_ATTEMPT", ""),
            server_url=os.environ.get("GITHUB_SERVER_URL", ""),
            repository=os.environ.get("GITHUB_REPOSITORY", ""),
            commit=os.environ.get("GITHUB_SHA", ""),
            trigger=os.environ.get("GITHUB_EVENT_NAME", ""),
            suite_outcome=os.environ.get("SUITE_OUTCOME", ""),
            token=os.environ.get("GH_TOKEN", ""),
        )
    except (GitHubAPIError, OSError, RuntimeError, ValueError) as exc:
        print(f"daily report publishing failed: {exc}", file=sys.stderr)
        return 1
    print(f"Published {published}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
