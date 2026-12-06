#!/usr/bin/env python3
"""Verify CI workflow trigger paths cover every hash-locked validation review file."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Iterable
import unittest


ROOT = Path(__file__).resolve().parent
WORKFLOW_PATH = ROOT / ".github/workflows/validation-catalog-tests.yml"
PR_SMOKE_WORKFLOW_PATH = ROOT / ".github/workflows/rustfs-pr-smoke.yml"
REVIEW_PATH = ROOT / "validation-migration-review.json"
CATALOG_PATH = ROOT / "validation-cases.json"

GOVERNANCE_FILES = (
    "validation-cases.json",
    "validation-migration-review.json",
    "scripts/validation_migration_review.py",
    "scripts/validation_catalog.py",
    "scripts/validation_heal/recipes.json",
    ".github/workflows/validation-catalog-tests.yml",
    ".github/workflows/rustfs-pr-smoke.yml",
    "test_validation_workflow_paths.py",
)


def _strip_yaml_comment(line: str) -> str:
    """Remove an unquoted trailing YAML comment."""
    in_single = False
    in_double = False
    escaped = False
    for index, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index].rstrip()
    return line.rstrip()


def _parse_yaml_scalar(raw: str) -> str:
    """Decode a single-quoted, double-quoted, or unquoted YAML scalar."""
    value = raw.strip()
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        return value[1:-1].replace("''", "'")
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        inner = value[1:-1]
        out: list[str] = []
        i = 0
        while i < len(inner):
            if inner[i] == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                escapes = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
                out.append(escapes.get(nxt, nxt))
                i += 2
            else:
                out.append(inner[i])
                i += 1
        return "".join(out)
    return value


def _split_flow_sequence(raw: str) -> list[str]:
    """Parse a YAML flow sequence like `[a, 'b', "c"]` into decoded scalars."""
    text = raw.strip()
    if not (text.startswith("[") and text.endswith("]")):
        raise ValueError(f"invalid YAML flow sequence: {raw!r}")
    inner = text[1:-1].strip()
    if not inner:
        return []
    items: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    for ch in inner:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_double:
            buf.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
        elif ch == '"':
            in_double = True
            buf.append(ch)
        elif ch == ",":
            items.append(_parse_yaml_scalar("".join(buf)))
            buf = []
        else:
            buf.append(ch)
    if buf:
        items.append(_parse_yaml_scalar("".join(buf)))
    return items


def parse_workflow_path_filters(workflow_text: str) -> dict[str, dict[str, list[str]]]:
    """Extract `paths` / `paths-ignore` lists per event under a workflow's `on:` block."""
    lines = workflow_text.splitlines()
    on_index = None
    on_inline = ""
    for index, raw_line in enumerate(lines):
        cleaned = _strip_yaml_comment(raw_line)
        if not cleaned or raw_line[0].isspace():
            continue
        match = re.match(r"^(?:on|'on'|\"on\")\s*:(.*)$", cleaned)
        if match:
            on_index = index
            on_inline = match.group(1).strip()
            break
    if on_index is None:
        raise ValueError("workflow has no top-level `on:` trigger block")

    if on_inline:
        if on_inline.startswith("["):
            return {event: {} for event in _split_flow_sequence(on_inline)}
        return {_parse_yaml_scalar(on_inline): {}}

    events: dict[str, dict[str, list[str]]] = {}
    event_indent: int | None = None
    current_event: str | None = None
    prop_indent: int | None = None
    active_filter: str | None = None
    active_filter_indent: int | None = None

    i = on_index + 1
    while i < len(lines):
        raw_line = lines[i]
        cleaned = _strip_yaml_comment(raw_line)
        if not cleaned:
            i += 1
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 0:
            break

        stripped = cleaned.strip()

        if event_indent is None:
            event_indent = indent

        if indent == event_indent:
            prop_indent = None
            active_filter = None
            active_filter_indent = None
            if stripped.startswith("- "):
                event_name = _parse_yaml_scalar(stripped[2:])
                events[event_name] = {}
                current_event = None
            else:
                key, sep, _ = stripped.partition(":")
                if not sep:
                    raise ValueError(f"unexpected line in `on:` block: {raw_line!r}")
                current_event = _parse_yaml_scalar(key)
                events[current_event] = {}
            i += 1
            continue

        if current_event is None:
            i += 1
            continue

        if prop_indent is None:
            prop_indent = indent

        if active_filter is not None and active_filter_indent is not None:
            item_match = re.match(r"^-\s+(.*)$", stripped)
            if indent >= active_filter_indent and item_match:
                events[current_event][active_filter].append(_parse_yaml_scalar(item_match.group(1)))
                i += 1
                continue
            if indent <= active_filter_indent:
                active_filter = None
                active_filter_indent = None

        if indent == prop_indent and active_filter is None:
            key, sep, rest = stripped.partition(":")
            if sep:
                prop = _parse_yaml_scalar(key)
                if prop in ("paths", "paths-ignore"):
                    value = rest.strip()
                    if value.startswith("["):
                        flow_parts = [value]
                        while not flow_parts[-1].rstrip().endswith("]"):
                            i += 1
                            if i >= len(lines):
                                raise ValueError(f"unterminated flow list for `{prop}`")
                            flow_parts.append(_strip_yaml_comment(lines[i]).strip())
                        events[current_event][prop] = _split_flow_sequence(" ".join(flow_parts))
                    elif not value:
                        events[current_event][prop] = []
                        active_filter = prop
                        active_filter_indent = indent
                    else:
                        events[current_event][prop] = [_parse_yaml_scalar(value)]
        i += 1

    return events


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a GitHub Actions path filter glob pattern to an anchored regex.

    Follows GitHub Actions filter pattern rules:
    - `*` matches zero or more characters except `/`
    - `**` matches zero or more characters including `/` (`**/` matches zero or more directories)
    - `?` matches zero or one of the preceding character
    - `+` matches one or more of the preceding character
    - `[...]` matches a character class (with `[!...]` / `[^...]` negation)
    - `\\x` escapes a literal character
    """
    out = [r"\A"]
    i = 0
    length = len(pattern)
    while i < length:
        ch = pattern[i]
        if ch == "\\" and i + 1 < length:
            out.append(re.escape(pattern[i + 1]))
            i += 2
        elif ch == "*":
            if i + 1 < length and pattern[i + 1] == "*":
                if i + 2 < length and pattern[i + 2] == "/" and (i == 0 or pattern[i - 1] == "/"):
                    out.append("(?:.*/)?")
                    i += 3
                else:
                    out.append(".*")
                    i += 2
            else:
                out.append("[^/]*")
                i += 1
        elif ch in ("?", "+"):
            if len(out) > 1 and out[-1][-1] not in ("*", "?", "+"):
                out.append(ch)
            else:
                out.append(re.escape(ch))
            i += 1
        elif ch == "[":
            j = i + 1
            if j < length and pattern[j] in ("!", "^"):
                j += 1
            if j < length and pattern[j] == "]":
                j += 1
            while j < length and pattern[j] != "]":
                if pattern[j] == "\\" and j + 1 < length:
                    j += 2
                else:
                    j += 1
            if j >= length:
                out.append(re.escape(ch))
                i += 1
            else:
                body = pattern[i + 1 : j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body + "]")
                i = j + 1
        else:
            out.append(re.escape(ch))
            i += 1
    out.append(r"\Z")
    return re.compile("".join(out))


def _normalize_repo_path(path: str) -> str:
    normalized = path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized


def matches_path_filter(
    path: str,
    *,
    paths: list[str] | None = None,
    paths_ignore: list[str] | None = None,
) -> bool:
    """Evaluate GitHub Actions `paths` or `paths-ignore` filters sequentially."""
    candidate = _normalize_repo_path(path)
    if paths is not None and paths_ignore is not None:
        raise ValueError("workflow trigger cannot declare both `paths` and `paths-ignore`")
    if paths is not None:
        matched = False
        for raw_pattern in paths:
            negated = raw_pattern.startswith("!")
            pattern = raw_pattern[1:] if negated else raw_pattern
            if glob_to_regex(pattern).fullmatch(candidate):
                matched = not negated
        return matched
    if paths_ignore is not None:
        ignored = False
        for raw_pattern in paths_ignore:
            negated = raw_pattern.startswith("!")
            pattern = raw_pattern[1:] if negated else raw_pattern
            if glob_to_regex(pattern).fullmatch(candidate):
                ignored = not negated
        return not ignored
    return True


def find_unguarded_paths(
    required_paths: Iterable[str],
    event_filter: dict[str, list[str]],
) -> list[str]:
    """Return sorted required paths that would NOT trigger the given event filter."""
    paths = event_filter.get("paths")
    paths_ignore = event_filter.get("paths-ignore")
    return sorted(
        path
        for path in set(required_paths)
        if not matches_path_filter(path, paths=paths, paths_ignore=paths_ignore)
    )


class ValidationWorkflowPathsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.triggers = parse_workflow_path_filters(self.workflow_text)
        self.review = json.loads(REVIEW_PATH.read_text(encoding="utf-8"))
        self.catalog = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))

    def test_all_reviewed_files_trigger_validation_catalog_workflow(self) -> None:
        reviewed_files = list(self.review["reviewed_files"].keys())
        self.assertTrue(reviewed_files, "validation-migration-review.json has no reviewed_files")

        for event in ("pull_request", "push"):
            with self.subTest(event=event):
                self.assertIn(event, self.triggers)
                self.assertIn("paths", self.triggers[event])
                unguarded = find_unguarded_paths(reviewed_files, self.triggers[event])
                self.assertEqual(
                    [],
                    unguarded,
                    f"{WORKFLOW_PATH.name} `on.{event}.paths` misses hash-locked reviewed_files: {unguarded}",
                )

        self.assertEqual(
            self.triggers["pull_request"]["paths"],
            self.triggers["push"]["paths"],
            "pull_request.paths and push.paths must stay synchronized",
        )

    def test_catalog_governance_and_reuse_suites_trigger_validation_catalog_workflow(self) -> None:
        reuse_suites = {
            suite
            for key in ("modules", "local_modules")
            for module in self.catalog.get(key, [])
            for case in module.get("cases", [])
            for suite in case.get("reuse_candidates", {}).get("suites", [])
        }
        required = set(GOVERNANCE_FILES) | reuse_suites
        for event in ("pull_request", "push"):
            with self.subTest(event=event):
                unguarded = find_unguarded_paths(required, self.triggers[event])
                self.assertEqual(
                    [],
                    unguarded,
                    f"{WORKFLOW_PATH.name} `on.{event}.paths` misses catalog/governance paths: {unguarded}",
                )

    def test_unguarded_reviewed_file_is_caught(self) -> None:
        synthetic_unguarded = [
            "rustfs-untracked-suite-test.sh",
            "scripts/untracked_review_helper.py",
            "docs/untracked-migration-note.md",
            "nested/test_validation_must_not_cross_slash.py",
        ]
        synthetic_reviewed = list(self.review["reviewed_files"].keys()) + synthetic_unguarded
        for event in ("pull_request", "push"):
            with self.subTest(event=event):
                unguarded = find_unguarded_paths(synthetic_reviewed, self.triggers[event])
                self.assertEqual(sorted(synthetic_unguarded), unguarded)

    def test_negated_path_filter_and_paths_ignore_expose_unguarded_files(self) -> None:
        negated_workflow = """
name: Synthetic Negation Gate
on:
  pull_request:
    paths:
      - 'scripts/validation_heal/**'
      - '!scripts/validation_heal/recipes.json'
  push:
    branches: [main]
    paths-ignore:
      - "docs/**"
"""
        triggers = parse_workflow_path_filters(negated_workflow)
        self.assertEqual(
            ["scripts/validation_heal/recipes.json"],
            find_unguarded_paths(
                ["scripts/validation_heal/schema.py", "scripts/validation_heal/recipes.json"],
                triggers["pull_request"],
            ),
        )
        self.assertEqual(
            ["docs/validation-migration-map.md"],
            find_unguarded_paths(
                ["docs/validation-migration-map.md", "rustfs-kms-test.sh"],
                triggers["push"],
            ),
        )

    def test_glob_matching_and_yaml_parser_semantics(self) -> None:
        # Exact path
        self.assertTrue(matches_path_filter("rustfs-kms-test.sh", paths=["rustfs-kms-test.sh"]))
        self.assertFalse(matches_path_filter("sub/rustfs-kms-test.sh", paths=["rustfs-kms-test.sh"]))
        self.assertFalse(matches_path_filter("rustfs-kms-test.sh.bak", paths=["rustfs-kms-test.sh"]))

        # Single star `*` must not cross `/`
        self.assertTrue(matches_path_filter("test_validation_ilm.py", paths=["test_validation_*.py"]))
        self.assertFalse(matches_path_filter("sub/test_validation_ilm.py", paths=["test_validation_*.py"]))
        self.assertFalse(matches_path_filter("test_validation_a/b.py", paths=["test_validation_*.py"]))

        # Double star `**` crosses `/` and `**/` matches zero or more directories
        self.assertTrue(matches_path_filter("scripts/validation_heal/a.py", paths=["scripts/validation_heal/**"]))
        self.assertTrue(matches_path_filter("scripts/validation_heal/sub/b.py", paths=["scripts/validation_heal/**"]))
        self.assertFalse(matches_path_filter("scripts/validation_heal_extra/a.py", paths=["scripts/validation_heal/**"]))
        self.assertTrue(matches_path_filter("foo.py", paths=["**/foo.py"]))
        self.assertTrue(matches_path_filter("a/b/foo.py", paths=["**/foo.py"]))
        self.assertFalse(matches_path_filter("barfoo.py", paths=["**/foo.py"]))
        self.assertTrue(matches_path_filter("a/b.py", paths=["a/**/b.py"]))
        self.assertTrue(matches_path_filter("a/x/y/b.py", paths=["a/**/b.py"]))

        # Ordered negation and re-inclusion
        ordered_patterns = ["docs/**", "!docs/*.md", "docs/keep.md"]
        self.assertFalse(matches_path_filter("docs/drop.md", paths=ordered_patterns))
        self.assertTrue(matches_path_filter("docs/keep.md", paths=ordered_patterns))
        self.assertTrue(matches_path_filter("docs/sub/file.txt", paths=ordered_patterns))

        # Character classes, `?`, `+`, and escaped metacharacters
        self.assertTrue(matches_path_filter("case1.py", paths=["case[0-9].py"]))
        self.assertFalse(matches_path_filter("casea.py", paths=["case[0-9].py"]))
        self.assertTrue(matches_path_filter("Octcat", paths=["Octo?cat"]))
        self.assertTrue(matches_path_filter("Octocat", paths=["Octo?cat"]))
        self.assertTrue(matches_path_filter("collor", paths=["col+or"]))
        self.assertTrue(matches_path_filter("a*b.txt", paths=[r"a\*b.txt"]))
        self.assertFalse(matches_path_filter("axxb.txt", paths=[r"a\*b.txt"]))

        # Flow sequence, comments, and nested non-filter `paths` keys in YAML
        flow_workflow = """
on:
  pull_request:
    paths: [validation-cases.json, 'scripts/validation_*.py', "docs/**"] # inline
  workflow_dispatch:
    inputs:
      paths:
        description: Optional path override
"""
        parsed = parse_workflow_path_filters(flow_workflow)
        self.assertEqual(
            ["validation-cases.json", "scripts/validation_*.py", "docs/**"],
            parsed["pull_request"]["paths"],
        )
        self.assertEqual({}, parsed["workflow_dispatch"])

    def test_workflows_wire_migration_review_and_governance_paths(self) -> None:
        self.assertIn("scripts/validation_catalog.py check", self.workflow_text)
        self.assertIn("scripts/validation_migration_review.py --require-complete", self.workflow_text)
        self.assertIn("test_validation_*.py", self.workflow_text)

        smoke_text = PR_SMOKE_WORKFLOW_PATH.read_text(encoding="utf-8")
        smoke_triggers = parse_workflow_path_filters(smoke_text)
        self.assertIn("pull_request", smoke_triggers)
        self.assertEqual(
            [],
            find_unguarded_paths(
                ["validation-cases.json", "validation-migration-review.json"],
                smoke_triggers["pull_request"],
            ),
        )


if __name__ == "__main__":
    unittest.main()
