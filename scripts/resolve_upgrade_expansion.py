#!/usr/bin/env python3
"""Resolve upgrade versions to one pinned plan for every execution environment."""

import argparse
import json
from pathlib import Path
import re
from urllib.parse import quote, urlencode

from .resolve_functional_candidate import api, require, resolve, sha

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = "rustfs/rustfs"
CLI_VERSION = "0.1.38"


def release(tag, repository=UPSTREAM):
    require(re.fullmatch(r"v?\d+\.\d+\.\d+(?:[-.][A-Za-z0-9.-]+)?", tag), f"Invalid release version: {tag}")
    encoded = quote(tag, safe="")
    document = api(f"repos/{repository}/releases/tags/{encoded}")
    require(document.get("tag_name") == tag and not document.get("draft"), f"Release {tag} is unavailable")
    if repository == UPSTREAM:
        names = (
            (f"rustfs-linux-x86_64-gnu-v{tag.removeprefix('v')}.zip", "zip"),
            (f"rustfs_{tag.removeprefix('v').replace('-', '.')}_amd64.deb", "deb"),
        )
    else:
        names = ((f"rustfs-cli-linux-amd64-gnu-{tag}.tar.gz", "tar.gz"),)
    for name, kind in names:
        for asset in document["assets"]:
            if asset["name"] != name:
                continue
            digest = asset.get("digest", "").removeprefix("sha256:")
            require(sha(digest, 64), f"{tag} asset {name} is missing a GitHub SHA-256")
            commit = api(f"repos/{repository}/commits/{encoded}")["sha"]
            require(sha(commit), f"Release {tag} did not resolve to a commit")
            return {"version": tag.removeprefix("v"), "source_sha": commit, "format": kind,
                    "url": asset["browser_download_url"], "sha256": digest}
    raise ValueError(f"{repository} {tag} lacks a versioned Linux amd64 release package")


def version(selector, directory, role):
    if selector.startswith("validation"):
        require(role == "target", "Validation packages are only supported as the target")
        match = re.fullmatch(r"validation:([1-9]\d*):([1-9]\d*)", selector)
        require(match is not None, "Use validation:<run>:<attempt> for an exact staging package")
        run, attempt = map(int, match.groups())
        manifest = resolve(run, attempt, allow_validation=True)["manifest"]
        require(manifest.get("channel") == "validation", "Selected build is not a validation package")
        return {
            "url": manifest["package_url"], "sha256": manifest["package_sha256"],
            "source_sha": manifest["source_sha"], "format": "deb",
        }
    if not selector.startswith("nightly"):
        return release(selector)
    match = re.fullmatch(r"nightly(?::([1-9]\d*)(?::([1-9]\d*))?|@([a-f0-9]{40}))?", selector)
    require(match is not None, "Use nightly, nightly:<run>[:<attempt>] or nightly@<full-commit>")
    run, attempt, requested_sha = match.groups()
    if run is None:
        query = {"branch": "main", "status": "success", "per_page": 20}
        if requested_sha:
            query["head_sha"] = requested_sha
        endpoint = f"repos/{UPSTREAM}/actions/workflows/nightly-gnu.yml/runs"
        candidates = api(endpoint + "?" + urlencode(query))["workflow_runs"]
        # Scheduled builds always use the main source. A manual build can use a different source ref.
        matches = [row for row in candidates if requested_sha or row.get("event") == "schedule"]
        require(matches, f"No successful main nightly matches {selector}")
        run, attempt = matches[0]["id"], matches[0]["run_attempt"]
    elif attempt is None:
        attempt = api(f"repos/{UPSTREAM}/actions/runs/{run}")["run_attempt"]
    manifest = resolve(int(run), int(attempt))["manifest"]
    require(manifest.get("source_ref") == "main", "Selected nightly did not build main")
    require(requested_sha is None or manifest["source_sha"] == requested_sha, "Nightly source commit differs")
    filename = f"{role}-nightly.json"
    (directory / filename).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return {"nightly_manifest": filename}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-version", required=True)
    parser.add_argument("--to-version", required=True)
    parser.add_argument("--coverage", choices=("core", "full", "legacy-admin-admission"), default="full")
    parser.add_argument("--case", help="Run one case in place of the selected coverage preset")
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--fixture-runtime", choices=("ubuntu-24.04", "ubuntu-26.04"), default="ubuntu-24.04")
    args = parser.parse_args(argv)
    if args.fixture_runtime == "ubuntu-26.04" and not args.to_version.startswith("validation:"):
        parser.error("Ubuntu 26.04 is an opt-in runtime for staged validation packages")
    if args.case:
        from .validation_pool.upgrade_expansion import CASES, RC_CASES

        if args.case not in CASES:
            parser.error(f"Unknown upgrade case: {args.case}")
    args.output_dir.mkdir(parents=True, exist_ok=False)
    plan = json.loads((ROOT / "examples/beta11-to-main-nightly.json").read_text(encoding="utf-8"))
    plan["source"] = version(args.from_version, args.output_dir, "source")
    plan["target"] = version(args.to_version, args.output_dir, "target")
    if args.fixture_runtime == "ubuntu-26.04":
        from .validation_pool.upgrade_expansion import UBUNTU_26_04_FIXTURE

        plan["fixture_image"] = UBUNTU_26_04_FIXTURE
    if args.case:
        plan["cases"] = [args.case]
        if args.coverage == "full" or args.case in RC_CASES:
            plan["rc"] = release(f"v{CLI_VERSION}", "rustfs/cli")
    elif args.coverage == "full":
        from .validation_pool.upgrade_expansion import FULL_CASES

        plan["cases"] = list(FULL_CASES)
        plan["rc"] = release(f"v{CLI_VERSION}", "rustfs/cli")
    elif args.coverage == "legacy-admin-admission":
        from .validation_pool.upgrade_admin_admission import LEGACY_MANAGEMENT_CASES

        plan["cases"] = list(LEGACY_MANAGEMENT_CASES)
        plan["contexts"] = ["original"]
    (args.output_dir / "plan.json").write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
