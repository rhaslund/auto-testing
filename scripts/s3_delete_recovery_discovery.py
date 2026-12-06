#!/usr/bin/env python3
"""Verify delete recovery discovery ignores non-bucket directories on a single drive."""

import argparse
from contextlib import closing
import json
from pathlib import Path
import re
import secrets
import tempfile
import time

import boto3
from botocore.config import Config
from botocore.credentials import Credentials

if __package__:
    from .local_rustfs import HOST, local_rustfs
else:
    from local_rustfs import HOST, local_rustfs


CASE_ID = "delete-recovery-discovery-non-bucket-dirs"
REGION = "us-east-1"
BUCKET = "delete-recovery-discovery"
DEFERRED_SOURCES = re.compile(r"""deferred_sources["']?\s*[:=]\s*(\d+)""")
PENDING_KEYS = re.compile(r"""pending_keys["']?\s*[:=]\s*(\d+)""")
COMPLETED_SCANS = re.compile(r"""completed_scans["']?\s*[:=]\s*(\d+)""")
DELETE_RECOVERY = re.compile(r"delete[_ ]recovery", re.IGNORECASE)
DISCOVERY_COMPLETE = "discovery_complete"


def deferred_source_violations(text):
    """Return delete-recovery lines that report a nonzero deferred source count."""
    violations = []
    for line in text.splitlines():
        if DELETE_RECOVERY.search(line) is None:
            continue
        match = DEFERRED_SOURCES.search(line)
        if match is None:
            continue
        count = int(match.group(1))
        if count > 0:
            violations.append({"deferred_sources": count, "line": line.strip()[:300]})
    return violations


def discovery_complete_record(text):
    """Return the full-sweep completion event, including its counters, if present."""
    for line in text.splitlines():
        if DELETE_RECOVERY.search(line) is None or DISCOVERY_COMPLETE not in line:
            continue
        deferred = DEFERRED_SOURCES.search(line)
        pending = PENDING_KEYS.search(line)
        completed = COMPLETED_SCANS.search(line)
        if deferred is None or pending is None or completed is None:
            continue
        return {
            "deferred_sources": int(deferred.group(1)),
            "pending_keys": int(pending.group(1)),
            "completed_scans": int(completed.group(1)),
            "line": line.strip()[:300],
        }
    return None


def log_text(root):
    """Return the process stdout and OBS log files, which may hold the warning."""
    sources = [root / "server.log"]
    logs = root / "logs"
    if logs.is_dir():
        sources.extend(path for path in logs.rglob("*") if path.is_file())
    texts = []
    for path in sources:
        try:
            texts.append(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            pass
    return "\n".join(texts)


def reset_logs(root):
    """Truncate the logs so a completion from an earlier server phase cannot be reused."""
    (root / "server.log").write_text("", encoding="utf-8")
    logs = root / "logs"
    if logs.is_dir():
        for path in logs.rglob("*"):
            if path.is_file():
                path.write_text("", encoding="utf-8")


def wait_for_discovery(root, seconds):
    """Wait for a clean completed sweep, failing on a violation, empty scan, or stall."""
    deadline = time.monotonic() + seconds
    while True:
        text = log_text(root)
        violations = deferred_source_violations(text)
        if violations:
            raise RuntimeError(
                "delete recovery reported deferred sources (expected none with only non-bucket "
                f".rustfs directories): {json.dumps(violations)}"
            )
        complete = discovery_complete_record(text)
        if complete is not None:
            if complete["completed_scans"] == 0:
                raise RuntimeError(f"delete recovery completed without scanning a source: {complete}")
            return complete
        if time.monotonic() >= deadline:
            raise RuntimeError(
                "delete recovery discovery did not complete a clean full sweep within "
                f"{seconds:g}s; the scheduler may not run, have sources, or flush its log"
            )
        time.sleep(0.2)


def s3_client(port, credentials):
    config = Config(signature_version="s3v4", s3={"addressing_style": "path"}, proxies={},
                    retries={"total_max_attempts": 1}, connect_timeout=3, read_timeout=12)
    return boto3.client("s3", endpoint_url=f"http://{HOST}:{port}", region_name=REGION,
                        aws_access_key_id=credentials.access_key,
                        aws_secret_access_key=credentials.secret_key, config=config)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustfs-bin", type=Path, required=True)
    parser.add_argument("--settle-seconds", type=float, default=20.0)
    args = parser.parse_args()

    credentials = Credentials("local-delete-recovery", secrets.token_hex(24))
    with tempfile.TemporaryDirectory(prefix="rustfs-delete-recovery-") as temporary:
        root = Path(temporary)
        # The image creates these under /data. Discovery must not take them for buckets.
        for name in ("events", "audit"):
            (root / "data" / ".rustfs" / name).mkdir(parents=True)

        # Phase 1: create the control bucket. The bucket must exist before the
        # discovery process starts, because startup performs one full sweep and
        # the next anti-entropy sweep is an hour away.
        with local_rustfs(args.rustfs_bin, credentials, root, {"NO_PROXY": "*", "no_proxy": "*"}) as port:
            with closing(s3_client(port, credentials)) as client:
                client.create_bucket(Bucket=BUCKET)
                client.put_object(Bucket=BUCKET, Key="control", Body=b"control")

        # Phase 2: restart with the control bucket and the non-bucket .rustfs
        # directories present. Require a clean completed sweep that scanned at
        # least one source, and a healthy server; absence of a warning is not
        # evidence that discovery ran.
        reset_logs(root)
        discovery_env = {"NO_PROXY": "*", "no_proxy": "*", "RUSTFS_OBS_LOGGER_LEVEL": "info"}
        with local_rustfs(args.rustfs_bin, credentials, root, discovery_env) as port:
            with closing(s3_client(port, credentials)) as client:
                complete = wait_for_discovery(root, args.settle_seconds)
                body = client.get_object(Bucket=BUCKET, Key="control")["Body"].read()

        if complete["deferred_sources"] != 0:
            raise RuntimeError(f"discovery completed with deferred sources: {complete}")
        if complete["pending_keys"] != 0:
            raise RuntimeError(f"discovery completed with pending delete-recovery keys: {complete}")
        if complete["completed_scans"] == 0:
            raise RuntimeError(f"discovery completed without scanning a source: {complete}")
        if body != b"control":
            raise RuntimeError(f"control object changed after discovery: {body!r}")

        print(json.dumps({
            "case_id": CASE_ID,
            "deferred_source_violations": [],
            "discovery_complete": {
                "deferred_sources": complete["deferred_sources"],
                "pending_keys": complete["pending_keys"],
                "completed_scans": complete["completed_scans"],
            },
            "settle_seconds": args.settle_seconds,
            "bucket": BUCKET,
            "control_bytes": len(body),
        }))


if __name__ == "__main__":
    main()
