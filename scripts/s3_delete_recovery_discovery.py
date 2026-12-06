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
DELETE_RECOVERY = re.compile(r"delete[_ ]recovery", re.IGNORECASE)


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


def wait_for_violations(root, seconds):
    deadline = time.monotonic() + seconds
    while True:
        violations = deferred_source_violations(log_text(root))
        if violations or time.monotonic() >= deadline:
            return violations
        time.sleep(0.2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustfs-bin", type=Path, required=True)
    parser.add_argument("--settle-seconds", type=float, default=10.0)
    args = parser.parse_args()

    credentials = Credentials("local-delete-recovery", secrets.token_hex(24))
    with tempfile.TemporaryDirectory(prefix="rustfs-delete-recovery-") as temporary:
        root = Path(temporary)
        # The image creates these under /data. Discovery must not take them for buckets.
        for name in ("events", "audit"):
            (root / "data" / ".rustfs" / name).mkdir(parents=True)
        with local_rustfs(args.rustfs_bin, credentials, root, {"NO_PROXY": "*", "no_proxy": "*"}) as port:
            config = Config(signature_version="s3v4", s3={"addressing_style": "path"}, proxies={},
                            retries={"total_max_attempts": 1}, connect_timeout=3, read_timeout=12)
            with closing(boto3.client("s3", endpoint_url=f"http://{HOST}:{port}", region_name=REGION,
                                      aws_access_key_id=credentials.access_key,
                                      aws_secret_access_key=credentials.secret_key, config=config)) as client:
                client.create_bucket(Bucket=BUCKET)
                client.put_object(Bucket=BUCKET, Key="control", Body=b"control")
            violations = wait_for_violations(root, args.settle_seconds)
            if violations:
                raise RuntimeError(
                    "delete recovery treated a non-bucket directory as a bucket: "
                    f"{json.dumps(violations)}"
                )
            print(json.dumps({
                "case_id": CASE_ID,
                "deferred_source_violations": [],
                "settle_seconds": args.settle_seconds,
                "bucket": BUCKET,
            }))


if __name__ == "__main__":
    main()
