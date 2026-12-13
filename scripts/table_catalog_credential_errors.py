#!/usr/bin/env python3
"""Check TBL-106 credential errors on the Iceberg catalog and S3 endpoints."""

import argparse
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import os
import secrets
import sys
import time
from urllib.parse import urlencode

from lib.s3_sigv4 import CaseFailed, SigV4Client, require_error, require_status, xml_find_text


def assume_role(owner, duration):
    body = urlencode({
        "Action": "AssumeRole", "Version": "2011-06-15",
        "RoleArn": "arn:aws:iam::123456789012:role/test",
        "RoleSessionName": "tbl-106", "DurationSeconds": duration,
    }).encode()
    response = owner.request("POST", "/", service="sts", body=body,
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
    if response.status != 200:
        raise CaseFailed(f"AssumeRole failed with HTTP {response.status}")
    try:
        xml = response.xml()
    except CaseFailed:
        raise CaseFailed("AssumeRole returned an invalid XML response") from None
    key, secret, token, expires = (xml_find_text(xml, field) for field in
                                   ("AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration"))
    if not all((key, secret, token, expires)):
        raise CaseFailed("AssumeRole returned incomplete session credentials")
    expiration = datetime.fromisoformat(expires.replace("Z", "+00:00"))
    date = response.header("date")
    server_now = parsedate_to_datetime(date) if date else datetime.now(timezone.utc)
    if expiration.tzinfo is None:
        raise CaseFailed("STS Expiration has no timezone")
    remaining = (expiration - server_now).total_seconds()
    if not 0 < remaining <= duration + 5:
        raise CaseFailed("AssumeRole returned an unexpected Expiration")
    return owner.with_credentials(key, secret, session_token=token), time.monotonic() + remaining


def check_catalog(client, prefixes, expected, label):
    for prefix in prefixes:
        path = f"{prefix.rstrip('/')}/v1/config"
        response = client.request("GET", path)
        require_status(response, expected, f"{label} {path}")
        if expected == 401:
            error = response.json().get("error", {})
            if (error.get("code"), error.get("type")) != (401, "NotAuthorizedException"):
                raise CaseFailed(f"{label} {path}: unexpected Iceberg error code or type: {error.get('code')}, {error.get('type')}")
        elif "overrides" not in response.json():
            raise CaseFailed(f"{label} {path}: missing catalog configuration")


def run(owner, prefixes):
    unknown = owner.with_credentials(secrets.token_hex(10).upper(), secrets.token_hex(20))
    require_error(unknown.request("GET", "/"), 403, ["InvalidAccessKeyId"], "unknown key on S3")
    check_catalog(unknown, prefixes, 401, "unknown key")

    # Separate expiration times allow observation of ExpiredToken even if IAM removes
    # one session record just as the session expires.
    sessions = [assume_role(owner, duration) for duration in (900, 930)]
    for session, _ in sessions:
        require_status(session.request("GET", "/"), 200, "active session on S3")
        check_catalog(session, prefixes, 200, "active session")
    print("Waiting for the STS Expiration returned by the server", flush=True)
    for session, expiration in sessions:
        time.sleep(max(0, expiration - time.monotonic()))
        response = session.request("GET", "/")
        deadline = time.monotonic() + 5
        while response.status == 200 and time.monotonic() < deadline:
            time.sleep(0.2)
            response = session.request("GET", "/")
        if response.status == 403:
            require_error(response, 403, ["InvalidAccessKeyId"], "removed session on S3")
            check_catalog(session, prefixes, 401, "removed session")
            continue
        require_error(response, 400, ["ExpiredToken"], "expired session on S3")
        check_catalog(session, prefixes, 401, "expired session")
        # Confirm the record still existed during both catalog requests.
        after = session.request("GET", "/")
        if after.status == 403:
            require_error(after, 403, ["InvalidAccessKeyId"], "removed session on S3")
            continue
        require_error(after, 400, ["ExpiredToken"], "expired session on S3")
        break
    else:
        raise CaseFailed("Both session records were removed before S3 returned ExpiredToken")
    fresh, _ = assume_role(owner, 900)
    check_catalog(fresh, prefixes, 200, "renewed session")
    print("Unknown and expired credentials returned 401 on both catalog prefixes. S3 returned InvalidAccessKeyId (403) and ExpiredToken (400).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--region", required=True)
    parser.add_argument("--rest-path", required=True)
    parser.add_argument("--compat-path", required=True)
    args = parser.parse_args()
    try:
        run(SigV4Client(args.endpoint, os.environ["RUSTFS_ACCESS_KEY"], os.environ["RUSTFS_SECRET_KEY"], args.region),
            [args.rest_path, args.compat_path])
    except (CaseFailed, ValueError) as exc:
        sys.exit(str(exc))
