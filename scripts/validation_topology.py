#!/usr/bin/env python3
"""Record the running S3 endpoint and its actual servers and drives for a validation case."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

if __package__:
    from .validation_scanner_usage.client import Client, ProbeError, endpoint_url, utc_now
else:
    from validation_scanner_usage.client import Client, ProbeError, endpoint_url, utc_now


class RequestEvidence:
    """Only retain the request metadata. Admin info also contains host configuration."""

    def __init__(self):
        self.status = None
        self.request_id = None

    def save(self, stem, value):
        self.status = value.get("status")
        self.request_id = value.get("request_id")
        return "topology.json"


def profile_for(case_id):
    if case_id == "s3.basic-object-round-trip" or case_id.startswith("s3.compatibility."):
        return "single-1disk"
    if case_id.startswith(("source-procedure.table.", "source-procedure.upgrade.")):
        return "single-4disk"
    if case_id.startswith("source-procedure."):
        return "configured-endpoint"
    return None


def observe(document, profile, case_id=None):
    info = document.get("info", document) if isinstance(document, dict) else None
    servers = info.get("servers") if isinstance(info, dict) else None
    if not isinstance(servers, list) or not servers:
        raise ValueError("Admin info contains no servers")
    nodes = []
    for server in servers:
        name = server.get("endpoint") if isinstance(server, dict) else None
        disks = server.get("drives") if isinstance(server, dict) else None
        if not isinstance(disks, list) or not disks:
            raise ValueError(f"server {name} reported no drives")
        paths = []
        for disk in disks:
            if not isinstance(disk, dict) or disk.get("state") != "ok":
                raise ValueError(f"server {name} has a drive which is not online")
            paths.append(disk.get("path") or disk.get("endpoint"))
        nodes.append({"endpoint": name, "drives": paths})
    validate_servers(nodes, profile, case_id)
    return sorted(({"endpoint": node["endpoint"], "drives": sorted(node["drives"])} for node in nodes),
                  key=lambda node: node["endpoint"])


def validate_servers(nodes, profile, case_id=None):
    if not isinstance(nodes, list) or not nodes:
        raise ValueError("topology contains no servers")
    members = set()
    for node in nodes:
        name = node.get("endpoint") if isinstance(node, dict) else None
        if not isinstance(name, str) or not name or name in members:
            raise ValueError("missing or repeated server endpoint")
        members.add(name)
        paths = node.get("drives")
        if (not isinstance(paths, list) or not paths or any(not isinstance(p, str) or not p for p in paths)
                or len(paths) != len(set(paths))):
            raise ValueError(f"server {name} reported missing or repeated drives")
    expected = {"source-procedure.storage.stor-136": [1], "source-procedure.storage.stor-137": [4, 4, 4, 4]}.get(case_id)
    if profile == "single-1disk":
        expected = [1]
    elif profile == "single-4disk":
        expected = [4]
    observed = [len(node["drives"]) for node in nodes]
    if expected and observed != expected:
        raise ValueError(f"expected drives per server {expected}, observed {observed}")


def verify_observation(root, case_id, profile, digest):
    path = root / "evidence" / case_id / "topology.json"
    if not path.is_file() or not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("missing or unsafe topology evidence")
    observation = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(observation, dict) or observation.get("status") != "PASS" or observation.get("http_status") != 200
            or observation.get("case_id") != case_id or observation.get("profile") != profile_for(case_id)
            or observation.get("profile") != profile or observation.get("binary_sha256") != digest
            or not observation.get("observed_at")):
        raise ValueError("topology observation does not match the case, profile or running binary")
    endpoint_url(observation.get("endpoint"))
    validate_servers(observation.get("servers"), profile, case_id)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--binary-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    endpoint = endpoint_url(args.endpoint)
    if not re.fullmatch(r"[a-f0-9]{64}", args.binary_sha256):
        parser.error("running executable digest is missing")
    profile = profile_for(args.case_id)
    if profile is None:
        parser.error("case has no topology profile")
    evidence = RequestEvidence()
    result = {"case_id": args.case_id, "endpoint": endpoint, "profile": profile,
              "binary_sha256": args.binary_sha256, "observed_at": utc_now()}
    try:
        client = Client([endpoint], [endpoint], evidence)
        result["servers"] = observe(client.admin("/rustfs/admin/v3/info"), profile, args.case_id)
        result["status"] = "PASS"
    except (ProbeError, ValueError) as exc:
        result.update(status="FAIL", reason=str(exc))
    result.update(http_status=evidence.status, request_id=evidence.request_id)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
