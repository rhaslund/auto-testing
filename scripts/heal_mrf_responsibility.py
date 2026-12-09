#!/usr/bin/env python3
"""Observe a dedicated heal fixture through the cluster MRF management API."""

import argparse
import json
import os
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile
import time
from uuid import UUID

from lib.s3_sigv4 import CaseFailed, SigV4Client


ROOT = "/rustfs/admin/v4/heal/mrf/cluster/responsibilities"


def require(condition, message):
    if not condition:
        raise CaseFailed(message)


def save(path, evidence):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile("w", dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            json.dump(evidence, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def non_nil_uuid(value):
    try:
        return isinstance(value, str) and UUID(value).int != 0
    except ValueError:
        return False


def describe(record):
    return (f"owner={record.get('nodeId')} id={record.get('responsibilityId')} "
            f"source={record.get('sourceBucketIncarnationId')} object={record.get('object')} "
            f"status={record.get('status')}")


def get_page(client, path, query, expected_nodes, topology, deadline):
    remaining = deadline - time.monotonic()
    require(remaining > 0, "MRF observation deadline expired")
    response = client.request("GET", path, query=query, timeout=min(10, remaining))
    require(response.status == 200, f"MRF GET returned HTTP {response.status}")
    page = response.json()
    require(isinstance(page, dict) and page.get("contractVersion") == 1, "unexpected MRF cluster contract")
    require(page.get("expectedNodes") == expected_nodes, "cluster node count differs from the test topology")
    fingerprint = page.get("topologyFingerprint")
    require(isinstance(fingerprint, str) and fingerprint, "missing topology fingerprint")
    require(topology is None or fingerprint == topology, "cluster topology changed during observation")
    nodes = page.get("nodes")
    require(isinstance(nodes, list) and nodes, "MRF observation contains no nodes")
    for node in nodes:
        require(isinstance(node, dict) and isinstance(node.get("nodeId"), str) and node["nodeId"],
                "invalid node observation")
        if node.get("state") != "ok":
            code = (node.get("reply") or {}).get("code")
            raise CaseFailed(f"node {node['nodeId']} returned state={node.get('state')} code={code}")
    require(page.get("pageComplete") is True and "nextCursor" in page, "incomplete MRF observation")
    return page


def list_bucket(client, args, topology, deadline, evidence, *, object_key=None):
    seen_nodes, seen_cursors = set(), set()
    matches = []
    cursor = None
    while True:
        query = {"limit": "256"}
        if cursor is not None:
            query["cursor"] = cursor
        page = get_page(client, ROOT, query, args.expected_nodes, topology, deadline)
        topology = page["topologyFingerprint"]
        evidence["topologyFingerprint"] = topology
        evidence["pages"] += 1
        for node in page["nodes"]:
            owner = node["nodeId"]
            seen_nodes.add(owner)
            reply = node.get("reply") or {}
            require(reply.get("result") == "list", "expected a list reply from the MRF owner")
            snapshot = reply.get("snapshot") or {}
            require(snapshot.get("contractVersion") == 2 and snapshot.get("nodeLocal") is True,
                    "invalid MRF list snapshot")
            rows = snapshot.get("responsibilities")
            require(isinstance(rows, list), "missing responsibility list")
            for row in rows:
                require(isinstance(row, dict) and isinstance(row.get("bucket"), str)
                        and isinstance(row.get("object"), str), "invalid responsibility row")
                if row["bucket"] == args.bucket and (object_key is None or row["object"] == object_key):
                    matches.append(dict(row, nodeId=owner))
        evidence["nodes"] = sorted(seen_nodes)
        evidence["matchingRows"] = matches
        cursor = page["nextCursor"]
        if cursor is None:
            break
        require(isinstance(cursor, str) and cursor and cursor not in seen_cursors, "invalid or repeated MRF cursor")
        seen_cursors.add(cursor)
    require(len(seen_nodes) == args.expected_nodes, "MRF pagination did not cover every expected node")
    return matches


def get_responsibility(client, args, reference, topology, deadline):
    owner, identity = reference["nodeId"], reference["responsibilityId"]
    require(isinstance(owner, str) and owner and "/" not in owner and non_nil_uuid(identity),
            "invalid owner or responsibility ID")
    page = get_page(client, f"{ROOT}/{owner}/{identity}", {}, args.expected_nodes, topology, deadline)
    nodes = page["nodes"]
    require(len(nodes) == 1 and nodes[0]["nodeId"] == owner and page["nextCursor"] is None,
            "MRF ID lookup returned a different owner or a continuation")
    reply = nodes[0].get("reply") or {}
    require(reply.get("result") == "get", "expected a get reply from the MRF owner")
    observation = reply.get("observation") or {}
    require(observation.get("contractVersion") == 1 and "responsibility" in observation,
            "invalid MRF ID observation")
    row = observation["responsibility"]
    if row is not None:
        require(isinstance(row, dict) and row.get("responsibilityId") == identity
                and row.get("bucket") == args.bucket and row.get("object") == args.object
                and row.get("sourceBucketIncarnationId") == reference["sourceBucketIncarnationId"],
                "owner returned an unexpected responsibility identity")
    return observation


def capture(client, args, deadline, evidence, saved):
    rows = list_bucket(client, args, saved["topologyFingerprint"] if saved else None, deadline, evidence,
                       object_key=args.object)
    require(rows, "no parked MRF responsibility observed for the fixture yet")
    references = []
    for row in rows:
        source = row.get("sourceBucketIncarnationId")
        require(non_nil_uuid(source) and source == row.get("bucketIncarnationId"),
                f"fixture source incarnation is unknown or differs from the observed bucket: {describe(row)}")
        require(row.get("status") == "held_unverified_legacy", f"fixture is not held_unverified_legacy: {describe(row)}")
        reference = {key: row[key] for key in ("nodeId", "responsibilityId", "sourceBucketIncarnationId")}
        observation = get_responsibility(client, args, reference, evidence["topologyFingerprint"], deadline)
        evidence["lookups"].append(dict(reference, observation=observation))
        current = observation["responsibility"] or {}
        require(current.get("status") == "held_unverified_legacy" and current.get("bucketIncarnationId") == source,
                "fixture status or bucket incarnation changed during capture")
        references.append(reference)
    require(len({ref["sourceBucketIncarnationId"] for ref in references}) == 1,
            "fixture matches multiple source incarnations")
    references.sort(key=lambda ref: (ref["nodeId"], ref["responsibilityId"]))
    identity = {"bucket": args.bucket, "object": args.object, "nodes": evidence["nodes"],
                "topologyFingerprint": evidence["topologyFingerprint"], "responsibilities": references}
    require(saved is None or saved == identity, "refusing to replace a different captured fixture identity")
    return identity


def verify_absent(client, args, deadline, evidence, saved):
    for ref in saved["responsibilities"]:
        observation = get_responsibility(client, args, ref, saved["topologyFingerprint"], deadline)
        evidence["lookups"].append(dict(ref, observation=observation))
    # A still-live ID, including an unparked one, needs no cluster-wide list scan.
    for item in evidence["lookups"]:
        row = item["observation"]["responsibility"]
        if row is not None:
            evidence["detail"] = f"captured MRF responsibility still present: {describe(dict(row, nodeId=item['nodeId']))}"
            return False
    rows = list_bucket(client, args, saved["topologyFingerprint"], deadline, evidence)
    require(evidence["nodes"] == saved["nodes"], "cluster membership changed since capture")
    captured_sources = {ref["sourceBucketIncarnationId"] for ref in saved["responsibilities"]}
    for row in rows:
        source = row.get("sourceBucketIncarnationId")
        require(non_nil_uuid(source), f"bucket row has unknown source incarnation: {describe(row)}")
        if source in captured_sources:
            evidence["detail"] = f"original bucket generation still has a parked responsibility: {describe(row)}"
            return False
    return True


def run(args):
    require(args.expected_nodes > 0 and args.timeout_seconds > 0, "invalid observation limits")
    client = SigV4Client(args.endpoint, os.environ["AWS_ACCESS_KEY_ID"], os.environ["AWS_SECRET_ACCESS_KEY"],
                         region=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"),
                         session_token=os.environ.get("AWS_SESSION_TOKEN"))
    saved = None
    if args.identity_file.exists() or args.operation == "verify-absent":
        saved = json.loads(args.identity_file.read_text())
        require(saved.get("bucket") == args.bucket and saved.get("object") == args.object
                and isinstance(saved.get("responsibilities"), list) and saved["responsibilities"]
                and isinstance(saved.get("nodes"), list) and len(saved["nodes"]) == args.expected_nodes
                and saved.get("topologyFingerprint"), "captured identity does not describe this fixture")
        require(all(isinstance(ref, dict) and ref.get("nodeId") in saved["nodes"]
                    and non_nil_uuid(ref.get("responsibilityId"))
                    and non_nil_uuid(ref.get("sourceBucketIncarnationId")) for ref in saved["responsibilities"]),
                "invalid captured MRF identity")
    deadline = time.monotonic() + args.timeout_seconds
    evidence_file = Path(f"{args.identity_file}.{args.operation}.json")
    previous_absence_ms = None
    retry_delay = 2
    while True:
        evidence = {"operation": args.operation, "bucket": args.bucket, "object": args.object,
                    "observedAtMs": int(time.time() * 1000), "pages": 0, "nodes": [], "lookups": []}
        try:
            if args.operation == "capture":
                identity = capture(client, args, deadline, evidence, saved)
                save(args.identity_file, identity)
                evidence["result"] = "held"
            elif verify_absent(client, args, deadline, evidence, saved):
                if previous_absence_ms is None:
                    evidence["result"] = "confirming_absence"
                else:
                    evidence.update(result="absent", previousAbsenceAtMs=previous_absence_ms)
                previous_absence_ms = evidence["observedAtMs"]
            else:
                previous_absence_ms = None
                evidence["result"] = "still_present"
        except CaseFailed as error:
            previous_absence_ms = None
            evidence.update(result="pending", detail=str(error))
        save(evidence_file, evidence)
        if evidence["result"] in ("held", "absent"):
            print(f"MRF {args.operation}: {evidence['result']} for {args.bucket}/{args.object} ({evidence_file})")
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0.5:
            identities = "; ".join(describe(ref) for ref in saved["responsibilities"]) if saved else ""
            raise CaseFailed(f"MRF {args.operation} did not converge: {evidence.get('detail', evidence['result'])} "
                             f"{identities} (see {evidence_file})")
        # Confirm the first empty observation promptly; back off on repeated full scans.
        retry_delay = 2 if previous_absence_ms is not None else min(10, retry_delay * 1.5)
        time.sleep(min(retry_delay, remaining - 0.5))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("capture", "verify-absent"))
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--object", required=True)
    parser.add_argument("--identity-file", required=True, type=Path)
    parser.add_argument("--expected-nodes", required=True, type=int)
    parser.add_argument("--timeout-seconds", type=int, default=180)
    args = parser.parse_args()
    try:
        run(args)
    except (CaseFailed, OSError, ValueError, KeyError) as error:
        print(f"MRF {args.operation} failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
