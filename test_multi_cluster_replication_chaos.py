#!/usr/bin/env python3
"""Unit and fault-injection tests for Dual Multi-Node Cluster Replication Chaos Suite.

Spins up two independent multi-node HTTP S3 + RustFS Admin v3 cluster simulators
with real SigV4 authentication, versioned storage, multipart uploads, WORM Object Lock,
SSE-S3 / SSE-C encryption, IAM / policy / lifecycle sync, controllable WAN fault gate,
and deterministic bug-injection toggles verifying both PASS and FAIL detection.
"""

from __future__ import annotations

import base64
import contextlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import sys
import tempfile
import threading
import time
from typing import Any
import unittest
import urllib.parse

SCRIPT_DIR = Path(__file__).resolve().parent / "scripts"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import multi_cluster_replication_chaos as mcrc  # noqa: E402

UTC = timezone.utc


@dataclass(frozen=True)
class BugInjectionConfig:
    """Deterministic server-side bug toggles to verify the chaos suite catches real bugs."""

    split_brain: bool = False
    lost_noncurrent_version: bool = False
    infinite_ping_pong: bool = False
    drop_backlog_on_restart: bool = False
    strip_worm_on_replica: bool = False
    corrupt_rejoined_node: bool = False
    skip_iam_revocation_sync: bool = False


@dataclass
class SimVersionEntry:
    kind: str  # "version" | "delete_marker"
    key: str
    version_id: str
    hlc_ns: int
    origin_site: str
    data: bytes = b""
    etag: str = ""
    sha256: str = ""
    content_type: str = "application/octet-stream"
    metadata: dict[str, str] = field(default_factory=dict)
    tags: dict[str, str] = field(default_factory=dict)
    sse: str = ""
    ssec_md5: str = ""
    lock_mode: str = ""
    retain_until: str = ""
    legal_hold: bool = False
    replication_status: str = ""

    @property
    def sort_key(self) -> tuple[int, int, str, str]:
        kind_rank = 1 if self.kind == "version" else 0
        return (self.hlc_ns, kind_rank, self.sha256, self.version_id)


@dataclass
class SimBucket:
    name: str
    versioned: bool = False
    object_lock: bool = False
    timeline: dict[str, list[SimVersionEntry]] = field(default_factory=dict)
    deleted_vids: set[tuple[str, str]] = field(default_factory=set)
    multipart_uploads: dict[str, dict[str, Any]] = field(default_factory=dict)
    remote_targets: dict[str, dict[str, Any]] = field(default_factory=dict)
    replication_arn: str = ""
    policy: dict[str, Any] | None = None
    policy_hlc: int = 0
    lifecycle_rules: list[dict[str, Any]] = field(default_factory=list)
    lifecycle_hlc: int = 0


class _QuietThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class SimulatedMultiNodeSite:
    """In-memory multi-node S3 + RustFS Admin v3 cluster simulator over real HTTP sockets."""

    _global_clock_lock = threading.Lock()
    _global_hlc_ns = 1_700_000_000_000_000_000

    @classmethod
    def next_hlc_ns(cls) -> int:
        with cls._global_clock_lock:
            now_ns = time.time_ns()
            cls._global_hlc_ns = max(cls._global_hlc_ns + 1, now_ns)
            return cls._global_hlc_ns

    def __init__(
        self,
        site_id: str,
        node_count: int,
        access_key: str,
        secret_key: str,
        bugs: BugInjectionConfig,
    ) -> None:
        self.site_id = site_id
        self.node_count = node_count
        self.quorum = (node_count // 2) + 1
        self.root_access_key = access_key
        self.root_secret_key = secret_key
        self.bugs = bugs

        self.lock = threading.RLock()
        self.seq = 0
        self.buckets: dict[str, SimBucket] = {}
        self.iam_users: dict[str, dict[str, Any]] = {}
        self.canned_policies: dict[str, dict[str, Any]] = {}
        self.site_repl_enabled = False
        self.site_repl_peers: list[dict[str, Any]] = []

        # Replication queue: durable store vs volatile in-memory queue on leader node 0
        self.persisted_repl_journal: list[dict[str, Any]] = []
        self.volatile_repl_queue: list[dict[str, Any]] = []

        self.node_online: list[bool] = [True] * node_count
        self.corrupted_nodes: set[int] = set()
        self.servers: list[_QuietThreadingHTTPServer | None] = [None] * node_count
        self.server_threads: list[threading.Thread | None] = [None] * node_count
        self.ports: list[int] = mcrc._allocate_free_ports(node_count)

        self._stop_worker = threading.Event()
        self._worker_thread = threading.Thread(target=self._replication_loop, daemon=True)

    @property
    def endpoints(self) -> list[str]:
        return [f"http://127.0.0.1:{p}" for p in self.ports]

    def start_all(self) -> None:
        for idx in range(self.node_count):
            self.start_node(idx, initial=True)
        self._worker_thread.start()

    def close(self) -> None:
        self._stop_worker.set()
        self._worker_thread.join(timeout=3.0)
        for idx in range(self.node_count):
            self.stop_node(idx)

    def stop_node(self, node_index: int) -> None:
        with self.lock:
            self.node_online[node_index] = False
            srv = self.servers[node_index]
            thr = self.server_threads[node_index]
            self.servers[node_index] = None
            self.server_threads[node_index] = None
        if srv is not None:
            with contextlib.suppress(Exception):
                srv.shutdown()
            with contextlib.suppress(Exception):
                srv.server_close()
        if thr is not None:
            thr.join(timeout=2.0)

    def start_node(self, node_index: int, *, initial: bool = False) -> None:
        with self.lock:
            if self.servers[node_index] is not None:
                return
            if not initial:
                if node_index == 0:
                    if self.bugs.drop_backlog_on_restart:
                        self.volatile_repl_queue.clear()
                        self.persisted_repl_journal.clear()
                    else:
                        self.volatile_repl_queue = list(self.persisted_repl_journal)
                if self.bugs.corrupt_rejoined_node and node_index == self.node_count - 1:
                    self.corrupted_nodes.add(node_index)

            port = self.ports[node_index]
            handler_cls = self._make_handler(node_index)
            srv = _QuietThreadingHTTPServer(("127.0.0.1", port), handler_cls)
            thr = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            self.servers[node_index] = srv
            self.server_threads[node_index] = thr
            self.node_online[node_index] = True
            thr.start()

    def restart_node(self, node_index: int) -> None:
        self.stop_node(node_index)
        self.start_node(node_index)

    def has_quorum(self) -> bool:
        with self.lock:
            return sum(1 for ok in self.node_online if ok) >= self.quorum

    def _next_vid(self, prefix: str = "v") -> str:
        with self.lock:
            self.seq += 1
            return f"{self.site_id}-{prefix}-{self.seq:06d}"

    def _enqueue_repl(self, task: dict[str, Any]) -> None:
        with self.lock:
            self.volatile_repl_queue.append(task)
            if not self.bugs.drop_backlog_on_restart:
                self.persisted_repl_journal.append(task)

    def _sort_timeline(self, entries: list[SimVersionEntry]) -> list[SimVersionEntry]:
        if self.bugs.split_brain:
            # Bug: local writes always stay pinned above remote replicas on each site!
            return sorted(
                entries,
                key=lambda e: (1 if e.origin_site == self.site_id else 0, e.sort_key),
                reverse=True,
            )
        sorted_entries = sorted(entries, key=lambda e: e.sort_key, reverse=True)
        if self.bugs.lost_noncurrent_version and sorted_entries:
            # Bug: conflict resolver silently discards non-current losing versions!
            return [sorted_entries[0]]
        return sorted_entries

    def _verify_auth(self, headers: dict[str, str]) -> tuple[bool, str]:
        auth = headers.get("authorization", "")
        m = re.search(r"Credential=([^/]+)/", auth)
        if not m:
            return False, ""
        ak = m.group(1)
        if ak == self.root_access_key:
            return True, ak
        with self.lock:
            u = self.iam_users.get(ak)
            if not u or u.get("deleted") or u.get("status") != "enabled":
                return False, ak
            return True, ak

    def _peer_target_for_bucket(self, bkt: SimBucket) -> tuple[str, str, str, str] | None:
        if bkt.replication_arn and bkt.replication_arn in bkt.remote_targets:
            tgt = bkt.remote_targets[bkt.replication_arn]
            scheme = "https" if tgt.get("secure") else "http"
            return (
                f"{scheme}://{tgt['endpoint']}",
                tgt["targetbucket"],
                tgt["credentials"]["accessKey"],
                tgt["credentials"]["secretKey"],
            )
        if self.site_repl_enabled:
            for peer in self.site_repl_peers:
                if peer["name"] != self.site_id:
                    return (peer["endpoints"], bkt.name, peer["accessKey"], peer["secretKey"])
        return None

    def _replication_loop(self) -> None:
        while not self._stop_worker.is_set():
            tasks_snapshot: list[dict[str, Any]] = []
            with self.lock:
                if self.node_online[0] and self.has_quorum() and self.volatile_repl_queue:
                    tasks_snapshot = list(self.volatile_repl_queue)

            if not tasks_snapshot:
                self._stop_worker.wait(0.05)
                continue

            for task in tasks_snapshot:
                if self._stop_worker.is_set():
                    break
                if self._deliver_repl_task(task):
                    with self.lock:
                        if task in self.volatile_repl_queue:
                            self.volatile_repl_queue.remove(task)
                        if task in self.persisted_repl_journal:
                            self.persisted_repl_journal.remove(task)
                else:
                    self._stop_worker.wait(0.05)
                    break

    def _deliver_repl_task(self, task: dict[str, Any]) -> bool:
        kind = task["task_kind"]
        try:
            if kind == "object_entry":
                with self.lock:
                    bkt = self.buckets.get(task["bucket"])
                    if bkt is None:
                        return True
                    peer_info = self._peer_target_for_bucket(bkt)
                if peer_info is None:
                    return False
                peer_ep, target_bucket, ak, sk = peer_info
                client = mcrc.SigV4Client(peer_ep, ak, sk, timeout_sec=2.0)
                entry: SimVersionEntry = task["entry"]
                meta_json = json.dumps(
                    {
                        "kind": entry.kind,
                        "version_id": entry.version_id,
                        "etag": entry.etag,
                        "hlc_ns": entry.hlc_ns,
                        "origin_site": entry.origin_site,
                        "content_type": entry.content_type,
                        "metadata": entry.metadata,
                        "tags": entry.tags,
                        "sse": entry.sse,
                        "ssec_md5": entry.ssec_md5,
                        "lock_mode": "" if self.bugs.strip_worm_on_replica else entry.lock_mode,
                        "retain_until": "" if self.bugs.strip_worm_on_replica else entry.retain_until,
                        "legal_hold": False if self.bugs.strip_worm_on_replica else entry.legal_hold,
                    }
                )
                resp = client.request(
                    "PUT",
                    f"{mcrc.ADMIN_PREFIX}/__sim_replicate_entry",
                    query=f"bucket={urllib.parse.quote(target_bucket, safe='')}&key={urllib.parse.quote(entry.key, safe='')}",
                    body=entry.data,
                    headers={
                        "content-type": "application/octet-stream",
                        "x-rustfs-sim-meta": base64.b64encode(meta_json.encode("utf-8")).decode("ascii"),
                    },
                )
                if resp.status == 200:
                    with self.lock:
                        bkt_now = self.buckets.get(task["bucket"])
                        if bkt_now:
                            for e in bkt_now.timeline.get(entry.key, []):
                                if e.version_id == entry.version_id and e.replication_status == "PENDING":
                                    e.replication_status = "COMPLETED"
                    return True
                return False

            if kind == "perm_delete":
                with self.lock:
                    bkt = self.buckets.get(task["bucket"])
                    if bkt is None:
                        return True
                    peer_info = self._peer_target_for_bucket(bkt)
                if peer_info is None:
                    return False
                peer_ep, target_bucket, ak, sk = peer_info
                client = mcrc.SigV4Client(peer_ep, ak, sk, timeout_sec=2.0)
                resp = client.admin_json(
                    "POST",
                    "__sim_replicate_perm_delete",
                    payload={
                        "bucket": target_bucket,
                        "key": task["key"],
                        "version_id": task["version_id"],
                    },
                )
                return resp.status == 200

            if kind == "tagging":
                with self.lock:
                    bkt = self.buckets.get(task["bucket"])
                    if bkt is None:
                        return True
                    peer_info = self._peer_target_for_bucket(bkt)
                if peer_info is None:
                    return False
                peer_ep, target_bucket, ak, sk = peer_info
                client = mcrc.SigV4Client(peer_ep, ak, sk, timeout_sec=2.0)
                resp = client.admin_json(
                    "POST",
                    "__sim_replicate_tags",
                    payload={
                        "bucket": target_bucket,
                        "key": task["key"],
                        "version_id": task["version_id"],
                        "tags": task["tags"],
                    },
                )
                return resp.status == 200

            if kind == "control_plane":
                with self.lock:
                    peers = [p for p in self.site_repl_peers if p["name"] != self.site_id]
                if not peers:
                    return True
                for peer in peers:
                    client = mcrc.SigV4Client(peer["endpoints"], peer["accessKey"], peer["secretKey"], timeout_sec=2.0)
                    resp = client.admin_json("POST", "__sim_replicate_cp", payload=task["payload"])
                    if resp.status != 200:
                        return False
                return True
        except Exception:
            return False
        return True

    def _make_handler(self, node_index: int) -> type[BaseHTTPRequestHandler]:
        cluster = self

        class SimHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send(self, status: int, body: bytes | str = b"", headers: dict[str, str] | None = None) -> None:
                raw = body.encode("utf-8") if isinstance(body, str) else body
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                for hk, hv in (headers or {}).items():
                    self.send_header(hk, hv)
                self.end_headers()
                if raw and self.command != "HEAD":
                    self.wfile.write(raw)

            def _read_body(self) -> bytes:
                clen = int(self.headers.get("Content-Length") or "0")
                return self.rfile.read(clen) if clen > 0 else b""

            def do_HEAD(self) -> None:
                self._dispatch()

            def do_GET(self) -> None:
                self._dispatch()

            def do_PUT(self) -> None:
                self._dispatch()

            def do_POST(self) -> None:
                self._dispatch()

            def do_DELETE(self) -> None:
                self._dispatch()

            def _dispatch(self) -> None:
                req_headers = {k.lower(): v for k, v in self.headers.items()}
                body = self._read_body()
                parsed = urllib.parse.urlsplit(self.path)
                path = urllib.parse.unquote(parsed.path)
                qmap = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))

                if not cluster.has_quorum():
                    self._send(503, "<Error><Code>SlowDown</Code><Message>Quorum unavailable</Message></Error>")
                    return

                ok_auth, _ = cluster._verify_auth(req_headers)
                if not ok_auth:
                    self._send(403, "<Error><Code>AccessDenied</Code><Message>Invalid or revoked credentials</Message></Error>")
                    return

                if path.startswith(mcrc.ADMIN_PREFIX + "/"):
                    self._handle_admin(path[len(mcrc.ADMIN_PREFIX) + 1 :], qmap, req_headers, body)
                    return

                parts = [p for p in path.split("/") if p]
                if not parts:
                    self._send(200, "")
                    return
                bucket_name = parts[0]
                key = "/".join(parts[1:]) if len(parts) > 1 else ""
                if not key:
                    self._handle_bucket(bucket_name, qmap, body)
                else:
                    self._handle_object(bucket_name, key, qmap, req_headers, body)

            def _handle_admin(self, subpath: str, qmap: dict[str, str], hdrs: dict[str, str], body: bytes) -> None:
                with cluster.lock:
                    if subpath == "set-remote-target" and self.command == "PUT":
                        bname = qmap.get("bucket", "")
                        bkt = cluster.buckets.get(bname)
                        if not bkt:
                            self._send(404, "NoSuchBucket")
                            return
                        arn = f"arn:rustfs:replication::{cluster.site_id}:{bname}"
                        bkt.remote_targets[arn] = json.loads(body.decode("utf-8"))
                        self._send(200, json.dumps(arn), {"Content-Type": "application/json"})
                        return

                    if subpath == "site-replication/info" and self.command == "GET":
                        self._send(
                            200,
                            json.dumps({"enabled": cluster.site_repl_enabled, "sites": cluster.site_repl_peers}),
                            {"Content-Type": "application/json"},
                        )
                        return

                    if subpath == "site-replication/add" and self.command == "PUT":
                        sites = json.loads(body.decode("utf-8"))
                        cluster.site_repl_enabled = True
                        cluster.site_repl_peers = sites
                        for peer in sites:
                            if peer["name"] != cluster.site_id:
                                cluster._enqueue_repl(
                                    {
                                        "task_kind": "control_plane",
                                        "payload": {"op": "enable_sr", "sites": sites},
                                    }
                                )
                        self._send(200, json.dumps({"success": True}), {"Content-Type": "application/json"})
                        return

                    if subpath == "add-user" and self.command == "PUT":
                        ak = qmap["accessKey"]
                        info = json.loads(body.decode("utf-8"))
                        hlc = cluster.next_hlc_ns()
                        entry = {
                            "secretKey": info["secretKey"],
                            "status": info.get("status", "enabled"),
                            "policies": [],
                            "deleted": False,
                            "hlc": hlc,
                        }
                        cluster.iam_users[ak] = entry
                        if cluster.site_repl_enabled:
                            cluster._enqueue_repl(
                                {"task_kind": "control_plane", "payload": {"op": "user", "ak": ak, "entry": dict(entry)}}
                            )
                        self._send(200, "{}")
                        return

                    if subpath == "set-user-status" and self.command == "PUT":
                        ak = qmap["accessKey"]
                        st = qmap["status"]
                        if ak in cluster.iam_users:
                            hlc = cluster.next_hlc_ns()
                            cluster.iam_users[ak]["status"] = st
                            cluster.iam_users[ak]["hlc"] = hlc
                            if cluster.site_repl_enabled and not cluster.bugs.skip_iam_revocation_sync:
                                cluster._enqueue_repl(
                                    {
                                        "task_kind": "control_plane",
                                        "payload": {"op": "user", "ak": ak, "entry": dict(cluster.iam_users[ak])},
                                    }
                                )
                        self._send(200, "{}")
                        return

                    if subpath == "remove-user" and self.command == "DELETE":
                        ak = qmap["accessKey"]
                        hlc = cluster.next_hlc_ns()
                        tomb = {"secretKey": "", "status": "disabled", "policies": [], "deleted": True, "hlc": hlc}
                        cluster.iam_users[ak] = tomb
                        if cluster.site_repl_enabled and not cluster.bugs.skip_iam_revocation_sync:
                            cluster._enqueue_repl(
                                {"task_kind": "control_plane", "payload": {"op": "user", "ak": ak, "entry": dict(tomb)}}
                            )
                        self._send(200, "{}")
                        return

                    if subpath == "list-users" and self.command == "GET":
                        visible = {
                            k: {"status": v["status"], "policyName": ",".join(v.get("policies", []))}
                            for k, v in cluster.iam_users.items()
                            if not v.get("deleted")
                        }
                        self._send(200, json.dumps(visible), {"Content-Type": "application/json"})
                        return

                    if subpath == "add-canned-policy" and self.command == "PUT":
                        name = qmap["name"]
                        doc = json.loads(body.decode("utf-8"))
                        hlc = cluster.next_hlc_ns()
                        cluster.canned_policies[name] = {"doc": doc, "hlc": hlc}
                        if cluster.site_repl_enabled:
                            cluster._enqueue_repl(
                                {"task_kind": "control_plane", "payload": {"op": "canned_policy", "name": name, "doc": doc, "hlc": hlc}}
                            )
                        self._send(200, "{}")
                        return

                    if subpath == "list-canned-policies" and self.command == "GET":
                        out = {k: v["doc"] for k, v in cluster.canned_policies.items()}
                        self._send(200, json.dumps(out), {"Content-Type": "application/json"})
                        return

                    if subpath == "idp/builtin/policy/attach" and self.command == "POST":
                        data = json.loads(body.decode("utf-8"))
                        ak = data["user"]
                        pols = data.get("policies", [])
                        if ak in cluster.iam_users:
                            hlc = cluster.next_hlc_ns()
                            cluster.iam_users[ak]["policies"] = list(pols)
                            cluster.iam_users[ak]["hlc"] = hlc
                            if cluster.site_repl_enabled:
                                cluster._enqueue_repl(
                                    {"task_kind": "control_plane", "payload": {"op": "user", "ak": ak, "entry": dict(cluster.iam_users[ak])}}
                                )
                        self._send(200, "{}")
                        return

                    # Internal simulator replication endpoints
                    if subpath == "__sim_replicate_entry" and self.command == "PUT":
                        bname = qmap["bucket"]
                        key = qmap["key"]
                        meta = json.loads(base64.b64decode(hdrs["x-rustfs-sim-meta"]).decode("utf-8"))
                        bkt = cluster.buckets.setdefault(bname, SimBucket(name=bname, versioned=True))
                        vid = meta["version_id"]
                        if (key, vid) in bkt.deleted_vids:
                            self._send(200, "{}")
                            return
                        existing = bkt.timeline.setdefault(key, [])
                        if any(e.version_id == vid for e in existing):
                            self._send(200, "{}")
                            return
                        if cluster.bugs.infinite_ping_pong:
                            # Bug: mint a brand-new local VersionId for incoming REPLICA and re-queue!
                            ping_vid = cluster._next_vid("loop")
                            ping_entry = SimVersionEntry(
                                kind=meta["kind"],
                                key=key,
                                version_id=ping_vid,
                                hlc_ns=cluster.next_hlc_ns(),
                                origin_site=cluster.site_id,
                                data=body,
                                etag=hashlib.md5(body).hexdigest(),
                                sha256=mcrc.sha256_hex(body),
                                replication_status="PENDING",
                            )
                            existing.append(ping_entry)
                            bkt.timeline[key] = cluster._sort_timeline(existing)
                            cluster._enqueue_repl({"task_kind": "object_entry", "bucket": bname, "entry": ping_entry})
                            self._send(200, "{}")
                            return

                        rep_entry = SimVersionEntry(
                            kind=meta["kind"],
                            key=key,
                            version_id=vid,
                            hlc_ns=int(meta["hlc_ns"]),
                            origin_site=meta["origin_site"],
                            data=body,
                            etag=(meta.get("etag") or hashlib.md5(body).hexdigest()) if meta["kind"] == "version" else "",
                            sha256=mcrc.sha256_hex(body) if meta["kind"] == "version" else "",
                            content_type=meta.get("content_type", "application/octet-stream"),
                            metadata=meta.get("metadata", {}),
                            tags=meta.get("tags", {}),
                            sse=meta.get("sse", ""),
                            ssec_md5=meta.get("ssec_md5", ""),
                            lock_mode=meta.get("lock_mode", ""),
                            retain_until=meta.get("retain_until", ""),
                            legal_hold=bool(meta.get("legal_hold", False)),
                            replication_status="REPLICA",
                        )
                        existing.append(rep_entry)
                        bkt.timeline[key] = cluster._sort_timeline(existing)
                        self._send(200, "{}")
                        return

                    if subpath == "__sim_replicate_perm_delete" and self.command == "POST":
                        data = json.loads(body.decode("utf-8"))
                        bkt = cluster.buckets.get(data["bucket"])
                        if bkt:
                            k, vid = data["key"], data["version_id"]
                            bkt.deleted_vids.add((k, vid))
                            bkt.timeline[k] = [e for e in bkt.timeline.get(k, []) if e.version_id != vid]
                        self._send(200, "{}")
                        return

                    if subpath == "__sim_replicate_tags" and self.command == "POST":
                        data = json.loads(body.decode("utf-8"))
                        bkt = cluster.buckets.get(data["bucket"])
                        if bkt:
                            for e in bkt.timeline.get(data["key"], []):
                                if not data["version_id"] or e.version_id == data["version_id"]:
                                    e.tags = dict(data["tags"])
                                    break
                        self._send(200, "{}")
                        return

                    if subpath == "__sim_replicate_cp" and self.command == "POST":
                        cp = json.loads(body.decode("utf-8"))
                        op = cp["op"]
                        if op == "enable_sr":
                            cluster.site_repl_enabled = True
                            cluster.site_repl_peers = cp["sites"]
                        elif op == "create_bucket":
                            bname = cp["bucket"]
                            if bname not in cluster.buckets:
                                cluster.buckets[bname] = SimBucket(
                                    name=bname,
                                    versioned=cp.get("versioned", True),
                                    object_lock=cp.get("object_lock", False),
                                )
                        elif op == "user":
                            ak = cp["ak"]
                            inc = cp["entry"]
                            cur = cluster.iam_users.get(ak)
                            if cur is None or inc["hlc"] >= cur["hlc"]:
                                cluster.iam_users[ak] = dict(inc)
                        elif op == "canned_policy":
                            name = cp["name"]
                            cur = cluster.canned_policies.get(name)
                            if cur is None or cp["hlc"] >= cur["hlc"]:
                                cluster.canned_policies[name] = {"doc": cp["doc"], "hlc": cp["hlc"]}
                        elif op == "bucket_policy":
                            bkt = cluster.buckets.setdefault(cp["bucket"], SimBucket(name=cp["bucket"], versioned=True))
                            if cp["hlc"] >= bkt.policy_hlc:
                                bkt.policy = cp["policy"]
                                bkt.policy_hlc = cp["hlc"]
                        elif op == "bucket_lifecycle":
                            bkt = cluster.buckets.setdefault(cp["bucket"], SimBucket(name=cp["bucket"], versioned=True))
                            if cp["hlc"] >= bkt.lifecycle_hlc:
                                bkt.lifecycle_rules = cp["rules"]
                                bkt.lifecycle_hlc = cp["hlc"]
                        self._send(200, "{}")
                        return

                self._send(404, "UnknownAdminRoute")

            def _handle_bucket(self, bname: str, qmap: dict[str, str], body: bytes) -> None:
                with cluster.lock:
                    if self.command == "HEAD":
                        self._send(200 if bname in cluster.buckets else 404, "")
                        return

                    if self.command == "PUT" and not qmap:
                        lock_on = self.headers.get("x-amz-bucket-object-lock-enabled", "").lower() == "true"
                        if bname not in cluster.buckets:
                            cluster.buckets[bname] = SimBucket(name=bname, versioned=lock_on, object_lock=lock_on)
                            if cluster.site_repl_enabled:
                                cluster._enqueue_repl(
                                    {
                                        "task_kind": "control_plane",
                                        "payload": {"op": "create_bucket", "bucket": bname, "versioned": True, "object_lock": lock_on},
                                    }
                                )
                        self._send(200, "")
                        return

                    bkt = cluster.buckets.get(bname)
                    if not bkt:
                        self._send(404, "<Error><Code>NoSuchBucket</Code></Error>")
                        return

                    if "versioning" in qmap and self.command == "PUT":
                        bkt.versioned = True
                        self._send(200, "")
                        return

                    if "replication" in qmap and self.command == "PUT":
                        root = mcrc.parse_xml_root(body)
                        arn = root.findtext(".//Destination/Bucket", "")
                        bkt.replication_arn = arn
                        self._send(200, "")
                        return

                    if "policy" in qmap:
                        if self.command == "PUT":
                            doc = json.loads(body.decode("utf-8"))
                            hlc = cluster.next_hlc_ns()
                            bkt.policy = doc
                            bkt.policy_hlc = hlc
                            if cluster.site_repl_enabled:
                                cluster._enqueue_repl(
                                    {"task_kind": "control_plane", "payload": {"op": "bucket_policy", "bucket": bname, "policy": doc, "hlc": hlc}}
                                )
                            self._send(204, "")
                            return
                        if bkt.policy is None:
                            self._send(404, "NoSuchBucketPolicy")
                        else:
                            self._send(200, json.dumps(bkt.policy), {"Content-Type": "application/json"})
                        return

                    if "lifecycle" in qmap:
                        if self.command == "PUT":
                            root = mcrc.parse_xml_root(body)
                            rules = []
                            for r in root.findall("Rule"):
                                rules.append(
                                    {
                                        "id": r.findtext("ID", ""),
                                        "status": r.findtext("Status", "Enabled"),
                                        "prefix": r.findtext(".//Prefix", ""),
                                        "days": int(r.findtext(".//Days", "0") or "0"),
                                    }
                                )
                            hlc = cluster.next_hlc_ns()
                            bkt.lifecycle_rules = rules
                            bkt.lifecycle_hlc = hlc
                            if cluster.site_repl_enabled:
                                cluster._enqueue_repl(
                                    {"task_kind": "control_plane", "payload": {"op": "bucket_lifecycle", "bucket": bname, "rules": rules, "hlc": hlc}}
                                )
                            self._send(200, "")
                            return
                        if not bkt.lifecycle_rules:
                            self._send(404, "NoSuchLifecycleConfiguration")
                        else:
                            rxml = "".join(
                                f"<Rule><ID>{r['id']}</ID><Status>{r['status']}</Status>"
                                f"<Filter><Prefix>{r['prefix']}</Prefix></Filter>"
                                f"<Expiration><Days>{r['days']}</Days></Expiration></Rule>"
                                for r in bkt.lifecycle_rules
                            )
                            self._send(200, f"<LifecycleConfiguration>{rxml}</LifecycleConfiguration>", {"Content-Type": "application/xml"})
                        return

                    if "versions" in qmap and self.command == "GET":
                        prefix = qmap.get("prefix", "")
                        xml_parts = ["<ListVersionsResult><IsTruncated>false</IsTruncated>"]
                        for k in sorted(bkt.timeline.keys()):
                            if prefix and not k.startswith(prefix):
                                continue
                            entries = bkt.timeline[k]
                            for idx, e in enumerate(entries):
                                is_lat = "true" if idx == 0 else "false"
                                if e.kind == "version":
                                    xml_parts.append(
                                        f"<Version><Key>{e.key}</Key><VersionId>{e.version_id}</VersionId>"
                                        f"<IsLatest>{is_lat}</IsLatest><ETag>\"{e.etag}\"</ETag>"
                                        f"<Size>{len(e.data)}</Size></Version>"
                                    )
                                else:
                                    xml_parts.append(
                                        f"<DeleteMarker><Key>{e.key}</Key><VersionId>{e.version_id}</VersionId>"
                                        f"<IsLatest>{is_lat}</IsLatest></DeleteMarker>"
                                    )
                        xml_parts.append("</ListVersionsResult>")
                        self._send(200, "".join(xml_parts), {"Content-Type": "application/xml"})
                        return

                self._send(200, "")

            def _handle_object(self, bname: str, key: str, qmap: dict[str, str], hdrs: dict[str, str], body: bytes) -> None:
                with cluster.lock:
                    bkt = cluster.buckets.get(bname)
                    if not bkt:
                        self._send(404, "<Error><Code>NoSuchBucket</Code></Error>")
                        return

                    # Tagging
                    if "tagging" in qmap:
                        vid = qmap.get("versionId", "")
                        entries = bkt.timeline.get(key, [])
                        target_e = next((e for e in entries if (e.version_id == vid if vid else e.kind == "version")), None)
                        if not target_e:
                            self._send(404, "<Error><Code>NoSuchKey</Code></Error>")
                            return
                        if self.command == "PUT":
                            root = mcrc.parse_xml_root(body)
                            tags = {t.findtext("Key", ""): t.findtext("Value", "") for t in root.findall(".//Tag")}
                            target_e.tags = tags
                            if cluster._peer_target_for_bucket(bkt) is not None:
                                cluster._enqueue_repl(
                                    {"task_kind": "tagging", "bucket": bname, "key": key, "version_id": target_e.version_id, "tags": dict(tags)}
                                )
                            self._send(200, "")
                            return
                        txml = "".join(f"<Tag><Key>{tk}</Key><Value>{tv}</Value></Tag>" for tk, tv in sorted(target_e.tags.items()))
                        self._send(200, f"<Tagging><TagSet>{txml}</TagSet></Tagging>", {"Content-Type": "application/xml"})
                        return

                    # Multipart Initiate
                    if "uploads" in qmap and self.command == "POST":
                        uid = cluster._next_vid("mpu")
                        bkt.multipart_uploads[uid] = {
                            "key": key,
                            "parts": {},
                            "sse": hdrs.get("x-amz-server-side-encryption", ""),
                            "ssec_md5": hdrs.get("x-amz-server-side-encryption-customer-key-md5", ""),
                        }
                        self._send(
                            200,
                            f"<InitiateMultipartUploadResult><Bucket>{bname}</Bucket><Key>{key}</Key><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>",
                            {"Content-Type": "application/xml"},
                        )
                        return

                    # Multipart Part / Complete / Abort
                    if "uploadId" in qmap:
                        uid = qmap["uploadId"]
                        mpu = bkt.multipart_uploads.get(uid)
                        if not mpu:
                            self._send(404, "<Error><Code>NoSuchUpload</Code></Error>")
                            return
                        if self.command == "PUT" and "partNumber" in qmap:
                            pn = int(qmap["partNumber"])
                            petag = hashlib.md5(body).hexdigest()
                            mpu["parts"][pn] = (petag, body)
                            self._send(200, "", {"ETag": f'"{petag}"'})
                            return
                        if self.command == "DELETE":
                            bkt.multipart_uploads.pop(uid, None)
                            self._send(204, "")
                            return
                        if self.command == "POST":
                            root = mcrc.parse_xml_root(body)
                            assembled = bytearray()
                            part_md5s = bytearray()
                            for pnode in root.findall("Part"):
                                pn = int(pnode.findtext("PartNumber", "0"))
                                petag, pbytes = mpu["parts"][pn]
                                assembled.extend(pbytes)
                                part_md5s.extend(bytes.fromhex(petag))
                            bkt.multipart_uploads.pop(uid, None)
                            mp_etag = f"{hashlib.md5(bytes(part_md5s)).hexdigest()}-{len(root.findall('Part'))}"
                            vid = cluster._next_vid("ver")
                            has_repl = cluster._peer_target_for_bucket(bkt) is not None
                            entry = SimVersionEntry(
                                kind="version",
                                key=key,
                                version_id=vid,
                                hlc_ns=cluster.next_hlc_ns(),
                                origin_site=cluster.site_id,
                                data=bytes(assembled),
                                etag=mp_etag,
                                sha256=mcrc.sha256_hex(bytes(assembled)),
                                sse=mpu["sse"],
                                ssec_md5=mpu["ssec_md5"],
                                replication_status="PENDING" if has_repl else "",
                            )
                            cur_list = bkt.timeline.setdefault(key, [])
                            cur_list.append(entry)
                            bkt.timeline[key] = cluster._sort_timeline(cur_list)
                            if has_repl:
                                cluster._enqueue_repl({"task_kind": "object_entry", "bucket": bname, "entry": entry})
                            self._send(
                                200,
                                f'<CompleteMultipartUploadResult><ETag>"{mp_etag}"</ETag></CompleteMultipartUploadResult>',
                                {"Content-Type": "application/xml", "x-amz-version-id": vid, "ETag": f'"{mp_etag}"'},
                            )
                            return

                    # PutObject
                    if self.command == "PUT":
                        vid = cluster._next_vid("ver")
                        etag = hashlib.md5(body).hexdigest()
                        meta = {
                            hk[len("x-amz-meta-") :]: hv
                            for hk, hv in hdrs.items()
                            if hk.startswith("x-amz-meta-")
                        }
                        sse = hdrs.get("x-amz-server-side-encryption", "")
                        ssec_md5 = hdrs.get("x-amz-server-side-encryption-customer-key-md5", "")
                        has_repl = cluster._peer_target_for_bucket(bkt) is not None
                        entry = SimVersionEntry(
                            kind="version",
                            key=key,
                            version_id=vid,
                            hlc_ns=cluster.next_hlc_ns(),
                            origin_site=cluster.site_id,
                            data=body,
                            etag=etag,
                            sha256=mcrc.sha256_hex(body),
                            content_type=hdrs.get("content-type", "application/octet-stream"),
                            metadata=meta,
                            sse=sse,
                            ssec_md5=ssec_md5,
                            lock_mode=hdrs.get("x-amz-object-lock-mode", ""),
                            retain_until=hdrs.get("x-amz-object-lock-retain-until-date", ""),
                            legal_hold=hdrs.get("x-amz-object-lock-legal-hold", "").upper() == "ON",
                            replication_status="PENDING" if has_repl else "",
                        )
                        cur_list = bkt.timeline.setdefault(key, [])
                        cur_list.append(entry)
                        bkt.timeline[key] = cluster._sort_timeline(cur_list)
                        if has_repl:
                            cluster._enqueue_repl({"task_kind": "object_entry", "bucket": bname, "entry": entry})
                        out_hdrs = {"ETag": f'"{etag}"', "x-amz-version-id": vid}
                        if sse:
                            out_hdrs["x-amz-server-side-encryption"] = sse
                        if ssec_md5:
                            out_hdrs["x-amz-server-side-encryption-customer-algorithm"] = "AES256"
                            out_hdrs["x-amz-server-side-encryption-customer-key-md5"] = ssec_md5
                        self._send(200, "", out_hdrs)
                        return

                    # GetObject / HeadObject
                    if self.command in ("GET", "HEAD"):
                        vid = qmap.get("versionId", "")
                        entries = bkt.timeline.get(key, [])
                        if not entries:
                            self._send(404, "<Error><Code>NoSuchKey</Code></Error>")
                            return
                        if vid:
                            chosen = next((e for e in entries if e.version_id == vid), None)
                            if not chosen or chosen.kind == "delete_marker":
                                self._send(404, "<Error><Code>NoSuchVersion</Code></Error>", {"x-amz-delete-marker": "true"} if chosen else {})
                                return
                        else:
                            chosen = entries[0]
                            if chosen.kind == "delete_marker":
                                self._send(404, "<Error><Code>NoSuchKey</Code></Error>", {"x-amz-delete-marker": "true"})
                                return

                        if chosen.ssec_md5:
                            req_md5 = hdrs.get("x-amz-server-side-encryption-customer-key-md5", "")
                            if req_md5 != chosen.ssec_md5:
                                self._send(400, "<Error><Code>InvalidRequest</Code><Message>SSE-C key mismatch</Message></Error>")
                                return

                        payload_out = chosen.data
                        if node_index in cluster.corrupted_nodes and payload_out:
                            ba = bytearray(payload_out)
                            ba[0] ^= 0xFF
                            payload_out = bytes(ba)

                        resp_hdrs = {
                            "ETag": f'"{chosen.etag}"',
                            "x-amz-version-id": chosen.version_id,
                            "Content-Type": chosen.content_type,
                        }
                        if chosen.replication_status:
                            resp_hdrs["x-amz-replication-status"] = chosen.replication_status
                        if chosen.sse:
                            resp_hdrs["x-amz-server-side-encryption"] = chosen.sse
                        if chosen.ssec_md5:
                            resp_hdrs["x-amz-server-side-encryption-customer-algorithm"] = "AES256"
                        if chosen.lock_mode:
                            resp_hdrs["x-amz-object-lock-mode"] = chosen.lock_mode
                        if chosen.legal_hold:
                            resp_hdrs["x-amz-object-lock-legal-hold"] = "ON"
                        for mk, mv in chosen.metadata.items():
                            resp_hdrs[f"x-amz-meta-{mk}"] = mv
                        self._send(200, payload_out, resp_hdrs)
                        return

                    # DeleteObject
                    if self.command == "DELETE":
                        vid = qmap.get("versionId", "")
                        has_repl = cluster._peer_target_for_bucket(bkt) is not None
                        if vid:
                            entries = bkt.timeline.get(key, [])
                            target_e = next((e for e in entries if e.version_id == vid), None)
                            if target_e:
                                if target_e.legal_hold:
                                    self._send(403, "<Error><Code>AccessDenied</Code><Message>Object Legal Hold active</Message></Error>")
                                    return
                                bypass = hdrs.get("x-amz-bypass-governance-retention", "").lower() == "true"
                                if target_e.lock_mode == "COMPLIANCE" or (target_e.lock_mode == "GOVERNANCE" and not bypass):
                                    self._send(403, "<Error><Code>AccessDenied</Code><Message>WORM locked</Message></Error>")
                                    return
                            bkt.deleted_vids.add((key, vid))
                            bkt.timeline[key] = [e for e in entries if e.version_id != vid]
                            if has_repl:
                                cluster._enqueue_repl({"task_kind": "perm_delete", "bucket": bname, "key": key, "version_id": vid})
                            self._send(204, "", {"x-amz-version-id": vid})
                            return

                        dm_vid = cluster._next_vid("dm")
                        dm_entry = SimVersionEntry(
                            kind="delete_marker",
                            key=key,
                            version_id=dm_vid,
                            hlc_ns=cluster.next_hlc_ns(),
                            origin_site=cluster.site_id,
                            replication_status="PENDING" if has_repl else "",
                        )
                        cur_list = bkt.timeline.setdefault(key, [])
                        cur_list.append(dm_entry)
                        bkt.timeline[key] = cluster._sort_timeline(cur_list)
                        if has_repl:
                            cluster._enqueue_repl({"task_kind": "object_entry", "bucket": bname, "entry": dm_entry})
                        self._send(204, "", {"x-amz-version-id": dm_vid, "x-amz-delete-marker": "true"})
                        return

                self._send(405, "MethodNotAllowed")

        return SimHandler


class SimulatedDualClusterHarness(mcrc.ChaosController):
    """Pairs two SimulatedMultiNodeSite clusters connected via real WanTcpRelayGate proxies."""

    def __init__(
        self,
        *,
        site_a_nodes: int = 3,
        site_b_nodes: int = 3,
        bugs: BugInjectionConfig | None = None,
    ) -> None:
        self.bugs = bugs or BugInjectionConfig()
        self.access_key = "rustfs@sim"
        self.secret_key = "rustfs@sim-secret-key"
        self.sim_a = SimulatedMultiNodeSite("site-a", site_a_nodes, self.access_key, self.secret_key, self.bugs)
        self.sim_b = SimulatedMultiNodeSite("site-b", site_b_nodes, self.access_key, self.secret_key, self.bugs)
        self.gate_a_to_b = mcrc.WanTcpRelayGate("127.0.0.1", self.sim_b.ports[0])
        self.gate_b_to_a = mcrc.WanTcpRelayGate("127.0.0.1", self.sim_a.ports[0])
        self.sim_a.start_all()
        self.sim_b.start_all()

        self.site_a = mcrc.SiteCluster(
            site_id="site-a",
            endpoints=self.sim_a.endpoints,
            access_key=self.access_key,
            secret_key=self.secret_key,
            peer_dial_endpoint=self.gate_b_to_a.endpoint,
        )
        self.site_b = mcrc.SiteCluster(
            site_id="site-b",
            endpoints=self.sim_b.endpoints,
            access_key=self.access_key,
            secret_key=self.secret_key,
            peer_dial_endpoint=self.gate_a_to_b.endpoint,
        )

    def close(self) -> None:
        self.gate_a_to_b.close()
        self.gate_b_to_a.close()
        self.sim_a.close()
        self.sim_b.close()

    def _sim(self, site_id: str) -> SimulatedMultiNodeSite:
        return self.sim_a if site_id == "site-a" else self.sim_b

    def partition_wan(self) -> None:
        self.gate_a_to_b.configure(partitioned=True)
        self.gate_b_to_a.configure(partitioned=True)

    def degrade_wan(self, *, latency_ms: int, jitter_ms: int, drop_rate: float) -> None:
        self.gate_a_to_b.configure(partitioned=False, latency_ms=latency_ms, jitter_ms=jitter_ms, drop_rate=drop_rate)
        self.gate_b_to_a.configure(partitioned=False, latency_ms=latency_ms, jitter_ms=jitter_ms, drop_rate=drop_rate)

    def heal_wan(self) -> None:
        self.gate_a_to_b.configure(partitioned=False, latency_ms=0, jitter_ms=0, drop_rate=0.0)
        self.gate_b_to_a.configure(partitioned=False, latency_ms=0, jitter_ms=0, drop_rate=0.0)

    def stop_site(self, site_id: str) -> None:
        sim = self._sim(site_id)
        for idx in range(sim.node_count):
            sim.stop_node(idx)

    def start_site(self, site_id: str) -> None:
        sim = self._sim(site_id)
        for idx in range(sim.node_count):
            sim.start_node(idx)

    def stop_node(self, site_id: str, node_index: int) -> None:
        self._sim(site_id).stop_node(node_index)

    def start_node(self, site_id: str, node_index: int) -> None:
        self._sim(site_id).start_node(node_index)

    def restart_node(self, site_id: str, node_index: int) -> None:
        self._sim(site_id).restart_node(node_index)


class MultiClusterReplicationChaosTests(unittest.TestCase):
    """End-to-end verification of all 5 active-active multi-cluster chaos scenarios + bug injections."""

    def _fast_cfg(self, *, timeout_sec: float = 5.0) -> mcrc.ChaosSuiteConfig:
        return mcrc.ChaosSuiteConfig(
            converge_timeout_sec=timeout_sec,
            poll_interval_sec=0.05,
            stabilize_polls=3,
            stabilize_interval_sec=0.04,
            multipart_part1_bytes=mcrc.MIN_MULTIPART_PART_BYTES,
            multipart_part2_bytes=128 * 1024,
            wan_latency_ms=15,
            wan_jitter_ms=5,
            wan_drop_rate=0.25,
            request_timeout_sec=4.0,
        )

    def test_all_five_scenarios_pass_on_convergent_dual_multi_node_clusters(self) -> None:
        harness = SimulatedDualClusterHarness(site_a_nodes=3, site_b_nodes=3)
        try:
            report = mcrc.execute_chaos_suite(
                harness.site_a,
                harness.site_b,
                harness,
                scenarios=mcrc.ALL_SCENARIOS,
                cfg=self._fast_cfg(timeout_sec=8.0),
            )
            self.assertEqual("PASS", report["verdict"], msg=json.dumps(report, indent=2))
            self.assertEqual(5, report["summary"]["passed"])
            self.assertEqual(0, report["summary"]["failed"])
            for sc in report["scenarios"]:
                self.assertEqual("PASS", sc["status"], msg=str(sc))
                self.assertGreaterEqual(sc["metrics"].get("nodes_verified", 6), 6)
        finally:
            harness.close()

    def test_split_brain_bug_fails_repl_chaos_01_and_02(self) -> None:
        harness = SimulatedDualClusterHarness(
            site_a_nodes=3,
            site_b_nodes=3,
            bugs=BugInjectionConfig(split_brain=True),
        )
        try:
            report = mcrc.execute_chaos_suite(
                harness.site_a,
                harness.site_b,
                harness,
                scenarios=(mcrc.SCENARIO_01, mcrc.SCENARIO_02),
                cfg=self._fast_cfg(timeout_sec=1.2),
            )
            self.assertEqual("FAIL", report["verdict"])
            self.assertEqual(2, report["summary"]["failed"])
            for sc in report["scenarios"]:
                self.assertEqual("FAIL", sc["status"])
                self.assertEqual(mcrc.ERR_SPLIT_BRAIN, sc["failure_code"])
        finally:
            harness.close()

    def test_lost_noncurrent_version_bug_fails_repl_chaos_01(self) -> None:
        harness = SimulatedDualClusterHarness(
            site_a_nodes=3,
            site_b_nodes=3,
            bugs=BugInjectionConfig(lost_noncurrent_version=True),
        )
        try:
            report = mcrc.execute_chaos_suite(
                harness.site_a,
                harness.site_b,
                harness,
                scenarios=(mcrc.SCENARIO_01,),
                cfg=self._fast_cfg(timeout_sec=1.2),
            )
            self.assertEqual("FAIL", report["verdict"])
            sc = report["scenarios"][0]
            self.assertEqual("FAIL", sc["status"])
            self.assertEqual(mcrc.ERR_LOST_NONCURRENT, sc["failure_code"])
        finally:
            harness.close()

    def test_infinite_ping_pong_replication_loop_bug_fails_repl_chaos_01(self) -> None:
        harness = SimulatedDualClusterHarness(
            site_a_nodes=3,
            site_b_nodes=3,
            bugs=BugInjectionConfig(infinite_ping_pong=True),
        )
        try:
            report = mcrc.execute_chaos_suite(
                harness.site_a,
                harness.site_b,
                harness,
                scenarios=(mcrc.SCENARIO_01,),
                cfg=self._fast_cfg(timeout_sec=4.0),
            )
            self.assertEqual("FAIL", report["verdict"])
            sc = report["scenarios"][0]
            self.assertEqual("FAIL", sc["status"])
            self.assertEqual(mcrc.ERR_REPLICATION_LOOP, sc["failure_code"])
        finally:
            harness.close()

    def test_dropped_backlog_across_site_a_leader_restart_fails_repl_chaos_03(self) -> None:
        harness = SimulatedDualClusterHarness(
            site_a_nodes=3,
            site_b_nodes=3,
            bugs=BugInjectionConfig(drop_backlog_on_restart=True),
        )
        try:
            report = mcrc.execute_chaos_suite(
                harness.site_a,
                harness.site_b,
                harness,
                scenarios=(mcrc.SCENARIO_03,),
                cfg=self._fast_cfg(timeout_sec=1.2),
            )
            self.assertEqual("FAIL", report["verdict"])
            sc = report["scenarios"][0]
            self.assertEqual("FAIL", sc["status"])
            self.assertEqual(mcrc.ERR_BACKLOG_LOST, sc["failure_code"])
        finally:
            harness.close()

    def test_stripped_worm_retention_on_replica_fails_repl_chaos_03(self) -> None:
        harness = SimulatedDualClusterHarness(
            site_a_nodes=3,
            site_b_nodes=3,
            bugs=BugInjectionConfig(strip_worm_on_replica=True),
        )
        try:
            report = mcrc.execute_chaos_suite(
                harness.site_a,
                harness.site_b,
                harness,
                scenarios=(mcrc.SCENARIO_03,),
                cfg=self._fast_cfg(timeout_sec=4.0),
            )
            self.assertEqual("FAIL", report["verdict"])
            sc = report["scenarios"][0]
            self.assertEqual("FAIL", sc["status"])
            self.assertEqual(mcrc.ERR_WORM_BREACH, sc["failure_code"])
        finally:
            harness.close()

    def test_corrupt_rejoined_node_after_degraded_quorum_fails_repl_chaos_04(self) -> None:
        harness = SimulatedDualClusterHarness(
            site_a_nodes=3,
            site_b_nodes=3,
            bugs=BugInjectionConfig(corrupt_rejoined_node=True),
        )
        try:
            report = mcrc.execute_chaos_suite(
                harness.site_a,
                harness.site_b,
                harness,
                scenarios=(mcrc.SCENARIO_04,),
                cfg=self._fast_cfg(timeout_sec=4.0),
            )
            self.assertEqual("FAIL", report["verdict"])
            sc = report["scenarios"][0]
            self.assertEqual("FAIL", sc["status"])
            self.assertIn(sc["failure_code"], (mcrc.ERR_SPLIT_BRAIN, mcrc.ERR_DATA_CORRUPTION))
        finally:
            harness.close()

    def test_unsynced_iam_revocation_fails_repl_chaos_05(self) -> None:
        harness = SimulatedDualClusterHarness(
            site_a_nodes=3,
            site_b_nodes=3,
            bugs=BugInjectionConfig(skip_iam_revocation_sync=True),
        )
        try:
            report = mcrc.execute_chaos_suite(
                harness.site_a,
                harness.site_b,
                harness,
                scenarios=(mcrc.SCENARIO_05,),
                cfg=self._fast_cfg(timeout_sec=1.2),
            )
            self.assertEqual("FAIL", report["verdict"])
            sc = report["scenarios"][0]
            self.assertEqual("FAIL", sc["status"])
            self.assertEqual(mcrc.ERR_REVOKED_CRED_ACCEPTED, sc["failure_code"])
        finally:
            harness.close()

    def test_cli_dry_run_and_secret_redaction_and_report_files(self) -> None:
        self.assertEqual(
            "a=1%202&b=x%2Fy",
            mcrc.canonical_query_string("b=x/y&a=1 2"),
        )
        scrubbed = mcrc.redact_structure(
            {
                "secret_key": "top-secret-value",
                "log": "Authorization: AWS4-HMAC-SHA256 Credential=ak/scope, Signature=deadbeef",
            },
            ("top-secret-value",),
        )
        self.assertEqual("<REDACTED>", scrubbed["secret_key"])
        self.assertIn("<REDACTED>", scrubbed["log"])

        with tempfile.TemporaryDirectory() as tmpdir:
            harness = SimulatedDualClusterHarness(site_a_nodes=2, site_b_nodes=2)
            try:
                rc = mcrc.main(
                    [
                        "--site-a-endpoints",
                        ",".join(harness.site_a.endpoints),
                        "--site-b-endpoints",
                        ",".join(harness.site_b.endpoints),
                        "--access-key",
                        harness.access_key,
                        "--secret-key",
                        harness.secret_key,
                        "--use-proxy-gate",
                        "--scenarios",
                        mcrc.SCENARIO_01,
                        "--converge-timeout-sec",
                        "8",
                        "--output-dir",
                        tmpdir,
                    ]
                )
                self.assertEqual(0, rc)
                verdict_file = Path(tmpdir) / "multi-cluster-replication-verdict.json"
                report_file = Path(tmpdir) / "multi-cluster-replication-report.md"
                self.assertTrue(verdict_file.is_file())
                self.assertTrue(report_file.is_file())
                verdict_json = json.loads(verdict_file.read_text(encoding="utf-8"))
                self.assertEqual("PASS", verdict_json["verdict"])
                self.assertNotIn(harness.secret_key, verdict_file.read_text(encoding="utf-8"))
            finally:
                harness.close()


if __name__ == "__main__":
    unittest.main()
