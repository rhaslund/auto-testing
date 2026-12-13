#!/usr/bin/env python3
"""Contract and mutation unit tests for scripts/replica_delete_marker_redelivery.py (REP-114)."""

from __future__ import annotations

import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
from pathlib import Path
import sys
import threading
import unittest
import urllib.parse
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.lib.s3_sigv4 import CaseFailed, SigV4Client
from scripts import replica_delete_marker_redelivery as mod


class _Target:
    """A versioned replication target, optionally with one defect.

    Defects:
    - "toggle": a creation for a marker that is present removes it.
    - "purge-ignored": a replica delete of a present marker version is a no-op.
    - "mints-own-marker": the source-version header is ignored.
    """

    def __init__(self, defect: str | None = None) -> None:
        self.defect = defect
        self.lock = threading.Lock()
        # Newest first: (version id, body or None for a delete marker).
        self.versions: dict[str, list[tuple[str, bytes | None]]] = {}
        self.minted = 0
        self.last_modified = "2026-01-01T00:00:00.250Z"
        self.replica_deletes: list[dict[str, object]] = []

    def mint(self) -> str:
        self.minted += 1
        return f"00000000-0000-4000-8000-{self.minted:012d}"


def _make_handler(target: _Target):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            pass

        def _send(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None) -> None:
            self.send_response(status)
            for name, value in {**(headers or {}), "Content-Length": str(len(body))}.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _parse(self) -> tuple[str, dict[str, str]]:
            parsed = urllib.parse.urlsplit(self.path)
            key = urllib.parse.unquote(parsed.path).lstrip("/").partition("/")[2]
            return key, dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))

        def do_PUT(self):
            key, query = self._parse()
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if not key or "versioning" in query:
                self._send(200)
                return
            with target.lock:
                version = target.mint()
                target.versions.setdefault(key, []).insert(0, (version, body))
            self._send(200, headers={"x-amz-version-id": version})

        def do_GET(self):
            key, query = self._parse()
            if not key:
                self._list(query.get("prefix", ""))
                return
            with target.lock:
                stack = list(target.versions.get(key, []))
            wanted = query.get("versionId")
            entry = next((item for item in stack if item[0] == wanted), None) if wanted else (stack[0] if stack else None)
            if entry is None or entry[1] is None:
                self._send(404, b"<Error><Code>NoSuchKey</Code></Error>")
                return
            self._send(200, entry[1], {"x-amz-version-id": entry[0]})

        def _list(self, prefix: str) -> None:
            rows = []
            with target.lock:
                for key, stack in target.versions.items():
                    if not key.startswith(prefix):
                        continue
                    for index, (version, body) in enumerate(stack):
                        tag = "DeleteMarker" if body is None else "Version"
                        latest = "true" if index == 0 else "false"
                        rows.append(
                            f"<{tag}><Key>{escape(key)}</Key><VersionId>{version}</VersionId>"
                            f"<IsLatest>{latest}</IsLatest><LastModified>{target.last_modified}</LastModified></{tag}>"
                        )
            body = f"<ListVersionsResult>{''.join(rows)}</ListVersionsResult>".encode()
            self._send(200, body, {"Content-Type": "application/xml"})

        def do_DELETE(self):
            key, query = self._parse()
            if not key:
                self._send(204)
                return
            replica = self.headers.get("x-amz-replication-status") == "REPLICA"
            marker = self.headers.get("x-rustfs-source-version-id")
            creates = self.headers.get("x-rustfs-source-deletemarker") == "true"
            with target.lock:
                stack = target.versions.setdefault(key, [])
                if replica:
                    target.replica_deletes.append(
                        {"query": dict(query), "marker": marker, "creates": creates,
                         "minio_twin": self.headers.get("x-minio-source-version-id"),
                         "mtime": self.headers.get("x-rustfs-source-mtime")}
                    )
                version = query.get("versionId")
                if version is not None:
                    is_marker = any(item == (version, None) for item in stack)
                    if not (target.defect == "purge-ignored" and replica and is_marker):
                        stack[:] = [item for item in stack if item[0] != version]
                elif replica and creates and marker and target.defect != "mints-own-marker":
                    present = any(item[0] == marker for item in stack)
                    if not present:
                        stack.insert(0, (marker, None))
                    elif target.defect == "toggle":
                        stack[:] = [item for item in stack if item[0] != marker]
                else:
                    stack.insert(0, (target.mint(), None))
            self._send(204)

    return Handler


class ReplicaDeleteMarkerRedeliveryTests(unittest.TestCase):
    def serve(self, defect: str | None = None) -> tuple[_Target, str]:
        target = _Target(defect)
        server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(target))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return target, f"http://127.0.0.1:{server.server_address[1]}"

    def run_case(self, defect: str | None = None):
        target, endpoint = self.serve(defect)
        return target, mod.case_rep_114(SigV4Client(endpoint, "access", "secret", timeout=5.0))

    def test_passes_when_every_delivery_keeps_the_marker(self):
        target, detail = self.run_case()
        self.assertEqual(detail["deliveries"], 3)
        creations = [call for call in target.replica_deletes if call["creates"]]
        self.assertEqual(len(creations), 3)
        for call in creations:
            self.assertEqual(call["query"], {}, "a marker creation carries no versionId query")
            self.assertEqual(call["marker"], detail["marker"])
            self.assertEqual(call["minio_twin"], detail["marker"])
            self.assertEqual(call["mtime"], "2026-01-01T00:00:02Z", "later than the data version")
        purges = [call for call in target.replica_deletes if not call["creates"]]
        self.assertEqual([call["query"] for call in purges], [{"versionId": detail["marker"]}])
        self.assertIsNone(purges[0]["marker"], "a marker purge names the version in the query only")
        self.assertEqual(target.versions, {mod.KEY: []}, "the case removes what it created")

    def test_fails_when_a_redelivery_removes_the_marker(self):
        with self.assertRaisesRegex(CaseFailed, "delivery 2 of 3: expected delete marker"):
            self.run_case("toggle")

    def test_fails_when_the_marker_purge_is_ignored(self):
        with self.assertRaisesRegex(CaseFailed, "replica delete-marker purge: expected only the data version"):
            self.run_case("purge-ignored")

    def test_fails_when_the_target_mints_its_own_marker(self):
        with self.assertRaisesRegex(CaseFailed, "delivery 1 of 3: expected delete marker"):
            self.run_case("mints-own-marker")

    def test_runner_exit_status_is_never_the_unsupported_code(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            for defect, expected in ((None, 0), ("toggle", 1)):
                _, endpoint = self.serve(defect)
                credentials = ["--access-key", "access", "--secret-key", "secret"]
                status = mod.main(["--endpoint", endpoint, *credentials, "--case", "REP-114"])
                self.assertEqual(status, expected, defect)
            self.assertNotEqual(mod.main(["--no-such-option"]), 2)

    def test_fails_when_the_listing_has_no_usable_modification_time(self):
        target, endpoint = self.serve()
        target.last_modified = "yesterday"
        with self.assertRaisesRegex(CaseFailed, "unreadable LastModified 'yesterday'"):
            mod.case_rep_114(SigV4Client(endpoint, "access", "secret", timeout=5.0))

    def test_purge_headers_carry_no_marker_identity(self):
        purge = mod.replica_delete_headers(None, "2026-01-01T00:00:00Z")
        self.assertEqual(purge["x-amz-replication-status"], "REPLICA")
        self.assertFalse([name for name in purge if "deletemarker" in name or "version-id" in name])


if __name__ == "__main__":
    unittest.main()
