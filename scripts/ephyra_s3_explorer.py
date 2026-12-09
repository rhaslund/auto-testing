#!/usr/bin/env python3
"""Seed-deterministic stateful S3 explorer, ddmin shrinker, and perf-cliff gate.

Zero external pip dependencies (Python 3 stdlib + ``scripts/lib/s3_sigv4.py``).

Capabilities:
- Seed-deterministic (`EPHYRA_SEED` / `--seed`) and JSONL/seed replay (`EPHYRA_REPLAY` / `--replay`)
  stateful S3 property exploration across 1 to 128+ round-robin endpoints (`--endpoints` / `--host-pattern`).
- Exact in-memory S3 reference oracle (`S3ReferenceModel`) modeling:
  * Objects, byte slices, and 0-byte suffix Range `416 InvalidRange` (`#10056`)
  * Version stacks, `DeleteMarker`s, explicit `versionId` reads/deletes
  * SSE-C customer keys + MD5 validation
  * Multipart uploads with per-part `CRC32`/`SHA256` checksums, SSE-C+Checksum
    `CompleteMultipartUpload` customer-key `400` requirement, `?partNumber=N` checksums,
    and cross-part seam Range GET (`#10081`, `#10114`, `#10126`)
  * Unordered/duplicate/missing-key `DeleteObjects` (`BUG-NEW-1`, `#10119`)
  * `ListObjectsV2(prefix, delimiter, start_after, max_keys)` with AWS S3 folded
    `CommonPrefixes` applied BEFORE `StartAfter` filtering
- Hierarchical `ddmin` failing-sequence shrinker producing minimal JSONL replay counterexamples.
- `--mode perf-cliff` probe measuring deep-prefix + high-tombstone + small `max_keys`
  `ListObjectsV2` `ms_per_returned_key` against a configurable threshold gate (`--max-ms-per-key`).
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
from pathlib import Path
import random
import re
import sys
import time
from typing import Any, Callable, Sequence

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.s3_sigv4 import (
    CaseFailed,
    Response,
    SigV4Client,
    crc32_ieee_b64,
    deterministic_bytes,
    expand_host_pattern,
    resolve_endpoints,
    sha256_b64,
    sha256_hex,
    ssec_headers_for_key,
    unique_bucket,
    xml_find_all,
    xml_find_text,
)


_RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$")


def parse_byte_range(header: str, object_size: int) -> tuple[int, int] | None:
    """Parse an HTTP `Range` header against `object_size`.

    Returns `(start, end)` inclusive on success, or `None` when unsatisfiable (HTTP 416).
    Specifically returns `None` for 0-byte objects with suffix range e.g. `bytes=-1` or `bytes=-64`.
    """
    m = _RANGE_RE.match(header.strip())
    if not m:
        return None
    raw_start, raw_end = m.groups()
    if not raw_start and not raw_end:
        return None
    if object_size == 0:
        # 0-byte objects have no satisfiable byte range (including suffix ranges bytes=-N).
        return None
    if not raw_start:
        suffix = int(raw_end)
        if suffix <= 0:
            return None
        start = max(0, object_size - suffix)
        return (start, object_size - 1)
    start = int(raw_start)
    if start >= object_size:
        return None
    if not raw_end:
        return (start, object_size - 1)
    end = int(raw_end)
    if end < start:
        return None
    return (start, min(end, object_size - 1))


def compute_checksum(algo: str, data: bytes) -> str:
    upper = algo.upper()
    if upper == "CRC32":
        return crc32_ieee_b64(data)
    if upper == "SHA256":
        return sha256_b64(data)
    raise ValueError(f"unsupported checksum algorithm: {algo!r}")


def checksum_header_name(algo: str) -> str:
    return f"x-amz-checksum-{algo.lower()}"


@dataclass
class OracleOutcome:
    status: int
    error_code: str | None = None
    body: bytes = b""
    version_id: str | None = None
    is_delete_marker: bool = False
    upload_id: str | None = None
    etag: str | None = None
    part_checksum: str | None = None
    contents: list[str] = field(default_factory=list)
    common_prefixes: list[str] = field(default_factory=list)
    is_truncated: bool = False
    next_continuation_token: str | None = None
    deleted_keys: list[str] = field(default_factory=list)
    versions_list: list[tuple[str, str, bool]] = field(default_factory=list)


@dataclass
class _OracleVersion:
    version_id: str
    body: bytes
    etag: str
    is_delete_marker: bool = False
    ssec_key_md5: str | None = None
    checksum_algo: str | None = None
    part_bodies: list[bytes] = field(default_factory=list)
    part_checksums: dict[int, str] = field(default_factory=dict)


@dataclass
class _OracleMultipart:
    key: str
    upload_id: str
    checksum_algo: str | None = None
    ssec_key_md5: str | None = None
    parts: dict[int, tuple[bytes, str, str | None]] = field(default_factory=dict)


class S3ReferenceModel:
    """Exact in-memory AWS S3 / RustFS protocol reference model."""

    def __init__(self) -> None:
        self.versioning_enabled: bool = False
        self.objects: dict[str, list[_OracleVersion]] = {}
        self.uploads: dict[str, _OracleMultipart] = {}
        self._seq: int = 0

    def _next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq:06d}"

    @staticmethod
    def _validate_ssec(
        ssec_key: bytes | None,
        ssec_md5_override: str | None = None,
    ) -> tuple[str | None, OracleOutcome | None]:
        if ssec_key is None and ssec_md5_override is None:
            return None, None
        if ssec_key is None or len(ssec_key) != 32:
            return None, OracleOutcome(status=400, error_code="InvalidArgument")
        expected_md5 = base64.b64encode(hashlib.md5(ssec_key).digest()).decode("ascii")
        provided_md5 = ssec_md5_override if ssec_md5_override is not None else expected_md5
        if provided_md5 != expected_md5:
            return None, OracleOutcome(status=400, error_code="InvalidArgument")
        return expected_md5, None

    def enable_versioning(self) -> OracleOutcome:
        self.versioning_enabled = True
        return OracleOutcome(status=200)

    def put_object(
        self,
        key: str,
        body: bytes,
        *,
        ssec_key: bytes | None = None,
        ssec_md5_override: str | None = None,
    ) -> OracleOutcome:
        ssec_md5, err = self._validate_ssec(ssec_key, ssec_md5_override)
        if err is not None:
            return err
        vid = self._next_id("v") if self.versioning_enabled else "null"
        etag = f'"{hashlib.md5(body).hexdigest()}"'
        rec = _OracleVersion(
            version_id=vid,
            body=body,
            etag=etag,
            is_delete_marker=False,
            ssec_key_md5=ssec_md5,
        )
        if self.versioning_enabled:
            self.objects.setdefault(key, []).append(rec)
        else:
            self.objects[key] = [rec]
        return OracleOutcome(status=200, version_id=vid, etag=etag)

    def _resolve_target(
        self,
        key: str,
        version_id: str | None,
    ) -> tuple[_OracleVersion | None, OracleOutcome | None]:
        stack = self.objects.get(key, [])
        if version_id is not None:
            rec = next((item for item in stack if item.version_id == version_id), None)
            if rec is None:
                return None, OracleOutcome(status=404, error_code="NoSuchVersion")
            if rec.is_delete_marker:
                return None, OracleOutcome(status=405, error_code="MethodNotAllowed", is_delete_marker=True)
            return rec, None
        if not stack:
            return None, OracleOutcome(status=404, error_code="NoSuchKey")
        latest = stack[-1]
        if latest.is_delete_marker:
            return None, OracleOutcome(status=404, error_code="NoSuchKey", is_delete_marker=True)
        return latest, None

    def get_object(
        self,
        key: str,
        *,
        version_id: str | None = None,
        range_header: str | None = None,
        ssec_key: bytes | None = None,
        ssec_md5_override: str | None = None,
        part_number: int | None = None,
    ) -> OracleOutcome:
        rec, err = self._resolve_target(key, version_id)
        if err is not None:
            return err
        assert rec is not None

        if rec.ssec_key_md5 is not None:
            if ssec_key is None and ssec_md5_override is None:
                return OracleOutcome(status=400, error_code="InvalidRequest")
            provided_md5, ssec_err = self._validate_ssec(ssec_key, ssec_md5_override)
            if ssec_err is not None:
                return ssec_err
            if provided_md5 != rec.ssec_key_md5:
                return OracleOutcome(status=403, error_code="AccessDenied")
        elif ssec_key is not None or ssec_md5_override is not None:
            return OracleOutcome(status=400, error_code="InvalidRequest")

        payload = rec.body
        part_cksum: str | None = None
        if part_number is not None:
            if not rec.part_bodies:
                if part_number != 1:
                    return OracleOutcome(status=400, error_code="InvalidPartNumber")
            else:
                if part_number < 1 or part_number > len(rec.part_bodies):
                    return OracleOutcome(status=400, error_code="InvalidPartNumber")
                payload = rec.part_bodies[part_number - 1]
                part_cksum = rec.part_checksums.get(part_number)

        if range_header is not None:
            span = parse_byte_range(range_header, len(payload))
            if span is None:
                return OracleOutcome(status=416, error_code="InvalidRange")
            start, end = span
            return OracleOutcome(
                status=206,
                body=payload[start : end + 1],
                version_id=rec.version_id,
                etag=rec.etag,
                part_checksum=part_cksum,
            )

        return OracleOutcome(
            status=200,
            body=payload,
            version_id=rec.version_id,
            etag=rec.etag,
            part_checksum=part_cksum,
        )

    def head_object(
        self,
        key: str,
        *,
        version_id: str | None = None,
        ssec_key: bytes | None = None,
        ssec_md5_override: str | None = None,
        part_number: int | None = None,
    ) -> OracleOutcome:
        out = self.get_object(
            key,
            version_id=version_id,
            ssec_key=ssec_key,
            ssec_md5_override=ssec_md5_override,
            part_number=part_number,
        )
        return OracleOutcome(
            status=out.status,
            error_code=out.error_code,
            body=b"",
            version_id=out.version_id,
            is_delete_marker=out.is_delete_marker,
            etag=out.etag,
            part_checksum=out.part_checksum,
        )

    def delete_object(self, key: str, *, version_id: str | None = None) -> OracleOutcome:
        if version_id is not None:
            stack = self.objects.get(key, [])
            kept = [item for item in stack if item.version_id != version_id]
            if kept:
                self.objects[key] = kept
            else:
                self.objects.pop(key, None)
            return OracleOutcome(status=204, version_id=version_id)
        if self.versioning_enabled:
            marker_id = self._next_id("dm")
            self.objects.setdefault(key, []).append(
                _OracleVersion(
                    version_id=marker_id,
                    body=b"",
                    etag="",
                    is_delete_marker=True,
                )
            )
            return OracleOutcome(status=204, version_id=marker_id, is_delete_marker=True)
        self.objects.pop(key, None)
        return OracleOutcome(status=204)

    def delete_objects(self, items: Sequence[tuple[str, str | None]]) -> OracleOutcome:
        """Apply batch DeleteObjects idempotently (supports unordered, duplicate, missing keys)."""
        seen: set[tuple[str, str | None]] = set()
        deleted_keys: list[str] = []
        for raw_key, vid in items:
            pair = (raw_key, vid)
            if pair in seen:
                deleted_keys.append(raw_key)
                continue
            seen.add(pair)
            self.delete_object(raw_key, version_id=vid)
            deleted_keys.append(raw_key)
        return OracleOutcome(status=200, deleted_keys=deleted_keys)

    def create_multipart_upload(
        self,
        key: str,
        *,
        checksum_algo: str | None = None,
        ssec_key: bytes | None = None,
        ssec_md5_override: str | None = None,
    ) -> OracleOutcome:
        ssec_md5, err = self._validate_ssec(ssec_key, ssec_md5_override)
        if err is not None:
            return err
        uid = self._next_id("mpu")
        self.uploads[uid] = _OracleMultipart(
            key=key,
            upload_id=uid,
            checksum_algo=checksum_algo.upper() if checksum_algo else None,
            ssec_key_md5=ssec_md5,
        )
        return OracleOutcome(status=200, upload_id=uid)

    def upload_part(
        self,
        key: str,
        upload_id: str,
        part_number: int,
        data: bytes,
        *,
        checksum_b64: str | None = None,
        ssec_key: bytes | None = None,
        ssec_md5_override: str | None = None,
        server_etag: str | None = None,
    ) -> OracleOutcome:
        up = self.uploads.get(upload_id)
        if up is None or up.key != key:
            return OracleOutcome(status=404, error_code="NoSuchUpload")
        if up.ssec_key_md5 is not None:
            if ssec_key is None and ssec_md5_override is None:
                return OracleOutcome(status=400, error_code="InvalidRequest")
            provided_md5, ssec_err = self._validate_ssec(ssec_key, ssec_md5_override)
            if ssec_err is not None:
                return ssec_err
            if provided_md5 != up.ssec_key_md5:
                return OracleOutcome(status=403, error_code="AccessDenied")
        elif ssec_key is not None or ssec_md5_override is not None:
            return OracleOutcome(status=400, error_code="InvalidRequest")
        computed: str | None = None
        if up.checksum_algo:
            computed = compute_checksum(up.checksum_algo, data)
            if checksum_b64 is not None and checksum_b64 != computed:
                return OracleOutcome(status=400, error_code="BadDigest")
        etag = server_etag if server_etag else f'"{hashlib.md5(data).hexdigest()}"'
        up.parts[part_number] = (data, etag, computed)
        return OracleOutcome(status=200, etag=etag, part_checksum=computed)

    def complete_multipart_upload(
        self,
        key: str,
        upload_id: str,
        parts: Sequence[tuple[int, str, str | None]],
        *,
        ssec_key: bytes | None = None,
        ssec_md5_override: str | None = None,
    ) -> OracleOutcome:
        up = self.uploads.get(upload_id)
        if up is None or up.key != key:
            return OracleOutcome(status=404, error_code="NoSuchUpload")
        # AWS S3 / RustFS contract: SSE-C + additional checksum MPU requires customer key headers on Complete.
        if up.ssec_key_md5 is not None and up.checksum_algo is not None:
            if ssec_key is None and ssec_md5_override is None:
                return OracleOutcome(status=400, error_code="InvalidRequest")
            provided_md5, ssec_err = self._validate_ssec(ssec_key, ssec_md5_override)
            if ssec_err is not None:
                return ssec_err
            if provided_md5 != up.ssec_key_md5:
                return OracleOutcome(status=403, error_code="AccessDenied")

        if not parts:
            return OracleOutcome(status=400, error_code="MalformedXML")
        prev_num = 0
        part_bodies: list[bytes] = []
        part_checksums: dict[int, str] = {}
        md5_concat = bytearray()
        for idx, (pnum, etag, cksum) in enumerate(parts, start=1):
            if pnum <= prev_num or pnum not in up.parts:
                return OracleOutcome(status=400, error_code="InvalidPart")
            prev_num = pnum
            pdata, p_etag, p_cksum = up.parts[pnum]
            if etag.strip('"') != p_etag.strip('"'):
                return OracleOutcome(status=400, error_code="InvalidPart")
            if up.checksum_algo and cksum is not None and p_cksum is not None and cksum != p_cksum:
                return OracleOutcome(status=400, error_code="BadDigest")
            part_bodies.append(pdata)
            if p_cksum is not None:
                part_checksums[idx] = p_cksum
            md5_concat.extend(hashlib.md5(pdata).digest())

        combined = b"".join(part_bodies)
        final_etag = f'"{hashlib.md5(bytes(md5_concat)).hexdigest()}-{len(part_bodies)}"'
        vid = self._next_id("v") if self.versioning_enabled else "null"
        rec = _OracleVersion(
            version_id=vid,
            body=combined,
            etag=final_etag,
            is_delete_marker=False,
            ssec_key_md5=up.ssec_key_md5,
            checksum_algo=up.checksum_algo,
            part_bodies=part_bodies,
            part_checksums=part_checksums,
        )
        if self.versioning_enabled:
            self.objects.setdefault(key, []).append(rec)
        else:
            self.objects[key] = [rec]
        self.uploads.pop(upload_id, None)
        return OracleOutcome(status=200, version_id=vid, etag=final_etag)

    def list_objects_v2(
        self,
        *,
        prefix: str = "",
        delimiter: str = "",
        start_after: str = "",
        max_keys: int = 1000,
        continuation_token: str | None = None,
    ) -> OracleOutcome:
        """List visible keys with AWS S3 folded CommonPrefixes applied BEFORE StartAfter."""
        live_keys = sorted(
            k
            for k, stack in self.objects.items()
            if stack and not stack[-1].is_delete_marker and k.startswith(prefix)
        )
        entries: dict[str, str] = {}
        plen = len(prefix)
        for key in live_keys:
            if delimiter:
                idx = key.find(delimiter, plen)
                if idx != -1:
                    cp = key[: idx + len(delimiter)]
                    entries.setdefault(cp, "prefix")
                    continue
            entries[key] = "key"

        ordered = sorted(entries.items(), key=lambda pair: pair[0])
        cursor = continuation_token if continuation_token is not None else (start_after or None)
        if cursor is not None:
            ordered = [(name, kind) for name, kind in ordered if name > cursor]

        limit = max(0, max_keys)
        page = ordered[:limit]
        is_truncated = len(ordered) > limit and limit > 0
        next_token = page[-1][0] if is_truncated and page else None
        contents = [name for name, kind in page if kind == "key"]
        common_prefixes = [name for name, kind in page if kind == "prefix"]
        return OracleOutcome(
            status=200,
            contents=contents,
            common_prefixes=common_prefixes,
            is_truncated=is_truncated,
            next_continuation_token=next_token,
        )

    def list_object_versions(self, *, prefix: str = "") -> OracleOutcome:
        rows: list[tuple[str, str, bool]] = []
        for key in sorted(self.objects):
            if prefix and not key.startswith(prefix):
                continue
            for rec in reversed(self.objects[key]):
                rows.append((key, rec.version_id, rec.is_delete_marker))
        return OracleOutcome(status=200, versions_list=rows)


# ---------------------------------------------------------------------------
# Stateful S3 Operations, Generator, Executor & ddmin Shrinker
# ---------------------------------------------------------------------------


@dataclass
class S3Op:
    kind: str
    params: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "params": self.params}

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "S3Op":
        return cls(kind=str(raw["kind"]), params=dict(raw.get("params") or {}))


def ddmin_shrink(items: Sequence[Any], fails: Callable[[list[Any]], bool]) -> list[Any]:
    """Minimizing delta debugging (`ddmin`) over a sequence of operations.

    Returns a 1-minimal subsequence `S` of `items` such that `fails(S)` is True.
    """
    current = list(items)
    if len(current) <= 1:
        return current
    n = 2
    while len(current) >= 2:
        chunk_size = max(1, len(current) // n)
        subsets: list[tuple[int, int]] = []
        idx = 0
        while idx < len(current):
            subsets.append((idx, min(len(current), idx + chunk_size)))
            idx += chunk_size

        reduced = False
        # Try single chunks first
        for start, end in subsets:
            candidate = current[start:end]
            if candidate and len(candidate) < len(current) and fails(candidate):
                current = candidate
                n = 2
                reduced = True
                break
        if reduced:
            continue

        # Try complements (removing one chunk)
        for start, end in subsets:
            candidate = current[:start] + current[end:]
            if candidate and len(candidate) < len(current) and fails(candidate):
                current = candidate
                n = max(2, n - 1)
                reduced = True
                break
        if reduced:
            continue

        if n >= len(current):
            break
        n = min(len(current), n * 2)
    return current


def write_counterexample_jsonl(
    path: Path,
    ops: Sequence[S3Op],
    *,
    seed: int,
    failure_message: str,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        json.dumps(
            {
                "meta": True,
                "seed": seed,
                "op_count": len(ops),
                "failure_message": failure_message,
            },
            sort_keys=True,
        )
    ]
    for op in ops:
        lines.append(json.dumps(op.to_dict(), sort_keys=True))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def load_counterexample_jsonl(path: Path) -> tuple[dict[str, Any], list[S3Op]]:
    meta: dict[str, Any] = {}
    ops: list[S3Op] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        obj = json.loads(line)
        if obj.get("meta"):
            meta = obj
            continue
        ops.append(S3Op.from_dict(obj))
    return meta, ops


def parse_replay_spec(spec: str) -> tuple[str, dict[str, Any]]:
    """Parse `EPHYRA_REPLAY` / `--replay`: JSONL path or `seed[:iter]`."""
    p = Path(spec)
    if p.is_file() or spec.endswith((".jsonl", ".json")):
        return ("jsonl", {"path": p})
    if ":" in spec:
        seed_raw, iter_raw = spec.split(":", 1)
        return ("seed", {"seed": int(seed_raw), "iteration": int(iter_raw)})
    return ("seed", {"seed": int(spec), "iteration": 0})


class EndpointPool:
    """Thread-safe / deterministic round-robin pool of SigV4Client endpoints (1..128+ nodes)."""

    def __init__(self, clients: Sequence[SigV4Client]) -> None:
        if not clients:
            raise ValueError("EndpointPool requires at least one SigV4Client")
        self.clients = list(clients)
        self._cursor = 0

    def next_client(self, node_hint: int | None = None) -> SigV4Client:
        if node_hint is not None:
            return self.clients[node_hint % len(self.clients)]
        client = self.clients[self._cursor % len(self.clients)]
        self._cursor += 1
        return client


_KEY_POOL = [
    "alpha.bin",
    "zero.bin",
    "dir/a/b/c/deep",
    "dir/a/b/c/deep2",
    "dir/a/d/leaf.txt",
    "dir/a/z.txt",
    "dir/b/item.txt",
    "ssec/secret.bin",
]


def generate_op_trace(
    seed: int,
    num_ops: int = 24,
    *,
    mpu_part1_bytes: int = 5 * 1024 * 1024 + 64,
) -> list[S3Op]:
    """Generate a seed-deterministic sequence of stateful S3 operations."""
    rng = random.Random(seed)
    ops: list[S3Op] = []
    versioned = rng.choice([True, False])
    if versioned:
        ops.append(S3Op("enable_versioning", {}))

    known_keys: list[str] = []
    latest_ssec: dict[str, str | None] = {}
    version_syms: list[tuple[str, str]] = []
    version_ssec: dict[tuple[str, str], str | None] = {}
    sym_seq = 0
    mpu_seq = 0

    # Ensure deterministic seed coverage of folded-prefix & 0B suffix range early.
    zero_sym = f"v{sym_seq}"
    ops.append(S3Op("put", {"key": "zero.bin", "size": 0, "seed": f"{seed}-z", "sym": zero_sym}))
    known_keys.append("zero.bin")
    latest_ssec["zero.bin"] = None
    version_syms.append(("zero.bin", zero_sym))
    version_ssec[("zero.bin", zero_sym)] = None
    sym_seq += 1
    ops.append(S3Op("get", {"key": "zero.bin", "range": "bytes=-1"}))

    for step in range(num_ops):
        choice = rng.randrange(10)
        key = rng.choice(_KEY_POOL)
        if choice in (0, 1, 2):
            size = rng.choice([0, 64, 512, 4096])
            use_ssec = rng.random() < 0.35
            ssec_seed = f"ssec-{seed}-{step % 3}" if use_ssec else None
            sym = f"v{sym_seq}"
            sym_seq += 1
            ops.append(
                S3Op(
                    "put",
                    {
                        "key": key,
                        "size": size,
                        "seed": f"{seed}-{step}",
                        "ssec_seed": ssec_seed,
                        "sym": sym,
                    },
                )
            )
            if key not in known_keys:
                known_keys.append(key)
            latest_ssec[key] = ssec_seed
            version_syms.append((key, sym))
            version_ssec[(key, sym)] = ssec_seed
        elif choice in (3, 4):
            target_key = rng.choice(known_keys) if known_keys else key
            rng_header = rng.choice([None, "bytes=0-15", "bytes=-1", "bytes=-64", "bytes=999999-"])
            vid_sym = None
            if versioned and version_syms and rng.random() < 0.3:
                cand = [vs for vs in version_syms if vs[0] == target_key]
                if cand:
                    vid_sym = rng.choice(cand)[1]
            if vid_sym is not None:
                has_live_target = True
                expected_ssec = version_ssec.get((target_key, vid_sym))
            else:
                has_live_target = target_key in latest_ssec
                expected_ssec = latest_ssec.get(target_key)

            use_wrong_key = rng.random() < 0.2
            ssec_seed = expected_ssec
            if expected_ssec is not None:
                if use_wrong_key:
                    ssec_seed = f"{expected_ssec}-wrong"
                elif rng.random() < 0.15:
                    ssec_seed = None  # missing customer key
            elif has_live_target and rng.random() < 0.15:
                ssec_seed = f"spurious-ssec-{seed}-{step}"  # SSE-C on unencrypted object -> 400 InvalidRequest
            ops.append(
                S3Op(
                    "get",
                    {
                        "key": target_key,
                        "range": rng_header,
                        "ssec_seed": ssec_seed,
                        "version_sym": vid_sym,
                    },
                )
            )
        elif choice == 5:
            target_key = rng.choice(known_keys) if known_keys else key
            ops.append(S3Op("delete", {"key": target_key}))
            latest_ssec.pop(target_key, None)
        elif choice == 6:
            batch_keys = [rng.choice(_KEY_POOL) for _ in range(rng.randint(2, 5))]
            # Inject duplicate + missing key
            batch_keys.append(batch_keys[0])
            batch_keys.append("non-existent-ephyra.txt")
            rng.shuffle(batch_keys)
            ops.append(S3Op("delete_batch", {"items": [[k, None] for k in batch_keys]}))
            for k in batch_keys:
                latest_ssec.pop(k, None)
        elif choice == 7:
            ops.append(
                S3Op(
                    "list_v2",
                    {
                        "prefix": rng.choice(["", "dir/a/", "dir/"]),
                        "delimiter": rng.choice(["", "/"]),
                        "start_after": rng.choice(["", "dir/a/b/c/deep", "dir/a/b/", "dir/a/a"]),
                        "max_keys": rng.choice([1, 2, 10]),
                    },
                )
            )
        elif choice == 8:
            mpu_key = "mpu-ephyra.bin"
            algo = rng.choice(["CRC32", "SHA256"])
            use_ssec = rng.random() < 0.65
            ssec_seed = f"mpu-ssec-{seed}-{step % 2}" if use_ssec else None
            msym = f"mpu{mpu_seq}"
            mpu_seq += 1
            p1_size = mpu_part1_bytes
            p2_size = rng.choice([1024, 4096])
            ops.append(
                S3Op(
                    "mpu_full",
                    {
                        "key": mpu_key,
                        "algo": algo,
                        "ssec_seed": ssec_seed,
                        "p1_size": p1_size,
                        "p2_size": p2_size,
                        "seed": f"{seed}-mpu-{step}",
                        "test_keyless_complete": use_ssec,
                        "seam_before": 64,
                        "seam_after": 64,
                        "sym": msym,
                    },
                )
            )
            if mpu_key not in known_keys:
                known_keys.append(mpu_key)
            latest_ssec[mpu_key] = ssec_seed
            version_syms.append((mpu_key, msym))
            version_ssec[(mpu_key, msym)] = ssec_seed
        else:
            ops.append(
                S3Op(
                    "list_v2",
                    {
                        "prefix": "dir/a/",
                        "delimiter": "/",
                        "start_after": "dir/a/b/c/deep",
                        "max_keys": 100,
                    },
                )
            )
    return ops


def _derive_ssec_key(seed_str: str) -> bytes:
    return hashlib.sha256(seed_str.encode("utf-8")).digest()


def _build_delete_objects_xml(items: Sequence[tuple[str, str | None]]) -> bytes:
    parts = ['<?xml version="1.0" encoding="UTF-8"?><Delete>']
    for k, vid in items:
        parts.append(f"<Object><Key>{k}</Key>")
        if vid:
            parts.append(f"<VersionId>{vid}</VersionId>")
        parts.append("</Object>")
    parts.append("</Delete>")
    return "".join(parts).encode("utf-8")


def _build_complete_mpu_xml(parts: Sequence[tuple[int, str, str | None, str | None]]) -> bytes:
    chunks = ['<CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/">']
    for pnum, etag, algo, cksum in parts:
        chunks.append(f"<Part><PartNumber>{pnum}</PartNumber><ETag>{etag}</ETag>")
        if algo and cksum:
            tag = "ChecksumCRC32" if algo.upper() == "CRC32" else "ChecksumSHA256"
            chunks.append(f"<{tag}>{cksum}</{tag}>")
        chunks.append("</Part>")
    chunks.append("</CompleteMultipartUpload>")
    return "".join(chunks).encode("utf-8")


def _cleanup_bucket(client: SigV4Client, bucket: str) -> None:
    try:
        vers = client.request("GET", f"/{bucket}", query={"versions": ""})
        if vers.status == 200 and vers.body:
            root = vers.xml()
            for tag in ("Version", "DeleteMarker"):
                for item in xml_find_all(root, tag):
                    k = xml_find_text(item, "Key")
                    vid = xml_find_text(item, "VersionId")
                    if k:
                        q = {"versionId": vid} if vid and vid != "null" else None
                        client.request("DELETE", f"/{bucket}/{k.lstrip('/')}", query=q)
        ups = client.request("GET", f"/{bucket}", query={"uploads": ""})
        if ups.status == 200 and ups.body:
            root = ups.xml()
            for up in xml_find_all(root, "Upload"):
                k = xml_find_text(up, "Key")
                uid = xml_find_text(up, "UploadId")
                if k and uid:
                    client.request("DELETE", f"/{bucket}/{k.lstrip('/')}", query={"uploadId": uid})
        client.request("DELETE", f"/{bucket}")
    except Exception:
        pass


def execute_op_trace(
    pool: EndpointPool,
    ops: Sequence[S3Op],
    *,
    bucket_prefix: str = "ephyra",
) -> None:
    """Execute `ops` against `pool` while differential-checking every step against `S3ReferenceModel`."""
    oracle = S3ReferenceModel()
    bucket = unique_bucket(bucket_prefix)
    create_resp = pool.next_client(0).request("PUT", f"/{bucket}")
    if create_resp.status not in (200, 204):
        raise CaseFailed(f"CreateBucket {bucket} failed: HTTP {create_resp.status} {create_resp.text()[:160]}")

    sym_to_live_vid: dict[str, str] = {}
    sym_to_oracle_vid: dict[str, str] = {}
    try:
        for step_idx, op in enumerate(ops):
            client = pool.next_client()
            p = op.params

            if op.kind == "enable_versioning":
                o_res = oracle.enable_versioning()
                body = (
                    b'<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                    b"<Status>Enabled</Status></VersioningConfiguration>"
                )
                resp = client.request("PUT", f"/{bucket}", query={"versioning": ""}, body=body, headers={"Content-Type": "application/xml"})
                if resp.status not in (200, 204):
                    raise CaseFailed(f"step {step_idx} PutBucketVersioning: expected {o_res.status}, got {resp.status}")

            elif op.kind == "put":
                key = str(p["key"])
                payload = deterministic_bytes(str(p.get("seed", f"p{step_idx}")), int(p.get("size", 0)))
                ssec_seed = p.get("ssec_seed")
                ssec_key = _derive_ssec_key(ssec_seed) if ssec_seed else None
                hdrs = ssec_headers_for_key(ssec_key) if ssec_key else {}
                o_res = oracle.put_object(key, payload, ssec_key=ssec_key)
                resp = client.request("PUT", f"/{bucket}/{key}", headers=hdrs, body=payload)
                if resp.status != o_res.status:
                    raise CaseFailed(
                        f"step {step_idx} PUT {key}: expected HTTP {o_res.status}, got {resp.status} ({resp.text()[:160]})"
                    )
                live_vid = resp.header("x-amz-version-id")
                if o_res.version_id and "sym" in p:
                    sym_to_oracle_vid[str(p["sym"])] = o_res.version_id
                    if live_vid:
                        sym_to_live_vid[str(p["sym"])] = live_vid

            elif op.kind == "get":
                key = str(p["key"])
                rng_hdr = p.get("range")
                ssec_seed = p.get("ssec_seed")
                ssec_key = _derive_ssec_key(ssec_seed) if ssec_seed else None
                vsym = p.get("version_sym")
                o_vid = None
                live_vid = None
                if vsym is not None and str(vsym) in sym_to_oracle_vid and str(vsym) in sym_to_live_vid:
                    o_vid = sym_to_oracle_vid[str(vsym)]
                    live_vid = sym_to_live_vid[str(vsym)]
                o_res = oracle.get_object(key, version_id=o_vid, range_header=rng_hdr, ssec_key=ssec_key)
                hdrs = ssec_headers_for_key(ssec_key) if ssec_key else {}
                if rng_hdr:
                    hdrs["Range"] = str(rng_hdr)
                q = {"versionId": live_vid} if live_vid else None
                resp = client.request("GET", f"/{bucket}/{key}", query=q, headers=hdrs)
                if resp.status != o_res.status:
                    # Allow 400 vs 403 equivalence on wrong SSE-C customer key across S3 dialects;
                    # missing SSE-C key or SSE-C on unencrypted objects must strictly return 400.
                    if not (o_res.error_code == "AccessDenied" and ssec_key is not None and resp.status in (400, 403)):
                        raise CaseFailed(
                            f"step {step_idx} GET {key} (range={rng_hdr}): expected HTTP {o_res.status}, got {resp.status} ({resp.text()[:160]})"
                        )
                if o_res.status in (200, 206) and resp.body != o_res.body:
                    raise CaseFailed(
                        f"step {step_idx} GET {key} body mismatch: got {len(resp.body)}B expected {len(o_res.body)}B"
                    )

            elif op.kind == "delete":
                key = str(p["key"])
                o_res = oracle.delete_object(key)
                resp = client.request("DELETE", f"/{bucket}/{key}")
                if resp.status not in (200, 204):
                    raise CaseFailed(f"step {step_idx} DELETE {key}: expected 204, got {resp.status}")

            elif op.kind == "delete_batch":
                raw_items = [(str(item[0]), item[1]) for item in p.get("items", [])]
                if not raw_items:
                    continue
                o_res = oracle.delete_objects(raw_items)
                xml_body = _build_delete_objects_xml(raw_items)
                md5_b64 = base64.b64encode(hashlib.md5(xml_body).digest()).decode("ascii")
                resp = client.request(
                    "POST",
                    f"/{bucket}",
                    query={"delete": ""},
                    headers={"Content-Type": "application/xml", "Content-MD5": md5_b64},
                    body=xml_body,
                )
                if resp.status != o_res.status:
                    raise CaseFailed(f"step {step_idx} DeleteObjects: expected 200, got {resp.status} ({resp.text()[:160]})")
                errs = xml_find_all(resp.xml(), "Error")
                if errs:
                    raise CaseFailed(
                        f"step {step_idx} DeleteObjects returned <Error>: {[xml_find_text(e, 'Code') for e in errs]}"
                    )

            elif op.kind == "list_v2":
                prefix = str(p.get("prefix", ""))
                delim = str(p.get("delimiter", ""))
                start_after = str(p.get("start_after", ""))
                max_keys = int(p.get("max_keys", 100))
                # Collect paginated list from live server & oracle
                got_keys: list[str] = []
                got_cps: list[str] = []
                token: str | None = None
                for _page in range(50):
                    q: dict[str, str] = {"list-type": "2", "max-keys": str(max_keys)}
                    if prefix:
                        q["prefix"] = prefix
                    if delim:
                        q["delimiter"] = delim
                    if start_after and not token:
                        q["start-after"] = start_after
                    if token:
                        q["continuation-token"] = token
                    resp = client.request("GET", f"/{bucket}", query=q)
                    if resp.status != 200:
                        raise CaseFailed(f"step {step_idx} ListObjectsV2 failed: HTTP {resp.status}")
                    root = resp.xml()
                    for item in xml_find_all(root, "Contents"):
                        k = xml_find_text(item, "Key")
                        if k is not None:
                            got_keys.append(k)
                    for cp in xml_find_all(root, "CommonPrefixes"):
                        cp_pfx = xml_find_text(cp, "Prefix")
                        if cp_pfx is not None:
                            got_cps.append(cp_pfx)
                    trunc = (xml_find_text(root, "IsTruncated") or "").lower() == "true"
                    if not trunc:
                        break
                    token = xml_find_text(root, "NextContinuationToken")
                    if not token:
                        raise CaseFailed(f"step {step_idx} ListObjectsV2 IsTruncated=true without NextContinuationToken")
                else:
                    raise CaseFailed(f"step {step_idx} ListObjectsV2 exceeded 50-page bound")

                exp_keys: list[str] = []
                exp_cps: list[str] = []
                o_tok: str | None = None
                for _ in range(50):
                    o_page = oracle.list_objects_v2(
                        prefix=prefix,
                        delimiter=delim,
                        start_after=start_after,
                        max_keys=max_keys,
                        continuation_token=o_tok,
                    )
                    exp_keys.extend(o_page.contents)
                    exp_cps.extend(o_page.common_prefixes)
                    if not o_page.is_truncated:
                        break
                    o_tok = o_page.next_continuation_token

                if got_keys != exp_keys or got_cps != exp_cps:
                    raise CaseFailed(
                        f"step {step_idx} ListObjectsV2(prefix={prefix!r}, delim={delim!r}, start_after={start_after!r}) "
                        f"mismatch: got keys={got_keys} cps={got_cps}, expected keys={exp_keys} cps={exp_cps}"
                    )

            elif op.kind == "mpu_full":
                key = str(p["key"])
                algo = str(p.get("algo", "SHA256")).upper()
                ssec_seed = p.get("ssec_seed")
                ssec_key = _derive_ssec_key(ssec_seed) if ssec_seed else None
                ssec_hdrs = ssec_headers_for_key(ssec_key) if ssec_key else {}
                p1 = deterministic_bytes(f"{p.get('seed', step_idx)}-p1", int(p.get("p1_size", 4096)))
                p2 = deterministic_bytes(f"{p.get('seed', step_idx)}-p2", int(p.get("p2_size", 2048)))
                ck_hdr = checksum_header_name(algo)
                ck1 = compute_checksum(algo, p1)
                ck2 = compute_checksum(algo, p2)

                # Create MPU
                o_cr = oracle.create_multipart_upload(key, checksum_algo=algo, ssec_key=ssec_key)
                cr = client.request(
                    "POST",
                    f"/{bucket}/{key}",
                    query={"uploads": ""},
                    headers={"x-amz-checksum-algorithm": algo, **ssec_hdrs},
                )
                if cr.status != 200:
                    raise CaseFailed(f"step {step_idx} CreateMultipartUpload failed: {cr.status}")
                uid = xml_find_text(cr.xml(), "UploadId") or ""
                if not uid or not o_cr.upload_id:
                    raise CaseFailed(f"step {step_idx} CreateMultipartUpload empty UploadId")

                # Upload parts
                u1 = client.request(
                    "PUT",
                    f"/{bucket}/{key}",
                    query={"partNumber": "1", "uploadId": uid},
                    headers={ck_hdr: ck1, "x-amz-sdk-checksum-algorithm": algo, **ssec_hdrs},
                    body=p1,
                )
                if u1.status != 200:
                    raise CaseFailed(f"step {step_idx} UploadPart 1 failed: {u1.status}")
                etag1 = u1.header("etag") or ""
                oracle.upload_part(key, o_cr.upload_id, 1, p1, checksum_b64=ck1, ssec_key=ssec_key, server_etag=etag1)

                u2 = pool.next_client().request(
                    "PUT",
                    f"/{bucket}/{key}",
                    query={"partNumber": "2", "uploadId": uid},
                    headers={ck_hdr: ck2, "x-amz-sdk-checksum-algorithm": algo, **ssec_hdrs},
                    body=p2,
                )
                if u2.status != 200:
                    raise CaseFailed(f"step {step_idx} UploadPart 2 failed: {u2.status}")
                etag2 = u2.header("etag") or ""
                oracle.upload_part(key, o_cr.upload_id, 2, p2, checksum_b64=ck2, ssec_key=ssec_key, server_etag=etag2)

                comp_xml = _build_complete_mpu_xml([(1, etag1, algo, ck1), (2, etag2, algo, ck2)])
                # If SSE-C + Checksum, test keyless CompleteMultipartUpload returns 400
                if ssec_key is not None and p.get("test_keyless_complete", True):
                    o_bad = oracle.complete_multipart_upload(
                        key, o_cr.upload_id, [(1, etag1, ck1), (2, etag2, ck2)], ssec_key=None
                    )
                    bad_comp = client.request(
                        "POST",
                        f"/{bucket}/{key}",
                        query={"uploadId": uid},
                        headers={"Content-Type": "application/xml"},
                        body=comp_xml,
                    )
                    if bad_comp.status != o_bad.status:
                        raise CaseFailed(
                            f"step {step_idx} keyless SSE-C+Checksum CompleteMultipartUpload expected {o_bad.status}, got {bad_comp.status}"
                        )

                o_comp = oracle.complete_multipart_upload(
                    key, o_cr.upload_id, [(1, etag1, ck1), (2, etag2, ck2)], ssec_key=ssec_key
                )
                comp = client.request(
                    "POST",
                    f"/{bucket}/{key}",
                    query={"uploadId": uid},
                    headers={"Content-Type": "application/xml", **ssec_hdrs},
                    body=comp_xml,
                )
                if comp.status != o_comp.status:
                    raise CaseFailed(
                        f"step {step_idx} CompleteMultipartUpload expected {o_comp.status}, got {comp.status} ({comp.text()[:160]})"
                    )
                live_vid = comp.header("x-amz-version-id")
                if o_comp.version_id and "sym" in p:
                    sym_to_oracle_vid[str(p["sym"])] = o_comp.version_id
                    if live_vid:
                        sym_to_live_vid[str(p["sym"])] = live_vid

                # Verify partNumber=1 HEAD checksum and partNumber=2 GET checksum & body unconditionally
                read_hdrs = {"x-amz-checksum-mode": "ENABLED", **ssec_hdrs}
                hp1 = pool.next_client().request(
                    "HEAD",
                    f"/{bucket}/{key}",
                    query={"partNumber": "1"},
                    headers=read_hdrs,
                )
                if hp1.status not in (200, 206):
                    raise CaseFailed(f"step {step_idx} HEAD ?partNumber=1 mismatch (status={hp1.status})")
                got_ck1 = hp1.header(ck_hdr)
                if got_ck1 is None or got_ck1 != ck1:
                    raise CaseFailed(f"step {step_idx} HEAD ?partNumber=1 checksum {got_ck1!r} != {ck1!r}")

                gp2 = pool.next_client().request(
                    "GET",
                    f"/{bucket}/{key}",
                    query={"partNumber": "2"},
                    headers=read_hdrs,
                )
                if gp2.status not in (200, 206) or gp2.body != p2:
                    raise CaseFailed(f"step {step_idx} GET ?partNumber=2 mismatch (status={gp2.status})")
                got_ck2 = gp2.header(ck_hdr)
                if got_ck2 is None or got_ck2 != ck2:
                    raise CaseFailed(f"step {step_idx} GET ?partNumber=2 checksum {got_ck2!r} != {ck2!r}")

                # Cross-part seam Range GET
                before = min(int(p.get("seam_before", 64)), len(p1))
                after = min(int(p.get("seam_after", 64)), len(p2))
                if before > 0 and after > 0:
                    s_off = len(p1) - before
                    e_off = len(p1) + after - 1
                    seam_hdr = f"bytes={s_off}-{e_off}"
                    o_seam = oracle.get_object(key, range_header=seam_hdr, ssec_key=ssec_key)
                    seam_resp = pool.next_client().request(
                        "GET",
                        f"/{bucket}/{key}",
                        headers={"Range": seam_hdr, **ssec_hdrs},
                    )
                    if seam_resp.status != o_seam.status or seam_resp.body != o_seam.body:
                        raise CaseFailed(
                            f"step {step_idx} cross-part seam Range {seam_hdr} mismatch: "
                            f"status={seam_resp.status}, got_len={len(seam_resp.body)}, exp_len={len(o_seam.body)}"
                        )
            else:
                raise ValueError(f"unknown S3Op kind: {op.kind!r}")
    finally:
        _cleanup_bucket(pool.next_client(0), bucket)


# ---------------------------------------------------------------------------
# Perf-Cliff Probe (--mode perf-cliff)
# ---------------------------------------------------------------------------


def run_perf_cliff_probe(
    pool: EndpointPool,
    *,
    prefix_depth: int = 5,
    fanout_dirs: int = 13,
    num_live_keys: int = 64,
    tombstone_ratio_pct: int = 64,
    max_keys: int = 1,
    use_delimiter: bool = False,
    max_ms_per_key: float | None = None,
) -> dict[str, Any]:
    """Measure deep-prefix + high-tombstone + tiny `max_keys` ListObjectsV2 `ms_per_returned_key`."""
    if num_live_keys <= 0:
        raise CaseFailed(f"perf-cliff requires num_live_keys > 0, got {num_live_keys}")
    bucket = unique_bucket("ephyra-perf")
    create_resp = pool.next_client(0).request("PUT", f"/{bucket}")
    if create_resp.status not in (200, 204):
        raise CaseFailed(f"perf-cliff CreateBucket failed: HTTP {create_resp.status}")

    try:
        pct = max(0, min(90, tombstone_ratio_pct))
        total_created = max(num_live_keys, min(600, (num_live_keys * 100) // max(1, 100 - pct)))
        tombstones = max(0, total_created - num_live_keys)
        expected_live_keys = total_created - tombstones
        base_prefix = "".join(f"d{d}/" for d in range(prefix_depth))
        all_keys = [
            f"{base_prefix}f{i % max(1, fanout_dirs):02d}/k-{i:04d}"
            for i in range(total_created)
        ]

        payload = b"x" * 64
        for idx, k in enumerate(all_keys):
            cli = pool.next_client(idx)
            put = cli.request("PUT", f"/{bucket}/{k}", body=payload)
            if put.status not in (200, 204):
                snippet = put.body.decode("utf-8", "replace").strip().replace("\n", " ")[:240]
                raise CaseFailed(f"perf-cliff seed PUT {k} on {cli.endpoint} failed: HTTP {put.status} ({snippet})")

        if tombstones > 0:
            del_items = [(k, None) for k in all_keys[:tombstones]]
            xml_body = _build_delete_objects_xml(del_items)
            md5_b64 = base64.b64encode(hashlib.md5(xml_body).digest()).decode("ascii")
            dresp = pool.next_client(0).request(
                "POST",
                f"/{bucket}",
                query={"delete": ""},
                headers={"Content-Type": "application/xml", "Content-MD5": md5_b64},
                body=xml_body,
            )
            if dresp.status != 200:
                raise CaseFailed(f"perf-cliff tombstone DeleteObjects failed: HTTP {dresp.status}")

        returned_keys = 0
        returned_prefixes = 0
        seen_keys: list[str] = []
        pages = 0
        token: str | None = None
        max_pages = max(250, total_created + 10)
        t0 = time.monotonic()
        for _ in range(max_pages):
            q: dict[str, str] = {"list-type": "2", "max-keys": str(max_keys)}
            if base_prefix:
                q["prefix"] = base_prefix
            if use_delimiter:
                q["delimiter"] = "/"
            if token:
                q["continuation-token"] = token
            lresp = pool.next_client().request("GET", f"/{bucket}", query=q)
            pages += 1
            if lresp.status != 200:
                raise CaseFailed(f"perf-cliff ListObjectsV2 failed: HTTP {lresp.status}")
            root = lresp.xml()
            contents = xml_find_all(root, "Contents")
            returned_keys += len(contents)
            for item in contents:
                k_text = xml_find_text(item, "Key")
                if k_text is not None:
                    seen_keys.append(k_text)
            returned_prefixes += len(xml_find_all(root, "CommonPrefixes"))
            if (xml_find_text(root, "IsTruncated") or "").lower() != "true":
                break
            token = xml_find_text(root, "NextContinuationToken")
            if not token:
                raise CaseFailed(
                    f"perf-cliff ListObjectsV2 IsTruncated=true without NextContinuationToken on page {pages}"
                )
        else:
            raise CaseFailed(f"perf-cliff ListObjectsV2 exceeded {max_pages}-page budget without completing")
        list_ms = (time.monotonic() - t0) * 1000.0
        returned_total = returned_keys + returned_prefixes
        if returned_total <= 0:
            raise CaseFailed("perf-cliff ListObjectsV2 returned 0 total entries (returned_total <= 0)")
        if not use_delimiter:
            if returned_keys != expected_live_keys:
                raise CaseFailed(
                    f"perf-cliff ListObjectsV2 returned {returned_keys} live keys, expected {expected_live_keys}"
                )
            expected_sorted_keys = sorted(all_keys[tombstones:])
            if seen_keys != expected_sorted_keys:
                raise CaseFailed(
                    f"perf-cliff ListObjectsV2 key set mismatch: got {len(seen_keys)} keys, expected {len(expected_sorted_keys)}"
                )
        else:
            expected_prefixes = len({k[len(base_prefix) :].split("/", 1)[0] + "/" for k in all_keys[tombstones:]})
            if returned_prefixes != expected_prefixes:
                raise CaseFailed(
                    f"perf-cliff ListObjectsV2 returned {returned_prefixes} prefixes, expected {expected_prefixes}"
                )
        ms_per_returned_key = list_ms / float(returned_total)

        report = {
            "bucket": bucket,
            "endpoints_count": len(pool.clients),
            "prefix_depth": prefix_depth,
            "fanout_dirs": fanout_dirs,
            "total_created": total_created,
            "tombstones": tombstones,
            "tombstone_ratio_pct": pct,
            "max_keys": max_keys,
            "use_delimiter": use_delimiter,
            "returned_keys": returned_keys,
            "returned_prefixes": returned_prefixes,
            "pages": pages,
            "list_ms": round(list_ms, 3),
            "ms_per_returned_key": round(ms_per_returned_key, 3),
            "max_ms_per_key_gate": max_ms_per_key,
            "gate_passed": True if max_ms_per_key is None else (ms_per_returned_key <= max_ms_per_key),
        }
        if max_ms_per_key is not None and ms_per_returned_key > max_ms_per_key:
            raise CaseFailed(
                f"perf-cliff gate exceeded: ms_per_returned_key={ms_per_returned_key:.2f}ms > {max_ms_per_key:.2f}ms"
            )
        return report
    finally:
        _cleanup_bucket(pool.next_client(0), bucket)


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def build_clients_from_args(args: argparse.Namespace) -> EndpointPool:
    raw_urls = resolve_endpoints(
        args.endpoints,
        args.host_pattern,
        default=os.environ.get("RUSTFS_ENDPOINT", "http://127.0.0.1:9000"),
    )
    clients = [
        SigV4Client(
            endpoint=url,
            access_key=args.access_key,
            secret_key=args.secret_key,
            region=args.region,
            timeout=args.timeout,
            insecure=args.insecure,
            ca_file=args.ca_file,
        )
        for url in raw_urls
    ]
    return EndpointPool(clients)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Ephyra stateful S3 explorer & perf-cliff gate")
    parser.add_argument("--mode", choices=("explore", "perf-cliff", "replay"), default="explore")
    parser.add_argument("--seed", type=int, default=int(os.environ.get("EPHYRA_SEED", "20261208")))
    parser.add_argument("--replay", default=os.environ.get("EPHYRA_REPLAY"))
    parser.add_argument("--endpoints", action="append", default=[], help="Comma-separated or repeatable S3 endpoint URLs")
    parser.add_argument("--host-pattern", action="append", default=[], help="Brace pattern e.g. http://b601-n{001...128}:9000")
    parser.add_argument("--access-key", default=os.environ.get("RUSTFS_ACCESS_KEY", "rustfsadmin"))
    parser.add_argument("--secret-key", default=os.environ.get("RUSTFS_SECRET_KEY", "rustfsadmin"))
    parser.add_argument("--region", default=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"))
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--insecure", action="store_true")
    parser.add_argument("--ca-file", default=None)
    parser.add_argument("--iterations", type=int, default=5)
    parser.add_argument("--ops-per-trace", type=int, default=20)
    parser.add_argument("--mpu-part1-bytes", type=int, default=5 * 1024 * 1024 + 64)
    parser.add_argument("--no-shrink", action="store_true")
    parser.add_argument("--counterexample-out", type=Path, default=None)
    parser.add_argument("--json-out", type=Path, default=None)
    # Perf-cliff options
    parser.add_argument("--prefix-depth", type=int, default=5)
    parser.add_argument("--fanout-dirs", type=int, default=13)
    parser.add_argument("--num-live-keys", type=int, default=64)
    parser.add_argument("--tombstone-ratio-pct", type=int, default=64)
    parser.add_argument("--max-keys", type=int, default=1)
    parser.add_argument("--use-delimiter", action="store_true")
    parser.add_argument("--max-ms-per-key", type=float, default=None)
    return parser.parse_args(list(argv) if argv is not None else None)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    pool = build_clients_from_args(args)
    summary: dict[str, Any] = {
        "mode": args.mode,
        "seed": args.seed,
        "endpoints_count": len(pool.clients),
    }

    try:
        if args.mode == "perf-cliff":
            perf = run_perf_cliff_probe(
                pool,
                prefix_depth=args.prefix_depth,
                fanout_dirs=args.fanout_dirs,
                num_live_keys=args.num_live_keys,
                tombstone_ratio_pct=args.tombstone_ratio_pct,
                max_keys=args.max_keys,
                use_delimiter=args.use_delimiter,
                max_ms_per_key=args.max_ms_per_key,
            )
            summary["perf_cliff"] = perf
            summary["status"] = "PASS"
            if args.json_out:
                args.json_out.parent.mkdir(parents=True, exist_ok=True)
                args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(summary))
            return 0

        if args.mode == "replay" or args.replay:
            if not args.replay:
                raise CaseFailed("--mode replay requires --replay or EPHYRA_REPLAY")
            kind, info = parse_replay_spec(args.replay)
            if kind == "jsonl":
                meta, ops = load_counterexample_jsonl(info["path"])
                execute_op_trace(pool, ops)
                summary.update({"status": "PASS", "replayed_ops": len(ops), "meta": meta})
            else:
                seed_val = int(info["seed"])
                it = int(info["iteration"])
                ops = generate_op_trace(seed_val + it, args.ops_per_trace, mpu_part1_bytes=args.mpu_part1_bytes)
                execute_op_trace(pool, ops)
                summary.update({"status": "PASS", "replayed_seed": seed_val, "iteration": it, "replayed_ops": len(ops)})
            if args.json_out:
                args.json_out.parent.mkdir(parents=True, exist_ok=True)
                args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(summary))
            return 0

        # explore mode
        for it in range(args.iterations):
            iter_seed = args.seed + it
            ops = generate_op_trace(iter_seed, args.ops_per_trace, mpu_part1_bytes=args.mpu_part1_bytes)
            try:
                execute_op_trace(pool, ops)
            except CaseFailed as exc:
                failure_msg = str(exc)
                shrunk_ops = list(ops)
                if not args.no_shrink:
                    def _predicate(candidate: list[S3Op]) -> bool:
                        try:
                            execute_op_trace(pool, candidate)
                            return False
                        except CaseFailed:
                            return True
                    shrunk_ops = ddmin_shrink(ops, _predicate)

                if args.counterexample_out:
                    write_counterexample_jsonl(
                        args.counterexample_out,
                        shrunk_ops,
                        seed=iter_seed,
                        failure_message=failure_msg,
                    )
                summary.update(
                    {
                        "status": "FAIL",
                        "failed_iteration": it,
                        "failed_seed": iter_seed,
                        "original_ops": len(ops),
                        "shrunk_ops": len(shrunk_ops),
                        "error": failure_msg,
                        "counterexample_out": str(args.counterexample_out) if args.counterexample_out else None,
                    }
                )
                if args.json_out:
                    args.json_out.parent.mkdir(parents=True, exist_ok=True)
                    args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
                print(json.dumps(summary), file=sys.stderr)
                return 1

        summary.update({"status": "PASS", "iterations_completed": args.iterations})
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(summary))
        return 0
    except CaseFailed as exc:
        summary.update({"status": "FAIL", "error": str(exc)})
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(summary), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
