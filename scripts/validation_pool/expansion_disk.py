"""Read-only format and fixture-shard evidence for settled expansion checkpoints."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from typing import Any
import uuid

from .pool_disk_probe import DIRECTORY_FLAGS, MAX_FILE_BYTES

Disk = tuple[str, Path]
Pools = Sequence[Sequence[Disk]]
PART = re.compile(r"part\.([1-9][0-9]*)")
BUCKET = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")


def _uuid(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("format identifier must be a UUID string")
    parsed = uuid.UUID(value)
    if str(parsed) != value or parsed.int in (0, (1 << 128) - 1):
        raise ValueError(f"invalid active identifier {value!r}")
    return value


@contextmanager
def _directory(root: Path, *parts: str) -> Iterator[int]:
    descriptor = os.open(root, DIRECTORY_FLAGS)
    try:
        for part in parts:
            child = os.open(part, DIRECTORY_FLAGS, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        yield descriptor
    finally:
        os.close(descriptor)


def _file(parent: int, name: str, *, retain: bool = False) -> tuple[dict[str, Any], bytes]:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=parent), "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size == 0:
            raise ValueError(f"expected a nonempty regular file: {name}")
        if retain and before.st_size > MAX_FILE_BYTES:
            raise ValueError(f"metadata exceeds the snapshot limit: {name}")
        digest = hashlib.sha256()
        value = bytearray()
        size = 0
        for block in iter(lambda: stream.read(65536), b""):
            size += len(block)
            if size > before.st_size:
                raise ValueError(f"file grew during capture: {name}")
            digest.update(block)
            if retain:
                value.extend(block)
        after = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (
            size != before.st_size
            or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)
            or before.st_mtime_ns != after.st_mtime_ns
            or before.st_ctime_ns != after.st_ctime_ns
        ):
            raise ValueError(f"file changed during capture: {name}")
        return {"bytes": size, "sha256": digest.hexdigest()}, bytes(value)


def _read_format(root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    with _directory(root, ".rustfs.sys") as directory:
        receipt, data = _file(directory, "format.json", retain=True)
    value = json.loads(data)
    if (
        not isinstance(value, dict)
        or value.get("version") != "1"
        or value.get("format") not in ("xl", "xl-single")
        or not isinstance(value.get("xl"), dict)
    ):
        raise ValueError(f"unsupported RustFS format at {root}")
    layout = value["xl"]
    sets = layout.get("sets")
    if (
        layout.get("version") != "3"
        or layout.get("distributionAlgo") not in ("CRCMOD", "SIPMOD", "SIPMOD+PARITY")
        or not isinstance(sets, list)
        or not sets
        or any(not isinstance(row, list) or not row for row in sets)
        or len({len(row) for row in sets}) != 1
    ):
        raise ValueError(f"invalid erasure-set layout at {root}")
    ids = [_uuid(disk) for row in sets for disk in row]
    if len(ids) != len(set(ids)) or _uuid(layout.get("this")) not in ids:
        raise ValueError(f"duplicate or missing format disk identity at {root}")
    if (value["format"] == "xl-single") != (len(ids) == 1):
        raise ValueError(f"backend and erasure geometry disagree at {root}")
    _uuid(value.get("id"))
    return value, receipt


def capture_pools(pools: Pools) -> list[dict[str, Any]]:
    """Resolve each disk's actual on-media slot and require every slot to be present."""
    result = []
    endpoints: set[str] = set()
    disk_ids: set[str] = set()
    root_ids: set[tuple[int, int]] = set()
    deployment_ids: set[str] = set()
    if not pools or any(not pool for pool in pools):
        raise ValueError("expected a nonempty population for each pool")
    for pool_index, pool in enumerate(pools):
        identity = None
        owners: dict[str, str] = {}
        disks = []
        for endpoint, root in pool:
            root_info = root.lstat()
            root_id = (root_info.st_dev, root_info.st_ino)
            if not endpoint or endpoint in endpoints or root_id in root_ids:
                raise ValueError(f"duplicate endpoint or physical root: {endpoint}")
            value, receipt = _read_format(root)
            layout = value["xl"]
            actual = (value["id"], value["format"], layout["distributionAlgo"], layout["sets"])
            disk_id = layout["this"]
            if (identity is not None and identity != actual) or disk_id in disk_ids:
                raise ValueError(f"format disagreement or duplicate UUID on {endpoint}")
            identity = actual
            endpoints.add(endpoint)
            root_ids.add(root_id)
            disk_ids.add(disk_id)
            owners[disk_id] = endpoint
            disks.append({"endpoint": endpoint, "diskId": disk_id, "format": receipt})

        assert identity is not None
        deployment, backend, distribution, sets = identity
        if {disk for row in sets for disk in row} != owners.keys():
            raise ValueError(f"pool {pool_index} has missing or foreign format members")
        deployment_ids.add(deployment)
        result.append({
            "poolIndex": pool_index,
            "deploymentId": deployment,
            "backend": backend,
            "distributionAlgorithm": distribution,
            "setCount": len(sets),
            "drivesPerSet": len(sets[0]),
            "sets": [[owners[disk] for disk in row] for row in sets],
            "disks": disks,
        })
    if len(deployment_ids) != 1:
        raise ValueError("pool format deployment IDs disagree")
    return result


def _object_directory(parent: int) -> list[dict[str, Any]]:
    result = []
    for name in sorted(os.listdir(parent)):
        try:
            _uuid(name)
        except ValueError:
            continue
        directory = os.open(name, DIRECTORY_FLAGS, dir_fd=parent)
        try:
            for filename in sorted(os.listdir(directory)):
                if match := PART.fullmatch(filename):
                    receipt, _ = _file(directory, filename)
                    result.append({"dataDir": name, "number": int(match[1]), **receipt})
        finally:
            os.close(directory)
    return result


def _decode(inspector: Path, data: bytes, bucket: str, key: str) -> list[dict[str, Any]]:
    # Decode the same bytes that were hashed, even when the source mount is live.
    with tempfile.TemporaryDirectory(prefix="rustfs-expansion-meta-") as directory:
        snapshot = Path(directory) / "xl.meta"
        snapshot.write_bytes(data)
        output = subprocess.check_output(
            [str(inspector.resolve(strict=True)), str(snapshot), bucket, key], timeout=30
        )
    result = json.loads(output)
    if (
        not isinstance(result, dict)
        or result.get("schemaVersion") != 1
        or result.get("bucket") != bucket
        or result.get("key") != key
        or not isinstance(result.get("versions"), list)
        or not result["versions"]
    ):
        raise ValueError("metadata decoder returned the wrong object or an empty version population")
    return result["versions"]


def _assert_decoded(
    rows: list[dict[str, Any]], width: int, parity: int | None
) -> None:
    common = None
    for row in rows:
        signature = []
        for version in row["versions"]:
            erasure = version["erasure"]
            if not version["deleted"]:
                data = erasure["data_blocks"]
                parity_blocks = erasure["parity_blocks"]
                distribution = erasure["distribution"]
                if (
                    data < 1
                    or parity_blocks < 0
                    or data + parity_blocks != width
                    or sorted(distribution) != list(range(1, width + 1))
                    or erasure["index"] != distribution[row["slot"]]
                    or (parity is not None and parity != parity_blocks)
                ):
                    raise ValueError(f"invalid shard index or EC geometry on {row['endpoint']}")
                if version.get("inline") is None:
                    expected = {(version["dataDir"], p["number"]) for p in version["parts"]}
                    observed = {(p["dataDir"], p["number"]) for p in row["parts"]}
                    if not expected or not expected.issubset(observed):
                        raise ValueError(f"decoded external version is missing shards on {row['endpoint']}")
                layout = (data, parity_blocks, distribution)
            else:
                layout = None
            signature.append((version["versionId"], version["deleted"], version["isLatest"],
                              version["dataDir"], version["size"], version["parts"], layout))
        if common is not None and common != signature:
            raise ValueError("object versions or layouts disagree across the active set")
        common = signature


def capture_object(
    pools: Pools,
    bucket: str,
    key: str,
    *,
    formats: list[dict[str, Any]] | None = None,
    require_external: bool = False,
    inspector: Path | None = None,
    parity: int | None = None,
) -> dict[str, Any]:
    """Locate a committed fixture on exactly one complete, settled erasure set.

    The optional candidate-bound inspector additionally proves per-version erasure
    indices and checks that each decoded external part maps to a real shard.
    """
    if parity is not None and inspector is None:
        raise ValueError("a metadata inspector is required to attest object parity")
    components = key.split("/")
    if not BUCKET.fullmatch(bucket) or any(part in ("", ".", "..") for part in components):
        raise ValueError("unsafe fixture object path")
    snapshots = capture_pools(pools) if formats is None else formats
    roots = dict(disk for pool in pools for disk in pool)
    population = [endpoint for pool in snapshots for row in pool["sets"] for endpoint in row]
    if len(population) != len(roots) or set(population) != roots.keys():
        raise ValueError("format snapshot does not describe the complete fixture population")
    rows_by_set = []
    for pool in snapshots:
        for set_index, members in enumerate(pool["sets"]):
            rows = []
            for slot, endpoint in enumerate(members):
                opened = False
                try:
                    with _directory(roots[endpoint], bucket, *components) as directory:
                        opened = True
                        parts = _object_directory(directory)
                        try:
                            metadata, data = _file(directory, "xl.meta", retain=inspector is not None)
                        except FileNotFoundError:
                            if parts:
                                raise ValueError(f"unreferenced shards on {endpoint}")
                            continue
                except FileNotFoundError:
                    # A missing object directory is normal on other sets.
                    if opened:
                        raise
                    continue
                row = {"endpoint": endpoint, "slot": slot, "metadata": metadata, "parts": parts}
                if inspector is not None:
                    row["versions"] = _decode(inspector, data, bucket, key)
                rows.append(row)
            if rows:
                rows_by_set.append((pool["poolIndex"], set_index, members, rows))
    if len(rows_by_set) != 1:
        raise ValueError(f"{bucket}/{key} has object metadata in {len(rows_by_set)} sets, expected one")
    pool_index, set_index, members, rows = rows_by_set[0]
    if len(rows) != len(members):
        raise ValueError(f"{bucket}/{key} does not have metadata on every slot of its set")
    if require_external:
        expected = {(part["dataDir"], part["number"]) for part in rows[0]["parts"]}
        if not expected or any(
            {(part["dataDir"], part["number"]) for part in row["parts"]} != expected for row in rows
        ):
            raise ValueError(f"{bucket}/{key} lacks consistent external parts across its set")
    if inspector is not None:
        _assert_decoded(rows, len(members), parity)
    return {
        "poolIndex": pool_index,
        "setIndex": set_index,
        "physicalMetadataDecoded": inspector is not None,
        "disks": rows,
    }
