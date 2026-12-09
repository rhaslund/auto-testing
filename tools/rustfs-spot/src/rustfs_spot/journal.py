"""Durable state for a run and its account-wide changes."""

from __future__ import annotations

from contextlib import contextmanager
from decimal import Decimal
import fcntl
import json
import os
from pathlib import Path
import re
import tempfile


def decimal_json(value):
    if isinstance(value, Decimal):
        return format(value, "f")
    raise TypeError(f"Cannot serialize {type(value).__name__}.")


def write_json(path: Path, value: dict) -> None:
    fd, name = tempfile.mkstemp(prefix=f".{path.name}-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, default=decimal_json)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


class Journal:
    def __init__(self, directory: Path, data: dict):
        self.directory = directory.resolve()
        self.data = data

    @classmethod
    def read(cls, directory: Path) -> "Journal":
        path = directory / "run-state.json"
        state = json.loads(path.read_text())
        if state.get("schema") != 1 or not re.fullmatch(r"rustfs-spot-[a-z0-9-]+", state.get("run_id", "")):
            raise ValueError("Invalid RustFS Spot lifecycle journal.")
        return cls(directory, state)

    def save(self) -> None:
        write_json(self.directory / "run-state.json", self.data)


@contextmanager
def account_lock(account: str, directory: Path, *, lock_root: Path | None = None):
    if not re.fullmatch(r"[0-9]+", account):
        raise ValueError("Invalid Alibaba Cloud account identifier.")
    lock_root = lock_root or Path.home() / ".cache/rustfs-spot"
    lock_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    pending = lock_root / f"{account}.json"
    fd = os.open(lock_root / f"{account}.lock", os.O_CREAT | os.O_RDWR, 0o600)
    with os.fdopen(fd, "w") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("Another local run is operating on this Alibaba Cloud account.") from error
        if pending.exists():
            owner = Path(json.loads(pending.read_text())["run_directory"])
            if owner != directory.resolve():
                raise ValueError(f"Recover the previous run with rustfs-spot destroy --run-dir {owner}")
        write_json(pending, {"run_directory": str(directory.resolve())})
        yield pending


def active_locked_run_ids(account: str, *, lock_root: Path | None = None) -> set[str]:
    """Return run_id(s) currently protected by an active local account lock."""
    if not re.fullmatch(r"[0-9]+", account):
        return set()
    root = lock_root or Path.home() / ".cache/rustfs-spot"
    lock_file = root / f"{account}.lock"
    pending_file = root / f"{account}.json"
    if not lock_file.exists() or not pending_file.exists():
        return set()
    # Probe whether another live process currently holds the exclusive flock.
    # Handle concurrent unlink (FileNotFoundError / OSError) cleanly.
    locked_by_live_process = False
    try:
        fd = os.open(lock_file, os.O_RDONLY)
    except (FileNotFoundError, OSError):
        return set()
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            locked_by_live_process = True
        except OSError:
            return set()
        else:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    if not locked_by_live_process:
        return set()
    try:
        owner = Path(json.loads(pending_file.read_text(encoding="utf-8"))["run_directory"])
        state = json.loads((owner / "run-state.json").read_text(encoding="utf-8"))
        run_id = state.get("run_id")
        if isinstance(run_id, str) and run_id:
            return {run_id}
    except (OSError, KeyError, json.JSONDecodeError, TypeError):
        return set()
    return set()
