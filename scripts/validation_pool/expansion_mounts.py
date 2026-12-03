"""Provision independent Linux loop filesystems for the release fixture."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import subprocess


DRIVE_BYTES = 256 * 1024 * 1024
LOOP_DEVICE = re.compile(r"/dev/loop[0-9]+")


def _run(*args: str) -> str:
    completed = subprocess.run(
        ("sudo", "-n", *args), check=True, capture_output=True, text=True, timeout=30
    )
    return completed.stdout.strip()


@dataclass
class _Drive:
    path: Path
    device: str
    mounted: bool = False


class FixtureDrives:
    def __init__(self, sandbox: Path):
        self.sandbox = sandbox.resolve(strict=True)
        self.images = self.sandbox / "drive-images"
        self.images.mkdir()
        self._drives: list[_Drive] = []
        self._devices: set[int] = set()

    def attach(self, path: Path) -> dict[str, str]:
        mountpoint = path.resolve(strict=True)
        if (
            mountpoint == self.sandbox
            or not mountpoint.is_relative_to(self.sandbox)
            or path.is_symlink()
            or not mountpoint.is_dir()
            or any(mountpoint.iterdir())
        ):
            raise ValueError(f"expected an empty drive directory under the fixture: {path}")
        image = self.images / f"drive-{len(self._drives)}.img"
        with image.open("xb") as stream:
            stream.truncate(DRIVE_BYTES)
        device = _run("losetup", "--find", "--show", "--nooverlap", "--", str(image))
        if not LOOP_DEVICE.fullmatch(device) or any(d.device == device for d in self._drives):
            raise ValueError(f"unexpected allocated loop device: {device}")
        drive = _Drive(mountpoint, device)
        self._drives.append(drive)
        device_info = Path(device).stat()
        if not stat.S_ISBLK(device_info.st_mode):
            raise ValueError(f"expected a Linux loop block device: {device}")
        _run("mkfs.ext4", "-q", "-m", "0", device)
        _run("mount", "-t", "ext4", "-o", "nodev,nosuid,noexec", "--", device, str(mountpoint))
        drive.mounted = True
        number = mountpoint.stat().st_dev
        if number != device_info.st_rdev or number in self._devices:
            raise ValueError(f"mount does not have a distinct filesystem device: {mountpoint}")
        self._devices.add(number)
        _run("rmdir", "--", str(mountpoint / "lost+found"))
        _run("chown", f"{os.getuid()}:{os.getgid()}", "--", str(mountpoint))
        return {"drive": str(mountpoint.relative_to(self.sandbox)),
                "filesystem": "ext4", "device": f"{os.major(number)}:{os.minor(number)}"}

    def close(self) -> None:
        errors = []
        for drive in reversed(self._drives):
            try:
                if drive.mounted:
                    _run("umount", "--", str(drive.path))
                    drive.mounted = False
                _run("losetup", "--detach", "--", drive.device)
            except (OSError, subprocess.SubprocessError) as error:
                errors.append(f"{drive.device}: {error}")
        if errors:
            raise RuntimeError("Fixture drive cleanup failed: " + ", ".join(errors))
