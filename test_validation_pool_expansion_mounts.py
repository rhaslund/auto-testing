from pathlib import Path
import subprocess
import tempfile
from unittest import TestCase
from unittest.mock import patch

from scripts.validation_pool.expansion_mounts import FixtureDrives, _Drive


class ExpansionMountTests(TestCase):
    def test_untrusted_directories_cannot_be_used_as_mountpoints(self):
        with tempfile.TemporaryDirectory() as temporary:
            sandbox = Path(temporary) / "sandbox"
            sandbox.mkdir()
            outside = Path(temporary) / "outside"
            outside.mkdir()
            link = sandbox / "symlink"
            link.symlink_to(outside, target_is_directory=True)
            occupied = sandbox / "occupied"
            occupied.mkdir()
            (occupied / "existing").touch()
            drives = FixtureDrives(sandbox)
            with patch("scripts.validation_pool.expansion_mounts._run") as run:
                for path in (sandbox, outside, link, occupied):
                    with self.assertRaisesRegex(ValueError, "empty drive directory"):
                        drives.attach(path)
                run.assert_not_called()

    def test_cleanup_unmounts_before_detaching_and_handles_partial_provision(self):
        with tempfile.TemporaryDirectory() as temporary:
            sandbox = Path(temporary)
            drives = FixtureDrives(sandbox)
            mounted = _Drive(sandbox / "mounted", "/dev/loop12", mounted=True)
            unmounted = _Drive(sandbox / "unmounted", "/dev/loop13")
            drives._drives.extend([mounted, unmounted])
            with patch("scripts.validation_pool.expansion_mounts._run") as run:
                drives.close()
                self.assertEqual(
                    [item.args for item in run.call_args_list],
                    [("losetup", "--detach", "--", "/dev/loop13"),
                     ("umount", "--", str(mounted.path)),
                     ("losetup", "--detach", "--", "/dev/loop12")],
                )

    def test_failed_unmount_keeps_its_loop_attached_and_fails_gate(self):
        with tempfile.TemporaryDirectory() as temporary:
            sandbox = Path(temporary)
            drives = FixtureDrives(sandbox)
            mounted = _Drive(sandbox / "mounted", "/dev/loop12", mounted=True)
            drives._drives.append(mounted)
            with patch("scripts.validation_pool.expansion_mounts._run",
                       side_effect=subprocess.CalledProcessError(1, "umount")) as run:
                with self.assertRaisesRegex(RuntimeError, "cleanup failed"):
                    drives.close()
                run.assert_called_once_with("umount", "--", str(mounted.path))
