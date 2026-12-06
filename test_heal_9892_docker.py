#!/usr/bin/env python3
"""Unit tests for the HEAL-9892 Docker interrupted-overwrite regression harness."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "scripts/validation_heal/interrupted_overwrite_admin_heal_docker.sh"


class Heal9892DockerHarnessTests(unittest.TestCase):
    def test_script_exists_is_executable_and_passes_bash_syntax_check(self) -> None:
        self.assertTrue(SCRIPT.is_file())
        self.assertTrue(SCRIPT.stat().st_mode & 0o111)
        result = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_cli_requires_exactly_one_image_argument(self) -> None:
        for argv in ([], ["img-a", "img-b"]):
            with self.subTest(argv=argv):
                result = subprocess.run(
                    ["bash", str(SCRIPT), *argv],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("Usage:", result.stderr)

    def test_build_overwrite_abort_receipt_produces_exact_64_byte_sha256_pair(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            live = root / "live.xl.meta"
            backup = root / "backup.xl.meta"
            receipt = root / "xl.meta.overwrite-aborted"
            live_bytes = b"live-v3-xl-meta-content"
            backup_bytes = b"backup-v2-xl-meta-content"
            live.write_bytes(live_bytes)
            backup.write_bytes(backup_bytes)

            cmd = f'source "{SCRIPT}" && build_overwrite_abort_receipt "{live}" "{backup}" "{receipt}"'
            result = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)

            expected = hashlib.sha256(live_bytes).digest() + hashlib.sha256(backup_bytes).digest()
            actual = receipt.read_bytes()
            self.assertEqual(len(actual), 64)
            self.assertEqual(actual, expected)

    def test_slot_mapping_and_heal_receipt_verdicts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ok_file = root / "ok.json"
            fail_file = root / "fail.json"
            disp_fail_file = root / "disp-fail.json"
            ok_file.write_text(json.dumps({
                "summary": "finished",
                "outcome": {"counters": {"failed": 0, "unknown": 0}},
            }))
            fail_file.write_text(json.dumps({
                "summary": "finished",
                "outcome": {"counters": {"failed": 1, "unknown": 0}},
            }))
            disp_fail_file.write_text(json.dumps({
                "summary": "finished",
                "outcome": {"objects": [{"disposition": {"state": "failed"}}]},
            }))

            cmd = f'''
source "{SCRIPT}"
containers=(n1 n2 n3)
for s in 0 1 2 3 4 5; do
  printf '%s:%s:%s\\n' "$s" "$(slot_container "$s")" "$(slot_disk "$s")"
done
heal_receipt_reports_success "{ok_file}" && echo "ok=success"
! heal_receipt_reports_success "{fail_file}" && echo "fail=not-success"
heal_receipt_reports_failure "{fail_file}" && echo "fail=failure"
heal_receipt_reports_failure "{disp_fail_file}" && echo "disp=failure"
! heal_receipt_reports_failure "{ok_file}" && echo "ok=not-failure"
'''
            result = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = result.stdout.splitlines()
            self.assertEqual(lines[:6], [
                "0:n1:/data/disk1",
                "1:n1:/data/disk2",
                "2:n2:/data/disk1",
                "3:n2:/data/disk2",
                "4:n3:/data/disk1",
                "5:n3:/data/disk2",
            ])
            self.assertEqual(lines[6:], [
                "ok=success",
                "fail=not-success",
                "fail=failure",
                "disp=failure",
                "ok=not-failure",
            ])

    def test_script_covers_ec3_3x2_layout_and_all_three_9892_subcases(self) -> None:
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("RUSTFS_STORAGE_CLASS_STANDARD=EC:3", source)
        self.assertIn("http://node{1...3}:9000/data/disk{1...2}", source)
        self.assertIn("/rustfs/admin/v3/heal/", source)
        self.assertIn("xl.meta.bkp", source)
        self.assertIn("xl.meta.overwrite-aborted", source)
        self.assertIn("heal-9892-positive", source)
        self.assertIn("heal-9892-skew", source)
        self.assertIn("heal-9892-consecutive", source)


if __name__ == "__main__":
    unittest.main()
