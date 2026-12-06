#!/usr/bin/env python3

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from scripts.validation_report import validate_results
from scripts.validation_topology import observe


ROOT = Path(__file__).resolve().parent


class SourceProcedureCatalogTests(unittest.TestCase):
    def test_admin_info_rejects_offline_and_duplicate_drives(self):
        disk = {"path": "/drive1", "state": "ok"}
        for drives in ([disk, disk], [dict(disk, state="offline")]):
            with self.subTest(drives=drives), self.assertRaises(ValueError):
                observe({"servers": [{"endpoint": "vm000:9000", "drives": drives}]}, "configured-endpoint")

    def test_table_result_requires_observed_single_server_four_drives(self):
        case_id = "source-procedure.table.tbl-101"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            results = root / "cases"
            case_dir = root / "evidence" / case_id
            case_dir.mkdir(parents=True)
            log = case_dir / "test.log"
            log.write_text("verified the case\n")
            rc = root / "rc"
            rc.write_bytes(b"rc")
            digest = "b" * 64
            manifest = root / "candidate.json"
            manifest.write_text(json.dumps({"package_url": "https://example.invalid/test.deb",
                                            "package_sha256": "a" * 64, "binary_sha256": digest, "source_sha": "c" * 40}))
            command = [sys.executable, str(ROOT / "scripts/validation_result.py"), "--case-id", case_id,
                       "--profile", "single-4disk", "--result-file", str(results / (case_id + ".json")),
                       "--verdict", "PASS", "--cleanup-status", "PASS", "--candidate-manifest", str(manifest),
                       "--rc-bin", str(rc), "--testing-commit", "d" * 40]
            proof = {"case_id": case_id, "status": "PASS", "http_status": 200, "observed_at": "2026-11-30T09:00:00Z",
                     "endpoint": "http://vm000:9000", "profile": "single-4disk", "binary_sha256": digest,
                     "servers": [{"endpoint": "vm000:9000", "drives": ["/d1", "/d2", "/d3", "/d4"]}]}
            path = case_dir / "topology.json"
            path.write_text(json.dumps(proof))
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
            command += ["--evidence", str(log.relative_to(root))]
            subprocess.run(command, check=True, capture_output=True)
            catalog = json.loads((ROOT / "validation-cases.json").read_text())
            self.assertEqual(validate_results(catalog, results, gate_statuses=set(), gate_cases={case_id})[1], [])
            four_servers = [{"endpoint": f"vm{n}:9000", "drives": proof["servers"][0]["drives"]} for n in range(4)]
            for wrong in ({"servers": four_servers}, {"servers": [{"endpoint": "vm0:9000", "drives": ["/d1"]}]},
                          {"binary_sha256": "0" * 64}):
                with self.subTest(wrong=wrong):
                    path.write_text(json.dumps(dict(proof, **wrong)))
                    self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
                    self.assertTrue(validate_results(catalog, results, gate_statuses=set(), gate_cases={case_id})[1])

    def setUp(self) -> None:
        catalog = json.loads((ROOT / "validation-cases.json").read_text(encoding="utf-8"))
        self.module = next(
            module for module in catalog["local_modules"]
            if module["id"] == "source-suite-procedures"
        )

    def test_procedure_entries_use_candidate_bound_configured_endpoints(self) -> None:
        self.assertGreaterEqual(len(self.module["cases"]), 100)
        for case in self.module["cases"]:
            self.assertEqual("configured-endpoint", case["probes"]["executionMode"])
            self.assertEqual(1, len(case["reuse_candidates"]["case_ids"]))
            self.assertTrue(case["probes"]["runner"].startswith("rustfs-"))

    def test_dispatcher_has_every_source_suite_family(self) -> None:
        dispatcher = (ROOT / "scripts/run_validation_case.sh").read_text(encoding="utf-8")
        for family in ("security", "tier", "storage", "kms", "table", "upgrade"):
            self.assertIn(f"source-procedure.{family}.*", dispatcher)

    def test_table_and_upgrade_procedures_are_catalogued(self) -> None:
        module = next(
            module for module in json.loads((ROOT / "validation-cases.json").read_text(encoding="utf-8"))["local_modules"]
            if module["id"] == "table-upgrade-procedures"
        )
        self.assertEqual(25, len(module["cases"]))
        self.assertEqual(7, sum(case["probes"]["runner"] == "rustfs-table-test.sh" for case in module["cases"]))
        self.assertEqual(18, sum(case["probes"]["runner"] == "rustfs-upgrade-test.sh" for case in module["cases"]))


if __name__ == "__main__":
    unittest.main()
