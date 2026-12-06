from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import patch
import uuid

from scripts.validation_pool.expansion_disk import capture_object, capture_pools


class ExpansionDiskTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.deployment = str(uuid.uuid4())
        self.data_dir = str(uuid.uuid4())

    def make_pool(self, name, widths, *, backend_format=None):
        sets = [[str(uuid.uuid4()) for _ in range(width)] for width in widths]
        ids = [disk for row in sets for disk in row]
        result = []
        fmt = backend_format if backend_format is not None else ("xl-single" if len(ids) == 1 else "xl")
        for slot, disk_id in enumerate(ids):
            root = self.root / f"{name}-{slot}"
            meta = root / ".rustfs.sys"
            meta.mkdir(parents=True)
            value = {
                "version": "1",
                "format": fmt,
                "id": self.deployment,
                "xl": {
                    "version": "3",
                    "this": disk_id,
                    "sets": sets,
                    "distributionAlgo": "SIPMOD+PARITY",
                },
            }
            (meta / "format.json").write_text(json.dumps(value), encoding="utf-8")
            result.append((f"http://{name}-{slot}/disk", root))
        return result

    def write_fixture(self, root, *, write_meta=True):
        directory = root / "gate-fixtures" / "objects" / "payload"
        (directory / self.data_dir).mkdir(parents=True)
        if write_meta:
            (directory / "xl.meta").write_bytes(b"fixture metadata")
        (directory / self.data_dir / "part.1").write_bytes(b"fixture shard")

    def test_uses_on_disk_membership_even_if_input_order_differs(self):
        initial = self.make_pool("initial", (4, 4))
        added = self.make_pool("added", (4,))
        proof = capture_pools([list(reversed(initial)), added])
        self.assertEqual([row["drivesPerSet"] for row in proof], [4, 4])
        self.assertEqual([row["setCount"] for row in proof], [2, 1])
        self.assertEqual(proof[0]["sets"][1], [endpoint for endpoint, _ in initial[4:]])

    def test_accepts_two_independent_single_disk_pools(self):
        pools_single = [self.make_pool("initial", (1,)), self.make_pool("added", (1,))]
        captured_single = capture_pools(pools_single)
        self.assertEqual([row["backend"] for row in captured_single], ["xl-single", "xl-single"])
        self.assertEqual([row["drivesPerSet"] for row in captured_single], [1, 1])
        self.assertEqual([row["setCount"] for row in captured_single], [1, 1])

        pools_xl = [
            self.make_pool("dist-initial", (1,), backend_format="xl"),
            self.make_pool("dist-added", (1,), backend_format="xl"),
        ]
        captured_xl = capture_pools(pools_xl)
        self.assertEqual([row["backend"] for row in captured_xl], ["xl", "xl"])
        self.assertEqual([row["drivesPerSet"] for row in captured_xl], [1, 1])

        self.write_fixture(pools_xl[1][0][1])
        decoded_single = [{
            "versionId": None, "deleted": False, "isLatest": True,
            "dataDir": self.data_dir, "size": 32, "parts": [{"number": 1}],
            "erasure": {"data_blocks": 1, "parity_blocks": 0, "distribution": [1], "index": 1},
        }]
        with patch("scripts.validation_pool.expansion_disk._decode", return_value=decoded_single):
            proof = capture_object(
                pools_xl, "gate-fixtures", "objects/payload",
                require_external=True, inspector=Path("unused"), parity=0,
            )
        self.assertEqual((proof["poolIndex"], proof["setIndex"]), (1, 0))
        self.assertTrue(proof["physicalMetadataDecoded"])

        bad_single = self.make_pool("invalid-single", (4,), backend_format="xl-single")
        with self.assertRaisesRegex(ValueError, "backend and erasure geometry disagree"):
            capture_pools([bad_single])

    def test_multi_set_4x4_plus_4x8_uniform_stripe_width(self):
        pool0 = self.make_pool("pool0-4x4", (16,))
        pool1 = self.make_pool("pool1-4x8", (16, 16))
        captured = capture_pools([pool0, pool1])
        self.assertEqual([row["setCount"] for row in captured], [1, 2])
        self.assertEqual([row["drivesPerSet"] for row in captured], [16, 16])
        self.assertEqual([len(row["disks"]) for row in captured], [16, 32])

        for _, root in pool1[16:]:
            self.write_fixture(root)
        proof = capture_object([pool0, pool1], "gate-fixtures", "objects/payload", require_external=True)
        self.assertEqual((proof["poolIndex"], proof["setIndex"]), (1, 1))
        self.assertEqual([row["slot"] for row in proof["disks"]], list(range(16)))

    def test_rejects_missing_or_reused_persistent_disk(self):
        initial = self.make_pool("initial", (4,))
        with self.assertRaisesRegex(ValueError, "missing"):
            capture_pools([initial[:3]])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            capture_pools([initial, [("another endpoint", initial[0][1])]])

    def test_rejects_wrong_deployment_and_ragged_sets(self):
        initial = self.make_pool("initial", (4,))
        self.deployment = str(uuid.uuid4())
        joined = self.make_pool("joined", (4,))
        with self.assertRaisesRegex(ValueError, "deployment IDs"):
            capture_pools([initial, joined])
        with self.assertRaisesRegex(ValueError, "erasure-set layout"):
            capture_pools([self.make_pool("ragged", (4, 3))])

    def test_object_reports_real_pool_set_slots_and_parts(self):
        initial = self.make_pool("initial", (4, 4))
        added = self.make_pool("added", (4,))
        for _, root in initial[4:]:
            self.write_fixture(root)
        proof = capture_object([initial, added], "gate-fixtures", "objects/payload", require_external=True)
        self.assertEqual((proof["poolIndex"], proof["setIndex"]), (0, 1))
        self.assertEqual([row["slot"] for row in proof["disks"]], list(range(4)))
        self.assertFalse(proof["physicalMetadataDecoded"])
        for row in proof["disks"]:
            self.assertEqual(len(row["parts"][0]["sha256"]), 64)

        self.write_fixture(added[0][1])
        with self.assertRaisesRegex(ValueError, "2 sets"):
            capture_object([initial, added], "gate-fixtures", "objects/payload")

    def test_object_rejects_partial_set_and_unreferenced_external_shard(self):
        pool = self.make_pool("initial", (4,))
        self.write_fixture(pool[0][1])
        with self.assertRaisesRegex(ValueError, "every slot"):
            capture_object([pool], "gate-fixtures", "objects/payload")
        self.write_fixture(pool[1][1], write_meta=False)
        with self.assertRaisesRegex(ValueError, "unreferenced shards"):
            capture_object([pool], "gate-fixtures", "objects/payload")

    def test_decoder_must_prove_shard_index_in_physical_slot(self):
        pool = self.make_pool("initial", (4,))
        for _, root in pool:
            self.write_fixture(root)

        def version(index):
            return [{
                "versionId": None, "deleted": False, "isLatest": True,
                "dataDir": self.data_dir, "size": 32, "parts": [{"number": 1}],
                "erasure": {
                    "data_blocks": 2, "parity_blocks": 2, "distribution": [2, 1, 4, 3], "index": index,
                },
            }]

        with patch("scripts.validation_pool.expansion_disk._decode", side_effect=[version(i) for i in (2, 1, 4, 3)]):
            proof = capture_object([pool], "gate-fixtures", "objects/payload", inspector=Path("unused"), parity=2)
            self.assertTrue(proof["physicalMetadataDecoded"])
        with patch("scripts.validation_pool.expansion_disk._decode", side_effect=[version(i) for i in (1, 2, 4, 3)]):
            with self.assertRaisesRegex(ValueError, "shard index"):
                capture_object([pool], "gate-fixtures", "objects/payload", inspector=Path("unused"), parity=2)

    def test_symlink_on_fixture_path_is_rejected(self):
        pool = self.make_pool("initial", (1,))
        destination = self.root / "outside"
        destination.mkdir()
        (pool[0][1] / "gate-fixtures").symlink_to(destination, target_is_directory=True)
        with self.assertRaises(OSError):
            capture_object([pool], "gate-fixtures", "objects/payload")
        with self.assertRaisesRegex(ValueError, "unsafe fixture object"):
            capture_object([pool], "gate-fixtures", "../payload")


if __name__ == "__main__":
    unittest.main()
