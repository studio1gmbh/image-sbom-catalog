import json
from pathlib import Path
import tempfile
import unittest

from scanner import consumer, dtrack, dtrack_backfill
from scanner.scan import ScanError
from test_git_store import ALLOW, IDENTITY


class DTrackBackfillTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.catalog = self.root / "catalog-data"
        self.catalog.mkdir()
        self.output = self.root / "staged"
        self.full_path = consumer.paths(IDENTITY)[1]
        self.record_path = consumer.paths(IDENTITY)[0]
        self.full = json.dumps({
            "bomFormat": "CycloneDX",
            "metadata": {"component": {"bom-ref": "image"}},
            "components": [
                {"type": "file", "name": "/app/config.php", "bom-ref": "file"},
                {"type": "library", "name": "php-cli", "bom-ref": "php"},
            ],
            "dependencies": [{"ref": "php", "dependsOn": ["file"]}],
        }).encode()
        self._write(self.full_path, self.full)
        self._write(self.record_path, consumer.encode_record(IDENTITY, "succeeded", self.full))

    def _write(self, relative, data):
        path = self.catalog / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def test_prepare_uses_successful_full_records_and_shared_projection(self):
        succeeded, variants = dtrack_backfill.prepare(self.catalog, self.output, ALLOW)
        record_path, sbom_path = consumer.dtrack_paths(IDENTITY)

        self.assertEqual(succeeded, 1)
        self.assertEqual(len(variants), 1)
        self.assertEqual(variants[0].full_sbom, self.full)
        self.assertEqual(variants[0].dtrack_sbom, dtrack.project(self.full))
        self.assertEqual((self.output / sbom_path).read_bytes(), variants[0].dtrack_sbom)
        record = consumer.parse_dtrack_record((self.output / record_path).read_bytes(), IDENTITY)
        consumer.verify_dtrack_sbom(record, variants[0].dtrack_sbom)
        self.assertEqual((self.catalog / self.full_path).read_bytes(), self.full)

    def test_existing_matching_projection_is_skipped_and_corruption_fails(self):
        projected = dtrack.project(self.full)
        record_path, sbom_path = consumer.dtrack_paths(IDENTITY)
        self._write(record_path, consumer.encode_dtrack_record(IDENTITY, projected))
        self._write(sbom_path, projected)
        succeeded, variants = dtrack_backfill.prepare(self.catalog, self.output, ALLOW)
        self.assertEqual((succeeded, variants), (1, []))

        (self.catalog / sbom_path).write_bytes(b"wrong")
        with self.assertRaises(ScanError):
            dtrack_backfill.prepare(self.catalog, self.output, ALLOW)

    def test_existing_old_variant_and_record_are_updated_without_changing_full_files(self):
        old = json.dumps({"metadata": {"component": {"bom-ref": "image"}},
                          "components": [{"type": "library", "name": "php-cli", "bom-ref": "php"}],
                          "dependencies": [{"ref": "php", "dependsOn": []}]}).encode()
        record_path, sbom_path = consumer.dtrack_paths(IDENTITY)
        old_record = consumer.encode_dtrack_record(IDENTITY, old)
        self._write(record_path, old_record)
        self._write(sbom_path, old)
        full_record = (self.catalog / self.record_path).read_bytes()

        succeeded, variants = dtrack_backfill.prepare(self.catalog, self.output, ALLOW)

        self.assertEqual(succeeded, 1)
        self.assertEqual(len(variants), 1)
        updated = (self.output / sbom_path).read_bytes()
        self.assertEqual(updated, dtrack.project(self.full))
        consumer.verify_dtrack_sbom(
            consumer.parse_dtrack_record((self.output / record_path).read_bytes(), IDENTITY), updated)
        self.assertEqual((self.catalog / self.full_path).read_bytes(), self.full)
        self.assertEqual((self.catalog / self.record_path).read_bytes(), full_record)
        self.assertEqual((self.catalog / sbom_path).read_bytes(), old)
        self.assertEqual((self.catalog / record_path).read_bytes(), old_record)


if __name__ == "__main__":
    unittest.main()
