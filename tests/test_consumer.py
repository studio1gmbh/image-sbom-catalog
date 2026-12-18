import json
import unittest

from scanner import consumer
from scanner.scan import ScanError
from test_git_store import IDENTITY, PATH


class ConsumerRecordTests(unittest.TestCase):
    def test_round_trip_exact_identity_and_status(self):
        expected = ("catalog/v1/records/docker.io/library/redis/~/sha256-" + "a" * 64 +
                    "/linux/amd64.json")
        self.assertEqual(consumer.paths(IDENTITY), (expected, PATH))
        for status in ("pending", "running", "failed"):
            record = consumer.parse_record(consumer.encode_record(IDENTITY, status), IDENTITY)
            self.assertEqual(set(record), {"version", "identity", "status"})
            self.assertEqual(record["status"], status)
        record = consumer.parse_record(consumer.encode_record(IDENTITY, "succeeded", b"sbom"), IDENTITY)
        self.assertEqual(record["sbom"]["path"], PATH)
        consumer.verify_sbom(record, b"sbom")
        with self.assertRaises(ScanError):
            consumer.verify_sbom(record, b"other")

    def test_invalid_or_inconsistent_record_is_not_success(self):
        original = json.loads(consumer.encode_record(IDENTITY, "succeeded", b"sbom"))
        changes = [
            {"version": True}, {"version": 2}, {"status": "unknown"},
            {"identity": dict(IDENTITY, platform="linux/arm64")},
            {"sbom": {"path": "../bad", "sha256": original["sbom"]["sha256"]}},
            {"sbom": {"path": PATH, "sha256": "sha256:" + "A" * 64}},
            {"extra": "unexpected"},
        ]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ScanError):
                consumer.parse_record(json.dumps(dict(original, **change)).encode(), IDENTITY)
        for raw in (b"", b"\xff", b'{"version":1,"version":1}', b"x" * (consumer.MAX_RECORD + 1),
                    json.dumps(dict(original, status="failed")).encode()):
            with self.subTest(raw=raw[:50]), self.assertRaises(ScanError):
                consumer.parse_record(raw, IDENTITY)
        with self.assertRaises(ScanError):
            consumer.verify_sbom({}, b"sbom")

    def test_dtrack_record_uses_separate_namespace_and_success_shape(self):
        record_path, sbom_path = consumer.dtrack_paths(IDENTITY)
        self.assertEqual(record_path, "catalog/v1/dtrack-records/docker.io/library/redis/~/sha256-" +
                         "a" * 64 + "/linux/amd64.json")
        self.assertEqual(sbom_path, PATH.removesuffix(".cdx.json") + ".dtrack.cdx.json")
        raw = consumer.encode_dtrack_record(IDENTITY, b"dtrack")
        record = consumer.parse_dtrack_record(raw, IDENTITY)
        self.assertEqual(set(record), {"version", "identity", "status", "sbom"})
        self.assertEqual(set(record["sbom"]), {"path", "sha256"})
        self.assertEqual(record["sbom"]["path"], sbom_path)
        consumer.verify_dtrack_sbom(record, b"dtrack")
        with self.assertRaises(ScanError):
            consumer.verify_dtrack_sbom(record, b"full")
        with self.assertRaises(ScanError):
            invalid = json.loads(raw)
            invalid["sbom"]["path"] = PATH
            consumer.parse_dtrack_record(json.dumps(invalid).encode(), IDENTITY)

    def test_maximum_repository_identity_fits_record_limit(self):
        identity = dict(IDENTITY, repository="s1kom/" + "a" * 249)
        raw = consumer.encode_record(identity, "succeeded", b"sbom")
        self.assertLessEqual(len(raw), consumer.MAX_RECORD)
        consumer.parse_record(raw, identity)

    def test_nested_repositories_cannot_collide_with_record_file(self):
        first = dict(IDENTITY, repository="s1kom/project")
        nested = dict(IDENTITY, repository="s1kom/project/sha256-" + "a" * 64 +
                      "/linux/amd64.json/child")
        first_path, _ = consumer.paths(first)
        nested_path, _ = consumer.paths(nested)
        self.assertNotEqual(first_path, nested_path)
        self.assertFalse(nested_path.startswith(first_path + "/"))
        self.assertFalse(first_path.startswith(nested_path + "/"))


if __name__ == "__main__":
    unittest.main()
