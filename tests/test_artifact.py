import copy
import hashlib
import io
import unittest

from scanner.artifact import verify_archive_digest, verify_artifact_metadata, verify_first_attempt_run
from scanner.scan import ScanError


ARCHIVE = b"example archive bytes"
DIGEST = "sha256:" + hashlib.sha256(ARCHIVE).hexdigest()
SHA = "a" * 40
ARTIFACT = {"id": 10, "expired": False, "digest": DIGEST, "workflow_run": {
    "id": 20, "repository_id": 30, "head_repository_id": 30, "head_sha": SHA,
}}
RUN = {"id": 20, "workflow_id": 40, "path": ".github/workflows/scan.yml", "event": "issues",
       "run_attempt": 1, "head_branch": "main", "head_sha": SHA,
       "repository": {"id": 30}, "head_repository": {"id": 30}}


class ArtifactTests(unittest.TestCase):
    def test_only_accepts_first_attempt_of_expected_workflow(self):
        args = (20, 40, ".github/workflows/scan.yml", 30, SHA, "issues")
        verify_first_attempt_run(RUN, *args)
        for field, value in (("id", 21), ("workflow_id", 41), ("path", ".github/workflows/other.yml"),
                             ("event", "pull_request"), ("run_attempt", 2), ("head_branch", "other"),
                             ("head_sha", "b" * 40), ("repository", {"id": 31}),
                             ("head_repository", {"id": 31})):
            run = copy.deepcopy(RUN)
            run[field] = value
            with self.subTest(field=field), self.assertRaises(ScanError):
                verify_first_attempt_run(run, *args)
        with self.assertRaises(ScanError):
            verify_first_attempt_run({}, *args)

    def test_metadata_and_archive_digest_match(self):
        digest = verify_artifact_metadata(ARTIFACT, 10, 20, 30, SHA)
        verify_archive_digest(io.BytesIO(ARCHIVE), digest)
        with self.assertRaises(ScanError):
            verify_archive_digest(io.BytesIO(b"modified"), digest)
        with self.assertRaises(ScanError):
            verify_archive_digest(io.StringIO(""), digest)

    def test_rejects_mismatched_metadata(self):
        for field, value in (("id", 11), ("expired", True), ("digest", None)):
            artifact = copy.deepcopy(ARTIFACT)
            artifact[field] = value
            with self.subTest(field=field), self.assertRaises(ScanError):
                verify_artifact_metadata(artifact, 10, 20, 30, SHA)
        for field, value in (("id", 21), ("repository_id", 31), ("head_repository_id", 31),
                             ("head_sha", "b" * 40)):
            artifact = copy.deepcopy(ARTIFACT)
            artifact["workflow_run"][field] = value
            with self.subTest(field=field), self.assertRaises(ScanError):
                verify_artifact_metadata(artifact, 10, 20, 30, SHA)

    def test_rejects_missing_metadata_and_invalid_expectations(self):
        for artifact, artifact_id, sha in (({}, 10, SHA), (ARTIFACT, True, SHA), (ARTIFACT, 10, "main")):
            with self.subTest(artifact_id=artifact_id, sha=sha), self.assertRaises(ScanError):
                verify_artifact_metadata(artifact, artifact_id, 20, 30, sha)


if __name__ == "__main__":
    unittest.main()
