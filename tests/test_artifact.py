import copy
import hashlib
import io
import unittest

from scanner.artifact import (select_producer_job, verify_archive_digest, verify_artifact_metadata,
                              verify_first_attempt_run, verify_producer_job)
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
JOB = {"id": 50, "run_id": 20, "run_attempt": 1, "head_sha": SHA,
       "head_branch": "main", "name": "scan", "status": "completed", "conclusion": "success"}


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

    def test_only_accepts_expected_successful_first_attempt_producer(self):
        args = (50, 20, SHA, "scan")
        verify_producer_job(JOB, *args)
        for field, value in (("id", 51), ("id", True), ("run_id", 21), ("run_attempt", 2),
                             ("run_attempt", True), ("head_sha", "b" * 40), ("head_branch", "other"),
                             ("name", "other"), ("status", "in_progress"), ("conclusion", "failure"),
                             ("conclusion", "skipped")):
            job = copy.deepcopy(JOB)
            job[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ScanError):
                verify_producer_job(job, *args)
        for job, expected in (({}, args), (JOB, (True, 20, SHA, "scan")),
                              (JOB, (50, 20, SHA, "scan\nother")), (JOB, (50, 20, "main", "scan"))):
            with self.subTest(expected=expected), self.assertRaises(ScanError):
                verify_producer_job(job, *expected)

    def test_selects_one_producer_from_complete_unique_job_pages(self):
        other = dict(JOB, id=51, name="other")
        pages = [{"total_count": 2, "jobs": [JOB]}, {"total_count": 2, "jobs": [other]}]
        self.assertEqual(select_producer_job(pages, 20, SHA, "scan"), 50)
        invalid = (
            [],
            pages[:1],
            [pages[0], {"total_count": 3, "jobs": [other]}],
            [pages[0], {"total_count": 2, "jobs": [JOB]}],
            [pages[0], {"total_count": 2, "jobs": [dict(other, name="scan")]}],
            [{"total_count": 1, "jobs": [dict(JOB, conclusion="failure")]}],
        )
        for value in invalid:
            with self.subTest(pages=value), self.assertRaises(ScanError):
                select_producer_job(value, 20, SHA, "scan")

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
