import copy
from dataclasses import replace
import hashlib
import unittest
from unittest import mock

from scanner.provenance import (ScanIdentity, TrustedJobOutput, TrustedPolicy,
                                verify_provenance)
from scanner.scan import ScanError


SHA = "a" * 40
ARCHIVE = b"authenticated archive"
IDENTITY = ScanIdentity("docker.io", "library/redis", "sha256:" + "c" * 64, "linux/amd64")
ALLOWLIST = {"docker_hub_namespaces": [], "docker_hub_repositories": ["library/redis"]}
POLICY = TrustedPolicy(30, 40, ".github/workflows/scan.yml", SHA, "issues", "scan")
RUN = {"id": 20, "workflow_id": 40, "path": POLICY.workflow_path, "event": "issues",
       "run_attempt": 1, "head_branch": "main", "head_sha": SHA,
       "repository": {"id": 30}, "head_repository": {"id": 30}}
JOB = {"id": 50, "run_id": 20, "run_attempt": 1, "head_sha": SHA, "head_branch": "main",
       "name": "scan", "status": "completed", "conclusion": "success"}
OUTPUT = TrustedJobOutput(30, 20, 1, 50, SHA, 10, IDENTITY)
ARTIFACT = {"id": 10, "expired": False, "digest": "sha256:" + hashlib.sha256(ARCHIVE).hexdigest(),
            "workflow_run": {"id": 20, "repository_id": 30, "head_repository_id": 30, "head_sha": SHA}}


class API:
    def __init__(self):
        self.run = copy.deepcopy(RUN)
        self.jobs = [copy.deepcopy(JOB)]
        self.artifact = copy.deepcopy(ARTIFACT)
        self.archive = ARCHIVE
        self.calls = []

    def get_run(self, repo_id, run_id):
        self.calls.append(("run", repo_id, run_id))
        return self.run

    def list_attempt_jobs(self, repo_id, run_id, attempt, page, per_page):
        self.calls.append(("jobs", repo_id, run_id, attempt, page, per_page))
        return {"total_count": len(self.jobs), "jobs": self.jobs[(page - 1) * per_page:page * per_page]}

    def get_artifact(self, repo_id, artifact_id):
        self.calls.append(("artifact", repo_id, artifact_id))
        return self.artifact

    def download_artifact(self, repo_id, artifact_id):
        self.calls.append(("download", repo_id, artifact_id))
        return self.archive


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.api = API()
        self.output = OUTPUT
        self.context_calls = []

    def context(self, *args):
        self.context_calls.append(args)
        return self.output

    def verify(self, policy=POLICY, run_id=20, identity=IDENTITY, provider=None):
        return verify_provenance(self.api, provider or self.context, policy, run_id, identity, ALLOWLIST)

    def test_evidence_from_trusted_context_and_authenticated_api(self):
        evidence = self.verify()
        self.assertEqual((evidence.repository_id, evidence.run_id, evidence.job_id, evidence.artifact_id),
                         (30, 20, 50, 10))
        self.assertEqual((evidence.identity, evidence.archive, evidence.archive_digest),
                         (IDENTITY, ARCHIVE, ARTIFACT["digest"]))
        self.assertEqual(self.context_calls, [(30, 20, 1, 50)])
        self.assertEqual(self.api.calls, [("run", 30, 20), ("jobs", 30, 20, 1, 1, 100),
                                          ("artifact", 30, 10), ("download", 30, 10)])

    def test_rejects_forged_ids_and_unbound_context(self):
        for output in (None, 10, {"artifact_id": 10}, replace(OUTPUT, artifact_id=True),
                       replace(OUTPUT, artifact_id=11), replace(OUTPUT, run_id=21),
                       replace(OUTPUT, repository_id=31), replace(OUTPUT, job_id=51),
                       replace(OUTPUT, run_attempt=2), replace(OUTPUT, head_sha="b" * 40),
                       replace(OUTPUT, identity=replace(IDENTITY, platform="linux/arm64"))):
            with self.subTest(output=output):
                self.output = output
                with self.assertRaises(ScanError):
                    self.verify()
        # A same-run artifact with valid metadata is insufficient without the
        # trusted job output: the forged ID never reaches an artifact lookup.
        self.api.calls.clear()
        self.output = 10
        with self.assertRaises(ScanError):
            self.verify()
        self.assertFalse(any(call[0] == "artifact" for call in self.api.calls))

    def test_no_rest_only_fallback_without_independent_binding(self):
        for absent in (None, OUTPUT, {"artifact_id": 10}):
            with self.subTest(provider=absent), self.assertRaises(ScanError):
                verify_provenance(self.api, absent, POLICY, 20, IDENTITY, ALLOWLIST)
        self.assertEqual(self.api.calls, [])

    def test_policy_run_and_first_attempt_invariants(self):
        changes = (("id", 21), ("workflow_id", 41), ("path", ".github/workflows/other.yml"),
                   ("event", "pull_request"), ("run_attempt", 2), ("head_branch", "feature"),
                   ("head_sha", "b" * 40), ("repository", {"id": 31}),
                   ("head_repository", {"id": 31}))
        for field, value in changes:
            with self.subTest(field=field):
                self.api.run = copy.deepcopy(RUN)
                self.api.run[field] = value
                with self.assertRaises(ScanError):
                    self.verify()
        self.api.run = copy.deepcopy(RUN)
        for policy in (replace(POLICY, repository_id=True), replace(POLICY, workflow_id=0),
                       replace(POLICY, head_sha="main"), replace(POLICY, event="pull_request"),
                       replace(POLICY, workflow_path="../scan.yml")):
            with self.subTest(policy=policy), self.assertRaises(ScanError):
                self.verify(policy=policy)
        with self.assertRaises(ScanError):
            self.verify(run_id=True)

    def test_rejects_missing_ambiguous_failed_and_mismatched_jobs(self):
        variants = ([], [dict(JOB, name="other")], [JOB, dict(JOB, id=51)],
                    [dict(JOB, id=True)], [dict(JOB, run_attempt=2)],
                    [dict(JOB, run_id=21)], [dict(JOB, head_sha="b" * 40)],
                    [dict(JOB, head_branch="feature")], [dict(JOB, status="in_progress")],
                    [dict(JOB, conclusion="failure")], [dict(JOB, conclusion="skipped")])
        for jobs in variants:
            with self.subTest(jobs=jobs):
                self.api.jobs = jobs
                with self.assertRaises(ScanError):
                    self.verify()
        self.assertFalse(self.context_calls)

    def test_paginates_attempt_one_and_detects_incomplete_or_duplicate_pages(self):
        self.api.jobs = [dict(JOB, id=100 + i, name="other") for i in range(100)] + [JOB]
        self.verify()
        self.assertIn(("jobs", 30, 20, 1, 2, 100), self.api.calls)
        self.api.jobs[-1] = dict(JOB, id=100)
        with self.assertRaises(ScanError):
            self.verify()
        self.api.list_attempt_jobs = lambda *args: {"total_count": 101, "jobs": [JOB]}
        with self.assertRaises(ScanError):
            self.verify()
        self.api.list_attempt_jobs = lambda *args: {"total_count": 101 if args[3] == 1 else 102,
                                                    "jobs": [dict(JOB, id=100 + i, name="other")
                                                             for i in range(100)] if args[3] == 1
                                                    else [JOB, dict(JOB, id=51, name="other")]}
        with self.assertRaises(ScanError):
            self.verify()

    def test_artifact_run_repository_digest_and_archive_are_checked(self):
        for field, value in (("id", 11), ("expired", True), ("digest", None)):
            self.api.artifact = copy.deepcopy(ARTIFACT)
            self.api.artifact[field] = value
            with self.subTest(field=field), self.assertRaises(ScanError):
                self.verify()
        for field, value in (("id", 21), ("repository_id", 31), ("head_repository_id", 31),
                             ("head_sha", "b" * 40)):
            self.api.artifact = copy.deepcopy(ARTIFACT)
            self.api.artifact["workflow_run"][field] = value
            with self.subTest(field=field), self.assertRaises(ScanError):
                self.verify()
        self.api.artifact = copy.deepcopy(ARTIFACT)
        for archive in (b"tampered", "not bytes", None):
            self.api.archive = archive
            with self.subTest(archive=archive), self.assertRaises(ScanError):
                self.verify()
        self.api.archive = ARCHIVE
        with mock.patch("scanner.provenance.MAX_ARCHIVE_BYTES", 1), self.assertRaises(ScanError):
            self.verify()

    def test_missing_credentials_api_errors_and_context_errors_fail_closed(self):
        for method in ("get_run", "list_attempt_jobs", "get_artifact", "download_artifact"):
            api = API()
            def fail(*args):
                raise PermissionError("missing credentials")
            setattr(api, method, fail)
            with self.subTest(method=method), self.assertRaises(ScanError):
                verify_provenance(api, self.context, POLICY, 20, IDENTITY, ALLOWLIST)
        with self.assertRaises(ScanError):
            self.verify(provider=lambda *args: (_ for _ in ()).throw(RuntimeError("unavailable")))

    def test_scan_identity_is_validated_and_must_match_trusted_output(self):
        for identity in (replace(IDENTITY, digest="latest"), replace(IDENTITY, repository="bad"),
                         replace(IDENTITY, platform="linux/arm64"), replace(IDENTITY, digest=None)):
            with self.subTest(identity=identity), self.assertRaises(ScanError):
                self.verify(identity=identity)
        with self.assertRaises(ScanError):
            verify_provenance(self.api, self.context, None, 20, IDENTITY, ALLOWLIST)


if __name__ == "__main__":
    unittest.main()
