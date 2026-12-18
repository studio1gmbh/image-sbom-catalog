import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scanner import (consumer, dtrack, environment_guard, git_store, isolated_publisher, pipeline,
                     staging_handoff, staging_verify, state)
from scanner.scan import ScanError
from test_bundle import archive, documents
from test_git_store import FakeGitHub


ALLOW = {"docker_hub_namespaces": [], "docker_hub_repositories": ["library/redis"]}
SHA = "a" * 40


class PipelineIntegrationTests(unittest.TestCase):
    def setUp(self):
        source, bom, digest = documents()
        self.bom = json.dumps(bom).encode()
        self.archive = archive([("syft.json", json.dumps(source)), ("bom.cdx.json", self.bom)])
        self.request = {"registry": "docker.io", "repository": "library/redis",
                        "manifest-digest": digest, "platform": "linux/amd64"}
        self.event = {"action": "opened", "sender": {"type": "Bot", "id": 5},
                      "issue": {"number": 123, "user": {"type": "Bot", "id": 5},
                                "body": json.dumps(self.request)}}
        self.env = {"GITHUB_REPOSITORY": environment_guard.REPOSITORY, "GITHUB_REF": "refs/heads/main",
                    "GITHUB_EVENT_NAME": "issues", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": SHA,
                    "WORKFLOW_SHA": SHA, "WORKFLOW_REF": environment_guard.REPOSITORY + "/" +
                    pipeline.WORKFLOW + "@refs/heads/main", "GITHUB_RUN_ID": "20",
                    "GITHUB_REPOSITORY_ID": "30", "SCANNER_REQUESTER_BOT_ID": "5"}
        request = pipeline.issue_outputs(self.event, 5, ALLOW)
        self.env.update(REQUEST_RESULT="success", ISSUE_NUMBER=request["issue_number"],
                        ISSUE_REGISTRY=request["registry"], ISSUE_REPOSITORY=request["repository"],
                        ISSUE_MANIFEST_DIGEST=request["manifest_digest"], ISSUE_PLATFORM=request["platform"],
                        ISSUE_INDEX_DIGEST=request["index_digest"])
        self.dtrack_bom = dtrack.project(self.bom)
        dtrack_digest = hashlib.sha256(self.dtrack_bom).hexdigest()
        self.env.update(DTRACK_ARTIFACT_ID="12", DTRACK_SIZE=str(len(self.dtrack_bom)),
                        DTRACK_SHA256=dtrack_digest, DTRACK_UPLOAD_SHA256=dtrack_digest)
        self.server = FakeGitHub()
        self.store = git_store.GitStore(self.server)
        base = self.store.read(allow_missing=True)
        self.store.write(base.commit, state.new_state(), initialize=True)
        self.api = mock.Mock()
        self.api.server_time.return_value = 10
        job = {"id": 50, "run_id": 20, "run_attempt": 1, "head_sha": SHA,
               "head_branch": "main", "name": "primary", "status": "completed", "conclusion": "success"}
        self.responses = {
            "/environments/catalog-publisher": {"id": 5, "name": "catalog-publisher",
                "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}},
            "/environments/catalog-publisher/deployment-branch-policies?per_page=100&page=1":
                {"total_count": 1, "branch_policies": [{"id": 7, "name": "main", "type": "branch"}]},
            "/rules/branches/main?per_page=100&page=1": [
                {"type": "pull_request", "ruleset_id": 1,
                 "parameters": {"required_approving_review_count": 1}},
                {"type": "deletion", "ruleset_id": 1}, {"type": "non_fast_forward", "ruleset_id": 1}],
            "/rules/branches/catalog-data?per_page=100&page=1": [
                {"type": "deletion", "ruleset_id": 2}, {"type": "non_fast_forward", "ruleset_id": 2}],
            "/actions/workflows/image-scan.yml": {"id": 40, "path": pipeline.WORKFLOW},
            "/actions/runs/20": {"id": 20, "workflow_id": 40, "path": pipeline.WORKFLOW,
                                 "event": "issues", "run_attempt": 1, "head_branch": "main",
                                 "head_sha": SHA, "repository": {"id": 30}, "head_repository": {"id": 30}},
            "/actions/runs/20/attempts/1/jobs?per_page=100&page=1": {
                "total_count": 2, "jobs": [job, dict(job, id=51, name="handoff-validate")]},
            "/actions/artifacts/11": self.metadata(11, self.archive),
            "/actions/artifacts/10": self.metadata(10, self.bom),
            "/actions/artifacts/12": self.metadata(12, self.dtrack_bom),
        }
        self.api.json.side_effect = lambda path: copy.deepcopy(self.responses[path])
        self.api.archive.return_value = self.archive

    @staticmethod
    def metadata(artifact_id, content):
        return {"id": artifact_id, "expired": False, "size_in_bytes": len(content),
                "digest": "sha256:" + hashlib.sha256(content).hexdigest(),
                "workflow_run": {"id": 20, "repository_id": 30, "head_repository_id": 30, "head_sha": SHA}}

    def test_opening_claim_bundle_validation_raw_handoff_and_atomic_catalog_commit(self):
        claim = pipeline.run_dispatch(self.env, self.api, self.store, ALLOW)
        self.assertEqual(claim["kind"], "scans")
        self.env.update(PRODUCER_RESULT="success", PRODUCER_ARTIFACT_ID="11",
                        IMAGE_REGISTRY=claim["registry"], IMAGE_REPOSITORY=claim["repository"],
                        IMAGE_MANIFEST_DIGEST=claim["manifest_digest"], IMAGE_PLATFORM=claim["platform"])
        with mock.patch("scanner.bundle.subprocess.run") as schema_validator:
            sbom = staging_verify._validated_staging_sbom(
                self.env, self.api, ALLOW, events=("issues", "schedule", "workflow_dispatch"),
                workflow_path=pipeline.WORKFLOW)
            schema_validator.assert_called_once()
        self.assertEqual(sbom, self.bom)
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "received-sbom"
            dtrack_directory = Path(temporary) / "received-dtrack-sbom"
            directory.mkdir()
            dtrack_directory.mkdir()
            size, digest = staging_handoff.prepare(sbom, directory / "sbom.cdx.json")
            dtrack_size, dtrack_digest = staging_handoff.prepare(
                self.dtrack_bom, dtrack_directory / "dtrack.cdx.json")
            self.env.update(VALIDATOR_RESULT="success", VALIDATED_ARTIFACT_ID="10", SBOM_SIZE=str(size),
                            SBOM_SHA256=digest, UPLOAD_SHA256=digest, DTRACK_SIZE=str(dtrack_size),
                            DTRACK_SHA256=dtrack_digest, DTRACK_UPLOAD_SHA256=dtrack_digest)
            token = [claim["kind"], claim["key"], int(claim["task_run"]),
                     int(claim["task_attempt"]), claim["claim_id"]]
            with mock.patch("scanner.bundle.validate_bundle", side_effect=AssertionError("privileged parse")):
                result = isolated_publisher.publish(self.store, self.api, self.env, token, directory, ALLOW)
            saved = self.store.read(identity=self.request, allowlist=ALLOW)
            self.assertEqual(saved.commit, result.commit)
            self.assertEqual(saved.sbom, self.bom)
            self.assertEqual(saved.state["scans"][claim["key"]]["status"], "succeeded")
            root = self.server.commits[result.commit]["tree"]["sha"]
            full_record_sha = self.store._entry(root, consumer.paths(self.request)[0])
            self.assertEqual(consumer.parse_record(self.server.blobs[full_record_sha],
                                                   self.request)["sbom"]["path"],
                             consumer.paths(self.request)[1])
            dtrack_record_path, dtrack_path = consumer.dtrack_paths(self.request)
            dtrack_record_sha = self.store._entry(root, dtrack_record_path)
            dtrack_sbom_sha = self.store._entry(root, dtrack_path)
            dtrack_record = consumer.parse_dtrack_record(self.server.blobs[dtrack_record_sha], self.request)
            self.assertEqual(dtrack_record["sbom"]["path"], dtrack_path)
            consumer.verify_dtrack_sbom(dtrack_record, self.server.blobs[dtrack_sbom_sha])
            with self.assertRaises(ScanError):
                isolated_publisher.publish(self.store, self.api, self.env, token, directory, ALLOW)

    def test_issue_initializes_an_empty_data_branch_before_claiming(self):
        self.store = git_store.GitStore(FakeGitHub())
        claim = pipeline.run_dispatch(self.env, self.api, self.store, ALLOW)
        snapshot = self.store.read()
        self.assertEqual(claim["kind"], "scans")
        self.assertIn("123", snapshot.state["issues"])
        self.assertEqual(snapshot.state["scans"][claim["key"]]["status"], "running")

    def test_corrupted_archive_or_raw_file_cannot_publish(self):
        claim = pipeline.run_dispatch(self.env, self.api, self.store, ALLOW)
        self.env.update(PRODUCER_RESULT="success", PRODUCER_ARTIFACT_ID="11",
                        IMAGE_REGISTRY=claim["registry"], IMAGE_REPOSITORY=claim["repository"],
                        IMAGE_MANIFEST_DIGEST=claim["manifest_digest"], IMAGE_PLATFORM=claim["platform"])
        before = self.store.read().commit
        self.api.archive.return_value = b"corrupted"
        with self.assertRaises(ScanError):
            staging_verify._validated_staging_sbom(self.env, self.api, ALLOW, workflow_path=pipeline.WORKFLOW)
        self.assertEqual(self.store.read().commit, before)
        digest = hashlib.sha256(self.bom).hexdigest()
        self.env.update(VALIDATOR_RESULT="success", VALIDATED_ARTIFACT_ID="10", SBOM_SIZE=str(len(self.bom)),
                        SBOM_SHA256=digest, UPLOAD_SHA256=digest)
        token = [claim["kind"], claim["key"], int(claim["task_run"]),
                 int(claim["task_attempt"]), claim["claim_id"]]
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "received-sbom"
            directory.mkdir()
            (directory / "sbom.cdx.json").write_bytes(b"x" * len(self.bom))
            with self.assertRaises(ScanError):
                isolated_publisher.publish(self.store, self.api, self.env, token, directory, ALLOW)
        self.assertEqual(self.store.read().commit, before)


if __name__ == "__main__":
    unittest.main()
