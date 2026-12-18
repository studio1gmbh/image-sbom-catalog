import copy
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scanner import consumer, environment_guard, git_store, isolated_publisher
from scanner.scan import ScanError
from test_git_store import ALLOW, FakeGitHub, IDENTITY, planned
from test_staging_handoff import context, metadata, SHA


class IsolatedPublisherTests(unittest.TestCase):
    def setUp(self):
        self.server = FakeGitHub()
        self.store = git_store.GitStore(self.server)
        initial, self.key = planned()
        base = self.store.read(allow_missing=True)
        initial = self.store.write(base.commit, initial, initialize=True)
        self.claimed, self.token = self.store.claim(initial.commit, "scans", self.key, 10, 20,
                                                     "claim", github_run_id=20)
        self.data = b"opaque bytes; no JSON parsed by publisher"
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.full_directory = Path(self.temp.name) / "received-sbom"
        self.dtrack_directory = Path(self.temp.name) / "received-dtrack-sbom"
        self.full_directory.mkdir()
        self.dtrack_directory.mkdir()
        (self.full_directory / "sbom.cdx.json").write_bytes(self.data)
        self.dtrack_data = b"opaque projected bytes"
        (self.dtrack_directory / "dtrack.cdx.json").write_bytes(self.dtrack_data)
        self.env = context(self.data)
        dtrack_digest = hashlib.sha256(self.dtrack_data).hexdigest()
        self.env.update(GITHUB_REPOSITORY=environment_guard.REPOSITORY,
                        WORKFLOW_REF=environment_guard.REPOSITORY + "/" +
                        isolated_publisher.WORKFLOW_PATH + "@refs/heads/main",
                        PRODUCER_RESULT="success", PRODUCER_ARTIFACT_ID="11",
                        DTRACK_ARTIFACT_ID="12", DTRACK_SIZE=str(len(self.dtrack_data)),
                        DTRACK_SHA256=dtrack_digest, DTRACK_UPLOAD_SHA256=dtrack_digest,
                        IMAGE_REGISTRY=IDENTITY["registry"], IMAGE_REPOSITORY=IDENTITY["repository"],
                        IMAGE_MANIFEST_DIGEST=IDENTITY["manifest-digest"], IMAGE_PLATFORM=IDENTITY["platform"])
        self.api = mock.Mock()
        self.api.server_time.return_value = 11
        job = {"id": 50, "run_id": 20, "run_attempt": 1, "head_sha": SHA,
               "head_branch": "main", "name": "primary", "status": "completed", "conclusion": "success"}
        main_rules = [{"type": "pull_request", "ruleset_id": 1,
                       "parameters": {"required_approving_review_count": 1}},
                      {"type": "deletion", "ruleset_id": 1}, {"type": "non_fast_forward", "ruleset_id": 1}]
        data_rules = [{"type": "deletion", "ruleset_id": 2}, {"type": "non_fast_forward", "ruleset_id": 2}]
        self.responses = {
            "/environments/catalog-publisher": {"id": 5, "name": "catalog-publisher",
                "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}},
            "/environments/catalog-publisher/deployment-branch-policies?per_page=100&page=1":
                {"total_count": 1, "branch_policies": [{"id": 7, "name": "main", "type": "branch"}]},
            "/rules/branches/main?per_page=100&page=1": main_rules,
            "/rules/branches/catalog-data?per_page=100&page=1": data_rules,
            "/actions/workflows/image-scan.yml": {"id": 40, "path": isolated_publisher.WORKFLOW_PATH},
            "/actions/runs/20": {"id": 20, "workflow_id": 40, "path": isolated_publisher.WORKFLOW_PATH,
                                 "event": "issues", "run_attempt": 1, "head_branch": "main",
                                 "head_sha": SHA, "repository": {"id": 30}, "head_repository": {"id": 30}},
            "/actions/runs/20/attempts/1/jobs?per_page=100&page=1": {
                "total_count": 2, "jobs": [job, dict(job, id=51, name="handoff-validate")]},
            "/actions/artifacts/10": metadata(self.data),
            "/actions/artifacts/11": dict(metadata(self.data), id=11),
            "/actions/artifacts/12": metadata(self.dtrack_data, 12),
        }
        self.api.json.side_effect = lambda path: copy.deepcopy(self.responses[path])

    def publish(self, **overrides):
        env = dict(self.env, **overrides)
        return isolated_publisher.publish(self.store, self.api, env, self.token,
                                          str(self.full_directory), ALLOW)

    @mock.patch("scanner.bundle.validate_bundle", side_effect=AssertionError("privileged bundle parsing"))
    def test_commits_only_same_run_verified_opaque_bytes_and_status(self, validator):
        result = self.publish()
        saved = self.store.read(identity=IDENTITY, allowlist=ALLOW)
        self.assertEqual(saved.commit, result.commit)
        self.assertEqual(saved.sbom, self.data)
        task = saved.state["scans"][self.key]
        self.assertEqual(task["status"], "succeeded")
        proof = task["publication"]
        self.assertEqual(proof["trust_model"], "administrative-environment")
        self.assertEqual((proof["job_id"], proof["validation_job_id"]), (50, 51))
        self.assertEqual((proof["artifact_id"], proof["validated_artifact_id"]), (11, 10))
        self.assertEqual(proof["sbom_digest"], "sha256:" + hashlib.sha256(self.data).hexdigest())
        validator.assert_not_called()
        self.api.archive.assert_not_called()

    def test_foreign_context_or_mismatched_metadata_fails_without_mutation(self):
        for change in ({"GITHUB_EVENT_NAME": "workflow_dispatch"}, {"GITHUB_REF": "refs/heads/evil"},
                       {"GITHUB_RUN_ATTEMPT": "2"}, {"VALIDATOR_RESULT": "failure"},
                       {"IMAGE_MANIFEST_DIGEST": "sha256:" + "f" * 64},
                       {"PRODUCER_ARTIFACT_ID": ""}, {"PRODUCER_RESULT": "failure"}):
            with self.subTest(change=change), self.assertRaises(ScanError):
                self.publish(**change)
            self.assertEqual(self.server.head, self.claimed.commit)
        for path, key, value in (("/actions/runs/20", "head_sha", "b" * 40),
                                 ("/actions/artifacts/11", "expired", True)):
            before = self.responses[path][key]
            self.responses[path][key] = value
            with self.assertRaises(ScanError):
                self.publish()
            self.responses[path][key] = before
            self.assertEqual(self.server.head, self.claimed.commit)

    def test_missing_rules_wrong_artifact_or_unbound_run_fails_closed(self):
        branch = "/rules/branches/catalog-data?per_page=100&page=1"
        rules = self.responses[branch]
        self.responses[branch] = []
        with self.assertRaises(ScanError):
            self.publish()
        self.responses[branch] = rules
        self.responses["/actions/artifacts/10"]["workflow_run"]["id"] = 21
        with self.assertRaises(ScanError):
            self.publish()
        self.responses["/actions/artifacts/10"] = metadata(self.data)
        server = FakeGitHub()
        store = git_store.GitStore(server)
        initial, key = planned()
        base = store.read(allow_missing=True)
        base = store.write(base.commit, initial, initialize=True)
        claimed, token = store.claim(base.commit, "scans", key, 10, 20, "other-run", github_run_id=21)
        with self.assertRaisesRegex(ScanError, "does not belong"):
            isolated_publisher.publish(store, self.api, self.env, token, self.temp.name, ALLOW)
        self.assertEqual(server.head, claimed.commit)

    def test_recovery_race_cannot_publish_stale_fence(self):
        real = self.store.commit_scan_unchecked
        def race(commit, token, now, sbom, allowlist, **kwargs):
            self.store.recover(commit, "scans", self.key, 30)
            return real(commit, token, now, sbom, allowlist, **kwargs)
        with mock.patch.object(self.store, "commit_scan_unchecked", side_effect=race):
            with self.assertRaises(git_store.Conflict):
                self.publish()
        saved = self.store.read(identity=IDENTITY, allowlist=ALLOW)
        self.assertIsNone(saved.sbom)
        self.assertEqual(saved.state["scans"][self.key]["status"], "pending")

    def test_unknown_commit_is_reconciled_only_with_exact_bytes_and_evidence(self):
        self.server.fail = "timeout"
        result = self.publish()
        self.assertEqual(result.commit, self.store.read().commit)
        self.assertEqual(result.sbom, self.data)
        self.assertEqual(result.state["scans"][self.key]["status"], "succeeded")

    def test_advanced_head_replans_only_while_claim_remains_current(self):
        real = self.store.commit_scan_unchecked
        called = []
        def race(commit, *args, **kwargs):
            if not called:
                called.append(True)
                self.store.write(commit, self.store.read().state)
                raise git_store.StoreError("unknown push outcome")
            return real(commit, *args, **kwargs)
        with mock.patch.object(self.store, "commit_scan_unchecked", side_effect=race) as operation:
            result = self.publish()
        self.assertEqual(operation.call_count, 2)
        self.assertEqual(result.state["scans"][self.key]["status"], "succeeded")

    def test_unknown_publication_without_mutation_retries_same_active_fence(self):
        real = self.store.commit_scan_unchecked
        calls = 0

        def fail_once(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise git_store.StoreError("unknown push outcome")
            return real(*args, **kwargs)

        with mock.patch.object(self.store, "commit_scan_unchecked", side_effect=fail_once):
            result = self.publish()
        self.assertEqual(calls, 2)
        self.assertEqual(result.state["scans"][self.key]["status"], "succeeded")

    def test_limit_sized_raw_sbom_is_committed_without_parsing(self):
        data = b"x" * git_store.MAX_SBOM
        (self.full_directory / "sbom.cdx.json").write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        self.env.update(SBOM_SIZE=str(len(data)), SBOM_SHA256=digest, UPLOAD_SHA256=digest)
        self.responses["/actions/artifacts/10"] = metadata(data)
        with mock.patch("scanner.bundle.validate_bundle", side_effect=AssertionError("privileged parse")):
            result = self.publish()
        self.assertEqual(len(result.sbom), git_store.MAX_SBOM)
        self.assertEqual(hashlib.sha256(result.sbom).hexdigest(), digest)
        snapshot = self.store.read(identity=IDENTITY, allowlist=ALLOW)
        root = self.server.commits[snapshot.commit]["tree"]["sha"]
        record_sha = self.store._entry(root, consumer.paths(IDENTITY)[0])
        record = consumer.parse_record(self.server.blobs[record_sha], IDENTITY)
        consumer.verify_sbom(record, snapshot.sbom)

    def test_existing_publication_cannot_be_replaced_with_bytes_of_another_digest(self):
        published = self.publish()
        with self.assertRaises(git_store.StoreError):
            self.store.write(published.commit, published.state, sbom_identity=IDENTITY,
                             sbom=b"different bytes", allowlist=ALLOW)
        self.assertEqual(self.store.read(identity=IDENTITY, allowlist=ALLOW).sbom, self.data)


if __name__ == "__main__":
    unittest.main()
