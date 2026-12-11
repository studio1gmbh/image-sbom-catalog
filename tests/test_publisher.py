from dataclasses import replace
import hashlib
import json
import subprocess
import unittest
from contextlib import ExitStack
from unittest import mock

from scanner import git_store, plan, provenance, publisher, state
from test_bundle import archive, documents
from test_git_store import FakeGitHub
from test_provenance import API, POLICY, OUTPUT


ALLOW = {"docker_hub_namespaces": [], "docker_hub_repositories": ["library/redis"]}


class PublisherTests(unittest.TestCase):
    def setUp(self):
        source, bom, digest = documents()
        self.archive = archive([("syft.json", json.dumps(source)), ("bom.cdx.json", json.dumps(bom))])
        self.scan_identity = {"registry": "docker.io", "repository": "library/redis",
                              "manifest-digest": digest, "platform": "linux/amd64"}
        self.identity = provenance.ScanIdentity("docker.io", "library/redis", digest, "linux/amd64")
        self.api = API()
        self.api.archive = self.archive
        self.api.artifact["digest"] = "sha256:" + hashlib.sha256(self.archive).hexdigest()
        self.output = replace(OUTPUT, identity=self.identity)
        self.server = FakeGitHub()
        self.store = git_store.GitStore(self.server)
        p = plan.plan_requests([json.dumps(self.scan_identity)], ALLOW)
        self.scan = next(iter(p["scans"]))
        request = next(iter(p["requests"]))
        initial = state.add_plan(state.new_state(), p, 10, {"1": request})
        self.store.write(self.store.read(allow_missing=True).commit, initial, initialize=True)
        self.claimed, self.token = self.store.claim(self.store.read().commit, "scans", self.scan,
                                                     10, 20, "unique-claim", github_run_id=20)
        self.receipt = publisher.ApprovalReceipt(
            POLICY.repository_id, POLICY.workflow_id, POLICY.workflow_path, POLICY.head_sha,
            "independent-policy", "approval-17", "sha256:" + "a" * 64)
        self.context_calls = []
        self.approval_calls = []
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        # Exercise bundle parsing while suppressing all file and process activity.
        temp = self.stack.enter_context(mock.patch("scanner.bundle.tempfile.TemporaryDirectory"))
        temp.return_value.__enter__.return_value = "."
        self.stack.enter_context(mock.patch("scanner.bundle.Path.write_bytes"))
        self.validator = self.stack.enter_context(mock.patch("scanner.bundle.subprocess.run"))
        # Exercise the remaining integration as a simulation only. Production
        # remains blocked until parsing is isolated from write credentials.
        self.isolation_patch = mock.patch("scanner.publisher._require_isolated_validation")
        self.isolation_patch.start()
        self.addCleanup(self.isolation_patch.stop)

    def context(self, *args):
        self.context_calls.append(args)
        return self.output

    def approval(self, policy):
        self.approval_calls.append(policy)
        return self.receipt

    def instance(self, **overrides):
        params = dict(store=self.store, provenance_api=self.api, policy=POLICY, allowlist=ALLOW,
                      approval_verifier=self.approval, trusted_output_provider=self.context,
                      cyclonedx="/trusted/bin/cyclonedx")
        params.update(overrides)
        return publisher.Publisher(**params)

    def publish(self, instance=None, **changes):
        params = dict(expected_commit=self.claimed.commit, token=self.token, run_id=20, now=11)
        params.update(changes)
        return (instance or self.instance()).publish(**params)

    def test_verified_publication_binds_identity_and_atomic_status(self):
        result = self.publish()
        read = self.store.read(identity=self.scan_identity, allowlist=ALLOW)
        self.assertEqual(read.commit, result.snapshot.commit)
        self.assertEqual(json.loads(read.sbom)["metadata"]["component"]["version"], self.identity.digest)
        self.assertEqual(read.state["scans"][self.scan]["status"], "succeeded")
        self.assertEqual(read.state["scans"][self.scan]["publication"]["run_id"], 20)
        self.assertEqual(read.state["scans"][self.scan]["publication"]["artifact_id"], 10)
        self.assertEqual(read.state["scans"][self.scan]["publication"]["approval_id"], "approval-17")
        self.assertEqual(result.approval, self.receipt)
        self.assertEqual(result.evidence.identity, self.identity)
        self.assertEqual(self.context_calls, [(30, 20, 1, 50)])
        self.assertEqual(self.approval_calls, [POLICY])
        self.validator.assert_called_once()
        self.assertEqual(self.validator.call_args.args[0][0], "/trusted/bin/cyclonedx")

    def test_other_or_unbound_github_runs_cannot_publish(self):
        for run_id in (21, 999, None):
            with self.subTest(run_id=run_id):
                with self.assertRaisesRegex(publisher.PublicationError, "claim-to-GitHub-run binding"):
                    self.publish(run_id=run_id)
        self.assertEqual(self.api.calls, [])
        self.assertEqual(self.server.head, self.claimed.commit)
        self.validator.assert_not_called()
        self.claimed.state["scans"][self.scan]["run_binding"]["active"] = None
        self.server = FakeGitHub()
        self.store = git_store.GitStore(self.server)
        initial = self.store.write(self.store.read(allow_missing=True).commit,
                                   self.claimed.state, initialize=True)
        with self.assertRaisesRegex(publisher.PublicationError, "claim-to-GitHub-run binding"):
            self.publish(expected_commit=initial.commit, run_id=20)
        self.assertEqual(self.server.head, initial.commit)

    def test_real_path_blocks_without_isolated_validation(self):
        self.isolation_patch.stop()
        with self.assertRaisesRegex(publisher.PublicationError, "not isolated"):
            self.publish()
        self.assertEqual(self.server.head, self.claimed.commit)
        self.assertEqual(self.api.calls, [])
        self.validator.assert_not_called()

    def test_missing_trust_and_bad_approval_never_reach_remote(self):
        cases = [dict(approval_verifier=None), dict(trusted_output_provider=None),
                 dict(cyclonedx=None), dict(cyclonedx="cyclonedx"), dict(policy=None),
                 dict(approval_verifier=lambda p: True), dict(approval_verifier=lambda p: self.receipt.__dict__),
                 dict(approval_verifier=lambda p: replace(self.receipt, head_sha="b" * 40)),
                 dict(approval_verifier=lambda p: replace(self.receipt, repository_id=31)),
                 dict(approval_verifier=lambda p: replace(self.receipt, workflow_id=41)),
                 dict(approval_verifier=lambda p: replace(self.receipt, workflow_path="other")),
                 dict(approval_verifier=lambda p: replace(self.receipt, evidence_digest="")),
                 dict(approval_verifier=lambda p: replace(self.receipt, authority=""))]
        for overrides in cases:
            with self.subTest(overrides=overrides):
                before = self.server.calls
                self.api.calls.clear()
                with self.assertRaises(publisher.PublicationError):
                    self.publish(self.instance(**overrides))
                self.assertEqual(self.server.calls, before)
                self.assertEqual(self.api.calls, [])

    def test_wrong_workflow_commit_and_untrusted_output_do_not_publish(self):
        for output in (None, {"artifact_id": 10}, True,
                       replace(self.output, identity=replace(self.identity, platform="linux/arm64")),
                       replace(self.output, artifact_id=11), replace(self.output, head_sha="b" * 40)):
            with self.subTest(output=output):
                self.output = output
                with self.assertRaises(publisher.PublicationError):
                    self.publish()
                self.assertEqual(self.server.head, self.claimed.commit)
        self.output = replace(OUTPUT, identity=self.identity)
        self.api.run["head_sha"] = "b" * 40
        with self.assertRaises(publisher.PublicationError):
            self.publish()
        self.assertEqual(self.server.head, self.claimed.commit)

    def test_wrong_snapshot_and_fence_rejected_before_provenance(self):
        for token in (["scans", self.scan, 1, 1, "forged"],
                      ["scans", "f" * 64, 1, 1, "unique-claim"],
                      ["indexes", self.scan, 1, 1, "unique-claim"],
                      ["scans", self.scan, True, 1, "unique-claim"], None):
            with self.subTest(token=token), self.assertRaises(publisher.PublicationError):
                self.publish(token=token)
        with self.assertRaises(git_store.Conflict):
            self.publish(expected_commit="a" * 40)
        self.assertEqual(self.api.calls, [])
        self.assertEqual(self.server.head, self.claimed.commit)

    def test_bad_archive_and_validator_failure_never_publish(self):
        for mode in ("digest", "bundle", "validator"):
            with self.subTest(mode=mode):
                self.api.archive = self.archive
                self.api.artifact["digest"] = "sha256:" + hashlib.sha256(self.archive).hexdigest()
                self.validator.reset_mock(side_effect=True)
                if mode == "digest":
                    self.api.archive = b"modified"
                elif mode == "bundle":
                    self.api.archive = archive([("evil", "data")])
                    self.api.artifact["digest"] = "sha256:" + hashlib.sha256(self.api.archive).hexdigest()
                else:
                    self.validator.side_effect = subprocess.CalledProcessError(1, "validator")
                with self.assertRaises(publisher.PublicationError):
                    self.publish()
                self.assertEqual(self.server.head, self.claimed.commit)

    def test_recovery_racing_validation_wins_cas_and_replay_fails(self):
        actual = self.store.commit_scan_unchecked
        def recover_then_commit(expected, token, now, sbom, allowlist, **kwargs):
            self.store.recover(expected, "scans", self.scan, 30)
            return actual(expected, token, now, sbom, allowlist, **kwargs)
        with mock.patch.object(self.store, "commit_scan_unchecked", side_effect=recover_then_commit):
            with self.assertRaises(git_store.Conflict):
                self.publish()
        recovered = self.store.read(identity=self.scan_identity, allowlist=ALLOW)
        self.assertIsNone(recovered.sbom)
        self.assertEqual(recovered.state["scans"][self.scan]["status"], "pending")
        with self.assertRaises(publisher.PublicationError):
            self.publish(expected_commit=recovered.commit, now=31)

    def test_duplicate_delivery_and_unknown_outcome_do_not_repeat(self):
        self.server.fail = "timeout"
        with self.assertRaises(publisher.OutcomeUnknown):
            self.publish()
        self.server.fail = None
        read = self.store.read(identity=self.scan_identity, allowlist=ALLOW)
        self.assertEqual(read.state["scans"][self.scan]["status"], "succeeded")
        self.assertIsNotNone(read.sbom)
        self.assertEqual(read.state["scans"][self.scan]["publication"]["run_id"], 20)
        self.assertEqual(read.state["scans"][self.scan]["publication"]["archive_digest"],
                         self.api.artifact["digest"])
        calls = self.server.calls
        with self.assertRaises(git_store.Conflict):
            self.publish()
        with self.assertRaises(publisher.PublicationError):
            self.publish(expected_commit=read.commit)
        self.assertEqual(self.server.calls, calls)

    def test_approval_source_failure_and_incorrect_archive_binding(self):
        def fail(_):
            raise RuntimeError("no approval service")
        with self.assertRaises(publisher.PublicationError):
            self.publish(self.instance(approval_verifier=fail))
        self.api.artifact["workflow_run"]["head_sha"] = "b" * 40
        with self.assertRaises(publisher.PublicationError):
            self.publish()
        self.assertEqual(self.server.head, self.claimed.commit)


if __name__ == "__main__":
    unittest.main()
