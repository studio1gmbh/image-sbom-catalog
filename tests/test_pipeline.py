import json
import unittest
from unittest import mock

from scanner import git_store, intake, pipeline, state
from scanner.scan import ScanError
from test_git_store import FakeGitHub
from test_intake import ALLOWLIST, EVENT, REQUEST


SHA = "a" * 40
ENV = {"GITHUB_REPOSITORY": "studio1gmbh/image-sbom-catalog", "GITHUB_REF": "refs/heads/main",
       "GITHUB_EVENT_NAME": "issues", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": SHA,
       "WORKFLOW_SHA": SHA, "WORKFLOW_REF": "studio1gmbh/image-sbom-catalog/" + pipeline.WORKFLOW +
       "@refs/heads/main", "GITHUB_RUN_ID": "20", "SCANNER_REQUESTER_BOT_ID": "456"}


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.api = mock.Mock()
        self.api.server_time.return_value = 10
        self.server = FakeGitHub()
        self.store = git_store.GitStore(self.server)
        base = self.store.read(allow_missing=True)
        self.store.write(base.commit, state.new_state(), initialize=True)
        self.output = pipeline.issue_outputs(EVENT, 456, ALLOWLIST)
        self.env = dict(ENV, REQUEST_RESULT="success",
                        ISSUE_NUMBER=self.output["issue_number"], ISSUE_REGISTRY=self.output["registry"],
                        ISSUE_REPOSITORY=self.output["repository"],
                        ISSUE_MANIFEST_DIGEST=self.output["manifest_digest"], ISSUE_PLATFORM=self.output["platform"],
                        ISSUE_INDEX_DIGEST=self.output["index_digest"])
        self.patches = [mock.patch.object(pipeline.environment_guard, "verify_environment"),
                        mock.patch.object(pipeline.environment_guard, "verify_branch_rules")]
        for patch in self.patches:
            patch.start()
            self.addCleanup(patch.stop)

    def test_issue_to_durable_claim_and_failure_then_scheduled_retry(self):
        output = pipeline.run_dispatch(self.env, self.api, self.store, ALLOWLIST)
        self.assertEqual((output["ready"], output["kind"]), ("true", "scans"))
        task_env = dict(self.env, TASK_KIND=output["kind"], TASK_KEY=output["key"],
                        TASK_RUN=output["task_run"], TASK_ATTEMPT=output["task_attempt"],
                        CLAIM_ID=output["claim_id"], IMAGE_REGISTRY=output["registry"],
                        IMAGE_REPOSITORY=output["repository"], IMAGE_MANIFEST_DIGEST=output["manifest_digest"],
                        IMAGE_PLATFORM=output["platform"], PRIMARY_RESULT="failure", VALIDATOR_RESULT="skipped")
        self.api.server_time.return_value = 11
        failed = pipeline.record_failure(self.store, self.api, task_env)
        self.assertEqual(failed.state["scans"][output["key"]]["available_at"], 71)
        self.api.server_time.return_value = 71
        scheduled = dict(ENV, GITHUB_EVENT_NAME="schedule", GITHUB_RUN_ID="21")
        retry = pipeline.run_dispatch(scheduled, self.api, self.store, ALLOWLIST)
        self.assertEqual((retry["kind"], retry["task_attempt"]), ("scans", "2"))
        self.assertEqual(self.store.read().state["scans"][output["key"]]["run_binding"]["used"], [20, 21])
        with self.assertRaises(ScanError):
            pipeline.run_dispatch(scheduled, self.api, self.store, ALLOWLIST)

    def test_no_issue_from_unverified_outputs_and_strict_bot_identity(self):
        for event in (dict(EVENT, sender={"id": 123, "type": "Bot"}),
                      dict(EVENT, issue=dict(EVENT["issue"], number=True)),
                      dict(EVENT, issue=dict(EVENT["issue"], body=json.dumps(dict(REQUEST, customer="x"))))):
            with self.assertRaises(ScanError):
                pipeline.issue_outputs(event, 456, ALLOWLIST)
        for change in ({"REQUEST_RESULT": "failure"}, {"ISSUE_NUMBER": "1\nx=y"},
                       {"ISSUE_REPOSITORY": "unapproved/repo"}, {"GITHUB_RUN_ATTEMPT": "2"}):
            before = self.server.calls
            with self.subTest(change=change), self.assertRaises(ScanError):
                pipeline.run_dispatch(dict(self.env, **change), self.api, self.store, ALLOWLIST)
            self.assertEqual(self.server.calls, before)

    def test_failed_or_wrong_run_cannot_record_someone_elses_failure(self):
        output = pipeline.run_dispatch(self.env, self.api, self.store, ALLOWLIST)
        task_env = dict(self.env, TASK_KIND=output["kind"], TASK_KEY=output["key"],
                        TASK_RUN=output["task_run"], TASK_ATTEMPT=output["task_attempt"],
                        CLAIM_ID=output["claim_id"], IMAGE_REGISTRY=output["registry"],
                        IMAGE_REPOSITORY=output["repository"], IMAGE_MANIFEST_DIGEST=output["manifest_digest"],
                        IMAGE_PLATFORM=output["platform"], PRIMARY_RESULT="failure", VALIDATOR_RESULT="skipped")
        for change in ({"GITHUB_RUN_ID": "21"}, {"PRIMARY_RESULT": "success"},
                       {"IMAGE_PLATFORM": "linux/arm64"}, {"CLAIM_ID": "f" * 64}):
            before = self.server.calls
            with self.subTest(change=change), self.assertRaises(ScanError):
                pipeline.record_failure(self.store, self.api, dict(task_env, **change))
            self.assertEqual(self.server.calls, before)

    def test_unknown_failure_commit_reconciles_the_exact_durable_transition(self):
        output = pipeline.run_dispatch(self.env, self.api, self.store, ALLOWLIST)
        task_env = dict(self.env, TASK_KIND=output["kind"], TASK_KEY=output["key"],
                        TASK_RUN=output["task_run"], TASK_ATTEMPT=output["task_attempt"],
                        CLAIM_ID=output["claim_id"], IMAGE_REGISTRY=output["registry"],
                        IMAGE_REPOSITORY=output["repository"], IMAGE_MANIFEST_DIGEST=output["manifest_digest"],
                        IMAGE_PLATFORM=output["platform"], PUBLISH_RESULT="failure")
        original = self.store.fail

        def accepted_then_timeout(*args):
            original(*args)
            raise git_store.StoreError("unknown outcome")

        with mock.patch.object(self.store, "fail", side_effect=accepted_then_timeout) as operation:
            result = pipeline.record_failure(self.store, self.api, task_env)
        self.assertEqual(operation.call_count, 1)
        self.assertEqual(result.state["scans"][output["key"]]["status"], "pending")
        self.assertEqual(result.state["scans"][output["key"]]["available_at"], 70)

    def test_unknown_failure_without_mutation_retries_after_exact_claim_readback(self):
        output = pipeline.run_dispatch(self.env, self.api, self.store, ALLOWLIST)
        task_env = dict(self.env, TASK_KIND=output["kind"], TASK_KEY=output["key"],
                        TASK_RUN=output["task_run"], TASK_ATTEMPT=output["task_attempt"],
                        CLAIM_ID=output["claim_id"], IMAGE_REGISTRY=output["registry"],
                        IMAGE_REPOSITORY=output["repository"], IMAGE_MANIFEST_DIGEST=output["manifest_digest"],
                        IMAGE_PLATFORM=output["platform"], PUBLISH_RESULT="failure")
        original = self.store.fail
        calls = 0

        def fail_once(*args):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise git_store.StoreError("unknown outcome")
            return original(*args)

        with mock.patch.object(self.store, "fail", side_effect=fail_once):
            result = pipeline.record_failure(self.store, self.api, task_env)
        self.assertEqual(calls, 2)
        self.assertEqual(result.state["scans"][output["key"]]["status"], "pending")

    def test_manual_drain_request_requires_authenticated_human_and_unambiguous_inputs(self):
        body = {"sender": {"id": 55, "type": "User"},
                "inputs": {"kind": "drain", "key": "", "confirm": "false"}}
        self.assertEqual(pipeline.restart_outputs(body, 55), {"kind": "drain", "key": ""})
        self.assertEqual(pipeline.restart_outputs(dict(body, inputs={"kind": "drain"}), 55),
                         {"kind": "drain", "key": ""})
        for event, actor in (
            (dict(body, sender={"id": 55, "type": "Bot"}), 55),
            (body, 56),
            (dict(body, inputs={"kind": "drain", "key": "a" * 64}), 55),
            (dict(body, inputs={"kind": "drain", "confirm": "true"}), 55),
            (dict(body, inputs={"kind": "drain", "extra": "value"}), 55),
            (dict(body, inputs={"kind": "unknown"}), 55),
        ):
            with self.subTest(event=event, actor=actor), self.assertRaises(ScanError):
                pipeline.restart_outputs(event, actor)

    def test_manual_drain_claims_at_most_one_admitted_task_per_new_run(self):
        body = dict(REQUEST, **{"index-digest": "sha256:" + "b" * 64})
        event = dict(EVENT, issue=dict(EVENT["issue"], body=json.dumps(body)))
        intake.persist_opening(self.store, event, 456, ALLOWLIST, 10)
        manual = dict(ENV, GITHUB_EVENT_NAME="workflow_dispatch", RESTART_RESULT="success",
                      RESTART_KIND="drain", RESTART_KEY="")
        with mock.patch.object(intake, "persist_opening") as opening, \
                mock.patch.object(pipeline, "_restart_task") as restart:
            first = pipeline.run_dispatch(manual, self.api, self.store, ALLOWLIST)
            self.assertEqual((first["ready"], first["kind"]), ("true", "scans"))
            with self.assertRaises(ScanError):
                pipeline.run_dispatch(manual, self.api, self.store, ALLOWLIST)
            second = pipeline.run_dispatch(dict(manual, GITHUB_RUN_ID="21"), self.api, self.store, ALLOWLIST)
            self.assertEqual((second["ready"], second["kind"]), ("true", "indexes"))
            self.assertEqual(pipeline.run_dispatch(dict(manual, GITHUB_RUN_ID="22"),
                                                   self.api, self.store, ALLOWLIST),
                             {"ready": "false"})
            opening.assert_not_called()
            restart.assert_not_called()
        current = self.store.read().state
        self.assertEqual(current["scans"][first["key"]]["run_binding"]["active"], 20)
        self.assertEqual(current["indexes"][second["key"]]["run_binding"]["active"], 21)

    def test_manual_drain_respects_due_time_and_requires_verified_first_attempt(self):
        intake.persist_opening(self.store, EVENT, 456, ALLOWLIST, 10)
        snapshot = self.store.read()
        key = next(iter(snapshot.state["scans"]))
        claimed, token = self.store.claim(snapshot.commit, "scans", key, 10, 20, "prior",
                                          github_run_id=19)
        self.store.fail(claimed.commit, token, 11)
        manual = dict(ENV, GITHUB_EVENT_NAME="workflow_dispatch", RESTART_RESULT="success",
                      RESTART_KIND="drain", RESTART_KEY="")
        for change in ({"RESTART_RESULT": "failure"}, {"RESTART_KIND": "drain", "RESTART_KEY": "x"},
                       {"RESTART_KIND": "unknown"}, {"GITHUB_RUN_ATTEMPT": "2"},
                       {"GITHUB_REF": "refs/heads/not-main"}):
            before = self.store.read().commit
            with self.subTest(change=change), self.assertRaises(ScanError):
                pipeline.run_dispatch(dict(manual, **change), self.api, self.store, ALLOWLIST)
            self.assertEqual(self.store.read().commit, before)
        for check in ("verify_environment", "verify_branch_rules"):
            before = self.store.read().commit
            with self.subTest(check=check), \
                    mock.patch.object(pipeline.environment_guard, check, side_effect=ScanError("unsafe")), \
                    self.assertRaises(ScanError):
                pipeline.run_dispatch(manual, self.api, self.store, ALLOWLIST)
            self.assertEqual(self.store.read().commit, before)
        self.api.server_time.return_value = 70
        self.assertEqual(pipeline.run_dispatch(manual, self.api, self.store, ALLOWLIST),
                         {"ready": "false"})
        self.api.server_time.return_value = 71
        output = pipeline.run_dispatch(dict(manual, GITHUB_RUN_ID="21"), self.api, self.store, ALLOWLIST)
        self.assertEqual((output["ready"], output["key"], output["task_attempt"]), ("true", key, "2"))

    def test_confirmed_human_restart_only_resets_selected_terminal_task(self):
        body = {"sender": {"id": 55, "type": "User"}, "inputs": {
            "kind": "scans", "key": "a" * 64, "confirm": "true"}}
        self.assertEqual(pipeline.restart_outputs(body, 55), {"kind": "scans", "key": "a" * 64})
        for event, actor in ((dict(body, sender={"id": 55, "type": "Bot"}), 55),
                             (body, 56), (dict(body, inputs=dict(body["inputs"], confirm="false")), 55),
                             (dict(body, inputs=dict(body["inputs"], key="../other")), 55)):
            with self.assertRaises(ScanError):
                pipeline.restart_outputs(event, actor)
        output = pipeline.run_dispatch(self.env, self.api, self.store, ALLOWLIST)
        token = [output["kind"], output["key"], int(output["task_run"]),
                 int(output["task_attempt"]), output["claim_id"]]
        for attempt in range(3):
            now = (10, 71, 192)[attempt]
            if attempt:
                snap, token = self.store.claim(snap.commit, "scans", output["key"], now, 10,
                                               "retry-" + str(attempt), github_run_id=20 + attempt)
            snap = self.store.fail(self.store.read().commit, token, now + 1)
        self.assertEqual(snap.state["scans"][output["key"]]["status"], "failed")
        self.api.server_time.return_value = 200
        drain = dict(ENV, GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_RUN_ID="29",
                     RESTART_RESULT="success", RESTART_KIND="drain", RESTART_KEY="")
        self.assertEqual(pipeline.run_dispatch(drain, self.api, self.store, ALLOWLIST), {"ready": "false"})
        self.assertEqual(self.store.read().state["scans"][output["key"]]["status"], "failed")
        restart = dict(ENV, GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_RUN_ID="30",
                       RESTART_RESULT="success", RESTART_KIND="scans", RESTART_KEY=output["key"])
        original_restart = self.store.restart

        def accepted_then_timeout(*args):
            if operation.call_count == 1:
                concurrent = self.store.read()
                self.store.write(concurrent.commit, concurrent.state)
                raise git_store.StoreError("concurrent update")
            original_restart(*args)
            raise git_store.StoreError("unknown outcome")

        with mock.patch.object(self.store, "restart", side_effect=accepted_then_timeout) as operation:
            claimed = pipeline.run_dispatch(restart, self.api, self.store, ALLOWLIST)
        self.assertEqual(operation.call_count, 2)
        self.assertEqual((claimed["kind"], claimed["key"], claimed["task_run"]),
                         ("scans", output["key"], "2"))
        with self.assertRaises(ScanError):
            pipeline.run_dispatch(restart, self.api, self.store, ALLOWLIST)

    def test_index_completion_adds_independent_arm_task_with_same_run_fence(self):
        body = dict(REQUEST, **{"index-digest": "sha256:" + "b" * 64})
        event = dict(EVENT, issue=dict(EVENT["issue"], body=json.dumps(body)))
        output = pipeline.issue_outputs(event, 456, ALLOWLIST)
        env = dict(self.env, ISSUE_INDEX_DIGEST=output["index_digest"])
        first = pipeline.run_dispatch(env, self.api, self.store, ALLOWLIST)
        self.assertEqual(first["kind"], "scans")
        scheduled = dict(ENV, GITHUB_EVENT_NAME="schedule", GITHUB_RUN_ID="21")
        index = pipeline.run_dispatch(scheduled, self.api, self.store, ALLOWLIST)
        self.assertEqual(index["kind"], "indexes")
        index_env = dict(scheduled, TASK_KIND=index["kind"], TASK_KEY=index["key"],
                         TASK_RUN=index["task_run"], TASK_ATTEMPT=index["task_attempt"],
                         CLAIM_ID=index["claim_id"], IMAGE_REGISTRY=index["registry"],
                         IMAGE_REPOSITORY=index["repository"], IMAGE_MANIFEST_DIGEST=index["manifest_digest"],
                         IMAGE_PLATFORM=index["platform"], IMAGE_INDEX_DIGEST=index["index_digest"],
                         INDEX_RESULT="success", ARM64_DIGEST="sha256:" + "c" * 64)
        original = self.store.commit_index_unchecked

        def accepted_then_timeout(*args):
            original(*args)
            raise git_store.StoreError("unknown outcome")

        with mock.patch.object(pipeline, "_verify_job") as verified, \
                mock.patch.object(self.store, "commit_index_unchecked", side_effect=accepted_then_timeout) as commit:
            committed = pipeline.commit_index(self.store, self.api, index_env)
            with self.assertRaises(ScanError):
                pipeline.commit_index(self.store, self.api, index_env)
        self.assertEqual(commit.call_count, 1)
        self.assertEqual(verified.call_count, 2)
        index_task = committed.state["indexes"][index["key"]]
        self.assertEqual(index_task["status"], "succeeded")
        arm_key = index_task["resolution"]["scan"]
        self.assertEqual(committed.state["scans"][arm_key]["identity"]["platform"], "linux/arm64")
        self.assertEqual(committed.state["scans"][first["key"]]["status"], "running")

    def test_index_commit_retries_unknown_outcome_with_same_claim(self):
        body = dict(REQUEST, **{"index-digest": "sha256:" + "b" * 64})
        event = dict(EVENT, issue=dict(EVENT["issue"], body=json.dumps(body)))
        output = pipeline.issue_outputs(event, 456, ALLOWLIST)
        first = pipeline.run_dispatch(dict(self.env, ISSUE_INDEX_DIGEST=output["index_digest"]),
                                      self.api, self.store, ALLOWLIST)
        scheduled = dict(ENV, GITHUB_EVENT_NAME="schedule", GITHUB_RUN_ID="21")
        index = pipeline.run_dispatch(scheduled, self.api, self.store, ALLOWLIST)
        index_env = dict(scheduled, TASK_KIND=index["kind"], TASK_KEY=index["key"],
                         TASK_RUN=index["task_run"], TASK_ATTEMPT=index["task_attempt"],
                         CLAIM_ID=index["claim_id"], IMAGE_REGISTRY=index["registry"],
                         IMAGE_REPOSITORY=index["repository"], IMAGE_MANIFEST_DIGEST=index["manifest_digest"],
                         IMAGE_PLATFORM=index["platform"], IMAGE_INDEX_DIGEST=index["index_digest"],
                         INDEX_RESULT="success", ARM64_DIGEST="sha256:" + "c" * 64)
        original = self.store.commit_index_unchecked
        calls = 0

        def fail_once(*args):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise git_store.StoreError("unknown outcome")
            return original(*args)

        with mock.patch.object(pipeline, "_verify_job"), \
                mock.patch.object(self.store, "commit_index_unchecked", side_effect=fail_once):
            committed = pipeline.commit_index(self.store, self.api, index_env)
        self.assertEqual(calls, 2)
        self.assertEqual(committed.state["indexes"][index["key"]]["status"], "succeeded")
        self.assertEqual(committed.state["scans"][first["key"]]["status"], "running")


if __name__ == "__main__":
    unittest.main()
