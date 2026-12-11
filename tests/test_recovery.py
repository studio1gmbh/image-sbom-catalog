import copy
import json
import unittest
from unittest import mock

from scanner import git_store
from scanner.plan import plan_requests
from scanner.recovery import (MissingOpeningSnapshot, recover_expired_claims, recover_with_github_clock,
                              validate_recovery_issue)
from scanner.scan import ScanError
from scanner.state import add_plan, new_state
from test_git_store import FakeGitHub


ALLOWLIST = {"docker_hub_namespaces": [], "docker_hub_repositories": ["library/redis"]}
REQUEST = {"registry": "docker.io", "repository": "library/redis",
           "manifest-digest": "sha256:" + "a" * 64, "platform": "linux/amd64"}
ISSUE = {"number": 123, "user": {"id": 456, "type": "Bot"}, "body": json.dumps(REQUEST)}


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        plan = plan_requests([json.dumps(REQUEST)], ALLOWLIST)
        request_id = next(iter(plan["requests"]))
        self.state = add_plan(new_state(), plan, 100, {"123": request_id})

    def test_existing_snapshot_must_match_the_current_validated_issue(self):
        self.assertEqual(validate_recovery_issue(ISSUE, 123, 456, self.state, ALLOWLIST), REQUEST)
        issue = dict(ISSUE, body=json.dumps(REQUEST, indent=2, sort_keys=True))
        self.assertEqual(validate_recovery_issue(issue, 123, 456, self.state, ALLOWLIST), REQUEST)
        for body in (json.dumps(dict(REQUEST, platform="linux/arm64")),
                     json.dumps(dict(REQUEST, customer="private")),
                     '{"registry":"docker.io","registry":"docker.io"}'):
            with self.subTest(body=body), self.assertRaises(ScanError):
                validate_recovery_issue(dict(ISSUE, body=body), 123, 456, self.state, ALLOWLIST)

    def test_refuses_missing_snapshot_or_untrusted_author(self):
        for issue, number, bot_id in (
            (ISSUE, 124, 456),
            (dict(ISSUE, number=True), 123, 456),
            (dict(ISSUE, user={"id": 456, "type": "User"}), 123, 456),
            (dict(ISSUE, user={"id": 457, "type": "Bot"}), 123, 456),
            (dict(ISSUE, pull_request={}), 123, 456),
            (ISSUE, True, 456),
            (ISSUE, 123, True),
            ({}, 123, 456),
        ):
            with self.subTest(issue=issue, number=number, bot_id=bot_id), self.assertRaises(ScanError):
                validate_recovery_issue(issue, number, bot_id, self.state, ALLOWLIST)
        invalid_state = copy.deepcopy(self.state)
        invalid_state["issues"] = {}
        with self.assertRaises(ScanError):
            validate_recovery_issue(ISSUE, 123, 456, invalid_state, ALLOWLIST)

    def test_allowlist_changes_are_applied_before_recovery(self):
        with self.assertRaises(ScanError):
            validate_recovery_issue(ISSUE, 123, 456, self.state,
                                    {"docker_hub_namespaces": [], "docker_hub_repositories": []})

    def test_missing_snapshot_is_distinct_and_never_uses_current_body(self):
        issue = dict(ISSUE, body="edited or confidential text")
        with self.assertRaises(MissingOpeningSnapshot):
            validate_recovery_issue(issue, 123, 456, new_state(), ALLOWLIST)
        with self.assertRaises(MissingOpeningSnapshot):
            validate_recovery_issue({key: value for key, value in issue.items() if key != "body"},
                                    123, 456, new_state(), ALLOWLIST)
        for invalid_issue, invalid_state in (
            (dict(issue, user={"id": 457, "type": "Bot"}), new_state()),
            (issue, {}),
            (issue, self.state),
        ):
            try:
                validate_recovery_issue(invalid_issue, 123, 456, invalid_state, ALLOWLIST)
            except ScanError as exc:
                self.assertNotIsInstance(exc, MissingOpeningSnapshot)
            else:
                self.fail("Invalid or changed issue unexpectedly accepted")


class PersistentRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.server = FakeGitHub()
        self.store = git_store.GitStore(self.server)
        planned = plan_requests([json.dumps(REQUEST)], ALLOWLIST)
        self.key = next(iter(planned["scans"]))
        request = next(iter(planned["requests"]))
        initial = add_plan(new_state(), planned, 10, {"123": request})
        base = self.store.read(allow_missing=True)
        initial = self.store.write(base.commit, initial, initialize=True)
        self.claimed, self.token = self.store.claim(initial.commit, "scans", self.key, 10, 20,
                                                    "first", github_run_id=20)

    def test_only_expired_claims_are_revoked_and_delayed_retry_is_persisted(self):
        calls = self.server.calls
        report = recover_expired_claims(self.store, 29)
        self.assertEqual((report.recovered, report.superseded), (0, 0))
        self.assertEqual(self.server.calls, calls)
        report = recover_expired_claims(self.store, 30)
        task = report.snapshot.state["scans"][self.key]
        self.assertEqual((report.recovered, report.superseded), (1, 0))
        self.assertEqual((task["status"], task["available_at"]), ("pending", 90))
        self.assertEqual(task["run_binding"], {"active": None, "used": [20]})
        self.assertEqual(recover_expired_claims(self.store, 100).recovered, 0)
        with self.assertRaises(git_store.StoreError):
            self.store.claim(report.snapshot.commit, "scans", self.key, 90, 20, "replay",
                             github_run_id=20)
        retry, token = self.store.claim(report.snapshot.commit, "scans", self.key, 90, 20, "second",
                                        github_run_id=21)
        report = recover_expired_claims(self.store, 110)
        task = report.snapshot.state["scans"][self.key]
        self.assertEqual((task["status"], task["available_at"]), ("pending", 230))
        with self.assertRaises(git_store.StoreError):
            self.store.commit_scan_unchecked(report.snapshot.commit, token, 111, b"stale", ALLOWLIST)

    def test_conflict_never_recovers_a_newer_even_if_now_expired_claim(self):
        real_recover = self.store.recover
        def race(commit, kind, key, now):
            recovered = real_recover(commit, kind, key, 30)
            self.store.claim(recovered.commit, kind, key, 90, 5, "new", github_run_id=21)
            raise git_store.Conflict("lost race")
        with mock.patch.object(self.store, "recover", side_effect=race) as operation:
            report = recover_expired_claims(self.store, 100)
        self.assertEqual((report.recovered, report.superseded), (0, 1))
        self.assertEqual(operation.call_count, 1)
        self.assertEqual(report.snapshot.state["scans"][self.key]["claim_id"], "new")

    def test_unknown_outcome_requires_reconciliation_no_blind_mutation(self):
        self.server.fail = "timeout"
        report = recover_expired_claims(self.store, 30)
        self.assertEqual((report.recovered, report.superseded), (0, 1))
        self.assertEqual(report.snapshot.state["scans"][self.key]["status"], "pending")
        self.server.fail = None
        retry, _ = self.store.claim(report.snapshot.commit, "scans", self.key, 90, 20, "second",
                                    github_run_id=21)
        self.server.fail = "reject"
        before = self.server.calls
        with self.assertRaises(git_store.StoreError):
            recover_expired_claims(self.store, 110)
        self.assertEqual(self.server.calls, before + git_store.MAX_CAS_RETRIES + 1)
        self.assertEqual(self.store.read().commit, retry.commit)

    def test_unknown_outcome_without_mutation_retries_only_the_original_fence(self):
        original = self.store.recover
        calls = 0

        def fail_once(*args):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise git_store.StoreError("unknown outcome")
            return original(*args)

        with mock.patch.object(self.store, "recover", side_effect=fail_once):
            report = recover_expired_claims(self.store, 30)
        self.assertEqual(calls, 2)
        self.assertEqual((report.recovered, report.superseded), (1, 0))
        self.assertEqual(report.snapshot.state["scans"][self.key]["status"], "pending")

    def test_claim_conflicts_bounded_and_invalid_time_rejected(self):
        with mock.patch.object(self.store, "recover", side_effect=git_store.Conflict("race")) as operation:
            with self.assertRaises(git_store.Conflict):
                recover_expired_claims(self.store, 30, max_conflicts=2)
            self.assertEqual(operation.call_count, 3)
        for value in (True, -1, "30"):
            with self.assertRaises(ScanError):
                recover_expired_claims(self.store, value)

    def test_api_clock_failure_does_not_read_or_mutate_store(self):
        api = mock.Mock()
        api.server_time.side_effect = OSError("GitHub clock unavailable")
        with mock.patch.object(self.store, "read") as read:
            with self.assertRaises(OSError):
                recover_with_github_clock(self.store, api)
            read.assert_not_called()
        api.server_time.side_effect = None
        api.server_time.return_value = 30
        self.assertEqual(recover_with_github_clock(self.store, api).recovered, 1)


if __name__ == "__main__":
    unittest.main()
