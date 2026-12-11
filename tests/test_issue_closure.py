import copy
import json
import unittest
from unittest import mock

from scanner import consumer, git_store, issue_closure, plan, state
from scanner.scan import ScanError
from test_git_store import ALLOW, IDENTITY, FakeGitHub


class API:
    def __init__(self, request):
        self.issues = {str(n): {"number": n, "state": "open", "user": {"id": 123, "type": "Bot"},
                                "body": json.dumps(request)} for n in (1, 2)}
        self.comments = {"1": [], "2": []}
        self.posts = 0
        self.lose_post = False
        self.fail_post = False

    def json(self, path):
        if path.startswith("/issues?"):
            return [{"number": int(ref)} for ref, issue in self.issues.items() if issue["state"] == "open"]
        if "/comments?" in path:
            return copy.deepcopy(self.comments[path.split("/")[2]])
        return copy.deepcopy(self.issues[path.split("/")[2]])

    def mutate(self, path, method, value):
        ref = path.split("/")[2]
        if method == "POST":
            self.posts += 1
            if self.fail_post:
                raise OSError("unknown")
            self.comments[ref].append({"body": value["body"], "user": {"id": issue_closure.BOT_ID, "type": "Bot"}})
            if self.lose_post:
                raise OSError("unknown")
            return {}
        self.issues[ref]["state"] = "closed"
        return {"state": "closed"}


class IssueClosureTests(unittest.TestCase):
    def setUp(self):
        self.server = FakeGitHub()
        self.store = git_store.GitStore(self.server)
        self.request = dict(IDENTITY)
        work = plan.plan_requests([json.dumps(self.request)], ALLOW)
        self.request_id = next(iter(work["requests"]))
        self.scan = next(iter(work["scans"]))
        initial = state.add_plan(state.new_state(), work, 10, {"1": self.request_id, "2": self.request_id})
        base = self.store.read(allow_missing=True)
        self.snapshot = self.store.write(base.commit, initial, initialize=True)
        self.api = API(self.request)
        self.env = {"SCANNER_REQUESTER_BOT_ID": "123", "GITHUB_RUN_ID": "20"}

    def succeed(self):
        claimed, token = self.store.claim(self.snapshot.commit, "scans", self.scan, 10, 100, "claim")
        self.snapshot = self.store.commit_scan_unchecked(claimed.commit, token, 11, b"sbom", ALLOW)

    def test_only_successful_persisted_requests_are_reserved_and_deduplicated(self):
        self.assertEqual(issue_closure.reserve(self.store, 20, ALLOW), "")
        self.succeed()
        source = self.snapshot.commit
        self.assertEqual(issue_closure.reserve(self.store, 20, ALLOW), "1")
        current = self.store.read()
        self.assertEqual(self.store.read_closure_intents(current.commit, current.state)["1"],
                         {"commit": source, "run": 20})
        issue_closure.reconcile(self.store, self.api, self.env, ALLOW, "1")
        self.assertEqual(self.api.issues["1"]["state"], "closed")
        self.assertEqual(self.api.issues["2"]["state"], "open")
        self.assertIn("/blob/" + source + "/sboms/", self.api.comments["1"][0]["body"])
        self.assertEqual(issue_closure.reserve(self.store, 21, ALLOW), "2")
        issue_closure.reconcile(self.store, self.api, dict(self.env, GITHUB_RUN_ID="21"), ALLOW, "2")
        self.assertEqual(self.api.issues["2"]["state"], "closed")
        self.assertEqual(self.api.posts, 2)

    def test_lost_post_is_reconciled_without_reposting(self):
        self.succeed()
        issue_closure.reserve(self.store, 20, ALLOW)
        self.api.lose_post = True
        with self.assertRaises(ScanError):
            issue_closure.reconcile(self.store, self.api, self.env, ALLOW, "1")
        self.assertEqual(self.api.issues["1"]["state"], "open")
        issue_closure.reconcile(self.store, self.api, dict(self.env, GITHUB_RUN_ID="21"), ALLOW, "")
        self.assertEqual(self.api.posts, 1)
        self.assertEqual(self.api.issues["1"]["state"], "closed")

    def test_missing_comment_never_reposted_after_reservation_run(self):
        self.succeed()
        issue_closure.reserve(self.store, 20, ALLOW)
        with self.assertRaises(ScanError):
            issue_closure.reconcile(self.store, self.api, dict(self.env, GITHUB_RUN_ID="21"), ALLOW, "")
        self.assertEqual(self.api.posts, 0)
        self.assertEqual(self.api.issues["1"]["state"], "open")

    def test_direct_output_requires_matching_durable_run(self):
        self.succeed()
        issue_closure.reserve(self.store, 20, ALLOW)
        with self.assertRaises(ScanError):
            issue_closure.reconcile(self.store, self.api, dict(self.env, GITHUB_RUN_ID="21"), ALLOW, "1")
        with self.assertRaises(ScanError):
            issue_closure.reconcile(self.store, self.api, self.env, ALLOW, "2")
        self.assertEqual(self.api.posts, 0)

    def test_unknown_post_without_visible_comment_is_not_retried(self):
        self.succeed()
        issue_closure.reserve(self.store, 20, ALLOW)
        self.api.fail_post = True
        with self.assertRaises(ScanError):
            issue_closure.reconcile(self.store, self.api, self.env, ALLOW, "1")
        self.api.fail_post = False
        with self.assertRaises(ScanError):
            issue_closure.reconcile(self.store, self.api, dict(self.env, GITHUB_RUN_ID="21"), ALLOW, "")
        self.assertEqual(self.api.posts, 1)
        self.assertEqual(self.api.issues["1"]["state"], "open")

    def test_failed_closing_is_retried_without_reposting_comment(self):
        self.succeed()
        issue_closure.reserve(self.store, 20, ALLOW)
        real_mutate = self.api.mutate

        def fail_close(path, method, value):
            if method == "PATCH":
                raise OSError("unknown")
            return real_mutate(path, method, value)

        with mock.patch.object(self.api, "mutate", side_effect=fail_close):
            with self.assertRaises(ScanError):
                issue_closure.reconcile(self.store, self.api, self.env, ALLOW, "1")
        issue_closure.reconcile(self.store, self.api, dict(self.env, GITHUB_RUN_ID="21"), ALLOW, "")
        self.assertEqual(self.api.posts, 1)
        self.assertEqual(self.api.issues["1"]["state"], "closed")

    def test_changed_issue_wrong_bot_or_pull_request_never_closed(self):
        self.succeed()
        issue_closure.reserve(self.store, 20, ALLOW)
        original = copy.deepcopy(self.api.issues["1"])
        for change in ({"body": "{}"}, {"user": {"id": 999, "type": "Bot"}}, {"pull_request": {}}):
            self.api.issues["1"] = dict(original, **change)
            with self.subTest(change=change), self.assertRaises(ScanError):
                issue_closure.reconcile(self.store, self.api, self.env, ALLOW, "1")
        self.assertEqual(self.api.posts, 0)

    def test_uncertain_cas_grants_post_only_after_durable_readback(self):
        self.succeed()
        self.server.fail = "timeout"
        self.assertEqual(issue_closure.reserve(self.store, 20, ALLOW), "1")
        self.server.fail = None
        snapshot = self.store.read()
        intents = self.store.read_closure_intents(snapshot.commit, snapshot.state)
        self.assertEqual(intents["1"], {"commit": self.snapshot.commit, "run": 20})
        del intents["1"]
        with self.assertRaises(git_store.StoreError):
            self.store.write(snapshot.commit, snapshot.state, closure_intents=intents)
        with self.assertRaises(ScanError):
            issue_closure.reconcile(self.store, self.api, dict(self.env, GITHUB_RUN_ID="21"), ALLOW, "")
        self.assertEqual(self.api.posts, 0)

    def test_unknown_reservation_without_mutation_retries_after_readback(self):
        self.succeed()
        original_write = self.store.write
        calls = 0

        def fail_once(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise git_store.StoreError("unknown outcome")
            return original_write(*args, **kwargs)

        with mock.patch.object(self.store, "write", side_effect=fail_once):
            self.assertEqual(issue_closure.reserve(self.store, 20, ALLOW), "1")
        self.assertEqual(calls, 2)
        snapshot = self.store.read()
        self.assertEqual(self.store.read_closure_intents(snapshot.commit, snapshot.state)["1"],
                         {"commit": self.snapshot.commit, "run": 20})
        self.assertEqual(self.api.posts, 0)

    def test_competing_head_update_never_grants_post(self):
        self.succeed()
        original = issue_closure.verified_result

        def race(*args):
            result = original(*args)
            self.server.seed("other", b"concurrent")
            return result

        with mock.patch.object(issue_closure, "verified_result", side_effect=race):
            with self.assertRaises(git_store.StoreError):
                issue_closure.reserve(self.store, 20, ALLOW)
        current = self.store.read()
        self.assertEqual(self.store.read_closure_intents(current.commit, current.state), {})
        self.assertEqual(self.api.posts, 0)

    def test_existing_state_writers_preserve_ledger_and_stale_cas_fails(self):
        self.succeed()
        old = self.store.read()
        self.assertEqual(issue_closure.reserve(self.store, 20, ALLOW), "1")
        with self.assertRaises(git_store.StoreError):
            self.store.write(old.commit, old.state)
        current = self.store.read()
        intents = self.store.read_closure_intents(current.commit, current.state)
        written = self.store.write(current.commit, current.state)
        state.validate_state(written.state)
        self.assertEqual(self.store.read_closure_intents(written.commit, written.state), intents)

    def test_malformed_ledger_fails_closed(self):
        self.succeed()
        for invalid in (b'{"version":1,"issues":{"1":{"run":20,"commit":"bad"}}}',
                        b'{"version":1,"issues":{},"issues":{}}',
                        b'{"version":2,"issues":{}}'):
            with self.subTest(invalid=invalid):
                self.server.seed(git_store.CLOSURE_PATH, invalid)
                snapshot = self.store.read()
                with self.assertRaises(git_store.StoreError):
                    self.store.read_closure_intents(snapshot.commit, snapshot.state)

    def test_missing_or_corrupt_sbom_fails_before_reservation(self):
        self.succeed()
        path = issue_closure.catalog.sbom_path(*[IDENTITY[k] for k in
            ("registry", "repository", "manifest-digest", "platform")], ALLOW)
        self.server.seed(path, b"corrupt")
        with self.assertRaises(git_store.StoreError):
            issue_closure.reserve(self.store, 20, ALLOW)
        current = self.store.read()
        self.assertEqual(self.store.read_closure_intents(current.commit, current.state), {})

    def test_invalid_marker_fails_before_reservation(self):
        self.succeed()
        self.server.seed(consumer.FORMAT_PATH, b"invalid")
        with self.assertRaises(git_store.StoreError):
            issue_closure.reserve(self.store, 20, ALLOW)

    def test_invalid_record_fails_before_reservation(self):
        self.succeed()
        self.server.seed(consumer.paths(IDENTITY)[0], b"invalid")
        with self.assertRaises(git_store.StoreError):
            issue_closure.reserve(self.store, 20, ALLOW)

    def test_comment_pagination_and_author_check(self):
        api = mock.Mock()
        false = {"body": "result", "user": {"id": 1, "type": "Bot"}}
        true = {"body": "result", "user": {"id": issue_closure.BOT_ID, "type": "Bot"}}
        api.json.side_effect = [[false] * 10, [true]]
        self.assertTrue(issue_closure.matching_comment(api, "1", "result"))
        self.assertEqual(api.json.call_count, 2)
        api.json.side_effect = [[false]]
        self.assertFalse(issue_closure.matching_comment(api, "1", "result"))
        api.json.side_effect = [[{"body": "result"}]]
        with self.assertRaises(ScanError):
            issue_closure.matching_comment(api, "1", "result")
        api.json.side_effect = None
        api.json.return_value = [false] * 10
        with self.assertRaises(ScanError):
            issue_closure.matching_comment(api, "1", "result")

    def test_index_and_selected_arm_must_both_finish(self):
        request = dict(IDENTITY, **{"index-digest": "sha256:" + "b" * 64})
        work = plan.plan_requests([json.dumps(request)], ALLOW)
        request_id = next(iter(work["requests"]))
        scan = next(iter(work["scans"]))
        index = next(iter(work["indexes"]))
        store = git_store.GitStore(FakeGitHub())
        initial = state.add_plan(state.new_state(), work, 10, {"1": request_id})
        snapshot = store.write(store.read(allow_missing=True).commit, initial, initialize=True)
        claimed, token = store.claim(snapshot.commit, "scans", scan, 10, 100, "primary")
        snapshot = store.commit_scan_unchecked(claimed.commit, token, 11, b"primary", ALLOW)
        self.assertEqual(issue_closure.reserve(store, 20, ALLOW), "")
        claimed, token = store.claim(snapshot.commit, "indexes", index, 11, 100, "index")
        resolved = store.commit_index_unchecked(claimed.commit, token, 12, "sha256:" + "c" * 64)
        self.assertEqual(issue_closure.reserve(store, 20, ALLOW), "")
        arm = resolved.state["indexes"][index]["resolution"]["scan"]
        claimed, token = store.claim(resolved.commit, "scans", arm, 12, 100, "arm")
        snapshot = store.commit_scan_unchecked(claimed.commit, token, 13, b"arm", ALLOW)
        body = issue_closure.verified_result(store, snapshot, "1", ALLOW)
        self.assertIn("linux/amd64", body)
        self.assertIn("linux/arm64", body)
        self.assertEqual(issue_closure.reserve(store, 20, ALLOW), "1")

    def test_no_compatible_arm_is_a_successful_index_result(self):
        request = dict(IDENTITY, **{"index-digest": "sha256:" + "b" * 64})
        work = plan.plan_requests([json.dumps(request)], ALLOW)
        request_id = next(iter(work["requests"]))
        scan = next(iter(work["scans"]))
        index = next(iter(work["indexes"]))
        store = git_store.GitStore(FakeGitHub())
        initial = state.add_plan(state.new_state(), work, 10, {"1": request_id})
        snapshot = store.write(store.read(allow_missing=True).commit, initial, initialize=True)
        claimed, token = store.claim(snapshot.commit, "scans", scan, 10, 100, "primary")
        snapshot = store.commit_scan_unchecked(claimed.commit, token, 11, b"primary", ALLOW)
        claimed, token = store.claim(snapshot.commit, "indexes", index, 11, 100, "index")
        snapshot = store.commit_index_unchecked(claimed.commit, token, 12, None)
        self.assertIn("No compatible ARM64", issue_closure.verified_result(store, snapshot, "1", ALLOW))
        self.assertEqual(issue_closure.reserve(store, 20, ALLOW), "1")

    def test_primary_arm_index_does_not_create_second_scan(self):
        request = dict(IDENTITY, platform="linux/arm64", **{"index-digest": "sha256:" + "b" * 64})
        work = plan.plan_requests([json.dumps(request)], ALLOW)
        request_id = next(iter(work["requests"]))
        scan = next(iter(work["scans"]))
        index = next(iter(work["indexes"]))
        store = git_store.GitStore(FakeGitHub())
        initial = state.add_plan(state.new_state(), work, 10, {"1": request_id})
        snapshot = store.write(store.read(allow_missing=True).commit, initial, initialize=True)
        claimed, token = store.claim(snapshot.commit, "scans", scan, 10, 100, "primary")
        snapshot = store.commit_scan_unchecked(claimed.commit, token, 11, b"primary", ALLOW)
        claimed, token = store.claim(snapshot.commit, "indexes", index, 11, 100, "index")
        snapshot = store.commit_index_unchecked(claimed.commit, token, 12, None)
        body = issue_closure.verified_result(store, snapshot, "1", ALLOW)
        self.assertIn("primary manifest already targets ARM64", body)
        self.assertEqual(body.count("/blob/"), 1)


if __name__ == "__main__":
    unittest.main()
