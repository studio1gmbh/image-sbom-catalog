import json
import unittest
from unittest import mock

from scanner import dispatch, git_store, plan, state
from scanner.scan import ScanError
from test_git_store import FakeGitHub


ALLOW = {"docker_hub_namespaces": [], "docker_hub_repositories": ["library/redis"]}
REQUEST = {"registry": "docker.io", "repository": "library/redis",
           "manifest-digest": "sha256:" + "a" * 64, "platform": "linux/amd64",
           "index-digest": "sha256:" + "b" * 64}


class DispatchTests(unittest.TestCase):
    def setUp(self):
        self.server = FakeGitHub()
        self.store = git_store.GitStore(self.server)
        p = plan.plan_requests([json.dumps(REQUEST)], ALLOW)
        request = next(iter(p["requests"]))
        self.scan = next(iter(p["scans"]))
        self.index = next(iter(p["indexes"]))
        base = self.store.read(allow_missing=True)
        initial = state.add_plan(state.new_state(), p, 10, {"1": request})
        self.store.write(base.commit, initial, initialize=True)
        self.api = mock.Mock()
        self.api.server_time.return_value = 10

    def test_claim_is_persisted_before_return_and_run_replay_is_rejected(self):
        claim = dispatch.claim_next(self.store, self.api, 20, ALLOW)
        self.assertEqual(claim.token[0:2], ["scans", self.scan])
        self.assertEqual(self.store.read().commit, claim.snapshot.commit)
        self.assertEqual(claim.snapshot.state["scans"][self.scan]["run_binding"]["active"], 20)
        before = self.server.calls
        with self.assertRaisesRegex(ScanError, "already claimed"):
            dispatch.claim_next(self.store, self.api, 20, ALLOW)
        self.assertEqual(self.server.calls, before)
        second = dispatch.claim_next(self.store, self.api, 21, ALLOW)
        self.assertEqual(second.token[0:2], ["indexes", self.index])
        self.assertEqual(second.snapshot.state["indexes"][self.index]["run_binding"]["active"], 21)
        self.assertIsNone(dispatch.claim_next(self.store, self.api, 22, ALLOW))

    def test_older_index_is_not_starved_by_newly_arriving_scans(self):
        dispatch.claim_next(self.store, self.api, 20, ALLOW)
        newer = dict(REQUEST, **{"manifest-digest": "sha256:" + "c" * 64})
        del newer["index-digest"]
        added = plan.plan_requests([json.dumps(newer)], ALLOW)
        snapshot = self.store.read()
        updated = state.add_plan(snapshot.state, added, 11, {"2": next(iter(added["requests"]))})
        self.store.write(snapshot.commit, updated)
        self.api.server_time.return_value = 11
        claim = dispatch.claim_next(self.store, self.api, 21, ALLOW)
        self.assertEqual(claim.token[0:2], ["indexes", self.index])

    def test_expired_claim_is_recovered_before_retry_and_uses_new_run(self):
        first = dispatch.claim_next(self.store, self.api, 20, ALLOW, lease_seconds=20)
        self.api.server_time.return_value = 30
        index = dispatch.claim_next(self.store, self.api, 21, ALLOW)
        self.assertEqual(index.token[0], "indexes")
        self.assertEqual(index.snapshot.state["scans"][self.scan]["available_at"], 90)
        self.api.server_time.return_value = 90
        retry = dispatch.claim_next(self.store, self.api, 22, ALLOW)
        self.assertEqual(retry.token[0:2], ["scans", self.scan])
        self.assertEqual(retry.snapshot.state["scans"][self.scan]["run_binding"]["used"], [20, 22])
        with self.assertRaises(git_store.StoreError):
            self.store.commit_scan_unchecked(retry.snapshot.commit, first.token, 91, b"stale", ALLOW)

    def test_unknown_claim_outcome_reconciles_exact_fence_without_second_write(self):
        self.server.fail = "timeout"
        before = self.server.calls
        claim = dispatch.claim_next(self.store, self.api, 20, ALLOW)
        self.assertEqual(self.server.calls, before + 1)
        self.assertEqual(claim.snapshot.state["scans"][self.scan]["claim_id"], claim.token[4])
        self.assertEqual(self.store.read().commit, claim.snapshot.commit)
        self.server.fail = "reject"
        before = self.server.calls
        with self.assertRaisesRegex(git_store.StoreError, "not confirmed"):
            dispatch.claim_next(self.store, self.api, 21, ALLOW)
        self.assertEqual(self.server.calls, before + 11)

    def test_claim_retries_a_ten_way_cas_race(self):
        real_claim = self.store.claim
        calls = []

        def race(commit, *args, **kwargs):
            calls.append(True)
            if len(calls) < 10:
                snapshot = self.store.read()
                self.store.write(snapshot.commit, snapshot.state)
            return real_claim(commit, *args, **kwargs)

        with mock.patch.object(self.store, "claim", side_effect=race):
            claim = dispatch.claim_next(self.store, self.api, 20, ALLOW)
        self.assertEqual(len(calls), 10)
        self.assertEqual(claim.snapshot.state["scans"][self.scan]["run_binding"]["active"], 20)

    def test_claim_tracks_fences_across_stale_unknown_readbacks(self):
        base = self.store.read()
        real_claim, real_read = self.store.claim, self.store.read
        calls = []
        stale = [False]

        def unknown(commit, *args, **kwargs):
            calls.append(True)
            if len(calls) == 1:
                raise git_store.StoreError("unknown before persistence")
            result = real_claim(commit, *args, **kwargs)
            if len(calls) == 2:
                raise git_store.StoreError("unknown after persistence")
            return result

        def stale_read(*args, **kwargs):
            if len(calls) == 2 and not stale[0]:
                stale[0] = True
                return base
            return real_read(*args, **kwargs)

        with mock.patch.object(self.store, "claim", side_effect=unknown), \
                mock.patch.object(self.store, "read", side_effect=stale_read):
            claim = dispatch.claim_next(self.store, self.api, 20, ALLOW)
        self.assertEqual(claim.snapshot.state["scans"][self.scan]["run_binding"]["active"], 20)
        self.assertEqual(claim.token[4], claim.snapshot.state["scans"][self.scan]["claim_id"])
        self.assertEqual(self.server.calls, 3)

    def test_conflict_reloads_and_claims_only_one_task(self):
        real_claim = self.store.claim
        calls = []
        def race(commit, *args, **kwargs):
            if not calls:
                calls.append(True)
                self.store.write(commit, self.store.read().state)
            return real_claim(commit, *args, **kwargs)
        with mock.patch.object(self.store, "claim", side_effect=race):
            claim = dispatch.claim_next(self.store, self.api, 20, ALLOW)
        self.assertEqual(claim.token[0], "scans")
        self.assertEqual(claim.snapshot.state["indexes"][self.index]["status"], "pending")

    def test_unknown_push_replans_only_after_other_commit_changes_head(self):
        real_claim = self.store.claim
        calls = []
        def race(commit, *args, **kwargs):
            if not calls:
                calls.append(True)
                self.store.write(commit, self.store.read().state)
                raise git_store.StoreError("unknown push outcome")
            return real_claim(commit, *args, **kwargs)
        with mock.patch.object(self.store, "claim", side_effect=race):
            claim = dispatch.claim_next(self.store, self.api, 20, ALLOW)
        self.assertEqual(claim.snapshot.state["scans"][self.scan]["run_binding"]["active"], 20)

    def test_allowlist_and_clock_failure_prevent_claim(self):
        with self.assertRaises(ScanError):
            dispatch.claim_next(self.store, self.api, 20,
                                {"docker_hub_namespaces": [], "docker_hub_repositories": []})
        before = self.server.calls
        self.api.server_time.side_effect = OSError("clock unavailable")
        with self.assertRaises(OSError):
            dispatch.claim_next(self.store, self.api, 20, ALLOW)
        self.assertEqual(self.server.calls, before)


if __name__ == "__main__":
    unittest.main()
