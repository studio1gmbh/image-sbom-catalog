import copy
import json
import unittest

from scanner.plan import plan_requests
from scanner import state


ALLOWLIST = {"docker_hub_namespaces": [], "docker_hub_repositories": ["library/redis"]}
REQUEST = {"registry": "docker.io", "repository": "library/redis",
           "manifest-digest": "sha256:" + "a" * 64, "platform": "linux/amd64"}
INDEX1 = dict(REQUEST, **{"index-digest": "sha256:" + "b" * 64})
INDEX2 = dict(REQUEST, **{"index-digest": "sha256:" + "c" * 64})


def plan(*requests):
    return plan_requests([json.dumps(request) for request in requests], ALLOWLIST)


def add(current, planned, now):
    refs = {str(int(key[:12], 16) + 1): key for key in planned["requests"]}
    return state.add_plan(current, planned, now, refs)


class StateTests(unittest.TestCase):
    def setUp(self):
        self.plan = plan(REQUEST, INDEX1, INDEX2)
        self.initial = add(state.new_state(), self.plan, 10)
        self.scan = next(iter(self.plan["scans"]))
        self.indexes = sorted(self.plan["indexes"])
        self.requests = {entry["request"].get("index-digest"): key
                         for key, entry in self.plan["requests"].items()}

    def test_merge_deduplicates_and_preserves_task_progress(self):
        first = add(state.new_state(), plan(INDEX1), 10)
        claimed, token = state.claim(first, "scans", self.scan, 10, 50, "claim-a")
        merged = add(claimed, plan(INDEX2, REQUEST, INDEX1), 11)
        self.assertEqual(len(merged["scans"]), 1)
        self.assertEqual(len(merged["indexes"]), 2)
        self.assertEqual(merged["scans"][self.scan], claimed["scans"][self.scan])
        self.assertEqual(state.request_status(merged, self.requests[None]), "running")
        self.assertEqual(first["scans"][self.scan]["status"], "pending")
        self.assertEqual(json.loads(json.dumps(merged)), merged)
        state.validate_state(merged)
        self.assertEqual(token[2:4], [1, 1])

    def test_separate_index_status_and_verified_publication(self):
        scan, token = state.claim(self.initial, "scans", self.scan, 10, 100, "scan")
        with self.assertRaises(state.StateError):
            state.succeed(scan, token, 11, publication_verified=False)
        with self.assertRaises(state.StateError):
            state.succeed(scan, token, 11, publication_verified=1)
        scan = state.succeed(scan, token, 11, publication_verified=True)
        self.assertEqual(state.request_status(scan, self.requests[None]), "succeeded")
        for index_digest in (INDEX1["index-digest"], INDEX2["index-digest"]):
            self.assertEqual(state.request_status(scan, self.requests[index_digest]), "pending")
        request_id = self.requests[INDEX1["index-digest"]]
        index_id = scan["requests"][request_id]["index"]
        scan, token = state.claim(scan, "indexes", index_id, 11, 100, "index")
        self.assertEqual(state.request_status(scan, request_id), "running")
        scan = state.resolve_index(scan, token, 12, None, publication_verified=True)
        self.assertEqual(state.request_status(scan, request_id), "succeeded")
        self.assertEqual(state.request_status(scan, self.requests[INDEX2["index-digest"]]), "pending")

    def test_index_run_binding_prevents_replay_after_failure_and_recovery(self):
        key = self.indexes[0]
        current, first = state.claim(self.initial, "indexes", key, 10, 10, "first", github_run_id=20)
        current = state.recover(current, "indexes", key, 20)
        with self.assertRaises(state.StateError):
            state.claim(current, "indexes", key, 80, 10, "replay", github_run_id=20)
        with self.assertRaises(state.StateError):
            state.claim(current, "indexes", key, 80, 10, "unbound")
        current, second = state.claim(current, "indexes", key, 80, 10, "second", github_run_id=21)
        with self.assertRaises(state.StateError):
            state.resolve_index_with_cas_fence(current, first, 81, None)
        current = state.resolve_index_with_cas_fence(current, second, 81, None)
        state.validate_state(current)
        self.assertEqual(current["indexes"][key]["run_binding"], {"active": None, "used": [20, 21]})

    def test_retry_terminal_restart_and_fencing(self):
        current = self.initial
        tokens = []
        for now, expected in ((10, 71), (71, 192), (192, None)):
            current, token = state.claim(current, "scans", self.scan, now, 10, str(now))
            tokens.append(token)
            current = state.fail(current, token, now + 1)
            task = current["scans"][self.scan]
            self.assertEqual(task["available_at"], expected)
            if expected:
                self.assertNotIn(("scans", self.scan), state.eligible(current, expected - 1))
                with self.assertRaises(state.StateError):
                    state.claim(current, "scans", self.scan, expected - 1, 10, "early")
        self.assertEqual(task["status"], "failed")
        self.assertEqual(state.request_status(current, self.requests[None]), "failed")
        with self.assertRaises(state.StateError):
            state.claim(current, "scans", self.scan, 1000, 10, "late")
        current = state.restart(current, "scans", self.scan, 200)
        current, fresh = state.claim(current, "scans", self.scan, 200, 10, "new-run")
        self.assertEqual(fresh[2:4], [2, 1])
        for old in tokens:
            with self.assertRaises(state.StateError):
                state.succeed(current, old, 201, publication_verified=True)
        current = state.succeed(current, fresh, 201, publication_verified=True)
        with self.assertRaises(state.StateError):
            state.restart(current, "scans", self.scan, 202)

    def test_expired_claim_recovery_and_fencing(self):
        current, old = state.claim(self.initial, "scans", self.scan, 10, 5, "old")
        with self.assertRaises(state.StateError):
            state.recover(current, "scans", self.scan, 14)
        with self.assertRaises(state.StateError):
            state.succeed(current, old, 15, publication_verified=True)
        self.assertIn(("scans", self.scan), state.eligible(current, 15))
        current = state.recover(current, "scans", self.scan, 20)
        self.assertEqual(current["scans"][self.scan]["available_at"], 80)
        current, new = state.claim(current, "scans", self.scan, 80, 5, "new")
        with self.assertRaises(state.StateError):
            state.fail(current, old, 81)
        current = state.recover(current, "scans", self.scan, 85)
        current, _ = state.claim(current, "scans", self.scan, 205, 5, "third")
        current = state.recover(current, "scans", self.scan, 210)
        self.assertEqual(current["scans"][self.scan]["status"], "failed")
        with self.assertRaises(state.StateError):
            state.fail(current, new, 210)

    def test_rejects_malformed_and_inconsistent_state(self):
        variants = []
        def altered(change):
            value = copy.deepcopy(self.initial)
            change(value)
            variants.append(value)
        altered(lambda s: s.update(version=True))
        altered(lambda s: s.update(extra=1))
        altered(lambda s: s["scans"][self.scan].update(attempt=True))
        altered(lambda s: s["scans"][self.scan].update(available_at=11))
        altered(lambda s: s["scans"][self.scan].update(status="failed"))
        altered(lambda s: s["scans"][self.scan].update(lease_until=30))
        altered(lambda s: s["scans"][self.scan].update(run_binding=None))
        altered(lambda s: s["scans"][self.scan].update(run_binding={"active": 5, "used": [5]}))
        altered(lambda s: s["scans"][self.scan].update(run_binding={"active": None, "used": [5, 5]}))
        altered(lambda s: s["scans"][self.scan].update(publication={}))
        altered(lambda s: s["scans"][self.scan]["identity"].update(platform="linux/arm64"))
        altered(lambda s: s["requests"][self.requests[None]].update(scan="missing"))
        altered(lambda s: s["indexes"].pop(self.indexes[0]))
        for value in variants:
            with self.subTest(value=value), self.assertRaises(state.StateError):
                state.validate_state(value)

    def test_rejects_invalid_transitions_and_plan(self):
        for now in (-1, True, 1.5):
            with self.subTest(now=now), self.assertRaises(state.StateError):
                state.eligible(self.initial, now)
        with self.assertRaises(state.StateError):
            state.claim(self.initial, "scans", self.scan, 9, 1, "x")
        with self.assertRaises(state.StateError):
            state.claim(self.initial, "scans", self.scan, 10, True, "x")
        with self.assertRaises(state.StateError):
            state.claim(self.initial, [], self.scan, 10, 1, "x")
        with self.assertRaises(state.StateError):
            state.fail(self.initial, ["scans", self.scan, True, 1, "x"], 10)
        bad_plan = copy.deepcopy(self.plan)
        bad_plan["scans"][self.scan]["platform"] = "linux/arm64"
        with self.assertRaises(state.StateError):
            add(self.initial, bad_plan, 10)
        self.assertEqual(self.initial["scans"][self.scan]["status"], "pending")

    def test_competing_claims_have_distinct_fences(self):
        winner, _ = state.claim(self.initial, "scans", self.scan, 10, 20, "winner")
        _, loser = state.claim(self.initial, "scans", self.scan, 10, 20, "loser")
        with self.assertRaises(state.StateError):
            state.succeed(winner, loser, 11, publication_verified=True)
        with self.assertRaises(state.StateError):
            state.claim(self.initial, "scans", self.scan, 10, 20, "")

    def test_issue_references_are_retained_and_cannot_be_reassigned(self):
        request_id = self.requests[None]
        only = plan(REQUEST)
        current = state.add_plan(self.initial, only, 11, {"101": request_id, "102": request_id})
        self.assertEqual(current["issues"]["101"], request_id)
        self.assertEqual(current["issues"]["102"], request_id)
        self.assertEqual(state.issue_status(current, "101"), "pending")
        self.assertEqual(state.issue_status(current, "102"), "pending")
        with self.assertRaises(state.StateError):
            state.add_plan(current, plan(INDEX1), 12, {"101": self.requests[INDEX1["index-digest"]]})
        with self.assertRaises(state.StateError):
            state.add_plan(current, only, 12, {})
        for ref in ("0", "01", "public/101", "1\nclient", "１２"):
            with self.subTest(ref=ref), self.assertRaises(state.StateError):
                state.add_plan(current, only, 12, {ref: request_id})
        broken = copy.deepcopy(current)
        broken["issues"]["101"] = "missing"
        with self.assertRaises(state.StateError):
            state.validate_state(broken)

    def test_arm_scan_is_shared_by_indexes_and_primary_requests(self):
        current, primary = state.claim(self.initial, "scans", self.scan, 10, 500, "primary")
        current = state.succeed(current, primary, 11, publication_verified=True)
        arm_digest = "sha256:" + "d" * 64
        arm_ids = []
        for n, index in enumerate(self.indexes):
            current, token = state.claim(current, "indexes", index, 12 + n, 100, "index-" + str(n))
            if n == 0:
                with self.assertRaises(state.StateError):
                    state.succeed(current, token, 13, publication_verified=True)
                with self.assertRaises(state.StateError):
                    state.resolve_index(current, token, 13, arm_digest, publication_verified=False)
            current = state.resolve_index(current, token, 13 + n, arm_digest, publication_verified=True)
            arm_ids.append(current["indexes"][index]["resolution"]["scan"])
        self.assertEqual(arm_ids[0], arm_ids[1])
        arm_id = arm_ids[0]
        self.assertEqual(len(current["scans"]), 2)
        arm_request = dict(REQUEST, **{"manifest-digest": arm_digest, "platform": "linux/arm64"})
        arm_plan = plan(arm_request)
        current = add(current, arm_plan, 15)
        self.assertEqual(next(iter(arm_plan["scans"])), arm_id)
        self.assertEqual(len(current["scans"]), 2)
        indexed_id = self.requests[INDEX1["index-digest"]]
        self.assertEqual(state.request_details(current, indexed_id),
                         {"primary": "succeeded", "resolution": "succeeded", "arm": "pending"})
        self.assertEqual(state.request_status(current, indexed_id), "pending")
        for now in (15, 76, 197):
            current, token = state.claim(current, "scans", arm_id, now, 10, str(now))
            current = state.fail(current, token, now + 1)
        self.assertEqual(state.request_details(current, indexed_id),
                         {"primary": "succeeded", "resolution": "succeeded", "arm": "failed"})
        self.assertEqual(state.request_status(current, self.requests[None]), "succeeded")
        self.assertEqual(state.request_status(current, self.requests[INDEX2["index-digest"]]), "failed")
        current = state.restart(current, "scans", arm_id, 200)
        current, token = state.claim(current, "scans", arm_id, 200, 10, "restart")
        current = state.succeed(current, token, 201, publication_verified=True)
        self.assertEqual(state.request_status(current, indexed_id), "succeeded")
        self.assertEqual(state.request_status(current, next(iter(arm_plan["requests"]))), "succeeded")
        state.validate_state(json.loads(json.dumps(current)))

    def test_index_resolution_failure_and_explicit_no_arm(self):
        index_id = self.initial["requests"][self.requests[INDEX1["index-digest"]]]["index"]
        current, primary = state.claim(self.initial, "scans", self.scan, 10, 500, "p")
        current = state.succeed(current, primary, 11, publication_verified=True)
        for now in (11, 72, 193):
            current, token = state.claim(current, "indexes", index_id, now, 10, str(now))
            current = state.fail(current, token, now + 1)
        request_id = self.requests[INDEX1["index-digest"]]
        self.assertEqual(state.request_details(current, request_id),
                         {"primary": "succeeded", "resolution": "failed", "arm": "unresolved"})
        self.assertEqual(state.request_status(current, request_id), "failed")
        current = state.restart(current, "indexes", index_id, 200)
        current, token = state.claim(current, "indexes", index_id, 200, 10, "restart")
        with self.assertRaises(state.StateError):
            state.resolve_index(current, token, 201, "sha256:bad", publication_verified=True)
        current = state.resolve_index(current, token, 201, None, publication_verified=True)
        self.assertEqual(current["indexes"][index_id]["resolution"], {"outcome": "no-compatible-arm"})
        self.assertEqual(state.request_details(current, request_id),
                         {"primary": "succeeded", "resolution": "succeeded", "arm": "no-compatible-arm"})
        self.assertEqual(state.request_status(current, request_id), "succeeded")

    def test_rejects_bad_resolution_and_orphan_scan(self):
        index_id = self.indexes[0]
        current, token = state.claim(self.initial, "indexes", index_id, 10, 20, "index")
        current = state.resolve_index(current, token, 11, "sha256:" + "d" * 64, publication_verified=True)
        for edit in (
            lambda s: s["indexes"][index_id]["resolution"].update(scan="wrong"),
            lambda s: s["indexes"][index_id]["resolution"].update(outcome="unknown"),
            lambda s: s["indexes"][index_id].update(resolution=None),
            lambda s: s["indexes"][index_id]["resolution"].update(**{"manifest-digest": "sha256:bad"}),
        ):
            broken = copy.deepcopy(current)
            edit(broken)
            with self.assertRaises(state.StateError):
                state.validate_state(broken)
        broken = copy.deepcopy(current)
        broken["indexes"][index_id]["resolution"] = {"outcome": "no-compatible-arm"}
        with self.assertRaises(state.StateError):
            state.validate_state(broken)

    def test_primary_arm_is_distinct_from_no_compatible_arm(self):
        arm_request = dict(INDEX1, platform="linux/arm64")
        planned = plan(arm_request)
        current = add(state.new_state(), planned, 10)
        index_id = next(iter(planned["indexes"]))
        current, token = state.claim(current, "indexes", index_id, 10, 10, "index")
        with self.assertRaises(state.StateError):
            state.resolve_index(current, token, 11, "sha256:" + "d" * 64, publication_verified=True)
        current = state.resolve_index(current, token, 11, None, publication_verified=True)
        self.assertEqual(current["indexes"][index_id]["resolution"], {"outcome": "primary-is-arm"})
        self.assertEqual(state.request_details(current, next(iter(planned["requests"])))["arm"],
                         "primary-is-arm")
        broken = copy.deepcopy(current)
        broken["indexes"][index_id]["resolution"] = {"outcome": "no-compatible-arm"}
        with self.assertRaises(state.StateError):
            state.validate_state(broken)

    def test_stale_index_result_cannot_create_arm_scan(self):
        index_id = self.indexes[0]
        current, old = state.claim(self.initial, "indexes", index_id, 10, 5, "old")
        current = state.recover(current, "indexes", index_id, 15)
        current, _ = state.claim(current, "indexes", index_id, 75, 5, "new")
        with self.assertRaises(state.StateError):
            state.resolve_index(current, old, 76, "sha256:" + "d" * 64, publication_verified=True)
        self.assertEqual(len(current["scans"]), 1)


if __name__ == "__main__":
    unittest.main()
