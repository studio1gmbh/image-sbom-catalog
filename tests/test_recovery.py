import copy
import json
import unittest

from scanner.plan import plan_requests
from scanner.recovery import MissingOpeningSnapshot, validate_recovery_issue
from scanner.scan import ScanError
from scanner.state import add_plan, new_state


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


if __name__ == "__main__":
    unittest.main()
