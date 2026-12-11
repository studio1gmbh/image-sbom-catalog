import copy
from pathlib import Path
import unittest
from unittest import mock

from scanner import environment_guard as guard
from scanner.scan import ScanError


SHA = "a" * 40
ENV = {"GITHUB_REPOSITORY": guard.REPOSITORY, "GITHUB_REF": "refs/heads/main",
       "GITHUB_EVENT_NAME": "issues", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": SHA,
       "WORKFLOW_SHA": SHA, "WORKFLOW_REF": guard.REPOSITORY + "/" + guard.WORKFLOW + "@refs/heads/main"}
ENVIRONMENT = {"id": 5, "name": guard.ENVIRONMENT,
               "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}}
POLICIES = {"total_count": 1, "branch_policies": [{"id": 7, "name": "main", "type": "branch"}]}


class EnvironmentGuardTests(unittest.TestCase):
    def setUp(self):
        self.environment = copy.deepcopy(ENVIRONMENT)
        self.policies = copy.deepcopy(POLICIES)
        self.api = mock.Mock()
        self.api.json.side_effect = lambda path: (
            self.policies if "/deployment-branch-policies?" in path else self.environment)

    def test_exact_main_policy_and_allowed_contexts(self):
        for event in ("issues", "schedule", "workflow_dispatch"):
            guard.verify_context(dict(ENV, GITHUB_EVENT_NAME=event))
        self.assertEqual(guard.verify_environment(self.api), (5, 7))
        self.assertEqual(self.api.json.call_count, 2)

    def test_rejects_other_context_before_policy_read(self):
        for key, value in (("GITHUB_REPOSITORY", "fork/repo"), ("GITHUB_REF", "refs/heads/other"),
                           ("GITHUB_REF", "refs/tags/main"), ("GITHUB_EVENT_NAME", "pull_request_target"),
                           ("GITHUB_RUN_ATTEMPT", "2"), ("WORKFLOW_SHA", "b" * 40),
                           ("WORKFLOW_REF", "other")):
            with self.subTest(key=key), self.assertRaises(ScanError):
                guard.verify_context(dict(ENV, **{key: value}))
        self.api.json.assert_not_called()

    def test_missing_or_unrestricted_environment_is_not_approval(self):
        for env in ({}, dict(ENVIRONMENT, name="other"),
                    dict(ENVIRONMENT, deployment_branch_policy=None),
                    dict(ENVIRONMENT, deployment_branch_policy={"protected_branches": True,
                                                                "custom_branch_policies": False}),
                    dict(ENVIRONMENT, id=True)):
            self.environment = env
            with self.subTest(env=env), self.assertRaises(ScanError):
                guard.verify_environment(self.api)

    def test_rejects_extra_patterns_tags_wildcards_and_incomplete_api(self):
        for policies in ({}, {"total_count": 0, "branch_policies": []},
                         {"total_count": 2, "branch_policies": POLICIES["branch_policies"]},
                         {"total_count": 1, "branch_policies": [{"id": 7, "name": "*", "type": "branch"}]},
                         {"total_count": 1, "branch_policies": [{"id": 7, "name": "main", "type": "tag"}]},
                         {"total_count": 1, "branch_policies": [{"id": True, "name": "main", "type": "branch"}]},
                         {"total_count": True, "branch_policies": POLICIES["branch_policies"]}):
            self.policies = policies
            with self.subTest(policies=policies), self.assertRaises(ScanError):
                guard.verify_environment(self.api)

    def test_api_failure_is_not_accepted(self):
        self.api.json.side_effect = OSError("API unavailable")
        with self.assertRaises(OSError):
            guard.verify_environment(self.api)

    def test_requires_observable_rules_but_does_not_assert_bypass_protection(self):
        main = [{"type": "pull_request", "ruleset_id": 1,
                 "parameters": {"required_approving_review_count": 1}},
                {"type": "deletion", "ruleset_id": 1}, {"type": "non_fast_forward", "ruleset_id": 1}]
        data = [{"type": "deletion", "ruleset_id": 2}, {"type": "non_fast_forward", "ruleset_id": 2}]
        self.api.json.side_effect = lambda path: copy.deepcopy(main if "/main?" in path else data)
        guard.verify_branch_rules(self.api)
        for bad in ([], main[1:], [dict(main[0], parameters={"required_approving_review_count": 0})] + main[1:]):
            self.api.json.side_effect = lambda path, bad=bad: copy.deepcopy(bad if "/main?" in path else data)
            with self.assertRaises(ScanError):
                guard.verify_branch_rules(self.api)
        self.api.json.side_effect = lambda path: copy.deepcopy(main if "/main?" in path
                                                               else [data[0], dict(data[1], ruleset_id=3)])
        with self.assertRaises(ScanError):
            guard.verify_branch_rules(self.api)

    def test_staging_invokes_guard_without_environment_or_write_permissions(self):
        workflow = (Path(__file__).resolve().parents[1] / guard.WORKFLOW).read_text()
        job = workflow.split("  publisher-environment-preflight:\n", 1)[1].split("  index:\n", 1)[0]
        self.assertIn("python3 -m scanner.environment_guard", job)
        self.assertIn("contents: read", job)
        self.assertNotIn("environment:", job)
        self.assertNotIn("secrets.", job)
        self.assertNotIn(": write", job)


if __name__ == "__main__":
    unittest.main()
