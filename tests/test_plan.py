import json
import unittest

from scanner.plan import plan_requests
from scanner.scan import ScanError


ALLOWLIST = {"docker_hub_namespaces": [], "docker_hub_repositories": ["library/redis"]}
REQUEST = {"registry": "docker.io", "repository": "library/redis",
           "manifest-digest": "sha256:" + "a" * 64, "platform": "linux/amd64"}


class PlanTests(unittest.TestCase):
    def test_duplicates_share_scan_but_distinct_indexes_remain_pending(self):
        first = dict(REQUEST, **{"index-digest": "sha256:" + "b" * 64})
        second = dict(REQUEST, **{"index-digest": "sha256:" + "c" * 64})
        bodies = [json.dumps(first), json.dumps(second), json.dumps(first), json.dumps(REQUEST)]
        plan = plan_requests(bodies, ALLOWLIST)
        self.assertEqual(len(plan["requests"]), 3)
        self.assertEqual(len(plan["scans"]), 1)
        self.assertEqual(len(plan["indexes"]), 2)
        self.assertEqual({entry["scan"] for entry in plan["requests"].values()}, set(plan["scans"]))
        self.assertEqual({entry["index"] for entry in plan["requests"].values() if "index" in entry},
                         set(plan["indexes"]))
        self.assertEqual(plan, plan_requests(list(reversed(bodies)), ALLOWLIST))

    def test_distinct_platforms_or_repositories_do_not_share_scan(self):
        arm = dict(REQUEST, platform="linux/arm64")
        nginx = dict(REQUEST, repository="library/nginx")
        allowlist = {"docker_hub_namespaces": [], "docker_hub_repositories": ["library/redis", "library/nginx"]}
        plan = plan_requests([json.dumps(REQUEST), json.dumps(arm), json.dumps(nginx)], allowlist)
        self.assertEqual(len(plan["scans"]), 3)

    def test_rejects_unvalidated_data(self):
        with self.assertRaises(ScanError):
            plan_requests([json.dumps(dict(REQUEST, tag="latest"))], ALLOWLIST)


if __name__ == "__main__":
    unittest.main()
