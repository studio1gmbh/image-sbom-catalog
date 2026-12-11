import copy
import json
from pathlib import Path
import unittest

from scanner.intake import accept_opening
from scanner.scan import ScanError
from scanner.state import StateError, new_state


ALLOWLIST = {"docker_hub_namespaces": [], "docker_hub_repositories": ["library/redis"]}
REQUEST = {"registry": "docker.io", "repository": "library/redis",
           "manifest-digest": "sha256:" + "a" * 64, "platform": "linux/amd64"}
EVENT = {"action": "opened", "sender": {"type": "Bot", "id": 456},
         "issue": {"number": 123, "user": {"type": "Bot", "id": 456}, "body": json.dumps(REQUEST)}}


class IntakeTests(unittest.TestCase):
    def test_configured_allowlist_accepts_only_portainer_ce(self):
        with (Path(__file__).resolve().parents[1] / "config/image-allowlist.json").open(
                encoding="utf-8") as file:
            allowlist = json.load(file)
        request = dict(REQUEST, repository="portainer/portainer-ce")
        event = copy.deepcopy(EVENT)
        event["issue"]["body"] = json.dumps(request)

        accepted = accept_opening(new_state(), event, 456, allowlist, 100)
        request_id = accepted["issues"]["123"]
        self.assertEqual(accepted["requests"][request_id]["request"]["repository"], "portainer/portainer-ce")

        event["issue"]["body"] = json.dumps(dict(request, repository="portainer/portainer-ee"))
        with self.assertRaises(ScanError):
            accept_opening(new_state(), event, 456, allowlist, 100)

    def test_duplicates_share_scan_and_issue_replay_is_idempotent(self):
        state = accept_opening(new_state(), EVENT, 456, ALLOWLIST, 100)
        replay = accept_opening(state, EVENT, 456, ALLOWLIST, 101)
        self.assertEqual(state, replay)
        second = copy.deepcopy(EVENT)
        second["issue"]["number"] = 124
        state = accept_opening(state, second, 456, ALLOWLIST, 102)
        self.assertEqual(state["issues"]["123"], state["issues"]["124"])
        self.assertEqual(len(state["scans"]), 1)

    def test_rejects_rebinding_issue_and_invalid_opening(self):
        state = accept_opening(new_state(), EVENT, 456, ALLOWLIST, 100)
        changed = copy.deepcopy(EVENT)
        changed["issue"]["body"] = json.dumps(dict(REQUEST, platform="linux/arm64"))
        with self.assertRaises(StateError):
            accept_opening(state, changed, 456, ALLOWLIST, 101)
        for field in (True, 0, "123", 10 ** 20):
            event = copy.deepcopy(EVENT)
            event["issue"]["number"] = field
            with self.subTest(field=field), self.assertRaises(ScanError):
                accept_opening(state, event, 456, ALLOWLIST, 101)
        for event in (dict(EVENT, action="edited"), dict(EVENT, sender={"type": "Bot", "id": 1})):
            with self.assertRaises(ScanError):
                accept_opening(state, event, 456, ALLOWLIST, 101)


if __name__ == "__main__":
    unittest.main()
