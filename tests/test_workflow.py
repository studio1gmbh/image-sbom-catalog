import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from scanner.scan import ScanError
from scanner.workflow import issue_outputs, resolve_with_retries, write_outputs


AMD = "sha256:" + "a" * 64
ARM = "sha256:" + "b" * 64
ALLOWLIST = {"docker_hub_namespaces": [], "docker_hub_repositories": ["library/redis"]}
REQUEST = {"registry": "docker.io", "repository": "library/redis",
           "manifest-digest": AMD, "platform": "linux/amd64", "index-digest": ARM}
EVENT = {"action": "opened", "sender": {"id": 123, "type": "Bot"},
         "issue": {"user": {"id": 123, "type": "Bot"}, "body": json.dumps(REQUEST)}}


class WorkflowTests(unittest.TestCase):
    def test_issue_output_accepts_only_validated_body_and_bot(self):
        self.assertEqual(issue_outputs(EVENT, 123, ALLOWLIST), {
            "registry": "docker.io", "repository": "library/redis",
            "manifest_digest": AMD, "platform": "linux/amd64", "index_digest": ARM,
        })
        for event in (
            dict(EVENT, sender={"id": True, "type": "Bot"}),
            dict(EVENT, issue=dict(EVENT["issue"], user={"id": 456, "type": "Bot"})),
            dict(EVENT, issue=dict(EVENT["issue"], body=json.dumps(dict(REQUEST, extra="secret")))),
        ):
            with self.subTest(event=event), self.assertRaises(ScanError):
                issue_outputs(event, 123, ALLOWLIST)

    def test_retry_index_failures_and_return_terminal_failure(self):
        args = ("docker.io", "library/redis", AMD, "linux/amd64", ARM, ALLOWLIST)
        with mock.patch("scanner.workflow.resolve_arm64", side_effect=[ScanError("fail"), ScanError("fail"), ARM]):
            with mock.patch("scanner.workflow.time.sleep") as sleep:
                self.assertEqual(resolve_with_retries(*args), ARM)
                self.assertEqual(sleep.call_args_list, [mock.call(60), mock.call(120)])
        with mock.patch("scanner.workflow.resolve_arm64", side_effect=ScanError("fail")) as resolve:
            with mock.patch("scanner.workflow.time.sleep"), self.assertRaises(ScanError):
                resolve_with_retries(*args)
        self.assertEqual(resolve.call_count, 3)

    def test_output_does_not_allow_line_injection_or_partial_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            for value in ({"registry": "ok\nunsafe=true"}, {"bad\nkey": "value"}):
                with self.subTest(value=value), self.assertRaises(ScanError):
                    write_outputs(output, value)
                self.assertFalse(output.exists())
            write_outputs(output, {"arm64_digest": ARM})
            self.assertEqual(output.read_text(), "arm64_digest=" + ARM + "\n")

    def test_cli_rejects_reruns_and_invalid_event_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            event = Path(directory) / "event.json"
            output = Path(directory) / "output"
            event.write_text(json.dumps(EVENT), encoding="utf-8")
            env = dict(os.environ, GITHUB_EVENT_PATH=str(event), GITHUB_OUTPUT=str(output),
                       GITHUB_RUN_ATTEMPT="1", SCANNER_REQUESTER_BOT_ID="123")
            command = [sys.executable, "-m", "scanner.workflow", "issue"]
            subprocess.run(command, env=env, check=True, capture_output=True)
            self.assertIn("manifest_digest=" + AMD + "\n", output.read_text())
            output.unlink()
            for overrides in ({"GITHUB_RUN_ATTEMPT": "2"}, {"SCANNER_REQUESTER_BOT_ID": "456"}):
                result = subprocess.run(command, env=dict(env, **overrides), capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
