import base64
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

from scanner import manual_test
from scanner.scan import ScanError


SHA = "a" * 40
ALLOWLIST = {"docker_hub_namespaces": [], "docker_hub_repositories": ["library/redis"]}
REQUEST = {"registry": "docker.io", "repository": "library/redis",
           "manifest-digest": "sha256:" + "b" * 64, "platform": "linux/amd64"}
USER = {"id": 1335755, "type": "User"}


class ManualTestTests(unittest.TestCase):
    def setUp(self):
        self.env = {
            "GITHUB_REPOSITORY": manual_test.REPOSITORY, "GITHUB_SHA": SHA, "WORKFLOW_SHA": SHA,
            "WORKFLOW_REF": manual_test.REPOSITORY + "/" + manual_test.WORKFLOW + "@refs/heads/main",
            "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_RUN_ATTEMPT": "1", "GITHUB_ACTOR_ID": str(USER["id"]),
            "GITHUB_RUN_ID": "20", "GITHUB_REPOSITORY_ID": "30", "PRODUCER_ARTIFACT_ID": "10",
            "PRODUCER_RESULT": "success", "IMAGE_REGISTRY": "docker.io",
            "IMAGE_REPOSITORY": "library/redis", "IMAGE_MANIFEST_DIGEST": REQUEST["manifest-digest"],
            "IMAGE_PLATFORM": "linux/amd64",
        }
        self.event = {"inputs": {"issue_number": "17", "confirm": "true"}, "sender": dict(USER)}
        self.issue = {"number": 17, "state": "open", "title": "[SBOM TEST]",
                      "user": dict(USER), "body": json.dumps(REQUEST)}
        self.api = mock.Mock()
        self.api.json.return_value = self.issue

    def load(self):
        return manual_test.load_issue(self.env, self.event, self.api, ALLOWLIST)

    def test_exact_issue_current_body_and_authorized_numeric_identity(self):
        self.assertEqual(self.load(), {"registry": "docker.io", "repository": "library/redis",
                                      "manifest_digest": REQUEST["manifest-digest"],
                                      "platform": "linux/amd64"})
        self.api.json.assert_called_once_with("/issues/17")
        # A manual test intentionally uses the current edited body, never bot-event recovery.
        self.issue["body"] = json.dumps(dict(REQUEST, platform="linux/arm64"))
        self.assertEqual(self.load()["platform"], "linux/arm64")

    def test_context_rejected_before_fetch_including_reruns_and_forks(self):
        for field, value in (("GITHUB_ACTOR_ID", "123"), ("GITHUB_RUN_ATTEMPT", "2"),
                             ("GITHUB_REPOSITORY", "fork/repo"), ("GITHUB_EVENT_NAME", "issues"),
                             ("GITHUB_REF", "refs/heads/arbitrary"), ("WORKFLOW_SHA", "b" * 40),
                             ("WORKFLOW_REF", "other/workflow.yml@refs/heads/main")):
            with self.subTest(field=field), self.assertRaises(ScanError):
                manual_test.load_issue(dict(self.env, **{field: value}), self.event, self.api, ALLOWLIST)
        self.api.json.assert_not_called()
        branch = manual_test.BRANCHES[1]
        self.env["GITHUB_REF"] = "refs/heads/" + branch
        self.env["WORKFLOW_REF"] = manual_test.REPOSITORY + "/" + manual_test.WORKFLOW + "@" + self.env["GITHUB_REF"]
        self.assertEqual(manual_test.context(self.env), (branch, SHA))

    def test_requires_exact_positive_issue_number_confirmation_and_human_sender(self):
        invalid = (
            {"inputs": {"issue_number": "17", "confirm": "false"}},
            {"inputs": {"issue_number": "17", "confirm": True}},
            {"inputs": {"issue_number": "17\nunsafe=true", "confirm": "true"}},
            {"inputs": {"issue_number": "../17", "confirm": "true"}},
            {"inputs": {"issue_number": "0", "confirm": "true"}},
            {"inputs": {"issue_number": "17", "confirm": "true", "repository": "other/repo"}},
            {"sender": {"id": 123, "type": "User"}},
            {"sender": {"id": USER["id"], "type": "Bot"}},
        )
        for change in invalid:
            with self.subTest(change=change), self.assertRaises(ScanError):
                manual_test.load_issue(self.env, dict(self.event, **change), self.api, ALLOWLIST)
        self.api.json.assert_not_called()

    def test_rejects_other_authors_prs_and_wrong_issue(self):
        for change in ({"number": 18}, {"state": "closed"}, {"title": "ordinary issue"},
                       {"pull_request": {}}, {"user": {"id": 123, "type": "User"}},
                       {"user": {"id": USER["id"], "type": "Bot"}}, {"body": None}):
            self.api.json.return_value = dict(self.issue, **change)
            with self.subTest(change=change), self.assertRaises(ScanError):
                self.load()

    def test_reuses_allowlist_and_strict_json_without_tag_resolution(self):
        for request in (dict(REQUEST, repository="unapproved/image"), dict(REQUEST, registry="evil.test"),
                        dict(REQUEST, **{"manifest-digest": "latest"}), dict(REQUEST, secret="x"),
                        dict(REQUEST, platform="linux/amd64\nunsafe=true"),
                        dict(REQUEST, **{"index-digest": "sha256:" + "c" * 64})):
            self.issue["body"] = json.dumps(request)
            with self.subTest(request=request), self.assertRaises(ScanError):
                self.load()
        for body in ('{"registry":"docker.io","registry":"evil.test"}', "x" * 4097):
            self.issue["body"] = body
            with self.assertRaises(ScanError):
                self.load()
        self.api.json.side_effect = PermissionError("API denied")
        with self.assertRaises(PermissionError):
            self.load()

    def test_issue_cli_writes_only_validated_outputs_and_rejects_oversized_event(self):
        with tempfile.TemporaryDirectory() as directory:
            event_path, output_path = Path(directory) / "event", Path(directory) / "outputs"
            env = dict(self.env, GITHUB_EVENT_PATH=str(event_path), GITHUB_OUTPUT=str(output_path),
                       GH_TOKEN="read-only")
            event_path.write_text(json.dumps(self.event), encoding="utf-8")
            with mock.patch.dict(os.environ, env), mock.patch.object(sys, "argv", ["manual_test", "issue"]), \
                    mock.patch.object(manual_test, "GitHub", return_value=self.api):
                self.assertEqual(manual_test.main(), 0)
                self.assertIn("manifest_digest=" + REQUEST["manifest-digest"] + "\n", output_path.read_text())
                output_path.unlink()
                event_path.write_bytes(b"x" * 65537)
                self.assertEqual(manual_test.main(), 1)
                self.assertFalse(output_path.exists())
                event_path.write_text(json.dumps(self.event), encoding="utf-8")
                self.issue["user"]["id"] = 123
                self.assertEqual(manual_test.main(), 1)
                self.assertFalse(output_path.exists())

    def bundle(self):
        def encoded(value):
            raw = json.dumps(value, separators=(",", ":")).encode()
            return base64.b64encode(raw).decode(), "sha256:" + hashlib.sha256(raw).hexdigest()

        config, config_digest = encoded({"os": "linux", "architecture": "amd64"})
        media = "application/vnd.oci.image.manifest.v1+json"
        manifest, digest = encoded({"schemaVersion": 2, "mediaType": media, "config": {"digest": config_digest}})
        self.env["IMAGE_MANIFEST_DIGEST"] = digest
        source = {"source": {"type": "image", "name": "docker.io/library/redis", "version": digest,
                             "metadata": {"manifestDigest": digest, "mediaType": media, "manifest": manifest,
                                          "config": config, "os": "linux", "architecture": "amd64"}}}
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.7", "metadata": {"component": {
            "type": "container", "name": "docker.io/library/redis", "version": digest,
            "properties": [{"name": "image-sbom-catalog:platform", "value": "linux/amd64"}]}}}
        sbom = json.dumps(bom).encode()
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("syft.json", json.dumps(source))
            archive.writestr("bom.cdx.json", sbom)
        raw = buffer.getvalue()
        run = {"id": 20, "workflow_id": 40, "path": manual_test.WORKFLOW, "event": "workflow_dispatch",
               "run_attempt": 1, "head_branch": "main", "head_sha": SHA,
               "repository": {"id": 30}, "head_repository": {"id": 30},
               "actor": dict(USER), "triggering_actor": dict(USER)}
        job = {"id": 50, "run_id": 20, "run_attempt": 1, "head_sha": SHA,
               "head_branch": "main", "name": "primary", "status": "completed", "conclusion": "success"}
        responses = {
            "/actions/workflows/manual-scan-test.yml": {"id": 40, "path": manual_test.WORKFLOW},
            "/actions/runs/20": run,
            "/actions/runs/20/attempts/1/jobs?per_page=100&page=1": {"total_count": 1, "jobs": [job]},
            "/actions/artifacts/10": {"id": 10, "expired": False,
                                      "digest": "sha256:" + hashlib.sha256(raw).hexdigest(),
                                      "workflow_run": {"id": 20, "repository_id": 30,
                                                       "head_repository_id": 30, "head_sha": SHA}},
        }
        self.api.json.side_effect = lambda path: copy.deepcopy(responses[path])
        self.api.archive.return_value = raw
        return responses, sbom

    @mock.patch("scanner.bundle.subprocess.run")
    def test_same_run_download_digest_identity_schema_and_file_output(self, validator):
        responses, sbom = self.bundle()
        self.assertEqual(manual_test.validate_artifact(self.env, self.api, ALLOWLIST), sbom)
        self.api.archive.assert_called_once_with(10)
        self.assertIn("v1_7", validator.call_args.args[0])
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.dict("os.environ", dict(self.env, RUNNER_TEMP=directory, GH_TOKEN="read-only")), \
                    mock.patch("sys.argv", ["manual_test", "verify"]), \
                    mock.patch.object(manual_test, "GitHub", return_value=self.api):
                self.assertEqual(manual_test.main(), 0)
            self.assertEqual((Path(directory) / "manual-validated/sbom.cdx.json").read_bytes(), sbom)
        branch = manual_test.BRANCHES[1]
        self.env["GITHUB_REF"] = "refs/heads/" + branch
        self.env["WORKFLOW_REF"] = manual_test.REPOSITORY + "/" + manual_test.WORKFLOW + "@" + self.env["GITHUB_REF"]
        responses["/actions/runs/20"]["head_branch"] = branch
        responses["/actions/runs/20/attempts/1/jobs?per_page=100&page=1"]["jobs"][0]["head_branch"] = branch
        self.assertEqual(manual_test.validate_artifact(self.env, self.api, ALLOWLIST), sbom)

    @mock.patch("scanner.bundle.subprocess.run")
    def test_wrong_actor_attempt_producer_artifact_or_bytes_rejected(self, validator):
        responses, _ = self.bundle()
        cases = [
            ("/actions/runs/20", "actor", {"id": 123, "type": "User"}),
            ("/actions/runs/20", "triggering_actor", {"id": 123, "type": "User"}),
            ("/actions/runs/20", "run_attempt", 2),
            ("/actions/runs/20", "head_sha", "b" * 40),
            ("/actions/artifacts/10", "id", 11),
            ("/actions/artifacts/10", "expired", True),
        ]
        for path, key, value in cases:
            original = responses[path][key]
            responses[path][key] = value
            with self.subTest(key=key), self.assertRaises(ScanError):
                manual_test.validate_artifact(self.env, self.api, ALLOWLIST)
            responses[path][key] = original
        validator.assert_not_called()
        self.api.archive.return_value = b"changed"
        with self.assertRaisesRegex(ScanError, "digest mismatch"):
            manual_test.validate_artifact(self.env, self.api, ALLOWLIST)

    @mock.patch("scanner.bundle.subprocess.run")
    def test_failed_or_wrong_producer_and_missing_output_never_validate(self, validator):
        responses, _ = self.bundle()
        job = responses["/actions/runs/20/attempts/1/jobs?per_page=100&page=1"]["jobs"][0]
        for field, value in (("conclusion", "failure"), ("name", "other"), ("run_attempt", 2),
                             ("head_branch", "other")):
            original = job[field]
            job[field] = value
            with self.subTest(field=field), self.assertRaises(ScanError):
                manual_test.validate_artifact(self.env, self.api, ALLOWLIST)
            job[field] = original
        self.api.archive.assert_not_called()
        self.api.json.reset_mock()
        for field, value in (("PRODUCER_ARTIFACT_ID", ""), ("PRODUCER_RESULT", "failure")):
            with self.subTest(field=field), self.assertRaises(ScanError):
                manual_test.validate_artifact(dict(self.env, **{field: value}), self.api, ALLOWLIST)
        self.api.json.assert_not_called()
        validator.assert_not_called()

    @mock.patch("scanner.bundle.subprocess.run", side_effect=subprocess.CalledProcessError(1, "cyclonedx"))
    def test_schema_failure_does_not_create_validated_output(self, validator):
        self.bundle()
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.dict(os.environ, dict(self.env, RUNNER_TEMP=directory, GH_TOKEN="read-only")), \
                    mock.patch.object(sys, "argv", ["manual_test", "verify"]), \
                    mock.patch.object(manual_test, "GitHub", return_value=self.api):
                self.assertEqual(manual_test.main(), 1)
            self.assertFalse((Path(directory) / "manual-validated").exists())


if __name__ == "__main__":
    unittest.main()
