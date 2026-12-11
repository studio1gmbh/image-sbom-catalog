import base64
import json
import copy
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from email.message import Message
from unittest import mock
from urllib.error import HTTPError
import zipfile

from scanner import staging_verify
from scanner.scan import ScanError
from scanner.staging_verify import GitHub, NO_PROOF, WORKFLOW_PATH, check_staging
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

    def test_authenticated_server_clock_rejects_missing_ambiguous_or_cached_time(self):
        api = GitHub("owner/repo", "read-only-token")
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.getcode.return_value = 200
        response.headers = Message()
        response.headers.add_header("Date", "Thu, 01 Jan 1970 00:01:40 GMT")
        api.opener = mock.Mock()
        api.opener.open.return_value = response
        self.assertEqual(api.server_time(), 100)
        request = api.opener.open.call_args.args[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer read-only-token")
        self.assertEqual(request.get_header("Cache-control"), "no-cache, no-store")
        response.headers.add_header("Date", "Thu, 01 Jan 1970 00:01:41 GMT")
        with self.assertRaises(ScanError):
            api.server_time()
        response.headers = Message()
        with self.assertRaises(ScanError):
            api.server_time()
        response.headers.add_header("Date", "not-a-date")
        with self.assertRaises(ScanError):
            api.server_time()
        response.headers.replace_header("Date", "Thu, 01 Jan 1970 00:01:40 GMT")
        response.headers.add_header("Age", "5")
        with self.assertRaises(ScanError):
            api.server_time()


class StagingBindingTests(unittest.TestCase):
    def setUp(self):
        self.sha = "a" * 40
        def encoded(value):
            raw = json.dumps(value, separators=(",", ":")).encode()
            return base64.b64encode(raw).decode(), "sha256:" + hashlib.sha256(raw).hexdigest()

        config, config_digest = encoded({"os": "linux", "architecture": "amd64"})
        media = "application/vnd.oci.image.manifest.v1+json"
        manifest, digest = encoded({"schemaVersion": 2, "mediaType": media, "config": {"digest": config_digest}})
        source = {"source": {"type": "image", "name": "docker.io/library/redis", "version": digest,
                             "metadata": {"manifestDigest": digest, "mediaType": media, "manifest": manifest,
                                          "config": config, "os": "linux", "architecture": "amd64"}}}
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.7", "metadata": {"component": {
            "type": "container", "name": "docker.io/library/redis", "version": digest,
            "properties": [{"name": "image-sbom-catalog:platform", "value": "linux/amd64"}]}}}
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("syft.json", json.dumps(source))
            archive.writestr("bom.cdx.json", json.dumps(bom))
        self.archive = buffer.getvalue()
        temp = mock.patch("scanner.bundle.tempfile.TemporaryDirectory")
        temp.start().return_value.__enter__.return_value = "."
        self.addCleanup(temp.stop)
        write = mock.patch("scanner.bundle.Path.write_bytes")
        write.start()
        self.addCleanup(write.stop)
        validator = mock.patch("scanner.bundle.subprocess.run")
        self.validator = validator.start()
        self.addCleanup(validator.stop)
        self.env = {
            "GITHUB_REPOSITORY": "owner/repo", "GITHUB_SHA": self.sha, "WORKFLOW_SHA": self.sha,
            "WORKFLOW_REF": "owner/repo/" + WORKFLOW_PATH + "@refs/heads/main",
            "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "issues", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_RUN_ID": "20", "GITHUB_REPOSITORY_ID": "30", "PRODUCER_ARTIFACT_ID": "10",
            "PRODUCER_RESULT": "success", "IMAGE_REGISTRY": "docker.io",
            "IMAGE_REPOSITORY": "library/redis", "IMAGE_MANIFEST_DIGEST": digest, "IMAGE_PLATFORM": "linux/amd64",
        }
        self.job = {"id": 50, "run_id": 20, "run_attempt": 1, "head_sha": self.sha,
                    "head_branch": "main", "name": "primary", "status": "completed", "conclusion": "success"}
        self.responses = {
            "/actions/workflows/issue-scan-staging.yml": {"id": 40, "path": WORKFLOW_PATH},
            "/actions/runs/20": {"id": 20, "workflow_id": 40, "path": WORKFLOW_PATH, "event": "issues",
                                 "run_attempt": 1, "head_branch": "main", "head_sha": self.sha,
                                 "repository": {"id": 30}, "head_repository": {"id": 30}},
            "/actions/runs/20/attempts/1/jobs?per_page=100&page=1": {"total_count": 1, "jobs": [self.job]},
            "/actions/artifacts/10": {"id": 10, "expired": False,
                                      "digest": "sha256:" + hashlib.sha256(self.archive).hexdigest(),
                                      "workflow_run": {"id": 20, "repository_id": 30,
                                                       "head_repository_id": 30, "head_sha": self.sha}},
        }
        self.api = mock.Mock()
        self.api.json.side_effect = lambda path: copy.deepcopy(self.responses[path])
        self.api.archive.return_value = self.archive

    def check(self):
        check_staging(self.env, self.api, ALLOWLIST)

    def test_correct_same_run_binding_still_fails_without_publishable_provenance(self):
        with self.assertRaisesRegex(ScanError, "No publishable provenance") as error:
            self.check()
        self.assertEqual(str(error.exception), NO_PROOF)
        self.api.archive.assert_called_once_with(10)
        self.validator.assert_called_once()

    def test_context_and_output_are_required_and_checked_before_api(self):
        changes = (("PRODUCER_ARTIFACT_ID", "10\n11"), ("PRODUCER_ARTIFACT_ID", ""),
                   ("PRODUCER_RESULT", "failure"), ("GITHUB_RUN_ATTEMPT", "2"),
                   ("WORKFLOW_SHA", "b" * 40), ("WORKFLOW_REF", "owner/repo/other@refs/heads/main"),
                   ("GITHUB_REF", "refs/heads/topic"), ("GITHUB_EVENT_NAME", "pull_request"),
                   ("IMAGE_MANIFEST_DIGEST", "latest"))
        for field, value in changes:
            original = self.env[field]
            self.env[field] = value
            with self.subTest(field=field), self.assertRaises(ScanError):
                self.check()
            self.env[field] = original
        self.api.json.assert_not_called()

    def test_checks_job_artifact_and_downloaded_archive(self):
        cases = [
            ("/actions/runs/20", "run_attempt", 2),
            ("/actions/runs/20", "head_sha", "b" * 40),
            ("/actions/artifacts/10", "id", 11),
            ("/actions/artifacts/10", "expired", True),
            ("/actions/artifacts/10", "digest", None),
        ]
        for path, key, value in cases:
            original = self.responses[path][key]
            self.responses[path][key] = value
            with self.subTest(path=path, key=key), self.assertRaises(ScanError) as error:
                self.check()
            self.assertNotEqual(str(error.exception), NO_PROOF)
            self.responses[path][key] = original
        for field, value in (("run_attempt", 2), ("conclusion", "failure"), ("name", "other")):
            original = self.job[field]
            self.job[field] = value
            with self.subTest(field=field), self.assertRaises(ScanError) as error:
                self.check()
            self.assertNotEqual(str(error.exception), NO_PROOF)
            self.job[field] = original
        self.api.archive.return_value = b"changed"
        with self.assertRaisesRegex(ScanError, "digest mismatch"):
            self.check()

    def test_digest_matching_invalid_bundle_and_schema_failure_are_rejected(self):
        broken = b"not a zip"
        self.api.archive.return_value = broken
        self.responses["/actions/artifacts/10"]["digest"] = "sha256:" + hashlib.sha256(broken).hexdigest()
        with self.assertRaisesRegex(ScanError, "Invalid scan bundle"):
            self.check()
        self.api.archive.return_value = self.archive
        self.responses["/actions/artifacts/10"]["digest"] = "sha256:" + hashlib.sha256(self.archive).hexdigest()
        self.validator.side_effect = subprocess.CalledProcessError(1, "cyclonedx")
        with self.assertRaises(subprocess.CalledProcessError):
            self.check()

    def test_attempt_one_pagination_is_complete_and_unique(self):
        path = "/actions/runs/20/attempts/1/jobs?per_page=100&page="
        self.responses[path + "1"] = {"total_count": 101, "jobs": [
            dict(self.job, id=100 + i, name="other") for i in range(100)]}
        self.responses[path + "2"] = {"total_count": 101, "jobs": [self.job]}
        with self.assertRaisesRegex(ScanError, "No publishable provenance"):
            self.check()
        self.responses[path + "2"]["jobs"] = [dict(self.job, id=100)]
        with self.assertRaisesRegex(ScanError, "Duplicate"):
            self.check()
        self.responses[path + "2"] = {"total_count": 101, "jobs": []}
        with self.assertRaisesRegex(ScanError, "Incomplete"):
            self.check()

    def test_missing_api_credentials_and_failures_are_not_success(self):
        with self.assertRaises(ScanError):
            GitHub("owner/repo", "")
        self.api.json.side_effect = PermissionError("missing credentials")
        with self.assertRaises(PermissionError):
            self.check()

    def test_cli_fails_closed_even_after_successful_consistency_checks(self):
        env = dict(self.env, GH_TOKEN="test-token")
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch("scanner.staging_verify.GitHub", return_value=self.api), \
                mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
            self.assertEqual(staging_verify.main(), 1)
            self.assertIn("No publishable provenance", stderr.getvalue())
        self.api.json.side_effect = PermissionError("secret signed URL")
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch("scanner.staging_verify.GitHub", return_value=self.api), \
                mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
            self.assertEqual(staging_verify.main(), 1)
            self.assertNotIn("secret", stderr.getvalue())

    def test_download_redirect_never_receives_github_token(self):
        client = GitHub("owner/repo", "secret")
        redirect = HTTPError("https://api.github.com/", 302, "redirect",
                             {"Location": "https://example.blob.core.windows.net/artifact?sig=test"}, None)
        client.opener = mock.Mock()
        client.opener.open.side_effect = [redirect, io.BytesIO(self.archive)]
        self.assertEqual(client.archive(10), self.archive)
        api_request = client.opener.open.call_args_list[0].args[0]
        blob_request = client.opener.open.call_args_list[1].args[0]
        self.assertEqual(api_request.get_header("Authorization"), "Bearer secret")
        self.assertIsNone(blob_request.get_header("Authorization"))
        client.opener.open.side_effect = HTTPError("https://api.github.com/", 302, "redirect",
                                                  {"Location": "https://evil.example/artifact"}, None)
        with self.assertRaisesRegex(ScanError, "Untrusted"):
            client.archive(10)

    def test_workflow_binds_direct_job_output_on_fresh_read_only_runner(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/issue-scan-staging.yml").read_text()
        primary = workflow.split("  primary:\n", 1)[1].split("  verify-primary:\n", 1)[0]
        verifier = workflow.split("  verify-primary:\n", 1)[1].split("  index:\n", 1)[0]
        self.assertIn("artifact_id: ${{ steps.upload.outputs.artifact-id }}", primary)
        self.assertIn("actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02", primary)
        self.assertIn("steps.scan.outputs.sbom-path", primary)
        self.assertIn("steps.scan.outputs.syft-path", primary)
        self.assertIn("needs: [request, primary]", verifier)
        self.assertIn("runs-on: ubuntu-24.04", verifier)
        self.assertIn("actions: read", verifier)
        self.assertIn("PRODUCER_ARTIFACT_ID: ${{ needs.primary.outputs.artifact_id }}", verifier)
        self.assertIn("ref: ${{ github.workflow_sha }}", verifier)
        self.assertIn("run: python3 -m scanner.staging_verify", verifier)
        self.assertNotIn("contents: write", workflow)
        self.assertNotIn("secrets.", workflow)


if __name__ == "__main__":
    unittest.main()
