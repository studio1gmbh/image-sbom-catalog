import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scanner import git_store, github_git_client, staging_handoff
from scanner.scan import ScanError
from test_git_store import ALLOW, IDENTITY
from test_github_git_client import FakeHTTP, OWNER_REPO, TOKEN


SHA = "a" * 40


def context(data):
    digest = hashlib.sha256(data).hexdigest()
    return {"GITHUB_REPOSITORY": "owner/repo", "GITHUB_SHA": SHA, "WORKFLOW_SHA": SHA,
            "WORKFLOW_REF": "owner/repo/.github/workflows/issue-scan-staging.yml@refs/heads/main",
            "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "issues", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_RUN_ID": "20", "GITHUB_REPOSITORY_ID": "30", "VALIDATOR_RESULT": "success",
            "VALIDATED_ARTIFACT_ID": "10", "SBOM_SIZE": str(len(data)), "SBOM_SHA256": digest,
            "UPLOAD_SHA256": digest}


def metadata(data, artifact_id=10):
    return {"id": artifact_id, "expired": False, "size_in_bytes": len(data),
            "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
            "workflow_run": {"id": 20, "repository_id": 30, "head_repository_id": 30, "head_sha": SHA}}


class StagingHandoffTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.data = b"large-sbom-content\n" * 270000
        self.env = context(self.data)
        self.api = mock.Mock()
        self.api.json.return_value = metadata(self.data)

    def transfer(self):
        path = self.root / "sbom.cdx.json"
        size, digest = staging_handoff.prepare(self.data, path)
        self.assertEqual((size, digest), (len(self.data), self.env["SBOM_SHA256"]))
        return path

    def test_multimegabyte_raw_file_integrity(self):
        path = self.transfer()
        self.assertEqual(staging_handoff.receive(self.env, self.api, self.root), path)
        self.assertEqual(path.read_bytes(), self.data)
        self.api.json.assert_called_once_with("/actions/artifacts/10")

    def test_capture_returns_verified_bytes_not_a_reopened_file(self):
        path = self.transfer()
        captured = staging_handoff.read_verified_sbom(self.env, self.api, self.root)
        path.write_bytes(b"x" * len(self.data))
        self.assertEqual(captured, self.data)
        with self.assertRaisesRegex(ScanError, "digest mismatch"):
            staging_handoff.read_verified_sbom(self.env, self.api, self.root)

    def test_dtrack_artifact_is_verified_as_a_separate_same_run_file(self):
        data = b"projected sbom"
        digest = hashlib.sha256(data).hexdigest()
        env = dict(self.env, DTRACK_ARTIFACT_ID="12", DTRACK_SIZE=str(len(data)),
                   DTRACK_SHA256=digest, DTRACK_UPLOAD_SHA256=digest)
        directory = self.root / "dtrack"
        directory.mkdir()
        (directory / "dtrack.cdx.json").write_bytes(data)
        self.api.json.side_effect = lambda path: (
            metadata(self.data) if path.endswith("/10") else metadata(data, 12))

        received = staging_handoff.read_verified_dtrack_sbom(env, self.api, directory)

        self.assertEqual(received, data)
        self.assertEqual(self.api.json.call_args_list, [
            mock.call("/actions/artifacts/12"),
        ])

        for field, value in (("DTRACK_ARTIFACT_ID", "10"), ("DTRACK_SIZE", ""),
                             ("DTRACK_SHA256", "0" * 64), ("DTRACK_UPLOAD_SHA256", "")):
            with self.subTest(field=field), self.assertRaises(ScanError):
                staging_handoff.read_verified_dtrack_sbom(dict(env, **{field: value}), self.api, directory)

    def test_corrupt_missing_and_wrong_metadata_fail(self):
        path = self.transfer()
        for field, value in (("VALIDATOR_RESULT", "failure"), ("VALIDATOR_RESULT", "skipped"),
                             ("VALIDATED_ARTIFACT_ID", ""), ("SBOM_SIZE", ""),
                             ("SBOM_SIZE", str(git_store.MAX_SBOM + 1)),
                             ("SBOM_SHA256", "0" * 64), ("UPLOAD_SHA256", ""),
                             ("GITHUB_RUN_ATTEMPT", "2"), ("WORKFLOW_SHA", "b" * 40)):
            with self.subTest(field=field), self.assertRaises(ScanError):
                staging_handoff.receive(dict(self.env, **{field: value}), self.api, self.root)
        for field, value in (("id", 11), ("expired", True), ("digest", "sha256:" + "0" * 64),
                             ("size_in_bytes", len(self.data) - 1)):
            self.api.json.return_value = dict(metadata(self.data), **{field: value})
            with self.subTest(field=field), self.assertRaises(ScanError):
                staging_handoff.receive(self.env, self.api, self.root)
        self.api.json.return_value = metadata(self.data)
        path.write_bytes(b"x" * len(self.data))
        with self.assertRaisesRegex(ScanError, "digest mismatch"):
            staging_handoff.receive(self.env, self.api, self.root)
        path.unlink()
        with self.assertRaises(ScanError):
            staging_handoff.receive(self.env, self.api, self.root)

    def test_extra_file_symlink_and_limit_fail(self):
        path = self.transfer()
        other = self.root / "extra"
        other.write_bytes(b"x")
        with self.assertRaises(ScanError):
            staging_handoff.receive(self.env, self.api, self.root)
        path.unlink()
        other.unlink()
        os.symlink("/dev/null", path)
        with self.assertRaises((ScanError, OSError)):
            staging_handoff.receive(self.env, self.api, self.root)
        with self.assertRaisesRegex(ScanError, "32 MiB"):
            staging_handoff.prepare(b"x" * (git_store.MAX_SBOM + 1), self.root / "oversized")


class LargeGitTransportTests(unittest.TestCase):
    def test_large_raw_handoff_through_graphql_http_fake(self):
        data = b"x" * git_store.MAX_SBOM
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sbom.cdx.json"
            staging_handoff.prepare(data, path)
            api = mock.Mock()
            api.json.return_value = metadata(data)
            received = staging_handoff.read_verified_sbom(context(data), api, directory)
            from test_git_store import planned
            http = FakeHTTP()
            client = github_git_client.GitHubGitClient(OWNER_REPO, TOKEN, opener=http)
            store = git_store.GitStore(client)
            initial, scan = planned()
            base = store.read(allow_missing=True)
            initial = store.write(base.commit, initial, initialize=True)
            claimed, fence = store.claim(initial.commit, "scans", scan, 10, 30, "large")
            with self.assertRaisesRegex(git_store.StoreError, "32 MiB"):
                store.commit_scan_unchecked(claimed.commit, fence, 11, received + b"x", ALLOW)
            self.assertEqual(store.read().commit, claimed.commit)
            done = store.commit_scan_unchecked(claimed.commit, fence, 11, received, ALLOW)
            read = store.read(identity=IDENTITY, allowlist=ALLOW)
            self.assertEqual(read.sbom, data)
            self.assertEqual(read.commit, done.commit)
            self.assertEqual(read.state["scans"][scan]["status"], "succeeded")


if __name__ == "__main__":
    unittest.main()
