import base64
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from scanner import consumer, git_store, github_git_push
from test_git_store import IDENTITY, PATH


EXPECTED = "a" * 40
BLOB = "b" * 40
TREE = "c" * 40
COMMIT = "d" * 40
TOKEN = "ghs_sensitive"
ADDITIONS = [{"path": git_store.STATE_PATH, "contents": base64.b64encode(b"state").decode()}]


class GitPushTests(unittest.TestCase):
    def setUp(self):
        self.client = github_git_push.GitHubGitPushClient(
            "owner/repo", TOKEN, git_executable="/trusted/git", git_exec_path="/trusted/git-core")
        self.calls = []
        self.remote = EXPECTED
        self.failed_command = None

    def git(self, args, **kwargs):
        self.calls.append((args, kwargs))
        if self.failed_command and self.failed_command in args:
            return subprocess.CompletedProcess(args, 1, b"", b"failure with " + TOKEN.encode())
        outputs = {"rev-parse": self.remote, "hash-object": BLOB,
                   "write-tree": TREE, "commit-tree": COMMIT}
        out = next((value.encode() + b"\n" for command, value in outputs.items() if command in args), b"")
        return subprocess.CompletedProcess(args, 0, out, b"")

    def test_builds_expected_parent_and_pushes_with_exact_lease(self):
        with mock.patch("scanner.github_git_push.subprocess.run", side_effect=self.git):
            result = self.client.create_commit_on_branch(git_store.REF, EXPECTED, ADDITIONS, "Update catalog data")
        self.assertEqual(result, {"commit": {"oid": COMMIT}})
        commit = next(args for args, _ in self.calls if "commit-tree" in args)
        self.assertEqual(commit[commit.index("-p") + 1], EXPECTED)
        push = next(args for args, _ in self.calls if "push" in args)
        self.assertIn("--force-with-lease=" + git_store.REF + ":" + EXPECTED, push)
        self.assertIn(COMMIT + ":" + git_store.REF, push)
        self.assertNotIn("--force", push)
        for args, kwargs in self.calls:
            self.assertNotIn(TOKEN, " ".join(args))
            self.assertNotIn("GIT_ASKPASS", kwargs["env"])
            self.assertEqual(kwargs["env"]["GIT_CONFIG_VALUE_1"], "false")
            self.assertEqual(kwargs["env"]["GIT_ALLOW_PROTOCOL"], "https")
            self.assertEqual(kwargs["env"]["GIT_EXEC_PATH"], "/trusted/git-core")

    def test_changed_head_never_pushes_and_failures_are_unknown(self):
        self.remote = "e" * 40
        with mock.patch("scanner.github_git_push.subprocess.run", side_effect=self.git):
            with self.assertRaises(git_store.APIError) as error:
                self.client.create_commit_on_branch(git_store.REF, EXPECTED, ADDITIONS, "Update")
        self.assertFalse(error.exception.rejected)
        self.assertFalse(any("push" in args for args, _ in self.calls))
        self.calls.clear()
        self.remote, self.failed_command = EXPECTED, "push"
        with mock.patch("scanner.github_git_push.subprocess.run", side_effect=self.git):
            with self.assertRaises(git_store.APIError) as error:
                self.client.create_commit_on_branch(git_store.REF, EXPECTED, ADDITIONS, "Update")
        self.assertFalse(error.exception.rejected)
        self.assertNotIn(TOKEN, str(error.exception))

    def test_bad_arguments_fail_before_git_execution(self):
        bad = [(git_store.REF + "/evil", EXPECTED, ADDITIONS, "Update"),
               (git_store.REF, "bad", ADDITIONS, "Update"),
               (git_store.REF, EXPECTED, [{"path": "../bad", "contents": "eA=="}], "Update"),
               (git_store.REF, EXPECTED, ADDITIONS, "invalid\nmessage")]
        with mock.patch("scanner.github_git_push.subprocess.run") as run:
            for args in bad:
                with self.subTest(args=args), self.assertRaises(git_store.APIError):
                    self.client.create_commit_on_branch(*args)
            run.assert_not_called()
        with self.assertRaises(ValueError):
            github_git_push.GitHubGitPushClient("owner/repo", TOKEN, git_executable="git",
                                               git_exec_path="/trusted/git-core")


class LocalGitPushTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("git"), "git is required")
    def test_real_git_atomically_pushes_limit_sized_sbom_and_public_record(self):
        executable = os.path.abspath(shutil.which("git"))
        execute = subprocess.run
        exec_path = execute([executable, "--exec-path"], check=True, stdout=subprocess.PIPE).stdout.decode().strip()
        env = dict(os.environ, GIT_AUTHOR_NAME="test", GIT_AUTHOR_EMAIL="test@example.invalid",
                   GIT_COMMITTER_NAME="test", GIT_COMMITTER_EMAIL="test@example.invalid")
        with tempfile.TemporaryDirectory() as directory:
            remote = str(Path(directory) / "remote.git")
            execute([executable, "init", "--bare", "--quiet", remote], check=True, env=env)

            def bare(*args, data=None):
                return execute([executable, "--git-dir=" + remote, *args], input=data, env=env,
                               check=True, stdout=subprocess.PIPE).stdout

            tree = bare("mktree", data=b"").decode().strip()
            parent = bare("commit-tree", tree, "-m", "initial").decode().strip()
            bare("update-ref", git_store.REF, parent)
            sbom = b"x" * git_store.MAX_SBOM
            record_path, _ = consumer.paths(IDENTITY)
            entries = [(git_store.STATE_PATH, b"state"), (consumer.FORMAT_PATH, consumer.FORMAT_CONTENT),
                       (record_path, consumer.encode_record(IDENTITY, "succeeded", sbom)), (PATH, sbom)]
            additions = [{"path": path, "contents": base64.b64encode(data).decode()} for path, data in entries]
            client = github_git_push.GitHubGitPushClient(
                "owner/repo", TOKEN, git_executable=executable, git_exec_path=exec_path)

            def local_git(args, **kwargs):
                args = [remote if value == "https://github.com/owner/repo.git" else value for value in args]
                kwargs["env"] = dict(kwargs["env"], GIT_ALLOW_PROTOCOL="file")
                return execute(args, **kwargs)

            with mock.patch("scanner.github_git_push.subprocess.run", side_effect=local_git):
                result = client.create_commit_on_branch(git_store.REF, parent, additions, "Update catalog data")
                with self.assertRaises(git_store.APIError):
                    client.create_commit_on_branch(git_store.REF, parent, additions, "Update catalog data")
            commit = result["commit"]["oid"]
            self.assertEqual(bare("rev-parse", git_store.REF).decode().strip(), commit)
            self.assertEqual(bare("rev-parse", commit + "^").decode().strip(), parent)
            for path, expected in entries:
                self.assertEqual(bare("show", commit + ":" + path), expected)


if __name__ == "__main__":
    unittest.main()
