"""Git protocol CAS backend; not an enabled publisher or authorization policy.

Commits are constructed from the expected parent in an isolated bare repository.
The explicit lease and Git's receive-pack old-OID check fence concurrent writers.
No data-branch file is checked out or executed. As with the GraphQL backend,
branch rewinds/ABA must be prohibited independently. Any push error has an
unknown outcome and requires a fresh read and reconciliation.
"""

import base64
import os
from pathlib import Path
import subprocess
import tempfile

from scanner.git_store import APIError, REF
from scanner.github_git_client import GitHubGitClient, _additions, _check_sha


class GitHubGitPushClient(GitHubGitClient):
    """Trusted, opt-in alternative for atomic commits that exceed API limits."""

    def __init__(self, repository, token, *, git_executable, git_exec_path,
                 timeout=15, opener=None, git_timeout=300):
        super().__init__(repository, token, timeout=timeout, opener=opener)
        if (type(git_executable) is not str or not os.path.isabs(git_executable)
                or "\0" in git_executable or type(git_exec_path) is not str
                or not os.path.isabs(git_exec_path) or "\0" in git_exec_path
                or type(git_timeout) not in (int, float)
                or not 0 < git_timeout <= 600):
            raise ValueError("Trusted absolute Git executable and helper paths and a valid timeout are required")
        self._git_executable = git_executable
        self._git_exec_path = git_exec_path
        self._git_timeout = git_timeout

    def _remote_ref(self):
        return REF

    def create_commit_on_branch(self, ref, expected_head_oid, additions, message):
        if type(ref) is not str or ref != REF:
            raise APIError(None, "Invalid ref")
        expected = _check_sha(expected_head_oid)
        if (type(message) is not str or not 1 <= len(message) <= 256
                or any(ord(char) < 32 or ord(char) > 126 for char in message)):
            raise APIError(None, "Invalid commit message")
        additions = _additions(additions)
        remote_ref = self._remote_ref()
        remote_url = "https://github.com/" + self._repository + ".git"

        with tempfile.TemporaryDirectory(prefix="sbom-git-") as directory:
            gitdir = str(Path(directory) / "repo.git")
            credentials = base64.b64encode(("x-access-token:" + self._token).encode("ascii")).decode("ascii")
            env = {"PATH": os.defpath, "HOME": directory, "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
                   "GIT_ALLOW_PROTOCOL": "https", "GIT_EXEC_PATH": self._git_exec_path,
                   "GIT_CONFIG_COUNT": "2",
                   "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
                   "GIT_CONFIG_VALUE_0": "AUTHORIZATION: basic " + credentials,
                   "GIT_CONFIG_KEY_1": "http.followRedirects", "GIT_CONFIG_VALUE_1": "false",
                   "GIT_AUTHOR_NAME": "Image SBOM catalog", "GIT_AUTHOR_EMAIL": "noreply@github.com",
                   "GIT_COMMITTER_NAME": "Image SBOM catalog", "GIT_COMMITTER_EMAIL": "noreply@github.com"}

            def run(args, data=None):
                try:
                    result = subprocess.run([self._git_executable, *args], input=data, env=env,
                                            cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                            timeout=self._git_timeout, check=False)
                except (OSError, subprocess.SubprocessError):
                    raise APIError(None, "Git operation failed or outcome unknown") from None
                if result.returncode != 0:
                    raise APIError(None, "Git operation failed or outcome unknown")
                return result.stdout

            def oid(args, data=None):
                try:
                    return _check_sha(run(args, data).decode("ascii").strip())
                except UnicodeError:
                    raise APIError(None, "Invalid Git object ID") from None

            run(["init", "--bare", "--quiet", "--template=", gitdir])
            git = ["--git-dir=" + gitdir]
            run(git + ["fetch", "--quiet", "--no-tags", "--no-recurse-submodules",
                       remote_url, "+" + remote_ref + ":refs/sbom/base"])
            if oid(git + ["rev-parse", "--verify", "refs/sbom/base"]) != expected:
                raise APIError(None, "Data branch changed; reread before retrying")
            run(git + ["read-tree", expected])
            for entry in additions:
                blob = oid(git + ["hash-object", "-w", "--stdin"],
                           base64.b64decode(entry["contents"], validate=True))
                run(git + ["update-index", "--add", "--cacheinfo", "100644," + blob + "," + entry["path"]])
            tree = oid(git + ["write-tree"])
            commit = oid(git + ["commit-tree", tree, "-p", expected, "-m", message])
            run(git + ["push", "--quiet", "--no-verify",
                       "--force-with-lease=" + remote_ref + ":" + expected,
                       remote_url, commit + ":" + remote_ref])
            return {"commit": {"oid": commit}}
