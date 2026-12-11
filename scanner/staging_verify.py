"""Staging-only same-run binding demonstration; never authorizes publication.

The running workflow SHA is not independently authorized by a protected-commit
policy. Thus even successful same-run output, REST consistency and bundle
checks cannot establish publishable scan provenance. This module always fails closed.
It is intended only to be called by the downstream job, whose artifact ID
comes directly from needs.primary.outputs, not an external caller or artifact.
"""

import io
import json
import os
import re
import subprocess
import sys
from datetime import timezone
from email.utils import parsedate_to_datetime
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from scanner.artifact import (COMMIT, select_producer_job, verify_archive_digest,
                              verify_artifact_metadata, verify_first_attempt_run)
from scanner.bundle import MAX_ARCHIVE_BYTES, validate_bundle
from scanner.scan import ROOT, ScanError, no_duplicate_keys, validate_request


WORKFLOW_PATH = ".github/workflows/issue-scan-staging.yml"
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
NUMBER = re.compile(r"[1-9][0-9]{0,19}\Z")
LIMIT = 2 * 1024 * 1024
NO_PROOF = ("No publishable provenance: the workflow commit lacks independent protected-commit "
            "authorization. Staging only; nothing published.")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GitHub:
    """Authenticated GitHub.com REST reads, with no credential-bearing redirects."""

    def __init__(self, repository, token):
        if not isinstance(repository, str) or not REPOSITORY.fullmatch(repository) or not token:
            raise ScanError("Missing or invalid GitHub API credentials or repository")
        self.base = "https://api.github.com/repos/" + repository
        self.token = token
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def _api(self, path):
        return Request(self.base + path, headers={"Authorization": "Bearer " + self.token,
                       "Accept": "application/vnd.github+json", "User-Agent": "sbom-staging",
                       "X-GitHub-Api-Version": "2022-11-28"})

    def json(self, path):
        with self.opener.open(self._api(path), timeout=30) as response:
            raw = response.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ScanError("Oversized GitHub API response")
        return json.loads(raw, object_pairs_hook=no_duplicate_keys)

    def server_time(self):
        """Read GitHub's HTTPS Date header for recovery scheduling, not fencing."""
        request = self._api("")
        request.add_header("Cache-Control", "no-cache, no-store")
        request.add_header("Pragma", "no-cache")
        with self.opener.open(request, timeout=30) as response:
            if response.getcode() != 200 or response.headers.get("Age", "0") != "0":
                raise ScanError("Untrusted or cached GitHub server time")
            dates = response.headers.get_all("Date", [])
            if len(dates) != 1:
                raise ScanError("Missing or ambiguous GitHub server time")
            try:
                timestamp = parsedate_to_datetime(dates[0])
                if timestamp.tzinfo is None or timestamp.utcoffset() != timezone.utc.utcoffset(timestamp):
                    raise ValueError("Non-UTC date")
                seconds = int(timestamp.timestamp())
            except (AttributeError, TypeError, ValueError, OverflowError, OSError):
                raise ScanError("Invalid GitHub server time") from None
            if seconds < 0:
                raise ScanError("Invalid GitHub server time")
            return seconds

    def archive(self, artifact_id):
        try:
            with self.opener.open(self._api("/actions/artifacts/{}/zip".format(artifact_id)),
                                  timeout=30):
                raise ScanError("Expected artifact download redirect")
        except HTTPError as exc:
            if exc.code != 302:
                raise
            location = exc.headers.get("Location", "")
        url = urlsplit(location)
        host = (url.hostname or "").lower()
        if (url.scheme != "https" or url.username is not None or url.password is not None
                or url.port not in (None, 443)
                or not (host.endswith(".blob.core.windows.net")
                        or host.endswith(".actions.githubusercontent.com"))):
            raise ScanError("Untrusted artifact download location")
        # A fresh request carries no GitHub token. Further redirects fail closed.
        with self.opener.open(Request(location, headers={"User-Agent": "sbom-staging"}),
                              timeout=30) as response:
            raw = response.read(MAX_ARCHIVE_BYTES + 1)
        if len(raw) > MAX_ARCHIVE_BYTES:
            raise ScanError("Artifact archive too large")
        return raw


def number(value):
    if not isinstance(value, str) or not NUMBER.fullmatch(value):
        raise ScanError("Invalid run, repository, or artifact ID")
    return int(value)


def _validated_staging_sbom(env, api, allowlist, *, events=("issues",), workflow_path=WORKFLOW_PATH):
    """Return parsed bundle SBOM for read-only staging, not provenance."""
    repo = env.get("GITHUB_REPOSITORY")
    sha = env.get("WORKFLOW_SHA")
    if (not isinstance(repo, str) or not REPOSITORY.fullmatch(repo)
            or not isinstance(sha, str) or not COMMIT.fullmatch(sha)
            or sha != env.get("GITHUB_SHA")
            or env.get("WORKFLOW_REF") != repo + "/" + workflow_path + "@refs/heads/main"
            or env.get("GITHUB_REF") != "refs/heads/main"
            or env.get("GITHUB_EVENT_NAME") not in events
            or env.get("GITHUB_RUN_ATTEMPT") != "1"
            or env.get("PRODUCER_RESULT") != "success"):
        raise ScanError("Invalid same-run workflow context")
    run_id = number(env.get("GITHUB_RUN_ID"))
    repo_id = number(env.get("GITHUB_REPOSITORY_ID"))
    artifact_id = number(env.get("PRODUCER_ARTIFACT_ID"))
    identity = tuple(env.get(key) for key in ("IMAGE_REGISTRY", "IMAGE_REPOSITORY",
                                               "IMAGE_MANIFEST_DIGEST", "IMAGE_PLATFORM"))
    if any(not isinstance(value, str) for value in identity):
        raise ScanError("Missing scan identity")
    validate_request(*identity, allowlist)

    workflow = api.json("/actions/workflows/" + workflow_path.rsplit("/", 1)[-1])
    if (not isinstance(workflow, dict) or type(workflow.get("id")) is not int
            or workflow["id"] <= 0 or workflow.get("path") != workflow_path):
        raise ScanError("Unexpected workflow metadata")
    run = api.json("/actions/runs/{}".format(run_id))
    verify_first_attempt_run(run, run_id, workflow["id"], workflow_path, repo_id, sha,
                             env.get("GITHUB_EVENT_NAME"))
    pages = []
    for page in range(1, 102):
        result = api.json("/actions/runs/{}/attempts/1/jobs?per_page=100&page={}".format(run_id, page))
        if (not isinstance(result, dict) or type(result.get("total_count")) is not int
                or not 0 <= result["total_count"] <= 10000 or not isinstance(result.get("jobs"), list)
                or len(result["jobs"]) != min(100, max(0, result["total_count"] - (page - 1) * 100))):
            raise ScanError("Incomplete attempt-one job listing")
        pages.append(result)
        if page * 100 >= result["total_count"]:
            break
    else:
        raise ScanError("Too many job pages")
    select_producer_job(pages, run_id, sha, "primary")
    artifact = api.json("/actions/artifacts/{}".format(artifact_id))
    digest = verify_artifact_metadata(artifact, artifact_id, run_id, repo_id, sha)
    archive = api.archive(artifact_id)
    if not isinstance(archive, bytes) or len(archive) > MAX_ARCHIVE_BYTES:
        raise ScanError("Invalid artifact archive")
    verify_archive_digest(io.BytesIO(archive), digest)
    return validate_bundle(io.BytesIO(archive), digest, *identity, allowlist)


def check_staging(env, api, allowlist):
    """Check same-run consistency then fail: these checks are not provenance."""
    _validated_staging_sbom(env, api, allowlist)
    raise ScanError(NO_PROOF)


def main():
    try:
        with (ROOT / "config/image-allowlist.json").open(encoding="utf-8") as file:
            allowlist = json.load(file, object_pairs_hook=no_duplicate_keys)
        api = GitHub(os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GH_TOKEN"))
        check_staging(os.environ, api, allowlist)
    except (ScanError, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        # Do not print API exception messages: signed download URLs may occur in them.
        message = str(exc) if isinstance(exc, ScanError) else "GitHub API or staging verification failed"
        print(message, file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
