"""GitHub.com GitStore transport. No credentials, writes, or jobs are activated here.

The caller supplies a trusted repository, token and (optionally) trusted opener.
The default opener uses verified HTTPS, disables environment proxies and rejects
redirects; GitHub Enterprise and custom API URLs are intentionally unsupported.
Timeout is a socket-operation timeout, not an absolute end-to-end deadline.

GraphQL errors, HTTP errors, malformed replies, and transport failures are all
reported as possibly committed (APIError.rejected=False). In particular this
adapter does not assert which GraphQL errors prove a rejected CAS. Callers must
reread and reconcile after *every* mutation error, without a blind retry. GitHub
rate/payload limits, branch rules, token permissions, SHA-1 Git objects, and the
server's implementation of expectedHeadOid remain external dependencies.
"""

import base64
import binascii
import json
import math
import re
import ssl
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.request import (HTTPRedirectHandler, HTTPSHandler, ProxyHandler,
                            Request, build_opener)

from scanner.git_store import APIError, CLOSURE_PATH, MAX_CLOSURES, MAX_SBOM, MAX_STATE, REF, STATE_PATH
from scanner.consumer import FORMAT_PATH, MAX_RECORD
from scanner.scan import REPOSITORY

_API = "https://api.github.com"
_SHA = re.compile(r"[0-9a-f]{40}\Z")
_OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?\Z")
_REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}\Z")
_TOKEN = re.compile(r"[A-Za-z0-9_.-]{1,4096}\Z")
_SBOM = re.compile(r"sboms/docker[.]io/(.+)/sha256-([0-9a-f]{64})/linux/(amd64|arm64)[.]cdx[.]json\Z")
_DTRACK_SBOM = re.compile(
    r"sboms/docker[.]io/(.+)/sha256-([0-9a-f]{64})/linux/(amd64|arm64)[.]dtrack[.]cdx[.]json\Z")
_RECORD = re.compile(r"catalog/v1/records/docker[.]io/(.+)/~/sha256-([0-9a-f]{64})/linux/(amd64|arm64)[.]json\Z")
_DTRACK_RECORD = re.compile(
    r"catalog/v1/dtrack-records/docker[.]io/(.+)/~/sha256-([0-9a-f]{64})/linux/(amd64|arm64)[.]json\Z")
_SMALL_RESPONSE = 1024 * 1024
_TREE_RESPONSE = 32 * 1024 * 1024
_BLOB_RESPONSE = 50 * 1024 * 1024
_MUTATION = """mutation StoreCatalog($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) { commit { oid } }
}"""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _bad_constant(value):
    raise ValueError("Invalid JSON constant")


def _check_sha(value):
    if type(value) is not str or not _SHA.fullmatch(value):
        raise APIError(None, "Invalid Git object ID")
    return value


def _check_path(path):
    if path == STATE_PATH:
        return MAX_STATE
    if path == CLOSURE_PATH:
        return MAX_CLOSURES
    if path == FORMAT_PATH:
        return MAX_RECORD
    if type(path) is not str or len(path) > 400:
        raise APIError(None, "Invalid addition path")
    match = _SBOM.fullmatch(path)
    if match and len(match[1]) <= 255 and REPOSITORY.fullmatch(match[1]):
        return MAX_SBOM
    match = _DTRACK_SBOM.fullmatch(path)
    if match and len(match[1]) <= 255 and REPOSITORY.fullmatch(match[1]):
        return MAX_SBOM
    match = _RECORD.fullmatch(path)
    if not match or len(match[1]) > 255 or not REPOSITORY.fullmatch(match[1]):
        match = _DTRACK_RECORD.fullmatch(path)
        if not match or len(match[1]) > 255 or not REPOSITORY.fullmatch(match[1]):
            raise APIError(None, "Invalid addition path")
    return MAX_RECORD


def _additions(items):
    if type(items) is not list or not 1 <= len(items) <= MAX_STATE + 2:
        raise APIError(None, "Invalid additions")
    paths = set()
    result = []
    for item in items:
        if type(item) is not dict or set(item) != {"path", "contents"}:
            raise APIError(None, "Invalid addition")
        path = item["path"]
        limit = _check_path(path)
        content = item["contents"]
        if (path in paths or type(content) is not str
                or len(content) > 4 * ((limit + 2) // 3)):
            raise APIError(None, "Invalid addition contents")
        try:
            raw = base64.b64decode(content, validate=True)
        except (ValueError, binascii.Error):
            raise APIError(None, "Invalid addition encoding") from None
        if (len(raw) > limit or (path != STATE_PATH and not raw)
                or base64.b64encode(raw).decode("ascii") != content):
            raise APIError(None, "Invalid addition contents")
        paths.add(path)
        result.append({"path": path, "contents": content})
    if STATE_PATH not in paths:
        raise APIError(None, "State addition required")
    if (sum(1 for path in paths if _SBOM.fullmatch(path)) > 1
            or sum(1 for path in paths if _DTRACK_SBOM.fullmatch(path)) > 1):
        raise APIError(None, "At most one full and one DTrack SBOM addition are allowed")
    return result


class GitHubGitClient:
    """Implementation of scanner.git_store.Client against fixed github.com endpoints.

    ``opener``, if supplied, is trusted with the token and request body. It is
    intended for tests or an equally strict transport, not untrusted input.
    No request is made by constructing this object.
    """

    def __init__(self, repository, token, *, timeout=15, opener=None):
        if type(repository) is not str or repository.count("/") != 1:
            raise ValueError("Invalid repository")
        owner, repo = repository.split("/")
        if not _OWNER.fullmatch(owner) or not _REPO.fullmatch(repo) or repo in (".", ".."):
            raise ValueError("Invalid repository")
        if type(token) is not str or not _TOKEN.fullmatch(token):
            raise ValueError("Invalid token")
        if (type(timeout) not in (int, float) or not math.isfinite(timeout)
                or not 0 < timeout <= 60):
            raise ValueError("Invalid socket timeout")
        self._repository = repository
        self._repo_url = _API + "/repos/" + repository
        self._token = token
        self._timeout = timeout
        self._opener = opener if opener is not None else build_opener(
            ProxyHandler({}), _NoRedirect(), HTTPSHandler(context=ssl.create_default_context()))

    def _request(self, method, url, *, body=None, limit=_SMALL_RESPONSE):
        prefix = self._repo_url + "/git/"
        allowed_get = (method == "GET" and type(url) is str and url.startswith(prefix)
                       and (url == prefix + "ref/heads/catalog-data"
                            or re.fullmatch(r"(?:commits|trees|blobs)/[0-9a-f]{40}",
                                            url[len(prefix):]) is not None))
        if not allowed_get and not (method == "POST" and url == _API + "/graphql"):
            raise APIError(None, "Invalid GitHub endpoint")
        headers = {"Accept": "application/vnd.github+json", "Accept-Encoding": "identity",
                   "Authorization": "Bearer " + self._token, "User-Agent": "image-sbom-catalog",
                   "X-GitHub-Api-Version": "2022-11-28"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = Request(url, data=body, headers=headers, method=method)
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                status = response.getcode()
                if status != 200:
                    raise APIError(status if type(status) is int else None)
                encoding = response.headers.get("Content-Encoding", "identity").strip().lower()
                if encoding not in ("", "identity"):
                    raise APIError(status, "Unexpected response encoding")
                content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
                if content_type not in ("application/json", "application/vnd.github+json",
                                        "application/graphql-response+json"):
                    raise APIError(status, "Unexpected response type")
                length = response.headers.get("Content-Length")
                if length is not None and (not length.isascii() or not length.isdecimal()
                                           or len(length) > 10 or int(length) > limit):
                    raise APIError(status, "Response too large or invalid length")
                raw = response.read(limit + 1)
                if type(raw) is not bytes or len(raw) > limit:
                    raise APIError(status, "Response too large")
                if length is not None and len(raw) != int(length):
                    raise APIError(status, "Incomplete response")
        except APIError:
            raise
        except HTTPError as exc:
            raise APIError(exc.code if type(exc.code) is int else None) from None
        except (OSError, HTTPException, ValueError, TypeError):
            raise APIError(None, "GitHub transport failure") from None
        try:
            result = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                                parse_constant=_bad_constant)
        except (ValueError, UnicodeError, RecursionError):
            raise APIError(status, "Invalid JSON response") from None
        if type(result) is not dict:
            raise APIError(status, "Invalid JSON response")
        return result

    def get_ref(self, ref):
        if ref != REF or type(ref) is not str:
            raise APIError(None, "Invalid ref")
        return self._request("GET", self._repo_url + "/git/ref/heads/catalog-data")

    def get_commit(self, sha):
        return self._request("GET", self._repo_url + "/git/commits/" + _check_sha(sha))

    def get_tree(self, sha):
        return self._request("GET", self._repo_url + "/git/trees/" + _check_sha(sha),
                             limit=_TREE_RESPONSE)

    def get_blob(self, sha):
        return self._request("GET", self._repo_url + "/git/blobs/" + _check_sha(sha),
                             limit=_BLOB_RESPONSE)

    def create_commit_on_branch(self, ref, expected_head_oid, additions, message):
        if type(ref) is not str or ref != REF:
            raise APIError(None, "Invalid ref")
        _check_sha(expected_head_oid)
        if (type(message) is not str or not 1 <= len(message) <= 256
                or any(ord(char) < 32 or ord(char) > 126 for char in message)):
            raise APIError(None, "Invalid commit message")
        payload = {"query": _MUTATION, "variables": {"input": {
            "branch": {"repositoryNameWithOwner": self._repository, "branchName": "catalog-data"},
            "expectedHeadOid": expected_head_oid, "message": {"headline": message},
            "fileChanges": {"additions": _additions(additions)},
        }}}
        body = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        result = self._request("POST", _API + "/graphql", body=body)
        if "errors" in result:
            raise APIError(200, "GraphQL mutation failed or outcome unknown")
        try:
            data = result["data"]
            mutation = data["createCommitOnBranch"]
            oid = mutation["commit"]["oid"]
        except (KeyError, TypeError):
            raise APIError(200, "Invalid mutation response; outcome unknown") from None
        _check_sha(oid)
        if type(data) is not dict or type(mutation) is not dict:
            raise APIError(200, "Invalid mutation response; outcome unknown")
        return mutation
