import base64
import json
import ssl
import unittest
from email.message import Message
from unittest import mock
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler

from scanner import consumer, git_store, github_git_client, intake, state
from test_git_store import FakeGitHub, ALLOW, IDENTITY, PATH, planned


TOKEN = "ghs_example_token"
OWNER_REPO = "example-org/catalog"


class Response:
    def __init__(self, value=None, *, status=200, raw=None, headers=None):
        self.status = status
        self.raw = raw if raw is not None else json.dumps(value).encode()
        self.headers = Message()
        for key, value in (headers or {"Content-Type": "application/json"}).items():
            self.headers[key] = value
        self.read_size = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def getcode(self):
        return self.status

    def read(self, size):
        self.read_size = size
        return self.raw[:size]


class FakeHTTP:
    """HTTP request boundary around immutable fake Git objects and atomic CAS."""

    def __init__(self):
        self.git = FakeGitHub()
        self.requests = []
        self.next_response = None
        self.next_exception = None
        self.timeout_after_commit = False

    def open(self, request, timeout):
        self.requests.append((request, timeout))
        if self.next_exception:
            exc, self.next_exception = self.next_exception, None
            raise exc
        if self.next_response is not None:
            response, self.next_response = self.next_response, None
            return response
        parsed = urlsplit(request.full_url)
        if (parsed.scheme, parsed.netloc, parsed.query, parsed.fragment) != ("https", "api.github.com", "", ""):
            raise AssertionError("Unexpected endpoint")
        if request.get_header("Authorization") != "Bearer " + TOKEN:
            raise AssertionError("Unexpected token")
        if request.method == "POST" and parsed.path == "/graphql":
            obj = json.loads(request.data)
            if "createCommitOnBranch" not in obj["query"]:
                raise AssertionError("Unexpected mutation")
            inp = obj["variables"]["input"]
            if inp["branch"] != {"repositoryNameWithOwner": OWNER_REPO, "branchName": "catalog-data"}:
                raise AssertionError("Unexpected branch")
            try:
                result = self.git.create_commit_on_branch(
                    git_store.REF, inp["expectedHeadOid"], inp["fileChanges"]["additions"],
                    inp["message"]["headline"])
            except git_store.APIError:
                return Response({"data": {"createCommitOnBranch": None},
                                 "errors": [{"type": "STALE_DATA", "message": "head mismatch"}]})
            if self.timeout_after_commit:
                self.timeout_after_commit = False
                raise TimeoutError("sensitive transport error")
            return Response({"data": {"createCommitOnBranch": result}})
        prefix = "/repos/" + OWNER_REPO + "/git/"
        if request.method != "GET" or not parsed.path.startswith(prefix):
            raise AssertionError("Unexpected HTTP request")
        path = parsed.path[len(prefix):]
        if path == "ref/heads/catalog-data":
            return Response(self.git.get_ref(git_store.REF))
        kind, sha = path.split("/")
        return Response({"commits": self.git.get_commit, "trees": self.git.get_tree,
                         "blobs": self.git.get_blob}[kind](sha))


class GitHubGitClientTests(unittest.TestCase):
    def setUp(self):
        self.http = FakeHTTP()
        self.client = github_git_client.GitHubGitClient(OWNER_REPO, TOKEN, opener=self.http, timeout=7)
        self.store = git_store.GitStore(self.client)

    def initialize(self):
        initial, scan = planned()
        base = self.store.read(allow_missing=True)
        return self.store.write(base.commit, initial, initialize=True), scan

    def test_end_to_end_atomic_commit_and_immutable_reads(self):
        initial, scan = self.initialize()
        running, fence = state.claim(initial.state, "scans", scan, 10, 30, "claim-1")
        running_snapshot = self.store.write(initial.commit, running)
        done = self.store.commit_scan_unchecked(running_snapshot.commit, fence, 11, b"sample", ALLOW,
                                                dtrack_sbom=b"projected")
        read = self.store.read(identity=IDENTITY, allowlist=ALLOW)
        self.assertEqual((read.commit, read.sbom), (done.commit, b"sample"))
        self.assertEqual(read.state["scans"][scan]["status"], "succeeded")
        mutations = [request for request, _ in self.http.requests if request.method == "POST"]
        payload = json.loads(mutations[-1].data)["variables"]["input"]
        self.assertEqual(payload["expectedHeadOid"], running_snapshot.commit)
        self.assertEqual({a["path"] for a in payload["fileChanges"]["additions"]},
                         {git_store.STATE_PATH, PATH, consumer.paths(IDENTITY)[0],
                          *consumer.dtrack_paths(IDENTITY)})
        self.assertEqual(self.http.git.commits[done.commit]["parents"], [{"sha": running_snapshot.commit}])
        for request, timeout in self.http.requests:
            self.assertEqual(timeout, 7)
            self.assertEqual(request.get_header("Accept-encoding"), "identity")
            self.assertTrue(request.full_url.startswith("https://api.github.com/"))

    def test_closure_ledger_through_git_api_and_legacy_state_write(self):
        initial, _ = self.initialize()
        intent = {"1": {"commit": initial.commit, "run": 20}}
        reserved = self.store.write(initial.commit, initial.state, closure_intents=intent)
        self.assertEqual(self.store.read_closure_intents(reserved.commit, reserved.state), intent)
        legacy = self.store.write(reserved.commit, reserved.state)
        self.assertEqual(self.store.read_closure_intents(legacy.commit, legacy.state), intent)
        payload = json.loads([request for request, _ in self.http.requests
                              if request.method == "POST"][-2].data)["variables"]["input"]
        self.assertEqual({item["path"] for item in payload["fileChanges"]["additions"]},
                         {git_store.STATE_PATH, git_store.CLOSURE_PATH})

    def test_stale_graphql_and_partial_errors_are_unknown_not_conflicts(self):
        initial, scan = self.initialize()
        first, _ = state.claim(initial.state, "scans", scan, 10, 30, "first")
        self.store.write(initial.commit, first)
        second, _ = state.claim(initial.state, "scans", scan, 10, 30, "second")
        with self.assertRaises(git_store.StoreError) as error:
            self.store.write(initial.commit, second)
        self.assertNotIsInstance(error.exception, git_store.Conflict)
        self.assertIsInstance(error.exception.__cause__, git_store.APIError)
        self.assertFalse(error.exception.__cause__.rejected)
        for data in ({"data": {"createCommitOnBranch": {"commit": {"oid": "a" * 40}}},
                      "errors": [{"message": "possibly partial"}]},
                     {"data": {"createCommitOnBranch": None}},
                     {"data": {"createCommitOnBranch": {"commit": {"oid": "bad"}}}}):
            with self.subTest(data=data):
                self.http.next_response = Response(data)
                with self.assertRaises(git_store.APIError) as exc:
                    self.client.create_commit_on_branch(git_store.REF, "a" * 40,
                        [{"path": git_store.STATE_PATH, "contents": "e30="}], "Test")
                self.assertFalse(exc.exception.rejected)

    def test_lost_response_requires_reread(self):
        initial, scan = self.initialize()
        running, _ = state.claim(initial.state, "scans", scan, 10, 20, "claim")
        self.http.timeout_after_commit = True
        with self.assertRaises(git_store.StoreError) as error:
            self.store.write(initial.commit, running)
        self.assertNotIsInstance(error.exception, git_store.Conflict)
        self.assertEqual(self.store.read().state, running)

    def test_intake_reconciles_lost_response_without_a_duplicate_commit(self):
        base = self.store.read(allow_missing=True)
        self.store.write(base.commit, state.new_state(), initialize=True)
        event = {"action": "opened", "sender": {"type": "Bot", "id": 5},
                 "issue": {"number": 1, "user": {"type": "Bot", "id": 5},
                           "body": json.dumps(IDENTITY)}}
        self.http.timeout_after_commit = True
        persisted = intake.persist_opening(self.store, event, 5, ALLOW, 10)
        self.assertEqual(persisted.commit, self.store.read().commit)
        self.assertIn("1", persisted.state["issues"])
        count = self.http.git.calls
        replay = intake.persist_opening(self.store, event, 5, ALLOW, 11)
        self.assertIn("1", replay.state["issues"])
        self.assertEqual(self.http.git.calls, count)

    def test_recovery_fences_stale_completion_through_http_adapter(self):
        base, scan = self.initialize()
        claimed, token = self.store.claim(base.commit, "scans", scan, 10, 20, "claim")
        recovered = self.store.recover(claimed.commit, "scans", scan, 30)
        with self.assertRaises(git_store.StoreError):
            self.store.commit_scan_unchecked(claimed.commit, token, 31, b"stale", ALLOW)
        observed = self.store.read(identity=IDENTITY, allowlist=ALLOW)
        self.assertEqual(observed.commit, recovered.commit)
        self.assertIsNone(observed.sbom)

    def test_safe_endpoints_token_repo_and_no_request_on_invalid_input(self):
        for repo in ("x/y/extra", "../repo", "x/..", "x/repo?token=foo", "x@evil/repo", "a/", "x/ü"):
            with self.subTest(repo=repo), self.assertRaises(ValueError):
                github_git_client.GitHubGitClient(repo, TOKEN, opener=self.http)
        for token in ("", "hello\r\nAuthorization: X", "hello secret", "abc/def", "ü"):
            with self.subTest(token=token), self.assertRaises(ValueError):
                github_git_client.GitHubGitClient(OWNER_REPO, token, opener=self.http)
        for timeout in (0, -1, True, float("nan"), float("inf"), 61):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                github_git_client.GitHubGitClient(OWNER_REPO, TOKEN, opener=self.http, timeout=timeout)
        bad_calls = [lambda: self.client.get_ref("refs/heads/catalog-data/../../other"),
                     lambda: self.client.get_blob("a" * 40 + "?x"),
                     lambda: self.client.get_tree("A" * 40),
                     lambda: self.client.get_commit("/../../x"),
                     lambda: self.client._request("GET", "https://api.github.com@evil.invalid/git/x"),
                     lambda: self.client._request("POST", "https://api.github.com/graphql?token=x"),
                     lambda: self.client.create_commit_on_branch(git_store.REF, "a" * 40,
                         [{"path": "../state", "contents": "e30="}], "Test"),
                     lambda: self.client.create_commit_on_branch(git_store.REF, "a" * 40,
                         [{"path": git_store.STATE_PATH, "contents": "!!"}], "Test")]
        for call in bad_calls:
            with self.assertRaises(git_store.APIError):
                call()
        self.assertFalse(self.http.requests)

    def test_default_transport_disables_redirects_and_environment_proxy(self):
        client = github_git_client.GitHubGitClient(OWNER_REPO, TOKEN)
        handlers = client._opener.handlers
        self.assertTrue(any(isinstance(h, github_git_client._NoRedirect) for h in handlers))
        self.assertFalse(any(type(h) is HTTPRedirectHandler for h in handlers))
        self.assertFalse(any(isinstance(h, ProxyHandler) for h in handlers))
        https = next(h for h in handlers if isinstance(h, HTTPSHandler))
        self.assertTrue(https._context.check_hostname)
        self.assertEqual(https._context.verify_mode, ssl.CERT_REQUIRED)
        self.assertIsNone(github_git_client._NoRedirect().redirect_request(None, None, 302, "", {},
                                                                          "https://evil.invalid"))

    def test_response_limits_content_and_json(self):
        bad = [Response(raw=b"{}", headers={"Content-Type": "application/json", "Content-Length": "9999999999"}),
               Response(raw=b"{}", headers={"Content-Type": "application/json", "Content-Length": "3"}),
               Response(raw=b"{}", headers={"Content-Type": "text/html"}),
               Response(raw=b"{}", headers={"Content-Type": "application/json", "Content-Encoding": "gzip"}),
               Response(raw=b'{"a":1,"a":2}'), Response(raw=b'{"a": NaN}'),
               Response(raw=b'\xff'), Response(raw=b'[]'), Response(status=302)]
        for response in bad:
            with self.subTest(raw=response.raw, status=response.status):
                self.http.next_response = response
                with self.assertRaises(git_store.APIError):
                    self.client.get_ref(git_store.REF)
        response = Response(raw=b"x" * 1025)
        self.http.next_response = response
        with self.assertRaises(git_store.APIError):
            self.client._request("GET", self.client._repo_url + "/git/ref/heads/catalog-data", limit=1024)
        self.assertEqual(response.read_size, 1025)

    def test_http_and_transport_failures_do_not_leak_or_assert_rejection(self):
        for failure in (TimeoutError("sensitive " + TOKEN),
                        HTTPError("https://evil.invalid/" + TOKEN, 403, "secret", {}, None)):
            self.http.next_exception = failure
            with self.assertRaises(git_store.APIError) as error:
                self.client.create_commit_on_branch(git_store.REF, "a" * 40,
                    [{"path": git_store.STATE_PATH, "contents": "e30="}], "Test")
            self.assertFalse(error.exception.rejected)
            self.assertNotIn(TOKEN, str(error.exception))
            self.assertIsNone(error.exception.__cause__)

    def test_addition_path_limits_and_duplicate_rejection(self):
        good = {"path": git_store.STATE_PATH, "contents": "e30="}
        for additions in ([], [good, good], [{"path": PATH, "contents": "eA=="}],
                          [good, {"path": "sboms/docker.io/../x/sha256-" + "a" * 64 +
                                  "/linux/amd64.cdx.json", "contents": "eA=="}],
                          [good, {"path": "catalog/v1/records/docker.io/../x/~/sha256-" + "a" * 64 +
                                  "/linux/amd64.json", "contents": "eA=="}],
                          [good, {"path": consumer.paths(IDENTITY)[0],
                                  "contents": base64.b64encode(b"x" * (consumer.MAX_RECORD + 1)).decode()}],
                          [good, {"path": PATH, "contents": "eA=="},
                           {"path": PATH.replace("/amd64.", "/arm64."), "contents": "eA=="}],
                          [good, {"path": PATH, "contents": ""}],
                          [good, {"path": PATH, "contents": "===="}],
                          [dict(good, mode="120000")]):
            with self.subTest(additions=additions), self.assertRaises(git_store.APIError):
                self.client.create_commit_on_branch(git_store.REF, "a" * 40, additions, "Test")
        with mock.patch.object(github_git_client, "MAX_STATE", 1):
            with self.assertRaises(git_store.APIError):
                self.client.create_commit_on_branch(git_store.REF, "a" * 40, [good], "Test")
        self.assertFalse(self.http.requests)


if __name__ == "__main__":
    unittest.main()
