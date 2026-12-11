"""Fenced issue completion, with no automatic repost after an uncertain POST."""

from copy import deepcopy
from http.client import HTTPException
import json
import os
import sys
from urllib.parse import quote

from scanner import catalog, environment_guard, git_store, recovery, state
from scanner.github_git_client import GitHubGitClient
from scanner.pipeline import _bot_id, _context, _store
from scanner.scan import ROOT, ScanError, no_duplicate_keys
from scanner.staging_verify import GitHub, number
from scanner.workflow import write_outputs


BOT_ID = 41898282


def verified_result(store, snapshot, issue_ref, allowlist):
    """Verify all required files at one immutable commit, not their provenance."""
    data = snapshot.state
    if state.issue_status(data, issue_ref) != "succeeded":
        raise ScanError("Issue work is not complete")
    request = data["requests"][data["issues"][issue_ref]]
    primary = data["scans"][request["scan"]]["identity"]
    identities = [primary]
    outcome = None
    if "index" in request:
        outcome = data["indexes"][request["index"]]["resolution"]
        if outcome["outcome"] == "arm":
            identities.append(data["scans"][outcome["scan"]]["identity"])
    paths = []
    for identity in identities:
        verified = store._read_at(snapshot.commit, identity=identity, allowlist=allowlist)
        if verified.state != data or verified.sbom is None:
            raise ScanError("Published scan data is missing or inconsistent")
        paths.append(catalog.sbom_path(identity["registry"], identity["repository"],
                                       identity["manifest-digest"], identity["platform"], allowlist))
    lines = ["SBOM scan completed.", ""]
    for identity, path in zip(identities, paths):
        url = ("https://github.com/" + environment_guard.REPOSITORY + "/blob/"
               + snapshot.commit + "/" + quote(path, safe="/"))
        lines.append("- {}: {}".format(identity["platform"], url))
    if outcome is not None and outcome["outcome"] == "no-compatible-arm":
        lines.append("- No compatible ARM64 manifest was found in the requested index.")
    elif outcome is not None and outcome["outcome"] == "primary-is-arm":
        lines.append("- The primary manifest already targets ARM64.")
    lines.extend(["", "<!-- sbom-issue-completion:{}:{} -->".format(issue_ref, snapshot.commit)])
    return "\n".join(lines)


def reserve(store, run_id, allowlist, *, max_conflicts=git_store.MAX_CAS_RETRIES):
    """Reserve one successful issue, retrying only after fresh durable readback."""
    if type(run_id) is not int or run_id <= 0:
        raise ScanError("Invalid issue reservation run")
    if (type(max_conflicts) is not int
            or not 0 <= max_conflicts <= git_store.MAX_CAS_RETRIES):
        raise ScanError("Invalid issue reservation retry limit")
    for attempt in range(max_conflicts + 1):
        snapshot = store.read()
        existing = store.read_closure_intents(snapshot.commit, snapshot.state)
        for ref in sorted(snapshot.state["issues"], key=int):
            if ref in existing or state.issue_status(snapshot.state, ref) != "succeeded":
                continue
            verified_result(store, snapshot, ref, allowlist)
            intent = {"commit": snapshot.commit, "run": run_id}
            updated = deepcopy(existing)
            updated[ref] = intent
            try:
                store.write(snapshot.commit, snapshot.state, closure_intents=updated)
                return ref
            except git_store.StoreError as original:
                try:
                    current = store.read()
                    current_intents = store.read_closure_intents(current.commit, current.state)
                except git_store.StoreError as exc:
                    raise git_store.StoreError(
                        "Issue reservation outcome unknown; reconciliation failed"
                    ) from exc
                if current_intents.get(ref) == intent:
                    return ref
                if attempt == max_conflicts:
                    raise original
                break
        else:
            return ""
    raise ScanError("Issue reservation reconciliation exhausted")


class IssueAPI(GitHub):
    def mutate(self, path, method, value):
        if method not in ("POST", "PATCH"):
            raise ScanError("Invalid issue mutation")
        request = self._api(path)
        request.method = method
        request.data = json.dumps(value, separators=(",", ":")).encode("utf-8")
        request.add_header("Content-Type", "application/json")
        with self.opener.open(request, timeout=30) as response:
            raw = response.read(2 * 1024 * 1024 + 1)
        if len(raw) > 2 * 1024 * 1024:
            raise ScanError("Oversized GitHub API response")
        return json.loads(raw, object_pairs_hook=no_duplicate_keys)


def matching_comment(api, ref, body):
    for page in range(1, 1002):
        comments = api.json("/issues/{}/comments?per_page=10&page={}".format(ref, page))
        if type(comments) is not list or len(comments) > 10:
            raise ScanError("Invalid issue comments response")
        for comment in comments:
            if (type(comment) is not dict or type(comment.get("body")) is not str
                    or type(comment.get("user")) is not dict
                    or type(comment["user"].get("id")) is not int
                    or type(comment["user"].get("type")) is not str):
                raise ScanError("Invalid issue comment")
            if (comment["body"] == body
                    and comment["user"]["id"] == BOT_ID
                    and comment["user"].get("type") == "Bot"):
                return True
        if len(comments) < 10:
            return False
    raise ScanError("Issue comments exceed inspection limit")


def open_issues(api):
    refs = set()
    for page in range(1, 1002):
        issues = api.json("/issues?state=open&sort=created&direction=asc&per_page=10&page={}".format(page))
        if type(issues) is not list or len(issues) > 10:
            raise ScanError("Invalid open issue listing")
        for issue in issues:
            if (type(issue) is not dict or type(issue.get("number")) is not int
                    or issue["number"] <= 0):
                raise ScanError("Invalid open issue listing")
            ref = str(issue["number"])
            if ref in refs:
                raise ScanError("Duplicate issue in open issue listing")
            refs.add(ref)
        if len(issues) < 10:
            return refs
    raise ScanError("Open issue listing exceeds inspection limit")


def reconcile(store, api, env, allowlist, new_ref):
    """Process recorded intents; only the direct reserving run may POST once."""
    snapshot = store.read()
    intents = store.read_closure_intents(snapshot.commit, snapshot.state)
    bot_id = _bot_id(env)
    run_id = number(env.get("GITHUB_RUN_ID"))
    if new_ref and (new_ref not in intents or intents[new_ref]["run"] != run_id):
        raise ScanError("Reserved issue does not match the durable intent")
    failures = []
    open_refs = open_issues(api)
    if new_ref:
        open_refs.add(new_ref)
    for ref, intent in sorted(intents.items(), key=lambda item: int(item[0])):
        if ref not in open_refs:
            continue
        try:
            issue = api.json("/issues/" + ref)
            if type(issue) is dict and issue.get("state") == "closed":
                continue
            recovery.validate_recovery_issue(issue, int(ref), bot_id, snapshot.state, allowlist)
            if issue.get("state") != "open":
                raise ScanError("Unexpected issue state")
            source = store._read_at(intent["commit"])
            if (source.state["issues"].get(ref) != snapshot.state["issues"].get(ref)
                    or state.issue_status(snapshot.state, ref) != "succeeded"):
                raise ScanError("Issue request binding changed")
            body = verified_result(store, source, ref, allowlist)
            found = matching_comment(api, ref, body)
            if not found and ref == new_ref and intent["run"] == run_id:
                # No retry: a transport failure can mean this POST succeeded.
                api.mutate("/issues/" + ref + "/comments", "POST", {"body": body})
                found = matching_comment(api, ref, body)
            if not found:
                raise ScanError("Comment outcome unknown; manual reconciliation required")
            result = api.mutate("/issues/" + ref, "PATCH", {"state": "closed", "state_reason": "completed"})
            if type(result) is not dict or result.get("state") != "closed":
                raise ScanError("Issue closure was not confirmed")
        except (ScanError, git_store.StoreError, git_store.APIError, OSError, HTTPException, ValueError,
                TypeError, KeyError, RecursionError):
            # Never include API exception text, issue content, or signed URLs in logs.
            failures.append(ref)
            print("Issue {}: closure failed or is unknown; inspect and reconcile.".format(ref), file=sys.stderr)
    if failures:
        raise ScanError("Issue closure requires reconciliation")


def main():
    try:
        env = os.environ
        _context(env)
        with (ROOT / "config/image-allowlist.json").open(encoding="utf-8") as file:
            allowlist = json.load(file, object_pairs_hook=no_duplicate_keys)
        api = GitHub(environment_guard.REPOSITORY, env.get("GH_TOKEN"))
        if sys.argv[1:] == ["reserve"]:
            environment_guard.verify_environment(api)
            environment_guard.verify_branch_rules(api)
            ref = reserve(_store(env), number(env.get("GITHUB_RUN_ID")), allowlist)
            write_outputs(env["GITHUB_OUTPUT"], {"issue": ref})
        elif sys.argv[1:] == ["reconcile"]:
            new_ref = env.get("RESERVED_ISSUE", "")
            if env.get("RESERVE_RESULT") != "success":
                new_ref = ""
            if new_ref:
                number(new_ref)
            store = git_store.GitStore(GitHubGitClient(environment_guard.REPOSITORY, env.get("GH_TOKEN")))
            reconcile(store, IssueAPI(environment_guard.REPOSITORY, env.get("GH_TOKEN")),
                      env, allowlist, new_ref)
        else:
            raise ScanError("Expected reserve or reconcile")
    except (ScanError, git_store.StoreError, git_store.APIError, OSError, HTTPException,
            ValueError, TypeError, KeyError, RecursionError) as exc:
        print(str(exc) if isinstance(exc, ScanError) else "Issue closure operation failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
