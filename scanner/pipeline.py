"""Entrypoints for the protected-branch scanner workflow."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys

from scanner import dispatch, environment_guard, git_store, intake, isolated_publisher, staging_handoff, state
from scanner.github_git_push import GitHubGitPushClient
from scanner.index import resolve_arm64
from scanner.issue import parse_issue_event
from scanner.scan import ROOT, ScanError, no_duplicate_keys
from scanner.staging_verify import GitHub, _validated_staging_sbom, number
from scanner.artifact import select_producer_job, verify_first_attempt_run
from scanner.workflow import write_outputs


WORKFLOW = isolated_publisher.WORKFLOW_PATH
_KEY = re.compile(r"[0-9a-f]{64}\Z")


def _context(env):
    environment_guard.verify_context(env, workflow=WORKFLOW)
    if env.get("GITHUB_EVENT_NAME") not in ("issues", "schedule", "workflow_dispatch"):
        raise ScanError("Expected an issue opening, scheduled recovery or manual dispatch")


def issue_outputs(event, bot_id, allowlist):
    request = parse_issue_event(event, bot_id, allowlist)
    issue = event.get("issue", {})
    issue_number = issue.get("number")
    if type(issue_number) is not int or issue_number <= 0 or len(str(issue_number)) > 20:
        raise ScanError("Invalid issue number")
    return {"issue_number": str(issue_number), "registry": request["registry"],
            "repository": request["repository"], "manifest_digest": request["manifest-digest"],
            "platform": request["platform"], "index_digest": request.get("index-digest", "")}


def opening_from_outputs(env, bot_id):
    """Reconstruct a sanitized opening from direct outputs of the trusted request job."""
    if env.get("REQUEST_RESULT") != "success":
        raise ScanError("No verified issue input")
    issue_number = number(env.get("ISSUE_NUMBER"))
    request = {"registry": env.get("ISSUE_REGISTRY"), "repository": env.get("ISSUE_REPOSITORY"),
               "manifest-digest": env.get("ISSUE_MANIFEST_DIGEST"), "platform": env.get("ISSUE_PLATFORM")}
    index = env.get("ISSUE_INDEX_DIGEST")
    if not isinstance(index, str):
        raise ScanError("Missing verified issue output")
    if index:
        request["index-digest"] = index
    return {"action": "opened", "sender": {"type": "Bot", "id": bot_id},
            "issue": {"number": issue_number, "user": {"type": "Bot", "id": bot_id},
                      "body": json.dumps(request, separators=(",", ":"), sort_keys=True)}}


def restart_outputs(event, actor_id):
    if (type(actor_id) is not int or actor_id <= 0 or type(event) is not dict
            or type(event.get("sender")) is not dict or event["sender"].get("type") != "User"
            or type(event["sender"].get("id")) is not int or event["sender"]["id"] != actor_id):
        raise ScanError("Manual dispatch requires the authenticated human dispatch sender")
    inputs = event.get("inputs")
    if type(inputs) is not dict or not set(inputs) <= {"kind", "key", "confirm"}:
        raise ScanError("Invalid manual dispatch inputs")
    kind, key, confirm = inputs.get("kind"), inputs.get("key", ""), inputs.get("confirm", "false")
    if kind == "drain" and key == "" and confirm == "false":
        return {"kind": "drain", "key": ""}
    if (kind not in ("scans", "indexes") or confirm != "true"
            or not isinstance(key, str) or not _KEY.fullmatch(key)):
        raise ScanError("Manual restart requires confirmation and an exact failed task identity")
    return {"kind": kind, "key": key}


def token_from_outputs(env):
    kind, key, claim = env.get("TASK_KIND"), env.get("TASK_KEY"), env.get("CLAIM_ID")
    if (kind not in ("scans", "indexes") or not isinstance(key, str) or not _KEY.fullmatch(key)
            or not isinstance(claim, str) or not _KEY.fullmatch(claim)):
        raise ScanError("Invalid direct task outputs")
    return [kind, key, number(env.get("TASK_RUN")), number(env.get("TASK_ATTEMPT")), claim]


def _store(env):
    token = env.get("PUBLISHER_TOKEN")
    result = subprocess.run(["/usr/bin/git", "--exec-path"], check=True, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env={"PATH": "/usr/bin:/bin"}, timeout=10)
    path = result.stdout.decode("utf-8").strip()
    client = GitHubGitPushClient(environment_guard.REPOSITORY, token, git_executable="/usr/bin/git",
                                 git_exec_path=path)
    return git_store.GitStore(client)


def _bot_id(env):
    return number(env.get("SCANNER_REQUESTER_BOT_ID"))


def _read_event(env):
    with open(env["GITHUB_EVENT_PATH"], "rb") as file:
        raw = file.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ScanError("Workflow event too large")
    return json.loads(raw, object_pairs_hook=no_duplicate_keys)


def _restart_task(store, api, run_id, kind, key, allowlist):
    now = api.server_time()
    snapshot = store.read()
    for attempt in range(git_store.MAX_CAS_RETRIES + 1):
        dispatch._reject_reused_run(snapshot, run_id)
        try:
            task = snapshot.state[kind][key]
            dispatch._validate_identity(kind, task["identity"], allowlist)
            expected = state.restart(snapshot.state, kind, key, now)[kind][key]
        except (KeyError, TypeError, state.StateError) as exc:
            raise ScanError("Unknown or nonfailed restart task") from exc
        try:
            return store.restart(snapshot.commit, kind, key, now)
        except git_store.StoreError as original:
            current = store.read()
            try:
                current_task = current.state[kind][key]
            except (KeyError, TypeError) as exc:
                raise git_store.StoreError("Restart outcome unknown; task unavailable") from exc
            if current_task == expected:
                return current
            if current_task != task or attempt == git_store.MAX_CAS_RETRIES:
                raise original
            snapshot = current
    raise ScanError("Restart reconciliation exhausted")


def run_dispatch(env, api, store, allowlist):
    """Persist the verified opening, recover leases, then claim at most one task."""
    _context(env)
    environment_guard.verify_environment(api)
    environment_guard.verify_branch_rules(api)
    preferred = None
    if env["GITHUB_EVENT_NAME"] == "issues":
        bot_id = _bot_id(env)
        event = opening_from_outputs(env, bot_id)
        intake.persist_opening(store, event, bot_id, allowlist, api.server_time())
    elif env["GITHUB_EVENT_NAME"] == "workflow_dispatch":
        if env.get("RESTART_RESULT") != "success":
            raise ScanError("No verified manual dispatch request")
        kind, key = env.get("RESTART_KIND"), env.get("RESTART_KEY")
        if kind in ("scans", "indexes") and isinstance(key, str) and _KEY.fullmatch(key):
            run_id = number(env.get("GITHUB_RUN_ID"))
            _restart_task(store, api, run_id, kind, key, allowlist)
            preferred = (kind, key)
        elif kind != "drain" or key != "":
            raise ScanError("Invalid verified manual dispatch output")
    claim = dispatch.claim_next(store, api, number(env.get("GITHUB_RUN_ID")), allowlist, preferred=preferred)
    if claim is None:
        return {"ready": "false"}
    kind, key, run, attempt, claim_id = claim.token
    return {"ready": "true", "kind": kind, "key": key, "task_run": str(run),
            "task_attempt": str(attempt), "claim_id": claim_id,
            "registry": claim.identity["registry"], "repository": claim.identity["repository"],
            "manifest_digest": claim.identity["manifest-digest"], "platform": claim.identity["platform"],
            "index_digest": claim.identity.get("index-digest", "")}


def _read_claim(store, env, token, now):
    snapshot = store.read()
    try:
        kind, key = token[0:2]
        task = snapshot.state[kind][key]
        if task.get("run_binding", {}).get("active") != number(env.get("GITHUB_RUN_ID")):
            raise ScanError("Task is not claimed by this run")
        # Check the fencing token without changing the state.
        if kind == "indexes":
            state.resolve_index_with_cas_fence(snapshot.state, token, now, None)
        else:
            state.succeed_with_cas_fence(snapshot.state, token, now)
        identity = task["identity"]
        if tuple(identity[k] for k in ("registry", "repository", "manifest-digest", "platform")) != tuple(
                env.get(k) for k in ("IMAGE_REGISTRY", "IMAGE_REPOSITORY", "IMAGE_MANIFEST_DIGEST",
                                     "IMAGE_PLATFORM")):
            raise ScanError("Task identity does not match the direct job outputs")
        return snapshot, identity
    except (state.StateError, KeyError, TypeError, IndexError) as exc:
        raise ScanError("Invalid or stale task fence") from exc


def _verify_job(api, env, name):
    repo_id = number(env.get("GITHUB_REPOSITORY_ID"))
    run_id = number(env.get("GITHUB_RUN_ID"))
    workflow = api.json("/actions/workflows/image-scan.yml")
    if (type(workflow) is not dict or type(workflow.get("id")) is not int
            or workflow["id"] <= 0 or workflow.get("path") != WORKFLOW):
        raise ScanError("Unexpected workflow metadata")
    verify_first_attempt_run(api.json("/actions/runs/{}".format(run_id)), run_id,
                             workflow["id"], WORKFLOW, repo_id, env["WORKFLOW_SHA"],
                             env["GITHUB_EVENT_NAME"])
    return select_producer_job(isolated_publisher._jobs(api, run_id), run_id, env["WORKFLOW_SHA"], name)


def resolve_index(env, allowlist):
    _context(env)
    if env.get("TASK_KIND") != "indexes":
        raise ScanError("Expected index task")
    digest = resolve_arm64(env["IMAGE_REGISTRY"], env["IMAGE_REPOSITORY"], env["IMAGE_MANIFEST_DIGEST"],
                           env["IMAGE_PLATFORM"], env["IMAGE_INDEX_DIGEST"], allowlist)
    return {"arm64_digest": digest or ""}


def commit_index(store, api, env):
    _context(env)
    environment_guard.verify_environment(api)
    environment_guard.verify_branch_rules(api)
    token = token_from_outputs(env)
    if token[0] != "indexes" or env.get("INDEX_RESULT") != "success":
        raise ScanError("Expected successful same-run index task")
    _verify_job(api, env, "index")
    now = api.server_time()
    snapshot, identity = _read_claim(store, env, token, now)
    if identity.get("index-digest") != env.get("IMAGE_INDEX_DIGEST"):
        raise ScanError("Index digest differs from claimed identity")
    digest = env.get("ARM64_DIGEST")
    if not isinstance(digest, str):
        raise ScanError("Missing index output")
    expected = state.resolve_index_with_cas_fence(snapshot.state, token, now, digest or None)
    resolution = expected["indexes"][token[1]]["resolution"]
    for attempt in range(git_store.MAX_CAS_RETRIES + 1):
        try:
            return store.commit_index_unchecked(snapshot.commit, token, now, digest or None)
        except git_store.StoreError as original:
            current = store.read()
            task = current.state["indexes"][token[1]]
            binding = task.get("run_binding", {})
            if (task["status"] == "succeeded" and task["resolution"] == resolution
                    and binding.get("active") is None
                    and binding.get("used", [])[-1:] == [number(env.get("GITHUB_RUN_ID"))]):
                return current
            if attempt == git_store.MAX_CAS_RETRIES:
                raise original
            try:
                snapshot, _ = _read_claim(store, env, token, now)
            except ScanError:
                raise original
    raise ScanError("Index reconciliation exhausted")


def record_failure(store, api, env):
    _context(env)
    environment_guard.verify_environment(api)
    environment_guard.verify_branch_rules(api)
    token = token_from_outputs(env)
    if token[0] == "scans":
        if (env.get("PRIMARY_RESULT") not in ("failure", "cancelled")
                and env.get("VALIDATOR_RESULT") not in ("failure", "cancelled")
                and env.get("PUBLISH_RESULT") not in ("failure", "cancelled")):
            raise ScanError("No failed scan, validation or publication job")
    elif (env.get("INDEX_RESULT") not in ("failure", "cancelled")
          and env.get("INDEX_COMMIT_RESULT") not in ("failure", "cancelled")):
        raise ScanError("No failed index or commit job")
    now = api.server_time()
    snapshot, _ = _read_claim(store, env, token, now)
    expected = state.fail(snapshot.state, token, now)[token[0]][token[1]]
    for attempt in range(git_store.MAX_CAS_RETRIES + 1):
        try:
            return store.fail(snapshot.commit, token, now)
        except git_store.StoreError as original:
            current = store.read()
            task = current.state[token[0]][token[1]]
            if task == expected:
                return current
            if attempt == git_store.MAX_CAS_RETRIES:
                raise original
            try:
                snapshot, _ = _read_claim(store, env, token, now)
            except ScanError:
                raise original
    raise ScanError("Failure reconciliation exhausted")


def main():
    try:
        env = os.environ
        _context(env)
        with (ROOT / "config/image-allowlist.json").open(encoding="utf-8") as file:
            allowlist = json.load(file, object_pairs_hook=no_duplicate_keys)
        api = GitHub(environment_guard.REPOSITORY, env.get("GH_TOKEN"))
        if sys.argv[1:] == ["preflight"]:
            environment_guard.verify_environment(api)
            environment_guard.verify_branch_rules(api)
        elif sys.argv[1:] == ["request"]:
            if env["GITHUB_EVENT_NAME"] != "issues":
                raise ScanError("Expected issue event")
            outputs = issue_outputs(_read_event(env), _bot_id(env), allowlist)
            write_outputs(env["GITHUB_OUTPUT"], outputs)
        elif sys.argv[1:] == ["restart-request"]:
            if env["GITHUB_EVENT_NAME"] != "workflow_dispatch":
                raise ScanError("Expected manual dispatch")
            outputs = restart_outputs(_read_event(env), number(env.get("GITHUB_ACTOR_ID")))
            write_outputs(env["GITHUB_OUTPUT"], outputs)
        elif sys.argv[1:] == ["dispatch"]:
            # Read-only policy checks happen before the App token is used.
            environment_guard.verify_environment(api)
            environment_guard.verify_branch_rules(api)
            outputs = run_dispatch(env, api, _store(env), allowlist)
            write_outputs(env["GITHUB_OUTPUT"], outputs)
        elif sys.argv[1:] == ["validate"]:
            sbom = _validated_staging_sbom(env, api, allowlist,
                                           events=("issues", "schedule", "workflow_dispatch"),
                                           workflow_path=WORKFLOW)
            directory = Path(env["RUNNER_TEMP"]) / "validated-sbom"
            directory.mkdir(mode=0o700)
            size, digest = staging_handoff.prepare(sbom, directory / "sbom.cdx.json")
            write_outputs(env["GITHUB_OUTPUT"], {"sbom_size": str(size), "sbom_sha256": digest})
        elif sys.argv[1:] == ["resolve"]:
            write_outputs(env["GITHUB_OUTPUT"], resolve_index(env, allowlist))
        elif sys.argv[1:] == ["commit-index"]:
            environment_guard.verify_environment(api)
            environment_guard.verify_branch_rules(api)
            commit_index(_store(env), api, env)
        elif sys.argv[1:] == ["record-failure"]:
            environment_guard.verify_environment(api)
            environment_guard.verify_branch_rules(api)
            record_failure(_store(env), api, env)
        elif sys.argv[1:] == ["publish"]:
            environment_guard.verify_environment(api)
            environment_guard.verify_branch_rules(api)
            isolated_publisher.publish(_store(env), api, env, token_from_outputs(env),
                                       Path(env["RUNNER_TEMP"]) / "received-sbom", allowlist)
        else:
            raise ScanError("Unknown pipeline operation")
    except (ScanError, git_store.StoreError, state.StateError, OSError, UnicodeError, ValueError,
            KeyError, TypeError, RecursionError, subprocess.SubprocessError) as exc:
        message = str(exc) if isinstance(exc, (ScanError, git_store.StoreError)) else "Pipeline operation failed"
        print(message, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
