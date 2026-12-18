"""Model-A raw SBOM publisher; no scan bundle or SBOM JSON is parsed here.

The caller must run this code from the reviewed protected workflow, with
``env`` values taken directly from same-run needs outputs and GitHub contexts.
Administrative verification and ongoing monitoring of secret scope, all
effective ref protections, bypasses and the publisher App are trust assumptions;
the observable API checks do not prove them or provide atomic revocation.
"""

from pathlib import Path

from scanner import environment_guard, git_store, staging_handoff, state
from scanner.artifact import (select_producer_job, verify_artifact_metadata,
                              verify_first_attempt_run)
from scanner.scan import ScanError, validate_request
from scanner.staging_verify import number

WORKFLOW_PATH = ".github/workflows/image-scan.yml"


def _jobs(api, run_id):
    pages = []
    for page in range(1, 102):
        response = api.json("/actions/runs/{}/attempts/1/jobs?per_page=100&page={}".format(run_id, page))
        if (type(response) is not dict or type(response.get("total_count")) is not int
                or not 0 <= response["total_count"] <= 10000 or type(response.get("jobs")) is not list
                or len(response["jobs"]) != min(100, max(0, response["total_count"] - (page - 1) * 100))):
            raise ScanError("Incomplete run job listing")
        pages.append(response)
        if page * 100 >= response["total_count"]:
            return pages
    raise ScanError("Too many run job pages")


def publish(store, api, env, token, directory, allowlist):
    """Atomically publish verified same-run raw bytes and the fenced status.

    Never call with job outputs loaded from an artifact, event, or user input.
    No ZIP or SBOM parsing is performed in this privileged process.
    An uncertain write is retried only after a fresh read confirms that this
    exact claim remains active; success is returned only after durable readback.
    """
    environment_guard.verify_context(env, workflow=WORKFLOW_PATH)
    if env.get("GITHUB_EVENT_NAME") not in ("issues", "schedule", "workflow_dispatch"):
        raise ScanError("Unexpected publisher trigger")
    environment_id, policy_id = environment_guard.verify_environment(api)
    environment_guard.verify_branch_rules(api)
    run_id, repo_id, validated_id, _, raw_digest, sha = staging_handoff.check_context(
        env, events=("issues", "schedule", "workflow_dispatch"), workflow_path=WORKFLOW_PATH)
    if env.get("PRODUCER_RESULT") != "success":
        raise ScanError("Scan producer did not succeed")
    original_id = number(env.get("PRODUCER_ARTIFACT_ID"))
    if original_id == validated_id:
        raise ScanError("Scan bundle and validated raw SBOM must be distinct artifacts")
    if number(env.get("DTRACK_ARTIFACT_ID")) in (original_id, validated_id):
        raise ScanError("DTrack SBOM must be a distinct validated artifact")
    workflow = api.json("/actions/workflows/image-scan.yml")
    if (type(workflow) is not dict or type(workflow.get("id")) is not int
            or workflow["id"] <= 0 or workflow.get("path") != WORKFLOW_PATH):
        raise ScanError("Unexpected publisher workflow")
    run = api.json("/actions/runs/{}".format(run_id))
    verify_first_attempt_run(run, run_id, workflow["id"], WORKFLOW_PATH, repo_id,
                             sha, env["GITHUB_EVENT_NAME"])
    pages = _jobs(api, run_id)
    producer_id = select_producer_job(pages, run_id, sha, "primary")
    validator_id = select_producer_job(pages, run_id, sha, "handoff-validate")
    original = api.json("/actions/artifacts/{}".format(original_id))
    archive_digest = verify_artifact_metadata(original, original_id, run_id, repo_id, sha)
    if type(token) is not list or len(token) != 5 or token[0] != "scans":
        raise ScanError("Invalid scan fence")
    snapshot = store.read()
    now = api.server_time()
    try:
        state.succeed_with_cas_fence(snapshot.state, token, now)
        task = snapshot.state["scans"][token[1]]
        if task.get("run_binding", {}).get("active") != run_id:
            raise ScanError("Scan claim does not belong to this GitHub run")
        identity = task["identity"]
    except (state.StateError, KeyError, TypeError, IndexError) as exc:
        raise ScanError("Invalid or stale scan fence") from exc
    fields = ("registry", "repository", "manifest-digest", "platform")
    values = tuple(identity[key] for key in fields)
    validate_request(*values, allowlist)
    if values != tuple(env.get(key) for key in ("IMAGE_REGISTRY", "IMAGE_REPOSITORY",
                                                "IMAGE_MANIFEST_DIGEST", "IMAGE_PLATFORM")):
        raise ScanError("Validated image differs from the durable scan claim")
    sbom = staging_handoff.read_verified_sbom(env, api, directory, events=("issues", "schedule", "workflow_dispatch"),
                                              workflow_path=WORKFLOW_PATH)
    dtrack_sbom = staging_handoff.read_verified_dtrack_sbom(
        env, api, Path(directory).parent / "received-dtrack-sbom",
        events=("issues", "schedule", "workflow_dispatch"), workflow_path=WORKFLOW_PATH)
    publication = {
        "repository_id": repo_id, "workflow_id": workflow["id"], "workflow_path": WORKFLOW_PATH,
        "head_sha": sha, "run_id": run_id, "job_id": producer_id, "artifact_id": original_id,
        "archive_digest": archive_digest, "validation_job_id": validator_id,
        "validated_artifact_id": validated_id, "sbom_digest": "sha256:" + raw_digest,
        "environment_id": environment_id, "environment_policy_id": policy_id,
        "trust_model": "administrative-environment",
    }
    for attempt in range(git_store.MAX_CAS_RETRIES + 1):
        try:
            return store.commit_scan_unchecked(snapshot.commit, token, now, sbom, allowlist,
                                               publication=publication, dtrack_sbom=dtrack_sbom)
        except git_store.StoreError as original:
            try:
                current = store.read(identity=identity, allowlist=allowlist)
                task = current.state["scans"][token[1]]
                if (task["status"] == "succeeded" and task.get("publication") == publication
                        and current.sbom == sbom):
                    return current
                if attempt == git_store.MAX_CAS_RETRIES:
                    raise original
                state.succeed_with_cas_fence(current.state, token, now)
                if (task.get("run_binding", {}).get("active") != run_id
                        or task["identity"] != identity):
                    raise original
            except (state.StateError, KeyError, TypeError, IndexError):
                raise original
            snapshot = current
    raise ScanError("Publication reconciliation exhausted")
