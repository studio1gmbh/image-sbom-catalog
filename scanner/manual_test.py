"""Explicit human-initiated read-only test, separate from authenticated bot intake."""

import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from scanner.artifact import (COMMIT, select_producer_job, verify_artifact_metadata,
                              verify_first_attempt_run)
from scanner.bundle import validate_bundle
from scanner.request import parse_request
from scanner.scan import ROOT, ScanError, no_duplicate_keys, validate_request
from scanner.staging_handoff import prepare
from scanner.staging_verify import GitHub, number
from scanner.workflow import write_outputs


REPOSITORY = "studio1gmbh/image-sbom-catalog"
USER_ID = 1335755  # GitHub user Alanin; never supplied by dispatch inputs.
WORKFLOW = ".github/workflows/manual-scan-test.yml"
BRANCHES = ("main", "alanin-oeffentlicher-image-scanner")


def context(env):
    ref, sha = env.get("GITHUB_REF", ""), env.get("WORKFLOW_SHA")
    if (env.get("GITHUB_REPOSITORY") != REPOSITORY
            or env.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or env.get("GITHUB_RUN_ATTEMPT") != "1"
            or env.get("GITHUB_ACTOR_ID") != str(USER_ID)
            or ref not in tuple("refs/heads/" + branch for branch in BRANCHES)
            or not isinstance(sha, str) or not COMMIT.fullmatch(sha)
            or sha != env.get("GITHUB_SHA")
            or env.get("WORKFLOW_REF") != REPOSITORY + "/" + WORKFLOW + "@" + ref):
        raise ScanError("Manual test requires Alanin, an allowed branch, and a new dispatch run")
    return ref[len("refs/heads/"):], sha


def load_issue(env, event, api, allowlist):
    context(env)
    if (not isinstance(event, dict) or type(event.get("sender")) is not dict
            or type(event["sender"].get("id")) is not int or event["sender"]["id"] != USER_ID
            or event["sender"].get("type") != "User"):
        raise ScanError("Manual dispatch sender is not authorized")
    inputs = event.get("inputs")
    if (type(inputs) is not dict or set(inputs) != {"issue_number", "confirm"}
            or inputs["confirm"] != "true"
            or not isinstance(inputs["issue_number"], str)
            or not re.fullmatch(r"[1-9][0-9]{0,9}", inputs["issue_number"])):
        raise ScanError("Specify one positive issue number and confirm the read-only test")
    issue_number = int(inputs["issue_number"])
    issue = api.json("/issues/{}".format(issue_number))
    if (type(issue) is not dict or "pull_request" in issue
            or type(issue.get("number")) is not int or issue["number"] != issue_number
            or issue.get("state") != "open" or issue.get("title") != "[SBOM TEST]"
            or type(issue.get("user")) is not dict
            or type(issue["user"].get("id")) is not int or issue["user"]["id"] != USER_ID
            or issue["user"].get("type") != "User"):
        raise ScanError("Expected an open [SBOM TEST] issue authored by Alanin, not a pull request")
    request = parse_request(issue.get("body"), allowlist)
    if "index-digest" in request:
        raise ScanError("Manual test scans one platform only; omit index-digest")
    return {"registry": request["registry"], "repository": request["repository"],
            "manifest_digest": request["manifest-digest"], "platform": request["platform"]}


def validate_artifact(env, api, allowlist):
    branch, sha = context(env)
    if env.get("PRODUCER_RESULT") != "success":
        raise ScanError("Manual scan job did not succeed")
    run_id = number(env.get("GITHUB_RUN_ID"))
    repo_id = number(env.get("GITHUB_REPOSITORY_ID"))
    artifact_id = number(env.get("PRODUCER_ARTIFACT_ID"))
    identity = tuple(env.get(key) for key in ("IMAGE_REGISTRY", "IMAGE_REPOSITORY",
                                             "IMAGE_MANIFEST_DIGEST", "IMAGE_PLATFORM"))
    if any(type(value) is not str for value in identity):
        raise ScanError("Missing manual test image identity")
    validate_request(*identity, allowlist)
    workflow = api.json("/actions/workflows/manual-scan-test.yml")
    if (type(workflow) is not dict or type(workflow.get("id")) is not int
            or workflow["id"] <= 0 or workflow.get("path") != WORKFLOW):
        raise ScanError("Unexpected manual workflow metadata")
    run = api.json("/actions/runs/{}".format(run_id))
    verify_first_attempt_run(run, run_id, workflow["id"], WORKFLOW, repo_id, sha,
                             "workflow_dispatch", head_branch=branch)
    for field in ("actor", "triggering_actor"):
        actor = run.get(field)
        if (type(actor) is not dict or type(actor.get("id")) is not int
                or actor["id"] != USER_ID or actor.get("type") != "User"):
            raise ScanError("Manual workflow actor is not authorized")
    pages = []
    for page in range(1, 102):
        result = api.json("/actions/runs/{}/attempts/1/jobs?per_page=100&page={}".format(run_id, page))
        if (type(result) is not dict or type(result.get("total_count")) is not int
                or not 0 <= result["total_count"] <= 10000
                or type(result.get("jobs")) is not list
                or len(result["jobs"]) != min(100, max(0, result["total_count"] - (page - 1) * 100))):
            raise ScanError("Incomplete manual scan job listing")
        pages.append(result)
        if page * 100 >= result["total_count"]:
            break
    select_producer_job(pages, run_id, sha, "primary", head_branch=branch)
    artifact = api.json("/actions/artifacts/{}".format(artifact_id))
    digest = verify_artifact_metadata(artifact, artifact_id, run_id, repo_id, sha)
    return validate_bundle(io.BytesIO(api.archive(artifact_id)), digest, *identity, allowlist)


def main():
    try:
        context(os.environ)
        with (ROOT / "config/image-allowlist.json").open(encoding="utf-8") as file:
            allowlist = json.load(file, object_pairs_hook=no_duplicate_keys)
        api = GitHub(REPOSITORY, os.environ.get("GH_TOKEN"))
        if sys.argv[1:] == ["issue"]:
            with open(os.environ["GITHUB_EVENT_PATH"], "rb") as file:
                raw = file.read(65537)
            if len(raw) > 65536:
                raise ScanError("Manual dispatch event exceeds size limit")
            event = json.loads(raw, object_pairs_hook=no_duplicate_keys)
            write_outputs(os.environ["GITHUB_OUTPUT"], load_issue(os.environ, event, api, allowlist))
            print("Using current manual test input, not an original bot event; nothing will be published.")
        elif sys.argv[1:] == ["verify"]:
            sbom = validate_artifact(os.environ, api, allowlist)
            directory = Path(os.environ["RUNNER_TEMP"]) / "manual-validated"
            directory.mkdir(mode=0o700)
            prepare(sbom, directory / "sbom.cdx.json")
            print("Manual SBOM bundle verified; no catalog or durable scan status was written.")
        else:
            raise ScanError("Expected issue or verify")
    except (ScanError, OSError, ValueError, TypeError, KeyError, RecursionError,
            subprocess.SubprocessError) as exc:
        print(str(exc) if isinstance(exc, ScanError) else "Manual read-only test failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
