"""Verify GitHub artifact metadata and archive integrity, not provenance."""

import hashlib
import re

from scanner.scan import DIGEST, ScanError


COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
WORKFLOW_PATH = re.compile(r"\.github/workflows/[A-Za-z0-9._-]+\.ya?ml\Z")


def verify_first_attempt_run(run, run_id, workflow_id, workflow_path, repository_id, head_sha, event,
                            *, head_branch="main"):
    """Check trusted GitHub API data against independently trusted workflow context.

    The caller must fetch the current run, verify the expected commit is trusted,
    authenticate its input, and verify the producer job and artifact binding.
    """
    if (any(type(value) is not int or value <= 0 for value in (run_id, workflow_id, repository_id))
            or not isinstance(head_sha, str) or not COMMIT.fullmatch(head_sha)
            or not isinstance(workflow_path, str) or not WORKFLOW_PATH.fullmatch(workflow_path)
            or not isinstance(head_branch, str) or not head_branch or len(head_branch) > 256
            or event not in ("issues", "workflow_dispatch", "schedule")):
        raise ScanError("Invalid trusted workflow expectations")
    try:
        if (type(run["id"]) is not int or run["id"] != run_id
                or type(run["workflow_id"]) is not int or run["workflow_id"] != workflow_id
                or run["path"] != workflow_path or run["event"] != event
                or type(run["run_attempt"]) is not int or run["run_attempt"] != 1
                or run["head_branch"] != head_branch or run["head_sha"] != head_sha
                or type(run["repository"]["id"]) is not int or run["repository"]["id"] != repository_id
                or type(run["head_repository"]["id"]) is not int or run["head_repository"]["id"] != repository_id):
            raise ScanError("Run metadata does not match the trusted first attempt")
    except (KeyError, TypeError) as exc:
        raise ScanError("Incomplete run metadata") from exc


def verify_producer_job(job, job_id, run_id, head_sha, job_name, *, head_branch="main"):
    """Verify an authenticated job API response, not an artifact-to-job binding.

    The caller must separately authenticate the run and its trusted workflow,
    obtain job_id for that run from GitHub, and bind the artifact ID to this
    producer using the trusted workflow's first-attempt job output.
    """
    if (any(type(value) is not int or value <= 0 for value in (job_id, run_id))
            or not isinstance(head_sha, str) or not COMMIT.fullmatch(head_sha)
            or not isinstance(head_branch, str) or not head_branch or len(head_branch) > 256
            or not isinstance(job_name, str) or not job_name or len(job_name) > 256
            or "\n" in job_name or "\r" in job_name):
        raise ScanError("Invalid trusted producer expectations")
    try:
        if (type(job["id"]) is not int or job["id"] != job_id
                or type(job["run_id"]) is not int or job["run_id"] != run_id
                or type(job["run_attempt"]) is not int or job["run_attempt"] != 1
                or job["head_sha"] != head_sha or job["head_branch"] != head_branch
                or job["name"] != job_name or job["status"] != "completed"
                or job["conclusion"] != "success"):
            raise ScanError("Job metadata does not match the successful first-attempt producer")
    except (KeyError, TypeError) as exc:
        raise ScanError("Incomplete producer job metadata") from exc


def select_producer_job(pages, run_id, head_sha, job_name, *, head_branch="main"):
    """Select one producer from a complete, authenticated attempt-1 job listing.

    The caller must fetch every page from the expected repository and run.
    Trusted workflow design must also guarantee producer job-name uniqueness.
    This does not associate an artifact with the selected job.
    """
    if not isinstance(pages, list) or not pages:
        raise ScanError("Missing producer job pages")
    jobs = []
    total = None
    for page in pages:
        if (not isinstance(page, dict) or type(page.get("total_count")) is not int
                or page["total_count"] < 0 or not isinstance(page.get("jobs"), list)
                or len(page["jobs"]) > 100):
            raise ScanError("Invalid producer job page")
        if total is None:
            total = page["total_count"]
        if page["total_count"] != total:
            raise ScanError("Inconsistent producer job page totals")
        jobs.extend(page["jobs"])
    if len(jobs) != total:
        raise ScanError("Incomplete producer job pages")
    ids = set()
    candidates = []
    for job in jobs:
        if not isinstance(job, dict) or type(job.get("id")) is not int or job["id"] <= 0:
            raise ScanError("Invalid producer job listing")
        if job["id"] in ids:
            raise ScanError("Duplicate producer job listing")
        ids.add(job["id"])
        if job.get("name") == job_name:
            candidates.append(job)
    if len(candidates) != 1:
        raise ScanError("Producer job name is missing or ambiguous")
    job = candidates[0]
    verify_producer_job(job, job["id"], run_id, head_sha, job_name, head_branch=head_branch)
    return job["id"]


def verify_artifact_metadata(artifact, artifact_id, run_id, repository_id, head_sha):
    """Compare GitHub API metadata with trusted, independently supplied expectations.

    The caller must separately authenticate the run, its attempt and the producer job,
    and obtain artifact_id from that job rather than from the artifact itself.
    """
    if (any(type(value) is not int or value <= 0 for value in (artifact_id, run_id, repository_id))
            or not isinstance(head_sha, str) or not COMMIT.fullmatch(head_sha)):
        raise ScanError("Invalid trusted artifact expectations")
    try:
        run = artifact["workflow_run"]
        digest = artifact["digest"]
        if (type(artifact["id"]) is not int or artifact["id"] != artifact_id
                or artifact["expired"] is not False
                or type(run["id"]) is not int or run["id"] != run_id
                or type(run["repository_id"]) is not int or run["repository_id"] != repository_id
                or type(run["head_repository_id"]) is not int or run["head_repository_id"] != repository_id
                or run["head_sha"] != head_sha
                or not isinstance(digest, str) or not DIGEST.fullmatch(digest)):
            raise ScanError("Artifact metadata does not match the trusted run")
    except (KeyError, TypeError) as exc:
        raise ScanError("Incomplete artifact metadata") from exc
    return digest


def verify_archive_digest(file, expected_digest):
    if not isinstance(expected_digest, str) or not DIGEST.fullmatch(expected_digest):
        raise ScanError("Invalid artifact digest")
    digest = hashlib.sha256()
    while True:
        chunk = file.read(1024 * 1024)
        if not isinstance(chunk, bytes):
            raise ScanError("Artifact archive must be read as bytes")
        if not chunk:
            break
        digest.update(chunk)
    if "sha256:" + digest.hexdigest() != expected_digest:
        raise ScanError("Artifact archive digest mismatch")
