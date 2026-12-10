"""Verify an artifact using GitHub API data and an independently trusted job output.

The GitHub REST job endpoints do not expose Actions job outputs, and artifact
metadata identifies a run, not the job or attempt that produced an artifact.
Consequently the caller MUST provide the output through a trusted workflow
context, not an issue, dispatch input, artifact metadata, log, or request
parameter. This module cannot authenticate that context or establish branch
protection; these are explicit trust assumptions, not cryptographic proof.
There is no REST-only fallback: if the caller cannot independently establish
the same-run context, the caller must not provide a provider and verification
fails. A producer's freely supplied output or attestation is not such a
context, even when it agrees with all REST metadata.

The injected GitHub client must use authenticated HTTPS to the intended GitHub
instance, fail on authentication/HTTP/decoding errors, and map repository_id
to the intended repository. Its methods correspond to GET workflow run, GET
jobs for a workflow run attempt (attempt_number=1, per_page=100), GET artifact,
and GET artifact archive. The archive method must return the actual downloaded
ZIP bytes, not a redirect URL. API credentials and networking are caller-owned.
See GitHub REST Actions documentation: /actions/workflow-runs#get-a-workflow-run,
/actions/workflow-jobs#list-jobs-for-a-workflow-run-attempt, and
/actions/artifacts#get-an-artifact and #download-an-artifact.

Evidence authenticates the association asserted by the trusted workflow, not
the correctness of the scan or safety of the bundle. Before publication,
validate the returned exact archive bytes with scanner.bundle.validate_bundle,
enforce publication fencing, and satisfy any other publication policy. No
attestation or assertion about the current workflow's deployment is implied.
"""

from dataclasses import dataclass
import io

from scanner.artifact import (select_producer_job, verify_archive_digest,
                              verify_artifact_metadata, verify_first_attempt_run)
from scanner.bundle import MAX_ARCHIVE_BYTES
from scanner.scan import ScanError, validate_request


@dataclass(frozen=True)
class ScanIdentity:
    registry: str
    repository: str
    digest: str
    platform: str


@dataclass(frozen=True)
class TrustedPolicy:
    """Provision independently of the event, artifact, and current branch.

    head_sha must be an explicitly authorized protected workflow commit, not
    merely the result of resolving the main ref. The workflow at that commit
    must guarantee the unique job name and faithfully bind the output to the
    producer's artifact and scan identity.
    """

    repository_id: int
    workflow_id: int
    workflow_path: str
    head_sha: str
    event: str
    job_name: str


@dataclass(frozen=True)
class TrustedJobOutput:
    """Output authenticated by the caller's same-run workflow context.

    This object is not self-authenticating. Never construct it from untrusted
    data or from the GitHub REST job/artifact response. The provider must
    obtain this exact producer's completed job output via a trusted mechanism
    such as a same-run downstream job's needs context, with the artifact ID
    and scan identity bound together by the protected workflow.
    """

    repository_id: int
    run_id: int
    run_attempt: int
    job_id: int
    head_sha: str
    artifact_id: int
    identity: ScanIdentity


@dataclass(frozen=True)
class VerifiedEvidence:
    repository_id: int
    run_id: int
    job_id: int
    artifact_id: int
    head_sha: str
    archive_digest: str
    identity: ScanIdentity
    archive: bytes


def verify_provenance(api, trusted_output_provider, policy, run_id, identity, allowlist):
    """Return evidence or raise ScanError; never accept an artifact ID as input.

    api methods: get_run(repo_id, run_id), list_attempt_jobs(repo_id, run_id,
    attempt, page, per_page), get_artifact(repo_id, artifact_id), and
    download_artifact(repo_id, artifact_id). trusted_output_provider must be a
    trusted callable receiving (repo_id, run_id, attempt, job_id); it returns
    a TrustedJobOutput or fails. It must be installed by trusted application
    code, not selected or constructed from producer-controlled input. For a
    needs context, the caller must independently verify it is executing inside
    the same first-attempt run and that the output is from the unique trusted
    producer. Supplying an untrusted provider invalidates the entire trust
    boundary even if all metadata happens to match. Pass None when that
    independent binding is unavailable; no API-only fallback is possible.
    """
    if not isinstance(policy, TrustedPolicy) or not isinstance(identity, ScanIdentity):
        raise ScanError("Missing trusted policy or scan identity")
    if not callable(trusted_output_provider):
        raise ScanError("Independent trusted producer output is unavailable")
    if (any(not isinstance(value, str) for value in
            (identity.registry, identity.repository, identity.digest, identity.platform))
            or type(run_id) is not int or run_id <= 0):
        raise ScanError("Invalid scan identity or run ID")
    validate_request(identity.registry, identity.repository, identity.digest, identity.platform, allowlist)

    try:
        run = api.get_run(policy.repository_id, run_id)
        verify_first_attempt_run(run, run_id, policy.workflow_id, policy.workflow_path,
                                 policy.repository_id, policy.head_sha, policy.event)
        pages = []
        page_number = 1
        while True:
            page = api.list_attempt_jobs(policy.repository_id, run_id, 1, page_number, 100)
            if (not isinstance(page, dict) or type(page.get("total_count")) is not int
                    or not 0 <= page["total_count"] <= 10000
                    or not isinstance(page.get("jobs"), list)):
                raise ScanError("Invalid job page")
            total = page["total_count"]
            if len(page["jobs"]) != min(100, max(0, total - (page_number - 1) * 100)):
                raise ScanError("Incomplete job page")
            pages.append(page)
            if page_number * 100 >= total:
                break
            page_number += 1
        job_id = select_producer_job(pages, run_id, policy.head_sha, policy.job_name)
        output = trusted_output_provider(policy.repository_id, run_id, 1, job_id)
        if (not isinstance(output, TrustedJobOutput)
                or type(output.repository_id) is not int or output.repository_id != policy.repository_id
                or type(output.run_id) is not int or output.run_id != run_id
                or type(output.run_attempt) is not int or output.run_attempt != 1
                or type(output.job_id) is not int or output.job_id != job_id
                or output.head_sha != policy.head_sha
                or type(output.artifact_id) is not int or output.artifact_id <= 0
                or output.identity != identity):
            raise ScanError("Missing or mismatched trusted producer output")
        artifact = api.get_artifact(policy.repository_id, output.artifact_id)
        digest = verify_artifact_metadata(artifact, output.artifact_id, run_id,
                                          policy.repository_id, policy.head_sha)
        archive = api.download_artifact(policy.repository_id, output.artifact_id)
        if not isinstance(archive, bytes) or len(archive) > MAX_ARCHIVE_BYTES:
            raise ScanError("Invalid artifact archive")
        verify_archive_digest(io.BytesIO(archive), digest)
        return VerifiedEvidence(policy.repository_id, run_id, job_id, output.artifact_id,
                                policy.head_sha, digest, identity, archive)
    except ScanError:
        raise
    except (OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
        raise ScanError("Authenticated provenance lookup failed") from exc
