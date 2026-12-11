"""Inactive, dependency-injected scan publisher; no CLI, credentials, or workflow.

TRUST BOUNDARY: deployment code must install an independent approval verifier,
trusted same-run job-output provider, authenticated provenance API, trusted Git
store/client, allowlist, and a pinned CycloneDX validator executable. None is
supplied here. The verifier must independently authenticate an unrevoked approval
for the exact repository/workflow/commit and return a receipt referencing the
verified evidence. A receipt is not a signature and this module cannot verify
that its provider is trustworthy. Never derive either provider or its approval
from an artifact, event, producer input, or untrusted branch. Missing dependencies
fail closed. The verifier's approval is checked before, not atomically with,
the CAS; revocation between those steps needs an external policy mechanism.
The approved SHA must be independently provisioned, never inferred from main's
current HEAD.

The task identity comes from the claimed durable state, not the artifact. The
SBOM and succeeded transition are committed together using the exact-head fence.
The persisted claim must bind the same GitHub run as the authenticated
producer. The trusted workflow must obtain that run ID from its own authenticated
context when creating the claim, not from an issue, dispatch input or artifact.
Lease expiry permits recovery to compete; it does not itself revoke the claim.
References to the verification and approval are committed with the result;
they are not themselves authenticated attestations or retained approval evidence.
Reconciliation needs independently retained evidence and a branch read.
Publication is disabled until bundle parsing and validation are isolated from
the process holding the publisher's write credentials.
"""

from dataclasses import dataclass
import io
import os
import re
import subprocess

from scanner import bundle, git_store, provenance, state
from scanner.scan import ScanError

_PROOF = re.compile(r"sha256:[0-9a-f]{64}\Z")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}\Z")


class PublicationError(Exception):
    """Publication preconditions failed; no mutation was attempted."""


class OutcomeUnknown(Exception):
    """A mutation may have succeeded. Reread and reconcile, never blindly retry."""


@dataclass(frozen=True)
class ApprovalReceipt:
    """Reference to approval already verified by an independently trusted verifier.

    evidence_digest identifies the verifier's evidence; it does not authenticate
    the evidence by itself. The verifier must check issuer, validity and scope.
    """
    repository_id: int
    workflow_id: int
    workflow_path: str
    head_sha: str
    authority: str
    approval_id: str
    evidence_digest: str


@dataclass(frozen=True)
class PublicationResult:
    snapshot: git_store.Snapshot
    approval: ApprovalReceipt
    evidence: provenance.VerifiedEvidence


def _approval(verifier, policy):
    if not callable(verifier):
        raise PublicationError("Independent workflow commit approval verifier required")
    try:
        receipt = verifier(policy)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        raise PublicationError("Workflow commit approval verification failed") from None
    if (type(receipt) is not ApprovalReceipt
            or type(receipt.repository_id) is not int or receipt.repository_id != policy.repository_id
            or type(receipt.workflow_id) is not int or receipt.workflow_id != policy.workflow_id
            or receipt.workflow_path != policy.workflow_path or receipt.head_sha != policy.head_sha
            or type(receipt.authority) is not str or not _LABEL.fullmatch(receipt.authority)
            or type(receipt.approval_id) is not str or not _LABEL.fullmatch(receipt.approval_id)
            or type(receipt.evidence_digest) is not str or not _PROOF.fullmatch(receipt.evidence_digest)):
        raise PublicationError("Missing or mismatched workflow commit approval")
    return receipt


def _require_persisted_run_binding(task, run_id):
    binding = task.get("run_binding")
    if (type(run_id) is not int or run_id <= 0 or type(binding) is not dict
            or binding.get("active") != run_id):
        raise PublicationError("No matching durable claim-to-GitHub-run binding")


def _require_isolated_validation():
    raise PublicationError("Bundle validation is not isolated from publisher credentials")


class Publisher:
    """Only trusted application code may supply these dependencies.

    approval_verifier(policy) must verify external approval evidence and return
    ApprovalReceipt; trusted_output_provider has provenance.verify_provenance's
    trusted same-run semantics. Neither may be an untrusted callback. No default
    approval, output provider, or validator executable exists.
    """
    def __init__(self, *, store, provenance_api, policy, allowlist,
                 approval_verifier=None, trusted_output_provider=None, cyclonedx=None):
        self._store = store
        self._api = provenance_api
        self._policy = policy
        self._allowlist = allowlist
        self._approval_verifier = approval_verifier
        self._output_provider = trusted_output_provider
        self._cyclonedx = cyclonedx

    def publish(self, expected_commit, token, run_id, now):
        """Verify source and bundle, then atomically commit this claimed scan.

        Conflict means no commit by this invocation. OutcomeUnknown requires
        reconciliation; neither error is automatically retried. Any other
        exception before the store mutation fails closed without publishing.
        """
        if (type(self._policy) is not provenance.TrustedPolicy
                or not callable(self._output_provider)
                or type(self._cyclonedx) is not str or not os.path.isabs(self._cyclonedx)
                or "\0" in self._cyclonedx):
            raise PublicationError("Trusted policy, job context and validator required")
        approval = _approval(self._approval_verifier, self._policy)
        if type(token) is not list:
            raise PublicationError("Invalid scan fence")
        token = token.copy()
        try:
            snapshot = self._store.read()
        except git_store.StoreError as exc:
            raise PublicationError("Cannot read durable state") from exc
        if snapshot.commit != expected_commit:
            raise git_store.Conflict("Data branch changed; reread and replan")
        try:
            state.succeed_with_cas_fence(snapshot.state, token, now)
            task = snapshot.state["scans"][token[1]]
            identity_fields = task["identity"]
            identity = provenance.ScanIdentity(identity_fields["registry"], identity_fields["repository"],
                                               identity_fields["manifest-digest"], identity_fields["platform"])
        except (state.StateError, KeyError, TypeError, IndexError) as exc:
            raise PublicationError("Invalid or stale scan fence") from exc
        _require_persisted_run_binding(task, run_id)
        _require_isolated_validation()
        try:
            evidence = provenance.verify_provenance(self._api, self._output_provider, self._policy,
                                                    run_id, identity, self._allowlist)
            sbom = bundle.validate_bundle(io.BytesIO(evidence.archive), evidence.archive_digest,
                                          identity.registry, identity.repository, identity.digest,
                                          identity.platform, self._allowlist, cyclonedx=self._cyclonedx)
        except (ScanError, OSError, ValueError, TypeError, KeyError, RuntimeError,
                subprocess.SubprocessError) as exc:
            raise PublicationError("Provenance or bundle validation failed") from exc
        if type(sbom) is not bytes or not 0 < len(sbom) <= git_store.MAX_SBOM:
            raise PublicationError("Invalid validated SBOM")
        publication = {
            "repository_id": evidence.repository_id, "workflow_id": self._policy.workflow_id,
            "workflow_path": self._policy.workflow_path, "head_sha": evidence.head_sha,
            "run_id": evidence.run_id, "job_id": evidence.job_id, "artifact_id": evidence.artifact_id,
            "archive_digest": evidence.archive_digest, "approval_authority": approval.authority,
            "approval_id": approval.approval_id, "approval_digest": approval.evidence_digest,
        }
        try:
            committed = self._store.commit_scan_unchecked(expected_commit, token, now, sbom,
                                                           self._allowlist, publication=publication)
        except git_store.Conflict:
            raise
        except git_store.StoreError as exc:
            raise OutcomeUnknown("Commit outcome unknown; reread and reconcile") from exc
        return PublicationResult(committed, approval, evidence)
