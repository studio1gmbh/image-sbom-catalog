"""Revalidate a previously recorded issue before considering it for recovery."""

import json
from dataclasses import dataclass

from scanner.git_store import MAX_CAS_RETRIES, Conflict, Snapshot, StoreError
from scanner.request import parse_request
from scanner.scan import ScanError
from scanner.state import StateError, validate_state


class MissingOpeningSnapshot(ScanError):
    """No recorded opening request exists; loss must be established separately."""


@dataclass(frozen=True)
class RecoveryReport:
    snapshot: Snapshot
    recovered: int
    superseded: int


def _claim_fingerprint(task):
    return (task["status"], task["run"], task["attempt"], task["claim_id"], task["lease_until"])


def recover_expired_claims(store, now, *, max_items=100, max_conflicts=MAX_CAS_RETRIES):
    """Revoke observed expired claims through CAS without replaying newer claims.

    The caller must obtain ``now`` from an authenticated trusted clock and
    authorize this execution. A successful revocation schedules a pending retry
    or terminal failure; this function does not launch a scanner. A timeout is
    retried only after a fresh read confirms the exact original fence remains.
    """
    if (type(now) is not int or now < 0 or type(max_items) is not int or not 1 <= max_items <= 100
            or type(max_conflicts) is not int or not 0 <= max_conflicts <= MAX_CAS_RETRIES):
        raise ScanError("Invalid recovery limits or trusted time")
    snapshot = store.read()
    validate_state(snapshot.state)
    candidates = []
    for kind in ("indexes", "scans"):
        for key, task in sorted(snapshot.state[kind].items()):
            if task["status"] == "running" and task["lease_until"] <= now:
                candidates.append((kind, key, _claim_fingerprint(task)))
                if len(candidates) == max_items:
                    break
        if len(candidates) == max_items:
            break
    recovered = superseded = 0
    for kind, key, fingerprint in candidates:
        for attempt in range(max_conflicts + 1):
            task = snapshot.state[kind][key]
            if _claim_fingerprint(task) != fingerprint:
                superseded += 1
                break
            try:
                snapshot = store.recover(snapshot.commit, kind, key, now)
                recovered += 1
                break
            except Conflict:
                if attempt == max_conflicts:
                    raise
                snapshot = store.read()
                validate_state(snapshot.state)
            except StoreError as original:
                try:
                    current = store.read()
                    validate_state(current.state)
                    current_fingerprint = _claim_fingerprint(current.state[kind][key])
                except (StoreError, StateError, KeyError, TypeError) as exc:
                    raise StoreError("Recovery outcome unknown; reconciliation failed") from exc
                if current_fingerprint != fingerprint:
                    snapshot = current
                    superseded += 1
                    break
                if attempt < max_conflicts:
                    snapshot = current
                    continue
                raise StoreError("Recovery outcome unknown; original claim remains") from original
    return RecoveryReport(snapshot, recovered, superseded)


def recover_with_github_clock(store, api, *, max_items=100, max_conflicts=MAX_CAS_RETRIES):
    """Use the authenticated GitHub response clock, not the runner's clock."""
    return recover_expired_claims(store, api.server_time(),
                                  max_items=max_items, max_conflicts=max_conflicts)


def validate_recovery_issue(issue, issue_number, bot_id, state, allowlist):
    """Match GitHub issue data to its independently persisted opening snapshot.

    The caller must authenticate the GitHub response and the durable state,
    whose snapshot must have come from the verified original opening event.
    MissingOpeningSnapshot does not prove the event was lost rather than still
    in flight. Never use the current issue body to reconstruct the missing input.
    """
    if (type(issue_number) is not int or issue_number <= 0
            or type(bot_id) is not int or bot_id <= 0):
        raise ScanError("Invalid trusted issue expectations")
    try:
        validate_state(state)
        if (type(issue["number"]) is not int or issue["number"] != issue_number
                or "pull_request" in issue
                or issue["user"]["type"] != "Bot"
                or type(issue["user"]["id"]) is not int or issue["user"]["id"] != bot_id):
            raise ScanError("Issue does not match the recorded requester")
        request_id = state["issues"].get(str(issue_number))
        if request_id is None:
            raise MissingOpeningSnapshot("No recorded opening request for issue")
        original = state["requests"][request_id]["request"]
        # Revalidate both copies against the current trusted allowlist.
        original = parse_request(json.dumps(original, ensure_ascii=True), allowlist)
        current = parse_request(issue["body"], allowlist)
        if current != original:
            raise ScanError("Issue body differs from its recorded opening request")
        return current
    except (KeyError, TypeError, ValueError, RecursionError, StateError) as exc:
        raise ScanError("Missing or invalid recovery snapshot") from exc
