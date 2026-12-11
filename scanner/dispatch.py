"""Persist one idempotent task claim per authenticated GitHub workflow run."""

import json
import secrets
from dataclasses import dataclass

from scanner import recovery, state
from scanner.git_store import MAX_CAS_RETRIES, Conflict, Snapshot, StoreError
from scanner.request import parse_request
from scanner.scan import ScanError


@dataclass(frozen=True)
class Claim:
    snapshot: Snapshot
    token: list
    identity: dict


def _validate_identity(kind, identity, allowlist):
    if kind not in ("scans", "indexes"):
        raise ScanError("Invalid task kind")
    parse_request(json.dumps(identity, separators=(",", ":"), sort_keys=True), allowlist)


def _reject_reused_run(snapshot, run_id):
    state.validate_state(snapshot.state)
    if any(run_id in task.get("run_binding", {}).get("used", [])
           for kind in ("scans", "indexes") for task in snapshot.state[kind].values()):
        raise ScanError("GitHub run already claimed a task")


def _reconcile_attempt(snapshot, run_id, attempted):
    """Return a claim only when a read proves one of this run's exact fences."""
    state.validate_state(snapshot.state)
    for claim_id, (kind, key, identity) in attempted.items():
        task = snapshot.state[kind].get(key)
        if (task is not None and task["status"] == "running" and task["claim_id"] == claim_id
                and task.get("run_binding", {}).get("active") == run_id
                and task["identity"] == identity):
            token = [kind, key, task["run"], task["attempt"], claim_id]
            return Claim(snapshot, token, identity)
    return None


def claim_next(store, api, run_id, allowlist, *, lease_seconds=7200,
               max_conflicts=MAX_CAS_RETRIES, preferred=None):
    """Recover expired fences and claim one ready task using GitHub server time.

    The caller must authorize the workflow context and protect its GitHub App
    credentials; no input or environment is authenticated by this function.
    A run ID used by any task is never claimed again. Each uncertain attempt has
    a distinct claim ID; a claim is returned only after a read proves one of
    this run's exact fences is durable.
    """
    if (type(run_id) is not int or run_id <= 0 or type(lease_seconds) is not int
            or not 1 <= lease_seconds <= 86400 or type(max_conflicts) is not int
            or not 0 <= max_conflicts <= MAX_CAS_RETRIES):
        raise ScanError("Invalid dispatch limits or GitHub run")
    if (preferred is not None and (type(preferred) is not tuple or len(preferred) != 2
                                   or preferred[0] not in ("scans", "indexes")
                                   or type(preferred[1]) is not str)):
        raise ScanError("Invalid preferred task")
    now = api.server_time()
    _reject_reused_run(store.read(), run_id)
    report = recovery.recover_expired_claims(store, now, max_conflicts=max_conflicts)
    snapshot = report.snapshot
    attempted = {}
    for attempt in range(max_conflicts + 1):
        reconciled = _reconcile_attempt(snapshot, run_id, attempted)
        if reconciled is not None:
            return reconciled
        _reject_reused_run(snapshot, run_id)
        tasks = snapshot.state
        eligible = ((kind, key, task) for kind in ("scans", "indexes")
                    for key, task in tasks[kind].items()
                    if (preferred is None or preferred == (kind, key))
                    and task["status"] == "pending" and task["available_at"] <= now)
        selected = min(eligible, key=lambda entry: (entry[2]["available_at"], entry[2]["created_at"],
                                                    entry[0] != "scans", entry[1]), default=None)
        if selected is None:
            return None
        kind, key, task = selected
        identity = task["identity"].copy()
        _validate_identity(kind, identity, allowlist)
        claim_id = secrets.token_hex(32)
        attempted[claim_id] = (kind, key, identity)
        try:
            claimed, token = store.claim(snapshot.commit, kind, key, now, lease_seconds, claim_id,
                                         github_run_id=run_id)
            return Claim(claimed, token, identity)
        except Conflict:
            if attempt == max_conflicts:
                raise
            snapshot = store.read()
        except StoreError as original:
            try:
                current = store.read()
                reconciled = _reconcile_attempt(current, run_id, attempted)
                if reconciled is not None:
                    return reconciled
            except (StoreError, state.StateError, KeyError, TypeError) as exc:
                raise StoreError("Claim outcome unknown; reconciliation failed") from exc
            if attempt < max_conflicts:
                snapshot = current
                continue
            raise StoreError("Claim outcome unknown; exact fence not confirmed") from original
    raise ScanError("Unreachable dispatch state")
