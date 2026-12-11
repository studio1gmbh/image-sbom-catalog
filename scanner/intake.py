"""Prepare an authenticated opening event for durable state storage."""

import json

from scanner.git_store import MAX_CAS_RETRIES, Conflict, StoreError
from scanner.issue import parse_issue_event
from scanner.plan import plan_requests
from scanner.scan import ScanError
from scanner.state import add_plan, new_state


def accept_opening(state, event, bot_id, allowlist, now):
    """Validate an opening event and merge its request into state.

    The caller must authenticate the event delivery and atomically persist the
    returned state before acknowledging it or starting any work.
    """
    request = parse_issue_event(event, bot_id, allowlist)
    try:
        number = event["issue"]["number"]
    except (KeyError, TypeError) as exc:
        raise ScanError("Missing issue number") from exc
    if type(number) is not int or number <= 0 or len(str(number)) > 20:
        raise ScanError("Invalid issue number")
    body = json.dumps(request, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
    plan = plan_requests([body], allowlist)
    request_id = next(iter(plan["requests"]))
    return add_plan(state, plan, now, {str(number): request_id})


def persist_opening(store, event, bot_id, allowlist, now, *, max_conflicts=MAX_CAS_RETRIES):
    """Record an opening against the observed data-branch head.

    Retry known conflicts after rereading and revalidating. An uncertain write is
    acknowledged only when a fresh read proves this exact issue/request binding
    is durable. If it is absent, retry the same verified opening only after that
    read, rebuilding the mutation against the observed head.
    The caller must authenticate and preserve the original event until confirmed.
    """
    if type(max_conflicts) is not int or not 0 <= max_conflicts <= MAX_CAS_RETRIES:
        raise ScanError("Invalid conflict retry limit")
    for attempt in range(max_conflicts + 1):
        snapshot = store.read(allow_missing=True)
        previous = snapshot.state if snapshot.state is not None else new_state()
        updated = accept_opening(previous, event, bot_id, allowlist, now)
        if snapshot.state is not None and updated == previous:
            return snapshot
        issue_ref = str(event["issue"]["number"])
        request_id = updated["issues"][issue_ref]
        try:
            return store.write(snapshot.commit, updated, initialize=snapshot.state is None)
        except Conflict:
            if attempt == max_conflicts:
                raise
        except StoreError as original:
            try:
                current = store.read(allow_missing=True)
                reconciled = (accept_opening(current.state, event, bot_id, allowlist, now)
                              if current.state is not None else None)
            except (StoreError, ScanError, ValueError, KeyError, TypeError) as exc:
                raise StoreError("Opening outcome unknown; reconciliation failed") from exc
            if (current.state is not None and reconciled == current.state
                    and current.state["issues"].get(issue_ref) == request_id):
                return current
            if attempt < max_conflicts:
                # The same immutable opening is safe to retry after an uncertain write:
                # the next iteration rereads and replans against the exact current head.
                continue
            raise StoreError("Opening outcome unknown; binding not confirmed") from original
