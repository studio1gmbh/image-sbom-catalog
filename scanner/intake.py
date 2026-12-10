"""Prepare an authenticated opening event for durable state storage."""

import json

from scanner.issue import parse_issue_event
from scanner.plan import plan_requests
from scanner.scan import ScanError
from scanner.state import add_plan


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


def persist_opening(store, event, bot_id, allowlist, now):
    """Record an opening against the observed data-branch head.

    A conflict or uncertain write must be reconciled by the caller, which must
    authenticate the delivery and preserve it until persistence is confirmed.
    """
    snapshot = store.read()
    updated = accept_opening(snapshot.state, event, bot_id, allowlist, now)
    if updated == snapshot.state:
        return snapshot
    return store.write(snapshot.commit, updated)
