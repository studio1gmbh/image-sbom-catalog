"""Revalidate a previously recorded issue before considering it for recovery."""

import json

from scanner.request import parse_request
from scanner.scan import ScanError
from scanner.state import StateError, validate_state


class MissingOpeningSnapshot(ScanError):
    """No recorded opening request exists; loss must be established separately."""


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
