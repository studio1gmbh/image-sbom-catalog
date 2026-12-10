"""Authenticate an issue-opened event and validate its scan request."""

import json
import os
import sys

from scanner.request import no_duplicate_keys, parse_request
from scanner.scan import ROOT, ScanError


def parse_issue_event(event, expected_bot_id, allowlist):
    if not isinstance(expected_bot_id, int) or isinstance(expected_bot_id, bool) or expected_bot_id <= 0:
        raise ScanError("Expected requester bot ID is not configured")
    try:
        issue = event["issue"]
        author = issue["user"]
        sender = event["sender"]
        if (event["action"] != "opened" or "pull_request" in issue
                or author["type"] != "Bot" or type(author["id"]) is not int or author["id"] != expected_bot_id
                or sender["type"] != "Bot" or type(sender["id"]) is not int or sender["id"] != expected_bot_id):
            raise ScanError("Issue event is not from the configured requester")
        return parse_request(issue["body"], allowlist)
    except (KeyError, TypeError) as exc:
        raise ScanError("Invalid issue event") from exc


def main():
    try:
        bot_id = os.environ.get("SCANNER_REQUESTER_BOT_ID", "")
        if not bot_id.isascii() or not bot_id.isdecimal() or len(bot_id) > 20:
            raise ScanError("Expected requester bot ID is not configured")
        with open(os.environ["GITHUB_EVENT_PATH"], "rb") as file:
            raw = file.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ScanError("Issue event too large")
        event = json.loads(raw, object_pairs_hook=no_duplicate_keys)
        with (ROOT / "config/image-allowlist.json").open(encoding="utf-8") as file:
            allowlist = json.load(file)
        print(json.dumps(parse_issue_event(event, int(bot_id), allowlist), separators=(",", ":"), sort_keys=True))
    except (KeyError, OSError, UnicodeError, ValueError, RecursionError, ScanError) as exc:
        print("Invalid issue event: " + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
