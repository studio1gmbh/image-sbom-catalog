"""Validate issue events and resolve supplemental manifests for the staging workflow."""

import json
import os
import re
import sys
import time

from scanner.index import resolve_arm64
from scanner.issue import parse_issue_event
from scanner.scan import ROOT, ScanError, no_duplicate_keys


def issue_outputs(event, bot_id, allowlist):
    request = parse_issue_event(event, bot_id, allowlist)
    return {
        "registry": request["registry"],
        "repository": request["repository"],
        "manifest_digest": request["manifest-digest"],
        "platform": request["platform"],
        "index_digest": request.get("index-digest", ""),
    }


def resolve_with_retries(registry, repository, digest, platform, index_digest, allowlist):
    for attempt in range(3):
        try:
            return resolve_arm64(registry, repository, digest, platform, index_digest, allowlist)
        except ScanError as exc:
            if attempt == 2:
                raise
            delay = 60 * (attempt + 1)
            print("Index resolution failed: {}. Retrying in {} seconds.".format(exc, delay), file=sys.stderr)
            time.sleep(delay)


def write_outputs(path, outputs):
    for key, value in outputs.items():
        if (not re.fullmatch(r"[a-z][a-z0-9_]*", key) or not isinstance(value, str)
                or "\n" in value or "\r" in value):
            raise ScanError("Invalid workflow output")
    with open(path, "a", encoding="utf-8") as file:
        for key, value in outputs.items():
            file.write("{}={}\n".format(key, value))


def main():
    try:
        if os.environ.get("GITHUB_RUN_ATTEMPT") != "1":
            raise ScanError("Only the first workflow run attempt is supported")
        with (ROOT / "config/image-allowlist.json").open(encoding="utf-8") as file:
            allowlist = json.load(file, object_pairs_hook=no_duplicate_keys)
        if sys.argv[1:] == ["issue"]:
            bot_id = os.environ.get("SCANNER_REQUESTER_BOT_ID", "")
            if not bot_id.isascii() or not bot_id.isdecimal() or len(bot_id) > 20:
                raise ScanError("Expected requester bot ID is not configured")
            with open(os.environ["GITHUB_EVENT_PATH"], "rb") as file:
                raw = file.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise ScanError("Issue event too large")
            event = json.loads(raw, object_pairs_hook=no_duplicate_keys)
            outputs = issue_outputs(event, int(bot_id), allowlist)
        elif sys.argv[1:] == ["index"]:
            digest = resolve_with_retries(
                os.environ["IMAGE_REGISTRY"], os.environ["IMAGE_REPOSITORY"],
                os.environ["IMAGE_MANIFEST_DIGEST"], os.environ["IMAGE_PLATFORM"],
                os.environ["IMAGE_INDEX_DIGEST"], allowlist,
            )
            outputs = {"arm64_digest": digest or ""}
        else:
            raise ScanError("Expected issue or index command")
        write_outputs(os.environ["GITHUB_OUTPUT"], outputs)
    except (KeyError, OSError, UnicodeError, ValueError, RecursionError, ScanError) as exc:
        print("Workflow validation failed: " + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
