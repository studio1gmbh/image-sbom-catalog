"""Strict parsing of public issue request bodies."""

import json
import sys

from scanner.scan import DIGEST, ROOT, ScanError, validate_request


def no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ScanError("Duplicate JSON field")
        result[key] = value
    return result


def parse_request(body, allowlist):
    if not isinstance(body, str) or len(body.encode("utf-8")) > 4096:
        raise ScanError("Invalid request body size")
    try:
        request = json.loads(body, object_pairs_hook=no_duplicate_keys)
    except (ValueError, RecursionError) as exc:
        raise ScanError("Invalid request JSON") from exc
    required = {"registry", "repository", "manifest-digest", "platform"}
    if not isinstance(request, dict) or set(request) not in (required, required | {"index-digest"}):
        raise ScanError("Unexpected or missing request fields")
    if any(not isinstance(value, str) for value in request.values()):
        raise ScanError("Request values must be strings")
    validate_request(request["registry"], request["repository"], request["manifest-digest"],
                     request["platform"], allowlist)
    if "index-digest" in request and not DIGEST.fullmatch(request["index-digest"]):
        raise ScanError("Expected a full lowercase sha256 index digest")
    return request


def main():
    try:
        body = sys.stdin.buffer.read(4097).decode("utf-8")
        with (ROOT / "config/image-allowlist.json").open(encoding="utf-8") as file:
            allowlist = json.load(file)
        request = parse_request(body, allowlist)
        print(json.dumps(request, separators=(",", ":"), sort_keys=True))
    except (OSError, UnicodeError, ValueError, ScanError) as exc:
        print("Invalid request: " + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
