"""Build a deterministic, side-effect-free plan for validated issue bodies."""

import hashlib
import json

from scanner.request import parse_request


def identity(kind, fields):
    encoded = json.dumps([kind, fields], ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def plan_requests(bodies, allowlist):
    requests, scans, indexes = {}, {}, {}
    for body in bodies:
        request = parse_request(body, allowlist)
        scan = {key: request[key] for key in ("registry", "repository", "manifest-digest", "platform")}
        scan_id = identity("scan", scan)
        scans[scan_id] = scan
        request_id = identity("request", request)
        entry = {"request": request, "scan": scan_id}
        if "index-digest" in request:
            index = dict(scan, **{"index-digest": request["index-digest"]})
            index_id = identity("index", index)
            indexes[index_id] = index
            entry["index"] = index_id
        requests[request_id] = entry
    return {
        "requests": dict(sorted(requests.items())),
        "scans": dict(sorted(scans.items())),
        "indexes": dict(sorted(indexes.items())),
    }
