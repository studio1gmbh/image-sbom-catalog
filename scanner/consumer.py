"""Version 1 public scan records; these describe consistency, not provenance."""

import hashlib
import json

from scanner import catalog
from scanner.scan import DIGEST, MAX_SBOM_BYTES, ScanError, no_duplicate_keys, no_nonfinite_constants

FORMAT_PATH = "catalog/v1/format.json"
FORMAT_CONTENT = b'{"version":1}\n'
MAX_RECORD = 2048
STATUSES = frozenset(("pending", "running", "failed", "succeeded"))


def paths(identity):
    if (type(identity) is not dict or set(identity) != {"registry", "repository", "manifest-digest", "platform"}
            or any(type(value) is not str for value in identity.values())):
        raise ScanError("Invalid public scan identity")
    repository = identity["repository"]
    allowlist = {"docker_hub_namespaces": [], "docker_hub_repositories": [repository]}
    sbom = catalog.sbom_path(identity["registry"], repository, identity["manifest-digest"],
                             identity["platform"], allowlist)
    suffix = sbom.removeprefix("sboms/" + identity["registry"] + "/" + repository + "/")
    record = ("catalog/v1/records/" + identity["registry"] + "/" + repository + "/~/" +
              suffix.removesuffix(".cdx.json") + ".json")
    return record, sbom


def dtrack_paths(identity):
    record, sbom = paths(identity)
    return (record.replace("catalog/v1/records/", "catalog/v1/dtrack-records/", 1),
            sbom.removesuffix(".cdx.json") + ".dtrack.cdx.json")


def encode_record(identity, status, sbom=None):
    _, path = paths(identity)
    if type(status) is not str or status not in STATUSES:
        raise ScanError("Invalid public scan status")
    record = {"version": 1, "identity": identity, "status": status}
    if status == "succeeded":
        if type(sbom) is not bytes or not 0 < len(sbom) <= MAX_SBOM_BYTES:
            raise ScanError("Successful record requires a valid SBOM")
        record["sbom"] = {"path": path, "sha256": "sha256:" + hashlib.sha256(sbom).hexdigest()}
    elif sbom is not None:
        raise ScanError("Unfinished record cannot contain an SBOM")
    raw = (json.dumps(record, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
           + "\n").encode("utf-8")
    if len(raw) > MAX_RECORD:
        raise ScanError("Public scan record too large")
    return raw


def encode_dtrack_record(identity, sbom):
    _, path = dtrack_paths(identity)
    if type(sbom) is not bytes or not 0 < len(sbom) <= MAX_SBOM_BYTES:
        raise ScanError("DTrack record requires a valid SBOM")
    record = {
        "version": 1,
        "identity": identity,
        "status": "succeeded",
        "sbom": {"path": path, "sha256": "sha256:" + hashlib.sha256(sbom).hexdigest()},
    }
    raw = (json.dumps(record, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
           + "\n").encode("utf-8")
    if len(raw) > MAX_RECORD:
        raise ScanError("DTrack record too large")
    return raw


def parse_record(raw, identity):
    """Validate a record for the exact expected identity; return its parsed data."""
    _, path = paths(identity)
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_RECORD:
        raise ScanError("Invalid public scan record size")
    try:
        record = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicate_keys,
                            parse_constant=no_nonfinite_constants)
        if (type(record) is not dict or type(record.get("version")) is not int or record["version"] != 1
                or record.get("identity") != identity or record.get("status") not in STATUSES):
            raise ScanError("Invalid public scan record")
        if record["status"] == "succeeded":
            sbom = record.get("sbom")
            if (set(record) != {"version", "identity", "status", "sbom"} or type(sbom) is not dict
                    or set(sbom) != {"path", "sha256"} or sbom["path"] != path
                    or type(sbom["sha256"]) is not str or not DIGEST.fullmatch(sbom["sha256"])):
                raise ScanError("Invalid successful scan record")
        elif set(record) != {"version", "identity", "status"}:
            raise ScanError("Invalid unfinished scan record")
        return record
    except (UnicodeError, ValueError, TypeError, RecursionError) as exc:
        raise ScanError("Invalid public scan record") from exc


def parse_dtrack_record(raw, identity):
    """Validate a DTrack record without relaxing the existing full record contract."""
    _, path = dtrack_paths(identity)
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_RECORD:
        raise ScanError("Invalid DTrack record size")
    try:
        record = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicate_keys,
                            parse_constant=no_nonfinite_constants)
        sbom = record.get("sbom") if type(record) is dict else None
        if (type(record) is not dict or set(record) != {"version", "identity", "status", "sbom"}
                or type(record.get("version")) is not int or record["version"] != 1
                or record.get("identity") != identity or record.get("status") != "succeeded"
                or type(sbom) is not dict or set(sbom) != {"path", "sha256"}
                or sbom["path"] != path or type(sbom["sha256"]) is not str
                or not DIGEST.fullmatch(sbom["sha256"])):
            raise ScanError("Invalid DTrack record")
        return record
    except (UnicodeError, ValueError, TypeError, RecursionError) as exc:
        raise ScanError("Invalid DTrack record") from exc


def verify_sbom(record, sbom):
    if (type(record) is not dict or record.get("status") != "succeeded"
            or type(record.get("sbom")) is not dict or type(record["sbom"].get("sha256")) is not str
            or type(sbom) is not bytes
            or not 0 < len(sbom) <= MAX_SBOM_BYTES
            or "sha256:" + hashlib.sha256(sbom).hexdigest() != record["sbom"]["sha256"]):
        raise ScanError("SBOM does not match public scan record")


def verify_dtrack_sbom(record, sbom):
    if (type(record) is not dict or record.get("status") != "succeeded"
            or type(record.get("sbom")) is not dict or type(record["sbom"].get("sha256")) is not str
            or type(sbom) is not bytes
            or not 0 < len(sbom) <= MAX_SBOM_BYTES
            or "sha256:" + hashlib.sha256(sbom).hexdigest() != record["sbom"]["sha256"]):
        raise ScanError("DTrack SBOM does not match public scan record")
