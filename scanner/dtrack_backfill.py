"""Stage or publish DTrack projections from existing successful catalog SBOMs."""

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from scanner import consumer, dtrack, environment_guard
from scanner.scan import MAX_SBOM_BYTES, ScanError, no_duplicate_keys, no_nonfinite_constants

WORKFLOW_PATH = ".github/workflows/backfill-dtrack-sboms.yml"
_COMMIT = re.compile(r"[0-9a-f]{40}\Z")


@dataclass(frozen=True)
class Variant:
    identity: dict
    full_sbom: bytes
    dtrack_sbom: bytes


def _read(root, relative, limit):
    path = root / relative
    if path.is_symlink() or not path.is_file():
        raise ScanError("Catalog file is missing or not a regular file: " + relative)
    if path.stat().st_size > limit:
        raise ScanError("Catalog file exceeds its size limit: " + relative)
    raw = path.read_bytes()
    if not raw or len(raw) > limit:
        raise ScanError("Catalog file is empty or exceeds its size limit: " + relative)
    return raw


def _write_stage(root, relative, data):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.is_symlink() or path.read_bytes() != data:
            raise ScanError("Staging output already exists with different contents: " + relative)
        return
    path.write_bytes(data)


def _catalog_commit(directory):
    result = subprocess.run(["git", "-C", str(directory), "rev-parse", "HEAD"],
                            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
    commit = result.stdout.decode("ascii").strip()
    if not _COMMIT.fullmatch(commit):
        raise ScanError("Invalid catalog-data checkout")
    return commit


def prepare(catalog_data_directory, output_directory, allowlist):
    """Project every successful full record, without accessing credentials or remote services."""
    catalog_data = Path(catalog_data_directory).resolve()
    output = Path(output_directory).resolve()
    if (catalog_data == output or catalog_data in output.parents or output in catalog_data.parents):
        raise ScanError("Backfill staging and catalog source must be separate directories")
    record_root = catalog_data / "catalog/v1/records"
    if not record_root.is_dir():
        raise ScanError("Full catalog records directory is missing")
    variants = []
    seen = set()
    succeeded = 0
    for record_path in sorted(record_root.rglob("*.json")):
        relative_record = record_path.relative_to(catalog_data).as_posix()
        raw_record = _read(catalog_data, relative_record, consumer.MAX_RECORD)
        try:
            parsed = json.loads(raw_record, object_pairs_hook=no_duplicate_keys,
                                parse_constant=no_nonfinite_constants)
            identity = parsed.get("identity") if type(parsed) is dict else None
            record = consumer.parse_record(raw_record, identity)
            expected_record_path, full_path = consumer.paths(identity)
        except (ScanError, TypeError, ValueError, RecursionError) as exc:
            raise ScanError("Invalid full catalog record: " + relative_record) from exc
        if expected_record_path != relative_record:
            raise ScanError("Full catalog record identity does not match its path")
        if record["status"] != "succeeded":
            continue
        identity_key = tuple(identity[key] for key in ("registry", "repository", "manifest-digest", "platform"))
        if identity_key in seen:
            raise ScanError("Duplicate successful full SBOM identity")
        seen.add(identity_key)
        succeeded += 1
        full_sbom = _read(catalog_data, full_path, MAX_SBOM_BYTES)
        consumer.verify_sbom(record, full_sbom)
        dtrack_record_path, dtrack_path = consumer.dtrack_paths(identity)
        existing_record = (catalog_data / dtrack_record_path).exists()
        existing_sbom = (catalog_data / dtrack_path).exists()
        if existing_record or existing_sbom:
            if not existing_record or not existing_sbom:
                raise ScanError("Incomplete existing DTrack publication")
            raw_dtrack_record = _read(catalog_data, dtrack_record_path, consumer.MAX_RECORD)
            existing_dtrack_record = consumer.parse_dtrack_record(raw_dtrack_record, identity)
            dtrack_sbom = _read(catalog_data, dtrack_path, MAX_SBOM_BYTES)
            consumer.verify_dtrack_sbom(existing_dtrack_record, dtrack_sbom)
            if dtrack_sbom != dtrack.project(full_sbom):
                raise ScanError("Existing DTrack SBOM does not match the projection")
            continue
        projected = dtrack.project(full_sbom)
        raw_dtrack_record = consumer.encode_dtrack_record(identity, projected)
        _write_stage(output, dtrack_path, projected)
        _write_stage(output, dtrack_record_path, raw_dtrack_record)
        variants.append(Variant(identity, full_sbom, projected))
    return succeeded, variants


def publish(catalog_data_directory, output_directory, store, allowlist):
    directory = Path(catalog_data_directory)
    source_commit = _catalog_commit(directory)
    snapshot = store.read()
    if snapshot.commit != source_commit:
        raise ScanError("catalog-data checkout is not the current protected branch head")
    succeeded, variants = prepare(directory, output_directory, allowlist)
    for variant in variants:
        snapshot = store.read()
        snapshot = store.write_dtrack_variant(snapshot.commit, variant.identity,
                                               variant.full_sbom, variant.dtrack_sbom, allowlist)
    return succeeded, len(variants), snapshot


def _validate_workflow_context(env):
    environment_guard.verify_context(env, workflow=WORKFLOW_PATH)
    if (env.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or env.get("BACKFILL_CONFIRM") != "true"):
        raise ScanError("DTrack backfill requires confirmed manual dispatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog-data", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--publish", action="store_true")
    parser.add_argument("--preflight", action="store_true")
    args = parser.parse_args()
    try:
        with (Path(__file__).resolve().parents[1] / "config/image-allowlist.json").open(
                encoding="utf-8") as file:
            allowlist = json.load(file, object_pairs_hook=no_duplicate_keys)
        if args.preflight:
            _validate_workflow_context(os.environ)
            from scanner.staging_verify import GitHub
            api = GitHub(environment_guard.REPOSITORY, os.environ.get("GH_TOKEN"))
            environment_guard.verify_environment(api)
            environment_guard.verify_branch_rules(api)
            print("Backfill protections checked before publisher credentials are requested.")
            return 0
        if args.publish:
            _validate_workflow_context(os.environ)
            from scanner import pipeline
            succeeded, created, _ = publish(args.catalog_data, args.output, pipeline._store(os.environ),
                                            allowlist)
        else:
            succeeded, variants = prepare(args.catalog_data, args.output, allowlist)
            created = len(variants)
        print("Successful full SBOMs: {}; DTrack variants staged or published: {}".format(
            succeeded, created))
    except (ScanError, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        print(str(exc) if isinstance(exc, ScanError) else "DTrack backfill failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
