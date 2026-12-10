#!/usr/bin/env python3
"""Stage a validated SBOM for one explicitly approved Docker Hub image."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent.parent
CYCLONEDX_VERSION = "1.7"
MAX_SCAN_JSON_BYTES = 128 * 1024 * 1024
MAX_SBOM_BYTES = 32 * 1024 * 1024
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
REPOSITORY = re.compile(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)+\Z")
NAMESPACE = re.compile(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*\Z")
MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}


class ScanError(Exception):
    pass


def no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ScanError("Duplicate JSON field")
        result[key] = value
    return result


def no_nonfinite_constants(value):
    raise ScanError("Invalid JSON constant")


def validate_request(registry, repository, digest, platform, allowlist):
    if registry != "docker.io":
        raise ScanError("Only canonical registry docker.io is supported")
    if len(repository) > 255 or not REPOSITORY.fullmatch(repository):
        raise ScanError("Invalid canonical Docker Hub repository")
    if not DIGEST.fullmatch(digest):
        raise ScanError("Expected a full lowercase sha256 manifest digest")
    if platform not in ("linux/amd64", "linux/arm64"):
        raise ScanError("Supported platforms: linux/amd64, linux/arm64")
    if not isinstance(allowlist, dict) or set(allowlist) != {
        "docker_hub_namespaces", "docker_hub_repositories"
    }:
        raise ScanError("Invalid allowlist")
    namespaces = allowlist["docker_hub_namespaces"]
    repositories = allowlist["docker_hub_repositories"]
    if (not isinstance(namespaces, list) or not isinstance(repositories, list)
            or any(not isinstance(n, str) or not NAMESPACE.fullmatch(n) for n in namespaces)
            or any(not isinstance(r, str) or len(r) > 255 or not REPOSITORY.fullmatch(r)
                   for r in repositories)):
        raise ScanError("Invalid allowlist entries")
    if repository.split("/")[0] not in namespaces and repository not in repositories:
        raise ScanError("Repository is not allowlisted")


def decode_verified(encoded, expected_digest):
    if not isinstance(encoded, str) or not isinstance(expected_digest, str) or not DIGEST.fullmatch(expected_digest):
        raise ScanError("Missing or invalid image metadata")
    try:
        raw = base64.b64decode(encoded, validate=True)
        if "sha256:" + hashlib.sha256(raw).hexdigest() != expected_digest:
            raise ScanError("Image metadata digest mismatch")
        result = json.loads(raw, object_pairs_hook=no_duplicate_keys, parse_constant=no_nonfinite_constants)
    except (ValueError, TypeError, RecursionError) as exc:
        raise ScanError("Invalid image metadata") from exc
    if not isinstance(result, dict):
        raise ScanError("Invalid image metadata")
    return result


def validate_platform_details(platform, details):
    if not isinstance(details, dict) or platform not in ("linux/amd64", "linux/arm64"):
        raise ScanError("Invalid image platform metadata")
    if (details.get("os"), details.get("architecture")) != tuple(platform.split("/")):
        raise ScanError("Image platform does not match request")
    baseline_variants = (None, "", "v1") if platform == "linux/amd64" else (None, "", "8", "v8", "v8.0")
    if (details.get("variant") not in baseline_variants
            or details.get("os.version") not in (None, "")
            or details.get("os.features") not in (None, [])
            or details.get("features") not in (None, [])):
        raise ScanError("Image platform qualifiers cannot be represented in the catalog")


def validate_outputs(syft, bom, registry, repository, digest, platform):
    try:
        source = syft["source"]
        metadata = source["metadata"]
        component = bom["metadata"]["component"]
        if bom.get("specVersion") != CYCLONEDX_VERSION:
            raise ScanError("Expected CycloneDX 1.7")
        if (source["type"] != "image" or source["name"] != registry + "/" + repository
                or source["version"] != digest or metadata["manifestDigest"] != digest
                or metadata["mediaType"] not in MANIFEST_TYPES
                or component["type"] != "container"
                or component["name"] != registry + "/" + repository
                or component["version"] != digest or bom["bomFormat"] != "CycloneDX"):
            raise ScanError("SBOM source identity does not match request")
        manifest = decode_verified(metadata["manifest"], digest)
        if (manifest["schemaVersion"] != 2 or manifest["mediaType"] not in MANIFEST_TYPES
                or manifest["mediaType"] != metadata["mediaType"]):
            raise ScanError("Digest does not identify a supported image manifest")
        config = decode_verified(metadata["config"], manifest["config"]["digest"])
        validate_platform_details(platform, config)
        validate_platform_details(platform, metadata)
    except (KeyError, TypeError) as exc:
        raise ScanError("Incomplete scanner output") from exc


def run_scan(registry, repository, digest, platform, allowlist, output, syft="syft", cyclonedx="cyclonedx",
             syft_output=None):
    validate_request(registry, repository, digest, platform, allowlist)
    output = Path(output)
    if syft_output is not None:
        syft_output = Path(syft_output)
        if output.resolve() == syft_output.resolve():
            raise ScanError("SBOM and Syft output paths must differ")
    output.parent.mkdir(parents=True, exist_ok=True)
    if syft_output is not None:
        syft_output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="image-sbom-") as directory:
        temp = Path(directory)
        syft_json, cdx_json = temp / "syft.json", temp / "bom.json"
        # A fresh HOME prevents registry credentials and local scanner config being used.
        env = {"HOME": directory, "PATH": os.environ.get("PATH", os.defpath)}
        subprocess.run(
            [syft, "scan", "registry:" + registry + "/" + repository + "@" + digest,
             "--platform", platform, "-o", "syft-json=" + str(syft_json),
             "-o", "cyclonedx-json@" + CYCLONEDX_VERSION + "=" + str(cdx_json), "--quiet"],
            check=True, env=env, cwd=directory,
        )
        def read_document(path):
            with path.open("rb") as file:
                raw = file.read(MAX_SCAN_JSON_BYTES + 1)
            if len(raw) > MAX_SCAN_JSON_BYTES:
                raise ScanError("Scanner JSON exceeds size limit")
            return raw, json.loads(raw, object_pairs_hook=no_duplicate_keys, parse_constant=no_nonfinite_constants)

        source_bytes, source = read_document(syft_json)
        _, bom = read_document(cdx_json)
        validate_outputs(source, bom, registry, repository, digest, platform)
        component = bom["metadata"]["component"]
        properties = component.setdefault("properties", [])
        if (not isinstance(properties, list)
                or any(not isinstance(item, dict) or item.get("name") == "image-sbom-catalog:platform"
                       for item in properties)):
            raise ScanError("Invalid or conflicting SBOM platform property")
        properties.append({"name": "image-sbom-catalog:platform", "value": platform})
        cdx_json.write_text(json.dumps(bom, ensure_ascii=False) + "\n", encoding="utf-8")
        subprocess.run(
            [cyclonedx, "validate", "--input-file", str(cdx_json), "--input-format", "json",
             "--input-version", "v" + CYCLONEDX_VERSION.replace(".", "_"), "--fail-on-errors"],
            check=True, env=env, cwd=directory,
        )
        bom_bytes = cdx_json.read_bytes()
        if len(bom_bytes) > MAX_SBOM_BYTES:
            raise ScanError("SBOM exceeds the 32 MiB catalog limit")
        # Stage each output on its own filesystem only after all validation.
        staged = []
        try:
            for destination, content in ((syft_output, source_bytes), (output, bom_bytes)):
                if destination is None:
                    continue
                with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as file:
                    staged.append((Path(file.name), destination))
                    file.write(content)
                    file.flush()
                    os.fsync(file.fileno())
            for path, destination in staged:
                os.replace(path, destination)
        finally:
            for path, _ in staged:
                path.unlink(missing_ok=True)


def run_scan_with_retries(registry, repository, digest, platform, allowlist, output, syft_output=None):
    validate_request(registry, repository, digest, platform, allowlist)
    for attempt in range(3):
        try:
            if syft_output is None:
                return run_scan(registry, repository, digest, platform, allowlist, output)
            return run_scan(registry, repository, digest, platform, allowlist, output, syft_output=syft_output)
        except (OSError, ValueError, subprocess.CalledProcessError, ScanError) as exc:
            if attempt == 2:
                raise
            delay = 60 * (attempt + 1)
            print("Scan attempt failed: {}. Retrying in {} seconds.".format(exc, delay), file=sys.stderr)
            time.sleep(delay)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--manifest-digest", required=True)
    parser.add_argument("--platform", required=True)
    parser.add_argument("--output", required=True, help="Local staging path; not a published catalog entry")
    parser.add_argument("--syft-output", help="Optional local staging path for the identity-checked Syft source")
    parser.add_argument("--retry", action="store_true", help="Retry failed scans after 1 and 2 minutes")
    args = parser.parse_args()
    try:
        with (ROOT / "config/image-allowlist.json").open(encoding="utf-8") as file:
            allowlist = json.load(file)
        scan = run_scan_with_retries if args.retry else run_scan
        if args.syft_output is None:
            scan(args.registry, args.repository, args.manifest_digest, args.platform, allowlist, args.output)
        else:
            scan(args.registry, args.repository, args.manifest_digest, args.platform, allowlist, args.output,
                 syft_output=args.syft_output)
    except (OSError, ValueError, subprocess.CalledProcessError, ScanError) as exc:
        print("Scan failed: " + str(exc), file=sys.stderr)
        return 1
    print("Validated SBOM staged locally; not published to the catalog.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
