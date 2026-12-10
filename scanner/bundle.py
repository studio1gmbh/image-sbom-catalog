"""Verify an untrusted scan bundle after its producer has been authenticated."""

import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile
import zlib

from scanner.artifact import verify_archive_digest
from scanner.scan import ScanError, no_duplicate_keys, validate_outputs, validate_request


MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_JSON_BYTES = 128 * 1024 * 1024
FILES = frozenset(("syft.json", "bom.cdx.json"))


def validate_bundle(file, archive_digest, registry, repository, digest, platform, allowlist, cyclonedx="cyclonedx"):
    """Validate bundle integrity and contents; callers must authenticate its producer.

    Neither a matching archive digest nor a valid SBOM proves provenance. The
    caller must independently verify a trusted first-attempt producer job and
    enforce publication fencing before using the returned bytes.
    """
    validate_request(registry, repository, digest, platform, allowlist)
    raw = file.read(MAX_ARCHIVE_BYTES + 1)
    if not isinstance(raw, bytes) or len(raw) > MAX_ARCHIVE_BYTES:
        raise ScanError("Invalid bundle size")
    verify_archive_digest(io.BytesIO(raw), archive_digest)
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            members = archive.infolist()
            if (len(members) != len(FILES) or {member.filename for member in members} != FILES
                    or any(member.is_dir() or member.flag_bits & 1
                           or member.file_size > MAX_JSON_BYTES for member in members)):
                raise ScanError("Invalid bundle members")
            documents = {
                member.filename: archive.read(member)
                for member in members
            }
        source = json.loads(documents["syft.json"], object_pairs_hook=no_duplicate_keys)
        bom = json.loads(documents["bom.cdx.json"], object_pairs_hook=no_duplicate_keys)
        validate_outputs(source, bom, registry, repository, digest, platform)
        properties = bom["metadata"]["component"].get("properties")
        if not isinstance(properties, list):
            raise ScanError("Missing SBOM platform property")
        platforms = [item for item in properties
                     if isinstance(item, dict) and item.get("name") == "image-sbom-catalog:platform"]
        if len(platforms) != 1 or platforms[0].get("value") != platform:
            raise ScanError("SBOM platform property does not match request")
        version = bom.get("specVersion")
        if version not in ("1.4", "1.5", "1.6", "1.7"):
            raise ScanError("Unsupported CycloneDX version")
    except (zipfile.BadZipFile, zlib.error, NotImplementedError, RuntimeError,
            UnicodeError, ValueError, RecursionError, KeyError, TypeError) as exc:
        raise ScanError("Invalid scan bundle") from exc
    with tempfile.TemporaryDirectory(prefix="image-sbom-verify-") as directory:
        path = Path(directory) / "bom.cdx.json"
        path.write_bytes(documents["bom.cdx.json"])
        subprocess.run(
            [cyclonedx, "validate", "--input-file", str(path), "--input-format", "json",
             "--input-version", "v" + version.replace(".", "_"), "--fail-on-errors"],
            check=True, env={"HOME": directory, "PATH": os.environ.get("PATH", os.defpath)}, cwd=directory,
        )
    return documents["bom.cdx.json"]
