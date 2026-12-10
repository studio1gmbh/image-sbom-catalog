"""Derive catalog paths from validated image identities."""

from pathlib import PurePosixPath

from scanner.scan import validate_request


def sbom_path(registry, repository, manifest_digest, platform, allowlist):
    validate_request(registry, repository, manifest_digest, platform, allowlist)
    os_name, architecture = platform.split("/")
    digest_component = "sha256-" + manifest_digest.removeprefix("sha256:")
    return str(PurePosixPath("sboms", registry, repository, digest_component, os_name, architecture + ".cdx.json"))
