"""Resolve the optional ARM64 manifest from a digest-pinned Docker Hub index."""

import hashlib
import json
import urllib.error
import urllib.parse
import urllib.request

from scanner.request import no_duplicate_keys
from scanner.scan import DIGEST, MANIFEST_TYPES, REPOSITORY, ScanError, validate_platform_details, validate_request


INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
MAX_INDEX_BYTES = 4 * 1024 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ScanError("Registry redirect refused")


def fetch_index(repository, index_digest):
    if (not isinstance(repository, str) or len(repository) > 255 or not REPOSITORY.fullmatch(repository)
            or not isinstance(index_digest, str) or not DIGEST.fullmatch(index_digest)):
        raise ScanError("Invalid registry request")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    query = urllib.parse.urlencode({"service": "registry.docker.io", "scope": "repository:" + repository + ":pull"})
    try:
        with opener.open("https://auth.docker.io/token?" + query, timeout=30) as response:
            token_response = response.read(65537)
        if len(token_response) > 65536:
            raise ScanError("Registry token response too large")
        token = json.loads(token_response, object_pairs_hook=no_duplicate_keys)["token"]
        if not isinstance(token, str) or not token or len(token) > 16384:
            raise ScanError("Invalid registry token")
        url = "https://registry-1.docker.io/v2/" + repository + "/manifests/" + index_digest
        request = urllib.request.Request(url, headers={
            "Authorization": "Bearer " + token,
            "Accept": ", ".join(sorted(INDEX_TYPES)),
        })
        with opener.open(request, timeout=30) as response:
            raw = response.read(MAX_INDEX_BYTES + 1)
    except (OSError, KeyError, ValueError, RecursionError) as exc:
        raise ScanError("Could not retrieve image index") from exc
    if len(raw) > MAX_INDEX_BYTES:
        raise ScanError("Image index too large")
    return raw


def resolve_arm64(registry, repository, manifest_digest, platform, index_digest, allowlist, fetch=fetch_index):
    validate_request(registry, repository, manifest_digest, platform, allowlist)
    if not isinstance(index_digest, str) or not DIGEST.fullmatch(index_digest):
        raise ScanError("Invalid index digest")
    raw = fetch(repository, index_digest)
    if not isinstance(raw, bytes) or len(raw) > MAX_INDEX_BYTES:
        raise ScanError("Invalid image index size")
    if "sha256:" + hashlib.sha256(raw).hexdigest() != index_digest:
        raise ScanError("Image index digest mismatch")
    try:
        index = json.loads(raw, object_pairs_hook=no_duplicate_keys)
        if (not isinstance(index, dict) or index["schemaVersion"] != 2
                or index["mediaType"] not in INDEX_TYPES or not isinstance(index["manifests"], list)):
            raise ScanError("Digest does not identify a supported image index")
        primary_found = False
        candidates = set()
        unsupported_arm = False
        for descriptor in index["manifests"]:
            if not isinstance(descriptor, dict):
                raise ScanError("Invalid index descriptor")
            image_platform = descriptor.get("platform")
            if not isinstance(image_platform, dict):
                continue
            os_name, arch = image_platform.get("os"), image_platform.get("architecture")
            if os_name != "linux" or arch not in ("amd64", "arm64"):
                continue
            digest = descriptor.get("digest")
            if descriptor.get("mediaType") not in MANIFEST_TYPES or not isinstance(digest, str) or not DIGEST.fullmatch(digest):
                raise ScanError("Invalid image manifest descriptor")
            if (os_name + "/" + arch == platform and digest == manifest_digest):
                validate_platform_details(platform, image_platform)
                primary_found = True
            if arch == "arm64":
                try:
                    validate_platform_details("linux/arm64", image_platform)
                except ScanError:
                    unsupported_arm = True
                else:
                    candidates.add(digest)
        if not primary_found:
            raise ScanError("Requested manifest and platform are not in index")
        if platform == "linux/arm64":
            return None
        if len(candidates) > 1:
            raise ScanError("Image index has ambiguous ARM64 manifests")
        if not candidates and unsupported_arm:
            raise ScanError("ARM64 index variants cannot be represented in the catalog")
        if not candidates:
            return None
        return next(iter(candidates))
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise ScanError("Invalid image index") from exc
