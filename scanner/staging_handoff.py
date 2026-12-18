"""Read-only raw-file handoff; not a publication or provenance authorization."""

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from scanner.artifact import COMMIT, verify_artifact_metadata
from scanner.git_store import MAX_SBOM
from scanner.scan import ROOT, ScanError, no_duplicate_keys
from scanner.staging_verify import GitHub, REPOSITORY, WORKFLOW_PATH, _validated_staging_sbom, number


_SIZE = re.compile(r"[1-9][0-9]{0,8}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def prepare(sbom, path):
    """Write validated bytes as one raw file and return small output metadata."""
    if type(sbom) is not bytes or not 0 < len(sbom) <= MAX_SBOM:
        raise ScanError("Validated SBOM exceeds the 32 MiB catalog limit or is empty")
    path = Path(path)
    with path.open("xb") as file:
        file.write(sbom)
    return len(sbom), hashlib.sha256(sbom).hexdigest()


def check_context(env, *, events=("issues",), workflow_path=WORKFLOW_PATH):
    repo, sha = env.get("GITHUB_REPOSITORY"), env.get("WORKFLOW_SHA")
    if (env.get("VALIDATOR_RESULT") != "success"
            or env.get("GITHUB_RUN_ATTEMPT") != "1"
            or env.get("GITHUB_REF") != "refs/heads/main"
            or env.get("GITHUB_EVENT_NAME") not in events
            or not isinstance(repo, str) or not REPOSITORY.fullmatch(repo)
            or not isinstance(sha, str) or not COMMIT.fullmatch(sha)
            or env.get("GITHUB_SHA") != sha
            or env.get("WORKFLOW_REF") != repo + "/" + workflow_path + "@refs/heads/main"):
        raise ScanError("Invalid same-run validation context")
    run_id = number(env.get("GITHUB_RUN_ID"))
    repo_id = number(env.get("GITHUB_REPOSITORY_ID"))
    artifact_id = number(env.get("VALIDATED_ARTIFACT_ID"))
    size, digest, upload_digest = (env.get("SBOM_SIZE"), env.get("SBOM_SHA256"),
                                   env.get("UPLOAD_SHA256"))
    if isinstance(size, str) and _SIZE.fullmatch(size) and int(size) > MAX_SBOM:
        raise ScanError("SBOM exceeds the 32 MiB catalog limit")
    if (not isinstance(size, str) or not _SIZE.fullmatch(size)
            or not isinstance(digest, str) or not _DIGEST.fullmatch(digest)
            or upload_digest != digest):
        raise ScanError("Missing or invalid validated artifact outputs")
    return run_id, repo_id, artifact_id, int(size), digest, sha


def _receive(env, api, directory, *, capture, events=("issues",), workflow_path=WORKFLOW_PATH):
    run_id, repo_id, artifact_id, size, digest, sha = check_context(env, events=events,
                                                                    workflow_path=workflow_path)
    artifact = api.json("/actions/artifacts/{}".format(artifact_id))
    expected = verify_artifact_metadata(artifact, artifact_id, run_id, repo_id, sha)
    if expected != "sha256:" + digest or type(artifact.get("size_in_bytes")) is not int \
            or artifact["size_in_bytes"] != size:
        raise ScanError("Validated artifact metadata differs from job outputs")
    return _read_file(directory, "sbom.cdx.json", size, digest, capture)


def _read_file(directory, name, size, digest, capture):
    directory = Path(directory)
    entries = list(directory.iterdir())
    if len(entries) != 1 or entries[0].name != name:
        raise ScanError("Expected exactly one raw " + name)
    path = entries[0]
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != size:
            raise ScanError("Invalid downloaded SBOM size or file type")
        hasher = hashlib.sha256()
        read = 0
        data = bytearray() if capture else None
        while True:
            chunk = file.read(min(1024 * 1024, size - read + 1))
            if not chunk:
                break
            read += len(chunk)
            if read > size:
                raise ScanError("Downloaded SBOM exceeds expected size")
            hasher.update(chunk)
            if data is not None:
                data.extend(chunk)
        if read != size or not hmac.compare_digest(hasher.hexdigest(), digest):
            raise ScanError("Downloaded SBOM digest mismatch")
    return bytes(data) if data is not None else path


def receive(env, api, directory):
    """Verify one downloaded raw file against direct job outputs and GitHub metadata."""
    return _receive(env, api, directory, capture=False)


def read_verified_sbom(env, api, directory, *, events=("issues",), workflow_path=WORKFLOW_PATH):
    """Capture exactly the verified bytes without reopening the downloaded file.

    This verifies transport integrity only. Its caller must separately establish
    trusted validation, workflow authorization and a durable publication fence.
    """
    return _receive(env, api, directory, capture=True, events=events, workflow_path=workflow_path)


def read_verified_dtrack_sbom(env, api, directory, *, events=("issues",), workflow_path=WORKFLOW_PATH):
    """Capture a same-run DTrack projection uploaded by the validated handoff job."""
    run_id, repo_id, validated_id, _, _, sha = check_context(env, events=events,
                                                             workflow_path=workflow_path)
    artifact_id = number(env.get("DTRACK_ARTIFACT_ID"))
    size, digest, upload_digest = (env.get("DTRACK_SIZE"), env.get("DTRACK_SHA256"),
                                   env.get("DTRACK_UPLOAD_SHA256"))
    if (artifact_id == validated_id or not isinstance(size, str) or not _SIZE.fullmatch(size)
            or int(size) > MAX_SBOM or not isinstance(digest, str) or not _DIGEST.fullmatch(digest)
            or upload_digest != digest):
        raise ScanError("Missing or invalid DTrack artifact outputs")
    artifact = api.json("/actions/artifacts/{}".format(artifact_id))
    expected = verify_artifact_metadata(artifact, artifact_id, run_id, repo_id, sha)
    if expected != "sha256:" + digest or type(artifact.get("size_in_bytes")) is not int \
            or artifact["size_in_bytes"] != int(size):
        raise ScanError("DTrack artifact metadata differs from job outputs")
    result = _read_file(directory, "dtrack.cdx.json", int(size), digest, True)
    if type(result) is not bytes:
        raise ScanError("Invalid DTrack artifact")
    return result


def main():
    try:
        if sys.argv[1:] == ["validate"]:
            with (ROOT / "config/image-allowlist.json").open(encoding="utf-8") as file:
                allowlist = json.load(file, object_pairs_hook=no_duplicate_keys)
            api = GitHub(os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GH_TOKEN"))
            sbom = _validated_staging_sbom(os.environ, api, allowlist)
            directory = Path(os.environ["RUNNER_TEMP"]) / "validated-sbom"
            directory.mkdir(mode=0o700)
            size, digest = prepare(sbom, directory / "sbom.cdx.json")
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as file:
                file.write("sbom_size={}\nsbom_sha256={}\n".format(size, digest))
            print("Validated raw SBOM prepared; publication is not authorized.")
        elif sys.argv[1:] == ["preflight"]:
            check_context(os.environ)
        elif sys.argv[1:] == ["receive"]:
            api = GitHub(os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GH_TOKEN"))
            receive(os.environ, api, Path(os.environ["RUNNER_TEMP"]) / "received-sbom")
            print("Raw SBOM transfer verified; nothing was published or approved.")
        else:
            raise ScanError("Expected validate, preflight or receive")
    except (ScanError, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        print(str(exc) if isinstance(exc, ScanError) else "Staging transfer failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
