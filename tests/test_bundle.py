import base64
import copy
import hashlib
import io
import json
import stat
import subprocess
import unittest
from unittest import mock
import zipfile

from scanner.bundle import MAX_ARCHIVE_BYTES, validate_bundle
from scanner.scan import MAX_SBOM_BYTES, MAX_SCAN_JSON_BYTES, ScanError


ALLOWLIST = {"docker_hub_namespaces": [], "docker_hub_repositories": ["library/redis"]}
MEDIA = "application/vnd.oci.image.manifest.v1+json"


def encoded(value):
    raw = json.dumps(value, separators=(",", ":")).encode()
    return base64.b64encode(raw).decode(), "sha256:" + hashlib.sha256(raw).hexdigest()


def documents():
    config, config_digest = encoded({"os": "linux", "architecture": "amd64"})
    manifest, digest = encoded({"schemaVersion": 2, "mediaType": MEDIA, "config": {"digest": config_digest}})
    source = {"source": {"type": "image", "name": "docker.io/library/redis", "version": digest,
                         "metadata": {"manifestDigest": digest, "mediaType": MEDIA,
                                      "manifest": manifest, "config": config,
                                      "os": "linux", "architecture": "amd64"}}}
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.7", "metadata": {"component": {
        "type": "container", "name": "docker.io/library/redis", "version": digest,
        "properties": [{"name": "image-sbom-catalog:platform", "value": "linux/amd64"}],
    }}}
    return source, bom, digest


def archive(entries):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as file:
        for name, value in entries:
            file.writestr(name, value)
    return output.getvalue()


def args(source, bom, digest):
    raw = archive([("syft.json", json.dumps(source)), ("bom.cdx.json", json.dumps(bom))])
    return (io.BytesIO(raw), "sha256:" + hashlib.sha256(raw).hexdigest(),
            "docker.io", "library/redis", digest, "linux/amd64", ALLOWLIST)


class BundleTests(unittest.TestCase):
    def test_verifies_contents_and_runs_schema_validator(self):
        source, bom, digest = documents()
        with mock.patch("scanner.bundle.subprocess.run") as validator:
            result = validate_bundle(*args(source, bom, digest), cyclonedx="trusted-validator")
        self.assertEqual(json.loads(result), bom)
        command = validator.call_args.args[0]
        self.assertEqual(command[0:2], ["trusted-validator", "validate"])
        self.assertIn("--fail-on-errors", command)
        self.assertEqual(command[command.index("--input-version") + 1], "v1_7")

    def test_rejects_non_17_bundles_before_schema_validation(self):
        source, bom, digest = documents()
        for version in (None, "1.6", "1.8"):
            altered = copy.deepcopy(bom)
            if version is None:
                del altered["specVersion"]
            else:
                altered["specVersion"] = version
            with self.subTest(version=version), mock.patch("scanner.bundle.subprocess.run") as validator:
                with self.assertRaises(ScanError):
                    validate_bundle(*args(source, altered, digest))
                validator.assert_not_called()

    def test_rejects_modified_archive_identity_and_platform(self):
        source, bom, digest = documents()
        inputs = list(args(source, bom, digest))
        inputs[1] = "sha256:" + "f" * 64
        with self.assertRaises(ScanError):
            validate_bundle(*inputs)
        bad_source = copy.deepcopy(source)
        bad_source["source"]["metadata"]["config"] = base64.b64encode(b"{}").decode()
        with self.assertRaises(ScanError):
            validate_bundle(*args(bad_source, bom, digest))
        for properties in ([], [{"name": "image-sbom-catalog:platform", "value": "linux/arm64"}],
                           bom["metadata"]["component"]["properties"] * 2):
            bad_bom = copy.deepcopy(bom)
            bad_bom["metadata"]["component"]["properties"] = properties
            with self.subTest(properties=properties), self.assertRaises(ScanError):
                validate_bundle(*args(source, bad_bom, digest))

    def test_rejects_unexpected_files_and_duplicate_json_fields(self):
        source, bom, digest = documents()
        for entries in (
            [("../syft.json", "{}"), ("bom.cdx.json", "{}")],
            [("syft.json", json.dumps(source)), ("bom.cdx.json", json.dumps(bom)), ("extra", "")],
            [("syft.json", '{"source":{},"source":{}}'), ("bom.cdx.json", json.dumps(bom))],
            [("syft.json", json.dumps(dict(source, extra=float("nan")))), ("bom.cdx.json", json.dumps(bom))],
        ):
            raw = archive(entries)
            with self.subTest(entries=entries), self.assertRaises(ScanError):
                validate_bundle(io.BytesIO(raw), "sha256:" + hashlib.sha256(raw).hexdigest(),
                                "docker.io", "library/redis", digest, "linux/amd64", ALLOWLIST)

    def test_rejects_oversize_archive_without_parsing(self):
        source, bom, digest = documents()
        with mock.patch("scanner.bundle.MAX_ARCHIVE_BYTES", 1), self.assertRaises(ScanError):
            validate_bundle(*args(source, bom, digest))
        with mock.patch("scanner.bundle.MAX_JSON_BYTES", 1), self.assertRaises(ScanError):
            validate_bundle(*args(source, bom, digest))
        self.assertGreater(MAX_ARCHIVE_BYTES, 1)
        self.assertGreater(MAX_ARCHIVE_BYTES, MAX_SCAN_JSON_BYTES + MAX_SBOM_BYTES)

    def test_sbom_member_size_is_checked_before_validation(self):
        source, bom, digest = documents()
        with mock.patch("scanner.bundle.MAX_SBOM_BYTES", 1), \
                mock.patch("scanner.bundle.subprocess.run") as validator:
            with self.assertRaises(ScanError):
                validate_bundle(*args(source, bom, digest))
            validator.assert_not_called()

    def test_schema_failure_does_not_return_bundle(self):
        source, bom, digest = documents()
        with mock.patch("scanner.bundle.subprocess.run", side_effect=subprocess.CalledProcessError(1, "validator")):
            with self.assertRaises(subprocess.CalledProcessError):
                validate_bundle(*args(source, bom, digest))

    def test_rejects_symlink_members_and_duplicate_names(self):
        source, bom, digest = documents()
        for symlink in (True, False):
            output = io.BytesIO()
            with zipfile.ZipFile(output, "w") as file:
                member = zipfile.ZipInfo("syft.json")
                if symlink:
                    member.create_system = 3
                    member.external_attr = (stat.S_IFLNK | 0o777) << 16
                file.writestr(member, json.dumps(source))
                file.writestr("syft.json" if not symlink else "bom.cdx.json", json.dumps(bom))
            raw = output.getvalue()
            with self.subTest(symlink=symlink), self.assertRaises(ScanError):
                validate_bundle(io.BytesIO(raw), "sha256:" + hashlib.sha256(raw).hexdigest(),
                                "docker.io", "library/redis", digest, "linux/amd64", ALLOWLIST)


if __name__ == "__main__":
    unittest.main()
