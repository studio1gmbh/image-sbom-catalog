import base64
import copy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
import zipfile

from scanner.bundle import validate_bundle
from scanner.scan import ScanError, decode_verified, run_scan, run_scan_with_retries, validate_outputs, validate_request


def encoded(value):
    raw = json.dumps(value, separators=(",", ":")).encode()
    return base64.b64encode(raw).decode(), "sha256:" + hashlib.sha256(raw).hexdigest()


def outputs(architecture="amd64", **qualifiers):
    config, config_digest = encoded(dict({"os": "linux", "architecture": architecture}, **qualifiers))
    manifest, digest = encoded({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"digest": config_digest},
    })
    syft = {"source": {
        "type": "image", "name": "docker.io/library/redis", "version": digest,
        "metadata": {
            "manifestDigest": digest, "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "manifest": manifest, "config": config, "os": "linux", "architecture": architecture,
        },
    }}
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.7", "metadata": {
        "component": {"type": "container", "name": "docker.io/library/redis", "version": digest}
    }}
    return syft, bom, digest


ALLOWLIST = {"docker_hub_namespaces": ["s1kom"], "docker_hub_repositories": ["library/redis"]}


class ScanTests(unittest.TestCase):
    def test_configured_allowlist_only_allows_portainer_ce(self):
        with (Path(__file__).resolve().parents[1] / "config/image-allowlist.json").open(
                encoding="utf-8") as file:
            allowlist = json.load(file)
        digest = "sha256:" + "a" * 64

        validate_request("docker.io", "portainer/portainer-ce", digest, "linux/amd64", allowlist)
        for repository in ("portainer/portainer-ee", "portainer/agent"):
            with self.subTest(repository=repository), self.assertRaises(ScanError):
                validate_request("docker.io", repository, digest, "linux/amd64", allowlist)

    def test_request_validation_and_allowlist_boundaries(self):
        digest = "sha256:" + "a" * 64
        validate_request("docker.io", "s1kom/test", digest, "linux/amd64", ALLOWLIST)
        validate_request("docker.io", "library/redis", digest, "linux/arm64", ALLOWLIST)
        for registry, repo, sha, platform in [
            ("evil.example", "library/redis", digest, "linux/amd64"),
            ("docker.io", "s1kom-evil/test", digest, "linux/amd64"),
            ("docker.io", "library/redis/../evil", digest, "linux/amd64"),
            ("docker.io", "library/redis;echo", digest, "linux/amd64"),
            ("docker.io", "library/redis", "sha256:abc", "linux/amd64"),
            ("docker.io", "library/redis", digest, "linux/amd64/v2"),
        ]:
            with self.subTest(repo=repo, sha=sha, platform=platform), self.assertRaises(ScanError):
                validate_request(registry, repo, sha, platform, ALLOWLIST)
        for invalid in ({"docker_hub_namespaces": ["s1kom/evil"], "docker_hub_repositories": []},
                        {"docker_hub_namespaces": "s1kom", "docker_hub_repositories": []},
                        {"docker_hub_namespaces": [], "docker_hub_repositories": ["library/*"]}):
            with self.subTest(allowlist=invalid), self.assertRaises(ScanError):
                validate_request("docker.io", "library/redis", digest, "linux/amd64", invalid)

    def test_rejects_mismatched_metadata(self):
        syft, bom, digest = outputs()
        validate_outputs(syft, bom, "docker.io", "library/redis", digest, "linux/amd64")
        for change in ("manifest", "config", "component", "platform", "source"):
            source, sbom = copy.deepcopy(syft), copy.deepcopy(bom)
            if change == "manifest":
                source["source"]["metadata"]["manifest"] = base64.b64encode(b"{}").decode()
            elif change == "config":
                source["source"]["metadata"]["config"] = base64.b64encode(b"{}").decode()
            elif change == "component":
                sbom["metadata"]["component"]["version"] = "sha256:" + "f" * 64
            elif change == "platform":
                source["source"]["metadata"]["architecture"] = "arm64"
            else:
                source["source"]["name"] = "docker.io/library/nginx"
            with self.subTest(change=change), self.assertRaises(ScanError):
                validate_outputs(source, sbom, "docker.io", "library/redis", digest, "linux/amd64")
        with self.assertRaises(ScanError):
            validate_outputs(syft, bom, "docker.io", "library/redis", digest, "linux/arm64")

    def test_unsupported_platform_qualifiers_are_not_staged(self):
        for arch, variant in (("amd64", "v1"), ("arm64", "v8"), ("arm64", "v8.0"), ("arm64", "8")):
            syft, bom, digest = outputs(arch, variant=variant)
            validate_outputs(syft, bom, "docker.io", "library/redis", digest, "linux/" + arch)
        for arch, qualifiers in (("amd64", {"variant": "v3"}), ("arm64", {"variant": "v9"}),
                                 ("arm64", {"variant": "v8.1"}),
                                 ("amd64", {"os.features": ["feature"]}),
                                 ("amd64", {"os.version": "specific"})):
            syft, bom, digest = outputs(arch, **qualifiers)
            with self.subTest(arch=arch, qualifiers=qualifiers), self.assertRaises(ScanError):
                validate_outputs(syft, bom, "docker.io", "library/redis", digest, "linux/" + arch)
        raw = b'{"os":"linux","architecture":"arm64","variant":"v9","variant":"v8"}'
        with self.assertRaises(ScanError):
            decode_verified(base64.b64encode(raw).decode(), "sha256:" + hashlib.sha256(raw).hexdigest())

    def test_only_stages_after_schema_validation(self):
        syft, bom, digest = outputs()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "staged.json"
            output.write_text("unchanged")

            def invoke(command, **kwargs):
                if command[0] == "syft":
                    for arg in command:
                        if arg.startswith("syft-json="):
                            Path(arg.split("=", 1)[1]).write_text(json.dumps(syft))
                        if arg.startswith("cyclonedx-json@1.7="):
                            Path(arg.split("=", 1)[1]).write_text(json.dumps(bom))
                    self.assertEqual(command[2], "registry:docker.io/library/redis@" + digest)
                    self.assertTrue(any(arg.startswith("cyclonedx-json@1.7=") for arg in command))
                    self.assertNotIn("DOCKER_CONFIG", kwargs["env"])
                else:
                    self.assertEqual(command[command.index("--input-version") + 1], "v1_7")
                    raise subprocess.CalledProcessError(1, command)

            with mock.patch("scanner.scan.subprocess.run", side_effect=invoke):
                with self.assertRaises(subprocess.CalledProcessError):
                    run_scan("docker.io", "library/redis", digest, "linux/amd64", ALLOWLIST, output)
            self.assertEqual(output.read_text(), "unchanged")

            def succeed(command, **kwargs):
                if command[0] == "syft":
                    try:
                        invoke(command, **kwargs)
                    except subprocess.CalledProcessError:
                        self.fail("unexpected syft failure")
                else:
                    self.assertEqual(command[command.index("--input-version") + 1], "v1_7")

            with mock.patch("scanner.scan.subprocess.run", side_effect=succeed):
                run_scan("docker.io", "library/redis", digest, "linux/amd64", ALLOWLIST, output)
            result = json.loads(output.read_text())
            self.assertEqual(result["metadata"]["component"]["properties"],
                             [{"name": "image-sbom-catalog:platform", "value": "linux/amd64"}])
            self.assertEqual(result["metadata"]["component"]["version"], digest)

    def test_non_17_output_is_never_staged(self):
        syft, bom, digest = outputs()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "staged.json"
            output.write_text("unchanged")
            for version in (None, "1.6", "1.8"):
                altered = dict(bom)
                if version is None:
                    altered.pop("specVersion")
                else:
                    altered["specVersion"] = version

                def scan(command, **kwargs):
                    for arg in command:
                        if arg.startswith("syft-json="):
                            Path(arg.split("=", 1)[1]).write_text(json.dumps(syft))
                        if arg.startswith("cyclonedx-json@1.7="):
                            Path(arg.split("=", 1)[1]).write_text(json.dumps(altered))

                with self.subTest(version=version), mock.patch("scanner.scan.subprocess.run", side_effect=scan) as run:
                    with self.assertRaises(ScanError):
                        run_scan("docker.io", "library/redis", digest, "linux/amd64", ALLOWLIST, output)
                    self.assertEqual(run.call_count, 1)
                    self.assertEqual(output.read_text(), "unchanged")

    def test_sbom_above_catalog_limit_is_not_staged(self):
        syft, bom, digest = outputs()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "bom.json"
            output.write_text("unchanged")

            def invoke(command, **kwargs):
                if command[0] == "syft":
                    for arg in command:
                        if arg.startswith("syft-json="):
                            Path(arg.split("=", 1)[1]).write_text(json.dumps(syft))
                        if arg.startswith("cyclonedx-json@1.7="):
                            Path(arg.split("=", 1)[1]).write_text(json.dumps(bom))

            with mock.patch("scanner.scan.MAX_SBOM_BYTES", 1), \
                    mock.patch("scanner.scan.subprocess.run", side_effect=invoke):
                with self.assertRaisesRegex(ScanError, "32 MiB"):
                    run_scan("docker.io", "library/redis", digest, "linux/amd64", ALLOWLIST, output)
            self.assertEqual(output.read_text(), "unchanged")

    def test_retry_backoff_and_terminal_failure(self):
        digest = "sha256:" + "a" * 64
        error = ScanError("transient failure")
        with mock.patch("scanner.scan.run_scan", side_effect=[error, error, None]) as scan:
            with mock.patch("scanner.scan.time.sleep") as sleep:
                run_scan_with_retries("docker.io", "library/redis", digest, "linux/amd64", ALLOWLIST, "out")
        self.assertEqual(scan.call_count, 3)
        self.assertEqual(sleep.call_args_list, [mock.call(60), mock.call(120)])
        with mock.patch("scanner.scan.run_scan", side_effect=error) as scan:
            with mock.patch("scanner.scan.time.sleep"):
                with self.assertRaises(ScanError):
                    run_scan_with_retries("docker.io", "library/redis", digest, "linux/amd64", ALLOWLIST, "out")
        self.assertEqual(scan.call_count, 3)
        with mock.patch("scanner.scan.run_scan") as scan, self.assertRaises(ScanError):
            run_scan_with_retries("docker.io", "unapproved/image", digest, "linux/amd64", ALLOWLIST, "out")
        scan.assert_not_called()

    def test_optional_syft_output_forms_a_valid_same_scan_bundle(self):
        syft, bom, digest = outputs()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "bom.cdx.json"
            source = Path(directory) / "syft.json"

            def invoke(command, **kwargs):
                if command[0] == "syft":
                    for arg in command:
                        if arg.startswith("syft-json="):
                            Path(arg.split("=", 1)[1]).write_text(json.dumps(syft))
                        if arg.startswith("cyclonedx-json@1.7="):
                            Path(arg.split("=", 1)[1]).write_text(json.dumps(bom))

            with mock.patch("scanner.scan.subprocess.run", side_effect=invoke):
                run_scan("docker.io", "library/redis", digest, "linux/amd64", ALLOWLIST,
                         output, syft_output=source)
            self.assertEqual(json.loads(source.read_text()), syft)
            archive = io.BytesIO()
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as file:
                file.writestr(source.name, source.read_bytes())
                file.writestr(output.name, output.read_bytes())
            raw = archive.getvalue()
            with mock.patch("scanner.bundle.subprocess.run") as validator:
                actual = validate_bundle(io.BytesIO(raw), "sha256:" + hashlib.sha256(raw).hexdigest(),
                                         "docker.io", "library/redis", digest, "linux/amd64", ALLOWLIST)
            self.assertEqual(actual, output.read_bytes())
            validator.assert_called_once()

    def test_syft_output_rejects_duplicate_fields_and_failed_schema(self):
        syft, bom, digest = outputs()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "bom.json"
            source = Path(directory) / "syft.json"
            output.write_text("unchanged")
            source.write_text("unchanged")
            for failure in ("duplicates", "schema"):
                def invoke(command, **kwargs):
                    if command[0] != "syft":
                        raise subprocess.CalledProcessError(1, command)
                    for arg in command:
                        if arg.startswith("syft-json="):
                            raw = '{"source":{},"source":{}}' if failure == "duplicates" else json.dumps(syft)
                            Path(arg.split("=", 1)[1]).write_text(raw)
                        if arg.startswith("cyclonedx-json@1.7="):
                            Path(arg.split("=", 1)[1]).write_text(json.dumps(bom))
                with self.subTest(failure=failure), mock.patch("scanner.scan.subprocess.run", side_effect=invoke):
                    with self.assertRaises((ScanError, subprocess.CalledProcessError)):
                        run_scan("docker.io", "library/redis", digest, "linux/amd64", ALLOWLIST,
                                 output, syft_output=source)
                    self.assertEqual((output.read_text(), source.read_text()), ("unchanged", "unchanged"))
            with self.assertRaises(ScanError):
                run_scan("docker.io", "library/redis", digest, "linux/amd64", ALLOWLIST,
                         output, syft_output=output)

    def test_failed_syft_output_replace_does_not_replace_sbom(self):
        syft, bom, digest = outputs()
        with tempfile.TemporaryDirectory() as directory:
            output, source = Path(directory) / "bom.json", Path(directory) / "syft.json"
            output.write_text("unchanged")
            def invoke(command, **kwargs):
                if command[0] == "syft":
                    for arg in command:
                        if arg.startswith("syft-json="):
                            Path(arg.split("=", 1)[1]).write_text(json.dumps(syft))
                        if arg.startswith("cyclonedx-json@1.7="):
                            Path(arg.split("=", 1)[1]).write_text(json.dumps(bom))
            with mock.patch("scanner.scan.subprocess.run", side_effect=invoke), \
                    mock.patch("scanner.scan.os.replace", side_effect=OSError("cannot write source")):
                with self.assertRaises(OSError):
                    run_scan("docker.io", "library/redis", digest, "linux/amd64", ALLOWLIST,
                             output, syft_output=source)
            self.assertEqual(output.read_text(), "unchanged")

    def test_rejects_manifest_media_type_disagreement(self):
        syft, bom, digest = outputs()
        syft["source"]["metadata"]["mediaType"] = "application/vnd.docker.distribution.manifest.v2+json"
        with self.assertRaises(ScanError):
            validate_outputs(syft, bom, "docker.io", "library/redis", digest, "linux/amd64")


if __name__ == "__main__":
    unittest.main()
