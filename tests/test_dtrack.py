import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from scanner import dtrack
from scanner.dtrack import project
from scanner.scan import ScanError


class DTrackProjectionTests(unittest.TestCase):
    def test_inventory_root_connects_nested_software_without_inventing_package_edges(self):
        bom = {
            "metadata": {"component": {"type": "container", "name": "image", "bom-ref": "image",
                                       "components": [{"type": "library", "bom-ref": "nested-root"}]},
                         "properties": [{"name": "existing", "value": "value"}]},
            "components": [
                {"type": "library", "bom-ref": "a", "components": [
                    {"type": "file", "bom-ref": "removed", "components": [
                        {"type": "library", "bom-ref": "nested"}]},
                ]},
                {"type": "library", "bom-ref": "b"},
                {"type": "library", "name": "without-ref"},
            ],
            "dependencies": [{"ref": "a", "dependsOn": ["b"]},
                             {"ref": "b", "dependsOn": ["a"]}],
        }
        projected = project(json.dumps(bom).encode())
        result = json.loads(projected)
        self.assertEqual(result["dependencies"], bom["dependencies"] + [
            {"ref": "image", "dependsOn": ["a", "b", "nested", "nested-root"]}])
        self.assertEqual(result["metadata"]["properties"], bom["metadata"]["properties"] + [{
            "name": "studio1:inventory:root-edges",
            "value": "structural-membership-not-direct-requirements",
        }])
        self.assertEqual(project(projected), projected)

    def test_existing_root_dependency_is_not_extended_or_marked(self):
        bom = {
            "metadata": {"component": {"bom-ref": "image"}},
            "components": [{"type": "library", "bom-ref": "a"},
                           {"type": "library", "bom-ref": "b"}],
            "dependencies": [{"ref": "image", "dependsOn": ["a"]},
                             {"ref": "a", "dependsOn": ["image"]}],
        }
        result = json.loads(project(json.dumps(bom).encode()))
        self.assertEqual(result["dependencies"], bom["dependencies"])
        self.assertEqual(result["metadata"], bom["metadata"])

    def test_root_without_dependencies_or_inventoried_components(self):
        bom = {"metadata": {"component": {"bom-ref": "image"}}}
        result = json.loads(project(json.dumps(bom).encode()))
        self.assertEqual(result["dependencies"], [{"ref": "image", "dependsOn": []}])

    def test_removes_plain_files_and_prunes_references_but_keeps_software(self):
        bom = {
            "bomFormat": "CycloneDX",
            "components": [
                {"type": "file", "name": "/app/config.php", "bom-ref": "file-1"},
                {"type": "file", "name": "/app/lib.php", "bom-ref": "file-with-purl",
                 "purl": "pkg:generic/lib@1"},
                {"type": "file", "name": "/app/app.exe", "bom-ref": "file-with-cpe",
                 "cpe": "cpe:2.3:a:vendor:app:1:*:*:*:*:*:*:*"},
                {"type": "file", "name": "/app/app.swid", "bom-ref": "file-with-swid",
                 "swid": {"tagId": "com.example.app", "name": "app", "version": "1"}},
                {"type": "library", "name": "php-cli", "bom-ref": "php", "version": "8.4"},
                {"type": "library", "name": "UNKNOWN", "bom-ref": "unknown",
                 "purl": "pkg:generic/UNKNOWN"},
                {"type": "library", "name": "parent", "bom-ref": "parent",
                 "components": [
                     {"type": "file", "name": "/app/nested", "bom-ref": "nested-file"},
                     {"type": "library", "name": "nested-package", "bom-ref": "nested-package"},
                 ]},
            ],
            "dependencies": [
                {"ref": "php", "dependsOn": [
                    "file-1", "file-with-purl", "file-with-cpe", "file-with-swid", "nested-file", "parent"]},
                {"ref": "file-1", "dependsOn": ["php"]},
            ],
            "metadata": {"component": {"type": "container", "name": "image"}},
            "vulnerabilities": [{"affects": [{"ref": "file-1"}, {"ref": "php"}]}],
        }
        source = json.dumps(bom).encode()

        projected = project(source)
        result = json.loads(projected)

        self.assertEqual([component["bom-ref"] for component in result["components"]],
                         ["file-with-purl", "file-with-cpe", "file-with-swid", "php", "unknown", "parent"])
        self.assertEqual(result["components"][4]["name"], "UNKNOWN")
        self.assertEqual([component["bom-ref"] for component in result["components"][5]["components"]],
                         ["nested-package"])
        self.assertEqual(result["dependencies"], [
            {"ref": "php", "dependsOn": ["file-with-purl", "file-with-cpe", "file-with-swid", "parent"]},
        ])
        self.assertEqual(result["vulnerabilities"], [{"affects": [{"ref": "php"}]}])
        self.assertEqual(source, json.dumps(bom).encode())
        self.assertEqual(project(source), projected)

    def test_prunes_nested_metadata_components_and_bom_reference_arrays(self):
        bom = {
            "components": [
                {"type": "file", "name": "file", "bom-ref": "drop"},
                {"type": "library", "name": "software", "bom-ref": "keep"},
            ],
            "metadata": {"component": {
                "type": "container", "name": "image",
                "components": [{"type": "file", "name": "file", "bom-ref": "drop"}],
            }},
            "dependencies": [
                {"ref": "keep", "dependsOn": ["drop", "keep"], "provides": ["drop", "keep"]},
                {"ref": "drop", "dependsOn": ["keep"], "provides": ["keep"]},
            ],
            "compositions": [{"assemblies": ["keep", "drop"], "dependencies": ["drop", "keep"]}],
            "annotations": [{"subjects": ["drop", "keep"]}],
        }
        result = json.loads(project(json.dumps(bom).encode()))
        self.assertEqual(result["components"], [{"type": "library", "name": "software", "bom-ref": "keep"}])
        self.assertEqual(result["metadata"]["component"]["components"], [])
        self.assertEqual(result["dependencies"], [
            {"ref": "keep", "dependsOn": ["keep"], "provides": ["keep"]},
        ])
        self.assertEqual(result["compositions"], [{"assemblies": ["keep"], "dependencies": ["keep"]}])
        self.assertEqual(result["annotations"], [{"subjects": ["keep"]}])

    def test_rejects_invalid_json_and_invalid_component_list(self):
        for raw in (b"", b'{"a":1,"a":2}', b'{"components":{}}'):
            with self.subTest(raw=raw), self.assertRaises(ScanError):
                project(raw)

    def test_action_cli_writes_projection_and_digest_outputs(self):
        source = b'{"components":[{"type":"file","name":"a"},{"type":"library","name":"b"}]}'
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "full.cdx.json"
            output_path = Path(directory) / "dtrack.cdx.json"
            github_output = Path(directory) / "output"
            action_path = Path(dtrack.__file__).resolve().parents[1] / ".github/actions/project-dtrack-sbom"
            environment = dict(os.environ, PYTHONPATH=str(action_path / "../../.."))
            input_path.write_bytes(source)
            result = subprocess.run(
                [sys.executable, str(action_path / "../../../scanner/dtrack.py"),
                 "--input", str(input_path),
                 "--output", str(output_path), "--github-output", str(github_output)],
                check=False, capture_output=True, text=True, env=environment)
            self.assertEqual(result.returncode, 0, result.stderr)
            projected = project(source)
            self.assertEqual(output_path.read_bytes(), projected)
            self.assertIn("dtrack_size={}\n".format(len(projected)), github_output.read_text())
            self.assertIn("dtrack_sha256={}\n".format(hashlib.sha256(projected).hexdigest()),
                          github_output.read_text())

    def test_action_script_imports_scanner_from_action_directory_without_caller_pythonpath(self):
        repository = Path(__file__).resolve().parents[1]
        action_path = repository / ".github/actions/project-dtrack-sbom"
        script = action_path / "../../../scanner/dtrack.py"
        environment = dict(os.environ)
        environment.pop("PYTHONPATH", None)
        environment["PYTHONPATH"] = str(action_path / "../../..")
        result = subprocess.run([sys.executable, str(script), "--help"], cwd=Path.home(),
                                env=environment, check=False, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
