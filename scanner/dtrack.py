"""Project CycloneDX SBOMs for Dependency-Track by removing plain file entries."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

from scanner.scan import MAX_SBOM_BYTES, ScanError, no_duplicate_keys, no_nonfinite_constants


def _project_components(items, removed):
    if type(items) is not list:
        raise ScanError("Invalid CycloneDX components")
    result = []
    for component in items:
        if type(component) is not dict:
            raise ScanError("Invalid CycloneDX component")
        children = component.get("components")
        if children is not None:
            children = _project_components(children, removed)
        if (component.get("type") == "file"
                and not (isinstance(component.get("purl"), str) and component["purl"])
                and not (isinstance(component.get("cpe"), str) and component["cpe"])
                and not component.get("swid")):
            bom_ref = component.get("bom-ref")
            if isinstance(bom_ref, str):
                removed.add(bom_ref)
            if children is not None:
                result.extend(children)
            continue
        if children is not None:
            component["components"] = children
        result.append(component)
    return result


def _remove_references(value, removed, key=None):
    if type(value) is list:
        result = []
        for item in value:
            if key in ("dependsOn", "provides", "assemblies", "dependencies", "subjects") \
                    and isinstance(item, str) and item in removed:
                continue
            cleaned = _remove_references(item, removed)
            if cleaned is not None:
                result.append(cleaned)
        return result
    if type(value) is dict:
        if value.get("bom-ref") in removed or value.get("ref") in removed:
            return None
        result = {}
        for field, item in value.items():
            cleaned = _remove_references(item, removed, field)
            if cleaned is not None:
                result[field] = cleaned
        return result
    return value


def _add_inventory_root(bom):
    metadata = bom.get("metadata")
    root = metadata.get("component") if type(metadata) is dict else None
    root_ref = root.get("bom-ref") if type(root) is dict else None
    if not isinstance(root_ref, str) or not root_ref:
        return
    dependencies = bom.get("dependencies", [])
    if type(dependencies) is not list:
        return
    if any(type(row) is dict and row.get("ref") == root_ref for row in dependencies):
        return

    refs = set()

    def collect(components):
        if type(components) is not list:
            return
        for component in components:
            if type(component) is not dict:
                continue
            ref = component.get("bom-ref")
            if isinstance(ref, str) and ref and ref != root_ref:
                refs.add(ref)
            collect(component.get("components"))

    collect(bom.get("components"))
    collect(root.get("components"))
    dependencies.append({"ref": root_ref, "dependsOn": sorted(refs)})
    bom["dependencies"] = dependencies
    properties = metadata.setdefault("properties", [])
    marker = {"name": "studio1:inventory:root-edges",
              "value": "structural-membership-not-direct-requirements"}
    if type(properties) is list and marker not in properties:
        properties.append(marker)


def project(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_SBOM_BYTES:
        raise ScanError("CycloneDX SBOM is empty or exceeds the 32 MiB catalog limit")
    try:
        bom = json.loads(raw, object_pairs_hook=no_duplicate_keys, parse_constant=no_nonfinite_constants)
        if type(bom) is not dict:
            raise ScanError("Invalid CycloneDX SBOM")
        removed = set()
        if "components" in bom:
            bom["components"] = _project_components(bom["components"], removed)
        metadata = bom.get("metadata")
        if type(metadata) is dict and type(metadata.get("component")) is dict:
            component = metadata["component"]
            if "components" in component:
                component["components"] = _project_components(component["components"], removed)
        projected = _remove_references(bom, removed)
        _add_inventory_root(projected)
        result = (json.dumps(projected, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
    except (UnicodeError, ValueError, TypeError, RecursionError) as exc:
        raise ScanError("Invalid CycloneDX SBOM") from exc
    if len(result) > MAX_SBOM_BYTES:
        raise ScanError("Projected SBOM exceeds the 32 MiB catalog limit")
    return result


def _write(output, data):
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as file:
            temporary = Path(file.name)
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--github-output")
    args = parser.parse_args()
    try:
        source = Path(args.input)
        output = Path(args.output)
        if source.resolve() == output.resolve():
            raise ScanError("Input and output paths must differ")
        with source.open("rb") as file:
            raw = file.read(MAX_SBOM_BYTES + 1)
        projected = project(raw)
        _write(output, projected)
        if args.github_output:
            with open(args.github_output, "a", encoding="utf-8") as file:
                file.write("dtrack_size={}\ndtrack_sha256={}\n".format(
                    len(projected), hashlib.sha256(projected).hexdigest()))
    except (OSError, ValueError, ScanError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
