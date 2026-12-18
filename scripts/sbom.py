#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 JSON SBOM for the LBM workspace.

Dependency-free: reads `cargo metadata --format-version 1 --locked` and emits a
deterministic SBOM (no timestamps, deterministic serial number derived from the
component set) so repeated runs on the same lockfile produce identical bytes.

Usage:
    python3 scripts/sbom.py [--output PATH] [--check]

--check validates the generated document (unique bom-refs, every dependency
ref resolvable, licenses captured) and prints a summary; exit status is
non-zero on any violation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PURL_PREFIX = "pkg:cargo/"


def load_metadata() -> dict:
    result = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        raise SystemExit("cargo metadata failed")
    return json.loads(result.stdout)


def normalize_license(expression: str) -> str:
    # Cargo licenses use the deprecated `A/B` disjunction form for a few
    # crates; CycloneDX `expression` expects SPDX syntax.
    return " OR ".join(part.strip() for part in expression.split("/"))


def purl(name: str, version: str) -> str:
    return f"{PURL_PREFIX}{name}@{version}"


def build_bom(metadata: dict) -> dict:
    packages = {package["id"]: package for package in metadata["packages"]}
    workspace_members = set(metadata["workspace_members"])
    workspace_version = next(
        (p["version"] for p in packages.values() if p["id"] in workspace_members),
        "0.0.0",
    )

    components = []
    for package in sorted(
        packages.values(), key=lambda p: (p["name"], p["version"], p["id"])
    ):
        component = {
            "type": "library",
            "bom-ref": purl(package["name"], package["version"]),
            "name": package["name"],
            "version": package["version"],
            "purl": purl(package["name"], package["version"]),
            "scope": "required",
            "properties": [
                {
                    "name": "lbm:workspace-member",
                    "value": "true" if package["id"] in workspace_members else "false",
                }
            ],
        }
        license_expression = package.get("license")
        if license_expression:
            component["licenses"] = [
                {"expression": normalize_license(license_expression)}
            ]
        checksum = package.get("checksum")
        if checksum:
            component["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        components.append(component)

    # Dependency graph: root workspace -> member crates -> resolved deps.
    root_ref = "lbm-workspace"
    resolve = metadata.get("resolve") or {}
    nodes = {node["id"]: node for node in resolve.get("nodes", [])}
    depends_on: dict[str, set[str]] = {root_ref: set()}
    for component in components:
        depends_on.setdefault(component["bom-ref"], set())
    for member in sorted(workspace_members):
        package = packages[member]
        depends_on[root_ref].add(purl(package["name"], package["version"]))
    for node_id, node in nodes.items():
        package = packages[node_id]
        source_ref = purl(package["name"], package["version"])
        targets = depends_on.setdefault(source_ref, set())
        for dependency_id in node.get("dependencies", []):
            dependency = packages.get(dependency_id)
            if dependency is not None:
                targets.add(purl(dependency["name"], dependency["version"]))
        for dep in node.get("deps", []):
            dependency = packages.get(dep.get("pkg"))
            if dependency is not None:
                targets.add(purl(dependency["name"], dependency["version"]))

    dependencies = [
        {"ref": ref, "dependsOn": sorted(targets)}
        for ref, targets in sorted(depends_on.items())
    ]

    fingerprint = hashlib.sha256(
        "\n".join(sorted(component["bom-ref"] for component in components)).encode()
    ).digest()
    serial = uuid.UUID(bytes=fingerprint[:16], version=5)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "tools": [
                {
                    "vendor": "LBM",
                    "name": "lbm-sbom",
                    "version": workspace_version,
                }
            ],
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": "lbm-workspace",
                "version": workspace_version,
            },
            "properties": [
                {
                    "name": "lbm:workspace-members",
                    "value": str(len(workspace_members)),
                }
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }


def check_bom(bom: dict) -> list[str]:
    problems: list[str] = []
    if bom.get("bomFormat") != "CycloneDX":
        problems.append("bomFormat is not CycloneDX")
    if bom.get("specVersion") != "1.5":
        problems.append("specVersion is not 1.5")
    components = bom.get("components", [])
    refs = [component["bom-ref"] for component in components]
    if len(refs) != len(set(refs)):
        problems.append("duplicate component bom-ref")
    known = set(refs) | {bom["metadata"]["component"]["bom-ref"]}
    for component in components:
        for field in ("type", "name", "version", "purl"):
            if not component.get(field):
                problems.append(f"component {component.get('bom-ref')} misses {field}")
        if "licenses" not in component:
            problems.append(f"component {component['bom-ref']} has no license")
    for dependency in bom.get("dependencies", []):
        if dependency["ref"] not in known:
            problems.append(f"unknown dependency ref {dependency['ref']}")
        for target in dependency.get("dependsOn", []):
            if target not in known:
                problems.append(
                    f"dependency {dependency['ref']} points at unknown {target}"
                )
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", "-o", type=Path, help="write SBOM JSON here")
    parser.add_argument(
        "--check", action="store_true", help="validate the generated SBOM"
    )
    args = parser.parse_args()

    bom = build_bom(load_metadata())
    text = json.dumps(bom, indent=2, sort_keys=False) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)

    if args.check:
        problems = check_bom(bom)
        for problem in problems:
            sys.stderr.write(f"sbom check: {problem}\n")
        if problems:
            return 1
        third_party = sum(
            1
            for component in bom["components"]
            if component["properties"][0]["value"] == "false"
        )
        sys.stderr.write(
            f"sbom check: ok ({len(bom['components'])} components, "
            f"{third_party} third-party, {len(bom['dependencies'])} dependency entries)\n"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
