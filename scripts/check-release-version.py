#!/usr/bin/env python3
"""Checks that everything that carries a version number agrees, before a release.

    python3 scripts/check-release-version.py            # all versions agree
    python3 scripts/check-release-version.py v0.1.0     # and equal this tag, and the changelog has its section

All crates and all npm packages share one version (CHANGELOG.md). The
places that state it: the workspace Cargo.toml, the intra-workspace
dependency entries there, bindings/wasm/Cargo.toml, bindings/python/Cargo.toml
(the version of the Python package, which its pyproject.toml takes from it,
and of the crates it binds), signers/aws-kms/Cargo.toml (latticegate-aws-kms,
outside the workspace, and the crates it depends on), the package.json files
of packages/latticegate, packages/mcp, packages/aws-kms, packages/create-latticegate and
packages/cli (with the versions of the platform packages that packages/cli
lists as optional dependencies; scripts/assemble-npm-cli.py gives them the
same version), packages/mcp/server.json and CITATION.cff. The examples name
it too: each examples/<framework>/package.json depends on latticegate
^<version> (what `npm create latticegate` writes; at a release,
packages/create-latticegate/scripts/build-examples.mjs writes them again),
and examples/axum/Cargo.toml names the version of latticegate-tower.
"""

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def main() -> int:
    found: dict[str, str] = {}

    cargo = read("Cargo.toml")
    workspace_package = cargo.split("[workspace.package]", 1)[1].split("\n[", 1)[0]
    found["Cargo.toml [workspace.package]"] = re.search(r'^version = "([^"]+)"', workspace_package, re.M).group(1)
    for name, version in re.findall(r'^(latticegate[\w-]*) = \{[^}]*version = "([^"]+)"', cargo, re.M):
        found[f"Cargo.toml dependency {name}"] = version

    for manifest in sorted(ROOT.glob("crates/*/Cargo.toml")):
        text = manifest.read_text(encoding="utf-8")
        for name, version in re.findall(r'^(latticegate[\w-]*) = \{[^}]*path = [^}]*version = "([^"]+)"', text, re.M):
            found[f"{manifest.relative_to(ROOT)} dependency {name}"] = version

    wasm = read("bindings/wasm/Cargo.toml").split("[package]", 1)[1]
    found["bindings/wasm/Cargo.toml"] = re.search(r'^version = "([^"]+)"', wasm, re.M).group(1)

    python = read("bindings/python/Cargo.toml")
    package = python.split("[package]", 1)[1]
    found["bindings/python/Cargo.toml (the PyPI package latticegate)"] = re.search(
        r'^version = "([^"]+)"', package, re.M
    ).group(1)
    for name, version in re.findall(r'^(latticegate[\w-]*) = \{[^}]*path = [^}]*version = "([^"]+)"', python, re.M):
        found[f"bindings/python/Cargo.toml dependency {name}"] = version

    aws_kms = read("signers/aws-kms/Cargo.toml")
    found["signers/aws-kms/Cargo.toml (latticegate-aws-kms)"] = re.search(
        r'^version = "([^"]+)"', aws_kms.split("[package]", 1)[1], re.M
    ).group(1)
    for name, version in re.findall(r'^(latticegate[\w-]*) = \{[^}]*path = [^}]*version = "([^"]+)"', aws_kms, re.M):
        found[f"signers/aws-kms/Cargo.toml dependency {name}"] = version

    for path in (
        "packages/latticegate/package.json",
        "packages/mcp/package.json",
        "packages/aws-kms/package.json",
        "packages/create-latticegate/package.json",
        "packages/cli/package.json",
    ):
        found[path] = json.loads(read(path))["version"]
    for name, version in json.loads(read("packages/cli/package.json")).get("optionalDependencies", {}).items():
        found[f"packages/cli/package.json optional dependency {name}"] = version

    for manifest in sorted(ROOT.glob("examples/*/package.json")):
        dependency = json.loads(manifest.read_text(encoding="utf-8")).get("dependencies", {}).get("latticegate")
        # examples/tanstack-start-auth is in the pnpm workspace (workspace:*); the others name a range.
        if dependency is not None and not dependency.startswith("workspace:"):
            found[f"{manifest.relative_to(ROOT)} dependency latticegate"] = dependency.removeprefix("^")

    for manifest in sorted(ROOT.glob("examples/*/Cargo.toml")):
        text = manifest.read_text(encoding="utf-8")
        for name, version in re.findall(r'^(latticegate[\w-]*) = \{[^}]*version = "([^"]+)"', text, re.M):
            found[f"{manifest.relative_to(ROOT)} dependency {name}"] = version

    server = json.loads(read("packages/mcp/server.json"))
    found["packages/mcp/server.json"] = server["version"]
    for package in server["packages"]:
        found[f"packages/mcp/server.json package {package['identifier']}"] = package["version"]

    found["CITATION.cff"] = re.search(r"^version: (\S+)", read("CITATION.cff"), re.M).group(1)

    problems = []
    versions = set(found.values())
    if len(versions) != 1:
        problems.append("versions disagree:")
        problems += [f"  {version}  {where}" for where, version in sorted(found.items(), key=lambda item: item[1])]

    if len(sys.argv) > 1:
        tag = sys.argv[1]
        expected = tag.removeprefix("v")
        if versions != {expected}:
            problems.append(f"the tag {tag} does not match the version(s) {sorted(versions)}")
        if not re.search(rf"^## \[{re.escape(expected)}\]", read("CHANGELOG.md"), re.M):
            problems.append(f"CHANGELOG.md has no section '## [{expected}]'; move the Unreleased entries into one")

    for problem in problems:
        print(problem, file=sys.stderr)
    if not problems:
        print(f"{len(found)} places agree on version {versions.pop()}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
