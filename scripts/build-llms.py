#!/usr/bin/env python3
"""Builds llms-full.txt: one self-contained file for AI assistants that can
take a large context. It holds the rules and quick starts of llms.txt, then
the full guides (npm package with its auth kit, latticegate-jose,
latticegate-tower, latticegate-actix, the Go module, the Python package, the AWS KMS signers, the core crate, the CLI and its scan guide, policy profiles, the error
reference, the telemetry reference, the recipes, the TanStack Start example, the compliance page,
ADR 0005 on the middleware, and the assistant entry points), each between
section markers, with relative links rewritten to absolute URLs.

Usage:
  python3 scripts/build-llms.py           write llms-full.txt
  python3 scripts/build-llms.py --check   exit 1 if llms-full.txt is out of date

Standard library only. The output depends only on the input files: no
dates, no commit hashes.
"""
import os
import posixpath
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT = "llms-full.txt"
RAW = "https://raw.githubusercontent.com/BetaBots-LLC/latticegate/main/"
TREE = "https://github.com/BetaBots-LLC/latticegate/tree/main/"

# Sections of llms.txt that are lists of links to the documents included
# below in full; they are left out of the preamble.
LINK_SECTIONS = ("## Documentation", "## Optional")

GUIDES = [
    ("packages/latticegate/README.md", "npm package guide and API reference (TypeScript)"),
    ("crates/jose/README.md", "Rust tokens: latticegate-jose, including the migration verifier"),
    ("crates/tower/README.md", "Rust API middleware: latticegate-tower (AuthLayer for axum and Tower, RemoteJwks)"),
    ("crates/actix/README.md", "Rust actix-web middleware: latticegate-actix (AuthMiddleware, the Auth extractor)"),
    ("go/README.md", "Go module: net/http middleware, issuer, remote JWK Set, Verifier, test helper (from 0.2.0)"),
    ("bindings/python/README.md", "Python package: FastAPI, Starlette, Django and Flask middleware, issuer, remote JWK Set, jwt, test helper (from 0.2.0)"),
    ("packages/aws-kms/README.md", "AWS KMS signer for createIssuer: latticegate-aws-kms on npm (from 0.2.0)"),
    ("signers/aws-kms/README.md", "AWS KMS signer for AccessTokenIssuer: the crate latticegate-aws-kms (from 0.2.0)"),
    ("crates/latticegate/README.md", "Rust core: latticegate (algorithms chosen at run time, PKCS#8/SPKI, hybrids)"),
    ("crates/cli/README.md", "Command-line tool: latticegate"),
    ("docs/scan.md", "Scan for classical cryptography: latticegate scan code and scan tls (from 0.2.0)"),
    ("docs/profiles.md", "Policy profiles"),
    ("docs/errors.md", "Error reference"),
    ("docs/telemetry.md", "Telemetry: OpenTelemetry metrics and spans, names and attribute values"),
]
AFTER_RECIPES = [
    ("examples/tanstack-start-auth/README.md", "Complete login flow example (TanStack Start)"),
    ("docs/compliance.md", "What the project claims and does not claim"),
    ("docs/decisions/0005-http-middleware-and-its-dependencies.md", "Why the middleware behaves as it does (ADR 0005)"),
    ("docs/ai-assistants.md", "Entry points for AI assistants"),
]

LINK = re.compile(r"(?<!\!)\[([^\]]*)\]\(([^)\s]+)(\s+\"[^\"]*\")?\)")
FENCE = re.compile(r"^\s*(```|~~~)")


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as handle:
        return handle.read().replace("\r\n", "\n")


def strip_frontmatter(text):
    if text.startswith("---\n"):
        end = text.find("\n---\n", 4)
        if end >= 0:
            return text[end + 5 :].lstrip("\n")
    return text


def absolute(target, source):
    """The absolute URL for a link `target` found in the file `source`."""
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target):
        return target
    path, _, anchor = target.partition("#")
    resolved = source if path == "" else posixpath.normpath(posixpath.join(posixpath.dirname(source), path))
    if resolved.startswith("../"):
        raise SystemExit(f"{source}: link {target} points outside the repository")
    base = TREE if os.path.isdir(os.path.join(ROOT, resolved)) else RAW
    return f"{base}{resolved}" + (f"#{anchor}" if anchor else "")


def rewrite_links(text, source):
    lines = []
    in_fence = False
    for line in text.split("\n"):
        if FENCE.match(line):
            in_fence = not in_fence
        elif not in_fence:
            line = LINK.sub(
                lambda m: f"[{m.group(1)}]({absolute(m.group(2), source)}{m.group(3) or ''})",
                line,
            )
        lines.append(line)
    return "\n".join(lines)


def preamble():
    """llms.txt without its link lists."""
    text = read("llms.txt")
    kept = []
    skipping = False
    for line in text.split("\n"):
        if line.startswith("## "):
            skipping = line.strip() in LINK_SECTIONS
        if not skipping:
            kept.append(line)
    return rewrite_links("\n".join(kept).rstrip() + "\n", "llms.txt")


def section(path, title):
    body = rewrite_links(strip_frontmatter(read(path)).rstrip() + "\n", path)
    return "\n".join(
        [
            f"<!-- BEGIN {path} -->",
            f"<!-- {title}; source: {RAW}{path} -->",
            "",
            body,
            f"<!-- END {path} -->",
            "",
        ]
    )


def recipes():
    """The recipes in the order of the index (docs/recipes/README.md), then any it does not list."""
    directory = os.path.join(ROOT, "docs", "recipes")
    names = sorted(name for name in os.listdir(directory) if name.endswith(".md"))
    listed = re.findall(r"^\| \[[^\]]*\]\(([a-z0-9-]+\.md)\)", read("docs/recipes/README.md"), re.M)
    order = {name: index for index, name in enumerate(["README.md", *listed])}
    names.sort(key=lambda name: (order.get(name, len(order)), name))
    result = []
    for name in names:
        path = f"docs/recipes/{name}"
        title = re.search(r"^# (.+)$", strip_frontmatter(read(path)), re.M)
        result.append((path, f"Recipe: {title.group(1) if title else name}"))
    return result


def build():
    sections = GUIDES + recipes() + AFTER_RECIPES
    missing = [path for path, _ in sections if not os.path.exists(os.path.join(ROOT, path))]
    if missing:
        raise SystemExit("missing input file(s): " + ", ".join(missing))
    header = "\n".join(
        [
            "<!--",
            "  llms-full.txt for latticegate: GENERATED by scripts/build-llms.py. Do not edit.",
            "  Regenerate with `python3 scripts/build-llms.py`; CI runs it with --check.",
            "  The short index for assistants is llms.txt:",
            f"  {RAW}llms.txt",
            "-->",
            "",
        ]
    )
    contents = ["## Contents of this file", ""]
    contents += [f"- {title}: `{path}`" for path, title in sections]
    contents.append("")
    parts = [header, preamble(), "\n".join(contents), *[section(path, title) for path, title in sections]]
    return "\n".join(parts).rstrip() + "\n"


def main():
    args = sys.argv[1:]
    if args not in ([], ["--check"]):
        print("usage: python3 scripts/build-llms.py [--check]", file=sys.stderr)
        return 2
    text = build()
    target = os.path.join(ROOT, OUTPUT)
    if args == ["--check"]:
        try:
            with open(target, encoding="utf-8") as handle:
                current = handle.read()
        except FileNotFoundError:
            print(f"{OUTPUT} does not exist; run: python3 scripts/build-llms.py")
            return 1
        if current != text:
            old, new = current.split("\n"), text.split("\n")
            line = next((i for i, (a, b) in enumerate(zip(old, new)) if a != b), min(len(old), len(new)))
            print(f"{OUTPUT} is out of date (first difference at line {line + 1}); run: python3 scripts/build-llms.py")
            return 1
        print(f"{OUTPUT} is up to date ({len(text.encode('utf-8'))} bytes)")
        return 0
    with open(target, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    print(f"wrote {OUTPUT} ({len(text.encode('utf-8'))} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
