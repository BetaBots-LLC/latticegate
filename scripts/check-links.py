#!/usr/bin/env python3
"""Checks that every relative link in the repository's Markdown files points
at a file or directory that exists. External links are not fetched.

Also checks that the README.md directly under crates/<name>/ or
packages/<name>/ links only inside its own directory: crates.io, docs.rs and
npmjs.com show that README with the package's files and nothing else, so a
relative link to the rest of the repository (`../../docs/compliance.md`,
`../mldsa`) is broken there. Such a link must be absolute
(https://github.com/BetaBots-LLC/latticegate/blob/main/<path>, or /tree/main/
for a directory).

Usage: scripts/check-links.py            (exit status 1 if any link is broken
                                          or leaves its package README's directory)
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "target", "node_modules", "vectors", "dist", "pkg", ".output", ".nitro", ".tanstack"}
LINK = re.compile(r"(?<!\!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
IMAGE = re.compile(r"\!\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
FENCE = re.compile(r"^(```|~~~)")
REPOSITORY = "https://github.com/BetaBots-LLC/latticegate/"
RAW = "https://raw.githubusercontent.com/BetaBots-LLC/latticegate/main/"
PACKAGE_PARENTS = {"crates", "packages"}


def markdown_files():
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [d for d in subdirectories if d not in SKIP_DIRS]
        for name in files:
            if name.endswith(".md"):
                yield os.path.join(directory, name)


def links(path, pattern=LINK):
    in_fence = False
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if FENCE.match(line.strip()):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for match in pattern.finditer(line):
                yield number, match.group(1)


def is_relative(target):
    return not (re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target) or target.startswith("#"))


def package_directory(path):
    """The package directory if `path` is crates/<name>/README.md or packages/<name>/README.md."""
    parts = os.path.relpath(path, ROOT).split(os.sep)
    if len(parts) == 3 and parts[0] in PACKAGE_PARENTS and parts[2] == "README.md":
        return os.path.dirname(path)
    return None


def outside(resolved, directory):
    return os.path.commonpath([resolved, directory]) != directory


def absolute_url(resolved, target, image):
    path = os.path.relpath(resolved, ROOT).replace(os.sep, "/")
    _, hash_sign, fragment = target.partition("#")
    if image:
        return RAW + path
    base = REPOSITORY + ("tree/main/" if os.path.isdir(resolved) else "blob/main/")
    return base + path + hash_sign + fragment


def main():
    broken = []
    escaping = []
    checked = 0
    for path in sorted(markdown_files()):
        package = package_directory(path)
        for number, target in links(path):
            if not is_relative(target):
                continue
            checked += 1
            file_part = target.split("#", 1)[0]
            resolved = os.path.normpath(os.path.join(os.path.dirname(path), file_part))
            if not os.path.exists(resolved):
                broken.append((os.path.relpath(path, ROOT), number, target))
            elif package and outside(resolved, package):
                escaping.append((os.path.relpath(path, ROOT), number, "link", target, absolute_url(resolved, target, False)))
        if package:
            # Images are not otherwise checked; in a package README they break
            # on the registries in the same way.
            for number, target in links(path, IMAGE):
                if not is_relative(target):
                    continue
                resolved = os.path.normpath(os.path.join(os.path.dirname(path), target.split("#", 1)[0]))
                if outside(resolved, package):
                    escaping.append((os.path.relpath(path, ROOT), number, "image", target, absolute_url(resolved, target, True)))
    for path, number, target in broken:
        print(f"{path}:{number}: broken link -> {target}")
    # Counted as broken: these links work on GitHub but not on crates.io, docs.rs or npm.
    for path, number, kind, target, url in escaping:
        print(
            f"{path}:{number}: {kind} leaves the package directory -> {target}"
            f" (crates.io, docs.rs and npm show this README without the rest of the repository;"
            f" use {url} instead)"
        )
    failures = len(broken) + len(escaping)
    print(f"{checked} relative links checked, {failures} broken")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
