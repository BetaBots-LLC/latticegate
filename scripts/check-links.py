#!/usr/bin/env python3
"""Checks that every relative link in the repository's Markdown files points
at a file or directory that exists. External links are not fetched.

Usage: scripts/check-links.py            (exit status 1 if any link is broken)
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "target", "node_modules", "vectors", "dist", "pkg", ".output", ".nitro", ".tanstack"}
LINK = re.compile(r"(?<!\!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
FENCE = re.compile(r"^(```|~~~)")


def markdown_files():
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [d for d in subdirectories if d not in SKIP_DIRS]
        for name in files:
            if name.endswith(".md"):
                yield os.path.join(directory, name)


def links(path):
    in_fence = False
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if FENCE.match(line.strip()):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for match in LINK.finditer(line):
                yield number, match.group(1)


def main():
    broken = []
    checked = 0
    for path in sorted(markdown_files()):
        for number, target in links(path):
            if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target) or target.startswith("#"):
                continue
            checked += 1
            file_part = target.split("#", 1)[0]
            resolved = os.path.normpath(os.path.join(os.path.dirname(path), file_part))
            if not os.path.exists(resolved):
                broken.append((os.path.relpath(path, ROOT), number, target))
    for path, number, target in broken:
        print(f"{path}:{number}: broken link -> {target}")
    print(f"{checked} relative links checked, {len(broken)} broken")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
