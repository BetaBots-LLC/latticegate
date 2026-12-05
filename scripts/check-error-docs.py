#!/usr/bin/env python3
"""Checks that docs/errors.md documents exactly the error codes of the npm
package: the members of the `ErrorCode` union in
packages/latticegate/src/errors.ts.

For every code it also checks that the page has a section headed with the
code (its anchor is the code in lower case) under a "## Kind `...`" heading
whose kind is in the `ErrorKind` type, that the section says what the code
means, its most likely cause and what to change, and that the code has one
row in the "Rust and CLI equivalents" table with the same kind.

Usage: python3 scripts/check-error-docs.py   (exit status 1 on any mismatch)
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "packages", "latticegate", "src", "errors.ts")
PAGE = os.path.join(ROOT, "docs", "errors.md")
CODE = re.compile(r"ERR_[A-Z0-9_]+")
REQUIRED_PARTS = ("**What it means:**", "**Most likely cause:**", "**What to change:**")


def source_codes():
    with open(SOURCE, encoding="utf-8") as handle:
        text = handle.read()
    match = re.search(r"export type ErrorCode\s*=(.*?);", text, re.S)
    if not match:
        sys.exit(f"{os.path.relpath(SOURCE, ROOT)}: no `export type ErrorCode = ...;` found")
    body = re.sub(r"//[^\n]*", "", match.group(1))
    return set(re.findall(r'"(ERR_[A-Z0-9_]+)"', body))


def source_kinds():
    with open(SOURCE, encoding="utf-8") as handle:
        text = handle.read()
    match = re.search(r"export type ErrorKind\s*=(.*?);", text, re.S)
    return set(re.findall(r'"([a-z]+)"', match.group(1))) if match else None


def page_sections():
    """Returns ({code: section text}, {code: kind heading or None}, duplicates)
    for every `### ERR_...` heading."""
    with open(PAGE, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    sections = {}
    kinds = {}
    duplicates = []
    current = None
    kind = None
    for line in lines:
        heading = re.match(r"^(#{1,6})\s+(.*?)\s*$", line)
        if heading:
            current = None
            level, title = len(heading.group(1)), heading.group(2)
            if level <= 2:
                match = re.fullmatch(r"Kind `([a-z]+)`", title)
                kind = match.group(1) if match else None
            if level == 3 and CODE.fullmatch(title):
                if title in sections:
                    duplicates.append(title)
                sections[title] = []
                kinds[title] = kind
                current = title
            continue
        if current is not None:
            sections[current].append(line)
    return {code: "\n".join(body) for code, body in sections.items()}, kinds, duplicates


def table_codes():
    with open(PAGE, encoding="utf-8") as handle:
        text = handle.read()
    start = text.find("## Rust and CLI equivalents")
    if start < 0:
        return None
    rows = {}
    for line in text[start:].splitlines():
        match = re.match(r"^\|\s*\[`(ERR_[A-Z0-9_]+)`\]\(#([a-z0-9_]+)\)\s*\|\s*([a-z]+)\s*\|", line)
        if match:
            rows.setdefault(match.group(1), []).append((match.group(2), match.group(3)))
    return rows


def main():
    problems = []
    expected = source_codes()
    sections, kinds, duplicates = page_sections()
    documented = set(sections)

    for code in sorted(expected - documented):
        problems.append(f"missing: {code} is in ErrorCode (packages/latticegate/src/errors.ts) but has no '### {code}' section in docs/errors.md")
    for code in sorted(documented - expected):
        problems.append(f"extra: docs/errors.md documents {code}, which is not in ErrorCode; remove the section or add the code")
    for code in sorted(set(duplicates)):
        problems.append(f"duplicate: docs/errors.md has more than one '### {code}' section")

    for code in sorted(documented & expected):
        for part in REQUIRED_PARTS:
            if part not in sections[code]:
                problems.append(f"incomplete: the {code} section has no {part} paragraph")
        if kinds[code] is None:
            problems.append(f"placement: the {code} section is not under a '## Kind `...`' heading")

    known_kinds = source_kinds()
    if known_kinds is not None:
        for kind in sorted({k for k in kinds.values() if k is not None} - known_kinds):
            problems.append(f"kind: docs/errors.md has a '## Kind `{kind}`' section, but ErrorKind has no {kind!r}")

    rows = table_codes()
    if rows is None:
        problems.append("docs/errors.md has no '## Rust and CLI equivalents' table")
    else:
        for code in sorted(expected):
            found = rows.get(code, [])
            if not found:
                problems.append(f"table: {code} has no row in the 'Rust and CLI equivalents' table")
            elif len(found) > 1:
                problems.append(f"table: {code} has {len(found)} rows in the 'Rust and CLI equivalents' table")
            else:
                anchor, kind = found[0]
                if anchor != code.lower():
                    problems.append(f"table: the {code} row links to #{anchor}; the anchor is #{code.lower()}")
                if code in kinds and kinds[code] is not None and kind != kinds[code]:
                    problems.append(f"table: the {code} row says kind {kind}, its section is under kind {kinds[code]}")
        for code in sorted(set(rows) - expected):
            problems.append(f"table: row for {code}, which is not in ErrorCode")

    for problem in problems:
        print(problem)
    print(f"{len(expected)} codes in ErrorCode, {len(documented)} documented, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
