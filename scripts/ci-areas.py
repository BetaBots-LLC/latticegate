#!/usr/bin/env python3
"""Decides which groups of CI jobs a change needs.

    python3 scripts/ci-areas.py            # reads changed paths, one per line, from standard input
    python3 scripts/ci-areas.py --all      # every area (pushes to main, the weekly run, manual runs)

Prints `area=true` or `area=false` lines (the format of $GITHUB_OUTPUT). A
path that matches no rule turns on nothing, so a change to documentation
alone runs only the documentation checks. A change to the CI definition
itself, or to .gitattributes (which decides the bytes of every file a
checkout writes, on Windows above all), turns on everything.

Areas:
  rust        the Rust workspace (with its member examples/axum): lint, tests, MSRV,
              dependency policy
  primitives  what the assurance jobs check: constant-time, no_std, interop,
              vendored vectors
  long        the slow known-answer runs (SHA-3 large data, a million ML-KEM cases)
  js          the npm packages, the examples, the recipes, the parity of the
              token exchange with latticegate-tower, and the starter, whose
              templates are made from site/start.manifest.ts and whose output
              examples/<framework>/ must be (checked, then installed and tested)
  site        the website (site/) and everything it is built from: every
              Markdown file, llms.txt, the version, the examples and profiles
              the landing page quotes, and examples/axum, which the axum
              quick start shows
"""

import re
import sys

EVERYTHING = r"^\.github/(workflows/ci\.yml|actions/)|^scripts/ci-areas\.py$|^\.gitattributes$"

RULES = {
    "rust": [
        r"^crates/",
        r"^examples/axum/",
        r"^bindings/",
        r"^Cargo\.(toml|lock)$",
        r"^deny\.toml$",
    ],
    "primitives": [
        r"^crates/(keccak|ct|ct-grind|dit|rng|mlkem|mldsa)/",
        r"^vectors/",
        r"^interop/",
        r"^tools/ct-valgrind/",
        r"^scripts/(ct-valgrind|check-no-division|fetch-vectors|interop|deep-vectors)\.sh$",
        r"^Cargo\.(toml|lock)$",
    ],
    "long": [
        r"^crates/(keccak|ct|mlkem)/",
        r"^vectors/",
        r"^Cargo\.toml$",
    ],
    "js": [
        r"^packages/",
        r"^examples/",
        r"^bindings/",
        r"^crates/",
        r"^Cargo\.(toml|lock)$",
        r"^pnpm-(lock|workspace)\.yaml$",
        r"^docs/recipes/",
        r"^scripts/check-recipes\.mjs$",
        r"^scripts/build-exchange-presets\.py$",
        r"^site/start\.manifest\.ts$",
        r"^site/plugins/tested-sources\.ts$",
    ],
    "site": [
        r"^site/",
        r"\.md$",
        r"^llms(-full)?\.txt$",
        r"^Cargo\.toml$",
        r"^pnpm-(lock|workspace)\.yaml$",
        r"^crates/policy/profiles/",
        r"^crates/tower/examples/",
        r"^examples/axum/",
        r"^packages/latticegate/(package\.json|examples/)",
        r"^skills/",
    ],
}


def areas(paths: list[str]) -> dict[str, bool]:
    everything = any(re.search(EVERYTHING, path) for path in paths)
    return {
        area: everything or any(re.search(rule, path) for rule in rules for path in paths)
        for area, rules in RULES.items()
    }


def main() -> int:
    if sys.argv[1:] == ["--all"]:
        result = {area: True for area in RULES}
    elif not sys.argv[1:]:
        result = areas([line.strip() for line in sys.stdin if line.strip()])
    else:
        print(__doc__, file=sys.stderr)
        return 2
    for area, needed in result.items():
        print(f"{area}={'true' if needed else 'false'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
