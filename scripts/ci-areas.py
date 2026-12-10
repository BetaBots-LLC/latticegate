#!/usr/bin/env python3
"""Decides which groups of CI jobs a change needs.

    python3 scripts/ci-areas.py            # reads changed paths, one per line, from standard input
    python3 scripts/ci-areas.py --all      # every area (pushes to main, the weekly run, manual runs)

Prints `area=true` or `area=false` lines (the format of $GITHUB_OUTPUT), and
`fuzz_targets=` followed by the fuzz targets to run, separated by spaces. A
path that matches no rule turns on nothing, so a change to documentation
alone runs only the documentation checks. A change to the CI definition
itself, or to .gitattributes (which decides the bytes of every file a
checkout writes, on Windows above all), turns on everything.

Areas:
  rust        the Rust workspace (with its member examples/axum): lint, tests, MSRV,
              dependency policy
  primitives  what the assurance jobs check: constant-time, no_std, interop,
              vendored vectors
  long        the slow known-answer runs (SHA-3 large data, a million ML-KEM cases,
              SLH-DSA signature generation with the "s" parameter sets)
  js          the npm packages, the examples, the recipes, the parity of the
              token exchange with latticegate-tower, and the starter, whose
              templates are made from site/start.manifest.ts and whose output
              examples/<framework>/ must be (checked, then installed and tested)
  site        the website (site/) and everything it is built from: every
              Markdown file, llms.txt, the version, the examples and profiles
              the landing page quotes, and examples/axum, which the axum
              quick start shows
  go          the Go module (go/) and what it is checked against: the
              adapter cases it runs, the policy profiles it copies, its
              generator, the token interop with Rust and TypeScript
  py          the Python package (bindings/python/) and what it is built
              from and checked against: the Rust crates it binds, the
              adapter cases it runs, its side of the token interop
  signers     the AWS KMS signers (signers/aws-kms, outside the Cargo
              workspace, and packages/aws-kms), the local stand-in for KMS
              they are tested against (tools/kms-stand-in), and what they
              are built on: latticegate-jose, the npm package
  fuzz        at least one fuzz target (fuzz/fuzz_targets/) is to run: the
              ones whose code changed (FUZZ_TARGETS below), every one when
              the fuzz crate, the lockfiles or the CI definition change
"""

import re
import sys

EVERYTHING = r"^\.github/(workflows/ci\.yml|actions/)|^scripts/ci-areas\.py$|^\.gitattributes$"

# A negative lookahead: the path is not test data of `latticegate scan`.
SCAN_DATA_EXCEPT = r"^(?!crates/cli/tests/(scan-corpus|cyclonedx)/)"

RULES = {
    "rust": [
        r"^crates/",
        # The adapter kit's cases as data, which the axum, actix-web and
        # tonic adapters' tests run.
        r"^vectors/adapter-cases/",
        r"^examples/axum/",
        r"^bindings/",
        r"^tools/backend-unification/",
        # The TLS servers the tests of `latticegate scan tls` start.
        r"^tools/tls-test-servers/",
        r"^Cargo\.(toml|lock)$",
        r"^deny\.toml$",
        r"^docs/telemetry\.json$",
    ],
    "primitives": [
        r"^crates/(keccak|ct|ct-grind|dit|rng|mlkem|mldsa|slhdsa)/",
        r"^vectors/",
        r"^interop/",
        # The interop job's `backend` step tests the API of this crate with
        # each backend (decision record 0016).
        r"^crates/latticegate/(src/|Cargo\.toml$)",
        r"^tools/ct-valgrind/",
        r"^scripts/(ct-valgrind|check-no-division|fetch-vectors|interop|deep-vectors)\.sh$",
        r"^Cargo\.(toml|lock)$",
    ],
    "long": [
        r"^crates/(keccak|ct|mlkem|slhdsa)/",
        r"^vectors/",
        r"^Cargo\.toml$",
    ],
    "js": [
        r"^packages/",
        r"^examples/",
        r"^bindings/",
        # Every crate but the test data of `latticegate scan` (its corpus and
        # the vendored CycloneDX schema), which only the rust jobs read.
        SCAN_DATA_EXCEPT + r"^crates/",
        # The AWS KMS recipe runs against the stand-in with both signers.
        r"^signers/",
        r"^tools/kms-stand-in/",
        r"^vectors/aws-kms/",
        r"^scripts/(publish-crates\.sh|record-aws-kms-vector\.mjs)$",
        r"^Cargo\.(toml|lock)$",
        r"^pnpm-(lock|workspace)\.yaml$",
        r"^docs/recipes/",
        r"^scripts/check-recipes\.mjs$",
        r"^scripts/build-exchange-presets\.py$",
        r"^site/start\.manifest\.ts$",
        r"^site/plugins/tested-sources\.ts$",
        r"^docs/telemetry\.(json|md)$",
        # The adapter kit's cases as data (js / package checks the export).
        r"^vectors/adapter-cases/",
        # The npm package embeds self-test vectors from these (decision record 0014).
        r"^vectors/(acvp/ML-(DSA|KEM)-|wycheproof/mlkem_|PINS\.txt$)",
    ],
    "site": [
        r"^site/",
        SCAN_DATA_EXCEPT + r".*\.md$",
        r"^llms(-full)?\.txt$",
        r"^Cargo\.toml$",
        r"^pnpm-(lock|workspace)\.yaml$",
        r"^crates/policy/profiles/",
        r"^crates/tower/examples/",
        r"^examples/axum/",
        r"^packages/latticegate/(package\.json|examples/)",
        r"^skills/",
    ],
    "go": [
        r"^go/",
        r"^vectors/adapter-cases/",
        r"^crates/policy/profiles/",
        r"^scripts/build-go-policy\.py$",
        r"^packages/latticegate/scripts/export-adapter-cases\.mjs$",
        r"^packages/latticegate/src/testing\.ts$",
        r"^interop/(go-tokens/|node/tokens\.mjs$|src/tokens\.rs$)",
        r"^scripts/interop\.sh$",
        r"^crates/(jose|mldsa)/src/",
        # go / interop runs the token step again with latticegate-jose on the
        # AWS-LC backend of latticegate (decision record 0016).
        r"^crates/latticegate/src/(aws_lc|sig)\.rs$",
        r"^docs/profiles\.md$",
        # The token interop has a Python side too (interop/python/tokens.py).
        r"^interop/python/",
        r"^bindings/python/(src/|python/|Cargo\.(toml|lock)$|pyproject\.toml$)",
    ],
    "py": [
        r"^bindings/python/",
        SCAN_DATA_EXCEPT + r"^crates/",
        r"^vectors/adapter-cases/",
        r"^interop/python/",
    ],
    # Every path here also turns on js, whose build the job downloads.
    "signers": [
        r"^signers/",
        r"^packages/(aws-kms|latticegate)/",
        r"^tools/kms-stand-in/",
        # Every crate latticegate-aws-kms builds (path dependencies of
        # latticegate-jose and latticegate, optional ones included) and the
        # workspace manifest they inherit from.
        r"^crates/(jose|latticegate|mldsa|mlkem|slhdsa|dit|keccak|ct|rng)/",
        r"^Cargo\.toml$",
        r"^bindings/wasm/",
        r"^pnpm-(lock|workspace)\.yaml$",
        r"^vectors/aws-kms/",
        r"^scripts/(publish-crates\.sh|record-aws-kms-vector\.mjs)$",
    ],
}


# Each fuzz target and the paths whose change runs it: the crates it drives
# (their sources and manifests), the crates those link, and the test data
# its fixtures and seed corpus are made from. A change to the fuzz crate
# itself or to a lockfile runs every target.
_ALL = [r"^fuzz/", r"^Cargo\.(toml|lock)$"]
_CORE = r"^crates/(keccak|ct|rng)/(src/|Cargo\.toml$)"
_MLDSA = r"^crates/mldsa/(src/|Cargo\.toml$)"
_MLKEM = r"^crates/mlkem/(src/|Cargo\.toml$)"
_SLHDSA = r"^crates/slhdsa/(src/|Cargo\.toml$)"
_LATTICEGATE = r"^crates/latticegate/(src/|Cargo\.toml$|tests/data/)"
_JOSE = r"^crates/jose/(src/|Cargo\.toml$|tests/vectors/)"
# The exchange cases, and the file that puts their tokens back, which the
# fuzz fixtures include.
_EXCHANGE_CASES = r"^crates/tower/tests/(exchange-cases/|exchange_support/resolve\.rs$)"
_TOWER = r"^crates/tower/(src/|Cargo\.toml$)"
_WYCHEPROOF = r"^vectors/wycheproof/"
FUZZ_TARGETS = {
    "jws": [*_ALL, _CORE, _MLDSA, _JOSE],
    "jwk": [*_ALL, _CORE, _MLDSA, _JOSE, _EXCHANGE_CASES],
    "json_parity": [*_ALL, _CORE, _MLDSA, _JOSE, _TOWER, _EXCHANGE_CASES],
    "mldsa": [*_ALL, _CORE, _MLDSA, _LATTICEGATE, _WYCHEPROOF],
    "mlkem": [*_ALL, _CORE, _MLKEM, _LATTICEGATE, _WYCHEPROOF],
    "slhdsa": [*_ALL, _CORE, _SLHDSA, r"^vectors/acvp/SLH-DSA-(keyGen|sigVer)-FIPS205/"],
    "pkix": [*_ALL, _CORE, _MLDSA, _MLKEM, _LATTICEGATE, _WYCHEPROOF],
    "bearer": [*_ALL, _CORE, _MLDSA, _JOSE, _TOWER, _EXCHANGE_CASES],
    "exchange": [*_ALL, _CORE, _MLDSA, _JOSE, _TOWER, _EXCHANGE_CASES],
    "policy": [*_ALL, r"^crates/policy/(src/|Cargo\.toml$|profiles/|data/|tests/common/)"],
}


def fuzz_targets(paths: list[str]) -> list[str]:
    everything = any(re.search(EVERYTHING, path) for path in paths)
    return [
        target
        for target, rules in FUZZ_TARGETS.items()
        if everything or any(re.search(rule, path) for rule in rules for path in paths)
    ]


def areas(paths: list[str]) -> dict[str, bool]:
    everything = any(re.search(EVERYTHING, path) for path in paths)
    return {
        area: everything or any(re.search(rule, path) for rule in rules for path in paths)
        for area, rules in RULES.items()
    }


def main() -> int:
    if sys.argv[1:] == ["--all"]:
        result = {area: True for area in RULES}
        targets = list(FUZZ_TARGETS)
    elif not sys.argv[1:]:
        paths = [line.strip() for line in sys.stdin if line.strip()]
        result = areas(paths)
        targets = fuzz_targets(paths)
    else:
        print(__doc__, file=sys.stderr)
        return 2
    result["fuzz"] = bool(targets)
    for area, needed in result.items():
        print(f"{area}={'true' if needed else 'false'}")
    print(f"fuzz_targets={' '.join(targets)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
