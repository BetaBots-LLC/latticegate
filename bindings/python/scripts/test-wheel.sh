#!/bin/sh
# Installs the latticegate wheel that fits this Python from a directory of
# built wheels, and runs the package's tests against the installed wheel,
# not the source tree. For clean containers without a Rust toolchain
# (python:3.x-slim, python:3.x-alpine): the release workflow and CI run it
# there, so that a wheel that would need compiling on install fails.
#
#   sh bindings/python/scripts/test-wheel.sh REPOSITORY WHEEL_DIRECTORY
#
# REPOSITORY is a checkout (read-only is fine): the tests, the README, the
# pinned test requirements and the adapter cases are read from it. Needs the
# network for the test dependencies (the frameworks, Pydantic, pytest).
set -eu

repo=$1
wheels=$2

# A hosted macOS or Windows runner has Rust: LATTICEGATE_RUST_PRESENT_OK=1
# there (pip still installs the wheel only).
if [ "${LATTICEGATE_RUST_PRESENT_OK:-}" != 1 ] && { command -v cargo >/dev/null 2>&1 || command -v rustc >/dev/null 2>&1; }; then
  echo "test-wheel.sh: a Rust toolchain is installed here; test the wheel where there is none" >&2
  exit 1
fi

# The TLS test makes a self-signed certificate with openssl, which Alpine's
# image lacks (a test tool, not a build tool).
if ! command -v openssl >/dev/null 2>&1 && command -v apk >/dev/null 2>&1; then
  apk add --quiet --no-cache openssl >/dev/null
fi
python -m pip install --quiet --disable-pip-version-check --root-user-action ignore --upgrade pip
# The test requirements, every one pinned by its hash (requirements-dev.txt,
# made by uv pip compile --generate-hashes from the dev group of pyproject.toml).
python -m pip install --quiet --root-user-action ignore --require-hashes -r "$repo/bindings/python/requirements-dev.txt"
# The wheel only, never a source distribution (which would need Rust); it
# has no dependencies.
python -m pip install --quiet --root-user-action ignore --no-deps --no-index --find-links "$wheels" --only-binary :all: latticegate

work=$(mktemp -d)
cp -R "$repo/bindings/python/tests" "$repo/bindings/python/README.md" "$work/"
cd "$work"
python -c 'import latticegate, platform, sys; print(latticegate.__version__, latticegate.__file__, platform.platform(), sys.version.split()[0])'
# No skips: every framework is installed here, so every framework is tested.
LATTICEGATE_EXPECT_INSTALLED=1 \
LATTICEGATE_NO_SKIP=1 \
LATTICEGATE_ADAPTER_CASES="$repo/vectors/adapter-cases/cases.json" \
  python -m pytest -q -W error -p no:cacheprovider tests
