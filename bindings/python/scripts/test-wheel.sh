#!/bin/sh
# Installs the latticegate wheel that fits this Python from a directory of
# built wheels, and runs the package's tests against the installed wheel,
# not the source tree. For clean containers without a Rust toolchain
# (python:3.x-slim, python:3.x-alpine): the release workflow and CI run it
# there, so that a wheel that would need compiling on install fails.
#
#   sh bindings/python/scripts/test-wheel.sh REPOSITORY WHEEL_DIRECTORY
#
# REPOSITORY is a checkout (read-only is fine): the tests, the README and the
# adapter cases are read from it. Needs the network for the test
# dependencies (the frameworks, Pydantic, pytest).
set -eu

repo=$1
wheels=$2

# A hosted macOS or Windows runner has Rust: LATTICEGATE_RUST_PRESENT_OK=1
# there (pip still installs the wheel only).
if [ "${LATTICEGATE_RUST_PRESENT_OK:-}" != 1 ] && { command -v cargo >/dev/null 2>&1 || command -v rustc >/dev/null 2>&1; }; then
  echo "test-wheel.sh: a Rust toolchain is installed here; test the wheel where there is none" >&2
  exit 1
fi

python -m pip install --quiet --disable-pip-version-check --root-user-action ignore --upgrade pip
# The wheel only: never a source distribution, which would need Rust.
python -m pip install --quiet --root-user-action ignore --no-index --find-links "$wheels" --only-binary :all: latticegate
python -m pip install --quiet --root-user-action ignore --group "$repo/bindings/python/pyproject.toml:dev"

work=$(mktemp -d)
cp -R "$repo/bindings/python/tests" "$repo/bindings/python/README.md" "$work/"
cd "$work"
python -c 'import latticegate, platform, sys; print(latticegate.__version__, latticegate.__file__, platform.platform(), sys.version.split()[0])'
LATTICEGATE_EXPECT_INSTALLED=1 \
LATTICEGATE_ADAPTER_CASES="$repo/vectors/adapter-cases/cases.json" \
  python -m pytest -q -p no:cacheprovider tests
