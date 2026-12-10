#!/bin/sh
# Builds a wheel from the source distribution in SDIST_DIRECTORY, as pip
# does where no wheel fits (with Rust, which this installs), into
# OUT_DIRECTORY. For a container with a C toolchain (python:3.11); the
# wheel is then tested in another, clean one (test-wheel.sh).
#
#   sh bindings/python/scripts/wheel-from-sdist.sh SDIST_DIRECTORY OUT_DIRECTORY
set -eu

sdists=$1
out=$2

curl -sSf https://sh.rustup.rs | sh -s -- -y --quiet --profile minimal --default-toolchain 1.96.0 >/dev/null
. "$HOME/.cargo/env"
python -m pip install --quiet --disable-pip-version-check --root-user-action ignore --upgrade pip
set -- "$sdists"/latticegate-*.tar.gz
[ "$#" -eq 1 ] && [ -f "$1" ] || { echo "wheel-from-sdist.sh: expected one latticegate-*.tar.gz in $sdists" >&2; exit 1; }
# `pip wheel` has no --root-user-action (only `pip install` has): it installs
# nothing, so there is no warning to silence.
python -m pip wheel --quiet --no-deps --no-binary latticegate --wheel-dir "$out" "$1"
ls -l "$out"
