#!/usr/bin/env bash
# Tries the npm packages of the command-line tool that
# scripts/assemble-npm-cli.py wrote into DIR the way a user gets them: in a
# clean Node.js container without a Rust toolchain, installs the tarballs into
# an empty project and runs the tool through npx. `latticegate --version` must
# print the packages' version, the exit status must pass through, and an
# install without optional dependencies must say what to do next.
#
# Usage: scripts/test-npm-cli.sh DIR [IMAGE ...]
#        default images: node:24-bookworm-slim (glibc) and node:24-alpine (musl)
#
# Needs Docker. Containers run on the machine's own architecture, so the
# Linux package for that architecture is the one tested. Used by
# .github/workflows/release.yml and before the first release by hand
# (docs/releasing.md).
set -euo pipefail

if [ $# -lt 1 ] || [ ! -d "$1" ]; then
  echo "usage: scripts/test-npm-cli.sh DIR [IMAGE ...]   (DIR as written by scripts/assemble-npm-cli.py)" >&2
  exit 2
fi
dir="$(cd "$1" && pwd)"
shift
cd "$(dirname "${BASH_SOURCE[0]}")/.."
version="$(node -p "require('./packages/cli/package.json').version")"
images=(node:24-bookworm-slim node:24-alpine)
[ $# -eq 0 ] || images=("$@")

for image in "${images[@]}"; do
  echo "== $image"
  docker run --rm -e "VERSION=$version" -v "$dir:/packages:ro" "$image" sh -euc '
    fail() { echo "test-npm-cli: $*" >&2; exit 1; }
    if command -v cargo >/dev/null 2>&1 || command -v rustc >/dev/null 2>&1; then
      fail "this image has a Rust toolchain; the test needs one without"
    fi
    arch="$(node -p process.arch)"
    mkdir /tmp/project && cd /tmp/project && npm init --yes >/dev/null
    npm install --no-audit --no-fund --loglevel=error \
      "/packages/latticegate-cli-$VERSION.tgz" "/packages/latticegate-cli-linux-$arch-$VERSION.tgz"

    out="$(npx --no-install latticegate --version)"
    echo "npx latticegate --version: $out"
    [ "$out" = "latticegate $VERSION" ] || fail "expected \"latticegate $VERSION\""
    echo "npx latticegate-cli info: $(npx --no-install latticegate-cli info | head -n 1)"
    npx --no-install latticegate info >/dev/null

    # A key file that does not exist is exit status 3.
    status=0
    npx --no-install latticegate jwt verify --key /missing.jwk --issuer i --audience a /missing.jwt 2>/dev/null || status=$?
    [ "$status" = 3 ] || fail "exit status $status from the tool, expected 3"

    mkdir /tmp/omitted && cd /tmp/omitted && npm init --yes >/dev/null
    npm install --no-audit --no-fund --loglevel=error --omit=optional "/packages/latticegate-cli-$VERSION.tgz"
    status=0
    message="$(npx --no-install latticegate info 2>&1)" || status=$?
    [ "$status" = 5 ] || fail "without optional dependencies: exit status $status, expected 5"
    echo "$message" | grep -q "cargo install latticegate-cli --locked" || fail "without optional dependencies: no hint in: $message"
    echo "without optional dependencies: exit status 5 and a hint"
  '
done
echo "test-npm-cli: latticegate-cli $version installs and runs in ${images[*]}"
