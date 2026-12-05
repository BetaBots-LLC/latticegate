#!/usr/bin/env bash
# Constant-time taint checks on compiled binaries, under Valgrind in a Linux
# container (native architecture of the host: arm64 on Apple Silicon, amd64
# on x86-64 machines and in CI).
#
# Secrets are marked undefined; Valgrind then reports every conditional jump
# and every memory address that depends on them. See tools/ct-valgrind/ and
# docs/ for what this does and does not establish.
set -euo pipefail

root="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
image="latticegate-ct-valgrind:1.96"

docker build --quiet --tag "$image" "$root/tools/ct-valgrind" >/dev/null
docker run --rm \
  --volume "$root":/work:ro \
  --volume latticegate-ct-valgrind-cache:/cache \
  --env CARGO_HOME=/cache/cargo \
  "$image" /work/tools/ct-valgrind/run-in-container.sh "$@"
