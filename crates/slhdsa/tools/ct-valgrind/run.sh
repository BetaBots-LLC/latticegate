#!/usr/bin/env bash
# Constant-time taint checks of latticegate-slhdsa under Valgrind memcheck,
# in the repository's Valgrind container (tools/ct-valgrind/Dockerfile,
# native architecture of the host). See README.md in this directory.
#
# usage: crates/slhdsa/tools/ct-valgrind/run.sh
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../../.." && pwd)"
image="latticegate-ct-valgrind:1.96"

docker image inspect "$image" >/dev/null 2>&1 \
  || docker build --quiet --tag "$image" "$root/tools/ct-valgrind" >/dev/null
docker run --rm \
  --env SLHDSA_VALGRIND_SMALL_SIGNING="${SLHDSA_VALGRIND_SMALL_SIGNING:-0}" \
  --env SLHDSA_VALGRIND_LEVELS="${SLHDSA_VALGRIND_LEVELS:-3 1 s z}" \
  --volume "$root":/work:ro \
  --volume latticegate-ct-valgrind-cache:/cache \
  --env CARGO_HOME=/cache/cargo \
  "$image" /work/crates/slhdsa/tools/ct-valgrind/run-in-container.sh "$@"
