#!/usr/bin/env bash
# Constant-time taint checks on compiled binaries, under Valgrind in a Linux
# container (native architecture of the host: arm64 on Apple Silicon, amd64
# on x86-64 machines; CI runs both).
#
# Secrets are marked undefined; Valgrind then reports every conditional jump
# and every memory address that depends on them. See tools/ct-valgrind/ and
# docs/decisions/0003-constant-time-strategy.md for what this does and does
# not establish.
#
# Usage: scripts/ct-valgrind.sh [controls|mlkem|mldsa|slhdsa|all]   (default: all)
#
#   controls  the harness self-tests: a deliberate secret-dependent branch
#             must be reported, clean code and declassified values must not
#   mlkem     latticegate-mlkem: key generation, encapsulation, decapsulation
#             (accepting and rejecting), import and export, all parameter
#             sets, at opt-levels 3, 2, 1, s and z
#   mldsa     latticegate-mldsa: key generation, signing and import, at
#             opt-levels 3, 1, s and z
#   slhdsa    latticegate-slhdsa: key generation, signing and import, at
#             opt-levels 3, 1, s and z
#
# SLHDSA_VALGRIND_LEVELS="z" (for example; a list such as "3 1" works too)
# restricts the SLH-DSA run to those optimisation levels, each still with its
# positive control; unset, every level runs. CI runs one level per job.
set -euo pipefail

root="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
image="latticegate-ct-valgrind:1.96"
what="${1:-all}"

docker build --quiet --tag "$image" "$root/tools/ct-valgrind" >/dev/null

in_container() {
  docker run --rm \
    --volume "$root":/work:ro \
    --volume latticegate-ct-valgrind-cache:/cache \
    --env CARGO_HOME=/cache/cargo \
    --env SLHDSA_VALGRIND_LEVELS \
    "$image" "$@"
}

case "$what" in
  controls) in_container /work/tools/ct-valgrind/run-in-container.sh ;;
  mlkem) in_container /work/tools/ct-valgrind/run-mlkem-in-container.sh ;;
  mldsa) in_container /work/crates/mldsa/tools/ct-valgrind/run-in-container.sh ;;
  slhdsa) in_container /work/crates/slhdsa/tools/ct-valgrind/run-in-container.sh ;;
  all)
    in_container /work/tools/ct-valgrind/run-in-container.sh
    in_container /work/tools/ct-valgrind/run-mlkem-in-container.sh
    in_container /work/crates/mldsa/tools/ct-valgrind/run-in-container.sh
    in_container /work/crates/slhdsa/tools/ct-valgrind/run-in-container.sh
    ;;
  *)
    echo "usage: scripts/ct-valgrind.sh [controls|mlkem|mldsa|slhdsa|all]" >&2
    exit 2
    ;;
esac
