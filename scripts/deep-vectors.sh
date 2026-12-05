#!/usr/bin/env bash
# The longest known-answer runs: the C2SP CCTV accumulated ML-DSA tests with
# 60 million key generations, signatures and verifications per parameter set.
# They use every core and take roughly 6 to 12 core-hours per parameter set,
# which is more than a hosted CI runner allows, so they are run by hand
# before a release and the result is recorded in crates/mldsa/CONFORMANCE.md
# with the date, the commit and the machine.
#
# Usage: scripts/deep-vectors.sh [44|65|87]...        (default: all three)
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
sets=("$@")
[ "${#sets[@]}" -gt 0 ] || sets=(44 65 87)

for set in "${sets[@]}"; do
  case "$set" in
    44 | 65 | 87) ;;
    *)
      echo "usage: scripts/deep-vectors.sh [44|65|87]..." >&2
      exit 2
      ;;
  esac
  echo "== ML-DSA-$set, 60 million iterations ($(date -u +%Y-%m-%dT%H:%M:%SZ), commit $(git rev-parse --short HEAD))"
  cargo test -p latticegate-mldsa --release --locked --test cctv_accumulated -- \
    --ignored --exact "mldsa_${set}_60_million" --nocapture
done
