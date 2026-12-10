#!/usr/bin/env bash
# Mutation check of the harness itself: can the Rust differential suites
# actually fail when latticegate is wrong?
#
# Copies the primitive crates and this package into a temporary directory
# (the repository is never modified), applies one known one-line bug at a
# time to the copy of latticegate-mlkem or latticegate-mldsa, rebuilds, and
# runs the suite that should catch it. A mutant is "caught" when the suite
# exits with status 1 (a disagreement); "SURVIVED" when it exits with 0.
#
#   interop/mutants.sh          # every mutant, a few minutes once built
#
# Exit status: 0 if every mutant was caught, 1 if any survived, 2 if a step
# could not run (a mutation that no longer applies exactly once, a build
# failure). The Go and Node.js exchanges are not part of this check.
#
# Environment: CARGO_TARGET_DIR (default target/interop); the mutants build
# in its subdirectory mutants/.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target/interop}/mutants"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/latticegate-mutants.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

copy() {
  local destination="$1"
  mkdir -p "$destination/crates" "$destination/vectors"
  cp "$ROOT/Cargo.toml" "$destination/"
  # slhdsa: the harness depends on it (src/slhdsa.rs); no SLH-DSA mutant
  # is applied yet. latticegate and jose (with dit, which they name): the
  # `backend` and token steps of the harness depend on them.
  for crate in ct keccak rng dit mlkem mldsa slhdsa latticegate jose; do
    rsync -a --exclude target "$ROOT/crates/$crate" "$destination/crates/"
  done
  rsync -a --exclude target "$ROOT/interop" "$destination/"
  rsync -a "$ROOT/vectors/wycheproof" "$destination/vectors/"
}
copy "$WORK/pristine"
copy "$WORK/tree"
BIN="$CARGO_TARGET_DIR/release/latticegate-interop"

build() {
  if ! cargo build --release --locked --manifest-path "$WORK/tree/interop/Cargo.toml" >"$WORK/build.log" 2>&1; then
    tail -30 "$WORK/build.log" >&2
    echo "build failed" >&2
    exit 2
  fi
}

survived=0
# mutant NAME FILE SUITE FROM TO: replaces FROM (which must occur exactly
# once in FILE, relative to the repository root) with TO and runs SUITE.
mutant() {
  local name="$1" file="$2" suite="$3" from="$4" to="$5"
  cp "$WORK/pristine/$file" "$WORK/tree/$file"
  if ! FROM="$from" TO="$to" perl -0pi -e \
    'BEGIN { $n = 0 } $n += s/\Q$ENV{FROM}\E/$ENV{TO}/g; END { exit($n == 1 ? 0 : 3) }' \
    "$WORK/tree/$file"; then
    echo "mutation '$name' does not apply exactly once to $file; update this script" >&2
    exit 2
  fi
  build
  local rc=0
  "$BIN" rust --only "$suite" >"$WORK/run.log" 2>&1 || rc=$?
  cp "$WORK/pristine/$file" "$WORK/tree/$file"
  case "$rc" in
    1) printf 'caught    %-62s %s: %s\n' "$name" "$suite" \
         "$(grep -m1 -E '^DISAGREEMENTS' "$WORK/run.log" || true)" ;;
    0) printf 'SURVIVED  %-62s %s\n' "$name" "$suite"; survived=1 ;;
    *) tail -20 "$WORK/run.log" >&2; echo "suite $suite could not run (status $rc)" >&2; exit 2 ;;
  esac
}

echo "== baseline (no mutation): every suite used below must agree" >&2
build
for suite in mlkem512 mlkem768 mlkem1024 mldsa44 mldsa65 wycheproof; do
  if ! "$BIN" rust --only "$suite" >"$WORK/run.log" 2>&1; then
    tail -20 "$WORK/run.log" >&2
    echo "baseline suite $suite does not agree on the unmodified code" >&2
    exit 2
  fi
done

echo "== mutants" >&2
mutant "ML-KEM decaps compares c and c' except the last 32 bytes" \
  crates/mlkem/src/kem.rs mlkem512 \
  'conditional_assign_if_equal(c, c_prime, shared_key, &*k_prime);' \
  'conditional_assign_if_equal(&c[..c.len() - 32], &c_prime[..c.len() - 32], shared_key, &*k_prime);'
mutant "ML-KEM s-hat import accepts a coefficient equal to q" \
  crates/mlkem/src/encode.rs mlkem768 \
  'all_reduced = all_reduced & lt_u32(value, Q);' \
  'all_reduced = all_reduced & lt_u32(value, Q + 1);'
mutant "ML-KEM s-hat import accepts a coefficient at or above q" \
  crates/mlkem/src/encode.rs mlkem768 \
  'all_reduced = all_reduced & lt_u32(value, Q);' \
  'all_reduced = all_reduced & lt_u32(value, 4096);'
mutant "ML-KEM import without the relation check of e" \
  crates/mlkem/src/kem.rs mlkem512 \
  'if !declassify_choice(all_reduced & s_within & e_within) {' \
  'if !declassify_choice(all_reduced & s_within) {'
mutant "ML-KEM relation check range widened by one" \
  crates/mlkem/src/kpke.rs mlkem512 \
  'let eta = u32::try_from(ETA).expect' \
  'let eta = u32::try_from(ETA + 1).expect'
mutant "ML-KEM relation check range one larger at the top" \
  crates/mlkem/src/kpke.rs mlkem1024 \
  'le_u32((c + shift).value(), 2 * eta)' \
  'le_u32((c + shift).value(), 2 * eta + 1)'
mutant "ML-KEM relation check with eta1 = 3 for every parameter set" \
  crates/mlkem/src/kem.rs mlkem768 \
  'key_relation::<K, ETA1>(&self.s_hat, &self.ek)' \
  'key_relation::<K, 3>(&self.s_hat, &self.ek)'
mutant "ML-DSA HintBitUnpack accepts repeated indices (line 9)" \
  crates/mldsa/src/encode.rs mldsa44 \
  'y[index - 1] >= y[index]' \
  'y[index - 1] > y[index]'
mutant "ML-DSA HintBitUnpack ignores non-zero padding (lines 16-19)" \
  crates/mldsa/src/encode.rs mldsa44 \
  'if y[index..omega].iter().any(|&b| b != 0) {' \
  'if y[index..omega].iter().any(|&b| b != 0) && index > omega {'
mutant "ML-DSA SHA2-224 pre-hash OID with a wrong last arc" \
  crates/mldsa/src/prehash.rs mldsa44 \
  'Self::Sha2_224 => 0x04,' \
  'Self::Sha2_224 => 0x14,'
mutant "ML-DSA context length truncated to one byte" \
  crates/mldsa/src/hash.rs mldsa65 \
  'u8::try_from(context.len()).map_err(|_| Error::ContextTooLong)' \
  'Ok(context.len().to_le_bytes()[0])'
mutant "ML-DSA signing r0 bound off by one" \
  crates/mldsa/src/scheme.rs mldsa44 \
  'low_bits_norm_at_least::<P, K>(&s.w, P::GAMMA2 - P::BETA)' \
  'low_bits_norm_at_least::<P, K>(&s.w, P::GAMMA2 - P::BETA + 1)'
mutant "ML-DSA verification without the z-norm check" \
  crates/mldsa/src/scheme.rs wycheproof \
  'let z_valid = !norm_at_least(&s.z, P::GAMMA1 - P::BETA);' \
  'let z_valid = !(norm_at_least(&s.z, P::GAMMA1 - P::BETA) & Choice::FALSE);'

if [ "$survived" -ne 0 ]; then
  echo "At least one mutant survived: the harness would not have noticed that bug." >&2
  exit 1
fi
echo "Every mutant was caught." >&2
