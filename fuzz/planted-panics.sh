#!/usr/bin/env bash
# Mutation check of the fuzz targets themselves: does each target find a
# panic planted in the parser it covers, within the budget a pull request
# gives it?
#
# Copies the crates and the fuzz crate into a temporary directory (the
# repository is never modified), plants one bug at a time in the copy (an
# unchecked index or slice on attacker input, or a bounds check moved after
# the access: the panics a parser must never have), rebuilds the target
# that covers that parser, and runs it from its seed corpus alone (with its
# dictionary, as CI does). A planted panic is "found" when the target stops
# on a panic in the mutated crate, "MISSED" when the time runs out first.
# The copy's file is restored before the next one. Prints the seconds and
# executions each took, and whether an input of the seed corpus already
# triggered it ("seed") or the fuzzer had to make one ("fuzzing").
#
#   fuzz/planted-panics.sh [--seconds N] [target ...]
#
# Default: 60 seconds (the CI budget per target), the planted panic of every
# target; with targets named, only theirs (CI names the targets whose code a
# pull request changed, which also checks that each planted change still
# applies to the file it plants in).
#
# Exit status: 0 if every planted panic was found, 1 if one was missed, 2 if
# a step could not run (a mutation that no longer applies exactly once, a
# build failure). Needs what fuzz/run.sh needs: cargo-fuzz on the PATH and
# FUZZ_TOOLCHAIN (default `nightly`). Builds in fuzz/target/planted.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
seconds=60
selected=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --seconds) seconds="$2"; shift 2 ;;
    -h | --help) sed -n '2,28p' "$0"; exit 0 ;;
    -*) echo "unknown option $1" >&2; exit 2 ;;
    *) selected+=("$1"); shift ;;
  esac
done
toolchain="${FUZZ_TOOLCHAIN:-nightly}"
triple="$(rustc "+$toolchain" -vV | sed -n 's/^host: //p')"
TARGET_DIR="$ROOT/fuzz/target/planted"
BIN="$TARGET_DIR/$triple/release"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/latticegate-planted.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

copy() {
  local destination="$1"
  mkdir -p "$destination/vectors"
  cp "$ROOT/Cargo.toml" "$ROOT/Cargo.lock" "$destination/"
  rsync -a --exclude target "$ROOT/crates" "$destination/"
  rsync -a --exclude target --exclude corpus --exclude artifacts --exclude logs \
    "$ROOT/fuzz" "$destination/"
  rsync -a "$ROOT/vectors/wycheproof" "$destination/vectors/"
  # The SLH-DSA seeds come from these two ACVP files (seed-corpus.rs).
  mkdir -p "$destination/vectors/acvp"
  rsync -a "$ROOT/vectors/acvp/SLH-DSA-keyGen-FIPS205" "$ROOT/vectors/acvp/SLH-DSA-sigVer-FIPS205" \
    "$destination/vectors/acvp/"
}
copy "$WORK/pristine"
copy "$WORK/tree"

build() {
  local target="$1"
  if ! (cd "$WORK/tree" && cargo "+$toolchain" fuzz build -O --debug-assertions \
    --target-dir "$TARGET_DIR" $target) >"$WORK/build.log" 2>&1; then
    tail -30 "$WORK/build.log" >&2
    echo "build failed" >&2
    exit 2
  fi
}

now() { perl -MTime::HiRes=time -e 'printf "%.1f", time'; }

echo "== test the fixtures, build every target and write the seed corpora (unmodified code)" >&2
# A target whose fixtures no longer read their data would stop on their
# panic, not on the planted one: the fixtures' tests say so first.
if ! (cd "$WORK/tree" && cargo "+$toolchain" test --quiet --release --locked \
  --target-dir "$TARGET_DIR" --manifest-path fuzz/Cargo.toml \
  -p latticegate-fuzz-fixtures) >"$WORK/fixtures.log" 2>&1; then
  cat "$WORK/fixtures.log" >&2
  echo "the tests of fuzz/fixtures fail (above): fix the fixtures before planting panics" >&2
  exit 2
fi
build ""
if ! (cd "$WORK/tree" && cargo "+$toolchain" run --quiet --release --locked \
  --target-dir "$TARGET_DIR" --manifest-path fuzz/Cargo.toml \
  -p latticegate-fuzz-fixtures --bin seed-corpus -- "$WORK/seeds") >"$WORK/seeds.log" 2>&1; then
  cat "$WORK/seeds.log" >&2
  exit 2
fi

missed=0
printf '%-8s %-12s %8s %11s %-8s  %s\n' result target seconds executions found-by "planted panic" >&2
# planted NAME TARGET FILE FROM TO: replaces FROM (which must occur exactly
# once in FILE, relative to the repository root) with TO and runs TARGET.
planted() {
  local name="$1" target="$2" file="$3" from="$4" to="$5"
  if [ "${#selected[@]}" -gt 0 ]; then
    case " ${selected[*]} " in
      *" $target "*) ;;
      *) return 0 ;;
    esac
  fi
  cp "$WORK/pristine/$file" "$WORK/tree/$file"
  if ! FROM="$from" TO="$to" perl -0pi -e \
    'BEGIN { $n = 0 } $n += s/\Q$ENV{FROM}\E/$ENV{TO}/g; END { exit($n == 1 ? 0 : 3) }' \
    "$WORK/tree/$file"; then
    echo "planted panic '$name' does not apply exactly once to $file; update this script" >&2
    exit 2
  fi
  build "$target"
  rm -rf "$WORK/corpus" "$WORK/artifacts"
  mkdir -p "$WORK/corpus" "$WORK/artifacts"
  cp -R "$WORK/seeds/$target/." "$WORK/corpus/"
  local start status=0 elapsed executions by crate dict=()
  [ ! -f "$WORK/tree/fuzz/dicts/$target.dict" ] || dict=(-dict="$WORK/tree/fuzz/dicts/$target.dict")
  start="$(now)"
  "$BIN/$target" "$WORK/corpus" ${dict[@]+"${dict[@]}"} -max_total_time="$seconds" -timeout=20 \
    -rss_limit_mb=3072 -print_final_stats=1 -artifact_prefix="$WORK/artifacts/" \
    >"$WORK/run.log" 2>&1 || status=$?
  elapsed="$(perl -e "printf '%.1f', $(now) - $start")"
  executions="$(sed -nE 's/^#([0-9]+).*/\1/p' "$WORK/run.log" | tail -n 1)"
  # Found while the seed corpus was being read (before libFuzzer's INITED
  # line), or by mutating it.
  if grep -q 'INITED' "$WORK/run.log"; then by=fuzzing; else by=seed; fi
  cp "$WORK/pristine/$file" "$WORK/tree/$file"
  crate="${file%%/src/*}/src/"
  if [ "$status" -ne 0 ] && grep -E 'panicked at' "$WORK/run.log" | grep -qF "$crate"; then
    printf '%-8s %-12s %8s %11s %-8s  %s\n' found "$target" "$elapsed" "${executions:-0}" "$by" "$name"
  elif [ "$status" -ne 0 ]; then
    tail -25 "$WORK/run.log" >&2
    echo "$target stopped, but not on a panic in $crate, where the panic was planted" >&2
    exit 2
  else
    printf '%-8s %-12s %8s %11s %-8s  %s\n' MISSED "$target" "$elapsed" "${executions:-0}" - "$name"
    missed=1
  fi
}

planted "JWS base64url: expect on a token part that is not base64url" jws \
  crates/jose/src/b64.rs \
  'let bytes = Base64UrlUnpadded::decode_vec(text).ok()?;' \
  'let bytes = Base64UrlUnpadded::decode_vec(text).expect("base64url");'
planted "JWK: pub indexed before its length is checked" jwk \
  crates/jose/src/jwk.rs \
  'if Some(public.len()) != alg.public_key_len() {' \
  'if public[alg.public_key_len().unwrap_or(1) - 1] == 0 && Some(public.len()) != alg.public_key_len() {'
planted "exchange JSON reader: \\u escape read past the end" json_parity \
  crates/tower/src/exchange/json.rs \
  'let digits = self.bytes.get(self.at..end)?;' \
  'let digits = &self.bytes[self.at..end];'
planted "Authorization header: first byte of an empty token" bearer \
  crates/tower/src/bearer.rs \
  "if token.starts_with('\\t') {" \
  "if token.as_bytes()[0] == b'\\t' {"
planted "token endpoint form: percent escape read past the end" exchange \
  crates/tower/src/exchange/http_endpoint.rs \
  'let hex = bytes.get(at + 1..at + 3).ok_or_else(bad)?;' \
  'let hex = &bytes[at + 1..at + 3];'
planted "DER: element length not checked against the input" pkix \
  crates/latticegate/src/pkix/der.rs \
  'if rest.len() < length {' \
  'if false && rest.len() < length {'
planted "policy algorithm names: edit distance indexes before the first column" policy \
  crates/policy/src/registry.rs \
  'if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {' \
  'if i > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {'
planted "ML-DSA verifying key: a longer key is decoded" mldsa \
  crates/mldsa/src/api.rs \
  'if bytes.len() != VERIFYING_KEY_LEN {' \
  'if bytes.len() < VERIFYING_KEY_LEN {'
planted "SLH-DSA verification: a longer signature is not refused before it is split" slhdsa \
  crates/slhdsa/src/scheme.rs \
  'if signature.len() != P::SIG_LEN {' \
  'if signature.len() < P::SIG_LEN {'
# Two lines, because the length test alone also opens `encodes_as`, which
# only compares and cannot panic.
planted "ML-KEM encapsulation key: a longer key is decoded" mlkem \
  crates/mlkem/src/kem.rs \
  'if ek.len() != Self::LEN {
            return Err(Error::InvalidLength);' \
  'if ek.len() < Self::LEN {
            return Err(Error::InvalidLength);'

if [ "$missed" -ne 0 ]; then
  echo "At least one planted panic was missed: its target would not have noticed that bug in $seconds s." >&2
  exit 1
fi
echo "Every planted panic was found within $seconds s." >&2
