#!/usr/bin/env bash
# Runs the tests of fuzz/fixtures, builds the fuzz targets (cargo-fuzz,
# libFuzzer, AddressSanitizer, debug assertions on), writes their seed
# corpora, and runs each target for a fixed time, several at once. CI runs
# it on pull requests for the targets whose code changed (60 s each) and on
# main for every target (longer); docs/fuzzing.md has the details and the
# recorded runs.
#
#   fuzz/run.sh [--seconds N] [--jobs J] [target ...]
#
# Defaults: 60 seconds per target, 4 targets at a time, every target in
# fuzz/fuzz_targets/. A run that finds nothing says only that nothing was
# found in that time.
#
# Needs cargo-fuzz on the PATH and a nightly toolchain: FUZZ_TOOLCHAIN
# (default `nightly`; CI pins a dated one). FUZZ_FEATURES=aws-lc builds the
# targets with the AWS-LC backend of `latticegate` (decision record 0016).
#
# Uses fuzz/dicts/<target>.dict, where there is one, as libFuzzer's
# dictionary. Writes: fuzz/corpus/<target>/ (seeds, and what the fuzzer adds),
# fuzz/artifacts/<target>/ (crashing, leaking, slow or memory-hungry inputs),
# fuzz/logs/<target>.log. Prints one line per target: seconds, executions,
# libFuzzer's coverage counters (cov: edges, ft: features), corpus size and
# the result.
#
# Exit status: 0 if no target found anything, 1 if one did, 2 if a step
# could not run (a test of the fixtures failing among them).

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

seconds=60
jobs=4
targets=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --seconds) seconds="$2"; shift 2 ;;
    --jobs) jobs="$2"; shift 2 ;;
    -h | --help) sed -n '2,27p' "$0"; exit 0 ;;
    -*) echo "unknown option $1" >&2; exit 2 ;;
    *) targets+=("$1"); shift ;;
  esac
done

all=()
for file in fuzz/fuzz_targets/*.rs; do
  all+=("$(basename "$file" .rs)")
done
[ "${#targets[@]}" -gt 0 ] || targets=("${all[@]}")
for target in "${targets[@]}"; do
  case " ${all[*]} " in
    *" $target "*) ;;
    *) echo "no fuzz target named $target (known: ${all[*]})" >&2; exit 2 ;;
  esac
done

toolchain="${FUZZ_TOOLCHAIN:-nightly}"
triple="$(rustc "+$toolchain" -vV | sed -n 's/^host: //p')"
[ -n "$triple" ] || { echo "toolchain $toolchain is not installed" >&2; exit 2; }

echo "== build ($(rustc "+$toolchain" -V), $(cargo-fuzz --version 2>/dev/null || echo 'cargo-fuzz ?'))" >&2
# cargo-fuzz has no --locked: check that fuzz/Cargo.lock is current first.
if ! cargo "+$toolchain" metadata --locked --format-version 1 --manifest-path fuzz/Cargo.toml >/dev/null; then
  echo "fuzz/Cargo.lock is not up to date: run cargo update --manifest-path fuzz/Cargo.toml --workspace" >&2
  exit 2
fi
# The fixtures' own tests before the long build: a target whose fixtures no
# longer read their data (the exchange cases above all) does not fail, it
# fuzzes less; these tests fail instead, and say why. Release mode, so that
# the seed-corpus run below reuses the build.
echo "== fixtures" >&2
if ! cargo "+$toolchain" test --quiet --release --locked --manifest-path fuzz/Cargo.toml \
  -p latticegate-fuzz-fixtures >&2; then
  echo "the tests of fuzz/fixtures fail (above): the targets would fuzz without the fixtures they need" >&2
  exit 2
fi
features=()
[ -z "${FUZZ_FEATURES:-}" ] || features=(--features "$FUZZ_FEATURES")
if ! cargo "+$toolchain" fuzz build -O --debug-assertions ${features[@]+"${features[@]}"} >&2; then
  echo "the fuzz targets do not build" >&2
  exit 2
fi
echo "== seed corpora" >&2
if ! cargo "+$toolchain" run --quiet --release --locked --manifest-path fuzz/Cargo.toml \
  -p latticegate-fuzz-fixtures --bin seed-corpus -- fuzz/corpus >&2; then
  echo "the seed corpora could not be written" >&2
  exit 2
fi

mkdir -p fuzz/logs
export FUZZ_BIN="fuzz/target/$triple/release" FUZZ_SECONDS="$seconds"

run_one() {
  local target="$1" start status dict=()
  mkdir -p "fuzz/artifacts/$target" "fuzz/corpus/$target"
  [ ! -f "fuzz/dicts/$target.dict" ] || dict=(-dict="fuzz/dicts/$target.dict")
  start="$(date +%s)"
  status=0
  # -timeout: an input that takes 20 s is a finding (the slowest input of
  # any target takes milliseconds). -rss_limit_mb: room for four targets at
  # once on a 16 GB runner.
  "$FUZZ_BIN/$target" "fuzz/corpus/$target" ${dict[@]+"${dict[@]}"} \
    -max_total_time="$FUZZ_SECONDS" -timeout=20 -rss_limit_mb=3072 \
    -print_final_stats=1 -artifact_prefix="fuzz/artifacts/$target/" \
    >"fuzz/logs/$target.log" 2>&1 || status=$?
  echo "$status $(($(date +%s) - start))" >"fuzz/logs/$target.status"
}
export -f run_one

echo "== ${#targets[@]} targets, $seconds s each, $jobs at a time" >&2
printf '%s\n' "${targets[@]}" | xargs -P "$jobs" -I{} bash -c 'run_one "$1"' _ {}

found=0
printf '%-12s %7s %12s %7s %7s %9s  %s\n' target seconds executions cov ft corpus result
for target in "${targets[@]}"; do
  log="fuzz/logs/$target.log"
  read -r status elapsed <"fuzz/logs/$target.status"
  executions="$(sed -n 's/^stat::number_of_executed_units: //p' "$log" | tail -n 1)"
  last="$(grep -E '^#[0-9]+' "$log" | tail -n 1 || true)"
  [ -n "$executions" ] || executions="$(printf '%s' "$last" | sed -E 's/^#([0-9]+).*/\1/')"
  cov="$(printf '%s' "$last" | sed -nE 's/.* cov: ([0-9]+).*/\1/p')"
  ft="$(printf '%s' "$last" | sed -nE 's/.* ft: ([0-9]+).*/\1/p')"
  corpus="$(printf '%s' "$last" | sed -nE 's/.* corp: ([0-9]+).*/\1/p')"
  if [ "$status" -eq 0 ]; then
    result="nothing found"
  else
    found=1
    result="FOUND (exit $status): $(grep -m1 -E 'panicked at|ERROR: libFuzzer|ERROR: AddressSanitizer' "$log" || true)"
  fi
  printf '%-12s %7s %12s %7s %7s %9s  %s\n' "$target" "$elapsed" "${executions:-?}" \
    "${cov:-?}" "${ft:-?}" "${corpus:-?}" "$result"
done
if [ "$found" -ne 0 ]; then
  echo "A target found an input it fails on: see fuzz/logs/ and fuzz/artifacts/." >&2
  echo "Reproduce with: cargo +$toolchain fuzz run <target> fuzz/artifacts/<target>/<file>" >&2
fi
exit "$found"
