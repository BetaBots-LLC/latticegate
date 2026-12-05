#!/usr/bin/env bash
# Runs inside the Valgrind container (see scripts/ct-valgrind.sh). Builds
# crates/mlkem/tests/ct_valgrind.rs and ct_declassify_upstream.rs at every
# optimisation level a user might build with and runs them under memcheck
# with the secrets marked undefined. Every level is gating.
#
# LATTICEGATE_REQUIRE_VALGRIND makes the test fail if it is not really
# running under Valgrind, so that a broken setup cannot pass vacuously; the
# deliberate-leak control is scripts/ct-valgrind.sh controls.
set -uo pipefail

cd /work
export LATTICEGATE_REQUIRE_VALGRIND=1
status=0
for level in 3 2 1 s z; do
  export CARGO_TARGET_DIR="/cache/mlkem-ct-valgrind-O$level"
  # ct_valgrind: the ML-KEM operations. ct_declassify_upstream: regression
  # test for latticegate-ct's value declassification, which once left the
  # taint in a register below opt-level 3 (review findings SC-3 and SC-4).
  for test in ct_valgrind ct_declassify_upstream; do
    test_binary="$(
      CARGO_PROFILE_RELEASE_OPT_LEVEL="$level" cargo test -p latticegate-mlkem --release --locked \
        --features valgrind,hazmat --test "$test" --no-run --message-format=json 2>/tmp/build.log \
        | grep -o "\"executable\":\"[^\"]*$test[^\"]*\"" | cut -d'"' -f4 | head -1
    )"
    if [ -z "$test_binary" ] || [ ! -x "$test_binary" ]; then
      echo "FAIL ML-KEM opt-level $level: $test was not built"
      tail -20 /tmp/build.log
      status=1
      continue
    fi
    log="/tmp/mlkem-$test-O$level.log"
    if valgrind --quiet --error-exitcode=99 --track-origins=yes --num-callers=30 \
        "$test_binary" --test-threads=1 >"$log" 2>&1; then
      echo "ok   ML-KEM opt-level $level: $test: $(grep -E '^test result' "$log" | sed 's/^test result: ok. //; s/;.*//')"
    else
      reports="$(grep -c 'depends on uninitialised value\|Use of uninitialised value' "$log" || true)"
      echo "FAIL ML-KEM opt-level $level: $test: $reports reports"
      cat "$log"
      status=1
    fi
  done
done
exit "$status"
