#!/usr/bin/env bash
# Runs inside the Valgrind container (see run.sh). Builds the harness at
# opt-level 3 (the release profile) and at 1, s and z, and runs every check
# binary under memcheck with secrets marked undefined.
#
# Gating: every level must be clean, and the positive control must be
# reported at every level. (Until latticegate-ct's Valgrind declassify was
# fixed to read the value back from memory, review finding SC-4, levels 1, s
# and z reported every DECLASSIFY site and were informational only.)
set -uo pipefail

cd /work/crates/mldsa/tools/ct-valgrind
status=0
for level in 3 1 s z; do
  export CARGO_TARGET_DIR="/cache/mldsa-ct-valgrind-O$level"
  if ! CARGO_PROFILE_RELEASE_OPT_LEVEL="$level" cargo build --release --bins --quiet --locked; then
    echo "FAIL ML-DSA: build at opt-level $level"
    status=1
    continue
  fi
  bin="$CARGO_TARGET_DIR/release"

  if valgrind --quiet --error-exitcode=99 "$bin/leak_control" >/tmp/control.log 2>&1; then
    echo "FAIL ML-DSA opt-level $level: the positive control was not reported"
    status=1
  elif grep -q "Conditional jump or move depends on uninitialised value" /tmp/control.log; then
    echo "ok   ML-DSA opt-level $level: positive control reported"
  else
    echo "FAIL ML-DSA opt-level $level: positive control failed unexpectedly"
    cat /tmp/control.log
    status=1
  fi

  for check in keygen_sign generate import; do
    log="/tmp/$check-O$level.log"
    if valgrind --quiet --error-exitcode=99 --track-origins=yes --num-callers=30 \
        "$bin/$check" >"$log" 2>&1; then
      echo "ok   ML-DSA opt-level $level: $check"
    else
      reports="$(grep -c 'depends on uninitialised value\|Use of uninitialised value' "$log" || true)"
      echo "FAIL ML-DSA opt-level $level: $check ($reports reports)"
      cat "$log"
      status=1
    fi
  done
done
exit "$status"
