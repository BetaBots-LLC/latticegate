#!/usr/bin/env bash
# Runs inside the Valgrind container (see run.sh). Builds the harness at
# opt-level 3 (the release profile) and at 1, s and z, and runs every check
# binary under memcheck with secrets marked undefined.
#
# Gating: opt-level 3 must be clean, and the positive control must be
# reported at every level. At 1, s and z the results are printed but do not
# fail the run: latticegate-ct's Valgrind declassify returns the value from a
# register that still carries the taint at those levels (review finding
# SC-4, to be fixed in latticegate-ct), so every DECLASSIFY site is reported
# there whether or not anything else is wrong.
set -uo pipefail

cd /work/crates/mldsa/tools/ct-valgrind
status=0
for level in 3 1 s z; do
  export CARGO_TARGET_DIR="/cache/mldsa-ct-valgrind-O$level"
  if ! CARGO_PROFILE_RELEASE_OPT_LEVEL="$level" cargo build --release --bins --quiet --locked; then
    echo "FAIL: build at opt-level $level"
    status=1
    continue
  fi
  bin="$CARGO_TARGET_DIR/release"

  if valgrind --quiet --error-exitcode=99 "$bin/leak_control" >/tmp/control.log 2>&1; then
    echo "FAIL opt-level $level: the positive control was not reported"
    status=1
  elif grep -q "Conditional jump or move depends on uninitialised value" /tmp/control.log; then
    echo "ok   opt-level $level: positive control reported"
  else
    echo "FAIL opt-level $level: positive control failed unexpectedly"
    cat /tmp/control.log
    status=1
  fi

  for check in keygen_sign generate import; do
    log="/tmp/$check-O$level.log"
    if valgrind --quiet --error-exitcode=99 --track-origins=yes --num-callers=30 \
        "$bin/$check" >"$log" 2>&1; then
      echo "ok   opt-level $level: $check"
    else
      reports="$(grep -c 'depends on uninitialised value\|Use of uninitialised value' "$log" || true)"
      if [ "$level" = "3" ]; then
        echo "FAIL opt-level $level: $check ($reports reports)"
        cat "$log"
        status=1
      else
        echo "info opt-level $level: $check: $reports reports (expected until SC-4 is fixed in latticegate-ct); first sites:"
        grep -A1 'depends on uninitialised value' "$log" | grep ' at ' | sed 's/^==[0-9]*==//' | sort | uniq -c | head -8
      fi
    fi
  done
done
exit "$status"
