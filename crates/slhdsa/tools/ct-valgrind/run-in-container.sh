#!/usr/bin/env bash
# Runs inside the Valgrind container (see run.sh). Builds the harness at
# opt-level 3 (the release profile) and at 1, s and z, and runs every check
# binary under memcheck with secrets marked undefined.
#
# Gating: every level must be clean, and the positive control must be
# reported at every level. SLHDSA_VALGRIND_SMALL_SIGNING=1 adds `sign_small`
# (one SLH-DSA-SHAKE-128s signature) and SLHDSA_VALGRIND_LEVELS="3" (for
# example) restricts the levels.
set -uo pipefail

cd /work/crates/slhdsa/tools/ct-valgrind
levels="${SLHDSA_VALGRIND_LEVELS:-3 1 s z}"
# A selection names the levels this script checks, at least one; anything
# else (a typo, a blank) fails instead of checking nothing.
read -ra selected <<<"$levels"
[ "${#selected[@]}" -gt 0 ] || { echo "SLHDSA_VALGRIND_LEVELS selects no level" >&2; exit 2; }
for level in "${selected[@]}"; do
  case "$level" in
    3 | 1 | s | z) ;;
    *) echo "SLHDSA_VALGRIND_LEVELS: $level is not one of the levels 3, 1, s and z" >&2; exit 2 ;;
  esac
done
status=0
for level in "${selected[@]}"; do
  export CARGO_TARGET_DIR="/cache/slhdsa-ct-valgrind-O$level"
  if ! CARGO_PROFILE_RELEASE_OPT_LEVEL="$level" cargo build --release --bins --quiet --locked; then
    echo "FAIL SLH-DSA: build at opt-level $level"
    status=1
    continue
  fi
  bin="$CARGO_TARGET_DIR/release"

  if valgrind --quiet --error-exitcode=99 "$bin/leak_control" >/tmp/control.log 2>&1; then
    echo "FAIL SLH-DSA opt-level $level: the positive control was not reported"
    status=1
  elif grep -q "Conditional jump or move depends on uninitialised value" /tmp/control.log; then
    echo "ok   SLH-DSA opt-level $level: positive control reported"
  else
    echo "FAIL SLH-DSA opt-level $level: positive control failed unexpectedly"
    cat /tmp/control.log
    status=1
  fi

  checks=(keygen_sign generate import)
  # One "s"-set signature: about 5 more minutes for the four levels, so
  # only on request (CI runs it on its schedule).
  [ "${SLHDSA_VALGRIND_SMALL_SIGNING:-0}" = 1 ] && checks+=(sign_small)
  for check in "${checks[@]}"; do
    log="/tmp/$check-O$level.log"
    if valgrind --quiet --error-exitcode=99 --track-origins=yes --num-callers=30 \
        "$bin/$check" >"$log" 2>&1; then
      echo "ok   SLH-DSA opt-level $level: $check"
    else
      reports="$(grep -c 'depends on uninitialised value\|Use of uninitialised value' "$log" || true)"
      echo "FAIL SLH-DSA opt-level $level: $check ($reports reports)"
      cat "$log"
      status=1
    fi
  done
done
exit "$status"
