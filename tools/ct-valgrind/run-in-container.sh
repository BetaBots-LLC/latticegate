#!/usr/bin/env bash
# Runs inside the Valgrind container. Builds the harness in release mode and
# runs every check. Exit status is zero only if the controls behave and no
# secret-dependent branch or memory access is reported.
set -euo pipefail

cd /work/tools/ct-valgrind/harness
export CARGO_TARGET_DIR=/cache/target
cargo build --release --bins --quiet --locked

valgrind_run() {
  valgrind --quiet --error-exitcode=99 --track-origins=yes "$@"
}

status=0

echo "== negative control: selftest_leak must be reported"
if valgrind_run "$CARGO_TARGET_DIR/release/selftest_leak" >/tmp/leak.log 2>&1; then
  echo "FAIL: Valgrind did not report the deliberate secret-dependent branch"
  status=1
else
  grep -q "Conditional jump or move depends on uninitialised value" /tmp/leak.log \
    && echo "ok: deliberate leak detected" \
    || { echo "FAIL: unexpected failure"; cat /tmp/leak.log; status=1; }
fi

for check in "$CARGO_TARGET_DIR"/release/*; do
  name="$(basename "$check")"
  case "$name" in
    selftest_leak|*.d|build|deps|examples|incremental) continue ;;
  esac
  [ -x "$check" ] && [ -f "$check" ] || continue
  echo "== $name"
  if valgrind_run "$check" "$@"; then
    echo "ok: $name"
  else
    echo "FAIL: $name"
    status=1
  fi
done

exit "$status"
