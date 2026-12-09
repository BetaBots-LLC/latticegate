#!/usr/bin/env bash
# Fails if the machine code of a primitive crate contains an integer division
# instruction (KyberSlash class; ADR 0003, docs/research/04 section "No secret
# division").
#
# Scope: the host architecture (x86-64 or AArch64), opt-level 3 as in the
# release profile, with thin LTO switched off for these builds only (with LTO,
# rustc emits LLVM bitcode instead of machine code for a library). The
# cross-target matrix (Arm, RISC-V, WebAssembly) and the sign-branch scan
# live in crates/mldsa/scripts/asm-scan.py, crates/slhdsa/scripts/asm-scan.py
# and crates/mlkem/CONFORMANCE.md.
#
# A positive control (a function that divides by a run-time value) is
# compiled with the same flags first; if the pattern does not find its
# division, the scan fails instead of passing vacuously.
#
# Usage: scripts/check-no-division.sh            (from anywhere)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target/no-division}"
export CARGO_PROFILE_RELEASE_LTO=off

CRATES=(latticegate-keccak latticegate-ct latticegate-mlkem latticegate-mldsa latticegate-slhdsa)

case "$(uname -m)" in
  x86_64 | amd64) PATTERN='[[:space:]](div|idiv)[bwlq]?[[:space:]]' ;;
  arm64 | aarch64) PATTERN='[[:space:]](udiv|sdiv)[[:space:]]' ;;
  *)
    echo "check-no-division: unsupported host architecture $(uname -m)" >&2
    exit 2
    ;;
esac

if command -v llvm-objdump >/dev/null 2>&1; then
  OBJDUMP=llvm-objdump
elif command -v objdump >/dev/null 2>&1; then
  OBJDUMP=objdump
else
  echo "check-no-division: no objdump found" >&2
  exit 2
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# 1. Positive control.
cat >"$WORK/control.rs" <<'EOF'
#![crate_type = "lib"]
#[no_mangle]
pub fn control_div(a: u32, b: u32) -> u32 { a.wrapping_div(b) }
EOF
rustc -C opt-level=3 --emit=obj -o "$WORK/control.o" "$WORK/control.rs"
# Disassemble to a file first: `grep -q` exits on the first match, and under
# `pipefail` the resulting SIGPIPE in objdump would fail the pipeline.
"$OBJDUMP" -d "$WORK/control.o" >"$WORK/control.s"
if ! grep -Eq "$PATTERN" "$WORK/control.s"; then
  echo "check-no-division: the control's division was not detected; the pattern is broken" >&2
  exit 2
fi

# 2. The primitive crates.
failed=0
for crate in "${CRATES[@]}"; do
  stem="${crate//-/_}"
  # An explicit output path: where cargo keeps intermediate objects differs
  # between cargo versions. One object per crate needs codegen-units = 1,
  # which the workspace release profile sets.
  obj="$WORK/$stem.o"
  cargo rustc --quiet --locked -p "$crate" --release --lib -- --emit=obj="$obj"
  if [ ! -s "$obj" ]; then
    echo "check-no-division: no object file was produced for $crate" >&2
    exit 2
  fi
  "$OBJDUMP" -d "$obj" >"$WORK/$stem.s"
  lines="$(wc -l <"$WORK/$stem.s" | tr -d ' ')"
  hits="$(grep -Ec "$PATTERN" "$WORK/$stem.s" || true)"
  if [ "$hits" -ne 0 ]; then
    echo "FAIL $crate: $hits division instruction(s)"
    grep -E "$PATTERN" "$WORK/$stem.s" | head -20
    failed=1
  else
    echo "ok   $crate: no division instructions ($(uname -m), $lines lines)"
  fi
done

exit "$failed"
