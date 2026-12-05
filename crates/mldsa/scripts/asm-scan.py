#!/usr/bin/env python3
"""Binary-level checks of the compiled latticegate-mldsa library.

The constant-time discipline of this crate is written into the source (see
the `DECLASSIFY:` comments and `src/field.rs`), but no compiler promises to
keep it. This script compiles the library alone, for several targets and
optimisation levels, and inspects the machine code for two things the source
rules out on secret data:

1. Integer division. No `div`/`idiv` (x86-64), `udiv`/`sdiv` (AArch64, Arm),
   `div`/`divu`/`rem`/`remu` (RISC-V) instruction and no call to a compiler
   soft-division helper (`__aeabi_uidiv`, `__udivsi3`, ...) may appear in
   the library at opt-level 3, the optimisation level of the release
   profile. At opt-levels 1, s and z LLVM divides the (public) lengths of
   slices by constant chunk sizes in iterator code; those divisions are
   reported with the function that contains them, for review, but do not
   fail the scan.
2. Branches on a sign bit. On targets without a conditional move (RISC-V)
   LLVM lowers a select to a branch; review finding SC-1 found the
   infinity-norm check of the signing loop compiled into a `bgez` on the
   sign of each secret coefficient. The scan fails on any sign-test branch
   (`bgez`/`bltz`/`blez`/`bgtz` on RISC-V, `bmi`/`bpl` on Arm, `js`/`jns` on
   x86-64, `b.mi`/`b.pl` and bit-31/63 `tbz`/`tbnz` on AArch64) anywhere in
   the library at any scanned optimisation level. The only exception is the
   32-bit lowering of a 64-bit variable shift, which tests the (public)
   shift amount minus 32 (`addi r, x, -32` immediately followed by a sign
   branch on `r`); the bit-packing loops shift by public bit counts.

Each check first runs on a positive control compiled with the same flags:
the division control must show divisions on every target, and the sign
control (the norm check as it was before SC-1) must show a sign branch on
RISC-V, or the scan fails, so that a broken pattern cannot pass silently.

This is a targeted scan for two known failure modes, not a proof of
constant-time behaviour: other branches (on equality, unsigned comparisons)
and memory accesses are not classified here. The Valgrind taint harness
(ADR 0003) is the complementary dynamic check.

Usage (from anywhere; needs the targets below installed with rustup):

    python3 crates/mldsa/scripts/asm-scan.py            # full matrix
    python3 crates/mldsa/scripts/asm-scan.py --quick    # opt-level 3 only

Exit status 0 when every gating check passes. Builds go to
`target/mldsa-asm-scan` unless CARGO_TARGET_DIR is set. Thin LTO is switched
off for these builds only, because with LTO rustc emits LLVM bitcode instead
of machine code for a library; codegen-units stays 1.
"""

import argparse
import collections
import os
import re
import shutil
import subprocess
import sys

CRATE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(CRATE_DIR))

# target -> (architecture family, builds without std)
TARGETS = {
    "aarch64-apple-darwin": ("aarch64", False),
    "x86_64-unknown-linux-gnu": ("x86", False),
    "thumbv7em-none-eabihf": ("thumb", True),
    "riscv32imac-unknown-none-elf": ("riscv", True),
    "riscv64gc-unknown-linux-gnu": ("riscv", False),
}
OPT_LEVELS = ["3", "s", "z", "1"]

DIV_MNEMONIC = {
    "aarch64": re.compile(r"^[us]div$"),
    "x86": re.compile(r"^i?div[bwlq]?$"),
    "thumb": re.compile(r"^[us]div(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?(\.w)?$"),
    "riscv": re.compile(r"^(div|divu|divw|divuw|rem|remu|remw|remuw)$"),
}
DIV_CALL = re.compile(r"__aeabi_[ui]div|__aeabi_[ui]ldivmod|__(u)?(div|mod)[sdt]i3")

SIGN_BRANCH = {
    "riscv": re.compile(r"^(bgez|bltz|blez|bgtz)$"),
    "thumb": re.compile(r"^b(mi|pl)(\.w|\.n)?$"),
    "x86": re.compile(r"^j(s|ns)$"),
    "aarch64": re.compile(r"^b\.(mi|pl)$"),
}
AARCH64_SIGN_BIT_TEST = re.compile(r"^tbn?z$")

FUNCTION_LABEL = re.compile(r"^(_?_ZN[\w.$]*|_?control_\w+):")

CONTROL_SOURCE = r"""
#![no_std]
// Positive controls for asm-scan.py. Not part of the library.
const Q: u32 = 8_380_417;
const HALF_Q: u32 = (Q - 1) >> 1;
#[inline(always)]
fn reduce27(x: u64) -> u32 {
    let quotient = (x * 134_348_913) >> 50;
    (x - quotient * Q as u64) as u32
}
#[inline(always)]
fn at_least_bit(value: u32, bound: u32) -> u32 {
    (bound - 1).wrapping_sub(value) >> 31
}
#[inline(never)]
pub fn control_div(a: u32, b: u32) -> u32 { a / b }
#[inline(never)]
pub fn control_rem(a: u64, b: u64) -> u64 { a % b }
#[inline(never)]
pub fn control_sdiv(a: i32, b: i32) -> i32 { a.wrapping_div(b) }
/// The infinity-norm check as it was before review finding SC-1:
/// |x mod+- q| with a sign mask, then a borrow-based comparison.
#[inline(never)]
pub fn control_abs_norm(v: &[u32; 256], bound: u32) -> u32 {
    let mut any = 0;
    for &x in v {
        let c = reduce27(x as u64 + HALF_Q as u64) as i32 - HALF_Q as i32;
        let s = c >> 31;
        any |= at_least_bit((c ^ s).wrapping_sub(s) as u32, bound);
    }
    any
}
/// The check as the library now writes it (Elem::norm_at_least_bit).
#[inline(never)]
pub fn control_new_norm(v: &[u32; 256], bound: u32) -> u32 {
    let mut any = 0;
    for &x in v {
        any |= at_least_bit(x, bound) & (1 ^ at_least_bit(x, Q + 1 - bound));
    }
    any
}
"""


def demangle(symbol):
    """Readable path of a legacy-mangled Rust symbol (hash dropped)."""
    match = re.match(r"_?_ZN(.*)E$", symbol)
    if not match:
        return symbol
    rest, parts = match.group(1), []
    while rest:
        length = re.match(r"\d+", rest)
        if not length:
            break
        n = int(length.group(0))
        start = len(length.group(0))
        parts.append(rest[start : start + n])
        rest = rest[start + n :]
    if parts and re.fullmatch(r"h[0-9a-f]{16}", parts[-1]):
        parts.pop()
    return "::".join(parts).replace("$LT$", "<").replace("$GT$", ">").replace("$u20$", " ")


def functions(listing):
    """Maps each function label of an assembly listing to its instructions,
    as (mnemonic, operands) pairs. Local labels are kept as ("<label>", name)
    entries because they start a new basic block."""
    result = collections.OrderedDict()
    current = None
    for line in listing.splitlines():
        label = FUNCTION_LABEL.match(line)
        if label:
            current = label.group(1)
            result[current] = []
            continue
        if current is None:
            continue
        if not line.startswith("\t"):
            local = re.match(r"^([\w.$]+):", line)
            if local:
                result[current].append(("<label>", local.group(1)))
            continue
        text = line.strip().split("//")[0].split(";")[0].split("@")[0].strip()
        if not text or text.startswith(".") or text.endswith(":"):
            continue
        fields = text.split(None, 1)
        result[current].append((fields[0], fields[1] if len(fields) > 1 else ""))
    return result


def divisions(arch, body):
    hits = []
    for mnemonic, operands in body:
        if DIV_MNEMONIC[arch].match(mnemonic):
            hits.append(f"{mnemonic} {operands}")
        elif DIV_CALL.search(operands):
            hits.append(f"{mnemonic} {operands}")
    return hits


def sign_branches(arch, body):
    hits = []
    for index, (mnemonic, operands) in enumerate(body):
        is_sign_branch = bool(SIGN_BRANCH[arch].match(mnemonic))
        if arch == "aarch64" and AARCH64_SIGN_BIT_TEST.match(mnemonic):
            is_sign_branch = re.search(r",\s*#(31|63)\s*,", operands) is not None
        if arch == "riscv" and mnemonic in ("blt", "bge"):
            # blt rs, zero / bge zero, rs are the long forms of bltz / blez.
            regs = [r.strip() for r in operands.split(",")]
            is_sign_branch = len(regs) == 3 and "zero" in regs[:2]
        if not is_sign_branch:
            continue
        if arch == "riscv" and shift_amount_test(body, index):
            continue
        hits.append(f"{mnemonic} {operands}")
    return hits


RISCV_NO_DESTINATION = re.compile(r"^(c\.)?(s[bhwd]|fs[wd]|b[a-z]*|j|jr|ret|call|tail|fence)$")


def shift_amount_test(body, index):
    """True if the RISC-V sign branch at `index` tests a register that the
    same basic block last wrote with `addi r, x, -32`: the 32-bit lowering of
    a 64-bit shift by a variable amount, which tests the shift amount. The
    shift amounts in this crate are public bit counts."""
    tested = body[index][1].split(",")[0].strip()

    def writes(entry):
        mnemonic, operands = entry
        if mnemonic == "<label>" or RISCV_NO_DESTINATION.match(mnemonic):
            return False
        fields = [f.strip() for f in operands.split(",")]
        return bool(fields) and fields[0] == tested

    def minus_32(entry):
        fields = [f.strip() for f in entry[1].split(",")]
        return entry[0] == "addi" and len(fields) == 3 and fields[2] == "-32"

    for entry in reversed(body[:index]):
        if entry[0] == "<label>":
            break
        if writes(entry):
            return minus_32(entry)
    # Defined in another block (hoisted out of a loop): accept only if every
    # write to the register in the function is such an `addi r, x, -32`.
    definitions = [entry for entry in body if writes(entry)]
    return bool(definitions) and all(minus_32(entry) for entry in definitions)


def run(command, env=None, cwd=None):
    result = subprocess.run(command, env=env, cwd=cwd, capture_output=True, text=True)
    if result.returncode != 0:
        sys.stderr.write(result.stdout + result.stderr)
        raise SystemExit(f"command failed: {' '.join(command)}")
    return result


def objdump_listing(obj):
    """Disassembly from /usr/bin/objdump (or objdump on PATH) when it knows
    the target, else None."""
    tool = "/usr/bin/objdump" if os.path.exists("/usr/bin/objdump") else shutil.which("objdump")
    if tool is None:
        return None
    result = subprocess.run([tool, "-dr", "--no-show-raw-insn", obj], capture_output=True, text=True)
    if result.returncode != 0 or "unknown architecture" in result.stderr.lower():
        return None
    return result.stdout


def objdump_divisions(arch, listing):
    count = 0
    for line in listing.splitlines():
        match = re.match(r"^\s*[0-9a-f]+:\s+(\S+)\s*(.*)$", line)
        if match:
            mnemonic, operands = match.group(1), match.group(2)
            if DIV_MNEMONIC[arch].match(mnemonic) or DIV_CALL.search(operands):
                count += 1
        elif DIV_CALL.search(line):
            count += 1
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--quick", action="store_true", help="opt-level 3 only")
    parser.add_argument("--out", default=None, help="directory for listings")
    args = parser.parse_args()

    target_dir = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "target", "mldsa-asm-scan"))
    out = args.out or os.path.join(target_dir, "asm-scan")
    os.makedirs(out, exist_ok=True)
    opt_levels = ["3"] if args.quick else OPT_LEVELS
    failures = []

    # Positive controls.
    control = os.path.join(out, "control.rs")
    with open(control, "w", encoding="utf-8") as handle:
        handle.write(CONTROL_SOURCE)
    for target, (arch, _) in TARGETS.items():
        for opt in opt_levels:
            stem = os.path.join(out, f"control-{target}-O{opt}")
            run(["rustc", "--edition", "2024", "--crate-type", "lib", "--crate-name", "control",
                 "-C", f"opt-level={opt}", "-C", "panic=abort", "--target", target,
                 f"--emit=asm={stem}.s", control])
            with open(f"{stem}.s", encoding="utf-8") as handle:
                funcs = functions(handle.read())
            div = sum(len(divisions(arch, b)) for n, b in funcs.items() if "control_div" in n or "control_rem" in n or "control_sdiv" in n)
            old = sum(len(sign_branches(arch, b)) for n, b in funcs.items() if "control_abs_norm" in n)
            new = sum(len(sign_branches(arch, b)) for n, b in funcs.items() if "control_new_norm" in n)
            print(f"control {target} O{opt}: divisions {div} (must be > 0); "
                  f"sign branches in the pre-SC-1 norm check {old}"
                  f"{' (must be > 0)' if arch == 'riscv' else ''}; in the current norm check {new} (must be 0)")
            if div == 0:
                failures.append(f"division control not detected: {target} O{opt}")
            if arch == "riscv" and old == 0:
                failures.append(f"sign-branch control not detected: {target} O{opt}")
            if new != 0:
                failures.append(f"current norm check branches on a sign: {target} O{opt}")

    # The library.
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = target_dir
    env["CARGO_PROFILE_RELEASE_LTO"] = "false"
    env["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] = "1"
    for target, (arch, no_std) in TARGETS.items():
        for variant in ("default", "hazmat"):
            features = ["--no-default-features"] if no_std else []
            if variant == "hazmat":
                features += ["--features", "hazmat"]
            for opt in opt_levels:
                env["CARGO_PROFILE_RELEASE_OPT_LEVEL"] = opt
                stem = os.path.join(out, f"mldsa-{target}-{variant}-O{opt}")
                run(["cargo", "rustc", "-q", "-p", "latticegate-mldsa", "--release", "--lib",
                     "--target", target, *features, "--",
                     f"--emit=asm={stem}.s,obj={stem}.o"], env=env, cwd=ROOT)
                with open(f"{stem}.s", encoding="utf-8") as handle:
                    funcs = functions(handle.read())
                instructions = sum(1 for b in funcs.values() for m, _ in b if m != "<label>")
                # Keyed by the mangled name: generic instances share a
                # demangled path and differ only in the hash.
                div_sites = [(demangle(n), divisions(arch, b)) for n, b in funcs.items()]
                div_sites = [(n, h) for n, h in div_sites if h]
                n_div = sum(len(h) for _, h in div_sites)
                sign_sites = [(demangle(n), sign_branches(arch, b)) for n, b in funcs.items()]
                sign_sites = [(n, h) for n, h in sign_sites if h]
                n_sign = sum(len(h) for _, h in sign_sites)
                line = (f"latticegate-mldsa {target} ({variant}) O{opt}: {len(funcs)} functions, "
                        f"{instructions} instructions, {n_div} divisions, {n_sign} sign branches")
                listing = objdump_listing(f"{stem}.o")
                if listing is not None:
                    n_obj = objdump_divisions(arch, listing)
                    line += f"; objdump -dr: {n_obj} divisions"
                    if opt == "3" and n_obj != 0:
                        failures.append(f"objdump finds divisions: {target} {variant} O{opt}")
                print(line)
                for name, hits in sign_sites:
                    print(f"    sign branch in {name}: {hits[:4]}")
                    failures.append(f"sign branch: {target} {variant} O{opt} {name}")
                for name, hits in div_sites:
                    tag = "FAIL" if opt == "3" else "public-length division (review)"
                    print(f"    {tag}: {name}: {hits[:3]}")
                if opt == "3" and n_div != 0:
                    failures.append(f"division: {target} {variant} O{opt}")

    if failures:
        print("\nFAILED:")
        for failure in failures:
            print("  " + failure)
        return 1
    print("\nOK: no division at opt-level 3 and no sign-test branch at any scanned level.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
