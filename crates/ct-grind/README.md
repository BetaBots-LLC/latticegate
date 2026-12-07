# latticegate-ct-grind

Valgrind memcheck client requests for constant-time taint testing: mark memory
as secret (`poison`) or public (`unpoison`). Memcheck then reports every
conditional jump and memory address that depends on secret data, on the
machine code that actually ships. Outside Valgrind the requests do nothing.

This is test tooling for the [latticegate](https://latticegate.dev/docs) primitives. It is
one of the two crates in the workspace that contain `unsafe` (a few lines of
inline assembly, the standard Valgrind request sequence for x86-64 and
AArch64; the other is `latticegate-dit`) and it is linked only into test
binaries, through the `valgrind` feature of `latticegate-ct`.

A clean run is evidence about branches and addresses for one target, one
compiler and the inputs exercised. It is not a proof of constant-time
behaviour; see [ADR 0003](https://latticegate.dev/docs/project/decisions/0003-constant-time-strategy).
