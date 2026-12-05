# ct-valgrind (ML-DSA)

Constant-time taint checks of `latticegate-mldsa` under Valgrind memcheck, in
the repository's Valgrind container (`tools/ct-valgrind/Dockerfile`, image
`latticegate-ct-valgrind:1.96`, native architecture of the host).

Secrets are marked undefined (`latticegate_ct_grind::poison`); memcheck then
reports every conditional branch and memory address that depends on them.
The library's deliberate disclosures go through `latticegate-ct`'s declassify
functions, which with the test-only `valgrind` feature mark exactly those
values public again.

| Binary | What runs with secret inputs |
| --- | --- |
| `keygen_sign` | `from_seed` on a secret ξ, then 24 hedged `sign_mu` calls per key with secret rnd (both rejection tests of Algorithm 7 fire), for ML-DSA-44, 65 and 87 |
| `generate` | `generate` with a secret random source (ξ and the rnd of the pairwise consistency test), then `sign` and `sign_prehashed` |
| `import` | `from_expanded_bytes` on a secret valid key (then signing with it) and on two secret invalid keys |
| `leak_control` | positive control: branches on a secret on purpose and must be reported |

```sh
crates/mldsa/tools/ct-valgrind/run.sh
```

The script builds at opt-level 3 (the release profile) and at 1, s and z.
Every level is gating. Until `latticegate-ct`'s scalar declassify was fixed
to read the declassified value back from memory (review finding SC-4), it
returned the value from a register that still carried the taint, and levels
1, s and z reported every `DECLASSIFY:` site.

Results with Rust 1.96 on 2026-12-05: all four levels clean, and the positive
control reported at every level, on linux/arm64 (Docker on Apple Silicon)
and on linux/amd64 (the same container under emulation). CI's
`constant-time` job runs this natively on both architectures
(`scripts/ct-valgrind.sh mldsa`).
