# ct-valgrind (SLH-DSA)

Constant-time taint checks of `latticegate-slhdsa` under Valgrind memcheck,
in the repository's Valgrind container (`tools/ct-valgrind/Dockerfile`, image
`latticegate-ct-valgrind:1.96`, native architecture of the host).

Secrets are marked undefined (`latticegate_ct_grind::poison`); memcheck then
reports every conditional branch and memory address that depends on them.
The library's deliberate disclosures (PK.seed, PK.root, the randomizer R,
the FORS public key, the XMSS roots, the signature, the outcome of a key
check) go through `latticegate-ct`'s declassify functions, which with the
test-only `valgrind` feature mark exactly those values public again.

| Binary | What runs with secret inputs |
| --- | --- |
| `keygen_sign` | `from_seed` on a secret seed (SK.seed, SK.prf and PK.seed all marked secret), then hedged `sign` with a secret addrnd, `sign_deterministic` and `sign_internal` with a secret addrnd, for SLH-DSA-SHAKE-128f, 192f and 256f; key derivation only for SLH-DSA-SHAKE-128s, 192s and 256s |
| `generate` | `generate` with a secret random source, then `sign` and `sign_prehashed`, `to_seed` and `to_expanded_bytes`, for the three "f" sets |
| `import` | `from_expanded_bytes` on a secret valid key (then signing with it) and on two secret invalid keys (PK.root and SK.seed changed), for the three "f" sets; a valid and an invalid key (PK.root changed), without signing, for the three "s" sets |
| `sign_small` | on request only: `from_seed` and one hedged `sign` with SLH-DSA-SHAKE-128s, secret seed and addrnd |
| `leak_control` | positive control: branches on a secret on purpose and must be reported |

```sh
crates/slhdsa/tools/ct-valgrind/run.sh      # or: scripts/ct-valgrind.sh slhdsa
SLHDSA_VALGRIND_SMALL_SIGNING=1 SLHDSA_VALGRIND_LEVELS=3 crates/slhdsa/tools/ct-valgrind/run.sh
```

The script builds at opt-level 3 (the release profile) and at 1, s and z
(`SLHDSA_VALGRIND_LEVELS` narrows that, with either command above; CI runs
one level per job); every level is gating. Each
parameter set is a monomorphisation of its own, so the "f" runs do not
cover the "s" sets' signing code. By default the "s" sets get key
derivation and import only; `SLHDSA_VALGRIND_SMALL_SIGNING=1` adds
`sign_small`, one SLH-DSA-SHAKE-128s signature, which made the four levels
take 25 minutes instead of 20 on a loaded development machine. CI runs it
at all four levels on its weekly schedule and when started by hand.
-192s and -256s signing is not run under Valgrind. The results are recorded in `../../CONFORMANCE.md`.
