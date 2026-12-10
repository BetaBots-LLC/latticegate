---
title: "ADR 0018: The strength of a pre-hash is checked by default, signing and verifying"
status: proposed
date: 2026-12-09
---

# ADR 0018: Pre-hash strength is checked by default

## Context

HashML-DSA (FIPS 204, Algorithms 4 and 5) and HashSLH-DSA (FIPS 205,
Algorithms 23 and 25) sign a digest that the caller computed, with one of
twelve hash functions or XOFs. Both standards state how strong that
function has to be.

FIPS 204, Section 5.4: "In order to maintain the same level of security
strength when the content is hashed at the application level or using
HashML-DSA, the digest that is signed needs to be generated using an
approved hash function or XOF (e.g., from FIPS 180 [8] or FIPS 202 [7])
that provides at least λ bits of classical security strength against both
collision and second preimage attacks [7, Table 4]." λ is 128, 192 and 256
for ML-DSA-44, ML-DSA-65 and ML-DSA-87 (Table 1).

FIPS 205, Section 10.2: "To maintain the same level of security strength
when the content is hashed at the application level or when using the
pre-hash version of SLH-DSA, the digest that is signed needs to be
generated using an approved hash function or XOF (e.g., from FIPS 180-4 [8]
or FIPS 202 [6]) that provides at least 8n bits of classical security
strength against both collision and second preimage attacks [6, Table 4]."
The same section goes on: "if the input to the signing function is a digest
of the content, then collisions on the function used to compute the digest
can result in forged messages." Section 10.2.2 adds that "SHA-256 and
SHAKE128 are only appropriate for use with SLH-DSA parameter sets that are
claimed to be in security category 1". 8n is 128, 192 and 256 for the
SHAKE-128, -192 and -256 sets.

Both standards say "needs to be", neither "shall" nor "should": the
sentence states what the security claim of the parameter set depends on.
The texts are those of the PDFs NIST publishes (both dated 2024-08-13),
read on 2026-12-09.

Until now the two primitives did not agree. `latticegate-slhdsa` (new in
this release cycle, never published) refused a weaker function in
`sign_prehashed` and `verify_prehashed`, with its permissive calls behind
`hazmat` (ADR 0012). `latticegate-mldsa` 0.1.0 and 0.1.1 accepted every
pairing, so an ML-DSA-87 key signed a SHA2-224 digest, and offered
`PreHash::is_adequate_for(LAMBDA)` as an opt-in check. `latticegate`, the
run-time layer, has refused weak pairings for both families since 0.1.0
(`Error::WeakPreHash`), signing and verifying, before its backend is asked.
Issue 66, from the independent review of the SLH-DSA crate, asks for one
behaviour: safe defaults with nothing to configure (AGENTS.md).

The NIST ACVP vectors pair every function with every parameter set, the
weak pairings included; they are never removed, skipped or loosened (rule
3 of AGENTS.md). The differential tests compare with implementations that
accept every pairing (`fips204`, `libcrux-ml-dsa` with SHAKE128 for all
three ML-DSA sets, `fips205`, Go's circl).

## Decision

### 1. Both primitives refuse a weaker function by default, signing and verifying

`sign_prehashed` and `verify_prehashed` of `latticegate-mldsa` and of
`latticegate-slhdsa` return `Error::PreHashTooWeak` for a function whose
`PreHash::security_strength()` is below the parameter set's λ (`LAMBDA`) or
8n (`PREHASH_STRENGTH`). Signing refuses before it draws randomness;
verification refuses before it looks at the signature. The check compares
two public values (the function and the parameter set); it adds a branch on
public data only, and ML-DSA's division scan, assembly scan and Valgrind
taint checks pass as before (`crates/mldsa/CONFORMANCE.md`, verification
record of 2026-12-09).

`latticegate` keeps its own check, which is the same rule
(`PreHash::is_adequate_for` against the primitives' constants), and reports
a refusal from either primitive as the same `Error::WeakPreHash`: one rule
and one error for ML-DSA and SLH-DSA, signing and verifying, under either
backend. Its message names the adequate functions for the parameter set.

### 2. Verification refuses too

A signature over a weaker digest is only as strong as that digest. Whoever
finds two messages with the same SHA2-224 digest can present the signature
of one as the signature of the other, at 2^112 work instead of the 2^256
the ML-DSA-87 key promises: FIPS 205, Section 10.2's "collisions on the
function used to compute the digest can result in forged messages". A
verifier that accepted the pairing would accept such a forgery, and the
signer's choice, not the verifier's configuration, would set the strength.
Verifiers fail closed here (rule 5 of AGENTS.md).

### 3. The permissive calls are `hazmat`-only

`sign_prehashed_unchecked` and `verify_prehashed_unchecked` exist in both
primitives with the `hazmat` feature only. They are there for the ACVP
vectors and for interoperability tests with implementations that accept
weak pairings, and are documented as such. `tests/acvp.rs` of both crates
runs the pre-hash groups through them, with the same asserted case counts
as before, and checks that the default API gives the same bytes and verdicts
for each adequate pairing and refuses the others; `interop/` compares
through them. `tools/no-hazmat` of each crate has compile-fail tests showing
that neither exists without the feature, which CI runs both ways.

### 4. One order of checks

Every pre-hash function, in both primitives and in `latticegate` under
either backend, checks the context length first (FIPS 204, Algorithms 4
and 5, line 1; FIPS 205, Algorithms 23 and 25, line 1), then the strength,
then the digest length. An input with both a context over 255 bytes and a
weak function therefore gives the same answer everywhere:
`ContextTooLong` when signing, a failed verification
(`Error::Verification` in the primitives, `Error::InvalidSignature` in
`latticegate`) when verifying.

### The adequate functions

| `PreHash` | Strength (bits) | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 | SLH-DSA-SHAKE-128s, -128f | SLH-DSA-SHAKE-192s, -192f | SLH-DSA-SHAKE-256s, -256f |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SHA2-224, SHA2-512/224, SHA3-224 | 112 | refused | refused | refused | refused | refused | refused |
| SHA2-256, SHA2-512/256, SHA3-256, SHAKE128 | 128 | yes | refused | refused | yes | refused | refused |
| SHA2-384, SHA3-384 | 192 | yes | yes | refused | yes | yes | refused |
| SHA2-512, SHA3-512, SHAKE256 | 256 | yes | yes | yes | yes | yes | yes |

The strength is half the digest length for SHA-2 and SHA-3, and for
SHAKE128 and SHAKE256 at the output lengths the standards use (32 and 64
bytes) 128 and 256 bits (FIPS 202, Table 4). SHA2-512, SHA3-512 and
SHAKE256 suit every parameter set. `tests/properties.rs` of each primitive
checks the table for every function and every set, and `latticegate`'s
`tests/sig.rs` checks that its rule equals the primitives' refusals.

## What it costs users of 0.1

`latticegate-mldsa` 0.1.0 and 0.1.1 accepted every pairing; `latticegate`
did not, and `latticegate-slhdsa` was not released. These calls of
`latticegate-mldsa` now return `Error::PreHashTooWeak`, when signing and
when verifying, including for signatures that 0.1 made:

- SHA2-224, SHA2-512/224 and SHA3-224 with every parameter set;
- SHA2-256, SHA2-512/256, SHA3-256 and SHAKE128 with ML-DSA-65 and
  ML-DSA-87;
- SHA2-384 and SHA3-384 with ML-DSA-87.

A caller who used such a pairing must pre-hash with SHA2-512, SHA3-512 or
SHAKE256 and sign again, or sign the message itself with `sign`.
`prehash.is_adequate_for(LAMBDA)` checks a choice at start-up. Signatures
already made over a weak pairing can be checked only with
`verify_prehashed_unchecked`, behind `hazmat`, and should be replaced.
`docs/versioning.md` lets a `0.y` minor release change "Public Rust items
and their behaviour", and a new error variant is a new code a minor release
may add (`Error` is `#[non_exhaustive]`).

## Alternatives considered

- **Keep the permissive default and document the check.** Rejected: it
  leaves the safe choice to every caller, which is the opposite of safe
  defaults with nothing to configure, and the two primitives would keep
  behaving differently.
- **Refuse when signing, accept when verifying.** Rejected: the verifier
  is where a forgery from a pre-hash collision would be accepted (section
  2).
- **An option on the default call to skip the check.** Rejected: one
  obvious way to do each task, and a test-only path already has a home, the
  `hazmat` feature.
- **No permissive calls at all.** Rejected: the ACVP vectors pair every
  function with every set and must run in full.

## Consequences

- A weak pairing fails the same way in both primitives and in
  `latticegate`, under either backend, signing and verifying.
- Applications of `latticegate-mldsa` 0.1 that used a weak pairing break
  on upgrade, with an error that names the adequate functions.
- Pre-hash signing remains Rust only: the npm package, the command-line
  tool, the Go module and the Python package offer pure signatures only
  ([parity.md](../parity.md)).
