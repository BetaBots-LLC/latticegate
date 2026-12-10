---
title: "ADR 0021: The import of an expanded ML-KEM key checks that its secret part belongs to its public part"
status: proposed
date: 2026-12-09
---

# ADR 0021: Expanded ML-KEM key import checks the key relation

## Context

An expanded ML-KEM decapsulation key is `dk_PKE‖ek‖H(ek)‖z`: the secret
vector `ŝ` (NTT domain), the encapsulation key `t̂‖ρ`, its hash and the
implicit-rejection value. Seeds are this project's private-key form (ADR
0004) and are consistent by construction; expanded keys enter only through
a validating import, for interoperability.

FIPS 203 (2024-08-13; the PDF NIST publishes, read on 2026-12-09) asks
this of an imported key:

- Section 7.3: "ML-KEM.Decaps shall not be run with a decapsulation key or
  a ciphertext unless both have been checked", the checks being the
  ciphertext and key type checks and the hash check
  `H(dk[384k : 768k + 32]) = dk[768k + 32 : 768k + 64]`. And: "It is
  important to note that this checking process does not guarantee that dk
  is a properly produced output of ML-KEM.KeyGen".
- Section 7.1: "If the owner of a KEM key pair did not generate the key pair
  but instead received it from a trusted third party or other source, the
  owner may optionally perform certain checks on the key pair. While these
  checks can detect certain corruptions, they do not guarantee that the key
  pair was properly generated." Item 4 of that key pair check is one
  pairwise-consistency trial (encapsulate with a random `m`, decapsulate,
  "Reject unless K == K′").

So the standard requires the hash check (a "shall"), offers the trial as
optional ("may optionally"), and names no check that `ŝ` belongs to `ek`.
RFC 9935, Section 8, repeats that the hash check "MUST be performed" before
use of an `expandedKey`.

Until now `latticegate-mlkem` made the Section 7.3 checks plus two range
checks, and `latticegate` added one pairwise-consistency trial under either
backend. Issue 70, from the independent review of the AWS-LC backend (ADR
0016), found that this trial lets keys through: the NIST ACVP
`FIPS203-tr1` vectors contain 36 expanded keys whose secret part does not
belong to its public part (`m' mismatch`), and 6 to 12 of them imported in
each of six runs.

The mechanism. The ACVP-Server generator (`LargeEta1KeyManipulator.cs` at
the commit pinned in `vectors/PINS.txt`) runs K-PKE.KeyGen with `s` sampled
as Algorithm 13 samples it but `e` sampled with SamplePolyCBD of `η1 + 155`
to `η1 + 500`, and keeps the key once an encapsulation to it decrypts to
the wrong message. Such a key is internally consistent in `t̂ = Â ∘ ŝ + ê`
but its `e` is huge (largest coefficients 27 to 71, against `η1` = 2 or 3),
so decryption fails only when the noise `eᵀ·y + …` exceeds `q/4` in one of
256 coefficients. One trial passes exactly when decryption happens to
succeed: measured over 4 000 trials per key, the 21 "off by one term" and
"off by one value" keys pass 22% to 50% of trials, and the 15 "off by many
terms" keys never did. The implicit-rejection path is not at fault: when
decryption fails it yields `J(z‖c)` and the trial correctly fails.

## Decision

### 1. A deterministic relation check in `latticegate-mlkem`'s import

`from_expanded_bytes` recomputes `Â` from `ρ`, `s = NTT⁻¹(ŝ)` and
`e = NTT⁻¹(t̂ − Â ∘ ŝ)`, and refuses the key (`InvalidDecapsulationKey`)
unless every coefficient of both lies in `[−η1, η1]`.

It never refuses a key from ML-KEM.KeyGen: Algorithm 8 line 5 bounds every
CBD sample ("0 ≤ f[i] ≤ η or q − η ≤ f[i] ≤ q − 1"), Algorithm 13 line 18
sets `t̂ ← Â ∘ ŝ + ê` exactly in `T_q`, the NTT is a bijection that
Algorithm 10 inverts exactly, and ByteEncode₁₂/ByteDecode₁₂ are exact on
`[0, q)`. The 75 ACVP keyGen keys and 2 000 generated keys per parameter set
are tested.

What it proves, and with which numbers (`k`, `η1` per parameter set; the
derivations are in `crates/mlkem/README.md`, "Expanded-key import"):

- Every accepted key has small `s` and `e` with `t = A·s + e`: exactly the
  relation decryption relies on, so it decapsulates honestly encapsulated
  ciphertexts like a generated key with that `s` and `e` would.
- Always refused, with no probability: the 36 ACVP keys; any change of one
  coefficient of `ŝ` (or of one NTT pair), by any amount, which moves at
  least 122 coefficients of `s` out of range.
- Refused except with negligible probability: `ŝ` of random bytes (accepted
  with probability at most `((2η1+1)/q)^(256k)`: 2^-4553.5, 2^-7203.0,
  2^-9604.0); `ŝ` from another key, or `s` moved by ±1 in one coefficient
  (then `e − Â·δ` must be small, `Â·δ` being as random as `Â`).
- Not detected: a second small solution of the same relation, and would
  decapsulate like the first. For `Â` modelled as uniform, a union bound
  over the differences `x = s − s'` puts the probability that one exists at
  most `((4η1+1)²/q)^(256k)`: 2^-2201.6, 2^-4117.3, 2^-5489.7. The bound is
  rigorous for the differences that are non-zero in every NTT slot (then
  `Â·x` is uniform) and a heuristic for the others. Also not detected:
  where a key came from (a key someone else generated is accepted and is
  theirs); its quality (`s = 0`, `e = 0` and the all-zero key are accepted:
  the check says only that the two parts fit); a key built from any `s`
  and `e` within the range, also at its extremes, where decryption fails
  far more often than for generated keys (every coefficient at `±η1`: about
  one decapsulation in 2^22.5, 2^42.1 and 2^43.5, against 2^-138.8 to
  2^-174.8 in FIPS 203 Table 1); `z`, which no check can cover.

Order: the checks on public data (length, the Section 7.2 check of the
embedded `ek`, the hash check) run first and return at once; only then is
`ŝ` decoded and the relation computed.

Side channels: `ŝ`, `s` and `e` are secret. The check reuses the NTT and
base multiplication of decryption and folds the range test of every
coefficient into one `latticegate_ct::Choice` with `le_u32`, with no branch,
index or early exit on a coefficient; the combined verdict of the range and
relation checks is the one declassified bit (`DECLASSIFY:` in `src/kem.rs`).
That bit is the import's result. For a key from ML-KEM.KeyGen it is always
1 and says nothing; for bytes that someone who sees the result chose
adaptively it is a function of the secret: see "What the check gives an
attacker who can alter a stored key" below.
Evidence on 2026-12-09 (rustc 1.96): `scripts/ct-valgrind.sh mlkem` (now
also importing two refused keys; aarch64 Linux in the Valgrind container) 0
errors at opt-levels 3, 2, 1, `s` and `z`; `scripts/check-no-division.sh`,
the division scans of `crates/mlkem/CONFORMANCE.md` and a copy of
`crates/mldsa/scripts/asm-scan.py` pointed at this crate (five targets,
opt-levels 3, `s`, `z`, 1; the repository has no such script for ML-KEM)
find no division at opt-level 3 and no sign-test branch. These runs show the
absence of secret-dependent branches and addresses under Valgrind, and of
the scanned instruction patterns, for those targets and that compiler; they
are not a proof of constant-time behaviour.

### 2. The same check under the AWS-LC backend, in this project's code

AWS-LC makes the Section 7.2 and 7.3 checks and nothing like the relation
check. Under the `aws-lc` feature `latticegate` now runs
`latticegate-mlkem`'s validating import on the bytes before AWS-LC receives
them, drops that key (zeroized), and lets AWS-LC import the same bytes. Both
backends therefore refuse the same keys with the same error, and the
first-party range check on `ŝ` now applies under `aws-lc` too (keys with a
coefficient of `ŝ` encoded at or above `q`, which AWS-LC accepted, are
refused).

This is the one key decision first-party code makes under `aws-lc`. It is
a check added in front of AWS-LC, not AWS-LC's work done by the
primitives: AWS-LC still imports, holds and uses the key and runs its own
checks. ADR 0016's decision 2 is amended accordingly, and
`backend::active().components()` and `latticegate info` say what
`latticegate-mlkem`, `latticegate-keccak` and `latticegate-ct` do in such a
build.

### 3. The pairwise-consistency trial stays, as a check of the implementation

After the deterministic checks, `latticegate` still runs the one trial of
Section 7.1, item 4, as before (with `rng` for `from_expanded_bytes_with_rng`
under `native`; with AWS-LC's randomness under `aws-lc`). For a key that
passed the relation check it fails only on a decryption failure or a fault,
so it no longer decides consistency: it checks that the backend decapsulates
with this key. `from_expanded_bytes_with_rng` makes the deterministic checks
before it draws anything; under `aws-lc` a key that passes them is refused
(`NotSupportedByBackend`) as before.

### 4. An import that compares the encapsulation key first

`from_expanded_bytes_expecting(expected, bytes)` in `latticegate-mlkem`
(each parameter set) and in `latticegate` (under either backend; the
algorithm is the expected key's) takes the encapsulation key the caller
knows the private key belongs to, from a source the attacker cannot alter
(configuration, a certificate, the peer), and compares it byte for byte
with the one inside `bytes` before anything that depends on the secret part
runs. A mismatch is `EncapsulationKeyMismatch` in the primitive and
`InconsistentPrivateKey` in `latticegate`, decided on public data. Then
every check of `from_expanded_bytes`.

What it closes: every change of `t̂`, `ρ` or `H(ek)`, at import and so
also at decapsulation. What remains to the attacker is `ŝ` and `z`. A
change of `ŝ` is refused whatever `ŝ` was: in one NTT pair always (the
argument of decision 1), and for a change spread over several slots unless a
nonzero `x` with `x` and `Â·x` both in `[−2η1, 2η1]` exists, which has
probability at most `((4η1+1)²/q)^(256k)` for a uniform `Â` and is a
property of `ρ`, not of the secret. `z` is not checked and changes only
the implicit-rejection key, which reveals nothing about `ŝ`. The
`publicKey` field of a PKCS#8 key is not such a source (it is stored with
the private key), so the PKCS#8 import is unchanged. The command-line tool
is unchanged too: `latticegate kem decapsulate` takes only the private key,
and it has no natural place for an expected public key.

## What the check gives an attacker who can alter a stored key

The attacker: someone who can write a stored expanded key but not read it,
and who learns whether each import succeeds (the service starts or does
not). The example is a key kept under encryption without integrity
protection, such as a stream cipher: `ek` and `H(ek)` are public and sit at
fixed offsets, so the changes that turn them into any `ek'` and `H(ek')`
are known, and bits of `ŝ` can be flipped blindly. Some such attackers can
also send ciphertexts to the key's holder and learn whether each
decapsulation succeeded (key confirmation in a protocol shows it).

With `t̂` altered to `t̂ + NTT(c·X^j)` in polynomial `i` and `H(ek)`
recomputed, `ŝ` unchanged, the key's `e` becomes `e + c·X^j`.

Before this decision:

- `latticegate-mlkem`'s own import accepted every such change: its answer
  said nothing about `e`. Its range check on `ŝ` answered something else:
  for `ŝ[i][j]` with bits flipped by a pattern `p`, whether `v ⊕ p < q`.
  That gives the top four bits of a coefficient in a few imports and the
  low eight only by trying each value (128 imports on average): by this
  direct method, a recovery of `ŝ` in the order of 10^5 imports for
  ML-KEM-768.
- `latticegate` added one pairwise-consistency trial with the importer's
  randomness. A changed `ŝ` fails it except with negligible probability,
  so that was refused whatever `ŝ` was. A changed `t̂` passes it unless `c`
  is large, and how often it passes depends on `e` (next item): the
  outcome of an import was already a noisy function of the secret.
- At decapsulation, under either: decapsulating the attacker's honest
  encapsulations to the altered `ek` fails exactly when the decryption
  noise, which now contains `(e + c·X^j)ᵀ·y`, crosses `q/4` in some
  coefficient (FIPS 203 Algorithm 18 re-encrypts with the `ek` and `h`
  stored in the key). So the attacker sets the failure rate with `c`, and
  the rate depends on the secret: a decryption-failure (plaintext-checking)
  oracle, the setting of the known decryption-failure and key-mismatch
  attacks on the re-encryption step. Measured on 2026-12-09 with the import
  as it was (a scratch copy without the relation check; 4 000 random
  encapsulations per point): the failure rate goes from 0.4% to 99.8%
  between `c = 200` and `300` for ML-KEM-512 and from 0.65% to 100% between
  `300` and `400` for ML-KEM-768 (the key's `e` coefficient is at most
  `η1`); and for one key of each, at `c = 230` and `330` with 3 000
  decapsulations per coefficient `j` of `e[k−1]`, the rate rises by about
  two percentage points per unit of `e[k−1][j]` (correlation 0.96 and 0.93
  over the 256 coefficients). Each query answers an inequality about a
  combination of all of `s` and `e`, not one coefficient, so a key
  recovery this way needs the attacker to reach the key's holder, many
  queries (the crude per-coefficient estimate of the measurement needs on
  the order of 10^4 per coefficient; better estimators need fewer; none
  was built here) and statistical post-processing. The same holds for the old import's trial,
  whose randomness the attacker does not choose: imports alone gave the
  same noisy answers.

With this decision, `from_expanded_bytes`:

- The relation check answers, per import, whether `e[i][j] + c` is within
  `[−η1, η1]`: exactly, one coefficient at a time, with no ciphertext and
  no access to the key's holder. On average 2.56, 2.31 and 2.31 imports
  per coefficient (at most 3) give all of `e`: about 1 300, 1 800 and
  2 400 imports for ML-KEM-512, -768 and -1024; then `ŝ` follows from
  `Â ∘ ŝ = t̂ − ê` by linear algebra. `tests/import_check.rs`
  (`an_altered_public_part_is_answered_by_e_unless_the_encapsulation_key_is_expected`)
  pins this behaviour.
- The range oracle on `ŝ` is gone: every change of `ŝ` is refused,
  whatever `ŝ` was (one NTT pair always; in general unless a nonzero `x`
  with `x` and `Â·x` in `[−2η1, 2η1]` exists, which the second-solution
  bound of decision 1 covers and which is a property of `ρ`).
- The decapsulation-time oracle is gone for keys the import accepts: `e +
  c·X^j` must stay within the range, so `c` cannot raise the failure rate
  beyond that of a key at the extremes of the range.

So this is not a new capability for an attacker who can also reach the
key's holder: with the same write access the key was recoverable before.
It is a far cheaper one, exact rather than statistical, and it no longer
needs that access. We state it rather than argue it away: **the answer of
the import is a function of the secret part once the public part is not
the one the key was made with.** Storage of an expanded key needs integrity
protection (an AEAD or a MAC, not encryption alone; the hash check of
Section 7.3 is no MAC, since anyone can recompute `H(ek)`), and seeds
remain the form to store (ADR 0004). The rustdoc of both
`from_expanded_bytes`, the README of `latticegate-mlkem`, its CONFORMANCE
document and `docs/threat-model.md` say so.

Order and errors, examined: the hash check comes before the relation
check (`decode_parts` returns before `ŝ` is decoded), so a key whose `ek`
was changed without a recomputed `H(ek)` is refused without any
computation on the secret part and with the same error whatever the secret
is; the test above checks the refusal for every `c`. (With one combined bit
and one error, a hash check placed after the relation check would refuse
those keys too; the order decides what runs on the secret.) Either way the
hash check protects against accidental corruption only: this attacker
recomputes `H(ek)`. One error for public and secret-dependent failures
hides nothing from someone who knows the public parts, and separate errors
would reveal nothing more about the secret; the three secret-dependent
results (`ŝ` below `q`, `s`, `e`) stay folded into one bit, since apart
they would say more. The `e` half is what the attacker reads, and it is
also what refuses the ACVP keys (their `s` is in range), so it cannot be
dropped. Within the import's own information no order or error makes the
answer independent of `e`; only knowing which `ek` to expect does.

## Consequences

- Each of the 36 ACVP `m' mismatch` keys has a pinned outcome by `tcId`,
  under each backend: refused, `InvalidDecapsulationKey` in the primitive
  and `InvalidPrivateKey` in `latticegate`. Their decapsulation known
  answers still run, in the primitive's unit tests, with the relation check
  bypassed (`src/tests_import.rs`); the boundary digests of
  `tests/boundaries.rs` moved there too, unchanged. No vector was removed,
  skipped or loosened.
- Keys refused now that were accepted before: under either backend, any
  expanded key whose `ŝ` does not satisfy the relation with its `ek` (before:
  refused by the trial only some of the time under `latticegate`, never by
  the primitive's own `from_expanded_bytes`); under `aws-lc`, keys with a
  coefficient of `ŝ` encoded at or above `q`. No key from ML-KEM.KeyGen is
  refused. This is a behaviour change of `latticegate-mlkem`'s public
  `from_expanded_bytes` (stricter; same error variant). And
  `latticegate`'s `from_expanded_bytes_with_rng` now returns
  `InvalidPrivateKey` for a key the deterministic checks refuse, where it
  returned `RandomSource` (a failing source, `native`) or
  `NotSupportedByBackend` (`aws-lc`).
- Added: `from_expanded_bytes_expecting` in both crates, and
  `Error::EncapsulationKeyMismatch` in `latticegate-mlkem` (its `Error` is
  `#[non_exhaustive]`).
- The import's answer depends on `e` once `t̂` has been altered (section
  "What the check gives an attacker who can alter a stored key"): an expanded key must be stored with integrity protection, or
  imported with `from_expanded_bytes_expecting`.
- Cost (release build, rustc 1.96, Apple M2 Ultra; a loop over the
  primitive, and `crates/latticegate/examples/backend_timing.rs`): the primitive's import went from 7.6, 14.2
  and 22.6 µs to 24.6, 43.3 and 66.3 µs (ML-KEM-512, -768, -1024);
  `latticegate`'s import, which adds the trial, takes 99, 153 and 217 µs
  under `native` and 49, 77 and 111 µs under `aws-lc`. Imports are rare.
- The interop harness computes the relation independently and classifies a
  refusal by it as a documented difference from implementations that make
  only the Section 7.3 checks. Its harness-only rows build keys with one
  coefficient of `s` or `e` at `±(η1 + 1)` and `±η1`, and write `q` over a
  zero coefficient of `ŝ`, so that `interop/mutants.sh` catches a range
  widened by one, a larger `η1` and a bound on `ŝ` off by one (13 mutants,
  all caught on 2026-12-09).

## Alternatives considered

- *Several independent trials.* Each trial accepts a mismatched key with
  the probability that one decryption succeeds, up to 50% for the ACVP keys
  and unbounded for keys built for it, so `n` trials leave up to `2^-n`
  per key at `n` times the cost of an encapsulation and a decapsulation,
  and the outcome stays random. Nor do trials keep the import's answer
  independent of the secret: with `t̂` altered, the chance that a trial
  passes tracks `e` (measured in "What the check gives an attacker who
  can alter a stored key"), so `n` trials give that attacker a noisier
  oracle, not none. Rejected: a
  deterministic check exists and is cheaper, and the expecting import
  closes the oracle, which no number of trials does.
- *Keep the trial only and document it.* Rejected: the issue's finding is
  that the documentation promised more than the trial gives.
- *Under `aws-lc`, leave AWS-LC's checks alone.* Rejected: the same bytes
  would give different outcomes under the two backends.
