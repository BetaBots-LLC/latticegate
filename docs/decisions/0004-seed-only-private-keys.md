---
title: "ADR 0004: The seed is the private key"
status: accepted
date: 2026-12-04
---

# ADR 0004: The seed is the private key

## Context

FIPS 203 and FIPS 204 define an *expanded* private-key encoding (1,632 to
3,168 bytes for ML-KEM, 2,560 to 4,896 bytes for ML-DSA), and both derive the
whole key pair from a short seed: 64 bytes (`d ‖ z`) for ML-KEM and 32 bytes
(`ξ`) for ML-DSA.

The standards that carry these keys have converged on the seed
(sources in [research/08-hybrids-encodings.md](../research/08-hybrids-encodings.md)
and [research/05-fips203-204-conformance.md](../research/05-fips203-204-conformance.md)):

- NIST's PQC FAQ states that a key-generation seed is an acceptable format for
  a key pair, and ACVP tests seed-format keys.
- The PKIX profiles for ML-KEM and ML-DSA define three private-key forms
  (seed, expanded, both) and recommend the seed.
- JOSE and COSE (the `AKP` key type), HPKE with post-quantum KEMs, OpenPGP and
  the composite schemes allow only the seed.

Expanded keys are also where implementations get hurt. An expanded ML-DSA key
can be malformed in ways the standard does not ask implementations to detect
("skDecode should only be run on inputs that come from trusted sources"), an
expanded ML-KEM key can carry a hash that does not match its public part, and a
"both" encoding can contain a seed and an expanded key that disagree. The
Wycheproof project notes that importing expanded ML-DSA keys exposes an
implementation to many more edge cases.

## Decision

- **The seed is the canonical private key** everywhere in this project:
  storage, serialization, JWK, PKCS#8, the command-line tool and the language
  bindings. Keys are expanded when loaded.
- Generating a key returns an object that remembers its seed, so it can always
  be exported in the canonical form.
- **Expanded keys can be imported**, because the NIST test vectors and existing
  deployments use them, but only through a separately named function
  (`from_expanded_bytes`) that validates everything the encoding allows us to
  validate: exact length, the ML-KEM hash check and coefficient ranges, and the
  ML-DSA coefficient ranges. A key imported this way has no seed and cannot be
  exported as one.
- A "both" encoding is accepted only if expanding the seed reproduces the
  expanded key exactly; otherwise the import fails.
- The seed is treated with the same care as the key itself, as both standards
  require: it is zeroized on drop and never appears in debug output.

## Consequences

- Private keys are 64 or 32 bytes on disk and on the wire, and one key has one
  encoding.
- Loading a key costs one key generation. Applications that load keys often
  should keep the key object alive rather than re-importing it.
- Interoperability with systems that only export expanded keys is possible but
  explicit, and such keys cannot be converted to the seed form: the expansion
  is a one-way function.
