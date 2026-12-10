---
title: "ADR 0012: SLH-DSA — first-party, the six SHAKE parameter sets, not for tokens in headers"
status: proposed
date: 2026-12-08
---

# ADR 0012: SLH-DSA, first-party, SHAKE parameter sets only

## Context

Everything in this project signs with ML-DSA. Algorithm agility is only real
if there is something to move to, and the one standardised alternative whose
security does not rest on lattices is SLH-DSA
([FIPS 205](https://doi.org/10.6028/NIST.FIPS.205), 2024-08-13): a stateless
hash-based signature scheme whose security "relies on the presumed
difficulty of finding preimages for hash functions as well as several
related properties of the same hash functions" (FIPS 205, Section 1.1).
Lattice cryptanalysis is not standing still: the HAWK team withdrew its
additional-signature candidate on 2026-07-29 after "a new attack that
approximately halves the block size required in lattice reduction"
([research/01](../research/01-nist-standards.md), section 2), and the
research behind this project recommends keeping "algorithm agility across
mathematical families", naming SLH-DSA
([research/02](../research/02-nsa-cnsa-mandates.md), "Implications for the
project", item 7). SLH-DSA is that family. It is not part of CNSA 2.0, and
the NSA's CNSA 2.0 FAQ, as summarised in
[research/02](../research/02-nsa-cnsa-mandates.md) section 2, rejects it
for national security systems; this record is about agility, not about any
mandate.

Issue #46 asks for SLH-DSA in the style of the other primitives, usable
through `latticegate` for signing and through `latticegate-jose` only where a
standard defines its use in JOSE. This record covers the primitive (part 1)
and states what part 2, the integration, has to decide.

### What it costs

Sizes are fixed by FIPS 205, Table 2. Times are medians measured on this
project's development machine (Apple M2 Ultra, aarch64 macOS, Rust 1.96,
release build, 1 KiB message, `crates/slhdsa/tests/timings.rs`, 2026-12-08):

| Parameter set | Category | Public key | Private key | Signature | Key generation | Signing | Verification |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SLH-DSA-SHAKE-128s | 1 | 32 B | 64 B | 7,856 B | 67 ms | 524 ms | 0.54 ms |
| SLH-DSA-SHAKE-128f | 1 | 32 B | 64 B | 17,088 B | 1.1 ms | 25 ms | 1.5 ms |
| SLH-DSA-SHAKE-192s | 3 | 48 B | 96 B | 16,224 B | 98 ms | 906 ms | 0.72 ms |
| SLH-DSA-SHAKE-192f | 3 | 48 B | 96 B | 35,664 B | 1.5 ms | 40 ms | 2.1 ms |
| SLH-DSA-SHAKE-256s | 5 | 64 B | 128 B | 29,792 B | 65 ms | 797 ms | 1.1 ms |
| SLH-DSA-SHAKE-256f | 5 | 64 B | 128 B | 49,856 B | 4.2 ms | 83 ms | 2.1 ms |

For comparison, ML-DSA-65 signs in about 0.3 ms with a 3,309-byte signature
and a 1,952-byte public key (`crates/mldsa/README.md`). SLH-DSA keys are
tiny and verification is fast; signatures are 2.4 to 15 times the size of
an ML-DSA-65 signature, and signing is 80 to 3,000 times slower.

The token-size data of `crates/policy` (`data/limits.toml`, every limit
quoted from its vendor's documentation) shows what that means for a JWT. A
compact JWS with the 369-byte OIDC-style claims set that `latticegate
doctor` assumes, and a protected header holding only `alg` (the length of
the FIPS 205 name), computed with the formulas of `crates/policy/src/size.rs`:

| Algorithm | Token | `Authorization: Bearer` line | Default limits it exceeds (bearer header; the cookie row for a cookie) |
| --- | --- | --- | --- |
| ML-DSA-44 | 3,747 B | 3,771 B | none |
| ML-DSA-65 | 4,932 B | 4,956 B | cookie (4,096, RFC 6265) |
| ML-DSA-87 | 6,690 B | 6,714 B | cookie |
| SLH-DSA-SHAKE-128s | 11,007 B | 11,031 B | cookie; nginx (8,192); Apache (8,190); API Gateway private REST (8,000) and HTTP API (10,240) |
| SLH-DSA-SHAKE-192s | 22,164 B | 22,188 B | the above, and HAProxy (15,360), ALB single header (16,000), Node.js (16,384), API Gateway REST (20,480) |
| SLH-DSA-SHAKE-128f | 23,316 B | 23,340 B | as 192s |
| SLH-DSA-SHAKE-256s | 40,255 B | 40,279 B | as 192s, and CloudFront (32,768) |
| SLH-DSA-SHAKE-192f | 48,084 B | 48,108 B | as 256s |
| SLH-DSA-SHAKE-256f | 67,007 B | 67,031 B | as 256s, and Envoy (61,440) and ALB total headers (64,000) |

Even the smallest SLH-DSA signature does not fit the default header limits
of nginx and Apache, the two most common reverse proxies; the others fail
most of the limits in the table. No SLH-DSA token fits a cookie.

### Implementations

The research recorded in [research/03](../research/03-implementations-landscape.md)
lists SLH-DSA in OpenSSL 3.5 and later (whose FIPS provider certificate
#5586 covers it), BoringSSL (SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-256f only),
Bouncy Castle, wolfSSL, Botan, Cloudflare CIRCL, RustCrypto `slh-dsa` 0.2.0
and `noble-post-quantum`. AWS-LC has SLH-DSA SHAKE sets in open pull
requests only (2026-12). None of them is an audited pure-Rust implementation
that builds for `no_std` and WebAssembly with the discipline of
[ADR 0003](0003-constant-time-strategy.md); the argument of
[ADR 0002](0002-first-party-primitives-with-a-backend-seam.md) applies
unchanged.

## Decision

### 1. First-party, in the style of the other primitives

A new crate, [`latticegate-slhdsa`](../../crates/slhdsa), written from the
text of FIPS 205 with every requirement cited where it is implemented. Safe
Rust, `no_std`, no allocation, the workspace lint set, no dependency beyond
those of `latticegate-mldsa` (`latticegate-ct`, `-keccak`, `-rng`,
`zeroize`, and `latticegate-dit` behind the `dit` feature as decided in
[ADR 0007](0007-data-independent-timing-on-aarch64.md)). The API has the
shape of `latticegate-mldsa`: one module per parameter set, `SigningKey` and
`VerifyingKey`, hedged signing with the caller's `SecureRandom`, context
strings, pure and pre-hash (HashSLH-DSA, all twelve functions ACVP tests)
signing, and deterministic signing and the internal functions only behind
`hazmat` (FIPS 205, Section 9: they "should not be made available to
applications").

Where the shape differs, it is because SLH-DSA differs:

- **The seed is the private key, and it is never lost.** The seed is
  SK.seed ‖ SK.prf ‖ PK.seed (3n bytes), the inputs of slh_keygen_internal
  (Algorithm 18), as [ADR 0004](0004-seed-only-private-keys.md) requires.
  The private key FIPS 205 defines is that seed followed by PK.root (4n
  bytes, Figure 15); it is imported through `from_expanded_bytes`, which
  makes the key check of FIPS 205, Section 3.1 (recompute PK.root from
  SK.seed and PK.seed and compare). Because that encoding begins with the
  seed, `to_seed` never fails. SK.prf cannot be checked; a corrupted SK.prf
  signs validly with a different randomizer.
- **No external μ.** SLH-DSA has no message representative that can be
  computed apart from the signer (the randomizer R depends on SK.prf and
  the whole message), so there is no `sign_mu`.
- **The pairwise consistency check of `generate` is the minimal one.** It
  confirms that the encoded public key carries the private key's PK.seed
  and PK.root, the form FIPS 140-3 IG 10.3.A (Additional Comment 1, update
  of 2026-12-03) permits for FIPS 205 keys ("may be limited to confirming
  the same key identifier ... PK.SEED for SLH-DSA ... is shared by the
  resulting public and private key"). Both encodings come from the same
  fields, so it detects only a memory fault between the two reads; a fault
  while PK.root is computed passes it. A sign-and-verify test would cost
  one signature on every key generation, 25 to 83 ms for the "f" sets and
  half a second to a second for the "s" sets; the crate documents the
  check for what it is rather than pay that.
- **Pre-hashing refuses weak functions.** `sign_prehashed` and
  `verify_prehashed` return `Error::PreHashTooWeak` for a function with
  less than 8n bits of collision and second-preimage strength (FIPS 205,
  Section 10.2: the digest "needs to be generated using" such a function),
  verification included, because a verifier fails closed. The ACVP vectors
  pair every function with every set; they run through `hazmat`-only
  unchecked variants. `latticegate-mldsa` 0.1 accepted every pairing; it
  now refuses weak ones the same way
  ([ADR 0018](0018-pre-hash-strength-is-checked-by-default.md)).
- **Secrets are overwritten once per operation.** ML-DSA scrubs the stack
  after every hash of a secret; SLH-DSA hashes SK.seed hundreds of
  thousands of times per signature, so the crate scrubs 32 KiB below each
  operation when it returns instead (`src/scrub.rs`); `tools/stack-residue`
  finds none of the secrets it searches for in dead stack afterwards at
  opt-levels 0 to 3, s and z. The cost is stack: every key operation and
  signature needs at least 36 KiB, the 32 KiB scrub included, which the
  crate documents as the figure `no_std` users must provision.

### 2. The six SHAKE parameter sets, not the SHA-2 sets

FIPS 205 approves twelve parameter sets: six instantiated with SHAKE256
(Section 11.1) and six with SHA-256, SHA-512, HMAC and MGF1 (Section 11.2).
This crate implements the six SHAKE sets, on `latticegate-keccak`, which
the primitives already depend on.

**The SHA-2 sets are not implemented.** They need SHA-256 and SHA-512,
which this workspace does not have first-party; taking a SHA-2 crate as a
dependency of a primitive is a decision of its own (this record does not
make it), and writing SHA-2 first-party is a project of its own, with its
own vectors and constant-time checks. Until one of those is decided:

- The NIST vectors for the SHA-2 sets are not vendored (with the `-24`
  sets below, they are 75 MB of the 140 MB of upstream SLH-DSA files):
  `scripts/fetch-vectors.sh` keeps only the SHAKE groups, prints what it
  drops, and `vectors/README.md` records the counts by name, so the gap
  stays visible.
- **A user who needs an SLH-DSA-SHA2 parameter set today** (for example
  SLH-DSA-SHA2-128s, the set that X.509 deployments and the JOSE/COSE draft
  list first) should use an implementation that has it: OpenSSL 3.5 or
  later (all twelve sets; its FIPS provider is the one with a certificate),
  BoringSSL (SHA2-128s), Bouncy Castle, Cloudflare CIRCL or RustCrypto
  `slh-dsa`. A signature made with a SHAKE set is not interchangeable with
  one made with a SHA-2 set: the parameter set is part of the algorithm
  identifier everywhere.

The six `-24` parameter sets of the draft NIST SP 800-230 (initial public
draft, 2026-04-13; limited to 2^24 signatures per key and "not approved for
general-purpose use") are also not implemented: they are a draft, and a
signature limit per key needs a state the rest of this project does not
keep. ACVP's `-tr1` vector files contain them; they are dropped and
counted the same way.

### 3. Vectors and checks

The NIST ACVP SLH-DSA vector sets (keyGen, sigGen, sigVer, revisions
`FIPS205` and `FIPS205-tr1`) are vendored by `scripts/fetch-vectors.sh` from
the ACVP-Server commit already pinned in `vectors/PINS.txt`, filtered to
the six SHAKE sets (65 MB of the 140 MB upstream publishes). Wycheproof has
no SLH-DSA vectors and the C2SP CCTV SLH-DSA vectors are an open pull
request (both checked 2026-12-08); they will be added the same way when
they are published. Signature generation with the "s" sets takes about a
second per case, so those 312 cases run in the continuous-integration job
for long vectors on every change to the crate rather than in every
`cargo test`. The crate joins the constant-time job (Valgrind taint checks
at four optimisation levels, on arm64 and amd64; one "s"-set signature
weekly), the division scan, the `no_std` builds, the MSRV check and the
interop job (differential tests against independent implementations), and
has an assurance job of its own (the `hazmat` surface, dead-stack residue,
frames below the scrub, smallest stack per operation, and the assembly
scan on five targets).

### 4. When SLH-DSA is the right choice, and when its size rules it out

SLH-DSA is the right choice for signatures that are made rarely, checked
often or kept long, where size matters less than independence from
lattices: release and firmware signing, long-lived root and CA keys,
signed documents and archives, and a second, hash-based signature next to
an ML-DSA one for keys whose compromise would be catastrophic. Its tiny
keys also suit places that store many public keys.

It is the wrong choice, by default, for anything carried in an HTTP header
or a cookie: access tokens, ID tokens, DPoP proofs, signed cookies. The
table above shows every SHAKE set over the default limits of nginx and
Apache, and the larger sets over nearly every limit recorded. A deployment
that controls every proxy can raise those limits, but the cost is paid on
every request, and HTTP/2 header compression cannot index a value of that
size. Signing at hundreds of milliseconds also rules out the "s" sets
wherever tokens are issued at request rate; the "f" sets sign in 25 to
83 ms but have the largest signatures.

### 5. What part 2 decides

Part 2 integrates SLH-DSA above the primitive. It decides:

- **`latticegate`**: the run-time algorithm choice and the backend seam,
  and PKIX keys with the identifiers of RFC 9909 (*Algorithm Identifiers
  for SLH-DSA*, December 2025: `id-slh-dsa-shake-128s` …
  `id-slh-dsa-shake-256f` = 2.16.840.1.101.3.4.3.26 to .31, the HashSLH-DSA
  identifiers .35 to .46). RFC 9909's private key is the 4n-byte FIPS 205
  encoding, with no seed-only form, so part 2 must decide how that meets
  ADR 0004 (import through the checking `from_expanded_bytes`, export of
  the 4n bytes where the format requires it). RFC 9814 (July 2025) defines
  SLH-DSA in CMS.
- **JOSE and COSE: no support yet.** No published standard defines SLH-DSA
  for JOSE. The only document is the Internet-Draft
  draft-ietf-cose-sphincs-plus-11 (*SLH-DSA for JOSE and COSE*,
  2026-11-19), submitted to the IESG and on the telechat of 2026-12-17. It
  defines two algorithms only, SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s,
  with an empty context, no HashSLH-DSA, and a `priv` holding the 4n-byte
  private key rather than a seed. IANA has registered no SLH-DSA identifier
  in the JOSE or COSE registries (checked 2026-12-08), and the COSE values
  the draft requests (−51, −52) are already assigned to `ESP384` and
  `ESP512` (RFC 9864), so they will change. Following the issue, part 2
  adds no JOSE support while only a draft exists; it revisits this when an
  RFC is published, and even then only SLH-DSA-SHAKE-128s would be
  implementable here (decision 2).
- **Policy profiles and token budgets**: SLH-DSA joins no profile that
  allows tokens in headers or cookies (decision 4); `latticegate doctor`
  and the size budgets of `crates/policy` should report the sizes above if
  a profile ever names it.
- **The command line and the npm package**: whether to offer SLH-DSA for
  signing bytes (`latticegate sign`, the "sign bytes" recipe), where its
  size does not matter.

### 6. Part 2: the integration (decided 2026-12-08)

The maintainer decided part 2 as follows; this section records it.

1. **`latticegate` gets a Cargo feature `slh-dsa`, off by default.** With
   it, the six SHAKE sets are `SignatureAlgorithm` values beside ML-DSA,
   named as FIPS 205 writes them (`SLH-DSA-SHAKE-128s` …
   `SLH-DSA-SHAKE-256f`), with the same API: `generate`, `sign` and
   `verify` with a context string, `sign_prehashed` (the strength check of
   FIPS 205, Section 10.2), seed export and import, PKCS#8 and
   SubjectPublicKeyInfo in DER and PEM. ML-DSA stays the default
   everywhere; nobody gets a 7,856- to 49,856-byte signature that takes up
   to a second by accident. `SigningKey::sign_mu`, `VerifyingKey::verify_mu`
   and `mu_hasher` fail for SLH-DSA with `Error::OperationNotSupported`
   (FIPS 205 has no external μ). Without the feature, an SLH-DSA name or key
   file fails with `Error::AlgorithmNotEnabled { feature: "slh-dsa" }`.
   `backend::active()` lists the sets and the `latticegate-slhdsa`
   component when the feature is on and says that SLH-DSA is not built in
   when it is off; `latticegate info` does the same. The feature passes
   through `latticegate-cli`, whose released binaries are built with it
   (`.github/workflows/release.yml`), but not through `latticegate-jose`,
   `latticegate-tower`, the WebAssembly bindings or the npm package.
2. **Keys in files: RFC 9909, and ADR 0004.** PKCS#8 and
   SubjectPublicKeyInfo use the identifiers of RFC 9909, Section 3
   (2.16.840.1.101.3.4.3.26 to .31) with absent parameters. RFC 9909,
   Section 7 puts the 4n-byte FIPS 205 private key (SK.seed ‖ SK.prf ‖
   PK.seed ‖ PK.root) in the privateKey OCTET STRING and defines no
   seed-only form. Export writes that encoding, derived from the key's
   seed: it begins with the 3n-byte seed, so nothing beyond the seed and
   the public key it determines is stored. Import accepts exactly 4n bytes
   and goes through the checked import of `latticegate-slhdsa`, which
   recomputes PK.root from SK.seed and PK.seed and refuses a key whose
   PK.root differs (FIPS 205, Section 3.1). That is what ADR 0004 means by
   "expanded keys enter only through a validating import". What cannot be
   checked on import is SK.prf: a key with a corrupted SK.prf is accepted,
   keeps its verifying key and still signs validly, with a different
   randomizer. A `publicKey` field, when present, must equal the derived
   public key. The SHA-2 identifiers (.20 to .25) and the HashSLH-DSA
   identifiers (.35 to .46) are refused with a message that says so. The
   `hex` key format of the command line holds the 3n-byte seed, as it holds
   the seed for ML-DSA. RFC 9909's examples (Appendix C) use
   id-slh-dsa-sha2-128s, which is not implemented here; the tests check
   their refusal and, with the identifier changed to id-slh-dsa-shake-128s,
   the DER layout. Keys and signatures made by OpenSSL 3.5.9 are vendored
   as test data: latticegate imports them, re-exports them byte for byte,
   and verifies OpenSSL's signatures; OpenSSL, through Node.js, reads
   latticegate's PEM files and verifies its signatures (checked once, by
   hand, on 2026-12-08).
3. **No JOSE, anywhere.** No SLH-DSA identifier is registered for JOSE or
   COSE. `latticegate-jose` gets no algorithm, no JWK form and no
   thumbprint for SLH-DSA; a JWS or JWK naming one of the two algorithms of
   draft-ietf-cose-sphincs-plus-11 (*SLH-DSA for JOSE and COSE*,
   2026-11-19), `SLH-DSA-SHA2-128s` and `SLH-DSA-SHAKE-128s`, is refused
   like any unknown algorithm (`crates/jose/tests/verifier.rs` and
   `tests/jwk.rs` pin it). The command line refuses `--format jwk`, `jwk`
   and every `jwt` command for an SLH-DSA key, and says to use `sign` and
   `verify` for detached signatures and ML-DSA for tokens. **This changes
   when** an RFC defines SLH-DSA for JOSE and IANA registers its
   identifiers in the JOSE registries; even then only the SHAKE sets the
   RFC names could be implemented here.
4. **The command line.** `keygen --alg SLH-DSA-SHAKE-…` (PEM by default,
   or hex), `sign` and `verify` with context strings, the same exit codes
   and `--json` members as ML-DSA (JSON schema 1 is unchanged), a warning
   before an "s"-set signature that it takes about a second, and the
   signature's size. SLH-DSA has no streaming interface, so `sign` and
   `verify` read the message into memory, up to 1 GiB.
5. **Policy profiles.** Every profile says in `[[signatures.detached]]`
   what it permits for SLH-DSA, with the source quoted
   ([research G7](../research/G7-slh-dsa-in-the-profile-sources.md)):
   `nist-default` permits the six sets (FIPS 205; NIST IR 8547, Table 3;
   OMB M-26-15, Appendix A), `pq-web` and `compat` permit them (FIPS 205 and
   NIST IR 8547, this project's judgement), `eu-hybrid` permits the 192 and
   256 sets and denies the 128 sets (BSI TR-02102-1, Table 5.6 recommends
   categories 3 and 5 only; ANSSI calls SPHINCS+ "a relevant and
   conservative option"), and `cnsa2-strict` and `cnsa2-transitional` deny
   all six (the CNSA 2.0 FAQ v2.2: SLH-DSA "is not approved for any use in
   NSS"). A set no rule names is denied; a source that does not address
   SLH-DSA allows nothing. SLH-DSA is in no token budget: `latticegate
   doctor` and `policy check` explain that it is for detached signatures
   and put its signature against the same header and cookie limits.
6. **Not in the npm package or the WebAssembly build, for now.** The
   module would grow by the SLH-DSA code for a use the package does not
   have (its signing is for tokens, and SLH-DSA has no JOSE form), and the
   signing time of the "s" sets in WebAssembly, where every operation runs
   on the page's or the worker's thread, has not been measured. This
   changes when a JavaScript use is asked for that tokens do not cover
   (signing files in Node.js, say), with the module size and the
   WebAssembly signing time measured and stated, or when SLH-DSA gets a
   JOSE identifier (decision 3). `docs/parity.md` records the gap.
7. **When SLH-DSA is the right choice** is section 4 above; the
   `latticegate` README and the recipe for signing bytes link to it.

## Consequences

- There is a second signature family to move to, with its own primitive,
  vectors, constant-time checks and differential tests. It shares SHAKE256
  with ML-DSA: a flaw in `latticegate-keccak` would affect both.
- Users who need the SHA-2 parameter sets must use another implementation
  until SHA-2 is decided; the documentation says so.
- Continuous integration gains time on every change to a primitive: about
  20 minutes of Valgrind per architecture for SLH-DSA, the crate's
  assurance job (about 20 runner-minutes, beside the others) and the long
  vectors; and, weekly, the Valgrind run with an "s"-set signature.
- Part 2 is decided (section 6): `latticegate` and the command line offer
  SLH-DSA behind a feature, for detached signatures only.

## Alternatives considered

- **Wrap an existing implementation** (RustCrypto `slh-dsa` or `fips205`)
  behind the backend seam. Rejected for the reasons of ADR 0002: neither is
  audited, neither is checked for constant-time behaviour on compiled code
  the way the primitives here are, and depending on one would add a
  dependency tree to the primitives. Both serve as differential-testing
  oracles instead (`interop/`).
- **All twelve parameter sets, with a SHA-2 dependency** (for example
  RustCrypto `sha2`). Deferred, not rejected: it needs a decision record
  about dependencies of the primitives, which this one does not make.
- **The SP 800-230 `-24` sets**, whose 3,856-byte signatures would fit an
  nginx header. Rejected while the document is a draft; a per-key signature
  limit is also a state this project does not track.
