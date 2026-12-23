---
title: Cross-implementation tests
status: living document
date: 2026-12-08
---

# Cross-implementation tests

Evidence, re-runnable by anyone, that `latticegate-mlkem` (FIPS 203),
`latticegate-mldsa` (FIPS 204) and `latticegate-slhdsa` (FIPS 205, the six
SHAKE parameter sets) compute the same bytes and reach the same verdicts as
independently written implementations, on tens of thousands of inputs per
run (SLH-DSA, whose signing takes up to a second, on a few hundred).

```sh
scripts/interop.sh                               # everything, a few minutes
LATTICEGATE_INTEROP_SCALE=20 scripts/interop.sh  # 20 times as many cases
```

> [!warning] What this is and is not
> Agreement shows that on the inputs compared, latticegate gave the same
> bytes and verdicts as these implementations. It does not show the absence
> of bugs on inputs or rejection paths the harness does not reach (see
> [Not covered](#not-covered)); a misreading of the standard that every
> implementation shares would also pass, and so would a side-channel leak:
> these tests compare outputs, not timing. It is not an audit, not a FIPS
> 140-3 validation and not a proof of correctness. The primitives remain
> unaudited. [`mutants.sh`](mutants.sh) measures what the harness does catch:
> see [Mutation check](#mutation-check).

## Why differential testing

Known-answer tests check a few hundred fixed inputs. Bugs that survived them
in shipped code include missing reductions (wolfSSL `DILITHIUM_SMALL`),
partial comparisons in the Fujisaki-Okamoto transform (wolfSSL), hint
handling errors (RustCrypto `ml-dsa`, January 2026), and nonce/expansion bugs
that passed the KATs because the reference and optimised code shared them
(Dilithium "AABBCC"). Sources:
[research/04-implementation-security.md](../docs/research/04-implementation-security.md),
section 7. Comparing against independent code on large numbers of random and
adversarial inputs is the standard remedy, and it only works when the other
side really is independent.

## What is compared with what

### Rust oracles (`src/mlkem.rs`, `src/mldsa.rs`, `src/slhdsa.rs`)

Called in-process. Every case `i` of suite `mlkem768` (and so on) draws its
inputs from `SHAKE256("latticegate-interop/v1" ‖ 0 ‖ suite ‖ 0 ‖ LE64(i))`
(RustCrypto `shake`, not latticegate's own Keccak), so a failure can be re-run
alone from the line it prints:

```sh
CARGO_TARGET_DIR=target/interop cargo run --release \
    --manifest-path interop/Cargo.toml -- rust --only mlkem768 --case 1234
```

Cases 0 and 1 use all-zero and all-0xff seeds, messages and randomness
(for SLH-DSA: the seed SK.seed ‖ SK.prf ‖ PK.seed and the addrnd).

The exception is a row that involves AWS-LC's own randomness (key pairs it
generates, its encapsulations and its signatures; `aws-lc-rs` cannot take
injected randomness). Re-running such a case gives AWS-LC new random values,
so its failure line says "reproduce from the bytes printed here" and carries
the keys, ciphertexts or signatures involved instead of a `--case` command.

**ML-KEM**, all three parameter sets:

| Operation | What must agree |
| --- | --- |
| `keygen(seed)` | encapsulation key and expanded decapsulation key, byte for byte (Algorithm 16) |
| `encaps(ek, m)` deterministic | ciphertext and shared secret (Algorithm 17), also for mutated keys that pass the modulus check |
| decaps of a valid ciphertext | shared secret |
| decaps of a random ciphertext, of a ciphertext with one bit flipped | implicit-rejection secret `J(z‖c)` |
| encapsulation-key check, mutated keys | accept/reject verdict (Section 7.2); cases 0–11: a coefficient set to `q−1`, `q`, `q+1` or 4095 at the first, middle and last position; later cases: any bit, a coefficient forced into `[q, 4095]`, a coefficient set to `q−1` or 0, a bit of ρ, all random |
| expanded decapsulation-key check, mutated keys | accept/reject verdict (Section 7.3, and latticegate's relation check, which the harness computes itself from FIPS 203 with plain integer arithmetic: `s = NTT⁻¹(ŝ)` and `e = NTT⁻¹(t̂ − Â ∘ ŝ)` within `[−η1, η1]`); cases 0–11 and 12–23: the same twelve boundary values in ŝ and in the embedded ek (with a recomputed `H(ek)`); later cases: mutations of ŝ (any bit, a coefficient `≥ q`, a coefficient `q−1`), of the embedded ek (with and without a recomputed `H(ek)`), of `H(ek)` and of `z` |
| expanded decapsulation-key check, ŝ re-encoded at or above q | harness only: the case's key with one coefficient `v` of ŝ written as `v + q` (the same key modulo q, so the relation check holds) must be refused by the range check on ŝ |
| expanded decapsulation-key check, ŝ zero re-encoded as q | harness only: in a case whose key has a coefficient of ŝ equal to 0 (about one in five), `q` itself written over it must be refused (a bound off by one accepts it) |
| expanded decapsulation-key check, one coefficient of s or e at the edge of the range | harness only, every eighth case: the key with one coefficient of `s`, then of `e`, set to `±(η1 + 1)` (refused) and to `±η1` (accepted), `ŝ`, `t̂ = Â ∘ ŝ + ê` and `H(ek)` recomputed by the harness; latticegate and the harness's relation must both give that verdict |
| decaps with a mutated key that both sides accept | shared secret, for the valid and the random ciphertext |
| key pair generated by AWS-LC | latticegate imports the expanded key and derives the same ek |
| decaps of the other side's random encapsulation | AWS-LC encapsulates (randomly) to latticegate's key and to its own; latticegate decapsulates |
| accumulated known-answer digests | see [below](#accumulated-digests) |

Each mutated-key verdict is also checked against the checks of FIPS 203
Sections 7.2 and 7.3 computed by the harness itself (row "FIPS 203 input
checks (computed by the harness)").

**ML-DSA**, all three parameter sets:

| Operation | What must agree |
| --- | --- |
| `keygen(seed)` | public key and expanded private key, byte for byte |
| sign deterministic (rnd = 0³²), empty context and 1–255-byte contexts | signature; messages of 0, 1, 135–138 bytes, up to 8 KiB, constant and random |
| sign hedged with an injected rnd | signature, through each oracle's own hedged signing path |
| `Sign_internal(M′, rnd)` | signature |
| verification of latticegate's signatures | every oracle accepts (3 signatures per case) |
| latticegate verifies the oracle's signatures | signatures each oracle produced with its own signing path and its own (or a fresh) rnd |
| verify verdict, mutated signature | any bit, a bit of c̃, a z byte set to 0x00/0xff, a random hint area. Every verifier rejects almost all of these through the c̃ comparison alone, so this row says little about decoding |
| verify verdict, malformed hint encoding | a hint count above ω, decreasing hint counts, a non-zero padding index, an index overwritten by its predecessor (Algorithm 21, lines 4, 9 and 16–19); together with the previous row, 3 mutations per case |
| verify verdict, non-canonical hint encoding (same h) | up to 2 per case: one index duplicated, or two adjacent indices swapped, so that the decoded h and hence c̃ are unchanged and only Algorithm 21, line 9 ("indices strictly increasing", the check whose regression was the RustCrypto hint bug) rejects the signature |
| verify verdict, mutated public key | one bit flipped (this changes `tr = H(pk)`, so every verifier rejects) |
| verify verdict, Wycheproof ML-DSA verify vectors | every C2SP Wycheproof `mldsa_*_verify_test.json` vector (`vectors/wycheproof/`, pinned in [vectors/README.md](../vectors/README.md)): z at and beyond `γ1 − β` with a matching c̃, hint encodings at and beyond ω, 256-byte contexts, wrong lengths. latticegate must give the file's expected result and every oracle latticegate's verdict |
| context longer than 255 bytes | 256–555-byte contexts: signing (pure and HashML-DSA) must fail on every side, and every verifier must reject a signature (made by fips204) of `ctx[w..] ‖ M` under `ctx[..w]`, `w = |ctx| mod 256`, which a verifier that truncates the context length to one byte would accept |
| HashML-DSA | signature with injected rnd and verification both ways; fips204 over all 12 pre-hash functions (rotating), libcrux over SHAKE128. The OID and the digest of a real message come from the harness's own table (`harness_prehash` in `src/mldsa.rs`: RustCrypto `sha2`, `sha3` and `shake`, OIDs from RFC 5754, RFC 8702 and the NIST object register, checked against `fips204::pre_hash`), never from latticegate; row "HashML-DSA OID and digest length" compares latticegate's with them. latticegate signs and verifies through its `hazmat` `sign_prehashed_unchecked` and `verify_prehashed_unchecked`, because its default API refuses a function weaker than the parameter set (FIPS 204, Section 5.4) and the comparison pairs every function, and SHAKE128, with every set |
| external μ | signature on a μ computed by latticegate and verification of it |

Row "FIPS 204 expectation (checked by the harness)" records that latticegate
rejected every mutated signature and key and every non-canonical hint
encoding (FIPS 204 encodings are unique, so an accepted mutation would be a
forgery), refused every context longer than 255 bytes, used the same
pre-hash OIDs and digest lengths as the harness's table, and that signing an
external μ gives the same signature as signing the message.

**SLH-DSA**, the six SHAKE parameter sets (suites `slhdsa-shake-128s` …
`slhdsa-shake-256f`; latticegate does not implement the SHA2 sets), against
RustCrypto `slh-dsa` and `fips205`. An "s" signature takes about a second and
one case signs 18 times, so the default is **40 cases per "f" set and
4 per "s" set**. These suites run on a pool of threads beside the ML-KEM and
ML-DSA suites; every case writes its own report, and the reports are merged
in case order.

| Operation | What must agree |
| --- | --- |
| `keygen(SK.seed, SK.prf, PK.seed)` | public key and 4n-byte private key SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root, byte for byte (Algorithm 18) |
| private-key check, valid and mutated keys | the check of Section 3.1 (PK.root recomputed from SK.seed and PK.seed) on the valid key and on one with a bit flipped in SK.seed, SK.prf, PK.seed or PK.root (by case); only an SK.prf change passes, since nothing else depends on SK.prf. fips205 makes the same check on import; RustCrypto (and circl and Node, below) import any 4n bytes, so their verdict is whether a signature made with the key verifies under the key's own public part, which fails exactly when PK.root does not match |
| sign deterministic (opt_rand = PK.seed), empty context and 1–255-byte contexts | signature; messages of 0 bytes to 8 KiB |
| sign hedged with an injected addrnd | signature, through each oracle's own hedged path (RustCrypto `try_sign_with_context` with `Some(addrnd)`, fips205 `try_sign_with_rng`) |
| `slh_sign_internal(M′, addrnd)` | signature (Algorithm 19): deterministic in even cases, with an addrnd in odd ones; both oracles also verify it through their internal verification |
| verification of latticegate's signatures | every oracle accepts (3 pure signatures and 1 internal one per case) |
| latticegate verifies the oracle's signatures | each oracle signs with an addrnd that latticegate never used |
| verify verdict, mutated signature | one bit flipped in R, in the FORS signature, in the hypertree signature and in the last byte (the top XMSS authentication path); the signature truncated by 1 to n bytes and extended by 1 to n bytes. Every verifier must reject all of them |
| verify verdict, wrong message, context, key or mode | a valid signature checked against the message with one bit flipped, a changed context (a byte added, removed or flipped), the public key with one bit flipped in PK.seed or in PK.root, and a HashSLH-DSA signature checked as a pure one. Every verifier must reject all of them |
| context longer than 255 bytes | 256–555-byte contexts: signing (pure and HashSLH-DSA) must fail on every side, and every verifier must reject the signature of `ctx[w..] ‖ M` under `ctx[..w]`, `w = |ctx| mod 256`, made by RustCrypto through `slh_sign_internal` (the harness checks that it is valid there) |
| HashSLH-DSA | signature (deterministic in even cases, an injected addrnd in odd ones) and verification both ways with fips205, over all 12 pre-hash functions (rotating), with the OID and digest from the harness's own table (`harness_digest` in `src/slhdsa.rs`, the table used for HashML-DSA); RustCrypto `slh-dsa` 0.2.0 has no HashSLH-DSA |

Row "FIPS 205 expectation (checked by the harness)" records that latticegate
rejected every mutated signature and wrong input (an accepted one would be a
forgery), refused every context longer than 255 bytes, accepted exactly the
private keys that Section 3.1 accepts, and used the harness's pre-hash OIDs
and digest lengths. One case reproduces alone with
`latticegate-interop rust --only slhdsa-shake-128s --case N`.

### Go standard library and circl (`go/main.go`, `go/slhdsa.go`)

`crypto/mlkem` with `crypto/mlkem/mlkemtest` (Go 1.26), ML-KEM-768 and
ML-KEM-1024, through JSON case files in both directions:

* latticegate → Go: seeds, expected encapsulation keys, deterministic
  encapsulations (`mlkemtest.Encapsulate768/1024`), decapsulation of valid,
  random and bit-flipped ciphertexts, and mutated-key verdicts;
* Go → latticegate: key pairs from `GenerateKey768/1024` (exported as seeds),
  deterministic and random encapsulations, implicit-rejection values and
  mutated-key verdicts, all recomputed by latticegate.

Go 1.26 has no ML-KEM-512, and **ML-DSA is not in the public standard library
of Go 1.26**; the program reports both as not supported and does not reach
into `crypto/internal`.

**SLH-DSA** through Cloudflare circl's `sign/slhdsa` (`go/slhdsa.go`; circl
v1.6.5 is the program's only direct dependency outside the standard
library, pinned in `go/go.mod` and `go/go.sum`), the six SHAKE sets, 8 cases
per "f" set and 2 per "s" set in each direction:

* latticegate → Go: circl derives the key pair from the seed (`GenerateKey`
  reads SK.seed, SK.prf and PK.seed from the reader, in that order) and
  compares the public and the 4n-byte private key; it recomputes the
  deterministic signature, the hedged signature with the same addrnd
  (`SignRandomized`) and the deterministic HashSLH-DSA signature byte for
  byte, computing PH(M) itself with Go's `crypto/sha256`, `crypto/sha512` and
  `crypto/sha3` (and circl's SHAKE), verifies them, and gives its verdicts on
  the mutated signatures and inputs and on the mutated private key;
* Go → latticegate: key pairs from `GenerateKey` with `crypto/rand`, the same
  three signatures, mutations of circl's signature and a mutated private
  key, all with circl's verdicts; latticegate recomputes every value.

### Node.js (`node/interop.mjs`)

`node:crypto` (Node 26, OpenSSL 3.5), all three parameter sets of ML-KEM and
ML-DSA and the six SHAKE sets of SLH-DSA, same file format in both
directions. Keys travel as seeds
(`raw-seed`) and raw public keys (`raw-public`). Node cannot encapsulate or
sign deterministically, so in the Node → latticegate direction the
encapsulations and signatures are random and latticegate decapsulates and
verifies them; in the other direction Node decapsulates latticegate's
ciphertexts and verifies its deterministic signatures, with empty and
non-empty contexts, and reports its verdicts on mutated keys and signatures.

SLH-DSA keys have no seed format in Node. Node imports latticegate's public
key as SPKI and its 4n-byte private key as PKCS#8 (a `OneAsymmetricKey` whose
privateKey OCTET STRING holds the raw 4n bytes), both DER-encoded by the
script with the RFC 9909 OIDs 2.16.840.1.101.3.4.3.26 to .31; row "SPKI and
PKCS#8 DER of its keys = RFC 9909 encoding" checks that OpenSSL's own export
of the same raw keys is byte-identical. In the latticegate → Node direction
Node verifies the deterministic and the hedged signature, signs with
latticegate's private key and verifies that signature under latticegate's
public key (which holds only if PK.root is the root that SK.seed and PK.seed
generate), and gives its verdicts on the mutations and on the mutated
private key. Node imports any 4n bytes without the Section 3.1 check
(checked: a key with one PK.root bit flipped imports, and its signatures do
not verify), so its verdict on a private key is sign-then-verify, as for
RustCrypto and circl. In the Node → latticegate direction Node generates key
pairs and exports the 4n-byte private key (`raw-private`); latticegate
derives the key pair from its first 3n bytes and must reproduce both keys
byte for byte, then verifies Node's hedged signatures and recomputes the
mutation and private-key verdicts. Node cannot sign SLH-DSA
deterministically or with an injected addrnd (`crypto.sign` does not expose
OpenSSL's deterministic mode: two signatures of the same message differ),
and has no HashSLH-DSA; those rows are `n/s`.

### Tokens and JWKs across the three kits (`go-tokens/`, `src/tokens.rs`, `node/tokens.mjs`)

Step 4 of `scripts/interop.sh`, and the only one that compares whole tokens
rather than primitives: the Go module (`go/`, through `go-tokens`, which uses
nothing but its public API), latticegate-jose (`src/tokens.rs`) and the npm
package (`node/tokens.mjs`, on the build in `packages/latticegate/dist`)
each emit a case file, and each of the other two checks it. The three
verifiers share their rules and error codes by design; this step shows that
they also read each other's encodings alike (JSON with non-ASCII, escapes,
U+2028 and nesting in the claims; base64url; AKP JWKs; RFC 9964
thumbprints) and refuse the same broken tokens with the same codes.

A case file (`latticegate-token-cases/v1`) holds the producer's name; the
`issuer`, `audience` and fixed `now` every checker verifies with (all three
ML-DSA algorithms allowed, `typ` `at+jwt` required); `keys`, each with
`algorithm`, `private_jwk`, `public_jwk` and `thumbprint`; `jwks`, the JWK
Set of all public keys; and `tokens`, each with `algorithm`, `case`,
`mutation`, the compact `token`, `expect` (`accept`, or the `ERR_*` code a
verifier must give) and, for a valid token, `sub`. Per key there is one
valid access token (with claims that exercise the JSON encoders: non-ASCII,
quotes, backslashes, U+2028, nested arrays and objects, a float) and 19
mutations: the signature's last byte flipped and the payload changed, both
`ERR_JWT_SIGNATURE_INVALID`; `alg` switched to another ML-DSA set and `kid`
unknown, `ERR_JWT_KEY_NOT_FOUND`; `alg` `none`, `ERR_JWT_ALGORITHM_NOT_ALLOWED`;
five parts and an appended `=`, `ERR_JWT_MALFORMED`; a token over 16,384
bytes, `ERR_JWT_TOO_LARGE`; and tokens signed over a header or claims a
verifier must refuse: expired, another audience, another issuer, `typ`
`JWT`, a claim named twice, `exp` a string, no `exp`, `nbf` and `iat` in the
future, `crit` naming an unknown extension, and `b64` false.

The checker imports every public JWK (its thumbprint must be the
producer's, and its `kid`), every private JWK (the public key derived from
its seed must be `pub`) and the JWK Set (every key), then verifies every
token, and writes a results file (`latticegate-token-results/v1`: the
producer, the checker, one row per kind of check with its agreements and
disagreements, and each disagreement in words). `node node/tokens.mjs
matrix` prints all six directions. Default: 4 keys per parameter set and
producer, so 240 tokens per producer and direction;
`LATTICEGATE_INTEROP_SCALE` multiplies the keys.

The Python package (`python/tokens.py`, on `bindings/python`, which
reaches the Rust core through PyO3 and has its own JSON, base64url and
remote JWK Set code around it) is a fourth producer and checker, so the
matrix has twelve directions. `scripts/interop.sh` builds the package into a
virtual environment with `python3` (3.11 or later) and pip, or uses the
interpreter `LATTICEGATE_INTEROP_PYTHON` names.

```sh
LATTICEGATE_INTEROP_ONLY=tokens scripts/interop.sh   # this step alone, after pnpm --filter latticegate build
```

### The `latticegate` API with each backend (`src/backend.rs`)

The suites above test the first-party primitives directly. The `backend`
step tests the public API of the `latticegate` crate, with the backend it
was built with, as the implementation under test (issue #39,
[ADR 0016](../docs/decisions/0016-a-second-backend-aws-lc.md)):
`scripts/interop.sh` runs it (step 5) with the first-party backend after
the Rust oracles, and `LATTICEGATE_INTEROP_BACKEND=aws-lc scripts/interop.sh`
builds this package with its `backend-aws-lc` feature and runs only this
step and the token step (step 4), with AWS-LC as the backend of
`latticegate` and of the Rust side of the token step (latticegate-jose then
signs and verifies in AWS-LC; tokens are pure ML-DSA with the empty context,
which AWS-LC does). Steps 1 to 3 test the first-party primitives, which no
backend changes, and do not run then. With `LATTICEGATE_INTEROP_ONLY=tokens`
as well, only the token step runs, on AWS-LC. 200 cases per parameter set:

| Operation | What must agree |
| --- | --- |
| `latticegate API: keygen(seed): public key` | `SigningKey::from_seed` against the first-party primitive, RustCrypto and fips204 |
| `latticegate API: its hedged signatures verify` | the API's signature (empty context; random under AWS-LC) verifies under the first-party primitive, RustCrypto, libcrux and fips204 |
| `latticegate API: verifies the other's signatures` | the API verifies signatures of the first-party primitive, RustCrypto, libcrux and fips204 |
| `latticegate API: verdict on a mutated signature` | one flipped bit: the API, the first-party primitive and fips204 all reject |
| `latticegate API: keygen(seed): encapsulation key` | `DecapsulationKey::from_seed` against the first-party primitive and RustCrypto; `n/s` under AWS-LC, which refuses ML-KEM seeds |
| `latticegate API: expanded-key import: encapsulation key` | under AWS-LC: the first-party primitive's expanded key imports and gives the same encapsulation key |
| `latticegate API: its encapsulations decapsulate` | the API's (random) encapsulation decapsulates to the same secret under the first-party primitive, RustCrypto, libcrux and fips203 |
| `latticegate API: decapsulates the other's ciphertexts` | deterministic encapsulations of the first-party primitive, libcrux and fips203 |
| `latticegate API: implicit rejection (modified ciphertext)` | the same rejection secret as the first-party primitive and libcrux |
| `latticegate API: encapsulation-key check verdict` | an encapsulation key with a coefficient at or above q: the API's verdict equals the Section 7.2 check computed by the harness |

Result on 2026-12-09 (aarch64-apple-darwin): no disagreements with either
backend, 15000 agreeing cases in 75 rows with the first-party backend and
14400 with AWS-LC (whose ML-KEM key-generation row is `n/s`).

## Versions tested

| Implementation | Version | Notes |
| --- | --- | --- |
| RustCrypto `ml-kem` | 0.3.5 | feature `hazmat` (deterministic encapsulation) |
| RustCrypto `ml-dsa` | 0.1.3 | default features |
| Cryspen `libcrux-ml-kem` | 0.0.12 | portable code only (no `simd128`/`simd256` feature) |
| Cryspen `libcrux-ml-dsa` | 0.0.12 | feature `acvp` (Sign_internal); portable code only |
| integritychain `fips203` | 0.5.0 | |
| integritychain `fips204` | 0.5.2 | feature `acvp-internal` |
| RustCrypto `slh-dsa` | 0.2.0 | default features; `slh_keygen_internal`, `slh_sign_internal` and `slh_verify_internal` are public but `doc(hidden)` ("for KAT validation") |
| integritychain `fips205` | 0.5.0 | feature `acvp-internal` (`sign_internal`, `verify_internal`) |
| Cloudflare circl | v1.6.5 | Go module, `sign/slhdsa`; pinned in `go/go.mod` and `go/go.sum`, with golang.org/x/crypto v0.54.0 and golang.org/x/sys v0.47.0 as indirect dependencies |
| `aws-lc-rs` | 1.20.0, `aws-lc-sys` 0.48.0 | ML-DSA through the now-stable `aws_lc_rs::signature` API (the `unstable::signature` module is a deprecated alias in 1.20.0; the `unstable` feature is not enabled) |
| Go | go1.26.0 darwin/arm64 | `crypto/mlkem`, `crypto/mlkem/mlkemtest`; `crypto/sha256`, `crypto/sha512`, `crypto/sha3` for the HashSLH-DSA pre-hashes |
| Node.js | v26.13.0 with OpenSSL 3.5.9 | `node:crypto` (ML-KEM, ML-DSA, SLH-DSA) |

The Rust oracles are pinned with `=` in [Cargo.toml](Cargo.toml), and
[Cargo.lock](Cargo.lock) is committed. This package has its own empty
`[workspace]` table, so none of these libraries enters the main workspace's
dependency graph or lockfile. `latticegate-interop versions` prints the list.

## How independent are they?

Two forks of the same code are one oracle, not two (KyberSlash and Clangover
spread through every fork of the pq-crystals reference code; see
[research/03-implementations-landscape.md](../docs/research/03-implementations-landscape.md),
Q5).

* **latticegate** was written from the text of FIPS 203 and FIPS 204 by AI
  agents ([docs/ai-assistance.md](../docs/ai-assistance.md)); it shares no
  code with any oracle. Its own crates already contained narrower
  differential checks against `fips203`, `fips204` and libcrux
  (`crates/mldsa/tools/xcheck`, `crates/mlkem/cross-check`); this package
  widens them to more oracles and operations.
* **RustCrypto**, **fips203/fips204** and **Go** are separate code bases
  written in their own style; Go's ML-KEM comes from the
  `filippo.io/mlkem768` line, which the research report names as written
  from scratch.
* **libcrux** is Cryspen's code, partly extracted to and verified in F\*
  (with the caveats in the research report).
* **AWS-LC** takes ML-KEM from mlkem-native and ML-DSA from mldsa-native.
  These descend from the pq-crystals reference implementations (not
  verified in this work beyond the research report's description).
* **Node.js** uses OpenSSL's ML-KEM and ML-DSA. Its lineage (in particular
  whether OpenSSL's ML-KEM derives from BoringSSL's) was not verified here.
* **SLH-DSA**: RustCrypto `slh-dsa`, `fips205` and circl are three
  separately written code bases (two in Rust with different structure, one
  in Go), and OpenSSL's SLH-DSA (through Node.js) is a fourth; where each
  comes from beyond its own repository was not verified here.
  latticegate-slhdsa was written from the text of FIPS 205 and shares no
  code with any of them.

So the strongest evidence is agreement among implementations that are known
to be separate code bases (RustCrypto, fips203/fips204, Go, libcrux); AWS-LC
and OpenSSL add the reference-derived lineage. Every implementation here was
tested against the same NIST ACVP and Wycheproof vectors, which is a shared
dependency of a different kind.

## Accumulated digests

`crates/mlkem/tests/accumulated.rs` runs Go's `TestAccumulated` procedure.
For ML-KEM-768 its digests are Go's published values; for ML-KEM-512 and
ML-KEM-1024 none are published, and latticegate pinned values it computed
itself. Before this harness, the programs in `crates/mlkem/cross-check/` had
reproduced the ML-KEM-1024 values with Go 1.26.0 and OpenSSL 3.6.5, and the
ML-KEM-512 values with OpenSSL 3.6.5 only (Go has no ML-KEM-512).
`src/accumulated.rs` runs the same procedure, with SHAKE128 from RustCrypto
`shake`, through RustCrypto `ml-kem`, libcrux and `fips203`. All three
reproduce every pinned digest, which adds three implementations to both
sets; for ML-KEM-512 it is the first confirmation beyond OpenSSL:

| Parameter set | Iterations | Digest (first 32 bytes of the accumulator) | Reproduced by |
| --- | --- | --- | --- |
| ML-KEM-512 | 100 | `86b1b4703b8ffef6f7f3290c6dbce4ad954498a0673ded401a94828e8c519a59` | RustCrypto, libcrux, fips203 |
| ML-KEM-512 | 10 000 | `e0112db334d4240ca6feed5b0beab1318925edd4ff7d840c2ebe6d61971fc14c` | RustCrypto, libcrux, fips203 |
| ML-KEM-512 | 1 000 000 | `a3e16deb5dc7fb037a72f0642975a220270bc2adc80718fb97f7de91c3caa6f1` | RustCrypto, libcrux, fips203 |
| ML-KEM-768 | 100 | `1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415` (Go's published value) | RustCrypto, libcrux, fips203 |
| ML-KEM-768 | 10 000 | `8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc` (Go's published value) | RustCrypto, libcrux, fips203 |
| ML-KEM-768 | 1 000 000 | `424bf8f0e8ae99b78d788a6e2e8e9cdaf9773fc0c08a6f433507cb559edfd0f0` (Go's published value) | RustCrypto, libcrux, fips203 |
| ML-KEM-1024 | 100 | `800018fec3e2723f73f1d657fe239b4d5d8782efaade297e8cd448e54cc2ac00` | RustCrypto, libcrux, fips203 |
| ML-KEM-1024 | 10 000 | `f1a3925c9cf8538bb104c56efb2f5ecb74cc3df25087460b73f6c873e96bcb6a` | RustCrypto, libcrux, fips203 |
| ML-KEM-1024 | 1 000 000 | `2254e1f80327f405dd4c8c35ab3234c66c4b7b66360324b06caea551235ceab2` | RustCrypto, libcrux, fips203 |

The 1 000 000-iteration runs (all three parameter sets, four
implementations) took 39 minutes on the aarch64-apple-darwin machine that
produced the matrix below, on 2026-12-04, and run only with
`LATTICEGATE_INTEROP_ACCUMULATED_MILLION=1`. AWS-LC cannot run the
procedure (no seed import, no deterministic encapsulation through
`aws-lc-rs`). The ML-DSA accumulated digests need no confirmation here: they
are C2SP CCTV's published values.

## Documented differences

One kind of difference is expected and counted as `+N doc`, not as a
failure: **latticegate rejects expanded ML-KEM decapsulation keys that FIPS
203 Section 7.3 accepts**, namely keys with a coefficient of ŝ at or above
`q`, whose embedded encapsulation key fails the Section 7.2 modulus check
while `H(ek)` matches, or whose ŝ does not belong to the embedded
encapsulation key (the relation check of
[ADR 0021](../docs/decisions/0021-expanded-ml-kem-key-import-check.md),
computed independently by the harness). This is documented in
[crates/mlkem/README.md](../crates/mlkem/README.md) ("Expanded-key
import"). The oracles differ among themselves here: fips203 makes
latticegate's range checks but not the relation check; RustCrypto checks the
embedded key's modulus but not ŝ; libcrux (`validate_private_key`) checks
only the hash, as Section 7.3 requires, and AWS-LC behaved the same way on
every mutated key (its verdict here is whether `aws-lc-rs` decapsulates with
the key, since `DecapsulationKey::new` checks only the length). Since the
relation check, almost every mutation of ŝ or of the embedded key (with a
recomputed `H(ek)`) is such a difference, so the `doc` counts of that row
grew and the row "decaps with a mutated decapsulation key both accept"
shrank to the mutations of `z` (2026-12-09, default counts: for ML-KEM-512,
RustCrypto `ok 2522 +2478 doc`, libcrux and AWS-LC `ok 1867 +3133 doc`,
fips203 `ok 3190 +1810 doc`, the harness `ok 5000`; 1246 decapsulations
with keys both accept). Any other difference is a `DISAGREED` failure.

## Running

```sh
scripts/interop.sh
```

builds this package (`CARGO_TARGET_DIR=target/interop`), runs the Rust
oracles and the accumulated digests, writes latticegate's case file, runs the
Go program and the Node script in both directions, and prints one matrix.
Exit status 0 means every comparison agreed, 1 a disagreement (printed below
the matrix with the input that reproduces it), 2 a step that could not run:
a build or emit failure, or a comparison step that crashed or exited without
writing its results file (the Go program and the Node script exit with 2 on
any error of their own, so a crash is never counted as a disagreement).
Case files and per-step results stay in `target/interop/results/`; the Go and
Node cases use operating-system randomness, so a failure there is reproduced
from the saved case file rather than from a seed.

| Variable | Effect |
| --- | --- |
| `LATTICEGATE_INTEROP_SCALE=N` | multiplies every case count (default: 5000 ML-KEM and 1000 ML-DSA cases per parameter set for the Rust oracles, 200 and 100 per set in the file exchange, 200 cases per set from Go and Node; SLH-DSA: 40 cases per "f" set and 4 per "s" set for the Rust oracles, 8 and 2 in each direction of the file exchange) |
| `LATTICEGATE_INTEROP_ACCUMULATED_MILLION=1` | adds the 1 000 000-iteration accumulated digests |
| `LATTICEGATE_INTEROP_SKIP="go node"` | skips a toolchain that is not installed (otherwise its absence is an error); `tokens` skips step 4 |
| `LATTICEGATE_INTEROP_ONLY=tokens` | runs step 4 only: tokens and JWKs across the Go module, latticegate-jose and the npm package (needs Go 1.27, Node.js and `pnpm --filter latticegate build`) |
| `LATTICEGATE_INTEROP_BACKEND=aws-lc` | builds `latticegate` and `latticegate-jose` with the AWS-LC backend and runs steps 4 and 5 only (default `native`: the first-party backend, in a full run) |

The individual steps:

```sh
cd interop
cargo run --release -- rust [--only SUITE] [--case N] [--out FILE]
cargo run --release -- emit --out cases.json
(cd go && go run . check ../cases.json go-results.json && go run . emit go-cases.json 200 8 2)
node node/interop.mjs check cases.json node-results.json
cargo run --release -- check --input go/go-cases.json --out go-emitted.json
cargo run --release -- matrix go-results.json go-emitted.json
```

`cargo test` (from this directory) runs the same suites at small case
counts (including the 24 boundary cases of every ML-KEM suite, all
Wycheproof verify vectors, and two cases of every SLH-DSA "f" set and one of
every "s" set), plus tests that the exchange path can fail
(corrupted expected values must be reported, malformed entries count as
disagreements), fixed-input witnesses for the rejection paths of
`tests/targeted_rejections.rs`, and a randomized test that feeds arbitrary
bytes, arbitrary field contents (SLH-DSA mutation edits included) and
extreme counts to every parser of case and results files. A test also checks
that the Go program and the Node script use the SLH-DSA row names and
parameter tables of `src/slhdsa.rs`.

## Mutation check

`interop/mutants.sh` shows that the in-process suites fail when latticegate
is wrong. It copies the primitive crates and this package to a temporary
directory (the repository is not touched), puts one known one-line bug at a
time into the copy, rebuilds, and runs the suite that should catch it; exit
status 1 if any mutant survives. It is not part of `scripts/interop.sh`.

Result on 2026-12-04 (aarch64-apple-darwin, default case counts, about
3.5 minutes with a warm build cache): every mutant caught. Again on
2026-12-09, after the relation check of ADR 0021 and with the
`latticegate`, `latticegate-jose` and `latticegate-dit` crates added to the
copy (the harness depends on them since the `backend` and token steps):
every one of the 13 mutants caught, with the counts below. The relation
check also refuses a coefficient of ŝ set to q in the mutated keys (it
changes ŝ modulo q), so the original ŝ mutant (accepts exactly `q`) is
caught by the row of ŝ zero re-encoded as `q`, and the coarser one (accepts
every 12-bit value) by the row of ŝ re-encoded at or above `q`. The three
relation-range mutants are caught by the row of one coefficient at the
edge of the range.

| Mutant (one line in the copy of the primitive) | Suite | Disagreements |
| --- | --- | --- |
| ML-KEM decapsulation compares `c` and `c′` except the last 32 bytes | `mlkem512` | 624 |
| ML-KEM ŝ import accepts a coefficient equal to `q` | `mlkem768` | 1047 |
| ML-KEM ŝ import accepts a coefficient at or above `q` | `mlkem768` | 6036 |
| ML-KEM import without the `e` half of the relation check | `mlkem512` | 1851 |
| ML-KEM relation check range widened by one (`η1 + 1`) | `mlkem512` | 2500 |
| ML-KEM relation check range one larger at the top (`[−η1, η1 + 1]`) | `mlkem1024` | 1250 |
| ML-KEM relation check with `η1 = 3` for every parameter set | `mlkem768` | 2500 |
| ML-DSA HintBitUnpack accepts repeated indices (Algorithm 21, line 9) | `mldsa44` | 4980 |
| ML-DSA HintBitUnpack ignores non-zero padding (lines 16–19) | `mldsa44` | 1885 |
| ML-DSA SHA2-224 pre-hash OID with a wrong last arc | `mldsa44` | 336 |
| ML-DSA context length truncated to one byte | `mldsa65` | 12000 |
| ML-DSA signing `r0` rejection bound off by one | `mldsa44` | 172 |
| ML-DSA verification without the ‖z‖∞ check | `wycheproof` | 635 |

Before the review fixes of 2026-12-04, the ŝ, line-9, OID, context-length
and z-norm mutants passed a full default run with no disagreement. Before
the edge-of-range and zero-as-`q` rows were added (2026-12-09), no case
exercised the edge of the relation's range, and the exact-`q` mutant was
caught only when a re-encoded coefficient happened to be 0.
Thirteen mutants are a sample, not a proof that every one-line bug is
caught. There
is no SLH-DSA mutant yet; the script copies `crates/slhdsa` only because the
harness depends on it.

## Current matrix

Produced by `scripts/interop.sh` with the default case counts on
2026-12-08 (aarch64-apple-darwin, rustc 1.96.0, go1.26.0, Node v26.13.0 with
OpenSSL 3.5.9, circl v1.6.5), in 374 seconds on a machine that was running
another build at the same time (load average about 90; the ML-KEM and ML-DSA
part took about two minutes on an idle machine on 2026-12-04, and the
SLH-DSA suites run beside it on a thread pool, 67 seconds here). Last line
of the run: "No disagreements (878453 agreeing cases in 797 rows)."
(each count is one comparison; the reasons for every `n/s` and the note on
`doc` are printed below the matrix by the script and summarised in this
README). Go and Node counts add both directions of the exchange. The matrix
predates the relation check of ADR 0021: its expanded decapsulation-key
verdict row and the row of decapsulations with mutated keys now read as
given under [Documented differences](#documented-differences), and
the harness-only rows for ŝ re-encoded at or above q (`ok 5000` per
parameter set), for ŝ zero re-encoded as q (`ok 743`, `1036` and `1332`)
and for one coefficient at the edge of the range (`ok 5000`) are new; a
full run has not been repeated since.

```text
ML-KEM (operation / other implementation)          ML-KEM-512         ML-KEM-768         ML-KEM-1024
keygen(seed): encapsulation key
  RustCrypto ml-kem 0.3.4                          ok 5000            ok 5000            ok 5000
  libcrux-ml-kem 0.0.12                            ok 5000            ok 5000            ok 5000
  fips203 0.5.0                                    ok 5000            ok 5000            ok 5000
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  n/s                n/s                n/s
  Go standard library (go1.26.0)                   n/s                ok 400             ok 400
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)     ok 400             ok 400             ok 400
keygen(seed): expanded decapsulation key
  RustCrypto ml-kem 0.3.4                          ok 5000            ok 5000            ok 5000
  libcrux-ml-kem 0.0.12                            ok 5000            ok 5000            ok 5000
  fips203 0.5.0                                    ok 5000            ok 5000            ok 5000
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  n/s                n/s                n/s
encaps(ek, m) deterministic: ciphertext and K
  RustCrypto ml-kem 0.3.4                          ok 7943            ok 7944            ok 7952
  libcrux-ml-kem 0.0.12                            ok 7943            ok 7944            ok 7952
  fips203 0.5.0                                    ok 7943            ok 7944            ok 7952
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  n/s                n/s                n/s
  Go standard library (go1.26.0)                   n/s                ok 400             ok 400
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)     n/s                n/s                n/s
import key pair generated by the other side
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  ok 5000            ok 5000            ok 5000
decaps of the other side's random encapsulation
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  ok 10000           ok 10000           ok 10000
  Go standard library (go1.26.0)                   -                  ok 200             ok 200
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)     ok 200             ok 200             ok 200
decaps of a valid ciphertext
  RustCrypto ml-kem 0.3.4                          ok 5000            ok 5000            ok 5000
  libcrux-ml-kem 0.0.12                            ok 5000            ok 5000            ok 5000
  fips203 0.5.0                                    ok 5000            ok 5000            ok 5000
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  ok 5000            ok 5000            ok 5000
  Go standard library (go1.26.0)                   n/s                ok 400             ok 400
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)     ok 200             ok 200             ok 200
decaps of a random ciphertext (implicit rejection)
  RustCrypto ml-kem 0.3.4                          ok 5000            ok 5000            ok 5000
  libcrux-ml-kem 0.0.12                            ok 5000            ok 5000            ok 5000
  fips203 0.5.0                                    ok 5000            ok 5000            ok 5000
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  ok 5000            ok 5000            ok 5000
  Go standard library (go1.26.0)                   n/s                ok 400             ok 400
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)     ok 400             ok 400             ok 400
decaps of a bit-flipped ciphertext (implicit rejection)
  RustCrypto ml-kem 0.3.4                          ok 5000            ok 5000            ok 5000
  libcrux-ml-kem 0.0.12                            ok 5000            ok 5000            ok 5000
  fips203 0.5.0                                    ok 5000            ok 5000            ok 5000
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  ok 5000            ok 5000            ok 5000
  Go standard library (go1.26.0)                   n/s                ok 400             ok 400
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)     ok 400             ok 400             ok 400
encapsulation-key check verdict (mutated keys)
  RustCrypto ml-kem 0.3.4                          ok 5000            ok 5000            ok 5000
  libcrux-ml-kem 0.0.12                            ok 5000            ok 5000            ok 5000
  fips203 0.5.0                                    ok 5000            ok 5000            ok 5000
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  ok 5000            ok 5000            ok 5000
  FIPS 203 input checks (computed by the harness)  ok 5000            ok 5000            ok 5000
  Go standard library (go1.26.0)                   n/s                ok 400             ok 400
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)     ok 400             ok 400             ok 400
expanded decapsulation-key check verdict (mutated keys)
  RustCrypto ml-kem 0.3.4                          ok 4332 +668 doc   ok 4337 +663 doc   ok 4340 +660 doc
  libcrux-ml-kem 0.0.12                            ok 3677 +1323 doc  ok 3667 +1333 doc  ok 3676 +1324 doc
  fips203 0.5.0                                    ok 5000            ok 5000            ok 5000
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  ok 3677 +1323 doc  ok 3667 +1333 doc  ok 3676 +1324 doc
  FIPS 203 input checks (computed by the harness)  ok 5000            ok 5000            ok 5000
decaps with a mutated decapsulation key both accept
  RustCrypto ml-kem 0.3.4                          ok 4866            ok 4846            ok 4864
  libcrux-ml-kem 0.0.12                            ok 4866            ok 4846            ok 4864
  fips203 0.5.0                                    ok 4866            ok 4846            ok 4864
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  ok 4866            ok 4846            ok 4864
accumulated KAT (Go TestAccumulated), 100 iterations: digest = pinned
  RustCrypto ml-kem 0.3.4                          ok 1               ok 1               ok 1
  libcrux-ml-kem 0.0.12                            ok 1               ok 1               ok 1
  fips203 0.5.0                                    ok 1               ok 1               ok 1
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  n/s                n/s                n/s
  latticegate-mlkem (through this harness)         ok 1               ok 1               ok 1
accumulated KAT (Go TestAccumulated), 10000 iterations: digest = pinned
  RustCrypto ml-kem 0.3.4                          ok 1               ok 1               ok 1
  libcrux-ml-kem 0.0.12                            ok 1               ok 1               ok 1
  fips203 0.5.0                                    ok 1               ok 1               ok 1
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  n/s                n/s                n/s
  latticegate-mlkem (through this harness)         ok 1               ok 1               ok 1

ML-DSA (operation / other implementation)          ML-DSA-44  ML-DSA-65  ML-DSA-87
keygen(seed): public key
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  ok 1000    ok 1000    ok 1000
  RustCrypto ml-dsa 0.1.2                          ok 1000    ok 1000    ok 1000
  libcrux-ml-dsa 0.0.12                            ok 1000    ok 1000    ok 1000
  fips204 0.5.0                                    ok 1000    ok 1000    ok 1000
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)     ok 300     ok 300     ok 300
keygen(seed): expanded private key
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  ok 1000    ok 1000    ok 1000
  RustCrypto ml-dsa 0.1.2                          ok 1000    ok 1000    ok 1000
  libcrux-ml-dsa 0.0.12                            ok 1000    ok 1000    ok 1000
  fips204 0.5.0                                    ok 1000    ok 1000    ok 1000
sign deterministic, empty context
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  n/s        n/s        n/s
  RustCrypto ml-dsa 0.1.2                          ok 1000    ok 1000    ok 1000
  libcrux-ml-dsa 0.0.12                            ok 1000    ok 1000    ok 1000
  fips204 0.5.0                                    ok 1000    ok 1000    ok 1000
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)     n/s        n/s        n/s
sign deterministic, 1-255 byte context
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  n/s        n/s        n/s
  RustCrypto ml-dsa 0.1.2                          ok 1000    ok 1000    ok 1000
  libcrux-ml-dsa 0.0.12                            ok 1000    ok 1000    ok 1000
  fips204 0.5.0                                    ok 1000    ok 1000    ok 1000
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)     n/s        n/s        n/s
sign hedged with injected rnd
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  n/s        n/s        n/s
  RustCrypto ml-dsa 0.1.2                          ok 1000    ok 1000    ok 1000
  libcrux-ml-dsa 0.0.12                            ok 1000    ok 1000    ok 1000
  fips204 0.5.0                                    ok 1000    ok 1000    ok 1000
Sign_internal(M', rnd)
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  n/s        n/s        n/s
  RustCrypto ml-dsa 0.1.2                          ok 1000    ok 1000    ok 1000
  libcrux-ml-dsa 0.0.12                            ok 1000    ok 1000    ok 1000
  fips204 0.5.0                                    ok 1000    ok 1000    ok 1000
verifies latticegate signatures
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  ok 1000    ok 1000    ok 1000
  RustCrypto ml-dsa 0.1.2                          ok 3000    ok 3000    ok 3000
  libcrux-ml-dsa 0.0.12                            ok 3000    ok 3000    ok 3000
  fips204 0.5.0                                    ok 3000    ok 3000    ok 3000
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)     ok 100     ok 100     ok 100
latticegate verifies its signatures
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  ok 1000    ok 1000    ok 1000
  RustCrypto ml-dsa 0.1.2                          ok 1000    ok 1000    ok 1000
  libcrux-ml-dsa 0.0.12                            ok 1000    ok 1000    ok 1000
  fips204 0.5.0                                    ok 1000    ok 1000    ok 1000
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)     ok 200     ok 200     ok 200
latticegate rejects mutated signatures and keys
  FIPS 204 expectation (checked by the harness)    ok 4000    ok 4000    ok 4000
verify verdict, mutated signature
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  ok 1500    ok 1500    ok 1500
  RustCrypto ml-dsa 0.1.2                          ok 1500    ok 1500    ok 1500
  libcrux-ml-dsa 0.0.12                            ok 1500    ok 1500    ok 1500
  fips204 0.5.0                                    ok 1500    ok 1500    ok 1500
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)     ok 300     ok 300     ok 300
verify verdict, non-canonical hint encoding (same h)
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  ok 1996    ok 2000    ok 1995
  RustCrypto ml-dsa 0.1.2                          ok 1996    ok 2000    ok 1995
  libcrux-ml-dsa 0.0.12                            ok 1996    ok 2000    ok 1995
  fips204 0.5.0                                    ok 1996    ok 2000    ok 1995
  FIPS 204 expectation (checked by the harness)    ok 1996    ok 2000    ok 1995
verify verdict, mutated public key
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  ok 1000    ok 1000    ok 1000
  RustCrypto ml-dsa 0.1.2                          ok 1000    ok 1000    ok 1000
  libcrux-ml-dsa 0.0.12                            ok 1000    ok 1000    ok 1000
  fips204 0.5.0                                    ok 1000    ok 1000    ok 1000
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)     ok 300     ok 300     ok 300
HashML-DSA OID and digest length
  FIPS 204 expectation (checked by the harness)    ok 1000    ok 1000    ok 1000
HashML-DSA sign with injected rnd
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  n/s        n/s        n/s
  RustCrypto ml-dsa 0.1.2                          n/s        n/s        n/s
  libcrux-ml-dsa 0.0.12                            ok 1000    ok 1000    ok 1000
  fips204 0.5.0                                    ok 1000    ok 1000    ok 1000
HashML-DSA verify, both directions
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  n/s        n/s        n/s
  RustCrypto ml-dsa 0.1.2                          n/s        n/s        n/s
  libcrux-ml-dsa 0.0.12                            ok 2000    ok 2000    ok 2000
  fips204 0.5.0                                    ok 2000    ok 2000    ok 2000
context longer than 255 bytes: sign fails, verify rejects
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  n/s        n/s        n/s
  RustCrypto ml-dsa 0.1.2                          ok 2000    ok 2000    ok 2000
  libcrux-ml-dsa 0.0.12                            ok 3000    ok 3000    ok 3000
  fips204 0.5.0                                    ok 3000    ok 3000    ok 3000
  FIPS 204 expectation (checked by the harness)    ok 4000    ok 4000    ok 4000
external mu: sign with injected rnd
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  n/s        n/s        n/s
  RustCrypto ml-dsa 0.1.2                          ok 1000    ok 1000    ok 1000
  libcrux-ml-dsa 0.0.12                            n/s        n/s        n/s
  fips204 0.5.0                                    ok 1000    ok 1000    ok 1000
  FIPS 204 expectation (checked by the harness)    ok 1000    ok 1000    ok 1000
external mu: verify
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  n/s        n/s        n/s
  RustCrypto ml-dsa 0.1.2                          ok 1000    ok 1000    ok 1000
  libcrux-ml-dsa 0.0.12                            n/s        n/s        n/s
  fips204 0.5.0                                    ok 1000    ok 1000    ok 1000
verify verdict, malformed hint encoding
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  ok 1500    ok 1500    ok 1500
  RustCrypto ml-dsa 0.1.2                          ok 1500    ok 1500    ok 1500
  libcrux-ml-dsa 0.0.12                            ok 1500    ok 1500    ok 1500
  fips204 0.5.0                                    ok 1500    ok 1500    ok 1500
verify verdict, Wycheproof ML-DSA verify vectors
  aws-lc-rs 1.19.0 (AWS-LC via aws-lc-sys 0.47.0)  ok 173     ok 203     ok 234
  RustCrypto ml-dsa 0.1.2                          ok 180     ok 210     ok 241
  libcrux-ml-dsa 0.0.12                            ok 180     ok 210     ok 241
  fips204 0.5.0                                    ok 180     ok 210     ok 241
  Wycheproof expected result (C2SP vectors)        ok 180     ok 210     ok 241
all ML-DSA operations
  Go standard library (go1.26.0)                   n/s        n/s        n/s

SLH-DSA (operation / other implementation)        SHAKE-128s  SHAKE-128f  SHAKE-192s  SHAKE-192f  SHAKE-256s  SHAKE-256f
keygen(SK.seed, SK.prf, PK.seed): public key
  RustCrypto slh-dsa 0.2.0                        ok 4        ok 40       ok 4        ok 40       ok 4        ok 40
  fips205 0.5.0                                   ok 4        ok 40       ok 4        ok 40       ok 4        ok 40
  Cloudflare circl v1.6.5 sign/slhdsa (go1.26.0)  ok 4        ok 16       ok 4        ok 16       ok 4        ok 16
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)    ok 2        ok 8        ok 2        ok 8        ok 2        ok 8
keygen(SK.seed, SK.prf, PK.seed): 4n-byte private key
  RustCrypto slh-dsa 0.2.0                        ok 4        ok 40       ok 4        ok 40       ok 4        ok 40
  fips205 0.5.0                                   ok 4        ok 40       ok 4        ok 40       ok 4        ok 40
  Cloudflare circl v1.6.5 sign/slhdsa (go1.26.0)  ok 4        ok 16       ok 4        ok 16       ok 4        ok 16
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)    ok 2        ok 8        ok 2        ok 8        ok 2        ok 8
private-key check verdict (valid and mutated 4n-byte keys)
  RustCrypto slh-dsa 0.2.0                        ok 4        ok 40       ok 4        ok 40       ok 4        ok 40
  fips205 0.5.0                                   ok 8        ok 80       ok 8        ok 80       ok 8        ok 80
  FIPS 205 expectation (checked by the harness)   ok 8        ok 80       ok 8        ok 80       ok 8        ok 80
  Cloudflare circl v1.6.5 sign/slhdsa (go1.26.0)  ok 4        ok 16       ok 4        ok 16       ok 4        ok 16
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)    ok 4        ok 16       ok 4        ok 16       ok 4        ok 16
sign deterministic, empty context
  RustCrypto slh-dsa 0.2.0                        ok 4        ok 40       ok 4        ok 40       ok 4        ok 40
  fips205 0.5.0                                   ok 4        ok 40       ok 4        ok 40       ok 4        ok 40
  Cloudflare circl v1.6.5 sign/slhdsa (go1.26.0)  ok 2        ok 8        ok 2        ok 8        ok 2        ok 8
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)    n/s         n/s         n/s         n/s         n/s         n/s
sign deterministic, 1-255 byte context
  RustCrypto slh-dsa 0.2.0                        ok 4        ok 40       ok 4        ok 40       ok 4        ok 40
  fips205 0.5.0                                   ok 4        ok 40       ok 4        ok 40       ok 4        ok 40
  Cloudflare circl v1.6.5 sign/slhdsa (go1.26.0)  ok 2        ok 8        ok 2        ok 8        ok 2        ok 8
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)    n/s         n/s         n/s         n/s         n/s         n/s
sign hedged with injected addrnd
  RustCrypto slh-dsa 0.2.0                        ok 4        ok 40       ok 4        ok 40       ok 4        ok 40
  fips205 0.5.0                                   ok 4        ok 40       ok 4        ok 40       ok 4        ok 40
  Cloudflare circl v1.6.5 sign/slhdsa (go1.26.0)  ok 4        ok 16       ok 4        ok 16       ok 4        ok 16
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)    n/s         n/s         n/s         n/s         n/s         n/s
slh_sign_internal(M', addrnd or PK.seed)
  RustCrypto slh-dsa 0.2.0                        ok 4        ok 40       ok 4        ok 40       ok 4        ok 40
  fips205 0.5.0                                   ok 4        ok 40       ok 4        ok 40       ok 4        ok 40
verifies latticegate signatures
  RustCrypto slh-dsa 0.2.0                        ok 16       ok 160      ok 16       ok 160      ok 16       ok 160
  fips205 0.5.0                                   ok 16       ok 160      ok 16       ok 160      ok 16       ok 160
  Cloudflare circl v1.6.5 sign/slhdsa (go1.26.0)  ok 4        ok 16       ok 4        ok 16       ok 4        ok 16
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)    ok 4        ok 16       ok 4        ok 16       ok 4        ok 16
latticegate verifies its signatures
  RustCrypto slh-dsa 0.2.0                        ok 4        ok 40       ok 4        ok 40       ok 4        ok 40
  fips205 0.5.0                                   ok 4        ok 40       ok 4        ok 40       ok 4        ok 40
  Cloudflare circl v1.6.5 sign/slhdsa (go1.26.0)  ok 4        ok 16       ok 4        ok 16       ok 4        ok 16
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)    ok 2        ok 8        ok 2        ok 8        ok 2        ok 8
latticegate rejects mutated signatures and wrong inputs
  FIPS 205 expectation (checked by the harness)   ok 76       ok 544      ok 76       ok 544      ok 76       ok 544
verify verdict, mutated signature (R, FORS, HT, last byte, truncated, extended)
  RustCrypto slh-dsa 0.2.0                        ok 24       ok 240      ok 24       ok 240      ok 24       ok 240
  fips205 0.5.0                                   ok 24       ok 240      ok 24       ok 240      ok 24       ok 240
  Cloudflare circl v1.6.5 sign/slhdsa (go1.26.0)  ok 24       ok 96       ok 24       ok 96       ok 24       ok 96
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)    ok 24       ok 96       ok 24       ok 96       ok 24       ok 96
verify verdict, wrong message, context, key or mode
  RustCrypto slh-dsa 0.2.0                        ok 16       ok 160      ok 16       ok 160      ok 16       ok 160
  fips205 0.5.0                                   ok 16       ok 160      ok 16       ok 160      ok 16       ok 160
  Cloudflare circl v1.6.5 sign/slhdsa (go1.26.0)  ok 12       ok 48       ok 12       ok 48       ok 12       ok 48
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)    ok 12       ok 48       ok 12       ok 48       ok 12       ok 48
HashSLH-DSA OID and digest length
  FIPS 205 expectation (checked by the harness)   ok 4        ok 40       ok 4        ok 40       ok 4        ok 40
HashSLH-DSA sign (deterministic or injected addrnd)
  RustCrypto slh-dsa 0.2.0                        n/s         n/s         n/s         n/s         n/s         n/s
  fips205 0.5.0                                   ok 4        ok 40       ok 4        ok 40       ok 4        ok 40
  Cloudflare circl v1.6.5 sign/slhdsa (go1.26.0)  ok 4        ok 16       ok 4        ok 16       ok 4        ok 16
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)    n/s         n/s         n/s         n/s         n/s         n/s
HashSLH-DSA verify, both directions
  RustCrypto slh-dsa 0.2.0                        n/s         n/s         n/s         n/s         n/s         n/s
  fips205 0.5.0                                   ok 8        ok 80       ok 8        ok 80       ok 8        ok 80
  Cloudflare circl v1.6.5 sign/slhdsa (go1.26.0)  ok 4        ok 16       ok 4        ok 16       ok 4        ok 16
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)    n/s         n/s         n/s         n/s         n/s         n/s
context longer than 255 bytes: sign fails, verify rejects
  RustCrypto slh-dsa 0.2.0                        ok 8        ok 80       ok 8        ok 80       ok 8        ok 80
  fips205 0.5.0                                   ok 12       ok 120      ok 12       ok 120      ok 12       ok 120
  FIPS 205 expectation (checked by the harness)   ok 16       ok 160      ok 16       ok 160      ok 16       ok 160
SPKI and PKCS#8 DER of its keys = RFC 9909 encoding
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)    ok 2        ok 8        ok 2        ok 8        ok 2        ok 8
signs with latticegate's private key; verifies under its public key
  Node.js v26.13.0 node:crypto (OpenSSL 3.5.9)    ok 2        ok 8        ok 2        ok 8        ok 2        ok 8
```

## Not covered

Rejection paths and inputs that the harness does not reach, or reaches only
through fixed vectors:

* **ML-DSA verification bounds on random inputs.** A signature whose
  ‖z‖∞ is at or above `γ1 − β` but whose c̃ matches, or whose hint weight is
  exactly ω, cannot be made by mutating a valid signature; these paths are
  compared only on the fixed Wycheproof vectors (a few hundred per set), not
  on generated inputs.
* **ML-DSA signing internals.** The rejection loop of Algorithm 7 is checked
  only through its output (byte-equal signatures); an off-by-one in a
  rejection bound shows up only when a case hits that bound (the
  `mutants.sh` r0 mutant is caught on a small fraction of the signatures).
* **ML-KEM decapsulation-key structure.** The decapsulation key's `z` and
  `H(ek)` are compared only through the mutations listed above; Go and Node
  never see expanded keys.
* **Expanded ML-DSA private keys.** Key generation is compared byte for
  byte, but `SigningKey::from_expanded_bytes` is not compared with the
  oracles' import validation on mutated expanded keys.
* **Wrong lengths.** Apart from the few wrong-length ML-DSA public keys and
  signatures in the Wycheproof verify vectors, inputs of the wrong length
  (ciphertexts, keys, signatures) are not compared across implementations;
  most oracle APIs take fixed-size arrays. latticegate's own robustness tests
  cover them.
* **AWS-LC** is reached only through `aws-lc-rs`: no ML-KEM seed import, no
  deterministic encapsulation, no ML-DSA context strings, injected
  randomness, HashML-DSA or external μ. AWS-LC's C API has more than
  `aws-lc-rs` exposes; it is not called directly.
* **Go**: no ML-KEM-512, no ML-DSA, no expanded decapsulation keys.
* **Node.js**: no deterministic encapsulation or signing, no HashML-DSA, no
  external μ, no expanded keys; expanded-key verdicts are not compared.
* **libcrux**: no external μ; HashML-DSA with SHAKE128 only; its SIMD
  backends (AVX2, Neon) are not enabled, so only the portable code is
  compared. **RustCrypto `ml-dsa`**: no HashML-DSA.
* **SLH-DSA**: only the six SHAKE parameter sets (latticegate has no SHA2
  sets). The case counts are small (4 per "s" set by default), so the
  evidence is broad in operations but thin in inputs;
  `LATTICEGATE_INTEROP_SCALE` multiplies it. Signing is compared only
  through its output, and a mutated signature is rejected through the final
  PK.root comparison or the length check (SLH-DSA verification has no other
  check), so the mutation rows show that each verifier recomputes the whole
  hypertree, not which step would catch a subtler error. Private keys of the
  wrong length, and public keys or signatures of a wrong length other than
  the truncated and extended signatures, are not compared. No SLH-DSA mutant
  in `mutants.sh` yet.
* **RustCrypto `slh-dsa`**: no HashSLH-DSA, and no PK.root check when it
  imports a private key (its verdict is sign-then-verify). **circl** and
  **Node.js** make no PK.root check either. **Node.js**: no SLH-DSA seed
  import, no deterministic or injected-randomness signing, no HashSLH-DSA;
  its key derivation is compared only in the Node → latticegate direction.
* **Platforms.** The matrix below was produced on aarch64-apple-darwin only.
* **Encodings** above the primitives (PKCS#8, SPKI, JWK, COSE) are out of
  scope here, apart from the SLH-DSA SPKI and PKCS#8 that Node imports and
  whose bytes are compared with OpenSSL's export.
