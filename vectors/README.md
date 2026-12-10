---
title: Test vectors
status: vendored
---

# Test vectors

Third-party known-answer and negative test vectors, vendored at pinned upstream
commits so that the test suite is reproducible offline. Nothing in this
directory is linked into a published crate; it is read by test harnesses only.

> [!important] Do not edit these files
> They are byte-for-byte copies of upstream, except the SLH-DSA files, which
> `scripts/fetch-vectors.sh` filters (below) and is the only writer of. To
> update, change the pins below, re-run `scripts/fetch-vectors.sh --update`,
> and review the diff. A test that starts failing after an update is a
> finding, not a nuisance: investigate it before touching the test.

## Sources and pins

| Directory | Upstream | Pinned commit | Licence |
| --- | --- | --- | --- |
| `acvp/` | [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) `gen-val/json-files/` | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` | NIST software licence (public domain, US Government work) |
| `wycheproof/` | [C2SP/wycheproof](https://github.com/C2SP/wycheproof) `testvectors_v1/` | `c0cfeee0654850a5f407628a00381e6e685227cd` | Apache-2.0 (see `wycheproof/LICENSE`) |
| `cctv/` | [C2SP/CCTV](https://github.com/C2SP/CCTV) `ML-KEM/`, `ML-DSA/` | `b88c4b206254ac543df240097e0f1fcc6a664821` | CC0 1.0 for the vectors (see the READMEs) |

The same pins are recorded in machine-readable form in [`PINS.txt`](PINS.txt).

## What each set covers

### NIST ACVP (`acvp/`)

The `internalProjection.json` file of each algorithm directory, which holds the
inputs together with the expected outputs.

| Directory | Used by | Covers |
| --- | --- | --- |
| `SHA3-224-2.0`, `SHA3-256-2.0`, `SHA3-384-2.0`, `SHA3-512-2.0` | `latticegate-keccak` | Functional (AFT), Monte Carlo (MCT) and large-data (LDT) tests |
| `SHAKE-128-1.0`, `SHAKE-256-1.0`, `SHAKE-128-FIPS202`, `SHAKE-256-FIPS202` | `latticegate-keccak` | Functional, Monte Carlo and variable-output (VOT) tests |
| `ML-KEM-keyGen-FIPS203` | `latticegate-mlkem` | Key generation from the seeds `d`, `z` for all three parameter sets |
| `ML-KEM-encapDecap-FIPS203` | `latticegate-mlkem` | Encapsulation with fixed `m`, decapsulation including modified ciphertexts (implicit rejection), and the encapsulation-key and decapsulation-key input checks of FIPS 203 Section 7 |
| `ML-KEM-encapDecap-FIPS203-tr1` | `latticegate-mlkem` | The same four functions, with the group property `keyFormat`: decapsulation from the seed `d`, `z` (`"seed"`) and from the expanded `dk` (`"expanded"`). The expanded groups add ciphertexts for a key whose error vector was sampled with an enlarged `η`, so that decryption returns the wrong `m'` (`m' mismatch`, implicit rejection) |
| `ML-DSA-keyGen-FIPS204` | `latticegate-mldsa` | Key generation from the seed `ξ` for all three parameter sets |
| `ML-DSA-sigGen-FIPS204` | `latticegate-mldsa` | Signing: deterministic and hedged, external (pure and pre-hash) and internal interfaces, including external `μ` |
| `ML-DSA-sigGen-FIPS204-tr1` | `latticegate-mldsa` | The same 24 kinds of signing group, each once with the private key given as the seed `ξ` (`keyFormat: "seed"`) and once in the expanded encoding; every case carries the seed, the expanded key and the public key |
| `ML-DSA-sigVer-FIPS204` | `latticegate-mldsa` | Verification of valid signatures and of signatures with a modified message, commitment hash, response `z`, or hint |
| `SLH-DSA-keyGen-FIPS205` | `latticegate-slhdsa` | Key generation from SK.seed, SK.prf and PK.seed (filtered: the six SHAKE sets) |
| `SLH-DSA-keyGen-FIPS205-tr1` | `latticegate-slhdsa` | The same, with new cases (filtered). Upstream names this file `InternalProjection.json`, with a capital I; the copy keeps that spelling |
| `SLH-DSA-sigGen-FIPS205` | `latticegate-slhdsa` | Signing: deterministic and hedged (`additionalRandomness`), external pure, external pre-hash with all twelve hash functions, and internal (filtered) |
| `SLH-DSA-sigGen-FIPS205-tr1` | `latticegate-slhdsa` | The same groups, with new cases (filtered) |
| `SLH-DSA-sigVer-FIPS205` | `latticegate-slhdsa` | Verification of valid signatures and of signatures with a modified message, R, FORS signature or hypertree signature, or of the wrong length (filtered) |
| `SLH-DSA-sigVer-FIPS205-tr1` | `latticegate-slhdsa` | The same, with new cases (filtered) |

A `-tr1` directory is a later test revision against the same standard. For
ML-KEM and ML-DSA its new property is the private-key format, `seed` or
`expanded`; upstream publishes `-tr1` sets for ML-KEM encapDecap and ML-DSA
sigGen only, so their keyGen and sigVer have no such revision. For SLH-DSA
upstream publishes `-tr1` sets for keyGen, sigGen and sigVer; they add the
parameter sets of the draft SP 800-230 and new cases for the FIPS 205 sets,
in the same group shapes. In `ML-KEM-encapDecap-FIPS203-tr1`
at the pinned commit, the cases labelled "decrypt pass decapsulation fail"
hold unmodified ciphertexts with the non-rejecting shared secret: the
upstream case generator has no branch for that label (see
`crates/mlkem/tests/acvp.rs`).

Only byte-aligned SHA-3 and SHAKE cases are run: the crate exposes a
byte-oriented interface, which is a registration option of the ACVP SHA-3
specification.

#### The SLH-DSA files are filtered

`latticegate-slhdsa` implements the six SHAKE parameter sets of FIPS 205
only (ADR 0012). The upstream SLH-DSA files also hold the six SLH-DSA-SHA2
sets and, in the `-tr1` files, the six `-24` sets of the draft NIST SP
800-230: 139,669,407 bytes in all, of which the SHAKE groups are
64,547,934. `scripts/fetch-vectors.sh` therefore keeps, from each upstream
file, the test groups whose `parameterSet` is one of `SLH-DSA-SHAKE-128s`,
`-128f`, `-192s`, `-192f`, `-256s` or `-256f`, and nothing else changes:
the other members of the file and of each kept group are upstream's, in
upstream's serialisation (Python's `json`, two-space indentation; the
script checks that this reproduces each whole upstream file byte for byte,
after the CRLF line endings of the `-tr1` files are made LF). Its check
mode applies the same filter to the upstream file and compares. The tests
fail if a vendored file holds a group of any other parameter set.

What upstream has and what is kept (test groups / cases), at the pinned
commit:

| File | SHAKE sets, kept | SHA-2 sets, dropped | `-24` sets, dropped |
| --- | --- | --- | --- |
| `SLH-DSA-keyGen-FIPS205` | 6 / 60 | 6 / 60 | — |
| `SLH-DSA-keyGen-FIPS205-tr1` | 6 / 60 | 6 / 60 | 6 / 30 |
| `SLH-DSA-sigGen-FIPS205` | 36 / 312 | 36 / 312 | — |
| `SLH-DSA-sigGen-FIPS205-tr1` | 36 / 312 | 36 / 312 | 36 / 312 |
| `SLH-DSA-sigVer-FIPS205` | 18 / 252 | 18 / 252 | — |
| `SLH-DSA-sigVer-FIPS205-tr1` | 18 / 252 | 18 / 252 | 18 / 252 |

By name, each dropped set has, per file: keyGen 10 cases (`-24` sets: 5),
sigGen 52, sigVer 42. The SHA-2 sets are `SLH-DSA-SHA2-128s`, `-128f`,
`-192s`, `-192f`, `-256s` and `-256f`; the `-24` sets are
`SLH-DSA-SHA2-128-24`, `-192-24`, `-256-24` and `SLH-DSA-SHAKE-128-24`,
`-192-24`, `-256-24`. The script prints these counts every time it runs.

Neither Wycheproof nor C2SP CCTV publishes SLH-DSA vectors at the pinned
commits (checked 2026-12-08: no SLH-DSA file in Wycheproof's
`testvectors_v1/`; the CCTV SLH-DSA vectors are an open pull request), so
the ACVP sets are the only SLH-DSA vectors here.

### Wycheproof (`wycheproof/`)

Edge-case and negative vectors: boundary conditions, many-iteration signing
cases, invalid hint encodings, infinity-norm violations, wrong lengths,
non-reduced encapsulation keys (`ModulusOverflow`), and ciphertexts that are
only rejected by a full-length comparison (`Strcmp`).

### C2SP CCTV (`cctv/`)

* `ML-KEM/intermediate/` — every intermediate value of key generation,
  encapsulation and decapsulation, for debugging step by step.
* `ML-KEM/modulus/` — encapsulation keys with one coefficient outside
  `[0, q)`, for every position and every out-of-range value. The upstream
  `.txt.gz` files are kept next to their decompressed copies.
* `ML-KEM/strcmp/` — ciphertexts that defeat an early-terminating comparison
  in decapsulation.
* `ML-KEM/unluckysample/` — seeds for which matrix sampling needs far more XOF
  output than usual.
* `ML-KEM/README.md` and `ML-DSA/accumulated/README.md` — the expected digests
  of the *accumulated* tests: thousands to millions of deterministic
  key-generation, encapsulation and signing runs whose outputs are hashed
  together and compared with a single published digest, plus an exhaustive
  sweep of the ML-DSA field operations over every element of the field.

## Adapter cases

`adapter-cases/cases.json` is not vendored: it is this project's own data,
the adapter kit's request cases (`adapterCases` in
`packages/latticegate/src/testing.ts`) exported once so that other
languages run the same requests. The Go module's middleware tests read it
(`go/internal/adaptercases`), the Python package's adapter tests
(`bindings/python/tests/adapter_kit.py`) and the Rust adapters' tests
(`crates/tower/tests/adapter_cases/`, for axum, actix-web and tonic). It is
written by
`node packages/latticegate/scripts/export-adapter-cases.mjs` (after
`pnpm --filter latticegate build`); CI runs the script with `--check` and
fails when the TypeScript kit and the file differ. Never edit it by hand.

The file holds no signed token: a compact JWT in a tracked file reads as a
leaked credential to secret scanners (`scripts/check-no-token-fixtures.py`).
Each language makes the keys and signs the tokens when its tests run.

The format, `latticegate-adapter-cases/v1`, is plain JSON:

| Member | What it is |
| --- | --- |
| `fixture` | The configuration of the middleware under test: `issuer`, `audience`, `scopes` (required by the protected route), `path`, `subject` (the `sub` of the valid tokens; the route answers `{"user": <sub>}`), `jwksUri` (where the issuer's JWK Set is served) and `outage` (`jwksStatus`, the status the JWK Set endpoint answers during the outage case; `advanceSeconds`, how far the remote set's clock jumps before it; `afterSeconds`, how far after it) |
| `refusalMustNotContain` | Words that no part of a refusal (status, headers, body), lower-cased, may contain: a refusal never says why |
| `keys` | Keys by name: `algorithm`, and `published` (whether the issuer's JWK Set holds it). Make a fresh key for each name; `fixture` is the issuer's |
| `tokens` | Tokens by id; see below |
| `cases` | The requests, in order; see below |

A token is either signed or derived:

- **Signed**: `key` names the key that signs it (then `alg` and `kid` are
  that key's algorithm and RFC 9964 thumbprint), or `signature` is the
  third part as it is (a token that names another algorithm, signed by
  nobody); `header` holds the other header members (a member whose value
  is `{"keyIdOf": "<key>"}` is that key's `kid`); `claims` are the claims
  but `iat`, `exp` and `jti`; `times` gives `iat` and `exp` as offsets in
  seconds from the time the test signs; `jti: true` adds a random `jti`
  (16 random bytes, base64url). Sign with hedged ML-DSA and the empty
  context over `BASE64URL(header) "." BASE64URL(claims)`.
- **Derived**: `from` names another token and `change` what was done to it
  after signing. `signature-first-character` replaces the first character of
  the signature part with `B` if it is `A`, and with `A` otherwise.
  `claims` sets the members of `claims` in the token's claims (the payload
  part decoded, the members set, encoded again as JSON in base64url) and
  keeps its header and signature, which then no longer cover the payload.

A case has `name`; `request`: `method`, `path` and `headers` (a list of
`[name, value]` pairs, names in lower case; the same name may appear twice,
and must reach the server as two field lines), with `plant` (a value to put
where the adapter keeps its result before the adapter runs: it must be
replaced by the verified token, or never reach the route) and `body` (to
send as it is) when set. `path` and each header value are a string, or a
list of parts: a string as it is, or `{"token": "<id>"}` with optional
`from` and `to` (a slice of that token, as in `token[from:to]`). Characters
outside ASCII go as their UTF-8 bytes. The expected answer: `status`;
`headers`, which the answer must have with exactly these values (names in
lower case), or must not have where the value is `null`; `body`, the JSON
body, compared only when `checkBody` is true (not for `HEAD`); `code`, the
error code the middleware's error hook must receive exactly once, or
`null` where the route runs; and `outage`, true for the case that runs
while the JWK Set cannot be fetched. Where `code` is set, the answer must
not repeat any 16-character window (at offsets 0, 16, 32, ...) of a
request header value other than `content-type`, or of the body.

`adapter-cases/bearer-values.json` holds what "the same rules" for the
`Authorization` header means: sets of header lines, each with the answer of
`latticegate-tower`'s reading of the header (the reference), written by
`crates/tower/src/bearer_values.rs`. Its default test fails when the file
differs from the reference's answers (CI runs it with every
`cargo test -p latticegate-tower`); after a change of the rules or the
inputs, write it with
`LATTICEGATE_WRITE_BEARER_VALUES=1 cargo test -p latticegate-tower --lib bearer_values`.
The npm package (`test/bearer-values.test.ts`), the Go middleware
(`middleware/bearer_values_test.go`) and the Python package
(`tests/test_bearer_values.py`, through the binding) run every set and
assert the count. Format `latticegate-bearer-values/v1`: `limit` (the
longest value read, 16,448 bytes), `count`, and `values`, each with
`lines` (the header lines in order; none, one or more) and either `token`
(what the reading returns) or `code` and `status` (the refusal). A line or
a token is a string whose characters U+0000 to U+00FF are its bytes
(Latin-1, so that NUL, DEL, tabs and non-ASCII bytes survive JSON; the
file escapes every one of them), or a list of such strings and
`{"repeat": character, "count": n}` runs. `nonAscii: true` marks a set with
a byte from 0x80: TypeScript receives it as the Latin-1 character of the
same number, as Node.js and undici decode header bytes; a runtime that
decodes UTF-8 may give such a value another code (never an acceptance).
