---
title: Fuzzing
status: living document
date: 2026-12-08
---

# Fuzzing

The parsers an attacker reaches first (tokens, JWKs, key and signature
encodings, PKCS#8 and PEM, the `Authorization` header, the token exchange)
are fuzzed with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)
(libFuzzer, AddressSanitizer, debug assertions and overflow checks on).
This page says what each target drives and checks, how CI runs them, what
the recorded runs found, and how to submit the targets to OSS-Fuzz.

> [!note] What a run shows
> Fuzzing finds inputs that make a parser panic or break a stated property.
> A run that finds nothing shows only that nothing was found in that time,
> from that corpus, with that build; it does not show that there is nothing
> to find.

## The targets

They live in [`fuzz/`](../fuzz/README.md), a crate outside the workspace
with its own lockfile, so that `libfuzzer-sys` never enters the
workspace's `Cargo.lock` or a published crate. Every target drives public
APIs only, and checks a property beyond "no panic" where one exists. Fixed
keys, tokens, verifiers and token exchanges come from
[`fuzz/fixtures`](../fuzz/fixtures/src/lib.rs), deterministically.

The token exchanges, their provider tokens and the seeds of `exchange` and
`json_parity` come from the exchange cases that latticegate-tower shares
with the npm package (`crates/tower/tests/exchange-cases/cases.json`). That
file stores each provider token once, in parts, and holds
`{{jws:<index>}}` wherever the token goes; the fixtures read it through
the same resolution as the tests: they include
`crates/tower/tests/exchange_support/resolve.rs`, the file that puts the
tokens back for latticegate-tower's tests (`resolveCaseFile` does the same
for the npm package's). A target whose fixtures stop reading that file
does not fail, it fuzzes less, so the fixtures check themselves: their
tests (`cargo test` in `fuzz/fixtures`, which `fuzz/run.sh` and
`fuzz/planted-panics.sh` run before anything else) fail if the fixtures
build fewer than 10 exchanges (one per preset) or find fewer than 1,000
provider tokens, if an exchange accepts none of its preset's tokens, or if a
`{{jws:` placeholder is left after resolution; `seed-corpus` refuses to
write a seed that holds one.

| Target | Drives | Checks beyond "no panic" |
| --- | --- | --- |
| `jws` | latticegate-jose: compact JWS and JWT parsing and verification, the post-quantum `Verifier`, the migration verifier (feature `classical`: RS256, PS256, ES256, EdDSA, Ed25519 keys), `jws::verify`; tokens as they are, or claims or a header signed by the target | A token that verifies is a known one (ML-DSA signatures are not malleable; for classical tokens, the signing input is a known one); accepted claims meet the policy (`iss`, `aud`, integer `exp`, `nbf`, `iat`, string `sub` and `jti`), re-checked independently; an accepted header names the key's algorithm, lists only `b64` in `crit`, has type `at+jwt` and the key's `kid` or none |
| `jwk` | latticegate-jose: public and private `AKP` JWKs, JWK Sets (with and without a default algorithm), classical JWKs | Every key that parses survives a round trip through its own JWK and its raw bytes (same key, `kid`, RFC 7638 thumbprint); a set survives a round trip through its own JSON |
| `json_parity` | The strict JSON reader of latticegate-jose (through a JWS header) and the token exchange's own reader (through a provider token's payload) | The two agree on what is a JSON object, except where their documented rules differ (the exchange stops at 32 levels; it keeps numbers of 10^308 or more, as JavaScript does); duplicate member names, invalid UTF-8, unpaired surrogates and syntax errors are refused by both |
| `mldsa` | latticegate-mldsa and `latticegate`, ML-DSA-44, -65 and -87: verifying-key decoding, verification of arbitrary signatures (pure, and HashML-DSA with the first message byte choosing the pre-hash function), a fixed valid signature with changes, expanded signing-key import | Decode then encode is the identity; the primitive and `latticegate` accept the same keys; one-shot verification, verification through an external μ and `latticegate`'s verification agree; HashML-DSA verification refuses exactly the pre-hash functions weaker than the parameter set (`PreHashTooWeak`, and `WeakPreHash` in `latticegate`) and the two APIs agree on the others; a changed signature never verifies; an imported key's signatures verify |
| `slhdsa` | latticegate-slhdsa, the six SHAKE parameter sets: verifying-key decoding, verification of arbitrary signatures (all sets), fixed valid signatures with changes and private-key import with the key check of FIPS 205, Section 3.1 (the three fast sets: an import costs a key generation, and nothing is signed in the loop; the fixed signatures are made at build time by `fuzz/build.rs`) | Decode then encode is the identity; `verify` and `verify_internal` on M′ = 0 ‖ \|ctx\| ‖ ctx ‖ M agree; a changed signature never verifies and the unchanged one does; an imported private key exports to the same bytes, with its seed first and its verifying key last |
| `mlkem` | latticegate-mlkem and `latticegate`, ML-KEM-512, -768 and -1024: encapsulation-key decoding (FIPS 203, Section 7.2), expanded decapsulation-key import (Section 7.3 and the relation check of ADR 0021), decapsulation of arbitrary ciphertexts, a fixed valid ciphertext with changes | Decode then encode is the identity; the two APIs accept the same encapsulation keys and the same expanded decapsulation keys (a refusal is `InvalidPrivateKey`) and derive the same secrets; decapsulation is deterministic and fails exactly on a wrong length; a changed ciphertext never yields the encapsulated secret (implicit rejection) |
| `pkix` | `latticegate`: PKCS#8 and SubjectPublicKeyInfo, DER and PEM, for ML-DSA, ML-KEM and X-Wing (feature `hybrid`) | An accepted SubjectPublicKeyInfo encodes back to the same DER; an accepted private key exports to PKCS#8 that imports to the same key, and exports again to the same bytes; only the importer for the key's own algorithm accepts it; an accepted PEM block holds DER that the DER importer accepts as the same key |
| `bearer` | latticegate-tower: the `Authorization` header through `AuthLayer`, as a Tower service, and through `AuthLayer::authenticate_values` (the entry point of latticegate-actix and of the gRPC forms), which also gets the bytes `http` refuses in a header value | An independent reading of RFC 6750 and RFC 9110 ([the rules](parity.md#the-authorization-header-the-rules-every-middleware-follows)) predicts the answer and its code: no header (401), two lines or two credentials in one, a comma then `Bearer` (400, `ERR_BEARER_MULTIPLE`), a value over the limit (401, `ERR_JWT_TOO_LARGE`), another scheme (401), any other malformed credential (400, `ERR_BEARER_MALFORMED`), a well-formed token that reaches the service (200) exactly when it is a valid fixed token, and is otherwise refused (401). Its dictionary (`fuzz/dicts/bearer.dict`) holds the grammar's words and separators |
| `exchange` | latticegate-tower (feature `exchange`): the token endpoint's form body, the exchange's JSON and base64url readers, each provider preset's claim checks, the classical verifier, with one exchange per preset configured as the shared exchange cases configure it | A provider token that is exchanged has the signing input of a token in the exchange cases (a new one would need a new signature from the case keys), and the minted ML-DSA token verifies; every refusal maps to an RFC 6749 error status |
| `policy` | latticegate-policy: `Profile::from_toml_str` (public, so an application may load a profile it does not control), then every decision, schedule, check, comparison and table computed from the profile | Parsing is deterministic; a profile with a built-in name is the built-in text, byte for byte |

Each target has a seed corpus, written by
[`seed-corpus`](../fuzz/fixtures/src/bin/seed-corpus.rs) from the vendored
vectors (Wycheproof ML-DSA and ML-KEM, NIST ACVP SLH-DSA keyGen and
sigVer, the RFC 9881, 9935 and X-Wing keys,
the RFC 9964, 7515 and 8037 examples, the token-exchange cases, the built-in
policy profiles and the policy tests' custom profile) and from valid objects
it makes with the fixed keys: 1,847 files, 1.7 MB (2026-12-08), not committed. The JSON,
JWK, JWS and form targets have libFuzzer dictionaries of generic tokens of
their formats (`fuzz/dicts/`).

## Running them

```sh
rustup toolchain install nightly-2026-12-01 --profile minimal
cargo install cargo-fuzz --version 0.13.2 --locked
export FUZZ_TOOLCHAIN=nightly-2026-12-01

fuzz/run.sh --seconds 300                 # every target, 5 minutes each, 4 at a time (--jobs)
fuzz/run.sh --seconds 60 jws bearer       # some targets
fuzz/planted-panics.sh                    # each target finds a panic planted in its parser
cargo +nightly-2026-12-01 fuzz run jws fuzz/artifacts/jws/<file>   # replay an input a target failed on
FUZZ_FEATURES=aws-lc fuzz/run.sh --seconds 60 pkix mldsa mlkem jws   # latticegate's AWS-LC backend (ADR 0016)
```

With `FUZZ_FEATURES=aws-lc` the targets are built with the AWS-LC backend
of `latticegate` behind its run-time API
([ADR 0016](decisions/0016-a-second-backend-aws-lc.md)), so `mldsa` and
`mlkem` compare AWS-LC with the first-party primitives (with the empty
context only; an expanded ML-KEM key passes the primitive's checks before
AWS-LC receives it, so the two must accept the same expanded keys under
either backend, ADR 0021). CI runs `pkix`,
`mldsa`, `mlkem` and `jws` this way too, for as long as the first run.

`fuzz/run.sh` runs the fixtures' tests (exit status 2 if one fails:
nothing is fuzzed), builds the targets, writes the seed corpora into
`fuzz/corpus/<target>/` (inputs the fuzzer added stay), and prints one
line per target: seconds, executions, libFuzzer's coverage counters
(`cov`: edges reached, `ft`: features) and corpus size. An input a target
fails on goes to `fuzz/artifacts/<target>/`; turn it into a regression test
in the crate's ordinary test suite with the fix.

## In CI

| When | What | Time |
| --- | --- | --- |
| Pull request | `assurance / fuzz`: the targets whose code changed (`scripts/ci-areas.py` maps each target to the crates it drives and links and the data its seeds come from; the fuzz crate, a lockfile or the CI definition runs all), 60 s each, four at a time | At most ten targets in three rounds: about 3 minutes after a build of 3 to 6 minutes, beside the `rust` jobs, which take longer |
| Pull request | `assurance / fuzzing finds planted panics`: `fuzz/planted-panics.sh` for the same targets | One rebuild and at most 60 s per target |
| Push to `main`, weekly, by hand | Every target for 10 minutes; the corpus they grow is saved to the cache, which pull requests restore (read only, like the build caches); every planted panic | About 30 minutes |

Both jobs run the fixtures' tests first (the scripts do) and stop there,
with the failing test's message, when the fixtures cannot be built from the
data they read. Inputs a target fails on are uploaded as the
`fuzz-findings` artifact. The nightly compiler is pinned by date and
cargo-fuzz by version (`FUZZ_TOOLCHAIN`, `CARGO_FUZZ_VERSION` in
`.github/workflows/ci.yml`); change them deliberately, and run the planted
panics when you do. An older nightly can fail before any input: the
AddressSanitizer runtime of `nightly-2025-05-07` deadlocks while it starts
on macOS 26 (in `get_dyld_hdr`), so its targets print nothing and never
end.

## The Go module's fuzz tests

The Go module (`go/`, [ADR 0015](decisions/0015-go-module.md)) has native
Go fuzz tests, seeded from the adapter kit's cases
(`vectors/adapter-cases/cases.json`):

| Test | Package | What it drives, and what must hold |
| --- | --- | --- |
| `FuzzParse` | `./internal/strictjson` | the strict JSON reader: no panic; what it accepts, `encoding/json` accepts too, and reads back the same |
| `FuzzVerify` | `.` | compact JWS parsing and every check of the `Verifier`: no panic, every refusal an error with a code, nothing accepted that the key did not sign |
| `FuzzParseJWK` | `.` | `ParsePublicJWK`, `ParsePrivateJWK`, `ParseJWKSet`: no panic, refusals with `ERR_JWK_INVALID`, an accepted key written back reads as the same key |
| `FuzzBearerToken` | `./middleware` | the `Authorization` header parser: no panic, and an independent reading of the grammar (`expectedBearer`, [the rules](parity.md#the-authorization-header-the-rules-every-middleware-follows)) predicts its code, or the token it returns |

```sh
cd go && go test -run='^$' -fuzz='^FuzzVerify$' -fuzztime=20s .
```

CI's `go / fuzz` runs each for 30 seconds on a pull request and 120 seconds
on `main`; inputs a target fails on are uploaded as `go-fuzz-findings`.

## Planted panics

`fuzz/planted-panics.sh` checks the targets themselves, in the style of
`interop/mutants.sh`: in a copy of the repository (never the repository
itself), it plants one panic in each parser, the kind a parser must never
have (an unchecked index or slice, an `expect` on attacker input, a bounds
check after the access, a length check that lets a longer input through),
rebuilds the target that covers it, runs it from its seed corpus for the
60 seconds a pull request gives it, restores the file, and fails unless the
target stopped on a panic in that crate.

Run on 2026-12-08 on the tree of the recorded run below (same machine and
toolchain), 60 seconds allowed for each, before the exchange cases came to
store their tokens in parts (see [Recorded runs](#recorded-runs)):

| Target | Planted panic | File | Found after | Executions | Found by |
| --- | --- | --- | --- | --- | --- |
| `jws` | `expect` instead of `?` on a token part that is not base64url | `crates/jose/src/b64.rs` | 0.7 s | 28 | fuzzing |
| `jwk` | `pub` indexed before its length is checked | `crates/jose/src/jwk.rs` | 0.5 s | 108 | fuzzing |
| `json_parity` | `\u` escape read past the end of the text | `crates/tower/src/exchange/json.rs` | 2.0 s | 16,647 | fuzzing |
| `bearer` | first byte of an empty bearer token | `crates/tower/src/bearer.rs` | 1.8 s | 8,706 | fuzzing |
| `exchange` | percent escape read past the end of the form body | `crates/tower/src/exchange/http_endpoint.rs` | 3.5 s | 38,574 | fuzzing |
| `pkix` | DER element length not checked against the input | `crates/latticegate/src/pkix/der.rs` | 0.9 s | 123 | fuzzing |
| `policy` | edit distance (suggestions for unknown algorithm names) indexes before the first column | `crates/policy/src/registry.rs` | 0.5 s | 33 | fuzzing |
| `mldsa` | a verifying key longer than its parameter set is decoded | `crates/mldsa/src/api.rs` | 0.6 s | 0 | a seed (a Wycheproof key of the wrong length) |
| `mlkem` | an encapsulation key longer than its parameter set is decoded | `crates/mlkem/src/kem.rs` | 0.7 s | 252 | fuzzing |
| `slhdsa` | a signature longer than its parameter set is not refused before it is split (FIPS 205, Algorithm 20, line 1) | `crates/slhdsa/src/scheme.rs` | 0.6 s | 0 | a seed (an ACVP sigVer signature that is too long); run later on the same day, on the tree of the SLH-DSA change |

"Found by a seed" means an input of the seed corpus already triggers it,
which is what vendoring the Wycheproof vectors is for. Two deeper panics
were tried and are not in the script, because 60 seconds is not enough to
find them reliably:

- `crit` read before its emptiness is checked (`crates/jose/src/jws.rs`):
  the `jws` target found it once after 19 s and missed it twice in 60 s
  (500,000 to 600,000 executions each): it needs `"crit":[]` exactly, in a
  header that is otherwise valid.
- the hint count of an ML-DSA signature not checked against ω
  (`crates/mldsa/src/encode.rs`): reaching the out-of-bounds read needs more
  than ω strictly increasing hint bytes, which the `mldsa` target did not
  produce in 60 s.

Longer runs (on `main`, and OSS-Fuzz) are where bugs of that depth can be
found; a pull request's minute catches the shallow ones.

## Recorded runs

Each entry: the date, the tree, the machine and toolchain, and what
`fuzz/run.sh` printed. `cov` and `ft` are libFuzzer's counters of edges and
features reached, from the seed corpus at the start.

> [!warning] Made before the case-file change
> The five-minute run and the planted-panic run above were made while the
> exchange cases still held their provider tokens inline. When the file
> came to store them in parts (`{{jws:<index>}}`), the fixtures went on
> reading it without putting them back, until the fix of 2026-12-08: in
> that time `json_parity` stopped at set-up (no exchange for the clerk
> preset, CI's first sign), and `exchange` passed while fuzzing one preset
> of ten (oidc) whose exchange accepted none of the 3 tokens the fixtures
> found, from 1,195 seeds of which 1,175 were placeholders rather than
> tokens. Since the fix the fixtures build 10 exchanges, find all 1,050
> tokens and every exchange accepts some of its preset's (3 to 17), which
> their tests check. A one-minute run of every target and the planted-panic
> run were made again after the fix, and the five-minute run was made again
> for release 0.2.0 (both below). The record of 2026-12-08 at the end is of
> the earlier tree.

### 2026-12-23, five minutes per target, release 0.2.1

Tree: `05c7f6e7f492`, the tree of the release commit of 0.2.1 before this
record was added to it. The run began at 02:52 UTC. Machine: Apple M2 Ultra
(24 cores, 64 GB), macOS 26.5.1, `aarch64-apple-darwin`, also in use for
other work at the time. Toolchain: `rustc 1.102.0-nightly (75a3786af
2026-11-30)` (`nightly-2026-12-01`), cargo-fuzz 0.13.2, libfuzzer-sys
0.4.13; `cargo fuzz build -O --debug-assertions` (AddressSanitizer).
`fuzz/run.sh --seconds 300`: the ten targets, four at a time, one process
each, from the seed corpus that the build writes, with their dictionaries.
Nothing was found in that time.

| Target | Seconds | Executions | cov | ft | Corpus at the end | Result |
| --- | --- | --- | --- | --- | --- | --- |
| `bearer` | 302 | 5,789,961 | 5,561 | 8,120 | 836 | nothing found |
| `exchange` | 302 | 3,281,809 | 8,663 | 14,573 | 1,015 | nothing found |
| `json_parity` | 303 | 4,223,824 | 7,315 | 15,218 | 2,127 | nothing found |
| `jwk` | 303 | 1,588,294 | 3,765 | 10,909 | 1,305 | nothing found |
| `jws` | 301 | 2,494,800 | 7,267 | 15,359 | 1,831 | nothing found |
| `mldsa` | 302 | 740,088 | 4,052 | 6,339 | 393 | nothing found |
| `mlkem` | 301 | 2,873,245 | 2,477 | 3,696 | 93 | nothing found |
| `pkix` | 302 | 431,245 | 6,389 | 12,079 | 544 | nothing found |
| `policy` | 302 | 1,990,323 | 6,210 | 24,645 | 3,387 | nothing found |
| `slhdsa` | 301 | 88,479 | 1,795 | 2,806 | 224 | nothing found |

### 2026-12-10, five minutes per target, release 0.2.0

Tree: `d234b02bcc68`, the tree of the release commit of 0.2.0 before this
record was added to it. Machine: Apple M2 Ultra (24 cores, 64 GB), macOS
26.5.1, `aarch64-apple-darwin`. Toolchain: `rustc 1.102.0-nightly
(75a3786af 2026-11-30)` (`nightly-2026-12-01`), cargo-fuzz 0.13.2,
libfuzzer-sys 0.4.13; `cargo fuzz build -O --debug-assertions`
(AddressSanitizer). `fuzz/run.sh --seconds 300`: the ten targets, four at a
time, one process each, from the seed corpus that the build writes, with
their dictionaries. Nothing was found in that time.

| Target | Seconds | Executions | cov | ft | Corpus at the end | Result |
| --- | --- | --- | --- | --- | --- | --- |
| `bearer` | 302 | 5,197,402 | 5,526 | 7,973 | 821 | nothing found |
| `exchange` | 303 | 3,624,926 | 8,621 | 14,543 | 1,035 | nothing found |
| `json_parity` | 303 | 4,167,823 | 7,242 | 15,495 | 2,136 | nothing found |
| `jwk` | 304 | 1,880,259 | 3,756 | 10,817 | 1,303 | nothing found |
| `jws` | 302 | 3,006,809 | 7,054 | 14,686 | 1,781 | nothing found |
| `mldsa` | 301 | 757,884 | 4,054 | 6,249 | 379 | nothing found |
| `mlkem` | 302 | 2,983,388 | 2,477 | 3,696 | 89 | nothing found |
| `pkix` | 302 | 442,382 | 6,408 | 12,089 | 562 | nothing found |
| `policy` | 301 | 2,099,072 | 6,201 | 24,654 | 3,335 | nothing found |
| `slhdsa` | 302 | 87,362 | 1,794 | 2,696 | 219 | nothing found |

### 2026-12-09, `pkix`, `mldsa`, `mlkem`, `jws` with `FUZZ_FEATURES=aws-lc`, one minute

Tree: the AWS-LC backend (issue 39) after review (the self-test, the
narrowed `mlkem` oracle), uncommitted; aarch64-apple-darwin (Apple M2
Ultra), `nightly-2026-12-01`, cargo-fuzz 0.13.2, AWS-LC 5.12.0 through
aws-lc-rs 1.19.0. `FUZZ_TOOLCHAIN=nightly-2026-12-01 FUZZ_FEATURES=aws-lc
fuzz/run.sh --seconds 60 pkix mldsa mlkem jws`:

```text
target       seconds   executions     cov      ft    corpus  result
pkix              62      3605777    2316    3830       432  nothing found
mldsa             63       211196    4106    6126       317  nothing found
mlkem             63       445769    2598    3910       102  nothing found
jws               64       440063    6361   12482      1142  nothing found
```

### 2026-12-08, `slhdsa`, one minute

Tree: the SLH-DSA change (issue 46, part 1), uncommitted, on the same
machine and toolchain as below. `FUZZ_TOOLCHAIN=nightly-2026-12-01
fuzz/run.sh --seconds 60 slhdsa`: 62 s, 17,647 executions, cov 1,785,
ft 2,610, corpus 197 at the end (36 seeds), nothing found. Verification of
a full-length signature takes milliseconds, which is why the execution
count is low; longer runs on `main` and OSS-Fuzz give the target more.

### Found and fixed

- 2026-12-08, the first five-minute run: the `jws` target (after 223 s,
  1.8 million executions) and the `bearer` target (after 127 s, 3.8 million)
  found that latticegate-jose's `Verifier` panicked on a token whose `typ`
  header has a multi-byte character across its 13th byte, such as
  `eyJhbGciOiJNTC1EU0EtNDQiLCJ0eXAiOiJhYWFhYWFhYWFhYcOpIn0.e30.AA` (header
  `{"alg":"ML-DSA-44","typ":"aaaaaaaaaaaé"}`): the check for an
  `application/` prefix sliced the string at byte 12. The type is checked
  before the signature, so an unsigned token in an `Authorization` header
  reached it through latticegate-tower's `AuthLayer`, which requires a type
  by default. Fixed in `same_media_type` (`crates/jose/src/verifier.rs`);
  regression tests in `crates/jose/tests/verifier.rs` and
  `crates/tower/tests/verify.rs`. The token exchange's own type comparison
  uses `strip_prefix` and was not affected.

### 2026-12-08, one minute per target, after the case-file fix

Tree: the branch of pull request 65 with the fix of the fixtures (not a
release commit). Machine and toolchain as in the run below: Apple M2 Ultra,
macOS 26.5.1, `rustc 1.102.0-nightly (75a3786af 2026-11-30)`
(`nightly-2026-12-01`), cargo-fuzz 0.13.2, AddressSanitizer and debug
assertions on. `FUZZ_TOOLCHAIN=nightly-2026-12-01 fuzz/run.sh --seconds 60`,
four targets at a time. Nothing was found in that time.

| Target | Seconds | Executions | cov | ft | Corpus at the end | Result |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `bearer` | 61 | 1,959,527 | 5,231 | 7,079 | 597 | nothing found |
| `exchange` | 62 | 816,428 | 8,429 | 13,854 | 839 | nothing found |
| `json_parity` | 62 | 911,028 | 7,146 | 13,428 | 1,656 | nothing found |
| `jwk` | 63 | 264,255 | 3,590 | 9,758 | 846 | nothing found |
| `jws` | 62 | 767,657 | 6,900 | 13,870 | 1,443 | nothing found |
| `mldsa` | 61 | 163,688 | 3,879 | 5,939 | 315 | nothing found |
| `mlkem` | 62 | 487,231 | 2,698 | 4,539 | 97 | nothing found |
| `pkix` | 61 | 774,425 | 5,149 | 10,193 | 576 | nothing found |
| `policy` | 62 | 412,515 | 5,588 | 21,422 | 2,317 | nothing found |

The planted panics, run again on the same tree
(`FUZZ_TOOLCHAIN=nightly-2026-12-01 fuzz/planted-panics.sh`), were all found
within the 60 seconds allowed: `jws` 0.8 s, `jwk` 0.6 s, `json_parity` 1.4 s,
`bearer` 1.9 s, `exchange` 2.3 s, `pkix` 0.9 s, `policy` 0.9 s, `mlkem`
0.7 s, and `mldsa` 0.5 s (by a seed).

### 2026-12-08, five minutes per target (before the case-file change)

Tree: commit `c2addbe` with the changes of the fuzzing branch, the fix above
included (not a release commit: run again on the release commit, as
[releasing.md](releasing.md) says). Machine: Apple M2 Ultra (24 cores,
64 GB), macOS 26.5.1, `aarch64-apple-darwin`. Toolchain: `rustc
1.102.0-nightly (75a3786af 2026-11-30)` (`nightly-2026-12-01`), cargo-fuzz
0.13.2, libfuzzer-sys 0.4.13; `cargo fuzz build -O --debug-assertions`
(AddressSanitizer). The nine targets ran at once, one process each, from
the seed corpus, with their dictionaries. Nothing was found in that time.

| Target | Seconds | Executions | cov | ft | Corpus at the end | Result |
| --- | --- | --- | --- | --- | --- | --- |
| `bearer` | 301 | 9,218,174 | 5,361 | 8,000 | 888 | nothing found |
| `exchange` | 302 | 3,532,934 | 8,185 | 14,232 | 1,058 | nothing found |
| `json_parity` | 302 | 4,183,224 | 7,073 | 15,655 | 2,203 | nothing found |
| `jwk` | 302 | 1,657,604 | 3,763 | 10,846 | 1,284 | nothing found |
| `jws` | 303 | 3,038,609 | 6,985 | 14,584 | 1,774 | nothing found |
| `mldsa` | 303 | 775,848 | 3,903 | 6,160 | 359 | nothing found |
| `mlkem` | 303 | 2,337,598 | 2,698 | 4,539 | 95 | nothing found |
| `pkix` | 304 | 3,944,655 | 5,187 | 10,276 | 646 | nothing found |
| `policy` | 304 | 2,309,233 | 5,875 | 23,914 | 3,409 | nothing found |

The run before the fix, on the same machine and toolchain, also ran the
other seven targets for five minutes each without a finding.

## For the maintainer

### OSS-Fuzz

[`fuzz/oss-fuzz/`](../fuzz/oss-fuzz/project.yaml) holds the three files an
OSS-Fuzz project needs, written to OSS-Fuzz's guide for Rust projects
(<https://google.github.io/oss-fuzz/getting-started/new-project-guide/rust-lang/>,
read 2026-12-08): `project.yaml` (`language: rust`, sanitizer `address`,
engine `libfuzzer`, `base_os_version: ubuntu-24-04`), a `Dockerfile` from
`gcr.io/oss-fuzz-base/base-builder-rust:ubuntu-24-04` that clones this
repository, and `build.sh`, which writes the seed corpora, runs
`cargo fuzz build -O --debug-assertions`, and copies every target, its
`<target>_seed_corpus.zip` and its dictionary to `$OUT`. New targets are
picked up from `fuzz/fuzz_targets/` without changing these files.

Tried here on 2026-12-08 the way OSS-Fuzz builds a project: the
`base-builder-rust:ubuntu-24-04` image (linux/amd64, run under emulation on
the machine above; its `rustc 1.91.0-nightly (af00ff2ce 2025-09-04)` and
cargo-fuzz 0.13.2) ran its `compile` step with `SANITIZER=address`,
`FUZZING_ENGINE=libfuzzer`, `FUZZING_LANGUAGE=rust` and `build.sh` over a
copy of this tree, then `base-runner:ubuntu-24-04` ran `test_all.py` (what
`helper.py check_build` runs). Both passed: nine targets in `$OUT`, each
with its seed-corpus archive, and four dictionaries. The coverage build
(`SANITIZER=coverage`) and a submission were not tried.

Once, to submit:

1. Replace the placeholder `primary_contact` in `fuzz/oss-fuzz/project.yaml`
   with the address of an established committer of this repository that is
   linked to a Google account (OSS-Fuzz gives it access to the crash
   reports and asks it to verify itself if it differs from the commit
   history). Add others to `auto_ccs` if wanted. Nobody else can supply
   this address.
2. Fork <https://github.com/google/oss-fuzz>, copy the three files into
   `projects/latticegate/`, and check them there:
   `python3 infra/helper.py build_image latticegate`,
   `python3 infra/helper.py build_fuzzers --sanitizer address latticegate`,
   `python3 infra/helper.py check_build latticegate`, and
   `python3 infra/helper.py run_fuzzer latticegate jws`.
3. Open a pull request to google/oss-fuzz. OSS-Fuzz accepts projects with a
   significant user base or that are critical to global IT infrastructure;
   acceptance is its decision, and a reviewer may ask questions.
4. Once accepted, OSS-Fuzz builds and runs the targets daily and files what
   it finds privately, at first visible only to the contacts. Handle those
   reports as [SECURITY.md](../SECURITY.md) describes. OpenSSF Scorecard's
   Fuzzing check passes only after this: it looks for the project in
   OSS-Fuzz (or ClusterFuzzLite), not at `fuzz/`.

### OpenSSF Scorecard

`.github/workflows/scorecard.yml` runs `ossf/scorecard-action` on `main`
(on every push, weekly and when branch protection changes), publishes the
result to <https://scorecard.dev/viewer/?uri=github.com/BetaBots-LLC/latticegate>
(linked from README.md; the website's pages load nothing from other
origins, so the README links to the result instead of showing a badge
image), and uploads it to code scanning. No score is known until it has
run on GitHub.

Fixed in files: actions pinned by commit SHA (all workflows already were),
the tools/ct-valgrind base image pinned by digest, read-only or empty
top-level token permissions, a direct link for private reports in
SECURITY.md, Dependabot also for the fuzz crate's lockfile.

Not fixed in files, and why:

- `fuzz/oss-fuzz/Dockerfile` names its base image by tag: OSS-Fuzz requires
  the tag and rebuilds against the current image. Pinned-Dependencies will
  list it.
- `npm install --global npm@^11.5.1` in `release.yml` (two jobs; trusted
  publishing needs npm 11.5.1 or later) and the `npm install` of local
  tarballs in `scripts/test-npm-cli.sh`: Scorecard counts every
  `npm install` as unpinned. Pinning would mean shipping npm another way.
- Signed-Releases looks for signature or provenance files among the release
  assets (`*.sigstore.json`, `*.intoto.jsonl`, …). The release workflow
  attests every archive with `actions/attest-build-provenance`, which
  stores the attestation on GitHub rather than as an asset; attaching the
  bundle it writes to the release would satisfy the check (a change to the
  release workflow, not made here).
- SAST looks for CodeQL or a similar analyser; none runs. Adding one is a
  decision about CI time and alert handling.

Only repository settings and practice can change these; their state as
read from the GitHub API on 2026-12-08:

- Branch-Protection: the `protect-main` ruleset forbids deletion and force
  pushes and requires a pull request and the `ci` check, with 0 required
  approvals, no code-owner review, stale approvals not dismissed and no
  approval of the last push. Scorecard's higher tiers ask for at least one
  (then two) approvals, code-owner review and dismissal of stale reviews.
  Classic branch protection is off; rulesets are readable with the default
  token, so Scorecard sees them.
- Code-Review: counts merged changes approved by someone other than their
  author. With one maintainer this stays low until there is a second.
- CII-Best-Practices: the OpenSSF Best Practices badge
  (<https://www.bestpractices.dev>) is earned by filling in its
  questionnaire.
- Maintained, Contributors: activity and contributors over time.
- Webhooks: whether any repository webhook lacks a secret (not readable
  without admin rights).
