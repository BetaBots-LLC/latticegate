---
title: "ADR 0014: The JavaScript runtime's own ML-DSA and ML-KEM, trusted by self-test"
status: proposed
date: 2026-12-08
---

# ADR 0014: Runtime cryptography in the npm package

## Context

The npm package runs latticegate's Rust core as WebAssembly everywhere.
Several JavaScript runtimes now have ML-DSA and ML-KEM in their own
cryptography, through the WICG draft "Modern Algorithms in the Web
Cryptography API" (`crypto.subtle` with `raw-seed` and `raw-public` keys,
`getPublicKey`, `encapsulateBits` and `decapsulateBits`; Draft Community
Group Report of 23 October 2026, not on the W3C standards track). Where they
pass the checks below, their implementations are faster than the
WebAssembly build and keep private keys out of WebAssembly linear memory,
which any script of the page can read. Issue 38 asked for them behind the
same API, with a decision first on how a runtime's implementation is
trusted, what happens when two implementations disagree, and whether keys
may be non-extractable `CryptoKey` objects.

[ADR 0002](0002-first-party-primitives-with-a-backend-seam.md) planned
"platform" backends behind a seam; [ADR 0004](0004-seed-only-private-keys.md)
makes the seed the private key. The [threat model](../threat-model.md) makes
no timing claim for the WebAssembly build and advises preferring the
platform's own implementation where one exists.

### What the runtimes have (December 2026)

Tried on this machine where the runtime was installed; otherwise from the
runtime's documentation and source, and marked so.

| Runtime | ML-DSA | ML-KEM | Seed import | Context string | Hedged signing | Non-extractable keys | Tried |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Node.js 26.13.0 (OpenSSL 3.5.9) | `crypto.subtle` ML-DSA-44/65/87; also `node:crypto` `ml-dsa-*` key objects and `crypto.sign` with `context` | `crypto.subtle` ML-KEM-512/768/1024; also `node:crypto` `encapsulate`/`decapsulate` | `raw-seed` (32 and 64 bytes), AKP JWK with `priv`, seed-only PKCS#8 export (54 bytes) | yes, up to 255 bytes; 256 is `OperationError` | yes: two signatures of one message differ | yes: `importKey(..., false, ...)`, and `getPublicKey` works on such a key | yes. `importKey` of ML-KEM-512 prints `ExperimentalWarning: The ML-KEM-512 Web Crypto API algorithm is an experimental feature` once per process; ML-DSA and the other ML-KEM sets print nothing |
| Deno 2.7.12 | none: `"raw-seed"` is not a `KeyFormat`, `ML-DSA-65` is "Unrecognized algorithm name" | none | — | — | — | — | yes |
| Deno 2.9 and later | ML-DSA-44/65/87 on aws-lc-rs ([denoland/deno#34448](https://github.com/denoland/deno/pull/34448), merged 2026-05-29); a non-empty context is `NotSupportedError` (aws-lc-rs 1.16 does not pass it) | ML-KEM-512/768/1024 on aws-lc-rs ([#34447](https://github.com/denoland/deno/pull/34447)), `raw-seed` through the `fips203` crate ([#34924](https://github.com/denoland/deno/pull/34924), merged 2026-06-05) | `raw-seed` | empty only | not documented | not documented | **no** (not installed) |
| Bun 1.2.2 | none: formats are `raw`, `spki`, `pkcs8`, `jwk`; ML-DSA is `NotSupportedError` | none | — | — | — | — | yes |
| Bun 1.4 | `crypto.subtle` ML-DSA with a context, on BoringSSL ([oven-sh/bun#45235](https://github.com/oven-sh/bun/issues/45235), against 1.4.3; proposal [#29218](https://github.com/oven-sh/bun/issues/29218) closed as completed 2026-08-07) | not established | not established | yes in `crypto.subtle` | not established | not established | **no** |
| Chrome 158.0.8127.108 (headless, no flags) | ML-DSA-44/65/87 | ML-KEM-768/1024; ML-KEM-512 is `NotSupportedError` | `raw-seed`, AKP JWK, seed-only PKCS#8 export | yes, up to 255 bytes; 256 is `OperationError` | yes | yes | yes |
| Firefox 147.0.3 (headless) | none (`NotSupportedError`) | none (`"raw-seed"` is a `SyntaxError`) | — | — | — | — | yes |
| Safari 26.5 (and Playwright's WebKit build 27.2) | none: formats are `raw`, `spki`, `pkcs8`, `jwk` | none | — | — | — | — | yes |
| Cloudflare Workers (`workerd`) | ML-DSA-44/65/87, behind the `webcrypto_modern_algorithms` compatibility flag, on BoringSSL ([changelog, 2026-10-01](https://developers.cloudflare.com/changelog/post/2026-09-28-webcrypto-modern-algorithms/); [blog](https://blog.cloudflare.com/workers-ml-kem-ml-dsa-support/)) | ML-KEM-768/1024 behind the same flag; not ML-KEM-512 | JWK `AKP` documented; `raw-seed` not stated | not stated | not stated | not stated | **no** (Wrangler is not installed here) |

The WICG draft's `sign` runs "the ML-DSA.Sign signing algorithm, as specified
in Section 5.2 of FIPS 204", which is the hedged variant by default; its
`ContextParams.context` is optional and longer than 255 bytes is an
`OperationError`; `raw-seed` is 256 bits for ML-DSA and 512 bits (`d ‖ z`) for
ML-KEM; PKCS#8 import takes seed-only keys and refuses `expandedKey` with
`NotSupportedError`. Nothing in the draft or in these runtimes offers
deterministic signing, externally supplied signing randomness, HashML-DSA or
external μ, and none can import an expanded private key.

## Decision

1. **Trust by self-test, not by version.** The runtime's implementation of a
   parameter set is used only after it passes a known-answer test at its
   first use in the process (`info()` runs the ones not yet run):
   - ML-DSA: key generation from the seed of NIST ACVP
     `ML-DSA-keyGen-FIPS204` (the first case of the set) gives the known
     public key; the signature of NIST ACVP `ML-DSA-sigGen-FIPS204`
     (external, pure, with a context: the case with the shortest message)
     verifies, and the same signature with one bit changed, or under a
     changed context, does not; a signature the runtime makes, with the
     empty context and with a context, verifies under the WebAssembly
     implementation, and one the WebAssembly implementation makes verifies
     under the runtime and, with a bit changed, does not; an empty
     signature, and that signature one byte short and one byte long, do not
     verify (a refusal counts as not verifying); two runtime signatures of
     one message differ (hedged signing).
   - ML-KEM: key generation from `d ‖ z` of NIST ACVP
     `ML-KEM-keyGen-FIPS203` gives the known encapsulation key; the first
     key of ACVP `ML-KEM-encapDecap-FIPS203` `encapsulationKeyCheck` that
     fails the check of FIPS 203, Section 7.2 is refused; the valid
     ciphertext of Wycheproof `mlkem_<n>_test.json` (first FIPS 203 case)
     and the modified ciphertext on the same seed decapsulate to the known
     secret and the known implicit-rejection secret; encapsulations cross to
     the WebAssembly implementation and back; two encapsulations differ.
     ACVP's decapsulation cases carry only the expanded key, which WebCrypto
     cannot import, so the decapsulation answers come from Wycheproof.

   **What is tested is what is used.** When a parameter set's path is
   decided, its `crypto.subtle` functions (`importKey`, `exportKey`,
   `getPublicKey`, `sign`, `verify`, `encapsulateBits`, `decapsulateBits`)
   are captured, bound to the object they came from, before the self-test
   runs; the self-test exercises exactly those, and only those are used
   afterwards. Code that later replaces `crypto.subtle`, its prototype's
   methods or `globalThis.crypto` (a mock, a polyfill, a compromised
   dependency) changes nothing. Code in the same realm that runs before the
   first use can replace them first, and a replacement that reproduces the
   known answers could then accept forgeries; nothing in JavaScript can
   prevent that, and `init({ crypto: "wasm" })` is the answer where such
   code may run first. `crypto.getRandomValues` is still read at each call,
   as the core reads it (the README's warning about a replaced random
   source applies to both paths).

   The vectors are embedded at build time from the vendored files at the
   commits in `vectors/PINS.txt` (`scripts/build-selftest-vectors.mjs`
   writes `dist/selftest-vectors.js`, 52 KB, 35 KB gzip), and each is named
   by file and test case in `info().primitives[...].selfTest.vectors`. The
   module is loaded with a dynamic `import()` only after a probe (importing
   an all-zero seed) has shown that the runtime has the parameter set.

   Any failure, or anything thrown, means the WebAssembly implementation is
   used for that parameter set for the life of the process, silently for
   the caller and with the reason in `info().primitives`. A runtime that
   refuses a non-empty context with `NotSupportedError` while passing every
   other step is used for the empty context only (decision 5); its
   known-answer signature check is then the cross-check with the
   WebAssembly implementation, because the ACVP signature vectors used here
   carry a context.

   Measured on Node.js 26.13.0 (Apple M-series), each self-test at first
   use, including loading the vectors once: ML-DSA-44 12.3 ms, ML-DSA-65
   8.8 ms, ML-DSA-87 9.7 ms, ML-KEM-512 2.7 ms, ML-KEM-768 1.4 ms,
   ML-KEM-1024 2.0 ms.

2. **The Rust core is the reference; a throw is not an answer.**
   - A runtime operation that throws is made again in the core, for that
     call only, and the parameter set stays on the runtime: no request,
     whatever its input, can switch the runtime off for the process. Forced
     to the runtime (decision 6), the call fails with `ERR_CONFIGURATION`
     instead, and the next call tries the runtime again.
   - Only a definite answer of the runtime that contradicts itself takes the
     set off the runtime for the rest of the process: a key it made that
     fails its own pairwise-consistency test (`info()` says why). Forced to
     the runtime, every later call of that set then fails with
     `ERR_CONFIGURATION`. No request input reaches that test.
   - Refusals are the core's (decision 3): the runtime is never asked about
     an input the core refuses, and its answer on a signature is a verdict,
     not a refusal.

   A differential test in CI
   (`test/crypto-differential.test.ts`) compares the two on generated keys,
   messages, contexts and tokens and on mutated inputs. A runtime that
   accepts a forgery after passing its self-test is not detected at run
   time: detecting it would mean running the core on every call.

3. **Same API, same results, same errors.** Only the primitive operation
   runs on the runtime; everything else stays in the core, split so that
   the core prepares the exact bytes and the key, and finishes:
   - **Verification.** `jwtVerifyPrepare(token, keys, options)` makes every
     check of `jwtVerify` before the signature in its order (length, form,
     header, claims JSON, issuer, key selection) and fails as `jwtVerify`
     would; otherwise it returns the selected public key, the signing input
     and the signature, **and** the outcome for each verdict: the result or
     the first failing check after the signature (`exp`, `nbf`, `iat`,
     `aud`) if the signature verifies, `ERR_JWT_SIGNATURE_INVALID` if it does
     not. JavaScript only selects with the primitive's verdict, so no token
     the core alone would refuse is accepted, and a forged expired token is
     still `ERR_JWT_SIGNATURE_INVALID`. The verdict fails closed: it is
     `true` only from the primitive answering exactly `true` for a complete
     check, or from the core saying explicitly (`signatureChecked: true`)
     that it checked the signature itself; a partial check is
     `ERR_INTERNAL`. A signature whose length is not the parameter set's is
     invalid without asking either implementation (the core gives that token
     `ERR_JWT_SIGNATURE_INVALID` too), so no runtime sees one. In Rust this
     is `Verifier::verify_external` and `ExternalVerification::finish` of
     `latticegate-jose`, behind a new feature, `hazmat-external-signature`,
     which shares the one implementation of the verifier's order with
     `Verifier::verify`. The feature is named as `hazmat` is elsewhere in
     this workspace because `finish(true)` believes its caller: its
     documentation says, in plain words, that `true` must be ML-DSA.Verify
     over exactly the check's bytes and key, and that anything else accepts
     forged tokens. It is off by default, not in the docs.rs build, and
     `crates/jose/tools/no-hazmat` checks in CI that the default build has
     none of it. Making the verdict harder to fake in the type system (a
     `Verdict` that only a function given the check's bytes can produce) was
     considered and not done: any such function can return `true`, and the
     WebAssembly bindings need the outcome for both verdicts before the
     primitive has answered, across an asynchronous boundary, so the type
     would protect nothing that the name and the documentation do not.
   - **Signing.** `jwtSignPrepare(jwk, claims, now, expiresIn, typ)` makes
     the checks of `jwtSign` on the key that need no seed and throws their
     errors; it returns the public key the JWK names, the signing input or
     the first failing check of the claims, and the core's errors for a
     `priv` that is not canonical base64url of 32 bytes and for a seed whose
     public key is not `pub` (`DetachedSigningKey` and `jws::UnsignedJws` in
     `latticegate-jose`, same feature). JavaScript then reports, in the
     core's order, the seed's encoding error, then the mismatch (the runtime
     derives the public key), then the claims error; otherwise the runtime
     signs and `jwsFinish(algorithm, input, signature)` assembles the token
     after checking the signature's length.
   - **The JWK functions.** `jwkPrivatePrepare` does the same for
     `jwk.toPublic`, `jwk.toKeyPair` and `jwk.thumbprint` of a private JWK,
     returning their results; `jwk.fromKeyPair` has the runtime derive the
     public key and the core write the JWK from it, with `keyPairMismatch()`
     the core's error for a `publicKey` that is not the seed's.
   - **Primitives.** `mldsa.*` and `mlkem.*` take the runtime only for a
     parameter set named exactly and for keys, signatures, ciphertexts and
     contexts of the lengths FIPS 203 and 204 allow; any other input goes to
     the core, which refuses it with its own error and message.
     `mlkem.encapsulate` has the core make the check of FIPS 203, Section 7.2
     (`mlkemCheckPublicKey`, no secret involved) before the runtime sees the
     key. Key generation on the runtime draws the seed from
     `crypto.getRandomValues`, as the core does, and makes the same
     pairwise-consistency test.

   Every refusal is the core's; the differential test compares code, kind
   and message. One decision is the runtime's: whether a seed's public key
   is `pub` (the runtime derives it, so that the seed stays out of
   WebAssembly); its key generation is part of the self-test.

4. **Seed-only keys stay seed-only.** The runtime receives seeds through
   `raw-seed`, imports them as non-extractable keys that live for one call,
   and is used for signing only where it can import a seed (every runtime
   above that has ML-DSA can). On the runtime path, for calls that succeed
   and for calls the core refuses alike, the seed does not enter
   WebAssembly memory in `mldsa.*`, `mlkem.*`, `jwk.generate`,
   `jwk.fromKeyPair`, `jwk.toPublic`, `jwk.toKeyPair`, `jwk.thumbprint` and
   `jwt.sign`: the core gets the JWK's JSON text with the value of `priv`
   replaced by the empty string. That replacement is made only when it is
   exact: the quoted value of `priv` occurs once in the text, and
   `JSON.parse` of both texts agrees on every other member. A test counts
   calls of every export that takes a seed or a private JWK and finds none
   on the runtime path, refusals included, and finds neither the seed nor
   its text in the module's memory. The seed does enter WebAssembly in
   three cases: a call the runtime throws on, which the core then makes
   (`auto` only); a private JWK whose `priv` is written with escapes or
   whose text occurs more than once, which the core checks whole (`auto`
   only; forced to the runtime it is `ERR_CONFIGURATION`); and text that is
   not JSON, which goes to the core as it is and is refused there. Seeds
   are wiped wherever the package holds them in a `Uint8Array`; strings
   cannot be wiped: the caller's JWK, the copy of `priv` that `JSON.parse`
   makes, and the `priv` of a JWK the package returns.

   **Non-extractable `CryptoKey` objects as a public feature are out of
   scope.** Every function takes and returns seeds as bytes (ADR 0004), and
   a `CryptoKey` cannot be exported to WebAssembly, so a second form of
   every key-taking function would be needed, available only where the
   runtime passed its self-test, with no fallback where it did not: that is
   a different API, not a different backend. It would take a key type of
   its own (an opaque handle wrapping a `CryptoKey`), `generateKeyPair` and
   `importKey` that return it, signing and decapsulation that accept it,
   `jwt.sign` with it (the core would need the public JWK alongside), a rule
   for what happens when the runtime path is later disabled (the key is
   lost: refuse with a specific error), and storage advice (IndexedDB keeps
   `CryptoKey` objects). It belongs in its own decision record.

5. **Anything the runtime cannot do exactly goes to WebAssembly, per call,
   under `auto`:** a context string a runtime refuses with
   `NotSupportedError` (recorded as `contexts: false`), and a parameter set
   it lacks (Chrome's ML-KEM-512). Forced to the runtime, those calls fail
   (decision 6). The package exposes no pre-hash variants, deterministic
   signing or externally randomised signing, so none reaches the runtime.

6. **A switch forces a path.** `init({ crypto: "auto" | "wasm" | "runtime" })`
   (before any other call; it takes precedence) and, in Node.js, Deno and
   Bun, the environment variable `LATTICEGATE_CRYPTO` (Deno reads it only if
   `--allow-env` already grants it, so that it never prompts). The default
   is `auto`. **Forced to `runtime`, the primitive runs in the runtime or
   the call fails with `ERR_CONFIGURATION` naming why**: a parameter set it
   lacks or that failed its self-test, a context it cannot pass, a call it
   threw on (that call only), a private JWK the split cannot take. Two
   kinds of call still reach the core, and run no primitive there: an
   input the core refuses on its name or its lengths (the core's own error,
   as on every path), and text that is not JSON (the core refuses it). A
   `jwt.verify` whose `algorithms` names something other than ML-DSA is
   refused by the core before any signature is checked. An invalid value of
   the variable is `ERR_CONFIGURATION` at the first call.
   `info()` reports `crypto` (the setting), `backend` (`wasm`, `runtime`,
   `none` or `mixed`) and `primitives`: per parameter set its `path`
   (`runtime`, `wasm` or `none`), `implementation`, `reason`, `contexts` and
   `selfTest` (passed, milliseconds, vectors), as `backend::active()` does
   in Rust. These are frozen copies: the decisions themselves stay inside
   the package, so that code that changes what `info()` returned (a caller,
   a deep merge, a normaliser) changes no path.

7. **No claim about timing or validation for the runtime path** beyond what
   the runtime documents. The runtime's implementation is someone else's
   code (OpenSSL in Node.js, BoringSSL in Chrome and Cloudflare Workers,
   aws-lc-rs and the `fips203` crate in Deno) that this project has not
   reviewed; `info().constantTime` and `info().validated` stay `false`;
   [compliance.md](../compliance.md) and the
   [threat model](../threat-model.md) carry the wording.

8. **Loading.** The WebAssembly module is still instantiated on the runtime
   path, for two reasons: the core does all of JOSE, JWK and policy, and
   the self-test compares the runtime with it. Nothing is smaller to load:
   the module grew by 17 KB (6.6 KB gzip) for the new functions
   (900,118 bytes, 325,365 gzip), the JavaScript of the root entry by five
   modules (64,272 to 117,543 bytes; 18,933 to 32,609 gzip, unminified,
   `scripts/size.mjs`), and the self-test vectors (52,372 bytes, 34,577
   gzip) are loaded once per process where a runtime has ML-DSA or ML-KEM.
   The auth kit's subpaths add nothing. What gets faster is each operation
   (measured below).

## Consequences

Time per operation on Node.js 26.13.0, Apple M-series, mean of 300 to 500
runs after warm-up, in milliseconds (`wasm` forced, then `runtime` forced):

| | Key generation | Sign / encapsulate | Verify / decapsulate | `jwt.sign` | `jwt.verify` |
| --- | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 | 0.78 / 0.59 | 0.63 / 0.43 | 0.19 / 0.10 | 0.66 / 0.54 | 0.25 / 0.19 |
| ML-DSA-65 | 1.32 / 0.83 | 0.96 / 0.70 | 0.31 / 0.14 | 1.04 / 0.80 | 0.39 / 0.24 |
| ML-DSA-87 | 1.76 / 1.06 | 1.23 / 0.78 | 0.51 / 0.21 | 1.27 / 0.95 | 0.62 / 0.33 |
| ML-KEM-512 | 0.17 / 0.13 | 0.071 / 0.071 | 0.119 / 0.075 | | |
| ML-KEM-768 | 0.24 / 0.16 | 0.111 / 0.104 | 0.177 / 0.097 | | |
| ML-KEM-1024 | 0.34 / 0.21 | 0.162 / 0.152 | 0.256 / 0.129 | | |

Encapsulation is no faster on the runtime path: the core's check of the key
(FIPS 203, Section 7.2, decision 3) costs about what the runtime saves. The
other operations are 1.2 to 2.5 times faster.

`jwt.verify` was first slower on the runtime path (0.46 ms for ML-DSA-65):
the core expanded the public key (the matrix A, 22 to 68 KB, about 0.25 ms
in WebAssembly) while parsing the JWK, only for the runtime to verify. So
`latticegate-jose`'s `VerifyingKey` now keeps the encoding and expands it at
its first verification. This is the one change outside the feature: the API
is unchanged, a JWK Set's unused keys are never expanded, and every test of
the crate passes.

- Applications get the faster path without changing code; `info()` says
  which path each parameter set took. `LATTICEGATE_CRYPTO=wasm` or
  `init({ crypto: "wasm" })` restores the previous behaviour exactly.
- Node.js users of ML-KEM-512 see Node's `ExperimentalWarning` once.
- Calls on the runtime path are asynchronous for real (the runtime completes
  them on another thread). A test that created rejected promises and
  attached handlers only after awaiting other signing, and one that faked
  timers around a verification, had to be made independent of that timing.
- CI runs the whole package suite twice, forced to each path
  (`LATTICEGATE_CRYPTO=runtime` and `wasm`); the suite takes about 5 seconds
  locally, so the second run costs about that plus `pnpm`'s start-up.
- The planted-bug check (`scripts/mutate-kit.mjs`, 28 mutants for this
  record) covers the self-test (skipped, and each of its checks ignored),
  functions other than the captured ones used, `info()` handing out the
  decisions, a runtime verdict trusted where the core refused, a partial
  check from the core accepted, a wrong-length signature sent to the
  runtime, `jwt.verify` never or always on the runtime, the seed's checks of
  `jwt.sign` and the JWK functions, the ML-KEM key check left to the
  runtime, a throw taken as a disagreement or run in WebAssembly when
  forced, forced `runtime` not failing, the switch ignored (option and
  variable), and a context sent to a runtime that cannot pass it.
- A later review found the first version of this design trusting
  `globalThis.crypto.subtle` as it was at each call, handing out the
  decisions through `info()`, sending wrong-length signatures to the
  runtime, switching a parameter set off for good on any throw (one
  request could cause that), and passing the seed to the core on refusals;
  the decisions above are the corrected ones.

## Revisit if

- A runtime ships deterministic or externally randomised ML-DSA signing,
  HashML-DSA, or expanded-key import in WebCrypto: decision 5 then has
  something to route.
- Non-extractable keys are wanted: write the decision record decision 4
  describes.
- A runtime's implementation gains a FIPS 140-3 certificate for the build a
  package manager installs: the compliance wording may then name it, with
  the certificate number.
