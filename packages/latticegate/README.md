# latticegate

Post-quantum authentication for JavaScript and TypeScript: ML-DSA
signatures (FIPS 204), ML-KEM key encapsulation (FIPS 203), and JSON Web
Tokens and Keys as standardized in [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964),
with policy profiles that tell you which algorithms to accept and whether
your tokens fit through your cookies, headers and proxies. One package for
browsers, bundlers, Node.js, Deno, Bun and Cloudflare Workers.

> [!warning] Experimental and unaudited
> This package runs latticegate's own Rust implementations of ML-DSA and
> ML-KEM, compiled to WebAssembly. They implement FIPS 204 and FIPS 203 and
> are tested against NIST ACVP, Wycheproof and C2SP CCTV vectors and
> against independent implementations, but they have **not** been
> independently audited and are **not** FIPS 140-3 validated. WebAssembly
> gives **no timing guarantee**. Do not rely on this package to protect
> production secrets yet. See [What this build does not protect against](#what-this-build-does-not-protect-against).

## Contents

- [Install](#install)
- [Five-minute tour](#five-minute-tour)
- [Do you need post-quantum cryptography in the frontend?](#do-you-need-post-quantum-cryptography-in-the-frontend)
- [API reference](#api-reference)
- [Where it runs](#where-it-runs)
- [Content-Security-Policy](#content-security-policy)
- [What this build does not protect against](#what-this-build-does-not-protect-against)
- [Sizes and speed](#sizes-and-speed)
- [Testing](#testing)
- [Building from source](#building-from-source)

## Install

> [!note]
> Version 0.1.0 is not published to npm yet. Until it is, build it from
> this repository ([Building from source](#building-from-source)) and
> install the directory or the tarball `pnpm pack` makes.

```sh
npm install latticegate          # or: pnpm add / yarn add / bun add latticegate
deno add npm:latticegate
```

No configuration: the right build is picked by the `exports` conditions of
your runtime or bundler, and the WebAssembly module loads on first use.
Every function returns a Promise. (One exception: a server bundle that
inlines the package and is deployed without `node_modules`; see
[Server bundles](#server-bundles).)

## Five-minute tour

Issue a post-quantum token on your auth server and verify it in your API.
This is [`examples/quickstart.ts`](examples/quickstart.ts), which runs as is.

```ts
import { jwk, jwt } from "latticegate";

// 1. Once: make a signing key. Keep the private JWK in your secret manager
//    (JSON.stringify it); give the public JWK to your APIs.
const privateKey = await jwk.generate(); // ML-DSA-65
const publicKey = await jwk.toPublic(privateKey);

// 2. Auth server: issue a token. It expires after five minutes by default.
const token = await jwt.sign(
  { iss: "https://id.example.com", sub: "user-123", aud: "orders-api" },
  privateKey,
);

// 3. API: verify it. The algorithm allow-list, the issuer and the audience
//    are required; there is no default to forget.
const { claims } = await jwt.verify(token, publicKey, {
  algorithms: ["ML-DSA-65"],
  issuer: "https://id.example.com",
  audience: "orders-api",
});
console.log(claims.sub); // "user-123"
```

Everything you did not choose is a safe default: ML-DSA-65 (the default of
the `pq-web` and `nist-default` profiles), hedged signing with fresh
randomness from `crypto.getRandomValues`, the 32-byte seed as the private
key, a key ID that is the key's RFC 9964 thumbprint, a five-minute lifetime,
and a verifier that never uses keys named or embedded in the token.

When something is wrong, the error says what to change:

```ts
import { LatticegateError } from "latticegate";

try {
  await jwt.verify(token, publicKey, { algorithms: ["ML-DSA-65"], issuer: "https://id.example.com", audience: "billing" });
} catch (error) {
  if (error instanceof LatticegateError && error.code === "ERR_JWT_AUDIENCE_MISMATCH") {
    // "token is not intended for this audience: none of its aud values is in the audience option"
  }
}
```

**Will the token fit?** Post-quantum signatures are large: an ML-DSA-65 JWT
is about 4.7 KB, more than the 4096 bytes browsers must store per cookie.
Check before you ship:

```ts
import { policy } from "latticegate";

const budget = await policy.tokenBudget("pq-web", { claims, transport: "cookie" });
budget.fits; // false
budget.findings[0]?.explanation;
// "4709 bytes with ML-DSA-65 exceeds 4096 by 613 bytes: Browsers are only required to
//  store cookies up to this size; a larger cookie may be dropped without any error."
```

Put an opaque session ID in the cookie and keep the token on the server, or
send the token in an `Authorization: Bearer` header.

**Lower level**: sign bytes with a context, or agree on a shared secret.

```ts
import { mldsa, mlkem } from "latticegate";

const keys = await mldsa.generateKeyPair("ML-DSA-65");
const signature = await mldsa.sign("ML-DSA-65", keys.privateKey, "approve payment 42", { context: "my-app/v1" });
await mldsa.verify("ML-DSA-65", keys.publicKey, "approve payment 42", signature, { context: "my-app/v1" });
// resolves to true, or rejects with ERR_SIGNATURE_INVALID: never false

const receiver = await mlkem.generateKeyPair("ML-KEM-768");
const { ciphertext, sharedSecret } = await mlkem.encapsulate("ML-KEM-768", receiver.publicKey);
const same = await mlkem.decapsulate("ML-KEM-768", receiver.privateKey, ciphertext); // equals sharedSecret
```

## Do you need post-quantum cryptography in the frontend?

Usually not, and the first steps are on the server.

| You want to | Do this | Frontend PQC? |
| --- | --- | --- |
| Protect traffic between browsers and your servers from "harvest now, decrypt later" | Turn on hybrid key exchange (`X25519MLKEM768`) in TLS on your servers, load balancers and CDN. Chrome, Edge, Firefox and Safari 26 already offer it. | **No** |
| Make your login tokens post-quantum | Sign tokens on the server with ML-DSA (`jwt.sign`), verify them on the server (`jwt.verify`), and give the browser an opaque session cookie. | **No**: this package, on the server |
| Check a token in the browser | Only as a convenience: the server must verify anyway. | Rarely |
| Sign in the browser (document signing, transaction approval, device-bound requests) | ML-DSA in the client, with the key stored as well as the platform allows (see below). | **Yes** |
| End-to-end encryption, where the server must not read the data | ML-KEM (ideally in a hybrid) in the client. | **Yes** |
| Post-quantum passkeys or WebAuthn | Not possible yet: authenticators do not offer ML-DSA. | Not yet |

Long-term private keys belong on a server or in a platform authenticator
(Secure Enclave, Android Keystore, a hardware security module). A key in a
web page is only as safe as every script that runs in that page.

## API reference

```ts
import { mldsa, mlkem, jwt, jwk, policy, info, init, LatticegateError } from "latticegate";
```

All byte strings are `Uint8Array` (a Node.js `Buffer` is one). Messages and
contexts may also be strings, which are encoded as UTF-8. Private keys are
always **seeds**: 32 bytes for ML-DSA, 64 for ML-KEM, the format of RFC 9964
JWKs and of WebCrypto's `raw-seed`. Expanded private keys (2,560 to 4,896
bytes for ML-DSA, as some libraries export them) are refused with a message
that says so.

### `mldsa`: signatures (FIPS 204)

| Function | Returns |
| --- | --- |
| `mldsa.generateKeyPair(algorithm = "ML-DSA-65")` | `{ algorithm, publicKey, privateKey }` |
| `mldsa.getPublicKey(algorithm, privateKey)` | `publicKey` |
| `mldsa.sign(algorithm, privateKey, message, { context? })` | `signature` (hedged: two signatures of one message differ; both verify) |
| `mldsa.verify(algorithm, publicKey, message, signature, { context? })` | `true`; rejects with `ERR_SIGNATURE_INVALID` if the signature does not verify |
| `mldsa.algorithms`, `mldsa.defaultAlgorithm`, `mldsa.sizes` | constants |

`algorithm` is `"ML-DSA-44"`, `"ML-DSA-65"` or `"ML-DSA-87"` (CNSA 2.0). The
`context` (at most 255 bytes) binds a signature to one use of a key: a
signature verifies only with the context it was made with; a misspelt
option name (`ctx`) is refused rather than read as "no context".

`verify` never resolves to `false`. It resolves to `true`, or rejects with
`ERR_SIGNATURE_INVALID` (kind `signature`) for any signature that does not
verify, and with another code for arguments that cannot be right (unknown
algorithm, public key of the wrong length, context over 255 bytes). So
`await mldsa.verify(...)` on its own is an assertion, like `jwt.verify`, and
an unchecked result cannot let a forgery through:

```ts
try {
  await mldsa.verify("ML-DSA-65", publicKey, message, signature);
} catch (error) {
  if (error instanceof LatticegateError && error.code === "ERR_SIGNATURE_INVALID") return reject();
  throw error;
}
```

> [!warning]
> Remember the `await`. `if (mldsa.verify(...))` tests a Promise, which is
> always truthy, so that branch runs for every signature (and the rejection
> surfaces later as an unhandled rejection). No asynchronous function can
> prevent this at run time. TypeScript reports it (TS2801) only with
> `strictNullChecks`, which `strict` turns on; in JavaScript, or in
> TypeScript without `strict`, use a linter rule such as typescript-eslint's
> `no-misused-promises`.

### `mlkem`: key encapsulation (FIPS 203)

| Function | Returns |
| --- | --- |
| `mlkem.generateKeyPair(algorithm = "ML-KEM-768")` | `{ algorithm, publicKey, privateKey }` |
| `mlkem.getPublicKey(algorithm, privateKey)` | `publicKey` |
| `mlkem.encapsulate(algorithm, publicKey)` | `{ ciphertext, sharedSecret }` |
| `mlkem.decapsulate(algorithm, privateKey, ciphertext)` | `sharedSecret` (32 bytes) |
| `mlkem.algorithms`, `mlkem.defaultAlgorithm`, `mlkem.sizes` | constants |

`algorithm` is `"ML-KEM-512"`, `"ML-KEM-768"` (NIST's recommended default)
or `"ML-KEM-1024"` (CNSA 2.0). `encapsulate` checks the public key first
(FIPS 203, Section 7.2) and rejects a bad one with `ERR_INVALID_PUBLIC_KEY`.
A ciphertext modified in transit does not make `decapsulate` fail: it
yields an unrelated secret (implicit rejection), so authenticate what you
derive from it. Derive keys from the shared secret with a KDF (HKDF) and use
an AEAD cipher; prefer a fresh key pair per exchange where the protocol
allows it.

### `jwk`: ML-DSA keys as JSON Web Keys (RFC 9964 `AKP`)

| Function | Returns |
| --- | --- |
| `jwk.generate(algorithm = "ML-DSA-65")` | private JWK `{ kty: "AKP", alg, kid, pub, priv }` |
| `jwk.toPublic(privateJwk)` | public JWK `{ kty, alg, kid, pub }` |
| `jwk.thumbprint(jwk)` | the RFC 7638 thumbprint (RFC 9964, Section 6) |
| `jwk.keySet(publicJwks)` | `{ keys: [...] }` for your `jwks_uri`; private keys are refused |
| `jwk.fromKeyPair({ algorithm, privateKey, publicKey? }, { kid? })` | private JWK of a raw key pair |
| `jwk.fromPublicKey(algorithm, publicKey, { kid? })` | public JWK of a raw public key |
| `jwk.toKeyPair(privateJwk)` | `{ algorithm, publicKey, privateKey, kid }` |
| `jwk.toPublicKey(publicJwk)` | `{ algorithm, publicKey, kid }` |

JWKs can be passed as objects or JSON text. Imports check everything RFC
9964 allows: `alg` required and an ML-DSA name, `pub` of the exact length,
`priv` exactly the 32-byte seed, `pub` matching `priv` (Section 7.4), no
members of other key types, `use` and `key_ops` consistent.

### `jwt`: tokens

```ts
jwt.sign(claims, privateJwk, { expiresIn?, type?, currentDate? }): Promise<string>
jwt.verify(token, publicKeys, options): Promise<{ claims, header, algorithm, postQuantum, issuer, keyId }>
```

`jwt.sign` adds `iat` and `exp` (`expiresIn` seconds later; default 300, at
most 86,400) unless the claims set `exp`, and uses the header
`{"alg", "kid", "typ": "JWT"}` (`type: "at+jwt"` for OAuth access tokens).
Times are seconds since 1970, not milliseconds; a millisecond value is
refused.

`jwt.verify` takes the issuer's public JWK, an array of them, or its JWK Set,
and these options:

| Option | Required | Meaning |
| --- | --- | --- |
| `algorithms` | yes | The algorithms you accept, e.g. `["ML-DSA-65"]`. No default. `none` and HMAC are never accepted. |
| `issuer` | yes | The `iss` your identity provider uses. |
| `audience` | yes, or `anyAudience: true` | The `aud` value(s) that name this service. `anyAudience` is for an issuer that issues tokens for this service alone; the two exclude each other. |
| `clockTolerance` | no | Clock skew in seconds, default 60, at most 600. |
| `maxTokenLength` | no | Bytes, default 16,384; checked before any work. |
| `typ` | no | Require this `typ` header, e.g. `"at+jwt"` (RFC 8725, Section 3.11). |
| `currentDate` | no | The time to check against (tests, replays). |

Any other option is refused with `ERR_CONFIGURATION`, so that a check you
asked for can never be skipped silently. Options of other JWT libraries that
this one does not implement (`subject`, `maxTokenAge`, `requiredClaims`)
get a message saying what to do instead: compare `claims.sub` or
`claims.iat` yourself after `verify` resolves, and check any claim you need
beyond `exp`, `iss` and `aud`, which are always required. A misspelt name
(`clockTolerence`) gets the closest correct one. `jwt.sign` refuses unknown
options the same way, with `ERR_INVALID_ARGUMENT`.

Checks run in this order, and the first failure decides the error code:
length; three canonical base64url parts; header (`alg` in `algorithms`,
`crit`, `b64`, `typ`); claims JSON (no duplicate names); `iss` equals
`issuer`; the key, chosen only among the keys you passed whose own
algorithm equals `alg`, by `kid` if present (keys named or embedded in the
token, `jwk`, `jku`, `x5u`, are never used); the signature (empty context,
RFC 9964, Section 5); `exp` (required), `nbf`, `iat` not in the future;
`aud`.

### `policy`: profiles and size budgets

```ts
policy.check(profile, algorithm, use, { date? }): Promise<PolicyDecision>
policy.tokenBudget(profile, token, { date? }): Promise<TokenBudget>
policy.describe(profile): Promise<ProfileSummary>
policy.profiles // ["cnsa2-strict", "cnsa2-transitional", "nist-default", "eu-hybrid", "pq-web", "compat"]
```

`profile` is a built-in name or `{ toml: "..." }` for your own profile file
(format in [docs/profiles.md](../../docs/profiles.md)). `use` is `"sign"`,
`"verify"` or `"key-establishment"`. Decisions are `allowed`, `deprecated`
(still accepted, with the last day in `until`) or `denied`, with a `reason`,
whether the algorithm is quantum-vulnerable, and the published sources
(`basis`) behind the rule. Every query takes a date (default today, UTC), so
you can ask today what breaks in 2031:

```ts
await policy.check("nist-default", "ES256", "verify", { date: "2031-06-01" });
// { decision: "deprecated", until: "2035-12-31", quantum: "vulnerable", basis: [NIST IR 8547, ...], ... }
```

`tokenBudget` takes `{ claims }` (or `{ payloadBytes }`), `transport`
(`"bearer"` by default, `"dpop"` or `"cookie"`) and optional header and
request sizes, computes the worst case over every algorithm the profile
accepts, and checks it against documented limits (the RFC 6265 cookie
floor, nginx, Apache httpd, Node.js, HAProxy, Envoy, AWS, Cloudflare,
HTTP/2) and the profile's own maximum. Its sizes are exact for tokens made
by `jwt.sign`.

The profiles are the latticegate project's reading of published guidance.
Adopting one does not make a product compliant with, approved under, or
certified against any of the documents they cite.

### `info()`, `init()` and errors

`info()` resolves to `{ backend: "wasm", implementation: "latticegate-rust",
maturity: "experimental — unaudited", audited: false, validated: false,
constantTime: false, version, coreVersion, algorithms, components, warnings }`.
`implementation` names the code compiled to WebAssembly (latticegate's own
Rust crates); `backend` says how it runs. Show the `warnings` to whoever
decides to use this package.

`init(source?)` loads the WebAssembly module now instead of on first use;
pass a `URL`, the bytes, a `Response` or a compiled `WebAssembly.Module` if
you serve the file yourself (`latticegate/latticegate.wasm` is exported for
that).

Every rejection is a `LatticegateError` with a stable `code` and a `kind`
(`argument`, `configuration`, `key`, `malformed`, `policy`, `signature`,
`random`, `runtime`, `internal`), including for values JSON cannot represent
(a `BigInt` claim, a cycle) and for option names a function does not
implement. Match on `code`; messages may improve.

| Codes | When |
| --- | --- |
| `ERR_INVALID_ARGUMENT`, `ERR_INVALID_LENGTH`, `ERR_UNKNOWN_ALGORITHM`, `ERR_WRONG_ALGORITHM_KIND`, `ERR_ALGORITHM_NOT_ENABLED`, `ERR_CONTEXT_TOO_LONG` | A value passed in cannot be right, or an option name is not one the function supports. Unknown names come with a suggestion (`"mldsa65"`: did you mean `"ML-DSA-65"`?). |
| `ERR_CONFIGURATION` | Verifier options are missing, unknown, or contradict each other. |
| `ERR_INVALID_PUBLIC_KEY`, `ERR_INVALID_PRIVATE_KEY`, `ERR_UNEXPECTED_ALGORITHM`, `ERR_JWK_INVALID` | A key could not be imported. |
| `ERR_JWT_TOO_LARGE`, `ERR_JWT_MALFORMED`, `ERR_JWT_INVALID_CLAIM` | Kind `malformed`: the token is not well formed. |
| `ERR_JWT_ALGORITHM_NOT_ALLOWED`, `ERR_JWT_CRITICAL_HEADER`, `ERR_JWT_UNENCODED_PAYLOAD`, `ERR_JWT_TYPE_MISMATCH`, `ERR_JWT_MISSING_CLAIM`, `ERR_JWT_UNKNOWN_ISSUER`, `ERR_JWT_KEY_NOT_FOUND`, `ERR_JWT_AMBIGUOUS_KEY`, `ERR_JWT_EXPIRED`, `ERR_JWT_NOT_YET_VALID`, `ERR_JWT_ISSUED_IN_FUTURE`, `ERR_JWT_AUDIENCE_MISMATCH` | Kind `policy`: a well-formed token your options reject. |
| `ERR_JWT_SIGNATURE_INVALID`, `ERR_SIGNATURE_INVALID` | Kind `signature`: the only codes that say a token (`jwt.verify`) or a message (`mldsa.verify`) may have been forged or tampered with. |
| `ERR_UNKNOWN_PROFILE`, `ERR_PROFILE_INVALID`, `ERR_TOKEN_BUDGET` | Policy inputs. |
| `ERR_RANDOM_SOURCE` | `crypto.getRandomValues` failed. Nothing was generated; there is no fallback. |
| `ERR_WASM_LOAD` | The module could not be loaded; the message names the likely cause (usually the [CSP](#content-security-policy)). |
| `ERR_PAIRWISE_CONSISTENCY`, `ERR_INTERNAL` | A bug or a hardware fault. Please report it. |

## Where it runs

| Runtime or tool | How the module loads | Tested here |
| --- | --- | --- |
| Node.js | `exports` condition `node`: read from disk next to `dist/node.js` | Node.js 26.13.0. `engines` says `>=20` (needs `globalThis.crypto`); versions before 26 are not tested. |
| Deno | condition `deno`: same file | Deno 2.7.12 (`--allow-read`) |
| Bun | condition `bun`: same file | Bun 1.2.2 |
| Browsers, without a bundler | condition `browser`: `fetch` of `new URL("./wasm/latticegate_bg.wasm", import.meta.url)`, streaming compilation when served as `application/wasm` | Chrome 158 (headless) |
| Vite | `browser` condition; `vite build` emits the `.wasm` as a separate asset | Vite 8.3.8 build and dev server, in Chrome 158 |
| Cloudflare Workers | condition `workerd`: the `.wasm` is imported as a module, which Wrangler compiles at deploy time (Workers refuse to compile WebAssembly at run time) | Wrangler 4.165.0, `wrangler dev` with local workerd 2026-11-18 |
| Anything else | `init(urlOrBytesOrModule)` | — |

### Server bundles

When a server build inlines the package into its own bundle (Vite SSR with
`ssr.noExternal`, which serverless and edge presets use; esbuild or Rollup
single-file bundles), the bundler does not copy the `.wasm` file, because
Node.js reads it from disk rather than importing it. The Node.js entry then
looks for it in two places: next to its own code, and through the package's
export `latticegate/latticegate.wasm` resolved from the bundle (which works
wherever `node_modules/latticegate` of the same version is installed). If
neither exists, the first call rejects with `ERR_WASM_LOAD` and a message
naming the fixes:

- keep the package external to the server bundle (Vite:
  `ssr: { external: ["latticegate"] }`), so that it is installed and loaded
  from `node_modules`; or
- load the file yourself before the first call:

```ts
import { readFile } from "node:fs/promises";
import { init } from "latticegate";

await init(await readFile("/srv/app/latticegate_bg.wasm")); // copied there by your deploy step
```

`scripts/test-exports.mjs` checks all three cases with a Vite SSR build.
Nitro and TanStack Start presets have not been tested.

On Cloudflare Workers, generate keys and sign inside a request handler:
Workers refuse to produce random values in the global scope, which this
package reports as `ERR_RANDOM_SOURCE`.

Not tested: Firefox, Safari, webpack, Rollup, esbuild and Parcel on their
own, Next.js, Nitro/TanStack Start server presets, Vercel Edge, Deno Deploy,
Node.js before 26. React Native's Hermes engine has no WebAssembly; use a
native module there.

### Native post-quantum WebCrypto

Several runtimes now ship ML-DSA and ML-KEM in WebCrypto, following the
WICG "Modern Algorithms in the Web Cryptography API" draft. As of
2026-12-04 (sources in [docs/research/12-frontend-mobile.md](../../docs/research/12-frontend-mobile.md)):

| Runtime | Native WebCrypto ML-DSA / ML-KEM |
| --- | --- |
| Chrome, Edge (Chromium 155+) | ML-DSA-44/65/87, ML-KEM-768/1024 (not ML-KEM-512) |
| Firefox | ML-KEM behind a preference (`dom.webcrypto.encapsulation.enabled`), no ML-DSA |
| Safari | none |
| Node.js 24.7+ | ML-DSA-44/65/87, ML-KEM-512/768/1024 (needs OpenSSL 3.5) |
| Deno 2.9+ | ML-DSA, ML-KEM |
| Bun 1.4+ | ML-DSA-44/65/87, ML-KEM-768/1024 |
| Cloudflare Workers | ML-DSA, ML-KEM-768/1024 behind the `webcrypto_modern_algorithms` flag |

**This build uses WebAssembly everywhere**, including where a native
implementation exists. The API is asynchronous so that a later release can
use the native implementation where it is present (with non-extractable
keys) and fall back to WebAssembly where it is not, behind the same
functions; `info().backend` will say which one ran. The test suite already
cross-checks this package against Node.js's and Chrome's native ML-DSA and
ML-KEM in both directions.

## Content-Security-Policy

Pages that send a `Content-Security-Policy` header must allow WebAssembly
compilation, or loading fails with `ERR_WASM_LOAD`:

```http
Content-Security-Policy: script-src 'self' 'wasm-unsafe-eval'
```

`'wasm-unsafe-eval'` allows compiling WebAssembly only; unlike
`'unsafe-eval'` it does not allow `eval()` of JavaScript. If the `.wasm` file
is served from another origin, that origin must also be allowed by
`connect-src`. Serve it as `application/wasm` for streaming compilation.

## What this build does not protect against

- **Timing.** The Rust code avoids secret-dependent branches, memory
  accesses and divisions, and is checked for that on native binaries. None
  of that carries over to WebAssembly: the engine's JIT compiler recompiles
  the code, and no WebAssembly engine promises constant-time execution.
  Treat signing and decapsulation in this build as observable by code that
  can time them, and do not describe it as constant-time.
- **Other scripts in the same origin.** Keys in WebAssembly or JavaScript
  memory can be read by any script running in the page's origin: an XSS
  bug or one compromised dependency is enough. Wiping is best effort. The
  module copies seeds, shared secrets and JWK text into buffers it zeroes,
  takes JWK text as bytes rather than strings (so the wasm-bindgen glue
  makes no unwiped copy, even of a private JWK passed where a public one
  belongs), and overwrites the dead stack below each call that handled a
  secret, where the compiler leaves copies of values it moved between
  functions. A test scans the module's whole memory after every such call
  and finds no copy, but Rust does not specify stack layout, so this is a
  measurement of this build, not a guarantee. JavaScript strings (such as a
  JWK's `priv`), copies the engine makes and garbage-collected arrays cannot
  be wiped. Zero your own `Uint8Array`s with `.fill(0)` when you are done;
  even that is best effort.
- **A replaced random source.** Key generation, hedged signing and
  encapsulation use `globalThis.crypto.getRandomValues`, looked up at the
  time of each call. A missing or failing function is reported as
  `ERR_RANDOM_SOURCE`, but a replaced one is not detectable: any script in
  the same realm (a test mock, a polyfill, a compromised dependency) can
  substitute its own function and so choose your keys and signing
  randomness without any error. Never shim `crypto` in a process or page
  that makes real keys.
- **Key custody.** Keep long-term private keys on a server, in a key
  management service, or in a platform authenticator. If a browser must
  hold a key, prefer a native non-extractable `CryptoKey` where the browser
  supports the algorithm, or store the seed encrypted under one.
- **Assurance.** Unaudited; not FIPS 140-3 validated; maturity
  `experimental — unaudited` in `info()`. If you need validated
  cryptography, see [docs/compliance.md](../../docs/compliance.md).
- **Not in this build.** Classical algorithms (ES256, RS256 and the others
  a migration must accept) are not included, so this package verifies
  post-quantum tokens only; the Rust crate `latticegate-jose` has them
  behind an off-by-default `classical` feature. Hybrid KEMs
  (X25519MLKEM768, X-Wing), PKCS#8/SPKI/PEM encodings, JWE, DPoP proof
  validation, fetching JWK Sets over HTTP, verifier metrics and
  multi-issuer verifiers are not exposed either.

## Sizes and speed

Shipped files of version 0.1.0 (`node scripts/size.mjs`):

| File | Bytes | gzip -9 |
| --- | ---: | ---: |
| WebAssembly module (`dist/wasm/latticegate_bg.wasm`) | 869,842 | 314,620 |
| wasm-bindgen glue (`dist/wasm/latticegate.js`) | 30,272 | 5,034 |
| TypeScript wrapper (`dist/*.js`, 13 files, unminified, with comments) | 44,018 | 12,841 |

The module is one file for everything (ML-DSA, ML-KEM, JOSE, the policy
engine with its six profiles and limits table); it is not split per
algorithm, and it is never inlined into JavaScript. A Vite production build
of the browser test page, which uses the whole API, emitted 28,339 bytes of
minified JavaScript plus the `.wasm` asset. Load it lazily (a dynamic `import()`) on pages that
do not need it.

Time per operation, Node.js 26.13.0 on an Apple M-series machine, mean of
200 runs, in milliseconds. Signing and decapsulation include deriving the
key from its seed:

| | Key generation | Sign / encapsulate | Verify / decapsulate |
| --- | ---: | ---: | ---: |
| ML-DSA-44 | 0.80 | 0.63 | 0.18 |
| ML-DSA-65 | 1.27 | 1.00 | 0.30 |
| ML-DSA-87 | 1.74 | 1.27 | 0.50 |
| ML-KEM-512 | — | 0.08 | 0.12 |
| ML-KEM-768 | — | 0.11 | 0.17 |
| ML-KEM-1024 | — | 0.16 | 0.25 |

The table was measured before the stack scrub described under
[What this build does not protect against](#what-this-build-does-not-protect-against)
was added; its cost was within measurement noise (ML-KEM-512
encapsulation about 0.07 ms with and without it, 3,000 runs).

The build favours size (`opt-level = "s"`, `wasm-opt -Oz`): 22% smaller
compressed than a speed build, which was 1.4 to 2 times faster.

Token sizes, for a typical OpenID Connect claims set: ML-DSA-44 about
3.8 KB, ML-DSA-65 about 5.0 KB, ML-DSA-87 about 6.7 KB; ES256 about 0.7 KB
(exact table in the [`latticegate-jose` README](../../crates/jose/README.md#token-sizes)).

## Testing

| Suite | What it checks |
| --- | --- |
| `test/mldsa.test.ts` | Round trips for ML-DSA-44/65/87; contexts; every way a signature fails to verify; every argument error. Official vectors: NIST ACVP ML-DSA keyGen (75 cases) and sigVer, external pure interface (45 cases), from `vectors/acvp` at the commit in `vectors/PINS.txt`; RFC 9964, Appendix A.1. |
| `test/mlkem.test.ts` | Round trips for ML-KEM-512/768/1024; implicit rejection; argument errors. NIST ACVP ML-KEM keyGen (75 cases) and encapsulation-key check (30 cases). |
| `test/node-crosscheck.test.ts` | Against Node.js's native ML-DSA and ML-KEM (WebCrypto and `node:crypto`, OpenSSL 3.5), both directions, every parameter set: same seed gives the same public key; signatures with and without contexts; encapsulation; JWTs issued here verify there and the reverse. |
| `test/jwt.test.ts` | Issue and verify for all three parameter sets; every rejection path of the verifier (length, base64url canonicity, JWE, duplicate members, `none`, HMAC, unknown and disallowed algorithms, `crit`, `b64`, `typ`, claim types, missing `iss`/`exp`/`aud`, unknown issuer, `kid` and algorithm binding, ambiguous keys, embedded `jwk`/`jku` ignored, tampering of each part, truncations, `exp`/`nbf`/`iat` with leeway boundaries, audience); every option check. |
| `test/jwk.test.ts` | RFC 9964 Appendix A.1 keys and thumbprints; import and export; JWK Sets; every rejection path. |
| `test/policy.test.ts` | Every cell of the decisions table in [docs/profiles.md](../../docs/profiles.md) (36 algorithms × 6 profiles); dated decisions; budgets equal real token lengths. |
| `test/robustness.test.ts` | 1,500 rounds of random and mutated input through every parsing entry point: every failure is a `LatticegateError`, nothing traps, no mutated token verifies. Then 25 kinds of JavaScript value (numbers, `BigInt`, arrays, objects, symbols, functions, invalid dates) in every argument and every option member of every function: never a trap, a `TypeError` or `ERR_INTERNAL`. |
| `test/memory-residue.test.ts` | Scans the module's whole linear memory after every call that handled a secret (ML-KEM seeds and shared secrets, ML-DSA seeds, JWK `priv` text, including a private JWK passed where a public one belongs): no copy remains. |
| `test/info.test.ts` | The honest-labelling fields. |
| `examples/type-errors.ts` | Mistakes the type definitions reject at compile time under `strict` (forgotten `await` on `verify`, missing `algorithms` or `audience`, `audience` with `anyAudience`, options that do not exist such as `subject` or a misspelt `clockTolerance`, unknown algorithm names, signing with a public JWK, `expiresIn: "1h"`). |
| `scripts/test-exports.mjs` | Packs the tarball and installs it into a fresh project: exact file list, `.wasm` not inlined, every `exports` condition, unexported paths refused, use by name from Node.js, Deno and Bun, TypeScript consumers with `NodeNext` and `Bundler` resolution, and a Vite SSR bundle with `ssr.noExternal` (runs where the package is installed; fails with a clear `ERR_WASM_LOAD` where it is not; works after `init(bytes)`; never pairs with another installed version). |
| `scripts/test-browser.mjs` | Real Chrome: Vite build under a strict CSP, the CSP failure path, no bundler, Vite dev server; cross-check against Chrome's native ML-DSA and ML-KEM in both directions. |
| `scripts/test-workerd.mjs` | Wrangler bundling and a local workerd run (needs `WRANGLER=/path/to/wrangler`). |
| [`bindings/wasm/tests`](../../bindings/wasm/tests) | The same logic natively in Rust, with a longer randomized test. |

```sh
pnpm test            # vitest
pnpm typecheck       # sources, examples (including the expected type errors), tests
pnpm lint            # Biome
pnpm test:exports    # tarball, exports map, Node.js/Deno/Bun, TypeScript consumers
pnpm test:browser    # Chrome via playwright-core (CHROME_PATH to override)
WRANGLER=... pnpm test:workerd
```

Not tested: Firefox and Safari; timing behaviour of the WebAssembly build in
any engine (no dudect-style measurement has been run); the other bundlers
and runtimes listed under [Where it runs](#where-it-runs).

## Building from source

Requirements: Rust with the `wasm32-unknown-unknown` target
(`rustup target add wasm32-unknown-unknown`), Node.js 20 or later, pnpm.

```sh
pnpm install                          # at the repository root
pnpm --filter latticegate build      # = node packages/latticegate/scripts/build.mjs
```

[`scripts/build.mjs`](scripts/build.mjs) runs every step: `cargo build
--release --target wasm32-unknown-unknown` of
[`bindings/wasm`](../../bindings/wasm); `wasm-bindgen --target web` with the
CLI version that matches the crate in `bindings/wasm/Cargo.lock` (installed
under `target/tools` if missing; wasm-pack is not used); `wasm-opt -Oz` from
the pinned `binaryen` package; `tsc`. The binding crate has its own Cargo
workspace and lock file, so wasm-bindgen stays out of the main workspace's
dependency graph.

## Licence

MIT OR Apache-2.0.
