# Migrate from jsonwebtoken (npm)

**Use it when** your code signs or verifies tokens with the
[`jsonwebtoken`](https://github.com/auth0/node-jsonwebtoken) package today
(`jwt.sign`, `jwt.verify`, `jwt.decode`) and you want ML-DSA tokens instead.
Each call has a replacement in the `latticegate` package, with three
exceptions: shared-secret (HS256) tokens, `jwt.decode`, and PEM key files.
Written against `jsonwebtoken` 9.0.3, the current release on npm on
2026-12-07, and `latticegate` 0.1.1.

If the tokens are access tokens for your own APIs, you may not need
`jwt.sign` and `jwt.verify` at all: `createIssuer` issues them and
`requireAuth` checks them in your framework
([Issue and verify a token](issue-and-verify.md),
[Protect an API](protect-an-api.md)). This page maps the calls one to one.

## The calls, side by side

| jsonwebtoken 9 | latticegate |
| --- | --- |
| `jwt.sign(payload, privateKey, { algorithm, keyid })` | `await jwt.sign(claims, privateJwk)`: the algorithm and `kid` are the key's |
| `expiresIn: "15m"` | `expiresIn: 900`: seconds only; default 300, at most 86,400 |
| The `issuer`, `subject`, `audience`, `jwtid` and `notBefore` options | `iss`, `sub`, `aud`, `jti` and `nbf` in the claims |
| `jwt.verify(token, publicKey, options)` | `await jwt.verify(token, publicJwk, options)`, which resolves to `{ claims, header, algorithm, keyId, ... }` |
| `jwt.verify(token, getKey, options, callback)` with a JWK Set client such as `jwks-rsa` | `await jwt.verify(token, createRemoteJwkSet(url), options)` |
| `algorithms`, `issuer` and `audience`, all optional | All three required (or `anyAudience: true` instead of `audience`) |
| `clockTolerance` (default 0) | `clockTolerance` in seconds (default 60, at most 600) |
| `clockTimestamp` | `currentDate`, a `Date` |
| `complete: true` | Always: the result has `header` and `claims` |
| `subject`, `jwtid`, `nonce`, `maxAge` | None: compare `claims.sub`, `claims.jti`, `claims.nonce` or `claims.iat` after `verify` resolves |
| `ignoreExpiration`, `ignoreNotBefore` | None: `exp` is required and always checked |
| `TokenExpiredError`, `NotBeforeError`, `JsonWebTokenError` | `LatticegateError` with a stable `code`: `ERR_JWT_EXPIRED`, `ERR_JWT_NOT_YET_VALID`, ... |
| `jwt.sign(payload, secret)` and `jwt.verify(token, secret)` (HS256) | None: see [What does not carry over](#what-does-not-carry-over) |
| `jwt.decode(token, { complete: true })` | None: see [What does not carry over](#what-does-not-carry-over) |

## Before

```ts no-run
import { readFileSync } from "node:fs";
import jwt from "jsonwebtoken";

const privateKey = readFileSync("private.pem"); // EC P-256; an RSA key works the same with "RS256"
const publicKey = readFileSync("public.pem");

// Sign
const token = jwt.sign({ scope: "orders:read" }, privateKey, {
  algorithm: "ES256",
  expiresIn: "15m",
  issuer: "https://id.example.com",
  subject: "user-123",
  audience: "orders-api",
  keyid: "2025-01",
});

// Verify with a public key. Throws TokenExpiredError, JsonWebTokenError, ...
const payload = jwt.verify(token, publicKey, {
  algorithms: ["ES256"],
  issuer: "https://id.example.com",
  audience: "orders-api",
});

// Sign and verify with a shared secret (HS256, the default algorithm of jwt.sign)
const secret = readFileSync("hs256.secret"); // 32 random bytes
const hsToken = jwt.sign({ sub: "user-123" }, secret, { expiresIn: "15m" });
const hsPayload = jwt.verify(hsToken, secret, { algorithms: ["HS256"] });

// Decode without verifying
const decoded = jwt.decode(token, { complete: true }); // { header, payload, signature }, or null
```

## After

```ts
import { jwk, jwt, LatticegateError } from "latticegate";
import { createRemoteJwkSet } from "latticegate/jwks";

// The signing key: a private JWK, made once with `await jwk.generate()` (ML-DSA-65) and kept in your
// secret manager where private.pem was. Its algorithm and kid travel with it.
const privateKey = process.env.ISSUER_PRIVATE_JWK;
if (!privateKey) throw new Error("set ISSUER_PRIVATE_JWK to the private JWK from jwk.generate()");

// Sign. Issuer, subject and audience are claims; expiresIn is in seconds.
const token = await jwt.sign(
  { iss: "https://id.example.com", sub: "user-123", aud: "orders-api", scope: "orders:read" },
  privateKey,
  { expiresIn: 900 },
);

// Verify with a public key: the public JWK takes the place of public.pem.
const publicKey = await jwk.toPublic(privateKey);
const { claims, header } = await jwt.verify(token, publicKey, {
  algorithms: ["ML-DSA-65"], // required: no default
  issuer: "https://id.example.com", // required
  audience: "orders-api", // required, or anyAudience: true
});
console.log(claims.sub, claims.scope, header.alg, header.kid); // what jwt.decode showed, now verified

// Verify with the issuer's published JWK Set: fetched, cached and refreshed for you.
const keys = createRemoteJwkSet("https://id.example.com/.well-known/jwks.json");
await jwt.verify(token, keys, {
  algorithms: ["ML-DSA-65"],
  issuer: "https://id.example.com",
  audience: "orders-api",
});

// One error class with a stable code, instead of a class per failure.
try {
  await jwt.verify(token, publicKey, {
    algorithms: ["ML-DSA-65"],
    issuer: "https://id.example.com",
    audience: "billing-api",
  });
} catch (error) {
  if (!(error instanceof LatticegateError)) throw error;
  console.log(error.code); // "ERR_JWT_AUDIENCE_MISMATCH"; an expired token is "ERR_JWT_EXPIRED"
}

console.log(`${token.length} bytes`); // about 4.7 KB: see Token size below
```

## What differs, and why

- **Every call returns a Promise.** ML-DSA runs in WebAssembly, loaded on
  first use. Always `await`: `jwt.verify` resolves with the verified claims
  or rejects; it never resolves to `false`, so `if (jwt.verify(...))` is
  always a bug.
- **No defaults to forget.** `algorithms`, `issuer` and `audience` are
  required, so a forgotten option cannot widen what a verifier accepts.
  Options this package does not implement (`subject`, `maxAge`,
  `ignoreExpiration`, `complete`) are refused with `ERR_CONFIGURATION` and
  a message that says what to do instead; they are never ignored.
- **Keys are JWKs.** A private key is a JWK holding the 32-byte ML-DSA seed
  (`{ kty: "AKP", alg, kid, pub, priv }`); the public JWK, or the issuer's
  JWK Set, is what verifiers get. The `kid` is the key's RFC 9964
  thumbprint unless you set one with `jwk.fromKeyPair(pair, { kid })`.
- **Times are whole seconds.** `expiresIn: "15m"` is refused; write `900`.
  Tokens last five minutes unless you say otherwise, and at most a day.
- **A minute of clock skew by default** (`clockTolerance: 60`), where
  `jsonwebtoken` allows none.
- **Keys come from your configuration only.** A key named or embedded in the
  token's header (`jwk`, `jku`, `x5u`) is never used.

## What does not carry over

- **Shared-secret tokens (HS256, HS384, HS512).** HS256 is the default
  algorithm of `jwt.sign`, so check which one you use. There is no
  post-quantum equivalent of a shared-secret signature here: latticegate
  signs and verifies public-key tokens only, and its verifiers refuse
  `HS*` tokens. They are also not what a quantum computer breaks: NIST
  IR 8547, Section 4.1.3, says approved symmetric primitives with at least
  128 bits of classical security are believed to meet at least Category 1
  against quantum attack. If one service signs and verifies its own HS256
  tokens with a random secret of at least 32 bytes, you do not need to
  move them for quantum reasons; check the secret's length instead. If
  several services share the secret so that each can verify, each of them
  can also mint tokens: issue ML-DSA tokens from one place instead, and
  give the others the public key. If what you need is a key that two
  parties agree on for your own protocol, that is ML-KEM:
  [Establish a shared secret](shared-secret.md).
- **`jwt.decode`.** Nothing in the package reads a token without verifying
  it. Read the header and claims from the result of `jwt.verify`. To choose
  a verifier by the header during the change, read `alg` yourself, as
  below. To look inside a token while debugging,
  `latticegate jwt inspect token.jwt` (the
  [command-line tool](../../crates/cli/README.md)) or the
  [MCP server](../../packages/mcp/README.md)'s `jwt_inspect` tool shows the
  header and claims and says that nothing was verified.
- **PEM files.** ML-DSA keys are new keys, and the npm package reads and
  writes them as JWKs only. Your RSA or EC key stays with `jsonwebtoken`,
  for the old tokens, until the change is over.

## During the change: accept both

Move verifiers first: an API must accept ML-DSA tokens before any issuer
sends them. Publish the new public key next to the old one (in the issuer's
JWK Set, or by giving each API both keys), then switch the issuer, then stop
accepting the classical algorithm on each API. ES256, RS256 and the other
classical algorithms are quantum-vulnerable: accept them for a bounded time
and only for tokens already issued.

The npm package verifies ML-DSA tokens only. Keep `jsonwebtoken` for the
classical tokens still in flight, and send each token to one verifier or
the other by its `alg` header. Reading the header without verifying is safe
here because it only chooses which verifier runs, and each verifier
enforces its own algorithms, issuer, audience and keys:

```ts
import { jwt, type JwtClaims } from "latticegate";
import { createIssuer } from "latticegate/issuer";
import { createRemoteJwkSet } from "latticegate/jwks";

const ISSUER = "https://id.example.com";
const AUDIENCE = "orders-api";
const CLASSICAL = ["ES256"]; // exactly what your issuer signs with today
const postQuantumKeys = createRemoteJwkSet(`${ISSUER}/.well-known/jwks.json`);
export const counts = { postQuantum: 0, classical: 0 };

/** The token's alg header, read WITHOUT verifying. It only chooses which verifier runs. */
function unverifiedAlg(token: string): string {
  try {
    const header = (token.split(".")[0] ?? "").replace(/-/g, "+").replace(/_/g, "/");
    const { alg } = JSON.parse(atob(header)) as { alg?: unknown };
    return typeof alg === "string" ? alg : "";
  } catch {
    return ""; // not a JWS: latticegate rejects it below
  }
}

export async function verifyToken(token: string, verifyClassical: (token: string) => JwtClaims): Promise<JwtClaims> {
  if (CLASSICAL.includes(unverifiedAlg(token))) {
    const claims = verifyClassical(token);
    counts.classical++; // log claims.iss and claims.sub: who still sends classical tokens?
    return claims;
  }
  const { claims } = await jwt.verify(token, postQuantumKeys, {
    algorithms: ["ML-DSA-65"],
    issuer: ISSUER,
    audience: AUDIENCE,
  });
  counts.postQuantum++;
  return claims;
}

// Try it with a new token. In your code, verifyClassical is the jsonwebtoken call below.
const issuer = await createIssuer({ issuer: ISSUER, key: process.env.ISSUER_PRIVATE_JWK, audience: AUDIENCE });
const notConnected = (): JwtClaims => {
  throw new Error("pass your jsonwebtoken call here");
};
console.log((await verifyToken(await issuer.sign({ sub: "user-123" }), notConnected)).sub, counts);
```

The classical side is the `jsonwebtoken` call you have today, pinned to the
classical algorithm:

```ts no-run
import { readFileSync } from "node:fs";
import legacy from "jsonwebtoken";

const legacyPublicKey = readFileSync("public.pem");
const verifyClassical = (token: string) => {
  const payload = legacy.verify(token, legacyPublicKey, { algorithms: ["ES256"], issuer: ISSUER, audience: AUDIENCE });
  if (typeof payload === "string") throw new Error("expected JSON claims");
  return payload;
};
```

When `counts.classical` stays at zero for longer than your longest classical
token lifetime, delete the classical branch and `jsonwebtoken`. To fix a
date after which classical tokens are refused whatever happens, ask a policy
profile (`policy.check("compat", "ES256", "verify", { date })`), as
[Verify during a migration](migration-verify.md#typescript-route-classical-tokens-to-your-existing-library)
shows. A Rust service can use the migration verifier of `latticegate-jose`
instead, which accepts both kinds under one policy and counts them
([Verify during a migration](migration-verify.md#rust-the-migration-verifier)).

## Token size

ML-DSA signatures are thousands of bytes, so tokens grow from under a
kilobyte to several. For a 347-byte claims set (from the
[`latticegate-jose` README](../../crates/jose/README.md#token-sizes)):

| Algorithm | JWT | Fits a 4,096-byte cookie |
| --- | ---: | --- |
| ES256 (classical) | 657 B | yes |
| ML-DSA-44 | 3,803 B | yes, barely |
| ML-DSA-65 | 4,988 B | **no** |
| ML-DSA-87 | 6,746 B | **no** |

A token you kept in a cookie does not fit any more: keep it on the server
behind an opaque session cookie ([Keep the token on the server](server-side-session.md)),
or send it in `Authorization: Bearer`. Check your own claims against your
proxies and load balancers before you deploy with `policy.tokenBudget` or
`latticegate doctor` ([Check whether tokens fit](token-size.md)).

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| `expiresIn: "15m"` | [`ERR_INVALID_ARGUMENT`](../errors.md#err_invalid_argument) | Seconds: `expiresIn: 900`. |
| `jwt.sign(claims, key, { issuer, algorithm, keyid })` | [`ERR_INVALID_ARGUMENT`](../errors.md#err_invalid_argument) | Put `iss` in the claims; the algorithm and `kid` are the key's. |
| A PEM key passed to `jwt.sign` | [`ERR_JWK_INVALID`](../errors.md#err_jwk_invalid) | Sign with the private JWK from `jwk.generate()`. |
| A PEM key passed to `jwt.verify` | [`ERR_INVALID_ARGUMENT`](../errors.md#err_invalid_argument) | Verify with `jwk.toPublic(privateKey)`, a JWK Set, or `createRemoteJwkSet(url)`. |
| `jwt.verify` without `algorithms`, `issuer` or `audience` | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | Pass all three; they come from your configuration. |
| `subject`, `maxAge`, `ignoreExpiration` or `complete` in the options | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | Compare the claims yourself after `verify` resolves; the header is always returned. |
| `algorithms: ["ES256"]` or `["HS256"]` | [`ERR_ALGORITHM_NOT_ENABLED`](../errors.md#err_algorithm_not_enabled), [`ERR_UNKNOWN_ALGORITHM`](../errors.md#err_unknown_algorithm) | The package verifies ML-DSA only; route classical tokens to `jsonwebtoken` as above. |
| An HS256 or ES256 token reaches `jwt.verify` | [`ERR_JWT_ALGORITHM_NOT_ALLOWED`](../errors.md#err_jwt_algorithm_not_allowed) | Expected once the change is over; during it, route such tokens to the classical verifier. |
| Sign-in works, the next request is anonymous | none: the browser dropped the oversized cookie | Keep the token on the server ([Token size](#token-size)). |
