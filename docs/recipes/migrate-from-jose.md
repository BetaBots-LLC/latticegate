# Migrate from jose (npm)

**Use it when** your code signs or verifies tokens with the
[`jose`](https://github.com/panva/jose) package today (`SignJWT`,
`jwtVerify`, `createRemoteJWKSet`) and you want ML-DSA tokens instead. Each
of these has a replacement in the `latticegate` package, with three
exceptions: shared-secret (HS256) tokens, `decodeJwt` and
`decodeProtectedHeader`, and PEM key files. Written against `jose` 6.3.0,
the current release on npm on 2026-12-07, and `latticegate` 0.1.1; the
code under [During the change](#during-the-change-accept-both) runs with
`jose` 6.2.18.

If the tokens are access tokens for your own APIs, you may not need
`jwt.sign` and `jwt.verify` at all: `createIssuer` issues them and
`requireAuth` checks them in your framework
([Issue and verify a token](issue-and-verify.md),
[Protect an API](protect-an-api.md)). This page maps the calls one to one.

## The calls, side by side

| jose 6 | latticegate |
| --- | --- |
| `importPKCS8(pem, "ES256")`, `generateKeyPair("ES256")` | `await jwk.generate()` once; then the private JWK, as an object or JSON text |
| `new SignJWT(payload).setProtectedHeader({ alg, kid }) … .sign(privateKey)` | `await jwt.sign(claims, privateJwk, { expiresIn, type })`: the algorithm and `kid` are the key's |
| `.setIssuer()`, `.setSubject()`, `.setAudience()`, `.setJti()`, `.setNotBefore()` | `iss`, `sub`, `aud`, `jti` and `nbf` in the claims |
| `.setIssuedAt()` | Always set |
| `.setExpirationTime("15m")` | `expiresIn: 900`: seconds only; default 300, at most 86,400 |
| `.setProtectedHeader({ typ: "at+jwt" })` | `type: "at+jwt"` |
| `jwtVerify(token, key, options)`, which resolves to `{ payload, protectedHeader }` | `await jwt.verify(token, keys, options)`, which resolves to `{ claims, header, algorithm, keyId, ... }` |
| `createRemoteJWKSet(new URL(url), { cacheMaxAge, cooldownDuration, timeoutDuration })`, in milliseconds | `createRemoteJwkSet(url, { maxAge, cooldown, timeout })`, in seconds (defaults 300, 30 and 5) |
| `createRemoteJWKSet(url, { headers })` | No `headers` option: pass your own `fetch` |
| `algorithms` (default: whatever the key allows), `issuer`, `audience` | All three required (or `anyAudience: true` instead of `audience`); one `issuer` per verifier |
| `typ`, `clockTolerance`, `currentDate` | The same names; `clockTolerance` is a number of seconds (default 60, at most 600) |
| `requiredClaims` | `claims`: a Standard Schema (zod, valibot, arktype), which also types the result |
| `subject`, `maxTokenAge` | None: compare `claims.sub` or `claims.iat` after `verify` resolves |
| `errors.JWTExpired`, `errors.JWSSignatureVerificationFailed`, `errors.JWTClaimValidationFailed`, ... | `LatticegateError` with a stable `code`: `ERR_JWT_EXPIRED`, `ERR_JWT_SIGNATURE_INVALID`, `ERR_JWT_AUDIENCE_MISMATCH`, ... |
| A shared secret (`Uint8Array`) with `HS256` | None: see [What does not carry over](#what-does-not-carry-over) |
| `decodeJwt(token)`, `decodeProtectedHeader(token)` | None: see [What does not carry over](#what-does-not-carry-over) |

## Before

```ts no-run
import { SignJWT, createRemoteJWKSet, decodeJwt, decodeProtectedHeader, importPKCS8, jwtVerify } from "jose";
import { readFileSync } from "node:fs";

const privateKey = await importPKCS8(readFileSync("private.pem", "utf8"), "ES256");

// Sign
const token = await new SignJWT({ scope: "orders:read" })
  .setProtectedHeader({ alg: "ES256", kid: "2025-01", typ: "at+jwt" })
  .setIssuer("https://id.example.com")
  .setSubject("user-123")
  .setAudience("orders-api")
  .setIssuedAt()
  .setExpirationTime("15m")
  .setJti(crypto.randomUUID())
  .sign(privateKey);

// Verify with the issuer's published keys
const JWKS = createRemoteJWKSet(new URL("https://id.example.com/.well-known/jwks.json"));
const { payload, protectedHeader } = await jwtVerify(token, JWKS, {
  algorithms: ["ES256"],
  issuer: "https://id.example.com",
  audience: "orders-api",
  typ: "at+jwt",
  requiredClaims: ["scope"],
  maxTokenAge: "1h",
});

// Read without verifying
const claims = decodeJwt(token);
const header = decodeProtectedHeader(token);
```

## After

```ts
import { jwt, LatticegateError } from "latticegate";
import { createIssuer } from "latticegate/issuer";
import { createRemoteJwkSet } from "latticegate/jwks";
import { z } from "zod";

// The signing key: a private JWK, made once with `await jwk.generate()` (ML-DSA-65) and kept in your
// secret manager where the PKCS #8 PEM was. Its algorithm and kid travel with it.
const privateKey = process.env.ISSUER_PRIVATE_JWK;
if (!privateKey) throw new Error("set ISSUER_PRIVATE_JWK to the private JWK from jwk.generate()");

// Sign: the claims SignJWT set one by one, in one object.
const token = await jwt.sign(
  {
    iss: "https://id.example.com",
    sub: "user-123",
    aud: "orders-api",
    scope: "orders:read",
    jti: crypto.randomUUID(),
  },
  privateKey,
  { expiresIn: 900, type: "at+jwt" }, // seconds
);

// Verify with the issuer's published keys: fetched, cached (300 s) and refreshed for you.
const JWKS = createRemoteJwkSet("https://id.example.com/.well-known/jwks.json");
const { claims, header } = await jwt.verify(token, JWKS, {
  algorithms: ["ML-DSA-65"], // required: no default
  issuer: "https://id.example.com", // required
  audience: "orders-api", // required, or anyAudience: true
  typ: "at+jwt",
  claims: z.object({ scope: z.string() }), // in place of requiredClaims: ["scope"], and typed
});
console.log(claims.sub, claims.scope, header.kid);

// Access tokens: createIssuer sets iss, aud, iat, exp, jti and typ itself, and refuses them in the claims.
const issuer = await createIssuer({ issuer: "https://id.example.com", key: privateKey, audience: "orders-api" });
const accessToken = await issuer.sign({ sub: "user-123", scope: "orders:read" });

// One error class with a stable code. ERR_JWT_EXPIRED has the same name as in jose.
try {
  await jwt.verify(accessToken, JWKS, {
    algorithms: ["ML-DSA-65"],
    issuer: "https://id.example.com",
    audience: "billing-api",
  });
} catch (error) {
  if (!(error instanceof LatticegateError)) throw error;
  console.log(error.code); // "ERR_JWT_AUDIENCE_MISMATCH"
}
```

An API that protects its routes with `jwtVerify` and `createRemoteJWKSet`
in a middleware of its own can use `requireAuth({ issuer, audience,
jwksUri })` from its framework's adapter instead
([Protect an API](protect-an-api.md)).

## What differs, and why

- **No defaults to forget.** `algorithms`, `issuer` and `audience` are
  required. In `jose`, `algorithms` defaults to whatever the key allows and
  `issuer` and `audience` are checked only if you pass them. Options this
  package does not implement (`subject`, `maxTokenAge`, `requiredClaims`)
  are refused with `ERR_CONFIGURATION` and a message that says what to do
  instead; they are never ignored.
- **Durations are whole seconds.** `expiresIn`, `clockTolerance` and the
  remote set's `maxAge`, `cooldown` and `timeout` take numbers of seconds;
  `"15m"` is refused. Tokens last five minutes unless you say otherwise,
  and at most a day.
- **A shorter, stricter key cache.** The remote set is used for 300 seconds
  by default (`jose`: 10 minutes), never past `maxAge` even if the issuer is
  unreachable, refuses `http:` except for loopback addresses, refuses
  redirects unless `allowRedirects: true`, and refuses a set that contains
  private key material
  ([`latticegate/jwks`](../../packages/latticegate/README.md#latticegatejwks-remote-jwk-sets)).
- **Keys are JWKs.** A private key is a JWK holding the 32-byte ML-DSA seed
  (`{ kty: "AKP", alg, kid, pub, priv }`), not a `CryptoKey` imported from
  PEM. The `kid` is the key's RFC 9964 thumbprint unless you set one with
  `jwk.fromKeyPair(pair, { kid })`.
- **A minute of clock skew by default** (`clockTolerance: 60`), where `jose`
  allows none.

## What does not carry over

- **Shared-secret tokens (HS256, HS384, HS512).** There is no post-quantum
  equivalent of a shared-secret signature here: latticegate signs and
  verifies public-key tokens only, and its verifiers refuse `HS*` tokens.
  They are also not what a quantum computer breaks: NIST IR 8547,
  Section 4.1.3, says approved symmetric primitives with at least 128 bits
  of classical security are believed to meet at least Category 1 against
  quantum attack. If one service signs and verifies its own HS256 tokens
  with a random secret of at least 32 bytes, you do not need to move them
  for quantum reasons; check the secret's length instead. If several
  services share the secret so that each can verify, each of them can also
  mint tokens: issue ML-DSA tokens from one place instead, and give the
  others the public key. If what you need is a key that two parties agree
  on for your own protocol, that is ML-KEM:
  [Establish a shared secret](shared-secret.md).
- **`decodeJwt` and `decodeProtectedHeader`.** Nothing in the package reads
  a token without verifying it. Read the header and claims from the result
  of `jwt.verify`. During the change, keep using `decodeProtectedHeader` to
  choose a verifier, as below. To look inside a token while debugging,
  `latticegate jwt inspect token.jwt` (the
  [command-line tool](../../crates/cli/README.md)) or the
  [MCP server](../../packages/mcp/README.md)'s `jwt_inspect` tool shows the
  header and claims and says that nothing was verified.
- **PEM files, `importPKCS8`, `importSPKI`.** ML-DSA keys are new keys, and
  the npm package reads and writes them as JWKs only. Your RSA or EC key
  stays with `jose`, for the old tokens, until the change is over.
- **Several issuers in one call** (`issuer: [...]`). `jwt.verify` takes one
  issuer; verify each issuer's tokens with its own call.

## During the change: accept both

Move verifiers first: an API must accept ML-DSA tokens before any issuer
sends them. Publish the new public key next to the old one in the issuer's
JWK Set (each library uses the keys it can and skips the others), then
switch the issuer, then stop accepting the classical algorithm on each API.
ES256, RS256 and the other classical algorithms are quantum-vulnerable:
accept them for a bounded time and only for tokens already issued.

The npm package verifies ML-DSA tokens only. Keep `jose` for the classical
tokens still in flight, and send each token to one verifier or the other by
its `alg` header. Reading the header without verifying is safe here because
it only chooses which verifier runs, and each verifier enforces its own
algorithms, issuer, audience and keys:

```ts
import { createLocalJWKSet, decodeProtectedHeader, exportJWK, generateKeyPair, jwtVerify, SignJWT } from "jose";
import { jwt, type JwtClaims } from "latticegate";
import { createIssuer } from "latticegate/issuer";
import { createRemoteJwkSet } from "latticegate/jwks";

const ISSUER = "https://id.example.com";
const AUDIENCE = "orders-api";

// Today's ES256 key, which jose keeps verifying until the change is over. In your code this is the
// createRemoteJWKSet(new URL(...)) you have now; a local set stands in for it here.
const legacy = await generateKeyPair("ES256");
const legacyPublicJwk = { ...(await exportJWK(legacy.publicKey)), alg: "ES256", kid: "2025-01" };
const legacyKeys = createLocalJWKSet({ keys: [legacyPublicJwk] });
const postQuantumKeys = createRemoteJwkSet(`${ISSUER}/.well-known/jwks.json`);
export const counts = { postQuantum: 0, classical: 0 };

export async function verifyToken(token: string): Promise<JwtClaims> {
  // The header, read WITHOUT verifying: it only chooses which verifier runs.
  let alg: unknown;
  try {
    alg = decodeProtectedHeader(token).alg;
  } catch {
    alg = undefined; // not a JWS: latticegate rejects it below
  }
  if (alg === "ES256") {
    const { payload } = await jwtVerify(token, legacyKeys, { algorithms: ["ES256"], issuer: ISSUER, audience: AUDIENCE });
    counts.classical++; // log payload.sub: who still sends classical tokens?
    return payload;
  }
  const { claims } = await jwt.verify(token, postQuantumKeys, {
    algorithms: ["ML-DSA-65"],
    issuer: ISSUER,
    audience: AUDIENCE,
    typ: "at+jwt",
  });
  counts.postQuantum++;
  return claims;
}

// Try it. jose signs an ES256 token here only to stand in for one your issuer handed out before the
// change; the new token comes from createIssuer.
const before = await new SignJWT({ scope: "orders:read" })
  .setProtectedHeader({ alg: "ES256", kid: "2025-01" })
  .setIssuer(ISSUER)
  .setSubject("user-123")
  .setAudience(AUDIENCE)
  .setIssuedAt()
  .setExpirationTime("15m")
  .sign(legacy.privateKey);
const issuer = await createIssuer({ issuer: ISSUER, key: process.env.ISSUER_PRIVATE_JWK, audience: AUDIENCE });
const after = await issuer.sign({ sub: "user-123", scope: "orders:read" });
for (const token of [before, after]) console.log((await verifyToken(token)).sub, `${token.length} bytes`);
console.log(counts); // { postQuantum: 1, classical: 1 }
```

When `counts.classical` stays at zero for longer than your longest classical
token lifetime, delete the classical branch and the old key. To fix a date
after which classical tokens are refused whatever happens, ask a policy
profile (`policy.check("compat", "ES256", "verify", { date })`), as
[Verify during a migration](migration-verify.md#typescript-route-classical-tokens-to-your-existing-library)
shows. A Rust service can use the migration verifier of `latticegate-jose`
instead, which accepts both kinds under one policy and counts them
([Verify during a migration](migration-verify.md#rust-the-migration-verifier)).

## Token size

ML-DSA signatures are thousands of bytes, so tokens grow from under a
kilobyte to several; the block above prints both. For a 347-byte claims set
(from the [`latticegate-jose` README](../../crates/jose/README.md#token-sizes)):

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
| `expiresIn: "15m"` or `clockTolerance: "5s"` | [`ERR_INVALID_ARGUMENT`](../errors.md#err_invalid_argument) | Seconds: `expiresIn: 900`, `clockTolerance: 5`. |
| `createRemoteJwkSet(url, { cacheMaxAge: 600_000 })` | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | `maxAge: 600`, in seconds. |
| `jwt.verify` without `algorithms`, `issuer` or `audience` | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | Pass all three; they come from your configuration. |
| `requiredClaims`, `subject` or `maxTokenAge` in the options | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | A `claims` schema for required claims; compare `sub` or `iat` yourself. |
| A `CryptoKey` or PEM text passed to `jwt.sign` | [`ERR_JWK_INVALID`](../errors.md#err_jwk_invalid) | Sign with the private JWK from `jwk.generate()`. |
| `algorithms: ["ES256"]` | [`ERR_ALGORITHM_NOT_ENABLED`](../errors.md#err_algorithm_not_enabled) | The package verifies ML-DSA only; route classical tokens to `jose` as above. |
| An ES256 or HS256 token reaches `jwt.verify` | [`ERR_JWT_ALGORITHM_NOT_ALLOWED`](../errors.md#err_jwt_algorithm_not_allowed) | Expected once the change is over; during it, route such tokens to the classical verifier. |
| Sign-in works, the next request is anonymous | none: the browser dropped the oversized cookie | Keep the token on the server ([Token size](#token-size)). |
