# Sign and verify one token

**Use it when** a token does not travel through an HTTP API you protect
with the middleware: a script, a test, a job that checks a token from a
queue or a file, or code that must pass a token to something other than
`Authorization: Bearer`. `jwt.sign` and `jwt.verify` are the low-level
calls the issuer and the middleware are built on. To issue tokens from an
auth server use `createIssuer` ([Issue and verify a token](issue-and-verify.md));
to protect an API use `requireAuth` ([Protect an API](protect-an-api.md)).

## TypeScript

```ts
import { jwk, jwt } from "latticegate";

// Once: make the signing key (ML-DSA-65 by default). The private JWK is a 32-byte seed:
// store JSON.stringify(privateKey) in your secret manager.
const privateKey = await jwk.generate();
const publicKey = await jwk.toPublic(privateKey); // what verifiers get

// Sign. "at+jwt" marks an OAuth access token (RFC 9068); the middleware requires it.
const token = await jwt.sign(
  { iss: "https://id.example.com", sub: "user-123", aud: "orders-api", scope: "orders:read" },
  privateKey,
  { expiresIn: 600, type: "at+jwt" }, // seconds
);

// Verify. The allow-list, issuer and audience come from your configuration, never from the token.
const { claims, algorithm, keyId } = await jwt.verify(token, publicKey, {
  algorithms: ["ML-DSA-65"],
  issuer: "https://id.example.com",
  audience: "orders-api",
  typ: "at+jwt",
});

// Anything beyond exp, iss, aud and typ is yours to check, after verify resolves.
if (claims.scope !== "orders:read") throw new Error("this token does not grant orders:read");
console.log(`verified ${claims.sub} with ${algorithm} (key ${keyId}); token is ${token.length} bytes`);
```

A job that receives tokens from somewhere else, with the issuer's keys
fetched from its JWK Set:

```ts
import { createIssuer } from "latticegate/issuer";
import { createRemoteJwkSet } from "latticegate/jwks";
import { jwt, LatticegateError } from "latticegate";

const keys = createRemoteJwkSet("https://id.example.com/.well-known/jwks.json"); // cached and refreshed

/** The user a message was sent for, or null if its token is not acceptable. */
export async function userOf(message: { token: string }): Promise<string | null> {
  try {
    const { claims } = await jwt.verify(message.token, keys, {
      algorithms: ["ML-DSA-65"],
      issuer: "https://id.example.com",
      audience: "orders-worker",
      typ: "at+jwt",
    });
    return claims.sub ?? null;
  } catch (error) {
    // A rejected token (kinds malformed, policy, signature) is the sender's problem.
    if (error instanceof LatticegateError && ["malformed", "policy", "signature"].includes(error.kind)) {
      console.warn(`message refused: ${error.code}`);
      return null;
    }
    throw error; // our configuration, the issuer's keys unavailable, or a bug: retry or alert
  }
}

// Try it with a token from the issuer.
const issuer = await createIssuer({ issuer: "https://id.example.com", key: process.env.ISSUER_PRIVATE_JWK, audience: "orders-worker" });
console.log(await userOf({ token: await issuer.sign({ sub: "user-123" }) })); // "user-123"
console.log(await userOf({ token: "not-a-token" })); // null
```

Rules that keep this safe:

- `algorithms`, `issuer` and `audience` (or `anyAudience: true`) are
  required and come from your configuration, never from the token.
- Always `await`. `jwt.verify` resolves with the verified claims or rejects;
  it never resolves to `false`, so `if (jwt.verify(...))` is always a bug.
- Times are seconds, not milliseconds. `expiresIn` defaults to 300 and is at
  most 86,400.
- Options of other JWT libraries (`subject`, `maxTokenAge`,
  `requiredClaims`) do not exist and are rejected, not ignored. Compare
  `claims.sub` and other claims yourself after `verify` resolves.
- A token for the middleware needs `type: "at+jwt"` when you sign it with
  `jwt.sign`; `createIssuer` sets it for you.

## Rust

```rust
use latticegate_jose::{Algorithm, Claims, Issuer, SigningKey, Verifier, profile};

fn main() -> Result<(), latticegate_jose::Error> {
    let key = SigningKey::generate(Algorithm::MlDsa65)?;
    let claims = Claims::new("https://id.example.com", "user-123", "orders-api").expires_in(600);
    let token = key.sign_jwt(&claims)?;

    let verifier = Verifier::builder()
        .allow(profile::PQ_WEB) // ML-DSA-65 and ML-DSA-44
        .issuer(Issuer::new("https://id.example.com").key(key.verifying_key()))
        .audience("orders-api")
        .build()?;

    let verified = verifier.verify(&token)?;
    assert_eq!(verified.claims.sub.as_deref(), Some("user-123"));
    assert!(verified.post_quantum);
    println!("verified {} with {}", verified.issuer, verified.algorithm);
    Ok(())
}
```

## Command line

```console
$ latticegate jwt verify --key issuer.pub.jwk --issuer https://id.example.com --audience billing token.jwt
error: token rejected: token is not intended for this audience (aud claim)
hint: pass the audience this service answers to with --audience (`latticegate jwt inspect` shows the token's aud)
```

The command exits with status 1. Signing and verifying with the CLI are
shown in [Issue and verify a token](issue-and-verify.md#command-line).

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| `verify` rejects with "the audience option is required" | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | Pass `audience` (or `anyAudience: true` if the issuer issues tokens for this consumer only). |
| A token for another consumer is refused | [`ERR_JWT_AUDIENCE_MISMATCH`](../errors.md#err_jwt_audience_mismatch) | Working as intended. |
| Tokens stop verifying after five minutes | [`ERR_JWT_EXPIRED`](../errors.md#err_jwt_expired) | Default lifetime; issue a new token. |
| `"Bearer eyJ..."` passed to `verify` | [`ERR_INVALID_ARGUMENT`](../errors.md#err_invalid_argument) | Pass only the token after `Bearer `. |
| `expiresIn: "1h"` | [`ERR_INVALID_ARGUMENT`](../errors.md#err_invalid_argument) | Seconds: `expiresIn: 3600`. |
| The public JWK was given to `sign`, or the private one to `verify` | [`ERR_JWK_INVALID`](../errors.md#err_jwk_invalid) | Sign with the private JWK; verify with `jwk.toPublic(privateKey)`. |
| Header or claims were edited | [`ERR_JWT_SIGNATURE_INVALID`](../errors.md#err_jwt_signature_invalid) | Possible tampering: refuse and log it. |
