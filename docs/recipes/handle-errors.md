# Handle errors

**Use it when** you decide what a client is told when a token is refused,
and what you log. Every refusal is a `LatticegateError` with a stable `code`
(explained in the [error reference](../errors.md)) and a `kind`. In an HTTP
API, let the middleware answer: it tells the client only the status the
standard requires and never why, and hands you the error in `onError`.

| Request | Status | `WWW-Authenticate` | Kind and code in `onError` |
| --- | --- | --- | --- |
| No `Authorization` header, or another scheme | 401 | `Bearer` | `request`: `ERR_BEARER_MISSING` |
| A malformed `Authorization` header, or two of them | 400 | `Bearer error="invalid_request"` | `request`: `ERR_BEARER_MALFORMED`, `ERR_BEARER_MULTIPLE` |
| A missing claim, a bad signature, an expired or foreign token | 401 | `Bearer error="invalid_token"` | `malformed`, `policy` or `signature`: `ERR_JWT_*` |
| A valid token without a required scope | 403 | `Bearer error="insufficient_scope", scope="..."` | `policy`: `ERR_INSUFFICIENT_SCOPE` |
| The issuer's keys cannot be fetched or used | 503 with `Retry-After` | none | `unavailable`: `ERR_JWKS_UNAVAILABLE`, `ERR_JWKS_INVALID` |
| Anything else: a bug, a broken configuration | 500 | none | its code |

Response bodies are generic (`{"error":"invalid_token","message":"The access
token is not valid."}`) and carry `Cache-Control: no-store`. Do not put the
code or the message in the response: a code tells a prober which check
failed. Only `ERR_JWT_SIGNATURE_INVALID` and `ERR_SIGNATURE_INVALID` mean
possible forgery; log those as security events.

## TypeScript: an HTTP API

With `requireAuth` (Hono, Express, Fastify, TanStack Start, Koa, Elysia,
NestJS) there is nothing to write but `onError`. For any other framework,
`createAuthenticator` gives you the same answer through `failure(error)`:

```ts
import { createAuthenticator } from "latticegate/auth";
import { createIssuer } from "latticegate/issuer";
import type { LatticegateError } from "latticegate";

function log(error: LatticegateError) {
  // Never log the token: it is a credential.
  const level = error.kind === "signature" ? "SECURITY" : error.kind === "unavailable" ? "ALERT" : "info";
  console.log(`[${level}] ${error.code}`);
}

const auth = createAuthenticator({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
  onError: log,
});

export async function handle(request: Request): Promise<Response> {
  try {
    const { claims } = await auth.authenticate(request);
    return Response.json({ user: claims.sub });
  } catch (error) {
    const { status, headers, body } = auth.failure(error); // 400, 401, 403, 503 or 500, with a generic body
    return Response.json(body, { status, headers });
  }
}

// Try it with good and bad requests.
const issuer = await createIssuer({ issuer: "https://id.example.com", key: process.env.ISSUER_PRIVATE_JWK, audience: "orders-api" });
const good = await issuer.sign({ sub: "user-123", scope: "orders:read" });
const [header, , signature] = good.split(".");
const forgedClaims = Buffer.from(JSON.stringify({ iss: "https://id.example.com", aud: "orders-api", sub: "admin", exp: 9_999_999_999 }));
const cases: Array<[string, HeadersInit]> = [
  ["valid", { authorization: `Bearer ${good}` }],
  ["no token", {}],
  ["two credentials", [["authorization", `Bearer ${good}`], ["authorization", `Bearer ${good}`]]],
  ["malformed header", { authorization: `Bearer ${good} trailing` }],
  ["expired", { authorization: `Bearer ${await issuer.sign({ sub: "user-123", scope: "orders:read" }, { currentDate: new Date(Date.now() - 3_600_000) })}` }],
  ["forged", { authorization: `Bearer ${header}.${forgedClaims.toString("base64url")}.${signature}` }],
  ["missing scope", { authorization: `Bearer ${await issuer.sign({ sub: "user-123", scope: "orders:write" })}` }],
];
for (const [name, headers] of cases) {
  const response = await handle(new Request("https://api.example.com/orders", { headers }));
  const body = await response.text();
  if (body.includes("ERR_")) throw new Error("a response must not say why");
  console.log(name.padEnd(17), response.status, response.headers.get("www-authenticate") ?? "", body);
}

// The issuer's keys unreachable: 503 with Retry-After, never 401 (the token may be fine).
const cutOff = createAuthenticator({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://keys.unreachable.example.com/jwks.json",
  onError: log,
});
const outage = await cutOff.authenticate(new Request("https://api.example.com/", { headers: { authorization: `Bearer ${good}` } })).then(
  () => undefined,
  (error) => cutOff.failure(error),
);
console.log("keys unavailable ", outage?.status, outage?.headers["retry-after"]); // 503 30
```

## TypeScript: code that is not an HTTP API

A job, a CLI, a queue consumer: call `jwt.verify` or `mldsa.verify` and
split by kind. Refusals of the token or message (`malformed`, `policy`,
`signature`) are the sender's problem; every other kind is yours, so retry
or alert instead of dropping the work silently:

```ts
import { jwk, jwt, LatticegateError } from "latticegate";

const REFUSED = new Set(["malformed", "policy", "signature"]);

export async function accepted(token: string, keys: Parameters<typeof jwt.verify>[1]): Promise<boolean> {
  try {
    await jwt.verify(token, keys, { algorithms: ["ML-DSA-65"], issuer: "https://id.example.com", audience: "orders-worker" });
    return true;
  } catch (error) {
    if (error instanceof LatticegateError && REFUSED.has(error.kind)) {
      console.warn(`refused: ${error.code}${error.kind === "signature" ? " (possible forgery)" : ""}`);
      return false;
    }
    throw error; // configuration, keys unavailable, runtime, bug: not the sender's fault
  }
}

const key = await jwk.generate();
const publicKey = await jwk.toPublic(key);
console.log(await accepted(await jwt.sign({ iss: "https://id.example.com", aud: "orders-worker" }, key), publicKey)); // true
console.log(await accepted(await jwt.sign({ iss: "https://id.example.com", aud: "billing" }, key), publicKey)); // false
await accepted("x.y.z", { keys: [] }).catch((error: LatticegateError) => console.log("our bug:", error.code)); // an empty key set
```

## Rust

`latticegate-tower` answers the same table by itself, with the same JSON
bodies, and gives you the reason in `on_reject`; `Rejection::status()` and
`Rejection::response()` are there if you answer yourself. Code that uses
`latticegate-jose` directly splits by `Error::kind()`:

```rust
use latticegate_jose::{Algorithm, Claims, Error, ErrorKind, Issuer, SigningKey, Verifier, profile};

/// For a verification outside HTTP: was the token refused, or did something on our side fail?
fn refused(error: &Error) -> bool {
    matches!(error.kind(), ErrorKind::Malformed | ErrorKind::Policy | ErrorKind::Signature)
}

fn main() -> Result<(), Error> {
    let key = SigningKey::generate(Algorithm::MlDsa65)?;
    let verifier = Verifier::builder()
        .allow(profile::PQ_WEB)
        .issuer(Issuer::new("https://id.example.com").key(key.verifying_key()))
        .audience("orders-api")
        .build()?;

    let token = key.sign_jwt(&Claims::new("https://id.example.com", "user-123", "billing-api"))?;
    let error = verifier.verify(&token).unwrap_err();
    assert!(matches!(error, Error::AudienceMismatch));
    assert!(refused(&error));
    if error.kind() == ErrorKind::Signature {
        eprintln!("security: possible forgery");
    }
    println!("refused: {error}");
    Ok(())
}
```

## Command line

The CLI reports the same conditions as exit statuses: 0 success, 1 a
negative answer (rejected token, invalid signature, denied algorithm,
exceeded limit), 2 a wrong command line or configuration, 3 an unreadable or
malformed input, 4 refused for safety, 5 an operating-system failure. With
`--json`, the error carries a stable `code` and, for tokens, the `kind`:

```console
$ latticegate jwt verify --json --key issuer.pub.jwk --issuer https://id.example.com --audience billing token.jwt
{"command":"jwt verify","error":{"code":"token-rejected","hint":"pass the audience this service answers to with --audience (`latticegate jwt inspect` shows the token's aud)","kind":"policy","message":"token rejected: token is not intended for this audience (aud claim)","valid":false},"exit_code":1,"ok":false,"schema":1}
```

The [error reference](../errors.md#rust-and-cli-equivalents) maps every npm
code to its Rust variant and CLI exit status.

## What can go wrong

| Mistake | Consequence | Instead |
| --- | --- | --- |
| Returning `error.code` or `error.message` to the client | Tells a prober which check failed | Log in `onError`; answer with `failure(error)`. |
| Answering 401 when the keys are unavailable | Clients throw away good tokens and users are signed out | 503 with `Retry-After`, as `failure` does. |
| Answering 401 for [`ERR_CONFIGURATION`](../errors.md#err_configuration) | Hides your bug behind "invalid token" | It is a 500; the factories throw it at start-up and `ready()` rejects with it, so `await auth.ready()` and fix the options. |
| `if (jwt.verify(token, ...))` without `await` | A Promise is always truthy: every token passes | `await` inside `try`; `verify` rejects on failure. |
| Matching on `error.message` | Breaks when messages improve | Match on `error.code` or `error.kind`. |
| Retrying with other keys after [`ERR_JWT_SIGNATURE_INVALID`](../errors.md#err_jwt_signature_invalid) | Turns a forgery check into a search | Refuse; refetching keys on [`ERR_JWT_KEY_NOT_FOUND`](../errors.md#err_jwt_key_not_found) is the remote set's job. |
| Logging the token | A bearer token is a credential | Log `code`, `kind`, and the token's `iss` and `kid` if you need them. |
