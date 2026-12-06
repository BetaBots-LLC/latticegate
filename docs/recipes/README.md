---
title: Recipes
status: living document
date: 2026-12-05
---

# Recipes

Short, complete answers to the tasks people use latticegate for. Each recipe
says when to use it, gives code that runs as written (TypeScript first; Rust
and the command-line tool where they have the feature), and lists what can go
wrong with links to the [error reference](../errors.md).

latticegate is experimental and unaudited: do not rely on it to protect
production secrets yet ([compliance.md](../compliance.md)). Install it with
`npm install latticegate`; in Rust, `cargo add` the crate a recipe names
(for example `latticegate-jose`); the
[command-line tool](../../crates/cli/README.md#install) with
`cargo install latticegate-cli --locked`.

| Recipe | Use it to |
| --- | --- |
| [Protect an API](protect-an-api.md) | Accept only post-quantum access tokens in Hono, Express, Fastify, TanStack Start or any `Request` handler, with `requireAuth` / `createAuthenticator`. Start here. |
| [Protect an axum API](protect-an-axum-api.md) | The same in Rust: `AuthLayer` from `latticegate-tower` for axum and any Tower stack. |
| [Issue and verify a token](issue-and-verify.md) | Issue ML-DSA access tokens on your auth server with `createIssuer`. |
| [Call one service from another](service-to-service.md) | Send a token from the issuer with a call between services; the callee requires audience and scopes. |
| [Keep the token on the server](server-side-session.md) | Give browsers an opaque session cookie (`createSessionManager`) and keep the token server-side. |
| [Publish a JWK Set](publish-jwks.md) | Serve the issuer's public keys and let verifiers fetch and cache them (`jwksUri`, `createRemoteJwkSet`). |
| [Rotate a signing key](rotate-signing-key.md) | Replace a signing key without refusing a valid token (`nextKeys`, `previousKeys`). |
| [Handle errors](handle-errors.md) | What the client is told (400, 401, 403, 503, never why) and what you log. |
| [Sign and verify one token](single-token.md) | `jwt.sign` and `jwt.verify` directly, for scripts, tests and tokens outside HTTP. |
| [Verify during a migration](migration-verify.md) | Accept existing classical tokens (ES256, RS256) and new ML-DSA tokens side by side, then switch classical off. |
| [Choose a policy profile](policy-profiles.md) | Decide which algorithms to accept, and ask today what a profile rejects on a future date. |
| [Check whether tokens fit](token-size.md) | Find out whether ML-DSA tokens fit your cookies, proxies and load balancers (`policy.tokenBudget`, `latticegate doctor`). |
| [Sign and verify bytes](sign-bytes.md) | Sign webhooks, documents or any byte string with ML-DSA and a context string. |
| [Establish a shared secret](shared-secret.md) | Agree on a key with ML-KEM and encrypt with it. |

Every TypeScript block in these pages is type-checked and run by
`node scripts/check-recipes.mjs` against the built package; blocks marked
`ts no-run` are fragments. Each block runs as a deployment would provide
it: `ISSUER_PRIVATE_JWK` holds a private JWK, `SESSION_SECRET` 32 random
bytes, and `https://id.example.com/.well-known/jwks.json` answers with that
key's public JWK Set; no other network is reachable. `node
scripts/check-recipes.mjs --rust` compiles and runs the Rust blocks.
Command-line output is copied from real runs of the `latticegate` binary;
key IDs, times and signatures differ on every run.
