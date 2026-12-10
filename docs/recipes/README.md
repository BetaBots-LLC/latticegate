---
title: Recipes
status: living document
date: 2026-12-06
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
| [Protect an API](protect-an-api.md) | Accept only post-quantum access tokens in Hono, Express, Fastify, TanStack Start, Koa, Elysia, NestJS or any `Request` handler, with `requireAuth` / `createAuthenticator`. Start here. |
| [Protect an API in any framework](any-framework.md) | The same two calls in Next.js or any `Request` handler (`createAuthenticator`); the adapters for SvelteKit, H3 (Nitro, Nuxt), Astro and React Router (from 0.2.0). |
| [Write an adapter](write-an-adapter.md) | Write `requireAuth` for a framework this package does not ship, and test it with the adapter kit, the requests every adapter here passes (`checkAdapter`, `latticegate/testing`); adapters maintained elsewhere that pass it. |
| [Require and type the claims your API relies on](typed-claims.md) | Refuse tokens without the claims your routes read, and type them, with a zod, valibot or any Standard Schema (`claims`). |
| [Test protected routes](test-protected-routes.md) | Test routes behind `requireAuth` with real tokens and no identity provider (`createTestIssuer`, `latticegate/testing`). |
| [Protect an axum API](protect-an-axum-api.md) | The same in Rust: `AuthLayer` from `latticegate-tower` for axum and any Tower stack, and `AccessTokenIssuer` with `ServeJwks` on the issuer's side. |
| [Protect an actix-web API](protect-an-actix-web-api.md) | The same for actix-web (from 0.2.0): `AuthMiddleware` and the `Auth` extractor from `latticegate-actix`, refusing before the body is read. |
| [Protect a gRPC service (tonic)](protect-a-grpc-service.md) | The same for a tonic server (from 0.2.0, feature `tonic` of `latticegate-tower`): `auth.grpc()`, refusals as `UNAUTHENTICATED`, `PERMISSION_DENIED` or `UNAVAILABLE` with the error code in the metadata, and the interceptor for keys held in memory. |
| [Issue and verify a token](issue-and-verify.md) | Issue ML-DSA access tokens on your auth server with `createIssuer`. |
| [Call an API with the token](call-an-api.md) | Attach the access token to the API's origin and no other, refresh it once for every refused request, and read a refusal (`createAuthFetch`, `latticegate/client`), in a browser or on a server. |
| [Call one service from another](service-to-service.md) | Send a token from the issuer with a call between services; the callee requires audience and scopes. |
| [Exchange a Clerk session token](exchange-clerk-token.md) | Keep Clerk; verify its RS256 session token once at your edge and mint an ML-DSA token for your services (`createTokenExchange`, `clerk`, RFC 8693). |
| [Exchange an Auth0 access token](exchange-auth0-token.md) | The same for Auth0 access tokens (`auth0`), with scopes passed through from Auth0. |
| [Exchange a Supabase access token](exchange-supabase-token.md) | The same for Supabase Auth (`supabase`); projects still on the HS256 secret are refused. |
| [Exchange a WorkOS access token](exchange-workos-token.md) | The same for WorkOS AuthKit session access tokens (`workos`), matched by `client_id`. |
| [Exchange a Firebase ID token](exchange-firebase-token.md) | The same for Firebase Authentication ID tokens (`firebase`); session cookies, tenant users and, by default, anonymous users are refused. |
| [Exchange an Amazon Cognito access token](exchange-cognito-token.md) | The same for Amazon Cognito user pool access tokens (`cognito`), matched by `client_id` and `token_use`; ID tokens are refused. |
| [Exchange a Microsoft Entra ID access token](exchange-entra-token.md) | The same for Microsoft Entra ID v2.0 access tokens for your API (`entra`), one tenant; v1.0 and Microsoft Graph tokens are refused. |
| [Exchange an Okta access token](exchange-okta-token.md) | The same for Okta custom authorization servers (`okta`); the org authorization server's tokens are refused. |
| [Exchange a Keycloak access token](exchange-keycloak-token.md) | The same for Keycloak (`keycloak`), with your service in `aud` through an Audience mapper. |
| [Issue post-quantum tokens from Better Auth](better-auth.md) | A Better Auth plugin that issues ML-DSA tokens for the signed-in user (`postQuantumTokens`). |
| [Keep the token on the server](server-side-session.md) | Give browsers an opaque session cookie (`createSessionManager`) and keep the token server-side. |
| [Publish a JWK Set](publish-jwks.md) | Serve the issuer's public keys and let verifiers fetch and cache them (`jwksUri`, `createRemoteJwkSet`). |
| [Rotate a signing key](rotate-signing-key.md) | Replace a signing key without refusing a valid token (`nextKeys`, `previousKeys`). |
| [Sign tokens with a key in AWS KMS](sign-with-aws-kms.md) | Keep the signing key in AWS KMS (from 0.2.0): `createIssuer({ signer })` with `createAwsKmsSigner` from `latticegate-aws-kms`, or `AccessTokenIssuerBuilder::signer` with the crate `latticegate-aws-kms`; every signature is verified before a token is returned. |
| [Handle errors](handle-errors.md) | What the client is told (400, 401, 403, 503, never why) and what you log. |
| [Sign and verify one token](single-token.md) | `jwt.sign` and `jwt.verify` directly, for scripts, tests and tokens outside HTTP. |
| [Verify during a migration](migration-verify.md) | Accept existing classical tokens (ES256, RS256) and new ML-DSA tokens side by side, then switch classical off. |
| [Watch a migration](watch-a-migration.md) | See the share of classical tokens over time with OpenTelemetry (`telemetry` option and feature), in PromQL and SQL. |
| [Choose a policy profile](policy-profiles.md) | Decide which algorithms to accept, and ask today what a profile rejects on a future date. |
| [Check whether tokens fit](token-size.md) | Find out whether ML-DSA tokens fit your cookies, proxies and load balancers (`policy.tokenBudget`, `latticegate doctor`). |
| [Sign and verify bytes](sign-bytes.md) | Sign webhooks, documents or any byte string with ML-DSA and a context string. |
| [Establish a shared secret](shared-secret.md) | Agree on a key with ML-KEM and encrypt with it. |
| [Migrate from jsonwebtoken (npm)](migrate-from-jsonwebtoken.md) | Replace `jwt.sign`, `jwt.verify` and `jwt.decode` of the `jsonwebtoken` package, and accept both kinds of token during the change. |
| [Migrate from jose (npm)](migrate-from-jose.md) | Replace `SignJWT`, `jwtVerify` and `createRemoteJWKSet` of the `jose` package, and accept both kinds of token during the change. |
| [Migrate from jsonwebtoken (Rust)](migrate-from-jsonwebtoken-rust.md) | Replace `encode`, `decode` and `Validation` of the `jsonwebtoken` crate with `latticegate-jose`, and accept both kinds of token with the migration verifier. |

Every TypeScript block in these pages is type-checked and run by
`node scripts/check-recipes.mjs` against the built package; blocks marked
`ts no-run` are fragments. A block under a `<!-- tested: path -->` comment
shows a file of the repository, which must equal it and which is checked
and run in its place, so that a recipe can show a module and the test that
imports it ([Write an adapter](write-an-adapter.md)). Each block runs as a
deployment would provide it: `ISSUER_PRIVATE_JWK` holds a private JWK, `SESSION_SECRET` 32 random
bytes, and `https://id.example.com/.well-known/jwks.json` answers with that
key's public JWK Set; fake Clerk, Auth0, Supabase, WorkOS, Firebase, Amazon
Cognito, Microsoft Entra ID, Okta and Keycloak instances (keys made with
WebCrypto) serve their JWK Sets at the URLs those providers document and put
one fresh token each in `CLERK_SESSION_TOKEN`, `AUTH0_ACCESS_TOKEN`,
`SUPABASE_ACCESS_TOKEN`, `WORKOS_ACCESS_TOKEN`, `FIREBASE_ID_TOKEN`,
`COGNITO_ACCESS_TOKEN`, `ENTRA_ACCESS_TOKEN`, `OKTA_ACCESS_TOKEN` and
`KEYCLOAK_ACCESS_TOKEN`; no other network is reachable. The frameworks
(Hono, Express, Fastify, TanStack Start, Koa, Elysia, Better Auth), zod and jose are the
versions the package is tested with. `node
scripts/check-recipes.mjs --rust` compiles and runs the Rust blocks.
Command-line output is copied from real runs of the `latticegate` binary;
key IDs, times and signatures differ on every run.
