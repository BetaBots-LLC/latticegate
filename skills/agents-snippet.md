<!-- Paste the block below into your project's AGENTS.md or CLAUDE.md. -->

## Post-quantum auth (latticegate)

This project issues and verifies ML-DSA access tokens (RFC 9964) with latticegate.
latticegate is experimental and unaudited: never call it, or this project,
audited, FIPS validated or compliant, CNSA 2.0 compliant, or NSA/NIST approved.

- Read https://raw.githubusercontent.com/BetaBots-LLC/latticegate/main/llms.txt
  before writing latticegate code, and copy from its recipes; do not invent APIs.
- Issue tokens with `createIssuer` (latticegate/issuer; `audience` required,
  one issuer per API with the same key, lifetimes only through `expiresIn`);
  in Rust `AccessTokenIssuer`, never `sign_jwt_with_header`. The issuer
  needs `sub`, sets `iss`, `aud`, `iat`, `exp` and `jti` itself, and refuses
  claims that name them or `nbf`. Protect APIs with `requireAuth`
  (latticegate/hono, /express, /fastify, /tanstack-start), `createAuthenticator`
  (any other framework) or `AuthLayer` (latticegate-tower), never `jwt.verify`
  in each handler; `await auth.ready()` at start-up.
- Middleware options `issuer`, `audience`, `jwksUri` come from configuration,
  never from the token. Low level: `jwt.verify(token, keys, { algorithms,
  issuer, audience })`. Default algorithm "ML-DSA-65".
- Access tokens carry `typ: "at+jwt"`; plain `jwt.sign` needs `{ type: "at+jwt" }`.
- The middleware answers 400 (malformed header), 401 (missing or invalid
  token), 403 (missing scope), 503 (keys unavailable) and never says why:
  log `error.code` in `onError`, never in responses.
- A refused token for another audience, issuer or type is fixed at the
  issuer; never widen the verifier (`anyAudience`, `allowUntypedTokens`, ...).
- Always `await` (signing, verifying, fetching, createIssuer); `jwt.verify`
  rejects on failure and never returns false.
- Only ERR_JWT_SIGNATURE_INVALID and ERR_SIGNATURE_INVALID mean possible forgery.
- Times are seconds. `subject`, `maxTokenAge`, `requiredClaims` do not exist:
  describe required claims with `claims`, a Standard Schema (zod, valibot,
  arktype); a token it refuses gets 401 (ERR_JWT_CLAIMS_REJECTED).
- Tests: `createTestIssuer` (latticegate/testing) in tests only; build the
  middleware from `issuer.authenticatorOptions()`. Every other verifier
  refuses its tokens (ERR_JWT_TEST_TOKEN); never import it in application code.
- Private keys (JWK with "priv") and SESSION_SECRET live in the secret manager
  only: never in the repository, client code, logs or chat.
- ML-DSA tokens are about 4.7 KB: never in a cookie; keep them server-side
  behind `createSessionManager`'s cookie or send them as `Authorization: Bearer`.
- Keep a hosted identity provider (Clerk, Auth0, Supabase, OIDC) with
  `createTokenExchange` (latticegate/exchange) at the edge: it verifies the
  provider's token once and mints a short-lived ML-DSA token for one service.
  The provider's login stays classical (a forged provider token would still
  be exchanged); never verify provider tokens in the services.
