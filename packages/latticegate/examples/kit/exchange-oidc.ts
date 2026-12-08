// latticegate.dev, the quick starts, "Where the tokens come from" (any OpenID Connect provider).
// Run by test/start-examples.test.ts.
// readme:start
import { Hono } from "hono";
import { createTokenExchange, oidc } from "latticegate/exchange";

export const tokens = createTokenExchange({
  upstream: oidc({
    issuer: "https://login.example.com", // "issuer" in the provider's /.well-known/openid-configuration
    jwksUri: "https://login.example.com/.well-known/jwks.json", // "jwks_uri" in the same document
    algorithms: ["RS256"], // what the provider signs access tokens with
    audience: "https://api.example.com", // your API's identifier at the provider, never a client ID
  }),
  issuer: "https://edge.example.com", // the iss of the post-quantum tokens it mints
  key: process.env.EXCHANGE_PRIVATE_JWK, // an ML-DSA private JWK, from your secret manager
  audiences: ["orders-api"], // the services it mints tokens for
});

export const edge = new Hono()
  .post("/oauth/token", (c) => tokens.handler(c.req.raw)) // the RFC 8693 token endpoint
  .get("/.well-known/jwks.json", () => tokens.jwksResponse()); // the keys your services fetch
// readme:end
