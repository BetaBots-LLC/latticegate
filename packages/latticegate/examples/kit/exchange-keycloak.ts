// latticegate.dev, the quick starts, "Where the tokens come from" (Keycloak).
// Run by test/start-exchange-presets.test.ts.
// readme:start
import { Hono } from "hono";
import { createTokenExchange, keycloak } from "latticegate/exchange";

export const tokens = createTokenExchange({
  upstream: keycloak({
    url: "https://keycloak.example.com", // with its path if it has one, such as https://example.com/auth
    realm: "myrealm",
    audience: "orders-service", // your service's client ID, added to aud by an Audience mapper
    algorithms: ["RS256"], // the realm's Default Signature Algorithm
  }),
  issuer: "https://edge.example.com", // the iss of the post-quantum tokens it mints
  key: process.env.EXCHANGE_PRIVATE_JWK, // an ML-DSA private JWK, from your secret manager
  audiences: ["orders-api"], // the services it mints tokens for
});

export const edge = new Hono()
  .post("/oauth/token", (c) => tokens.handler(c.req.raw)) // the RFC 8693 token endpoint
  .get("/.well-known/jwks.json", () => tokens.jwksResponse()); // the keys your services fetch
// readme:end
