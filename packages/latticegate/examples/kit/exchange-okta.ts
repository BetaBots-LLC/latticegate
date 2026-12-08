// latticegate.dev, the quick starts, "Where the tokens come from" (Okta).
// Run by test/start-exchange-presets.test.ts.
// readme:start
import { Hono } from "hono";
import { createTokenExchange, okta } from "latticegate/exchange";

export const tokens = createTokenExchange({
  upstream: okta({
    domain: "example.okta.com", // your Okta domain
    audience: "api://default", // the Audience of your custom authorization server ("default" unless you name another)
  }),
  issuer: "https://edge.example.com", // the iss of the post-quantum tokens it mints
  key: process.env.EXCHANGE_PRIVATE_JWK, // an ML-DSA private JWK, from your secret manager
  audiences: ["orders-api"], // the services it mints tokens for
});

export const edge = new Hono()
  .post("/oauth/token", (c) => tokens.handler(c.req.raw)) // the RFC 8693 token endpoint
  .get("/.well-known/jwks.json", () => tokens.jwksResponse()); // the keys your services fetch
// readme:end
