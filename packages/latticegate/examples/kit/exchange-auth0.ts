// latticegate.dev, the quick starts, "Where the tokens come from" (Auth0). Run by test/start-examples.test.ts.
// readme:start
import { Hono } from "hono";
import { auth0, createTokenExchange } from "latticegate/exchange";

export const tokens = createTokenExchange({
  upstream: auth0({
    domain: "example.us.auth0.com", // your tenant's domain, or your custom domain
    audience: "https://api.example.com", // your API's Identifier in Auth0 (Applications > APIs)
  }),
  issuer: "https://edge.example.com", // the iss of the post-quantum tokens it mints
  key: process.env.EXCHANGE_PRIVATE_JWK, // an ML-DSA private JWK, from your secret manager
  audiences: ["orders-api"], // the services it mints tokens for
});

export const edge = new Hono()
  .post("/oauth/token", (c) => tokens.handler(c.req.raw)) // the RFC 8693 token endpoint
  .get("/.well-known/jwks.json", () => tokens.jwksResponse()); // the keys your services fetch
// readme:end
