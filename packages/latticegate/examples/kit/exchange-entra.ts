// latticegate.dev, the quick starts, "Where the tokens come from" (Microsoft Entra ID).
// Run by test/start-exchange-presets.test.ts.
// readme:start
import { Hono } from "hono";
import { createTokenExchange, entra } from "latticegate/exchange";

export const tokens = createTokenExchange({
  upstream: entra({
    tenantId: "aaaabbbb-0000-cccc-1111-dddd2222eeee", // Directory (tenant) ID
    audience: "11112222-bbbb-3333-cccc-4444dddd5555", // your API's Application (client) ID
  }),
  issuer: "https://edge.example.com", // the iss of the post-quantum tokens it mints
  key: process.env.EXCHANGE_PRIVATE_JWK, // an ML-DSA private JWK, from your secret manager
  audiences: ["orders-api"], // the services it mints tokens for
});

export const edge = new Hono()
  .post("/oauth/token", (c) => tokens.handler(c.req.raw)) // the RFC 8693 token endpoint
  .get("/.well-known/jwks.json", () => tokens.jwksResponse()); // the keys your services fetch
// readme:end
