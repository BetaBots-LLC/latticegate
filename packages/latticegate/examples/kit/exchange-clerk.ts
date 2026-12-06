// README, "Keep your identity provider", step 2. Run by test/readme.test.ts.
// readme:start
import { Hono } from "hono";
import { clerk, createTokenExchange } from "latticegate/exchange";

export const tokens = createTokenExchange({
  upstream: clerk({
    frontendApi: "https://clerk.example.com", // your Frontend API URL (Clerk Dashboard, API keys)
    authorizedParties: ["https://app.example.com"], // the origins of your app
  }),
  issuer: "https://edge.example.com", // the iss of the post-quantum tokens it mints
  key: process.env.EXCHANGE_PRIVATE_JWK, // an ML-DSA private JWK, made as in step 1 above
  audiences: ["orders-api"], // the services it mints tokens for
});

export const edge = new Hono()
  .post("/oauth/token", (c) => tokens.handler(c.req.raw)) // the RFC 8693 token endpoint
  .get("/.well-known/jwks.json", () => tokens.jwksResponse()); // the keys your services fetch
// readme:end
