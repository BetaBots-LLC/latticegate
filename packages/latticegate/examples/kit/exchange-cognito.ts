// latticegate.dev, the quick starts, "Where the tokens come from" (Amazon Cognito).
// Run by test/start-exchange-presets.test.ts.
// readme:start
import { Hono } from "hono";
import { cognito, createTokenExchange } from "latticegate/exchange";

export const tokens = createTokenExchange({
  upstream: cognito({
    region: "us-east-1",
    userPoolId: "us-east-1_EXAMPLE", // Amazon Cognito console, User pools
    clientId: "1example23456789", // your app client: access tokens carry it as client_id
  }),
  issuer: "https://edge.example.com", // the iss of the post-quantum tokens it mints
  key: process.env.EXCHANGE_PRIVATE_JWK, // an ML-DSA private JWK, from your secret manager
  audiences: ["orders-api"], // the services it mints tokens for
});

export const edge = new Hono()
  .post("/oauth/token", (c) => tokens.handler(c.req.raw)) // the RFC 8693 token endpoint
  .get("/.well-known/jwks.json", () => tokens.jwksResponse()); // the keys your services fetch
// readme:end
