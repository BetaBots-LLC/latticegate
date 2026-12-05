// README, "Protect an API in five minutes", step 2. Run by test/readme.test.ts.
// readme:start
import { createIssuer } from "latticegate/issuer";

export const issuer = await createIssuer({
  issuer: "https://id.example.com",
  key: process.env.ISSUER_PRIVATE_JWK, // the JSON from step 1, from your secret manager
  audience: "orders-api",
});

// After your login succeeds: a five-minute ML-DSA access token for the orders API.
export const tokenFor = (userId: string) => issuer.sign({ sub: userId, scope: "orders:read" });

// GET /.well-known/jwks.json: the public keys your APIs fetch.
export const jwksRoute = () => issuer.jwksResponse();
// readme:end
