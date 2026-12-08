// From packages/latticegate/examples/kit/issuer.ts in
// https://github.com/BetaBots-LLC/latticegate, where a test runs it. Written by create-latticegate
// with this app's issuer URL and audience; yours to change (the starter never overwrites it).
import { createIssuer } from "latticegate/issuer";

export const issuer = await createIssuer({
  issuer: "http://localhost:5173",
  key: process.env.ISSUER_PRIVATE_JWK, // in development from .latticegate/issuer.env; in production from your secret manager
  audience: "react-router",
});

// After your login succeeds: a five-minute ML-DSA access token for the orders API.
export const tokenFor = (userId: string) => issuer.sign({ sub: userId, scope: "orders:read" });

// GET /.well-known/jwks.json: the public keys your APIs fetch.
export const jwksRoute = () => issuer.jwksResponse();
