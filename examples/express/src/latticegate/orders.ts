// From packages/latticegate/examples/kit/express.ts in
// https://github.com/BetaBots-LLC/latticegate, where a test runs it. Written by create-latticegate
// with this app's issuer URL and audience; yours to change (the starter never overwrites it).
import express from "express";
import { requireAuth } from "latticegate/express";

export const app = express();

app.use(
  "/api",
  requireAuth({
    issuer: "http://localhost:3000",
    audience: "express",
    jwksUri: "http://localhost:3000/.well-known/jwks.json",
    scopes: ["orders:read"],
  }),
);

app.get("/api/orders", (req, res) => {
  res.json({ user: req.auth?.claims.sub });
});
