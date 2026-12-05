// README, "Protect an API in five minutes", step 3 (Express). Run by test/readme.test.ts.
// readme:start
import express from "express";
import { requireAuth } from "latticegate/express";

export const app = express();

app.use(
  "/api",
  requireAuth({
    issuer: "https://id.example.com",
    audience: "orders-api",
    jwksUri: "https://id.example.com/.well-known/jwks.json",
    scopes: ["orders:read"],
  }),
);

app.get("/api/orders", (req, res) => {
  res.json({ user: req.auth?.claims.sub });
});
// readme:end
