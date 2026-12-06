// README, "Typed claims" (Express). Run by test/readme.test.ts.
// readme:start
import express from "express";
import { requireAuth } from "latticegate/express";
import { z } from "zod";

const auth = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  claims: z.object({ orgId: z.string() }),
});

export const app = express();

app.get("/api/orders", auth, (req, res) => {
  // Typed by the schema; throws (a 500) if this route were not behind auth.
  res.json({ orgId: auth.from(req).claims.orgId });
});
// readme:end
