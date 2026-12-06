// README, "Typed claims". Run by test/readme.test.ts.
// readme:start
import { Hono } from "hono";
import { requireAuth } from "latticegate/hono";
import { z } from "zod";

// The claims this API relies on, beyond those every verified token has (iss, sub, aud, exp, ...).
const Claims = z.object({
  orgId: z.string(),
  roles: z.array(z.enum(["admin", "member"])),
});

export const app = new Hono()
  .use(
    "/api/*",
    requireAuth({
      issuer: "https://id.example.com",
      audience: "orders-api",
      jwksUri: "https://id.example.com/.well-known/jwks.json",
      claims: Claims, // a token without a valid orgId and roles is answered 401
    }),
  )
  .get("/api/orders", (c) => {
    const { orgId, roles, sub } = c.get("auth").claims; // string, ("admin" | "member")[], string | undefined
    return c.json({ orgId, admin: roles.includes("admin"), user: sub });
  });
// readme:end
