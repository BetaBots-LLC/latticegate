// README, "Protect an API in five minutes", step 3 (H3). Run by test/readme.test.ts.
// readme:start
import { H3 } from "h3";
import { requireAuth } from "latticegate/h3";

const auth = requireAuth({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
});

// Nitro and Nuxt: export default defineEventHandler(auth.protect((event, token) => ...)) in a server route
export const app = new H3().use(auth).get("/api/orders", (event) => ({ user: auth.from(event).claims.sub }));
// readme:end
