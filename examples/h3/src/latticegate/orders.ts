// From packages/latticegate/examples/kit/h3.ts in
// https://github.com/BetaBots-LLC/latticegate, where a test runs it. Written by create-latticegate
// with this app's issuer URL and audience; yours to change (the starter never overwrites it).
import { H3 } from "h3";
import { requireAuth } from "latticegate/h3";

const auth = requireAuth({
  issuer: "http://localhost:3000",
  audience: "h3",
  jwksUri: "http://localhost:3000/.well-known/jwks.json",
  scopes: ["orders:read"],
});

// Nitro and Nuxt: export default defineEventHandler(auth.protect((event, token) => ...)) in a server route
export const app = new H3().use(auth).get("/api/orders", (event) => ({ user: auth.from(event).claims.sub }));
