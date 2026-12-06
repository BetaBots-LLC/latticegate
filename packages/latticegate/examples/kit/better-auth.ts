// README, "latticegate/better-auth". Run by test/readme.test.ts.
// readme:start
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { postQuantumTokens } from "latticegate/better-auth";

export const auth = betterAuth({
  baseURL: "https://app.example.com",
  database: memoryAdapter({ user: [], session: [], account: [], verification: [] }), // yours in production
  emailAndPassword: { enabled: true },
  plugins: [
    postQuantumTokens({
      issuer: "https://app.example.com",
      key: process.env.ISSUER_PRIVATE_JWK, // an ML-DSA private JWK, from your secret manager
      audience: "orders-api",
    }),
  ],
});

// On your server, for the signed-in user of a request: a five-minute ML-DSA token for the orders API.
// There is no HTTP route for it, so the browser never receives it.
export const ordersToken = async (request: Request) =>
  (await auth.api.postQuantumToken({ headers: request.headers })).token;

// The orders API verifies it with requireAuth({ issuer: "https://app.example.com", audience: "orders-api",
//   jwksUri: "https://app.example.com/api/auth/latticegate/jwks" }).
// readme:end
