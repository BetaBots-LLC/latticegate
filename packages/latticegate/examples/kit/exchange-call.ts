// README, "Keep your identity provider", step 4. Run by test/readme.test.ts.
// readme:start
import { tokens } from "./exchange-clerk.js";

// Server code that received Clerk's session token (Authorization: Bearer from the browser,
// or the __session cookie) exchanges it, and calls the service with the ML-DSA token.
export async function listOrders(clerkSessionToken: string): Promise<Response> {
  const { accessToken } = await tokens.exchange(clerkSessionToken, { audience: "orders-api" });
  return fetch("https://orders.internal.example.com/api/orders", {
    headers: { authorization: `Bearer ${accessToken}` },
  });
}
// readme:end
