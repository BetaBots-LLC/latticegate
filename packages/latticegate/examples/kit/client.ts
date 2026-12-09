// README, "latticegate/client". Run by test/readme.test.ts.
// readme:start
import { createAuthFetch } from "latticegate/client";

// Where your app keeps its access token, and how it gets a new one, are yours.
export const ordersApi = (session: { token: string | null; renew(): Promise<string | null> }) =>
  createAuthFetch({
    origins: ["https://api.example.com"], // the token goes to this origin, and to no other
    getToken: () => session.token, // null: the request goes without a token
    refresh: () => session.renew(), // after 401 invalid_token: once, however many requests wait
  });
// readme:end
