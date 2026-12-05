// README, "Protect an API in five minutes", step 3 (TanStack Start), testing a protected route. Run by test/readme.test.ts.
// readme:start
import { runRequestMiddleware } from "latticegate/tanstack-start";
import { auth } from "./tanstack-start.js";

// In a test: the middleware against a Request, without a running Start server.
export const ordersAnswer = (request: Request) =>
  runRequestMiddleware(auth, request, ({ context }) => Response.json({ user: context.auth?.claims.sub }));
// readme:end
