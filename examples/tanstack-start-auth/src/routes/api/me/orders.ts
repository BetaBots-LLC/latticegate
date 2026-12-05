import { createFileRoute } from "@tanstack/react-router";
import { getApp } from "~/server/app.server";

// Backend-for-frontend: authenticates the browser by its session, then calls
// the orders service with the session's ML-DSA token as a bearer token.
export const Route = createFileRoute("/api/me/orders")({
  server: { handlers: { GET: async ({ request }) => (await getApp()).handlers.meOrders(request) } },
});
