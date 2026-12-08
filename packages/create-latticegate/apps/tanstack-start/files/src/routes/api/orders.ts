// The protected route, written by create-latticegate: the auth middleware of
// ../../latticegate/orders.ts in front of a server route. Refused requests never reach the handler,
// which gets the verified token as context.auth.
import { createFileRoute } from "@tanstack/react-router";
import { auth } from "../../latticegate/orders.js";

export const Route = createFileRoute("/api/orders")({
  server: {
    middleware: [auth],
    handlers: { GET: ({ context }) => Response.json({ user: context.auth.claims.sub }) },
  },
});
