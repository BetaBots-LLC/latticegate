import { createFileRoute } from "@tanstack/react-router";
import { getApp } from "~/server/app.server";

// The orders service: accepts only `Authorization: Bearer <ML-DSA token>`,
// verified against the issuer's JWK Set. It never looks at cookies.
export const Route = createFileRoute("/api/orders")({
  server: { handlers: { GET: async ({ request }) => (await getApp()).handlers.orders(request) } },
});
