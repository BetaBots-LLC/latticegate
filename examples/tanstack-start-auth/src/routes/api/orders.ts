import { createFileRoute } from "@tanstack/react-router";
import { createMiddleware } from "@tanstack/react-start";
import { getApp } from "~/server/app.server";

// The orders service: accepts only `Authorization: Bearer <ML-DSA token>`,
// verified against the issuer's JWK Set. It never looks at cookies.
// The middleware is latticegate/tanstack-start's requireAuth (created in
// src/server/service.server.ts, where the app's configuration is); refused
// requests never reach the handler, which gets the verified token as
// `context.auth`.
const ordersAuth = createMiddleware().server(async (input) => (await getApp()).service.middleware(input));

export const Route = createFileRoute("/api/orders")({
  server: {
    middleware: [ordersAuth],
    handlers: { GET: async ({ context }) => (await getApp()).service.respond(context.auth) },
  },
});
