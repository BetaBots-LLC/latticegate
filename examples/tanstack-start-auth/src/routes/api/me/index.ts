import { createFileRoute } from "@tanstack/react-router";
import { getApp } from "~/server/app.server";

// Authenticated by the session cookie alone: the browser never sends a token.
export const Route = createFileRoute("/api/me/")({
  server: { handlers: { GET: async ({ request }) => (await getApp()).handlers.me(request) } },
});
