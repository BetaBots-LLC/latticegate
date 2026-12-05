import { createFileRoute } from "@tanstack/react-router";
import { getApp } from "~/server/app.server";

// Step 5 only: a 60-second token for an audience no service accepts, so the
// browser can try verifying one. Real apps do not need this route.
export const Route = createFileRoute("/api/me/demo-token")({
  server: { handlers: { GET: async ({ request }) => (await getApp()).handlers.demoToken(request) } },
});
