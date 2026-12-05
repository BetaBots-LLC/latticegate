import { createFileRoute } from "@tanstack/react-router";
import { getApp } from "~/server/app.server";

export const Route = createFileRoute("/auth/sign-out")({
  server: { handlers: { POST: async ({ request }) => (await getApp()).handlers.signOut(request) } },
});
