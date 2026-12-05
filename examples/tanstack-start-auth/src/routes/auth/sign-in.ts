import { createFileRoute } from "@tanstack/react-router";
import { getApp } from "~/server/app.server";

// Demo login: no credentials. Issues the ML-DSA token, keeps it in the
// server-side session, and answers with a Set-Cookie for the session reference.
export const Route = createFileRoute("/auth/sign-in")({
  server: { handlers: { POST: async ({ request }) => (await getApp()).handlers.signIn(request) } },
});
