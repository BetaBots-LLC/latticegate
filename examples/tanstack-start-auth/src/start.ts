// The Start instance. Its one global request middleware is TanStack Start's
// CSRF protection for server functions: a server function call is refused
// (403) unless the browser proves it came from this origin (Sec-Fetch-Site:
// same-origin, or else Origin or Referer). SameSite=Lax on the session cookie
// does not stop a POST from a sibling subdomain (same site); this does.
// The POST routes /auth/sign-in and /auth/sign-out check Origin themselves
// (src/server/app.server.ts), so that curl and other non-browser clients,
// which send no Origin, keep working.

import { createCsrfMiddleware, createStart } from "@tanstack/react-start";

export const startInstance = createStart(() => ({
  requestMiddleware: [createCsrfMiddleware({ filter: (ctx) => ctx.handlerType === "serverFn" })],
}));
