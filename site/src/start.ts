import { createMiddleware, createStart } from "@tanstack/react-start";
import { withContentSecurityPolicy } from "~/lib/csp";

// Every HTML response (prerendered or rendered by Nitro) gets its
// Content-Security-Policy <meta> element with the hashes of its own inline
// scripts. See src/lib/csp.ts.
const contentSecurityPolicy = createMiddleware().server(async ({ next }) => {
  const result = await next();
  if (import.meta.env.DEV || !(result.response.headers.get("content-type") ?? "").includes("text/html")) return result;
  const html = await result.response.text();
  const response = new Response(await withContentSecurityPolicy(html), {
    status: result.response.status,
    statusText: result.response.statusText,
    headers: result.response.headers,
  });
  return { ...result, response };
});

export const startInstance = createStart(() => ({ requestMiddleware: [contentSecurityPolicy] }));
