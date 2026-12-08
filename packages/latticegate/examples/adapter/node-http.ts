// An adapter for plain Node.js `http` servers, the one the recipe "Write an adapter"
// (docs/recipes/write-an-adapter.md) builds; scripts/check-recipes.mjs runs it with its test.
// readme:start
import type { IncomingMessage, ServerResponse } from "node:http";
import { type AuthenticatorOptions, type AuthResult, createAuthenticator } from "latticegate/auth";

/** A request the adapter let through: `req.auth` is its verified token. */
export type AuthenticatedRequest = IncomingMessage & { auth: AuthResult };
export type Handler = (req: AuthenticatedRequest, res: ServerResponse) => void | Promise<void>;

/** `protect(handler)` runs `handler` only for a request with a valid bearer token. */
export function requireAuth(options: AuthenticatorOptions) {
  // Once, not per request: bad options fail here, at start-up, and every request shares the cached JWK Set.
  const auth = createAuthenticator(options);
  return (handler: Handler) => async (req: IncomingMessage & { auth?: AuthResult }, res: ServerResponse) => {
    // Whatever earlier code put in req.auth is gone before anything can read it.
    delete req.auth;
    try {
      // The request itself, not one header value: two Authorization fields are noticed and refused.
      req.auth = await auth.authenticate(req);
    } catch (error) {
      // 400, 401, 403, 503 or 500, with WWW-Authenticate or Retry-After and no-store; never why.
      const { status, headers, body } = auth.failure(error);
      res.writeHead(status, { ...headers, "content-type": "application/json" });
      res.end(JSON.stringify(body));
      return;
    }
    await handler(req as AuthenticatedRequest, res);
  };
}
// readme:end
