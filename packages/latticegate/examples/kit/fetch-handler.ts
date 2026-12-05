// README, "Protect an API in five minutes", step 3 (any fetch handler). Run by test/readme.test.ts.
// readme:start
import { createAuthenticator } from "latticegate/auth";

const auth = createAuthenticator({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  scopes: ["orders:read"],
  onError: (error) => console.warn(error.code), // why a request was refused: for your log only
});

// Cloudflare Workers, Bun.serve, Deno.serve: anything that takes a Request.
export default {
  async fetch(request: Request): Promise<Response> {
    try {
      const { claims } = await auth.authenticate(request);
      return Response.json({ user: claims.sub });
    } catch (error) {
      const { status, headers, body } = auth.failure(error);
      return Response.json(body, { status, headers });
    }
  },
};
// readme:end
