import { createFileRoute } from "@tanstack/react-router";
import { getApp } from "~/server/app.server";

// The issuer's public keys as a JWK Set (RFC 7517, Section 5) of RFC 9964
// `AKP` keys. Verifiers fetch this; it never contains a private key.
export const Route = createFileRoute("/.well-known/jwks.json")({
  server: { handlers: { GET: async () => (await getApp()).handlers.jwks() } },
});
