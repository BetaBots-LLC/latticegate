// The issuer's public keys, which the protected route fetches. Written by create-latticegate.
import { createFileRoute } from "@tanstack/react-router";
import { jwksRoute } from "../../latticegate/issuer.js";

export const Route = createFileRoute("/.well-known/jwks.json")({
  server: { handlers: { GET: () => jwksRoute() } },
});
