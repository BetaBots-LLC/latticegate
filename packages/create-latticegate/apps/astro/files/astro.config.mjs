// Written by create-latticegate: the port the issuer URL names. The API routes are rendered on
// demand (export const prerender = false); to deploy them, add an adapter (astro add node).
import { defineConfig } from "astro/config";

export default defineConfig({ server: { port: Number(process.env.PORT ?? 4321) } });
