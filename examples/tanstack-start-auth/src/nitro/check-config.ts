// Nitro runtime plugin: runs once when the server starts. It checks the
// configuration, so a wrong LATTICEGATE_PROFILE, a malformed key or a key the
// profile forbids stops the production server with a message that says what
// to change, instead of failing every request later. Under `vite dev` it only
// prints the message (exiting would make the dev server restart in a loop);
// requests then fail with the same message until you fix the variable and
// restart.

import { definePlugin } from "nitro";
import { configFromEnv } from "../server/config.server";
import { createIssuer } from "../server/issuer.server";

export default definePlugin(async () => {
  try {
    const config = configFromEnv();
    if (config.issuerPrivateJwk !== undefined) {
      await createIssuer({ profile: config.profile, issuer: config.issuer, privateJwk: config.issuerPrivateJwk });
    }
  } catch (error) {
    console.error(`\nlatticegate example: cannot start.\n${error instanceof Error ? error.message : String(error)}\n`);
    if (!import.meta.dev) process.exit(1);
  }
});
