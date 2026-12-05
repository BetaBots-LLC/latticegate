// Nitro runtime plugin: runs once when the server starts. It checks the
// configuration, so a wrong LATTICEGATE_PROFILE, a malformed key, a key the
// profile forbids or a JWK Set URL the verifier would refuse (plain http to a
// host that is not this machine) stops the production server with a message
// that says what to change, instead of failing every request later. Under
// `vite dev` it only prints the message (exiting would make the dev server
// restart in a loop); requests then fail with the same message until you fix
// the variable and restart.

import { createRemoteJwkSet } from "latticegate/jwks";
import { definePlugin } from "nitro";
import { configFromEnv } from "../server/config.server";
import { createIssuer } from "../server/issuer.server";

export default definePlugin(async () => {
  try {
    const config = configFromEnv();
    createRemoteJwkSet(config.jwksUrl); // fetches nothing; refuses a URL it would never fetch
    if (config.issuerPrivateJwk !== undefined) {
      await createIssuer({ profile: config.profile, issuer: config.issuer, privateJwk: config.issuerPrivateJwk });
    }
  } catch (error) {
    console.error(`\nlatticegate example: cannot start.\n${error instanceof Error ? error.message : String(error)}\n`);
    if (!import.meta.dev) process.exit(1);
  }
});
