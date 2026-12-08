// Prints an access token from this app's issuer (./issuer.ts), signed with the development key in
// .latticegate/issuer.env, to try the protected route: `npm run -s token` prints one for user-123,
// `npm run -s token -- alice` one for alice. Written by create-latticegate.
import { tokenFor } from "./issuer.js";

console.log(await tokenFor(process.argv[2] ?? "user-123"));
