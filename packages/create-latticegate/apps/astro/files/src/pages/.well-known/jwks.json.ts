// The issuer's public keys, which the protected route fetches. Written by create-latticegate.
import { jwksRoute } from "../../latticegate/issuer.js";

export const prerender = false;

export const GET = () => jwksRoute();
