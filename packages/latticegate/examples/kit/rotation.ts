// README, "Key rotation". Run by test/readme.test.ts, which checks that no
// token is refused at any step.
// readme:start
import { jwk, type PrivateJwk } from "latticegate";
import { createIssuer } from "latticegate/issuer";

const issuer = "https://id.example.com";
const audience = "orders-api";

// 1. Publish the next key next to the current one. Nothing signs with it yet.
export const publishNext = async (current: PrivateJwk, next: PrivateJwk) =>
  createIssuer({ issuer, audience, key: current, nextKeys: [await jwk.toPublic(next)] });

// 2. Once every verifier has the new set (10 minutes with the default caches):
//    sign with the next key; keep the old public key so its tokens still verify.
export const switchKeys = async (current: PrivateJwk, next: PrivateJwk) =>
  createIssuer({ issuer, audience, key: next, previousKeys: [await jwk.toPublic(current)] });

// 3. Once the old key's last token has expired (6 minutes with the defaults):
//    stop publishing it, and delete the old private key.
export const retireOld = async (next: PrivateJwk) => createIssuer({ issuer, audience, key: next });
// readme:end
