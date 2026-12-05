// README, "latticegate/jwks". Run by test/readme.test.ts.
// readme:start
import { jwt } from "latticegate";
import { createRemoteJwkSet } from "latticegate/jwks";

const keys = createRemoteJwkSet("https://id.example.com/.well-known/jwks.json");

export async function verifyAccessToken(token: string) {
  const { claims } = await jwt.verify(token, keys, {
    algorithms: ["ML-DSA-65"],
    issuer: "https://id.example.com",
    audience: "orders-api",
    typ: "at+jwt",
  });
  return claims;
}
// readme:end
