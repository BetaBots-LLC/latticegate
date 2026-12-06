// Mistakes the type definitions catch at compile time. Every statement
// under an expect-error directive must be a type error; `pnpm typecheck`
// fails if one is not.

import { jwk, jwt, mldsa } from "latticegate";
import { z } from "zod";

const privateKey = await jwk.generate();
const publicKey = await jwk.toPublic(privateKey);
const token = await jwt.sign({ iss: "https://id.example.com", aud: "api" }, privateKey);
const keys = await mldsa.generateKeyPair();
const signature = await mldsa.sign(keys.algorithm, keys.privateKey, "m");

// A forgotten await: a Promise is always truthy. TypeScript reports this
// only with strictNullChecks (part of "strict", on here); JavaScript and
// non-strict TypeScript need a linter rule such as typescript-eslint's
// no-misused-promises.
// @ts-expect-error TS2801: this condition is always true
if (mldsa.verify(keys.algorithm, keys.publicKey, "m", signature)) {
  console.log("never trust this branch");
}

// The allow-list is required.
// @ts-expect-error algorithms is missing
await jwt.verify(token, publicKey, { issuer: "https://id.example.com", audience: "api" });

// The audience is required, or anyAudience: true, never both.
// @ts-expect-error audience (or anyAudience) is missing
await jwt.verify(token, publicKey, { algorithms: ["ML-DSA-65"], issuer: "https://id.example.com" });
// @ts-expect-error audience and anyAudience exclude each other
await jwt.verify(token, publicKey, {
  algorithms: ["ML-DSA-65"],
  issuer: "https://id.example.com",
  audience: "api",
  anyAudience: true,
});

// Options this package does not implement are type errors in an object
// literal; elsewhere jwt.verify rejects them at run time (ERR_CONFIGURATION).
// @ts-expect-error subject is not an option: compare claims.sub yourself
await jwt.verify(token, publicKey, { algorithms: ["ML-DSA-65"], issuer: "i", audience: "api", subject: "u" });
// @ts-expect-error a misspelt clockTolerance
await jwt.verify(token, publicKey, { algorithms: ["ML-DSA-65"], issuer: "i", audience: "api", clockTolerence: 0 });

// Algorithm names are checked.
// @ts-expect-error not an ML-DSA parameter set
await mldsa.generateKeyPair("ML-DSA-66");
// @ts-expect-error HMAC is not accepted
await jwt.verify(token, publicKey, { algorithms: ["HS256"], issuer: "i", audience: "api" });

// A public JWK cannot sign.
// @ts-expect-error a public JWK has no priv
await jwt.sign({ iss: "i" }, publicKey);

// Durations are seconds.
// @ts-expect-error "1h" is not a number of seconds
await jwt.sign({ iss: "i" }, privateKey, { expiresIn: "1h" });

// With a claims schema, the claims have its type: a claim it does not declare is an error.
const typed = await jwt.verify(token, publicKey, {
  algorithms: ["ML-DSA-65"],
  issuer: "https://id.example.com",
  audience: "api",
  claims: z.object({ orgId: z.string() }),
});
const orgId: string = typed.claims.orgId;
// @ts-expect-error orgID is not orgId
console.log(orgId, typed.claims.orgID);
