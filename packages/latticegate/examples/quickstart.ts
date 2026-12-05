// The five-minute tour from the README, as a program that runs:
//   pnpm build && node examples/quickstart.ts
// (Node.js 23.6+ runs TypeScript files directly.)

import { info, jwk, jwt, mldsa, mlkem, policy } from "latticegate";

// 1. Once: make a signing key. Store the private JWK in your secret manager;
//    publish the public JWK (or a JWK Set) where your APIs can fetch it.
const privateKey = await jwk.generate(); // ML-DSA-65
const publicKey = await jwk.toPublic(privateKey);

// 2. Auth server: issue a short-lived token (five minutes by default).
const token = await jwt.sign({ iss: "https://id.example.com", sub: "user-123", aud: "orders-api" }, privateKey);

// 3. API: verify it. The allow-list, the issuer and the audience are required.
const { claims, postQuantum } = await jwt.verify(token, publicKey, {
  algorithms: ["ML-DSA-65"],
  issuer: "https://id.example.com",
  audience: "orders-api",
});
console.log(`token for ${claims.sub}: ${token.length} bytes, post-quantum: ${postQuantum}`);

// 4. Will it fit? ML-DSA-65 JWTs are about 4.6 KB: too large for a cookie.
const budget = await policy.tokenBudget("pq-web", { claims, transport: "cookie" });
console.log(`fits in a cookie: ${budget.fits}; ${budget.findings[0]?.explanation ?? ""}`);

// 5. Lower level: sign bytes with a context, and agree on a shared secret.
const keys = await mldsa.generateKeyPair("ML-DSA-65");
const signature = await mldsa.sign("ML-DSA-65", keys.privateKey, "approve payment 42", { context: "my-app/v1" });
// verify resolves to true, or rejects with ERR_SIGNATURE_INVALID: it never
// resolves to false, so an unchecked result cannot let a forgery through.
const valid = await mldsa.verify("ML-DSA-65", keys.publicKey, "approve payment 42", signature, {
  context: "my-app/v1",
});

const receiver = await mlkem.generateKeyPair("ML-KEM-768");
const { ciphertext, sharedSecret } = await mlkem.encapsulate("ML-KEM-768", receiver.publicKey);
const received = await mlkem.decapsulate("ML-KEM-768", receiver.privateKey, ciphertext);
console.log(`signature valid: ${valid}; shared secrets match: ${received.every((b, i) => b === sharedSecret[i])}`);

// 6. What is running, said plainly.
const { backend, maturity } = await info();
console.log(`${backend} backend, ${maturity}`);

// 7. Policy: is ES256 still acceptable for verifying under NIST's schedule in 2031?
const decision = await policy.check("nist-default", "ES256", "verify", { date: "2031-06-01" });
console.log(decision.message);
