// README, "latticegate/issuer": one issuer per audience. Run by test/readme.test.ts.
// readme:start
import { createIssuer } from "latticegate/issuer";

// One issuer serves one audience: sign() refuses another aud. For a second API, a second
// issuer with the same key and the same iss; both publish the same JWK Set.
const options = { issuer: "https://id.example.com", key: process.env.ISSUER_PRIVATE_JWK };
export const orders = await createIssuer({ ...options, audience: "orders-api" });
export const billing = await createIssuer({ ...options, audience: "billing-api" });

export const tokensFor = async (userId: string) => ({
  orders: await orders.sign({ sub: userId, scope: "orders:read" }),
  billing: await billing.sign({ sub: userId, scope: "invoices:read" }),
});
// readme:end
