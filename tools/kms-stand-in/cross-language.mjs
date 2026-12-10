#!/usr/bin/env node
// The TypeScript side of the cross-language test of the AWS KMS signers
// (signers/aws-kms/tests/cross_language.rs, decision record 0019):
//
//   node tools/kms-stand-in/cross-language.mjs issue <endpoint>
//       issues one token per ML-DSA parameter set with createAwsKmsSigner
//       (packages/aws-kms) and createIssuer against the KMS stand-in at
//       <endpoint>, and prints {"issuer", "audience", "jwks", "tokens"}
//   node tools/kms-stand-in/cross-language.mjs verify
//       reads that JSON from standard input and verifies every token with
//       the ordinary jwt.verify; prints {"verified": n} or exits 1
//
// Needs the built packages (pnpm --filter latticegate build, then
// pnpm --filter latticegate-aws-kms build).

import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = dirname(dirname(dirname(fileURLToPath(import.meta.url))));
const fromPackage = createRequire(join(root, "packages", "aws-kms", "package.json"));
const load = (path) => import(pathToFileURL(path).href);
const { jwt } = await load(fromPackage.resolve("latticegate"));
const { createIssuer } = await load(fromPackage.resolve("latticegate/issuer"));
const ISSUER = "https://id.example.com";
const AUDIENCE = "orders-api";
const ALGORITHMS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

const [command, endpoint] = process.argv.slice(2);
if (command === "issue" && endpoint !== undefined) {
  const { KMSClient } = await load(fromPackage.resolve("@aws-sdk/client-kms"));
  const { createAwsKmsSigner } = await load(join(root, "packages", "aws-kms", "dist", "index.js"));
  const client = new KMSClient({
    region: "us-east-1",
    endpoint,
    credentials: { accessKeyId: "AKIDSTANDIN", secretAccessKey: "stand-in-secret-not-a-credential" },
  });
  const keys = [];
  const tokens = [];
  for (const algorithm of ALGORITHMS) {
    const signer = await createAwsKmsSigner({ client, kmsKeyId: `alias/latticegate-${algorithm.slice(-2)}` });
    const issuer = await createIssuer({ issuer: ISSUER, audience: AUDIENCE, signer });
    keys.push(...(await issuer.jwks()).keys);
    tokens.push(await issuer.sign({ sub: `typescript-${algorithm}`, scope: "orders:read" }));
  }
  process.stdout.write(JSON.stringify({ issuer: ISSUER, audience: AUDIENCE, jwks: { keys }, tokens }));
} else if (command === "verify") {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const { issuer, audience, jwks, tokens } = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  let verified = 0;
  for (const token of tokens) {
    await jwt.verify(token, jwks, { algorithms: ALGORITHMS, issuer, audience, typ: "at+jwt" });
    verified++;
  }
  process.stdout.write(JSON.stringify({ verified }));
} else {
  console.error("usage: cross-language.mjs issue <endpoint> | verify");
  process.exit(2);
}
