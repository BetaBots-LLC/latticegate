#!/usr/bin/env node
// Records one signature of a real AWS KMS key as a test vector (decision
// record 0019): with LATTICEGATE_AWS_KMS_TEST_KEY naming an ML-DSA key (an
// alias or a key ARN), and credentials and Region from the AWS SDK's default
// chain, it issues one access token through createAwsKmsSigner and
// createIssuer, checks it with jwt.verify, and writes
// vectors/aws-kms/<ml-dsa-NN>.json: the key's SubjectPublicKeyInfo, the
// signing input, the signature, the token, the issuer, audience and time,
// the SDK versions and the date. Public data only: never the key ARN, the
// account, a credential or a request ID. The file's presence turns on the
// offline tests that verify it in both languages
// (packages/aws-kms/test/recorded.test.ts, signers/aws-kms/recorded/).
//
//   pnpm --filter latticegate build && pnpm --filter latticegate-aws-kms build
//   LATTICEGATE_AWS_KMS_TEST_KEY=alias/latticegate-test AWS_REGION=eu-west-1 node scripts/record-aws-kms-vector.mjs
//
// Costs two GetPublicKey requests and one Sign request. Never run in CI.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const fromPackage = createRequire(join(root, "packages", "aws-kms", "package.json"));
const load = (path) => import(pathToFileURL(path).href);
const key = process.env.LATTICEGATE_AWS_KMS_TEST_KEY;
if (!key) {
  console.error("set LATTICEGATE_AWS_KMS_TEST_KEY to an ML-DSA key in AWS KMS (an alias or a key ARN)");
  process.exit(2);
}
const { GetPublicKeyCommand, KMSClient } = await load(fromPackage.resolve("@aws-sdk/client-kms"));
const { jwt } = await load(fromPackage.resolve("latticegate"));
const { createIssuer } = await load(fromPackage.resolve("latticegate/issuer"));
const { createAwsKmsSigner } = await load(join(root, "packages", "aws-kms", "dist", "index.js"));

const ISSUER = "https://kms-vector.latticegate.dev";
const AUDIENCE = "latticegate-aws-kms-vector";
const client = new KMSClient({});
const signer = await createAwsKmsSigner({ client, kmsKeyId: key });
const { PublicKey, KeySpec } = await client.send(new GetPublicKeyCommand({ KeyId: signer.keyArn }));
const issuer = await createIssuer({ issuer: ISSUER, audience: AUDIENCE, signer });
const issuedAt = Math.floor(Date.now() / 1000);
const token = await issuer.sign({ sub: "kms-vector" }, { currentDate: new Date(issuedAt * 1000) });
await jwt.verify(token, await issuer.jwks(), {
  algorithms: [signer.algorithm],
  issuer: ISSUER,
  audience: AUDIENCE,
  typ: "at+jwt",
  currentDate: new Date(issuedAt * 1000),
});
const version = (name) => JSON.parse(readFileSync(fromPackage.resolve(`${name}/package.json`), "utf8")).version;
const vector = {
  description:
    "One access token signed by AWS KMS (Sign, MessageType RAW, ML_DSA_SHAKE_256) through latticegate-aws-kms, " +
    "recorded by scripts/record-aws-kms-vector.mjs. Public data only.",
  recorded: new Date().toISOString(),
  keySpec: KeySpec,
  algorithm: signer.algorithm,
  spki: Buffer.from(PublicKey).toString("base64"),
  issuer: ISSUER,
  audience: AUDIENCE,
  issuedAt,
  message: token.slice(0, token.lastIndexOf(".")),
  signature: token.slice(token.lastIndexOf(".") + 1),
  token,
  versions: {
    "@aws-sdk/client-kms": version("@aws-sdk/client-kms"),
    "latticegate-aws-kms": JSON.parse(readFileSync(join(root, "packages", "aws-kms", "package.json"), "utf8")).version,
    node: process.version,
  },
};
mkdirSync(join(root, "vectors", "aws-kms"), { recursive: true });
const file = join(root, "vectors", "aws-kms", `${signer.algorithm.toLowerCase()}.json`);
writeFileSync(file, `${JSON.stringify(vector, null, 2)}\n`);
console.log(`wrote ${file.slice(root.length + 1)}: ${signer.algorithm}, ${token.length}-byte token, verified`);
