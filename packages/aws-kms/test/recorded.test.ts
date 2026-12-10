// The tokens AWS KMS signed (vectors/aws-kms/*.json, recorded by
// scripts/record-aws-kms-vector.mjs) verify with the ordinary jwt.verify, the
// public key read from the recorded SubjectPublicKeyInfo by Node.js's own
// WebCrypto. While nothing is recorded, the test is skipped, not passed: the
// signers have not yet been exercised against the real service.

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { jwk, jwt } from "latticegate";
import { describe, expect, it } from "vitest";

const dir = join(dirname(dirname(dirname(dirname(fileURLToPath(import.meta.url))))), "vectors", "aws-kms");
const files = existsSync(dir) ? readdirSync(dir).filter((name) => name.endsWith(".json")) : [];

describe("signatures recorded from AWS KMS", () => {
  it.skipIf(files.length === 0)(
    `verify with the ordinary verifier (${files.length === 0 ? "not run: nothing recorded in vectors/aws-kms" : files.join(", ")})`,
    async () => {
      for (const file of files) {
        const vector = JSON.parse(readFileSync(join(dir, file), "utf8"));
        const algorithm = vector.algorithm as "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";
        const imported = await crypto.subtle.importKey(
          "spki",
          Buffer.from(vector.spki, "base64"),
          { name: algorithm },
          true,
          ["verify"],
        );
        // "raw-public" (WICG Modern Algorithms in WebCrypto) is not in TypeScript's DOM types yet.
        const raw = new Uint8Array(await crypto.subtle.exportKey("raw-public" as "raw", imported));
        const publicKey = await jwk.fromPublicKey(algorithm, raw);
        expect(vector.token.slice(0, vector.token.lastIndexOf("."))).toBe(vector.message);
        const { header } = await jwt.verify(vector.token, publicKey, {
          algorithms: [algorithm],
          issuer: vector.issuer,
          audience: vector.audience,
          typ: "at+jwt",
          currentDate: new Date(vector.issuedAt * 1000),
        });
        expect(header.alg).toBe(algorithm);
      }
    },
  );
});
