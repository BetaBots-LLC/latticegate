#!/usr/bin/env node
// Embeds the known answers of the self-test that a JavaScript runtime's own
// ML-DSA and ML-KEM must pass before the package uses them (decision record
// 0014) into dist/selftest-vectors.js, from the vendored vector files pinned
// in vectors/PINS.txt. A handful per parameter set, each named by its file
// and test case:
//
//   ML-DSA  NIST ACVP ML-DSA-keyGen-FIPS204: the first case of each set
//           (seed -> public key);
//           NIST ACVP ML-DSA-sigGen-FIPS204, external interface, pure, with
//           a context: the case with the shortest message (a signature that
//           verifies; the self-test changes it and its context to get two
//           that must not).
//   ML-KEM  NIST ACVP ML-KEM-keyGen-FIPS203: the first case of each set
//           (d || z -> encapsulation key);
//           NIST ACVP ML-KEM-encapDecap-FIPS203, encapsulationKeyCheck: the
//           first key that fails the check of FIPS 203, Section 7.2;
//           Wycheproof mlkem_<n>_test.json: the first FIPS 203 case and the
//           implicit-rejection case on the same seed. ACVP's decapsulation
//           cases carry only the expanded key, which WebCrypto cannot import
//           (it takes the 64-byte seed), so these come from Wycheproof.
//
// Usage: node scripts/build-selftest-vectors.mjs [outDir]   (default dist/)

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const packageDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = resolve(packageDir, "../..");
const outDir = resolve(process.argv[2] ?? join(packageDir, "dist"));

const pins = readFileSync(join(repoRoot, "vectors/PINS.txt"), "utf8");
const pin = (repo) => {
  const line = pins.split("\n").find((l) => l.startsWith(`${repo} `));
  if (!line) throw new Error(`vectors/PINS.txt names no commit of ${repo}`);
  return line.split(" ")[1].slice(0, 12);
};
const acvp = (name) =>
  JSON.parse(readFileSync(join(repoRoot, "vectors/acvp", name, "internalProjection.json"), "utf8"));
const b64 = (hex) => Buffer.from(hex, "hex").toString("base64");
const ACVP = `NIST ACVP-Server ${pin("usnistgov/ACVP-Server")}`;
const WYCHEPROOF = `C2SP Wycheproof ${pin("C2SP/wycheproof")}`;

const dsaKeyGen = acvp("ML-DSA-keyGen-FIPS204");
const dsaSigGen = acvp("ML-DSA-sigGen-FIPS204");
const kemKeyGen = acvp("ML-KEM-keyGen-FIPS203");
const kemEncapDecap = acvp("ML-KEM-encapDecap-FIPS203");

const vectors = {};
for (const set of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]) {
  const keyGen = dsaKeyGen.testGroups.find((g) => g.parameterSet === set).tests[0];
  const candidates = dsaSigGen.testGroups
    .filter((g) => g.parameterSet === set && g.signatureInterface === "external" && g.preHash === "pure")
    .flatMap((g) => g.tests)
    .filter((t) => t.context.length > 0)
    .sort((a, b) => a.message.length - b.message.length || a.tcId - b.tcId);
  const signature = candidates[0];
  vectors[set] = {
    keyGen: {
      source: `${ACVP} ML-DSA-keyGen-FIPS204 tcId ${keyGen.tcId}`,
      seed: b64(keyGen.seed),
      publicKey: b64(keyGen.pk),
    },
    signature: {
      source: `${ACVP} ML-DSA-sigGen-FIPS204 tcId ${signature.tcId}`,
      publicKey: b64(signature.pk),
      message: b64(signature.message),
      context: b64(signature.context),
      signature: b64(signature.signature),
    },
  };
}
for (const set of ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]) {
  const keyGen = kemKeyGen.testGroups.find((g) => g.parameterSet === set).tests[0];
  const invalid = kemEncapDecap.testGroups
    .find((g) => g.parameterSet === set && g.function === "encapsulationKeyCheck")
    .tests.find((t) => t.testPassed === false);
  const bits = set.slice("ML-KEM-".length);
  const wycheproof = JSON.parse(readFileSync(join(repoRoot, `vectors/wycheproof/mlkem_${bits}_test.json`), "utf8"));
  const cases = wycheproof.testGroups.flatMap((g) => g.tests.map((t) => ({ ...t, group: g.source?.name })));
  const valid = cases.find((t) => t.group === "FIPS 203" && t.result === "valid");
  const rejection = cases.find(
    (t) => t.seed === valid.seed && t.c !== valid.c && t.flags.includes("MalleableCiphertext") && t.result === "valid",
  );
  if (!valid || !rejection) throw new Error(`no decapsulation cases for ${set} in Wycheproof`);
  vectors[set] = {
    keyGen: {
      source: `${ACVP} ML-KEM-keyGen-FIPS203 tcId ${keyGen.tcId}`,
      seed: b64(keyGen.d + keyGen.z),
      publicKey: b64(keyGen.ek),
    },
    invalidPublicKey: {
      source: `${ACVP} ML-KEM-encapDecap-FIPS203 tcId ${invalid.tcId} (${invalid.reason})`,
      publicKey: b64(invalid.ek),
    },
    decapsulation: {
      source: `${WYCHEPROOF} mlkem_${bits}_test.json tcId ${valid.tcId} and ${rejection.tcId}`,
      seed: b64(valid.seed),
      ciphertext: b64(valid.c),
      sharedSecret: b64(valid.K),
      modifiedCiphertext: b64(rejection.c),
      rejectionSecret: b64(rejection.K),
    },
  };
}

mkdirSync(outDir, { recursive: true });
writeFileSync(
  join(outDir, "selftest-vectors.js"),
  `// Generated by scripts/build-selftest-vectors.mjs from the vendored vectors
// (vectors/PINS.txt); do not edit. The known answers a JavaScript runtime's
// own ML-DSA and ML-KEM must reproduce before latticegate uses them
// (decision record 0014). Byte strings are base64.
export const vectors = ${JSON.stringify(vectors, null, 1)};
`,
);
writeFileSync(
  join(outDir, "selftest-vectors.d.ts"),
  `/** One known answer: where it comes from, and base64 byte strings. */
export type Vector<K extends string> = { readonly source: string } & { readonly [key in K]: string };
/** Known answers for one ML-DSA parameter set. */
export interface MlDsaVectors {
  readonly keyGen: Vector<"seed" | "publicKey">;
  readonly signature: Vector<"publicKey" | "message" | "context" | "signature">;
}
/** Known answers for one ML-KEM parameter set. */
export interface MlKemVectors {
  readonly keyGen: Vector<"seed" | "publicKey">;
  readonly invalidPublicKey: Vector<"publicKey">;
  readonly decapsulation: Vector<"seed" | "ciphertext" | "sharedSecret" | "modifiedCiphertext" | "rejectionSecret">;
}
/** The self-test's known answers, per parameter set. */
export declare const vectors: {
  readonly "ML-DSA-44": MlDsaVectors;
  readonly "ML-DSA-65": MlDsaVectors;
  readonly "ML-DSA-87": MlDsaVectors;
  readonly "ML-KEM-512": MlKemVectors;
  readonly "ML-KEM-768": MlKemVectors;
  readonly "ML-KEM-1024": MlKemVectors;
};
`,
);
const size = readFileSync(join(outDir, "selftest-vectors.js")).length;
console.log(`self-test vectors: ${join(outDir, "selftest-vectors.js")} (${size} bytes)`);
