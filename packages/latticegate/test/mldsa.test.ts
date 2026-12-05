// ML-DSA through the JavaScript API: round trips for every parameter set,
// contexts, every rejection path, and official vectors:
// - NIST ACVP-Server ML-DSA-keyGen-FIPS204 and ML-DSA-sigVer-FIPS204 sample
//   files (vectors/acvp, commit pinned in vectors/PINS.txt; FIPS 204,
//   Algorithms 1/6 and 3);
// - RFC 9964, Appendix A.1 (the examples of ML-DSA for JOSE).

import { describe, expect, it } from "vitest";
import { hex, LatticegateError, mldsa, rejectsWith, repoJson, utf8 } from "./helpers.js";

type Acvp = {
  testGroups: {
    parameterSet: string;
    signatureInterface?: string;
    preHash?: string;
    externalMu?: boolean;
    tests: Record<string, unknown>[];
  }[];
};

describe("mldsa", () => {
  it.each(mldsa.algorithms)("%s: generate, sign, verify", async (alg) => {
    const keys = await mldsa.generateKeyPair(alg);
    expect(keys.algorithm).toBe(alg);
    expect(keys.publicKey).toBeInstanceOf(Uint8Array);
    expect(keys.publicKey.length).toBe(mldsa.sizes[alg].publicKey);
    expect(keys.privateKey.length).toBe(32);
    expect(await mldsa.getPublicKey(alg, keys.privateKey)).toEqual(keys.publicKey);

    const signature = await mldsa.sign(alg, keys.privateKey, "hello");
    expect(signature.length).toBe(mldsa.sizes[alg].signature);
    expect(await mldsa.verify(alg, keys.publicKey, "hello", signature)).toBe(true);
    // A string message is its UTF-8 bytes.
    expect(await mldsa.verify(alg, keys.publicKey, utf8("hello"), signature)).toBe(true);
    // Hedged: a second signature differs and also verifies.
    const second = await mldsa.sign(alg, keys.privateKey, "hello");
    expect(second).not.toEqual(signature);
    expect(await mldsa.verify(alg, keys.publicKey, "hello", second)).toBe(true);
  });

  it.each(mldsa.algorithms)(
    "%s: everything that is not the signature rejects with ERR_SIGNATURE_INVALID",
    async (alg) => {
      const keys = await mldsa.generateKeyPair(alg);
      const other = await mldsa.generateKeyPair(alg);
      const signature = await mldsa.sign(alg, keys.privateKey, "message", { context: "app/v1" });
      expect(await mldsa.verify(alg, keys.publicKey, "message", signature, { context: "app/v1" })).toBe(true);
      const invalid = (promise: Promise<unknown>) => rejectsWith(promise, "ERR_SIGNATURE_INVALID", "signature");
      await invalid(mldsa.verify(alg, keys.publicKey, "message", signature));
      await invalid(mldsa.verify(alg, keys.publicKey, "message", signature, { context: "app/v2" }));
      await invalid(mldsa.verify(alg, keys.publicKey, "Message", signature, { context: "app/v1" }));
      await invalid(mldsa.verify(alg, other.publicKey, "message", signature, { context: "app/v1" }));
      const flipped = signature.slice();
      flipped[100] = (flipped[100] ?? 0) ^ 1;
      await invalid(mldsa.verify(alg, keys.publicKey, "message", flipped, { context: "app/v1" }));
      await invalid(mldsa.verify(alg, keys.publicKey, "message", signature.subarray(1), { context: "app/v1" }));
      await invalid(mldsa.verify(alg, keys.publicKey, "message", new Uint8Array(0), { context: "app/v1" }));
    },
  );

  // Review finding WASM-2: a verify that resolved to false failed open when
  // the result was not checked (`await mldsa.verify(...)` used as an
  // assertion, as jwt.verify is). Every way of using it now fails closed,
  // except the forgotten await in a condition, which no async function can
  // catch at run time (TypeScript reports it under strictNullChecks).
  it("fails closed when the result is used as an assertion", async () => {
    const keys = await mldsa.generateKeyPair("ML-DSA-44");
    const forged = new Uint8Array(mldsa.sizes["ML-DSA-44"].signature);
    let accepted = false;
    const handler = async () => {
      await mldsa.verify("ML-DSA-44", keys.publicKey, "pay 100", forged);
      accepted = true;
    };
    await rejectsWith(handler(), "ERR_SIGNATURE_INVALID");
    expect(accepted).toBe(false);
    // `const ok = await verify(); if (!ok) ...` also never reaches the accept path.
    let reached = false;
    const checked = async () => {
      const ok = await mldsa.verify("ML-DSA-44", keys.publicKey, "pay 100", forged);
      if (ok) reached = true;
    };
    await rejectsWith(checked(), "ERR_SIGNATURE_INVALID");
    expect(reached).toBe(false);
  });

  it("refuses option names it does not implement, so a misspelt context never means 'no context'", async () => {
    const keys = await mldsa.generateKeyPair("ML-DSA-44");
    const signature = await mldsa.sign("ML-DSA-44", keys.privateKey, "m");
    const ctx = await rejectsWith(
      mldsa.verify("ML-DSA-44", keys.publicKey, "m", signature, { ctx: "app/v1" } as never),
      "ERR_INVALID_ARGUMENT",
    );
    expect(ctx.message).toContain("did you mean context?");
    const typo = await rejectsWith(
      mldsa.sign("ML-DSA-44", keys.privateKey, "m", { contxt: "app/v1" } as never),
      "ERR_INVALID_ARGUMENT",
    );
    expect(typo.message).toContain("did you mean context?");
  });

  it("rejects arguments that cannot be right, with stable codes", async () => {
    const keys = await mldsa.generateKeyPair("ML-DSA-65");
    const signature = await mldsa.sign("ML-DSA-65", keys.privateKey, "m");
    // @ts-expect-error: not a parameter set
    const unknown = await rejectsWith(mldsa.generateKeyPair("mldsa65"), "ERR_UNKNOWN_ALGORITHM", "argument");
    expect(unknown.message).toContain('did you mean "ML-DSA-65"');
    // @ts-expect-error: an ML-KEM name
    await rejectsWith(mldsa.generateKeyPair("ML-KEM-768"), "ERR_WRONG_ALGORITHM_KIND");
    await rejectsWith(mldsa.sign("ML-DSA-65", new Uint8Array(31), "m"), "ERR_INVALID_LENGTH");
    const expanded = await rejectsWith(mldsa.sign("ML-DSA-65", new Uint8Array(4032), "m"), "ERR_INVALID_LENGTH");
    expect(expanded.message).toContain("expanded");
    await rejectsWith(
      mldsa.sign("ML-DSA-65", keys.privateKey, "m", { context: new Uint8Array(256) }),
      "ERR_CONTEXT_TOO_LONG",
    );
    await rejectsWith(
      mldsa.verify("ML-DSA-65", keys.publicKey, "m", signature, { context: new Uint8Array(256) }),
      "ERR_CONTEXT_TOO_LONG",
    );
    await rejectsWith(mldsa.verify("ML-DSA-44", keys.publicKey, "m", signature), "ERR_INVALID_LENGTH");
    // Type checks at the boundary.
    // @ts-expect-error: hex text is not bytes
    await rejectsWith(mldsa.sign("ML-DSA-65", "00".repeat(32), "m"), "ERR_INVALID_ARGUMENT");
    // @ts-expect-error: an ArrayBuffer is not a Uint8Array
    await rejectsWith(mldsa.verify("ML-DSA-65", keys.publicKey.buffer, "m", signature), "ERR_INVALID_ARGUMENT");
    // @ts-expect-error: a number is not a message
    await rejectsWith(mldsa.sign("ML-DSA-65", keys.privateKey, 42), "ERR_INVALID_ARGUMENT");
    // A 255-byte context is the maximum and works.
    const context = new Uint8Array(255).fill(7);
    const sig = await mldsa.sign("ML-DSA-65", keys.privateKey, "m", { context });
    expect(await mldsa.verify("ML-DSA-65", keys.publicKey, "m", sig, { context })).toBe(true);
  });

  it("reproduces the public keys of NIST ACVP ML-DSA keyGen (75 cases)", async () => {
    const acvp = repoJson<Acvp>("vectors/acvp/ML-DSA-keyGen-FIPS204/internalProjection.json");
    let count = 0;
    for (const group of acvp.testGroups) {
      const alg = group.parameterSet as mldsa.MlDsaAlgorithm;
      for (const test of group.tests) {
        expect(await mldsa.getPublicKey(alg, hex(test.seed as string))).toEqual(hex(test.pk as string));
        count++;
      }
    }
    expect(count).toBe(75);
  });

  it("agrees with NIST ACVP ML-DSA sigVer, external pure interface (45 cases)", async () => {
    const acvp = repoJson<Acvp>("vectors/acvp/ML-DSA-sigVer-FIPS204/internalProjection.json");
    let count = 0;
    let rejected = 0;
    for (const group of acvp.testGroups) {
      if (group.signatureInterface !== "external" || group.preHash !== "pure") continue;
      const alg = group.parameterSet as mldsa.MlDsaAlgorithm;
      for (const test of group.tests) {
        const verdict = await mldsa
          .verify(alg, hex(test.pk as string), hex(test.message as string), hex(test.signature as string), {
            context: hex(test.context as string),
          })
          .catch((error: unknown) => {
            // A failing case must fail as a signature, not as an argument error.
            expect(error, `tcId ${String(test.tcId)}`).toBeInstanceOf(LatticegateError);
            expect((error as LatticegateError).code, `tcId ${String(test.tcId)}`).toBe("ERR_SIGNATURE_INVALID");
            return false;
          });
        expect(verdict, `tcId ${String(test.tcId)}: ${String(test.reason)}`).toBe(test.testPassed);
        if (!test.testPassed) rejected++;
        count++;
      }
    }
    expect(count).toBe(45);
    expect(rejected).toBeGreaterThan(0);
  });

  it("verifies the RFC 9964 Appendix A.1 signatures and reproduces their keys", async () => {
    const vectors = repoJson<
      Record<string, { priv: string; raw_public_key: string; raw_to_be_signed: string; raw_signature: string }>
    >("crates/jose/tests/vectors/rfc9964/appendix-a1-jose.json");
    for (const [name, alg] of [
      ["ML_DSA_44", "ML-DSA-44"],
      ["ML_DSA_65", "ML-DSA-65"],
      ["ML_DSA_87", "ML-DSA-87"],
    ] as const) {
      const v = vectors[name];
      if (v === undefined) throw new Error(`missing ${name}`);
      expect(await mldsa.getPublicKey(alg, hex(v.priv))).toEqual(hex(v.raw_public_key));
      expect(await mldsa.verify(alg, hex(v.raw_public_key), hex(v.raw_to_be_signed), hex(v.raw_signature))).toBe(true);
    }
  });
});
