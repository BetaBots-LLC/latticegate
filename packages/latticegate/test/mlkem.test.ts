// ML-KEM through the JavaScript API: round trips for every parameter set,
// implicit rejection, every rejection path, and NIST ACVP-Server
// ML-KEM-keyGen-FIPS203 and ML-KEM-encapDecap-FIPS203 (encapsulationKeyCheck)
// sample files (vectors/acvp, commit pinned in vectors/PINS.txt; FIPS 203,
// Algorithm 16 and Section 7.2).

import { describe, expect, it } from "vitest";
import { hex, mlkem, rejectsWith, repoJson } from "./helpers.js";

type Acvp = {
  testGroups: { parameterSet: string; function?: string; tests: Record<string, unknown>[] }[];
};

describe("mlkem", () => {
  it.each(mlkem.algorithms)("%s: generate, encapsulate, decapsulate", async (alg) => {
    const keys = await mlkem.generateKeyPair(alg);
    expect(keys.publicKey.length).toBe(mlkem.sizes[alg].publicKey);
    expect(keys.privateKey.length).toBe(64);
    expect(await mlkem.getPublicKey(alg, keys.privateKey)).toEqual(keys.publicKey);
    const { ciphertext, sharedSecret } = await mlkem.encapsulate(alg, keys.publicKey);
    expect(ciphertext.length).toBe(mlkem.sizes[alg].ciphertext);
    expect(sharedSecret.length).toBe(32);
    expect(await mlkem.decapsulate(alg, keys.privateKey, ciphertext)).toEqual(sharedSecret);
    // Two encapsulations to the same key give different secrets.
    const again = await mlkem.encapsulate(alg, keys.publicKey);
    expect(again.sharedSecret).not.toEqual(sharedSecret);
  });

  it.each(mlkem.algorithms)("%s: a modified ciphertext yields another secret, not an error", async (alg) => {
    const keys = await mlkem.generateKeyPair(alg);
    const { ciphertext, sharedSecret } = await mlkem.encapsulate(alg, keys.publicKey);
    const tampered = ciphertext.slice();
    tampered[0] = (tampered[0] ?? 0) ^ 1;
    const other = await mlkem.decapsulate(alg, keys.privateKey, tampered);
    expect(other.length).toBe(32);
    expect(other).not.toEqual(sharedSecret);
    // The wrong private key also yields an unrelated secret.
    const stranger = await mlkem.generateKeyPair(alg);
    expect(await mlkem.decapsulate(alg, stranger.privateKey, ciphertext)).not.toEqual(sharedSecret);
  });

  it("rejects arguments that cannot be right, with stable codes", async () => {
    const keys = await mlkem.generateKeyPair();
    expect(keys.algorithm).toBe("ML-KEM-768");
    const { ciphertext } = await mlkem.encapsulate("ML-KEM-768", keys.publicKey);
    await rejectsWith(mlkem.decapsulate("ML-KEM-768", keys.privateKey, ciphertext.subarray(1)), "ERR_INVALID_LENGTH");
    await rejectsWith(mlkem.decapsulate("ML-KEM-768", new Uint8Array(32), ciphertext), "ERR_INVALID_LENGTH");
    await rejectsWith(mlkem.decapsulate("ML-KEM-768", new Uint8Array(2400), ciphertext), "ERR_INVALID_LENGTH");
    await rejectsWith(mlkem.encapsulate("ML-KEM-512", keys.publicKey), "ERR_INVALID_LENGTH");
    // FIPS 203, Section 7.2: a coefficient >= q fails the modulus check.
    const bad = keys.publicKey.slice();
    bad[0] = 0xff;
    bad[1] = (bad[1] ?? 0) | 0x0f;
    await rejectsWith(mlkem.encapsulate("ML-KEM-768", bad), "ERR_INVALID_PUBLIC_KEY", "key");
    // @ts-expect-error: hybrids are not in this build
    await rejectsWith(mlkem.generateKeyPair("X-Wing"), "ERR_ALGORITHM_NOT_ENABLED");
    // @ts-expect-error: an ML-DSA name
    await rejectsWith(mlkem.generateKeyPair("ML-DSA-65"), "ERR_WRONG_ALGORITHM_KIND");
    // @ts-expect-error: not bytes
    await rejectsWith(mlkem.encapsulate("ML-KEM-768", [1, 2, 3]), "ERR_INVALID_ARGUMENT");
  });

  it("reproduces the encapsulation keys of NIST ACVP ML-KEM keyGen (75 cases)", async () => {
    const acvp = repoJson<Acvp>("vectors/acvp/ML-KEM-keyGen-FIPS203/internalProjection.json");
    let count = 0;
    for (const group of acvp.testGroups) {
      const alg = group.parameterSet as mlkem.MlKemAlgorithm;
      for (const test of group.tests) {
        const seed = new Uint8Array([...hex(test.d as string), ...hex(test.z as string)]);
        expect(await mlkem.getPublicKey(alg, seed)).toEqual(hex(test.ek as string));
        count++;
      }
    }
    expect(count).toBe(75);
  });

  it("applies the encapsulation key check like NIST ACVP encapsulationKeyCheck (30 cases)", async () => {
    const acvp = repoJson<Acvp>("vectors/acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json");
    let count = 0;
    let failing = 0;
    for (const group of acvp.testGroups) {
      if (group.function !== "encapsulationKeyCheck") continue;
      const alg = group.parameterSet as mlkem.MlKemAlgorithm;
      for (const test of group.tests) {
        const ek = hex(test.ek as string);
        if (test.testPassed) {
          await expect(mlkem.encapsulate(alg, ek)).resolves.toBeTruthy();
        } else {
          failing++;
          await rejectsWith(mlkem.encapsulate(alg, ek), "ERR_INVALID_PUBLIC_KEY");
        }
        count++;
      }
    }
    expect(count).toBe(30);
    expect(failing).toBeGreaterThan(0);
  });
});
