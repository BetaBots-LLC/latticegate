// The verdict of the split jwt.verify fails closed (decision record 0014):
// it is true only from a primitive answering exactly true for a complete
// check, or from the core saying explicitly that it checked the signature
// itself. Anything the core returned that is neither is ERR_INTERNAL, and a
// signature of the wrong length is false without asking the primitive.

import { describe, expect, it } from "vitest";
import { outcomeOf, type PreparedVerification, verdictOf } from "../dist/jwt-split.js";
import { LatticegateError } from "./helpers.js";

const complete = {
  signatureChecked: false,
  algorithm: "ML-DSA-44",
  publicKey: new Uint8Array(1312),
  message: new Uint8Array(10),
  signature: new Uint8Array(2420),
} as const;

async function code(promise: Promise<unknown>): Promise<string | undefined> {
  try {
    await promise;
    return undefined;
  } catch (error) {
    return (error as { code?: string }).code;
  }
}

describe("verdictOf", () => {
  it("asks the primitive for a complete check and believes only an exact true", async () => {
    let asked = 0;
    for (const [answer, expected] of [
      [true, true],
      [false, false],
      [1, false],
      ["true", false],
      [undefined, false],
    ] as const) {
      const verdict = await verdictOf(complete, async () => {
        asked += 1;
        return answer as unknown as boolean;
      });
      expect(verdict, String(answer)).toBe(expected);
    }
    expect(asked).toBe(5);
  });

  it("is true without a primitive only when the core says it checked the signature", async () => {
    const never = async () => expect.fail("the primitive must not be asked");
    expect(await verdictOf({ signatureChecked: true }, never)).toBe(true);
    for (const prepared of [{}, { signatureChecked: false }, { signatureChecked: "true" }, { signatureChecked: 1 }]) {
      expect(await code(verdictOf(prepared as PreparedVerification, never)), JSON.stringify(prepared)).toBe(
        "ERR_INTERNAL",
      );
    }
  });

  it("refuses a partial or ill-typed check with ERR_INTERNAL, without asking the primitive", async () => {
    const never = async () => expect.fail("the primitive must not be asked");
    const partial: Record<string, unknown>[] = [];
    for (const field of ["algorithm", "publicKey", "message", "signature"] as const) {
      const { [field]: _, ...rest } = complete;
      partial.push(rest);
      partial.push({ ...complete, [field]: field === "algorithm" ? 44 : "bytes" });
    }
    partial.push({ ...complete, signatureChecked: true });
    partial.push({ ...complete, signatureChecked: undefined });
    partial.push({ algorithm: "ML-DSA-44", signatureChecked: true });
    partial.push({ ...complete, algorithm: "ML-KEM-768" });
    for (const prepared of partial) {
      expect(await code(verdictOf(prepared as PreparedVerification, never)), Object.keys(prepared).join()).toBe(
        "ERR_INTERNAL",
      );
    }
  });

  it("is false for a signature of the wrong length without asking the primitive", async () => {
    const never = async () => expect.fail("the primitive must not be asked");
    for (const length of [0, 1, 2419, 2421, 3309]) {
      expect(await verdictOf({ ...complete, signature: new Uint8Array(length) }, never)).toBe(false);
    }
  });
});

describe("outcomeOf", () => {
  const invalid = Object.assign(new Error("signature"), {
    name: "LatticegateError",
    code: "ERR_JWT_SIGNATURE_INVALID",
    kind: "signature",
  });
  const refusal = Object.assign(new Error("expired"), {
    name: "LatticegateError",
    code: "ERR_JWT_EXPIRED",
    kind: "policy",
  });

  it("gives the core's error for an invalid signature first, then a refused later check, then the result", () => {
    const result = JSON.stringify({ claims: { sub: "u" } });
    expect(() => outcomeOf({ invalid, refusal, result }, false)).toThrow(LatticegateError);
    try {
      outcomeOf({ invalid, refusal }, false);
    } catch (error) {
      expect((error as { code: string }).code).toBe("ERR_JWT_SIGNATURE_INVALID");
    }
    try {
      outcomeOf({ invalid, refusal }, true);
    } catch (error) {
      expect((error as { code: string }).code).toBe("ERR_JWT_EXPIRED");
    }
    expect(outcomeOf({ invalid, result }, true).claims.sub).toBe("u");
  });

  it("has no result without one from the core", () => {
    try {
      outcomeOf({ invalid }, true);
      expect.fail("an outcome without a result");
    } catch (error) {
      expect((error as { code: string }).code).toBe("ERR_INTERNAL");
    }
  });
});
