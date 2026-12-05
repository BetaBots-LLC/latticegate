// Randomized robustness through the JavaScript API: arbitrary strings and
// bytes, and mutations of valid tokens and keys, through every parsing
// entry point. Every failure must be a LatticegateError (never a trap of
// the WebAssembly module, never a TypeError from the wrapper), and no
// random or mutated token may verify. The Rust side runs a longer version
// of this test natively (bindings/wasm/tests/robustness.rs).

import { describe, expect, it } from "vitest";
import { jwk, jwt, LatticegateError, mldsa, mlkem, policy } from "./helpers.js";

/** xorshift32, seeded: failures reproduce. Test input only. */
function rng(seed: number) {
  let state = seed >>> 0 || 1;
  const next = () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return (state >>> 0) / 2 ** 32;
  };
  const below = (n: number) => Math.floor(next() * n);
  const bytes = (max: number) => Uint8Array.from({ length: below(max + 1) }, () => below(256));
  const alphabet = '{}[]":,.-_ 0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ=+/\\\né\u{1f600}';
  const text = (max: number) =>
    below(4) === 0
      ? new TextDecoder().decode(bytes(max))
      : Array.from({ length: below(max + 1) }, () => alphabet[below(alphabet.length)]).join("");
  const mutate = (input: string) => {
    const chars = [...input];
    for (let i = 0, n = 1 + below(4); i < n && chars.length > 0; i++) {
      const at = below(chars.length);
      const op = below(4);
      if (op === 0) chars[at] = alphabet[below(alphabet.length)] ?? "x";
      else if (op === 1) chars.splice(at, 1);
      else if (op === 2) chars.splice(at, 0, alphabet[below(alphabet.length)] ?? "x");
      else chars.length = at;
    }
    return chars.join("");
  };
  return { below, bytes, text, mutate };
}

async function settles(promise: Promise<unknown>): Promise<"ok" | "rejected"> {
  try {
    await promise;
    return "ok";
  } catch (error) {
    expect(error, String(error)).toBeInstanceOf(LatticegateError);
    expect((error as LatticegateError).code).not.toBe("ERR_INTERNAL");
    return "rejected";
  }
}

const ROUNDS = 1_500;

describe("robustness", () => {
  it(`survives ${ROUNDS} rounds of arbitrary and mutated input`, async () => {
    const r = rng(0x1a77ce);
    const privateKey = await jwk.generate("ML-DSA-44");
    const publicKey = await jwk.toPublic(privateKey);
    const token = await jwt.sign({ iss: "https://id.example.com", aud: "api" }, privateKey);
    const options = { algorithms: ["ML-DSA-44"], issuer: "https://id.example.com", audience: "api" } as const;
    const kem = await mlkem.generateKeyPair("ML-KEM-512");
    const dsa = await mldsa.generateKeyPair("ML-DSA-44");
    const names = ["ML-DSA-44", "ML-DSA-65", "ML-KEM-512", "ML-KEM-1024", "X-Wing", ""] as never[];
    const privateText = JSON.stringify(privateKey);
    const publicText = JSON.stringify(publicKey);
    for (let round = 0; round < ROUNDS; round++) {
      expect(await settles(jwt.verify(r.text(600), publicKey, options))).toBe("rejected");
      const mutated = r.mutate(token);
      if (mutated !== token) expect(await settles(jwt.verify(mutated, publicKey, options))).toBe("rejected");
      await settles(jwt.verify(token, r.mutate(publicText), options));
      await settles(jwt.verify(token, r.text(200), options));
      for (const input of [r.mutate(privateText), r.mutate(publicText), r.text(300)]) {
        await settles(jwk.toPublic(input));
        await settles(jwk.toKeyPair(input));
        await settles(jwk.toPublicKey(input));
        await settles(jwk.thumbprint(input));
        await settles(jwk.keySet([input]));
        await settles(jwt.sign({ iss: "x" }, input));
      }
      const name = names[r.below(names.length)] as never;
      await settles(mldsa.verify(name, r.bytes(64), r.bytes(10), r.bytes(64), { context: r.bytes(300) }));
      await settles(mldsa.verify("ML-DSA-44", dsa.publicKey, "m", r.bytes(2500)));
      await settles(mldsa.getPublicKey(name, r.bytes(70)));
      await settles(mlkem.encapsulate(name, r.bytes(900)));
      await settles(mlkem.decapsulate("ML-KEM-512", kem.privateKey, r.bytes(800)));
      await settles(mlkem.generateKeyPair(r.text(12) as never));
      await settles(policy.check("compat", r.text(20), "verify", { date: r.text(12) }));
      await settles(policy.check({ toml: r.text(200) }, "ES256", "verify"));
      await settles(policy.tokenBudget("nist-default", { payloadBytes: r.below(2 ** 31) }));
    }
  });
});

// Review finding WASM-4: arbitrary JavaScript values (not just arbitrary
// bytes and text) in every argument and every option member. A number
// where a string belongs once reached the wasm-bindgen glue and trapped
// the module; a BigInt made JSON.stringify throw a bare TypeError.
describe("robustness: arbitrary JavaScript values in every parameter", () => {
  const values: unknown[] = [
    undefined,
    null,
    true,
    0,
    -1,
    1.5,
    Number.NaN,
    2 ** 53,
    1n,
    "",
    "x",
    "ML-DSA-65",
    [],
    ["a"],
    [1, 2],
    {},
    { a: 1 },
    { toJSON: () => 1n },
    Symbol("s"),
    () => 1,
    new Date(Number.NaN),
    new Date(0),
    new Uint8Array(3),
    new ArrayBuffer(4),
    new Map(),
  ];

  it(`every function settles with a LatticegateError for each of ${values.length} values in each position`, async () => {
    const privateKey = await jwk.generate("ML-DSA-44");
    const publicKey = await jwk.toPublic(privateKey);
    const token = await jwt.sign({ iss: "i", aud: "a" }, privateKey);
    const dsa = await mldsa.generateKeyPair("ML-DSA-44");
    const kem = await mlkem.generateKeyPair("ML-KEM-512");
    const signature = await mldsa.sign("ML-DSA-44", dsa.privateKey, "m", { context: "c" });
    const verifyOptions = { algorithms: ["ML-DSA-44"], issuer: "i", audience: "a" };
    const pair = { algorithm: "ML-DSA-44", privateKey: dsa.privateKey, publicKey: dsa.publicKey };
    // Each entry: the valid arguments of one call. Every argument, and
    // every member of every options object, is replaced in turn.
    const calls: [string, (...args: never[]) => Promise<unknown>, unknown[]][] = [
      ["mldsa.generateKeyPair", mldsa.generateKeyPair, ["ML-DSA-44"]],
      ["mldsa.getPublicKey", mldsa.getPublicKey, ["ML-DSA-44", dsa.privateKey]],
      ["mldsa.sign", mldsa.sign, ["ML-DSA-44", dsa.privateKey, "m", { context: "c" }]],
      ["mldsa.verify", mldsa.verify, ["ML-DSA-44", dsa.publicKey, "m", signature, { context: "c" }]],
      ["mlkem.generateKeyPair", mlkem.generateKeyPair, ["ML-KEM-512"]],
      ["mlkem.getPublicKey", mlkem.getPublicKey, ["ML-KEM-512", kem.privateKey]],
      ["mlkem.encapsulate", mlkem.encapsulate, ["ML-KEM-512", kem.publicKey]],
      ["mlkem.decapsulate", mlkem.decapsulate, ["ML-KEM-512", kem.privateKey, new Uint8Array(768)]],
      ["jwk.generate", jwk.generate, ["ML-DSA-44"]],
      ["jwk.toPublic", jwk.toPublic, [privateKey]],
      ["jwk.thumbprint", jwk.thumbprint, [publicKey]],
      ["jwk.keySet", jwk.keySet, [[publicKey]]],
      ["jwk.fromKeyPair", jwk.fromKeyPair, [pair, { kid: "k" }]],
      ["jwk.fromPublicKey", jwk.fromPublicKey, ["ML-DSA-44", dsa.publicKey, { kid: "k" }]],
      ["jwk.toKeyPair", jwk.toKeyPair, [privateKey]],
      ["jwk.toPublicKey", jwk.toPublicKey, [publicKey]],
      ["jwt.sign", jwt.sign, [{ iss: "i", aud: "a" }, privateKey, { type: "JWT", currentDate: new Date() }]],
      ["jwt.verify", jwt.verify, [token, publicKey, { ...verifyOptions, typ: "JWT", clockTolerance: 1 }]],
      ["policy.check", policy.check, ["pq-web", "ML-DSA-65", "verify", { date: "2030-01-01" }]],
      [
        "policy.tokenBudget",
        policy.tokenBudget,
        ["pq-web", { claims: { a: 1 }, transport: "cookie", cookieName: "s", kid: "k", typ: "JWT" }],
      ],
      ["policy.describe", policy.describe, ["pq-web"]],
    ];
    let attempts = 0;
    for (const [name, fn, args] of calls) {
      // The unmodified call succeeds (or, for decapsulate of zeros, too).
      expect(await settles((fn as (...a: unknown[]) => Promise<unknown>)(...args)), name).toBe("ok");
      for (let position = 0; position < args.length; position++) {
        const original = args[position];
        const replaced = (value: unknown) => args.map((arg, index) => (index === position ? value : arg));
        const variants: unknown[][] = values.map(replaced);
        if (typeof original === "object" && original !== null && !ArrayBuffer.isView(original)) {
          for (const key of Object.keys(original)) {
            for (const value of values) {
              variants.push(replaced({ ...original, [key]: value }));
            }
          }
        }
        for (const variant of variants) {
          attempts++;
          await settles((fn as (...a: unknown[]) => Promise<unknown>)(...variant));
        }
      }
    }
    expect(attempts).toBeGreaterThan(1000);
  });
});
