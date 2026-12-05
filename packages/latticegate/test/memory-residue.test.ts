// Secrets left in WebAssembly linear memory after a call returns.
//
// The bindings copy secret inputs into buffers they zeroize, take any text
// that may hold a private JWK as bytes (never as a string the wasm-bindgen
// glue would copy into heap blocks it frees unwiped), and overwrite the
// dead stack below each export after the work is done (review findings
// WASM-5 and WASM-6). These tests scan the whole of linear memory, heap and
// stack, for every secret a call handled. They are a measurement of this
// build, not a proof: Rust does not specify stack layout, and copies the
// JavaScript engine makes are outside linear memory and out of reach.

import { beforeAll, describe, expect, it } from "vitest";
import { b64url, jwk, jwt, LatticegateError, mldsa, mlkem, type PrivateJwk } from "./helpers.js";

let memory: WebAssembly.Memory;

beforeAll(async () => {
  await mlkem.generateKeyPair("ML-KEM-512"); // loads the module
  // The glue's default export returns the instance that is already loaded.
  const glue = (await import("../dist/wasm/latticegate.js")) as unknown as {
    default: () => Promise<{ memory: WebAssembly.Memory }>;
  };
  memory = (await glue.default()).memory;
});

/** Offsets of `needle` in linear memory (normally none). */
function find(needle: Uint8Array | string): number[] {
  const haystack = Buffer.from(memory.buffer);
  const bytes = typeof needle === "string" ? Buffer.from(needle, "utf8") : Buffer.from(needle);
  const hits: number[] = [];
  for (let at = haystack.indexOf(bytes); at !== -1; at = haystack.indexOf(bytes, at + 1)) hits.push(at);
  return hits;
}

async function rejected(promise: Promise<unknown>): Promise<void> {
  await promise.then(
    () => expect.fail("expected a rejection"),
    (error: unknown) => expect(error).toBeInstanceOf(LatticegateError),
  );
}

describe("no secret remains in linear memory after the call", () => {
  it.each(mlkem.algorithms)("%s: shared secrets and seeds (encapsulate, decapsulate, keys)", async (alg) => {
    const pair = await mlkem.generateKeyPair(alg);
    expect(find(pair.privateKey), "seed d||z after generateKeyPair").toEqual([]);
    expect(find(pair.privateKey.subarray(0, 32)), "d after generateKeyPair").toEqual([]);
    expect(find(pair.privateKey.subarray(32)), "z after generateKeyPair").toEqual([]);
    const { ciphertext, sharedSecret } = await mlkem.encapsulate(alg, pair.publicKey);
    // The review found two copies of this secret on the shadow stack here.
    expect(find(sharedSecret), "shared secret after encapsulate").toEqual([]);
    const secret = await mlkem.decapsulate(alg, pair.privateKey, ciphertext);
    expect(secret).toEqual(sharedSecret);
    expect(find(secret), "shared secret after decapsulate").toEqual([]);
    expect(find(pair.privateKey.subarray(0, 32)), "d after decapsulate").toEqual([]);
    expect(find(pair.privateKey.subarray(32)), "z after decapsulate").toEqual([]);
    await mlkem.getPublicKey(alg, pair.privateKey);
    expect(find(pair.privateKey.subarray(0, 32)), "d after getPublicKey").toEqual([]);
    // Implicit rejection: the secret for a modified ciphertext is a secret too.
    const modified = ciphertext.slice();
    modified[0] = (modified[0] ?? 0) ^ 1;
    const rejectionSecret = await mlkem.decapsulate(alg, pair.privateKey, modified);
    expect(find(rejectionSecret), "implicit-rejection secret").toEqual([]);
  });

  it.each(mldsa.algorithms)("%s: seeds (generateKeyPair, getPublicKey, sign)", async (alg) => {
    const pair = await mldsa.generateKeyPair(alg);
    expect(find(pair.privateKey), "seed after generateKeyPair").toEqual([]);
    await mldsa.getPublicKey(alg, pair.privateKey);
    expect(find(pair.privateKey), "seed after getPublicKey").toEqual([]);
    await mldsa.sign(alg, pair.privateKey, "message", { context: "ctx" });
    expect(find(pair.privateKey), "seed after sign").toEqual([]);
  });

  it("private JWKs: priv text and seed after every JWK and JWT call", async () => {
    const privateKey = await jwk.generate("ML-DSA-65");
    const seed = (await jwk.toKeyPair(privateKey)).privateKey;
    const check = (what: string) => {
      expect(find(privateKey.priv), `priv text after ${what}`).toEqual([]);
      expect(find(seed), `seed after ${what}`).toEqual([]);
    };
    check("generate and toKeyPair");
    const publicKey = await jwk.toPublic(privateKey);
    check("toPublic");
    await jwk.thumbprint(privateKey);
    check("thumbprint");
    const token = await jwt.sign({ iss: "i", aud: "a" }, privateKey);
    check("jwt.sign");
    await jwk.fromKeyPair({ algorithm: "ML-DSA-65", privateKey: seed });
    check("fromKeyPair");
    await jwt.verify(token, publicKey, { algorithms: ["ML-DSA-65"], issuer: "i", audience: "a" });
    check("jwt.verify");
  });

  // Review finding WASM-6: the functions meant for public keys took the JWK
  // as a string, so a private JWK passed by mistake (refused, correctly)
  // left its priv text in a freed heap block.
  it("private JWKs passed by mistake where a public one belongs", async () => {
    const privateKey: PrivateJwk = await jwk.generate("ML-DSA-44");
    const token = await jwt.sign({ iss: "i", aud: "a" }, privateKey);
    const options = { algorithms: ["ML-DSA-44"], issuer: "i", audience: "a" } as const;
    // Non-ASCII text makes the glue realloc a string buffer; bytes avoid it.
    const nonAscii = { ...privateKey, note: "clé privée \u{1f511}" } as PrivateJwk;
    for (const key of [privateKey, nonAscii]) {
      await rejected(jwt.verify(token, key, options));
      expect(find(privateKey.priv), "priv text after jwt.verify with a private JWK").toEqual([]);
      await rejected(jwt.verify(token, [key], options));
      await rejected(jwt.verify(token, { keys: [key] }, options));
      expect(find(privateKey.priv), "priv text after jwt.verify with a private JWK Set").toEqual([]);
      await rejected(jwk.keySet([key]));
      expect(find(privateKey.priv), "priv text after jwk.keySet").toEqual([]);
      await rejected(jwk.toPublicKey(key));
      expect(find(privateKey.priv), "priv text after jwk.toPublicKey").toEqual([]);
    }
    // The base64url text of the seed is what `priv` holds; check the bytes too.
    const seed = (await jwk.toKeyPair(privateKey)).privateKey;
    expect(b64url(seed)).toBe(privateKey.priv);
    expect(find(seed)).toEqual([]);
  });
});
