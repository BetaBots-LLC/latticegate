// Byte arguments are read when a function is called, as WebCrypto reads
// them. An array the caller changes or wipes before the promise settles
// changes nothing, what a function checks is what it uses, and the caller's
// arrays are never written.
//
// Up to 0.2.0 the arrays were read after the first `await`:
// `mldsa.sign(alg, seed, message)` followed by `seed.fill(0)` signed with
// the all-zero seed, and `jwk.fromKeyPair(pair)` followed by a wipe of the
// seed gave the private JWK of the all-zero seed, whose tokens verify under
// the public key it publishes.

import { describe, expect, it } from "vitest";
import { b64url, fromB64url, jwk, jwt, mldsa, mlkem, rejectsWith, utf8 } from "./helpers.js";

/** Overwrites `target` with other bytes of the same length. */
function scramble(target: Uint8Array): void {
  for (let i = 0; i < target.length; i++) target[i] = (target[i] ?? 0) ^ 0xa5;
}

describe("byte arguments are read at the call", () => {
  it.each(mldsa.algorithms)("%s: getPublicKey of a seed wiped right after the call", async (alg) => {
    const pair = await mldsa.generateKeyPair(alg);
    const seed = pair.privateKey.slice();
    const pending = mldsa.getPublicKey(alg, seed);
    seed.fill(0);
    expect(await pending).toEqual(pair.publicKey);
  });

  it.each(mldsa.algorithms)("%s: sign with seed, message and context wiped right after the call", async (alg) => {
    const pair = await mldsa.generateKeyPair(alg);
    const seed = pair.privateKey.slice();
    const message = utf8("pay 10 to alice");
    const context = utf8("payments");
    const pending = mldsa.sign(alg, seed, message, { context });
    seed.fill(0);
    message.fill(0);
    context.fill(0);
    const signature = await pending;
    // Made with the real seed over the real message and context...
    expect(await mldsa.verify(alg, pair.publicKey, "pay 10 to alice", signature, { context: "payments" })).toBe(true);
    // ...and not with what the arrays held afterwards.
    const zeroSeedKey = await mldsa.getPublicKey(alg, new Uint8Array(32));
    await rejectsWith(
      mldsa.verify(alg, zeroSeedKey, new Uint8Array(message.length), signature, { context: new Uint8Array(8) }),
      "ERR_SIGNATURE_INVALID",
    );
  });

  it.each(mldsa.algorithms)("%s: verify judges the bytes it was called with", async (alg) => {
    const pair = await mldsa.generateKeyPair(alg);
    const signature = await mldsa.sign(alg, pair.privateKey, "pay 10 to alice", { context: "payments" });

    // A valid signature stays valid when every array is wiped after the call.
    const key = pair.publicKey.slice();
    const message = utf8("pay 10 to alice");
    const sig = signature.slice();
    const context = utf8("payments");
    const accepted = mldsa.verify(alg, key, message, sig, { context });
    key.fill(0);
    message.fill(0);
    sig.fill(0);
    context.fill(0);
    expect(await accepted).toBe(true);

    // A forged signature stays refused when the valid one is written into the array after the call,
    const forged = signature.slice();
    scramble(forged.subarray(0, 16));
    const refused = mldsa.verify(alg, pair.publicKey, "pay 10 to alice", forged, { context: "payments" });
    forged.set(signature);
    await rejectsWith(refused, "ERR_SIGNATURE_INVALID");

    // and so does another message when the signed one is written over it.
    const other = utf8("pay 99 to mallory");
    const stillRefused = mldsa.verify(alg, pair.publicKey, other, signature, { context: "payments" });
    other.fill(0);
    await rejectsWith(stillRefused, "ERR_SIGNATURE_INVALID");
  });

  it.each(mlkem.algorithms)("%s: getPublicKey and decapsulate with a seed wiped right after the call", async (alg) => {
    const pair = await mlkem.generateKeyPair(alg);
    const { ciphertext, sharedSecret } = await mlkem.encapsulate(alg, pair.publicKey);

    const seed = pair.privateKey.slice();
    const publicKey = mlkem.getPublicKey(alg, seed);
    seed.fill(0);
    expect(await publicKey).toEqual(pair.publicKey);

    const again = pair.privateKey.slice();
    const sent = ciphertext.slice();
    const secret = mlkem.decapsulate(alg, again, sent);
    again.fill(0);
    sent.fill(0);
    expect(await secret).toEqual(sharedSecret);
  });

  it.each(mlkem.algorithms)("%s: encapsulate uses the key it was called with and checked", async (alg) => {
    const mine = await mlkem.generateKeyPair(alg);
    const other = await mlkem.generateKeyPair(alg);
    const key = mine.publicKey.slice();
    const pending = mlkem.encapsulate(alg, key);
    key.set(other.publicKey); // another valid key in the same array, after the call
    const { ciphertext, sharedSecret } = await pending;
    expect(await mlkem.decapsulate(alg, mine.privateKey, ciphertext)).toEqual(sharedSecret);
    expect(await mlkem.decapsulate(alg, other.privateKey, ciphertext)).not.toEqual(sharedSecret);

    // A key that fails the check of FIPS 203, Section 7.2 is refused although a valid one replaces it.
    const invalid = mine.publicKey.slice();
    invalid.fill(0xff, 0, 32); // coefficients of 4095, not below q
    const refused = mlkem.encapsulate(alg, invalid);
    invalid.set(mine.publicKey);
    await rejectsWith(refused, "ERR_INVALID_PUBLIC_KEY");
  });

  it.each(mldsa.algorithms)("%s: jwk.fromKeyPair of a seed wiped right after the call", async (alg) => {
    const pair = await mldsa.generateKeyPair(alg);
    for (const withPublicKey of [true, false]) {
      const seed = pair.privateKey.slice();
      const publicKey = pair.publicKey.slice();
      const pending = jwk.fromKeyPair({
        algorithm: alg,
        privateKey: seed,
        ...(withPublicKey ? { publicKey } : {}),
      });
      seed.fill(0);
      publicKey.fill(0);
      const privateJwk = await pending;
      expect(fromB64url(privateJwk.priv)).toEqual(pair.privateKey);
      expect(privateJwk.pub).toBe(b64url(pair.publicKey));

      // Its tokens verify under the real public key only.
      const token = await jwt.sign({ iss: "https://auth.example.com", sub: "user-7", aud: "api" }, privateJwk, {
        expiresIn: 60,
      });
      const publicJwk = await jwk.fromPublicKey(alg, pair.publicKey);
      const verified = await jwt.verify(token, publicJwk, {
        algorithms: [alg],
        issuer: "https://auth.example.com",
        audience: "api",
      });
      expect(verified.claims.sub).toBe("user-7");
    }
  });

  it("jwk.fromPublicKey of a key overwritten right after the call", async () => {
    const mine = await mldsa.generateKeyPair("ML-DSA-65");
    const other = await mldsa.generateKeyPair("ML-DSA-65");
    const key = mine.publicKey.slice();
    const pending = jwk.fromPublicKey("ML-DSA-65", key);
    key.set(other.publicKey);
    expect((await pending).pub).toBe(b64url(mine.publicKey));
  });

  it("the caller's arrays are never written", async () => {
    const pair = await mldsa.generateKeyPair("ML-DSA-65");
    const seed = pair.privateKey.slice();
    const message = utf8("unchanged");
    const context = utf8("ctx");
    const signature = await mldsa.sign("ML-DSA-65", seed, message, { context });
    const publicKey = pair.publicKey.slice();
    const sig = signature.slice();
    await mldsa.verify("ML-DSA-65", publicKey, message, sig, { context });
    await mldsa.getPublicKey("ML-DSA-65", seed);
    await jwk.fromKeyPair({ algorithm: "ML-DSA-65", privateKey: seed, publicKey });
    await jwk.fromPublicKey("ML-DSA-65", publicKey);
    expect(seed).toEqual(pair.privateKey);
    expect(publicKey).toEqual(pair.publicKey);
    expect(sig).toEqual(signature);
    expect(message).toEqual(utf8("unchanged"));
    expect(context).toEqual(utf8("ctx"));

    const kem = await mlkem.generateKeyPair("ML-KEM-768");
    const kemSeed = kem.privateKey.slice();
    const kemPublic = kem.publicKey.slice();
    const { ciphertext } = await mlkem.encapsulate("ML-KEM-768", kemPublic);
    const sent = ciphertext.slice();
    await mlkem.decapsulate("ML-KEM-768", kemSeed, sent);
    await mlkem.getPublicKey("ML-KEM-768", kemSeed);
    expect(kemSeed).toEqual(kem.privateKey);
    expect(kemPublic).toEqual(kem.publicKey);
    expect(sent).toEqual(ciphertext);
  });

  it("each function zeroes its copy of a seed when it settles, and never the caller's array", async () => {
    const pair = await mldsa.generateKeyPair("ML-DSA-65");
    const kem = await mlkem.generateKeyPair("ML-KEM-768");
    const { ciphertext } = await mlkem.encapsulate("ML-KEM-768", kem.publicKey);
    const seed = pair.privateKey.slice();
    const kemSeed = kem.privateKey.slice();
    const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((byte, i) => byte === b[i]);

    const calls: readonly (readonly [string, Uint8Array, () => Promise<unknown>])[] = [
      ["mldsa.sign", pair.privateKey, () => mldsa.sign("ML-DSA-65", seed, "message")],
      ["mldsa.getPublicKey", pair.privateKey, () => mldsa.getPublicKey("ML-DSA-65", seed)],
      ["jwk.fromKeyPair", pair.privateKey, () => jwk.fromKeyPair({ algorithm: "ML-DSA-65", privateKey: seed })],
      [
        "a refused mldsa.sign",
        pair.privateKey,
        () =>
          rejectsWith(
            mldsa.sign("ML-DSA-65", seed, "message", { context: new Uint8Array(256) }),
            "ERR_CONTEXT_TOO_LONG",
          ),
      ],
      ["mlkem.decapsulate", kem.privateKey, () => mlkem.decapsulate("ML-KEM-768", kemSeed, ciphertext)],
      ["mlkem.getPublicKey", kem.privateKey, () => mlkem.getPublicKey("ML-KEM-768", kemSeed)],
    ];
    for (const [name, secret, call] of calls) {
      // Every array that is zero-filled while the call runs, as it was just before.
      const fill = Uint8Array.prototype.fill;
      const zeroed: { readonly target: Uint8Array; readonly before: Uint8Array }[] = [];
      Uint8Array.prototype.fill = function (this: Uint8Array, ...args: Parameters<typeof fill>) {
        if (args[0] === 0 && args.length === 1) zeroed.push({ target: this, before: this.slice() });
        return fill.apply(this, args);
      } as typeof fill;
      try {
        await call();
      } finally {
        Uint8Array.prototype.fill = fill;
      }
      expect(
        zeroed.some(({ before }) => same(before, secret)),
        `${name} zeroes its copy of the seed`,
      ).toBe(true);
      expect(
        zeroed.some(({ target }) => target === seed || target === kemSeed),
        `${name} does not write the caller's array`,
      ).toBe(false);
    }
    expect(seed).toEqual(pair.privateKey);
    expect(kemSeed).toEqual(kem.privateKey);
  });

  it("a view into a larger buffer and a Node.js Buffer are read as the bytes they show", async () => {
    const pair = await mldsa.generateKeyPair("ML-DSA-44");
    const room = new Uint8Array(96).fill(0x5a);
    room.set(pair.privateKey, 40);
    const view = room.subarray(40, 72);
    expect(await mldsa.getPublicKey("ML-DSA-44", view)).toEqual(pair.publicKey);
    expect(room.subarray(0, 40).every((b) => b === 0x5a)).toBe(true);
    expect(room.subarray(72).every((b) => b === 0x5a)).toBe(true);
    expect(view).toEqual(pair.privateKey);

    const buffer = Buffer.from(pair.privateKey);
    const pending = mldsa.getPublicKey("ML-DSA-44", buffer);
    buffer.fill(0);
    expect(await pending).toEqual(pair.publicKey);
  });

  it("an array whose buffer was transferred is the empty input it shows", async () => {
    const pair = await mldsa.generateKeyPair("ML-DSA-44");
    const seed = pair.privateKey.slice();
    structuredClone(seed.buffer, { transfer: [seed.buffer] });
    expect(seed.length).toBe(0);
    const detached = await mldsa.getPublicKey("ML-DSA-44", seed).then(
      () => "no error",
      (error: { code?: string }) => error.code,
    );
    const empty = await mldsa.getPublicKey("ML-DSA-44", new Uint8Array(0)).then(
      () => "no error",
      (error: { code?: string }) => error.code,
    );
    expect(detached).toBe(empty);
    expect(detached).toMatch(/^ERR_/);
  });
});
