// JWK helpers: RFC 9964 AKP keys, thumbprints (RFC 9964, Section 6 /
// RFC 7638, checked against the RFC 9964 Appendix A.1 examples), import and
// export, JWK Sets, and every rejection path.

import { describe, expect, it } from "vitest";
import { b64url, fromB64url, hex, jwk, mldsa, rejectsWith, repoJson } from "./helpers.js";

type Vector = { priv: string; jwk: { kid: string; kty: "AKP"; alg: mldsa.MlDsaAlgorithm; pub: string } };

describe("jwk", () => {
  it("reproduces the RFC 9964 Appendix A.1 keys and thumbprints from their seeds", async () => {
    const vectors = repoJson<Record<string, Vector>>("crates/jose/tests/vectors/rfc9964/appendix-a1-jose.json");
    expect(Object.keys(vectors)).toEqual(["ML_DSA_44", "ML_DSA_65", "ML_DSA_87"]);
    for (const v of Object.values(vectors)) {
      const privateJwk = await jwk.fromKeyPair({ algorithm: v.jwk.alg, privateKey: hex(v.priv) });
      expect(privateJwk.pub).toBe(v.jwk.pub);
      expect(privateJwk.kid).toBe(v.jwk.kid);
      expect(privateJwk.priv).toBe(b64url(hex(v.priv)));
      const { kid: _kid, ...withoutKid } = v.jwk;
      expect(await jwk.thumbprint(withoutKid)).toBe(v.jwk.kid);
      expect(await jwk.thumbprint(privateJwk)).toBe(v.jwk.kid);
      expect(await jwk.toPublic(privateJwk)).toEqual({ kty: "AKP", alg: v.jwk.alg, kid: v.jwk.kid, pub: v.jwk.pub });
    }
  });

  it.each(mldsa.algorithms)("%s: generate, take apart, put together", async (alg) => {
    const privateJwk = await jwk.generate(alg);
    expect(Object.keys(privateJwk).sort()).toEqual(["alg", "kid", "kty", "priv", "pub"]);
    expect(privateJwk.alg).toBe(alg);
    expect(fromB64url(privateJwk.priv).length).toBe(32);
    const pair = await jwk.toKeyPair(privateJwk);
    expect(pair.algorithm).toBe(alg);
    expect(pair.kid).toBe(privateJwk.kid);
    expect(b64url(pair.privateKey)).toBe(privateJwk.priv);
    expect(await mldsa.getPublicKey(alg, pair.privateKey)).toEqual(pair.publicKey);
    expect(await jwk.fromKeyPair(pair, { kid: privateJwk.kid })).toEqual(privateJwk);
    const publicJwk = await jwk.toPublic(privateJwk);
    expect(publicJwk).not.toHaveProperty("priv");
    expect(await jwk.toPublicKey(publicJwk)).toEqual({
      algorithm: alg,
      publicKey: pair.publicKey,
      kid: privateJwk.kid,
    });
    expect(await jwk.fromPublicKey(alg, pair.publicKey, { kid: privateJwk.kid })).toEqual(publicJwk);
    // A key made with mldsa signs the same way.
    const signature = await mldsa.sign(alg, pair.privateKey, "m");
    expect(await mldsa.verify(alg, (await jwk.toPublicKey(JSON.stringify(publicJwk))).publicKey, "m", signature)).toBe(
      true,
    );
  });

  it("builds JWK Sets of public keys only", async () => {
    const a = await jwk.toPublic(await jwk.generate("ML-DSA-65"));
    const b = await jwk.toPublic(await jwk.generate("ML-DSA-87"));
    const set = await jwk.keySet([a, JSON.stringify(b)]);
    expect(set.keys).toEqual([a, b]);
    const leaked = await rejectsWith(jwk.keySet([a, await jwk.generate()]), "ERR_JWK_INVALID");
    expect(leaked.message).toContain("keys[1]");
    // @ts-expect-error: an array is required
    await rejectsWith(jwk.keySet(a), "ERR_INVALID_ARGUMENT");
  });

  it("rejects every malformed or inconsistent key", async () => {
    const privateJwk = await jwk.generate("ML-DSA-44");
    const publicJwk = await jwk.toPublic(privateJwk);
    const other = await jwk.generate("ML-DSA-44");
    const bad = (changes: Record<string, unknown>) => ({ ...privateJwk, ...changes }) as never;
    // RFC 9964, Section 7.4: pub must belong to priv.
    await rejectsWith(jwk.toPublic(bad({ pub: other.pub })), "ERR_JWK_INVALID", "key");
    await rejectsWith(jwk.toKeyPair(bad({ pub: other.pub })), "ERR_JWK_INVALID");
    // Seed only: expanded private keys and wrong lengths are refused.
    await rejectsWith(jwk.toPublic(bad({ priv: b64url(new Uint8Array(2560)) })), "ERR_JWK_INVALID");
    await rejectsWith(jwk.toPublic(bad({ priv: b64url(new Uint8Array(31)) })), "ERR_JWK_INVALID");
    await rejectsWith(jwk.toPublic(bad({ priv: `${privateJwk.priv}=` })), "ERR_JWK_INVALID");
    await rejectsWith(jwk.toPublic(bad({ kty: "OKP" })), "ERR_JWK_INVALID");
    await rejectsWith(jwk.toPublic(bad({ alg: "ES256" })), "ERR_JWK_INVALID");
    await rejectsWith(jwk.toPublic(bad({ alg: undefined })), "ERR_JWK_INVALID");
    await rejectsWith(jwk.toPublic(bad({ alg: "ML-DSA-65" })), "ERR_JWK_INVALID");
    await rejectsWith(jwk.toPublic(bad({ use: "enc" })), "ERR_JWK_INVALID");
    await rejectsWith(jwk.toPublic(bad({ crv: "Ed25519" })), "ERR_JWK_INVALID");
    await rejectsWith(jwk.toPublic('{"kty":"AKP","kty":"AKP"}'), "ERR_JWK_INVALID");
    await rejectsWith(jwk.toPublic("not json"), "ERR_JWK_INVALID");
    // A public JWK where a private one is needed, and the reverse.
    await rejectsWith(jwk.toKeyPair(publicJwk as never), "ERR_JWK_INVALID");
    await rejectsWith(jwk.toPublicKey(privateJwk), "ERR_JWK_INVALID");
    // Raw-key helpers.
    const pair = await mldsa.generateKeyPair("ML-DSA-44");
    const otherPair = await mldsa.generateKeyPair("ML-DSA-44");
    await rejectsWith(
      jwk.fromKeyPair({ algorithm: "ML-DSA-44", privateKey: pair.privateKey, publicKey: otherPair.publicKey }),
      "ERR_INVALID_PRIVATE_KEY",
    );
    await rejectsWith(
      jwk.fromKeyPair({ algorithm: "ML-DSA-44", privateKey: new Uint8Array(64) }),
      "ERR_INVALID_LENGTH",
    );
    await rejectsWith(jwk.fromKeyPair(pair, { kid: "" }), "ERR_INVALID_ARGUMENT");
    // Review finding WASM-4: a kid that is not a string reached the
    // wasm-bindgen glue, which trapped the module (a number) or threw a
    // TypeError (an array), both reported as ERR_INTERNAL.
    for (const kid of [5, ["a"], { a: 1 }, 1n, true, null, Symbol("kid")]) {
      await rejectsWith(jwk.fromKeyPair(pair, { kid } as never), "ERR_INVALID_ARGUMENT");
      await rejectsWith(jwk.fromPublicKey(pair.algorithm, pair.publicKey, { kid } as never), "ERR_INVALID_ARGUMENT");
    }
    await rejectsWith(jwk.fromKeyPair(pair, { keyId: "a" } as never), "ERR_INVALID_ARGUMENT");
    await rejectsWith(jwk.fromPublicKey("ML-DSA-65", pair.publicKey), "ERR_INVALID_LENGTH");
    // @ts-expect-error: not a JWS algorithm
    await rejectsWith(jwk.generate("ES256"), "ERR_ALGORITHM_NOT_ENABLED");
    // @ts-expect-error: not an object
    await rejectsWith(jwk.toPublic(42), "ERR_INVALID_ARGUMENT");
  });
});
