// Differential tests against Node.js's own ML-DSA and ML-KEM (OpenSSL 3.5,
// through WebCrypto and node:crypto), in both directions, for every
// parameter set Node offers:
// - the same seed gives the same public key in both;
// - signatures (with and without a context) made by each verify in the other;
// - each side decapsulates what the other encapsulated;
// - JWTs from this package verify with WebCrypto, and JWTs assembled with
//   WebCrypto verify with this package.
// Skipped, with the reason, if this Node.js has no ML-DSA / ML-KEM.

import nodeCrypto from "node:crypto";
import { describe, expect, it } from "vitest";
import { b64url, fromB64url, jwk, jwt, mldsa, mlkem, rejectsWith, utf8 } from "./helpers.js";

/** The WICG "Modern Algorithms" additions to SubtleCrypto that Node implements (not yet in lib.dom.d.ts). */
interface ModernSubtle {
  importKey(
    format: "raw-seed" | "raw-public" | "jwk",
    data: Uint8Array | JsonWebKey,
    algorithm: { name: string },
    extractable: boolean,
    usages: string[],
  ): Promise<CryptoKey>;
  exportKey(format: "raw-public" | "jwk", key: CryptoKey): Promise<ArrayBuffer & JsonWebKey>;
  getPublicKey(key: CryptoKey, usages: string[]): Promise<CryptoKey>;
  generateKey(algorithm: { name: string }, extractable: boolean, usages: string[]): Promise<CryptoKeyPair>;
  sign(algorithm: { name: string; context?: Uint8Array }, key: CryptoKey, data: Uint8Array): Promise<ArrayBuffer>;
  verify(
    algorithm: { name: string; context?: Uint8Array },
    key: CryptoKey,
    signature: Uint8Array,
    data: Uint8Array,
  ): Promise<boolean>;
  encapsulateBits(
    algorithm: { name: string },
    key: CryptoKey,
  ): Promise<{ ciphertext: ArrayBuffer; sharedKey: ArrayBuffer }>;
  decapsulateBits(algorithm: { name: string }, key: CryptoKey, ciphertext: Uint8Array): Promise<ArrayBuffer>;
}
const subtle = globalThis.crypto.subtle as unknown as ModernSubtle;
const supported = (() => {
  try {
    nodeCrypto.generateKeyPairSync("ml-dsa-44");
    nodeCrypto.generateKeyPairSync("ml-kem-768");
    return true;
  } catch {
    return false;
  }
})();
const toBytes = (buffer: ArrayBuffer | Uint8Array): Uint8Array => new Uint8Array(buffer);
const ISS = "https://id.example.com";

describe.skipIf(!supported)(`cross-check with Node.js ${process.version} (OpenSSL ${process.versions.openssl})`, () => {
  it.each(mldsa.algorithms)("%s: same seed, same public key; signatures verify both ways", async (alg) => {
    for (let round = 0; round < 3; round++) {
      // latticegate seed -> Node.
      const ours = await mldsa.generateKeyPair(alg);
      const nodeKey = await subtle.importKey("raw-seed", ours.privateKey, { name: alg }, true, ["sign"]);
      const nodePublic = await subtle.getPublicKey(nodeKey, ["verify"]);
      expect(toBytes(await subtle.exportKey("raw-public", nodePublic))).toEqual(ours.publicKey);

      // Node seed -> latticegate.
      const generated = nodeCrypto.generateKeyPairSync(alg.toLowerCase() as "ml-dsa-44");
      const nodeSeed = toBytes(generated.privateKey.export({ format: "raw-seed" } as never) as Buffer);
      const nodePk = toBytes(generated.publicKey.export({ format: "raw-public" } as never) as Buffer);
      expect(await mldsa.getPublicKey(alg, nodeSeed)).toEqual(nodePk);

      for (const context of [undefined, utf8("latticegate cross-check"), new Uint8Array(255).fill(round)]) {
        const message = nodeCrypto.randomBytes(1 + round * 500);
        // latticegate signs, Node verifies.
        const ourSig = await mldsa.sign(alg, ours.privateKey, message, context ? { context } : undefined);
        const params = context ? { name: alg, context } : { name: alg };
        expect(await subtle.verify(params, nodePublic, ourSig, message)).toBe(true);
        // Node signs, latticegate verifies.
        const nodeSig = toBytes(await subtle.sign(params, nodeKey, message));
        expect(await mldsa.verify(alg, ours.publicKey, message, nodeSig, context ? { context } : undefined)).toBe(true);
        const cryptoSig = toBytes(
          nodeCrypto.sign(null, message, { key: generated.privateKey, ...(context ? { context } : {}) } as never),
        );
        expect(await mldsa.verify(alg, nodePk, message, cryptoSig, context ? { context } : undefined)).toBe(true);
        // ... and not under another context.
        await rejectsWith(mldsa.verify(alg, nodePk, message, cryptoSig, { context: "other" }), "ERR_SIGNATURE_INVALID");
      }
    }
  });

  it.each(mlkem.algorithms)("%s: same seed, same public key; encapsulation works both ways", async (alg) => {
    for (let round = 0; round < 3; round++) {
      // latticegate seed -> Node.
      const ours = await mlkem.generateKeyPair(alg);
      const nodePrivate = await subtle.importKey("raw-seed", ours.privateKey, { name: alg }, true, ["decapsulateBits"]);
      const nodePublic = await subtle.getPublicKey(nodePrivate, ["encapsulateBits"]);
      expect(toBytes(await subtle.exportKey("raw-public", nodePublic))).toEqual(ours.publicKey);

      // Node encapsulates to our key; we decapsulate.
      const fromNode = await subtle.encapsulateBits({ name: alg }, nodePublic);
      expect(await mlkem.decapsulate(alg, ours.privateKey, toBytes(fromNode.ciphertext))).toEqual(
        toBytes(fromNode.sharedKey),
      );
      // We encapsulate to Node's key; Node decapsulates.
      const ourEnc = await mlkem.encapsulate(alg, ours.publicKey);
      const nodeSecret = await subtle.decapsulateBits({ name: alg }, nodePrivate, ourEnc.ciphertext);
      expect(toBytes(nodeSecret)).toEqual(ourEnc.sharedSecret);

      // Node seed -> latticegate.
      const generated = nodeCrypto.generateKeyPairSync(alg.toLowerCase() as "ml-kem-768");
      const nodeSeed = toBytes(generated.privateKey.export({ format: "raw-seed" } as never) as Buffer);
      const nodeEk = toBytes(generated.publicKey.export({ format: "raw-public" } as never) as Buffer);
      expect(await mlkem.getPublicKey(alg, nodeSeed)).toEqual(nodeEk);
      const toNode = await mlkem.encapsulate(alg, nodeEk);
      expect(toBytes(nodeCrypto.decapsulate(generated.privateKey, toNode.ciphertext))).toEqual(toNode.sharedSecret);
    }
  });

  it.each(mldsa.algorithms)("%s: JWTs verify with WebCrypto, and WebCrypto-signed JWTs verify here", async (alg) => {
    // latticegate issues; WebCrypto verifies the compact JWS (RFC 9964:
    // ML-DSA over the ASCII signing input, empty context).
    const privateKey = await jwk.generate(alg);
    const publicJwk = await jwk.toPublic(privateKey);
    const token = await jwt.sign({ iss: ISS, sub: "user-123", aud: "orders-api" }, privateKey);
    const [header, payload, signature] = token.split(".") as [string, string, string];
    const nodePublic = await subtle.importKey("raw-public", fromB64url(publicJwk.pub), { name: alg }, true, ["verify"]);
    expect(await subtle.verify({ name: alg }, nodePublic, fromB64url(signature), utf8(`${header}.${payload}`))).toBe(
      true,
    );
    // Node's own JWK import of the public key agrees with ours.
    const imported = await subtle.importKey("jwk", publicJwk as unknown as JsonWebKey, { name: alg }, true, ["verify"]);
    expect(toBytes(await subtle.exportKey("raw-public", imported))).toEqual(fromB64url(publicJwk.pub));

    // WebCrypto issues; latticegate verifies.
    const nodeKeys = await subtle.generateKey({ name: alg }, true, ["sign", "verify"]);
    const nodeJwk = (await subtle.exportKey("jwk", nodeKeys.publicKey)) as unknown as Record<string, unknown>;
    const kid = await jwk.thumbprint({ kty: "AKP", alg, pub: nodeJwk.pub as string });
    const now = Math.floor(Date.now() / 1000);
    const head = b64url(JSON.stringify({ alg, kid, typ: "JWT" }));
    const body = b64url(JSON.stringify({ iss: ISS, sub: "user-9", aud: "orders-api", iat: now, exp: now + 60 }));
    const sig = toBytes(await subtle.sign({ name: alg }, nodeKeys.privateKey, utf8(`${head}.${body}`)));
    const verified = await jwt.verify(
      `${head}.${body}.${b64url(sig)}`,
      { kty: "AKP", alg, pub: nodeJwk.pub as string },
      {
        algorithms: [alg],
        issuer: ISS,
        audience: "orders-api",
      },
    );
    expect(verified.claims.sub).toBe("user-9");
    expect(verified.keyId).toBe(kid);
  });
});

if (!supported) {
  console.warn(`Node.js ${process.version} has no ML-DSA/ML-KEM; the cross-check was skipped`);
}
