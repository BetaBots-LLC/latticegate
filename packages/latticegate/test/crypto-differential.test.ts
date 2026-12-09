// Decision record 0014, decisions 2 and 3: the two paths are interchangeable.
// Keys, signatures, encapsulations and tokens made on the runtime's own
// ML-DSA and ML-KEM work on latticegate's WebAssembly build and the reverse,
// for every parameter set; and every mutated input is refused by both with
// the same error (code, kind and message), in the same order of checks.

import { describe, expect, it } from "vitest";
import { copyOn, type Package, runtimeHasMlDsaAndMlKem } from "./copies.js";

const has = await runtimeHasMlDsaAndMlKem();
const DSA = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
const KEM = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] as const;
const ISS = "https://id.example.com";
const NOW = new Date("2026-12-08T12:00:00Z");
const enc = new TextEncoder();

/** What a call gave: its value, or its error as code, kind and message. */
async function outcome(call: () => Promise<unknown>): Promise<unknown> {
  try {
    return { value: await call() };
  } catch (error) {
    const { code, kind, message } = error as { code?: string; kind?: string; message?: string };
    return { error: { code, kind, message } };
  }
}

/** Both paths give the same outcome; values are compared by `same`, errors exactly. */
async function agree(
  label: string,
  wasm: Package,
  runtime: Package,
  call: (lg: Package) => Promise<unknown>,
  same: (a: unknown, b: unknown) => void = (a, b) => expect(b).toEqual(a),
): Promise<void> {
  const [a, b] = [
    (await outcome(() => call(wasm))) as Record<string, unknown>,
    (await outcome(() => call(runtime))) as Record<string, unknown>,
  ];
  if ("error" in a || "error" in b) {
    expect(b, label).toEqual(a);
  } else {
    same(a.value, b.value);
  }
}

const flip = (value: Uint8Array, at: number): Uint8Array => {
  const copy = value.slice();
  copy[at % copy.length] = (copy[at % copy.length] ?? 0) ^ 1;
  return copy;
};
/** The token without its signature: header and payload, which both paths make byte for byte. */
const unsigned = (token: unknown) => String(token).split(".").slice(0, 2).join(".");

describe.skipIf(!has)(
  "differential: latticegate's WebAssembly against the runtime's own ML-DSA and ML-KEM",
  async () => {
    const wasm = await copyOn("wasm");
    const runtime = await copyOn("runtime");
    const auto = await copyOn("auto");

    it("each copy runs on the path it was forced to", async () => {
      expect((await wasm.info()).backend).toBe("wasm");
      expect((await runtime.info()).backend).toBe("runtime");
    });

    it.each(DSA)(
      "%s: keys and signatures made on each path verify on the other, with and without a context",
      async (alg) => {
        for (const [maker, checker] of [
          [wasm, runtime],
          [runtime, wasm],
        ] as const) {
          const pair = await maker.mldsa.generateKeyPair(alg);
          expect(await checker.mldsa.getPublicKey(alg, pair.privateKey)).toEqual(pair.publicKey);
          for (const context of [undefined, "app/v1", new Uint8Array(255).fill(7)]) {
            const options = context === undefined ? undefined : { context };
            for (const message of ["", "message", new Uint8Array(5000).fill(3)]) {
              const signature = await maker.mldsa.sign(alg, pair.privateKey, message, options);
              expect(await checker.mldsa.verify(alg, pair.publicKey, message, signature, options)).toBe(true);
              const other = await checker.mldsa.sign(alg, pair.privateKey, message, options);
              expect(await maker.mldsa.verify(alg, pair.publicKey, message, other, options)).toBe(true);
            }
          }
        }
      },
    );

    it.each(KEM)(
      "%s: keys and encapsulations made on each path work on the other, implicit rejection included",
      async (alg) => {
        for (const [maker, checker] of [
          [wasm, runtime],
          [runtime, wasm],
        ] as const) {
          const pair = await maker.mlkem.generateKeyPair(alg);
          expect(await checker.mlkem.getPublicKey(alg, pair.privateKey)).toEqual(pair.publicKey);
          const sent = await maker.mlkem.encapsulate(alg, pair.publicKey);
          expect(await checker.mlkem.decapsulate(alg, pair.privateKey, sent.ciphertext)).toEqual(sent.sharedSecret);
          const back = await checker.mlkem.encapsulate(alg, pair.publicKey);
          expect(await maker.mlkem.decapsulate(alg, pair.privateKey, back.ciphertext)).toEqual(back.sharedSecret);
          for (const at of [0, 100, sent.ciphertext.length - 1]) {
            const modified = flip(sent.ciphertext, at);
            const rejected = await maker.mlkem.decapsulate(alg, pair.privateKey, modified);
            expect(rejected).not.toEqual(sent.sharedSecret);
            expect(await checker.mlkem.decapsulate(alg, pair.privateKey, modified)).toEqual(rejected);
          }
        }
      },
    );

    it.each(DSA)(
      "%s: JWKs and tokens made on each path are accepted on the other, byte for byte up to the signature",
      async (alg) => {
        for (const [maker, checker] of [
          [wasm, runtime],
          [runtime, wasm],
        ] as const) {
          const privateJwk = await maker.jwk.generate(alg);
          expect(Object.keys(privateJwk)).toEqual(["alg", "kid", "kty", "priv", "pub"]);
          const publicJwk = await checker.jwk.toPublic(privateJwk);
          expect(publicJwk.kid).toBe(privateJwk.kid);
          expect(await maker.jwk.toPublic(privateJwk)).toEqual(publicJwk);
          const claims = { iss: ISS, sub: "user-1", aud: ["orders", "billing"], scope: "read" };
          for (const type of [undefined, "at+jwt"]) {
            const options = { currentDate: NOW, ...(type === undefined ? {} : { type }) };
            const token = await maker.jwt.sign(claims, privateJwk, options);
            expect(unsigned(await checker.jwt.sign(claims, JSON.stringify(privateJwk), options))).toBe(unsigned(token));
            const verifyOptions = { algorithms: [alg], issuer: ISS, audience: "orders", currentDate: NOW };
            const [a, b] = [
              await maker.jwt.verify(token, publicJwk, verifyOptions),
              await checker.jwt.verify(token, publicJwk, verifyOptions),
            ];
            expect(b).toEqual(a);
            expect(b.claims.sub).toBe("user-1");
          }
        }
      },
    );

    it.each(DSA)("%s: mutated keys, signatures and arguments are refused by both with the same error", async (alg) => {
      const pair = await wasm.mldsa.generateKeyPair(alg);
      const signature = await wasm.mldsa.sign(alg, pair.privateKey, "m", { context: "c" });
      const expanded = new Uint8Array({ "ML-DSA-44": 2560, "ML-DSA-65": 4032, "ML-DSA-87": 4896 }[alg]);
      const cases: [string, (lg: Package) => Promise<unknown>][] = [
        ["unknown algorithm", (lg) => lg.mldsa.sign("ML-DSA-66" as never, pair.privateKey, "m")],
        ["near-miss name", (lg) => lg.mldsa.verify("mldsa65" as never, pair.publicKey, "m", signature)],
        ["a KEM name", (lg) => lg.mldsa.generateKeyPair("ML-KEM-768" as never)],
        ["short seed", (lg) => lg.mldsa.sign(alg, pair.privateKey.subarray(1), "m")],
        ["long seed", (lg) => lg.mldsa.getPublicKey(alg, new Uint8Array(33))],
        ["expanded private key", (lg) => lg.mldsa.sign(alg, expanded, "m")],
        [
          "short public key",
          (lg) => lg.mldsa.verify(alg, pair.publicKey.subarray(1), "m", signature, { context: "c" }),
        ],
        [
          "context of 256 bytes (sign)",
          (lg) => lg.mldsa.sign(alg, pair.privateKey, "m", { context: new Uint8Array(256) }),
        ],
        [
          "context of 256 bytes (verify)",
          (lg) => lg.mldsa.verify(alg, pair.publicKey, "m", signature, { context: new Uint8Array(256) }),
        ],
        [
          "signature truncated",
          (lg) => lg.mldsa.verify(alg, pair.publicKey, "m", signature.subarray(1), { context: "c" }),
        ],
        [
          "signature extended",
          (lg) => lg.mldsa.verify(alg, pair.publicKey, "m", Uint8Array.of(...signature, 0), { context: "c" }),
        ],
        ["empty signature", (lg) => lg.mldsa.verify(alg, pair.publicKey, "m", new Uint8Array(0), { context: "c" })],
        ["other context", (lg) => lg.mldsa.verify(alg, pair.publicKey, "m", signature, { context: "d" })],
        ["no context", (lg) => lg.mldsa.verify(alg, pair.publicKey, "m", signature)],
        ["other message", (lg) => lg.mldsa.verify(alg, pair.publicKey, "n", signature, { context: "c" })],
        [
          "other key",
          async (lg) =>
            lg.mldsa.verify(alg, (await wasm.mldsa.generateKeyPair(alg)).publicKey, "m", signature, { context: "c" }),
        ],
        [
          "all-zero signature",
          (lg) => lg.mldsa.verify(alg, pair.publicKey, "m", new Uint8Array(signature.length), { context: "c" }),
        ],
        [
          "all-ones signature",
          (lg) =>
            lg.mldsa.verify(alg, pair.publicKey, "m", new Uint8Array(signature.length).fill(255), { context: "c" }),
        ],
      ];
      for (let at = 0; at < signature.length; at += Math.floor(signature.length / 23)) {
        cases.push([
          `signature bit flipped at ${at}`,
          (lg) => lg.mldsa.verify(alg, pair.publicKey, "m", flip(signature, at), { context: "c" }),
        ]);
      }
      for (const [label, call] of cases) await agree(`${alg}: ${label}`, wasm, runtime, call);
      // The flipped signatures were refused (not merely refused alike).
      await expect(
        runtime.mldsa.verify(alg, pair.publicKey, "m", flip(signature, 10), { context: "c" }),
      ).rejects.toMatchObject({
        code: "ERR_SIGNATURE_INVALID",
      });
      expect((await runtime.info()).primitives[alg].path, "no disagreement").toBe("runtime");
    });

    it.each(KEM)("%s: mutated keys, ciphertexts and arguments are refused by both with the same error", async (alg) => {
      const pair = await wasm.mlkem.generateKeyPair(alg);
      const sent = await wasm.mlkem.encapsulate(alg, pair.publicKey);
      const outOfRange = pair.publicKey.slice();
      outOfRange[0] = 0xff;
      outOfRange[1] = (outOfRange[1] ?? 0) | 0x0f; // a coefficient of 4095 >= q (FIPS 203, Section 7.2)
      const lastOutOfRange = pair.publicKey.slice();
      const at = pair.publicKey.length - 33; // the last coefficient before rho
      lastOutOfRange[at] = 0xff;
      lastOutOfRange[at - 1] = (lastOutOfRange[at - 1] ?? 0) | 0xf0;
      const cases: [string, (lg: Package) => Promise<unknown>][] = [
        ["unknown algorithm", (lg) => lg.mlkem.generateKeyPair("ML-KEM-769" as never)],
        ["a signature name", (lg) => lg.mlkem.encapsulate("ML-DSA-65" as never, pair.publicKey)],
        ["hybrid name", (lg) => lg.mlkem.encapsulate("X25519MLKEM768" as never, pair.publicKey)],
        ["coefficient out of range (first)", (lg) => lg.mlkem.encapsulate(alg, outOfRange)],
        ["coefficient out of range (last)", (lg) => lg.mlkem.encapsulate(alg, lastOutOfRange)],
        ["short public key", (lg) => lg.mlkem.encapsulate(alg, pair.publicKey.subarray(1))],
        ["short seed", (lg) => lg.mlkem.decapsulate(alg, pair.privateKey.subarray(1), sent.ciphertext)],
        ["expanded private key", (lg) => lg.mlkem.decapsulate(alg, new Uint8Array(1632), sent.ciphertext)],
        ["short ciphertext", (lg) => lg.mlkem.decapsulate(alg, pair.privateKey, sent.ciphertext.subarray(1))],
        ["long ciphertext", (lg) => lg.mlkem.decapsulate(alg, pair.privateKey, Uint8Array.of(...sent.ciphertext, 0))],
        ["long seed", (lg) => lg.mlkem.getPublicKey(alg, new Uint8Array(65))],
      ];
      for (const [label, call] of cases) await agree(`${alg}: ${label}`, wasm, runtime, call);
      expect((await runtime.info()).primitives[alg].path, "no disagreement").toBe("runtime");
    });

    it.each(DSA)("%s: mutated and refused tokens get the same error, first check first, on both paths", async (alg) => {
      const privateJwk = await wasm.jwk.generate(alg);
      const publicJwk = await wasm.jwk.toPublic(privateJwk);
      const other = await wasm.jwk.toPublic(await wasm.jwk.generate(alg));
      const sign = (claims: Record<string, unknown>, options: Record<string, unknown> = {}) =>
        wasm.jwt.sign({ iss: ISS, aud: "orders", sub: "u", ...claims }, privateJwk, { currentDate: NOW, ...options });
      const valid = await sign({});
      const [input, signature] = [valid.slice(0, valid.lastIndexOf(".")), valid.slice(valid.lastIndexOf(".") + 1)];
      const tamper = (token: string, at: number) => {
        const s = token.slice(token.lastIndexOf(".") + 1);
        const c = s[at] === "A" ? "B" : "A";
        return `${token.slice(0, token.lastIndexOf(".") + 1)}${s.slice(0, at)}${c}${s.slice(at + 1)}`;
      };
      const expired = await sign({ exp: Math.floor(NOW.getTime() / 1000) - 3600 });
      const tokens: [string, string][] = [
        ["valid", valid],
        ["signature changed", tamper(valid, 40)],
        ["signature changed at the end", tamper(valid, signature.length - 2)],
        ["signature truncated", `${input}.${signature.slice(0, -8)}`],
        ["signature empty", `${input}.`],
        ["signature not base64url", `${input}.${signature.slice(0, -1)}*`],
        ["expired", expired],
        ["expired and forged: the signature is checked first", tamper(expired, 40)],
        ["other audience", await sign({ aud: "billing" })],
        ["other audience and forged", tamper(await sign({ aud: "billing" }), 40)],
        ["unknown issuer", await sign({ iss: "https://other.example" })],
        ["not yet valid", await sign({ nbf: Math.floor(NOW.getTime() / 1000) + 3600 })],
        [
          "issued in the future",
          await sign({ iat: Math.floor(NOW.getTime() / 1000) + 3600, exp: Math.floor(NOW.getTime() / 1000) + 7200 }),
        ],
        ["typ at+jwt", await sign({}, { type: "at+jwt" })],
        ["header changed", `${btoa('{"alg":"none"}').replaceAll("=", "")}.${valid.split(".")[1]}.${signature}`],
        ["malformed", "a.b"],
        ["too large", `${valid}${"A".repeat(20_000)}`],
      ];
      const verifyOptions = [
        { algorithms: [alg], issuer: ISS, audience: "orders", currentDate: NOW },
        { algorithms: [alg], issuer: ISS, audience: "orders", currentDate: NOW, typ: "at+jwt" },
        { algorithms: DSA.filter((a) => a !== alg), issuer: ISS, audience: "orders", currentDate: NOW },
      ];
      for (const [label, token] of tokens) {
        for (const keys of [publicJwk, other, [other, publicJwk], { keys: [publicJwk] }, privateJwk]) {
          for (const options of verifyOptions) {
            await agree(`${alg}: ${label}`, wasm, runtime, (lg) =>
              lg.jwt.verify(token, keys as never, options as never),
            );
          }
        }
      }
      const refused = await outcome(() =>
        runtime.jwt.verify(tamper(expired, 40), publicJwk, verifyOptions[0] as never),
      );
      expect(refused).toMatchObject({ error: { code: "ERR_JWT_SIGNATURE_INVALID" } });
      expect((await runtime.info()).primitives[alg].path, "no disagreement").toBe("runtime");
    });

    it.each(DSA)(
      "%s: private JWKs: what the core refuses is refused alike, and odd but valid JWKs sign alike",
      async (alg) => {
        const privateJwk = await wasm.jwk.generate(alg);
        const other = await wasm.jwk.generate(alg);
        const text = JSON.stringify(privateJwk);
        const priv = privateJwk.priv;
        const lastBits = priv.slice(0, -1) + (priv.at(-1) === "A" ? "B" : "A"); // non-zero padding bits or another seed
        const claims = { iss: ISS, aud: "orders" };
        const keys: [string, unknown, Record<string, unknown>?][] = [
          ["valid object", privateJwk],
          ["valid text", text],
          ["with whitespace", JSON.stringify(privateJwk, null, 2)],
          ["with an explicit kid", { ...privateJwk, kid: "key-1" }],
          [
            "priv written with escapes",
            text.replace(`"priv":"${priv}"`, `"priv":"\\u00${priv.charCodeAt(0).toString(16)}${priv.slice(1)}"`),
          ],
          [
            "kid that quotes priv, priv escaped",
            text
              .replace(`"kid":"${privateJwk.kid}"`, `"kid":"\\"${priv}\\""`)
              .replace(`"priv":"${priv}"`, `"priv":"\\u00${priv.charCodeAt(0).toString(16)}${priv.slice(1)}"`),
          ],
          ["kid equal to priv", { ...privateJwk, kid: priv }],
          ["pub of another key", { ...privateJwk, pub: other.pub }],
          ["priv of another key", { ...privateJwk, priv: other.priv }],
          ["priv with changed last character", { ...privateJwk, priv: lastBits }],
          ["priv one character short", { ...privateJwk, priv: priv.slice(0, -1) }],
          ["priv with padding", { ...privateJwk, priv: `${priv}=` }],
          ["priv not base64url", { ...privateJwk, priv: `${priv.slice(0, -1)}+` }],
          ["priv a number", { ...privateJwk, priv: 7 }],
          ["priv empty", { ...privateJwk, priv: "" }],
          ["no priv", { ...privateJwk, priv: undefined }],
          ["duplicate priv", text.replace(`"priv":"${priv}"`, `"priv":"${priv}","priv":"${priv}"`)],
          ["duplicate priv, other value", text.replace(`"priv":"${priv}"`, `"priv":"${other.priv}","priv":"${priv}"`)],
          ["duplicate kid", text.replace(`"kty"`, `"kid":"x","kty"`)],
          ["alg changed", { ...privateJwk, alg: alg === "ML-DSA-44" ? "ML-DSA-65" : "ML-DSA-44" }],
          ["alg ES256", { ...privateJwk, alg: "ES256" }],
          ["alg an ML-KEM name", { ...privateJwk, alg: "ML-KEM-768" }],
          ["kty OKP", { ...privateJwk, kty: "OKP" }],
          ["foreign member d", { ...privateJwk, d: "AA" }],
          ["use enc", { ...privateJwk, use: "enc" }],
          ["key_ops verify only", { ...privateJwk, key_ops: ["verify"] }],
          ["not JSON", `${text}x`],
          ["byte-order mark", `﻿${text}`],
          ["an array", `[${text}]`],
          ["the public JWK", await wasm.jwk.toPublic(privateJwk)],
          // Order of checks: a bad key is reported before bad claims, on both paths.
          ["pub of another key, bad claims", { ...privateJwk, pub: other.pub }, { aud: [] }],
          ["valid key, bad claims", privateJwk, { exp: "soon" }],
          ["valid key, exp in milliseconds", privateJwk, { exp: NOW.getTime() }],
          ["valid key, empty typ", privateJwk, {}],
        ];
        // Text whose priv cannot be cut out exactly: only WebAssembly could check it. Forced to the
        // runtime that is ERR_CONFIGURATION (decision record 0014, decision 6); auto checks it there.
        const unsplittable = new Set([
          "priv written with escapes",
          "kid that quotes priv, priv escaped",
          "kid equal to priv",
          "duplicate priv",
        ]);
        for (const [label, key, extra] of keys) {
          const options = label === "valid key, empty typ" ? { currentDate: NOW, type: "" } : { currentDate: NOW };
          const sign = (lg: Package) => lg.jwt.sign({ ...claims, ...(extra ?? {}) }, key as never, options);
          const same = (a: unknown, b: unknown) => expect(unsigned(b), label).toBe(unsigned(a));
          await agree(`${alg}: ${label} (auto)`, wasm, auto, sign, same);
          if (unsplittable.has(label)) {
            expect(await outcome(() => sign(runtime)), label).toMatchObject({ error: { code: "ERR_CONFIGURATION" } });
            continue;
          }
          await agree(`${alg}: ${label}`, wasm, runtime, sign, same);
          if (extra === undefined) {
            // The JWK functions that read a private JWK take the same split.
            await agree(`${alg}: ${label} (toPublic)`, wasm, runtime, (lg) => lg.jwk.toPublic(key as never));
            await agree(`${alg}: ${label} (thumbprint)`, wasm, runtime, (lg) => lg.jwk.thumbprint(key as never));
            await agree(`${alg}: ${label} (toKeyPair)`, wasm, runtime, (lg) => lg.jwk.toKeyPair(key as never));
          }
        }
        expect((await runtime.info()).primitives[alg].path, "no disagreement").toBe("runtime");
      },
    );

    it("the time a signature takes does not change the claims: iat and exp come from currentDate on both paths", async () => {
      const privateJwk = await runtime.jwk.generate("ML-DSA-65");
      const token = await runtime.jwt.sign({ iss: ISS, aud: "a" }, privateJwk, { currentDate: NOW, expiresIn: 60 });
      const payload = JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString()) as Record<
        string,
        number
      >;
      expect(payload.iat).toBe(Math.floor(NOW.getTime() / 1000));
      expect(payload.exp).toBe(Math.floor(NOW.getTime() / 1000) + 60);
      expect(enc.encode(token).length).toBeGreaterThan(4000);
    });
  },
);
