// Differential test of the classical verifier of latticegate/exchange against
// panva's jose (a devDependency), over a corpus of valid and mutated RS256,
// ES256 and EdDSA tokens and several key sets (more than one key per
// algorithm, keys without kid, two keys with one kid): wherever jose rejects
// a token, the exchange rejects it too. Every case where the exchange rejects
// and jose accepts is listed in STRICTER with the rule that makes the exchange
// stricter; a case not on the list fails the test, so a new difference is
// noticed. Both are configured alike: issuer, audience, algorithms, typ
// at+jwt, a clock tolerance of 60 s, the same current time.

import { createLocalJWKSet, jwtVerify } from "jose";
import { describe, expect, it } from "vitest";
import { createTokenExchange, oidc } from "../dist/exchange.js";
import { LatticegateError } from "../dist/node.js";
import { fakeJwks, mintingKey, NOW, NOW_MS, type ProviderKey, providerKey, signature } from "./exchange-helpers.js";
import { FUZZ_SEED, prng } from "./kit-helpers.js";

const ISS = "https://idp.example.com";
const AUD = "api://orders";
const AT = "at+jwt";

/** Cases where the exchange is deliberately stricter than jose's defaults, and why. */
const STRICTER: Readonly<Record<string, string>> = {
  "exp missing":
    "the exchange requires exp (a minted token's lifetime is capped by it); jose requires it only if asked",
  "exp within the clock tolerance":
    "a minted token never outlives the provider token, so one that has expired is refused even within the tolerance",
  "exp now": "same: a provider token that expires now leaves no lifetime for a minted token",
  "exp infinite (1e400)": "a NumericDate must be finite (RFC 7519, Section 2); JSON.parse turns 1e400 into Infinity",
  "iat in the future":
    "a token issued in the future (beyond the tolerance) is refused; jose checks iat only with maxTokenAge",
  "sub missing": "the minted token's sub is the provider token's: a token that names no one is refused",
  "sub empty": "same",
  "sub not a string": "same; jose checks sub's type only if asked",
  "duplicate claim": "duplicate member names are refused (RFC 7515, Section 5.2 allows it); JSON.parse keeps the last",
  "duplicate header member": "same",
  "escaped duplicate member": "same, after decoding escapes",
  "b64 true without crit": "a b64 header is refused outright; jose ignores b64 when crit does not name it",
  "nested 40 levels": "JSON nested deeper than 32 levels is refused",
  "byte order mark in the header": "a byte order mark is not JSON whitespace; TextDecoder drops it silently by default",
  "byte order mark in the payload": "same",
  "non-canonical base64url in the signature":
    "only the canonical spelling (unused bits zero) is accepted, so a token has one spelling; jose decodes the others (it refuses them in the header and payload, whose JSON it parses)",
  "aud array with a non-string": "aud must be a string or an array of strings (RFC 7519, Section 4.1.3)",
  "aud array of 65": "an aud array of more than 64 entries is refused",
  "ID-token claim nonce": "only ID tokens carry nonce, at_hash, c_hash or s_hash; ID tokens are never exchanged",
  "ID-token claim at_hash": "same",
  "sender-constrained (cnf)":
    "a token bound to a DPoP or mutual-TLS key is refused: the exchange cannot check the binding",
  "act without sub": "act must name the acting party in act.sub (RFC 8693, Section 4.1)",
};

interface Outcome {
  readonly ok: boolean;
  readonly why: string;
}

const b64 = (value: unknown) =>
  Buffer.from(typeof value === "string" ? value : JSON.stringify(value)).toString("base64url");

/** A verifier pair over one published key set. */
async function pair(published: readonly Record<string, unknown>[]) {
  const exchange = createTokenExchange({
    upstream: oidc({ issuer: ISS, jwksUri: `${ISS}/jwks`, algorithms: ["RS256", "ES256", "EdDSA"], audience: AUD }),
    issuer: "https://edge.example.com",
    key: await mintingKey(),
    audiences: ["orders-api"],
    fetch: fakeJwks(() => ({ keys: published })).fetch,
    now: () => NOW_MS,
  });
  const set = createLocalJWKSet({ keys: published as never });
  const ours = async (token: string): Promise<Outcome> => {
    try {
      await exchange.exchange(token);
      return { ok: true, why: "" };
    } catch (error) {
      if (!(error instanceof LatticegateError)) throw error;
      return { ok: false, why: error.code };
    }
  };
  const theirs = async (token: string): Promise<Outcome> => {
    try {
      await jwtVerify(token, set, {
        issuer: ISS,
        audience: AUD,
        algorithms: ["RS256", "ES256", "EdDSA"],
        typ: AT,
        currentDate: new Date(NOW_MS),
        clockTolerance: 60,
      });
      return { ok: true, why: "" };
    } catch (error) {
      return { ok: false, why: (error as { code?: string }).code ?? String(error) };
    }
  };
  return { ours, theirs };
}

const claims = (extra: Record<string, unknown> = {}) => ({
  iss: ISS,
  sub: "u1",
  aud: AUD,
  iat: NOW,
  exp: NOW + 600,
  ...extra,
});

/** A token whose header and payload are exactly the given texts (or bytes), signed by `key`. */
async function raw(key: ProviderKey, header: string | Buffer, payload: string | Buffer): Promise<string> {
  const h = Buffer.from(header).toString("base64url");
  const p = Buffer.from(payload).toString("base64url");
  return `${h}.${p}.${await signature(key, `${h}.${p}`)}`;
}

const signed = (key: ProviderKey, body: Record<string, unknown>, header: Record<string, unknown> = {}) =>
  raw(key, JSON.stringify({ alg: key.alg, kid: key.kid, typ: AT, ...header }), JSON.stringify(body));

/** The last character of a base64url part with its unused low bits set: another spelling of the same bytes. */
function nonCanonical(part: string): string | undefined {
  const unused = (part.length * 6) % 8;
  if (unused === 0) return undefined;
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const last = alphabet.indexOf(part.at(-1) ?? "A");
  return `${part.slice(0, -1)}${alphabet[last | 1]}`;
}

async function corpus(keys: { rsa: ProviderKey; rsa2: ProviderKey; ec: ProviderKey; ed: ProviderKey }) {
  const cases: [string, string][] = [];
  for (const key of [keys.rsa, keys.ec, keys.ed]) {
    const k = key.alg;
    const add = (name: string, token: string) => cases.push([`${name} (${k})`, token]);
    const valid = await signed(key, claims());
    const [h = "", p = "", s = ""] = valid.split(".");
    add("valid", valid);
    add("valid, aud array", await signed(key, claims({ aud: ["x", AUD] })));
    add("valid, embedded jwk ignored", await signed(key, claims(), { jwk: key.jwk }));
    add(
      "valid, whitespace in JSON",
      await raw(
        key,
        ` { "alg" : "${k}" , "kid" : "${key.kid}" , "typ" : "at+jwt" } `,
        ` ${JSON.stringify(claims(), null, 2)} `,
      ),
    );
    add("valid, fractional exp", await signed(key, claims({ exp: NOW + 600.5 })));
    add(
      "valid, exp 2^53 + 1",
      await raw(
        key,
        JSON.stringify({ alg: k, kid: key.kid, typ: AT }),
        JSON.stringify(claims()).replace(`"exp":${NOW + 600}`, '"exp":9007199254740993'),
      ),
    );
    add(
      "valid, __proto__ claim",
      await raw(
        key,
        JSON.stringify({ alg: k, kid: key.kid, typ: AT }),
        `{"__proto__":{"sub":"admin"},${JSON.stringify(claims()).slice(1)}`,
      ),
    );
    add("valid, nbf at the tolerance", await signed(key, claims({ nbf: NOW + 60 })));
    add("valid, iat at the tolerance", await signed(key, claims({ iat: NOW + 60 })));
    add(
      "valid, -0 nbf",
      await raw(
        key,
        JSON.stringify({ alg: k, kid: key.kid, typ: AT }),
        `{"nbf":-0,${JSON.stringify(claims()).slice(1)}`,
      ),
    );
    add("tampered payload", `${h}.${b64(claims({ sub: "admin" }))}.${s}`);
    add("tampered header", `${b64({ alg: k, kid: key.kid, typ: AT, x: 1 })}.${p}.${s}`);
    add("signature cut by 4", `${h}.${p}.${s.slice(0, -4)}`);
    add("signature empty", `${h}.${p}.`);
    add("signature padded", `${h}.${p}.${s}=`);
    add(
      "signature one byte longer",
      `${h}.${p}.${Buffer.concat([Buffer.from(s, "base64url"), Buffer.alloc(1)]).toString("base64url")}`,
    );
    add("signature all zero", `${h}.${p}.${Buffer.alloc(Buffer.from(s, "base64url").length).toString("base64url")}`);
    const tails: [string, string | undefined][] = [
      ["header", nonCanonical(h)],
      ["payload", nonCanonical(p)],
      ["signature", nonCanonical(s)],
    ];
    for (const [where, spelt] of tails) {
      if (spelt === undefined) continue;
      add(
        `non-canonical base64url in the ${where}`,
        where === "header" ? `${spelt}.${p}.${s}` : where === "payload" ? `${h}.${spelt}.${s}` : `${h}.${p}.${spelt}`,
      );
    }
    add("header padded", `${h}=.${p}.${s}`);
    add("four parts", `${valid}.${s}`);
    add("alg none", `${b64({ alg: "none", typ: AT })}.${p}.`);
    for (const alg of ["HS256", "RS384", "PS256", "ES384", "ES256K", "Ed25519", "ML-DSA-65"]) {
      add(`alg ${alg}`, `${b64({ alg, kid: key.kid, typ: AT })}.${p}.${s}`);
    }
    add("kid unknown", await signed({ ...key, kid: "nope" }, claims()));
    add("kid of another algorithm's key", await signed({ ...key, kid: k === "ES256" ? "rsa-1" : "ec-1" }, claims()));
    add("typ JWT", await signed(key, claims(), { typ: "JWT" }));
    add("typ missing", await signed(key, claims(), { typ: undefined }));
    add("typ not a string", await signed(key, claims(), { typ: 1 }));
    add("crit exp", await signed(key, claims(), { crit: ["exp"] }));
    add("b64 true without crit", await signed(key, claims(), { b64: true }));
    add("exp missing", await signed(key, claims({ exp: undefined })));
    add("exp a string", await signed(key, claims({ exp: String(NOW + 600) })));
    add("exp past", await signed(key, claims({ exp: NOW - 120 })));
    add("exp at the tolerance", await signed(key, claims({ exp: NOW - 60 })));
    add("exp within the clock tolerance", await signed(key, claims({ exp: NOW - 30 })));
    add("exp now", await signed(key, claims({ exp: NOW })));
    add(
      "exp infinite (1e400)",
      await raw(
        key,
        JSON.stringify({ alg: k, kid: key.kid, typ: AT }),
        JSON.stringify(claims()).replace(`"exp":${NOW + 600}`, '"exp":1e400'),
      ),
    );
    add("nbf past the tolerance", await signed(key, claims({ nbf: NOW + 61 })));
    add("iat in the future", await signed(key, claims({ iat: NOW + 61 })));
    add("iss other", await signed(key, claims({ iss: `${ISS}/` })));
    add("iss not a string", await signed(key, claims({ iss: 1 })));
    add("aud other", await signed(key, claims({ aud: "api://billing" })));
    add("aud empty array", await signed(key, claims({ aud: [] })));
    add("aud array with a non-string", await signed(key, claims({ aud: [1, AUD] })));
    add("aud array of 65", await signed(key, claims({ aud: [...Array.from({ length: 64 }, (_, i) => `x${i}`), AUD] })));
    add("sub missing", await signed(key, claims({ sub: undefined })));
    add("sub empty", await signed(key, claims({ sub: "" })));
    add("sub not a string", await signed(key, claims({ sub: 1 })));
    add(
      "duplicate claim",
      await raw(
        key,
        JSON.stringify({ alg: k, kid: key.kid, typ: AT }),
        `{"sub":"a",${JSON.stringify(claims()).slice(1)}`,
      ),
    );
    add(
      "escaped duplicate member",
      await raw(
        key,
        JSON.stringify({ alg: k, kid: key.kid, typ: AT }),
        `{"\\u0073ub":"a",${JSON.stringify(claims()).slice(1)}`,
      ),
    );
    add(
      "duplicate header member",
      await raw(key, `{"alg":"${k}","kid":"x","kid":"${key.kid}","typ":"at+jwt"}`, JSON.stringify(claims())),
    );
    add(
      "byte order mark in the header",
      await raw(
        key,
        Buffer.concat([
          Buffer.from([0xef, 0xbb, 0xbf]),
          Buffer.from(JSON.stringify({ alg: k, kid: key.kid, typ: AT })),
        ]),
        JSON.stringify(claims()),
      ),
    );
    add(
      "byte order mark in the payload",
      await raw(
        key,
        JSON.stringify({ alg: k, kid: key.kid, typ: AT }),
        Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(JSON.stringify(claims()))]),
      ),
    );
    add(
      "nested 40 levels",
      await raw(
        key,
        JSON.stringify({ alg: k, kid: key.kid, typ: AT }),
        `${JSON.stringify(claims()).slice(0, -1)},"x":${"[".repeat(40)}${"]".repeat(40)}}`,
      ),
    );
    add("payload not UTF-8", `${h}.${Buffer.from([0x7b, 0xff, 0x7d]).toString("base64url")}.${s}`);
    add("ID-token claim nonce", await signed(key, claims({ nonce: "n" })));
    add("ID-token claim at_hash", await signed(key, claims({ at_hash: "x" })));
    add("sender-constrained (cnf)", await signed(key, claims({ cnf: { jkt: "x" } })));
    add("act without sub", await signed(key, claims({ act: { iss: "x" } })));
    if (k === "ES256") {
      const sig = Buffer.from(s, "base64url");
      const n = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
      const twinS = (n - BigInt(`0x${sig.subarray(32).toString("hex")}`)).toString(16).padStart(64, "0");
      add(
        "valid, the other spelling of the signature (n - s)",
        `${h}.${p}.${Buffer.concat([sig.subarray(0, 32), Buffer.from(twinS, "hex")]).toString("base64url")}`,
      );
      const der = Buffer.concat([
        Buffer.from([0x30, 0x44, 0x02, 0x20]),
        sig.subarray(0, 32),
        Buffer.from([0x02, 0x20]),
        sig.subarray(32),
      ]);
      add("ECDSA signature in DER", `${h}.${p}.${der.toString("base64url")}`);
    }
  }
  return cases;
}

describe("differential: the exchange's classical verifier against jose", () => {
  it("rejects wherever jose rejects; every stricter case is listed with its reason", async () => {
    const keys = {
      rsa: await providerKey("RS256", "rsa-1"),
      rsa2: await providerKey("RS256", "rsa-2"),
      ec: await providerKey("ES256", "ec-1"),
      ed: await providerKey("EdDSA", "ed-1"),
    };
    const cases: [string, string, Awaited<ReturnType<typeof pair>>][] = [];
    const main = await pair([keys.rsa.jwk, keys.rsa2.jwk, keys.ec.jwk, keys.ed.jwk]);
    for (const [name, token] of await corpus(keys)) cases.push([name, token, main]);
    // Key-set shapes: several keys of one algorithm and a token without kid; keys without kid; two keys, one kid.
    cases.push([
      "no kid, several keys of its algorithm (RS256)",
      await signed(keys.rsa, claims(), { kid: undefined }),
      main,
    ]);
    const unnamed = await pair([
      { ...keys.rsa.jwk, kid: undefined },
      { ...keys.ec.jwk, kid: undefined },
    ]);
    cases.push([
      "valid, no kid in token or set (RS256)",
      await signed(keys.rsa, claims(), { kid: undefined }),
      unnamed,
    ]);
    cases.push(["kid in token, none in the set (RS256)", await signed(keys.rsa, claims()), unnamed]);
    const shared = await pair([keys.rsa.jwk, { ...keys.rsa2.jwk, kid: "rsa-1" }]);
    cases.push(["two keys with one kid (RS256)", await signed(keys.rsa, claims()), shared]);

    const stricter: string[] = [];
    const looser: string[] = [];
    for (const [name, token, verifiers] of cases) {
      const a = await verifiers.ours(token);
      const b = await verifiers.theirs(token);
      if (!b.ok && a.ok) looser.push(`${name}: jose ${b.why}`);
      if (!a.ok && b.ok) stricter.push(`${name}: exchange ${a.why}`);
      if (name.startsWith("valid")) expect(a, name).toEqual({ ok: true, why: "" });
    }
    expect(looser, "tokens jose rejects and the exchange accepts").toEqual([]);
    const unexplained = stricter.filter((line) => !Object.keys(STRICTER).some((name) => line.startsWith(`${name} (`)));
    expect(unexplained, "stricter cases without a reason in STRICTER").toEqual([]);
    console.info(
      `differential: ${cases.length} cases (${cases.filter(([n]) => n.startsWith("valid")).length} valid); stricter than jose in ${stricter.length}:\n  ${stricter.join("\n  ")}`,
    );
    expect(cases.length).toBeGreaterThan(200);
  });

  it(`agrees on seeded mutations over the whole base64url alphabet (FUZZ_SEED=${FUZZ_SEED})`, async () => {
    const random = prng(FUZZ_SEED);
    const keys = [
      await providerKey("RS256", "rsa-1"),
      await providerKey("ES256", "ec-1"),
      await providerKey("EdDSA", "ed-1"),
    ];
    const verifiers = await pair(keys.map((key) => key.jwk));
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.";
    let compared = 0;
    for (const key of keys) {
      const valid = await signed(key, claims());
      for (let i = 0; i < 300; i++) {
        const at = random.int(valid.length);
        const token = `${valid.slice(0, at)}${random.from(alphabet, 1)}${valid.slice(at + 1)}`;
        if (token === valid) continue;
        const a = await verifiers.ours(token);
        const b = await verifiers.theirs(token);
        expect(a.ok && !b.ok, `accepted here, rejected by jose: ${token}`).toBe(false);
        expect(a.ok, `a mutated token was accepted: ${token}`).toBe(false);
        compared++;
      }
    }
    expect(compared).toBeGreaterThan(800);
  });
});
