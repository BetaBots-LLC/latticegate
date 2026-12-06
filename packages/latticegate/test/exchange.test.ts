// latticegate/exchange: verifying a provider's classical token and minting an
// ML-DSA access token. Algorithm confusion, token-kind confusion per preset,
// claim ownership, the exp cap, scopes, the isolation of classical keys from
// the post-quantum verifiers, and a seeded randomized test over mutated
// provider tokens. No network: every provider is a fake JWK Set endpoint with
// keys made by WebCrypto.

import { describe, expect, it } from "vitest";
import { createAuthenticator } from "../dist/auth.js";
import { createClassicalKeySet, parseJsonObject } from "../dist/classical.js";
import {
  auth0,
  clerk,
  createTokenExchange,
  OWNED_CLAIMS,
  oidc,
  supabase,
  type TokenExchangeOptions,
  UPSTREAM_CLAIM,
  type Upstream,
} from "../dist/exchange.js";
import { requireAuth } from "../dist/hono.js";
import { createRemoteJwkSet } from "../dist/jwks.js";
import { jwk, jwt, LatticegateError } from "../dist/node.js";
import {
  AUTH0,
  b64,
  CLERK,
  fakeJwks,
  hmacToken,
  mintingKey,
  NOW,
  NOW_MS,
  type ProviderKey,
  providerKey,
  publicKeyEncodings,
  SUPABASE,
  sign,
  signature,
} from "./exchange-helpers.js";
import { FUZZ_SEED, prng, rejects } from "./kit-helpers.js";

const EDGE = "https://edge.example.com";

/** One RSA, one P-256 and one Ed25519 provider key, made once. */
const keys = {
  rsa: providerKey("RS256", "ins_rsa"),
  rsaOther: providerKey("RS256", "ins_other"),
  ec: providerKey("ES256", "sb_ec"),
  ed: providerKey("EdDSA", "ed_1"),
};

interface Setup {
  readonly key: ProviderKey;
  readonly provider: ReturnType<typeof fakeJwks>;
  readonly exchange: ReturnType<typeof createTokenExchange>;
  readonly errors: LatticegateError[];
  readonly token: (claims?: Record<string, unknown>, header?: Record<string, unknown>) => Promise<string>;
}

async function setup(
  preset: "clerk" | "auth0" | "supabase" | "oidc-es256" | "oidc-eddsa",
  options: Partial<TokenExchangeOptions> = {},
  published?: ProviderKey[] | (() => unknown),
): Promise<Setup> {
  const key =
    preset === "clerk" || preset === "auth0" ? await keys.rsa : preset === "oidc-eddsa" ? await keys.ed : await keys.ec;
  const provider = fakeJwks(published ?? [key]);
  const upstream: Upstream =
    preset === "clerk"
      ? clerk({ frontendApi: CLERK.frontendApi, authorizedParties: [CLERK.party] })
      : preset === "auth0"
        ? auth0({ domain: AUTH0.domain, audience: AUTH0.audience })
        : preset === "supabase"
          ? supabase({ projectUrl: SUPABASE.projectUrl })
          : oidc({
              issuer: "https://idp.example.com",
              jwksUri: "https://idp.example.com/jwks",
              algorithms: [preset === "oidc-eddsa" ? "EdDSA" : "ES256"],
              audience: "api://orders",
            });
  const errors: LatticegateError[] = [];
  const exchange = createTokenExchange({
    upstream,
    issuer: EDGE,
    key: await mintingKey(),
    audiences: ["orders-api", "billing-api"],
    fetch: provider.fetch,
    now: () => NOW_MS,
    onError: (error) => errors.push(error),
    ...options,
  });
  const defaults =
    preset === "clerk"
      ? CLERK.claims
      : preset === "auth0"
        ? AUTH0.claims
        : preset === "supabase"
          ? SUPABASE.claims
          : (extra: Record<string, unknown> = {}) => ({
              iss: "https://idp.example.com",
              sub: "u1",
              aud: "api://orders",
              iat: NOW,
              exp: NOW + 600,
              ...extra,
            });
  // oidc() requires typ at+jwt by default (RFC 9068 access tokens).
  const typed = preset.startsWith("oidc") ? { typ: "at+jwt" } : {};
  return {
    key,
    provider,
    exchange,
    errors,
    token: (claims, header) => sign(key, { ...defaults(), ...claims }, { ...typed, ...header }),
  };
}

const exchanged = (s: Setup, token: string, audience = "orders-api", scope?: string) =>
  s.exchange.exchange(token, { audience, ...(scope === undefined ? {} : { scope }) });

/** Verifies a minted token as a service would, with the exchange's JWK Set. */
const verifyMinted = async (s: Setup, token: string, audience = "orders-api") =>
  jwt.verify(token, await s.exchange.jwks(), {
    algorithms: ["ML-DSA-65"],
    issuer: EDGE,
    audience,
    typ: "at+jwt",
    currentDate: new Date(NOW_MS),
  });

describe("presets accept their provider's tokens", () => {
  for (const preset of ["clerk", "auth0", "supabase", "oidc-es256", "oidc-eddsa"] as const) {
    it(`${preset}: a valid token is exchanged for an ML-DSA access token that requireAuth accepts`, async () => {
      const s = await setup(preset);
      await s.exchange.ready();
      const result = await exchanged(s, await s.token());
      expect(result.tokenType).toBe("Bearer");
      expect(result.issuedTokenType).toBe("urn:ietf:params:oauth:token-type:access_token");
      expect(result.audience).toBe("orders-api");
      const { claims, header } = await verifyMinted(s, result.accessToken);
      expect(header.typ).toBe("at+jwt");
      expect(claims.iss).toBe(EDGE);
      expect(claims.aud).toBe("orders-api");
      expect(claims.iat).toBe(NOW);
      expect(typeof claims.jti).toBe("string");
      expect(claims[UPSTREAM_CLAIM]).toEqual({ iss: s.exchange.upstream.issuer, alg: s.key.alg });
      // By default nothing of the provider's token but sub is copied.
      expect(Object.keys(claims).sort()).toEqual(["aud", "exp", "iat", "iss", "jti", UPSTREAM_CLAIM, "sub"].sort());
      expect(s.errors).toEqual([]);
      // A real service with default settings accepts it.
      const auth = createAuthenticator({ issuer: EDGE, audience: "orders-api", keys: await s.exchange.jwks() });
      expect((await auth.authenticate({ authorization: `Bearer ${result.accessToken}` })).claims.sub).toBe(
        result.subject,
      );
    });
  }

  it("presets describe what they accept and where the keys are", () => {
    const c = clerk({ frontendApi: "https://clerk.example.com", authorizedParties: ["https://app.example.com"] });
    expect(c).toMatchObject({
      provider: "clerk",
      issuer: "https://clerk.example.com",
      jwksUri: "https://clerk.example.com/.well-known/jwks.json",
      algorithms: ["RS256"],
    });
    const a = auth0({ domain: "example.us.auth0.com", audience: "https://api.example.com" });
    expect(a).toMatchObject({
      issuer: "https://example.us.auth0.com/",
      jwksUri: "https://example.us.auth0.com/.well-known/jwks.json",
      algorithms: ["RS256"],
    });
    const sb = supabase({ projectUrl: "https://abcdefghijklmnopqrst.supabase.co" });
    expect(sb).toMatchObject({
      issuer: "https://abcdefghijklmnopqrst.supabase.co/auth/v1",
      jwksUri: "https://abcdefghijklmnopqrst.supabase.co/auth/v1/.well-known/jwks.json",
      algorithms: ["ES256", "RS256"],
    });
    for (const u of [c, a, sb]) {
      expect(Object.isFrozen(u)).toBe(true);
      expect(u.accepts.length).toBeGreaterThan(20);
    }
  });
});

describe("algorithm confusion", () => {
  it("an HS256 token keyed with the provider's RSA public key, in every common encoding, is refused", async () => {
    for (const preset of ["clerk", "auth0", "supabase"] as const) {
      const s = await setup(preset, {}, [await keys.rsa, await keys.ec]);
      const claims = preset === "clerk" ? CLERK.claims() : preset === "auth0" ? AUTH0.claims() : SUPABASE.claims();
      for (const target of [await keys.rsa, await keys.ec]) {
        for (const [encoding, secret] of Object.entries(await publicKeyEncodings(target))) {
          for (const hash of ["SHA-256", "SHA-384", "SHA-512"] as const) {
            const alg = `HS${hash.slice(4)}`;
            const token = await hmacToken(secret, claims, { alg, kid: target.kid, typ: "JWT" }, hash);
            const error = await rejects(exchanged(s, token), "ERR_JWT_ALGORITHM_NOT_ALLOWED");
            expect(error.message, encoding).toContain("shared secret");
          }
        }
      }
      expect(s.provider.calls, "an HMAC token never makes the provider's keys be fetched").toBe(0);
    }
  });

  it("Supabase: an HS256 token says to switch the project to asymmetric signing keys", async () => {
    const s = await setup("supabase");
    const token = await hmacToken(new TextEncoder().encode("super-secret-jwt-token"), SUPABASE.claims(), {
      alg: "HS256",
      typ: "JWT",
    });
    const error = await rejects(exchanged(s, token), "ERR_JWT_ALGORITHM_NOT_ALLOWED");
    expect(error.message).toContain("asymmetric JWT signing keys");
  });

  it("Supabase: a project that publishes no key (still on HS256) is refused with the same advice", async () => {
    const s = await setup("supabase", {}, () => ({ keys: [] }));
    const error = await rejects(exchanged(s, await s.token()), "ERR_JWKS_INVALID");
    expect(error.message).toContain("asymmetric JWT signing keys");
    expect(s.exchange.failure(error).status).toBe(503);
  });

  it("alg none, with and without a signature, in any spelling, is refused", async () => {
    const s = await setup("auth0");
    const claims = b64(AUTH0.claims());
    for (const alg of ["none", "None", "NONE", "nOnE"]) {
      const header = b64({ alg, typ: "JWT" });
      await rejects(exchanged(s, `${header}.${claims}.`), "ERR_JWT_MALFORMED");
      await rejects(exchanged(s, `${header}.${claims}.${b64("x")}`), "ERR_JWT_ALGORITHM_NOT_ALLOWED");
    }
    expect(s.provider.calls).toBe(0);
  });

  it("RS256 where only ES256 is allowed, and ES256 where only RS256 is, are refused before any key is fetched", async () => {
    const onlyEs = await setup("oidc-es256");
    const rsa = await keys.rsa;
    const rsToken = await sign(rsa, { iss: "https://idp.example.com", sub: "u", aud: "api://orders", exp: NOW + 60 });
    await rejects(exchanged(onlyEs, rsToken), "ERR_JWT_ALGORITHM_NOT_ALLOWED");
    const onlyRs = await setup("clerk");
    const ecToken = await sign(await keys.ec, CLERK.claims());
    await rejects(exchanged(onlyRs, ecToken), "ERR_JWT_ALGORITHM_NOT_ALLOWED");
    // Other algorithms a confused verifier might map onto these keys.
    for (const alg of [
      "PS256",
      "RS384",
      "RS512",
      "ES384",
      "ES512",
      "ES256K",
      "EdDSA",
      "Ed25519",
      "ML-DSA-65",
      "RSA1_5",
    ]) {
      await rejects(exchanged(onlyRs, await sign(rsa, CLERK.claims(), { alg })), "ERR_JWT_ALGORITHM_NOT_ALLOWED");
    }
    expect(onlyEs.provider.calls + onlyRs.provider.calls).toBe(0);
  });

  it("an attacker's key named in jwk, jku, x5u or x5c is never used or fetched", async () => {
    const s = await setup("clerk");
    const attacker = await providerKey("RS256", "attacker");
    const embedded = {
      jwk: attacker.jwk,
      jku: "https://attacker.example/jwks.json",
      x5u: "https://attacker.example/cert.pem",
      x5c: ["MIIB"],
    };
    for (const [name, value] of Object.entries(embedded)) {
      // The attacker's own kid: no such key at the provider.
      await rejects(exchanged(s, await sign(attacker, CLERK.claims(), { [name]: value })), "ERR_JWT_KEY_NOT_FOUND");
      // The provider's kid: the attacker's signature does not verify with the provider's key.
      await rejects(
        exchanged(s, await sign({ ...attacker, kid: "ins_rsa" }, CLERK.claims(), { [name]: value })),
        "ERR_JWT_SIGNATURE_INVALID",
      );
    }
    expect(new Set(s.provider.urls)).toEqual(new Set([`${CLERK.frontendApi}/.well-known/jwks.json`]));
  });

  it("the kid of another provider's key is not found, and causes at most one refetch per cool-down", async () => {
    const s = await setup("clerk");
    const other = await keys.rsaOther;
    for (let i = 0; i < 5; i++) {
      await rejects(exchanged(s, await sign(other, CLERK.claims())), "ERR_JWT_KEY_NOT_FOUND");
    }
    expect(s.provider.calls).toBe(2); // the first fetch, and one refetch for the unknown kid
  });

  it("a 1024-bit RSA key in the provider's set is never used; a set of only weak keys is refused", async () => {
    const weak = await providerKey("RS256", "weak", { bits: 1024 });
    const strong = await keys.rsa;
    const s = await setup("clerk", {}, [weak, strong]);
    await rejects(exchanged(s, await sign(weak, CLERK.claims())), "ERR_JWT_KEY_NOT_FOUND");
    await exchanged(s, await sign(strong, CLERK.claims()));
    const only = await setup("clerk", {}, [weak]);
    const error = await rejects(exchanged(only, await sign(weak, CLERK.claims())), "ERR_JWKS_INVALID");
    expect(error.message).toContain("1024 bits");
  });

  it("an EC key on another curve, and a JWK whose alg or curve disagrees with its type, are never used", async () => {
    const p384 = await providerKey("ES256", "p384", { curve: "P-384" });
    const ec = await keys.ec;
    const rsa = await keys.rsa;
    const lying = [
      p384,
      { ...rsa, kid: "rsa-says-es256", jwk: { ...rsa.jwk, kid: "rsa-says-es256", alg: "ES256" } },
      { ...ec, kid: "ec-says-rs256", jwk: { ...ec.jwk, kid: "ec-says-rs256", alg: "RS256" } },
      { ...ec, kid: "ec-says-p384", jwk: { ...ec.jwk, kid: "ec-says-p384", crv: "P-384" } },
      { ...rsa, kid: "rsa-enc", jwk: { ...rsa.jwk, kid: "rsa-enc", use: "enc" } },
      { ...rsa, kid: "rsa-sign-only", jwk: { ...rsa.jwk, kid: "rsa-sign-only", key_ops: ["sign"] } },
      { ...rsa, kid: "rsa-e3", jwk: { ...rsa.jwk, kid: "rsa-e3", e: "Aw" } },
    ];
    const s = await setup("supabase", {}, [...lying, ec]);
    for (const key of lying) {
      // Signed with the right private key for its kid, so only the JWK's own fields refuse it.
      await rejects(exchanged(s, await sign(key, SUPABASE.claims())), "ERR_JWT_KEY_NOT_FOUND");
    }
    await exchanged(s, await sign(ec, SUPABASE.claims()));
  });

  it("private or symmetric key material anywhere in the provider's set refuses the whole set", async () => {
    const rsa = await keys.rsa;
    const exported = (await crypto.subtle.exportKey(
      "jwk",
      (
        (await crypto.subtle.generateKey(
          {
            name: "RSASSA-PKCS1-v1_5",
            modulusLength: 2048,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-256",
          },
          true,
          ["sign"],
        )) as CryptoKeyPair
      ).privateKey,
    )) as Record<string, unknown>;
    for (const extra of [
      { ...exported, kid: "leaked" },
      { kty: "oct", k: "c2VjcmV0", kid: "hmac" },
      { ...rsa.jwk, kid: "only-d", d: "AQAB" },
    ]) {
      const s = await setup("clerk", {}, () => ({ keys: [rsa.jwk, extra] }));
      const error = await rejects(exchanged(s, await sign(rsa, CLERK.claims())), "ERR_JWKS_INVALID");
      expect(error.message).toContain("private or symmetric key material");
      expect(error.message).not.toContain(String(exported.d).slice(0, 20));
    }
  });

  it("a set with duplicate member names or two usable keys with one kid is refused", async () => {
    const rsa = await keys.rsa;
    const duplicate = `{"keys":[${JSON.stringify(rsa.jwk).replace('"kid":', '"kid":"x","kid":')}]}`;
    const s = await setup("clerk", {}, () => JSON.parse("{}"));
    s.provider.answer = () => new Response(duplicate, { headers: { "content-type": "application/json" } });
    await rejects(exchanged(s, await sign(rsa, CLERK.claims())), "ERR_JWKS_INVALID");
    const twice = await setup("clerk", {}, () => ({ keys: [rsa.jwk, { ...rsa.jwk }] }));
    await rejects(exchanged(twice, await sign(rsa, CLERK.claims())), "ERR_JWKS_INVALID");
  });

  it("the JOSE envelope is checked strictly", async () => {
    const s = await setup("clerk");
    const good = await s.token();
    const [h = "", p = "", sig = ""] = good.split(".");
    const cases: [string, string][] = [
      [`${good}.`, "ERR_JWT_MALFORMED"],
      [`${h}.${p}.${sig}.${sig}.${sig}`, "ERR_JWT_MALFORMED"], // JWE shape
      [`${h}.${p}`, "ERR_JWT_MALFORMED"],
      [`${h}=.${p}.${sig}`, "ERR_JWT_MALFORMED"], // padding
      [`${h}.${p}.${sig}=`, "ERR_JWT_MALFORMED"],
      [`${h.replace(/-/g, "+")}+.${p}.${sig}`, "ERR_JWT_MALFORMED"], // base64, not base64url
      [`.${p}.${sig}`, "ERR_JWT_MALFORMED"],
      [`${h}..${sig}`, "ERR_JWT_MALFORMED"],
      [`${b64("[1]")}.${p}.${sig}`, "ERR_JWT_MALFORMED"],
      [`${b64('{"alg":"RS256","alg":"RS256"}')}.${p}.${sig}`, "ERR_JWT_MALFORMED"],
      [`${b64('{"alg":"RS256","a\\u006cg":"RS256"}')}.${p}.${sig}`, "ERR_JWT_MALFORMED"],
      [`${h}.${b64('{"sub":"a","sub":"b"}')}.${sig}`, "ERR_JWT_MALFORMED"],
      [`${b64({ alg: "RS256", kid: "ins_rsa", crit: ["exp"] })}.${p}.${sig}`, "ERR_JWT_CRITICAL_HEADER"],
      [`${b64({ alg: "RS256", kid: "ins_rsa", b64: false, crit: ["b64"] })}.${p}.${sig}`, "ERR_JWT_CRITICAL_HEADER"],
      [`${b64({ alg: "RS256", kid: "ins_rsa", b64: true })}.${p}.${sig}`, "ERR_JWT_UNENCODED_PAYLOAD"],
      [`${b64({ alg: "RS256", kid: 7 })}.${p}.${sig}`, "ERR_JWT_MALFORMED"],
      [`${b64({ alg: "RS256", kid: "ins_rsa", typ: "at+jwt" })}.${p}.${sig}`, "ERR_JWT_TYPE_MISMATCH"],
      [`${b64({ alg: "RS256", kid: "ins_rsa", typ: 1 })}.${p}.${sig}`, "ERR_JWT_TYPE_MISMATCH"],
      [`${b64({ kid: "ins_rsa" })}.${p}.${sig}`, "ERR_JWT_MALFORMED"],
      ["x".repeat(16_385), "ERR_JWT_TOO_LARGE"],
      [`${b64(`{${'"a":['.repeat(40)}${"]".repeat(40)}}`)}.${p}.${sig}`, "ERR_JWT_MALFORMED"],
      [`${Buffer.from([0x7b, 0xff, 0x7d]).toString("base64url")}.${p}.${sig}`, "ERR_JWT_MALFORMED"],
    ];
    for (const [token, code] of cases) await rejects(exchanged(s, token), code);
    // The provider's typ ("JWT", any case, with or without application/) and no typ are fine.
    for (const typ of ["JWT", "jwt", "application/JWT", undefined]) {
      const token = await s.token({}, typ === undefined ? { typ: undefined } : { typ });
      await exchanged(s, token);
    }
  });

  it("parseJsonObject refuses duplicate names at any depth and accepts what JSON.parse accepts", () => {
    expect(parseJsonObject('{"a":{"b":1,"b":2}}')).toBeUndefined();
    expect(parseJsonObject('{"a":[{"x":1},{"x":2}]}')).toEqual({ a: [{ x: 1 }, { x: 2 }] });
    expect(parseJsonObject('{"a":"\\"}","b":1}')).toEqual({ a: '"}', b: 1 });
    expect(parseJsonObject('{"\\u0061":1,"a":2}')).toBeUndefined();
    expect(parseJsonObject(' { "a" : 1e3 , "b" : [ true , false , null ] } ')).toEqual({
      a: 1000,
      b: [true, false, null],
    });
    for (const bad of ["", "{", "[]", "1", '{"a":1,}', '{"a" 1}', '{"a":1}x', '{"a":01}', "{'a':1}"]) {
      expect(parseJsonObject(bad), bad).toBeUndefined();
    }
    // Linear time: a megabyte of nested arrays and long strings parses quickly.
    const big = `{"a":[${Array.from({ length: 50_000 }, (_, i) => `"${"x".repeat(10)}${i}"`).join(",")}]}`;
    const started = performance.now();
    expect(parseJsonObject(big)).toBeDefined();
    expect(performance.now() - started).toBeLessThan(500);
  });
});

describe("token-kind confusion, per preset", () => {
  it("Auth0: an ID token (aud = client ID), a token for another API, an HS256 API, no typ, the issuer without its slash", async () => {
    const s = await setup("auth0");
    const idToken = await s.token({ aud: "my_client_id", nonce: "n-0S6_WzA2Mj", name: "Jane" });
    await rejects(exchanged(s, idToken), "ERR_JWT_AUDIENCE_MISMATCH");
    await rejects(exchanged(s, await s.token({ aud: "https://billing.example.com" })), "ERR_JWT_AUDIENCE_MISMATCH");
    await rejects(exchanged(s, await s.token({ aud: "https://api.example.com/" })), "ERR_JWT_AUDIENCE_MISMATCH");
    await rejects(exchanged(s, await s.token({ aud: undefined })), "ERR_JWT_MISSING_CLAIM");
    await rejects(exchanged(s, await s.token({ aud: [1] })), "ERR_JWT_INVALID_CLAIM");
    await rejects(exchanged(s, await s.token({}, { typ: undefined })), "ERR_JWT_TYPE_MISMATCH");
    await rejects(exchanged(s, await s.token({ iss: "https://example.us.auth0.com" })), "ERR_JWT_UNKNOWN_ISSUER");
    const hs = await hmacToken(new Uint8Array(32), AUTH0.claims(), { alg: "HS256", typ: "JWT" });
    expect((await rejects(exchanged(s, hs), "ERR_JWT_ALGORITHM_NOT_ALLOWED")).message).toContain("RS256");
    // Both access token profiles are accepted, with aud a string or an array.
    await exchanged(s, await s.token({ aud: AUTH0.audience }, { typ: "at+jwt" }));
    await exchanged(s, await s.token({ client_id: "my_client_id", jti: "j" }, { typ: "at+jwt" }));
  });

  it("Clerk: no azp, an azp not in authorizedParties, a JWT-template token, a pending session", async () => {
    const s = await setup("clerk");
    await rejects(exchanged(s, await s.token({ azp: undefined })), "ERR_JWT_MISSING_CLAIM");
    await rejects(exchanged(s, await s.token({ azp: "https://evil.example.com" })), "ERR_JWT_AUDIENCE_MISMATCH");
    await rejects(exchanged(s, await s.token({ azp: "https://app.example.com/" })), "ERR_JWT_AUDIENCE_MISMATCH");
    await rejects(exchanged(s, await s.token({ azp: ["https://app.example.com"] })), "ERR_JWT_INVALID_CLAIM");
    await rejects(exchanged(s, await s.token({ sid: undefined, v: undefined })), "ERR_EXCHANGE_TOKEN_KIND");
    const pending = await rejects(exchanged(s, await s.token({ sts: "pending" })), "ERR_EXCHANGE_TOKEN_KIND");
    expect(pending.message).toContain("pending");
    await rejects(exchanged(s, await s.token({ iss: "https://clerk.example.com/" })), "ERR_JWT_UNKNOWN_ISSUER");
    await exchanged(s, await s.token({ sts: "active" }));
  });

  it("Supabase: API keys, service_role, OAuth-client tokens and the anon audience are refused", async () => {
    const s = await setup("supabase");
    await rejects(
      exchanged(s, await s.token({ role: "service_role", session_id: undefined, ref: "abcdefghijklmnopqrst" })),
      "ERR_EXCHANGE_TOKEN_KIND",
    );
    await rejects(exchanged(s, await s.token({ role: "anon" })), "ERR_EXCHANGE_TOKEN_KIND");
    await rejects(exchanged(s, await s.token({ client_id: "9a8b7c6d" })), "ERR_EXCHANGE_TOKEN_KIND");
    await rejects(exchanged(s, await s.token({ aud: "anon" })), "ERR_JWT_AUDIENCE_MISMATCH");
    await rejects(
      exchanged(s, await s.token({ iss: "https://abcdefghijklmnopqrst.supabase.co" })),
      "ERR_JWT_UNKNOWN_ISSUER",
    );
    // Anonymous users are refused unless allowed (finding F11b).
    await rejects(exchanged(s, await s.token({ is_anonymous: true })), "ERR_EXCHANGE_TOKEN_KIND");
    const anonymous = await setup("supabase", {
      upstream: supabase({ projectUrl: SUPABASE.projectUrl, allowAnonymous: true }),
    });
    await exchanged(anonymous, await anonymous.token({ is_anonymous: true }));
    // A token without session_id but otherwise a user's (role authenticated) is refused too.
    await rejects(exchanged(s, await s.token({ session_id: undefined })), "ERR_EXCHANGE_TOKEN_KIND");
  });

  it("oidc: typ at+jwt is required by default; untyped tokens only with allowUntypedTokens (finding F3)", async () => {
    const s = await setup("oidc-es256");
    for (const typ of ["logout+jwt", "secevent+jwt", "dpop+jwt", "id_token+jwt", "JOSE", "JWT", undefined]) {
      await rejects(exchanged(s, await s.token({}, { typ })), "ERR_JWT_TYPE_MISMATCH");
    }
    await exchanged(s, await s.token({}, { typ: "application/AT+JWT" }));
    const untyped = await setup("oidc-es256", {
      upstream: oidc({
        issuer: "https://idp.example.com",
        jwksUri: "https://idp.example.com/jwks",
        algorithms: ["ES256"],
        audience: ["api://orders"],
        allowUntypedTokens: true,
      }),
    });
    await exchanged(untyped, await untyped.token({}, { typ: "JWT" }));
    await exchanged(untyped, await untyped.token({}, { typ: undefined }));
    await exchanged(untyped, await untyped.token({}, { typ: "at+jwt" }));
    await rejects(exchanged(untyped, await untyped.token({}, { typ: "logout+jwt" })), "ERR_JWT_TYPE_MISMATCH");
    // An ID token whose aud is the configured value (a client ID by mistake) is still refused by its claims.
    for (const name of ["nonce", "at_hash", "c_hash", "s_hash"]) {
      await rejects(
        exchanged(untyped, await untyped.token({ [name]: "x" }, { typ: "JWT" })),
        "ERR_EXCHANGE_TOKEN_KIND",
      );
    }
    const custom = await setup("oidc-es256", {
      upstream: oidc({
        issuer: "https://idp.example.com",
        jwksUri: "https://idp.example.com/jwks",
        algorithms: ["ES256"],
        audience: "api://orders",
        typ: "application/okta-internal-at+jwt",
      }),
    });
    await exchanged(custom, await custom.token({}, { typ: "okta-internal-at+jwt" }));
    await rejects(exchanged(custom, await custom.token({}, { typ: "at+jwt" })), "ERR_JWT_TYPE_MISMATCH");
  });
});

describe("claims", () => {
  it("exp in the past, missing, a string or not finite; nbf and iat in the future; sub missing", async () => {
    const s = await setup("auth0");
    await rejects(exchanged(s, await s.token({ exp: NOW - 61 })), "ERR_JWT_EXPIRED");
    // Within the clock tolerance the provider token is valid, but a minted token never outlives it.
    await rejects(exchanged(s, await s.token({ exp: NOW - 30 })), "ERR_JWT_EXPIRED");
    await rejects(exchanged(s, await s.token({ exp: NOW })), "ERR_JWT_EXPIRED");
    await rejects(exchanged(s, await s.token({ exp: undefined })), "ERR_JWT_MISSING_CLAIM");
    await rejects(exchanged(s, await s.token({ exp: String(NOW + 60) })), "ERR_JWT_INVALID_CLAIM");
    await rejects(exchanged(s, await s.token({ exp: null })), "ERR_JWT_INVALID_CLAIM");
    const header = b64({ alg: "RS256", kid: "ins_rsa", typ: "JWT" });
    const huge = b64(JSON.stringify(AUTH0.claims()).replace(`"exp":${NOW + 86_400}`, '"exp":1e999'));
    await rejects(
      exchanged(s, `${header}.${huge}.${await signature(s.key, `${header}.${huge}`)}`),
      "ERR_JWT_INVALID_CLAIM",
    );
    await rejects(exchanged(s, await s.token({ nbf: NOW + 61 })), "ERR_JWT_NOT_YET_VALID");
    await exchanged(s, await s.token({ nbf: NOW + 59 }));
    await rejects(exchanged(s, await s.token({ iat: NOW + 61 })), "ERR_JWT_ISSUED_IN_FUTURE");
    await rejects(exchanged(s, await s.token({ sub: undefined })), "ERR_JWT_MISSING_CLAIM");
    for (const sub of ["", 42, "x".repeat(513)]) {
      await rejects(exchanged(s, await s.token({ sub })), "ERR_JWT_INVALID_CLAIM");
    }
  });

  it("the minted exp is never later than the provider token's exp, nor than now + expiresIn", async () => {
    const s = await setup("auth0", { expiresIn: 300 });
    for (const remaining of [1, 2, 59, 299.9, 300, 301, 86_400, 10 ** 12]) {
      const result = await exchanged(s, await s.token({ exp: NOW + remaining }));
      const { claims } = await verifyMinted(s, result.accessToken);
      expect(claims.exp).toBeLessThanOrEqual(NOW + remaining);
      expect(claims.exp).toBeLessThanOrEqual(NOW + 300);
      expect(claims.exp).toBe(Math.min(NOW + 300, Math.floor(NOW + remaining)));
      expect(result.expiresAt).toBe(claims.exp);
      expect(result.expiresIn).toBe((claims.exp as number) - NOW);
    }
  });

  it("mapClaims adds claims but cannot set any claim the exchange owns", async () => {
    for (const name of OWNED_CLAIMS) {
      const s = await setup("auth0", { mapClaims: () => ({ org: "acme", [name]: "x" }) });
      const error = await rejects(exchanged(s, await s.token()), "ERR_CONFIGURATION");
      expect(error.message).toContain(JSON.stringify(name));
      expect(s.exchange.failure(error).status).toBe(500);
    }
    const s = await setup("auth0", {
      mapClaims: (claims) => ({ org: claims.org_id ?? "none", permissions: ["read:orders"] }),
    });
    const { claims } = await verifyMinted(s, (await exchanged(s, await s.token({ org_id: "org_9" }))).accessToken);
    expect(claims).toMatchObject({ org: "org_9", permissions: ["read:orders"], sub: AUTH0.claims().sub });
    expect(claims.iss).toBe(EDGE);
  });

  it("mapClaims must return a small plain object; when it throws, the subject is refused", async () => {
    for (const [mapClaims, code] of [
      [() => [1, 2], "ERR_CONFIGURATION"],
      [() => null, "ERR_CONFIGURATION"],
      [() => new Map(), "ERR_CONFIGURATION"],
      [() => ({ big: "x".repeat(5000) }), "ERR_CONFIGURATION"],
      [() => ({ n: 1n }), "ERR_CONFIGURATION"],
      [
        () => {
          throw new Error("user is banned");
        },
        "ERR_EXCHANGE_DENIED",
      ],
      [async () => Promise.reject(new Error("no")), "ERR_EXCHANGE_DENIED"],
    ] as const) {
      const s = await setup("auth0", { mapClaims: mapClaims as never });
      const error = await rejects(exchanged(s, await s.token()), code);
      if (code === "ERR_EXCHANGE_DENIED") expect(s.exchange.failure(error).body.error).toBe("invalid_request");
    }
  });

  it("scopes: nothing by default, only what is requested, never outside the policy", async () => {
    const none = await setup("auth0");
    const unscoped = await exchanged(none, await none.token());
    expect(unscoped.scope).toBeUndefined();
    expect((await verifyMinted(none, unscoped.accessToken)).claims.scope).toBeUndefined();
    await rejects(exchanged(none, await none.token(), "orders-api", "read:orders"), "ERR_EXCHANGE_SCOPE");

    const fixed = await setup("auth0", { scopes: ["orders:read", "orders:write"] });
    const granted = await exchanged(fixed, await fixed.token(), "orders-api", "orders:read");
    expect(granted.scope).toBe("orders:read");
    expect((await verifyMinted(fixed, granted.accessToken)).claims.scope).toBe("orders:read");
    await rejects(exchanged(fixed, await fixed.token(), "orders-api", "orders:read admin"), "ERR_EXCHANGE_SCOPE");
    for (const malformed of [" orders:read", "orders:read ", "orders:read  orders:write", 'a"b', "a\\b", "é", "a\tb"]) {
      await rejects(exchanged(fixed, await fixed.token(), "orders-api", malformed), "ERR_EXCHANGE_SCOPE");
    }
    expect((await exchanged(fixed, await fixed.token(), "orders-api", "orders:read orders:read")).scope).toBe(
      "orders:read",
    );

    // Per subject: only the scopes the provider granted (an Auth0 token's scope claim).
    const passThrough = await setup("auth0", {
      scopes: (claims) => (typeof claims.scope === "string" ? claims.scope.split(" ") : []),
    });
    await exchanged(passThrough, await passThrough.token({ scope: "read:orders" }), "orders-api", "read:orders");
    await rejects(
      exchanged(passThrough, await passThrough.token({ scope: "read:orders" }), "orders-api", "write:orders"),
      "ERR_EXCHANGE_SCOPE",
    );
    const broken = await setup("auth0", { scopes: () => ["has space"] });
    await rejects(exchanged(broken, await broken.token(), "orders-api", "x"), "ERR_EXCHANGE_DENIED");
    const throwing = await setup("auth0", {
      scopes: () => {
        throw new Error("lookup failed");
      },
    });
    await rejects(exchanged(throwing, await throwing.token(), "orders-api", "x"), "ERR_EXCHANGE_DENIED");
  });

  it("audiences: one per token, from the allow-list only", async () => {
    const s = await setup("auth0");
    await rejects(exchanged(s, await s.token(), "payments-api"), "ERR_EXCHANGE_TARGET");
    await rejects(s.exchange.exchange(await s.token()), "ERR_EXCHANGE_TARGET"); // two configured: name one
    const billing = await exchanged(s, await s.token(), "billing-api");
    await verifyMinted(s, billing.accessToken, "billing-api");
    await rejects(verifyMinted(s, billing.accessToken, "orders-api"), "ERR_JWT_AUDIENCE_MISMATCH");
    const single = await setup("auth0", { audiences: ["orders-api"] });
    expect((await single.exchange.exchange(await single.token())).audience).toBe("orders-api");
    await rejects(
      single.exchange.exchange(await single.token(), { audience: ["orders-api"] as never }),
      "ERR_EXCHANGE_TARGET",
    );
    await rejects(
      single.exchange.exchange(await single.token(), { audiences: ["orders-api"] } as never),
      "ERR_INVALID_ARGUMENT",
    );
  });
});

describe("isolation: classical keys never reach the post-quantum verifiers", () => {
  it("jwt.verify and createAuthenticator refuse the exchange's classical key set by name", async () => {
    const rsa = await keys.rsa;
    const classical = createClassicalKeySet(
      "https://clerk.example.com/.well-known/jwks.json",
      { fetch: fakeJwks([rsa]).fetch },
      ["RS256"],
      "",
    );
    const token = await sign(rsa, CLERK.claims());
    const error = await rejects(
      jwt.verify(token, classical as never, {
        algorithms: ["ML-DSA-65"],
        issuer: CLERK.frontendApi,
        anyAudience: true,
      }),
      "ERR_CONFIGURATION",
    );
    expect(error.message).toContain("classical");
    expect(() =>
      createAuthenticator({ issuer: CLERK.frontendApi, audience: "x", keys: classical as never }),
    ).toThrowError(/classical/);
  });

  it("the provider's classical JWK Set, static or remote, verifies nothing", async () => {
    const rsa = await keys.rsa;
    const ec = await keys.ec;
    const set = { keys: [rsa.jwk, ec.jwk] };
    const token = await sign(rsa, CLERK.claims());
    for (const publicKeys of [set, JSON.stringify(set), [rsa.jwk], rsa.jwk]) {
      await expect(
        jwt.verify(token, publicKeys as never, {
          algorithms: ["ML-DSA-65"],
          issuer: CLERK.frontendApi,
          anyAudience: true,
        }),
      ).rejects.toBeInstanceOf(LatticegateError);
    }
    const remote = createRemoteJwkSet("https://clerk.example.com/.well-known/jwks.json", {
      fetch: async () => Response.json(set),
    });
    await rejects(
      jwt.verify(token, remote, { algorithms: ["ML-DSA-65"], issuer: CLERK.frontendApi, anyAudience: true }),
      "ERR_JWKS_INVALID",
    );
    const auth = createAuthenticator({ issuer: CLERK.frontendApi, anyAudience: true, keys: set as never });
    await expect(auth.authenticate({ authorization: `Bearer ${token}` })).rejects.toBeInstanceOf(LatticegateError);
  });

  it("the provider's token never passes requireAuth; the minted token does, with default settings", async () => {
    const s = await setup("clerk");
    const upstreamToken = await s.token();
    const minted = (await exchanged(s, upstreamToken)).accessToken;
    const edgeJwks = await s.exchange.jwksResponse();
    const jwksText = await edgeJwks.text();
    const { Hono } = await import("hono");
    const serve = (issuer: string, jwksUri: string, body: string) =>
      new Hono()
        .use(
          "/*",
          requireAuth({
            issuer,
            audience: "orders-api",
            keys: createRemoteJwkSet(jwksUri, {
              fetch: async () => new Response(body, { headers: { "content-type": "application/json" } }),
            }),
          }),
        )
        .get("/orders", (c) => c.json({ sub: c.get("auth").claims.sub }));
    const service = serve(EDGE, `${EDGE}/.well-known/jwks.json`, jwksText);
    const ok = await service.request("/orders", { headers: { authorization: `Bearer ${minted}` } });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ sub: CLERK.claims().sub });
    expect((await service.request("/orders", { headers: { authorization: `Bearer ${upstreamToken}` } })).status).toBe(
      401,
    );
    // Even a service misconfigured with the provider's issuer and keys refuses the provider's token: the
    // provider's set has no ML-DSA key, so the service cannot load it (503) and never verifies the token.
    const confused = serve(
      CLERK.frontendApi,
      `${CLERK.frontendApi}/.well-known/jwks.json`,
      JSON.stringify({ keys: [s.key.jwk] }),
    );
    const refused = await confused.request("/orders", { headers: { authorization: `Bearer ${upstreamToken}` } });
    expect(refused.status).toBe(503);
  });
});

describe("configuration", () => {
  const base = async (): Promise<TokenExchangeOptions> => ({
    upstream: clerk({ frontendApi: CLERK.frontendApi, authorizedParties: [CLERK.party] }),
    issuer: EDGE,
    key: await mintingKey(),
    audiences: ["orders-api"],
  });

  it("every mistake throws ERR_CONFIGURATION at once, naming what to change", async () => {
    const ok = await base();
    const cases: [Record<string, unknown>, RegExp][] = [
      [{ upstream: { provider: "clerk", issuer: "x", jwksUri: "https://x", algorithms: ["RS256"] } }, /made by clerk/],
      [{ issuer: "" }, /issuer is required/],
      [{ issuer: CLERK.frontendApi }, /must differ/],
      [{ key: undefined }, /key is missing/],
      [{ audiences: [] }, /audiences is required/],
      [{ audiences: ["a", "a"] }, /each once/],
      [{ expiresIn: 86_401 }, /between 1 and 86400/],
      [{ expiresIn: "1h" }, /between 1 and 86400/],
      [{ clockTolerance: 601 }, /between 0 and 600/],
      [{ scopes: ["a b"] }, /scope names/],
      [{ mapClaims: {} }, /mapClaims must be a function/],
      [{ audience: "orders-api" }, /did you mean audiences/],
      [{ algorithms: ["RS256"] }, /upstream preset/],
      [{ subject: "x" }, /not an option/],
    ];
    for (const [change, message] of cases) {
      expect(
        () => createTokenExchange({ ...ok, ...change } as never),
        JSON.stringify(Object.keys(change)),
      ).toThrowError(message);
      try {
        createTokenExchange({ ...ok, ...change } as never);
      } catch (error) {
        expect((error as LatticegateError).code).toBe("ERR_CONFIGURATION");
      }
    }
  });

  it("presets refuse wrong options", () => {
    const throws = (f: () => unknown, message: RegExp) => expect(f).toThrowError(message);
    throws(() => clerk({ frontendApi: "http://clerk.example.com", authorizedParties: ["https://a.example"] }), /https/);
    throws(
      () => clerk({ frontendApi: "https://clerk.example.com/x", authorizedParties: ["https://a.example"] }),
      /origin/,
    );
    throws(
      () => clerk({ frontendApi: "https://clerk.example.com", authorizedParties: [] }),
      /authorizedParties is required/,
    );
    throws(
      () => clerk({ frontendApi: "https://clerk.example.com", authorizedParties: ["https://a.example/"] }),
      /origin/,
    );
    throws(
      () => clerk({ frontendApi: "https://c.example", authorizedParties: ["x"], secretKey: "sk" } as never),
      /no Clerk secret/,
    );
    throws(() => auth0({ domain: "https://example.auth0.com", audience: "a" }), /without https/);
    throws(() => auth0({ domain: "example.auth0.com/x", audience: "a" }), /without https/);
    throws(() => auth0({ domain: "example.auth0.com", audience: "" }), /Identifier/);
    throws(() => auth0({ domain: "example.auth0.com", audience: "a", clientId: "c" } as never), /API Identifier/);
    throws(() => supabase({ projectUrl: "https://x.supabase.co/auth/v1" }), /origin/);
    throws(() => supabase({ projectUrl: "https://x.supabase.co", jwtSecret: "s" } as never), /HS256/);
    for (const algorithms of [[], ["HS256"], ["none"], ["PS256"], ["RS256", "HS256"], "RS256"]) {
      throws(
        () => oidc({ issuer: "i", jwksUri: "https://i.example/j", algorithms: algorithms as never, audience: "a" }),
        /HMAC/,
      );
    }
    throws(() => oidc({ issuer: "i", jwksUri: "http://i.example/j", algorithms: ["RS256"], audience: "a" }), /https/);
    throws(
      () => oidc({ issuer: "i", jwksUri: "https://i.example/j", algorithms: ["RS256"], audience: [] }),
      /audience/,
    );
    // Loopback http is allowed for local development.
    expect(oidc({ issuer: "i", jwksUri: "http://127.0.0.1:9/j", algorithms: ["RS256"], audience: "a" }).jwksUri).toBe(
      "http://127.0.0.1:9/j",
    );
  });

  it("a key that is not a usable ML-DSA private JWK makes ready() reject and is reported at once", async () => {
    const errors: LatticegateError[] = [];
    const rsa = await keys.rsa;
    const exchange = createTokenExchange({
      ...(await base()),
      key: JSON.stringify(rsa.jwk),
      onError: (error) => errors.push(error),
    });
    await rejects(exchange.ready(), "ERR_CONFIGURATION");
    await rejects(exchange.exchange(await sign(rsa, CLERK.claims())), "ERR_CONFIGURATION");
    expect(errors[0]?.code).toBe("ERR_CONFIGURATION");
    const publicOnly = createTokenExchange({
      ...(await base()),
      key: (await jwk.toPublic(await mintingKey())) as never,
    });
    await rejects(publicOnly.ready(), "ERR_CONFIGURATION");
  });

  it("an exchange with a provider outage answers 503 with Retry-After, then recovers after the cool-down", async () => {
    let now = NOW_MS;
    const s = await setup("clerk", { now: () => now });
    s.provider.answer = () => new Response("down", { status: 502 });
    const error = await rejects(exchanged(s, await s.token()), "ERR_JWKS_UNAVAILABLE");
    const failure = s.exchange.failure(error);
    expect(failure.status).toBe(503);
    expect(failure.body.error).toBe("temporarily_unavailable");
    expect(Number(failure.headers["retry-after"])).toBeGreaterThan(0);
    s.provider.answer = undefined;
    await rejects(exchanged(s, await s.token()), "ERR_JWKS_UNAVAILABLE"); // inside the cool-down: not retried
    expect(s.provider.calls).toBe(1);
    now += 31_000;
    await exchanged(s, await s.token({ exp: NOW + 600, iat: NOW + 31 }));
  });
});

describe("randomized: mutated provider tokens", () => {
  it(`are never accepted and always fail with a LatticegateError (FUZZ_SEED=${FUZZ_SEED})`, async () => {
    const random = prng(FUZZ_SEED);
    const setups = [await setup("clerk"), await setup("auth0"), await setup("supabase")];
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.=+/ \t"{}:,';
    let rounds = 0;
    for (const s of setups) {
      const valid = await s.token();
      const [h = "", p = "", sig = ""] = valid.split(".");
      const header = JSON.parse(Buffer.from(h, "base64url").toString()) as Record<string, unknown>;
      const claims = JSON.parse(Buffer.from(p, "base64url").toString()) as Record<string, unknown>;
      const mutations: (() => string)[] = [
        () => {
          const i = random.int(valid.length);
          return `${valid.slice(0, i)}${random.from(alphabet, 1)}${valid.slice(i + 1)}`;
        },
        () => valid.slice(0, random.int(valid.length)),
        () => {
          // Cut a multiple of four characters from the signature: still canonical base64url.
          const cut = 4 * (1 + random.int(Math.floor(sig.length / 4)));
          return `${h}.${p}.${sig.slice(0, sig.length - cut)}`;
        },
        () =>
          `${h}.${p}.${random.from("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", sig.length)}`,
        () => {
          const names = Object.keys(claims);
          const name = names[random.int(names.length)] ?? "sub";
          const values = [undefined, null, 0, -1, NOW + 1e9, "x", [], {}, true, `${claims[name]}x`];
          return `${h}.${b64({ ...claims, [name]: values[random.int(values.length)] })}.${sig}`;
        },
        () => {
          const names = ["alg", "kid", "typ", "crit", "b64", "jwk", "jku"];
          const name = names[random.int(names.length)] ?? "alg";
          const values = [undefined, "none", "HS256", "RS256", "ES256", "EdDSA", "", ["exp"], false, 1];
          return `${b64({ ...header, [name]: values[random.int(values.length)] })}.${p}.${sig}`;
        },
        () => [p, h, sig].join("."),
        () => `${h}.${p}.${sig}.${random.from(alphabet, random.int(20))}`,
        () => random.from(alphabet, random.int(400)),
      ];
      for (let i = 0; i < 400; i++) {
        const mutate = mutations[random.int(mutations.length)] as () => string;
        const token = mutate();
        if (token === valid) continue;
        rounds++;
        let outcome: unknown;
        try {
          outcome = await exchanged(s, token);
        } catch (error) {
          outcome = error;
        }
        if (!(outcome instanceof LatticegateError)) {
          throw new Error(
            `a mutated token was accepted or failed without a LatticegateError: ${JSON.stringify(token)}`,
          );
        }
        expect(outcome.code).not.toBe("ERR_INTERNAL");
        expect(outcome.message).not.toContain(sig.slice(0, 40));
      }
    }
    expect(rounds).toBeGreaterThan(1000);
  });
});
