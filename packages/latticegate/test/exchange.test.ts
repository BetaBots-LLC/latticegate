// latticegate/exchange: verifying a provider's classical token and minting an
// ML-DSA access token, where a case needs code. The cases that are a request
// and an answer (algorithm confusion, token-kind confusion per preset, claims,
// the exp cap, scopes, audiences, claim ownership, configuration mistakes, an
// outage) are in the file shared with the Rust crate,
// crates/tower/tests/exchange-cases/cases.json, run by exchange-cases.test.ts.
// Here: minted tokens accepted by a real service on the real clock, the strict
// JSON parser, mapClaims as a function, the isolation of classical keys from
// the post-quantum verifiers, options only TypeScript can get wrong, and a
// seeded randomized test over mutated provider tokens. No network: every
// provider is a fake JWK Set endpoint with keys made by WebCrypto.

import { describe, expect, it } from "vitest";
import { createAuthenticator } from "../dist/auth.js";
import { createClassicalKeySet, parseJsonObject } from "../dist/classical.js";
import {
  auth0,
  clerk,
  createTokenExchange,
  oidc,
  supabase,
  type TokenExchangeOptions,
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
  mintingKey,
  NOW,
  NOW_MS,
  type ProviderKey,
  providerKey,
  SUPABASE,
  sign,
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
    it(`${preset}: after ready(), a minted token passes a real service with its default settings, on the real clock`, async () => {
      const s = await setup(preset);
      await s.exchange.ready();
      const result = await exchanged(s, await s.token());
      expect(s.errors).toEqual([]);
      const auth = createAuthenticator({ issuer: EDGE, audience: "orders-api", keys: await s.exchange.jwks() });
      expect((await auth.authenticate({ authorization: `Bearer ${result.accessToken}` })).claims.sub).toBe(
        result.subject,
      );
    });
  }

  it("preset descriptions are frozen", () => {
    const c = clerk({ frontendApi: "https://clerk.example.com", authorizedParties: ["https://app.example.com"] });
    const a = auth0({ domain: "example.us.auth0.com", audience: "https://api.example.com" });
    const sb = supabase({ projectUrl: "https://abcdefghijklmnopqrst.supabase.co" });
    for (const u of [c, a, sb]) {
      expect(Object.isFrozen(u)).toBe(true);
      expect(Object.isFrozen(u.algorithms)).toBe(true);
    }
  });
});

describe("the strict JSON parser", () => {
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

describe("claims", () => {
  it("mapClaims is a function of the provider token's claims", async () => {
    const s = await setup("auth0", {
      mapClaims: (claims) => ({ org: claims.org_id ?? "none", permissions: ["read:orders"] }),
    });
    const { claims } = await verifyMinted(s, (await exchanged(s, await s.token({ org_id: "org_9" }))).accessToken);
    expect(claims).toMatchObject({ org: "org_9", permissions: ["read:orders"], sub: AUTH0.claims().sub });
    expect(claims.iss).toBe(EDGE);
  });

  it("mapClaims must return a plain object; a rejected promise refuses the subject", async () => {
    for (const [mapClaims, code] of [
      [() => [1, 2], "ERR_CONFIGURATION"],
      [() => null, "ERR_CONFIGURATION"],
      [() => new Map(), "ERR_CONFIGURATION"],
      [() => ({ n: 1n }), "ERR_CONFIGURATION"],
      [async () => Promise.reject(new Error("no")), "ERR_EXCHANGE_DENIED"],
    ] as const) {
      const s = await setup("auth0", { mapClaims: mapClaims as never });
      const error = await rejects(exchanged(s, await s.token()), code);
      if (code === "ERR_EXCHANGE_DENIED") expect(s.exchange.failure(error).body.error).toBe("invalid_request");
    }
  });

  it("audiences: a minted token for one service is refused by another; options of the wrong shape", async () => {
    const s = await setup("auth0");
    const billing = await exchanged(s, await s.token(), "billing-api");
    await verifyMinted(s, billing.accessToken, "billing-api");
    await rejects(verifyMinted(s, billing.accessToken, "orders-api"), "ERR_JWT_AUDIENCE_MISMATCH");
    const single = await setup("auth0", { audiences: ["orders-api"] });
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
    // The mistakes Rust can make too are shared cases (cases.json, exchangeConfig).
    const cases: [Record<string, unknown>, RegExp][] = [
      [{ upstream: { provider: "clerk", issuer: "x", jwksUri: "https://x", algorithms: ["RS256"] } }, /made by clerk/],
      [{ key: undefined }, /key is missing/],
      [{ expiresIn: "1h" }, /between 1 and 86400/],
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
