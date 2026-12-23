// latticegate/auth: the framework-neutral authenticator. The adapter kit of
// latticegate/testing (checkAdapter) through every request shape it
// accepts, then its defaults, options and failure mapping.

import { describe, expect, it, vi } from "vitest";
import { type AuthenticatorOptions, createAuthenticator } from "../dist/auth.js";
import { createRemoteJwkSet } from "../dist/jwks.js";
import { jwk, jwt, LatticegateError, policy } from "../dist/node.js";
import { createMemorySessionStore, createSessionManager } from "../dist/session.js";
import type { AdapterAnswer, AdapterRequest } from "../dist/testing.js";
import { AUDIENCE, adapterKit, fixture, ISSUER, JWKS_URL, rejects } from "./kit-helpers.js";

type Pairs = readonly (readonly [string, string])[];

const SCOPES = ["orders:read"] as const;

const setup = async (extra: Partial<AuthenticatorOptions> = {}) => {
  const f = await fixture();
  const errors: LatticegateError[] = [];
  const auth = createAuthenticator({
    issuer: ISSUER,
    audience: AUDIENCE,
    keys: f.keys,
    scopes: SCOPES,
    onError: (error) => {
      errors.push(error);
    },
    ...extra,
  } as AuthenticatorOptions);
  return { f, auth, errors };
};

describe("every request shape gets the same answers: the adapter kit", () => {
  const shapes: [
    string,
    (request: AdapterRequest) => Parameters<ReturnType<typeof createAuthenticator>["authenticate"]>[0],
  ][] = [
    [
      "a Fetch Request",
      ({ method, path, headers }) =>
        new Request(`https://api.example${path}`, { method, headers: new Headers(headers) }),
    ],
    ["Fetch Headers", ({ headers }) => new Headers(headers)],
    [
      "a Node.js request (headersDistinct)",
      ({ headers: pairs }: { headers: Pairs }) => {
        const distinct: Record<string, string[]> = {};
        for (const [k, v] of pairs) distinct[k] = [...(distinct[k] ?? []), v];
        // Node.js keeps only the first Authorization header in req.headers.
        const headers = Object.fromEntries(Object.entries(distinct).map(([k, v]) => [k, v[0]]));
        return { headers, headersDistinct: distinct };
      },
    ],
    [
      "a plain header object",
      ({ headers: pairs }: { headers: Pairs }) => {
        const record: Record<string, string | string[]> = {};
        for (const [k, v] of pairs) {
          const name = k === "authorization" ? "Authorization" : k;
          const existing = record[name];
          record[name] = existing === undefined ? v : [...(Array.isArray(existing) ? existing : [existing]), v];
        }
        return record;
      },
    ],
  ];
  for (const [name, make] of shapes) {
    it(name, async () => {
      const { options, check } = await adapterKit();
      const auth = createAuthenticator(options);
      // The authenticator keeps its result nowhere: what a route would receive is what it resolves to.
      await check(async (request): Promise<AdapterAnswer> => {
        try {
          const result = await auth.authenticate(make(request));
          return { status: 200, headers: {}, body: { user: result.claims.sub }, auth: result };
        } catch (error) {
          const { status, headers, body } = auth.failure(error);
          return { status, headers, body, auth: undefined };
        }
      });
    });
  }
});

describe("defaults", () => {
  it("accepts what the pq-web profile allows for verification today: ML-DSA-44 and ML-DSA-65, not ML-DSA-87", async () => {
    const summary = await policy.describe("pq-web");
    expect([...summary.signatures.allowed].sort()).toEqual(["ML-DSA-44", "ML-DSA-65"]);
    const keys = await Promise.all((["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const).map((a) => jwk.generate(a)));
    const set = await jwk.keySet(await Promise.all(keys.map((k) => jwk.toPublic(k))));
    const auth = createAuthenticator({ issuer: ISSUER, audience: AUDIENCE, keys: set });
    const strict = createAuthenticator({ issuer: ISSUER, audience: AUDIENCE, keys: set, profile: "cnsa2-strict" });
    for (const [key, accepted] of [
      [keys[0], true],
      [keys[1], true],
      [keys[2], false],
    ] as const) {
      if (key === undefined) throw new Error("no key");
      const token = await jwt.sign({ iss: ISSUER, sub: "a", aud: AUDIENCE }, key, { type: "at+jwt" });
      const result = auth.authenticate({ authorization: `Bearer ${token}` });
      if (accepted) expect((await result).algorithm).toBe(key.alg);
      else await rejects(result, "ERR_JWT_ALGORITHM_NOT_ALLOWED");
      // The cnsa2-strict profile turns the decision around: ML-DSA-87 only.
      const strictResult = strict.authenticate({ authorization: `Bearer ${token}` });
      if (key.alg === "ML-DSA-87") expect((await strictResult).algorithm).toBe("ML-DSA-87");
      else await rejects(strictResult, "ERR_JWT_ALGORITHM_NOT_ALLOWED");
    }
  });

  it("follows a custom profile (TOML) as well as the built-in ones", async () => {
    const keys = await Promise.all((["ML-DSA-65", "ML-DSA-87"] as const).map((a) => jwk.generate(a)));
    const set = await jwk.keySet(await Promise.all(keys.map((k) => jwk.toPublic(k))));
    const toml = (await import("node:fs")).readFileSync(
      new URL("../../../crates/policy/profiles/pq-web.toml", import.meta.url),
      "utf8",
    );
    const custom = createAuthenticator({ issuer: ISSUER, audience: AUDIENCE, keys: set, profile: { toml } });
    const [k65, k87] = keys;
    if (k65 === undefined || k87 === undefined) throw new Error("no key");
    const sign = (key: typeof k65) => jwt.sign({ iss: ISSUER, sub: "a", aud: AUDIENCE }, key, { type: "at+jwt" });
    expect((await custom.authenticate({ authorization: `Bearer ${await sign(k65)}` })).algorithm).toBe("ML-DSA-65");
    await rejects(custom.authenticate({ authorization: `Bearer ${await sign(k87)}` }), "ERR_JWT_ALGORITHM_NOT_ALLOWED");
    const broken = createAuthenticator({
      issuer: ISSUER,
      audience: AUDIENCE,
      keys: set,
      profile: { toml: "schema = 1" },
    });
    const error = await broken.authenticate({ authorization: `Bearer ${await sign(k65)}` }).catch((e: unknown) => e);
    expect((error as LatticegateError).code).toBe("ERR_PROFILE_INVALID");
    expect(broken.failure(error).status).toBe(500);
  });

  it("requires typ at+jwt unless told otherwise, and clockTolerance is passed on", async () => {
    const key = await jwk.generate();
    const keys = await jwk.toPublic(key);
    const plain = await jwt.sign({ iss: ISSUER, sub: "a", aud: AUDIENCE }, key);
    const mismatch = await rejects(
      createAuthenticator({ issuer: ISSUER, audience: AUDIENCE, keys }).authenticate({
        authorization: `Bearer ${plain}`,
      }),
      "ERR_JWT_TYPE_MISMATCH",
    );
    // Item 12: the message says what to do.
    expect(mismatch.message).toContain("the issuer must issue the kind this service requires");
    expect(mismatch.message).toContain('{ type: "at+jwt" }');
    expect(mismatch.message).toContain("Change the typ option only if this service's configuration is the mistake");
    const jwtTyp = createAuthenticator({ issuer: ISSUER, audience: AUDIENCE, keys, typ: "JWT" });
    expect((await jwtTyp.authenticate({ authorization: `Bearer ${plain}` })).claims.sub).toBe("a");
    const now = Math.floor(Date.now() / 1000);
    const late = await jwt.sign({ iss: ISSUER, aud: AUDIENCE, iat: now - 400, exp: now - 100 }, key, {
      type: "at+jwt",
    });
    await rejects(
      createAuthenticator({ issuer: ISSUER, audience: AUDIENCE, keys }).authenticate({
        authorization: `Bearer ${late}`,
      }),
      "ERR_JWT_EXPIRED",
    );
    const lenient = createAuthenticator({ issuer: ISSUER, audience: AUDIENCE, keys, clockTolerance: 200 });
    expect((await lenient.authenticate({ authorization: `Bearer ${late}` })).claims.aud).toBe(AUDIENCE);
  });

  it("returns the scopes, and accepts an audience list or anyAudience", async () => {
    const { f } = await setup();
    const token = await jwt.sign(
      { iss: ISSUER, sub: "a", scope: "orders:read  orders:write", aud: ["billing", AUDIENCE] },
      f.privateKey,
      { type: "at+jwt" },
    );
    const auth = createAuthenticator({ issuer: ISSUER, audience: ["x", AUDIENCE], keys: f.keys });
    const result = await auth.authenticate({ authorization: `Bearer ${token}` });
    expect(result.scopes).toEqual(["orders:read", "orders:write"]);
    expect(Object.isFrozen(result)).toBe(true);
    const any = createAuthenticator({ issuer: ISSUER, anyAudience: true, keys: f.keys });
    expect(
      (
        await any.authenticate({
          authorization: `Bearer ${await jwt.sign({ iss: ISSUER, aud: "whatever" }, f.privateKey, { type: "at+jwt" })}`,
        })
      ).claims.aud,
    ).toBe("whatever");
  });

  it("a scope claim that is not a string is an invalid token when scopes are required (401, as latticegate-tower)", async () => {
    const { f, auth } = await setup();
    // The issuer refuses to sign such a claim; a token from elsewhere can still carry it.
    const token = await jwt.sign({ iss: ISSUER, aud: AUDIENCE, sub: "a", scope: ["orders:read"] }, f.privateKey, {
      type: "at+jwt",
    });
    const error = await rejects(auth.authenticate({ authorization: `Bearer ${token}` }), "ERR_JWT_INVALID_CLAIM");
    expect(error.message).toContain("RFC 9068");
    expect(auth.failure(error)).toMatchObject({
      status: 401,
      headers: { "www-authenticate": 'Bearer error="invalid_token"' },
    });
    const noScopes = createAuthenticator({ issuer: ISSUER, audience: AUDIENCE, keys: f.keys });
    expect((await noScopes.authenticate({ authorization: `Bearer ${token}` })).scopes).toEqual([]);
  });

  it("jwksUri is a remote set with the defaults; static keys work without any fetch", async () => {
    const { f } = await setup();
    const fetchSpy = vi.fn(async () => f.issuer.jwksResponse());
    vi.stubGlobal("fetch", fetchSpy);
    try {
      const auth = createAuthenticator({ issuer: ISSUER, audience: AUDIENCE, jwksUri: JWKS_URL });
      const token = await f.issuer.sign({ sub: "a" });
      expect((await auth.authenticate({ authorization: `Bearer ${token}` })).claims.sub).toBe("a");
      expect(fetchSpy).toHaveBeenCalledTimes(1);
      const failure = auth.failure(new LatticegateError("ERR_JWKS_UNAVAILABLE", "down", "unavailable"));
      expect(failure.headers["retry-after"]).toBe("30");
    } finally {
      vi.unstubAllGlobals();
    }
    const staticKeys = createAuthenticator({
      issuer: ISSUER,
      audience: AUDIENCE,
      keys: JSON.stringify(await f.issuer.jwks()),
    });
    expect(
      (await staticKeys.authenticate({ authorization: `Bearer ${await f.issuer.sign({ sub: "u" })}` })).issuer,
    ).toBe(ISSUER);
    const slow = createAuthenticator({
      issuer: ISSUER,
      audience: AUDIENCE,
      keys: createRemoteJwkSet(JWKS_URL, { cooldown: 45, fetch: async () => new Response("x", { status: 500 }) }),
    });
    const error = await slow
      .authenticate({ authorization: `Bearer ${await f.issuer.sign({ sub: "u" })}` })
      .catch((e: unknown) => e);
    expect(slow.failure(error)).toMatchObject({ status: 503, headers: { "retry-after": "45" } });
  });

  it("Retry-After is the time until the next fetch attempt is allowed", async () => {
    const { f, auth } = await setup();
    f.endpoint.answer = () => new Response("down", { status: 500 });
    const token = await f.issuer.sign({ sub: "a", scope: "orders:read" });
    const first = await auth.authenticate({ authorization: `Bearer ${token}` }).catch((e: unknown) => e);
    expect(auth.failure(first).headers["retry-after"]).toBe("30");
    f.time.advance(20);
    const later = await auth.authenticate({ authorization: `Bearer ${token}` }).catch((e: unknown) => e);
    expect(auth.failure(later)).toMatchObject({ status: 503, headers: { "retry-after": "10" } });
    f.time.advance(9.5);
    expect(auth.failure(later).headers["retry-after"]).toBe("1");
    expect(f.endpoint.calls).toBe(1);
    // A clock set back does not stretch it: never more than one cool-down.
    f.time.advance(-3600);
    expect(auth.failure(later).headers["retry-after"]).toBe("30");
    const afterStep = await auth.authenticate({ authorization: `Bearer ${token}` }).catch((e: unknown) => e);
    expect(auth.failure(afterStep)).toMatchObject({ status: 503, headers: { "retry-after": "30" } });
    expect(f.endpoint.calls).toBe(1);
  });

  it("names the required scopes in the 403 challenge, and only then", async () => {
    const { f } = await setup();
    const token = await f.issuer.sign({ sub: "a", scope: "orders:read" });
    const both = createAuthenticator({
      issuer: ISSUER,
      audience: AUDIENCE,
      keys: f.keys,
      scopes: ["orders:read", "orders:write"],
    });
    const error = await both.authenticate({ authorization: `Bearer ${token}` }).catch((e: unknown) => e);
    expect(both.failure(error).headers["www-authenticate"]).toBe(
      'Bearer error="insufficient_scope", scope="orders:read orders:write"',
    );
    expect((error as LatticegateError).message).toContain('"orders:write"');
  });
});

describe("onError", () => {
  it("with jwksUri, also gets a refused refetch that no request sees, with request undefined", async () => {
    const { f } = await setup();
    const seen: [string, unknown][] = [];
    let serving: () => Promise<Response> = () => f.issuer.jwksResponse();
    vi.stubGlobal("fetch", () => serving());
    try {
      const auth = createAuthenticator({
        issuer: ISSUER,
        audience: AUDIENCE,
        jwksUri: JWKS_URL,
        onError: (error, request) => {
          seen.push([error.code, request]);
        },
      });
      const valid = await f.issuer.sign({ sub: "a" });
      await auth.authenticate({ authorization: `Bearer ${valid}` });
      serving = async () => Response.json({ keys: [f.privateKey] });
      const forged = {
        authorization: `Bearer ${await jwt.sign({ iss: ISSUER, aud: AUDIENCE }, await jwk.generate(), { type: "at+jwt" })}`,
      };
      await rejects(auth.authenticate(forged), "ERR_JWT_KEY_NOT_FOUND");
      expect(seen).toEqual([
        ["ERR_JWKS_INVALID", undefined],
        ["ERR_JWT_KEY_NOT_FOUND", forged],
      ]);
      expect((await auth.authenticate({ authorization: `Bearer ${valid}` })).claims.sub).toBe("a");
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("receives the LatticegateError and the request; its own failures change nothing", async () => {
    const { f } = await setup();
    const seen: unknown[] = [];
    const request = new Request("https://api.example/", { headers: { authorization: "Basic x" } });
    for (const onError of [
      (error: LatticegateError, req: unknown) => {
        seen.push(error.code, req);
      },
      () => {
        throw new Error("the logger is broken");
      },
      async () => {
        throw new Error("the async logger is broken");
      },
    ]) {
      const auth = createAuthenticator({ issuer: ISSUER, audience: AUDIENCE, keys: f.keys, onError });
      await rejects(auth.authenticate(request), "ERR_BEARER_MISSING");
    }
    expect(seen).toEqual(["ERR_BEARER_MISSING", request]);
  });

  it("an unexpected exception becomes ERR_INTERNAL and a 500 that says nothing", async () => {
    const errors: LatticegateError[] = [];
    const auth = createAuthenticator({
      issuer: ISSUER,
      audience: AUDIENCE,
      keys: createRemoteJwkSet(JWKS_URL, {
        fetch: async () => {
          throw new Error("never reached");
        },
        now: () => {
          throw new TypeError("the clock is broken");
        },
      }),
      onError: (error) => {
        errors.push(error);
      },
    });
    const token = await jwt.sign({ iss: ISSUER, aud: AUDIENCE }, await jwk.generate(), { type: "at+jwt" });
    const error = await auth.authenticate({ authorization: `Bearer ${token}` }).catch((e: unknown) => e);
    expect((error as LatticegateError).code).toBe("ERR_INTERNAL");
    expect(errors.map((e) => e.code)).toEqual(["ERR_INTERNAL"]);
    expect(auth.failure(error)).toEqual({
      status: 500,
      headers: { "cache-control": "no-store" },
      body: { error: "server_error", message: "Internal error." },
    });
    expect(auth.failure("not even an error").status).toBe(500);
  });
});

describe("configuration errors are thrown at once, with what to change", () => {
  const key = jwk.generate();
  const cases: [string, () => Promise<unknown>, RegExp][] = [
    ["no issuer", async () => ({ audience: AUDIENCE, jwksUri: JWKS_URL }), /issuer is required/],
    ["no audience", async () => ({ issuer: ISSUER, jwksUri: JWKS_URL }), /audience is required.*anyAudience/],
    [
      "audience and anyAudience",
      async () => ({ issuer: ISSUER, audience: "a", anyAudience: true, jwksUri: JWKS_URL }),
      /exclude each other/,
    ],
    ["empty audience list", async () => ({ issuer: ISSUER, audience: [], jwksUri: JWKS_URL }), /non-empty/],
    ["no keys", async () => ({ issuer: ISSUER, audience: AUDIENCE }), /jwksUri.*or options\.keys.*is required/],
    [
      "keys and jwksUri",
      async () => ({ issuer: ISSUER, audience: AUDIENCE, jwksUri: JWKS_URL, keys: await jwk.toPublic(await key) }),
      /not both/,
    ],
    [
      "a private key as keys",
      async () => ({ issuer: ISSUER, audience: AUDIENCE, keys: await key }),
      /private key material \(priv\).*jwk\.toPublic/,
    ],
    [
      "a private key in a set",
      async () => ({ issuer: ISSUER, audience: AUDIENCE, keys: JSON.stringify({ keys: [await key] }) }),
      /private key material/,
    ],
    [
      "an HMAC secret as keys",
      async () => ({ issuer: ISSUER, audience: AUDIENCE, keys: { kty: "oct", k: "c2VjcmV0" } }),
      /kty: oct/,
    ],
    [
      "keys that are not JSON",
      async () => ({ issuer: ISSUER, audience: AUDIENCE, keys: "https://id.example.com/jwks" }),
      /use jwksUri for a URL/,
    ],
    [
      "an http jwksUri",
      async () => ({ issuer: ISSUER, audience: AUDIENCE, jwksUri: "http://id.example.com/jwks" }),
      /uses http/,
    ],
    ...["RS256", "ES256", "HS256", "none", "EdDSA"].map((alg): [string, () => Promise<unknown>, RegExp] => [
      `algorithms: [${alg}]`,
      async () => ({ issuer: ISSUER, audience: AUDIENCE, jwksUri: JWKS_URL, algorithms: [alg] }),
      /classical algorithms .* never accepted/,
    ]),
    [
      "empty algorithms",
      async () => ({ issuer: ISSUER, audience: AUDIENCE, jwksUri: JWKS_URL, algorithms: [] }),
      /non-empty array/,
    ],
    [
      "algorithms and profile",
      async () => ({
        issuer: ISSUER,
        audience: AUDIENCE,
        jwksUri: JWKS_URL,
        algorithms: ["ML-DSA-65"],
        profile: "pq-web",
      }),
      /not both/,
    ],
    [
      "an unknown profile",
      async () => ({ issuer: ISSUER, audience: AUDIENCE, jwksUri: JWKS_URL, profile: "pqweb" }),
      /not a built-in profile/,
    ],
    [
      "scopes with spaces",
      async () => ({ issuer: ISSUER, audience: AUDIENCE, jwksUri: JWKS_URL, scopes: ["a b"] }),
      /without spaces/,
    ],
    [
      "clockTolerance in ms",
      async () => ({ issuer: ISSUER, audience: AUDIENCE, jwksUri: JWKS_URL, clockTolerance: 60_000 }),
      /between 0 and 600/,
    ],
    [
      "optional authentication",
      async () => ({ issuer: ISSUER, audience: AUDIENCE, jwksUri: JWKS_URL, credentialsRequired: false }),
      /leave public routes out/,
    ],
    [
      "paths to protect",
      async () => ({ issuer: ISSUER, audience: AUDIENCE, jwksUri: JWKS_URL, paths: ["/api"] }),
      /options\.paths.*framework's own routing.*under\("\/api"\)/,
    ],
    [
      "paths to leave out",
      async () => ({ issuer: ISSUER, audience: AUDIENCE, jwksUri: JWKS_URL, exclude: ["/health"] }),
      /framework's own routing/,
    ],
    [
      "a misspelt option",
      async () => ({ issuer: ISSUER, audience: AUDIENCE, jwksUri: JWKS_URL, scope: ["a"] }),
      /did you mean scopes/,
    ],
    [
      "a token getter",
      async () => ({ issuer: ISSUER, audience: AUDIENCE, jwksUri: JWKS_URL, getToken: () => "x" }),
      /Authorization header only/,
    ],
    [
      "onError not a function",
      async () => ({ issuer: ISSUER, audience: AUDIENCE, jwksUri: JWKS_URL, onError: "log" }),
      /must be a function/,
    ],
  ];
  for (const [name, options, message] of cases) {
    it(name, async () => {
      let caught: unknown;
      try {
        createAuthenticator((await options()) as AuthenticatorOptions);
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(LatticegateError);
      expect((caught as LatticegateError).code).toBe("ERR_CONFIGURATION");
      expect((caught as LatticegateError).message).toMatch(message);
    });
  }

  it("scopes that could inject into WWW-Authenticate are refused when the options are checked", () => {
    for (const scope of ['a"b', "a\\b", "a\r\nX-Injected: 1", "a b", "caf\u00e9", "", 'x", error="none']) {
      let caught: unknown;
      try {
        createAuthenticator({ issuer: ISSUER, audience: AUDIENCE, jwksUri: JWKS_URL, scopes: [scope] });
      } catch (error) {
        caught = error;
      }
      expect((caught as LatticegateError)?.code, JSON.stringify(scope)).toBe("ERR_CONFIGURATION");
    }
  });

  it("a request argument that is not a request is an argument error, answered 500", async () => {
    const { auth } = await setup();
    const error = await auth.authenticate(42 as never).catch((e: unknown) => e);
    expect((error as LatticegateError).code).toBe("ERR_INVALID_ARGUMENT");
    expect(auth.failure(error).status).toBe(500);
  });
});

describe("error messages never carry the token, a cookie value or the session secret", () => {
  it("across authentication and session failures", async () => {
    const { f } = await setup();
    const messages: string[] = [];
    const collect = (error: unknown) => {
      for (let e: unknown = error; e instanceof Error; e = (e as { cause?: unknown }).cause) messages.push(e.message);
    };
    const auth = createAuthenticator({
      issuer: ISSUER,
      audience: AUDIENCE,
      keys: f.keys,
      scopes: ["orders:read"],
      onError: collect,
    });
    const valid = await f.issuer.sign({ sub: "alice", scope: "orders:read" });
    const tokens = [
      valid,
      `${valid.slice(0, -8)}AAAAAAAA`,
      await jwt.sign({ iss: ISSUER, sub: "alice", aud: "billing" }, f.privateKey, { type: "at+jwt" }),
      await f.issuer.sign({ sub: "alice" }),
      await f.issuer.sign({ sub: "alice", scope: "x" }, { currentDate: new Date(Date.now() - 3_600_000) }),
      await jwt.sign({ iss: ISSUER, aud: AUDIENCE }, await jwk.generate(), { type: "at+jwt" }),
    ];
    for (const token of tokens) {
      for (const authorization of [
        `Bearer ${token}`,
        `Bearer ${token} x`,
        `Bearer ${token}, Bearer ${token}`,
        `Basic ${token}`,
      ]) {
        await auth.authenticate({ authorization }).catch(() => undefined);
      }
    }
    const secretText = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
    const sessions = createSessionManager({ secret: secretText, store: createMemorySessionStore() });
    const { setCookie, session } = await sessions.create({ token: valid });
    const cookie = /=([^;]+)/.exec(setCookie)?.[1] ?? "";
    await sessions.destroy(session);
    await sessions.update(session, { token: valid }).catch(collect);
    await sessions.rotate(session).catch(collect);
    await sessions.create({ big: 10n } as never).catch(collect);
    for (const secret of [secretText.slice(0, 40), `${secretText}!`, new Uint8Array(31).fill(9)]) {
      try {
        createSessionManager({ secret, store: createMemorySessionStore() });
      } catch (error) {
        collect(error);
      }
    }
    expect(messages.length).toBeGreaterThan(20);
    const all = messages.join("\n");
    for (const token of tokens) {
      for (let i = 0; i + 24 <= token.length; i += 24) expect(all).not.toContain(token.slice(i, i + 24));
    }
    expect(all).not.toContain(cookie);
    expect(all).not.toContain(cookie.split(".")[2]);
    expect(all).not.toContain(secretText.slice(0, 20));
  });
});

describe("request parsing is linear (finding F2)", () => {
  it("handles 64 KiB Authorization values of every hostile shape quickly, and refuses an over-long one before any work", async () => {
    const { auth } = await setup();
    const shapes = [
      `Bearer${" ".repeat(16_000)}x`,
      `Bearer${" ".repeat(65_536)}x`,
      `a${"\t".repeat(65_536)}b`,
      ", ".repeat(32_768),
      `Bearer x${", Bearer".repeat(8_000)}`,
      `Bearer ${"A".repeat(65_536)}!`,
      `Bearer ${"=".repeat(65_536)}`,
      `${"b".repeat(65_536)} x`,
    ];
    for (const authorization of shapes) {
      const started = performance.now();
      const error = await auth.authenticate({ authorization }).catch((e: unknown) => e);
      expect(error, authorization.slice(0, 30)).toBeInstanceOf(LatticegateError);
      expect(performance.now() - started, authorization.slice(0, 30)).toBeLessThan(50);
    }
    const tooLong = await rejects(
      auth.authenticate({ authorization: `Bearer ${"A".repeat(16_500)}` }),
      "ERR_JWT_TOO_LARGE",
    );
    expect(tooLong.message).toContain("16507 characters");
    expect(auth.failure(tooLong).status).toBe(401);
  });
});

describe("an over-long token is refused before any key fetch, as in latticegate-tower, Go and Python", () => {
  it("answers 401 ERR_JWT_TOO_LARGE while the keys cannot be fetched, and fetches nothing", async () => {
    let fetches = 0;
    const keys = createRemoteJwkSet(JWKS_URL, {
      fetch: async () => {
        fetches += 1;
        throw new Error("connection refused");
      },
    });
    const auth = createAuthenticator({ issuer: ISSUER, audience: AUDIENCE, keys });
    const tooLong = await rejects(
      auth.authenticate({ authorization: `Bearer ${"A".repeat(16_385)}` }),
      "ERR_JWT_TOO_LARGE",
    );
    expect(auth.failure(tooLong).status).toBe(401);
    expect(fetches).toBe(0);
    await rejects(
      jwt.verify("A".repeat(16_385), keys, { issuer: ISSUER, audience: AUDIENCE, algorithms: ["ML-DSA-65"] }),
      "ERR_JWT_TOO_LARGE",
    );
    expect(fetches).toBe(0);
    // At the limit, the token is read, and the keys are needed.
    const unavailable = await rejects(
      auth.authenticate({ authorization: `Bearer ${"A".repeat(16_384)}` }),
      "ERR_JWKS_UNAVAILABLE",
    );
    expect(auth.failure(unavailable).status).toBe(503);
    expect(fetches).toBe(1);
  });
});

describe("the order of the Authorization checks, as in latticegate-tower and the Go middleware", () => {
  it("finds two credentials before it reads the first, and refuses an over-long value before either", async () => {
    const { auth } = await setup();
    for (const [authorization, code] of [
      ["Bearer\tabc, Bearer def", "ERR_BEARER_MULTIPLE"],
      ["Basic x,\tBEARER\ty", "ERR_BEARER_MULTIPLE"],
      ["Basic x, Digest y", "ERR_BEARER_MISSING"],
      ["Basic x, Bearer, Basic y", "ERR_BEARER_MULTIPLE"],
      ["Foo a=b, Bearer=c", "ERR_BEARER_MISSING"],
      ["Bearer\tabc", "ERR_BEARER_MALFORMED"],
      [`Basic ${"a".repeat(16_500)}`, "ERR_JWT_TOO_LARGE"],
    ] as const) {
      await rejects(auth.authenticate({ authorization }), code);
    }
  });
});

describe("start-up checks (finding F5)", () => {
  it("a failed policy evaluation is not kept: a transient failure does not refuse every request until midnight", async () => {
    const { f } = await setup();
    const valid = (await import("node:fs")).readFileSync(
      new URL("../../../crates/policy/profiles/pq-web.toml", import.meta.url),
      "utf8",
    );
    let broken = true;
    const profile = {
      get toml() {
        return broken ? "schema = 1" : valid;
      },
    };
    const auth = createAuthenticator({ issuer: ISSUER, audience: AUDIENCE, keys: f.keys, profile });
    const token = await f.issuer.sign({ sub: "a" });
    const first = await auth.authenticate({ authorization: `Bearer ${token}` }).catch((e: unknown) => e);
    expect((first as LatticegateError).code).toBe("ERR_PROFILE_INVALID");
    expect(auth.failure(first).status).toBe(500);
    broken = false; // the cause goes away the same day
    expect((await auth.authenticate({ authorization: `Bearer ${token}` })).claims.sub).toBe("a");
  });

  it("refuses at creation a remote key set from another copy of the package, and so does jwt.verify", async () => {
    const { f } = await setup();
    const foreign = Object.freeze({ url: JWKS_URL, cooldown: 30, current: async () => f.issuer.jwks() });
    let caught: unknown;
    try {
      createAuthenticator({ issuer: ISSUER, audience: AUDIENCE, keys: foreign as never });
    } catch (error) {
      caught = error;
    }
    expect((caught as LatticegateError).code).toBe("ERR_CONFIGURATION");
    expect((caught as LatticegateError).message).toContain("another copy of latticegate");
    const error = await rejects(
      jwt.verify(await f.issuer.sign({ sub: "u" }), foreign as never, {
        algorithms: ["ML-DSA-65"],
        issuer: ISSUER,
        audience: AUDIENCE,
      }),
      "ERR_INVALID_ARGUMENT",
    );
    expect(error.message).toContain("npm ls latticegate");
  });
});

describe("a configuration that would refuse every request is reported at start-up (U1)", () => {
  it("static keys that the profile's algorithms never fit: onError at creation, ready() rejects, requests get the same error", async () => {
    const key = await jwk.generate("ML-DSA-65");
    const seen: [string, unknown][] = [];
    const auth = createAuthenticator({
      issuer: ISSUER,
      audience: AUDIENCE,
      keys: await jwk.toPublic(key),
      profile: "cnsa2-strict",
      onError: (error, request) => {
        seen.push([error.code, request]);
      },
    });
    const error = await rejects(auth.ready(), "ERR_CONFIGURATION");
    expect(error.message).toMatch(
      /options\.keys are for ML-DSA-65, but the cnsa2-strict profile accepts only ML-DSA-87/,
    );
    expect(seen).toContainEqual(["ERR_CONFIGURATION", undefined]);
    const token = await jwt.sign({ iss: ISSUER, aud: AUDIENCE }, key, { type: "at+jwt" });
    const answer = await auth.authenticate({ authorization: `Bearer ${token}` }).catch((e: unknown) => e);
    expect((answer as LatticegateError).message).toBe(error.message);
    expect(auth.failure(answer).status).toBe(500);
  });

  it("explicit algorithms that the static keys never fit throw at creation", async () => {
    const keys = await jwk.toPublic(await jwk.generate("ML-DSA-65"));
    let caught: unknown;
    try {
      createAuthenticator({ issuer: ISSUER, audience: AUDIENCE, keys, algorithms: ["ML-DSA-87"] });
    } catch (error) {
      caught = error;
    }
    expect((caught as LatticegateError).code).toBe("ERR_CONFIGURATION");
    expect((caught as LatticegateError).message).toContain("every token would be refused");
    expect(() =>
      createAuthenticator({ issuer: ISSUER, audience: AUDIENCE, keys, algorithms: ["ML-DSA-65", "ML-DSA-87"] }),
    ).not.toThrow();
  });

  it("ready() resolves for a working configuration, and each adapter's middleware has it", async () => {
    const { f } = await setup();
    await expect(
      createAuthenticator({ issuer: ISSUER, audience: AUDIENCE, keys: f.keys }).ready(),
    ).resolves.toBeUndefined();
    const { requireAuth: honoAuth } = await import("../dist/hono.js");
    const { requireAuth: expressAuth } = await import("../dist/express.js");
    const { requireAuth: fastifyAuth } = await import("../dist/fastify.js");
    const { requireAuth: startAuth } = await import("../dist/tanstack-start.js");
    const bad = {
      issuer: ISSUER,
      audience: AUDIENCE,
      keys: await jwk.toPublic(await jwk.generate("ML-DSA-65")),
      profile: "cnsa2-strict" as const,
    };
    for (const make of [honoAuth, expressAuth, fastifyAuth, startAuth]) {
      await rejects(make(bad).ready(), "ERR_CONFIGURATION");
      await expect(make({ issuer: ISSUER, audience: AUDIENCE, keys: f.keys }).ready()).resolves.toBeUndefined();
    }
  });
});
