// Review item P8: no error message recommends weakening a check as its first
// advice. The shared helpers (rejects, rejectsWith, the onError collector of
// the 35 request cases) scan every refusal the suite asserts; this file tests
// the scanner itself and triggers each message that names such an option.

import { describe, expect, it, vi } from "vitest";
import { createAuthenticator } from "../dist/auth.js";
import { auth0, createTokenExchange, supabase } from "../dist/exchange.js";
import { createRemoteJwkSet } from "../dist/jwks.js";
import { jwk, jwt, type LatticegateError } from "../dist/node.js";
import { createTestIssuer } from "../dist/testing.js";
import { weakeningAdvice } from "./advice.js";
import { AUTH0, providerKey, SUPABASE, sign } from "./exchange-helpers.js";

const thrown = async (call: () => unknown): Promise<LatticegateError> => {
  try {
    await call();
  } catch (error) {
    return error as LatticegateError;
  }
  throw new Error("expected a refusal");
};

describe("the advice scanner", () => {
  it("finds a weakening option given as the first advice, and accepts it as a conditional alternative", () => {
    for (const bad of [
      "http is refused except for loopback hosts; if you must, the option is dangerouslyAllowHttp: true",
      "the token is a machine-to-machine token; set allowClientCredentials: true in auth0() if services may receive them",
      "token is not intended for this audience; set anyAudience: true",
      "the redirect was refused: set allowRedirects: true",
      "options.anyAudence is not an option this function supports, so nothing would check it; did you mean anyAudience?",
      'algorithm "ML-DSA-44" is not allowed; add it to the algorithms option if you expect it',
      "token type (typ header) is not the one the typ option requires; issue access tokens with typ at+jwt, or set the typ option to the type your issuer uses",
    ]) {
      expect(weakeningAdvice(bad), bad).toBeDefined();
    }
    for (const good of [
      "options.anyAudience must be true or false",
      "options.audience and anyAudience: true exclude each other; name the audience",
      "options.anyAudence is not an option this function supports, so nothing would check it; did you mean anyAudience? Only if you really mean to accept tokens issued for any audience",
      'options.audience is required: the aud value that names this API, such as "orders-api" (or anyAudience: true, only if the issuer issues tokens for this API alone)',
      "the token was issued for another API; send a token for this one. Only if this service's configuration is the mistake, set allowAnonymous: true",
    ]) {
      expect(weakeningAdvice(good), good).toBeUndefined();
    }
  });
});

describe("every message that names a weakening option names it as a conditional alternative", () => {
  it("remote JWK Sets: http, redirects, unknown options", async () => {
    const messages: string[] = [];
    messages.push((await thrown(() => createRemoteJwkSet("http://id.example.com/jwks"))).message);
    messages.push(
      (await thrown(() => createRemoteJwkSet("https://id.example.com/jwks", { allowHttp: true } as never))).message,
    );
    messages.push(
      (await thrown(() => createRemoteJwkSet("https://id.example.com/jwks", { insecure: true } as never))).message,
    );
    messages.push(
      (await thrown(() => createRemoteJwkSet("https://id.example.com/jwks", { staleIfError: 60 } as never))).message,
    );
    const redirected = createRemoteJwkSet("https://id.example.com/jwks", {
      fetch: async () => new Response(null, { status: 302, headers: { location: "https://id.example.com/keys" } }),
    });
    messages.push((await thrown(() => redirected.current())).message);
    const fetchFails = createRemoteJwkSet("https://id.example.com/jwks", {
      fetch: async () => {
        throw new TypeError("fetch failed: redirect mode is set to error");
      },
    });
    messages.push((await thrown(() => fetchFails.current())).message);
    for (const message of messages) expect(weakeningAdvice(message), message).toBeUndefined();
    expect(messages.join("\n")).toContain("dangerouslyAllowHttp");
    expect(messages.join("\n")).toContain("allowRedirects");
  });

  it("the authenticator, jwt.verify and the test issuer", async () => {
    const messages: string[] = [];
    messages.push(
      (await thrown(() => createAuthenticator({ issuer: "https://i", jwksUri: "https://i/j" } as never))).message,
    );
    messages.push(
      (
        await thrown(() =>
          createAuthenticator({
            issuer: "https://i",
            jwksUri: "https://i/j",
            audience: "a",
            anyAudience: true,
          } as never),
        )
      ).message,
    );
    const key = await jwk.toPublic(await jwk.generate("ML-DSA-44"));
    messages.push(
      (
        await thrown(() =>
          createAuthenticator({ issuer: "https://i", audience: "a", keys: key, algorithms: ["ML-DSA-65"] }),
        )
      ).message,
    );
    messages.push(
      (
        await thrown(() =>
          jwt.verify("a.b.c", key, {
            algorithms: ["ML-DSA-44"],
            issuer: "i",
            audience: "a",
            ignoreExpiration: true,
          } as never),
        )
      ).message,
    );
    vi.stubEnv("NODE_ENV", "production");
    for (const name of ["VITEST", "JEST_WORKER_ID", "NODE_TEST_CONTEXT"]) vi.stubEnv(name, "");
    try {
      messages.push((await thrown(() => createTestIssuer({ audience: "a" }))).message);
      messages.push((await thrown(() => createTestIssuer({ audience: "a", production: true } as never))).message);
      messages.push(
        (await thrown(() => createTestIssuer({ audience: "a", dangerouslyAllowOutsideTest: true } as never))).message,
      );
    } finally {
      vi.unstubAllEnvs();
    }
    for (const message of messages) expect(weakeningAdvice(message), message).toBeUndefined();
    expect(messages.join("\n")).toContain("dangerouslyAllowOutsideTests");
    expect(messages.join("\n")).toContain("anyAudience");
  });

  it("the exchange: Auth0 machine tokens, Supabase anonymous users, another issuer and another audience", async () => {
    const onError: LatticegateError[] = [];
    const exchange = async (upstream: Parameters<typeof createTokenExchange>[0]["upstream"], token: string) => {
      const tokens = createTokenExchange({
        upstream,
        issuer: "https://edge.example.com",
        key: await jwk.generate(),
        audiences: ["orders-api"],
        fetch: async () => Response.json({ keys: [(await keyFor(upstream)).jwk] }),
        onError: (error) => onError.push(error),
      });
      return thrown(() => tokens.exchange(token, { audience: "orders-api" }));
    };
    const keys = new Map<unknown, Awaited<ReturnType<typeof providerKey>>>();
    const keyFor = async (upstream: unknown) => keys.get(upstream) as Awaited<ReturnType<typeof providerKey>>;
    const a0 = auth0({ domain: AUTH0.domain, audience: AUTH0.audience });
    keys.set(a0, await providerKey("RS256", "a0"));
    const sb = supabase({ projectUrl: SUPABASE.projectUrl });
    keys.set(sb, await providerKey("ES256", "sb"));
    const errors = [
      await exchange(a0, await sign(await keyFor(a0), AUTH0.claims({ gty: "client-credentials" }))),
      await exchange(sb, await sign(await keyFor(sb), SUPABASE.claims({ is_anonymous: true }))),
      await exchange(a0, await sign(await keyFor(a0), AUTH0.claims({ iss: "https://other.auth0.com/" }))),
      await exchange(a0, await sign(await keyFor(a0), AUTH0.claims({ aud: "https://another-api.example.com" }))),
    ];
    expect(errors.map((e) => e.code)).toEqual([
      "ERR_EXCHANGE_TOKEN_KIND",
      "ERR_EXCHANGE_TOKEN_KIND",
      "ERR_JWT_UNKNOWN_ISSUER",
      "ERR_JWT_AUDIENCE_MISMATCH",
    ]);
    for (const error of errors) {
      expect(weakeningAdvice(error.message), error.message).toBeUndefined();
    }
    expect(errors[0]?.message).toMatch(
      /send a signed-in user's access token\. Only if this service's configuration is the mistake/,
    );
    expect(errors[2]?.message).toMatch(
      /Change the preset's options only if this service's configuration is the mistake/,
    );
    expect(errors[3]?.message).toMatch(
      /the client must send a token for your API\. Change the preset's audience only if/,
    );
  });

  it("a test issuer's token reaching a real verifier says so", async () => {
    const issuer = await createTestIssuer({ audience: "a" });
    const error = await thrown(async () =>
      jwt.verify(await issuer.tokenFor({ sub: "u" }), await issuer.jwks(), {
        algorithms: ["ML-DSA-65"],
        issuer: issuer.issuer,
        audience: "a",
      }),
    );
    expect(error.code).toBe("ERR_JWT_TEST_TOKEN");
    expect(weakeningAdvice(error.message)).toBeUndefined();
  });
});

describe("the verifier's own messages (from the WebAssembly binding) give the safe fix first", () => {
  it("algorithm not allowed, keys versus algorithms, type, audience, issuer, key not found, size", async () => {
    const key44 = await jwk.generate("ML-DSA-44");
    const key65 = await jwk.generate("ML-DSA-65");
    const keys = { keys: [await jwk.toPublic(key44), await jwk.toPublic(key65)] };
    const options = { algorithms: ["ML-DSA-65" as const], issuer: "https://id", audience: "orders" };
    const sign = (claims: Record<string, unknown>, key = key65, type = "at+jwt") =>
      jwt.sign({ iss: "https://id", aud: "orders", sub: "u", ...claims }, key, { type });
    // Each promise gets a handler at once: signing may wait for the runtime's own ML-DSA, and a
    // rejection without a handler until then would be reported as unhandled.
    const handled = (promise: Promise<unknown>) => {
      promise.catch(() => undefined);
      return promise;
    };
    const cases: [string, Promise<unknown>][] = [
      ["ERR_JWT_ALGORITHM_NOT_ALLOWED", handled(jwt.verify(await sign({}, key44), keys, options))],
      ["ERR_CONFIGURATION", handled(jwt.verify(await sign({}), await jwk.toPublic(key44), options))],
      ["ERR_JWT_TYPE_MISMATCH", handled(jwt.verify(await sign({}, key65, "JWT"), keys, { ...options, typ: "at+jwt" }))],
      ["ERR_JWT_AUDIENCE_MISMATCH", handled(jwt.verify(await sign({ aud: "billing" }), keys, options))],
      ["ERR_JWT_UNKNOWN_ISSUER", handled(jwt.verify(await sign({ iss: "https://other" }), keys, options))],
      ["ERR_JWT_KEY_NOT_FOUND", handled(jwt.verify(await sign({}, await jwk.generate()), keys, options))],
      [
        "ERR_JWT_TOO_LARGE",
        handled(jwt.verify(await sign({ pad: "x".repeat(2000) }), keys, { ...options, maxTokenLength: 1000 })),
      ],
      [
        "ERR_CONFIGURATION",
        handled(jwt.verify(await sign({}), keys, { algorithms: ["ML-DSA-65"], issuer: "https://id" } as never)),
      ],
    ];
    for (const [code, promise] of cases) {
      const error = await thrown(() => promise);
      expect(error.code, error.message).toBe(code);
      expect(weakeningAdvice(error.message), error.message).toBeUndefined();
    }
    const first = async (promise: Promise<unknown>) => (await thrown(() => promise)).message;
    expect(await first(cases[3]?.[1] as Promise<unknown>)).toMatch(
      /the client must get a token issued for this service's audience/,
    );
    expect(await first(cases[4]?.[1] as Promise<unknown>)).toMatch(
      /have the client get one from this service's issuer/,
    );
    expect(await first(cases[0]?.[1] as Promise<unknown>)).toMatch(
      /the issuer must sign with an algorithm this service allows\. Add it/,
    );
  });
});
