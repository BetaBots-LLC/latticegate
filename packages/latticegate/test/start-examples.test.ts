// The examples that only latticegate.dev's quick starts (/docs/start/<framework>) show, run here
// so that every code block of those pages comes from a tested file:
//
// - the tests of Fastify, Koa, Elysia, NestJS, SvelteKit, H3, Astro and React Router routes
//   (examples/kit/testing-*.ts), which are test files themselves: importing them registers their
//   tests (Hono, Express and TanStack Start have theirs in the README, run by
//   test/readme-testing.test.ts);
// - the token exchange at the edge for Auth0, Supabase and any OpenID Connect provider
//   (examples/kit/exchange-*.ts; Clerk's is the README's, run by test/readme.test.ts), each
//   driven here against a fake provider at the URLs the example names.

import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { jwk, jwt } from "../dist/node.js";
import { AUTH0, NOW, type ProviderKey, providerKey, SUPABASE, sign } from "./exchange-helpers.js";

import "../examples/kit/testing-astro.js";
import "../examples/kit/testing-fastify.js";
import "../examples/kit/testing-koa.js";
import "../examples/kit/testing-nestjs.js";
import "../examples/kit/testing-react-router.js";
import "../examples/kit/testing-sveltekit.js";

// Loaded without its types, as test/readme.test.ts loads examples/kit/elysia.ts: Elysia's declarations
// do not pass TypeScript 7's library check, so the file is type-checked by test/tsconfig.elysia.json.
const elysiaExample = "../examples/kit/testing-elysia.js";
await import(elysiaExample);
// The same for H3: its declarations do not pass TypeScript 7's library check either (test/tsconfig.elysia.json).
const h3Example = "../examples/kit/testing-h3.js";
await import(h3Example);

type Edge = { request(path: string, init?: RequestInit): Response | Promise<Response> };

describe("the quick starts' token exchange at the edge", () => {
  const realFetch = globalThis.fetch;
  const providers = new Map<string, ProviderKey>();

  beforeAll(async () => {
    process.env.EXCHANGE_PRIVATE_JWK ??= JSON.stringify(await jwk.generate());
    providers.set("https://example.us.auth0.com/.well-known/jwks.json", await providerKey("RS256", "auth0-start"));
    providers.set(
      "https://abcdefghijklmnopqrst.supabase.co/auth/v1/.well-known/jwks.json",
      await providerKey("ES256", "supabase-start"),
    );
    providers.set("https://login.example.com/.well-known/jwks.json", await providerKey("RS256", "oidc-start"));
    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      const key = providers.get(url);
      return key ? Response.json({ keys: [key.jwk] }) : realFetch(input, init);
    });
  });

  afterAll(() => {
    vi.unstubAllGlobals();
  });

  const keyAt = (url: string) => {
    const key = providers.get(url);
    if (!key) throw new Error(`no fake provider at ${url}`);
    return key;
  };

  /** Exchanges `subjectToken` at the edge's token endpoint; returns the minted token's claims. */
  const exchange = async (edge: Edge, subjectToken: string) => {
    const body = new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token: subjectToken,
      subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
      audience: "orders-api",
    });
    const response = await edge.request("/oauth/token", { method: "POST", body });
    expect(response.status).toBe(200);
    const { access_token } = (await response.json()) as { access_token: string };
    const keys = await (await edge.request("/.well-known/jwks.json")).json();
    const { claims } = await jwt.verify(access_token, keys, {
      algorithms: ["ML-DSA-65"],
      issuer: "https://edge.example.com",
      audience: "orders-api",
      typ: "at+jwt",
    });
    return claims;
  };

  const refused = async (edge: Edge, subjectToken: string) => {
    const body = new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token: subjectToken,
      subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
      audience: "orders-api",
    });
    return (await edge.request("/oauth/token", { method: "POST", body })).status;
  };

  it("Auth0: an access token for the API is exchanged; an ID token is refused", async () => {
    const { edge } = await import("../examples/kit/exchange-auth0.js");
    const key = keyAt("https://example.us.auth0.com/.well-known/jwks.json");
    const claims = await exchange(edge, await sign(key, AUTH0.claims()));
    expect(claims).toMatchObject({
      sub: AUTH0.claims().sub,
      latticegate_upstream: { iss: "https://example.us.auth0.com/", alg: "RS256" },
    });
    expect(await refused(edge, await sign(key, AUTH0.claims({ aud: "my_client_id" })))).toBe(400);
  });

  it("Supabase: a user's access token is exchanged; another project's is refused", async () => {
    const { edge } = await import("../examples/kit/exchange-supabase.js");
    const key = keyAt("https://abcdefghijklmnopqrst.supabase.co/auth/v1/.well-known/jwks.json");
    const claims = await exchange(edge, await sign(key, SUPABASE.claims()));
    expect(claims).toMatchObject({ sub: SUPABASE.claims().sub, latticegate_upstream: { alg: "ES256" } });
    const other = await sign(key, SUPABASE.claims({ iss: "https://zyxwvutsrqponmlkjihg.supabase.co/auth/v1" }));
    expect(await refused(edge, other)).toBe(400);
  });

  it("OpenID Connect: an at+jwt access token for the API is exchanged; an untyped one is refused", async () => {
    const { edge } = await import("../examples/kit/exchange-oidc.js");
    const key = keyAt("https://login.example.com/.well-known/jwks.json");
    const providerClaims = {
      iss: "https://login.example.com",
      sub: "user-oidc",
      aud: "https://api.example.com",
      iat: NOW,
      exp: NOW + 600,
      client_id: "app",
      jti: "start-oidc",
    };
    const claims = await exchange(edge, await sign(key, providerClaims, { typ: "at+jwt" }));
    expect(claims).toMatchObject({
      sub: "user-oidc",
      latticegate_upstream: { iss: "https://login.example.com", alg: "RS256" },
    });
    expect(await refused(edge, await sign(key, providerClaims))).toBe(400);
  });
});
