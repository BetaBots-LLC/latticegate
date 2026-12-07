// latticegate/elysia, run in-process against the real framework with every
// request of test/auth-cases.ts through app.handle (Fetch Requests, which
// join repeated header fields with ", ", as on Bun and with @elysia/node).
//
// A file of its own, type-checked by test/tsconfig.elysia.json rather than
// test/tsconfig.json: Elysia 1.4's declarations do not pass TypeScript 7's
// library check, which the other tests keep on (skipLibCheck: false). The
// adapter itself imports nothing from elysia.

import { Elysia, t } from "elysia";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import type { AuthenticatorOptions } from "../dist/auth.js";
import { requireAuth as elysiaAuth } from "../dist/elysia.js";
import { jwk, type LatticegateError } from "../dist/node.js";
import { createTestIssuer } from "../dist/testing.js";
import { type Answer, runCases, SCOPES } from "./auth-cases.js";
import { AUDIENCE, fixture, ISSUER, throws } from "./kit-helpers.js";

type Pairs = readonly (readonly [string, string])[];

const setup = async () => {
  const f = await fixture();
  const errors: LatticegateError[] = [];
  const options: AuthenticatorOptions = {
    issuer: ISSUER,
    audience: AUDIENCE,
    keys: f.keys,
    scopes: SCOPES,
    onError: (error) => {
      errors.push(error);
    },
  };
  return { f, errors, options };
};

const fetchAnswer = async (response: Response): Promise<Answer> => ({
  status: response.status,
  headers: Object.fromEntries(response.headers),
  body: await response.json(),
});

const request = (path: string, pairs: Pairs = [], init: RequestInit = {}) =>
  new Request(`http://localhost${path}`, { ...init, headers: new Headers(pairs.map(([k, v]) => [k, v])) });

describe("latticegate/elysia", () => {
  it("answers every case through app.handle", async () => {
    const { f, errors, options } = await setup();
    const app = new Elysia()
      .get("/public", () => ({ public: true }))
      .derive(elysiaAuth(options))
      .get("/api/orders", ({ auth }) => ({ user: auth.claims.sub ?? null }));
    const send = async (pairs: Pairs, query: string) =>
      fetchAnswer(await app.handle(request(`/api/orders${query}`, pairs)));
    expect(await runCases(f, send, errors)).toBe(35);
    expect((await app.handle(request("/public"))).status).toBe(200);
  });

  it("types auth for the handlers after it, and in a plugin with { as: 'scoped' } for the instance that uses it", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = elysiaAuth(issuer.authenticatorOptions());
    const me = new Elysia().derive(auth).get("/api/me", ({ auth }) => {
      const { claims, scopes, algorithm, postQuantum } = auth;
      const sub: string | undefined = claims.sub;
      return { sub: sub ?? null, scopes, algorithm, postQuantum };
    });
    const token = await issuer.tokenFor({ sub: "alice", scope: "orders:read" });
    expect(await (await me.handle(request("/api/me", [["authorization", `Bearer ${token}`]]))).json()).toEqual({
      sub: "alice",
      scopes: ["orders:read"],
      algorithm: "ML-DSA-65",
      postQuantum: true,
    });
    const plugin = new Elysia({ name: "auth" }).derive({ as: "scoped" }, auth);
    const app = new Elysia().use(plugin).get("/api/orders", ({ auth }) => ({ user: auth.claims.sub ?? null }));
    expect(await (await app.handle(request("/api/orders", [["authorization", `Bearer ${token}`]]))).json()).toEqual({
      user: "alice",
    });
    expect((await app.handle(request("/api/orders"))).status).toBe(401);
  });

  it("with a claims schema, auth.claims has the schema's type", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const app = new Elysia()
      .derive(elysiaAuth({ ...issuer.authenticatorOptions(), claims: z.object({ orgId: z.string() }) }))
      .get("/api/org", ({ auth }) => {
        const orgId: string = auth.claims.orgId;
        // @ts-expect-error not in the schema
        void auth.claims.tenant;
        return { orgId };
      });
    const ok = await app.handle(
      request("/api/org", [["authorization", `Bearer ${await issuer.tokenFor({ sub: "u", orgId: "acme" })}`]]),
    );
    expect(await ok.json()).toEqual({ orgId: "acme" });
    const refused = await app.handle(
      request("/api/org", [["authorization", `Bearer ${await issuer.tokenFor({ sub: "u" })}`]]),
    );
    expect(refused.status).toBe(401);
    expect(refused.headers.get("www-authenticate")).toBe('Bearer error="invalid_token"');
  });

  it("refuses before validation and the handler: an unauthenticated body that fails the schema gets 401, not 422", async () => {
    const { f, options } = await setup();
    const ran: unknown[] = [];
    const app = new Elysia().derive(elysiaAuth(options)).post(
      "/api/orders",
      ({ body }) => {
        ran.push(body);
        return { quantity: body.quantity };
      },
      { body: t.Object({ quantity: t.Number() }) },
    );
    const post = (pairs: Pairs, body: string) =>
      app.handle(request("/api/orders", [["content-type", "application/json"], ...pairs], { method: "POST", body }));
    const refused = await post([], '{"quantity":"many"}');
    expect(refused.status).toBe(401);
    expect(refused.headers.get("www-authenticate")).toBe("Bearer");
    expect(ran).toEqual([]);
    const token = await f.issuer.sign({ sub: "alice", scope: "orders:read" });
    expect((await post([["authorization", `Bearer ${token}`]], '{"quantity":"many"}')).status).toBe(422);
    expect(await (await post([["authorization", `Bearer ${token}`]], '{"quantity":2}')).json()).toEqual({
      quantity: 2,
    });
    expect(ran).toEqual([{ quantity: 2 }]);
  });

  it("an auth value planted by an earlier derive never survives: replaced on success, removed on every refusal", async () => {
    const { f, options } = await setup();
    const PLANTED = Object.freeze({ claims: { sub: "mallory" }, scopes: ["admin"] });
    const after: unknown[] = [];
    const handled: unknown[] = [];
    const app = new Elysia()
      .derive(() => ({ auth: PLANTED as unknown }))
      .onAfterResponse((context) => {
        after.push((context as { auth?: unknown }).auth);
      })
      .derive(elysiaAuth(options))
      .get("/", ({ auth }) => {
        handled.push(auth.claims.sub);
        return { sub: auth.claims.sub };
      });
    const settled = () => new Promise((resolve) => setTimeout(resolve, 10)); // afterResponse runs after the answer
    const valid = `Bearer ${await f.issuer.sign({ sub: "alice", scope: "orders:read" })}`;
    expect(await (await app.handle(request("/", [["authorization", valid]]))).json()).toEqual({ sub: "alice" });
    await settled();
    expect((after.pop() as { claims: { sub: string } }).claims.sub).toBe("alice");
    for (const authorization of [undefined, "Bearer a b", `Bearer ${await f.issuer.sign({ sub: "alice" })}`]) {
      const pairs: Pairs = authorization === undefined ? [] : [["authorization", authorization]];
      expect((await app.handle(request("/", pairs))).status).toBeGreaterThanOrEqual(400);
      await settled();
      expect(after.pop()).toBeUndefined();
    }
    expect(handled).toEqual(["alice"]);
  });

  it("every method of a route behind it is refused without a token", async () => {
    const { options } = await setup();
    const app = new Elysia()
      .derive(elysiaAuth(options))
      .all("/api/orders", ({ auth }) => ({ user: auth.claims.sub ?? null }));
    for (const method of ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]) {
      const response = await app.handle(request("/api/orders", [], { method }));
      expect(response.status, method).toBe(401);
      expect(response.headers.get("www-authenticate"), method).toBe("Bearer");
      expect(await response.text(), method).not.toContain("alice");
    }
  });

  it("refuses bad options when created; ready() rejects a configuration that refuses every request", async () => {
    throws(
      () => elysiaAuth({ issuer: ISSUER, jwksUri: "http://id.example.com/jwks", audience: AUDIENCE }),
      /uses http/,
    );
    throws(() => elysiaAuth({ issuer: ISSUER } as never), /audience is required/);
    const keys = await jwk.toPublic(await jwk.generate("ML-DSA-65"));
    await expect(
      elysiaAuth({ issuer: ISSUER, audience: AUDIENCE, keys, profile: "cnsa2-strict" }).ready(),
    ).rejects.toMatchObject({ code: "ERR_CONFIGURATION" });
  });

  it("used as a plugin by mistake (.use instead of .derive), it fails at start-up and says what to write", async () => {
    const { options } = await setup();
    expect(() => new Elysia().use(elysiaAuth(options) as never)).toThrow(
      expect.objectContaining({ code: "ERR_CONFIGURATION", message: expect.stringContaining(".derive(requireAuth(") }),
    );
  });
});
