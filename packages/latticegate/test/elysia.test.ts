// latticegate/elysia, run in-process against the real framework through the
// adapter kit of latticegate/testing (checkAdapter), with app.handle (Fetch
// Requests, which join repeated header fields with ", ", as on Bun and with
// @elysia/node): the derive form, and the early form of #60 (auth.onRequest
// before .derive(auth)), which passes every case before a route that reads
// its body.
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
import {
  AUDIENCE,
  adapterKit,
  BODY_CASES,
  fetchAnswer,
  fetchRequest,
  fixture,
  ISSUER,
  plantSlot,
  throws,
} from "./kit-helpers.js";

type Pairs = readonly (readonly [string, string])[];

const setup = async () => {
  const f = await fixture();
  const errors: LatticegateError[] = [];
  const options: AuthenticatorOptions = {
    issuer: ISSUER,
    audience: AUDIENCE,
    keys: f.keys,
    scopes: ["orders:read"],
    onError: (error) => {
      errors.push(error);
    },
  };
  return { f, errors, options };
};

const request = (path: string, pairs: Pairs = [], init: RequestInit = {}) =>
  new Request(`http://localhost${path}`, { ...init, headers: new Headers(pairs.map(([k, v]) => [k, v])) });

/** The kit's planted cases: code before the adapter puts the kit's value in the context's auth. */
type Planted = { auth?: unknown };

/**
 * For the early form: an onRequest hook, added before auth.onRequest, that plants the kit's value in the
 * context (one object from onRequest to the handler) and keeps that context; `send` records what is in its
 * auth once app.handle has answered. (Elysia runs no onAfterResponse for an answer returned from onRequest.)
 */
const earlyPlanting = (slot: ReturnType<typeof plantSlot>) => {
  // The context of the request being sent: the one entry, once onRequest has run.
  const seen: Planted[] = [];
  return {
    plant: (context: object) => {
      const planted = context as Planted;
      seen.push(planted);
      if (slot.planted !== undefined) planted.auth = slot.planted;
    },
    send: (app: { handle(request: Request): Promise<Response> }) =>
      slot.send(async (request) => {
        seen.length = 0;
        const answer = await fetchAnswer(await app.handle(fetchRequest(request, "http://localhost")));
        slot.record(seen[0]?.auth);
        return answer;
      }),
  };
};

describe("latticegate/elysia, the early form: .onRequest(auth.onRequest) before .derive(auth)", () => {
  it("passes every case of the adapter kit before a route that reads its body, the body cases included", async () => {
    const { options, check } = await adapterKit();
    const slot = plantSlot();
    const planting = earlyPlanting(slot);
    const auth = elysiaAuth(options);
    const app = new Elysia()
      // Code before the hook (and a derive before .derive(auth)) plants the kit's value.
      .onRequest(planting.plant)
      .onRequest(auth.onRequest)
      .derive(() => ({ auth: slot.planted as unknown }))
      .derive(auth)
      // Elysia parses the body of this route before derive: the hook has refused by then.
      .all("/api/orders", ({ auth, body }) => ({ user: auth.claims.sub ?? null, ...(body === undefined ? {} : {}) }));
    await check(planting.send(app));
    // onRequest is global in Elysia: it refuses every request of the app, a route registered before it included.
    expect((await app.handle(request("/public"))).status).toBe(401);
  });

  it("called only for a path prefix, it passes every case there and leaves the other paths alone", async () => {
    const { options, check } = await adapterKit();
    const slot = plantSlot();
    const planting = earlyPlanting(slot);
    const auth = elysiaAuth(options);
    const app = new Elysia()
      .onRequest(planting.plant)
      .onRequest(async (context) => {
        if (new URL(context.request.url).pathname.startsWith("/api/")) return auth.onRequest(context);
      })
      .get("/public", () => ({ public: true }))
      .derive(() => ({ auth: slot.planted as unknown }))
      .derive(auth)
      .all("/api/orders", ({ auth, body }) => ({ user: auth.claims.sub ?? null, ...(body === undefined ? {} : {}) }));
    await check(planting.send(app));
    expect((await app.handle(request("/public"))).status).toBe(200);
  });

  it("a route behind derive where the hook did not run is verified by derive itself (the derive form's answers)", async () => {
    const { options, check } = await adapterKit();
    const slot = plantSlot();
    const auth = elysiaAuth(options);
    const app = new Elysia()
      .onAfterResponse((context) => {
        slot.record((context as Planted).auth);
      })
      // The hook runs for another prefix only: a value planted before derive must not pass for its token.
      .onRequest(async (context) => {
        if (new URL(context.request.url).pathname.startsWith("/admin/")) return auth.onRequest(context);
      })
      .derive(() => ({ auth: slot.planted as unknown }))
      .derive(auth)
      .all("/api/orders", ({ auth, body }) => ({ user: auth.claims.sub ?? null, ...(body === undefined ? {} : {}) }));
    await check(
      slot.send(async (request) => fetchAnswer(await app.handle(fetchRequest(request, "http://localhost")))),
      { [BODY_CASES.invalidJson]: 400 },
    );
  });

  it("derive takes the token the hook verified (one verification), typed by the claims schema", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    let calls = 0;
    const counted = z.object({ orgId: z.string() }).transform((claims) => {
      calls += 1;
      return claims;
    });
    const auth = elysiaAuth({ ...issuer.authenticatorOptions(), claims: counted });
    const ran: unknown[] = [];
    const app = new Elysia()
      .onRequest(auth.onRequest)
      .derive(auth)
      .post(
        "/api/orders",
        ({ auth, body }) => {
          const orgId: string = auth.claims.orgId;
          // @ts-expect-error not in the schema
          void auth.claims.tenant;
          ran.push(body);
          return { orgId, quantity: body.quantity };
        },
        { body: t.Object({ quantity: t.Number() }) },
      );
    const post = (pairs: Pairs, body: string) =>
      app.handle(request("/api/orders", [["content-type", "application/json"], ...pairs], { method: "POST", body }));
    const token = await issuer.tokenFor({ sub: "u", orgId: "acme", scope: "orders:read" });
    expect(await (await post([["authorization", `Bearer ${token}`]], '{"quantity":2}')).json()).toEqual({
      orgId: "acme",
      quantity: 2,
    });
    expect(calls).toBe(1);
    // Refused before parsing and validation: JSON that does not parse, and a body that fails the schema.
    for (const body of ['{"quantity":', '{"quantity":"many"}']) {
      const refused = await post([], body);
      expect(refused.status).toBe(401);
      expect(refused.headers.get("www-authenticate")).toBe("Bearer");
      expect(refused.headers.get("cache-control")).toBe("no-store");
    }
    expect(ran).toEqual([{ quantity: 2 }]);
  });

  it("used in the wrong place (.use instead of .onRequest), it fails at start-up and says what to write", async () => {
    const { options } = await setup();
    expect(() => new Elysia().use(elysiaAuth(options).onRequest as never)).toThrow(
      expect.objectContaining({
        code: "ERR_CONFIGURATION",
        message: expect.stringContaining(".onRequest(auth.onRequest).derive(auth)"),
      }),
    );
  });
});

describe("latticegate/elysia, the derive form", () => {
  it("passes the adapter kit through app.handle", async () => {
    const { options, check } = await adapterKit();
    const slot = plantSlot();
    const app = new Elysia()
      .get("/public", () => ({ public: true }))
      // An earlier derive plants the kit's value; afterResponse records what is there once the answer has gone out.
      .derive(() => ({ auth: slot.planted as unknown }))
      .onAfterResponse((context) => {
        slot.record((context as { auth?: unknown }).auth);
      })
      .derive(elysiaAuth(options))
      .all("/api/orders", ({ auth }) => ({ user: auth.claims.sub ?? null }));
    await check(slot.send(async (request) => fetchAnswer(await app.handle(fetchRequest(request, "http://localhost")))));
    expect((await app.handle(request("/public"))).status).toBe(200);
  });

  it("before a route that reads its body, Elysia parses JSON before derive runs: that one body case is Elysia's 400 (auth.onRequest closes it)", async () => {
    const { options, check } = await adapterKit();
    const slot = plantSlot();
    const app = new Elysia()
      .derive(() => ({ auth: slot.planted as unknown }))
      .onAfterResponse((context) => {
        slot.record((context as { auth?: unknown }).auth);
      })
      .derive(elysiaAuth(options))
      // Elysia parses the body (before transform, where derive runs) only for a route that reads it.
      .all("/api/orders", ({ auth, body }) => ({ user: auth.claims.sub ?? null, ...(body === undefined ? {} : {}) }));
    // A gap the module documents: every other case passes, a body of an unknown type among them.
    await check(
      slot.send(async (request) => fetchAnswer(await app.handle(fetchRequest(request, "http://localhost")))),
      { [BODY_CASES.invalidJson]: 400 },
    );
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
