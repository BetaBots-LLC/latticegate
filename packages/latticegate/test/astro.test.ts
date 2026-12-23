// latticegate/astro through Astro's own request handling: the minimal app of test/apps/astro, run
// by Astro's development server in this process and sent requests over a real socket. Its
// src/middleware.ts runs, in Astro's sequence(), a middleware that plants the kit's value in
// context.locals.auth, the middleware under test, and one after it; the endpoint, rendered on
// demand, answers { user } from context.locals.auth for every method. The app has more routes for
// under(...): a public one, one whose first segment is a parameter, one with a rest parameter in
// front, one that rewrites to the protected route, a public page, and actions (one alone, one in
// a group, one in a group of a group). The last suite builds the app for production, where
// Astro's route cache is on.

import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { z } from "zod";
import { requireAuth } from "../dist/astro.js";
import { jwk } from "../dist/node.js";
import { type AdapterAnswer, type AdapterRequest, createTestIssuer } from "../dist/testing.js";
import { type AstroMiddleware, astroApp, astroBuiltApp } from "./framework-apps.js";
import { AUDIENCE, adapterKit, expectHeadWithoutBody, ISSUER, overHttp, plantSlot, throws } from "./kit-helpers.js";

let app: Awaited<ReturnType<typeof astroApp>>;

/**
 * The case Astro on Node.js answers otherwise, a gap the module documents: Astro builds
 * context.request from Node's req.headers (makeRequestHeaders in astro/dist/core/app/node.js, the
 * same for the dev server and @astrojs/node), where Node.js keeps only the first of two
 * Authorization fields, so no middleware sees the second, and the first, valid, token is accepted.
 */
const NODE_KEEPS_ONE_FIELD: Readonly<Record<string, number>> = { "two Authorization headers": 200 };

/**
 * The middleware before the one under test, which plants the kit's value in locals.auth and records
 * what is there afterwards, and the kit's `send` through it: a request Astro answers before any
 * middleware records nothing in its place.
 */
const planting = (slot: ReturnType<typeof plantSlot>) => {
  let hooked = false;
  const beforeRequest: AstroMiddleware = async (context, next) => {
    hooked = true;
    if (slot.planted !== undefined) context.locals.auth = slot.planted;
    try {
      return await next();
    } finally {
      slot.record(context.locals.auth);
    }
  };
  const send = (to: (request: AdapterRequest) => Promise<AdapterAnswer>) =>
    slot.send(async (request) => {
      hooked = false;
      const answer = await to(request);
      if (!hooked) slot.record(undefined);
      return answer;
    });
  return { beforeRequest, send };
};

describe("latticegate/astro", () => {
  // One development server at a time (astroApp's lock): this one is closed before the next suite's starts.
  beforeAll(async () => {
    app = await astroApp();
  });
  afterAll(async () => {
    await app.close();
    globalThis.latticegateTest = undefined;
  });

  it("passes the adapter kit over HTTP, in Astro's sequence(), but the case Node.js answers before Astro", async () => {
    const { options, check } = await adapterKit();
    const { beforeRequest, send } = planting(plantSlot());
    globalThis.latticegateTest = { beforeRequest, onRequest: requireAuth(options) };
    expectHeadWithoutBody(
      await check(
        send((request) => overHttp(app.port, request)),
        NODE_KEEPS_ONE_FIELD,
      ),
    );
  });

  it("types context.locals.auth, and auth.from(context) with a claims schema", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth({ ...issuer.authenticatorOptions(), claims: z.object({ orgId: z.string() }) });
    const seen: string[] = [];
    globalThis.latticegateTest = {
      onRequest: auth,
      afterRequest: async (context, next) => {
        const orgId: string = auth.from(context).claims.orgId;
        const locals = context.locals as App.Locals;
        const sub: string | undefined = locals.auth?.claims.sub;
        seen.push(`${orgId}:${sub}`);
        return next();
      },
    };
    const token = await issuer.tokenFor({ sub: "alice", orgId: "acme" });
    const ok = await overHttp(app.port, {
      method: "GET",
      path: "/api/orders",
      headers: [["authorization", `Bearer ${token}`]],
    });
    expect(ok.body).toEqual({ user: "alice" });
    expect(seen).toEqual(["acme:alice"]);
    expect(() => auth.from({ locals: {} })).toThrow(/did not authenticate/);
    // A token someone put in locals.auth is not one the hook verified.
    const planted = { claims: { sub: "mallory", orgId: "evil" }, scopes: [] };
    expect(() => auth.from({ locals: { auth: planted } })).toThrow(/did not authenticate/);
  });

  it("under(...) asks for a token on every spelling of a path Astro routes below the prefix", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    globalThis.latticegateTest = { onRequest: auth.under("/api") };
    const token = await issuer.tokenFor({ sub: "alice" });
    const get = (path: string, authorization?: string) =>
      overHttp(app.port, {
        method: "GET",
        path,
        headers: authorization === undefined ? [] : [["authorization", authorization]],
      });
    const routed: Readonly<Record<string, object>> = {
      "/api/orders": { user: "alice" },
      "/%61pi/orders": { user: "alice" },
      "/ap%69/orders": { user: "alice" },
      // the route /[section]/items, with section "api"
      "/api/items": { route: "section", section: "api", user: "alice" },
      "/%61pi/items": { route: "section", section: "api", user: "alice" },
      // a public route that rewrites to the protected one: the middleware runs again for it
      "/rewrite": { user: "alice" },
    };
    for (const [path, body] of Object.entries(routed)) {
      const refused = await get(path);
      expect(refused.status, `${path} without a token`).toBe(401);
      expect(refused.body, path).toEqual({ error: "unauthorized", message: "Authentication required." });
      const let_through = await get(path, `Bearer ${token}`);
      expect([let_through.status, let_through.body], `${path} with a token`).toEqual([200, body]);
    }
    // Below the prefix by some reading, with no route behind them: 401 (or Astro's own refusal of
    // the path), never the route's answer.
    for (const path of ["/api", "/api/nothing", "/API/orders", "/api%2Forders", "//api/orders", "/%2561pi/orders"]) {
      expect([400, 401], path).toContain((await get(path)).status);
    }
  });

  it("under(...) leaves every other route unchecked, and without a token in locals", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    const from: string[] = [];
    globalThis.latticegateTest = {
      // A value planted before the middleware does not survive it, on a route it does not check either.
      beforeRequest: (context, next) => {
        context.locals.auth = { claims: { sub: "mallory" }, scopes: [] };
        return next();
      },
      onRequest: auth.under("/api", "/admin/"),
      afterRequest: (context, next) => {
        try {
          from.push(auth.from(context).claims.sub ?? "");
        } catch (error) {
          from.push((error as { code?: string }).code ?? String(error));
        }
        return next();
      },
    };
    const token = await issuer.tokenFor({ sub: "alice" });
    const open: Readonly<Record<string, object>> = {
      "/public": { route: "public", user: null },
      "/%70ublic": { route: "public", user: null },
      "/shop/items": { route: "section", section: "shop", user: null },
    };
    for (const [path, body] of Object.entries(open)) {
      for (const headers of [[], [["authorization", `Bearer ${token}`]], [["authorization", "Bearer junk"]]] as [
        string,
        string,
      ][][]) {
        const answer = await overHttp(app.port, { method: "GET", path, headers });
        expect([answer.status, answer.body], path).toEqual([200, body]);
      }
    }
    expect(new Set(from)).toEqual(new Set(["ERR_CONFIGURATION"]));
    // Not below a prefix by whole segments, and no route: Astro's own 404.
    for (const path of ["/apis", "/api-docs", "/administrator"]) {
      expect((await overHttp(app.port, { method: "GET", path, headers: [] })).status, path).toBe(404);
    }
    expect((await overHttp(app.port, { method: "GET", path: "/admin", headers: [] })).status).toBe(401);
  });

  it("under(...) asks for a token whatever a rest parameter puts in front of the prefix", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    globalThis.latticegateTest = { onRequest: requireAuth(issuer.authenticatorOptions()).under("/api") };
    const token = await issuer.tokenFor({ sub: "alice" });
    const get = (path: string, authorization?: string) =>
      overHttp(app.port, {
        method: "GET",
        path,
        headers: authorization === undefined ? [] : [["authorization", authorization]],
      });
    // The route /[...locale]/api/reports: one handler, whatever the request puts in front.
    const routed: Readonly<Record<string, object>> = {
      "/api/reports": { route: "reports", locale: null, user: "alice" },
      "/en/api/reports": { route: "reports", locale: "en", user: "alice" },
      "/a/b/api/reports": { route: "reports", locale: "a/b", user: "alice" },
      "/en/%61pi/reports": { route: "reports", locale: "en", user: "alice" },
    };
    for (const [path, body] of Object.entries(routed)) {
      expect((await get(path)).status, `${path} without a token`).toBe(401);
      const let_through = await get(path, `Bearer ${token}`);
      expect([let_through.status, let_through.body], `${path} with a token`).toEqual([200, body]);
    }
  });

  it("under(...) asks an action for a token where /_actions is named, however the action is called", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    const token = await issuer.tokenFor({ sub: "alice" });
    const actionRan: unknown[] = [];
    const post = (path: string, authorization?: string) =>
      overHttp(app.port, {
        method: "POST",
        path,
        headers: [
          ["origin", `http://127.0.0.1:${app.port}`],
          ["content-type", "application/x-www-form-urlencoded"],
          ...(authorization === undefined ? [] : ([["authorization", authorization]] as [string, string][])),
        ],
        body: "a=1",
      });
    // The three ways Astro runs the action "wipe": at its own address, at that address behind
    // another "/_actions/" (Astro reads the name after the last one), and for a form posted to a page.
    const calls = ["/_actions/wipe", "/_actions/x/_actions/wipe", "/open?_action=wipe"];

    // An action has a path of its own: it is not below /api, and runs without a token there.
    globalThis.latticegateTest = { onRequest: auth.under("/api"), actionRan };
    for (const path of calls) expect((await post(path)).status, `${path}, /api alone`).toBe(200);
    expect(actionRan).toEqual(calls.map(() => ({ action: "wipe", user: null })));

    // Named, every way to call it is asked: for all actions, or for this one.
    for (const prefix of ["/_actions", "/_actions/wipe"]) {
      actionRan.length = 0;
      globalThis.latticegateTest = { onRequest: auth.under("/api", prefix), actionRan };
      for (const path of calls) {
        expect((await post(path)).status, `${path} without a token, ${prefix}`).toBe(401);
        expect((await post(path, "Bearer junk")).status, `${path} with a token that is not one, ${prefix}`).toBe(401);
      }
      expect(actionRan, prefix).toEqual([]);
      for (const path of calls) expect((await post(path, `Bearer ${token}`)).status, `${path}, ${prefix}`).toBe(200);
      expect(actionRan, prefix).toEqual(calls.map(() => ({ action: "wipe", user: "alice" })));
    }
    // An action in a group has a dot in its name (admin.drop). A prefix for the group covers it, as
    // its own name and "/_actions" do, and leaves the other actions alone.
    for (const prefix of ["/_actions/admin", "/_actions/admin.drop", "/_actions"]) {
      actionRan.length = 0;
      globalThis.latticegateTest = { onRequest: auth.under("/api", prefix), actionRan };
      for (const path of ["/_actions/admin.drop", "/open?_action=admin.drop"]) {
        expect((await post(path)).status, `${path} without a token, ${prefix}`).toBe(401);
      }
      expect(actionRan, prefix).toEqual([]);
      expect((await post("/_actions/admin.drop", `Bearer ${token}`)).status, prefix).toBe(200);
      expect(actionRan, prefix).toEqual([{ action: "admin.drop", user: "alice" }]);
    }
    // A group of a group (admin.users.purge): the prefix names it as Astro does, with dots, or as a
    // path, or both; and a prefix for one group leaves the actions next to it alone.
    for (const prefix of [
      "/_actions/admin.users",
      "/_actions/admin/users",
      "/_actions/admin.users.purge",
      "/_actions/admin/users/purge",
      "/_actions/admin.users/purge",
      "/_actions/admin/users.purge",
      "/_actions/admin",
    ]) {
      actionRan.length = 0;
      globalThis.latticegateTest = { onRequest: auth.under(prefix), actionRan };
      for (const path of ["/_actions/admin.users.purge", "/open?_action=admin.users.purge"]) {
        expect((await post(path)).status, `${path} without a token, ${prefix}`).toBe(401);
      }
      expect(actionRan, prefix).toEqual([]);
      expect((await post("/_actions/admin.users.purge", `Bearer ${token}`)).status, prefix).toBe(200);
      expect(actionRan, prefix).toEqual([{ action: "admin.users.purge", user: "alice" }]);
      if (prefix === "/_actions/admin") continue;
      expect((await post("/_actions/admin.drop")).status, `the action next to the group, ${prefix}`).toBe(200);
    }
    actionRan.length = 0;
    globalThis.latticegateTest = { onRequest: auth.under("/_actions/admin"), actionRan };
    expect((await post("/_actions/wipe")).status).toBe(200);
    expect(actionRan).toEqual([{ action: "wipe", user: null }]);
    // The page itself stays public, and so does a form posted to it for another action's name.
    const open = await overHttp(app.port, { method: "GET", path: "/open", headers: [] });
    expect([open.status, open.body]).toEqual([200, expect.stringContaining("<h1>open</h1>")]);
    globalThis.latticegateTest = { onRequest: auth.under("/_actions/wipe"), actionRan };
    expect((await post("/open?_action=other")).status).not.toBe(401);
  });

  it("two under(...) middlewares in one sequence() keep each other's token, and still drop a planted one", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    const other = requireAuth(issuer.authenticatorOptions());
    const token = await issuer.tokenFor({ sub: "alice" });
    const get = (path: string, authorization?: string) =>
      overHttp(app.port, {
        method: "GET",
        path,
        headers: authorization === undefined ? [] : [["authorization", authorization]],
      });
    const plant: AstroMiddleware = (context, next) => {
      context.locals.auth = { claims: { sub: "mallory" }, scopes: [] };
      return next();
    };
    for (const [first, second] of [
      [auth.under("/api"), other.under("/shop")],
      [other.under("/shop"), auth.under("/api")],
      [auth.under("/api"), auth.under("/shop")],
    ]) {
      // The app runs sequence(beforeRequest, onRequest, afterRequest).
      globalThis.latticegateTest = { beforeRequest: plant, onRequest: first, afterRequest: second };
      expect((await get("/api/orders", `Bearer ${token}`)).body).toEqual({ user: "alice" });
      expect((await get("/shop/items", `Bearer ${token}`)).body).toMatchObject({ section: "shop", user: "alice" });
      expect((await get("/api/orders")).status).toBe(401);
      expect((await get("/shop/items")).status).toBe(401);
      // Neither covers /public: the planted value is gone, with a token or without one.
      expect((await get("/public")).body).toEqual({ route: "public", user: null });
      expect((await get("/public", `Bearer ${token}`)).body).toEqual({ route: "public", user: null });
      // A public route that rewrites to the protected one: the token verified for it reaches the route.
      expect((await get("/rewrite", `Bearer ${token}`)).body).toEqual({ user: "alice" });
      expect((await get("/rewrite")).status).toBe(401);
    }
  });

  it("turns Astro's route cache off for a request it asks for a token, for good, and leaves it alone otherwise", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    const bearer = `Bearer ${await issuer.tokenFor({ sub: "alice" })}`;
    const calls: string[] = [];
    // Astro's cache object for a request, as far as the middleware uses it: set() records its calls.
    const context = (path: string, enabled: boolean | undefined, authorization?: string, locals: object = {}) => ({
      request: new Request(
        `http://localhost${path}`,
        authorization === undefined ? {} : { headers: { authorization } },
      ),
      locals,
      cache: {
        enabled,
        set: (input: unknown) => {
          calls.push(`${path} ${JSON.stringify(input)}`);
        },
      },
    });
    // A route that asks for its answer to be cached in both ways Astro's cache takes: cache.set(),
    // and the header fields the cache reads.
    const caching = (asked: { cache: { set(input: unknown): void } }) => async () => {
      calls.push("route");
      asked.cache.set({ maxAge: 300 });
      return new Response("ran", {
        headers: { "CDN-Cache-Control": "max-age=300", "Cache-Tag": "orders", "Cache-Control": "private" },
      });
    };
    const fields = (response: Response) =>
      ["CDN-Cache-Control", "Cache-Tag", "Cache-Control"].filter((name) => response.headers.has(name));

    for (const onRequest of [auth, auth.under("/api")]) {
      // With a cache provider (enabled): off before the route runs. What the route asks for then
      // does nothing (its set() never reaches the cache), and the fields it sent are taken off.
      calls.length = 0;
      const let_through = context("/api/a", true, bearer);
      const answer = await onRequest(let_through, caching(let_through));
      expect([answer.status, await answer.text(), fields(answer)]).toEqual([200, "ran", ["Cache-Control"]]);
      expect(calls).toEqual(["/api/a false", "route"]);
      // The same when the route throws, and for a refusal, which must not be stored either.
      calls.length = 0;
      const failing = context("/api/b", true, bearer);
      await expect(
        onRequest(failing, async () => {
          failing.cache.set({ maxAge: 300 });
          throw new Error("route failed");
        }),
      ).rejects.toThrow("route failed");
      const refused = context("/api/c", true);
      expect((await onRequest(refused, caching(refused))).status).toBe(401);
      expect(calls).toEqual(["/api/b false", "/api/c false"]);
      // Without a provider, and in development, the cache is not on: set() is not called (Astro
      // warns about that call), and the answer leaves as the route made it.
      calls.length = 0;
      for (const enabled of [false, undefined]) {
        const off = context("/api/d", enabled, bearer);
        const passed = await onRequest(off, caching(off));
        expect(fields(passed)).toEqual(["CDN-Cache-Control", "Cache-Tag", "Cache-Control"]);
        expect((await onRequest(context("/api/d", enabled), caching(off))).status).toBe(401);
      }
      expect(calls).toEqual(["route", '/api/d {"maxAge":300}', "route", '/api/d {"maxAge":300}']);
      // A cache object that cannot be changed: off before the route and again after it.
      calls.length = 0;
      const frozen = context("/api/e", true, bearer);
      Object.freeze(frozen.cache);
      expect(fields(await onRequest(frozen, caching(frozen)))).toEqual(["Cache-Control"]);
      expect(calls).toEqual(["/api/e false", "route", '/api/e {"maxAge":300}', "/api/e false"]);
    }

    // A request under(...) does not cover keeps whatever the route asked for ...
    calls.length = 0;
    const open = context("/public", true);
    expect(fields(await auth.under("/api")(open, caching(open)))).toEqual([
      "CDN-Cache-Control",
      "Cache-Tag",
      "Cache-Control",
    ]);
    expect(calls).toEqual(["route", '/public {"maxAge":300}']);
    // ... unless the request has been asked for a token: Astro keeps a request's locals through a
    // rewrite and through its i18n fallback, so the middleware meets the request again at a route
    // it does not cover. That answer is the answer to a request with a token too.
    calls.length = 0;
    const locals = {};
    const first = context("/api/a", true, bearer, locals);
    await auth.under("/api")(first, async () => new Response("first"));
    const rewritten = context("/public", true, bearer, locals);
    expect(fields(await auth.under("/api")(rewritten, caching(rewritten)))).toEqual(["Cache-Control"]);
    expect(calls).toEqual(["/api/a false", "/public false", "route"]);
    // And the other way round: a public route that rewrites to a covered one, and then asks.
    calls.length = 0;
    const outer = context("/public", true, bearer, {});
    const wrapped = await auth.under("/api")(outer, async () => {
      const inner = { ...context("/api/a", true, bearer, outer.locals), cache: outer.cache };
      const response = await auth.under("/api")(inner, async () => new Response("inner"));
      outer.cache.set({ maxAge: 300 });
      response.headers.set("CDN-Cache-Control", "max-age=300");
      return response;
    });
    expect([await wrapped.text(), fields(wrapped)]).toEqual(["inner", []]);
    expect(calls).toEqual(["/public false"]);

    // An answer whose header fields cannot be changed (one from fetch(), passed on by the route)
    // leaves as a copy without the two fields, with its status, its body and what was attached to it.
    const upstream = createServer((_request, response) => {
      response.writeHead(203, { "CDN-Cache-Control": "max-age=300", "Cache-Tag": "orders", "X-Kept": "yes" });
      response.end("from upstream");
    });
    await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve));
    try {
      const fetched = await fetch(`http://127.0.0.1:${(upstream.address() as AddressInfo).port}/`);
      expect(() => fetched.headers.delete("Cache-Tag")).toThrow(TypeError);
      // Astro keeps what it attaches under registered symbols. A runtime's own are not carried over:
      // Node.js 22 keeps the header fields of an answer under one, which would bring the two back.
      const attached = Symbol.for("latticegate.test.attached");
      const internal = Symbol("headers");
      Object.defineProperty(fetched, attached, { value: "cookies", enumerable: false });
      Object.defineProperty(fetched, internal, { value: fetched.headers, enumerable: false });
      const passed = await auth(context("/api/f", true, bearer), async () => fetched);
      expect([passed.status, passed.headers.get("X-Kept"), fields(passed), await passed.text()]).toEqual([
        203,
        "yes",
        [],
        "from upstream",
      ]);
      expect((passed as unknown as Record<symbol, unknown>)[attached]).toBe("cookies");
      expect(internal in passed).toBe(false);
    } finally {
      upstream.close();
    }

    // Header fields that stay after they were deleted, without an error: the answer leaves as a copy too.
    const stuck = new Response("kept", {
      status: 201,
      headers: { "CDN-Cache-Control": "max-age=300", "X-Kept": "yes" },
    });
    Object.defineProperty(stuck, "headers", { value: Object.assign(stuck.headers, { delete: () => {} }) });
    const unstuck = await auth(context("/api/g", true, bearer), async () => stuck);
    expect([unstuck.status, unstuck.headers.get("X-Kept"), fields(unstuck), await unstuck.text()]).toEqual([
      201,
      "yes",
      [],
      "kept",
    ]);

    // A context without a cache (not Astro 7's), or with one that is no object, is left alone.
    const bare = { request: new Request("http://localhost/api/a"), locals: {} };
    const next = async () => new Response("ran", { headers: { "CDN-Cache-Control": "max-age=300" } });
    expect((await auth({ ...bare, cache: undefined }, next)).status).toBe(401);
    expect((await auth({ ...bare, cache: "on" as never }, next)).status).toBe(401);
    const without = {
      request: new Request("http://localhost/api/a", { headers: { authorization: bearer } }),
      locals: {},
    };
    expect(fields(await auth(without, next))).toEqual(["CDN-Cache-Control"]);
  });

  it("turns the route cache off again when a route throws, where the cache object could not be changed", async () => {
    // The error page Astro renders then is an answer to a request with a token too, and the route's
    // own cache.set() took effect: the object is frozen, so set could not be replaced.
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    const authorization = `Bearer ${await issuer.tokenFor({ sub: "alice" })}`;
    for (const onRequest of [auth, auth.under("/api")]) {
      let stored: unknown;
      const cache = Object.freeze({
        enabled: true,
        set: (input: unknown) => {
          stored = input;
        },
      });
      const context = {
        request: new Request("http://localhost/api/orders", { headers: { authorization } }),
        locals: {},
        cache,
      };
      await expect(
        onRequest(context, async () => {
          cache.set({ maxAge: 300 });
          throw new Error("route failed");
        }),
      ).rejects.toThrow("route failed");
      expect(stored).toBe(false);
    }
  });

  it("under(...) goes by the path Astro gives as well as by the request's own, whichever is below the prefix", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const onRequest = requireAuth(issuer.authenticatorOptions()).under("/api");
    const next = async () => new Response("ran");
    const status = async (own: string, given: string) => {
      const context = {
        request: new Request(`http://localhost${own}`),
        url: new URL(`http://localhost${given}`),
        routePattern: "/public",
        params: {},
        locals: {},
      };
      return (await onRequest(context, next)).status;
    };
    expect(await status("/public", "/api/orders")).toBe(401);
    expect(await status("/api/orders", "/public")).toBe(401);
    expect(await status("/public", "/public")).toBe(200);
  });

  it("under(...) reads a dot as a slash in the whole of an actions' prefix, right after /_actions too", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    const next = async () => new Response("ran");
    const context = { request: new Request("http://localhost/public?_action=admin.drop"), locals: {} };
    for (const prefix of ["/_actions.admin", "/_actions.admin.drop", "/_actions.admin/drop"]) {
      expect((await auth.under(prefix)(context, next)).status, prefix).toBe(401);
    }
    expect((await auth.under("/_actions.other")(context, next)).status).toBe(200);
  });

  it("under(...) covers a request it cannot place, and refuses prefixes that would protect nothing", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    const onRequest = auth.under("/api");
    let ran = 0;
    const next = async () => {
      ran++;
      return new Response("ran");
    };
    const context = (extra: object) => ({ request: new Request("http://localhost/public"), locals: {}, ...extra });
    // A route whose parameter is missing cannot be placed; nor can a request without a URL.
    expect((await onRequest(context({ routePattern: "/[section]/items" }), next)).status).toBe(401);
    const noUrl = { request: { url: "not a url", headers: new Headers() } as Request, locals: {} };
    expect((await onRequest(noUrl, next)).status).toBe(401);
    // The matched route decides where the path does not say so (a base path, a rewrite).
    const based = context({ url: new URL("http://localhost/app/api/orders"), routePattern: "/api/orders", params: {} });
    expect((await onRequest(based, next)).status).toBe(401);
    expect(ran).toBe(0);
    // A server island and an action have routes of their own, which a prefix can name.
    const builtIn = auth.under("/_server-islands", "/_actions");
    const island = context({ routePattern: "/_server-islands/[name]", params: { name: "Orders" } });
    expect((await builtIn(island, next)).status).toBe(401);
    const action = context({ routePattern: "/_actions/[...path]", params: { path: "wipe" } });
    expect((await builtIn(action, next)).status).toBe(401);
    // An action named in the query, by the request's own URL or by the one Astro gives, first or not.
    for (const query of ["?_action=wipe", "?x=1&_action=wipe", "?_action=other&_action=wipe", "?%5Faction=wipe"]) {
      const own = { request: new Request(`http://localhost/public${query}`), locals: {} };
      expect((await auth.under("/_actions/wipe")(own, next)).status, query).toBe(401);
      const given = context({ url: new URL(`http://localhost/public${query}`), routePattern: "/public", params: {} });
      expect((await auth.under("/_actions/wipe")(given, next)).status, query).toBe(401);
    }
    expect(ran).toBe(0);
    // A dot of an action's name counts as a slash, in the name and in the prefixes: a name is compared
    // once, whatever the number of its dots, and eight keys deep is read as two are.
    const deep = { request: new Request("http://localhost/public?_action=a.b.c.d.e.f.g.h"), locals: {} };
    for (const prefix of ["/_Actions", "/_actions/a.b", "/_actions/a/b.c/d.e/f.g/h", "/_actions/a.b.c.d.e.f.g.h"]) {
      expect((await auth.under(prefix)(deep, next)).status, prefix).toBe(401);
    }
    expect(ran).toBe(0);
    for (const prefix of ["/_actions/z", "/_actions/b", "/_actions/a.c", "/_actions/a.b.c.d.e.f.g.h.i"]) {
      expect(await (await auth.under(prefix)(deep, next)).text(), prefix).toBe("ran");
    }
    // An action whose own name has a dot is sent with the dot encoded (v1%2E2), and is read as the
    // action 2 of a group v1.
    const encoded = { request: new Request("http://localhost/public?_action=v1%252E2"), locals: {} };
    for (const prefix of ["/_actions/v1.2", "/_actions/v1/2", "/_actions/v1"]) {
      expect((await auth.under(prefix)(encoded, next)).status, prefix).toBe(401);
    }
    expect(await (await auth.under("/_actions/v2", "/_actions/v1.3")(encoded, next)).text()).toBe("ran");
    // Where no prefix is at or below /_actions, no action can be covered, and the names are not read.
    let read = 0;
    const getAll = () => {
      read++;
      return ["wipe"];
    };
    const counted = context({
      url: { pathname: "/public", searchParams: { getAll } },
      routePattern: "/public",
      params: {},
    });
    expect(await (await auth.under("/api", "/_actionsx", "/x/_actions")(counted, next)).text()).toBe("ran");
    expect(read).toBe(0);
    expect((await auth.under("/api", "/_actions/wipe")(counted, next)).status).toBe(401);
    expect(read).toBe(1);
    // The cost of a request grows with its length and with nothing else: a long query of names with
    // dots takes about as long as one of names without. (Reading every dot both ways took 64 times
    // as long: a quarter of a second for a query of 16 KB, which anyone can send without a token.)
    const timed = (name: (nth: number) => string) => {
      const query = Array.from({ length: 5000 }, (_, nth) => `_action=${name(nth)}`).join("&");
      const long = { request: new Request(`http://localhost/public?${query}`), locals: {} };
      return async () => {
        const started = performance.now();
        expect(await (await auth.under("/_actions/z")(long, next)).text()).toBe("ran");
        return performance.now() - started;
      };
    };
    const plain = timed((nth) => `abcde${nth}f%2525252525252541`);
    const dotted = timed((nth) => `a.b.c.d.e.${nth}.%2525252525252541`);
    // The best of five turns each, taken in turn, so that a busy machine slows both alike.
    const best = { plain: Number.POSITIVE_INFINITY, dotted: Number.POSITIVE_INFINITY };
    for (let turn = 0; turn < 5; turn++) {
      best.plain = Math.min(best.plain, await plain());
      best.dotted = Math.min(best.dotted, await dotted());
    }
    expect(best.dotted).toBeLessThan(best.plain * 16 + 5);
    ran = 0;
    // Without url and routePattern, the middleware reads the request's own URL.
    expect(await (await onRequest(context({}), next)).text()).toBe("ran");
    expect((await onRequest({ ...context({}), request: new Request("http://localhost/%61pi/x") }, next)).status).toBe(
      401,
    );
    expect(ran).toBe(1);

    throws(() => auth.under(), /needs the paths to protect/);
    throws(() => auth.under("api"), /starts with "\/"/);
    throws(() => auth.under("/api/*"), /not a pattern/);
    throws(() => auth.under("/%61pi"), /plain segments/);
    await onRequest.ready();
    expect(() => onRequest.from({ locals: {} })).toThrow(/did not authenticate/);
  });

  it("refuses bad options when created; ready() rejects a configuration that refuses every request", async () => {
    throws(
      () => requireAuth({ issuer: ISSUER, jwksUri: "http://id.example.com/jwks", audience: AUDIENCE }),
      /uses http/,
    );
    throws(() => requireAuth({ issuer: ISSUER } as never), /audience is required/);
    const keys = await jwk.toPublic(await jwk.generate("ML-DSA-65"));
    await expect(
      requireAuth({ issuer: ISSUER, audience: AUDIENCE, keys, profile: "cnsa2-strict" }).ready(),
    ).rejects.toMatchObject({ code: "ERR_CONFIGURATION" });
  });
});

describe("latticegate/astro under a base path (base)", () => {
  let based: Awaited<ReturnType<typeof astroApp>>;
  beforeAll(async () => {
    based = await astroApp({ base: "/app" });
  });
  afterAll(async () => {
    await based.close();
    globalThis.latticegateTest = undefined;
  });

  it("under(...) names routes, so a base path in front of them changes nothing", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    globalThis.latticegateTest = { onRequest: requireAuth(issuer.authenticatorOptions()).under("/api") };
    const token = await issuer.tokenFor({ sub: "alice" });
    const get = (path: string, authorization?: string) =>
      overHttp(based.port, {
        method: "GET",
        path,
        headers: authorization === undefined ? [] : [["authorization", authorization]],
      });
    // context.url.pathname is /app/api/...: only the matched route says that these are below /api.
    const routed: Readonly<Record<string, object>> = {
      "/app/api/orders": { user: "alice" },
      "/app/%61pi/orders": { user: "alice" },
      "/app/api/items": { route: "section", section: "api", user: "alice" },
    };
    for (const [path, body] of Object.entries(routed)) {
      expect((await get(path)).status, `${path} without a token`).toBe(401);
      const let_through = await get(path, `Bearer ${token}`);
      expect([let_through.status, let_through.body], path).toEqual([200, body]);
    }
    expect((await get("/app/public")).body).toEqual({ route: "public", user: null });
    expect((await get("/app/shop/items")).body).toMatchObject({ section: "shop", user: null });
  });

  it("under(...) names an action without the base path too", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    const token = await issuer.tokenFor({ sub: "alice" });
    const actionRan: unknown[] = [];
    const post = (path: string, authorization?: string) =>
      overHttp(based.port, {
        method: "POST",
        path,
        headers: [
          ["origin", `http://127.0.0.1:${based.port}`],
          ["content-type", "application/x-www-form-urlencoded"],
          ...(authorization === undefined ? [] : ([["authorization", authorization]] as [string, string][])),
        ],
        body: "a=1",
      });
    // The action's own address, and a form posted to a page: both behind the base path.
    const calls = ["/app/_actions/admin.drop", "/app/open?_action=admin.drop"];
    for (const prefix of ["/_actions", "/_actions/admin", "/_actions/admin.drop"]) {
      actionRan.length = 0;
      globalThis.latticegateTest = { onRequest: auth.under(prefix), actionRan };
      for (const path of calls) expect((await post(path)).status, `${path} without a token, ${prefix}`).toBe(401);
      expect(actionRan, prefix).toEqual([]);
      for (const path of calls) expect((await post(path, `Bearer ${token}`)).status, `${path}, ${prefix}`).toBe(200);
      expect(actionRan, prefix).toEqual(calls.map(() => ({ action: "admin.drop", user: "alice" })));
    }
  });
});

describe("latticegate/astro and Astro's route cache (the app built for production)", () => {
  let built: Awaited<ReturnType<typeof astroBuiltApp>>;
  beforeAll(async () => {
    built = await astroBuiltApp();
  }, 180_000);
  afterAll(() => {
    built.close();
    globalThis.latticegateTest = undefined;
  });

  const get = async (path: string, authorization?: string) => {
    const response = await built.fetch(
      new Request(`http://localhost${path}`, authorization === undefined ? {} : { headers: { authorization } }),
    );
    return { status: response.status, cache: response.headers.get("x-astro-cache"), body: await response.json() };
  };

  it("has the cache on: Astro stores an answer and gives it again before any middleware runs", async () => {
    let ran = 0;
    globalThis.latticegateTest = {
      onRequest: (_context, next) => {
        ran += 1;
        return next();
      },
    };
    // A public route that asks for its answer to be cached ...
    expect(await get("/cached")).toEqual({ status: 200, cache: "MISS", body: { route: "public-cached", served: 1 } });
    expect(await get("/cached")).toEqual({ status: 200, cache: "HIT", body: { route: "public-cached", served: 1 } });
    // ... and the routes below /api, by their own call (cached.ts) and by a rule in the
    // configuration (orders.ts), when no middleware says otherwise. The second answer comes from
    // the cache: no middleware ran for it, so none could have asked it for a token.
    expect((await get("/api/cached?unchecked")).cache).toBe("MISS");
    expect((await get("/api/orders?unchecked")).cache).toBe("MISS");
    expect(ran).toBe(3);
    expect((await get("/api/cached?unchecked")).cache).toBe("HIT");
    expect((await get("/api/orders?unchecked")).cache).toBe("HIT");
    expect(ran).toBe(3);
  });

  it("keeps the answer to a request that was asked for a token out of the cache, and the refusal too", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    const [alice, bob] = await Promise.all([issuer.tokenFor({ sub: "alice" }), issuer.tokenFor({ sub: "bob" })]);
    for (const [name, onRequest] of [
      ["under", auth.under("/api")],
      ["all", auth],
    ] as const) {
      globalThis.latticegateTest = { onRequest };
      // Each route under its own address per round: what one round stored would answer the next.
      for (const path of [`/api/cached?${name}`, `/api/orders?${name}`]) {
        const user = (sub: string) => (path.startsWith("/api/cached") ? { route: "cached", user: sub } : { user: sub });
        // A refusal first: stored, it would refuse every client with a valid token.
        expect((await get(path)).status, `${path}, no token`).toBe(401);
        // Alice's answer: stored, it would go to the next request, token or no token.
        expect(await get(path, `Bearer ${alice}`), `${path}, alice`).toEqual({
          status: 200,
          cache: null,
          body: user("alice"),
        });
        expect((await get(path)).status, `${path}, no token after alice`).toBe(401);
        expect((await get(path, "Bearer junk")).status, `${path}, not a token after alice`).toBe(401);
        expect(await get(path, `Bearer ${bob}`), `${path}, bob`).toEqual({
          status: 200,
          cache: null,
          body: user("bob"),
        });
      }
    }
    // What under("/api") does not cover is cached as before.
    globalThis.latticegateTest = { onRequest: auth.under("/api") };
    expect((await get("/cached?open")).cache).toBe("MISS");
    expect((await get("/cached?open")).cache).toBe("HIT");
  });

  // Four more ways an answer gets into the cache, each shown first without the middleware (the
  // second request is answered from the cache), then behind it: alice's answer, then nobody's.
  const page = async (path: string, authorization?: string) => {
    const response = await built.fetch(
      new Request(`http://localhost${path}`, authorization === undefined ? {} : { headers: { authorization } }),
    );
    return { status: response.status, cache: response.headers.get("x-astro-cache"), text: await response.text() };
  };
  const passThrough: AstroMiddleware = (_context, next) => next();
  /** A middleware in front that is still at work when the page's components render, as an access log is. */
  const slow: AstroMiddleware = async (_context, next) => {
    const response = await next();
    await new Promise((resolve) => setTimeout(resolve, 40));
    return response;
  };

  it("keeps it out when the route sends the cache's header fields itself, or a component asks late", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    const alice = `Bearer ${await issuer.tokenFor({ sub: "alice" })}`;
    for (const path of ["/api/header", "/api/late"]) {
      globalThis.latticegateTest = { beforeRequest: slow, onRequest: passThrough };
      expect((await page(`${path}?unchecked`)).cache, `${path}, no middleware`).toBe("MISS");
      expect((await page(`${path}?unchecked`)).cache, `${path}, no middleware`).toBe("HIT");
      for (const [name, onRequest] of [
        ["under", auth.under("/api")],
        ["all", auth],
      ] as const) {
        globalThis.latticegateTest = { beforeRequest: slow, onRequest };
        const first = await page(`${path}?${name}`, alice);
        expect([first.status, first.cache], `${path}, ${name}, alice`).toEqual([200, null]);
        expect(first.text, `${path}, ${name}, alice`).toContain("alice");
        expect((await page(`${path}?${name}`)).status, `${path}, ${name}, no token after alice`).toBe(401);
        // Alice again: rendered again, not taken from the cache.
        expect((await page(`${path}?${name}`, alice)).cache, `${path}, ${name}, alice again`).toBeNull();
      }
    }
  });

  it("keeps it out when a public route answers with a protected one and then asks for the cache", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    const alice = `Bearer ${await issuer.tokenFor({ sub: "alice" })}`;
    // /wrap rewrites to /api/orders, then calls cache.set (or, with ?header, sends the field itself).
    for (const query of ["set", "header"]) {
      globalThis.latticegateTest = { onRequest: passThrough };
      expect((await page(`/wrap?${query}&unchecked`)).cache, `${query}, no middleware`).toBe("MISS");
      expect((await page(`/wrap?${query}&unchecked`)).cache, `${query}, no middleware`).toBe("HIT");
      globalThis.latticegateTest = { onRequest: auth.under("/api") };
      const first = await page(`/wrap?${query}`, alice);
      expect([first.status, first.cache, first.text], query).toEqual([200, null, JSON.stringify({ user: "alice" })]);
      expect((await page(`/wrap?${query}`)).status, `${query}, no token after alice`).toBe(401);
    }
  });

  it("keeps it out when Astro's i18n fallback answers a protected address with a public page that asks for it", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    const alice = `Bearer ${await issuer.tokenFor({ sub: "alice" })}`;
    // The public page is cached at its own address, with or without the middleware ...
    globalThis.latticegateTest = { onRequest: auth.under("/es") };
    expect(await page("/shop")).toMatchObject({ status: 200, cache: "MISS" });
    expect(await page("/shop")).toMatchObject({ status: 200, cache: "HIT", text: expect.stringContaining("nobody") });
    // ... and at /es/shop too when nothing asks for a token there: Astro answers it with /shop.
    globalThis.latticegateTest = { onRequest: passThrough };
    expect((await page("/es/shop?unchecked")).cache).toBe("MISS");
    expect((await page("/es/shop?unchecked")).cache).toBe("HIT");
    // Under "/es", the page is rendered for alice by a second run of the middleware, at a route it
    // does not cover. That answer is not stored, and the address still asks for a token.
    globalThis.latticegateTest = { onRequest: auth.under("/es") };
    const first = await page("/es/shop", alice);
    expect([first.status, first.cache], "alice").toEqual([200, null]);
    expect(first.text).toContain("shop for alice");
    expect((await page("/es/shop")).status, "no token after alice").toBe(401);
    expect((await page("/es/shop", alice)).cache, "alice again").toBeNull();
  });
});
