// latticegate/sveltekit through SvelteKit's own request handling: the minimal app of
// test/apps/sveltekit, built with SvelteKit's Vite plugin and served by its server, over a real
// socket through @sveltejs/kit/node (as adapter-node serves it) and in-process with
// server.respond(). Its src/hooks.server.ts runs, in SvelteKit's sequence(), a hook that plants
// the kit's value in event.locals.auth, the handle under test, and a hook after it; the route
// answers { user } from event.locals.auth for every method. The app has more routes for
// under(...): a public one, one whose first segment is a parameter, one in a group, two with an
// optional or a rest parameter in front, one that asks the protected route with event.fetch, a
// page with a remote form and a public page, and a reroute hook the test process can set.

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { z } from "zod";
import { jwk } from "../dist/node.js";
import { requireAuth } from "../dist/sveltekit.js";
import { type AdapterAnswer, type AdapterRequest, createTestIssuer } from "../dist/testing.js";
import { type SvelteKitHandle, sveltekitApp } from "./framework-apps.js";
import {
  AUDIENCE,
  adapterKit,
  expectHeadWithoutBody,
  fetchAnswer,
  fetchRequest,
  ISSUER,
  overHttp,
  plantSlot,
  throws,
} from "./kit-helpers.js";

let app: Awaited<ReturnType<typeof sveltekitApp>>;

/**
 * The cases SvelteKit answers before any hook runs, a gap the module documents: in production its
 * CSRF check (internal_respond in @sveltejs/kit/src/runtime/server/respond.js) refuses (403) a
 * POST, PUT, PATCH or DELETE without a Content-Type whose Origin is not the app's, with a valid
 * token or without one.
 */
const CSRF: Readonly<Record<string, number>> = Object.fromEntries(
  ["POST", "PUT", "PATCH", "DELETE"].flatMap((method) => [
    [`${method} without a token`, 403],
    [`${method} with a valid token reaches the route`, 403],
  ]),
);

beforeAll(async () => {
  app = await sveltekitApp();
});
afterAll(async () => {
  await app.close();
  globalThis.latticegateTest = undefined;
});

/**
 * The hook before the one under test, which plants the kit's value in locals.auth and records what
 * is there afterwards, and the kit's `send` through it: a request SvelteKit answers before any hook
 * (its CSRF check) records nothing in its place.
 */
const planting = (slot: ReturnType<typeof plantSlot>) => {
  let hooked = false;
  const before: SvelteKitHandle = async ({ event, resolve }) => {
    hooked = true;
    if (slot.planted !== undefined) event.locals.auth = slot.planted;
    try {
      return await resolve(event);
    } finally {
      slot.record(event.locals.auth);
    }
  };
  const send = (to: (request: AdapterRequest) => Promise<AdapterAnswer>) =>
    slot.send(async (request) => {
      hooked = false;
      const answer = await to(request);
      if (!hooked) slot.record(undefined);
      return answer;
    });
  return { before, send };
};

describe("latticegate/sveltekit", () => {
  it("passes the adapter kit over HTTP, in SvelteKit's sequence(), but the cases its CSRF check answers", async () => {
    const { options, check } = await adapterKit();
    const { before, send } = planting(plantSlot());
    globalThis.latticegateTest = { before, handle: requireAuth(options) };
    expectHeadWithoutBody(
      await check(
        send((request) => overHttp(app.port, request)),
        CSRF,
      ),
    );
  });

  it("passes the adapter kit through server.respond(), but the cases its CSRF check answers", async () => {
    const { options, check } = await adapterKit();
    const { before, send } = planting(plantSlot());
    globalThis.latticegateTest = { before, handle: requireAuth(options) };
    await check(
      send(async (request) => fetchAnswer(await app.respond(fetchRequest(request, "http://localhost")))),
      CSRF,
    );
  });

  it("types event.locals.auth, and auth.from(event) with a claims schema", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth({ ...issuer.authenticatorOptions(), claims: z.object({ orgId: z.string() }) });
    const seen: string[] = [];
    globalThis.latticegateTest = {
      handle: auth,
      after: async ({ event, resolve }) => {
        const orgId: string = auth.from(event).claims.orgId;
        const locals = event.locals as App.Locals;
        const sub: string | undefined = locals.auth?.claims.sub;
        seen.push(`${orgId}:${sub}`);
        return resolve(event);
      },
    };
    const token = await issuer.tokenFor({ sub: "alice", orgId: "acme" });
    const ok = await app.respond(
      new Request("http://localhost/api/orders", { headers: { authorization: `Bearer ${token}` } }),
    );
    expect(await ok.json()).toEqual({ user: "alice" });
    expect(seen).toEqual(["acme:alice"]);
    expect(() => auth.from({ locals: {} })).toThrow(/did not authenticate/);
    // A token someone put in locals.auth is not one the hook verified.
    const planted = { claims: { sub: "mallory", orgId: "evil" }, scopes: [] };
    expect(() => auth.from({ locals: { auth: planted } })).toThrow(/did not authenticate/);
  });

  it("under(...) asks for a token on every spelling of a path SvelteKit routes below the prefix", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    globalThis.latticegateTest = { handle: auth.under("/api") };
    const token = await issuer.tokenFor({ sub: "alice" });
    const get = (path: string, authorization?: string) =>
      overHttp(app.port, {
        method: "GET",
        path,
        headers: authorization === undefined ? [] : [["authorization", authorization]],
      });
    // Each of these reaches a route below /api: SvelteKit decodes a path before it matches
    // (decode_pathname in @sveltejs/kit/src/utils/url.js), so the encoded spellings do too.
    const routed: Readonly<Record<string, object>> = {
      "/api/orders": { user: "alice" },
      "/%61pi/orders": { user: "alice" },
      "/ap%69/orders": { user: "alice" },
      "/%61%70%69/%6f%72%64%65%72%73": { user: "alice" },
      "/api/grouped": { route: "grouped", user: "alice" },
      "/%61pi/grouped": { route: "grouped", user: "alice" },
      // the route /[section]/items, with section "api"
      "/api/items": { route: "section", section: "api", user: "alice" },
      "/%61pi/items": { route: "section", section: "api", user: "alice" },
    };
    for (const [path, body] of Object.entries(routed)) {
      const refused = await get(path);
      expect(refused.status, `${path} without a token`).toBe(401);
      expect(refused.body, path).toEqual({ error: "unauthorized", message: "Authentication required." });
      const let_through = await get(path, `Bearer ${token}`);
      expect(let_through.status, `${path} with a token`).toBe(200);
      expect(let_through.body, path).toEqual(body);
    }
    // Below the prefix by some reading, with no route behind them: still 401, never the route's answer.
    for (const path of [
      "/api",
      "/api/",
      "/api/nothing",
      "/API/orders",
      "/api%2Forders",
      "//api/orders",
      "/%2561pi/orders",
    ]) {
      expect((await get(path)).status, path).toBe(401);
    }
  });

  it("under(...) leaves every other route unchecked, and without a token in locals", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    const from: string[] = [];
    globalThis.latticegateTest = {
      // A value planted before the hook does not survive it, on a route it does not check either.
      before: ({ event, resolve }) => {
        event.locals.auth = { claims: { sub: "mallory" }, scopes: [] };
        return resolve(event);
      },
      handle: auth.under("/api", "/admin/"),
      after: ({ event, resolve }) => {
        try {
          from.push(auth.from(event).claims.sub ?? "");
        } catch (error) {
          from.push((error as { code?: string }).code ?? String(error));
        }
        return resolve(event);
      },
    };
    const token = await issuer.tokenFor({ sub: "alice" });
    const open: Readonly<Record<string, object>> = {
      "/public": { route: "public", user: null },
      "/%70ublic": { route: "public", user: null },
      "/shop/items": { route: "section", section: "shop", user: null },
      "/.well-known/keys": { route: "keys", user: null },
    };
    for (const [path, body] of Object.entries(open)) {
      for (const headers of [[], [["authorization", `Bearer ${token}`]], [["authorization", "Bearer junk"]]] as [
        string,
        string,
      ][][]) {
        const answer = await overHttp(app.port, { method: "GET", path, headers });
        expect(answer.status, path).toBe(200);
        expect(answer.body, path).toEqual(body);
      }
    }
    // auth.from(event) refuses to hand out a token for a request the hook did not check.
    expect(new Set(from)).toEqual(new Set(["ERR_CONFIGURATION"]));
    // Not below a prefix by whole segments, and no route: SvelteKit's own 404.
    for (const path of ["/apis", "/api-docs", "/administrator"]) {
      expect((await overHttp(app.port, { method: "GET", path, headers: [] })).status, path).toBe(404);
    }
    expect((await overHttp(app.port, { method: "GET", path: "/admin", headers: [] })).status).toBe(401);
  });

  it("under(...) lets SvelteKit prerender a public page, and still asks below a prefix", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    // While it prerenders, SvelteKit makes the query of event.url unreadable (the getter throws) before the hook runs.
    const seen: string[] = [];
    globalThis.latticegateTest = {
      before: ({ event, resolve }) => {
        try {
          seen.push(`readable: ${String((event as { url: URL }).url.searchParams)}`);
        } catch (error) {
          seen.push((error as Error).message);
        }
        return resolve(event);
      },
      handle: auth.under("/api"),
    };
    const prerender = (path: string) => app.prerender(new Request(`http://localhost${path}`));
    // Let through to SvelteKit, whose answer for a route that is not marked for prerendering is 204.
    expect((await prerender("/public")).status).toBe(204);
    expect((await prerender("/shop/items")).status).toBe(204);
    expect(seen).toHaveLength(2);
    for (const message of seen)
      expect(message).toMatch(/Cannot access `url\.searchParams` on a page with prerendering/);
    // Below the prefix nothing is prerendered: the build fails on this answer, as the module says.
    expect((await prerender("/api/orders")).status).toBe(401);
    expect((await prerender("/api/nothing")).status).toBe(401);
    // And a query that names a remote function is still seen, through the request's own URL.
    expect((await prerender("/public?/remote=x")).status).toBe(401);
  });

  it("under(...) goes by the route a reroute hook leads to, and by the path that was asked for", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    globalThis.latticegateTest = {
      handle: auth.under("/api"),
      reroute: (pathname) =>
        ({ "/orders-alias": "/api/orders", "/api/moved": "/public", "/shop-alias": "/api/items" })[pathname],
    };
    const token = await issuer.tokenFor({ sub: "alice" });
    const get = (path: string, authorization?: string) =>
      overHttp(app.port, {
        method: "GET",
        path,
        headers: authorization === undefined ? [] : [["authorization", authorization]],
      });
    // A public path that leads to a protected route, static or by a parameter.
    expect((await get("/orders-alias")).status).toBe(401);
    expect((await get("/orders-alias", `Bearer ${token}`)).body).toEqual({ user: "alice" });
    expect((await get("/shop-alias")).status).toBe(401);
    expect((await get("/shop-alias", `Bearer ${token}`)).body).toMatchObject({ section: "api", user: "alice" });
    // A path below the prefix that leads to a public route is still asked for a token.
    expect((await get("/api/moved")).status).toBe(401);
    expect((await get("/api/moved", `Bearer ${token}`)).body).toEqual({ route: "public", user: "alice" });
  });

  it("under(...) asks for a token whatever an optional or a rest parameter puts in front of the prefix", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    globalThis.latticegateTest = { handle: auth.under("/api", "/admin") };
    const token = await issuer.tokenFor({ sub: "alice" });
    const get = (path: string, authorization?: string) =>
      overHttp(app.port, {
        method: "GET",
        path,
        headers: authorization === undefined ? [] : [["authorization", authorization]],
      });
    // The routes /[[lang]]/api/localized and /[...rest]/admin/report: one handler each, whatever
    // the request puts in front, so one answer each.
    const routed: Readonly<Record<string, object>> = {
      "/api/localized": { route: "localized", lang: null, user: "alice" },
      "/en/api/localized": { route: "localized", lang: "en", user: "alice" },
      "/zzz/api/localized": { route: "localized", lang: "zzz", user: "alice" },
      "/zzz/%61pi/localized": { route: "localized", lang: "zzz", user: "alice" },
      "/admin/report": { route: "report", rest: "", user: "alice" },
      "/a/admin/report": { route: "report", rest: "a", user: "alice" },
      "/a/b/admin/report": { route: "report", rest: "a/b", user: "alice" },
    };
    for (const [path, body] of Object.entries(routed)) {
      const refused = await get(path);
      expect(refused.status, `${path} without a token`).toBe(401);
      const let_through = await get(path, `Bearer ${token}`);
      expect([let_through.status, let_through.body], `${path} with a token`).toEqual([200, body]);
    }
  });

  it("under(...) asks a remote form for a token, at its own address and posted to a public page", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const gate = requireAuth(issuer.authenticatorOptions()).under("/api");
    const remoteRan: unknown[] = [];
    globalThis.latticegateTest = { handle: gate, remoteRan };
    const token = await issuer.tokenFor({ sub: "alice" });
    // The page below /api renders the form: its action names the remote function, its input the field.
    const page = await app.respond(
      new Request("http://localhost/api/account", { headers: { authorization: `Bearer ${token}` } }),
    );
    const html = await page.text();
    const id = decodeURIComponent(/action="\?\/remote=([^"&]+)"/.exec(html)?.[1] ?? "");
    const field = /<input[^>]*\sname="([^"]+)"/.exec(html)?.[1] ?? "";
    expect([page.status, id, field], html).toEqual([
      200,
      expect.stringMatching(/\/save$/),
      expect.stringContaining("note"),
    ]);
    const post = (path: string, authorization?: string) =>
      app.respond(
        new Request(`http://localhost${path}`, {
          method: "POST",
          headers: {
            origin: "http://localhost",
            accept: "text/html",
            "content-type": "application/x-www-form-urlencoded",
            ...(authorization === undefined ? {} : { authorization }),
          },
          body: `${encodeURIComponent(field)}=hello`,
        }),
      );
    // SvelteKit runs a remote form for a POST to any page that names it in the query, here a public one.
    const onPublicPage = `/open?/remote=${encodeURIComponent(id)}`;
    for (const path of [`/_app/remote/${id}`, onPublicPage, `/api/account?/remote=${encodeURIComponent(id)}`]) {
      expect((await post(path)).status, `${path} without a token`).toBe(401);
      expect((await post(path, "Bearer junk")).status, `${path} with a token that is not one`).toBe(401);
    }
    expect(remoteRan).toEqual([]);
    // With a token it runs, as the verified user.
    expect((await post(onPublicPage, `Bearer ${token}`)).status).toBe(200);
    expect(remoteRan).toEqual([{ data: { note: "hello" }, user: "alice" }]);
    // The page itself, asked for without the parameter, stays public.
    expect((await app.respond(new Request("http://localhost/open"))).status).toBe(200);

    // The documented way to leave remote functions public lets the calls at their own address
    // past, and not a request that names one in its query: any page can be asked for with it.
    remoteRan.length = 0;
    globalThis.latticegateTest = {
      handle: (input) => (input.event.isRemoteRequest === true ? input.resolve(input.event) : gate(input)),
      remoteRan,
    };
    expect((await post(`/_app/remote/${id}`)).status).not.toBe(401);
    expect((await post(onPublicPage)).status).toBe(401);
    expect((await post(`/api/account?/remote=${encodeURIComponent(id)}`)).status).toBe(401);
    expect(remoteRan.filter((ran) => (ran as { user: unknown }).user !== null)).toEqual([]);
  });

  it("two under(...) hooks in one sequence() keep each other's token, and still drop a planted one", async () => {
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
    const plant: SvelteKitHandle = ({ event, resolve }) => {
      event.locals.auth = { claims: { sub: "mallory" }, scopes: [] };
      return resolve(event);
    };
    for (const [first, second] of [
      [auth.under("/api"), other.under("/admin")],
      [other.under("/admin"), auth.under("/api")],
      [auth.under("/api"), auth.under("/admin")],
    ]) {
      // The app runs sequence(before, handle, after).
      globalThis.latticegateTest = { before: plant, handle: first, after: second };
      expect((await get("/api/orders", `Bearer ${token}`)).body).toEqual({ user: "alice" });
      expect((await get("/admin/report", `Bearer ${token}`)).body).toMatchObject({ route: "report", user: "alice" });
      expect((await get("/api/orders")).status).toBe(401);
      expect((await get("/admin/report")).status).toBe(401);
      // Neither covers /public: the planted value is gone, with a token or without one.
      expect((await get("/public")).body).toEqual({ route: "public", user: null });
      expect((await get("/public", `Bearer ${token}`)).body).toEqual({ route: "public", user: null });
    }
    // A request both cover is checked by both.
    globalThis.latticegateTest = { handle: auth.under("/api"), after: other.under("/api/orders") };
    expect((await get("/api/orders", `Bearer ${token}`)).body).toEqual({ user: "alice" });
    expect((await get("/api/orders")).status).toBe(401);
  });

  it("under(...) asks a remote function call for a token, and a request it cannot place", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const handle = requireAuth(issuer.authenticatorOptions()).under("/api");
    let resolved = 0;
    const resolve = async () => {
      resolved++;
      return new Response("ran");
    };
    const event = (extra: object) => ({ request: new Request("http://localhost/public"), locals: {}, ...extra });
    // SvelteKit sets url and route of a remote function call from a header of the request.
    const remote = await handle({
      event: event({ url: new URL("http://localhost/public"), route: { id: "/public" }, isRemoteRequest: true }),
      resolve,
    });
    expect(remote.status).toBe(401);
    // A request that names a remote function in its query: SvelteKit runs it on any page.
    for (const url of ["/public?/remote=abc", "/public?%2Fremote=abc", "/public?x=1&/remote", "/public?/remote="]) {
      const named = { url: new URL(`http://localhost${url}`), route: { id: "/public" } };
      expect((await handle({ event: event(named), resolve })).status, url).toBe(401);
      // ... also where only the request's own URL says so.
      const own = { request: new Request(`http://localhost${url}`), locals: {} };
      expect((await handle({ event: own, resolve })).status, url).toBe(401);
    }
    // A route whose parameter is missing cannot be placed; nor can a request without a URL.
    expect((await handle({ event: event({ route: { id: "/[section]/items" } }), resolve })).status).toBe(401);
    const noUrl = { request: { url: "not a url", headers: new Headers() } as Request, locals: {} };
    expect((await handle({ event: noUrl, resolve })).status).toBe(401);
    expect(resolved).toBe(0);
    // Without url and route, the hook reads the request's own URL.
    expect(await (await handle({ event: event({}), resolve })).text()).toBe("ran");
    expect(
      (await handle({ event: { ...event({}), request: new Request("http://localhost/%61pi/x") }, resolve })).status,
    ).toBe(401);
    expect(resolved).toBe(1);
  });

  it("under(...) refuses prefixes that would protect nothing, when it is called", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    throws(() => auth.under(), /needs the paths to protect/);
    throws(() => auth.under("api"), /starts with "\/"/);
    throws(() => auth.under("/api/*"), /not a pattern/);
    throws(() => auth.under("/api/[id]"), /not a pattern/);
    throws(() => auth.under("/%61pi"), /plain segments/);
    throws(() => auth.under(["/api"] as never), /spread it/);
    // The hook it returns has ready() and from(), as the hook itself.
    const scoped = auth.under("/api");
    await scoped.ready();
    expect(() => scoped.from({ locals: {} })).toThrow(/did not authenticate/);
  });

  it("judges a request the server makes to itself (event.fetch) by its own Authorization field", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth(issuer.authenticatorOptions());
    const [alice, bob, expired] = await Promise.all([
      issuer.tokenFor({ sub: "alice" }),
      issuer.tokenFor({ sub: "bob" }),
      issuer.tokenFor({ sub: "bob" }, { expired: true }),
    ]);
    // /relay is public and asks /api/orders with event.fetch: with x-inner-authorization as its
    // Authorization field, or with none of its own (SvelteKit then copies the outer one).
    const relay = (outer: string[], inner?: string) =>
      overHttp(app.port, {
        method: "GET",
        path: "/relay",
        headers: [
          ...outer.map((value): [string, string] => ["authorization", value]),
          ...(inner === undefined ? [] : ([["x-inner-authorization", inner]] as [string, string][])),
        ],
      });
    for (const handle of [auth.under("/api"), auth.under("/api", "/other")]) {
      globalThis.latticegateTest = { handle };
      // Over HTTP the Node.js request is platform.req, as with adapter-node: for the request from
      // event.fetch it is still the outer request, which must not decide.
      expect((await relay([], `Bearer ${alice}`)).body, "no outer token, inner alice").toEqual({ user: "alice" });
      expect((await relay([`Bearer ${alice}`], `Bearer ${bob}`)).body, "outer alice, inner bob").toEqual({
        user: "bob",
      });
      expect((await relay([`Bearer ${alice}`], `Bearer ${expired}`)).status, "outer alice, inner expired").toBe(401);
      expect((await relay([`Bearer ${alice}`], "Basic eDp5")).status, "outer alice, inner Basic").toBe(401);
      expect((await relay([`Bearer ${alice}`], "Bearer junk")).status, "outer alice, inner junk").toBe(401);
      expect((await relay([])).status, "no token at all").toBe(401);
      // No field of its own: SvelteKit copies the outer one, and the outer request decides.
      expect((await relay([`Bearer ${alice}`])).body, "outer alice, copied").toEqual({ user: "alice" });
      // ... including its second Authorization field, refused here as on a direct request.
      const direct = await overHttp(app.port, {
        method: "GET",
        path: "/api/orders",
        headers: [
          ["authorization", `Bearer ${alice}`],
          ["authorization", `Bearer ${bob}`],
        ],
      });
      expect(direct.status).toBe(400);
      const copied = await relay([`Bearer ${alice}`, `Bearer ${bob}`]);
      expect([copied.status, copied.body], "two outer fields, copied").toEqual([direct.status, direct.body]);
      // A field of its own is judged alone, whatever the outer request carries.
      expect((await relay([`Bearer ${alice}`, `Bearer ${expired}`], `Bearer ${bob}`)).body).toEqual({ user: "bob" });
    }
    // In-process, without platform.req, the same answers.
    globalThis.latticegateTest = { handle: auth.under("/api") };
    const inProcess = async (outer: string | undefined, inner: string | undefined) => {
      const headers = new Headers();
      if (outer !== undefined) headers.set("authorization", outer);
      if (inner !== undefined) headers.set("x-inner-authorization", inner);
      const response = await app.respond(new Request("http://localhost/relay", { headers }));
      return [response.status, await response.json()];
    };
    expect(await inProcess(`Bearer ${alice}`, `Bearer ${bob}`)).toEqual([200, { user: "bob" }]);
    expect(await inProcess(undefined, `Bearer ${alice}`)).toEqual([200, { user: "alice" }]);
    expect((await inProcess(`Bearer ${alice}`, `Bearer ${expired}`))[0]).toBe(401);
    expect(await inProcess(`Bearer ${alice}`, undefined)).toEqual([200, { user: "alice" }]);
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

describe("latticegate/sveltekit under a base path (paths.base)", () => {
  let based: Awaited<ReturnType<typeof sveltekitApp>>;
  beforeAll(async () => {
    based = await sveltekitApp({ base: "/app" });
  });
  afterAll(async () => {
    await based.close();
  });

  it("under(...) names routes, so a base path in front of them changes nothing", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    globalThis.latticegateTest = { handle: requireAuth(issuer.authenticatorOptions()).under("/api") };
    const token = await issuer.tokenFor({ sub: "alice" });
    const get = (path: string, authorization?: string) =>
      overHttp(based.port, {
        method: "GET",
        path,
        headers: authorization === undefined ? [] : [["authorization", authorization]],
      });
    // event.url.pathname is /app/api/...: only the matched route says that these are below /api.
    const routed: Readonly<Record<string, object>> = {
      "/app/api/orders": { user: "alice" },
      "/app/%61pi/orders": { user: "alice" },
      "/app/api/grouped": { route: "grouped", user: "alice" },
      "/app/api/items": { route: "section", section: "api", user: "alice" },
      "/app/%61pi/items": { route: "section", section: "api", user: "alice" },
    };
    for (const [path, body] of Object.entries(routed)) {
      expect((await get(path)).status, `${path} without a token`).toBe(401);
      const let_through = await get(path, `Bearer ${token}`);
      expect([let_through.status, let_through.body], path).toEqual([200, body]);
    }
    expect((await get("/app/public")).body).toEqual({ route: "public", user: null });
    expect((await get("/app/shop/items")).body).toMatchObject({ section: "shop", user: null });
  });
});
