// latticegate/sveltekit through SvelteKit's own request handling: the minimal app of
// test/apps/sveltekit, built with SvelteKit's Vite plugin and served by its server, over a real
// socket through @sveltejs/kit/node (as adapter-node serves it) and in-process with
// server.respond(). Its src/hooks.server.ts runs, in SvelteKit's sequence(), a hook that plants
// the kit's value in event.locals.auth, the handle under test, and a hook after it; the route
// answers { user } from event.locals.auth for every method.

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
