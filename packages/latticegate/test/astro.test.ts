// latticegate/astro through Astro's own request handling: the minimal app of test/apps/astro, run
// by Astro's development server in this process and sent requests over a real socket. Its
// src/middleware.ts runs, in Astro's sequence(), a middleware that plants the kit's value in
// context.locals.auth, the middleware under test, and one after it; the endpoint, rendered on
// demand, answers { user } from context.locals.auth for every method.

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { z } from "zod";
import { requireAuth } from "../dist/astro.js";
import { jwk } from "../dist/node.js";
import { type AdapterAnswer, type AdapterRequest, createTestIssuer } from "../dist/testing.js";
import { type AstroMiddleware, astroApp } from "./framework-apps.js";
import { AUDIENCE, adapterKit, expectHeadWithoutBody, ISSUER, overHttp, plantSlot, throws } from "./kit-helpers.js";

let app: Awaited<ReturnType<typeof astroApp>>;

/**
 * The case Astro on Node.js answers otherwise, a gap the module documents: Astro builds
 * context.request from Node's req.headers (makeRequestHeaders in astro/dist/core/app/node.js, the
 * same for the dev server and @astrojs/node), where Node.js keeps only the first of two
 * Authorization fields, so no middleware sees the second, and the first, valid, token is accepted.
 */
const NODE_KEEPS_ONE_FIELD: Readonly<Record<string, number>> = { "two Authorization headers": 200 };

beforeAll(async () => {
  app = await astroApp();
});
afterAll(async () => {
  await app.close();
  globalThis.latticegateTest = undefined;
});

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
