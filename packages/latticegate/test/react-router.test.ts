// latticegate/react-router through React Router's own request handling (framework mode): the
// minimal app of test/apps/react-router, built with React Router's Vite plugin and run by
// createRequestHandler() with Fetch Requests. Its resource route /api/orders takes its middleware,
// loader and action from the test: auth.protect() around the loader and the action, or
// auth.middleware in the route's middleware array after one that plants the kit's value in the
// router context. Either answers { user } for every method.

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { z } from "zod";
import { jwk } from "../dist/node.js";
import { requireAuth } from "../dist/react-router.js";
import { createTestIssuer } from "../dist/testing.js";
import { type ReactRouterArgs, type ReactRouterMiddleware, reactRouterApp } from "./framework-apps.js";
import { AUDIENCE, adapterKit, fetchAnswer, fetchRequest, ISSUER, plantSlot, throws } from "./kit-helpers.js";

let app: Awaited<ReturnType<typeof reactRouterApp>>;

beforeAll(async () => {
  app = await reactRouterApp();
});
afterAll(() => {
  app.close();
  globalThis.latticegateTest = undefined;
});

describe("latticegate/react-router", () => {
  it("auth.protect() around the loader and the action passes the adapter kit", async () => {
    const { options, check } = await adapterKit();
    const auth = requireAuth(options);
    // The token is the route's argument: there is no place to plant one, so `auth` reports what the route received.
    let received: unknown;
    const route = auth.protect((_args: ReactRouterArgs, token) => {
      received = token;
      return Response.json({ user: token.claims.sub ?? null });
    });
    globalThis.latticegateTest = { loader: route, action: route };
    await check(async (request) => {
      received = undefined;
      return { ...(await fetchAnswer(await app.fetch(fetchRequest(request)))), auth: received };
    });
  });

  it("auth.middleware in the route's middleware array passes the adapter kit", async () => {
    const { options, check } = await adapterKit();
    const auth = requireAuth(options);
    const slot = plantSlot();
    let hooked = false;
    // Before the middleware under test: plants the kit's value under its context key, and records what is there afterwards.
    const beforeMiddleware: ReactRouterMiddleware = async ({ context }, next) => {
      hooked = true;
      if (slot.planted !== undefined) context.set(auth.context, slot.planted);
      try {
        return await next();
      } finally {
        let after: unknown;
        try {
          after = context.get(auth.context);
        } catch {
          after = undefined; // never set
        }
        slot.record(after);
      }
    };
    const route = ({ context }: ReactRouterArgs) => Response.json({ user: auth.from(context).claims.sub ?? null });
    globalThis.latticegateTest = { beforeMiddleware, middleware: auth.middleware, loader: route, action: route };
    await check(
      slot.send(async (request) => {
        hooked = false;
        const answer = await fetchAnswer(await app.fetch(fetchRequest(request)));
        if (!hooked) slot.record(undefined);
        return answer;
      }),
    );
  });

  it("types the token: protect's second argument and auth.from(context), with a claims schema", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth({ ...issuer.authenticatorOptions(), claims: z.object({ orgId: z.string() }) });
    globalThis.latticegateTest = {
      middleware: auth.middleware,
      loader: ({ context }) => {
        const orgId: string = auth.from(context).claims.orgId;
        // @ts-expect-error not in the schema
        void auth.from(context).claims.tenant;
        return Response.json({ orgId, from: "middleware" });
      },
      action: auth.protect((_args: ReactRouterArgs, token) => {
        const orgId: string = token.claims.orgId;
        return Response.json({ orgId, from: "protect" });
      }),
    };
    const headers = { authorization: `Bearer ${await issuer.tokenFor({ sub: "alice", orgId: "acme" })}` };
    const get = await app.fetch(new Request("http://localhost/api/orders", { headers }));
    expect(await get.json()).toEqual({ orgId: "acme", from: "middleware" });
    const post = await app.fetch(new Request("http://localhost/api/orders", { method: "POST", headers }));
    expect(await post.json()).toEqual({ orgId: "acme", from: "protect" });
    // A value set under the key by anyone else is not a verified token.
    const context = new Map<object, unknown>();
    const provider = {
      get: (key: object) => context.get(key),
      set: (key: object, value: unknown) => context.set(key, value),
    };
    provider.set(auth.context, { claims: { sub: "mallory", orgId: "evil" }, scopes: [] });
    expect(() => auth.from(provider)).toThrow(/did not authenticate/);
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
