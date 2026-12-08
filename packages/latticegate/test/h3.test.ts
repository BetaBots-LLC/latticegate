// latticegate/h3 through H3's own request handling, in both majors: H3 2 (Nitro 3), with
// app.fetch() and over a real socket through toNodeHandler(); and H3 1 (Nitro 2, which Nuxt 3 and
// 4 run on), over a real socket through toNodeListener(). The middleware (app.use) and the wrapper
// of one handler (auth.protect) are each held to the adapter kit, with a middleware before them
// that plants the kit's value in event.context.auth.

import { createServer, type RequestListener, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { defineHandler, H3, type H3Event, toNodeHandler } from "h3";
import { createApp, createRouter, defineEventHandler, type H3Event as H3EventV1, toNodeListener } from "h3v1";
import { afterEach, describe, expect, it } from "vitest";
import { z } from "zod";
import type { AuthenticatorOptions, AuthResult } from "../dist/auth.js";
import { requireAuth } from "../dist/h3.js";
import { jwk } from "../dist/node.js";
import { createTestIssuer } from "../dist/testing.js";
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

type Slot = ReturnType<typeof plantSlot>;

const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => new Promise((resolve) => server.close(resolve))));
});

const listen = async (listener: RequestListener): Promise<number> => {
  const server = createServer(listener);
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return (server.address() as AddressInfo).port;
};

/** H3 2: a middleware that plants the kit's value and records what is there once the handler has answered. */
const plantV2 = (slot: Slot) => async (event: H3Event, next: () => unknown) => {
  if (slot.planted !== undefined) event.context.auth = slot.planted as never;
  try {
    return await next();
  } finally {
    slot.record(event.context.auth);
  }
};

/** An H3 2 app with the kit's route, behind the middleware (`use`) or with the wrapped handler (`handler`). */
const appV2 = (options: AuthenticatorOptions, slot: Slot, form: "use" | "protect") => {
  const auth = requireAuth(options);
  const app = new H3().use(plantV2(slot));
  if (form === "use") {
    return app.use(auth).all("/api/orders", (event) => ({ user: auth.from(event).claims.sub ?? null }));
  }
  return app.all("/api/orders", defineHandler(auth.protect((_event, token) => ({ user: token.claims.sub ?? null }))));
};

/** An H3 1 app (as Nitro 2 builds one) with the kit's route, behind the middleware or with the wrapped handler. */
const appV1 = (options: AuthenticatorOptions, slot: Slot, form: "use" | "protect") => {
  const auth = requireAuth(options);
  const app = createApp({
    onAfterResponse: (event: H3EventV1) => {
      slot.record(event.context.auth);
    },
  });
  app.use(
    defineEventHandler((event) => {
      if (slot.planted !== undefined) event.context.auth = slot.planted as never;
    }),
  );
  if (form === "use") app.use(defineEventHandler(auth));
  const router = createRouter().use(
    "/api/orders",
    form === "use"
      ? defineEventHandler((event) => ({ user: auth.from(event).claims.sub ?? null }))
      : defineEventHandler(auth.protect((_event, token) => ({ user: token.claims.sub ?? null }))),
  );
  app.use(router);
  return app;
};

describe("latticegate/h3", () => {
  for (const form of ["use", "protect"] as const) {
    const what = form === "use" ? "app.use(auth)" : "auth.protect(fn)";

    it(`H3 2, ${what}: passes the adapter kit through app.fetch()`, async () => {
      const { options, check } = await adapterKit();
      const slot = plantSlot();
      const app = appV2(options, slot, form);
      await check(slot.send(async (request) => fetchAnswer(await app.fetch(fetchRequest(request)))));
    });

    it(`H3 2, ${what}: passes the adapter kit over HTTP (toNodeHandler)`, async () => {
      const { options, check } = await adapterKit();
      const slot = plantSlot();
      const port = await listen(toNodeHandler(appV2(options, slot, form)) as RequestListener);
      expectHeadWithoutBody(await check(slot.send((request) => overHttp(port, request))));
    });

    it(`H3 1 (Nitro 2, Nuxt), ${what}: passes the adapter kit over HTTP (toNodeListener)`, async () => {
      const { options, check } = await adapterKit();
      const slot = plantSlot();
      const port = await listen(toNodeListener(appV1(options, slot, form)) as RequestListener);
      expectHeadWithoutBody(await check(slot.send((request) => overHttp(port, request))));
    });
  }

  it("types the token: auth.protect's second argument and auth.from(event), with a claims schema", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = requireAuth({ ...issuer.authenticatorOptions(), claims: z.object({ orgId: z.string() }) });
    const app = new H3()
      .get(
        "/api/org",
        auth.protect((_event, token) => {
          const orgId: string = token.claims.orgId;
          // @ts-expect-error not in the schema
          void token.claims.tenant;
          return { orgId };
        }),
      )
      .use("/api/me", auth)
      .get("/api/me", (event) => ({
        orgId: auth.from(event).claims.orgId,
        sub: (event.context.auth as AuthResult).claims.sub,
      }));
    const headers = { authorization: `Bearer ${await issuer.tokenFor({ sub: "alice", orgId: "acme" })}` };
    expect(await (await app.fetch(new Request("http://localhost/api/org", { headers }))).json()).toEqual({
      orgId: "acme",
    });
    expect(await (await app.fetch(new Request("http://localhost/api/me", { headers }))).json()).toEqual({
      orgId: "acme",
      sub: "alice",
    });
    expect(() => auth.from({ context: {} })).toThrow(/did not authenticate/);
    // A token someone put in event.context.auth is not one the middleware verified.
    const planted = { claims: { sub: "mallory", orgId: "evil" }, scopes: [] };
    expect(() => auth.from({ context: { auth: planted } })).toThrow(/did not authenticate/);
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
