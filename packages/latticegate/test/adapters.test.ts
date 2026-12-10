// The framework adapters, each run in-process against the real framework
// through the adapter kit of latticegate/testing (checkAdapter): every case,
// with every message onError receives held to the advice rule. Express,
// Fastify, Koa, NestJS (on its Express and its Fastify platform) and Hono
// on @hono/node-server are served over a real socket (127.0.0.1, port 0) so
// that two Authorization header fields really arrive as two fields; Hono's
// app.request and TanStack Start take Fetch Requests, which join repeated
// fields with ", ". Each app plants a value where its adapter keeps the
// result, for the kit's planted cases (plantSlot). Where the framework
// parses the body before the adapter can run (Fastify's preHandler of 0.1,
// the guard form of NestJS, auth.middleware in a module on Express), the
// body cases are named with the status it answers instead, as the
// documentation states, and must fail with exactly that; the NestJS guard
// with auth.middleware (#60) passes every case on both platforms.
// Elysia's tests are in test/elysia.test.ts.

import type { EventEmitter } from "node:events";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { serve } from "@hono/node-server";
import {
  All,
  type CanActivate,
  Controller,
  type ExecutionContext,
  Get,
  type INestApplication,
  type LoggerService,
  type MiddlewareConsumer,
  Module,
  type NestModule,
  Req,
  UseGuards,
} from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import type { NestExpressApplication } from "@nestjs/platform-express";
import { FastifyAdapter, type NestFastifyApplication } from "@nestjs/platform-fastify";
import { createMiddleware, createServerFn } from "@tanstack/react-start";
import express from "express";
import express4 from "express4";
import Fastify, { type FastifyInstance, type FastifyRequest } from "fastify";
import { Hono } from "hono";
import Koa from "koa";
import koa2 from "koa2";
import { afterEach, describe, expect, it } from "vitest";
import type { AuthenticatorOptions, AuthResult } from "../dist/auth.js";
import { requireAuth as expressAuth } from "../dist/express.js";
import { authPlugin, requireAuth as fastifyAuth } from "../dist/fastify.js";
import { requireAuth as honoAuth } from "../dist/hono.js";
import { requireAuth as koaAuth } from "../dist/koa.js";
import { requireAuth as nestAuth } from "../dist/nestjs.js";
import { jwk, type LatticegateError } from "../dist/node.js";
import { type AuthContext, runRequestMiddleware, requireAuth as startAuth } from "../dist/tanstack-start.js";
import { type AdapterRequest, createTestIssuer } from "../dist/testing.js";
import {
  AUDIENCE,
  adapterKit,
  BODY_CASES,
  expectHeadWithoutBody,
  fetchAnswer,
  fetchRequest,
  fixture,
  ISSUER,
  overHttp,
  plantSlot,
  throws,
} from "./kit-helpers.js";

type Pairs = [string, string][];
type Slot = ReturnType<typeof plantSlot>;

const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => new Promise((resolve) => s.close(resolve))));
});

/** For the tests outside the kit: a fixture with its own issuer, and options that keep what onError receives. */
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

/** One request over a real socket. */
const get = (port: number, path: string, headers: Pairs = [], method: AdapterRequest["method"] = "GET") =>
  overHttp(port, { method, path, headers });

const listen = async (server: Server): Promise<number> => {
  servers.push(server);
  if (!server.listening) await new Promise<void>((resolve) => server.once("listening", resolve));
  return (server.address() as AddressInfo).port;
};

const NEST_PLATFORMS = ["Express", "Fastify"] as const;
type NestPlatform = (typeof NEST_PLATFORMS)[number];

/**
 * A NestJS app on 127.0.0.1 with GET /public and /api/orders for every
 * method (which answers { user }), guarded by `global` (app.useGlobalGuards)
 * and `route` (@UseGuards on the handler). `ran` counts the handler's calls.
 * With `slot`, a global guard that runs first plants the kit's value in
 * request.auth (and in the Node.js request under Fastify's, request.raw,
 * where auth.middleware would keep it) and records request.auth once the
 * response has gone out.
 */
const nestApp = async (
  platform: NestPlatform,
  guards: { readonly global?: readonly CanActivate[]; readonly route?: readonly CanActivate[] },
  logger: LoggerService | false = false,
  slot?: Slot,
) => {
  const ran: string[] = [];
  @Controller()
  class OrdersController {
    @Get("public")
    open() {
      return { public: true };
    }

    @All("api/orders")
    @UseGuards(...(guards.route ?? []))
    orders(@Req() req: { auth?: AuthResult }) {
      ran.push("handler");
      return { user: req.auth?.claims.sub ?? null };
    }
  }
  @Module({ controllers: [OrdersController] })
  class AppModule {}
  const app =
    platform === "Express"
      ? await NestFactory.create(AppModule, { logger })
      : await NestFactory.create<NestFastifyApplication>(AppModule, new FastifyAdapter(), { logger });
  // The Node.js requests the planter saw: Express's request is one, Fastify's has it in raw.
  const guarded = new WeakSet<object>();
  const planter: CanActivate = {
    canActivate(context) {
      const http = context.switchToHttp();
      const request = http.getRequest<{ auth?: unknown; raw?: { auth?: unknown } }>();
      guarded.add(request.raw ?? request);
      // Express's response is the Node.js response; Fastify's reply has it in raw.
      const response = http.getResponse<{ raw?: EventEmitter }>();
      if (slot?.planted !== undefined) {
        request.auth = slot.planted;
        if (request.raw !== undefined) request.raw.auth = slot.planted;
      }
      (response.raw ?? (response as EventEmitter)).once("finish", () => slot?.record(request.auth));
      return true;
    },
  };
  app.useGlobalGuards(...(slot === undefined ? [] : [planter]), ...(guards.global ?? []));
  return {
    app,
    ran,
    listen: async () => {
      await app.listen(0, "127.0.0.1");
      const server: Server = app.getHttpServer();
      // A request the platform answers before any guard runs (a body it cannot parse) has nothing to record.
      server.on("request", (req: IncomingMessage, res: ServerResponse) => {
        res.once("finish", () => {
          if (!guarded.has(req)) slot?.record(undefined);
        });
      });
      return { port: (server.address() as AddressInfo).port, close: () => app.close() };
    },
  };
};

/**
 * The kit's answers of the guard form of NestJS (the guard alone) that differ from the rest: Nest parses the
 * body before its guards run. auth.middleware closes them.
 */
const NEST_BODY_GAPS: Readonly<Record<NestPlatform, Readonly<Record<string, number>>>> = {
  // Nest's JSON parser (body-parser) runs as Express middleware before the router; other types pass it unparsed.
  Express: { [BODY_CASES.invalidJson]: 400 },
  // Fastify parses the body before its handler, which is where Nest runs guards.
  Fastify: { [BODY_CASES.unknownType]: 415, [BODY_CASES.invalidJson]: 400 },
};

/** The kit's route in a Nest module, answering { user } from request.auth, with no guard. */
const ordersModule = () => {
  @Controller()
  class OrdersController {
    @All("api/orders")
    orders(@Req() req: { auth?: AuthResult | null }) {
      return { user: req.auth?.claims.sub ?? null };
    }
  }
  @Module({ controllers: [OrdersController] })
  class AppModule {}
  return AppModule;
};

/**
 * What the nestjs module documented in 0.1.1 for refusing before the body is parsed, which still works: the
 * Express or Fastify adapter of this package in front of Nest's body parsing, instead of the guard, with code
 * before it that plants the kit's value and records what is in request.auth once the answer has gone out.
 */
const NEST_BEHIND_ADAPTER: Readonly<
  Record<NestPlatform, (options: AuthenticatorOptions, slot: Slot) => Promise<INestApplication>>
> = {
  // Nest without its body parsers, then latticegate/express, then Nest's JSON parser.
  Express: async (options, slot) => {
    const app = await NestFactory.create<NestExpressApplication>(ordersModule(), { logger: false, bodyParser: false });
    app.use((req: IncomingMessage & { auth?: unknown }, res: ServerResponse, next: () => void) => {
      if (slot.planted !== undefined) req.auth = slot.planted;
      res.once("finish", () => slot.record(req.auth));
      next();
    });
    app.use(expressAuth(options));
    app.useBodyParser("json");
    return app;
  },
  // latticegate/fastify's plugin on Nest's Fastify instance: its hook runs in onRequest.
  Fastify: async (options, slot) => {
    const app = await NestFactory.create<NestFastifyApplication>(ordersModule(), new FastifyAdapter(), {
      logger: false,
    });
    const fastify = app.getHttpAdapter().getInstance();
    fastify.addHook("onRequest", async (request: FastifyRequest) => {
      if (slot.planted !== undefined) (request as { auth?: unknown }).auth = slot.planted;
    });
    fastify.addHook("onResponse", async (request: FastifyRequest) => {
      slot.record(request.auth);
    });
    await app.register(authPlugin, options);
    return app;
  },
};

/** How a NestJS app registers auth.middleware and the guard, in the tests of the early form (#60). */
type NestEarlyForm =
  | "app.use(auth.middleware) on /api and @UseGuards(auth)"
  | "app.use(auth.middleware) and app.useGlobalGuards(auth)"
  | "consumer.apply(auth.middleware) and @UseGuards(auth)";

/**
 * A NestJS app with the kit's route (every method) and GET /public, protected by auth.middleware and the
 * guard of one requireAuth, registered as `form` says. The route answers { user } from auth.from(req). Nest
 * middleware registered first plants the kit's value where auth.middleware keeps its result (the Node.js
 * request it is given: Express's req, Fastify's request.raw) and records what is there once the answer has
 * gone out.
 */
const nestEarlyApp = async (
  platform: NestPlatform,
  options: AuthenticatorOptions,
  slot: Slot,
  form: NestEarlyForm,
): Promise<INestApplication> => {
  const auth = nestAuth(options);
  const guards = form.includes("@UseGuards") ? [auth] : [];
  @Controller()
  class OrdersController {
    @Get("public")
    open() {
      return { public: true };
    }

    @All("api/orders")
    @UseGuards(...guards)
    orders(@Req() req: object) {
      return { user: auth.from(req).claims.sub ?? null };
    }
  }
  @Module({ controllers: [OrdersController] })
  class AppModule implements NestModule {
    configure(consumer: MiddlewareConsumer) {
      if (form.startsWith("consumer")) consumer.apply(auth.middleware).forRoutes("api/orders");
    }
  }
  const app =
    platform === "Express"
      ? await NestFactory.create(AppModule, { logger: false })
      : await NestFactory.create<NestFastifyApplication>(AppModule, new FastifyAdapter(), { logger: false });
  app.use((req: IncomingMessage & { auth?: unknown }, res: ServerResponse, next: () => void) => {
    if (slot.planted !== undefined) req.auth = slot.planted;
    res.once("finish", () => slot.record(req.auth));
    next();
  });
  if (form.startsWith("app.use(auth.middleware) on /api")) app.use("/api", auth.middleware);
  else if (form.startsWith("app.use")) app.use(auth.middleware);
  app.useGlobalGuards(...(form.includes("useGlobalGuards") ? [auth] : []));
  return app;
};

/**
 * A claims schema (Standard Schema, written by hand) that counts its calls: one per verification, so a
 * request verified twice shows.
 */
const countingSchema = () => {
  const calls = { count: 0 };
  const schema = {
    "~standard": {
      version: 1 as const,
      vendor: "counting",
      validate: (value: unknown) => {
        calls.count += 1;
        return { value: value as { sub?: string } };
      },
    },
  };
  return { calls, schema };
};

/** A Hono app with the kit's route behind `honoAuth`, planting where Hono keeps per-request values. */
const honoApp = (options: AuthenticatorOptions, slot: Slot) =>
  new Hono<{ Variables: { auth: unknown } }>()
    .use("*", async (c, next) => {
      if (slot.planted !== undefined) c.set("auth", slot.planted);
      await next();
      slot.record(c.get("auth"));
    })
    .get("/public", (c) => c.json({ public: true }))
    .use("/api/*", honoAuth(options) as never)
    .all("/api/orders", (c) => c.json({ user: (c.get("auth") as AuthResult).claims.sub ?? null }));

describe("latticegate/hono", () => {
  it("passes the adapter kit through app.request", async () => {
    const { options, check } = await adapterKit();
    const slot = plantSlot();
    const hono = honoApp(options, slot);
    await check(slot.send(async (request) => fetchAnswer(await hono.request(fetchRequest(request)))));
    expect((await hono.request("/public")).status).toBe(200);
  });

  it("passes the adapter kit on @hono/node-server, over a real socket", async () => {
    const { options, check } = await adapterKit();
    const slot = plantSlot();
    const hono = honoApp(options, slot);
    const port = await listen(serve({ fetch: hono.fetch, port: 0, hostname: "127.0.0.1" }) as Server);
    expectHeadWithoutBody(await check(slot.send((request) => overHttp(port, request))));
  });

  it("types c.get('auth') for the routes behind it", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const hono = new Hono().use("/api/*", honoAuth(issuer.authenticatorOptions()));
    hono.get("/api/me", (c) => {
      const { claims, scopes, algorithm, postQuantum } = c.get("auth");
      return c.json({ sub: claims.sub ?? null, scopes, algorithm, postQuantum });
    });
    const token = await issuer.tokenFor({ sub: "alice", scope: "orders:read" });
    const response = await hono.request("/api/me", { headers: { authorization: `Bearer ${token}` } });
    expect(await response.json()).toEqual({
      sub: "alice",
      scopes: ["orders:read"],
      algorithm: "ML-DSA-65",
      postQuantum: true,
    });
  });
});

describe("latticegate/express", () => {
  for (const [version, factory] of [
    ["Express 5", express],
    ["Express 4", express4],
  ] as const) {
    it(`${version}: passes the adapter kit over HTTP`, async () => {
      const { options, check } = await adapterKit();
      const slot = plantSlot();
      const app = factory();
      app.use((req, res, next) => {
        if (slot.planted !== undefined) (req as { auth?: unknown }).auth = slot.planted;
        res.on("finish", () => slot.record(req.auth));
        next();
      });
      app.get("/public", (_req, res) => {
        res.json({ public: true });
      });
      app.use("/api", expressAuth(options));
      app.all("/api/orders", (req, res) => {
        res.json({ user: req.auth?.claims.sub ?? null });
      });
      const port = await listen(app.listen(0, "127.0.0.1"));
      expectHeadWithoutBody(await check(slot.send((request) => overHttp(port, request))));
      expect((await get(port, "/public")).status).toBe(200);
    });
  }

  it("hands an exception after authentication to Express's error handling", async () => {
    const { f, options } = await setup();
    const app = express();
    app.use(expressAuth(options));
    app.get("/boom", () => {
      throw new Error("handler failed");
    });
    app.use((_error: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
      res.status(500).json({ handled: true });
    });
    const port = await listen(app.listen(0, "127.0.0.1"));
    const token = await f.issuer.sign({ sub: "alice", scope: "orders:read" });
    expect(await get(port, "/boom", [["authorization", `Bearer ${token}`]])).toMatchObject({
      status: 500,
      body: { handled: true },
    });
  });
});

describe("latticegate/fastify", () => {
  /** Hooks on the root instance: plant before everything, record once the response has gone out. */
  const planting = (app: FastifyInstance, slot: Slot) => {
    app.addHook("onRequest", async (request: FastifyRequest) => {
      if (slot.planted !== undefined) (request as { auth?: unknown }).auth = slot.planted;
    });
    app.addHook("onResponse", async (request: FastifyRequest) => {
      slot.record(request.auth);
    });
  };

  /** The kit's route. Fastify parses the body of a POST before preValidation whether the handler reads it or not. */
  const ordersRoute = async (request: FastifyRequest) => ({ user: request.auth?.claims.sub ?? null });

  it("requireAuth as a route onRequest hook passes the adapter kit over HTTP, refusing before the body is parsed", async () => {
    const { options, check } = await adapterKit();
    const slot = plantSlot();
    const app = Fastify();
    planting(app, slot);
    app.get("/public", async () => ({ public: true }));
    app.all("/api/orders", { onRequest: fastifyAuth(options) }, ordersRoute);
    await app.listen({ port: 0, host: "127.0.0.1" });
    servers.push(app.server);
    const { port } = app.server.address() as AddressInfo;
    expectHeadWithoutBody(await check(slot.send((request) => overHttp(port, request))));
    expect((await get(port, "/public")).status).toBe(200);
  });

  it("as a route preHandler (code written for 0.1) it still protects the route, but after Fastify parsed the body", async () => {
    const { options, check } = await adapterKit();
    const slot = plantSlot();
    const app = Fastify();
    planting(app, slot);
    app.all("/api/orders", { preHandler: fastifyAuth(options) }, ordersRoute);
    await app.listen({ port: 0, host: "127.0.0.1" });
    servers.push(app.server);
    const { port } = app.server.address() as AddressInfo;
    // Every other case passes; Fastify answers these two itself before a preHandler runs.
    await check(
      slot.send((request) => overHttp(port, request)),
      {
        [BODY_CASES.unknownType]: 415,
        [BODY_CASES.invalidJson]: 400,
      },
    );
  });

  it("authPlugin protects every route of the scope it is registered in, and only those; it passes the kit", async () => {
    const { options, check } = await adapterKit();
    const slot = plantSlot();
    const app = Fastify();
    planting(app, slot);
    app.get("/public", async () => ({ public: true }));
    await app.register(async (api) => {
      await api.register(authPlugin, options);
      api.all("/api/orders", ordersRoute);
    });
    await app.listen({ port: 0, host: "127.0.0.1" });
    servers.push(app.server);
    const { port } = app.server.address() as AddressInfo;
    expectHeadWithoutBody(await check(slot.send((request) => overHttp(port, request))));
    expect((await get(port, "/public")).status).toBe(200);

    // Registered on the root instance, it protects the routes registered next to it.
    const root = Fastify();
    await root.register(authPlugin, { ...options, prefix: "/ignored" } as AuthenticatorOptions);
    root.get("/api/orders", async (request) => ({ user: request.auth?.claims.sub ?? null }));
    const injected = await root.inject({ method: "GET", url: "/api/orders" });
    expect(injected.statusCode).toBe(401);
    expect(injected.headers["www-authenticate"]).toBe("Bearer");
  });
});

describe("latticegate/tanstack-start", () => {
  /** Runs a request middleware the way Start's handler does: with the request, a context, and next. */
  const run = async (
    middleware: { options: { server?: unknown } },
    request: Request,
    handler: (context: AuthContext) => Response,
    handlerType: "router" | "serverFn" = "router",
    context: object = {},
  ): Promise<Response> => {
    const server = middleware.options.server as (input: unknown) => Promise<unknown>;
    const pathname = new URL(request.url).pathname;
    const result = await server({
      request,
      pathname,
      context,
      handlerType,
      next: async (options: { context: AuthContext }) => ({
        request,
        pathname,
        context: options.context,
        response: handler(options.context),
      }),
    });
    return result instanceof Response ? result : (result as { response: Response }).response;
  };

  it("createMiddleware().server(requireAuth(...)) passes the adapter kit, before a route and a server function", async () => {
    const { options, check } = await adapterKit();
    const auth = createMiddleware().server(startAuth(options));
    for (const handlerType of ["router", "serverFn"] as const) {
      // The planted value is in the context the middleware receives; what the handler sees is its next() context.
      await check(async (request) => {
        let seen: unknown;
        const response = await run(
          auth,
          fetchRequest(request),
          (context) => {
            seen = context.auth;
            return Response.json({ user: context.auth.claims.sub ?? null });
          },
          handlerType,
          request.plant === undefined ? {} : { auth: request.plant },
        );
        return { ...(await fetchAnswer(response)), auth: seen };
      });
    }
  });

  it("types context.auth in server functions and in middleware that depends on it", async () => {
    const { options } = await setup();
    const auth = createMiddleware().server(startAuth(options));
    const listOrders = createServerFn()
      .middleware([auth])
      .handler(async ({ context }) => ({ user: context.auth.claims.sub ?? null, scopes: context.auth.scopes }));
    const audit = createMiddleware()
      .middleware([auth])
      .server(async ({ context, next }) => {
        const subject: string | undefined = context.auth.claims.sub;
        return next({ context: { subject } });
      });
    expect(typeof listOrders).toBe("function");
    expect(audit.options.middleware).toEqual([auth]);
  });

  it("HEAD and OPTIONS reach the middleware like GET (the example's e2e runs Start's real handler)", async () => {
    const { options } = await setup();
    const server = createMiddleware().server(startAuth(options)).options.server as (input: unknown) => Promise<unknown>;
    for (const method of ["GET", "HEAD", "OPTIONS", "POST"]) {
      let reached = false;
      const result = await server({
        request: new Request("https://app.example/api/orders", { method }),
        pathname: "/api/orders",
        context: {},
        handlerType: "router",
        next: async () => {
          reached = true;
          return { response: new Response("ok") };
        },
      });
      expect(reached, method).toBe(false);
      expect((result as Response).status, method).toBe(401);
    }
  });
});

describe("latticegate/koa", () => {
  for (const [version, Factory] of [
    ["Koa 3", Koa],
    ["Koa 2", koa2],
  ] as const) {
    it(`${version}: passes the adapter kit over HTTP`, async () => {
      const { options, check } = await adapterKit();
      const slot = plantSlot();
      const app = new Factory();
      app.use(async (ctx, next) => {
        if (ctx.path === "/public") {
          ctx.body = { public: true };
          return;
        }
        if (slot.planted !== undefined) ctx.state.auth = slot.planted;
        await next();
        slot.record(ctx.state.auth);
      });
      app.use(koaAuth(options));
      app.use((ctx) => {
        ctx.body = { user: ctx.state.auth.claims.sub ?? null };
      });
      const port = await listen(app.listen(0, "127.0.0.1"));
      expectHeadWithoutBody(await check(slot.send((request) => overHttp(port, request))));
      expect((await get(port, "/public")).status).toBe(200);
    });
  }

  it("types ctx.state.auth for the middleware chained after it", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const app = new Koa().use(koaAuth(issuer.authenticatorOptions())).use((ctx) => {
      const { claims, scopes, algorithm, postQuantum } = ctx.state.auth;
      const sub: string | undefined = claims.sub;
      ctx.body = { sub: sub ?? null, scopes, algorithm, postQuantum };
    });
    const port = await listen(app.listen(0, "127.0.0.1"));
    const token = await issuer.tokenFor({ sub: "alice", scope: "orders:read" });
    expect((await get(port, "/", [["authorization", `Bearer ${token}`]])).body).toEqual({
      sub: "alice",
      scopes: ["orders:read"],
      algorithm: "ML-DSA-65",
      postQuantum: true,
    });
  });

  it("hands an exception after authentication to Koa's error handling, not to the refusal", async () => {
    const { f, options } = await setup();
    const app = new Koa();
    app.silent = true;
    app.use(async (ctx, next) => {
      try {
        await next();
      } catch {
        ctx.status = 500;
        ctx.body = { handled: true };
      }
    });
    app.use(koaAuth(options));
    app.use(() => {
      throw new Error("handler failed");
    });
    const port = await listen(app.listen(0, "127.0.0.1"));
    const token = await f.issuer.sign({ sub: "alice", scope: "orders:read" });
    const answer = await get(port, "/", [["authorization", `Bearer ${token}`]]);
    expect(answer).toMatchObject({ status: 500, body: { handled: true } });
    expect(answer.headers["www-authenticate"]).toBeUndefined();
  });
});

describe("latticegate/nestjs", () => {
  for (const platform of NEST_PLATFORMS) {
    // The early form (#60): auth.middleware refuses before Nest parses the body, and the guard takes its token.
    for (const form of [
      "app.use(auth.middleware) on /api and @UseGuards(auth)",
      "app.use(auth.middleware) and app.useGlobalGuards(auth)",
    ] as const) {
      it(`${platform} platform, ${form}: passes every case of the adapter kit over HTTP, the body cases included`, async () => {
        const { options, check } = await adapterKit();
        const slot = plantSlot();
        const app = await nestEarlyApp(platform, options, slot, form);
        await app.listen(0, "127.0.0.1");
        try {
          const { port } = app.getHttpServer().address() as AddressInfo;
          expectHeadWithoutBody(await check(slot.send((request) => overHttp(port, request))));
          // On a path, the middleware leaves the others alone; without one, it refuses every request.
          const open = await get(port, "/public");
          expect(open.status).toBe(form.includes("on /api") ? 200 : 401);
        } finally {
          await app.close();
        }
      });
    }

    // In a module's configure(consumer), Nest registers the middleware after its body parsers on Express:
    // there the JSON body is parsed first, as the module documents. On Fastify it runs before parsing.
    it(`${platform} platform, consumer.apply(auth.middleware) and @UseGuards(auth): ${platform === "Fastify" ? "passes every case" : "every case but JSON that does not parse"}`, async () => {
      const { options, check } = await adapterKit();
      const slot = plantSlot();
      const app = await nestEarlyApp(platform, options, slot, "consumer.apply(auth.middleware) and @UseGuards(auth)");
      await app.listen(0, "127.0.0.1");
      try {
        const { port } = app.getHttpServer().address() as AddressInfo;
        const failing: Record<string, number> = platform === "Express" ? { [BODY_CASES.invalidJson]: 400 } : {};
        expectHeadWithoutBody(
          await check(
            slot.send((request) => overHttp(port, request)),
            failing,
          ),
        );
        expect((await get(port, "/public")).status).toBe(200);
      } finally {
        await app.close();
      }
    });

    it(`${platform} platform: a route whose guard finds no token of auth.middleware (it did not run there) is verified by the guard itself`, async () => {
      const { options, check } = await adapterKit();
      const slot = plantSlot();
      const auth = nestAuth(options);
      const nest = await nestApp(platform, { route: [auth] }, false, slot);
      // The middleware runs for another path only: the planted value (in request.auth and the Node.js
      // request) must not pass for its token, and the guard answers as in the guard form.
      nest.app.use("/elsewhere", auth.middleware);
      const server = await nest.listen();
      try {
        expectHeadWithoutBody(
          await check(
            slot.send((request) => overHttp(server.port, request)),
            NEST_BODY_GAPS[platform],
          ),
        );
      } finally {
        await server.close();
      }
    });

    it(`${platform} platform: the guard takes the token auth.middleware verified (one verification), from(req) gives it typed, and a refusal is answered once`, async () => {
      const { f, options } = await setup();
      const { calls, schema } = countingSchema();
      const auth = nestAuth({ ...options, claims: schema });
      const seen: string[] = [];
      const logged: unknown[][] = [];
      const record =
        (level: string) =>
        (...args: unknown[]) => {
          logged.push([level, ...args]);
        };
      const logger: LoggerService = { log: () => undefined, error: record("error"), warn: record("warn") };
      @Controller()
      class OrdersController {
        // The guard twice (as with a global guard and one on the route): still one verification.
        @Get("api/orders")
        @UseGuards(auth, auth)
        orders(@Req() req: object) {
          const sub: string | undefined = auth.from(req).claims.sub;
          seen.push(sub ?? "none");
          return { user: sub ?? null };
        }

        // Behind the middleware only: from(req) answers with the token it verified.
        @Get("api/plain")
        plain(@Req() req: object) {
          seen.push("plain");
          return { user: auth.from(req).claims.sub ?? null };
        }
      }
      @Module({ controllers: [OrdersController] })
      class AppModule {}
      const app =
        platform === "Express"
          ? await NestFactory.create(AppModule, { logger })
          : await NestFactory.create<NestFastifyApplication>(AppModule, new FastifyAdapter(), { logger });
      app.use(auth.middleware);
      await app.listen(0, "127.0.0.1");
      try {
        const { port } = app.getHttpServer().address() as AddressInfo;
        const token = await f.issuer.sign({ sub: "alice", scope: "orders:read" });
        const bearer: Pairs = [["authorization", `Bearer ${token}`]];
        expect((await get(port, "/api/orders", bearer)).body).toEqual({ user: "alice" });
        expect(calls.count).toBe(1);
        expect((await get(port, "/api/plain", bearer)).body).toEqual({ user: "alice" });
        expect(calls.count).toBe(2);
        for (const path of ["/api/orders", "/api/plain"]) {
          const refused = await get(port, path, [["authorization", "Bearer a b"]]);
          expect(refused.status).toBe(400);
          expect(refused.headers["www-authenticate"]).toBe('Bearer error="invalid_request"');
          expect(refused.headers["content-type"]).toBe("application/json; charset=utf-8");
        }
        await new Promise((resolve) => setTimeout(resolve, 50)); // a late handler or second answer would show here
        expect(seen).toEqual(["alice", "plain"]);
        expect(logged).toEqual([]);
      } finally {
        await app.close();
      }
    });

    // The guard form passes every case but the body cases Nest answers before any guard runs
    // (NEST_BODY_GAPS), a gap the nestjs module documents; auth.middleware closes it (above).
    it(`${platform} platform, the guard form with @UseGuards on the route: passes the adapter kit over HTTP, but the body cases`, async () => {
      const { options, check } = await adapterKit();
      const slot = plantSlot();
      const nest = await nestApp(platform, { route: [nestAuth(options)] }, false, slot);
      const server = await nest.listen();
      try {
        const report = await check(
          slot.send((request) => overHttp(server.port, request)),
          NEST_BODY_GAPS[platform],
        );
        expectHeadWithoutBody(report);
        expect((await get(server.port, "/public")).status).toBe(200);
      } finally {
        await server.close();
      }
    });

    it(`${platform} platform, the guard form with app.useGlobalGuards: passes the adapter kit but the body cases, and guards every route`, async () => {
      const { options, check } = await adapterKit();
      const slot = plantSlot();
      const nest = await nestApp(platform, { global: [nestAuth(options)] }, false, slot);
      const server = await nest.listen();
      try {
        expectHeadWithoutBody(
          await check(
            slot.send((request) => overHttp(server.port, request)),
            NEST_BODY_GAPS[platform],
          ),
        );
        const open = await get(server.port, "/public");
        expect(open.status).toBe(401);
        expect(open.headers["www-authenticate"]).toBe("Bearer");
      } finally {
        await server.close();
      }
    });

    it(`${platform} platform: latticegate/${platform.toLowerCase()} in front of Nest's body parsing passes every case`, async () => {
      const { options, check } = await adapterKit();
      const slot = plantSlot();
      const app = await NEST_BEHIND_ADAPTER[platform](options, slot);
      await app.listen(0, "127.0.0.1");
      try {
        const { port } = app.getHttpServer().address() as AddressInfo;
        expectHeadWithoutBody(await check(slot.send((request) => overHttp(port, request))));
      } finally {
        await app.close();
      }
    });

    it(`${platform} platform: a refusal is answered once, the handler never runs, and Nest logs nothing`, async () => {
      const { f, options } = await setup();
      const logged: unknown[][] = [];
      const record =
        (level: string) =>
        (...args: unknown[]) => {
          logged.push([level, ...args]);
        };
      const logger: LoggerService = { log: () => undefined, error: record("error"), warn: record("warn") };
      const nest = await nestApp(platform, { route: [nestAuth(options)] }, logger);
      if (platform === "Fastify") {
        // An asynchronous onSend hook delays the answer: the guard must wait until it has gone out,
        // or Nest's exception layer would find the reply unsent and answer a second time.
        const fastify = (nest.app as NestFastifyApplication).getHttpAdapter().getInstance();
        fastify.addHook("onSend", async (_request, _reply, payload) => {
          await new Promise((resolve) => setTimeout(resolve, 10));
          return payload;
        });
      }
      const server = await nest.listen();
      try {
        for (const pairs of [
          [],
          [["authorization", "Bearer a b"]],
          [["authorization", `Bearer ${await f.issuer.sign({ sub: "alice" })}`]],
        ] as Pairs[]) {
          const answer = await get(server.port, "/api/orders", pairs);
          expect(answer.status).toBeGreaterThanOrEqual(400);
          expect(answer.status).toBeLessThan(500);
          expect(answer.headers["www-authenticate"]).toMatch(/^Bearer/);
          expect(answer.headers["content-type"]).toMatch(/^application\/json/);
          expect(answer.headers["cache-control"]).toBe("no-store");
          expect(JSON.stringify(answer.body)).not.toMatch(/forbidden/i);
        }
        await new Promise((resolve) => setTimeout(resolve, 50)); // a late second answer or handler would show here
        expect(nest.ran).toEqual([]);
        expect(logged).toEqual([]);
        const token = await f.issuer.sign({ sub: "alice", scope: "orders:read" });
        expect((await get(server.port, "/api/orders", [["authorization", `Bearer ${token}`]])).body).toEqual({
          user: "alice",
        });
        expect(nest.ran).toEqual(["handler"]);
      } finally {
        await server.close();
      }
    });
  }

  it("fails closed outside HTTP and on a platform whose response it cannot write", async () => {
    const { options } = await setup();
    const guard = nestAuth(options);
    const context = (type: string, response: unknown) =>
      ({
        getType: () => type,
        switchToHttp: () => ({ getRequest: () => ({ headers: {} }), getResponse: () => response }),
      }) as unknown as ExecutionContext;
    await expect(guard.canActivate(context("ws", {}))).rejects.toMatchObject({
      code: "ERR_CONFIGURATION",
      message: expect.stringMatching(/HTTP routes.*createAuthenticator/),
    });
    await expect(guard.canActivate(context("http", { end: () => undefined }))).rejects.toMatchObject({
      code: "ERR_CONFIGURATION",
      message: expect.stringMatching(/platform-express or @nestjs\/platform-fastify/),
    });
    // auth.middleware given something other than a Node.js request and response, as Nest middleware gets them.
    throws(() => guard.middleware({}, {}, () => undefined), /app\.use\(auth\.middleware\) in main\.ts/);
    throws(() => guard.middleware({ headers: {} }, {}, () => undefined), /app\.use\(auth\.middleware\) in main\.ts/);
  });
});

describe("start-up failures in the adapters (U1)", () => {
  it("Fastify: registering authPlugin with a configuration that refuses every request fails", async () => {
    const app = Fastify();
    const keys = await jwk.toPublic(await jwk.generate("ML-DSA-65"));
    await expect(
      app.register(authPlugin, { issuer: ISSUER, audience: AUDIENCE, keys, profile: "cnsa2-strict" }),
    ).rejects.toMatchObject({ code: "ERR_CONFIGURATION" });
  });

  it("Koa and NestJS: ready() rejects a configuration that refuses every request", async () => {
    const keys = await jwk.toPublic(await jwk.generate("ML-DSA-65"));
    const options = { issuer: ISSUER, audience: AUDIENCE, keys, profile: "cnsa2-strict" } as const;
    await expect(koaAuth(options).ready()).rejects.toMatchObject({ code: "ERR_CONFIGURATION" });
    await expect(nestAuth(options).ready()).rejects.toMatchObject({ code: "ERR_CONFIGURATION" });
  });
});

describe("runRequestMiddleware runs a TanStack Start middleware chain against a Request (U8)", () => {
  it("passes the verified token to the handler, refuses without calling it, and runs dependencies first", async () => {
    const issuer = await createTestIssuer({ audience: AUDIENCE });
    const auth = createMiddleware().server(startAuth(issuer.authenticatorOptions()));
    const audit = createMiddleware()
      .middleware([auth])
      .server(async ({ context, next }) => next({ context: { subject: context.auth.claims.sub } }));
    const token = await issuer.tokenFor({ sub: "alice", scope: "orders:read" });
    const ok = await runRequestMiddleware(
      audit,
      new Request("https://app.example/api/orders", { headers: { authorization: `Bearer ${token}` } }),
      ({ context }) => {
        // Typed from the middleware (issue #8): auth is present, and so is what audit added.
        const subject: string | undefined = context.subject;
        return Response.json({ subject, sub: context.auth.claims.sub });
      },
    );
    expect(await ok.json()).toEqual({ subject: "alice", sub: "alice" });
    let called = false;
    const refused = await runRequestMiddleware(audit, new Request("https://app.example/api/orders"), () => {
      called = true;
      return new Response("handler");
    });
    expect(refused.status).toBe(401);
    expect(called).toBe(false);
  });
});

describe("Fastify: a refusal ends the request (mutant M16)", () => {
  it("the route handler never runs after the hook refused, in every form", async () => {
    const { f, options } = await setup();
    for (const form of ["plugin", "onRequest", "preHandler"] as const) {
      const ran: string[] = [];
      const app = Fastify();
      if (form === "plugin") await app.register(authPlugin, options);
      app.get("/", form === "plugin" ? {} : { [form]: fastifyAuth(options) }, async () => {
        ran.push("handler");
        return { secret: "only for authenticated callers" };
      });
      for (const headers of [{}, { authorization: "Bearer a b" }]) {
        const response = await app.inject({ url: "/", headers });
        expect(response.statusCode).toBeGreaterThanOrEqual(400);
        expect(response.body).not.toContain("secret");
      }
      await new Promise((resolve) => setTimeout(resolve, 20)); // a handler that ran late would show here
      expect(ran).toEqual([]);
      await app.close();
    }
    void f;
  });
});

describe("the adapters build an authenticator from the same options", () => {
  it("and refuse bad options when they are created, not on the first request", async () => {
    const bad = { issuer: ISSUER, jwksUri: "http://id.example.com/jwks", audience: AUDIENCE };
    for (const make of [honoAuth, expressAuth, fastifyAuth, startAuth, koaAuth, nestAuth]) {
      throws(() => make(bad), /uses http/);
      throws(() => make({ issuer: ISSUER } as never), /audience is required/);
    }
  });

  it("the remote set of one adapter is shared by all its requests (one fetch)", async () => {
    const { f, options } = await setup();
    const hono = new Hono().use("*", honoAuth(options)).get("/", (c) => c.text("ok"));
    const token = await f.issuer.sign({ sub: "a", scope: "orders:read" });
    const responses = await Promise.all(
      Array.from({ length: 20 }, () => hono.request("/", { headers: { authorization: `Bearer ${token}` } })),
    );
    expect(responses.map((r) => r.status)).toEqual(Array(20).fill(200));
    expect(f.endpoint.calls).toBe(1);
  });
});
