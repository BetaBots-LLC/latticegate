// The framework adapters, each run in-process against the real framework
// with every request of test/auth-cases.ts. Express, Fastify, Koa and NestJS
// (on its Express and its Fastify platform) are served over a real socket
// (127.0.0.1, port 0) so that two Authorization header fields really arrive
// as two fields; Hono and TanStack Start take Fetch Requests, which join
// repeated fields with ", ". Elysia's tests are in test/elysia.test.ts.

import type { EventEmitter } from "node:events";
import { request as httpRequest, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { serve } from "@hono/node-server";
import {
  type CanActivate,
  Controller,
  type ExecutionContext,
  Get,
  type LoggerService,
  Module,
  Req,
  UseGuards,
} from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { FastifyAdapter, type NestFastifyApplication } from "@nestjs/platform-fastify";
import { createMiddleware, createServerFn } from "@tanstack/react-start";
import express from "express";
import express4 from "express4";
import Fastify from "fastify";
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
import { createTestIssuer } from "../dist/testing.js";
import { type Answer, runCases, SCOPES } from "./auth-cases.js";
import { AUDIENCE, fixture, ISSUER, throws } from "./kit-helpers.js";

type Pairs = readonly (readonly [string, string])[];
type Server_ = import("node:http").Server;

const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => new Promise((resolve) => s.close(resolve))));
});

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

/** Sends header fields exactly as given (repeated names stay separate fields) over a real socket. */
const overHttp = (port: number, pairs: Pairs, query: string, path = "/api/orders", method = "GET") =>
  new Promise<Answer>((resolve, reject) => {
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port,
        path: `${path}${query}`,
        method,
        // A raw header list (repeated names stay separate fields); Node.js then adds no Host header itself.
        headers: ["host", `127.0.0.1:${port}`, ...pairs.flat()],
      },
      (res) => {
        let text = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => {
          text += chunk;
        });
        res.on("end", () => {
          const headers: Record<string, string> = {};
          for (const [name, value] of Object.entries(res.headers)) {
            if (typeof value === "string") headers[name] = value;
          }
          resolve({
            status: res.statusCode ?? 0,
            headers,
            body: text === "" ? null : text.startsWith("{") ? JSON.parse(text) : text,
          });
        });
      },
    );
    req.on("error", reject);
    req.end();
  });

const listen = async (server: Server): Promise<number> => {
  servers.push(server);
  if (!server.listening) await new Promise<void>((resolve) => server.once("listening", resolve));
  return (server.address() as AddressInfo).port;
};

const NEST_PLATFORMS = ["Express", "Fastify"] as const;
type NestPlatform = (typeof NEST_PLATFORMS)[number];

/**
 * A NestJS app on 127.0.0.1 with GET /public and GET /api/orders (which
 * answers { user }), guarded by `global` (app.useGlobalGuards) and `route`
 * (@UseGuards on the handler). `ran` counts the handler's calls.
 */
const nestApp = async (
  platform: NestPlatform,
  guards: { readonly global?: readonly CanActivate[]; readonly route?: readonly CanActivate[] },
  logger: LoggerService | false = false,
) => {
  const ran: string[] = [];
  @Controller()
  class OrdersController {
    @Get("public")
    open() {
      return { public: true };
    }

    @Get("api/orders")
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
  app.useGlobalGuards(...(guards.global ?? []));
  return {
    app,
    ran,
    listen: async () => {
      await app.listen(0, "127.0.0.1");
      return { port: (app.getHttpServer().address() as AddressInfo).port, close: () => app.close() };
    },
  };
};

describe("latticegate/hono", () => {
  // Chained, as Hono recommends: the middleware's variable types flow into the routes after it.
  const app = (options: AuthenticatorOptions) =>
    new Hono()
      .get("/public", (c) => c.json({ public: true }))
      .use("/api/*", honoAuth(options))
      .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub ?? null }));

  it("answers every case through app.request", async () => {
    const { f, errors, options } = await setup();
    const hono = app(options);
    const send = async (pairs: Pairs, query: string) =>
      fetchAnswer(await hono.request(`/api/orders${query}`, { headers: new Headers(pairs.map(([k, v]) => [k, v])) }));
    expect(await runCases(f, send, errors)).toBe(35);
    expect((await hono.request("/public")).status).toBe(200);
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
    it(`${version}: answers every case over HTTP`, async () => {
      const { f, errors, options } = await setup();
      const app = factory();
      app.get("/public", (_req, res) => {
        res.json({ public: true });
      });
      app.use("/api", expressAuth(options));
      app.get("/api/orders", (req, res) => {
        res.json({ user: req.auth?.claims.sub ?? null });
      });
      const port = await listen(app.listen(0, "127.0.0.1"));
      expect(await runCases(f, (pairs, query) => overHttp(port, pairs, query), errors)).toBe(35);
      expect((await overHttp(port, [], "", "/public")).status).toBe(200);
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
    expect(await overHttp(port, [["authorization", `Bearer ${token}`]], "", "/boom")).toMatchObject({
      status: 500,
      body: { handled: true },
    });
  });
});

describe("latticegate/fastify", () => {
  it("requireAuth as a route preHandler answers every case over HTTP", async () => {
    const { f, errors, options } = await setup();
    const app = Fastify();
    app.get("/public", async () => ({ public: true }));
    app.get("/api/orders", { preHandler: fastifyAuth(options) }, async (request) => ({
      user: request.auth?.claims.sub ?? null,
    }));
    await app.listen({ port: 0, host: "127.0.0.1" });
    servers.push(app.server);
    const { port } = app.server.address() as AddressInfo;
    expect(await runCases(f, (pairs, query) => overHttp(port, pairs, query), errors)).toBe(35);
    expect((await overHttp(port, [], "", "/public")).status).toBe(200);
  });

  it("authPlugin protects every route of the scope it is registered in, and only those", async () => {
    const { f, errors, options } = await setup();
    const app = Fastify();
    app.get("/public", async () => ({ public: true }));
    await app.register(async (api) => {
      await api.register(authPlugin, options);
      api.get("/api/orders", async (request) => ({ user: request.auth?.claims.sub ?? null }));
    });
    await app.listen({ port: 0, host: "127.0.0.1" });
    servers.push(app.server);
    const { port } = app.server.address() as AddressInfo;
    expect(await runCases(f, (pairs, query) => overHttp(port, pairs, query), errors)).toBe(35);
    expect((await overHttp(port, [], "", "/public")).status).toBe(200);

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
  ): Promise<Response> => {
    const server = middleware.options.server as (input: unknown) => Promise<unknown>;
    const pathname = new URL(request.url).pathname;
    const result = await server({
      request,
      pathname,
      context: {},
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

  it("createMiddleware().server(requireAuth(...)) answers every case", async () => {
    const { f, errors, options } = await setup();
    const auth = createMiddleware().server(startAuth(options));
    for (const handlerType of ["router", "serverFn"] as const) {
      const send = async (pairs: Pairs, query: string) =>
        fetchAnswer(
          await run(
            auth,
            new Request(`https://app.example/api/orders${query}`, {
              headers: new Headers(pairs.map(([k, v]) => [k, v])),
            }),
            (context) => Response.json({ user: context.auth.claims.sub ?? null }),
            handlerType,
          ),
        );
      expect(await runCases(f, send, errors)).toBe(35);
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
});

describe("latticegate/koa", () => {
  for (const [version, Factory] of [
    ["Koa 3", Koa],
    ["Koa 2", koa2],
  ] as const) {
    it(`${version}: answers every case over HTTP`, async () => {
      const { f, errors, options } = await setup();
      const app = new Factory();
      app.use(async (ctx, next) => {
        if (ctx.path === "/public") ctx.body = { public: true };
        else await next();
      });
      app.use(koaAuth(options));
      app.use((ctx) => {
        ctx.body = { user: ctx.state.auth.claims.sub ?? null };
      });
      const port = await listen(app.listen(0, "127.0.0.1"));
      expect(await runCases(f, (pairs, query) => overHttp(port, pairs, query), errors)).toBe(35);
      expect((await overHttp(port, [], "", "/public")).status).toBe(200);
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
    expect((await overHttp(port, [["authorization", `Bearer ${token}`]], "", "/")).body).toEqual({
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
    const answer = await overHttp(port, [["authorization", `Bearer ${token}`]], "", "/");
    expect(answer).toMatchObject({ status: 500, body: { handled: true } });
    expect(answer.headers["www-authenticate"]).toBeUndefined();
  });
});

describe("latticegate/nestjs", () => {
  for (const platform of NEST_PLATFORMS) {
    it(`${platform} platform, @UseGuards on the route: answers every case over HTTP`, async () => {
      const { f, errors, options } = await setup();
      const nest = await nestApp(platform, { route: [nestAuth(options)] });
      const server = await nest.listen();
      try {
        expect(await runCases(f, (pairs, query) => overHttp(server.port, pairs, query), errors)).toBe(35);
        expect((await overHttp(server.port, [], "", "/public")).status).toBe(200);
      } finally {
        await server.close();
      }
    });

    it(`${platform} platform, app.useGlobalGuards: answers every case, and guards every route`, async () => {
      const { f, errors, options } = await setup();
      const nest = await nestApp(platform, { global: [nestAuth(options)] });
      const server = await nest.listen();
      try {
        expect(await runCases(f, (pairs, query) => overHttp(server.port, pairs, query), errors)).toBe(35);
        const open = await overHttp(server.port, [], "", "/public");
        expect(open.status).toBe(401);
        expect(open.headers["www-authenticate"]).toBe("Bearer");
      } finally {
        await server.close();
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
          const answer = await overHttp(server.port, pairs, "");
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
        expect((await overHttp(server.port, [["authorization", `Bearer ${token}`]], "")).body).toEqual({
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
  });
});

describe("an auth value planted before the middleware never survives", () => {
  const PLANTED = Object.freeze({ claims: { sub: "mallory" }, scopes: ["admin"] });
  const tokens = async (f: Awaited<ReturnType<typeof fixture>>) => ({
    valid: { authorization: `Bearer ${await f.issuer.sign({ sub: "alice", scope: "orders:read" })}` },
    refusals: [
      {},
      { authorization: "Bearer a b" },
      { authorization: `Bearer ${await f.issuer.sign({ sub: "alice" })}` },
    ] as Record<string, string>[],
  });

  it("Hono: replaced on success, cleared on every refusal", async () => {
    const { f, options } = await setup();
    const after: unknown[] = [];
    const app = new Hono<{ Variables: { auth: unknown } }>()
      .use("*", async (c, next) => {
        c.set("auth", PLANTED);
        await next();
        after.push(c.get("auth"));
      })
      .use("*", honoAuth(options) as never)
      .get("/", (c) => c.json({ sub: (c.get("auth") as { claims: { sub: string } }).claims.sub }));
    const { valid, refusals } = await tokens(f);
    expect(await (await app.request("/", { headers: valid })).json()).toEqual({ sub: "alice" });
    expect((after.pop() as { claims: { sub: string } }).claims.sub).toBe("alice");
    for (const headers of refusals) {
      expect((await app.request("/", { headers })).status).toBeGreaterThanOrEqual(400);
      expect(after.pop()).toBeUndefined();
    }
  });

  it("Express: replaced on success, deleted on every refusal", async () => {
    const { f, options } = await setup();
    const after: unknown[] = [];
    const app = express();
    app.use((req, res, next) => {
      (req as { auth?: unknown }).auth = PLANTED;
      res.on("finish", () => after.push(req.auth));
      next();
    });
    app.use(expressAuth(options));
    app.get("/", (req, res) => {
      res.json({ sub: req.auth?.claims.sub });
    });
    const port = await listen(app.listen(0, "127.0.0.1"));
    const { valid, refusals } = await tokens(f);
    const pairs = (headers: Record<string, string>) => Object.entries(headers) as [string, string][];
    expect((await overHttp(port, pairs(valid), "", "/")).body).toEqual({ sub: "alice" });
    expect((after.pop() as { claims: { sub: string } }).claims.sub).toBe("alice");
    for (const headers of refusals) {
      expect((await overHttp(port, pairs(headers), "", "/")).status).toBeGreaterThanOrEqual(400);
      expect(after.pop()).toBeUndefined();
    }
  });

  it("Fastify: replaced on success, null on every refusal (preHandler and plugin)", async () => {
    const { f, options } = await setup();
    const { valid, refusals } = await tokens(f);
    for (const usePlugin of [false, true]) {
      const after: unknown[] = [];
      const app = Fastify();
      app.addHook("onRequest", async (request) => {
        (request as { auth?: unknown }).auth = PLANTED;
      });
      app.addHook("onResponse", async (request) => {
        after.push(request.auth);
      });
      if (usePlugin) await app.register(authPlugin, options);
      app.get("/", usePlugin ? {} : { preHandler: fastifyAuth(options) }, async (request) => ({
        sub: request.auth?.claims.sub,
      }));
      expect((await app.inject({ url: "/", headers: valid })).json()).toEqual({ sub: "alice" });
      expect((after.pop() as { claims: { sub: string } }).claims.sub).toBe("alice");
      for (const headers of refusals) {
        expect((await app.inject({ url: "/", headers })).statusCode).toBeGreaterThanOrEqual(400);
        expect(after.pop()).toBeNull();
      }
    }
  });

  it("TanStack Start: a refusal never calls next, so the handler never runs; success passes its own auth", async () => {
    const { f, options } = await setup();
    const server = createMiddleware().server(startAuth(options)).options.server as (input: unknown) => Promise<unknown>;
    const { valid, refusals } = await tokens(f);
    const call = async (headers: Record<string, string>) => {
      const seen: unknown[] = [];
      const result = await server({
        request: new Request("https://app.example/", { headers }),
        pathname: "/",
        context: { auth: PLANTED },
        handlerType: "router",
        next: async (next: { context: { auth: unknown } }) => {
          seen.push(next.context.auth);
          return { context: next.context, response: new Response("ok") };
        },
      });
      return { result, seen };
    };
    const ok = await call(valid);
    expect((ok.seen[0] as { claims: { sub: string } }).claims.sub).toBe("alice");
    for (const headers of refusals) {
      const refused = await call(headers);
      expect(refused.seen).toEqual([]);
      expect(refused.result).toBeInstanceOf(Response);
    }
  });

  it("Koa: replaced on success, removed on every refusal", async () => {
    const { f, options } = await setup();
    const after: unknown[] = [];
    const app = new Koa();
    app.use(async (ctx, next) => {
      ctx.state.auth = PLANTED;
      await next();
      after.push(ctx.state.auth);
    });
    app.use(koaAuth(options));
    app.use((ctx) => {
      ctx.body = { sub: ctx.state.auth.claims.sub };
    });
    const port = await listen(app.listen(0, "127.0.0.1"));
    const { valid, refusals } = await tokens(f);
    const pairs = (headers: Record<string, string>) => Object.entries(headers) as [string, string][];
    expect((await overHttp(port, pairs(valid), "", "/")).body).toEqual({ sub: "alice" });
    expect((after.pop() as { claims: { sub: string } }).claims.sub).toBe("alice");
    for (const headers of refusals) {
      expect((await overHttp(port, pairs(headers), "", "/")).status).toBeGreaterThanOrEqual(400);
      expect(after.pop()).toBeUndefined();
    }
  });

  for (const platform of NEST_PLATFORMS) {
    it(`NestJS (${platform} platform): replaced on success, removed on every refusal`, async () => {
      const { f, options } = await setup();
      const after: unknown[] = [];
      // A guard that runs first plants a value, and reads request.auth once the response has gone out.
      const planter: CanActivate = {
        canActivate(context) {
          const http = context.switchToHttp();
          const request = http.getRequest<{ auth?: unknown }>();
          // Express's response is the Node.js response; Fastify's reply has it in raw.
          const response = http.getResponse<{ raw?: EventEmitter }>();
          request.auth = PLANTED;
          (response.raw ?? (response as EventEmitter)).once("finish", () => after.push(request.auth));
          return true;
        },
      };
      const nest = await nestApp(platform, { global: [planter, nestAuth(options)] });
      const server = await nest.listen();
      try {
        const { valid, refusals } = await tokens(f);
        const pairs = (headers: Record<string, string>) => Object.entries(headers) as [string, string][];
        expect((await overHttp(server.port, pairs(valid), "")).body).toEqual({ user: "alice" });
        expect((after.pop() as { claims: { sub: string } }).claims.sub).toBe("alice");
        for (const headers of refusals) {
          expect((await overHttp(server.port, pairs(headers), "")).status).toBeGreaterThanOrEqual(400);
          expect(after.pop()).toBeUndefined();
        }
      } finally {
        await server.close();
      }
    });
  }
});

describe("every method, and repeated headers through each adapter's real server stack", () => {
  type Server = { port: number; close: () => Promise<void> };
  const servers: [string, (options: AuthenticatorOptions) => Promise<Server>][] = [
    [
      "Hono on @hono/node-server",
      async (options) => {
        const app = new Hono()
          .use("/api/*", honoAuth(options))
          .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub ?? null }));
        const server = serve({ fetch: app.fetch, port: 0, hostname: "127.0.0.1" }) as Server_;
        await new Promise<void>((resolve) => server.once("listening", resolve));
        return {
          port: (server.address() as AddressInfo).port,
          close: () => new Promise((r) => server.close(() => r())),
        };
      },
    ],
    [
      "Express 5",
      async (options) => {
        const app = express();
        app.use("/api", expressAuth(options));
        app.get("/api/orders", (req, res) => {
          res.json({ user: req.auth?.claims.sub ?? null });
        });
        const server = app.listen(0, "127.0.0.1");
        await new Promise<void>((resolve) => server.once("listening", resolve));
        return {
          port: (server.address() as AddressInfo).port,
          close: () => new Promise((r) => server.close(() => r())),
        };
      },
    ],
    [
      "Fastify (preHandler)",
      async (options) => {
        const app = Fastify();
        app.get("/api/orders", { preHandler: fastifyAuth(options) }, async (request) => ({
          user: request.auth?.claims.sub ?? null,
        }));
        await app.listen({ port: 0, host: "127.0.0.1" });
        return { port: (app.server.address() as AddressInfo).port, close: () => app.close() };
      },
    ],
    [
      "Fastify (authPlugin)",
      async (options) => {
        const app = Fastify();
        await app.register(authPlugin, options);
        app.get("/api/orders", async (request) => ({ user: request.auth?.claims.sub ?? null }));
        await app.listen({ port: 0, host: "127.0.0.1" });
        return { port: (app.server.address() as AddressInfo).port, close: () => app.close() };
      },
    ],
    [
      "Koa 3",
      async (options) => {
        const app = new Koa().use(koaAuth(options)).use((ctx) => {
          ctx.body = { user: ctx.state.auth.claims.sub ?? null };
        });
        const server = app.listen(0, "127.0.0.1");
        await new Promise<void>((resolve) => server.once("listening", resolve));
        return {
          port: (server.address() as AddressInfo).port,
          close: () => new Promise((r) => server.close(() => r())),
        };
      },
    ],
    ...NEST_PLATFORMS.map((platform): [string, (options: AuthenticatorOptions) => Promise<Server>] => [
      `NestJS (${platform} platform)`,
      async (options) => (await nestApp(platform, { route: [nestAuth(options)] })).listen(),
    ]),
  ];
  for (const [name, start] of servers) {
    it(`${name}: GET, HEAD and OPTIONS are protected; two Authorization headers are refused`, async () => {
      const { f, options } = await setup();
      const server = await start(options);
      try {
        const valid: Pairs = [
          ["authorization", `Bearer ${await f.issuer.sign({ sub: "alice", scope: "orders:read" })}`],
        ];
        expect(await overHttp(server.port, valid, "", "/api/orders", "GET")).toMatchObject({
          status: 200,
          body: { user: "alice" },
        });
        const head = await overHttp(server.port, valid, "", "/api/orders", "HEAD");
        expect(head.status).toBe(200);
        expect(head.body).toBeNull();
        for (const method of ["GET", "HEAD", "OPTIONS", "POST", "DELETE"]) {
          const refused = await overHttp(server.port, [], "", "/api/orders", method);
          // 401 from the middleware, or 404 where the framework has no route for the method; never the handler.
          expect([401, 404], `${method} ${JSON.stringify(refused)}`).toContain(refused.status);
          if (method !== "HEAD") expect(JSON.stringify(refused.body ?? "")).not.toContain("alice");
          if (refused.status === 401) expect(refused.headers["www-authenticate"]).toBe("Bearer");
        }
        const twice = await overHttp(server.port, [...valid, ...valid], "", "/api/orders", "GET");
        expect(twice.status).toBe(400);
        expect(twice.headers["www-authenticate"]).toBe('Bearer error="invalid_request"');
      } finally {
        await server.close();
      }
    });
  }

  it("TanStack Start: HEAD and OPTIONS reach the middleware like GET (the example's e2e runs Start's real handler)", async () => {
    const { f, options } = await setup();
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
    void f;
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
  it("the route handler never runs after the preHandler refused, for either form", async () => {
    const { f, options } = await setup();
    for (const usePlugin of [false, true]) {
      const ran: string[] = [];
      const app = Fastify();
      if (usePlugin) await app.register(authPlugin, options);
      app.get("/", usePlugin ? {} : { preHandler: fastifyAuth(options) }, async () => {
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
