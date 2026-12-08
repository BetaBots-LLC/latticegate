// The RFC 8693 token endpoint of latticegate/exchange, where a case needs
// code. Every way a request can be wrong, answered exactly as RFC 8693
// (Section 2.2) and RFC 6749 (Section 5.2) say with bodies that say nothing
// more than the error code (methods, parameters, form decoding, CORS, a
// declared body over the limit, 503), is a case of the file shared with the
// Rust crate, crates/tower/tests/exchange-cases/cases.json, run by
// exchange-cases.test.ts. Here: streamed and stalled bodies, a broken key, and
// the endpoint mounted in Hono, Express 5 and 4 and Fastify over real sockets.

import { createServer, request as httpRequest, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import express from "express";
import express4 from "express4";
import Fastify from "fastify";
import { Hono } from "hono";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  clerk,
  createTokenExchange,
  EXCHANGE_BODY_TIMEOUT_MS,
  MAX_EXCHANGE_BODY,
  type TokenExchangeOptions,
} from "../dist/exchange.js";
import type { LatticegateError } from "../dist/node.js";
import { CLERK, fakeJwks, mintingKey, NOW, NOW_MS, providerKey, sign } from "./exchange-helpers.js";

const EDGE = "https://edge.example.com";
const FORM = "application/x-www-form-urlencoded";
const GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS = "urn:ietf:params:oauth:token-type:access_token";
const DESCRIPTIONS = new Set([
  "The request is not valid.",
  "A token cannot be issued for the requested audience.",
  "The requested scope is not allowed.",
  "Only token exchange is supported.",
  "Try again later.",
  "Internal error.",
]);

const servers: Server[] = [];
afterEach(async () => {
  vi.useRealTimers();
  await Promise.all(servers.splice(0).map((s) => new Promise((resolve) => s.close(resolve))));
});

const rsa = providerKey("RS256", "ins_rsa");

async function setup(options: Partial<TokenExchangeOptions> = {}) {
  const key = await rsa;
  const provider = fakeJwks([key]);
  const errors: LatticegateError[] = [];
  const tokens = createTokenExchange({
    upstream: clerk({ frontendApi: CLERK.frontendApi, authorizedParties: [CLERK.party] }),
    issuer: EDGE,
    key: await mintingKey(),
    audiences: ["orders-api"],
    scopes: ["orders:read"],
    fetch: provider.fetch,
    now: () => NOW_MS,
    onError: (error) => errors.push(error),
    ...options,
  });
  const subject = await sign(key, CLERK.claims({ exp: NOW + 300 }));
  return { tokens, errors, provider, subject };
}

/** A form body, pairs encoded as given (repeats kept). */
const form = (pairs: readonly (readonly [string, string])[]) =>
  pairs.map(([name, value]) => `${encodeURIComponent(name)}=${encodeURIComponent(value)}`).join("&");

const basic = (subject: string, extra: readonly (readonly [string, string])[] = []) =>
  form([["grant_type", GRANT], ["subject_token", subject], ["subject_token_type", ACCESS], ...extra]);

const post = (
  tokens: ReturnType<typeof createTokenExchange>,
  body: BodyInit | null,
  headers: HeadersInit = { "content-type": FORM },
  method = "POST",
) =>
  tokens.handler(
    new Request(`${EDGE}/oauth/token`, {
      method,
      headers,
      body,
      ...(body instanceof ReadableStream ? { duplex: "half" } : {}),
    } as RequestInit),
  );

/** Checks the RFC 6749 error shape and that the body says nothing else. */
async function expectError(response: Response, status: number, error: string, secrets: readonly string[] = []) {
  expect(response.status).toBe(status);
  expect(response.headers.get("cache-control")).toBe("no-store");
  expect(response.headers.get("pragma")).toBe("no-cache");
  expect(response.headers.get("content-type")).toBe("application/json; charset=utf-8");
  const text = await response.text();
  const body = JSON.parse(text) as Record<string, string>;
  expect(Object.keys(body).sort()).toEqual(["error", "error_description"]);
  expect(body.error).toBe(error);
  expect(DESCRIPTIONS.has(body.error_description ?? "")).toBe(true);
  for (const secret of secrets) expect(text).not.toContain(secret.slice(0, 24));
}

describe("the token endpoint (Fetch handler)", () => {
  it("bounds the body: a streamed body over the limit is refused without reading it all", async () => {
    const { tokens } = await setup();
    let pulled = 0;
    const endless = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled += 4096;
        controller.enqueue(new TextEncoder().encode("a".repeat(4096)));
        if (pulled > 50 * MAX_EXCHANGE_BODY) controller.close();
      },
    });
    await expectError(await post(tokens, endless), 400, "invalid_request");
    expect(pulled).toBeLessThanOrEqual(MAX_EXCHANGE_BODY + 3 * 4096);
  });

  it("does not wait for a body that never ends", async () => {
    const { tokens, errors } = await setup();
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const stalled = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("grant_type="));
      },
    });
    const answer = post(tokens, stalled);
    await vi.advanceTimersByTimeAsync(EXCHANGE_BODY_TIMEOUT_MS + 10);
    await expectError(await answer, 400, "invalid_request");
    expect(errors[0]?.message).toContain("did not arrive");
  });

  it("answers 500 for a broken key", async () => {
    const broken = await setup({ key: '{"kty":"AKP","alg":"ML-DSA-65","pub":"AAAA","priv":"AAAA"}' });
    await expectError(await post(broken.tokens, basic(broken.subject)), 500, "server_error", ["AAAA"]);
  });
});

/** POSTs `body` over a real socket and returns the status, headers and JSON body. */
const overHttp = (
  port: number,
  path: string,
  body: string,
  headers: Record<string, string> = { "content-type": FORM },
) =>
  new Promise<{
    status: number;
    headers: Record<string, string | string[] | undefined>;
    body: Record<string, unknown>;
  }>((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port, path, method: "POST", headers }, (res) => {
      let text = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => {
        text += chunk;
      });
      res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: JSON.parse(text) }));
    });
    req.on("error", reject);
    req.end(body);
  });

const listen = async (server: Server) => {
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return (server.address() as AddressInfo).port;
};

describe("mounted in the frameworks", () => {
  it("Hono: app.post(path, (c) => tokens.handler(c.req.raw))", async () => {
    const { tokens, subject } = await setup();
    const app = new Hono().post("/oauth/token", (c) => tokens.handler(c.req.raw));
    const ok = await app.request("/oauth/token", {
      method: "POST",
      headers: { "content-type": FORM },
      body: basic(subject),
    });
    expect(ok.status).toBe(200);
    const bad = await app.request("/oauth/token", {
      method: "POST",
      headers: { "content-type": FORM },
      body: basic("x"),
    });
    await expectError(bad, 400, "invalid_request");
  });

  for (const [name, make] of [
    ["Express 5", express],
    ["Express 4", express4],
  ] as const) {
    it(`${name}: app.post(path, tokens.nodeHandler), and a body parser before it is reported`, async () => {
      const { tokens, subject, errors } = await setup();
      const app = make();
      app.post("/oauth/token", tokens.nodeHandler);
      app.use("/parsed", make.urlencoded({ extended: false }));
      app.post("/parsed/token", tokens.nodeHandler);
      const port = await listen(createServer(app));
      const ok = await overHttp(port, "/oauth/token", basic(subject, [["scope", "orders:read"]]));
      expect(ok.status).toBe(200);
      expect(ok.headers["cache-control"]).toBe("no-store");
      expect(ok.body).toMatchObject({ token_type: "Bearer", scope: "orders:read" });
      const duplicated = await overHttp(port, "/oauth/token", basic(subject, [["subject_token", subject]]));
      expect(duplicated.status).toBe(400);
      expect(duplicated.body).toEqual({ error: "invalid_request", error_description: "The request is not valid." });
      errors.length = 0;
      const parsed = await overHttp(port, "/parsed/token", basic(subject));
      expect(parsed.status).toBe(500);
      expect(errors[0]?.code).toBe("ERR_CONFIGURATION");
      expect(errors[0]?.message).toContain("body parser");
    });
  }

  it("Fastify: a scope that leaves the body to the handler, reply.hijack() and nodeHandler", async () => {
    const { tokens, subject } = await setup();
    const app = Fastify();
    await app.register(async (scope) => {
      scope.removeAllContentTypeParsers();
      scope.addContentTypeParser("*", (_request, _payload, done) => done(null));
      scope.post("/oauth/token", async (request, reply) => {
        reply.hijack();
        await tokens.nodeHandler(request.raw, reply.raw);
      });
    });
    await app.listen({ port: 0, host: "127.0.0.1" });
    servers.push(app.server);
    const port = (app.server.address() as AddressInfo).port;
    const ok = await overHttp(port, "/oauth/token", basic(subject));
    expect(ok.status).toBe(200);
    expect(typeof ok.body.access_token).toBe("string");
    const json = await overHttp(port, "/oauth/token", "{}", { "content-type": "application/json" });
    expect(json.status).toBe(400);
    expect(json.body.error).toBe("invalid_request");
    // Two Content-Type fields arrive as two fields over a socket, and are refused.
    const twice = await new Promise<number>((resolve, reject) => {
      const req = httpRequest(
        {
          host: "127.0.0.1",
          port,
          path: "/oauth/token",
          method: "POST",
          headers: ["host", `127.0.0.1:${port}`, "content-type", FORM, "content-type", FORM],
        },
        (res) => {
          res.resume();
          res.on("end", () => resolve(res.statusCode ?? 0));
        },
      );
      req.on("error", reject);
      req.end(basic(subject));
    });
    expect(twice).toBe(400);
  });
});

describe("nodeHandler never rejects and never writes twice (finding F4)", () => {
  /** Sends `body` (or part of it, then drops the connection) and resolves with the status, or 0 if none came. */
  const send = (port: number, body: string, options: { partial?: boolean } = {}) =>
    new Promise<number>((resolve) => {
      const req = httpRequest(
        {
          host: "127.0.0.1",
          port,
          path: "/oauth/token",
          method: "POST",
          headers: options.partial
            ? { "content-type": FORM, "transfer-encoding": "chunked" }
            : { "content-type": FORM },
        },
        (res) => {
          res.resume();
          res.on("end", () => resolve(res.statusCode ?? 0));
        },
      );
      req.on("error", () => resolve(0));
      if (options.partial) {
        req.write(body.slice(0, 20));
        setTimeout(() => req.destroy(), 50);
      } else {
        req.end(body);
      }
    });

  const unhandled: unknown[] = [];
  const onUnhandled = (reason: unknown) => {
    unhandled.push(reason);
  };

  for (const [name, make] of [
    ["Express 4", express4],
    ["Express 5", express],
  ] as const) {
    it(`${name}: something else answered first (a timeout middleware); mounted as the README says, nothing rejects`, async () => {
      const { tokens, subject, errors } = await setup();
      process.on("unhandledRejection", onUnhandled);
      try {
        const app = make();
        app.use((_req, res, next) => {
          res.status(503).end("timeout");
          next();
        });
        app.post("/oauth/token", tokens.nodeHandler);
        const port = await listen(createServer(app));
        expect(await send(port, basic(subject))).toBe(503);
        await new Promise((resolve) => setTimeout(resolve, 100));
        expect(unhandled).toEqual([]);
        // It saw the answer was sent and wrote nothing: no write failed (ERR_INTERNAL would say so).
        expect(errors.filter((error) => error.code === "ERR_INTERNAL")).toEqual([]);
      } finally {
        process.off("unhandledRejection", onUnhandled);
      }
    });
  }

  it("Fastify: a reply already sent, a destroyed socket and a client that leaves mid-body all resolve", async () => {
    const { tokens, subject, errors } = await setup();
    const outcomes: Promise<unknown>[] = [];
    const app = Fastify();
    await app.register(async (scope) => {
      scope.removeAllContentTypeParsers();
      scope.addContentTypeParser("*", (_request, _payload, done) => done(null));
      scope.post("/oauth/token", async (request, reply) => {
        reply.hijack();
        const mode = request.headers["x-mode"];
        if (mode === "answered") {
          reply.raw.statusCode = 503;
          reply.raw.end("timeout");
        }
        if (mode === "destroyed") request.raw.socket.destroy();
        const outcome = tokens.nodeHandler(request.raw, reply.raw).then(
          () => "resolved",
          (error: unknown) => error,
        );
        outcomes.push(outcome);
        await outcome;
      });
    });
    await app.listen({ port: 0, host: "127.0.0.1" });
    servers.push(app.server);
    const port = (app.server.address() as AddressInfo).port;
    const withMode = (mode: string) =>
      new Promise<number>((resolve) => {
        const req = httpRequest(
          {
            host: "127.0.0.1",
            port,
            path: "/oauth/token",
            method: "POST",
            headers: { "content-type": FORM, "x-mode": mode },
          },
          (res) => {
            res.resume();
            res.on("end", () => resolve(res.statusCode ?? 0));
          },
        );
        req.on("error", () => resolve(0));
        req.end(basic(subject));
      });
    expect(await withMode("answered")).toBe(503);
    expect(await withMode("destroyed")).toBe(0);
    expect(await send(port, basic(subject), { partial: true })).toBe(0);
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(await Promise.all(outcomes)).toEqual(["resolved", "resolved", "resolved"]);
    expect(errors.filter((error) => error.code === "ERR_INTERNAL")).toEqual([]);
    expect(
      errors.some((error) => error.code === "ERR_EXCHANGE_REQUEST" && error.message.includes("could not be read")),
    ).toBe(true);
  });

  it("a response whose writes throw is reported, and the call still resolves", async () => {
    const { tokens, subject, errors } = await setup();
    const body = basic(subject);
    const req = Object.assign(
      (async function* () {
        yield new TextEncoder().encode(body);
      })(),
      { method: "POST", headers: { "content-type": FORM } },
    );
    const res = {
      statusCode: 200,
      setHeader() {
        throw new Error("socket closed");
      },
      end() {
        throw new Error("socket closed");
      },
    };
    await expect(tokens.nodeHandler(req, res)).resolves.toBeUndefined();
    expect(errors.at(-1)?.code).toBe("ERR_INTERNAL");
  });
});
