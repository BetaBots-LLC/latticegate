// The README's examples run. Every TypeScript block of "Protect an API in
// five minutes" and "Auth kit reference" is marked <!-- tested: path -->
// and must equal the region between `// readme:start` and `// readme:end`
// of that file under examples/kit, which these tests import and drive. The
// shell command of step 1 is run as written, and examples/quickstart.ts
// (the "Five-minute tour") is run with Node.js.

import { spawnSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync } from "node:fs";
import { request as httpRequest } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { createRemoteJwkSet } from "../dist/jwks.js";
import { jwk, jwt, type PrivateJwk } from "../dist/node.js";
import { CLERK, NOW, providerKey, sign } from "./exchange-helpers.js";
import { astroApp, reactRouterApp, sveltekitApp } from "./framework-apps.js";
import { clock, fakeEndpoint, JWKS_URL, rejects } from "./kit-helpers.js";

const packageDir = fileURLToPath(new URL("../", import.meta.url));
const readme = readFileSync(`${packageDir}README.md`, "utf8");

const section = (from: string, to: string) => {
  const start = readme.indexOf(`\n${from}\n`);
  const end = readme.indexOf(`\n${to}\n`, start);
  expect(start, from).toBeGreaterThan(-1);
  expect(end, to).toBeGreaterThan(start);
  return readme.slice(start, end);
};
const KIT_SECTIONS = [
  section("## Protect an API in five minutes", "## Five-minute tour"),
  section("## Auth kit reference", "## Where it runs"),
];

describe("README blocks are the example files", () => {
  const annotated = [...readme.matchAll(/<!-- tested: (\S+) -->\n```ts\n([\s\S]*?)\n```/g)];

  it("every TypeScript block of the kit sections is marked as tested", () => {
    for (const text of KIT_SECTIONS) {
      const blocks = text.match(/```ts\n/g)?.length ?? 0;
      const marked = text.match(/<!-- tested: \S+ -->\n```ts\n/g)?.length ?? 0;
      expect(marked).toBe(blocks);
    }
    expect(annotated.length).toBe(31);
  });

  for (const [, path = "", block = ""] of annotated) {
    it(`${path} matches its README block`, () => {
      const file = readFileSync(`${packageDir}${path}`, "utf8");
      const region = file.split("// readme:start\n")[1]?.split("// readme:end")[0]?.replace(/\n$/, "");
      expect(region, `${path} has no readme:start/readme:end region`).toBeDefined();
      expect(block).toBe(region);
    });
  }
});

describe("the README's examples run", () => {
  const realFetch = globalThis.fetch;
  let key: PrivateJwk;
  let kit: typeof import("../examples/kit/issuer.js");
  const bearer = (token: string) => ({ authorization: `Bearer ${token}` });

  beforeAll(async () => {
    key = await jwk.generate();
    process.env.ISSUER_PRIVATE_JWK = JSON.stringify(key);
    process.env.SESSION_SECRET = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
    kit = await import("../examples/kit/issuer.js");
    // The issuer of step 2 serves https://id.example.com/.well-known/jwks.json to every API example.
    vi.stubGlobal("fetch", (input: RequestInfo | URL, init?: RequestInit) =>
      String(input) === JWKS_URL ? kit.jwksRoute() : realFetch(input, init),
    );
  });

  it("step 1: the key command writes an owner-only file, refuses to overwrite it, and prints only the public JWK", () => {
    const command = /```sh\n(node -e "import\('latticegate'\)[^\n]*)\n```/.exec(KIT_SECTIONS[0] ?? "")?.[1];
    expect(command).toBeDefined();
    // A fresh project directory with this package installed, as a user would run it.
    const dir = mkdtempSync(join(tmpdir(), "latticegate-readme-keygen-"));
    mkdirSync(join(dir, "node_modules"));
    symlinkSync(packageDir, join(dir, "node_modules", "latticegate"), "dir");
    try {
      const out = spawnSync("sh", ["-c", command ?? ""], { cwd: dir, encoding: "utf8" });
      expect(out.status, out.stderr).toBe(0);
      const printed = JSON.parse(out.stdout) as PrivateJwk;
      expect(printed).toMatchObject({ kty: "AKP", alg: "ML-DSA-65" });
      expect(printed).not.toHaveProperty("priv");
      expect(out.stdout).not.toContain('"priv"');
      expect(out.stderr).toContain("issuer.jwk");
      const written = JSON.parse(readFileSync(`${dir}/issuer.jwk`, "utf8")) as PrivateJwk;
      expect(written.priv).toMatch(/^[\w-]{43}$/);
      expect(written.kid).toBe(printed.kid);
      if (process.platform !== "win32") expect(statSync(`${dir}/issuer.jwk`).mode & 0o777).toBe(0o600);
      const again = spawnSync("sh", ["-c", command ?? ""], { cwd: dir, encoding: "utf8" });
      expect(again.status).not.toBe(0);
      expect(again.stderr).toContain("EEXIST");
      expect(JSON.parse(readFileSync(`${dir}/issuer.jwk`, "utf8"))).toEqual(written);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("step 2: the issuer signs tokens that verify against its published keys", async () => {
    const token = await kit.tokenFor("user-123");
    const keys = await (await kit.jwksRoute()).json();
    const { claims, header } = await jwt.verify(token, keys, {
      algorithms: ["ML-DSA-65"],
      issuer: "https://id.example.com",
      audience: "orders-api",
      typ: "at+jwt",
    });
    expect(claims).toMatchObject({ sub: "user-123", scope: "orders:read" });
    expect(header.kid).toBe(key.kid);
    expect(kit.issuer.keyId).toBe(key.kid);
  });

  it("step 3, Hono", async () => {
    const { app } = await import("../examples/kit/hono.js");
    const token = await kit.tokenFor("user-123");
    const ok = await app.request("/api/orders", { headers: bearer(token) });
    expect(await ok.json()).toEqual({ user: "user-123" });
    expect((await app.request("/api/orders")).status).toBe(401);
  });

  it("step 3, Express", async () => {
    const { app } = await import("../examples/kit/express.js");
    const server = app.listen(0, "127.0.0.1");
    await new Promise<void>((resolve) => server.once("listening", resolve));
    try {
      const { port } = server.address() as AddressInfo;
      const get = (headers: Record<string, string>) =>
        new Promise<{ status: number; body: string }>((resolve, reject) => {
          httpRequest({ host: "127.0.0.1", port, path: "/api/orders", headers }, (res) => {
            let body = "";
            res.on("data", (chunk) => {
              body += chunk;
            });
            res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
          })
            .on("error", reject)
            .end();
        });
      const ok = await get(bearer(await kit.tokenFor("user-123")));
      expect(ok).toEqual({ status: 200, body: '{"user":"user-123"}' });
      expect((await get({})).status).toBe(401);
    } finally {
      server.close();
    }
  });

  it("step 3, Fastify", async () => {
    const { app } = await import("../examples/kit/fastify.js");
    const ok = await app.inject({ url: "/api/orders", headers: bearer(await kit.tokenFor("user-123")) });
    expect(ok.json()).toEqual({ user: "user-123" });
    expect((await app.inject({ url: "/api/orders", headers: { authorization: "Bearer a b" } })).statusCode).toBe(400);
  });

  it("step 3, TanStack Start", async () => {
    const { auth, listOrders } = await import("../examples/kit/tanstack-start.js");
    const server = auth.options.server as (input: unknown) => Promise<unknown>;
    const run = async (headers: Record<string, string>) => {
      const request = new Request("https://app.example/api/orders", { headers });
      const result = await server({
        request,
        pathname: "/api/orders",
        context: {},
        handlerType: "serverFn",
        next: async ({ context }: { context: { auth: { claims: { sub?: string } } } }) => ({
          context,
          response: Response.json({ user: context.auth.claims.sub }),
        }),
      });
      return result instanceof Response ? result : (result as { response: Response }).response;
    };
    expect(await (await run(bearer(await kit.tokenFor("user-123")))).json()).toEqual({ user: "user-123" });
    expect((await run({})).status).toBe(401);
    expect(typeof listOrders).toBe("function");
  });

  it("step 3, Koa", async () => {
    const { app } = await import("../examples/kit/koa.js");
    const server = app.listen(0, "127.0.0.1");
    await new Promise<void>((resolve) => server.once("listening", resolve));
    try {
      const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/orders`;
      const ok = await realFetch(url, { headers: bearer(await kit.tokenFor("user-123")) });
      expect(await ok.json()).toEqual({ user: "user-123" });
      const refused = await realFetch(url);
      expect(refused.status).toBe(401);
      expect(refused.headers.get("www-authenticate")).toBe("Bearer");
    } finally {
      server.close();
    }
  });

  it("step 3, Elysia", async () => {
    // Loaded without its types: Elysia's declarations do not pass TypeScript 7's library check, so
    // examples/kit/elysia.ts is type-checked by test/tsconfig.elysia.json instead.
    const example = "../examples/kit/elysia.js";
    const { app } = (await import(example)) as { app: { handle(request: Request): Promise<Response> } };
    const ok = await app.handle(
      new Request("http://localhost/api/orders", { headers: bearer(await kit.tokenFor("user-123")) }),
    );
    expect(await ok.json()).toEqual({ user: "user-123" });
    const refused = await app.handle(
      new Request("http://localhost/api/orders", { headers: { authorization: "Bearer a b" } }),
    );
    expect(refused.status).toBe(400);
    expect(refused.headers.get("www-authenticate")).toBe('Bearer error="invalid_request"');
    // auth.onRequest refuses before Elysia reads a body, of any request of the app.
    const early = await app.handle(
      new Request("http://localhost/api/orders", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: '{"order": 1, "note": "cut off',
      }),
    );
    expect(early.status).toBe(401);
    expect(early.headers.get("www-authenticate")).toBe("Bearer");
  });

  it("step 3, NestJS, with auth.middleware registered as its comment says", async () => {
    const { NestFactory } = await import("@nestjs/core");
    const { AppModule, auth } = await import("../examples/kit/nestjs.js");
    const app = await NestFactory.create(AppModule, { logger: false });
    app.use("/api", auth.middleware);
    await app.listen(0, "127.0.0.1");
    try {
      const url = `http://127.0.0.1:${(app.getHttpServer().address() as AddressInfo).port}/api/orders`;
      const ok = await realFetch(url, { headers: bearer(await kit.tokenFor("user-123")) });
      expect(await ok.json()).toEqual({ user: "user-123" });
      const noScope = await realFetch(url, {
        headers: bearer(await kit.issuer.sign({ sub: "user-123", scope: "orders:write" })),
      });
      expect(noScope.status).toBe(403);
      expect(noScope.headers.get("www-authenticate")).toBe('Bearer error="insufficient_scope", scope="orders:read"');
      // Before Nest's JSON parser: JSON that does not parse, without a token, is a 401, not Nest's 400.
      const early = await realFetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: '{"order": 1, "note": "cut off',
      });
      expect(early.status).toBe(401);
      expect(early.headers.get("www-authenticate")).toBe("Bearer");
    } finally {
      await app.close();
    }
  });

  it("step 3, SvelteKit: the handle hook, in SvelteKit's own server (test/apps/sveltekit)", async () => {
    const { handle } = await import("../examples/kit/sveltekit.js");
    const app = await sveltekitApp();
    globalThis.latticegateTest = { handle };
    try {
      const ok = await app.respond(
        new Request("http://localhost/api/orders", { headers: bearer(await kit.tokenFor("user-123")) }),
      );
      expect(await ok.json()).toEqual({ user: "user-123" });
      const refused = await app.respond(new Request("http://localhost/api/orders"));
      expect(refused.status).toBe(401);
      expect(refused.headers.get("www-authenticate")).toBe("Bearer");
    } finally {
      globalThis.latticegateTest = undefined;
      await app.close();
    }
  });

  it("step 3, H3", async () => {
    // Loaded without its types: H3's declarations do not pass TypeScript 7's library check, so
    // examples/kit/h3.ts is type-checked by test/tsconfig.elysia.json instead.
    const example = "../examples/kit/h3.js";
    const { app } = (await import(example)) as { app: { fetch(request: Request): Promise<Response> } };
    const ok = await app.fetch(
      new Request("http://localhost/api/orders", { headers: bearer(await kit.tokenFor("user-123")) }),
    );
    expect(await ok.json()).toEqual({ user: "user-123" });
    const refused = await app.fetch(
      new Request("http://localhost/api/orders", { headers: { authorization: "Bearer a b" } }),
    );
    expect(refused.status).toBe(400);
    expect(refused.headers.get("www-authenticate")).toBe('Bearer error="invalid_request"');
  });

  it("step 3, Astro: the onRequest middleware, in Astro's dev server (test/apps/astro)", async () => {
    const { onRequest } = await import("../examples/kit/astro.js");
    const app = await astroApp();
    globalThis.latticegateTest = { onRequest };
    try {
      const url = `http://127.0.0.1:${app.port}/api/orders`;
      const ok = await realFetch(url, { headers: bearer(await kit.tokenFor("user-123")) });
      expect(await ok.json()).toEqual({ user: "user-123" });
      const refused = await realFetch(url);
      expect(refused.status).toBe(401);
      expect(refused.headers.get("www-authenticate")).toBe("Bearer");
    } finally {
      globalThis.latticegateTest = undefined;
      await app.close();
    }
    // Waits its turn for the Astro test app (one development server at a time).
  }, 30_000);

  it("step 3, React Router: the loader, in React Router's own request handler (test/apps/react-router)", async () => {
    const { loader } = await import("../examples/kit/react-router.js");
    const app = await reactRouterApp();
    globalThis.latticegateTest = { loader, action: loader };
    try {
      const ok = await app.fetch(
        new Request("http://localhost/api/orders", { headers: bearer(await kit.tokenFor("user-123")) }),
      );
      expect(await ok.json()).toEqual({ user: "user-123" });
      const noScope = await app.fetch(
        new Request("http://localhost/api/orders", {
          headers: bearer(await kit.issuer.sign({ sub: "user-123", scope: "orders:write" })),
        }),
      );
      expect(noScope.status).toBe(403);
      expect(noScope.headers.get("www-authenticate")).toBe('Bearer error="insufficient_scope", scope="orders:read"');
    } finally {
      globalThis.latticegateTest = undefined;
      app.close();
    }
  });

  it("step 3, TanStack Start: testing the protected route with runRequestMiddleware", async () => {
    const { ordersAnswer } = await import("../examples/kit/tanstack-start-test.js");
    const ok = await ordersAnswer(
      new Request("https://app.example/api/orders", { headers: bearer(await kit.tokenFor("user-123")) }),
    );
    expect(await ok.json()).toEqual({ user: "user-123" });
    const refused = await ordersAnswer(new Request("https://app.example/api/orders"));
    expect(refused.status).toBe(401);
    expect(refused.headers.get("www-authenticate")).toBe("Bearer");
  });

  it("step 3, any fetch handler; the reason goes to the log only", async () => {
    const handler = (await import("../examples/kit/fetch-handler.js")).default;
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    try {
      const ok = await handler.fetch(
        new Request("https://api.example/orders", { headers: bearer(await kit.tokenFor("user-123")) }),
      );
      expect(await ok.json()).toEqual({ user: "user-123" });
      const expired = await kit.issuer.sign(
        { sub: "user-123", scope: "orders:read" },
        { currentDate: new Date(Date.now() - 3_600_000) },
      );
      const refused = await handler.fetch(new Request("https://api.example/orders", { headers: bearer(expired) }));
      expect(refused.status).toBe(401);
      expect(await refused.text()).not.toContain("EXPIRED");
      expect(warn).toHaveBeenCalledWith("ERR_JWT_EXPIRED");
    } finally {
      warn.mockRestore();
    }
  });

  it("typed claims: the schema's claims reach the route; a token without them is refused", async () => {
    const { app } = await import("../examples/kit/typed-claims.js");
    const token = await kit.issuer.sign({ sub: "user-123", orgId: "acme", roles: ["admin"] });
    const ok = await app.request("/api/orders", { headers: bearer(token) });
    expect(await ok.json()).toEqual({ orgId: "acme", admin: true, user: "user-123" });
    const refused = await app.request("/api/orders", { headers: bearer(await kit.tokenFor("user-123")) });
    expect(refused.status).toBe(401);
    expect(refused.headers.get("www-authenticate")).toBe('Bearer error="invalid_token"');
  });

  it("typed claims with Express: auth.from(req)", async () => {
    const { app } = await import("../examples/kit/typed-claims-express.js");
    const server = app.listen(0, "127.0.0.1");
    await new Promise<void>((resolve) => server.once("listening", resolve));
    try {
      const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/orders`;
      const token = await kit.issuer.sign({ sub: "user-123", orgId: "acme" });
      const ok = await realFetch(url, { headers: bearer(token) });
      expect(await ok.json()).toEqual({ orgId: "acme" });
      expect((await realFetch(url, { headers: bearer(await kit.tokenFor("user-123")) })).status).toBe(401);
    } finally {
      server.close();
    }
  });

  it("latticegate/issuer: one issuer per audience, one key, one JWK Set", async () => {
    const { orders, billing, tokensFor } = await import("../examples/kit/two-audiences.js");
    const tokens = await tokensFor("user-123");
    const keys = await orders.jwks();
    expect(await billing.jwks()).toEqual(keys);
    const options = { algorithms: ["ML-DSA-65" as const], issuer: "https://id.example.com", typ: "at+jwt" };
    expect((await jwt.verify(tokens.orders, keys, { ...options, audience: "orders-api" })).claims.aud).toBe(
      "orders-api",
    );
    expect((await jwt.verify(tokens.billing, keys, { ...options, audience: "billing-api" })).claims.aud).toBe(
      "billing-api",
    );
    await rejects(
      jwt.verify(tokens.billing, keys, { ...options, audience: "orders-api" }),
      "ERR_JWT_AUDIENCE_MISMATCH",
    );
    await rejects(orders.sign({ sub: "user-123", aud: "billing-api" }), "ERR_INVALID_ARGUMENT");
  });

  it("latticegate/session: during a secret rotation the first secret signs", async () => {
    process.env.SESSION_SECRET_PREVIOUS = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
    const { sessions } = await import("../examples/kit/session-secrets.js");
    const { setCookie } = await sessions.create({ userId: "user-123" });
    const value = setCookie.split(";")[0]?.split("=")[1] ?? "";
    const [, id = ""] = value.split(".");
    const tag = createHmac("sha256", Buffer.from(process.env.SESSION_SECRET ?? "", "base64url"))
      .update(`latticegate-session/v1\0__Host-session\0${id}`)
      .digest("base64url");
    expect(value).toBe(`v1.${id}.${tag}`);
    const request = new Request("https://app.example/", { headers: { cookie: `__Host-session=${value}` } });
    expect((await sessions.read(request))?.data.userId).toBe("user-123");
  });

  it("latticegate/jwks: jwt.verify with a remote set", async () => {
    const { verifyAccessToken } = await import("../examples/kit/remote-jwks.js");
    expect((await verifyAccessToken(await kit.tokenFor("user-123"))).sub).toBe("user-123");
  });

  it("telemetry: the authenticator counts with the global meter of the OpenTelemetry API", async () => {
    const { metrics } = await import("@opentelemetry/api");
    const { AggregationTemporality, InMemoryMetricExporter, MeterProvider, PeriodicExportingMetricReader } =
      await import("@opentelemetry/sdk-metrics");
    const exporter = new InMemoryMetricExporter(AggregationTemporality.CUMULATIVE);
    const reader = new PeriodicExportingMetricReader({ exporter, exportIntervalMillis: 3_600_000 });
    const provider = new MeterProvider({ readers: [reader] });
    metrics.setGlobalMeterProvider(provider);
    try {
      const { auth } = await import("../examples/kit/telemetry.js");
      const token = await kit.tokenFor("user-123");
      expect((await auth.authenticate(new Headers({ authorization: `Bearer ${token}` }))).claims.sub).toBe("user-123");
      await reader.forceFlush();
      const names = (exporter.getMetrics().at(-1)?.scopeMetrics ?? []).flatMap((scope) =>
        scope.metrics.map((metric) => metric.descriptor.name),
      );
      expect(names.sort()).toEqual([
        "latticegate.jwks.fetches",
        "latticegate.verification.duration",
        "latticegate.verifications",
      ]);
    } finally {
      metrics.disable();
      await provider.shutdown();
    }
  });

  it("key rotation: no token is refused at any step, and the switch needs no refetch", async () => {
    const { publishNext, switchKeys, retireOld } = await import("../examples/kit/rotation.js");
    const current = await jwk.generate();
    const next = await jwk.generate();
    let serving = await publishNext(current, next);
    const endpoint = fakeEndpoint(() => serving.jwksResponse());
    const time = clock();
    const keys = createRemoteJwkSet(JWKS_URL, { fetch: endpoint.fetch, now: time.now });
    const verify = (token: string) =>
      jwt.verify(token, keys, { algorithms: ["ML-DSA-65"], issuer: "https://id.example.com", audience: "orders-api" });

    const oldToken = await serving.sign({ sub: "alice" });
    expect((await verify(oldToken)).keyId).toBe(current.kid);
    time.advance(600); // step 2 waits until every verifier has the new set
    await verify(oldToken);
    const fetchesBeforeSwitch = endpoint.calls;
    serving = await switchKeys(current, next);
    const newToken = await serving.sign({ sub: "bob" });
    expect((await verify(newToken)).keyId).toBe(next.kid);
    expect((await verify(oldToken)).keyId).toBe(current.kid);
    expect(endpoint.calls).toBe(fetchesBeforeSwitch);

    serving = await retireOld(next);
    time.advance(301);
    expect((await verify(newToken)).keyId).toBe(next.kid);
    const stray = await jwt.sign({ iss: "https://id.example.com", aud: "orders-api" }, current, { type: "at+jwt" });
    await rejects(verify(stray), "ERR_JWT_KEY_NOT_FOUND");
  });

  it("latticegate/client: the token goes to the listed origin only, and one refresh serves every waiting request", async () => {
    const { ordersApi } = await import("../examples/kit/client.js");
    const seen: [string, string | null][] = [];
    const previous = globalThis.fetch;
    globalThis.fetch = async (input: RequestInfo | URL) => {
      const request = input as Request;
      const authorization = request.headers.get("authorization");
      seen.push([new URL(request.url).origin, authorization]);
      return authorization === "Bearer new-token"
        ? Response.json({ orders: [] })
        : new Response(null, { status: 401, headers: { "www-authenticate": 'Bearer error="invalid_token"' } });
    };
    try {
      let renewals = 0;
      const session = {
        token: "old-token" as string | null,
        async renew() {
          renewals += 1;
          this.token = "new-token";
          return this.token;
        },
      };
      const api = ordersApi(session);
      const answers = await Promise.all([
        api("https://api.example.com/orders"),
        api("https://api.example.com/orders?page=2"),
      ]);
      expect(answers.map((answer) => answer.status)).toEqual([200, 200]);
      expect(renewals).toBe(1);
      await api("https://cdn.example.com/logo.svg");
      expect(seen.at(-1)).toEqual(["https://cdn.example.com", null]);
      session.token = null;
      expect((await api("https://api.example.com/orders")).status).toBe(401);
      expect(seen.at(-1)).toEqual(["https://api.example.com", null]);
    } finally {
      globalThis.fetch = previous;
    }
  });

  it("latticegate/session: sign in, read, elevate, sign out", async () => {
    const session = await import("../examples/kit/session.js");
    const cookieOf = (response: Response) => (response.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
    const withCookie = (cookie: string) => new Request("https://app.example/", { headers: { cookie } });
    const signedIn = await session.signIn("user-123", await kit.tokenFor("user-123"));
    const cookie = cookieOf(signedIn);
    expect(cookie).toMatch(/^__Host-session=v1\.[\w-]{43}\.[\w-]{43}$/);
    expect(signedIn.headers.get("set-cookie")).not.toContain("eyJ");
    expect(await session.currentUser(withCookie(cookie))).toBe("user-123");
    const elevated = cookieOf(await session.elevate(withCookie(cookie)));
    expect(await session.currentUser(withCookie(cookie))).toBeNull();
    expect(await session.currentUser(withCookie(elevated))).toBe("user-123");
    expect((await session.signOut(withCookie(elevated))).headers.get("set-cookie")).toMatch(
      /^__Host-session=; Max-Age=0;/,
    );
    expect(await session.currentUser(withCookie(elevated))).toBeNull();
    expect((await session.elevate(withCookie(elevated))).status).toBe(401);
  });
});

describe("the README's exchange and Better Auth examples run", () => {
  const realFetch = globalThis.fetch;
  const bearer = (token: string) => ({ authorization: `Bearer ${token}` });
  let clerkToken: string;

  beforeAll(async () => {
    process.env.EXCHANGE_PRIVATE_JWK ??= JSON.stringify(await jwk.generate());
    process.env.ISSUER_PRIVATE_JWK ??= JSON.stringify(await jwk.generate());
    process.env.BETTER_AUTH_SECRET ??= "a-better-auth-secret-of-enough-length-for-the-readme-0123456789";
    // A fake Clerk instance at the Frontend API URL of the example, and its session token.
    const clerkKey = await providerKey("RS256", "ins_readme");
    clerkToken = await sign(clerkKey, CLERK.claims({ exp: NOW + 600 }));
    const { edge } = await import("../examples/kit/exchange-clerk.js");
    const { orders } = await import("../examples/kit/exchange-service.js");
    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(String(input), init);
      const url = new URL(request.url);
      if (url.href === "https://clerk.example.com/.well-known/jwks.json")
        return Response.json({ keys: [clerkKey.jwk] });
      if (url.origin === "https://edge.example.com") return edge.fetch(request);
      if (url.origin === "https://orders.internal.example.com") return orders.fetch(request);
      return realFetch(input, init);
    });
  });

  it("step 2: the edge exchanges a Clerk session token at its RFC 8693 endpoint and serves its keys", async () => {
    const { edge } = await import("../examples/kit/exchange-clerk.js");
    const body = new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token: clerkToken,
      subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
      audience: "orders-api",
    });
    const response = await edge.request("/oauth/token", { method: "POST", body });
    expect(response.status).toBe(200);
    const answer = (await response.json()) as { access_token: string; token_type: string };
    expect(answer.token_type).toBe("Bearer");
    const keys = await (await edge.request("/.well-known/jwks.json")).json();
    const { claims } = await jwt.verify(answer.access_token, keys, {
      algorithms: ["ML-DSA-65"],
      issuer: "https://edge.example.com",
      audience: "orders-api",
      typ: "at+jwt",
    });
    expect(claims).toMatchObject({ sub: CLERK.claims().sub, latticegate_upstream: { alg: "RS256" } });
    const refused = await edge.request("/oauth/token", {
      method: "POST",
      body: new URLSearchParams({ grant_type: "password" }),
    });
    expect(refused.status).toBe(400);
    expect(await refused.json()).toEqual({
      error: "unsupported_grant_type",
      error_description: "Only token exchange is supported.",
    });
  });

  it("steps 3 and 4: the service accepts the minted token and refuses Clerk's own", async () => {
    const { listOrders } = await import("../examples/kit/exchange-call.js");
    const ok = await listOrders(clerkToken);
    expect(await ok.json()).toEqual({ user: CLERK.claims().sub });
    const { orders } = await import("../examples/kit/exchange-service.js");
    expect((await orders.request("/api/orders", { headers: bearer(clerkToken) })).status).toBe(401);
  });

  it("the token endpoint mounted in Hono, Express and Fastify", async () => {
    const { hono, app, fastify } = await import("../examples/kit/exchange-mount.js");
    const form = () =>
      new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
        subject_token: clerkToken,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
      }).toString();
    const headers = { "content-type": "application/x-www-form-urlencoded" };
    expect((await hono.request("/oauth/token", { method: "POST", body: form(), headers })).status).toBe(200);
    const injected = await fastify.inject({ method: "POST", url: "/oauth/token", payload: form(), headers });
    expect(injected.statusCode).toBe(200);
    expect(injected.json().token_type).toBe("Bearer");
    const server = app.listen(0, "127.0.0.1");
    await new Promise<void>((resolve) => server.once("listening", resolve));
    try {
      const { port } = server.address() as AddressInfo;
      const status = await new Promise<number>((resolve, reject) => {
        const req = httpRequest({ host: "127.0.0.1", port, path: "/oauth/token", method: "POST", headers }, (res) => {
          res.resume();
          res.on("end", () => resolve(res.statusCode ?? 0));
        });
        req.on("error", reject);
        req.end(form());
      });
      expect(status).toBe(200);
    } finally {
      server.close();
    }
  });

  it("latticegate/better-auth: a signed-in user's token, which the service verifies", async () => {
    const { auth, ordersToken } = await import("../examples/kit/better-auth.js");
    const signedUp = await auth.api.signUpEmail({
      body: { email: "ada@example.com", password: "correct horse battery staple", name: "Ada" },
      asResponse: true,
    });
    const cookie = signedUp.headers
      .getSetCookie()
      .map((c) => c.split(";")[0])
      .join("; ");
    const token = await ordersToken(new Request("https://app.example.com/", { headers: { cookie } }));
    const keys = await (await auth.handler(new Request("https://app.example.com/api/auth/latticegate/jwks"))).json();
    const { claims } = await jwt.verify(token, keys, {
      algorithms: ["ML-DSA-65"],
      issuer: "https://app.example.com",
      audience: "orders-api",
      typ: "at+jwt",
    });
    expect(typeof claims.sub).toBe("string");
    await expect(ordersToken(new Request("https://app.example.com/"))).rejects.toMatchObject({ statusCode: 401 });
  });
});

describe("the five-minute tour", () => {
  it("examples/quickstart.ts runs with Node.js", () => {
    const out = spawnSync(process.execPath, ["examples/quickstart.ts"], { cwd: packageDir, encoding: "utf8" });
    expect(out.status, out.stderr).toBe(0);
    expect(out.stdout).toMatch(/token for user-123: \d+ bytes, post-quantum: true/);
    expect(out.stdout).toContain("fits in a cookie: false");
    expect(out.stdout).toContain("signature valid: true; shared secrets match: true");
  });
});
