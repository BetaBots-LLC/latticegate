// The README's examples run. Every TypeScript block of "Protect an API in
// five minutes" and "Auth kit reference" is marked <!-- tested: path -->
// and must equal the region between `// readme:start` and `// readme:end`
// of that file under examples/kit, which these tests import and drive. The
// shell command of step 1 is run as written, and examples/quickstart.ts
// (the "Five-minute tour") is run with Node.js.

import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync } from "node:fs";
import { request as httpRequest } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { createRemoteJwkSet } from "../dist/jwks.js";
import { jwk, jwt, type PrivateJwk } from "../dist/node.js";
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
    expect(annotated.length).toBe(10);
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

  it("latticegate/jwks: jwt.verify with a remote set", async () => {
    const { verifyAccessToken } = await import("../examples/kit/remote-jwks.js");
    expect((await verifyAccessToken(await kit.tokenFor("user-123"))).sub).toBe("user-123");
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

describe("the five-minute tour", () => {
  it("examples/quickstart.ts runs with Node.js", () => {
    const out = spawnSync(process.execPath, ["examples/quickstart.ts"], { cwd: packageDir, encoding: "utf8" });
    expect(out.status, out.stderr).toBe(0);
    expect(out.stdout).toMatch(/token for user-123: \d+ bytes, post-quantum: true/);
    expect(out.stdout).toContain("fits in a cookie: false");
    expect(out.stdout).toContain("signature valid: true; shared secrets match: true");
  });
});
