// End-to-end tests against the production build (`pnpm build` first; the
// `test` script does that). Each test server runs `node .output/server/index.mjs`
// on its own port, exactly as `pnpm start` would.

import { type ChildProcess, spawn } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { request } from "node:http";
import { type AddressInfo, createServer } from "node:net";
import { fileURLToPath } from "node:url";
import { jwk, jwt, type PrivateJwk } from "latticegate";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const SERVER = fileURLToPath(new URL("../.output/server/index.mjs", import.meta.url));

/**
 * A port that nothing listens on now. A fixed or random port collides with
 * whatever else runs on the machine, and then a test that expects a refusal
 * at start-up sees "address already in use" instead.
 */
const freePort = () =>
  new Promise<number>((resolve, reject) => {
    const probe = createServer();
    probe.once("error", reject);
    probe.listen(0, () => {
      const { port } = probe.address() as AddressInfo;
      probe.close(() => resolve(port));
    });
  });

interface Server {
  readonly origin: string;
  readonly process: ChildProcess;
  readonly output: () => string;
}

const start = async (env: Record<string, string>): Promise<Server> => {
  if (!existsSync(SERVER))
    throw new Error(`${SERVER} is missing: run "pnpm build" first (or "pnpm test", which does).`);
  const port = await freePort();
  const origin = `http://localhost:${port}`;
  let output = "";
  const child = spawn(process.execPath, [SERVER], {
    env: { ...process.env, PORT: String(port), PUBLIC_ORIGIN: origin, ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout?.on("data", (d) => {
    output += d;
  });
  child.stderr?.on("data", (d) => {
    output += d;
  });
  for (let i = 0; i < 100; i++) {
    if (child.exitCode !== null) throw new Error(`server exited:\n${output}`);
    const ready = await fetch(`${origin}/.well-known/jwks.json`).then(
      (r) => r.ok,
      () => false,
    );
    if (ready) return { origin, process: child, output: () => output };
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  child.kill();
  throw new Error(`server did not start on ${origin}:\n${output}`);
};

const ASSETS = fileURLToPath(new URL("../.output/public/assets/", import.meta.url));

/** The server function IDs the client bundle calls (`/_serverFn/<id>`). */
const serverFnIds = () =>
  readdirSync(ASSETS)
    .filter((name) => name.endsWith(".js"))
    .flatMap((name) => [...readFileSync(`${ASSETS}${name}`, "utf8").matchAll(/`([0-9a-f]{64})`/g)].map((m) => m[1]));

/**
 * Waits for the server's log to mention `text`: the orders service logs why it
 * refused a request (its onError), and only there, never in the response.
 */
const logged = async (server: Server, text: string) => {
  for (let i = 0; i < 50 && !server.output().includes(text); i++) await new Promise((r) => setTimeout(r, 20));
  return server.output().includes(text);
};

const cookieOf = (response: Response) => /^(__Host-session=[^;]+);/.exec(response.headers.get("set-cookie") ?? "")?.[1];

describe("built server, default profile (pq-web)", () => {
  let server: Server;
  // The issuer key comes from ISSUER_PRIVATE_JWK, as in production, so this
  // test can also sign tokens the server's issuer would never issue.
  let issuerKey: PrivateJwk;
  beforeAll(async () => {
    issuerKey = await jwk.generate("ML-DSA-65");
    server = await start({ ISSUER_PRIVATE_JWK: JSON.stringify(issuerKey) });
  });
  afterAll(() => {
    server?.process.kill();
  });
  const url = (path: string) => `${server.origin}${path}`;

  it("serves the JWK Set and the page", async () => {
    const jwks = await (await fetch(url("/.well-known/jwks.json"))).json();
    expect(jwks.keys).toEqual([expect.objectContaining({ kty: "AKP", alg: "ML-DSA-65" })]);
    expect(jwks.keys[0]).not.toHaveProperty("priv");
    expect(jwks.keys[0].kid).toBe(issuerKey.kid);
    const page = await fetch(url("/"));
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain("ML-DSA-65");
    expect(html).toContain("Teaching example");
  });

  it("signs in with a session cookie, authenticates by it, and calls the service with the token", async () => {
    const signIn = await fetch(url("/auth/sign-in"), { method: "POST", headers: { origin: server.origin } });
    expect(signIn.status).toBe(200);
    expect(signIn.headers.get("set-cookie")).toMatch(/; HttpOnly; Secure; SameSite=Lax$/);
    const cookie = cookieOf(signIn);
    expect(cookie).toBeDefined();
    expect(cookie?.length).toBeLessThan(120);

    const me = await fetch(url("/api/me"), { headers: { cookie: cookie ?? "" } });
    expect(me.status).toBe(200);
    expect((await me.json()).subject).toBe("demo-user");
    expect((await fetch(url("/api/me"))).status).toBe(401);
    expect((await fetch(url("/api/me"), { headers: { cookie: `${cookie}x` } })).status).toBe(401);

    // Backend-for-frontend: session in, bearer token out, over real HTTP to /api/orders.
    const orders = await fetch(url("/api/me/orders"), { headers: { cookie: cookie ?? "" } });
    expect(orders.status).toBe(200);
    expect(await orders.json()).toMatchObject({ status: 200, body: { verifiedWith: { algorithm: "ML-DSA-65" } } });

    // The service rejects the browser demo token (its own issuer), a token for
    // another audience, and a tampered one.
    const { token: demo } = await (
      await fetch(url("/api/me/demo-token"), { headers: { cookie: cookie ?? "" } })
    ).json();
    const demoCall = await fetch(url("/api/orders"), { headers: { authorization: `Bearer ${demo}` } });
    expect(demoCall.status).toBe(401);
    expect(await demoCall.json()).toEqual({ error: "invalid_token", message: "The access token is not valid." });
    expect(await logged(server, "ERR_JWT_UNKNOWN_ISSUER")).toBe(true);

    const sign = (aud: string) =>
      jwt.sign({ iss: server.origin, sub: "demo-user", aud }, issuerKey, { type: "at+jwt", expiresIn: 60 });
    const good = await fetch(url("/api/orders"), { headers: { authorization: `Bearer ${await sign("orders-api")}` } });
    expect(good.status).toBe(200);
    const wrongAudience = await fetch(url("/api/orders"), {
      headers: { authorization: `Bearer ${await sign("billing-api")}` },
    });
    expect(wrongAudience.status).toBe(401);
    expect(await logged(server, "ERR_JWT_AUDIENCE_MISMATCH")).toBe(true);

    const [h, p, s = ""] = (await sign("orders-api")).split(".");
    const tampered = `${h}.${p}.${s.startsWith("A") ? "B" : "A"}${s.slice(1)}`;
    const forged = await fetch(url("/api/orders"), { headers: { authorization: `Bearer ${tampered}` } });
    expect(forged.status).toBe(401);
    expect(forged.headers.get("www-authenticate")).toBe('Bearer error="invalid_token"');
    expect(JSON.stringify(await forged.json())).not.toContain("ERR_");
    expect(await logged(server, "ERR_JWT_SIGNATURE_INVALID")).toBe(true);

    const signOut = await fetch(url("/auth/sign-out"), {
      method: "POST",
      headers: { origin: server.origin, cookie: cookie ?? "" },
    });
    expect(signOut.headers.get("set-cookie")).toContain("Max-Age=0");
    expect((await fetch(url("/api/me"), { headers: { cookie: cookie ?? "" } })).status).toBe(401);
  });

  it("refuses a cross-origin sign-in", async () => {
    const response = await fetch(url("/auth/sign-in"), { method: "POST", headers: { origin: "https://evil.example" } });
    expect(response.status).toBe(403);
  });

  it("refuses server function calls a browser cannot prove same-origin: CSRF middleware (finding F8b)", async () => {
    const signIn = await fetch(url("/auth/sign-in"), { method: "POST", headers: { origin: server.origin } });
    const cookie = cookieOf(signIn) ?? "";
    const sibling = server.origin.replace("localhost", "evil.localhost");
    const [id] = serverFnIds();
    for (const headers of [
      { "sec-fetch-site": "same-site", origin: sibling },
      { "sec-fetch-site": "cross-site", origin: "https://evil.example" },
      { origin: sibling },
      {},
    ] as Record<string, string>[]) {
      const call = await fetch(url(`/_serverFn/${id}`), { method: "POST", headers: { cookie, ...headers } });
      expect(call.status, JSON.stringify(headers)).toBe(403);
    }
  });

  it("protects /api/orders through Start's real request handler: HEAD, OPTIONS, two Authorization headers", async () => {
    for (const method of ["HEAD", "OPTIONS", "GET"]) {
      const response = await fetch(url("/api/orders"), { method });
      expect(response.status, method).toBe(401);
      expect(response.headers.get("www-authenticate"), method).toBe("Bearer");
      expect(response.headers.get("cache-control"), method).toBe("no-store");
    }
    const token = await jwt.sign({ iss: server.origin, sub: "u", aud: "orders-api" }, issuerKey, {
      type: "at+jwt",
      expiresIn: 60,
    });
    const answer = await new Promise<{ status: number; challenge: string | undefined }>((resolve, reject) => {
      const { port } = new URL(server.origin);
      request(
        {
          host: "localhost",
          port,
          path: "/api/orders",
          headers: [
            "host",
            `localhost:${port}`,
            "authorization",
            `Bearer ${token}`,
            "authorization",
            `Bearer ${token}`,
          ],
        },
        (res) => {
          res.resume();
          res.on("end", () =>
            resolve({ status: res.statusCode ?? 0, challenge: res.headers["www-authenticate"] as string | undefined }),
          );
        },
      )
        .on("error", reject)
        .end();
    });
    expect(answer).toEqual({ status: 400, challenge: 'Bearer error="invalid_request"' });
    expect(await logged(server, "ERR_BEARER_MULTIPLE")).toBe(true);
  });

  it("marks the page and the server function that return session data private, no-store", async () => {
    const signIn = await fetch(url("/auth/sign-in"), { method: "POST", headers: { origin: server.origin } });
    const cookie = cookieOf(signIn) ?? "";
    expect((await fetch(url("/"), { headers: { cookie } })).headers.get("cache-control")).toBe("private, no-store");
    // getOverview is the bundle's only GET server function; probeService answers GET with 405.
    const answers = await Promise.all(
      serverFnIds().map((id) =>
        fetch(url(`/_serverFn/${id}`), { headers: { cookie, origin: server.origin, "sec-fetch-site": "same-origin" } }),
      ),
    );
    const overview = answers.filter((r) => r.status === 200);
    expect(overview).toHaveLength(1);
    expect(overview[0]?.headers.get("cache-control")).toBe("private, no-store");
    expect(await overview[0]?.text()).toContain("demo-user");
  });

  it("serves the WebAssembly module for step 5 as application/wasm, and only on demand", async () => {
    const assets = ASSETS;
    const wasm = readdirSync(assets).find((name) => name.startsWith("latticegate_bg") && name.endsWith(".wasm"));
    expect(wasm).toBeDefined();
    const response = await fetch(url(`/assets/${wasm}`));
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/wasm"); // streaming compilation
    expect([...new Uint8Array(await response.arrayBuffer()).slice(0, 4)]).toEqual([0, 0x61, 0x73, 0x6d]);
    expect(await (await fetch(url("/"))).text()).not.toContain("latticegate_bg"); // not preloaded by the page
  });
});

describe("built server, LATTICEGATE_PROFILE=cnsa2-strict", () => {
  let server: Server;
  beforeAll(async () => {
    server = await start({ LATTICEGATE_PROFILE: "cnsa2-strict" });
  });
  afterAll(() => {
    server?.process.kill();
  });

  it("issues and accepts ML-DSA-87 only", async () => {
    const jwks = await (await fetch(`${server.origin}/.well-known/jwks.json`)).json();
    expect(jwks.keys[0].alg).toBe("ML-DSA-87");
    const signIn = await fetch(`${server.origin}/auth/sign-in`, { method: "POST" });
    const body = await signIn.json();
    expect(body.token.header.alg).toBe("ML-DSA-87");
    const orders = await fetch(`${server.origin}/api/me/orders`, { headers: { cookie: cookieOf(signIn) ?? "" } });
    expect(await orders.json()).toMatchObject({ status: 200, body: { verifiedWith: { algorithm: "ML-DSA-87" } } });
  });
});

describe("built server, LATTICEGATE_PROFILE=compat", () => {
  let server: Server;
  beforeAll(async () => {
    server = await start({ LATTICEGATE_PROFILE: "compat" });
  });
  afterAll(() => {
    server?.process.kill();
  });

  it("explains that the example keeps tokens out of cookies even though the profile would allow it", async () => {
    const html = await (await fetch(`${server.origin}/`)).text();
    expect(html).toContain("signed token allowed");
    expect(html).toContain("this example keeps it on the server");
    expect(html).toContain("This profile still lets a verifier accept quantum-vulnerable signatures");
  });
});

describe("built server, bad configuration", () => {
  const exitOf = async (env: Record<string, string>) => {
    const port = await freePort();
    return new Promise<{ code: number | null; output: string }>((resolve) => {
      let output = "";
      const child = spawn(process.execPath, [SERVER], {
        env: { ...process.env, PORT: String(port), ...env },
        stdio: ["ignore", "pipe", "pipe"],
      });
      child.stdout?.on("data", (d) => {
        output += d;
      });
      child.stderr?.on("data", (d) => {
        output += d;
      });
      const timer = setTimeout(() => child.kill(), 10_000);
      child.on("exit", (code) => {
        clearTimeout(timer);
        resolve({ code, output });
      });
    });
  };

  it("stops at start-up with a message that names the valid profiles", async () => {
    const { code, output } = await exitOf({ LATTICEGATE_PROFILE: "pqweb" });
    expect(code).toBe(1);
    expect(output).toContain("Use one of: compat, pq-web, cnsa2-strict");
  });

  it("stops at start-up when cnsa2-strict is given an ML-DSA-65 issuer key", async () => {
    const { jwk } = await import("latticegate");
    const key = JSON.stringify(await jwk.generate("ML-DSA-65"));
    const { code, output } = await exitOf({ LATTICEGATE_PROFILE: "cnsa2-strict", ISSUER_PRIVATE_JWK: key });
    expect(code).toBe(1);
    expect(output).toContain("Make an ML-DSA-87 key for this profile");
  });
});
