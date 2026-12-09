// In-process integration tests: the exact handlers the server routes call,
// driven with real Request objects. The orders service fetches the JWK Set
// through the JWKS route handler and the backend-for-frontend reaches the
// service through its route handler, so every byte crosses the same code as
// over HTTP. test/e2e.test.ts repeats the main paths against the built server.

import { randomBytes } from "node:crypto";
import { jwk, jwt, type LatticegateError } from "latticegate";
import { createMemorySessionStore, createSessionManager } from "latticegate/session";
import { afterEach, describe, expect, it, vi } from "vitest";
import { BROWSER_AUDIENCE, SERVICE_AUDIENCE } from "~/audiences";
import { type App, createApp } from "~/server/app.server";
import { type Config, configFromEnv, type DemoProfile } from "~/server/config.server";
import { createOrdersService } from "~/server/service.server";

const SESSION_COOKIE = "__Host-session";

const ORIGIN = "http://localhost:3030";

const config = (profile: DemoProfile, issuerPrivateJwk?: string): Config => ({
  profile,
  origin: ORIGIN,
  issuer: ORIGIN,
  jwksUrl: `${ORIGIN}/.well-known/jwks.json`,
  serviceUrl: `${ORIGIN}/api/orders`,
  issuerPrivateJwk,
  sessionSecret: new Uint8Array(randomBytes(32)),
  sessionSecretFromEnv: false,
});

/** The orders service's log: the code of every request it refused, newest last. */
type Log = string[];

const makeApp = async (
  profile: DemoProfile = "pq-web",
  issuerPrivateJwk?: string,
): Promise<App & { jwksFetches: () => number; log: Log }> => {
  let jwksFetches = 0;
  const log: Log = [];
  const app: App = await createApp(config(profile, issuerPrivateJwk), {
    jwksFetch: async () => {
      jwksFetches += 1;
      return app.handlers.jwks();
    },
    callService: (request) => app.handlers.orders(request),
    onServiceRejection: (error) => {
      log.push(error.code);
    },
  });
  return Object.assign(app, { jwksFetches: () => jwksFetches, log });
};

const request = (path: string, init: RequestInit & { cookie?: string; bearer?: string } = {}) => {
  const headers = new Headers(init.headers);
  if (init.cookie !== undefined) headers.set("cookie", `${SESSION_COOKIE}=${init.cookie}`);
  if (init.bearer !== undefined) headers.set("authorization", `Bearer ${init.bearer}`);
  return new Request(`${ORIGIN}${path}`, { ...init, headers });
};

const signIn = async (app: App) => {
  const response = await app.handlers.signIn(request("/auth/sign-in", { method: "POST", headers: { origin: ORIGIN } }));
  expect(response.status).toBe(200);
  const setCookie = response.headers.get("set-cookie") ?? "";
  const value = /^__Host-session=([^;]+);/.exec(setCookie)?.[1];
  if (value === undefined) throw new Error(`no session cookie in ${setCookie}`);
  return { response, setCookie, value, body: await response.json() };
};

const errorCode = async (response: Response) => ((await response.json()) as { error: { code: string } }).error.code;
/** The generic body of a refused token: it never says why. */
const INVALID_TOKEN = { error: "invalid_token", message: "The access token is not valid." };

/** Moves the clock `ms` into the future for everything that reads Date.now (sessions, tokens, the JWK Set cache). */
const advanceClock = (ms: number) => {
  const realNow = Date.now.bind(Date);
  vi.spyOn(Date, "now").mockImplementation(() => realNow() + ms);
};

afterEach(() => {
  vi.restoreAllMocks();
});

describe("issuer and JWK Set (step 1)", () => {
  it("publishes one public AKP key for the profile's signing algorithm", async () => {
    const app = await makeApp();
    const response = await app.handlers.jwks();
    expect(response.headers.get("content-type")).toContain("application/json");
    expect(response.headers.get("cache-control")).toBe("public, max-age=300");
    const set = (await response.json()) as { keys: Record<string, unknown>[] };
    expect(set.keys).toHaveLength(1);
    expect(set.keys[0]).toMatchObject({ kty: "AKP", alg: "ML-DSA-65" });
    expect(set.keys[0]).not.toHaveProperty("priv");
    expect(set.keys[0]?.kid).toBe(await jwk.thumbprint(app.issuer.publicJwk));
    expect(app.issuer.keySource).toBe("generated");
  });

  it("uses a private JWK from the environment when one is given", async () => {
    const privateJwk = await jwk.generate("ML-DSA-65");
    const app = await makeApp("pq-web", JSON.stringify(privateJwk));
    expect(app.issuer.keySource).toBe("env");
    expect(app.issuer.publicJwk.kid).toBe(privateJwk.kid);
  });
});

describe("sign-in (step 2)", () => {
  it("sets an opaque HttpOnly, Secure, SameSite=Lax cookie and keeps the token server-side", async () => {
    const app = await makeApp();
    const { setCookie, value, body } = await signIn(app);
    expect(setCookie).toMatch(/^__Host-session=v1\.[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}; Max-Age=900; /);
    expect(setCookie).toContain("; HttpOnly");
    expect(setCookie).toContain("; Secure");
    expect(setCookie).toContain("; SameSite=Lax");
    expect(setCookie).toContain("; Path=/");
    expect(setCookie).not.toContain("Domain=");
    expect(value.length).toBeLessThan(100);
    expect(setCookie).not.toContain("eyJ"); // no JWT in the cookie
    expect(body.token.header).toMatchObject({ alg: "ML-DSA-65", typ: "at+jwt" });
    expect(body.token.claims).toMatchObject({ iss: ORIGIN, sub: "demo-user", aud: SERVICE_AUDIENCE });
    expect(JSON.stringify(body)).not.toMatch(/eyJ[\w-]{100,}\.[\w-]+\.[\w-]{100,}/); // the full token is not sent either
  });

  it("explains with tokenBudget why the token cannot be the cookie", async () => {
    const app = await makeApp();
    const { body } = await signIn(app);
    expect(body.token.bytes).toBeGreaterThan(4096);
    expect(body.budget.fits).toBe(false);
    const cookie = body.budget.findings.find((f: { source: { id?: string } }) => f.source.id === "cookie-rfc6265");
    expect(cookie).toMatchObject({ limitBytes: 4096, exceeded: true, severity: "error" });
    expect(cookie.measuredBytes).toBeGreaterThan(body.token.bytes); // the whole cookie line, name included
  });

  it("refuses a sign-in from another origin (login CSRF)", async () => {
    const app = await makeApp();
    const response = await app.handlers.signIn(
      request("/auth/sign-in", { method: "POST", headers: { origin: "https://evil.example" } }),
    );
    expect(response.status).toBe(403);
    expect(await errorCode(response)).toBe("cross_origin");
    expect(response.headers.get("set-cookie")).toBeNull();
  });

  it("compares Origin exactly: look-alike origins are refused too", async () => {
    const app = await makeApp();
    for (const origin of [
      "http://localhost:3030.evil.example",
      "http://localhost:30301",
      "https://localhost:3030",
      "http://localhost",
      "http://LOCALHOST:3030",
      "null",
    ]) {
      const response = await app.handlers.signIn(request("/auth/sign-in", { method: "POST", headers: { origin } }));
      expect(response.status, origin).toBe(403);
      expect(response.headers.get("set-cookie"), origin).toBeNull();
    }
  });

  it("refuses a cross-origin sign-out, and the session survives it", async () => {
    const app = await makeApp();
    const { value } = await signIn(app);
    const out = await app.handlers.signOut(
      request("/auth/sign-out", { method: "POST", headers: { origin: "https://evil.example" }, cookie: value }),
    );
    expect(out.status).toBe(403);
    expect(out.headers.get("set-cookie")).toBeNull();
    expect((await app.handlers.me(request("/api/me", { cookie: value }))).status).toBe(200);
  });

  it("marks every response that carries session data no-store", async () => {
    const app = await makeApp();
    const { response, value } = await signIn(app);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect((await app.handlers.me(request("/api/me", { cookie: value }))).headers.get("cache-control")).toBe(
      "no-store",
    );
    const demo = await app.handlers.demoToken(request("/api/me/demo-token", { cookie: value }));
    expect(demo.headers.get("cache-control")).toBe("no-store");
    // Finding F8a: the backend-for-frontend's answer carries the subject and a token preview.
    const orders = await app.handlers.meOrders(request("/api/me/orders", { cookie: value }));
    expect(orders.headers.get("cache-control")).toBe("no-store");
  });

  it("gives a new session on every sign-in and ends it on sign-out", async () => {
    const app = await makeApp();
    const first = await signIn(app);
    const second = await app.handlers.signIn(
      request("/auth/sign-in", { method: "POST", headers: { origin: ORIGIN }, cookie: first.value }),
    );
    expect(second.headers.get("set-cookie")).not.toContain(first.value);
    expect((await app.handlers.me(request("/api/me", { cookie: first.value }))).status).toBe(401);

    const value = /__Host-session=([^;]+)/.exec(second.headers.get("set-cookie") ?? "")?.[1] ?? "";
    const out = await app.handlers.signOut(request("/auth/sign-out", { method: "POST", cookie: value }));
    expect(out.headers.get("set-cookie")).toMatch(/^__Host-session=; Max-Age=0;/);
    expect((await app.handlers.me(request("/api/me", { cookie: value }))).status).toBe(401);
  });
});

describe("session-authenticated route (step 3a)", () => {
  it("accepts the session cookie", async () => {
    const app = await makeApp();
    const { value } = await signIn(app);
    const response = await app.handlers.me(request("/api/me", { cookie: value }));
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      subject: "demo-user",
      tokenHeldByServer: { algorithm: "ML-DSA-65" },
    });
  });

  it("rejects a missing, forged, altered or foreign cookie", async () => {
    const app = await makeApp();
    const other = await makeApp(); // same format, different HMAC key
    const { value } = await signIn(app);
    const { value: foreign } = await signIn(other);
    const [version, id = "", tag = ""] = value.split(".");
    const flip = (s: string, i: number) => s.slice(0, i) + (s[i] === "A" ? "B" : "A") + s.slice(i + 1);
    const cases = [
      undefined,
      "",
      foreign,
      `${version}.${id}.${flip(tag, 0)}`,
      `${version}.${id}.${flip(tag, 42)}`, // the last character: its spare bits are not ignored
      `${version}.${flip(id, 5)}.${tag}`,
      `v2.${id}.${tag}`,
      `${value}.extra`,
      `${version}.${id}`,
    ];
    for (const cookie of cases) {
      const response = await app.handlers.me(request("/api/me", cookie === undefined ? {} : { cookie }));
      expect(response.status, String(cookie)).toBe(401);
      expect(await errorCode(response)).toBe("not_signed_in");
    }
  });
});

describe("session lifetime", () => {
  it("accepts a session until its 15 minutes are up, and refuses it after", async () => {
    const app = await makeApp();
    const { value } = await signIn(app);
    advanceClock(899_000);
    expect((await app.handlers.me(request("/api/me", { cookie: value }))).status).toBe(200);
    vi.restoreAllMocks();
    advanceClock(901_000);
    const response = await app.handlers.me(request("/api/me", { cookie: value }));
    expect(response.status).toBe(401);
    expect(await errorCode(response)).toBe("not_signed_in");
  });

  it("re-issues the session's 5-minute token, so a long session still reaches the service", async () => {
    const app = await makeApp();
    const { value } = await signIn(app);
    const first = await (await app.handlers.meOrders(request("/api/me/orders", { cookie: value }))).json();
    // 400 s later the first token is past exp plus the 60-second clock tolerance.
    advanceClock(400_000);
    const response = await app.handlers.meOrders(request("/api/me/orders", { cookie: value }));
    expect(response.status).toBe(200);
    const later = await response.json();
    expect(later.body.subject).toBe("demo-user");
    expect(later.sentToken.preview).not.toBe(first.sentToken.preview);
  });

  it("caps the store: when it is full, a new sign-in ends the oldest session", async () => {
    const sessions = createSessionManager<{ subject: string }>({
      secret: new Uint8Array(randomBytes(32)),
      store: createMemorySessionStore({ maxSessions: 3 }),
      maxAge: 900,
    });
    const cookies: string[] = [];
    for (let i = 0; i < 4; i++)
      cookies.push((await sessions.create({ subject: `user-${i}` })).setCookie.split(";")[0] ?? "");
    const read = (cookie: string | undefined) =>
      sessions.read(new Request(ORIGIN, { headers: { cookie: cookie ?? "" } }));
    expect(await read(cookies[0])).toBeNull();
    expect(await Promise.all(cookies.slice(1).map(async (c) => (await read(c))?.data.subject))).toEqual([
      "user-1",
      "user-2",
      "user-3",
    ]);
  });
});

describe("token-authenticated service route (step 3b)", () => {
  it("lets the backend-for-frontend call the service with the session's token", async () => {
    const app = await makeApp();
    const { value } = await signIn(app);
    const response = await app.handlers.meOrders(request("/api/me/orders", { cookie: value }));
    expect(response.status).toBe(200);
    const body = await response.json();
    expect(body).toMatchObject({
      via: "backend-for-frontend",
      status: 200,
      body: {
        service: SERVICE_AUDIENCE,
        subject: "demo-user",
        verifiedWith: { algorithm: "ML-DSA-65", postQuantum: true },
      },
    });
    expect(body.sentToken.bytes).toBeGreaterThan(4096);
  });

  it("when the service refuses the session's token, the backend-for-frontend gets one new token and calls again, once", async () => {
    // latticegate/client in the backend-for-frontend: a 401 invalid_token calls its refresh once.
    const sent: (string | null)[] = [];
    const log: string[] = [];
    let changeNext = true;
    const app: App = await createApp(config("pq-web"), {
      jwksFetch: async () => app.handlers.jwks(),
      callService: async (outgoing) => {
        sent.push(outgoing.headers.get("authorization"));
        if (!changeNext) return app.handlers.orders(outgoing);
        changeNext = false;
        // The session's token is refused on its way: one character of its signature changed.
        const token = (outgoing.headers.get("authorization") ?? "").slice("Bearer ".length);
        const changed = `${token.slice(0, -2)}${token.at(-2) === "A" ? "B" : "A"}${token.slice(-1)}`;
        return app.handlers.orders(new Request(outgoing, { headers: { authorization: `Bearer ${changed}` } }));
      },
      onServiceRejection: (error) => {
        log.push(error.code);
      },
    });
    const { value } = await signIn(app);
    const response = await app.handlers.meOrders(request("/api/me/orders", { cookie: value }));
    expect(response.status).toBe(200);
    const body = await response.json();
    expect(body).toMatchObject({ status: 200, body: { subject: "demo-user" } });
    expect(log).toEqual(["ERR_JWT_SIGNATURE_INVALID"]);
    expect(sent).toHaveLength(2);
    expect(sent[1]).not.toBe(sent[0]);
    const renewed = (sent[1] ?? "").slice("Bearer ".length);
    expect(body.sentToken.preview).toBe(`${renewed.slice(0, 24)}…${renewed.slice(-12)}`);
    // The session now holds the new token: the next call sends it, and needs no refresh.
    expect((await app.handlers.meOrders(request("/api/me/orders", { cookie: value }))).status).toBe(200);
    expect(sent).toEqual([sent[0], sent[1], sent[1]]);
  });

  it("never sends the session's token to another origin: a redirect away from the service is refused", async () => {
    const seen: string[] = [];
    const app: App = await createApp(config("pq-web"), {
      jwksFetch: async () => app.handlers.jwks(),
      callService: async (outgoing) => {
        seen.push(`${new URL(outgoing.url).origin} ${outgoing.headers.has("authorization")}`);
        return new Response(null, { status: 307, headers: { location: "https://elsewhere.example/api/orders" } });
      },
    });
    const { value } = await signIn(app);
    const response = await app.handlers.meOrders(request("/api/me/orders", { cookie: value }));
    expect(response.status).toBe(502);
    expect(await errorCode(response)).toBe("service_call_refused");
    expect(seen).toEqual([`${ORIGIN} true`]);
  });

  it("accepts a valid bearer token and verifies it against the fetched JWK Set", async () => {
    const app = await makeApp();
    const token = await app.issuer.sign({ sub: "alice", aud: SERVICE_AUDIENCE });
    const response = await app.handlers.orders(request("/api/orders", { bearer: token }));
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      subject: "alice",
      verifiedWith: { keyId: app.issuer.publicJwk.kid },
    });
  });

  it("rejects tampering, the wrong audience, issuer, key, type, algorithm and expiry", async () => {
    const app = await makeApp();
    const valid = await app.issuer.sign({ sub: "alice", aud: SERVICE_AUDIENCE });
    const [header = "", payload = "", signature = ""] = valid.split(".");
    const claims = JSON.parse(Buffer.from(payload, "base64url").toString());
    const forgedPayload = Buffer.from(JSON.stringify({ ...claims, sub: "admin" })).toString("base64url");

    const attackerKey = await jwk.generate("ML-DSA-65");
    const now = Math.floor(Date.now() / 1000);
    const cases: [string, string, string][] = [
      ["payload edited", `${header}.${forgedPayload}.${signature}`, "ERR_JWT_SIGNATURE_INVALID"],
      [
        "signature edited",
        `${header}.${payload}.${signature.startsWith("A") ? "B" : "A"}${signature.slice(1)}`,
        "ERR_JWT_SIGNATURE_INVALID",
      ],
      ["other audience", await app.issuer.sign({ sub: "alice", aud: "billing-api" }), "ERR_JWT_AUDIENCE_MISMATCH"],
      ["browser audience", await app.issuer.sign({ sub: "alice", aud: BROWSER_AUDIENCE }), "ERR_JWT_AUDIENCE_MISMATCH"],
      [
        "other issuer",
        await jwt.sign({ iss: "https://evil.example", sub: "alice", aud: SERVICE_AUDIENCE }, attackerKey, {
          type: "at+jwt",
        }),
        "ERR_JWT_UNKNOWN_ISSUER",
      ],
      [
        "our issuer, attacker's key",
        await jwt.sign({ iss: ORIGIN, sub: "alice", aud: SERVICE_AUDIENCE }, attackerKey, { type: "at+jwt" }),
        "ERR_JWT_KEY_NOT_FOUND",
      ],
      [
        "not an access token (typ JWT)",
        await jwt.sign({ iss: ORIGIN, sub: "alice", aud: SERVICE_AUDIENCE }, attackerKey),
        "ERR_JWT_TYPE_MISMATCH",
      ],
      [
        "expired",
        // The issuer owns exp and iat: a token issued 1,000 s ago with a 400 s lifetime.
        await app.issuer.sign(
          { sub: "alice", aud: SERVICE_AUDIENCE },
          { currentDate: new Date((now - 1000) * 1000), expiresIn: 400 },
        ),
        "ERR_JWT_EXPIRED",
      ],
      // Cut by a multiple of four characters, so that what is left is still
      // canonical base64url and the refusal is about the signature. Any other
      // length leaves stray bits in the last character, which are non-zero for
      // about one signature in 200 and make the token malformed instead.
      ["signature cut short", valid.slice(0, -12), "ERR_JWT_SIGNATURE_INVALID"],
      ["two parts", `${header}.${payload}`, "ERR_JWT_MALFORMED"],
      [
        "unsigned",
        `${Buffer.from('{"alg":"none"}').toString("base64url")}.${payload}.`,
        "ERR_JWT_ALGORITHM_NOT_ALLOWED",
      ],
    ];
    for (const [name, token, code] of cases) {
      const response = await app.handlers.orders(request("/api/orders", { bearer: token }));
      expect(response.status, name).toBe(401);
      expect(response.headers.get("www-authenticate"), name).toBe('Bearer error="invalid_token"');
      // The caller learns nothing about why; the service's log does.
      expect(await response.json(), name).toEqual(INVALID_TOKEN);
      expect(app.log.at(-1), name).toBe(code);
    }
  });

  it("asks for a bearer token when there is none, and refuses a malformed one", async () => {
    const app = await makeApp();
    // RFC 6750, Section 3.1: no credentials, 401 without an error code; a malformed header, 400 invalid_request.
    for (const [authorization, status, wwwAuthenticate, code] of [
      [undefined, 401, "Bearer", "ERR_BEARER_MISSING"],
      ["", 401, "Bearer", "ERR_BEARER_MISSING"],
      ["Basic dXNlcjpwYXNz", 401, "Bearer", "ERR_BEARER_MISSING"],
      ["Bearer", 400, 'Bearer error="invalid_request"', "ERR_BEARER_MALFORMED"],
      ["Bearer  two spaces", 400, 'Bearer error="invalid_request"', "ERR_BEARER_MALFORMED"],
    ] as const) {
      const headers: Record<string, string> = authorization === undefined ? {} : { authorization };
      const response = await app.handlers.orders(request("/api/orders", { headers }));
      expect(response.status, String(authorization)).toBe(status);
      expect(response.headers.get("www-authenticate"), String(authorization)).toBe(wwwAuthenticate);
      expect(app.log.at(-1), String(authorization)).toBe(code);
    }
  });

  it("files the service's log under an ID it generates, never one the caller sends (finding F9)", async () => {
    const app = await makeApp();
    const chosen = "caller-chosen-id";
    const response = await app.handlers.orders(
      request("/api/orders", { headers: { "x-request-id": chosen, "x-service-log-id": chosen } }),
    );
    expect(response.status).toBe(401);
    const logId = response.headers.get("x-service-log-id") ?? "";
    expect(logId).toMatch(/^[0-9a-f-]{36}$/);
    expect(logId).not.toBe(chosen);
    const second = await app.handlers.orders(request("/api/orders"));
    expect(second.headers.get("x-service-log-id")).not.toBe(logId);
    const token = await app.issuer.sign({ sub: "alice", aud: SERVICE_AUDIENCE });
    expect(
      (await app.handlers.orders(request("/api/orders", { bearer: token }))).headers.get("x-service-log-id"),
    ).toBeNull();
  });

  it("shows the rejections on the page through the probe", async () => {
    const app = await makeApp();
    const { value } = await signIn(app);
    const req = request("/", { cookie: value });
    expect(await app.probe(req, "tampered")).toMatchObject({
      status: 401,
      wwwAuthenticate: 'Bearer error="invalid_token"',
      body: INVALID_TOKEN,
      serviceLog: "ERR_JWT_SIGNATURE_INVALID",
    });
    expect(await app.probe(req, "wrong-audience")).toMatchObject({
      status: 401,
      body: INVALID_TOKEN,
      serviceLog: "ERR_JWT_AUDIENCE_MISMATCH",
    });
    expect(await app.probe(req, "no-token")).toMatchObject({
      status: 401,
      wwwAuthenticate: "Bearer",
      serviceLog: "ERR_BEARER_MISSING",
    });
    expect(await app.probe(request("/"), "tampered")).toBeNull();
  });

  it("hands the browser a short token that no verifier of the real issuer accepts", async () => {
    const app = await makeApp();
    const { value } = await signIn(app);
    const { browserDemo } = await app.overview(request("/"));
    expect(browserDemo).toEqual({ issuer: `${ORIGIN}/browser-demo`, audience: BROWSER_AUDIENCE });
    const { token } = await (await app.handlers.demoToken(request("/api/me/demo-token", { cookie: value }))).json();
    const keys = await (await app.handlers.jwks()).json();
    const verified = await jwt.verify(token, keys, {
      algorithms: ["ML-DSA-65"],
      issuer: browserDemo.issuer,
      audience: browserDemo.audience,
      typ: "at+jwt",
    });
    expect((verified.claims.exp ?? 0) - (verified.claims.iat ?? 0)).toBe(60);
    expect(verified.claims).not.toHaveProperty("scope");
    // The orders service refuses it, and so would a careless verifier of the
    // real issuer that accepts any audience: the issuer does not match.
    const response = await app.handlers.orders(request("/api/orders", { bearer: token }));
    expect(response.status).toBe(401);
    expect(app.log.at(-1)).toBe("ERR_JWT_UNKNOWN_ISSUER");
    await expect(
      jwt.verify(token, keys, { algorithms: ["ML-DSA-65"], issuer: ORIGIN, anyAudience: true }),
    ).rejects.toMatchObject({ code: "ERR_JWT_UNKNOWN_ISSUER" });
    expect((await app.handlers.demoToken(request("/api/me/demo-token"))).status).toBe(401);
  });
});

describe("the orders service's JWK Set cache (latticegate/jwks)", () => {
  /** An app whose JWK Set fetch is slow (20 ms) and counted, as a real one over the network would be. */
  const slowApp = async (next?: () => Promise<Response>) => {
    let fetches = 0;
    const log: string[] = [];
    const app: App = await createApp(config("pq-web"), {
      jwksFetch: async () => {
        fetches += 1;
        await new Promise((resolve) => setTimeout(resolve, 20));
        return next === undefined || fetches === 1 ? app.handlers.jwks() : next();
      },
      onServiceRejection: (error) => {
        log.push(error.code);
      },
    });
    return Object.assign(app, { fetches: () => fetches, log });
  };
  const bearer = (token: string) => request("/api/orders", { bearer: token });
  const unknownKeyToken = async () =>
    jwt.sign({ iss: ORIGIN, sub: "a", aud: SERVICE_AUDIENCE }, await jwk.generate("ML-DSA-65"), { type: "at+jwt" });

  it("cold start: 20 concurrent requests share one fetch", async () => {
    const app = await slowApp();
    const token = await app.issuer.sign({ sub: "a", aud: SERVICE_AUDIENCE });
    const results = await Promise.all(Array.from({ length: 20 }, () => app.handlers.orders(bearer(token))));
    expect(results.map((r) => r.status)).toEqual(Array(20).fill(200));
    expect(app.fetches()).toBe(1);
  });

  it("unknown key IDs: 20 concurrent tokens share one refetch, then none for 30 seconds", async () => {
    const app = await slowApp();
    const valid = await app.issuer.sign({ sub: "a", aud: SERVICE_AUDIENCE });
    expect((await app.handlers.orders(bearer(valid))).status).toBe(200);
    const forged = await unknownKeyToken();
    await Promise.all(Array.from({ length: 20 }, () => app.handlers.orders(bearer(forged))));
    expect(app.fetches()).toBe(2); // one refetch for all 20: the issuer may have rotated its key
    await Promise.all(Array.from({ length: 20 }, () => app.handlers.orders(bearer(forged))));
    expect(app.fetches()).toBe(2); // the cool-down
    advanceClock(31_000);
    const results = await Promise.all(Array.from({ length: 20 }, () => app.handlers.orders(bearer(forged))));
    expect(app.fetches()).toBe(3);
    for (const response of results) expect(response.status).toBe(401);
    expect(new Set(app.log)).toEqual(new Set(["ERR_JWT_KEY_NOT_FOUND"]));
  });

  it("picks up a rotated issuer key with one refetch", async () => {
    const next = await jwk.generate("ML-DSA-65");
    const app = await slowApp(async () => Response.json(await jwk.keySet([await jwk.toPublic(next)])));
    expect((await app.handlers.orders(bearer(await app.issuer.sign({ sub: "a", aud: SERVICE_AUDIENCE })))).status).toBe(
      200,
    );
    const rotated = await jwt.sign({ iss: ORIGIN, sub: "a", aud: SERVICE_AUDIENCE }, next, { type: "at+jwt" });
    const response = await app.handlers.orders(bearer(rotated));
    expect(response.status).toBe(200);
    expect((await response.json()).verifiedWith.keyId).toBe(next.kid);
    expect(app.fetches()).toBe(2);
  });

  it("refreshes within the five minutes, never later", async () => {
    const app = await slowApp();
    const token = await app.issuer.sign({ sub: "a", aud: SERVICE_AUDIENCE });
    await app.handlers.orders(bearer(token));
    advanceClock(4 * 60_000 - 1_000);
    await app.handlers.orders(bearer(token));
    expect(app.fetches()).toBe(1);
    vi.restoreAllMocks();
    advanceClock(5 * 60_000 + 1_000);
    expect((await app.handlers.orders(bearer(token))).status).toBe(200);
    expect(app.fetches()).toBe(2);
  });

  it("rate-limits failed fetches too, and does not show the caller why they failed", async () => {
    let fetches = 0;
    const log: LatticegateError[] = [];
    const app = await createApp(config("pq-web"), {
      jwksFetch: async () => {
        fetches += 1;
        throw new Error("GET http://10.0.0.7:8443/internal/jwks answered 500");
      },
      onServiceRejection: (error) => {
        log.push(error);
      },
    });
    const token = await app.issuer.sign({ sub: "a", aud: SERVICE_AUDIENCE });
    const results = await Promise.all(Array.from({ length: 10 }, () => app.handlers.orders(bearer(token))));
    for (let i = 0; i < 5; i++) results.push(await app.handlers.orders(bearer(token)));
    expect(fetches).toBe(1);
    for (const response of results) {
      expect(response.status).toBe(503);
      expect(response.headers.get("retry-after")).toBe("30");
      const body = await response.text();
      expect(body).toContain("temporarily_unavailable");
      expect(body).not.toContain("10.0.0.7");
    }
    // The details went to the service's log.
    expect(log).toHaveLength(15);
    expect(log[0]?.code).toBe("ERR_JWKS_UNAVAILABLE");
    expect(log[0]?.message).toContain("10.0.0.7");
    advanceClock(31_000);
    await app.handlers.orders(bearer(token));
    expect(fetches).toBe(2);
  });

  it("gives up on a JWK Set fetch that hangs, and aborts it", async () => {
    let signal: AbortSignal | undefined;
    const service = createOrdersService({
      issuer: ORIGIN,
      audience: SERVICE_AUDIENCE,
      profile: "pq-web",
      jwksUrl: `${ORIGIN}/.well-known/jwks.json`,
      timeout: 0.05,
      fetch: (_url, init) => {
        signal = init.signal ?? undefined;
        return new Promise<never>(() => undefined);
      },
      onRejection: () => undefined,
    });
    const started = Date.now();
    const response = await service.handle(
      new Request(`${ORIGIN}/api/orders`, { headers: { authorization: "Bearer a.b.c" } }),
    );
    expect(response.status).toBe(503);
    expect(Date.now() - started).toBeLessThan(2_000);
    expect(signal?.aborted).toBe(true);
  });
});

describe("profile switch (step 4)", () => {
  it("pq-web: ML-DSA-65, nothing classical, no dated changes", async () => {
    const app = await makeApp("pq-web");
    expect(app.issuer.algorithm).toBe("ML-DSA-65");
    expect(app.profile.verifierAccepts).toEqual(["ML-DSA-44", "ML-DSA-65"]);
    expect(app.profile.dates).toHaveLength(1);
    const es256 = app.profile.rows.find((r) => r.algorithm === "ES256");
    expect(es256).toMatchObject({
      quantum: "vulnerable",
      sign: [{ decision: "denied" }],
      verify: [{ decision: "denied" }],
    });
    expect(app.profile.rows.find((r) => r.algorithm === "ML-DSA-87")?.verify[0]?.decision).toBe("denied");
  });

  it("compat: classical tokens tolerated today, deprecated after 2030, rejected after 2035, reported as quantum-vulnerable", async () => {
    const app = await makeApp("compat", undefined);
    const view = (await app.overview(request("/"))).profile;
    expect(app.issuer.algorithm).toBe("ML-DSA-65");
    expect(view.dates.slice(1)).toEqual(["2031-01-01", "2036-01-01"]);
    const es256 = view.rows.find((r) => r.algorithm === "ES256");
    expect(es256?.quantum).toBe("vulnerable");
    expect(es256?.verify.map((c) => c.decision)).toEqual(["allowed", "deprecated", "denied"]);
    expect(es256?.verify[1]?.until).toBe("2035-12-31");
    expect(view.policyAcceptsToday).toContain("ES256");
    // ...but this example's verifier is post-quantum only:
    expect(view.verifierAccepts).toEqual(["ML-DSA-44", "ML-DSA-65"]);
    expect(view.cookieRule).toBe("signed token allowed");
  });

  it("cnsa2-strict: the issuer signs with ML-DSA-87 and the service accepts nothing else", async () => {
    const app = await makeApp("cnsa2-strict");
    expect(app.issuer.algorithm).toBe("ML-DSA-87");
    expect(app.profile.verifierAccepts).toEqual(["ML-DSA-87"]);
    const { value, body } = await signIn(app);
    expect(body.token.header.alg).toBe("ML-DSA-87");
    expect(body.token.bytes).toBeGreaterThan(6000);
    expect((await app.handlers.meOrders(request("/api/me/orders", { cookie: value }))).status).toBe(200);

    const mldsa65 = await jwt.sign({ iss: ORIGIN, sub: "a", aud: SERVICE_AUDIENCE }, await jwk.generate("ML-DSA-65"), {
      type: "at+jwt",
    });
    const response = await app.handlers.orders(request("/api/orders", { bearer: mldsa65 }));
    expect(response.status).toBe(401);
    expect(app.log.at(-1)).toBe("ERR_JWT_ALGORITHM_NOT_ALLOWED");
  });

  it("cnsa2-strict refuses to start with an ML-DSA-65 issuer key and says what to do", async () => {
    const key = JSON.stringify(await jwk.generate("ML-DSA-65"));
    await expect(makeApp("cnsa2-strict", key)).rejects.toThrow(
      /does not allow ML-DSA-65 for signing.*Make an ML-DSA-87 key/s,
    );
    await expect(makeApp("cnsa2-strict", JSON.stringify(await jwk.generate("ML-DSA-87")))).resolves.toBeDefined();
  });

  it("reads the profile and secrets from the environment, with safe defaults and clear errors", () => {
    expect(configFromEnv({}).profile).toBe("pq-web");
    expect(configFromEnv({}).origin).toBe("http://localhost:3030");
    expect(configFromEnv({ LATTICEGATE_PROFILE: "cnsa2-strict", PORT: "4000" })).toMatchObject({
      profile: "cnsa2-strict",
      issuer: "http://localhost:4000",
      jwksUrl: "http://localhost:4000/.well-known/jwks.json",
    });
    expect(() => configFromEnv({ LATTICEGATE_PROFILE: "pqweb" })).toThrow(/compat, pq-web, cnsa2-strict/);
    expect(() => configFromEnv({ SESSION_SECRET: "c2hvcnQ" })).toThrow(/at least 32 random bytes/);
    const secret = randomBytes(32).toString("base64url");
    expect(configFromEnv({ SESSION_SECRET: secret }).sessionSecretFromEnv).toBe(true);
  });
});

describe("robustness: untrusted input never crashes a handler", () => {
  // Seeded, so a failure can be replayed: FUZZ_SEED=<seed from the message> pnpm test.
  const seed = Number(process.env.FUZZ_SEED ?? Math.floor(Math.random() * 2 ** 31));
  const prng = (start: number) => {
    let state = start | 0;
    return () => {
      state = (state + 0x6d2b79f5) | 0; // mulberry32
      let t = Math.imul(state ^ (state >>> 15), 1 | state);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  };
  const rand = prng(seed);
  const int = (n: number) => Math.floor(rand() * n);
  const VISIBLE_ASCII = Array.from({ length: 95 }, (_, i) => String.fromCharCode(0x20 + i)).join("");
  const TOKEN_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~+/=";
  const B64URL = TOKEN_CHARS.slice(0, 64);
  const from = (alphabet: string, n: number) =>
    Array.from({ length: n }, () => alphabet[int(alphabet.length)]).join("");
  const mutate = (s: string, alphabet: string) => {
    const i = int(s.length);
    return s.slice(0, i) + from(alphabet, 1 + int(3)) + s.slice(i + 1 + int(3));
  };
  const b64 = (v: unknown) => Buffer.from(typeof v === "string" ? v : JSON.stringify(v)).toString("base64url");
  const randomBytesB64 = (n: number) => Buffer.from(Array.from({ length: n }, () => int(256))).toString("base64url");
  const why = (input: string) => `seed ${seed}, input ${JSON.stringify(input.slice(0, 120))}`;

  // Every input below is a legal header value, so `new Request` accepts it
  // and every one reaches the handler: none is skipped.

  it("session cookies: 900 random, mutated and well-formed-but-forged values all get 401", async () => {
    const app = await makeApp();
    const { value } = await signIn(app);
    const inputs = [
      ...Array.from({ length: 300 }, () => from(VISIBLE_ASCII, int(120)).trim()),
      ...Array.from({ length: 300 }, () => mutate(value, VISIBLE_ASCII).trim()),
      // Right shape, so they reach the HMAC comparison.
      ...Array.from({ length: 300 }, () => `v1.${from(B64URL, 43)}.${from(B64URL, 43)}`),
    ];
    for (const cookie of inputs) {
      const response = await app.handlers.me(
        new Request(`${ORIGIN}/api/me`, { headers: { cookie: `${SESSION_COOKIE}=${cookie}` } }),
      );
      expect(response.status, why(cookie)).toBe(cookie === value ? 200 : 401);
    }
  });

  it("bearer tokens: 2,271 random, mutated and hostile ones are refused (400 for a malformed header, else 401), at least 1,671 of them by jwt.verify", async () => {
    const app = await makeApp();
    const token = await app.issuer.sign({ sub: "alice", aud: SERVICE_AUDIENCE });
    const kid = app.issuer.publicJwk.kid;
    const now = Math.floor(Date.now() / 1000);

    // Structurally valid JWS with hostile headers and claims (types, crit, b64, duplicates, huge numbers).
    const headers: unknown[] = [
      { alg: "ML-DSA-65", kid, typ: "at+jwt" },
      { alg: "ML-DSA-65", kid: 5, typ: "at+jwt" },
      { alg: "ML-DSA-65", kid: null, typ: "at+jwt" },
      { alg: ["ML-DSA-65"], typ: "at+jwt" },
      { alg: "ML-DSA-65", typ: "at+jwt", crit: ["exp"] },
      { alg: "ML-DSA-65", typ: "at+jwt", crit: [] },
      { alg: "ML-DSA-65", typ: "at+jwt", b64: false, crit: ["b64"] },
      { alg: "ML-DSA-65", typ: 7 },
      { alg: "ML-DSA-65", kid, typ: "at+jwt", jwk: app.issuer.publicJwk },
      { alg: "ML-DSA-65", kid, typ: "AT+JWT" },
      { alg: "ML-DSA-65", kid, typ: "application/at+jwt" },
      "not json",
      "[]",
      "null",
      '{"alg":"ML-DSA-65","alg":"none"}',
      "\ufeff{}",
    ];
    const payloads: unknown[] = [
      { iss: ORIGIN, aud: SERVICE_AUDIENCE, exp: now + 100, sub: "x" },
      { iss: ORIGIN, aud: [SERVICE_AUDIENCE, 5], exp: now + 100 },
      { iss: ORIGIN, aud: SERVICE_AUDIENCE, exp: "soon" },
      `{"iss":"${ORIGIN}","aud":"${SERVICE_AUDIENCE}","exp":1e400}`,
      { iss: ORIGIN, aud: SERVICE_AUDIENCE, exp: -1 },
      { iss: [ORIGIN], aud: SERVICE_AUDIENCE, exp: now + 100 },
      "[]",
      "x".repeat(50),
    ];
    const signatures = ["", "A", "A".repeat(4412), "A".repeat(4411), "AA==", "A".repeat(6170)];
    const NO_PAD = TOKEN_CHARS.replace("=", "");

    // [inputs, must every one reach jwt.verify?] The first five groups pass the
    // Bearer syntax check by construction, so jwt.verify must answer each of them.
    const groups: [string, string[], boolean][] = [
      [
        "hostile JSON in a well-formed JWS",
        headers.flatMap((h) => payloads.flatMap((p) => signatures.map((sig) => `${b64(h)}.${b64(p)}.${sig}`))),
        true,
      ],
      [
        "longer than jwt.verify's 16,384-byte limit",
        [16_000, 16_385, 40_000].map(
          (n) => `${b64({ alg: "ML-DSA-65", kid, typ: "at+jwt" })}.${b64({})}.${"A".repeat(n)}`,
        ),
        true,
      ],
      [
        "the valid token with 1 to 3 characters replaced",
        Array.from({ length: 300 }, () => mutate(token, `${B64URL}.`)),
        true,
      ],
      [
        "three random base64url parts",
        Array.from(
          { length: 300 },
          () => `${randomBytesB64(int(80))}.${randomBytesB64(int(200))}.${randomBytesB64(int(4000))}`,
        ),
        true,
      ],
      ["random token characters", Array.from({ length: 300 }, () => from(NO_PAD, 1 + int(6000))), true],
      // Mostly stopped by the Bearer syntax check, before jwt.verify.
      ["random printable ASCII", Array.from({ length: 600 }, () => from(VISIBLE_ASCII, int(200)).trim()), false],
    ];
    expect(groups.reduce((n, [, inputs]) => n + inputs.length, 0)).toBe(2271);
    let reachedVerify = 0;
    for (const [name, inputs, mustReachVerify] of groups) {
      for (const bearer of inputs) {
        const logged = app.log.length;
        const response = await app.handlers.orders(
          new Request(`${ORIGIN}/api/orders`, { headers: { authorization: `Bearer ${bearer}` } }),
        );
        if (bearer === token) {
          expect(response.status, why(bearer)).toBe(200);
          continue;
        }
        expect(app.log.length, why(bearer)).toBe(logged + 1);
        // ERR_JWT_*: jwt.verify answered (401); ERR_BEARER_*: the Bearer syntax check did, before it (400).
        const answeredByVerify = (app.log.at(-1) ?? "").startsWith("ERR_JWT_");
        expect(response.status, why(bearer)).toBe(answeredByVerify ? 401 : 400);
        if (mustReachVerify) expect(answeredByVerify, `${name}: ${why(bearer)}`).toBe(true);
        if (answeredByVerify) reachedVerify += 1;
      }
    }
    expect(reachedVerify, `seed ${seed}`).toBeGreaterThanOrEqual(1_671);
    // The initial fetch, plus at most one refetch for a mutated header naming an unknown key ID.
    expect(app.jwksFetches()).toBeLessThanOrEqual(2);
  });
});
