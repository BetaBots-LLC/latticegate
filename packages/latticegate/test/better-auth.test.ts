// latticegate/better-auth against the real better-auth package, in-process,
// with its in-memory database adapter: signed-out requests get nothing, the
// token verifies with the post-quantum middleware, a session cookie alone can
// never obtain a token for another service, and a revoked session gets no
// token even while Better Auth's cookie cache still vouches for it.

import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it } from "vitest";
import { createAuthenticator } from "../dist/auth.js";
import { postQuantumTokens } from "../dist/better-auth.js";
import { jwk, jwt, LatticegateError } from "../dist/node.js";

const APP = "https://app.example.com";

async function setup(options: Partial<Parameters<typeof postQuantumTokens>[0]> = {}, cookieCache = false) {
  const key = await jwk.generate("ML-DSA-65");
  const auth = betterAuth({
    baseURL: APP,
    secret: "a-better-auth-secret-of-enough-length-for-tests-0123456789",
    database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
    emailAndPassword: { enabled: true },
    ...(cookieCache ? { session: { cookieCache: { enabled: true, maxAge: 300 } } } : {}),
    plugins: [postQuantumTokens({ issuer: APP, key, audience: "orders-api", ...options })],
    logger: { disabled: true },
  });
  return { auth, key };
}

type Auth = Awaited<ReturnType<typeof setup>>["auth"];

/** Signs a user up and returns the Cookie header of their session. */
async function signIn(auth: Auth, email = "ada@example.com"): Promise<string> {
  const response = await auth.api.signUpEmail({
    body: { email, password: "correct horse battery staple", name: "Ada" },
    asResponse: true,
  });
  expect(response.status).toBe(200);
  return response.headers
    .getSetCookie()
    .map((cookie) => cookie.split(";")[0])
    .join("; ");
}

/** The status of a rejected Better Auth API call (an APIError), or "resolved". */
async function statusOf(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
    return "resolved";
  } catch (error) {
    return (error as { statusCode?: number; status?: unknown }).statusCode ?? (error as { status?: unknown }).status;
  }
}

describe("latticegate/better-auth", () => {
  it("issues an ML-DSA access token for the signed-in user that requireAuth accepts", async () => {
    const { auth } = await setup();
    const cookie = await signIn(auth);
    const { token, expiresIn } = await auth.api.postQuantumToken({ headers: new Headers({ cookie }) });
    expect(expiresIn).toBe(300);
    const jwks = await auth.handler(new Request(`${APP}/api/auth/latticegate/jwks`));
    expect(jwks.status).toBe(200);
    expect(jwks.headers.get("cache-control")).toBe("public, max-age=300");
    const set = await jwks.json();
    const authenticator = createAuthenticator({ issuer: APP, audience: "orders-api", keys: set });
    const { claims, header } = await authenticator.authenticate({ authorization: `Bearer ${token}` });
    expect(header).toMatchObject({ alg: "ML-DSA-65", typ: "at+jwt" });
    expect(claims.aud).toBe("orders-api");
    expect(claims.iss).toBe(APP);
    expect((claims.exp as number) - (claims.iat as number)).toBe(300);
    // Nothing of the user record but its ID: no email, no name.
    expect(Object.keys(claims).sort()).toEqual(["aud", "exp", "iat", "iss", "jti", "sub"]);
    const session = await auth.api.getSession({ headers: new Headers({ cookie }) });
    expect(claims.sub).toBe(session?.user.id);
  });

  it("signed-out requests get nothing: no cookie, a forged cookie, and no HTTP route at all", async () => {
    const { auth } = await setup();
    expect(await statusOf(auth.api.postQuantumToken({ headers: new Headers() }))).toBe(401);
    const cookie = await signIn(auth);
    const forged = cookie.replace(/=([^.;]{4})/, "=AAAA");
    expect(await statusOf(auth.api.postQuantumToken({ headers: new Headers({ cookie: forged }) }))).toBe(401);
    for (const path of ["/post-quantum-token", "/latticegate/token", "/latticegate/post-quantum-token", "/token"]) {
      for (const method of ["GET", "POST"]) {
        const response = await auth.handler(
          new Request(`${APP}/api/auth${path}`, { method, headers: { cookie, origin: APP } }),
        );
        expect(response.status, `${method} ${path}`).toBe(404);
        expect(await response.text()).not.toMatch(/eyJ[\w-]+\.eyJ/);
      }
    }
  });

  it("the session cookie never yields a token for another audience", async () => {
    const { auth } = await setup();
    const cookie = await signIn(auth);
    const headers = new Headers({ cookie });
    const call = auth.api.postQuantumToken as unknown as (input: unknown) => Promise<{ token: string }>;
    for (const input of [
      { headers, query: { audience: "billing-api" } },
      { headers, query: { aud: "billing-api" } },
      { headers, body: { audience: "billing-api" } },
      { headers, query: { expiresIn: 86_400 } },
    ]) {
      expect(await statusOf(call(input)), JSON.stringify(Object.keys(input))).toBe(400);
    }
    const { token } = await call({ headers });
    const { claims } = await jwt.verify(
      token,
      await (await auth.handler(new Request(`${APP}/api/auth/latticegate/jwks`))).json(),
      {
        algorithms: ["ML-DSA-65"],
        issuer: APP,
        audience: "orders-api",
      },
    );
    expect(claims.aud).toBe("orders-api");
    await expect(
      jwt.verify(token, await (await auth.handler(new Request(`${APP}/api/auth/latticegate/jwks`))).json(), {
        algorithms: ["ML-DSA-65"],
        issuer: APP,
        audience: "billing-api",
      }),
    ).rejects.toMatchObject({ code: "ERR_JWT_AUDIENCE_MISMATCH" });
  });

  it("a revoked session gets no token, even while Better Auth's cookie cache still vouches for it", async () => {
    const { auth } = await setup({}, true);
    const cookie = await signIn(auth);
    const headers = new Headers({ cookie });
    await auth.api.postQuantumToken({ headers });
    const session = await auth.api.getSession({ headers });
    expect(session).not.toBeNull();
    // Revoke the session in the store; the signed cookie cache still names it.
    const ctx = await auth.$context;
    await ctx.internalAdapter.deleteSession(session?.session.token ?? "");
    expect(await auth.api.getSession({ headers })).not.toBeNull(); // the cookie cache, not the store
    expect(await statusOf(auth.api.postQuantumToken({ headers }))).toBe(401);
  });

  it("mapClaims adds claims from the user and the session, and cannot set the plugin's own", async () => {
    const { auth } = await setup({ mapClaims: ({ user }) => ({ email: String(user.email) }) });
    const cookie = await signIn(auth);
    const { token } = await auth.api.postQuantumToken({ headers: new Headers({ cookie }) });
    const payload = JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString()) as Record<
      string,
      unknown
    >;
    expect(payload.email).toBe("ada@example.com");
    for (const owned of ["iss", "sub", "aud", "exp", "iat", "nbf", "jti", "act", "may_act", "cnf"]) {
      const { auth: other } = await setup({ mapClaims: () => ({ [owned]: "x" }) });
      const otherCookie = await signIn(other);
      const error = await other.api.postQuantumToken({ headers: new Headers({ cookie: otherCookie }) }).then(
        () => undefined,
        (e: unknown) => e,
      );
      expect(error, owned).toBeInstanceOf(LatticegateError);
      expect((error as LatticegateError).code).toBe("ERR_CONFIGURATION");
    }
  });

  it("checks its options at once, and a key that does not work stops Better Auth at start-up", async () => {
    const key = await jwk.generate();
    const throws = (options: unknown, message: RegExp) =>
      expect(() => postQuantumTokens(options as never)).toThrowError(message);
    throws({ issuer: APP, key, audience: "a", audiences: ["a"] }, /did you mean audience/);
    throws({ issuer: APP, audience: "a" }, /key is missing/);
    throws({ issuer: APP, key }, /audience is required/);
    throws({ issuer: APP, key, audience: "a", expiresIn: 86_401 }, /between 1 and 86400/);
    throws({ issuer: APP, key, audience: "a", definePayload: () => ({}) }, /did you mean mapClaims/);
    throws({ issuer: APP, key, audience: "a", mapClaims: "x" }, /mapClaims must be a function/);
    const { auth } = await setup({ key: JSON.stringify(await jwk.toPublic(key)) });
    await expect(auth.$context).rejects.toMatchObject({ code: "ERR_CONFIGURATION" });
  });
});

describe("latticegate/better-auth after review (findings F2, F5, F8, F11c)", () => {
  /** The Cookie header of a response's Set-Cookie fields, cleared cookies left out. */
  const cookieOf = (response: Response) => {
    const cookies = new Map<string, string>();
    for (const line of response.headers.getSetCookie()) {
      const pair = line.split(";")[0] ?? "";
      const equals = pair.indexOf("=");
      if (pair.slice(equals + 1) !== "") cookies.set(pair.slice(0, equals), pair);
    }
    return [...cookies.values()].join("; ");
  };

  async function withAdmin(options: Partial<Parameters<typeof postQuantumTokens>[0]> = {}) {
    const { admin } = await import("better-auth/plugins");
    const auth = betterAuth({
      baseURL: APP,
      secret: "a-better-auth-secret-of-enough-length-for-tests-0123456789",
      database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
      emailAndPassword: { enabled: true },
      plugins: [
        admin(),
        postQuantumTokens({ issuer: APP, key: await jwk.generate("ML-DSA-65"), audience: "orders-api", ...options }),
      ],
      logger: { disabled: true },
    });
    const ctx = await auth.$context;
    const signUp = (email: string) =>
      auth.api.signUpEmail({
        body: { email, password: "correct horse battery staple", name: email },
        asResponse: true,
      });
    const adminUp = await signUp("root@example.com");
    const victimUp = await signUp("ada@example.com");
    const adminId = ((await adminUp.clone().json()) as { user: { id: string } }).user.id;
    const victimId = ((await victimUp.clone().json()) as { user: { id: string } }).user.id;
    await ctx.internalAdapter.updateUser(adminId, { role: "admin" });
    const impersonated = await auth.api.impersonateUser({
      body: { userId: victimId },
      headers: new Headers({ cookie: cookieOf(adminUp) }),
      asResponse: true,
    });
    expect(impersonated.status).toBe(200);
    return { auth, adminId, victimId, cookie: cookieOf(impersonated) };
  }

  it("an administrator impersonating a user gets a token with the user's sub and act.sub the administrator", async () => {
    const { auth, adminId, victimId, cookie } = await withAdmin();
    const { token } = await auth.api.postQuantumToken({ headers: new Headers({ cookie }) });
    const claims = JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString()) as Record<
      string,
      unknown
    >;
    expect(claims.sub).toBe(victimId);
    expect(claims.act).toEqual({ sub: adminId });
  });

  it('actors: "refuse" issues nothing for an impersonated session', async () => {
    const { auth, cookie } = await withAdmin({ actors: "refuse" });
    expect(await statusOf(auth.api.postQuantumToken({ headers: new Headers({ cookie }) }))).toBe(403);
  });

  it("mapClaims never sees the session's token (the cookie's secret), and cannot put it in a token", async () => {
    let seen: Record<string, unknown> | undefined;
    const { auth } = await setup({
      mapClaims: ({ session }) => {
        seen = session as Record<string, unknown>;
        return { leaked: String((session as { token?: unknown }).token) };
      },
    });
    const cookie = await signIn(auth);
    const { token } = await auth.api.postQuantumToken({ headers: new Headers({ cookie }) });
    expect(seen).toBeDefined();
    expect(Object.keys(seen ?? {})).not.toContain("token");
    const stored = await auth.api.getSession({ headers: new Headers({ cookie }) });
    const secret = String(stored?.session.token);
    expect(secret.length).toBeGreaterThan(10);
    expect(token).not.toContain(Buffer.from(secret).toString("base64url").slice(0, 12));
    expect(JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString()).leaked).toBe("undefined");
  });

  it("mapClaims results are checked after serialisation and capped at 4096 bytes", async () => {
    for (const mapClaims of [() => ({ toJSON: () => ({ aud: "billing-api" }) }), () => ({ big: "x".repeat(4097) })]) {
      const { auth } = await setup({ mapClaims: mapClaims as never });
      const cookie = await signIn(auth);
      const error = await auth.api.postQuantumToken({ headers: new Headers({ cookie }) }).then(
        () => undefined,
        (e: unknown) => e,
      );
      expect((error as LatticegateError).code).toBe("ERR_CONFIGURATION");
    }
    const { auth } = await setup({ mapClaims: () => ({ small: "x".repeat(4000) }) });
    await auth.api.postQuantumToken({ headers: new Headers({ cookie: await signIn(auth) }) });
  });

  it("the token endpoint has no HTTP route: it is defined server-only, without a path", () => {
    const plugin = postQuantumTokens({ issuer: APP, key: "{}", audience: "a" });
    const endpoint = plugin.endpoints.postQuantumToken as unknown as {
      path?: string;
      options: { metadata?: { SERVER_ONLY?: boolean } };
    };
    expect(endpoint.path).toBeUndefined();
    expect(endpoint.options.metadata?.SERVER_ONLY).toBe(true);
    const jwks = plugin.endpoints.latticegateJwks as unknown as { path?: string };
    expect(jwks.path).toBe("/latticegate/jwks");
  });

  it("stateless Better Auth (no database, no secondaryStorage) does not start", async () => {
    const key = await jwk.generate("ML-DSA-65");
    const auth = betterAuth({
      baseURL: APP,
      secret: "a-better-auth-secret-of-enough-length-for-tests-0123456789",
      plugins: [postQuantumTokens({ issuer: APP, key, audience: "orders-api" })],
      logger: { disabled: true },
    });
    await expect(auth.$context).rejects.toMatchObject({ code: "ERR_CONFIGURATION" });
  });
});
