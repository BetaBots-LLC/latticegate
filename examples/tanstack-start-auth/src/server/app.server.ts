// The whole server side of the example, wired together. Every HTTP route in
// src/routes is a one-line call into `handlers` below (the orders route runs
// the service's middleware and handler), so the integration tests exercise
// exactly the code the server runs.

import { info, jwk, LatticegateError, policy, type TokenBudget } from "latticegate";
import { createAuthFetch } from "latticegate/client";
import type { RemoteJwkSetOptions } from "latticegate/jwks";
import { createMemorySessionStore, createSessionManager, type Session } from "latticegate/session";
import { BROWSER_AUDIENCE, SERVICE_AUDIENCE } from "~/audiences";
import { type Config, configFromEnv } from "./config.server";
import { createIssuer, type Issuer } from "./issuer.server";
import { describeProfile, type ProfileView } from "./policy.server";
import { createOrdersService, LOG_ID_HEADER } from "./service.server";

/** The demo user. There are no real credentials in this example. */
const DEMO_SUBJECT = "demo-user";
const TOKEN_LIFETIME_SECONDS = 300;
const SESSION_SECONDS = 15 * 60;

/** A JSON value: what can cross a server function boundary unchanged. */
export type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

/** What the server keeps per session. The post-quantum token never leaves the server. */
export interface SessionData {
  readonly subject: string;
  readonly token: string;
  /** Milliseconds since 1970. */
  readonly tokenExpiresAt: number;
}

/** What the page shows about the signed-in session (step 2). */
export interface SessionView {
  readonly subject: string;
  readonly expiresAt: string;
  readonly cookie: { readonly name: string; readonly valueBytes: number; readonly attributes: string };
  readonly token: {
    readonly bytes: number;
    readonly preview: string;
    readonly header: { [key: string]: JsonValue };
    readonly claims: { [key: string]: JsonValue };
  };
  readonly budget: Pick<TokenBudget, "fits" | "worst" | "findings">;
}

/** What a call to the orders service looked like (step 3). */
export interface ServiceCall {
  readonly sentToken: { readonly bytes: number; readonly preview: string } | null;
  readonly status: number;
  readonly wwwAuthenticate: string | null;
  readonly body: JsonValue;
  /**
   * What the service wrote to its log about this request (the code its
   * `onError` received), matched by request ID. The response itself never
   * says why a token was refused.
   */
  readonly serviceLog: string | null;
}

export type ProbeVariant = "tampered" | "wrong-audience" | "no-token";

export interface AppHooks {
  /** How the orders service fetches the JWK Set. Default: `fetch` of `config.jwksUrl`. */
  readonly jwksFetch?: RemoteJwkSetOptions["fetch"];
  /** Seconds one JWK Set fetch may take. Default 5. */
  readonly jwksTimeout?: number;
  /**
   * How the backend-for-frontend reaches the orders service: the `fetch` under its
   * `createAuthFetch` client, given each request with the token attached. Default: `fetch`.
   */
  readonly callService?: (request: Request) => Promise<Response>;
  /** The orders service's log of refused requests. Default: `console.warn`. */
  readonly onServiceRejection?: (error: LatticegateError) => void;
}

export async function createApp(config: Config, hooks: AppHooks = {}) {
  const issuer: Issuer = await createIssuer({
    profile: config.profile,
    issuer: config.issuer,
    privateJwk: config.issuerPrivateJwk,
  });
  const profile: ProfileView = await describeProfile(config.profile);
  const sessions = createSessionManager<SessionData>({
    secret: config.sessionSecret,
    // TEACHING EXAMPLE: sessions in this process's memory, at most 10,000
    // (the oldest ends first). Use Redis or a database in production.
    store: createMemorySessionStore({ maxSessions: 10_000 }),
    maxAge: SESSION_SECONDS,
  });

  // The service's log. DEMO ONLY: the last 100 codes, filed under the log ID
  // the service generated for each refused request, so that the probe can
  // show why the service refused its call. A real service only logs.
  const logged = new Map<string, string>();
  const log =
    hooks.onServiceRejection ??
    ((error) => console.warn(`orders service refused a request: ${error.code}: ${error.message}`));
  const onRejection = (error: LatticegateError, logId: string | undefined) => {
    log(error);
    if (logId === undefined) return;
    logged.set(logId, error.code);
    for (const key of logged.keys()) {
      if (logged.size <= 100) break;
      logged.delete(key);
    }
  };
  const service = createOrdersService({
    issuer: config.issuer,
    audience: SERVICE_AUDIENCE,
    profile: config.profile,
    jwksUrl: config.jwksUrl,
    ...(hooks.jwksFetch === undefined ? {} : { fetch: hooks.jwksFetch }),
    ...(hooks.jwksTimeout === undefined ? {} : { timeout: hooks.jwksTimeout }),
    onRejection,
  });
  const callService = hooks.callService ?? ((request: Request) => fetch(request));
  // The only origin the backend-for-frontend's client sends a token to.
  const serviceOrigin = new URL(config.serviceUrl).origin;

  const signAccessToken = (subject: string, audience: string, expiresIn = TOKEN_LIFETIME_SECONDS) =>
    issuer.sign({ sub: subject, aud: audience, scope: "orders:read" }, { expiresIn });

  const browserDemo = { issuer: issuer.browserDemo.issuer, audience: BROWSER_AUDIENCE } as const;

  /** The session's token, re-issued when it has less than 30 seconds left. The session outlives it. */
  const currentToken = async (session: Session<SessionData>): Promise<string> => {
    if (session.data.tokenExpiresAt - Date.now() >= 30_000) return session.data.token;
    const token = await signAccessToken(session.data.subject, SERVICE_AUDIENCE);
    await sessions.update(session, {
      ...session.data,
      token,
      tokenExpiresAt: Date.now() + TOKEN_LIFETIME_SECONDS * 1000,
    });
    return token;
  };

  const describeSession = async (session: Session<SessionData>, cookieValue: string): Promise<SessionView> => {
    const [header, claims] = decodeForDisplay(session.data.token);
    const budget = await policy.tokenBudget(config.profile, {
      claims,
      transport: "cookie",
      cookieName: sessions.cookieName,
      typ: "at+jwt",
    });
    return {
      subject: session.data.subject,
      expiresAt: new Date(session.expiresAt * 1000).toISOString(),
      cookie: { name: sessions.cookieName, valueBytes: cookieValue.length, attributes: sessions.cookieAttributes },
      token: { bytes: session.data.token.length, preview: preview(session.data.token), header, claims },
      budget: { fits: budget.fits, worst: budget.worst, findings: budget.findings },
    };
  };

  /** A new token for the session, after the service refused the one it holds; null if the session has ended. */
  const renewToken = async (session: Session<SessionData>): Promise<string | null> => {
    const token = await signAccessToken(session.data.subject, SERVICE_AUDIENCE);
    try {
      await sessions.update(session, {
        ...session.data,
        token,
        tokenExpiresAt: Date.now() + TOKEN_LIFETIME_SECONDS * 1000,
      });
    } catch (error) {
      if (error instanceof LatticegateError && error.code === "ERR_SESSION_GONE") return null;
      throw error;
    }
    return token;
  };

  /**
   * The backend-for-frontend's client for the orders service (`latticegate/client`): the
   * session's token, attached to requests for the service's origin and to no other origin,
   * redirects included; when the service refuses it as invalid (401 `invalid_token`), one new
   * token for the session and the call sent again, once. `sent` records the token it sent last,
   * for the page.
   */
  const serviceClient = (session: Session<SessionData>, sent: { token: string | null }) =>
    createAuthFetch({
      origins: [serviceOrigin],
      getToken: async () => {
        sent.token = await currentToken(session);
        return sent.token;
      },
      refresh: async () => {
        const token = await renewToken(session);
        if (token !== null) sent.token = token;
        return token;
      },
      fetch: callService,
    });

  /** What the page shows of a call to the orders service. */
  const describeCall = async (response: Response, token: string | null): Promise<ServiceCall> => {
    const body = ((await response.json().catch(() => null)) as JsonValue) ?? null;
    // DEMO ONLY: the service files its log line under an ID it generated and returned.
    const logId = response.headers.get(LOG_ID_HEADER);
    const serviceLog = logId === null ? null : (logged.get(logId) ?? null);
    if (logId !== null) logged.delete(logId);
    return {
      sentToken: token === null ? null : { bytes: token.length, preview: preview(token) },
      status: response.status,
      wwwAuthenticate: response.headers.get("www-authenticate"),
      body,
      serviceLog,
    };
  };

  /**
   * Step 3's probes: a token chosen to be refused, sent as it is. Plain `fetch`, on purpose:
   * the client sets the Authorization header itself and refuses a request that already has one.
   */
  const sendToService = async (token: string | null): Promise<ServiceCall> => {
    const headers: Record<string, string> = {};
    if (token !== null) headers.authorization = `Bearer ${token}`;
    return describeCall(await callService(new Request(config.serviceUrl, { headers })), token);
  };

  /** Login CSRF guard: a browser always sends `Origin` on POST; it must be ours. */
  const crossOrigin = (request: Request): Response | null => {
    const origin = request.headers.get("origin");
    if (origin === null || origin === config.origin) return null;
    return problem(
      403,
      "cross_origin",
      `Requests from ${origin} are refused. Open ${config.origin}, or set PUBLIC_ORIGIN to the address you use.`,
    );
  };

  const notSignedIn = () =>
    problem(401, "not_signed_in", "No valid session cookie. Sign in first: POST /auth/sign-in.", {
      "WWW-Authenticate": `Cookie realm="session"`,
    });

  const handlers = {
    /** GET /.well-known/jwks.json: the issuer's public keys, cacheable for five minutes. */
    jwks: () => issuer.tokens.jwksResponse(),

    /** POST /auth/sign-in: demo login. Issues the token, keeps it server-side, sets the session cookie. */
    async signIn(request: Request) {
      const refused = crossOrigin(request);
      if (refused) return refused;
      await sessions.destroy(request); // a new session ID on every login (no session fixation)
      const token = await signAccessToken(DEMO_SUBJECT, SERVICE_AUDIENCE);
      const { session, setCookie } = await sessions.create({
        subject: DEMO_SUBJECT,
        token,
        tokenExpiresAt: Date.now() + TOKEN_LIFETIME_SECONDS * 1000,
      });
      return Response.json(await describeSession(session, cookieValueOf(setCookie)), {
        headers: { "Set-Cookie": setCookie, "Cache-Control": "no-store" },
      });
    },

    /** POST /auth/sign-out */
    async signOut(request: Request) {
      const refused = crossOrigin(request);
      if (refused) return refused;
      return Response.json({ signedOut: true }, { headers: { "Set-Cookie": await sessions.destroy(request) } });
    },

    /** GET /api/me: authenticated by the session cookie alone. No token crosses the network. */
    async me(request: Request) {
      const session = await sessions.read(request);
      if (session === null) return notSignedIn();
      return Response.json(
        {
          subject: session.data.subject,
          authenticatedBy: "session cookie (HMAC-SHA-256 protected reference)",
          sessionExpiresAt: new Date(session.expiresAt * 1000).toISOString(),
          tokenHeldByServer: { bytes: session.data.token.length, algorithm: issuer.algorithm },
        },
        { headers: { "Cache-Control": "no-store" } },
      );
    },

    /** GET /api/me/orders: the backend-for-frontend calls the orders service with the session's token. */
    async meOrders(request: Request) {
      const session = await sessions.read(request);
      if (session === null) return notSignedIn();
      const sent: { token: string | null } = { token: null };
      let call: ServiceCall;
      try {
        call = await describeCall(await serviceClient(session, sent)(config.serviceUrl), sent.token);
      } catch (error) {
        // latticegate/client refused to go on (a redirect elsewhere, a refresh that failed): the token stayed here.
        if (!(error instanceof LatticegateError) || error.kind !== "client") throw error;
        return problem(502, "service_call_refused", `The call to the orders service was stopped: ${error.code}.`, {
          "Cache-Control": "no-store",
        });
      }
      return Response.json(
        { via: "backend-for-frontend", ...call },
        { status: call.status === 200 ? 200 : 502, headers: { "Cache-Control": "no-store" } },
      );
    },

    /** GET /api/me/demo-token: a 60-second token for step 5, from an issuer and for an audience no service accepts. */
    async demoToken(request: Request) {
      const session = await sessions.read(request);
      if (session === null) return notSignedIn();
      const token = await issuer.browserDemo.sign({ sub: session.data.subject });
      return Response.json(
        // Only the token: a verifier takes its issuer, audience and algorithms
        // from its own configuration, never from whoever hands it the token.
        { token, expiresIn: 60 },
        { headers: { "Cache-Control": "no-store" } },
      );
    },

    /** GET /api/orders: the orders service itself (bearer token, JWK Set), middleware then handler. */
    orders: (request: Request) => service.handle(request),
  };

  return {
    config,
    issuer,
    profile,
    sessions,
    service,
    handlers,

    /** Everything the page shows on load. */
    async overview(request: Request) {
      const session = await sessions.read(request);
      const cookieValue = cookieValueIn(request, sessions.cookieName);
      const about = await info();
      const jwks = await issuer.tokens.jwks();
      return {
        profile,
        issuer: {
          issuer: issuer.issuer,
          algorithm: issuer.algorithm,
          keyId: issuer.publicJwk.kid ?? null,
          keySource: issuer.keySource,
          publicKeyBytes: Buffer.from(issuer.publicJwk.pub, "base64url").length,
          jwksBytes: JSON.stringify(jwks).length,
          thumbprint: await jwk.thumbprint(issuer.publicJwk),
        },
        session: session === null || cookieValue === undefined ? null : await describeSession(session, cookieValue),
        browserDemo,
        sessionSecretFromEnv: config.sessionSecretFromEnv,
        library: { version: about.version, backend: about.backend, maturity: about.maturity, warnings: about.warnings },
      };
    },

    /** Step 3: send the orders service a token it must reject, and show its answer and its log entry. */
    async probe(request: Request, variant: ProbeVariant): Promise<ServiceCall | null> {
      const session = await sessions.read(request);
      if (session === null) return null;
      if (variant === "no-token") return sendToService(null);
      if (variant === "wrong-audience") {
        // Correctly signed by our issuer, but for another service.
        return sendToService(await signAccessToken(session.data.subject, "billing-api"));
      }
      // An attacker edits the payload of a stolen token to become "admin".
      const [header, payload, signature] = (await currentToken(session)).split(".");
      const claims = JSON.parse(Buffer.from(payload ?? "", "base64url").toString("utf8")) as Record<string, unknown>;
      const forged = Buffer.from(JSON.stringify({ ...claims, sub: "admin" })).toString("base64url");
      return sendToService(`${header}.${forged}.${signature}`);
    },
  };
}

export type App = Awaited<ReturnType<typeof createApp>>;
export type Overview = Awaited<ReturnType<App["overview"]>>;

let app: Promise<App> | undefined;

/** The process-wide app, configured from the environment on first use. */
export function getApp(): Promise<App> {
  app ??= createApp(configFromEnv());
  return app;
}

/** A JSON error response with a stable `code` and a message that says what to do. */
export function problem(status: number, code: string, message: string, headers: Record<string, string> = {}) {
  return Response.json({ error: { status, code, message } }, { status, headers });
}

function cookieValueOf(setCookie: string): string {
  return setCookie.slice(setCookie.indexOf("=") + 1, setCookie.indexOf(";"));
}

/** The value of cookie `name` in a request, for display only (sessions.read is what authenticates). */
function cookieValueIn(request: Request, name: string): string | undefined {
  for (const part of (request.headers.get("cookie") ?? "").split(";")) {
    const [key, ...value] = part.trim().split("=");
    if (key === name) return value.join("=");
  }
  return undefined;
}

function preview(token: string): string {
  return `${token.slice(0, 24)}…${token.slice(-12)}`;
}

/** The header and claims of one of our own tokens, for display only. Never a substitute for jwt.verify. */
function decodeForDisplay(token: string): [{ [key: string]: JsonValue }, { [key: string]: JsonValue }] {
  const [header = "", payload = ""] = token.split(".");
  const decode = (part: string) =>
    JSON.parse(Buffer.from(part, "base64url").toString("utf8")) as { [key: string]: JsonValue };
  return [decode(header), decode(payload)];
}
