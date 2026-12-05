// The whole server side of the example, wired together. Every HTTP route in
// src/routes is a one-line call into `handlers` below, so the integration
// tests exercise exactly the code the server runs.

import { info, type JwkSet, jwk, policy, type TokenBudget } from "latticegate";
import { BROWSER_AUDIENCE, SERVICE_AUDIENCE } from "~/audiences";
import { type Config, configFromEnv } from "./config.server";
import { createIssuer, type Issuer } from "./issuer.server";
import { describeProfile, type ProfileView } from "./policy.server";
import { createOrdersService, problem } from "./service.server";
import {
  clearedSessionCookie,
  createSessionStore,
  readSessionCookie,
  SESSION_COOKIE,
  SESSION_COOKIE_ATTRIBUTES,
  type Session,
  sessionCookie,
} from "./session.server";

/** The demo user. There are no real credentials in this example. */
const DEMO_SUBJECT = "demo-user";
const TOKEN_LIFETIME_SECONDS = 300;

/** A JSON value: what can cross a server function boundary unchanged. */
export type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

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
}

export type ProbeVariant = "tampered" | "wrong-audience" | "no-token";

export interface AppHooks {
  /** How the orders service fetches the JWK Set. Default: `fetch(config.jwksUrl, { signal })`. */
  readonly fetchJwks?: (signal: AbortSignal) => Promise<JwkSet>;
  /** How the backend-for-frontend reaches the orders service. Default: `fetch(config.serviceUrl)`. */
  readonly callService?: (request: Request) => Promise<Response>;
}

export async function createApp(config: Config, hooks: AppHooks = {}) {
  const issuer: Issuer = await createIssuer({
    profile: config.profile,
    issuer: config.issuer,
    privateJwk: config.issuerPrivateJwk,
  });
  const profile: ProfileView = await describeProfile(config.profile);
  const sessions = createSessionStore(config.sessionSecret);
  const service = createOrdersService({
    issuer: config.issuer,
    audience: SERVICE_AUDIENCE,
    algorithms: profile.verifierAccepts,
    fetchJwks: hooks.fetchJwks ?? ((signal) => fetchJwks(config.jwksUrl, signal)),
  });
  const callService = hooks.callService ?? ((request: Request) => fetch(request));

  const signAccessToken = (subject: string, audience: string, expiresIn = TOKEN_LIFETIME_SECONDS) =>
    issuer.sign({ sub: subject, aud: audience, scope: "orders:read" }, { expiresIn });

  /**
   * Step 5's tokens go to page JavaScript, so they must be useless anywhere
   * else: their own `iss` (which every verifier configured for the real
   * issuer refuses, whatever its audience rules), their own `aud`, no scope,
   * and 60 seconds.
   */
  const browserDemo = { issuer: `${config.issuer}/browser-demo`, audience: BROWSER_AUDIENCE } as const;

  const sessionFor = (request: Request) => sessions.read(readSessionCookie(request));

  /** The session's token, re-issued when it has less than 30 seconds left. The session outlives it. */
  const currentToken = async (session: Session): Promise<string> => {
    if (session.tokenExpiresAt - Date.now() < 30_000) {
      session.token = await signAccessToken(session.subject, SERVICE_AUDIENCE);
      session.tokenExpiresAt = Date.now() + TOKEN_LIFETIME_SECONDS * 1000;
    }
    return session.token;
  };

  const describeSession = async (session: Session, cookieValue: string): Promise<SessionView> => {
    const [header, claims] = decodeForDisplay(session.token);
    const budget = await policy.tokenBudget(config.profile, {
      claims,
      transport: "cookie",
      cookieName: SESSION_COOKIE,
      typ: "at+jwt",
    });
    return {
      subject: session.subject,
      expiresAt: new Date(session.expiresAt).toISOString(),
      cookie: { name: SESSION_COOKIE, valueBytes: cookieValue.length, attributes: SESSION_COOKIE_ATTRIBUTES },
      token: { bytes: session.token.length, preview: preview(session.token), header, claims },
      budget: { fits: budget.fits, worst: budget.worst, findings: budget.findings },
    };
  };

  /** The backend-for-frontend calling the orders service with a bearer token. */
  const sendToService = async (token: string | null): Promise<ServiceCall> => {
    const headers = token === null ? undefined : { authorization: `Bearer ${token}` };
    const response = await callService(new Request(config.serviceUrl, { headers }));
    return {
      sentToken: token === null ? null : { bytes: token.length, preview: preview(token) },
      status: response.status,
      wwwAuthenticate: response.headers.get("www-authenticate"),
      body: ((await response.json().catch(() => null)) as JsonValue) ?? null,
    };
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
    /** GET /.well-known/jwks.json: the issuer's public keys. */
    jwks: () =>
      Response.json(issuer.jwks, {
        headers: { "Cache-Control": "public, max-age=300", "X-Content-Type-Options": "nosniff" },
      }),

    /** POST /auth/sign-in: demo login. Issues the token, keeps it server-side, sets the session cookie. */
    async signIn(request: Request) {
      const refused = crossOrigin(request);
      if (refused) return refused;
      sessions.destroy(readSessionCookie(request)); // a new session ID on every login (no session fixation)
      const token = await signAccessToken(DEMO_SUBJECT, SERVICE_AUDIENCE);
      const { cookieValue, session } = sessions.create({
        subject: DEMO_SUBJECT,
        token,
        tokenExpiresAt: Date.now() + TOKEN_LIFETIME_SECONDS * 1000,
      });
      return Response.json(await describeSession(session, cookieValue), {
        headers: { "Set-Cookie": sessionCookie(cookieValue, sessions.ttlSeconds), "Cache-Control": "no-store" },
      });
    },

    /** POST /auth/sign-out */
    signOut(request: Request) {
      const refused = crossOrigin(request);
      if (refused) return refused;
      sessions.destroy(readSessionCookie(request));
      return Response.json({ signedOut: true }, { headers: { "Set-Cookie": clearedSessionCookie() } });
    },

    /** GET /api/me: authenticated by the session cookie alone. No token crosses the network. */
    me(request: Request) {
      const session = sessionFor(request);
      if (session === null) return notSignedIn();
      return Response.json(
        {
          subject: session.subject,
          authenticatedBy: "session cookie (HMAC-SHA-256 protected reference)",
          sessionExpiresAt: new Date(session.expiresAt).toISOString(),
          tokenHeldByServer: { bytes: session.token.length, algorithm: issuer.algorithm },
        },
        { headers: { "Cache-Control": "no-store" } },
      );
    },

    /** GET /api/me/orders: the backend-for-frontend calls the orders service with the session's token. */
    async meOrders(request: Request) {
      const session = sessionFor(request);
      if (session === null) return notSignedIn();
      const call = await sendToService(await currentToken(session));
      return Response.json({ via: "backend-for-frontend", ...call }, { status: call.status === 200 ? 200 : 502 });
    },

    /** GET /api/me/demo-token: a 60-second token for step 5, from an issuer and for an audience no service accepts. */
    async demoToken(request: Request) {
      const session = sessionFor(request);
      if (session === null) return notSignedIn();
      const token = await issuer.sign(
        { sub: session.subject, aud: browserDemo.audience },
        { expiresIn: 60, issuer: browserDemo.issuer },
      );
      return Response.json(
        // Only the token: a verifier takes its issuer, audience and algorithms
        // from its own configuration, never from whoever hands it the token.
        { token, expiresIn: 60 },
        { headers: { "Cache-Control": "no-store" } },
      );
    },

    /** GET /api/orders: the orders service itself (bearer token, JWK Set). */
    orders: (request: Request) => service.handle(request),
  };

  return {
    config,
    issuer,
    profile,
    handlers,

    /** Everything the page shows on load. */
    async overview(request: Request) {
      const cookieValue = readSessionCookie(request);
      const session = sessions.read(cookieValue);
      const about = await info();
      return {
        profile,
        issuer: {
          issuer: issuer.issuer,
          algorithm: issuer.algorithm,
          keyId: issuer.publicJwk.kid ?? null,
          keySource: issuer.keySource,
          publicKeyBytes: Buffer.from(issuer.publicJwk.pub, "base64url").length,
          jwksBytes: JSON.stringify(issuer.jwks).length,
          thumbprint: await jwk.thumbprint(issuer.publicJwk),
        },
        session: session === null || cookieValue === undefined ? null : await describeSession(session, cookieValue),
        browserDemo,
        sessionSecretFromEnv: config.sessionSecretFromEnv,
        library: { version: about.version, backend: about.backend, maturity: about.maturity, warnings: about.warnings },
      };
    },

    /** Step 3: send the orders service a token it must reject, and show its answer. */
    async probe(request: Request, variant: ProbeVariant): Promise<ServiceCall | null> {
      const session = sessionFor(request);
      if (session === null) return null;
      if (variant === "no-token") return sendToService(null);
      if (variant === "wrong-audience") {
        // Correctly signed by our issuer, but for another service.
        return sendToService(await signAccessToken(session.subject, "billing-api"));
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

async function fetchJwks(url: string, signal: AbortSignal): Promise<JwkSet> {
  const response = await fetch(url, { headers: { accept: "application/json" }, signal });
  if (!response.ok) throw new Error(`GET ${url} answered ${response.status}`);
  const body = (await response.json()) as { keys?: unknown };
  if (!Array.isArray(body.keys)) throw new Error(`GET ${url} did not return a JWK Set`);
  return jwk.keySet(body.keys); // validates every key and refuses private ones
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
