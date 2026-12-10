/**
 * **For tests only.** Test routes protected by `requireAuth` (or
 * `createAuthenticator`) without a real identity provider: a test issuer
 * with a fresh in-memory ML-DSA key, the tokens your tests need (valid ones
 * and the usual failures), and the options for the `requireAuth` under test.
 *
 * ```ts
 * import { createTestIssuer } from "latticegate/testing";
 *
 * const issuer = await createTestIssuer({ audience: "orders-api" });
 * const app = createApp(issuer.authenticatorOptions()); // your app, built from its auth options
 * const token = await issuer.tokenFor({ sub: "user-123", scope: "orders:read" });
 * const expired = await issuer.tokenFor({ sub: "user-123" }, { expired: true });
 * ```
 *
 * What keeps it out of production: `createTestIssuer` runs only when the
 * environment shows a test run (`NODE_ENV` exactly `"test"`, or the
 * variable of a test runner: `VITEST`, `JEST_WORKER_ID`,
 * `NODE_TEST_CONTEXT`) and refuses otherwise, including where the
 * environment cannot be read (Deno without `--allow-env`, Workers, a
 * browser), unless `dangerouslyAllowOutsideTests: true`; its key exists
 * only in the memory of the process that made it; and every token it makes
 * carries `latticegate_test_token: true`, which every verifier refuses
 * (`ERR_JWT_TEST_TOKEN`) unless it was built from this issuer's
 * `authenticatorOptions()`, even one that trusts the test issuer's key.
 * Nothing here signs with a classical algorithm:
 * the `classical` token only names one in its header, as a forger would.
 *
 * **The adapter kit.** The requests every protected route must answer
 * correctly, which every adapter of this package passes, for an adapter
 * you write yourself: `createAdapterFixture` makes the issuer and keys
 * behind them, `adapterCases(fixture)` lists them, and
 * `checkAdapter({ fixture, send })` sends each one through your `send` and
 * reports, case by case, what the answer got wrong. It works with any test
 * runner: it resolves to a report and asserts nothing itself.
 *
 * ```ts
 * import { checkAdapter, createAdapterFixture } from "latticegate/testing";
 *
 * const fixture = await createAdapterFixture();
 * const app = createApp(fixture.authenticatorOptions()); // your adapter, protecting GET /api/orders
 * const report = await checkAdapter({ fixture, send: (request) => sendTo(app, request) });
 * assert.ok(report.ok, report.summary);
 * ```
 *
 * The fixture follows the test issuer's rules: it runs only in a test run,
 * its key exists only in memory, and its tokens carry
 * `latticegate_test_token: true`.
 *
 * @module
 */

import "#platform";
import { configurationError, type ErrorCode, invalidArgument, LatticegateError } from "./errors.js";
import { base64url, fromBase64url, type RequestLike, randomBytes } from "./http.js";
import { createIssuer, type Issuer, jwksHeaders } from "./issuer.js";
import { generate, type JwkSet, type JwsAlgorithm, type PrivateJwk } from "./jwk.js";
import { createRemoteJwkSet } from "./jwks.js";
import { type JwtClaims, sign as signJwt } from "./jwt.js";
import { describe, isLoopback } from "./keycache.js";
import { markTestIssuer, markTestKeys, type RemoteJwkSet, TEST_TOKEN_CLAIM } from "./keysource.js";
import { algorithms as mldsaAlgorithms } from "./mldsa.js";
import { knownOptions, plainCopy } from "./util.js";

/** Options for {@link createTestIssuer}. */
export interface TestIssuerOptions {
  /** The `iss` of its tokens. Default `"https://issuer.test"`; its keys are served at `<issuer>/.well-known/jwks.json`. */
  readonly issuer?: string;
  /** The `aud` of its tokens: the audience your app's `requireAuth` names. Required. */
  readonly audience: string | readonly string[];
  /** `"ML-DSA-44"`, `"ML-DSA-65"` (default) or `"ML-DSA-87"`. */
  readonly algorithm?: JwsAlgorithm;
  /**
   * Run although the environment does not show a test run (an end-to-end
   * test of a production build, a test on Cloudflare Workers or in a
   * browser). Never set it in code that serves real users: anyone
   * who can run that code can mint tokens its verifiers accept.
   */
  readonly dangerouslyAllowOutsideTests?: boolean;
}

/**
 * Options for {@link TestIssuer.tokenFor}: a lifetime, or one of the
 * failures a test wants to see refused.
 */
export interface TestTokenOptions {
  /** Lifetime in seconds. Default 300, at most 86,400. */
  readonly expiresIn?: number;
  /** Expired an hour ago, beyond any clock tolerance: refused with `ERR_JWT_EXPIRED`. */
  readonly expired?: boolean;
  /** For another audience: refused with `ERR_JWT_AUDIENCE_MISMATCH`. */
  readonly wrongAudience?: boolean;
  /** From another issuer (`<issuer>/wrong-issuer`), signed with the same key: refused with `ERR_JWT_UNKNOWN_ISSUER`. */
  readonly wrongIssuer?: boolean;
  /** Its payload changed after signing (another `sub`): refused with `ERR_JWT_SIGNATURE_INVALID`. */
  readonly tampered?: boolean;
  /**
   * A header that names RS256, a classical algorithm, with valid claims and
   * random bytes as its signature (nothing here signs with RS256): refused
   * with `ERR_JWT_ALGORITHM_NOT_ALLOWED` before any key is looked up.
   */
  readonly classical?: boolean;
}

/** The options a `requireAuth` (or `createAuthenticator`) under test needs: {@link TestIssuer.authenticatorOptions}. */
export interface TestAuthenticatorOptions {
  readonly issuer: string;
  readonly audience: string | readonly string[];
  /** A remote JWK Set that fetches the test issuer's keys with {@link TestIssuer.fetch}. */
  readonly keys: RemoteJwkSet;
}

/** What {@link createTestIssuer} returns. */
export interface TestIssuer {
  /** The `iss` of its tokens. */
  readonly issuer: string;
  /** The `aud` of its tokens. */
  readonly audience: string | readonly string[];
  /** Where {@link fetch} serves the public JWK Set: `<issuer>/.well-known/jwks.json`. */
  readonly jwksUri: string;
  /** The algorithm of its key. */
  readonly algorithm: JwsAlgorithm;
  /** The `kid` of its key. */
  readonly keyId: string;
  /**
   * An access token (`typ: at+jwt`) for `claims`, with `iss`, `aud`, `iat`,
   * `exp`, a random `jti` and `latticegate_test_token: true` added; or, with one
   * of the failure options, a token that a verifier must refuse.
   */
  tokenFor(claims: JwtClaims, options?: TestTokenOptions): Promise<string>;
  /** The public JWK Set. */
  jwks(): Promise<JwkSet>;
  /**
   * A `fetch` that answers `GET <jwksUri>` with the public JWK Set and
   * rejects every other request: what the keys of
   * {@link authenticatorOptions} fetch with. A verifier you build with it
   * yourself still refuses the test tokens.
   */
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
  /**
   * `{ issuer, audience, keys }` for a `requireAuth` (or
   * `createAuthenticator`, or `jwt.verify` with `keys`) under test; add your
   * own options (`scopes`, `claims`) to it. Its `keys` are the only key set
   * whose verifiers accept this issuer's tokens.
   */
  authenticatorOptions(): TestAuthenticatorOptions;
}

const OPTIONS = ["issuer", "audience", "algorithm", "dangerouslyAllowOutsideTests"] as const;
const HINTS: Readonly<Record<string, string>> = {
  key: "the test issuer makes its own key in memory; to sign with a real key, use createIssuer from latticegate/issuer",
  privateKey:
    "the test issuer makes its own key in memory; to sign with a real key, use createIssuer from latticegate/issuer",
  allowProduction:
    "did you mean dangerouslyAllowOutsideTests? Only if you really mean to run the test issuer outside tests (an end-to-end test of a production build)",
  production:
    "did you mean dangerouslyAllowOutsideTests? Only if you really mean to run the test issuer outside tests (an end-to-end test of a production build)",
  iss: "did you mean issuer?",
  aud: "did you mean audience?",
  jwksUri:
    "the keys are served at <issuer>/.well-known/jwks.json: set issuer to the issuer your app is configured with",
};
const TOKEN_OPTIONS = ["expiresIn", "expired", "wrongAudience", "wrongIssuer", "tampered", "classical"] as const;
const FAULTS = ["expired", "wrongAudience", "wrongIssuer", "tampered", "classical"] as const;
const TOKEN_HINTS: Readonly<Record<string, string>> = {
  audience: "use wrongAudience: true for a token another API would accept, or create a test issuer for that audience",
  issuer: "use wrongIssuer: true for a token of another issuer, or create a test issuer with that issuer",
  algorithm:
    "use classical: true for a token that names a classical algorithm; for ML-DSA-44 or -87, create a test issuer with that algorithm",
  alg: "use classical: true for a token that names a classical algorithm; for ML-DSA-44 or -87, create a test issuer with that algorithm",
  expiresAt: "use expiresIn (seconds), or expired: true",
  exp: "use expiresIn (seconds), or expired: true",
  invalidSignature: "did you mean tampered?",
  forged: "did you mean tampered?",
};

const DEFAULT_ISSUER = "https://issuer.test";
const WRONG_AUDIENCE = "latticegate-test-wrong-audience";
/** The claim that marks every token of a test issuer; verifiers other than authenticatorOptions()'s refuse it. */
const MARKER = TEST_TOKEN_CLAIM;

const decoder = new TextDecoder();
const encoder = new TextEncoder();

/**
 * Creates a test issuer with a fresh ML-DSA key that exists only in this
 * process. It runs only in a test run (see {@link testRun}), or with
 * `dangerouslyAllowOutsideTests: true`; otherwise it rejects with
 * `ERR_CONFIGURATION`.
 */
export async function createTestIssuer(given: TestIssuerOptions): Promise<TestIssuer> {
  if (typeof given !== "object" || given === null) {
    configurationError('createTestIssuer needs { audience }, such as { audience: "orders-api" }');
  }
  knownOptions(given, OPTIONS, "options", "ERR_CONFIGURATION", HINTS);
  const options = { ...given }; // read once
  refuseOutsideTests(options.dangerouslyAllowOutsideTests);
  const issuer = options.issuer ?? DEFAULT_ISSUER;
  let parsed: URL | undefined;
  try {
    parsed = typeof issuer === "string" ? new URL(issuer) : undefined;
  } catch {
    parsed = undefined;
  }
  if (
    parsed === undefined ||
    !(parsed.protocol === "https:" || (parsed.protocol === "http:" && isLoopback(parsed.hostname))) ||
    parsed.username !== "" ||
    parsed.password !== ""
  ) {
    configurationError(
      'options.issuer must be an https URL (http only for localhost, 127.0.0.0/8 or [::1]), such as "https://id.example.com"',
    );
  }
  const algorithm = options.algorithm ?? "ML-DSA-65";
  if (!mldsaAlgorithms.includes(algorithm)) {
    configurationError(`options.algorithm must be one of ${mldsaAlgorithms.map((a) => JSON.stringify(a)).join(", ")}`);
  }
  const audience = options.audience;
  const key = await generate(algorithm);
  const base = await createIssuer({ issuer, key, audience });
  const otherAudience = await createIssuer({ issuer, key, audience: WRONG_AUDIENCE });
  const otherIssuer = await createIssuer({ issuer: `${issuer}/wrong-issuer`, key, audience });
  // Only these three issuers may put the test marker in a token.
  for (const signer of [base, otherAudience, otherIssuer]) markTestIssuer(signer);
  // Normalised, as fetch and the remote set write it ("https://Issuer.Test:443" -> "https://issuer.test").
  const jwksUri = new URL(`${withoutTrailingSlash(issuer)}/.well-known/jwks.json`).href;
  const setText = JSON.stringify(await base.jwks());

  const fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const isRequest = typeof Request !== "undefined" && input instanceof Request;
    const url = isRequest ? input.url : input instanceof URL ? input.href : String(input);
    const method = (init?.method ?? (isRequest ? input.method : "GET")).toUpperCase();
    let target: URL | undefined;
    try {
      target = new URL(url);
    } catch {
      target = undefined;
    }
    if (target?.href === jwksUri && (method === "GET" || method === "HEAD")) {
      return new Response(method === "HEAD" ? null : setText, { headers: jwksHeaders });
    }
    // Shown without its query string, which may carry a credential.
    const shown = target === undefined ? "a URL that does not parse" : `${target.origin}${target.pathname}`;
    throw new LatticegateError(
      "ERR_CONFIGURATION",
      `the test issuer's fetch serves only GET ${jwksUri}, and was asked for ${method} ${shown}. ` +
        "Configure the verifier under test with this issuer's jwksUri (createTestIssuer's issuer option), and use " +
        "your runtime's own fetch for anything else",
      "configuration",
    );
  };

  const signWith = (signer: Issuer, claims: JwtClaims, expiresIn: number | undefined, currentDate?: Date) =>
    signer.sign(claims, {
      ...(expiresIn === undefined ? {} : { expiresIn }),
      ...(currentDate === undefined ? {} : { currentDate }),
    });

  return Object.freeze({
    issuer,
    audience: typeof audience === "string" ? audience : Object.freeze([...audience]),
    jwksUri,
    algorithm,
    keyId: base.keyId,
    async tokenFor(given: JwtClaims, givenOptions?: TestTokenOptions): Promise<string> {
      // One plain copy of each, first: the marker is added to the copy, so no toJSON or getter can drop it.
      const claims = plainCopy(given, "claims");
      knownOptions(givenOptions, TOKEN_OPTIONS, "options", "ERR_INVALID_ARGUMENT", TOKEN_HINTS);
      const tokenOptions = givenOptions === undefined ? undefined : { ...givenOptions };
      const faults = FAULTS.filter((name) => {
        const value = tokenOptions?.[name];
        if (value !== undefined && typeof value !== "boolean") invalidArgument(`options.${name} must be true or false`);
        return value === true;
      });
      if (faults.length > 1) {
        invalidArgument(
          `options ${faults.join(" and ")} ask for ${faults.length} failures in one token; a verifier reports only the first, so ask for one per token`,
        );
      }
      if (Object.hasOwn(claims, MARKER)) {
        invalidArgument(`claims.${MARKER} is set by the test issuer on every token; leave it out`);
      }
      const expiresIn = tokenOptions?.expiresIn;
      const marked: JwtClaims = { ...claims, [MARKER]: true };
      switch (faults[0]) {
        case "expired": {
          // Issued so long ago that it expired an hour ago: past any clock tolerance (at most 600 s).
          const lifetime = expiresIn ?? 300;
          return signWith(base, marked, expiresIn, new Date(Date.now() - (lifetime + 3600) * 1000));
        }
        case "wrongAudience":
          return signWith(otherAudience, marked, expiresIn);
        case "wrongIssuer":
          return signWith(otherIssuer, marked, expiresIn);
        case "tampered":
          return tamper(await signWith(base, marked, expiresIn));
        case "classical":
          return classicalToken(await signWith(base, marked, expiresIn));
        default:
          return signWith(base, marked, expiresIn);
      }
    },
    jwks: () => base.jwks(),
    fetch,
    authenticatorOptions: (): TestAuthenticatorOptions => {
      const keys = createRemoteJwkSet(jwksUri, { fetch });
      markTestKeys(keys); // the one key set whose verifiers accept test tokens
      return { issuer, audience: typeof audience === "string" ? audience : [...audience], keys };
    },
  } satisfies TestIssuer);
}

/**
 * What shows that this is a test run, or `undefined`: `NODE_ENV` exactly
 * `"test"` (Jest and bun test set it, as most runners do), or a test
 * runner's own variable (`VITEST`, `JEST_WORKER_ID`, `NODE_TEST_CONTEXT`
 * of node --test). An environment that cannot be read (Deno without
 * --allow-env, Cloudflare Workers, a browser) is not a test run.
 */
function testRun(): string | undefined {
  try {
    const env = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env;
    if (typeof env !== "object" || env === null) return undefined;
    if (env.NODE_ENV === "test") return "NODE_ENV=test";
    for (const name of ["VITEST", "JEST_WORKER_ID", "NODE_TEST_CONTEXT"]) {
      const value = env[name];
      if (typeof value === "string" && value !== "") return name;
    }
    return undefined;
  } catch {
    return undefined; // Deno without --allow-env throws (NotCapable)
  }
}

/** Rejects with `ERR_CONFIGURATION` outside a test run, unless `allow` is `true`. */
function refuseOutsideTests(allow: unknown): void {
  if (allow !== undefined && typeof allow !== "boolean") {
    configurationError("options.dangerouslyAllowOutsideTests must be true or false");
  }
  if (allow !== true && testRun() === undefined) {
    configurationError(
      'latticegate/testing runs only in a test run, and this does not look like one: NODE_ENV is not "test" and no ' +
        "test runner (Vitest, Jest, node --test, bun test) was detected, or the environment cannot be read (Deno " +
        "without --allow-env, Cloudflare Workers, a browser). Anything that trusts a test issuer accepts tokens that " +
        "whoever runs this code can mint. Run it under your test runner, or set NODE_ENV=test for the test run " +
        "(Deno: NODE_ENV=test deno test --allow-env=NODE_ENV); for a real issuer, use createIssuer from " +
        "latticegate/issuer. Only if you really mean to run the test issuer outside tests, as an end-to-end test of a " +
        "production build does, pass dangerouslyAllowOutsideTests: true",
    );
  }
}

function withoutTrailingSlash(url: string): string {
  let end = url.length;
  while (end > 0 && url.charCodeAt(end - 1) === 0x2f) end--;
  return url.slice(0, end);
}

/** The payload of a compact token, decoded. */
function payloadOf(token: string): { header: string; payload: Record<string, unknown>; signature: string } {
  const [header = "", payload = "", signature = ""] = token.split(".");
  const bytes = fromBase64url(payload) ?? new Uint8Array();
  return { header, payload: JSON.parse(decoder.decode(bytes)) as Record<string, unknown>, signature };
}

const encode = (value: unknown) => base64url(encoder.encode(JSON.stringify(value)));

/** The same token with another `sub` in its payload, and its original signature. */
function tamper(token: string): string {
  const { header, payload, signature } = payloadOf(token);
  const sub = typeof payload.sub === "string" ? payload.sub : "";
  return `${header}.${encode({ ...payload, sub: `${sub}-tampered` })}.${signature}`;
}

/** The token's claims under a header that names RS256, with 256 random bytes where an RSA signature would be. */
function classicalToken(token: string): string {
  const { header, payload } = payloadOf(token);
  const decoded = JSON.parse(decoder.decode(fromBase64url(header) ?? new Uint8Array())) as { kid?: string };
  return `${encode({ alg: "RS256", typ: "at+jwt", kid: decoded.kid })}.${encode(payload)}.${base64url(randomBytes(256))}`;
}

// ---------------------------------------------------------------------------
// The adapter kit: the requests every adapter must answer correctly.

/** Options for {@link createAdapterFixture}. */
export interface AdapterFixtureOptions {
  /**
   * Run although the environment does not show a test run (an adapter
   * tested on Cloudflare Workers or in a browser), as for
   * {@link createTestIssuer}. Never set it in code that serves real users.
   */
  readonly dangerouslyAllowOutsideTests?: boolean;
}

/**
 * The options the adapter under test is built from:
 * {@link AdapterFixture.authenticatorOptions}. They are what
 * `createAuthenticator` and every `requireAuth` take.
 */
export interface AdapterAuthenticatorOptions extends TestAuthenticatorOptions {
  readonly audience: string;
  /** `["orders:read"]`: the scope the route requires, which some of the cases' tokens lack. */
  readonly scopes: readonly string[];
  /**
   * Records each failure for {@link checkAdapter}, which compares its code
   * with the case's. Keep it: if you need your own, call this one from it.
   */
  readonly onError: (error: LatticegateError, request: RequestLike | undefined) => void;
}

/**
 * What {@link createAdapterFixture} returns: the issuer, keys and tokens
 * behind the cases, and the options to build the adapter under test from.
 */
export interface AdapterFixture {
  /** The `iss` of its tokens: `"https://issuer.test"`. */
  readonly issuer: string;
  /** The `aud` of its tokens: `"orders-api"`. */
  readonly audience: string;
  /** The scopes the protected route requires: `["orders:read"]`. */
  readonly scopes: readonly string[];
  /** The path every case requests: `"/api/orders"`, one case with a query string after it. */
  readonly path: string;
  /** The `sub` of the cases' valid tokens: `"alice"`. The route answers it as `{ user: "alice" }`. */
  readonly subject: string;
  /**
   * `{ issuer, audience, keys, scopes, onError }` for the adapter under
   * test (`requireAuth(fixture.authenticatorOptions())`). Its `keys` are
   * the only key set that accepts the fixture's tokens.
   */
  authenticatorOptions(): AdapterAuthenticatorOptions;
}

/** The methods the cases use. */
export type AdapterMethod = "GET" | "HEAD" | "OPTIONS" | "POST" | "PUT" | "PATCH" | "DELETE";

/** One request of the kit, as `send` must deliver it to the route under test. */
export interface AdapterRequest {
  /** `"GET"`, or another method in the cases that check every method is protected. */
  readonly method: AdapterMethod;
  /** The path and query string: `"/api/orders"`, or `"/api/orders?access_token=..."`. */
  readonly path: string;
  /**
   * The header fields, in order, with names in lower case. A name may
   * appear twice: send two fields where the transport can (Node.js
   * `http.request` with a flat array, `headers: request.headers.flat()`);
   * Fetch `Headers` join them with ", ", which the cases also accept.
   */
  readonly headers: [string, string][];
  /**
   * Set in the cases about a planted value: put it where the adapter keeps
   * its result (`req.auth`, `c.set("auth", ...)`, `ctx.state.auth`) before
   * the adapter runs, as code earlier in the chain could, and report in
   * {@link AdapterAnswer.auth} what is there once the answer is written. An
   * adapter that hands its result to the route as an argument has no such
   * place: ignore it, and report what the route received.
   */
  readonly plant?: object;
  /**
   * Set in the cases about the body (two `POST` requests without a token):
   * send it as the request's body, as it is, with the `Content-Type` of
   * {@link AdapterRequest.headers} and the `Content-Length` your transport computes. The
   * answer must be the refusal of a request without a token, not the
   * framework's 415 or 400: the adapter refuses before the framework reads
   * or parses the body.
   */
  readonly body?: string;
}

/** What `send` resolves to: the answer as the client received it. */
export interface AdapterAnswer {
  /** The status code. */
  readonly status: number;
  /** The header fields: a Fetch `Headers`, or an object of names (any case) and values (Node.js `res.headers`). */
  readonly headers: Headers | Readonly<Record<string, string | readonly string[] | number | undefined>>;
  /** The body: its text (parsed here when it is JSON) or the parsed JSON; `null`, `undefined` or `""` for none. */
  readonly body: unknown;
  /**
   * Only for a request with `plant`: what is where the adapter keeps its
   * result once the answer is written (`undefined` or `null` for nothing).
   */
  readonly auth?: unknown;
}

/** One case of the kit: a request, and the answer an adapter must give. */
export interface AdapterCase {
  /** What the request is, such as `"two Authorization headers"`. */
  readonly name: string;
  /** The request; `send` receives a copy of it. */
  readonly request: AdapterRequest;
  /** The status the answer must have. */
  readonly status: number;
  /** Header fields the answer must have with exactly these values (names in lower case), or must not have (`null`). */
  readonly headers: Readonly<Record<string, string | null>>;
  /** The JSON body the answer must have; `undefined` for a `HEAD` request, whose answer has no body to compare. */
  readonly body: unknown;
  /** The code `onError` must receive, exactly once; `null` where it must not be called (the route runs). */
  readonly code: ErrorCode | null;
}

/** Options for {@link checkAdapter}. */
export interface CheckAdapterOptions {
  /**
   * The fixture the adapter under test was built from. One check at a time
   * per fixture: the codes `onError` receives are matched to the case being
   * sent, so a second check of the same fixture rejects while one runs.
   */
  readonly fixture: AdapterFixture;
  /**
   * Sends one request to the route under test and resolves to the answer.
   * Called once per case, one case at a time. If it throws, that case fails
   * and the others still run.
   */
  readonly send: (request: AdapterRequest) => AdapterAnswer | Promise<AdapterAnswer>;
  /**
   * Only these cases, from `adapterCases(fixture)` (one test per case, for
   * example). Default: every case.
   */
  readonly cases?: readonly AdapterCase[];
}

/** The outcome of one case. */
export interface AdapterCaseResult {
  /** The case's name. */
  readonly name: string;
  /** Whether the answer was right in every respect. */
  readonly ok: boolean;
  /** What was wrong, and what to change; empty when `ok`. */
  readonly problems: readonly string[];
  /** The answer `send` resolved to, headers in lower case and a JSON body parsed; `undefined` if it threw. */
  readonly answer:
    | {
        readonly status: number;
        readonly headers: Readonly<Record<string, string>>;
        readonly body: unknown;
        readonly auth?: unknown;
      }
    | undefined;
  /** The codes `onError` received while the case ran. */
  readonly codes: readonly ErrorCode[];
}

/** What {@link checkAdapter} resolves to. */
export interface AdapterReport {
  /** Every case passed. */
  readonly ok: boolean;
  /** One result per case, in the order of the cases. */
  readonly results: readonly AdapterCaseResult[];
  /** The results of the cases that failed; empty when `ok`. */
  readonly failed: readonly AdapterCaseResult[];
  /**
   * A count, then one line per case (`ok` or `FAIL`, the name, what was
   * wrong and what to change): the message for a failed assertion.
   */
  readonly summary: string;
}

const KIT_ISSUER = "https://issuer.test";
const KIT_AUDIENCE = "orders-api";
const KIT_SCOPES: readonly string[] = Object.freeze(["orders:read"]);
const KIT_PATH = "/api/orders";
const KIT_SUBJECT = "alice";
const FOREIGN_ISSUER = "https://evil.example";
/** Words that would say why a request was refused, or echo the fixture: a refusal never contains them. */
const LEAKS = ["err_", "audience", "expired", "signature", "issuer", "kid", "jwks", "fetch", "502", "evil"];
/** The body of each refusal: auth.failure(error).body. */
const REFUSAL_BODIES: Readonly<Record<string, { readonly error: string; readonly message: string }>> = {
  missing: { error: "unauthorized", message: "Authentication required." },
  400: { error: "invalid_request", message: "Bad request." },
  401: { error: "invalid_token", message: "The access token is not valid." },
  403: { error: "insufficient_scope", message: "The access token does not allow this request." },
  503: { error: "temporarily_unavailable", message: "Try again later." },
};
const INVALID_TOKEN = 'Bearer error="invalid_token"';
const INVALID_REQUEST = 'Bearer error="invalid_request"';
const INSUFFICIENT_SCOPE = 'Bearer error="insufficient_scope", scope="orders:read"';

const HINT_REFUSAL =
  "answer a refusal with auth.failure(error) as it is: its status, every one of its headers and its JSON body";
const HINT_ROUTE = "a valid token must reach the route, which answers { user: auth.claims.sub }";
const HINT_ONE_FIELD =
  "the adapter must see every Authorization field: pass the request itself (a Node.js request, whose " +
  "headersDistinct keeps repeated fields apart, or a Fetch Request) to auth.authenticate, never one value you picked";
const HINT_METHODS =
  "protect the route for every method: put the check in front of the route (a middleware, a hook, a guard), " +
  "and mount the route under test for every method";
const HINT_PLANTED =
  "remove what is where the adapter keeps its result before answering a refusal (delete req.auth), and set it " +
  "only to the verified token";
const HINT_BODY =
  "refuse a request without a valid token before the framework reads or parses its body: run the check in the " +
  "earliest hook that sees the headers (Fastify: onRequest, not preHandler; Express and Koa: before any body " +
  "parser), and have send deliver request.body with its Content-Type";

/** What the kit keeps about a fixture. */
interface FixtureState {
  readonly issuer: Issuer;
  readonly privateKey: PrivateJwk;
  readonly errors: LatticegateError[];
  /** The JWK Set endpoint answers 502 while this is set. */
  down: boolean;
  /** The clock of the fixture's remote key set, in milliseconds. */
  now: number;
  /** A check is running: its cases own the codes onError receives. */
  checking: boolean;
}

/** What the runner uses for a case: kept here, so that changing a case object changes nothing that is checked. */
interface CaseSpec {
  readonly name: string;
  readonly method: AdapterMethod;
  readonly path: string;
  readonly headers: readonly (readonly [string, string])[];
  readonly plant: object | undefined;
  /** The request's body, sent as it is; `undefined` for none. */
  readonly requestBody: string | undefined;
  readonly status: number;
  readonly expectHeaders: Readonly<Record<string, string | null>>;
  readonly body: unknown;
  readonly code: ErrorCode | null;
  readonly outage: boolean;
  readonly hint: string;
}

const fixtures = new WeakMap<object, FixtureState>();
const caseSpecs = new WeakMap<object, { readonly state: FixtureState; readonly spec: CaseSpec }>();

/**
 * Creates the fixture of the adapter kit: an issuer with a fresh ML-DSA key
 * that exists only in this process, its JWK Set behind a remote key set the
 * kit can take offline (the outage case), and the options to build the
 * adapter under test from. Like {@link createTestIssuer}, it runs only in a
 * test run, or with `dangerouslyAllowOutsideTests: true`; otherwise it
 * rejects with `ERR_CONFIGURATION`.
 */
export async function createAdapterFixture(given?: AdapterFixtureOptions): Promise<AdapterFixture> {
  knownOptions(given, ["dangerouslyAllowOutsideTests"], "options", "ERR_CONFIGURATION", FIXTURE_HINTS);
  refuseOutsideTests(given?.dangerouslyAllowOutsideTests);
  const privateKey = await generate("ML-DSA-65");
  const issuer = await createIssuer({ issuer: KIT_ISSUER, key: privateKey, audience: KIT_AUDIENCE });
  markTestIssuer(issuer); // its tokens carry the test marker, which every other verifier refuses
  const jwksUri = `${KIT_ISSUER}/.well-known/jwks.json`;
  const setText = JSON.stringify(await issuer.jwks());
  const state: FixtureState = { issuer, privateKey, errors: [], down: false, now: Date.now(), checking: false };
  const fetch = async (input: string): Promise<Response> => {
    if (state.down) return new Response("down", { status: 502 });
    if (input === jwksUri) return new Response(setText, { headers: jwksHeaders });
    throw new LatticegateError(
      "ERR_CONFIGURATION",
      `the adapter kit's keys are served only at ${jwksUri}; build the adapter from fixture.authenticatorOptions()`,
      "configuration",
    );
  };
  const keys = createRemoteJwkSet(jwksUri, { fetch, now: () => state.now });
  markTestKeys(keys); // the one key set whose verifiers accept the fixture's tokens
  const onError = (error: LatticegateError): void => {
    state.errors.push(error);
  };
  const fixture: AdapterFixture = Object.freeze({
    issuer: KIT_ISSUER,
    audience: KIT_AUDIENCE,
    scopes: KIT_SCOPES,
    path: KIT_PATH,
    subject: KIT_SUBJECT,
    authenticatorOptions: (): AdapterAuthenticatorOptions => ({
      issuer: KIT_ISSUER,
      audience: KIT_AUDIENCE,
      keys,
      scopes: KIT_SCOPES,
      onError,
    }),
  });
  fixtures.set(fixture, state);
  return fixture;
}

const FIXED =
  "the fixture's issuer, audience and scopes are fixed, so that every adapter is held to the same cases; build " +
  "the adapter from fixture.authenticatorOptions()";
const FIXTURE_HINTS: Readonly<Record<string, string>> = { issuer: FIXED, audience: FIXED, scopes: FIXED };

function fixtureState(fixture: unknown, name: string): FixtureState {
  const state = typeof fixture === "object" && fixture !== null ? fixtures.get(fixture) : undefined;
  if (state === undefined) {
    invalidArgument(
      `${name} must be the fixture that createAdapterFixture made, the one the adapter under test was built from ` +
        "(requireAuth(fixture.authenticatorOptions()))",
    );
  }
  return state;
}

/**
 * The cases of the kit, for the adapter built from `fixture`: each request
 * and the answer it must get. Signs their tokens, so it resolves to a fresh
 * list on each call; the valid tokens expire after 300 seconds.
 * {@link checkAdapter} runs them.
 */
export async function adapterCases(fixture: AdapterFixture): Promise<readonly AdapterCase[]> {
  const state = fixtureState(fixture, "fixture");
  const marked = (claims: JwtClaims): JwtClaims => ({ ...claims, [MARKER]: true });
  const sign = (claims: JwtClaims, currentDate?: Date) =>
    state.issuer.sign(marked(claims), currentDate === undefined ? undefined : { currentDate });
  const unknownKey = async (algorithm: JwsAlgorithm) =>
    signJwt(marked({ iss: KIT_ISSUER, sub: "mallory", aud: KIT_AUDIENCE }), await generate(algorithm), {
      type: "at+jwt",
    });
  const now = Math.floor(Date.now() / 1000);
  const classical = (alg: string) =>
    `${encode({ alg, typ: "at+jwt", kid: state.issuer.keyId })}.${encode(
      marked({ iss: KIT_ISSUER, sub: "mallory", aud: KIT_AUDIENCE, iat: now, exp: now + 300, scope: "orders:read" }),
    )}.${alg === "none" ? "" : base64url(encoder.encode("signature-bytes-that-are-not-checked-by-anyone"))}`;

  const valid = await sign({ sub: KIT_SUBJECT, scope: "orders:read orders:write" });
  const wrongAudience = await signJwt(
    marked({ iss: KIT_ISSUER, sub: KIT_SUBJECT, aud: "billing-api", scope: "orders:read" }),
    state.privateKey,
    { type: "at+jwt" },
  );
  const wrongIssuer = await signJwt(
    marked({ iss: FOREIGN_ISSUER, sub: KIT_SUBJECT, aud: KIT_AUDIENCE, scope: "orders:read" }),
    await generate("ML-DSA-65"),
    { type: "at+jwt" },
  );
  const notAccessToken = await signJwt(
    marked({ iss: KIT_ISSUER, sub: KIT_SUBJECT, aud: KIT_AUDIENCE, scope: "orders:read" }),
    state.privateKey,
  );
  const withoutScope = await sign({ sub: KIT_SUBJECT, scope: "orders:write" });
  const expired = await sign({ sub: KIT_SUBJECT, scope: "orders:read" }, new Date((now - 3600) * 1000));
  const plant = Object.freeze({ claims: Object.freeze({ sub: "mallory" }), scopes: Object.freeze(["admin"]) });

  type Fields = readonly (readonly [string, string])[];
  const bearer = (token: string): Fields => [["authorization", `Bearer ${token}`]];
  const ok = (name: string, headers: Fields, extra: Partial<CaseSpec> = {}): CaseSpec => ({
    name,
    method: "GET",
    path: KIT_PATH,
    headers,
    plant: undefined,
    requestBody: undefined,
    status: 200,
    expectHeaders: {},
    body: { user: KIT_SUBJECT },
    code: null,
    outage: false,
    hint: HINT_ROUTE,
    ...extra,
  });
  const refused = (
    name: string,
    headers: Fields,
    status: 400 | 401 | 403 | 503,
    code: ErrorCode,
    extra: Partial<CaseSpec> = {},
  ): CaseSpec => {
    const missing = code === "ERR_BEARER_MISSING";
    const wwwAuthenticate =
      status === 503
        ? null
        : missing
          ? "Bearer"
          : status === 400
            ? INVALID_REQUEST
            : status === 403
              ? INSUFFICIENT_SCOPE
              : INVALID_TOKEN;
    return {
      name,
      method: "GET",
      path: KIT_PATH,
      headers,
      plant: undefined,
      requestBody: undefined,
      status,
      expectHeaders: {
        "www-authenticate": wwwAuthenticate,
        "cache-control": "no-store",
        ...(status === 503 ? { "retry-after": "30" } : {}),
      },
      body: REFUSAL_BODIES[missing ? "missing" : status],
      code,
      outage: false,
      hint: HINT_REFUSAL,
      ...extra,
    };
  };
  const malformed = (name: string, value: string, extra: Partial<CaseSpec> = {}) =>
    refused(name, [["authorization", value]], 400, "ERR_BEARER_MALFORMED", extra);
  const invalid = (name: string, token: string, code: ErrorCode) => refused(name, bearer(token), 401, code);
  const scope = (name: string, token: string, extra: Partial<CaseSpec> = {}) =>
    refused(name, bearer(token), 403, "ERR_INSUFFICIENT_SCOPE", extra);

  const specs: CaseSpec[] = [
    // The Authorization header: RFC 6750, Section 2.1, and RFC 9110, Section 11.1 (the scheme is case-insensitive).
    ok("a valid token", bearer(valid)),
    ok("scheme in lower case", [["authorization", `bearer ${valid}`]]),
    ok("scheme in upper case", [["authorization", `BEARER ${valid}`]]),
    ok("scheme in mixed case", [["authorization", `BeArEr ${valid}`]]),
    ok("several spaces after the scheme", [["authorization", `Bearer   ${valid}`]]),
    refused("no Authorization header", [], 401, "ERR_BEARER_MISSING"),
    refused("another scheme (Basic)", [["authorization", "Basic YWxpY2U6c2VjcmV0"]], 401, "ERR_BEARER_MISSING"),
    refused("no space after the scheme", [["authorization", `Bearer${valid}`]], 401, "ERR_BEARER_MISSING"),
    refused("a token in the query string only", [], 401, "ERR_BEARER_MISSING", {
      path: `${KIT_PATH}?access_token=${valid}`,
      hint: "a token in the URL must be ignored: read the Authorization header only (RFC 6750, Section 2.3 is not supported)",
    }),
    refused("two Authorization headers", [...bearer(valid), ...bearer(valid)], 400, "ERR_BEARER_MULTIPLE", {
      hint: HINT_ONE_FIELD,
    }),
    refused(
      "two credentials in one header",
      [["authorization", `Basic YWxpY2U6c2VjcmV0, Bearer ${valid}`]],
      400,
      "ERR_BEARER_MULTIPLE",
    ),
    // RFC 9110, Section 5.3: what a proxy or a WSGI server makes of two Authorization fields.
    refused(
      "two Bearer credentials in one header, as two headers joined by a comma",
      [["authorization", `Bearer ${valid},Bearer ${valid}`]],
      400,
      "ERR_BEARER_MULTIPLE",
    ),
    malformed("Bearer without a token", "Bearer"),
    malformed("Bearer followed by spaces only", "Bearer    "),
    malformed("whitespace inside the token", `Bearer ${valid.slice(0, 100)} ${valid.slice(100)}`),
    malformed("a second word after a valid token", `Bearer ${valid} extra`, {
      hint: "the token is the one word after Bearer: refuse a header with more, never take its first word",
    }),
    malformed("a comma inside the token", `Bearer ${valid.slice(0, 100)},${valid.slice(100)}`),
    malformed("a tab between Bearer and the token", `Bearer\t${valid}`),
    malformed("bytes that are not visible ASCII", `Bearer ${valid.slice(0, 50)}é${valid.slice(50)}`),
    malformed("a byte that is not visible ASCII in the scheme (checked before the scheme)", `Beareré ${valid}`),
    malformed("padding in the middle of the token", `Bearer ${valid.slice(0, 50)}=${valid.slice(50)}`),
    // The token.
    invalid("not a JWT", "abc", "ERR_JWT_MALFORMED"),
    invalid("a tampered signature", tamperSignature(valid), "ERR_JWT_SIGNATURE_INVALID"),
    invalid("the claims changed after signing", tamper(valid), "ERR_JWT_SIGNATURE_INVALID"),
    invalid("the wrong audience", wrongAudience, "ERR_JWT_AUDIENCE_MISMATCH"),
    invalid("the wrong issuer", wrongIssuer, "ERR_JWT_UNKNOWN_ISSUER"),
    invalid("our issuer's name, a key it never published", await unknownKey("ML-DSA-65"), "ERR_JWT_KEY_NOT_FOUND"),
    invalid("an expired token", expired, "ERR_JWT_EXPIRED"),
    ...["RS256", "ES256", "none", "HS256"].map((alg) =>
      invalid(`classical alg ${alg}`, classical(alg), "ERR_JWT_ALGORITHM_NOT_ALLOWED"),
    ),
    invalid(
      "ML-DSA-87, outside the default pq-web allow-list",
      await unknownKey("ML-DSA-87"),
      "ERR_JWT_ALGORITHM_NOT_ALLOWED",
    ),
    invalid("not an access token (typ JWT)", notAccessToken, "ERR_JWT_TYPE_MISMATCH"),
    // Scopes: RFC 6750, Section 3.1.
    scope("a missing scope", withoutScope),
    scope(
      "a scope that only starts like the required one",
      await sign({ sub: KIT_SUBJECT, scope: "orders:readx Orders:Read" }),
    ),
    scope("no scope claim", await sign({ sub: KIT_SUBJECT })),
    // Every method of the route.
    ok("HEAD with a valid token reaches the route", bearer(valid), {
      method: "HEAD",
      body: undefined,
      hint: "a HEAD request with a valid token must reach the route, as a GET does",
    }),
    ...(["OPTIONS", "POST", "PUT", "PATCH", "DELETE"] as const).map((method) =>
      ok(`${method} with a valid token reaches the route`, bearer(valid), {
        method,
        hint: `a ${method} request with a valid token must reach the route, as a GET does: mount the route under test for every method`,
      }),
    ),
    ...(["HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"] as const).map((method) =>
      refused(`${method} without a token`, [], 401, "ERR_BEARER_MISSING", {
        method,
        ...(method === "HEAD" ? { body: undefined } : {}),
        hint: HINT_METHODS,
      }),
    ),
    // A body: the request is refused before the framework reads or parses it, so that a caller without a
    // token learns nothing from the route's content types and costs no parsing.
    refused(
      "POST without a token, with a body of a type the server cannot parse: refused before the body is parsed",
      [["content-type", "application/x-unknown"]],
      401,
      "ERR_BEARER_MISSING",
      { method: "POST", requestBody: "an order in a format that no parser knows", hint: HINT_BODY },
    ),
    refused(
      "POST without a token, with JSON that does not parse: refused before the body is parsed",
      [["content-type", "application/json"]],
      401,
      "ERR_BEARER_MISSING",
      { method: "POST", requestBody: '{"order": 1, "note": "cut off in the middle', hint: HINT_BODY },
    ),
    // A value put where the adapter keeps its result, by code that runs before it.
    ok("a value planted before the adapter, then a valid token: the verified token replaces it", bearer(valid), {
      plant,
      hint: HINT_PLANTED,
    }),
    refused("a value planted before the adapter, then no token: it is removed", [], 401, "ERR_BEARER_MISSING", {
      plant,
      hint: HINT_PLANTED,
    }),
    malformed("a value planted before the adapter, then a malformed header: it is removed", "Bearer a b", {
      plant,
      hint: HINT_PLANTED,
    }),
    refused(
      "a value planted before the adapter, then an expired token: it is removed",
      bearer(expired),
      401,
      "ERR_JWT_EXPIRED",
      {
        plant,
        hint: HINT_PLANTED,
      },
    ),
    scope("a value planted before the adapter, then a token without the scope: it is removed", withoutScope, {
      plant,
      hint: HINT_PLANTED,
    }),
    // Last, since it takes the keys offline for a moment: the issuer's JWK Set cannot be fetched.
    refused("a JWK Set outage", bearer(valid), 503, "ERR_JWKS_UNAVAILABLE", {
      outage: true,
      hint: "when the keys cannot be fetched, auth.failure(error) is a 503 with Retry-After: answer it as it is",
    }),
  ];
  return Object.freeze(
    specs.map((spec) => {
      const frozen: CaseSpec = Object.freeze({
        ...spec,
        headers: Object.freeze(spec.headers.map((h) => Object.freeze([...h] as const))),
      });
      const item: AdapterCase = Object.freeze({
        name: spec.name,
        request: requestOf(frozen),
        status: spec.status,
        headers: Object.freeze({ ...spec.expectHeaders }),
        body: spec.body,
        code: spec.code,
      });
      caseSpecs.set(item, { state, spec: frozen });
      return item;
    }),
  );
}

/** A copy of a case's request, for `send`. */
function requestOf(spec: CaseSpec): AdapterRequest {
  return {
    method: spec.method,
    path: spec.path,
    headers: spec.headers.map(([name, value]): [string, string] => [name, value]),
    ...(spec.plant === undefined ? {} : { plant: spec.plant }),
    ...(spec.requestBody === undefined ? {} : { body: spec.requestBody }),
  };
}

/** Changes one character of the signature. */
function tamperSignature(token: string): string {
  const [header, payload, signature = ""] = token.split(".");
  return `${header}.${payload}.${signature.startsWith("A") ? "B" : "A"}${signature.slice(1)}`;
}

const CHECK_OPTIONS = ["fixture", "send", "cases"] as const;
const CHECK_HINTS: Readonly<Record<string, string>> = {
  adapter: "did you mean send (a function that sends one request to the route under test)?",
  request: "did you mean send (a function that sends one request to the route under test)?",
  only: "did you mean cases (cases from adapterCases(fixture))?",
  skip: "every case applies to every adapter; to run some of them, pass cases from adapterCases(fixture)",
};

/**
 * Sends every case (or `cases`) through `send`, one at a time, and checks
 * each answer: the status; `WWW-Authenticate`, `Cache-Control: no-store`
 * and `Retry-After` exactly; the body (`{ user: fixture.subject }` when
 * the route ran, otherwise the generic refusal body, which says nothing
 * about why and repeats nothing of the request); the code `onError`
 * received; and, where a value was planted, that the adapter replaced or
 * removed it. Resolves to a report and never rejects because a case failed:
 * assert `report.ok` with your test runner. Rejects with
 * `ERR_INVALID_ARGUMENT` if the options are wrong.
 */
export async function checkAdapter(given: CheckAdapterOptions): Promise<AdapterReport> {
  if (typeof given !== "object" || given === null) {
    invalidArgument(
      "checkAdapter needs { fixture, send }: the fixture the adapter under test was built from, and a function " +
        "that sends one request to it and resolves to { status, headers, body }",
    );
  }
  knownOptions(given, CHECK_OPTIONS, "options", "ERR_INVALID_ARGUMENT", CHECK_HINTS);
  const { fixture, send, cases } = given; // read once
  const state = fixtureState(fixture, "options.fixture");
  if (typeof send !== "function") {
    invalidArgument(
      "options.send must be a function that sends one request to the route under test and resolves to " +
        "{ status, headers, body }",
    );
  }
  let chosen: CaseSpec[] | undefined;
  if (cases !== undefined) {
    if (!Array.isArray(cases) || cases.length === 0) {
      invalidArgument("options.cases must be a non-empty array of cases from adapterCases(fixture), or left out");
    }
    chosen = cases.map((item: unknown, index) => {
      const known = typeof item === "object" && item !== null ? caseSpecs.get(item) : undefined;
      if (known === undefined || known.state !== state) {
        invalidArgument(
          `options.cases[${index}] is not a case that adapterCases(fixture) made for this fixture; pass the cases ` +
            "as it returned them, unchanged",
        );
      }
      return known.spec;
    });
  }
  if (state.checking) {
    invalidArgument(
      "checkAdapter is already running with this fixture, and the codes onError receives could not be told apart; " +
        "await one check before the next, or make a fixture (and an adapter) per concurrent test",
    );
  }
  state.checking = true; // before the first await, so that a second check started at once is refused
  const results: AdapterCaseResult[] = [];
  let specs: CaseSpec[];
  try {
    specs = chosen ?? (await adapterCases(fixture)).map((item) => caseSpecs.get(item)?.spec as CaseSpec);
    for (const spec of specs) results.push(await runCase(state, spec, send));
  } finally {
    state.checking = false;
  }
  const failed = results.filter((result) => !result.ok);
  const lines = results.map((result, index) =>
    result.ok
      ? `ok   ${result.name}`
      : `FAIL ${result.name}: ${result.problems.join("; ")}. ${capitalized(specs[index]?.hint ?? "")}`,
  );
  return Object.freeze({
    ok: failed.length === 0,
    results: Object.freeze(results),
    failed: Object.freeze(failed),
    summary: [`adapter kit: ${results.length - failed.length} of ${results.length} cases passed`, ...lines].join("\n"),
  });
}

async function runCase(
  state: FixtureState,
  spec: CaseSpec,
  send: (request: AdapterRequest) => AdapterAnswer | Promise<AdapterAnswer>,
): Promise<AdapterCaseResult> {
  const problems: string[] = [];
  if (spec.outage) {
    // The cached set is past its 300 seconds, and the endpoint fails.
    state.down = true;
    state.now += 301_000;
  }
  state.errors.length = 0;
  let given: unknown;
  let threw = false;
  try {
    given = await send(requestOf(spec));
  } catch (error) {
    threw = true;
    problems.push(`send threw (${describe(error)}); it must resolve to the answer, whatever its status`);
  } finally {
    if (spec.outage) {
      state.down = false;
      state.now += 31_000; // past the cool-down, so the next request fetches again
    }
  }
  const codes = Object.freeze(state.errors.map((error) => error.code));
  if (threw)
    return Object.freeze({ name: spec.name, ok: false, problems: Object.freeze(problems), answer: undefined, codes });
  const answer = normalize(given);
  if (answer === undefined) {
    problems.push("send must resolve to { status, headers, body }, with status a number");
    return Object.freeze({ name: spec.name, ok: false, problems: Object.freeze(problems), answer: undefined, codes });
  }

  if (answer.status !== spec.status) {
    problems.push(`answered ${answer.status}, expected ${spec.status}`);
  }
  const expectedCodes = spec.code === null ? [] : [spec.code];
  if (codes.length !== expectedCodes.length || codes.some((code, i) => code !== expectedCodes[i])) {
    const received = codes.length === 0 ? "nothing" : codes.join(", ");
    problems.push(
      `onError received ${received}, expected ${spec.code ?? "nothing"}` +
        (codes.includes("ERR_JWT_TEST_TOKEN") || (codes.length === 0 && answer.status === spec.status)
          ? " (build the adapter from fixture.authenticatorOptions(), and keep its onError)"
          : ""),
    );
  }
  for (const [name, value] of Object.entries(spec.expectHeaders)) {
    const actual = answer.headers[name];
    if (value === null && actual !== undefined)
      problems.push(`sent ${name}: ${actual}, which this answer must not have`);
    if (value !== null && actual !== value) {
      problems.push(`sent ${actual === undefined ? `no ${name}` : `${name}: ${actual}`}, expected ${name}: ${value}`);
    }
  }
  if (spec.body !== undefined && !sameJson(answer.body, spec.body)) {
    problems.push(`answered the body ${shown(answer.body)}, expected ${JSON.stringify(spec.body)}`);
  }
  if (spec.code !== null) {
    // Nothing in a refusal says why, and nothing of the request comes back.
    const everything = JSON.stringify({
      status: answer.status,
      headers: answer.headers,
      body: answer.body ?? null,
    }).toLowerCase();
    const leaked = LEAKS.filter((word) => everything.includes(word));
    if (leaked.length > 0) {
      problems.push(
        `the answer says why (${leaked.map((word) => JSON.stringify(word)).join(", ")}); a refusal must not`,
      );
    }
    // What the client sent: its header values (but its Content-Type, which an answer may well share) and its body.
    const sent = [
      ...spec.headers.filter(([name]) => name !== "content-type").map(([, value]) => value),
      ...(spec.requestBody === undefined ? [] : [spec.requestBody]),
    ];
    if (
      sent.some((value) => {
        for (let i = 0; i + 16 <= value.length; i += 16) {
          if (everything.includes(value.slice(i, i + 16).toLowerCase())) return true;
        }
        return false;
      })
    ) {
      problems.push(
        "the answer repeats part of the request (a header or the body); a refusal must not echo the request",
      );
    }
  }
  if (spec.plant !== undefined) {
    if (!answer.reportedAuth) {
      problems.push(
        "send did not report auth: for a request with plant, put request.plant where the adapter keeps its result " +
          "before it runs, and resolve with { ..., auth } holding what is there once the answer is written",
      );
    } else if (spec.code === null) {
      const sub = (answer.auth as { claims?: { sub?: unknown } } | null | undefined)?.claims?.sub;
      if (answer.auth === spec.plant || sub !== KIT_SUBJECT) {
        problems.push(
          `after a valid token, auth must be the verified token (claims.sub ${JSON.stringify(KIT_SUBJECT)}), not the planted value`,
        );
      }
    } else if (answer.auth !== undefined && answer.auth !== null) {
      problems.push(
        answer.auth === spec.plant
          ? "the value planted before the adapter survived the refusal"
          : "auth holds a value after a refusal",
      );
    }
  }
  return Object.freeze({
    name: spec.name,
    ok: problems.length === 0,
    problems: Object.freeze(problems),
    answer: Object.freeze({
      status: answer.status,
      headers: answer.headers,
      body: answer.body,
      ...(answer.reportedAuth ? { auth: answer.auth } : {}),
    }),
    codes,
  });
}

/** An answer with lower-case header names, and a text body parsed if it is JSON; `undefined` if it is no answer. */
function normalize(given: unknown):
  | {
      status: number;
      headers: Readonly<Record<string, string>>;
      body: unknown;
      auth: unknown;
      reportedAuth: boolean;
    }
  | undefined {
  if (typeof given !== "object" || given === null) return undefined;
  const { status, headers, body } = given as { status?: unknown; headers?: unknown; body?: unknown };
  if (typeof status !== "number") return undefined;
  const record: Record<string, string> = {};
  const add = (name: string, value: unknown) => {
    if (value === undefined || value === null) return;
    const text = Array.isArray(value) ? value.map(String).join(", ") : String(value);
    const key = name.toLowerCase();
    record[key] = Object.hasOwn(record, key) ? `${record[key]}, ${text}` : text;
  };
  if (typeof headers === "object" && headers !== null) {
    const each = (headers as { forEach?: unknown }).forEach;
    if (typeof each === "function" && !Array.isArray(headers)) {
      // A Fetch Headers (or a Map): forEach(value, name).
      (each as (callback: (value: unknown, name: unknown) => void) => void).call(headers, (value, name) =>
        add(String(name), value),
      );
    } else {
      for (const [name, value] of Object.entries(headers)) add(name, value);
    }
  }
  return {
    status,
    headers: Object.freeze(record),
    body: parsedBody(body),
    auth: (given as { auth?: unknown }).auth,
    reportedAuth: Object.hasOwn(given, "auth"),
  };
}

function parsedBody(body: unknown): unknown {
  const text = body instanceof Uint8Array ? decoder.decode(body) : body;
  if (text === undefined || text === "") return null;
  if (typeof text !== "string") return text;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

function capitalized(text: string): string {
  return `${text.slice(0, 1).toUpperCase()}${text.slice(1)}`;
}

function sameJson(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== "object" || typeof b !== "object" || a === null || b === null) return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  const left = a as Record<string, unknown>;
  const right = b as Record<string, unknown>;
  const keys = Object.keys(left);
  return (
    keys.length === Object.keys(right).length &&
    keys.every((key) => Object.hasOwn(right, key) && sameJson(left[key], right[key]))
  );
}

function shown(body: unknown): string {
  const text = typeof body === "string" ? JSON.stringify(body) : (JSON.stringify(body) ?? String(body));
  return text.length > 120 ? `${text.slice(0, 120)}...` : text;
}
