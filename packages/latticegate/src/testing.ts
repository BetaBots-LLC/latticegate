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
 * @module
 */

import "#platform";
import { configurationError, invalidArgument, LatticegateError } from "./errors.js";
import { base64url, fromBase64url, randomBytes } from "./http.js";
import { createIssuer, type Issuer, jwksHeaders } from "./issuer.js";
import { generate, type JwkSet, type JwsAlgorithm } from "./jwk.js";
import { createRemoteJwkSet } from "./jwks.js";
import type { JwtClaims } from "./jwt.js";
import { isLoopback } from "./keycache.js";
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
  const allow = options.dangerouslyAllowOutsideTests;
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
