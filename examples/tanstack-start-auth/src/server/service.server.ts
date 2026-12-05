// Step 3b: a separate "orders" service. It knows nothing about sessions or
// cookies: it receives an ML-DSA access token in `Authorization: Bearer` and
// verifies it against the issuer's published JWK Set, with an explicit
// algorithm allow-list, issuer, audience and token type. This is the
// service-to-service path, and what a resource server in another process
// (or another company) would run.

import { type JwkSet, type JwsAlgorithm, jwt, LatticegateError } from "latticegate";

export interface OrdersServiceOptions {
  readonly issuer: string;
  readonly audience: string;
  /** The algorithms this service accepts, from the policy profile. Never from the token. */
  readonly algorithms: readonly JwsAlgorithm[];
  /**
   * Fetches the issuer's JWK Set from its configured URL. Pass `signal` on to
   * `fetch`: it aborts after `fetchTimeoutMs`, and the service stops waiting
   * then in any case.
   */
  readonly fetchJwks: (signal: AbortSignal) => Promise<JwkSet>;
  /** How long one JWK Set fetch may take. Default: 5 seconds. */
  readonly fetchTimeoutMs?: number;
}

/** A cached JWK Set is used for five minutes, then fetched again. */
export const JWKS_MAX_AGE_MS = 5 * 60_000;
/** At most one fetch every 30 seconds, whatever the requests say, and failed fetches count. */
export const JWKS_MIN_REFRESH_MS = 30_000;

export function createOrdersService(options: OrdersServiceOptions) {
  const timeoutMs = options.fetchTimeoutMs ?? 5_000;

  // JWK Set cache. Three rules keep the issuer safe from this service:
  // 1. One fetch at a time: concurrent requests share the fetch in flight.
  // 2. At most one fetch every 30 seconds, counted from when the fetch
  //    started, so that tokens with made-up key IDs (which an attacker
  //    controls) or an issuer that is down cannot make us fetch in a loop.
  // 3. Every fetch has a timeout, so a hanging issuer cannot hang requests.
  // A token that names an unknown key triggers an early fetch (rules 1 and 2
  // still apply): that is what a key rotation looks like from here. When the
  // cache is older than five minutes and the last fetch failed, requests fail
  // with 503 rather than trusting a key set the issuer may have changed.
  let cached: { jwks: JwkSet; fetchedAt: number } | undefined;
  let inflight: Promise<JwkSet> | undefined;
  let lastAttempt = Number.NEGATIVE_INFINITY;
  let lastError: unknown;

  const fetchOnce = (): Promise<JwkSet> => {
    lastAttempt = Date.now();
    const signal = AbortSignal.timeout(timeoutMs);
    const timedOut = new Promise<never>((_, reject) => {
      signal.addEventListener("abort", () => reject(new Error(`JWK Set fetch took longer than ${timeoutMs} ms`)));
    });
    inflight = Promise.race([options.fetchJwks(signal), timedOut])
      .then((jwks) => {
        cached = { jwks, fetchedAt: Date.now() };
        lastError = undefined;
        return jwks;
      })
      .catch((error: unknown) => {
        lastError = error;
        throw error;
      })
      .finally(() => {
        inflight = undefined;
      });
    return inflight;
  };

  /** The JWK Set to verify with. `unknownKey`: a token named a key the cached set does not have. */
  const jwks = async (unknownKey: boolean): Promise<JwkSet> => {
    if (inflight !== undefined) return inflight;
    const now = Date.now();
    const fresh = cached !== undefined && now - cached.fetchedAt <= JWKS_MAX_AGE_MS ? cached.jwks : undefined;
    if (fresh !== undefined && !unknownKey) return fresh;
    if (now - lastAttempt < JWKS_MIN_REFRESH_MS) {
      if (fresh !== undefined) return fresh;
      throw lastError ?? new Error("the JWK Set is not available yet");
    }
    return fetchOnce();
  };

  const verify = async (token: string, keys: JwkSet) =>
    jwt.verify(token, keys, {
      algorithms: options.algorithms,
      issuer: options.issuer,
      audience: options.audience,
      typ: "at+jwt", // an ID token or another kind of JWT is not an access token (RFC 8725, Section 3.11)
    });

  return {
    async handle(request: Request): Promise<Response> {
      const match = /^Bearer ([A-Za-z0-9._~+/-]+=*)$/i.exec(request.headers.get("authorization") ?? "");
      const token = match?.[1];
      if (token === undefined) {
        return problem(401, "missing_token", "Send an access token: Authorization: Bearer <token>.", {
          "WWW-Authenticate": `Bearer realm="${options.audience}"`,
        });
      }
      let keys: JwkSet;
      try {
        keys = await jwks(false);
      } catch (error) {
        // Details (URLs, statuses) go to the server log, not to the caller.
        console.error("orders service: cannot fetch the issuer's JWK Set:", error);
        return problem(
          503,
          "jwks_unavailable",
          "The service cannot reach the token issuer's public keys right now. Try again in 30 seconds.",
          { "Retry-After": String(JWKS_MIN_REFRESH_MS / 1000) },
        );
      }
      try {
        let verified: Awaited<ReturnType<typeof verify>>;
        try {
          verified = await verify(token, keys);
        } catch (error) {
          if (!(error instanceof LatticegateError && error.code === "ERR_JWT_KEY_NOT_FOUND")) throw error;
          // The issuer may have rotated its key: fetch the set again, within the limits above.
          const fresh = await jwks(true).catch(() => undefined);
          if (fresh === undefined || fresh === keys) throw error;
          verified = await verify(token, fresh);
        }
        return Response.json({
          service: options.audience,
          subject: verified.claims.sub ?? null,
          verifiedWith: { algorithm: verified.algorithm, keyId: verified.keyId, postQuantum: verified.postQuantum },
          orders: [
            { id: "ord_1001", item: "Lattice-shaped paperweight", total: "12.00 EUR" },
            { id: "ord_1002", item: "Copy of FIPS 204, annotated", total: "0.00 EUR" },
          ],
        });
      } catch (error) {
        if (error instanceof LatticegateError && ["malformed", "policy", "signature"].includes(error.kind)) {
          // RFC 6750, Section 3.1: invalid_token. The code says which check failed.
          return problem(401, error.code, error.message, {
            "WWW-Authenticate": `Bearer realm="${options.audience}", error="invalid_token"`,
          });
        }
        throw error;
      }
    },
  };
}

/** A JSON error response with a stable `code` and a message that says what to do. */
export function problem(status: number, code: string, message: string, headers: Record<string, string> = {}) {
  return Response.json({ error: { status, code, message } }, { status, headers });
}
