// The requests every protected route must answer correctly, shared by the
// tests of latticegate/auth and of each framework adapter. Each case names
// the Authorization header field(s) sent, the status and WWW-Authenticate
// expected, and the code onError must receive.

import { expect } from "vitest";
import { jwk, jwt, type LatticegateError } from "../dist/node.js";
import { expectSafeAdvice } from "./advice.js";
import { AUDIENCE, classicalToken, type fixture, ISSUER, tamper, unknownKidToken } from "./kit-helpers.js";

export interface Case {
  readonly name: string;
  /** Header fields in order; repeated names are sent as separate fields where the transport allows it. */
  readonly headers: readonly (readonly [string, string])[];
  readonly status: number;
  readonly code: string | null;
  readonly wwwAuthenticate?: string | null;
  /** A query string for the URL (tokens there must be ignored). */
  readonly query?: string;
  /** Make the JWK Set endpoint fail (and the cached set stale) before sending. */
  readonly outage?: boolean;
}

export type Fixture = Awaited<ReturnType<typeof fixture>>;

/** An authentication answer as a test sees it, whatever the framework. */
export interface Answer {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: unknown;
}

export const SCOPES = ["orders:read"] as const;

export async function cases(f: Fixture): Promise<Case[]> {
  const valid = await f.issuer.sign({ sub: "alice", scope: "orders:read orders:write" });
  const now = Math.floor(Date.now() / 1000);
  const attacker = await jwk.generate("ML-DSA-65");
  const bearer = (token: string) => [["authorization", `Bearer ${token}`]] as const;
  const invalid = 'Bearer error="invalid_token"';
  const invalidRequest = 'Bearer error="invalid_request"';
  return [
    { name: "a valid token", headers: bearer(valid), status: 200, code: null },
    { name: "scheme in lower case", headers: [["authorization", `bearer ${valid}`]], status: 200, code: null },
    { name: "scheme in upper case", headers: [["authorization", `BEARER ${valid}`]], status: 200, code: null },
    { name: "scheme in mixed case", headers: [["authorization", `BeArEr ${valid}`]], status: 200, code: null },
    {
      name: "several spaces after the scheme",
      headers: [["authorization", `Bearer   ${valid}`]],
      status: 200,
      code: null,
    },
    {
      name: "no Authorization header",
      headers: [],
      status: 401,
      code: "ERR_BEARER_MISSING",
      wwwAuthenticate: "Bearer",
    },
    {
      name: "another scheme (Basic)",
      headers: [["authorization", "Basic YWxpY2U6c2VjcmV0"]],
      status: 401,
      code: "ERR_BEARER_MISSING",
      wwwAuthenticate: "Bearer",
    },
    {
      name: "no space after the scheme",
      headers: [["authorization", `Bearer${valid}`]],
      status: 401,
      code: "ERR_BEARER_MISSING",
      wwwAuthenticate: "Bearer",
    },
    {
      name: "a token in the query string only",
      headers: [],
      query: `?access_token=${valid}`,
      status: 401,
      code: "ERR_BEARER_MISSING",
      wwwAuthenticate: "Bearer",
    },
    {
      name: "two Authorization headers",
      headers: [...bearer(valid), ...bearer(valid)],
      status: 400,
      code: "ERR_BEARER_MULTIPLE",
      wwwAuthenticate: invalidRequest,
    },
    {
      name: "two credentials in one header",
      headers: [["authorization", `Basic YWxpY2U6c2VjcmV0, Bearer ${valid}`]],
      status: 400,
      code: "ERR_BEARER_MULTIPLE",
      wwwAuthenticate: invalidRequest,
    },
    {
      name: "Bearer without a token",
      headers: [["authorization", "Bearer"]],
      status: 400,
      code: "ERR_BEARER_MALFORMED",
      wwwAuthenticate: invalidRequest,
    },
    {
      name: "Bearer followed by spaces only",
      headers: [["authorization", "Bearer    "]],
      status: 400,
      code: "ERR_BEARER_MALFORMED",
      wwwAuthenticate: invalidRequest,
    },
    {
      name: "whitespace inside the token",
      headers: [["authorization", `Bearer ${valid.slice(0, 100)} ${valid.slice(100)}`]],
      status: 400,
      code: "ERR_BEARER_MALFORMED",
      wwwAuthenticate: invalidRequest,
    },
    {
      name: "a comma inside the token",
      headers: [["authorization", `Bearer ${valid.slice(0, 100)},${valid.slice(100)}`]],
      status: 400,
      code: "ERR_BEARER_MALFORMED",
      wwwAuthenticate: invalidRequest,
    },
    {
      name: "a tab between Bearer and the token",
      headers: [["authorization", `Bearer\t${valid}`]],
      status: 400,
      code: "ERR_BEARER_MALFORMED",
      wwwAuthenticate: invalidRequest,
    },
    {
      name: "bytes that are not visible ASCII",
      headers: [["authorization", `Bearer ${valid.slice(0, 50)}\u00e9${valid.slice(50)}`]],
      status: 400,
      code: "ERR_BEARER_MALFORMED",
      wwwAuthenticate: invalidRequest,
    },
    {
      name: "a byte that is not visible ASCII in the scheme (checked before the scheme)",
      headers: [["authorization", `Bearer\u00e9 ${valid}`]],
      status: 400,
      code: "ERR_BEARER_MALFORMED",
      wwwAuthenticate: invalidRequest,
    },
    {
      name: "padding in the middle of the token",
      headers: [["authorization", `Bearer ${valid.slice(0, 50)}=${valid.slice(50)}`]],
      status: 400,
      code: "ERR_BEARER_MALFORMED",
      wwwAuthenticate: invalidRequest,
    },
    {
      name: "not a JWT",
      headers: bearer("abc"),
      status: 401,
      code: "ERR_JWT_MALFORMED",
      wwwAuthenticate: invalid,
    },
    {
      name: "a tampered signature",
      headers: bearer(tamper(valid)),
      status: 401,
      code: "ERR_JWT_SIGNATURE_INVALID",
      wwwAuthenticate: invalid,
    },
    {
      name: "the wrong audience",
      headers: bearer(
        await jwt.sign({ iss: ISSUER, sub: "alice", aud: "billing-api", scope: "orders:read" }, f.privateKey, {
          type: "at+jwt",
        }),
      ),
      status: 401,
      code: "ERR_JWT_AUDIENCE_MISMATCH",
      wwwAuthenticate: invalid,
    },
    {
      name: "the wrong issuer",
      headers: bearer(
        await jwt.sign({ iss: "https://evil.example", sub: "alice", aud: AUDIENCE, scope: "orders:read" }, attacker, {
          type: "at+jwt",
        }),
      ),
      status: 401,
      code: "ERR_JWT_UNKNOWN_ISSUER",
      wwwAuthenticate: invalid,
    },
    {
      name: "our issuer's name, a key it never published",
      headers: bearer(await unknownKidToken()),
      status: 401,
      code: "ERR_JWT_KEY_NOT_FOUND",
      wwwAuthenticate: invalid,
    },
    {
      name: "an expired token",
      headers: bearer(
        await f.issuer.sign({ sub: "alice", scope: "orders:read" }, { currentDate: new Date((now - 3600) * 1000) }),
      ),
      status: 401,
      code: "ERR_JWT_EXPIRED",
      wwwAuthenticate: invalid,
    },
    ...["RS256", "ES256", "none", "HS256"].map((alg) => ({
      name: `classical alg ${alg}`,
      headers: bearer(classicalToken(alg, f.issuer.keyId)),
      status: 401,
      code: "ERR_JWT_ALGORITHM_NOT_ALLOWED",
      wwwAuthenticate: invalid,
    })),
    {
      name: "ML-DSA-87, outside the default pq-web allow-list",
      headers: bearer(await unknownKidToken("ML-DSA-87")),
      status: 401,
      code: "ERR_JWT_ALGORITHM_NOT_ALLOWED",
      wwwAuthenticate: invalid,
    },
    {
      name: "not an access token (typ JWT)",
      headers: bearer(await jwt.sign({ iss: ISSUER, sub: "alice", aud: AUDIENCE, scope: "orders:read" }, f.privateKey)),
      status: 401,
      code: "ERR_JWT_TYPE_MISMATCH",
      wwwAuthenticate: invalid,
    },
    {
      name: "a missing scope",
      headers: bearer(await f.issuer.sign({ sub: "alice", scope: "orders:write" })),
      status: 403,
      code: "ERR_INSUFFICIENT_SCOPE",
      wwwAuthenticate: 'Bearer error="insufficient_scope", scope="orders:read"',
    },
    {
      name: "a scope that only starts like the required one",
      headers: bearer(await f.issuer.sign({ sub: "alice", scope: "orders:readx Orders:Read" })),
      status: 403,
      code: "ERR_INSUFFICIENT_SCOPE",
      wwwAuthenticate: 'Bearer error="insufficient_scope", scope="orders:read"',
    },
    {
      name: "no scope claim",
      headers: bearer(await f.issuer.sign({ sub: "alice" })),
      status: 403,
      code: "ERR_INSUFFICIENT_SCOPE",
      wwwAuthenticate: 'Bearer error="insufficient_scope", scope="orders:read"',
    },
    {
      name: "a JWK Set outage",
      headers: bearer(valid),
      status: 503,
      code: "ERR_JWKS_UNAVAILABLE",
      wwwAuthenticate: null,
      outage: true,
    },
  ];
}

const BODIES: Readonly<Record<number, unknown>> = {
  400: { error: "invalid_request", message: "Bad request." },
  401: { error: "invalid_token", message: "The access token is not valid." },
  403: { error: "insufficient_scope", message: "The access token does not allow this request." },
  503: { error: "temporarily_unavailable", message: "Try again later." },
};

/**
 * Runs every case through `send` and checks the answer: status, the exact
 * WWW-Authenticate, Retry-After for 503, a generic body that names no
 * reason, and the code onError received.
 */
export async function runCases(
  f: Fixture,
  send: (headers: readonly (readonly [string, string])[], query: string) => Promise<Answer>,
  errors: LatticegateError[],
): Promise<number> {
  let checked = 0;
  for (const c of await cases(f)) {
    if (c.outage) {
      f.endpoint.answer = () => new Response("down", { status: 502 });
      f.time.advance(301);
    }
    errors.length = 0;
    const answer = await send(c.headers, c.query ?? "");
    const label = `${c.name}: ${JSON.stringify(answer)}`;
    expect(answer.status, label).toBe(c.status);
    if (c.status === 200) {
      expect(answer.body, label).toEqual({ user: "alice" });
      expect(errors, label).toEqual([]);
    } else {
      expect(
        errors.map((e) => e.code),
        label,
      ).toEqual([c.code]);
      const expectedBody =
        c.code === "ERR_BEARER_MISSING"
          ? { error: "unauthorized", message: "Authentication required." }
          : BODIES[c.status];
      expect(answer.body, label).toEqual(expectedBody);
      expect(answer.headers["www-authenticate"] ?? null, label).toBe(c.wwwAuthenticate ?? null);
      expect(answer.headers["cache-control"], label).toBe("no-store");
      if (c.status === 503) expect(answer.headers["retry-after"], label).toBe("30");
      // Nothing in the answer says why: no code, no message, no detail.
      const everything = JSON.stringify(answer).toLowerCase();
      for (const leak of [
        "err_",
        "audience",
        "expired",
        "signature",
        "issuer",
        "kid",
        "jwks",
        "fetch",
        "502",
        "evil",
      ]) {
        expect(everything, `${c.name} leaks ${leak}`).not.toContain(leak);
      }
      expect(errors[0]?.message.length ?? 0).toBeGreaterThan(20);
      expectSafeAdvice(errors[0]?.message ?? "");
      // Nothing the client sent comes back: no 16-character piece of any header value.
      for (const [, value] of c.headers) {
        for (let i = 0; i + 16 <= value.length; i += 16) {
          expect(everything, `${c.name} echoes the request`).not.toContain(value.slice(i, i + 16).toLowerCase());
        }
      }
    }
    if (c.outage) {
      f.endpoint.answer = undefined;
      f.time.advance(31);
    }
    checked += 1;
  }
  return checked;
}
