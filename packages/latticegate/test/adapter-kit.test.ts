// The adapter kit of latticegate/testing itself: a reference adapter (the
// three calls of the "any framework" recipe) passes every case, and each
// kind of broken adapter fails the cases that are there to catch it, with a
// problem that says what is wrong. A runner that passed everything would
// pass the repository's own adapters too; these tests are what show it
// does not.

import { afterEach, describe, expect, it, vi } from "vitest";
import { type AuthenticatorOptions, createAuthenticator } from "../dist/auth.js";
import { jwt, type LatticegateError } from "../dist/node.js";
import {
  type AdapterAnswer,
  type AdapterFixture,
  type AdapterRequest,
  adapterCases,
  checkAdapter,
  createAdapterFixture,
} from "../dist/testing.js";
import { BODY_CASES, KIT_CASES, rejects } from "./kit-helpers.js";

afterEach(() => {
  vi.unstubAllEnvs();
});

/** What a broken adapter does differently from the reference. */
interface Flaws {
  /** Reads the first Authorization field only. */
  firstFieldOnly?: boolean;
  /** Falls back to ?access_token= when there is no header. */
  queryToken?: boolean;
  /** Lets every method but GET and HEAD through without a check. */
  getOnly?: boolean;
  /** Leaves a planted value in place when it refuses. */
  keepsPlanted?: boolean;
  /**
   * Parses the body before the check, as Fastify does before a preHandler:
   * 415 for a content type it has no parser for, 400 for JSON that does not parse.
   */
  parsesBodyFirst?: boolean;
  /** Changes the refusal before it is sent. */
  refusal?: (answer: { status: number; headers: Record<string, string>; body: Record<string, unknown> }) => void;
}

/**
 * The reference adapter: create the authenticator once, authenticate the
 * request, answer a refusal with auth.failure(error). Its "place for the
 * result" is a variable per request, planted with request.plant.
 */
function adapter(options: AuthenticatorOptions, flaws: Flaws = {}) {
  const auth = createAuthenticator(options);
  return async (request: AdapterRequest): Promise<AdapterAnswer> => {
    let slot: unknown = request.plant;
    if (flaws.getOnly && request.method !== "GET" && request.method !== "HEAD") {
      return { status: 200, headers: {}, body: { user: null }, auth: slot };
    }
    if (flaws.parsesBodyFirst && request.body !== undefined) {
      const json = { "content-type": "application/json" };
      if (new Headers(request.headers).get("content-type") !== "application/json") {
        return { status: 415, headers: json, body: { error: "Unsupported Media Type" }, auth: slot };
      }
      try {
        JSON.parse(request.body);
      } catch {
        return { status: 400, headers: json, body: { error: "Bad Request" }, auth: slot };
      }
    }
    let headers: Headers | Record<string, string> = new Headers(request.headers);
    if (flaws.firstFieldOnly) {
      const first = request.headers.find(([name]) => name === "authorization");
      headers = first === undefined ? {} : { authorization: first[1] };
    }
    if (flaws.queryToken && !request.headers.some(([name]) => name === "authorization")) {
      const token = new URL(request.path, "http://localhost").searchParams.get("access_token");
      if (token !== null) headers = { authorization: `Bearer ${token}` };
    }
    try {
      const result = await auth.authenticate(headers);
      slot = result;
      return { status: 200, headers: {}, body: { user: result.claims.sub }, auth: slot };
    } catch (error) {
      if (!flaws.keepsPlanted) slot = undefined;
      const failure = auth.failure(error);
      const answer = { status: failure.status, headers: { ...failure.headers }, body: { ...failure.body } };
      flaws.refusal?.(answer);
      return { ...answer, auth: slot };
    }
  };
}

const failedNames = async (fixture: AdapterFixture, send: (request: AdapterRequest) => Promise<AdapterAnswer>) => {
  const report = await checkAdapter({ fixture, send });
  expect(report.ok).toBe(false);
  expect(report.summary).toMatch(new RegExp(`^adapter kit: ${KIT_CASES - report.failed.length} of ${KIT_CASES} `));
  return { report, names: report.failed.map((result) => result.name) };
};

describe("the cases", () => {
  it("are every request of the kit, each with the answer it must get", async () => {
    const fixture = await createAdapterFixture();
    expect(fixture).toMatchObject({
      issuer: "https://issuer.test",
      audience: "orders-api",
      scopes: ["orders:read"],
      path: "/api/orders",
      subject: "alice",
    });
    const cases = await adapterCases(fixture);
    expect(cases).toHaveLength(KIT_CASES);
    expect(new Set(cases.map((c) => c.name)).size).toBe(KIT_CASES);
    const byName = Object.fromEntries(cases.map((c) => [c.name, c]));
    expect(byName["a valid token"]).toMatchObject({ status: 200, code: null, body: { user: "alice" }, headers: {} });
    expect(byName["two Authorization headers"]).toMatchObject({
      status: 400,
      code: "ERR_BEARER_MULTIPLE",
      headers: { "www-authenticate": 'Bearer error="invalid_request"', "cache-control": "no-store" },
      body: { error: "invalid_request", message: "Bad request." },
    });
    expect(byName["two Authorization headers"]?.request.headers.map(([name]) => name)).toEqual([
      "authorization",
      "authorization",
    ]);
    expect(byName["a token in the query string only"]?.request.path).toMatch(/^\/api\/orders\?access_token=ey/);
    expect(byName["a missing scope"]?.headers["www-authenticate"]).toBe(
      'Bearer error="insufficient_scope", scope="orders:read"',
    );
    expect(byName["a JWK Set outage"]).toMatchObject({
      status: 503,
      code: "ERR_JWKS_UNAVAILABLE",
      headers: { "www-authenticate": null, "cache-control": "no-store", "retry-after": "30" },
    });
    expect(byName["HEAD without a token"]).toMatchObject({ status: 401, body: undefined });
    expect(cases.filter((c) => c.request.plant !== undefined)).toHaveLength(5);
    expect(cases.map((c) => c.request.method).filter((m) => m !== "GET")).toEqual([
      // With a valid token: every method reaches the route.
      "HEAD",
      "OPTIONS",
      "POST",
      "PUT",
      "PATCH",
      "DELETE",
      // Without one: every method is refused.
      "HEAD",
      "OPTIONS",
      "POST",
      "PUT",
      "PATCH",
      "DELETE",
      "POST",
      "POST",
    ]);
    // The body cases: a POST without a token, with a body the server cannot parse, refused as any request without one.
    expect(cases.filter((c) => c.request.body !== undefined).map((c) => c.name)).toEqual([
      BODY_CASES.unknownType,
      BODY_CASES.invalidJson,
    ]);
    for (const [name, type] of [
      [BODY_CASES.unknownType, "application/x-unknown"],
      [BODY_CASES.invalidJson, "application/json"],
    ] as const) {
      expect(byName[name]).toMatchObject({
        status: 401,
        code: "ERR_BEARER_MISSING",
        headers: { "www-authenticate": "Bearer", "cache-control": "no-store" },
        body: { error: "unauthorized", message: "Authentication required." },
        request: { method: "POST", path: "/api/orders", headers: [["content-type", type]] },
      });
    }
    expect(() => JSON.parse(byName[BODY_CASES.invalidJson]?.request.body ?? "")).toThrow(SyntaxError);
  });

  it("are signed by the fixture, marked as test tokens, and refused by every verifier not built from it", async () => {
    const fixture = await createAdapterFixture();
    const valid = (await adapterCases(fixture))[0]?.request.headers[0]?.[1].slice("Bearer ".length) ?? "";
    expect(JSON.parse(Buffer.from(valid.split(".")[1] ?? "", "base64url").toString())).toMatchObject({
      iss: "https://issuer.test",
      aud: "orders-api",
      sub: "alice",
      latticegate_test_token: true,
    });
    const keys = await fixture.authenticatorOptions().keys.current();
    const error = await jwt
      .verify(valid, keys, { algorithms: ["ML-DSA-65"], issuer: "https://issuer.test", audience: "orders-api" })
      .catch((e: LatticegateError) => e);
    expect((error as LatticegateError).code).toBe("ERR_JWT_TEST_TOKEN");
  });
});

describe("checkAdapter", () => {
  it("passes an adapter that answers every case right, and reports each case", async () => {
    const fixture = await createAdapterFixture();
    const report = await checkAdapter({ fixture, send: adapter(fixture.authenticatorOptions()) });
    expect(report.ok, report.summary).toBe(true);
    expect(report.failed).toEqual([]);
    expect(report.results).toHaveLength(KIT_CASES);
    expect(report.results[0]).toMatchObject({
      name: "a valid token",
      ok: true,
      problems: [],
      codes: [],
      answer: { status: 200, body: { user: "alice" } },
    });
    expect(report.results.at(-1)).toMatchObject({ name: "a JWK Set outage", codes: ["ERR_JWKS_UNAVAILABLE"] });
    expect(report.summary.split("\n")).toHaveLength(KIT_CASES + 1);
    expect(report.summary).toMatch(
      new RegExp(`^adapter kit: ${KIT_CASES} of ${KIT_CASES} cases passed\nok {3}a valid token\n`),
    );
    // The same fixture again: the outage is set up and cleared each time.
    expect((await checkAdapter({ fixture, send: adapter(fixture.authenticatorOptions()) })).ok).toBe(true);
  });

  it("runs only the cases it is given, the outage among them, as one test per case would", async () => {
    const fixture = await createAdapterFixture();
    const send = adapter(fixture.authenticatorOptions());
    const cases = await adapterCases(fixture);
    for (const one of [cases.at(-1), cases[9], cases[0]]) {
      if (one === undefined) throw new Error("no case");
      const report = await checkAdapter({ fixture, send, cases: [one] });
      expect(report.results.map((r) => r.name)).toEqual([one.name]);
      expect(report.ok, report.summary).toBe(true);
    }
  });

  it("hands send a copy of the request: changing a case object changes nothing it checks", async () => {
    const fixture = await createAdapterFixture();
    const cases = await adapterCases(fixture);
    const twice = cases[9];
    if (twice === undefined) throw new Error("no case");
    expect(twice.name).toBe("two Authorization headers");
    twice.request.headers.pop(); // the public copy; the runner keeps its own
    const seen: AdapterRequest[] = [];
    const send = adapter(fixture.authenticatorOptions());
    const report = await checkAdapter({
      fixture,
      send: (request) => {
        seen.push(request);
        return send(request);
      },
      cases: [twice],
    });
    expect(report.ok).toBe(true);
    expect(seen[0]?.headers).toHaveLength(2);
    expect(seen[0]).not.toBe(twice.request);
  });

  const flawed: [string, Flaws, string[], RegExp][] = [
    [
      "reads only the first Authorization field",
      { firstFieldOnly: true },
      ["two Authorization headers"],
      /answered 200, expected 400/,
    ],
    [
      "takes a token from the query string",
      { queryToken: true },
      ["a token in the query string only"],
      /answered 200, expected 401/,
    ],
    [
      "protects GET only",
      { getOnly: true },
      ["OPTIONS without a token", "POST without a token", "PUT without a token", "PATCH without a token"],
      /answered 200, expected 401.*mount the route under test for every method/,
    ],
    [
      "leaves a planted value after a refusal",
      { keepsPlanted: true },
      [
        "a value planted before the adapter, then no token: it is removed",
        "a value planted before the adapter, then a malformed header: it is removed",
        "a value planted before the adapter, then a token without the scope: it is removed",
      ],
      /the value planted before the adapter survived the refusal.*delete req\.auth/,
    ],
    [
      "says why in the body",
      { refusal: (a) => Object.assign(a.body, { reason: "token expired" }) },
      ["an expired token", "no Authorization header", "a JWK Set outage"],
      /answered the body .*"expired".*a refusal must not/,
    ],
    [
      "drops Cache-Control",
      {
        refusal: (a) => {
          delete a.headers["cache-control"];
        },
      },
      ["no Authorization header", "a missing scope", "a JWK Set outage"],
      /sent no cache-control, expected cache-control: no-store/,
    ],
    [
      "drops Retry-After",
      {
        refusal: (a) => {
          delete a.headers["retry-after"];
        },
      },
      ["a JWK Set outage"],
      /sent no retry-after, expected retry-after: 30.*Retry-After/,
    ],
    [
      "answers 401 to every refusal",
      { refusal: (a) => Object.assign(a, { status: 401 }) },
      ["two Authorization headers", "a missing scope", "a JWK Set outage"],
      /answered 401, expected (400|403|503)/,
    ],
    [
      "parses the body before the check (Fastify's preHandler)",
      { parsesBodyFirst: true },
      [BODY_CASES.unknownType, BODY_CASES.invalidJson],
      /answered (415|400), expected 401.*Refuse a request without a valid token before the framework reads or parses its body.*Fastify: onRequest, not preHandler/,
    ],
    [
      "adds its own WWW-Authenticate to the outage",
      { refusal: (a) => Object.assign(a.headers, { "www-authenticate": a.headers["www-authenticate"] ?? "Bearer" }) },
      ["a JWK Set outage"],
      /sent www-authenticate: Bearer, which this answer must not have/,
    ],
  ];
  for (const [what, flaws, mustFail, problem] of flawed) {
    it(`fails an adapter that ${what}`, async () => {
      const fixture = await createAdapterFixture();
      const { report, names } = await failedNames(fixture, adapter(fixture.authenticatorOptions(), flaws));
      for (const name of mustFail) expect(names, report.summary).toContain(name);
      for (const name of mustFail) {
        const line = report.summary.split("\n").find((l) => l.startsWith(`FAIL ${name}:`));
        expect(line, name).toMatch(problem);
      }
      // A flaw fails only the cases it concerns: the valid token still reaches the route.
      expect(names).not.toContain("a valid token");
    });
  }

  it("fails an adapter that echoes the request in a refusal", async () => {
    const fixture = await createAdapterFixture();
    const send = async (request: AdapterRequest): Promise<AdapterAnswer> => {
      const answer = await adapter(fixture.authenticatorOptions())(request);
      if (answer.status === 200) return answer;
      return { ...answer, body: { ...(answer.body as object), got: request.body ?? request.headers[0]?.[1] ?? "" } };
    };
    const { report, names } = await failedNames(fixture, send);
    expect(names).toContain("an expired token");
    expect(names).toContain("two Authorization headers");
    const echo = "the answer repeats part of the request (a header or the body); a refusal must not echo the request";
    expect(report.failed.find((r) => r.name === "an expired token")?.problems).toContain(echo);
    expect(report.failed.find((r) => r.name === BODY_CASES.unknownType)?.problems).toContain(echo);
    // Nothing sent, nothing echoed: only the body is wrong.
    expect(report.failed.find((r) => r.name === "no Authorization header")?.problems).not.toContain(echo);
  });

  it("fails an adapter built with its own onError, and says to keep the fixture's", async () => {
    const fixture = await createAdapterFixture();
    const send = adapter({ ...fixture.authenticatorOptions(), onError: () => undefined });
    const { report, names } = await failedNames(fixture, send);
    // Every refusal fails; the twelve requests with a valid token and the scope pass.
    expect(names).toHaveLength(KIT_CASES - 12);
    expect(report.failed[0]?.problems[0]).toMatch(
      /onError received nothing, expected ERR_BEARER_MISSING \(build the adapter from fixture\.authenticatorOptions\(\), and keep its onError\)/,
    );
  });

  it("fails an adapter built from other options, whose verifier refuses the fixture's tokens", async () => {
    const fixture = await createAdapterFixture();
    const { keys: _keys, ...rest } = fixture.authenticatorOptions();
    const other = await createAdapterFixture();
    const send = adapter({ ...rest, keys: other.authenticatorOptions().keys });
    const { names } = await failedNames(fixture, send);
    expect(names).toContain("a valid token");
  });

  it("records a send that throws or resolves to something else as that case's failure, and runs the others", async () => {
    const fixture = await createAdapterFixture();
    const good = adapter(fixture.authenticatorOptions());
    const report = await checkAdapter({
      fixture,
      send: async (request) => {
        if (request.method === "PUT") throw new Error("socket hang up");
        if (request.method === "PATCH") return "200 OK" as never;
        return good(request);
      },
    });
    const threw = [expect.stringMatching(/^send threw \(socket hang up\)/)];
    const notAnAnswer = ["send must resolve to { status, headers, body }, with status a number"];
    expect(report.failed.map((r) => [r.name, r.problems])).toEqual([
      ["PUT with a valid token reaches the route", threw],
      ["PATCH with a valid token reaches the route", notAnAnswer],
      ["PUT without a token", threw],
      ["PATCH without a token", notAnAnswer],
    ]);
    expect(report.results).toHaveLength(KIT_CASES);
  });

  it("fails a planted case whose send does not report auth", async () => {
    const fixture = await createAdapterFixture();
    const good = adapter(fixture.authenticatorOptions());
    const { report, names } = await failedNames(fixture, async (request) => {
      const { auth: _auth, ...answer } = await good(request);
      return answer;
    });
    expect(names).toHaveLength(5);
    expect(report.failed[0]?.problems[0]).toMatch(/^send did not report auth/);
  });

  it("takes the answer in the shapes frameworks give it: Fetch Headers, Node.js headers, text and bytes", async () => {
    const fixture = await createAdapterFixture();
    const good = adapter(fixture.authenticatorOptions());
    let turn = 0;
    const report = await checkAdapter({
      fixture,
      send: async (request) => {
        const answer = await good(request);
        const headers = answer.headers as Record<string, string>;
        const text = JSON.stringify(answer.body);
        turn += 1;
        switch (turn % 3) {
          case 0:
            return { ...answer, headers: new Headers(headers), body: text };
          case 1:
            return {
              ...answer,
              headers: Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toUpperCase(), [v]])),
              body: new TextEncoder().encode(text),
            };
          default:
            return answer;
        }
      },
    });
    expect(report.ok, report.summary).toBe(true);
  });
});

describe("its arguments", () => {
  it("checkAdapter refuses a fixture it did not make, a send that is not a function, and unknown options", async () => {
    const fixture = await createAdapterFixture();
    const send = adapter(fixture.authenticatorOptions());
    const copy = { ...fixture };
    expect((await rejects(checkAdapter({ fixture: copy, send }), "ERR_INVALID_ARGUMENT")).message).toMatch(
      /options\.fixture must be the fixture that createAdapterFixture made/,
    );
    await rejects(checkAdapter({ fixture, send: "http://localhost" as never }), "ERR_INVALID_ARGUMENT");
    await rejects(checkAdapter(undefined as never), "ERR_INVALID_ARGUMENT");
    expect(
      (await rejects(checkAdapter({ fixture, send, skip: ["a JWK Set outage"] } as never), "ERR_INVALID_ARGUMENT"))
        .message,
    ).toMatch(/every case applies to every adapter/);
    await rejects(adapterCases({} as never), "ERR_INVALID_ARGUMENT");
  });

  it("checkAdapter runs one check at a time per fixture", async () => {
    const fixture = await createAdapterFixture();
    const send = adapter(fixture.authenticatorOptions());
    const first = checkAdapter({ fixture, send });
    const error = await rejects(checkAdapter({ fixture, send }), "ERR_INVALID_ARGUMENT");
    expect(error.message).toMatch(/already running with this fixture/);
    expect((await first).ok).toBe(true);
    expect((await checkAdapter({ fixture, send })).ok).toBe(true);
  });

  it("checkAdapter refuses cases of another fixture, copies of cases, and an empty list", async () => {
    const fixture = await createAdapterFixture();
    const other = await createAdapterFixture();
    const send = adapter(fixture.authenticatorOptions());
    const [first] = await adapterCases(other);
    if (first === undefined) throw new Error("no case");
    await rejects(checkAdapter({ fixture, send, cases: [first] }), "ERR_INVALID_ARGUMENT");
    const [own] = await adapterCases(fixture);
    if (own === undefined) throw new Error("no case");
    const loosened = { ...own, status: 500 };
    expect((await rejects(checkAdapter({ fixture, send, cases: [loosened] }), "ERR_INVALID_ARGUMENT")).message).toMatch(
      /cases\[0\] is not a case that adapterCases\(fixture\) made for this fixture/,
    );
    await rejects(checkAdapter({ fixture, send, cases: [] }), "ERR_INVALID_ARGUMENT");
  });

  it("createAdapterFixture runs only in a test run, and refuses options it does not have", async () => {
    vi.stubEnv("NODE_ENV", "production");
    for (const name of ["VITEST", "JEST_WORKER_ID", "NODE_TEST_CONTEXT"]) vi.stubEnv(name, "");
    expect((await rejects(createAdapterFixture(), "ERR_CONFIGURATION")).message).toMatch(
      /runs only in a test run.*NODE_ENV=test.*Only if/s,
    );
    await createAdapterFixture({ dangerouslyAllowOutsideTests: true });
    vi.unstubAllEnvs();
    expect(
      (await rejects(createAdapterFixture({ issuer: "https://id.example.com" } as never), "ERR_CONFIGURATION")).message,
    ).toMatch(/issuer, audience and scopes are fixed/);
    await rejects(createAdapterFixture({ dangerouslyAllowOutsideTests: "yes" } as never), "ERR_CONFIGURATION");
  });
});
