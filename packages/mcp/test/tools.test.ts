import { jwk, jwt, policy } from "latticegate";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ERROR_ENTRIES, RECIPE_IDS } from "../src/generated/docs.js";
import { PROFILE_NAMES } from "../src/schemas.js";
import { INSTRUCTIONS, TOOL_NAMES } from "../src/server.js";
import { connect, text } from "./helpers.js";

let session: Awaited<ReturnType<typeof connect>>;
beforeAll(async () => {
  session = await connect();
});
afterAll(async () => {
  await session.close();
});

const ISSUER = "https://id.example.com";

describe("the server", () => {
  it("lists exactly the documented tools, each with a description, a strict input schema and an output schema", async () => {
    const { tools } = await session.client.listTools();
    expect(tools.map((tool) => tool.name).sort()).toEqual([...TOOL_NAMES].sort());
    for (const tool of tools) {
      expect(tool.name).toMatch(/^[a-z]+(_[a-z]+)*$/);
      expect(tool.description?.length ?? 0).toBeGreaterThan(200);
      expect(tool.description).toMatch(/Input:/);
      expect(tool.description).toMatch(/Returns/);
      expect(tool.inputSchema.type).toBe("object");
      expect((tool.inputSchema as { additionalProperties?: unknown }).additionalProperties).toBe(false);
      expect(tool.outputSchema).toBeDefined();
      expect(tool.annotations?.openWorldHint).toBe(false);
    }
    const writes = tools.filter((tool) => tool.annotations?.readOnlyHint !== true).map((tool) => tool.name);
    expect(writes).toEqual(["generate_signing_key"]);
  });

  it("tells every client the rules, including what not to claim", async () => {
    expect(session.client.getInstructions()).toBe(INSTRUCTIONS);
    expect(INSTRUCTIONS).toMatch(/experimental and unaudited/);
    expect(INSTRUCTIONS).toMatch(/never describe it/i);
  });

  it("knows the same profiles as the npm package", () => {
    expect([...PROFILE_NAMES].sort()).toEqual([...policy.profiles].sort());
  });

  it("serves llms.txt, the error reference and every recipe as resources", async () => {
    const { resources } = await session.client.listResources();
    const uris = resources.map((resource) => resource.uri);
    expect(uris).toContain("latticegate://llms.txt");
    expect(uris).toContain("latticegate://docs/errors.md");
    for (const id of RECIPE_IDS) expect(uris).toContain(`latticegate://recipes/${id}`);
    for (const resource of resources) {
      expect(resource.mimeType).toBe("text/markdown");
      expect(resource.description?.length ?? 0).toBeGreaterThan(20);
    }
    const llms = await session.client.readResource({ uri: "latticegate://llms.txt" });
    expect(JSON.stringify(llms.contents)).toMatch(/Rules that keep generated code correct/);
    const errors = await session.client.readResource({ uri: "latticegate://docs/errors.md" });
    expect(JSON.stringify(errors.contents)).toMatch(/ERR_JWT_SIGNATURE_INVALID/);
    const recipe = await session.client.readResource({ uri: "latticegate://recipes/issue-and-verify" });
    const markdown = (recipe.contents[0] as { text: string }).text;
    expect(markdown).toMatch(/^# Issue and verify a token/);
    // Relative links are absolute in served documents.
    expect(markdown).not.toMatch(/\]\(\.\.\//);
    expect(markdown).toMatch(
      /https:\/\/raw\.githubusercontent\.com\/BetaBots-LLC\/latticegate\/main\/docs\/errors\.md#err_/,
    );
  });
});

describe("policy_check", () => {
  it("answers with the decision, its date, reason and sources", async () => {
    const result = await session.call("policy_check", {
      profile: "nist-default",
      algorithm: "ES256",
      use: "verify",
      date: "2031-06-01",
    });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toMatchObject({
      decision: "deprecated",
      permitted: true,
      until: "2035-12-31",
      quantum: "vulnerable",
    });
    expect((result.structuredContent?.basis as unknown[] | undefined)?.length ?? 0).toBeGreaterThan(0);
    expect(text(result)).toMatch(/accepted until 2035-12-31/);
    expect(text(result)).toMatch(/does not make a product compliant/);
  });

  it("matches the npm package for every profile", async () => {
    for (const profile of PROFILE_NAMES) {
      const result = await session.call("policy_check", { profile, algorithm: "ML-DSA-87", use: "sign" });
      const expected = await policy.check(profile, "ML-DSA-87", "sign");
      expect(result.structuredContent?.decision).toBe(expected.decision);
    }
  });

  it("reports an unknown algorithm with its code and fix", async () => {
    const result = await session.call("policy_check", { profile: "pq-web", algorithm: "HS256", use: "verify" });
    expect(result.isError).toBe(true);
    expect(result.structuredContent?.error).toMatchObject({ code: "ERR_UNKNOWN_ALGORITHM", kind: "argument" });
    expect(text(result)).toMatch(/fix: /);
  });
});

describe("policy_describe", () => {
  it("describes a profile", async () => {
    const result = await session.call("policy_describe", { profile: "compat" });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toMatchObject({
      name: "compat",
      signatures: { default: "ML-DSA-65" },
      tokens: { maxTokenBytes: 8000 },
    });
    expect(text(result)).toMatch(/classical signatures tolerated:/);
    expect(text(result)).toMatch(/disallowed after 2035-12-31/);
  });
});

describe("token_budget", () => {
  const claims = { iss: ISSUER, sub: "user-123", aud: "orders-api" };

  it("says an ML-DSA-65 token does not fit a cookie, with the source of the limit", async () => {
    const result = await session.call("token_budget", { profile: "pq-web", claims, transport: "cookie" });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent?.fits).toBe(false);
    const findings = result.structuredContent?.findings as { component: string; url: string | null }[];
    expect(findings.some((f) => /cookie/i.test(f.component) && f.url?.includes("rfc6265"))).toBe(true);
    expect(text(result)).toMatch(/^DOES NOT FIT/);
    expect(text(result)).toMatch(/opaque session cookie/);
  });

  it("says it fits as a bearer token, with the same numbers as the npm package", async () => {
    const result = await session.call("token_budget", { profile: "pq-web", claims, otherHeaderBytes: 1500 });
    const expected = await policy.tokenBudget("pq-web", { claims, otherHeaderBytes: 1500 });
    expect(result.structuredContent?.fits).toBe(true);
    expect(result.structuredContent?.worst).toEqual(expected.worst);
  });

  it("takes payloadBytes instead of claims", async () => {
    const result = await session.call("token_budget", { profile: "cnsa2-strict", payloadBytes: 400 });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent?.worst).toMatchObject({ algorithm: "ML-DSA-87" });
  });
});

describe("jwt_inspect", () => {
  it("decodes without verifying and labels every line", async () => {
    const key = await jwk.generate();
    const token = await jwt.sign({ iss: ISSUER, sub: "user-123", aud: "orders-api" }, key);
    const result = await session.call("jwt_inspect", { token });
    expect(result.isError).toBeFalsy();
    for (const line of text(result).split("\n")) expect(line.startsWith("UNVERIFIED | ")).toBe(true);
    expect(result.structuredContent).toMatchObject({
      verified: false,
      algorithm: { algorithm: "ML-DSA-65", postQuantum: true, quantum: "resistant", acceptedByLatticegateNpm: true },
      sizes: { tokenBytes: token.length, signatureBytes: 3309, expectedSignatureBytes: 3309, fitsBrowserCookie: false },
      claims: { sub: "user-123" },
      times: { expiredNow: false },
    });
  });

  it("labels classical, HMAC and unsigned tokens", async () => {
    const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const claims = encode({ iss: ISSUER, exp: 1 });
    const cases = [
      ["ES256", "vulnerable", /quantum-vulnerable/],
      ["RS256", "vulnerable", /quantum-vulnerable/],
      ["HS256", "symmetric", /HMAC/],
      ["none", "unsigned", /not signed/],
      ["XYZ", "unknown", /does not know/],
    ] as const;
    for (const [alg, quantum, note] of cases) {
      const result = await session.call("jwt_inspect", { token: `${encode({ alg })}.${claims}.AAAA` });
      expect(result.structuredContent?.algorithm).toMatchObject({ quantum, acceptedByLatticegateNpm: false });
      expect(text(result)).toMatch(note);
      expect(result.structuredContent?.times).toMatchObject({ expiredNow: true });
    }
  });

  it("warns about keys embedded in the header and redacts private members", async () => {
    const privateKey = await jwk.generate();
    const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const token = `${encode({ alg: "ML-DSA-65", jwk: privateKey, jku: "https://evil.example" })}.${encode({ iss: ISSUER })}.AAAA`;
    const result = await session.call("jwt_inspect", { token });
    expect(text(result)).toMatch(/carries jwk/);
    expect(text(result)).toMatch(/carries jku/);
    expect(JSON.stringify(result)).not.toContain(privateKey.priv);
    expect(JSON.stringify(result)).toContain("[redacted: private key material]");
  });
});

describe("jwt_verify", () => {
  it("verifies a valid token against a JWK Set", async () => {
    const key = await jwk.generate();
    const keys = await jwk.keySet([await jwk.toPublic(key)]);
    const token = await jwt.sign({ iss: ISSUER, sub: "user-123", aud: "orders-api" }, key, { type: "at+jwt" });
    const result = await session.call("jwt_verify", {
      token,
      keys,
      algorithms: ["ML-DSA-65"],
      issuer: ISSUER,
      audience: "orders-api",
      typ: "at+jwt",
    });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toMatchObject({
      valid: true,
      algorithm: "ML-DSA-65",
      postQuantum: true,
      keyId: key.kid,
      claims: { sub: "user-123" },
    });
    expect(text(result)).toMatch(/^VALID/);
  });

  it("returns a rejection with the code, the kind and the fix from docs/errors.md", async () => {
    const key = await jwk.generate();
    const publicKey = await jwk.toPublic(key);
    const token = await jwt.sign({ iss: ISSUER, sub: "user-123", aud: "orders-api" }, key);
    const base = { keys: JSON.stringify(publicKey), algorithms: ["ML-DSA-65"], issuer: ISSUER };
    const [header, , signature] = token.split(".");
    const forged = `${header}.${Buffer.from(JSON.stringify({ iss: ISSUER, sub: "admin", aud: "orders-api", exp: 9_999_999_999 })).toString("base64url")}.${signature}`;
    const cases = [
      [{ token, audience: "billing" }, "ERR_JWT_AUDIENCE_MISMATCH", false],
      [{ token, audience: "orders-api", currentDate: "2099-01-01T00:00:00Z" }, "ERR_JWT_EXPIRED", false],
      [{ token: forged, audience: "orders-api" }, "ERR_JWT_SIGNATURE_INVALID", true],
      [{ token: token.slice(0, 100), audience: "orders-api" }, "ERR_JWT_MALFORMED", false],
    ] as const;
    for (const [input, code, forgery] of cases) {
      const result = await session.call("jwt_verify", { ...base, ...input });
      expect(result.isError).toBeFalsy();
      expect(result.structuredContent?.valid).toBe(false);
      const error = result.structuredContent?.error as Record<string, unknown>;
      expect(error).toMatchObject({ code, possibleForgery: forgery });
      expect(error.fix).toBe(ERROR_ENTRIES.find((entry) => entry.code === code)?.fix);
      expect(text(result)).toMatch(/^REJECTED/);
    }
  });

  it("reports a wrong call as a tool error, not as a verdict on the token", async () => {
    const key = await jwk.generate();
    const token = await jwt.sign({ iss: ISSUER, aud: "orders-api" }, key);
    const result = await session.call("jwt_verify", {
      token,
      keys: key,
      algorithms: ["ML-DSA-65"],
      issuer: ISSUER,
      audience: "a",
    });
    expect(result.isError).toBe(true);
    expect(result.structuredContent?.error).toMatchObject({ code: "ERR_JWK_INVALID", kind: "key" });
    expect(text(result)).toMatch(/not a verdict on the token/);
    const missing = await session.call("jwt_verify", {
      token,
      keys: await jwk.toPublic(key),
      algorithms: ["ML-DSA-65"],
      issuer: ISSUER,
    });
    expect(missing.isError).toBe(true);
    expect(missing.structuredContent?.error).toMatchObject({ code: "ERR_CONFIGURATION" });
  });
});

describe("auth_check", () => {
  const scopes = ["orders:read"];

  it("answers 200 with the verified token, and the middleware's answer otherwise", async () => {
    const key = await jwk.generate();
    const keys = await jwk.keySet([await jwk.toPublic(key)]);
    const sign = (claims: Record<string, unknown>, type = "at+jwt") =>
      jwt.sign({ iss: ISSUER, aud: "orders-api", sub: "user-123", ...claims }, key, { type });
    const base = { keys, issuer: ISSUER, audience: "orders-api", scopes };
    const good = await session.call("auth_check", {
      ...base,
      authorization: `Bearer ${await sign({ scope: "orders:read" })}`,
    });
    expect(good.isError).toBeFalsy();
    expect(good.structuredContent).toMatchObject({
      status: 200,
      logged: null,
      verified: { subject: "user-123", scopes },
    });
    expect(text(good)).toMatch(/^200: the request reaches your handler/);

    const cases = [
      [undefined, 401, "ERR_BEARER_MISSING", "Bearer"],
      [
        `Bearer ${await sign({ scope: "orders:read" }, "JWT")}`,
        401,
        "ERR_JWT_TYPE_MISMATCH",
        'Bearer error="invalid_token"',
      ],
      [
        `Bearer ${await sign({ scope: "orders:write" })}`,
        403,
        "ERR_INSUFFICIENT_SCOPE",
        'Bearer error="insufficient_scope", scope="orders:read"',
      ],
      [
        `Bearer ${await sign({ scope: "orders:read" })} x`,
        400,
        "ERR_BEARER_MALFORMED",
        'Bearer error="invalid_request"',
      ],
    ] as const;
    for (const [authorization, status, code, wwwAuthenticate] of cases) {
      const result = await session.call("auth_check", {
        ...base,
        ...(authorization === undefined ? {} : { authorization }),
      });
      expect(result.isError).toBeFalsy();
      expect(result.structuredContent).toMatchObject({ status, logged: { code }, verified: null });
      const headers = (result.structuredContent?.headers ?? {}) as Record<string, string>;
      expect(headers["www-authenticate"]).toBe(wwwAuthenticate);
      // The body is the generic one: it never names the code.
      expect(JSON.stringify(result.structuredContent?.body)).not.toMatch(/ERR_/);
      expect(text(result)).toMatch(/never says why/);
    }
  });

  it("follows the profile option, as the middleware does", async () => {
    const key65 = await jwk.generate("ML-DSA-65");
    const key87 = await jwk.generate("ML-DSA-87");
    const token = async (key: typeof key65) => jwt.sign({ iss: ISSUER, aud: "orders-api" }, key, { type: "at+jwt" });
    const base = { issuer: ISSUER, audience: "orders-api", profile: "cnsa2-strict" };
    const keys = await jwk.keySet([await jwk.toPublic(key65), await jwk.toPublic(key87)]);
    const accepted = await session.call("auth_check", { ...base, keys, authorization: `Bearer ${await token(key87)}` });
    expect(accepted.structuredContent).toMatchObject({ status: 200, verified: { algorithm: "ML-DSA-87" } });
    const refused = await session.call("auth_check", { ...base, keys, authorization: `Bearer ${await token(key65)}` });
    expect(refused.structuredContent).toMatchObject({ status: 401, logged: { code: "ERR_JWT_ALGORITHM_NOT_ALLOWED" } });
    // Static keys of no algorithm the profile accepts: ready() rejects, as it would at start-up.
    const misconfigured = await session.call("auth_check", {
      ...base,
      keys: await jwk.toPublic(key65),
      authorization: `Bearer ${await token(key65)}`,
    });
    expect(misconfigured.isError).toBe(true);
    expect(misconfigured.structuredContent?.error).toMatchObject({ code: "ERR_CONFIGURATION" });
    expect(text(misconfigured)).toMatch(/ready\(\)/);
    // Explicit algorithms the static keys can never satisfy: the factory itself throws.
    const impossible = await session.call("auth_check", {
      issuer: ISSUER,
      audience: "orders-api",
      keys: await jwk.toPublic(key65),
      algorithms: ["ML-DSA-87"],
    });
    expect(impossible.isError).toBe(true);
    expect(text(impossible)).toMatch(/start-up/);
  });

  it("answers an oversized Authorization header as the middleware does", async () => {
    const key = await jwk.generate();
    const result = await session.call("auth_check", {
      authorization: `Bearer ${"A".repeat(16_500)}`,
      keys: await jwk.toPublic(key),
      issuer: ISSUER,
      audience: "orders-api",
    });
    expect(result.structuredContent).toMatchObject({ status: 401, logged: { code: "ERR_JWT_TOO_LARGE" } });
  });
});

describe("explain_error", () => {
  it("explains every documented code", async () => {
    for (const entry of ERROR_ENTRIES) {
      const result = await session.call("explain_error", { code: entry.code.toLowerCase() });
      expect(result.isError).toBeFalsy();
      expect(result.structuredContent).toMatchObject({ code: entry.code, kind: entry.kind, fix: entry.fix });
      expect(text(result)).toMatch(/what to change: /);
    }
  });

  it("says how the middleware answers each kind of error", async () => {
    const expected = {
      ERR_BEARER_MISSING: 401,
      ERR_BEARER_MULTIPLE: 400,
      ERR_BEARER_MALFORMED: 400,
      ERR_JWT_EXPIRED: 401,
      ERR_JWT_SIGNATURE_INVALID: 401,
      ERR_INSUFFICIENT_SCOPE: 403,
      ERR_JWKS_UNAVAILABLE: 503,
      ERR_CONFIGURATION: 500,
    };
    for (const [code, status] of Object.entries(expected)) {
      const result = await session.call("explain_error", { code });
      expect(result.structuredContent?.middleware).toMatchObject({ status });
    }
  });

  it("accepts a code without the ERR_ prefix and flags forgery codes", async () => {
    const result = await session.call("explain_error", { code: "jwt-signature-invalid" });
    expect(result.structuredContent).toMatchObject({ code: "ERR_JWT_SIGNATURE_INVALID", possibleForgery: true });
    expect(text(result)).toMatch(/POSSIBLE FORGERY/);
  });

  it("suggests the closest codes for an unknown one", async () => {
    const result = await session.call("explain_error", { code: "ERR_JWT_EXPIRD" });
    expect(result.isError).toBe(true);
    expect(text(result)).toMatch(/Closest: ERR_JWT_EXPIRED/);
  });
});

describe("list_recipes and get_recipe", () => {
  it("lists every recipe and returns each one", async () => {
    const list = await session.call("list_recipes");
    const recipes = list.structuredContent?.recipes as { id: string; summary: string }[];
    expect(recipes.map((recipe) => recipe.id)).toEqual([...RECIPE_IDS]);
    for (const recipe of recipes) {
      expect(recipe.summary.length).toBeGreaterThan(20);
      const result = await session.call("get_recipe", { id: recipe.id });
      expect(result.isError).toBeFalsy();
      expect(result.structuredContent?.markdown).toBe(text(result));
      expect(text(result)).toMatch(/^(---\n[\s\S]*?---\n\n)?# /);
    }
  });
});
