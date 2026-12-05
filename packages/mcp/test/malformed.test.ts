// Malformed input for every tool: wrong types, unknown fields, huge
// strings, tokens with control characters. Every one must come back as a
// tool error that says what is wrong, and the server must keep working.

import { jwk, jwt } from "latticegate";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { TOOL_NAMES } from "../src/server.js";
import { connect, type ToolResult, text } from "./helpers.js";

let session: Awaited<ReturnType<typeof connect>>;
beforeAll(async () => {
  session = await connect();
});
afterAll(async () => {
  await session.close();
});

const HUGE = "A".repeat(2_000_000);
const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
const SOME_TOKEN = `${encode({ alg: "ML-DSA-65" })}.${encode({ iss: "https://id.example.com" })}.AAAA`;

/** A valid input for each tool, which the cases below break one way at a time. */
const VALID: Record<(typeof TOOL_NAMES)[number], Record<string, unknown>> = {
  policy_check: { profile: "pq-web", algorithm: "ML-DSA-65", use: "sign" },
  policy_describe: { profile: "pq-web" },
  token_budget: { profile: "pq-web", payloadBytes: 300 },
  jwt_inspect: { token: SOME_TOKEN },
  jwt_verify: { token: SOME_TOKEN, keys: "{}", algorithms: ["ML-DSA-65"], issuer: "x", audience: "y" },
  auth_check: { authorization: `Bearer ${SOME_TOKEN}`, keys: "{}", issuer: "x", audience: "y" },
  explain_error: { code: "ERR_JWT_EXPIRED" },
  list_recipes: {},
  get_recipe: { id: "issue-and-verify" },
  generate_signing_key: { path: "relative/never-written.jwk" },
};

/** Inputs of the wrong type for one field of each tool. */
const WRONG_TYPE: Record<(typeof TOOL_NAMES)[number], Record<string, unknown>> = {
  policy_check: { use: 7 },
  policy_describe: { profile: ["pq-web"] },
  token_budget: { payloadBytes: "300" },
  jwt_inspect: { token: { compact: "x" } },
  jwt_verify: { algorithms: "ML-DSA-65" },
  auth_check: { scopes: "orders:read" },
  explain_error: { code: 42 },
  list_recipes: { page: 1 },
  get_recipe: { id: null },
  generate_signing_key: { algorithm: 65 },
};

/** A string field of each tool that has a length limit. */
const STRING_FIELD: Partial<Record<(typeof TOOL_NAMES)[number], string>> = {
  policy_check: "algorithm",
  jwt_inspect: "token",
  jwt_verify: "token",
  auth_check: "authorization",
  explain_error: "code",
  generate_signing_key: "path",
  token_budget: "cookieName",
};

/** Whether `value` contains a C0 control character other than tab and line feed, or DEL. */
function hasControlCharacter(value: string): boolean {
  return [...value].some((char) => {
    const code = char.charCodeAt(0);
    return (code < 0x20 && code !== 0x09 && code !== 0x0a) || code === 0x7f;
  });
}

async function expectToolError(result: ToolResult, pattern?: RegExp) {
  expect(result.isError).toBe(true);
  const message = text(result);
  expect(message.length).toBeGreaterThan(10);
  expect(message.length).toBeLessThan(5000); // never echoes a huge input back
  if (pattern) expect(message).toMatch(pattern);
}

describe("malformed input", () => {
  for (const name of TOOL_NAMES) {
    it(`${name}: rejects unknown fields and names the accepted ones`, async () => {
      const result = await session.call(name, { ...VALID[name], subject: "user-123" });
      await expectToolError(result, /unknown field\(s\) "subject": this tool accepts only/);
    });

    it(`${name}: rejects a field of the wrong type`, async () => {
      await expectToolError(await session.call(name, { ...VALID[name], ...WRONG_TYPE[name] }));
    });

    const field = STRING_FIELD[name];
    if (field !== undefined) {
      it(`${name}: rejects a huge ${field} without echoing it`, async () => {
        const result = await session.call(name, { ...VALID[name], [field]: HUGE });
        await expectToolError(result);
        expect(JSON.stringify(result)).not.toContain("A".repeat(100));
      });
    }
  }

  it("does not echo an unknown field whose name is a pasted secret", async () => {
    const secret = `${"x".repeat(10)}Q2hhbmdlIG1lOiB0aGlzIGlzIG5vdCBhIHJlYWwga2V5`;
    const result = await session.call("list_recipes", { [secret]: true });
    await expectToolError(result, /a field whose name is not shown/);
    expect(JSON.stringify(result)).not.toContain(secret);
  });

  it("jwt_inspect: refuses control characters, whitespace, quotes and a Bearer prefix with the position", async () => {
    const cases: [string, RegExp][] = [
      [`${SOME_TOKEN.slice(0, 10)}\n${SOME_TOKEN.slice(10)}`, /U\+000A, a control character at character 11/],
      [`${SOME_TOKEN}\u0000`, /U\+0000, a control character/],
      [`\u001b[31m${SOME_TOKEN}`, /U\+001B, a control character at character 1/],
      [` ${SOME_TOKEN}`, /a space/],
      [`"${SOME_TOKEN}"`, /U\+0022/],
      [`${SOME_TOKEN}​`, /non-ASCII/],
      [`Bearer ${SOME_TOKEN}`, /pass only the token after the scheme/],
      ["a.b.c.d.e", /encrypted JWE/],
      ["onlyonepart", /three parts/],
      [`${encode([1, 2])}.${encode({})}.AAAA`, /header .* is not canonical base64url-encoded JSON object/],
      [`${encode({ alg: "ML-DSA-65" })}.${encode({})}=.AAAA`, /U\+003D/],
      [`${encode({ alg: "ML-DSA-65" })}.${encode({})}.AB`, /signature .* is not canonical base64url/],
    ];
    for (const [token, pattern] of cases) {
      const result = await session.call("jwt_inspect", { token });
      await expectToolError(result, pattern);
      for (const line of text(result).split("\n")) expect(line.startsWith("UNVERIFIED | ")).toBe(true);
      expect(hasControlCharacter(text(result))).toBe(false);
    }
  });

  it("jwt_verify: tokens with control characters are rejected as malformed, without echoing them", async () => {
    const key = await jwk.generate();
    const token = await jwt.sign({ iss: "x", aud: "y" }, key);
    for (const bad of [`${token}\u0007\u001b[2J`, `${token.slice(0, 50)}\n${token.slice(50)}`, `\u0000${token}`]) {
      const result = await session.call("jwt_verify", {
        ...VALID.jwt_verify,
        token: bad,
        keys: await jwk.toPublic(key),
      });
      expect(result.isError).toBeFalsy();
      expect(result.structuredContent).toMatchObject({ valid: false, error: { code: "ERR_JWT_MALFORMED" } });
      expect(hasControlCharacter(text(result))).toBe(false);
    }
  });

  it("token_budget: needs exactly one of claims and payloadBytes, and bounded sizes", async () => {
    await expectToolError(await session.call("token_budget", { profile: "pq-web" }), /exactly one of claims/);
    await expectToolError(
      await session.call("token_budget", { profile: "pq-web", payloadBytes: 1, claims: { a: 1 } }),
      /exactly one of claims/,
    );
    await expectToolError(await session.call("token_budget", { profile: "pq-web", payloadBytes: -1 }), /negative/);
    await expectToolError(await session.call("token_budget", { profile: "pq-web", payloadBytes: 1.5 }), /whole number/);
    await expectToolError(
      await session.call("token_budget", { profile: "pq-web", payloadBytes: 10 ** 12 }),
      /not a real request/,
    );
    await expectToolError(
      await session.call("token_budget", { profile: "pq-web", claims: { big: "x".repeat(70_000) } }),
      /at most 65536 characters/,
    );
    await expectToolError(await session.call("token_budget", { profile: "pqweb", payloadBytes: 1 }));
    await expectToolError(
      await session.call("token_budget", { profile: "pq-web", payloadBytes: 1, date: "tomorrow" }),
      /YYYY-MM-DD/,
    );
  });

  it("policy_check: an impossible date is an error with a fix", async () => {
    const result = await session.call("policy_check", {
      profile: "pq-web",
      algorithm: "ML-DSA-65",
      use: "sign",
      date: "2031-13-01",
    });
    await expectToolError(result, /ERR_INVALID_ARGUMENT/);
  });

  it("jwt_verify: refuses classical algorithms, a millisecond clockTolerance and an invalid currentDate", async () => {
    await expectToolError(await session.call("jwt_verify", { ...VALID.jwt_verify, algorithms: ["ES256"] }));
    await expectToolError(await session.call("jwt_verify", { ...VALID.jwt_verify, clockTolerance: 60_000 }), /seconds/);
    await expectToolError(await session.call("jwt_verify", { ...VALID.jwt_verify, currentDate: "soon" }), /ISO 8601/);
    await expectToolError(await session.call("jwt_verify", { ...VALID.jwt_verify, algorithms: [] }));
  });

  it("auth_check: control characters and broken headers are answered as the middleware answers them", async () => {
    const key = await jwk.generate();
    const keys = await jwk.toPublic(key);
    const token = await jwt.sign({ iss: "x", aud: "y" }, key, { type: "at+jwt" });
    const cases: [string | string[], number][] = [
      [`Bearer ${token}\u0007`, 400],
      [`Bearer ${token.slice(0, 50)}\n${token.slice(50)}`, 400],
      [`Bearer\t${token}`, 400],
      ["Bearer ", 400],
      [[`Bearer ${token}`, `Bearer ${token}`], 400],
      [`Basic ${Buffer.from("a:b").toString("base64")}`, 401],
      [`Bearer ${token}x`, 401],
    ];
    for (const [authorization, status] of cases) {
      const result = await session.call("auth_check", { authorization, keys, issuer: "x", audience: "y" });
      expect(result.isError).toBeFalsy();
      expect(result.structuredContent?.status).toBe(status);
      expect(hasControlCharacter(text(result))).toBe(false);
    }
    await expectToolError(
      await session.call("auth_check", {
        keys,
        issuer: "x",
        audience: "y",
        algorithms: ["ML-DSA-65"],
        profile: "pq-web",
      }),
      /start-up/,
    );
    await expectToolError(await session.call("auth_check", { keys, issuer: "x" }), /ERR_CONFIGURATION/);
    await expectToolError(
      await session.call("auth_check", { keys, issuer: "x", audience: "y", clockTolerance: 60_000 }),
      /seconds/,
    );
  });

  it("get_recipe: an unknown id lists nothing secret and fails", async () => {
    await expectToolError(await session.call("get_recipe", { id: "does-not-exist" }));
  });

  it("keeps working after all of the above", async () => {
    const result = await session.call("policy_check", VALID.policy_check);
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent?.decision).toBe("allowed");
  });
});
