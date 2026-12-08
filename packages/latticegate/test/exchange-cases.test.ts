// The token-exchange cases shared with the Rust crate latticegate-tower
// (crates/tower/tests/exchange-cases/cases.json, made by generate.mjs there):
// every case of test/exchange*.test.ts that is a request and an answer lives
// in that file, and the Rust tests run the same file
// (crates/tower/tests/exchange_cases.rs). Cases that need code (functions as
// options, frameworks, streams, other modules of this package) stay in the
// other exchange test files.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { createTokenExchange, RESTRICTING_CLAIMS } from "../dist/exchange.js";
import { preset } from "../dist/exchange-preset.js";
import { PRESETS } from "../dist/exchange-presets.js";
import { jwk, LatticegateError } from "../dist/node.js";
import { expectSafeAdvice } from "./advice.js";
import {
  build,
  CASES_PATH,
  type CaseFile,
  findCompactJws,
  loadCaseFile,
  type Outcome,
  rebuildToken,
  type Setup,
  type Step,
  type StoredToken,
  step,
  stringsOf,
} from "./exchange-cases.js";

interface Expect {
  readonly ok?: boolean;
  readonly code?: string;
  readonly status?: number;
  readonly error?: string;
  readonly retryAfter?: boolean;
  readonly messageContains?: readonly string[];
  readonly messageExcludes?: readonly string[];
  readonly reportedMessageContains?: readonly string[];
  readonly reportedMessageExcludes?: readonly string[];
  readonly reported?: readonly string[];
  readonly result?: Readonly<Record<string, unknown>>;
  readonly claims?: Readonly<Record<string, unknown>>;
  readonly claimKeys?: readonly string[];
  readonly absentClaims?: readonly string[];
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: Readonly<Record<string, unknown>>;
  readonly bodyKeys?: readonly string[];
  readonly noAccessControl?: boolean;
}

type CaseStep = Step & { readonly expect?: Expect; readonly note?: string; readonly fetchesAfter?: number };

interface Case {
  readonly name: string;
  readonly source: string;
  readonly setup: Setup;
  readonly steps: readonly CaseStep[];
  readonly fetches?: number;
  readonly fetchedUrls?: readonly string[];
  readonly events?: readonly Readonly<Record<string, unknown>>[];
}

const file = loadCaseFile<
  CaseFile & {
    readonly restrictingClaims: Readonly<Record<string, string>>;
    readonly presets: readonly {
      readonly preset: string;
      readonly options: Readonly<Record<string, unknown>>;
      readonly expect: Readonly<Record<string, unknown>>;
    }[];
    readonly config: readonly {
      readonly preset: string;
      readonly options: Readonly<Record<string, unknown>>;
      readonly error: string;
    }[];
    readonly exchangeConfig: readonly { readonly change: Readonly<Record<string, unknown>>; readonly error: string }[];
    readonly cases: readonly Case[];
  }
>();

const DESCRIPTIONS = new Set([
  "The request is not valid.",
  "A token cannot be issued for the requested audience.",
  "The requested scope is not allowed.",
  "Only token exchange is supported.",
  "Try again later.",
  "Internal error.",
]);

function check(outcome: Outcome, expected: Expect, where: string, http: boolean, method: string) {
  if (expected.ok !== undefined)
    expect(outcome.ok, `${where}: ${outcome.code ?? ""} ${outcome.message ?? ""}`).toBe(expected.ok);
  if (expected.code !== undefined) expect(outcome.code, `${where}: ${outcome.message ?? ""}`).toBe(expected.code);
  if (expected.status !== undefined) expect(outcome.status, where).toBe(expected.status);
  if (expected.error !== undefined) expect(outcome.error, where).toBe(expected.error);
  if (expected.retryAfter === true) expect(outcome.retryAfter ?? 0, where).toBeGreaterThanOrEqual(1);
  if (expected.reported !== undefined) expect(outcome.reported, where).toEqual(expected.reported);
  if (!http && !outcome.ok) {
    // As kit-helpers' rejects(): a message that says what to do, safely.
    expect(outcome.message?.length ?? 0, where).toBeGreaterThan(20);
    expectSafeAdvice(outcome.message ?? "");
  }
  for (const text of expected.messageContains ?? []) expect(outcome.message, where).toContain(text);
  for (const text of expected.messageExcludes ?? []) expect(outcome.message, where).not.toContain(text);
  const reported = outcome.reportedMessages.join("\n");
  for (const text of expected.reportedMessageContains ?? []) expect(reported, where).toContain(text);
  for (const text of expected.reportedMessageExcludes ?? []) expect(reported, where).not.toContain(text);
  if (expected.result !== undefined) expect(outcome.result, where).toMatchObject(expected.result);
  if (expected.claims !== undefined) expect(outcome.claims, where).toMatchObject(expected.claims);
  if (expected.claimKeys !== undefined)
    expect(Object.keys(outcome.claims ?? {}).sort(), where).toEqual([...expected.claimKeys].sort());
  for (const name of expected.absentClaims ?? []) expect(outcome.claims?.[name], `${where}: ${name}`).toBeUndefined();
  if (!http) return;
  if (expected.headers !== undefined) expect(outcome.headers, where).toMatchObject(expected.headers);
  if (expected.body !== undefined) expect(outcome.body, where).toMatchObject(expected.body);
  if (expected.bodyKeys !== undefined)
    expect(Object.keys(outcome.body ?? {}).sort(), where).toEqual([...expected.bodyKeys].sort());
  if (expected.noAccessControl === true) {
    expect(
      Object.keys(outcome.headers ?? {}).filter((name) => name.startsWith("access-control-")),
      where,
    ).toEqual([]);
  }
  // Every answer: no-store; a refusal says nothing but its code.
  expect(outcome.headers?.["cache-control"], where).toBe("no-store");
  expect(outcome.headers?.pragma, where).toBe("no-cache");
  expect(outcome.headers?.["content-type"], where).toBe("application/json; charset=utf-8");
  if (!outcome.ok && method !== "HEAD") {
    expect(Object.keys(outcome.body ?? {}).sort(), where).toEqual(["error", "error_description"]);
    expect(DESCRIPTIONS.has(String(outcome.body?.error_description)), where).toBe(true);
  }
}

describe("shared exchange cases (crates/tower/tests/exchange-cases/cases.json)", () => {
  for (const testCase of file.cases) {
    it(`${testCase.name} [${testCase.source}]`, async () => {
      const built = await build(file, testCase.setup);
      for (const [index, current] of testCase.steps.entries()) {
        const outcome = await step(built, current);
        const where = `step ${index}${current.note === undefined ? "" : ` (${current.note})`}`;
        if (outcome !== undefined && current.expect !== undefined) {
          const method = "http" in current ? current.http.method : "";
          check(outcome, current.expect, where, "http" in current, method);
        }
        if (current.fetchesAfter !== undefined) expect(built.state.fetches, where).toBe(current.fetchesAfter);
      }
      if (testCase.fetches !== undefined) expect(built.state.fetches).toBe(testCase.fetches);
      if (testCase.fetchedUrls !== undefined) expect(new Set(built.state.urls)).toEqual(new Set(testCase.fetchedUrls));
      if (testCase.events !== undefined) {
        expect(built.state.events).toHaveLength(testCase.events.length);
        for (const [index, event] of testCase.events.entries()) expect(built.state.events[index]).toMatchObject(event);
      }
    });
  }

  it("the file holds no compact JWS (secret scanners would take one for a leaked credential), and every token is put back", () => {
    const raw = JSON.parse(readFileSync(CASES_PATH, "utf8")) as { readonly tokens: readonly StoredToken[] };
    for (const text of stringsOf(raw)) {
      expect(
        findCompactJws(text),
        `cases.json holds a compact JWS in ${text.slice(0, 80)}: store it in the tokens table`,
      ).toBeUndefined();
    }
    expect(raw.tokens.length).toBeGreaterThan(1000);
    for (const token of raw.tokens) expect(findCompactJws(rebuildToken(token))).toBeDefined();
    expect(Object.hasOwn(file, "tokens")).toBe(false);
    for (const text of stringsOf(file)) expect(/\{\{jws:\d+\}\}/.test(text), text.slice(0, 80)).toBe(false);
  });

  it("the table of restricting claims is the file's", () => {
    expect(Object.fromEntries(RESTRICTING_CLAIMS.map((rule) => [rule.claim, rule.action]))).toEqual(
      file.restrictingClaims,
    );
  });

  it("presets describe what they accept and where the keys are", () => {
    for (const { preset: name, options, expect: described } of file.presets) {
      const data = PRESETS.find((candidate) => candidate.name === name);
      expect(data, name).toBeDefined();
      expect(preset(data as never, options), name).toMatchObject(described);
    }
  });

  it("presets refuse wrong options with ERR_CONFIGURATION", () => {
    for (const { preset: name, options, error } of file.config) {
      const data = PRESETS.find((candidate) => candidate.name === name);
      let caught: unknown;
      try {
        preset(data as never, options);
      } catch (thrown) {
        caught = thrown;
      }
      expect(caught, JSON.stringify(options)).toBeInstanceOf(LatticegateError);
      expect((caught as LatticegateError).code).toBe("ERR_CONFIGURATION");
      expect((caught as LatticegateError).message, JSON.stringify(options)).toContain(error);
    }
  });

  it("exchange options are checked at creation", async () => {
    const clerk = PRESETS.find((candidate) => candidate.name === "clerk");
    const base = {
      upstream: preset(clerk as never, {
        frontendApi: "https://clerk.example.com",
        authorizedParties: ["https://app.example.com"],
      }),
      issuer: file.edge,
      key: await jwk.generate("ML-DSA-65"),
      audiences: ["orders-api"],
    };
    for (const { change, error } of file.exchangeConfig) {
      expect(() => createTokenExchange({ ...base, ...change } as never), JSON.stringify(change)).toThrowError(error);
    }
  });
});
