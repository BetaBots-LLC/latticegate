// Policy decisions and token size budgets through the JavaScript API,
// checked against the "Decisions on 2026-12-04" table of docs/profiles.md
// (generated from the profile files) and against real token lengths.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { jwk, jwt, policy, rejectsWith } from "./helpers.js";

const DATE = "2026-12-04";

/** Parses the generated decisions table of docs/profiles.md. */
function decisionsTable(): { algorithm: string; kind: string; cells: Record<string, boolean> }[] {
  const text = readFileSync(new URL("../../../docs/profiles.md", import.meta.url), "utf8");
  const block = text.split("<!-- generated:decisions:start -->")[1]?.split("<!-- generated:decisions:end -->")[0] ?? "";
  const rows = block
    .trim()
    .split("\n")
    .filter((line) => line.startsWith("| `"));
  return rows.map((line) => {
    const cells = line.split("|").map((cell) => cell.trim());
    const algorithm = (cells[1] ?? "").replaceAll("`", "");
    const kind = cells[2] ?? "";
    const values = cells.slice(3, 9);
    return {
      algorithm,
      kind,
      cells: Object.fromEntries(policy.profiles.map((name, index) => [name, values[index] === "allowed"])),
    };
  });
}

describe("policy", () => {
  it("decides like the generated table in docs/profiles.md, for every profile and algorithm", async () => {
    const rows = decisionsTable();
    expect(rows.length).toBeGreaterThan(30);
    for (const row of rows) {
      const use = row.kind === "signature" ? "verify" : "key-establishment";
      for (const profile of policy.profiles) {
        const decision = await policy.check(profile, row.algorithm, use, { date: DATE });
        expect(decision.decision === "allowed", `${row.algorithm} under ${profile}: ${decision.message}`).toBe(
          row.cells[profile],
        );
      }
    }
  });

  it("returns dated decisions with reasons and sources", async () => {
    const deprecated = await policy.check("nist-default", "ES256", "verify", {
      date: new Date("2031-06-01T00:00:00Z"),
    });
    expect(deprecated).toMatchObject({
      decision: "deprecated",
      permitted: true,
      reason: "deprecated",
      until: "2035-12-31",
      quantum: "vulnerable",
    });
    expect(deprecated.basis.some((b) => b.url.startsWith("https://"))).toBe(true);
    const denied = await policy.check("pq-web", "RS256", "verify", { date: DATE });
    expect(denied).toMatchObject({ decision: "denied", permitted: false, quantum: "vulnerable" });
    const signing = await policy.check("pq-web", "ML-DSA-65", "sign");
    expect(signing.decision).toBe("allowed");
    expect(signing.date).toBe(new Date().toISOString().slice(0, 10));
    const custom = await policy.check({ toml: customProfile() }, "ML-DSA-87", "sign", { date: DATE });
    expect(custom.profile).toBe("acme-internal");
  });

  it("rejects unknown names and invalid inputs with stable codes", async () => {
    const unknown = await rejectsWith(policy.check("pq-web", "es256", "verify"), "ERR_UNKNOWN_ALGORITHM");
    expect(unknown.message).toContain('"ES256"');
    // @ts-expect-error: not a built-in profile
    await rejectsWith(policy.check("pq_web", "ES256", "verify"), "ERR_UNKNOWN_PROFILE");
    // @ts-expect-error: not a use
    await rejectsWith(policy.check("pq-web", "ES256", "encrypt"), "ERR_INVALID_ARGUMENT");
    await rejectsWith(policy.check("pq-web", "ES256", "verify", { date: "2026-13-01" }), "ERR_INVALID_ARGUMENT");
    await rejectsWith(policy.check({ toml: "schema = 1" }, "ES256", "verify"), "ERR_PROFILE_INVALID");
    await rejectsWith(policy.tokenBudget("pq-web", {}), "ERR_INVALID_ARGUMENT");
    await rejectsWith(
      policy.tokenBudget("pq-web", { payloadBytes: 10, transport: "carrier-pigeon" as never }),
      "ERR_INVALID_ARGUMENT",
    );
    await rejectsWith(
      policy.tokenBudget("nist-default", { payloadBytes: 10, rsaModulusBits: 1024 }),
      "ERR_TOKEN_BUDGET",
    );
  });

  it("predicts the exact length of tokens jwt.sign makes", async () => {
    for (const alg of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const) {
      const key = await jwk.generate(alg);
      const claims = { iss: "https://id.example.com", sub: "user-123", aud: "orders-api", scope: "orders:read" };
      const token = await jwt.sign(claims, key);
      const budget = await policy.tokenBudget("nist-default", { claims }, { date: DATE });
      const size = budget.sizes.find((s) => s.algorithm === alg);
      expect(size?.tokenBytes, alg).toBe(token.length);
    }
  });

  it("finds that ML-DSA-65 tokens do not fit a cookie, and says why", async () => {
    const budget = await policy.tokenBudget(
      "pq-web",
      { claims: { iss: "https://id.example.com", sub: "user-123", aud: "orders-api" }, transport: "cookie" },
      { date: DATE },
    );
    expect(budget.fits).toBe(false);
    expect(budget.worst?.algorithm).toBe("ML-DSA-65");
    expect(budget.findings[0]?.severity).toBe("error");
    expect(budget.findings.some((f) => f.component.includes("cookie") || f.component.includes("Cookie"))).toBe(true);
    const bearer = await policy.tokenBudget("pq-web", { payloadBytes: 300 }, { date: DATE });
    expect(bearer.fits).toBe(true);
  });

  it("describes profiles", async () => {
    const summary = await policy.describe("cnsa2-strict");
    expect(summary.signatures.allowed).toEqual(["ML-DSA-87"]);
    expect(summary.signatures.default).toBe("ML-DSA-87");
    expect(summary.tls.minVersion).toContain("1.3");
    for (const name of policy.profiles) {
      expect((await policy.describe(name)).name).toBe(name);
    }
  });
});

function customProfile(): string {
  const source = readFileSync(new URL("../../../crates/policy/profiles/cnsa2-strict.toml", import.meta.url), "utf8");
  return source.replace('name = "cnsa2-strict"', 'name = "acme-internal"');
}

describe("argument checks reported against the policy functions", () => {
  it("tokenBudget refuses byte counts outside 0 to 1 MiB in TypeScript, saying what is allowed", async () => {
    for (const field of ["payloadBytes", "otherHeaderBytes", "requestLineBytes", "dpopProofPayloadBytes"] as const) {
      for (const value of [-1, 2 ** 32, 2 ** 40, 1_048_577]) {
        const token = field === "payloadBytes" ? { payloadBytes: value } : { payloadBytes: 10, [field]: value };
        const error = await rejectsWith(policy.tokenBudget("compat", token), "ERR_INVALID_ARGUMENT");
        expect(error.message).toBe(
          `token.${field} must be a whole number of bytes from 0 to 1048576 (1 MiB), got ${value}`,
        );
        expect(error.message).not.toContain("usize");
      }
    }
    expect((await policy.tokenBudget("pq-web", { payloadBytes: 0 })).profile).toBe("pq-web");
    expect((await policy.tokenBudget("pq-web", { payloadBytes: 1_048_576 })).fits).toBe(false);
    for (const bits of [-5, 0, 2 ** 32]) {
      const error = await rejectsWith(
        policy.tokenBudget("compat", { payloadBytes: 10, rsaModulusBits: bits }),
        "ERR_INVALID_ARGUMENT",
      );
      expect(error.message).toContain("bits such as 2048");
      expect(error.message).not.toContain("u32");
    }
  });

  it("check suggests the exact name for a name that differs in punctuation, case or two letters", async () => {
    for (const [given, suggested] of [
      ["mldsa65", "ML-DSA-65"],
      ["ML_DSA_87", "ML-DSA-87"],
      ["ES-256", "ES256"],
      ["RS257", "RS256"],
      ["ml-dsa-65", "ML-DSA-65"], // the registry's own case-only suggestion is kept
    ] as const) {
      const error = await rejectsWith(policy.check("pq-web", given, "verify"), "ERR_UNKNOWN_ALGORITHM");
      expect(error.message).toContain(`did you mean "${suggested}"?`);
      expect(error.message.match(/did you mean/g)).toHaveLength(1);
      expect((await policy.check("pq-web", suggested, "verify")).algorithm).toBe(suggested);
    }
    const none = await rejectsWith(policy.check("pq-web", "zzz", "verify"), "ERR_UNKNOWN_ALGORITHM");
    expect(none.message).not.toContain("did you mean");
  });
});
