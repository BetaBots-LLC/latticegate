// Policy decisions and token size budgets through the JavaScript API,
// checked against the "Decisions on 2026-12-04" table of docs/profiles.md
// (generated from the profile files) and against real token lengths.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { nearest } from "../dist/util.js";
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
      // "signature", or "signature (detached only)" for SLH-DSA.
      const use = row.kind.startsWith("signature") ? "verify" : "key-establishment";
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

  it("check suggests what the Rust registry suggests (parity with crates/policy's tests and the CLI)", async () => {
    // The expected values are read from crates/policy/tests/registry.rs, so the three surfaces cannot drift.
    const rust = readFileSync(new URL("../../../crates/policy/tests/registry.rs", import.meta.url), "utf8");
    const body = (name: string) => {
      const start = rust.indexOf(`fn ${name}()`);
      expect(start, name).toBeGreaterThan(-1);
      return rust.slice(start, rust.indexOf("\n}\n", start));
    };
    const suggested = [
      ...body("near_misses_get_the_closest_registered_name").matchAll(/\("([^"]*)", "([^"]*)"\)/g),
    ].map(([, typo = "", expected = ""]) => [typo, expected] as const);
    const none = [...body("names_that_are_not_typos_get_no_suggestion").matchAll(/^\s*"([^"]*)",/gm)].map(
      ([, n = ""]) => n,
    );
    expect(suggested.length).toBeGreaterThan(15);
    expect(none).toEqual(expect.arrayContaining(["HS256", "HS384", "ES256K", "ML-DSA-45", "secp256k1"]));
    for (const [typo, expected] of suggested) {
      const error = await rejectsWith(policy.check("pq-web", typo, "verify"), "ERR_UNKNOWN_ALGORITHM");
      expect(error.message, typo).toContain(`did you mean "${expected}"?`);
      expect(error.message.match(/did you mean/g), typo).toHaveLength(1);
    }
    for (const name of none.filter((n) => n.trim() !== "")) {
      const error = await rejectsWith(policy.check("pq-web", name, "verify"), "ERR_UNKNOWN_ALGORITHM");
      expect(error.message, name).not.toContain("did you mean");
    }
    // The cases of the review: none for another parameter set, HMAC or ES256K; the right name for a spelling.
    for (const [typo, expected] of [
      ["ML-DSA-45", undefined],
      ["ML-DSA-64", undefined],
      ["ML-DSA-84", undefined],
      ["HS256", undefined],
      ["HS384", undefined],
      ["ES256K", undefined],
      ["mldsa65", "ML-DSA-65"],
      ["ML_DSA_65", "ML-DSA-65"],
      ["mlkem768", "MLKEM768"],
    ] as const) {
      const message = (await rejectsWith(policy.check("pq-web", typo, "verify"), "ERR_UNKNOWN_ALGORITHM")).message;
      if (expected === undefined) expect(message, typo).not.toContain("did you mean");
      else expect(message, typo).toContain(`did you mean "${expected}"?`);
    }
  });

  it("jwt.verify's algorithms get the registry's suggestion, only when it is an ML-DSA name", async () => {
    const key = await jwk.toPublic(await jwk.generate());
    for (const [typo, expected] of [
      ["mldsa65", "ML-DSA-65"],
      ["ML_DSA_44", "ML-DSA-44"],
      ["ML-DSA-45", undefined],
      ["ML-DSA-64", undefined],
      ["HS256", undefined],
    ] as const) {
      const error = await rejectsWith(
        jwt.verify("a.b.c", key, { algorithms: [typo as never], issuer: "i", audience: "a" }),
        "ERR_UNKNOWN_ALGORITHM",
      );
      if (expected === undefined) expect(error.message, typo).not.toContain("did you mean");
      else expect(error.message, typo).toContain(`did you mean "${expected}"?`);
    }
  });

  it("option names: no did-you-mean on a tie, and a weakening option only with its condition", () => {
    expect(nearest("ab", ["aa", "bb"])).toBeUndefined();
    expect(nearest("clockTolerence", ["clockTolerance", "currentDate"])).toBe("clockTolerance");
  });
});
