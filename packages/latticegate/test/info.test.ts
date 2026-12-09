// info(): the honest labelling is part of the API.

import { describe, expect, it } from "vitest";
import { info, init, version, warnings } from "./helpers.js";

describe("info", () => {
  it("states the backend, maturity and limits", async () => {
    await init();
    const result = await info();
    // Where ML-DSA and ML-KEM run depends on the switch and the runtime (decision record 0014):
    // backend sums up the per-algorithm paths; the paths themselves are tested in crypto-path.test.ts.
    const paths = Object.values(result.primitives).map((entry) => entry.path);
    expect(Object.keys(result.primitives)).toEqual([
      "ML-DSA-44",
      "ML-DSA-65",
      "ML-DSA-87",
      "ML-KEM-512",
      "ML-KEM-768",
      "ML-KEM-1024",
    ]);
    expect(result.backend).toBe(new Set(paths).size === 1 ? paths[0] : "mixed");
    expect(result.crypto).toBe(process.env.LATTICEGATE_CRYPTO || "auto");
    if (process.env.LATTICEGATE_CRYPTO === "wasm") expect(result.backend).toBe("wasm");
    for (const entry of Object.values(result.primitives)) expect(entry.reason.length).toBeGreaterThan(10);
    expect(result.implementation).toBe("latticegate-rust");
    expect(result.maturity).toBe("experimental — unaudited");
    expect(result.audited).toBe(false);
    expect(result.validated).toBe(false);
    expect(result.constantTime).toBe(false);
    expect(result.version).toBe(version);
    expect(result.algorithms.signature).toEqual(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]);
    expect(result.algorithms.kem).toEqual(["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]);
    expect(result.components.map((c) => c.name)).toContain("getrandom");
    expect(result.components.find((c) => c.name === "getrandom")?.provides).toContain("crypto.getRandomValues");
    expect(result.warnings).toBe(warnings);
    const all = warnings.join(" ");
    for (const phrase of [
      "No timing guarantee",
      "same origin",
      "server or in a platform authenticator",
      "hybrid post-quantum TLS",
      "getRandomValues at the time of each call",
      "which latticegate has not reviewed",
    ]) {
      expect(all).toContain(phrase);
    }
  });

  it("package.json and the exported version agree", async () => {
    const { readFileSync } = await import("node:fs");
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string };
    expect(pkg.version).toBe(version);
  });
});
