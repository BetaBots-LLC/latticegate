// The reading of the Authorization header is the Rust core's: every set of header lines of
// vectors/adapter-cases/bearer-values.json (exported from latticegate-tower's reading, the reference)
// gets the token, or the code and status, the file holds.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { createAuthenticator } from "../dist/auth.js";
import { bearerToken } from "../dist/http.js";
import { jwk, LatticegateError } from "../dist/node.js";

/** The number of sets of header lines in the file: a file with another number is stale or truncated. */
const BEARER_VALUE_COUNT = 2038;

type Encoded = string | readonly (string | { readonly repeat: string; readonly count: number })[];

interface BearerValue {
  readonly lines: readonly Encoded[];
  readonly token?: Encoded;
  readonly code?: string;
  readonly status?: number;
  readonly nonAscii?: boolean;
}

const file = JSON.parse(
  readFileSync(new URL("../../../vectors/adapter-cases/bearer-values.json", import.meta.url), "utf8"),
) as { readonly format: string; readonly count: number; readonly values: readonly BearerValue[] };

/**
 * A line or token of the file as the header value Node.js and undici hand over: each byte as the Latin-1
 * character of the same number, which is how the file writes them. (A runtime that decodes header bytes as UTF-8
 * would see the values marked nonAscii differently.)
 */
function decode(value: Encoded): string {
  if (typeof value === "string") return value;
  return value.map((part) => (typeof part === "string" ? part : part.repeat.repeat(part.count))).join("");
}

describe("the Authorization header is read by the rules of bearer-values.json", () => {
  it("gives every set of header lines the token, or the code and status, of the reference", async () => {
    expect(file.format).toBe("latticegate-bearer-values/v1");
    expect(file.count).toBe(BEARER_VALUE_COUNT);
    expect(file.values).toHaveLength(BEARER_VALUE_COUNT);
    const auth = createAuthenticator({
      issuer: "https://id.example.com",
      audience: "orders-api",
      keys: await jwk.toPublic(await jwk.generate()),
    });
    const wrong: string[] = [];
    let ran = 0;
    for (const [index, value] of file.values.entries()) {
      const lines = value.lines.map(decode);
      const request = { headers: {}, headersDistinct: { authorization: lines } };
      ran++;
      let got: string;
      try {
        const token = bearerToken(request);
        got = `token ${JSON.stringify(token)}`;
      } catch (error) {
        if (!(error instanceof LatticegateError)) throw error;
        got = `${error.code} (${auth.failure(error).status})`;
      }
      const want =
        value.token === undefined ? `${value.code} (${value.status})` : `token ${JSON.stringify(decode(value.token))}`;
      if (got !== want) wrong.push(`value ${index} ${JSON.stringify(lines).slice(0, 80)}: ${got}, want ${want}`);
    }
    expect(ran).toBe(BEARER_VALUE_COUNT);
    expect(wrong, wrong.slice(0, 10).join("\n")).toEqual([]);
    // Every set with a byte from 0x80 is marked, so that a runtime that decodes UTF-8 knows which ones it sees
    // differently.
    for (const value of file.values) {
      const bytes = value.lines.map(decode).join("");
      expect(value.nonAscii === true, bytes.slice(0, 40)).toBe([...bytes].some((c) => c.charCodeAt(0) >= 0x80));
    }
  });
});
