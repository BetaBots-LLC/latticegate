// Every LatticegateError links to its entry in the error reference
// (docs/errors.md): the link is built from the code, and these tests check
// it against the anchors the page really has, for every code of ErrorCode.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { type ErrorCode, jwk, jwt, LatticegateError, mldsa } from "../dist/node.js";
import { rejects } from "./kit-helpers.js";

const repo = fileURLToPath(new URL("../../../", import.meta.url));
const page = readFileSync(`${repo}docs/errors.md`, "utf8");
const source = readFileSync(`${repo}packages/latticegate/src/errors.ts`, "utf8");
const PAGE_URL = "https://github.com/BetaBots-LLC/latticegate/blob/main/docs/errors.md";

/** The anchor GitHub gives a heading: lower case, punctuation other than "-" and "_" removed, spaces as "-". */
const githubAnchor = (heading: string) =>
  heading
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, "")
    .replace(/\s/g, "-");

const anchors = new Set([...page.matchAll(/^#{1,6} (.+)$/gm)].map(([, heading = ""]) => githubAnchor(heading)));
const codes = [
  ...(/export type ErrorCode\s*=([\s\S]*?);/.exec(source)?.[1] ?? "")
    .replace(/\/\/[^\n]*/g, "")
    .matchAll(/"(ERR_\w+)"/g),
].map(([, code = ""]) => code as ErrorCode);

describe("error.docs", () => {
  it("every code links to an anchor docs/errors.md has", () => {
    expect(codes.length).toBeGreaterThanOrEqual(50);
    for (const code of codes) {
      const error = new LatticegateError(code, "a message", "argument");
      const [url, anchor = ""] = error.docs.split("#");
      expect(url).toBe(PAGE_URL);
      expect(anchors.has(anchor), `${code}: docs/errors.md has no heading with the anchor #${anchor}`).toBe(true);
      expect(anchor).toBe(githubAnchor(code));
    }
  });

  it("leaves the message and toString() as they were", () => {
    const error = new LatticegateError("ERR_JWT_EXPIRED", "the token expired", "policy");
    expect(error.message).toBe("the token expired");
    expect(error.toString()).toBe("LatticegateError: the token expired");
    expect(error).toMatchObject({ code: "ERR_JWT_EXPIRED", kind: "policy", docs: `${PAGE_URL}#err_jwt_expired` });
  });

  it("is set on errors from the TypeScript layer and from the WebAssembly module", async () => {
    const key = await jwk.generate();
    const token = await jwt.sign({ iss: "i", aud: "a", exp: 1 }, key);
    const expired = await rejects(
      jwt.verify(token, await jwk.toPublic(key), { algorithms: ["ML-DSA-65"], issuer: "i", audience: "a" }),
      "ERR_JWT_EXPIRED",
    );
    expect(expired.docs).toBe(`${PAGE_URL}#err_jwt_expired`);
    const configuration = await rejects(
      jwt.verify(token, await jwk.toPublic(key), {
        algorithms: ["ML-DSA-65"],
        issuer: "i",
        audience: "a",
        leeway: 5,
      } as never),
      "ERR_CONFIGURATION",
    );
    expect(configuration.docs).toBe(`${PAGE_URL}#err_configuration`);
    const pair = await mldsa.generateKeyPair();
    const forged = await rejects(
      mldsa.verify("ML-DSA-65", pair.publicKey, "m", new Uint8Array(3309)),
      "ERR_SIGNATURE_INVALID",
    );
    expect(forged.docs).toBe(`${PAGE_URL}#err_signature_invalid`);
  });
});
