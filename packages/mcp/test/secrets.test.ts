// generate_signing_key writes the private key to a new 0600 file and
// nowhere else. The scan at the end checks every tool result of this file
// (and of a pass through every tool with the private key as input) for the
// private material, in every encoding.

import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { jwk, jwt, type PrivateJwk } from "latticegate";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { connect, text, transcript } from "./helpers.js";

let session: Awaited<ReturnType<typeof connect>>;
let dir: string;
const logged: string[] = [];
beforeAll(async () => {
  session = await connect();
  dir = await mkdtemp(join(tmpdir(), "latticegate-mcp-"));
  for (const method of ["log", "info", "warn", "error", "debug"] as const) {
    vi.spyOn(console, method).mockImplementation((...args: unknown[]) => {
      logged.push(args.map(String).join(" "));
    });
  }
});
afterAll(async () => {
  vi.restoreAllMocks();
  await session.close();
  await rm(dir, { recursive: true, force: true });
});

/** Every encoding of a private JWK's seed that could leak. */
function encodings(privateJwk: PrivateJwk): string[] {
  const seed = Buffer.from(privateJwk.priv, "base64url");
  expect(seed.length).toBe(32);
  return [
    privateJwk.priv,
    seed.toString("hex"),
    seed.toString("hex").toUpperCase(),
    seed.toString("base64"),
    seed.toString("base64").replace(/=+$/, ""),
    JSON.stringify(Array.from(seed)).slice(1, -1), // "12,34,..." as a byte array would print
  ];
}

describe("generate_signing_key", () => {
  it("writes the private JWK to a new 0600 file and returns only the public key", async () => {
    const path = join(dir, "issuer.jwk");
    const result = await session.call("generate_signing_key", { path });
    expect(result.isError).toBeFalsy();
    const privateJwk = JSON.parse(await readFile(path, "utf8")) as PrivateJwk;
    expect(privateJwk).toMatchObject({ kty: "AKP", alg: "ML-DSA-65" });
    if (process.platform !== "win32") expect((await stat(path)).mode & 0o777).toBe(0o600);
    expect(result.structuredContent).toMatchObject({
      path,
      algorithm: "ML-DSA-65",
      kid: privateJwk.kid,
      publicJwk: await jwk.toPublic(privateJwk),
      mode: "0600",
    });
    expect(Object.keys(result.structuredContent?.publicJwk as object).sort()).toEqual(["alg", "kid", "kty", "pub"]);
    // The pair works: a token signed with the file verifies with the returned public JWK.
    const token = await jwt.sign({ iss: "https://id.example.com", aud: "a" }, privateJwk);
    const verified = await jwt.verify(token, result.structuredContent?.publicJwk as Parameters<typeof jwt.verify>[1], {
      algorithms: ["ML-DSA-65"],
      issuer: "https://id.example.com",
      audience: "a",
    });
    expect(verified.keyId).toBe(privateJwk.kid);
    expect(text(result)).toMatch(/never commit it/);
    expect(text(result)).toMatch(/createIssuer/);
    expect(text(result)).toMatch(/requireAuth/);
  });

  it("makes the parameter set asked for", async () => {
    const path = join(dir, "cnsa.jwk");
    const result = await session.call("generate_signing_key", { path, algorithm: "ML-DSA-87" });
    expect(result.structuredContent).toMatchObject({ algorithm: "ML-DSA-87", publicJwk: { alg: "ML-DSA-87" } });
    expect(JSON.parse(await readFile(path, "utf8"))).toMatchObject({ alg: "ML-DSA-87" });
  });

  it("refuses to overwrite an existing file and leaves it unchanged", async () => {
    const path = join(dir, "existing.jwk");
    await writeFile(path, "keep me");
    const result = await session.call("generate_signing_key", { path });
    expect(result.isError).toBe(true);
    expect(text(result)).toMatch(/already exists; generate_signing_key never overwrites/);
    expect(result.structuredContent?.error).toMatchObject({ code: "file-exists" });
    expect(await readFile(path, "utf8")).toBe("keep me");
  });

  it("refuses a relative path, a missing directory and a directory", async () => {
    const relative = await session.call("generate_signing_key", { path: "issuer.jwk" });
    expect(relative.isError).toBe(true);
    expect(text(relative)).toMatch(/must be absolute/);
    const missing = await session.call("generate_signing_key", { path: join(dir, "no", "such", "dir", "k.jwk") });
    expect(missing.isError).toBe(true);
    expect(text(missing)).toMatch(/does not exist; create it first/);
    const directory = await session.call("generate_signing_key", { path: dir });
    expect(directory.isError).toBe(true);
  });

  it("warns when the file is inside a git work tree", async () => {
    const repo = join(dir, "repo");
    await rm(repo, { recursive: true, force: true });
    await import("node:fs/promises").then((fs) => fs.mkdir(join(repo, ".git"), { recursive: true }));
    const result = await session.call("generate_signing_key", { path: join(repo, "issuer.jwk") });
    expect(result.structuredContent?.gitWorkTree).toBe(repo);
    expect(text(result)).toMatch(/inside the git work tree/);
  });
});

describe("no private key in any output", () => {
  it("never repeats private material, whatever the tools are given", async () => {
    const path = join(dir, "scan.jwk");
    const generated = await session.call("generate_signing_key", { path });
    expect(generated.isError).toBeFalsy();
    const privateText = await readFile(path, "utf8");
    const privateJwk = JSON.parse(privateText) as PrivateJwk;
    const secrets = encodings(privateJwk);
    const publicJwk = await jwk.toPublic(privateJwk);
    const token = await jwt.sign({ iss: "https://id.example.com", sub: "user-123", aud: "orders-api" }, privateJwk);
    const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");

    // Every tool, with the private key where a careless caller might put it.
    await session.call("jwt_verify", {
      token,
      keys: privateJwk,
      algorithms: ["ML-DSA-65"],
      issuer: "https://id.example.com",
      audience: "orders-api",
    });
    await session.call("jwt_verify", {
      token,
      keys: privateText,
      algorithms: ["ML-DSA-65"],
      issuer: "https://id.example.com",
      audience: "orders-api",
    });
    await session.call("jwt_verify", {
      token,
      keys: { keys: [privateJwk] },
      algorithms: ["ML-DSA-65"],
      issuer: "https://id.example.com",
      audience: "orders-api",
    });
    await session.call("jwt_verify", {
      token,
      keys: [publicJwk, privateJwk],
      algorithms: ["ML-DSA-65"],
      issuer: "https://id.example.com",
      audience: "orders-api",
    });
    await session.call("jwt_verify", {
      token,
      keys: publicJwk,
      algorithms: ["ML-DSA-65"],
      issuer: "https://id.example.com",
      audience: "orders-api",
    });
    await session.call("jwt_verify", {
      token: privateJwk.priv,
      keys: publicJwk,
      algorithms: ["ML-DSA-65"],
      issuer: "x",
      audience: "y",
    });
    await session.call("jwt_verify", {
      token: privateText,
      keys: publicJwk,
      algorithms: ["ML-DSA-65"],
      issuer: "x",
      audience: "y",
    });
    await session.call("auth_check", {
      authorization: `Bearer ${token}`,
      keys: privateJwk,
      issuer: "https://id.example.com",
      audience: "orders-api",
    });
    await session.call("auth_check", {
      authorization: `Bearer ${privateJwk.priv}`,
      keys: publicJwk,
      issuer: "https://id.example.com",
      audience: "orders-api",
    });
    await session.call("auth_check", {
      authorization: privateText,
      keys: publicJwk,
      issuer: "https://id.example.com",
      audience: "orders-api",
    });
    await session.call("jwt_inspect", { token: privateText });
    await session.call("jwt_inspect", { token: privateJwk.priv });
    await session.call("jwt_inspect", {
      token: `${encode({ alg: "ML-DSA-65", jwk: privateJwk })}.${encode({ key: privateJwk })}.AAAA`,
    });
    await session.call("token_budget", { profile: "pq-web", claims: { key: privateJwk } });
    await session.call("token_budget", {
      profile: "pq-web",
      claims: { key: privateJwk },
      transport: "cookie",
      cookieName: privateJwk.priv,
    });
    await session.call("explain_error", { code: privateJwk.priv });
    await session.call("policy_check", { profile: "pq-web", algorithm: privateJwk.priv, use: "sign" });
    await session.call("policy_describe", { profile: privateJwk.priv });
    await session.call("get_recipe", { id: privateJwk.priv });
    await session.call("list_recipes", { [privateJwk.priv]: true });
    await session.call("generate_signing_key", { path });
    await session.call("generate_signing_key", { path: privateJwk.priv });
    for (const resource of (await session.client.listResources()).resources) {
      transcript.push(JSON.stringify(await session.client.readResource({ uri: resource.uri })));
    }

    const everything = [...transcript, ...logged].join("\n");
    expect(transcript.length).toBeGreaterThan(25);
    for (const secret of secrets) expect(everything).not.toContain(secret);
  });
});
