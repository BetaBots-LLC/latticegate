#!/usr/bin/env node
// Packs the package as npm would publish it, installs the tarball into a
// temporary project, and checks that:
//   1. the tarball holds exactly the files "files" promises (the .wasm as a
//      separate asset, never inlined as base64; no sources, tests or maps),
//      and its one bin only points to the command-line tool's package;
//   2. every "exports" condition resolves to the promised file, every auth
//      kit subpath (latticegate/jwks, /issuer, /session, /auth, /hono,
//      /express, /fastify, /tanstack-start, /koa, /elysia, /nestjs,
//      /sveltekit, /h3, /astro, /react-router, /exchange, /better-auth,
//      /testing, /client) resolves, unexported paths are
//      refused, and the root entry loads none of the kit's modules;
//      latticegate/client imports nothing but its error class: no
//      WebAssembly, no "#platform", no other module of the package;
//   3. the package and every kit subpath work when imported by name from
//      Node.js, Deno and Bun (each runtime that is installed; missing ones
//      are reported, not faked), with no framework installed (an exchange of
//      a fake provider's ES256 token, the test issuer and a hand-written
//      claims schema among them); latticegate/better-auth,
//      which needs Better Auth at run time, works where it is installed;
//      latticegate/client attaches, refreshes and refuses as documented;
//   4. TypeScript consumers type-check with moduleResolution NodeNext and
//      Bundler: the root and the framework-free subpaths (the exchange
//      included) with full library checking, the adapters (typed claims of
//      a claims schema in each) and the Better Auth plugin against the real
//      framework types;
//   5. a server bundle that inlines the package (Vite SSR with
//      ssr.noExternal: true, which copies no .wasm file) still loads the
//      module from the installed package, and where the package is not
//      installed fails with ERR_WASM_LOAD and a message naming the fix, and
//      works after init() with the bytes;
//   6. a browser app that imports only latticegate/client (vite build)
//      emits no .wasm file and none of the module's code, and its size is
//      printed.
// Run `pnpm build` first. Usage: node scripts/test-exports.mjs [--keep]

import { execFileSync, spawnSync } from "node:child_process";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const packageDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const keep = process.argv.includes("--keep");
const work = mkdtempSync(join(process.env.LATTICEGATE_TMP ?? tmpdir(), "latticegate-exports-"));
const failures = [];
const notes = [];

function check(condition, message) {
  if (condition) {
    console.log(`  ok   ${message}`);
  } else {
    console.log(`  FAIL ${message}`);
    failures.push(message);
  }
}

function run(command, args, options = {}) {
  return spawnSync(command, args, { encoding: "utf8", ...options });
}

function have(command) {
  return run(command, ["--version"]).status === 0;
}

// 1. Pack and inspect the tarball.
console.log("> pack");
execFileSync("pnpm", ["pack", "--pack-destination", work], { cwd: packageDir, stdio: "inherit" });
const tarball = join(
  work,
  readdirSync(work).find((f) => f.endsWith(".tgz")),
);
const listing = execFileSync("tar", ["-tzf", tarball], { encoding: "utf8" })
  .trim()
  .split("\n")
  .map((f) => f.replace(/^package\//, ""))
  .sort();
const expected = [
  "bin/cli-hint.js",
  "LICENSE-APACHE",
  "LICENSE-MIT",
  "README.md",
  "package.json",
  ...[
    "auth",
    "better-auth",
    "browser",
    "claims",
    "classical",
    "client",
    "crypto-mode",
    "astro",
    "elysia",
    "errors",
    "exchange",
    "exchange-preset",
    "exchange-presets",
    "express",
    "fastify",
    "h3",
    "hono",
    "http",
    "index",
    "info",
    "issuer",
    "jwk",
    "jwks",
    "jwt",
    "jwt-split",
    "keycache",
    "keysource",
    "koa",
    "loader",
    "mldsa",
    "mlkem",
    "nestjs",
    "node",
    "paths",
    "policy",
    "primitives",
    "private-key",
    "react-router",
    "seed",
    "selftest-vectors",
    "session",
    "sveltekit",
    "tanstack-start",
    "telemetry",
    "testing",
    "util",
    "workerd",
  ].flatMap((m) => [`dist/${m}.d.ts`, `dist/${m}.js`]),
  "dist/wasm/latticegate.d.ts",
  "dist/wasm/latticegate.js",
  "dist/wasm/latticegate_bg.wasm",
].sort();
console.log("> tarball contents");
check(
  JSON.stringify(listing) === JSON.stringify(expected),
  `tarball holds exactly the ${expected.length} expected files`,
);
if (JSON.stringify(listing) !== JSON.stringify(expected)) {
  console.log(`    got:      ${listing.join(" ")}\n    expected: ${expected.join(" ")}`);
}

// Install into a fresh project.
const project = join(work, "project");
mkdirSync(project);
writeFileSync(join(project, "package.json"), JSON.stringify({ name: "consumer", private: true, type: "module" }));
execFileSync("npm", ["install", "--no-audit", "--no-fund", "--ignore-scripts", "--offline", tarball], {
  cwd: project,
  stdio: "inherit",
});
const installed = join(project, "node_modules/latticegate");
function exportsMap0() {
  return JSON.parse(readFileSync(join(installed, "package.json"), "utf8")).exports["."];
}
for (const file of readdirSync(join(installed, "dist")).filter((f) => f.endsWith(".js"))) {
  const text = readFileSync(join(installed, "dist", file), "utf8");
  // "AGFzbQ" is base64 for "\0asm", the start of every WebAssembly module.
  check(!text.includes("AGFzbQ"), `dist/${file} does not inline the WebAssembly module`);
}
const wasmHeader = readFileSync(join(installed, "dist/wasm/latticegate_bg.wasm")).subarray(0, 4);
check(wasmHeader.toString("latin1") === "\0asm", "dist/wasm/latticegate_bg.wasm is a WebAssembly module");

// `npx latticegate doctor` runs the package's one bin, which names the
// command-line tool's package (decision record 0008): no binary, under 1 kB.
const hint = join(installed, "bin/cli-hint.js");
check(readFileSync(hint).length < 1024, "bin/cli-hint.js is under 1 kB");
const pointer = run("node", [hint, "doctor", "--json"], { cwd: project });
check(
  pointer.status === 2 && pointer.stdout === "" && pointer.stderr.includes("`npx latticegate-cli doctor --json`"),
  "bin/cli-hint.js points to npx latticegate-cli and exits 2",
);

// 2. Export conditions, resolved by Node.js itself.
console.log("> exports map");
const resolveWith = (specifier, conditions) => {
  const args = [...conditions.map((c) => `--conditions=${c}`), "--input-type=module", "-e"];
  const out = run("node", [...args, `console.log(import.meta.resolve(${JSON.stringify(specifier)}))`], {
    cwd: project,
  });
  return out.status === 0
    ? out.stdout.trim().replace(/^file:\/\/.*node_modules\/latticegate\//, "")
    : `error: ${out.stderr.split("\n").find((l) => l.includes("ERR_")) ?? out.stderr}`;
};
for (const [conditions, file] of [
  [[], "dist/node.js"],
  [["browser"], "dist/node.js"], // "node" is listed first and Node.js always sets it
  [["workerd"], "dist/workerd.js"],
  [["deno"], "dist/node.js"],
  [["bun"], "dist/node.js"],
]) {
  check(resolveWith("latticegate", conditions) === file, `latticegate with [${conditions}] -> ${file}`);
}
check(
  resolveWith("latticegate/latticegate.wasm", []) === "dist/wasm/latticegate_bg.wasm",
  "latticegate/latticegate.wasm -> the .wasm file",
);
check(resolveWith("latticegate/package.json", []) === "package.json", "latticegate/package.json is exported");
const KIT = [
  "jwks",
  "issuer",
  "session",
  "auth",
  "hono",
  "express",
  "fastify",
  "tanstack-start",
  "koa",
  "elysia",
  "nestjs",
  "sveltekit",
  "h3",
  "astro",
  "react-router",
  "exchange",
  "better-auth",
  "testing",
  "client",
];
for (const subpath of KIT) {
  for (const conditions of [[], ["workerd"], ["browser"], ["deno"], ["bun"]]) {
    check(
      resolveWith(`latticegate/${subpath}`, conditions) === `dist/${subpath}.js`,
      `latticegate/${subpath} with [${conditions}] -> dist/${subpath}.js`,
    );
  }
}
for (const internal of ["http", "keycache", "paths", "classical", "exchange-preset", "exchange-presets", "telemetry"]) {
  check(
    resolveWith(`latticegate/${internal}`, []).includes("ERR_PACKAGE_PATH_NOT_EXPORTED"),
    `the internal module ${internal} is not exported`,
  );
}
// The kit's modules find the platform entry through the package's own "#platform" import.
const platform = JSON.parse(readFileSync(join(installed, "package.json"), "utf8")).imports["#platform"];
check(
  JSON.stringify(platform) ===
    JSON.stringify(Object.fromEntries(Object.entries(exportsMap0()).filter(([k]) => k !== "types"))),
  '"#platform" has the conditions of the root export',
);
// Nothing of the kit is loaded by `import "latticegate"`: walk the root entry's relative imports.
const reachable = new Set();
const walk = (file) => {
  if (reachable.has(file)) return;
  reachable.add(file);
  const text = readFileSync(join(installed, "dist", file), "utf8");
  for (const [, target] of text.matchAll(/(?:from|import)\s*"\.\/([\w-]+\.js)"/g)) walk(target);
};
for (const entry of ["node.js", "browser.js", "workerd.js"]) walk(entry);
const loadedKit = [...reachable].filter((f) =>
  [...KIT, "http", "keycache", "paths", "classical", "exchange-preset", "exchange-presets", "telemetry"].includes(
    f.replace(/\.js$/, ""),
  ),
);
check(
  loadedKit.length === 0,
  `the root entries load none of the kit's modules${loadedKit.length ? `: ${loadedKit}` : ""}`,
);
check(
  resolveWith("latticegate/dist/index.js", []).includes("ERR_PACKAGE_PATH_NOT_EXPORTED"),
  "internal files are not exported",
);
// latticegate/client loads no WebAssembly: its whole import graph is itself and the error class.
const clientGraph = new Set();
const walkClient = (file) => {
  if (clientGraph.has(file)) return;
  clientGraph.add(file);
  const text = readFileSync(join(installed, "dist", file), "utf8");
  check(
    !/["']#platform["']|wasm\/|\.wasm|loader\.js/.test(text),
    `dist/${file} (latticegate/client) names no WebAssembly`,
  );
  for (const [, target] of text.matchAll(/(?:from|import)\s*"\.\/([\w/-]+\.js)"/g)) walkClient(target);
  check(!/(?:from|import)\s*"(?!\.\/)[^"]+"/.test(text.replace(/^\s*\*.*$/gm, "")), `dist/${file} imports no package`);
};
walkClient("client.js");
check(
  JSON.stringify([...clientGraph].sort()) === JSON.stringify(["client.js", "errors.js"]),
  `latticegate/client loads only client.js and errors.js (${[...clientGraph].join(", ")})`,
);

// What bundlers see: the export map's condition order, browser first in "browser" builds.
const exportsMap = exportsMap0();
const pick = (conditions) =>
  Object.entries(exportsMap).find(([key]) => key === "default" || conditions.includes(key))?.[1];
check(
  pick(["import", "browser", "module"]) === "./dist/browser.js",
  "a browser bundler (conditions import, browser) gets dist/browser.js",
);
check(
  pick(["workerd", "worker", "browser", "import"]) === "./dist/workerd.js",
  "Wrangler (workerd, worker, browser) gets dist/workerd.js",
);
check(pick(["import"]) === "./dist/browser.js", "an unknown runtime gets the fetch-based default");
check(Object.keys(exportsMap)[0] === "types", '"types" is the first condition');

// 3. Use it by name from each runtime.
console.log("> runtimes");
writeFileSync(
  join(project, "smoke.mjs"),
  `import { info, jwk, jwt, mldsa, mlkem, policy } from "latticegate";
const privateKey = await jwk.generate();
const token = await jwt.sign({ iss: "https://id.example.com", sub: "u", aud: "api" }, privateKey);
const { claims } = await jwt.verify(token, await jwk.toPublic(privateKey), { algorithms: ["ML-DSA-65"], issuer: "https://id.example.com", audience: "api" });
const k = await mlkem.generateKeyPair();
const e = await mlkem.encapsulate(k.algorithm, k.publicKey);
const s = await mlkem.decapsulate(k.algorithm, k.privateKey, e.ciphertext);
const d = await mldsa.generateKeyPair("ML-DSA-87");
const ok = await mldsa.verify("ML-DSA-87", d.publicKey, "x", await mldsa.sign("ML-DSA-87", d.privateKey, "x"));
const decision = await policy.check("pq-web", "ES256", "verify");
const i = await info();
const paths = Object.entries(i.primitives).map(([name, p]) => name + " " + p.path).join(", ");
console.log(JSON.stringify({ entry: import.meta.resolve("latticegate").replace(/^.*latticegate\\//, ""), sub: claims.sub, kem: s.every((b, j) => b === e.sharedSecret[j]), ok, decision: decision.decision, backend: i.backend, crypto: i.crypto, paths, implementation: Object.values(i.primitives).find((p) => p.path === "runtime")?.implementation }));
`,
);
writeFileSync(
  join(project, "kit-smoke.mjs"),
  `import { jwk } from "latticegate";
import { createAuthenticator } from "latticegate/auth";
import * as astro from "latticegate/astro";
import * as elysia from "latticegate/elysia";
import * as express from "latticegate/express";
import * as fastify from "latticegate/fastify";
import * as h3 from "latticegate/h3";
import * as hono from "latticegate/hono";
import { createIssuer } from "latticegate/issuer";
import * as koa from "latticegate/koa";
import * as nestjs from "latticegate/nestjs";
import * as reactRouter from "latticegate/react-router";
import * as sveltekit from "latticegate/sveltekit";
import { createRemoteJwkSet } from "latticegate/jwks";
import { createMemorySessionStore, createSessionManager } from "latticegate/session";
import * as start from "latticegate/tanstack-start";
import { createTokenExchange, oidc } from "latticegate/exchange";
import { checkAdapter, createAdapterFixture, createTestIssuer } from "latticegate/testing";
const issuer = await createIssuer({ issuer: "https://id.example.com", key: await jwk.generate(), audience: "api" });
const keys = createRemoteJwkSet("https://id.example.com/jwks", { fetch: async () => issuer.jwksResponse() });
const auth = createAuthenticator({ issuer: "https://id.example.com", audience: "api", keys, scopes: ["read"] });
const token = await issuer.sign({ sub: "u", scope: "read" });
const ok = await auth.authenticate(new Request("https://api.example/", { headers: { authorization: "Bearer " + token } }));
const statuses = [];
for (const authorization of [undefined, "Bearer a b", "Bearer " + (await issuer.sign({ sub: "u" }))]) {
  try { await auth.authenticate(new Request("https://api.example/", { headers: authorization ? { authorization } : {} })); } catch (error) { statuses.push(auth.failure(error).status); }
}
const sessions = createSessionManager({ secret: crypto.getRandomValues(new Uint8Array(32)), store: createMemorySessionStore() });
const { setCookie } = await sessions.create({ n: 1 });
const read = await sessions.read(new Request("https://app.example/", { headers: { cookie: setCookie.split(";")[0] } }));
// An exchange of a fake provider's ES256 token (WebCrypto keys, no network) for an ML-DSA token.
const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
const pub = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid: "k1", alg: "ES256", use: "sig" };
delete pub.key_ops; delete pub.ext;
const enc = (v) => btoa(JSON.stringify(v)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const now = Math.floor(Date.now() / 1000);
const input = enc({ alg: "ES256", kid: "k1", typ: "at+jwt" }) + "." + enc({ iss: "https://idp.example", sub: "x", aud: "api", iat: now, exp: now + 600 });
const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, new TextEncoder().encode(input)));
const upstreamToken = input + "." + btoa(String.fromCharCode(...sig)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const tokens = createTokenExchange({
  upstream: oidc({ issuer: "https://idp.example", jwksUri: "https://idp.example/jwks", algorithms: ["ES256"], audience: "api" }),
  issuer: "https://edge.example", key: await jwk.generate(), audiences: ["api"], fetch: async () => Response.json({ keys: [pub] }),
});
const minted = await tokens.exchange(upstreamToken);
const edgeAuth = createAuthenticator({ issuer: "https://edge.example", audience: "api", keys: await tokens.jwks() });
const exchanged = (await edgeAuth.authenticate({ authorization: "Bearer " + minted.accessToken })).claims.sub;
// Ed25519 keys of small order are refused before WebCrypto sees them: on some runtimes a signature
// with R = identity and S = 0 verifies under them for any message (review finding F7).
const identity = new Uint8Array(32); identity[0] = 1;
const b64u = (bytes) => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const smallOrderSet = { keys: [{ kty: "OKP", crv: "Ed25519", x: b64u(identity), kid: "small", alg: "EdDSA" }] };
const edTokens = createTokenExchange({
  upstream: oidc({ issuer: "https://idp.example", jwksUri: "https://idp.example/jwks", algorithms: ["EdDSA"], audience: "api" }),
  issuer: "https://edge.example", key: await jwk.generate(), audiences: ["api"], fetch: async () => Response.json(smallOrderSet),
});
const forgedSignature = new Uint8Array(64); forgedSignature[0] = 1;
const forgedEd = enc({ alg: "EdDSA", kid: "small", typ: "at+jwt" }) + "." + enc({ iss: "https://idp.example", sub: "anyone", aud: "api", iat: now, exp: now + 600 }) + "." + b64u(forgedSignature);
let smallOrder = "accepted";
try { await edTokens.exchange(forgedEd); } catch (error) { smallOrder = error.code; }
// latticegate/testing, and a claims schema written by hand (any Standard Schema; no library installed).
// Not a test run here (no NODE_ENV=test, no test runner): refused unless the option says so.
let guard = "accepted";
try { await createTestIssuer({ audience: "api" }); } catch (error) { guard = error.code; }
const testIssuer = await createTestIssuer({ audience: "api", dangerouslyAllowOutsideTests: true });
const orgSchema = { "~standard": { version: 1, vendor: "smoke", validate: (c) => (typeof c.org === "string" ? { value: { org: c.org } } : { issues: [{ message: "org", path: ["org"] }] }) } };
const typed = createAuthenticator({ ...testIssuer.authenticatorOptions(), claims: orgSchema });
const org = (await typed.authenticate({ authorization: "Bearer " + (await testIssuer.tokenFor({ sub: "u", org: "acme" })) })).claims.org;
let refusedClaims = "accepted";
try { await typed.authenticate({ authorization: "Bearer " + (await testIssuer.tokenFor({ sub: "u", org: 1 })) }); } catch (error) { refusedClaims = error.code; }
// The adapter kit: an adapter of three lines over createAuthenticator passes every case.
const fixture = await createAdapterFixture({ dangerouslyAllowOutsideTests: true });
const kitAuth = createAuthenticator(fixture.authenticatorOptions());
const report = await checkAdapter({ fixture, send: async (request) => {
  try { const result = await kitAuth.authenticate(new Headers(request.headers)); return { status: 200, headers: {}, body: { user: result.claims.sub }, auth: result }; }
  catch (error) { return { ...kitAuth.failure(error), auth: undefined }; }
} });
const adapterKit = report.ok ? report.results.length : report.summary;
console.log(JSON.stringify({ sub: ok.claims.sub, statuses, session: read?.data.n, adapters: [hono, express, fastify, start, koa, elysia, nestjs, sveltekit, h3, astro, reactRouter].map((m) => typeof m.requireAuth).join(","), plugin: typeof fastify.authPlugin, early: [typeof nestjs.requireAuth({ issuer: "https://id.example.com", audience: "api", keys }).middleware, typeof elysia.requireAuth({ issuer: "https://id.example.com", audience: "api", keys }).onRequest].join(","), exchanged, smallOrder, org, refusedClaims, guard, adapterKit }));
`,
);
writeFileSync(
  join(project, "client-smoke.mjs"),
  `import { createAuthFetch, readAuthFailure } from "latticegate/client";
const seen = [];
const fake = async (request) => {
  const authorization = request.headers.get("authorization");
  seen.push(new URL(request.url).origin + " " + (authorization ?? "-"));
  if (request.url.endsWith("/away")) return new Response(null, { status: 302, headers: { location: "https://elsewhere.example/" } });
  if (authorization === "Bearer new") return Response.json({ ok: true });
  return Response.json({ error: "invalid_token", message: "The access token is not valid." }, { status: 401, headers: { "www-authenticate": 'Bearer error="invalid_token"' } });
};
let refreshes = 0;
const api = createAuthFetch({ origins: ["https://api.example.com"], getToken: () => "old", refresh: async () => { refreshes += 1; return "new"; }, fetch: fake });
const statuses = (await Promise.all([1, 2, 3, 4, 5].map((i) => api("https://api.example.com/o?" + i, { method: "POST", body: "b" })))).map((r) => r.status);
await api("https://elsewhere.example/x");
let redirect = "followed";
try { await api("https://api.example.com/away"); } catch (error) { redirect = error.code; }
const refusal = await readAuthFailure(await createAuthFetch({ origins: ["https://api.example.com"], getToken: () => "x", fetch: fake })("https://api.example.com/o"));
console.log(JSON.stringify({ statuses, refreshes, leaked: seen.filter((s) => s.startsWith("https://elsewhere.example") && !s.endsWith(" -")).length, elsewhere: seen.filter((s) => s.startsWith("https://elsewhere.example")).length, redirect, error: refusal?.error }));
`,
);
const runtimes = [
  ["node", ["smoke.mjs"]],
  ["deno", ["run", "--allow-read", "--allow-env", "smoke.mjs"]],
  ["bun", ["smoke.mjs"]],
];
for (const [runtime, args] of runtimes) {
  if (!have(runtime)) {
    notes.push(`${runtime} is not installed: not tested`);
    console.log(`  skip ${runtime} (not installed)`);
    continue;
  }
  const version = run(runtime, ["--version"]).stdout.trim().split("\n")[0];
  const out = run(runtime, args, { cwd: project });
  let result = null;
  try {
    result = JSON.parse(out.stdout.trim().split("\n").at(-1));
  } catch {
    console.log(out.stdout, out.stderr);
  }
  check(
    result?.entry === "dist/node.js" &&
      result.sub === "u" &&
      result.kem === true &&
      result.ok === true &&
      result.decision === "denied" &&
      ["wasm", "runtime", "mixed"].includes(result.backend) &&
      result.crypto === "auto",
    `${runtime} (${version}) imports "latticegate" (${result?.entry ?? "?"}), signs, verifies, encapsulates`,
  );
  // Where ML-DSA and ML-KEM ran (decision record 0014): reported, not assumed.
  console.log(
    `       ${runtime}: backend ${result?.backend}; ${result?.paths}${result?.implementation ? ` (${result.implementation})` : ""}`,
  );
  notes.push(`${runtime} ${version}: ${result?.backend} (${result?.paths})`);
  // The switch, from the environment: LATTICEGATE_CRYPTO=wasm forces WebAssembly everywhere.
  const forced = run(runtime, args, { cwd: project, env: { ...process.env, LATTICEGATE_CRYPTO: "wasm" } });
  let forcedResult = null;
  try {
    forcedResult = JSON.parse(forced.stdout.trim().split("\n").at(-1));
  } catch {
    console.log(forced.stdout, forced.stderr);
  }
  check(
    forcedResult?.crypto === "wasm" && forcedResult.backend === "wasm" && forcedResult.ok === true,
    `${runtime} reads LATTICEGATE_CRYPTO=wasm: every parameter set runs in WebAssembly (${forcedResult?.backend ?? forced.stderr.split("\n")[0]})`,
  );
  const clientOut = run(
    runtime,
    args.map((a) => (a === "smoke.mjs" ? "client-smoke.mjs" : a)),
    { cwd: project },
  );
  let client = null;
  try {
    client = JSON.parse(clientOut.stdout.trim().split("\n").at(-1));
  } catch {
    console.log(clientOut.stdout, clientOut.stderr);
  }
  check(
    JSON.stringify(client?.statuses) === "[200,200,200,200,200]" &&
      client.refreshes === 1 &&
      client.leaked === 0 &&
      client.elsewhere === 1 &&
      client.redirect === "ERR_CLIENT_REDIRECT_REFUSED" &&
      client.error === "invalid_token",
    `${runtime} imports latticegate/client: one refresh for five refused requests, no token to another origin, a redirect there refused, a refusal read (${clientOut.status === 0 ? "ran" : clientOut.stderr.split("\n")[0]})`,
  );
  const kitArgs = args.map((a) => (a === "smoke.mjs" ? "kit-smoke.mjs" : a));
  const kitOut = run(runtime, kitArgs, { cwd: project });
  let kit = null;
  try {
    kit = JSON.parse(kitOut.stdout.trim().split("\n").at(-1));
  } catch {
    console.log(kitOut.stdout, kitOut.stderr);
  }
  check(
    kit?.sub === "u" &&
      JSON.stringify(kit.statuses) === "[401,400,403]" &&
      kit.session === 1 &&
      kit.adapters === Array(11).fill("function").join(",") &&
      kit.plugin === "function" &&
      kit.early === "function,function" &&
      kit.exchanged === "x" &&
      kit.smallOrder === "ERR_JWKS_INVALID" &&
      kit.org === "acme" &&
      kit.refusedClaims === "ERR_JWT_CLAIMS_REJECTED" &&
      kit.guard === "ERR_CONFIGURATION" &&
      kit.adapterKit === 57,
    `${runtime} imports every kit subpath without the frameworks (the early forms of NestJS and Elysia among them) and runs issuer, remote JWK Set, authenticator, sessions, a token exchange (a small-order Ed25519 key refused), the test issuer (refused outside a test run), a claims schema and the adapter kit (${kit?.adapterKit ?? "?"})`,
  );
}

// 4. TypeScript consumers.
console.log("> TypeScript consumers");
writeFileSync(
  join(project, "consumer.ts"),
  `import { jwt, jwk, LatticegateError, type VerifiedJwt } from "latticegate";
const key = await jwk.generate("ML-DSA-44");
const token: string = await jwt.sign({ iss: "i", aud: "a" }, key);
try {
  const v: VerifiedJwt<{ iss?: string; role?: string }> = await jwt.verify(token, await jwk.toPublic(key), { algorithms: ["ML-DSA-44"], issuer: "i", audience: "a" });
  console.log(v.claims.role);
} catch (error) {
  if (error instanceof LatticegateError && error.code === "ERR_JWT_EXPIRED") console.log("expired");
}
`,
);
writeFileSync(
  join(project, "consumer-kit.ts"),
  `import { type AuthResult, createAuthenticator, type RequestLike } from "latticegate/auth";
import { createIssuer, type Issuer } from "latticegate/issuer";
import { createRemoteJwkSet, type RemoteJwkSet } from "latticegate/jwks";
import { createMemorySessionStore, createSessionManager, type Session } from "latticegate/session";
import { type ExchangedToken, auth0, clerk, createTokenExchange, oidc, supabase, type TokenExchange } from "latticegate/exchange";
declare const env: { readonly [name: string]: string | undefined };
const exchange: TokenExchange = createTokenExchange({
  upstream: clerk({ frontendApi: "https://clerk.example.com", authorizedParties: ["https://app.example.com"] }),
  issuer: "https://edge.example.com",
  key: env.EXCHANGE_PRIVATE_JWK,
  audiences: ["api"],
  scopes: (claims) => (typeof claims.scope === "string" ? claims.scope.split(" ") : []),
  mapClaims: (claims) => ({ org: String(claims.org_id) }),
});
export const presets = [auth0({ domain: "x.auth0.com", audience: "a" }), supabase({ projectUrl: "https://x.supabase.co" }), oidc({ issuer: "i", jwksUri: "https://i.example/j", algorithms: ["RS256", "ES256"], audience: "a" })];
export const exchanged = (token: string): Promise<ExchangedToken> => exchange.exchange(token, { audience: "api", scope: "read" });
export const endpoint: (request: Request) => Promise<Response> = exchange.handler;
const keys: RemoteJwkSet = createRemoteJwkSet("https://id.example.com/jwks", { maxAge: 300 });
const issuer: Issuer = await createIssuer({ issuer: "https://id.example.com", key: env.KEY, audience: "api" });
const auth = createAuthenticator({ issuer: issuer.issuer, audience: "api", keys, scopes: ["read"] });
export async function handle(request: RequestLike): Promise<string | undefined> {
  try {
    const result: AuthResult = await auth.authenticate(request);
    return result.claims.sub;
  } catch (error) {
    return String(auth.failure(error).status);
  }
}
const sessions = createSessionManager<{ userId: string }>({ secret: env.SECRET, store: createMemorySessionStore() });
export const user = async (request: Request) => ((await sessions.read(request)) as Session<{ userId: string }> | null)?.data.userId;
`,
);
writeFileSync(
  join(project, "consumer-client.ts"),
  `import { type AuthFailureInfo, type AuthFetch, createAuthFetch, readAuthFailure } from "latticegate/client";
import { LatticegateError } from "latticegate";
let token: string | null = null;
const api: AuthFetch = createAuthFetch({
  origins: ["https://api.example.com", new URL("http://localhost:3000")],
  getToken: () => token,
  refresh: async () => (token = "new"),
  maxReplayBytes: 65_536,
});
export async function orders(): Promise<unknown> {
  try {
    const response = await api("https://api.example.com/orders", { method: "POST", body: JSON.stringify({ n: 1 }) });
    const refusal: AuthFailureInfo | null = await readAuthFailure(response);
    if (refusal?.error === "insufficient_scope") return refusal.scopes;
    return await response.json();
  } catch (error) {
    if (error instanceof LatticegateError && error.code === "ERR_CLIENT_REFRESH_FAILED" && error.kind === "client") return null;
    throw error;
  }
}
export const asFetch: typeof fetch = api;
`,
);
writeFileSync(
  join(project, "consumer-adapters.ts"),
  `import { type INestApplication, type MiddlewareConsumer, UseGuards } from "@nestjs/common";
import { createMiddleware, createServerFn } from "@tanstack/react-start";
import { Elysia } from "elysia";
import express from "express";
import Fastify from "fastify";
import { Hono } from "hono";
import Koa from "koa";
import { requireAuth as elysiaAuth } from "latticegate/elysia";
import { requireAuth as expressAuth } from "latticegate/express";
import { authPlugin, requireAuth as fastifyAuth } from "latticegate/fastify";
import { requireAuth as honoAuth } from "latticegate/hono";
import { requireAuth as koaAuth } from "latticegate/koa";
import { requireAuth as nestAuth } from "latticegate/nestjs";
import { requireAuth as astroAuth } from "latticegate/astro";
import { requireAuth as h3Auth } from "latticegate/h3";
import { requireAuth as routerAuth } from "latticegate/react-router";
import { requireAuth as sveltekitAuth } from "latticegate/sveltekit";
import type { Handle } from "@sveltejs/kit/hooks";
import { sequence } from "@sveltejs/kit/hooks";
import type { MiddlewareHandler } from "astro";
import { defineHandler, H3 } from "h3";
import type { LoaderFunctionArgs, MiddlewareFunction } from "react-router";
import { runRequestMiddleware, requireAuth as startAuth } from "latticegate/tanstack-start";
import { type AdapterAnswer, checkAdapter, createAdapterFixture, createTestIssuer } from "latticegate/testing";
import type { StandardSchemaV1 } from "latticegate";
const options = { issuer: "https://id.example.com", audience: "api", jwksUri: "https://id.example.com/jwks" };
export const h = new Hono().use("/api/*", honoAuth(options)).get("/api/x", (c) => c.text(c.get("auth").claims.sub ?? ""));
const e = express();
e.use(expressAuth(options));
e.get("/", (req, res) => {
  res.json(req.auth?.scopes);
});
const f = Fastify();
await f.register(authPlugin, options);
f.get("/", { onRequest: fastifyAuth(options) }, async (request) => request.auth?.claims.sub);
// Code written for 0.1 (the hook as a preHandler) still compiles.
f.get("/legacy", { preHandler: fastifyAuth(options) }, async (request) => request.auth?.claims.sub);
f.addHook("onRequest", fastifyAuth(options));
const auth = createMiddleware().server(startAuth(options));
export const fn = createServerFn().middleware([auth]).handler(async ({ context }) => context.auth.claims.sub);
export const k = new Koa().use(koaAuth(options)).use((ctx) => {
  ctx.body = ctx.state.auth.claims.sub;
});
export const el = new Elysia().derive(elysiaAuth(options)).get("/api/x", ({ auth }) => auth.claims.sub ?? "");
declare const nest: INestApplication;
nest.useGlobalGuards(nestAuth(options));
export const guarded = UseGuards(nestAuth(options));
// The early form (#60): auth.middleware for app.use() or consumer.apply(), and the same object as the guard.
const nestEarly = nestAuth(options);
nest.use(nestEarly.middleware);
nest.use("/api", nestEarly.middleware);
nest.useGlobalGuards(nestEarly);
export const configure = (consumer: MiddlewareConsumer) => consumer.apply(nestEarly.middleware).forRoutes("api");
export const earlyGuarded = UseGuards(nestEarly);
export const handle: Handle = sveltekitAuth(options);
export const sequenced: Handle = sequence(sveltekitAuth(options), ({ event, resolve }) => resolve(event));
const h3Middleware = h3Auth(options);
export const h3App = new H3().use(h3Middleware).get("/api/x", (event) => h3Middleware.from(event).claims.sub ?? "");
export const onRequest: MiddlewareHandler = astroAuth(options);
const router = routerAuth(options);
export const middleware: MiddlewareFunction<Response>[] = [router.middleware];
export const loader = router.protect((_args: LoaderFunctionArgs, token) => Response.json(token.claims.sub ?? null));
// A claims schema types the claims in every adapter.
const schema: StandardSchemaV1<unknown, { org: string }> = {
  "~standard": { version: 1, vendor: "consumer", validate: (value) => ({ value: value as { org: string } }) },
};
const typed = { ...options, claims: schema };
export const th = new Hono().use("/api/*", honoAuth(typed)).get("/api/x", (c) => c.text(c.get("auth").claims.org));
const expressTyped = expressAuth(typed);
e.get("/org", expressTyped, (req, res) => {
  res.json(expressTyped.from(req).claims.org);
});
const fastifyTyped = fastifyAuth(typed);
f.get("/org", { onRequest: fastifyTyped }, async (request) => fastifyTyped.from(request).claims.org);
const typedAuth = createMiddleware().server(startAuth(typed));
export const typedFn = createServerFn().middleware([typedAuth]).handler(async ({ context }) => context.auth.claims.org);
const koaTyped = koaAuth(typed);
export const kt = new Koa().use(koaTyped).use((ctx) => {
  const org: string = ctx.state.auth.claims.org;
  ctx.body = org + koaTyped.from(ctx).claims.org;
});
export const et = new Elysia().derive(elysiaAuth(typed)).get("/api/x", ({ auth }) => auth.claims.org);
// The early form (#60): auth.onRequest in .onRequest(), for every request or for a path prefix, then .derive(auth).
const elysiaEarly = elysiaAuth(typed);
export const ee = new Elysia()
  .onRequest(elysiaEarly.onRequest)
  .onRequest(async (context) => {
    if (new URL(context.request.url).pathname.startsWith("/api/")) return elysiaEarly.onRequest(context);
  })
  .derive(elysiaEarly)
  .post("/api/x", ({ auth, body }) => auth.claims.org + String(body));
const nestTyped = nestAuth(typed);
export const nestOrg = (req: object): string => nestTyped.from(req).claims.org;
const sveltekitTyped = sveltekitAuth(typed);
export const typedHandle: Handle = sequence(sveltekitTyped, ({ event, resolve }) => {
  const org: string = sveltekitTyped.from(event).claims.org;
  const sub: string | undefined = event.locals.auth?.claims.sub;
  return org + sub === "" ? resolve(event) : resolve(event);
});
const h3Typed = h3Auth(typed);
export const h3Org = defineHandler(h3Typed.protect((_event, token) => token.claims.org));
const astroTyped = astroAuth(typed);
export const typedOnRequest: MiddlewareHandler = (context, next) => {
  const sub: string | undefined = context.locals.auth?.claims.sub;
  return sub === undefined ? astroTyped(context, next) : next();
};
export const astroOrg = (context: { locals: object }): string => astroTyped.from(context).claims.org;
const routerTyped = routerAuth(typed);
export const typedLoader = routerTyped.protect((_args: LoaderFunctionArgs, token) => {
  const org: string = token.claims.org;
  return Response.json(org);
});
export const typedRouterLoader = ({ context }: LoaderFunctionArgs) => {
  const org: string = routerTyped.from(context).claims.org;
  return Response.json(org + (context.get(routerTyped.context)?.claims.org ?? ""));
};
export const tested = async () => {
  const issuer = await createTestIssuer({ issuer: "https://id.example.com", audience: "api" });
  const response = await runRequestMiddleware(typedAuth, new Request("https://app.example/"), ({ context }) =>
    Response.json(context.auth.claims.org),
  );
  return [response.status, await issuer.tokenFor({ sub: "u", org: "acme" }, { expired: true })];
};
// The adapter kit, with an adapter built from the fixture's options.
export const kitReport = async (): Promise<boolean> => {
  const fixture = await createAdapterFixture();
  const app = new Hono()
    .use("/api/*", honoAuth(fixture.authenticatorOptions()))
    .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub }));
  const send = async (request: { method: string; path: string; headers: [string, string][] }): Promise<AdapterAnswer> => {
    const response = await app.request(request.path, { method: request.method, headers: new Headers(request.headers) });
    return { status: response.status, headers: response.headers, body: await response.text() };
  };
  return (await checkAdapter({ fixture, send })).ok;
};
`,
);
writeFileSync(
  join(project, "consumer-better-auth.ts"),
  `import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { postQuantumTokens } from "latticegate/better-auth";
declare const key: string;
export const auth = betterAuth({
  database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
  plugins: [postQuantumTokens({ issuer: "https://app.example.com", key, audience: "api" })],
});
export const token = async (request: Request): Promise<string> => (await auth.api.postQuantumToken({ headers: request.headers })).token;
`,
);
// The adapters are checked against the real framework types, from this package's devDependencies.
mkdirSync(join(project, "node_modules/@types"), { recursive: true });
mkdirSync(join(project, "node_modules/@tanstack"), { recursive: true });
mkdirSync(join(project, "node_modules/@nestjs"), { recursive: true });
mkdirSync(join(project, "node_modules/@sveltejs"), { recursive: true });
for (const dependency of [
  "hono",
  "express",
  "fastify",
  "koa",
  "elysia",
  "@sveltejs/kit",
  "h3",
  "astro",
  "react-router",
  "@nestjs/common",
  "@types/express",
  "@types/koa",
  "@types/node",
  "@tanstack/react-start",
  "better-auth",
]) {
  symlinkSync(realpathSync(join(packageDir, "node_modules", dependency)), join(project, "node_modules", dependency));
}
const tsc = join(packageDir, "node_modules/.bin/tsc");
for (const [module, moduleResolution] of [
  ["NodeNext", "NodeNext"],
  ["ESNext", "Bundler"],
]) {
  const out = run(
    tsc,
    [
      "--noEmit",
      "--strict",
      "--target",
      "ES2022",
      "--lib",
      "ES2022,DOM",
      "--module",
      module,
      "--moduleResolution",
      moduleResolution,
      "--types",
      "",
      "consumer.ts",
      "consumer-kit.ts",
      "consumer-client.ts",
    ],
    { cwd: project },
  );
  check(
    out.status === 0,
    `the root and the kit type-check with moduleResolution ${moduleResolution}${out.status === 0 ? "" : `: ${out.stdout}`}`,
  );
  const adapters = run(
    tsc,
    [
      "--noEmit",
      "--strict",
      "--skipLibCheck",
      "--target",
      "ES2022",
      "--lib",
      "ES2022,DOM",
      "--module",
      module,
      "--moduleResolution",
      moduleResolution,
      "--types",
      "node",
      "consumer-adapters.ts",
      "consumer-better-auth.ts",
    ],
    { cwd: project },
  );
  check(
    adapters.status === 0,
    `the adapters and the Better Auth plugin type-check against Hono, Express, Fastify, TanStack Start, Koa, Elysia, NestJS, SvelteKit, H3, Astro, React Router and Better Auth with moduleResolution ${moduleResolution}${adapters.status === 0 ? "" : `: ${adapters.stdout}`}`,
  );
}

// latticegate/better-auth imports Better Auth at run time: run it where Better Auth is installed.
console.log("> latticegate/better-auth with Better Auth installed");
writeFileSync(
  join(project, "better-auth-smoke.mjs"),
  `import { jwk } from "latticegate";
import { createAuthenticator } from "latticegate/auth";
import { postQuantumTokens } from "latticegate/better-auth";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
const auth = betterAuth({
  baseURL: "https://app.example.com",
  secret: "a-better-auth-secret-of-enough-length-for-the-export-check",
  database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
  emailAndPassword: { enabled: true },
  logger: { disabled: true },
  plugins: [postQuantumTokens({ issuer: "https://app.example.com", key: await jwk.generate(), audience: "api" })],
});
const signedUp = await auth.api.signUpEmail({ body: { email: "a@example.com", password: "correct horse battery staple", name: "A" }, asResponse: true });
const cookie = signedUp.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ");
const { token } = await auth.api.postQuantumToken({ headers: new Headers({ cookie }) });
const keys = await (await auth.handler(new Request("https://app.example.com/api/auth/latticegate/jwks"))).json();
const verified = await createAuthenticator({ issuer: "https://app.example.com", audience: "api", keys }).authenticate({ authorization: "Bearer " + token });
console.log(JSON.stringify({ aud: verified.claims.aud }));
`,
);
const betterAuthRun = run("node", ["better-auth-smoke.mjs"], { cwd: project });
let betterAuthResult = null;
try {
  betterAuthResult = JSON.parse(betterAuthRun.stdout.trim().split("\n").at(-1));
} catch {
  console.log(betterAuthRun.stdout, betterAuthRun.stderr);
}
check(
  betterAuthResult?.aud === "api",
  "latticegate/better-auth issues a token Better Auth's session vouches for, which the authenticator accepts",
);

// 5. Server bundles that inline the package (review finding WASM-3).
console.log("> server bundle (Vite SSR, ssr.noExternal: true)");
const vite = join(packageDir, "node_modules/.bin/vite");
mkdirSync(join(project, "srv"));
writeFileSync(
  join(project, "srv/server.js"),
  `import { jwk, jwt } from "latticegate";
const key = await jwk.generate("ML-DSA-44");
const token = await jwt.sign({ iss: "i", aud: "a", sub: "u" }, key);
const { claims } = await jwt.verify(token, await jwk.toPublic(key), { algorithms: ["ML-DSA-44"], issuer: "i", audience: "a" });
console.log(JSON.stringify({ sub: claims.sub }));
`,
);
writeFileSync(
  join(project, "srv/server-init.js"),
  `import { readFile } from "node:fs/promises";
import { init, mlkem } from "latticegate";
await init(await readFile(process.env.LATTICEGATE_WASM));
const k = await mlkem.generateKeyPair();
const e = await mlkem.encapsulate(k.algorithm, k.publicKey);
console.log(JSON.stringify({ kem: (await mlkem.decapsulate(k.algorithm, k.privateKey, e.ciphertext)).length }));
`,
);
writeFileSync(
  join(project, "srv/kit.js"),
  `import { jwk } from "latticegate";
import { createAuthenticator } from "latticegate/auth";
import { createIssuer } from "latticegate/issuer";
const issuer = await createIssuer({ issuer: "i", key: await jwk.generate("ML-DSA-44"), audience: "a" });
const auth = createAuthenticator({ issuer: "i", audience: "a", keys: await issuer.jwks() });
const { claims } = await auth.authenticate({ authorization: "Bearer " + (await issuer.sign({ sub: "kit" })) });
console.log(JSON.stringify({ sub: claims.sub }));
`,
);
for (const entry of ["server", "server-init", "kit"]) {
  writeFileSync(
    join(project, `vite.${entry}.config.mjs`),
    `export default { logLevel: "warn", build: { ssr: "srv/${entry}.js", outDir: "ssrdist", emptyOutDir: false }, ssr: { noExternal: true, target: "node" } };\n`,
  );
  const built = run(vite, ["build", "--config", `vite.${entry}.config.mjs`], { cwd: project });
  check(built.status === 0, `vite build --ssr srv/${entry}.js${built.status === 0 ? "" : `: ${built.stderr}`}`);
}
const bundled = readFileSync(join(project, "ssrdist/server.js"), "utf8");
check(
  !readdirSync(join(project, "ssrdist")).some((f) => f.endsWith(".wasm")) && bundled.includes("setDefaultLoader"),
  "the bundle inlines latticegate and copies no .wasm file (the case that broke)",
);
const lastJson = (out) => {
  try {
    return JSON.parse(out.stdout.trim().split("\n").at(-1));
  } catch {
    return null;
  }
};
const kitBundle = run("node", ["ssrdist/kit.js"], { cwd: project });
check(
  lastJson(kitBundle)?.sub === "kit",
  `a bundle of the kit (latticegate/auth, latticegate/issuer) inlines "#platform" and runs${kitBundle.status === 0 ? "" : `: ${kitBundle.stderr}`}`,
);
const inProject = run("node", ["ssrdist/server.js"], { cwd: project });
check(
  lastJson(inProject)?.sub === "u",
  `the bundle runs where latticegate is installed (found through latticegate/latticegate.wasm)${inProject.status === 0 ? "" : `: ${inProject.stderr}`}`,
);
const deploy = join(work, "deploy");
mkdirSync(deploy);
cpSync(join(project, "ssrdist"), deploy, { recursive: true });
writeFileSync(join(deploy, "package.json"), JSON.stringify({ type: "module" }));
const alone = run("node", ["server.js"], { cwd: deploy });
check(
  alone.status !== 0 &&
    alone.stderr.includes("ERR_WASM_LOAD") &&
    alone.stderr.includes("ssr.noExternal") &&
    alone.stderr.includes("init("),
  "without the package installed it fails with ERR_WASM_LOAD naming the fixes",
);
const withInit = run("node", ["server-init.js"], {
  cwd: deploy,
  env: { ...process.env, LATTICEGATE_WASM: join(installed, "dist/wasm/latticegate_bg.wasm") },
});
check(lastJson(withInit)?.kem === 32, "and works after init(await readFile(path))");
// A different installed release is never paired with this bundle's glue.
const other = join(work, "other");
mkdirSync(join(other, "node_modules"), { recursive: true });
cpSync(installed, join(other, "node_modules/latticegate"), { recursive: true });
const otherManifest = join(other, "node_modules/latticegate/package.json");
writeFileSync(otherManifest, readFileSync(otherManifest, "utf8").replace(/"version": "[^"]+"/, '"version": "9.9.9"'));
cpSync(join(project, "ssrdist"), other, { recursive: true });
writeFileSync(join(other, "package.json"), JSON.stringify({ type: "module" }));
const mismatched = run("node", ["server.js"], { cwd: other });
check(
  mismatched.status !== 0 && mismatched.stderr.includes("ERR_WASM_LOAD"),
  "an installed latticegate of another version is not used",
);

// 6. A browser app that imports only latticegate/client.
console.log("> browser bundle of latticegate/client alone (vite build)");
mkdirSync(join(project, "client-app"));
writeFileSync(
  join(project, "client-app/main.js"),
  `import { createAuthFetch, readAuthFailure } from "latticegate/client";
let token = null;
export const api = createAuthFetch({ origins: ["https://api.example.com"], getToken: () => token, refresh: async () => (token = await (await fetch("/session/token", { method: "POST" })).text()) });
window.api = api;
window.readAuthFailure = readAuthFailure;
`,
);
writeFileSync(
  join(project, "vite.client.config.mjs"),
  `export default { logLevel: "warn", build: { outDir: "client-dist", emptyOutDir: true, rollupOptions: { input: "client-app/main.js" } } };\n`,
);
const clientBuild = run(vite, ["build", "--config", "vite.client.config.mjs"], { cwd: project });
check(
  clientBuild.status === 0,
  `vite build of the client app${clientBuild.status === 0 ? "" : `: ${clientBuild.stderr}`}`,
);
const clientFiles = readdirSync(join(project, "client-dist"), { recursive: true }).map(String);
const clientJs = clientFiles.filter((f) => f.endsWith(".js")).map((f) => readFileSync(join(project, "client-dist", f)));
const clientText = Buffer.concat(clientJs).toString("utf8");
check(
  !clientFiles.some((f) => f.endsWith(".wasm")) &&
    !/AGFzbQ|latticegate_bg|__wbindgen|wbg_|WebAssembly\.instantiate|setDefaultLoader/.test(clientText) &&
    clientText.includes("invalid_token"),
  "the client app's bundle holds latticegate/client, and no .wasm, no wasm-bindgen glue, no module loader",
);
const clientBytes = clientJs.reduce((n, b) => n + b.length, 0);
const clientGzip = gzipSync(Buffer.concat(clientJs), { level: 9 }).length;
notes.push(
  `a browser app importing only latticegate/client: ${clientBytes} bytes of minified JavaScript, ${clientGzip} gzip -9, no .wasm`,
);

if (!keep) rmSync(work, { recursive: true, force: true });
else console.log(`kept ${work}`);
for (const note of notes) console.log(`note: ${note}`);
if (failures.length > 0) {
  console.log(`\n${failures.length} check(s) failed`);
  process.exit(1);
}
console.log("\nall export checks passed");
