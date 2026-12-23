#!/usr/bin/env node
// Cloudflare Workers test: bundles a Worker that imports "latticegate" with
// Wrangler (which must pick the "workerd" export condition and import the
// .wasm file as a compiled module) and runs it locally in workerd
// (`wrangler dev`), then calls it over HTTP, and reports which parameter
// sets ran on workerd's own WebCrypto (decision record 0014). Set
// WORKERD_MODERN_ALGORITHMS=1 to turn on its webcrypto_modern_algorithms
// compatibility flag. The Worker also runs
// latticegate/client: one refresh for refused requests, a body sent again,
// no token to another origin, a redirect there refused; and latticegate/jwks
// with workerd's own fetch, against an issuer this script serves: the set is
// fetched and a token verified with it, a redirect is refused, and followed
// with allowRedirects. (workerd rejects fetch's redirect: "error" unless a
// compatibility flag is set; the remote JWK Set must not depend on it.)
//
// Wrangler is large and not a devDependency. Point WRANGLER at a wrangler
// binary (for example one installed with `npm install wrangler` in a
// scratch directory); without it this test is skipped and says so.
//
// Usage: WRANGLER=/path/to/node_modules/.bin/wrangler node scripts/test-workerd.mjs

import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const packageDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const wrangler = process.env.WRANGLER;
if (!wrangler) {
  console.log("WRANGLER is not set: the Cloudflare Workers test was NOT run.");
  process.exit(2);
}

const work = mkdtempSync(join(process.env.LATTICEGATE_TMP ?? tmpdir(), "latticegate-workerd-"));
execFileSync("pnpm", ["pack", "--pack-destination", work], { cwd: packageDir, stdio: "ignore" });
const tarball = join(
  work,
  readdirSync(work).find((f) => f.endsWith(".tgz")),
);
const project = join(work, "worker");
mkdirSync(project);
writeFileSync(join(project, "package.json"), JSON.stringify({ name: "worker", private: true, type: "module" }));
execFileSync("npm", ["install", "--no-audit", "--no-fund", "--ignore-scripts", "--offline", tarball], {
  cwd: project,
  stdio: "ignore",
});
writeFileSync(
  join(project, "wrangler.toml"),
  `name = "latticegate-test"\nmain = "worker.js"\ncompatibility_date = "2026-11-01"\n${
    process.env.WORKERD_MODERN_ALGORITHMS === "1" ? 'compatibility_flags = ["webcrypto_modern_algorithms"]\n' : ""
  }`,
);
writeFileSync(
  join(project, "worker.js"),
  `import { info, jwk, jwt, mlkem } from "latticegate";
import { createAuthFetch } from "latticegate/client";
import { createRemoteJwkSet } from "latticegate/jwks";
// A token of the issuer at origin, verified with its JWK Set, fetched by workerd's own fetch.
async function remote(origin, token) {
  const subject = async (path, options) => {
    try {
      const keys = createRemoteJwkSet(origin + path, options);
      return (await jwt.verify(token, keys, { algorithms: ["ML-DSA-65"], issuer: "https://id.example.com", audience: "api" })).claims.sub;
    } catch (error) {
      return error.code + ": " + error.message;
    }
  };
  return {
    fetched: await subject("/.well-known/jwks.json"),
    moved: await subject("/moved"),
    allowed: await subject("/moved", { allowRedirects: true }),
  };
}
async function client() {
  const seen = [];
  const fake = async (request) => {
    const authorization = request.headers.get("authorization");
    seen.push(new URL(request.url).origin + " " + (authorization ?? "-") + " " + (await request.text()));
    if (request.url.endsWith("/away")) return new Response(null, { status: 302, headers: { location: "https://elsewhere.example/" } });
    if (authorization === "Bearer new") return new Response("ok");
    return new Response(null, { status: 401, headers: { "www-authenticate": 'Bearer error="invalid_token"' } });
  };
  let refreshes = 0;
  const api = createAuthFetch({ origins: ["https://api.example.com"], getToken: () => "old", refresh: async () => { refreshes += 1; return "new"; }, fetch: fake });
  const statuses = (await Promise.all([1, 2, 3].map((i) => api("https://api.example.com/o", { method: "POST", body: "b" + i })))).map((r) => r.status);
  await api("https://elsewhere.example/x");
  let redirect = "followed";
  try { await api("https://api.example.com/away"); } catch (error) { redirect = error.code; }
  return { statuses, refreshes, redirect, bodies: seen.filter((s) => s.includes("Bearer new")).map((s) => s.split(" ").at(-1)).sort(), elsewhere: seen.filter((s) => s.startsWith("https://elsewhere.example")) };
}
export default {
  async fetch(request) {
    const asked = new URL(request.url).searchParams;
    if (asked.has("issuer")) return Response.json(await remote(asked.get("issuer"), asked.get("token")));
    const privateKey = await jwk.generate("ML-DSA-65");
    const token = await jwt.sign({ iss: "https://id.example.com", sub: "worker", aud: "api" }, privateKey);
    const { claims } = await jwt.verify(token, await jwk.toPublic(privateKey), {
      algorithms: ["ML-DSA-65"], issuer: "https://id.example.com", audience: "api",
    });
    const k = await mlkem.generateKeyPair();
    const e = await mlkem.encapsulate(k.algorithm, k.publicKey);
    const s = await mlkem.decapsulate(k.algorithm, k.privateKey, e.ciphertext);
    const i = await info();
    const paths = Object.entries(i.primitives).map(([name, p]) => name + " " + p.path + ": " + p.reason).join("; ");
    return Response.json({ sub: claims.sub, kem: s.every((b, i) => b === e.sharedSecret[i]), backend: i.backend, paths, client: await client() });
  },
};
`,
);

// 1. Bundle: the Worker must contain the workerd entry and a separate .wasm module.
execFileSync(wrangler, ["deploy", "--dry-run", "--outdir", "out"], { cwd: project, stdio: "ignore" });
const out = readdirSync(join(project, "out"));
const failures = [];
const check = (ok, message) => {
  console.log(`  ${ok ? "ok  " : "FAIL"} ${message}`);
  if (!ok) failures.push(message);
};
check(
  out.some((f) => f.endsWith(".wasm")),
  `wrangler bundles the module as a separate .wasm (${out.join(", ")})`,
);

// 2. Run it in workerd.
const port = 8700 + Math.floor(Math.random() * 200);
const dev = spawn(wrangler, ["dev", "--port", String(port), "--ip", "127.0.0.1"], { cwd: project, stdio: "pipe" });
let log = "";
dev.stdout.on("data", (d) => {
  log += d;
});
dev.stderr.on("data", (d) => {
  log += d;
});
let body = null;
for (let attempt = 0; attempt < 60 && body === null; attempt++) {
  await new Promise((r) => setTimeout(r, 500));
  try {
    const response = await fetch(`http://127.0.0.1:${port}/`);
    body = await response.text();
  } catch {}
}
// An issuer on a loopback port (http is accepted there): its JWK Set, and /moved, which redirects to it.
const { createIssuer } = await import(pathToFileURL(join(packageDir, "dist/issuer.js")).href);
const { jwk } = await import(pathToFileURL(join(packageDir, "dist/node.js")).href);
const issuer = await createIssuer({ issuer: "https://id.example.com", key: await jwk.generate(), audience: "api" });
const jwks = JSON.stringify(await issuer.jwks());
const asked = [];
const idp = createServer((req, res) => {
  asked.push(req.url);
  if (req.url === "/moved") res.writeHead(302, { location: "/.well-known/jwks.json" }).end();
  else res.writeHead(200, { "content-type": "application/jwk-set+json" }).end(jwks);
});
await new Promise((done) => idp.listen(0, "127.0.0.1", done));
let remote = null;
try {
  const query = new URLSearchParams({
    issuer: `http://127.0.0.1:${idp.address().port}`,
    token: await issuer.sign({ sub: "worker-remote" }),
  });
  remote = await (await fetch(`http://127.0.0.1:${port}/?${query}`)).json();
} catch (error) {
  remote = { failed: String(error) };
}
idp.close();
dev.kill("SIGTERM");
let result = null;
try {
  result = JSON.parse(body);
} catch {
  console.log(body ?? log);
}
check(
  result?.sub === "worker" && result.kem === true && ["wasm", "runtime", "mixed"].includes(result.backend),
  `workerd runs the Worker: JWT and ML-KEM round trips (backend ${result?.backend})`,
);
// Where ML-DSA and ML-KEM ran (decision record 0014): reported, not assumed. Without the
// webcrypto_modern_algorithms compatibility flag workerd has neither; with it, its self-test decides.
console.log(`       paths: ${result?.paths}`);
check(
  JSON.stringify(result?.client) ===
    JSON.stringify({
      statuses: [200, 200, 200],
      refreshes: 1,
      redirect: "ERR_CLIENT_REDIRECT_REFUSED",
      bodies: ["b1", "b2", "b3"],
      elsewhere: ["https://elsewhere.example - "],
    }),
  `workerd runs latticegate/client: one refresh, bodies sent again, no token elsewhere, a redirect refused (${JSON.stringify(result?.client)})`,
);
check(
  remote?.fetched === "worker-remote" &&
    /^ERR_JWKS_UNAVAILABLE: .*answered with a redirect/.test(remote.moved) &&
    remote.allowed === "worker-remote" &&
    // the set, the refused redirect (not followed), the allowed one and where it leads
    JSON.stringify(asked) === JSON.stringify(["/.well-known/jwks.json", "/moved", "/moved", "/.well-known/jwks.json"]),
  `workerd runs latticegate/jwks with its own fetch: the set is fetched, a redirect refused, and followed with allowRedirects (${JSON.stringify(remote)}; requests: ${asked.join(" ")})`,
);
const version = execFileSync(wrangler, ["--version"], { encoding: "utf8" }).trim();
rmSync(work, { recursive: true, force: true });
if (failures.length > 0) process.exit(1);
console.log(`\nCloudflare Workers checks passed (wrangler ${version}, local workerd)`);
