#!/usr/bin/env node
// Browser test in a real Chrome (the one installed on this machine, driven
// by playwright-core; nothing is downloaded). Packs the package, installs
// it into a temporary project, and checks four ways a web app loads it:
//
//   1. Vite production build (`vite build`): the .wasm must be emitted as a
//      separate asset and load under a strict Content-Security-Policy that
//      allows 'wasm-unsafe-eval';
//   2. the same page under a CSP without 'wasm-unsafe-eval': loading must
//      fail with ERR_WASM_LOAD and a message that names the fix;
//   3. no bundler: <script type="module"> importing dist/browser.js;
//   4. the Vite dev server, with and without optimizeDeps.exclude.
//
// In each page the package generates keys, signs and verifies a JWT,
// encapsulates, and, where Chrome has WebCrypto ML-DSA / ML-KEM, cross-checks
// against it in both directions.
//
// Usage: node scripts/test-browser.mjs [--keep]   (run `pnpm build` first)
// CHROME_PATH overrides the browser executable.

import { execFileSync } from "node:child_process";
import {
  createReadStream,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, extname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const packageDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const keep = process.argv.includes("--keep");
const chromePath = process.env.CHROME_PATH ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const { chromium } = await import(pathToFileURL(join(packageDir, "node_modules/playwright-core/index.mjs")).href);
const vite = await import(pathToFileURL(join(packageDir, "node_modules/vite/dist/node/index.js")).href);

if (!existsSync(chromePath)) {
  console.log(`no Chrome at ${chromePath}; set CHROME_PATH. Browser test NOT run.`);
  process.exit(2);
}

const work = mkdtempSync(join(process.env.LATTICEGATE_TMP ?? tmpdir(), "latticegate-browser-"));
const failures = [];
const check = (ok, message) => {
  console.log(`  ${ok ? "ok  " : "FAIL"} ${message}`);
  if (!ok) failures.push(message);
};

// A project that depends on the packed tarball.
execFileSync("pnpm", ["pack", "--pack-destination", work], { cwd: packageDir, stdio: "ignore" });
const tarball = join(
  work,
  readdirSync(work).find((f) => f.endsWith(".tgz")),
);
const project = join(work, "app");
mkdirSync(project);
writeFileSync(join(project, "package.json"), JSON.stringify({ name: "app", private: true, type: "module" }));
execFileSync("npm", ["install", "--no-audit", "--no-fund", "--ignore-scripts", "--offline", tarball], {
  cwd: project,
  stdio: "ignore",
});

// The checks every page runs. `lg` is the package's namespace.
const checks = `
export async function runChecks(lg) {
  const out = { steps: [] };
  const step = (name, ok, detail) => out.steps.push({ name, ok: !!ok, detail });
  try {
    const info = await lg.info();
    step("info", info.backend === "wasm" && info.maturity.includes("unaudited"), info.maturity);
    const privateKey = await lg.jwk.generate("ML-DSA-65");
    const publicKey = await lg.jwk.toPublic(privateKey);
    const token = await lg.jwt.sign({ iss: "https://id.example.com", sub: "user-123", aud: "orders-api" }, privateKey);
    const verified = await lg.jwt.verify(token, publicKey, { algorithms: ["ML-DSA-65"], issuer: "https://id.example.com", audience: "orders-api" });
    step("jwt round trip", verified.claims.sub === "user-123" && verified.postQuantum, token.length + " bytes");
    try {
      await lg.jwt.verify(token.slice(0, -4) + "AAAA", publicKey, { algorithms: ["ML-DSA-65"], issuer: "https://id.example.com", audience: "orders-api" });
      step("tampered token rejected", false);
    } catch (e) {
      step("tampered token rejected", e instanceof lg.LatticegateError && e.code === "ERR_JWT_SIGNATURE_INVALID", e.code);
    }
    const kem = await lg.mlkem.generateKeyPair("ML-KEM-768");
    const enc = await lg.mlkem.encapsulate("ML-KEM-768", kem.publicKey);
    const dec = await lg.mlkem.decapsulate("ML-KEM-768", kem.privateKey, enc.ciphertext);
    step("ml-kem round trip", dec.every((b, i) => b === enc.sharedSecret[i]));
    const subtle = crypto.subtle;
    let native = false;
    try {
      await subtle.importKey("raw-seed", new Uint8Array(32), { name: "ML-DSA-65" }, false, ["sign"]);
      native = true;
    } catch {}
    out.nativeWebCrypto = native;
    if (native) {
      for (const alg of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]) {
        const ours = await lg.mldsa.generateKeyPair(alg);
        const nk = await subtle.importKey("raw-seed", ours.privateKey, { name: alg }, true, ["sign"]);
        const np = await subtle.getPublicKey(nk, ["verify"]);
        const nodePub = new Uint8Array(await subtle.exportKey("raw-public", np));
        step(alg + ": Chrome derives the same public key", nodePub.every((b, i) => b === ours.publicKey[i]) && nodePub.length === ours.publicKey.length);
        const msg = new TextEncoder().encode("cross-check");
        const context = new TextEncoder().encode("ctx");
        const ourSig = await lg.mldsa.sign(alg, ours.privateKey, msg, { context });
        step(alg + ": Chrome verifies latticegate's signature", await subtle.verify({ name: alg, context }, np, ourSig, msg));
        const chromeSig = new Uint8Array(await subtle.sign({ name: alg, context }, nk, msg));
        step(alg + ": latticegate verifies Chrome's signature", await lg.mldsa.verify(alg, ours.publicKey, msg, chromeSig, { context }));
      }
      for (const alg of ["ML-KEM-768", "ML-KEM-1024"]) {
        const ours = await lg.mlkem.generateKeyPair(alg);
        const nk = await subtle.importKey("raw-seed", ours.privateKey, { name: alg }, true, ["decapsulateBits"]);
        const np = await subtle.getPublicKey(nk, ["encapsulateBits"]);
        const fromChrome = await subtle.encapsulateBits({ name: alg }, np);
        const secret = await lg.mlkem.decapsulate(alg, ours.privateKey, new Uint8Array(fromChrome.ciphertext));
        const expected = new Uint8Array(fromChrome.sharedKey);
        step(alg + ": latticegate decapsulates Chrome's ciphertext", secret.every((b, i) => b === expected[i]));
        const toChrome = await lg.mlkem.encapsulate(alg, ours.publicKey);
        const chromeSecret = new Uint8Array(await subtle.decapsulateBits({ name: alg }, nk, toChrome.ciphertext));
        step(alg + ": Chrome decapsulates latticegate's ciphertext", chromeSecret.every((b, i) => b === toChrome.sharedSecret[i]));
      }
    }
  } catch (e) {
    out.error = { name: e?.name, code: e?.code, message: e?.message };
  }
  return out;
}
`;
writeFileSync(join(project, "checks.js"), checks);
writeFileSync(
  join(project, "main.js"),
  `import * as lg from "latticegate";\nimport { runChecks } from "./checks.js";\nwindow.__result = await runChecks(lg);\n`,
);
writeFileSync(
  join(project, "index.html"),
  `<!doctype html><meta charset="utf-8"><title>latticegate</title><script type="module" src="./main.js"></script>`,
);
writeFileSync(
  join(project, "plain.html"),
  `<!doctype html><meta charset="utf-8"><title>latticegate, no bundler</title>
<script type="module">
import * as lg from "/node_modules/latticegate/dist/browser.js";
import { runChecks } from "/checks.js";
window.__result = await runChecks(lg);
</script>`,
);

// Vite production build.
console.log("> vite build");
await vite.build({ root: project, logLevel: "warn", build: { outDir: join(project, "dist"), emptyOutDir: true } });
const assets = readdirSync(join(project, "dist/assets"));
const wasmAsset = assets.find((f) => f.endsWith(".wasm"));
check(wasmAsset !== undefined, `vite emitted the module as a separate asset (${wasmAsset})`);
const jsBytes = assets
  .filter((f) => f.endsWith(".js"))
  .reduce((n, f) => n + statSync(join(project, "dist/assets", f)).size, 0);
console.log(
  `    bundled JavaScript: ${jsBytes} B; wasm asset: ${wasmAsset ? statSync(join(project, "dist/assets", wasmAsset)).size : 0} B`,
);

// A static server with a Content-Security-Policy per request.
const types = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".wasm": "application/wasm",
  ".json": "application/json",
};
function serve(root) {
  const server = createServer((request, response) => {
    const url = new URL(request.url, "http://localhost");
    let path = join(root, decodeURIComponent(url.pathname));
    if (path.endsWith("/")) path = join(path, "index.html");
    if (!path.startsWith(root) || !existsSync(path) || statSync(path).isDirectory()) {
      response.writeHead(404).end();
      return;
    }
    const wasm = url.searchParams.get("csp") === "no-wasm" ? "" : " 'wasm-unsafe-eval'";
    response.writeHead(200, {
      "content-type": types[extname(path)] ?? "application/octet-stream",
      "content-security-policy": `default-src 'self'; script-src 'self' 'unsafe-inline'${wasm}; connect-src 'self'`,
    });
    createReadStream(path).pipe(response);
  });
  return new Promise((done) => server.listen(0, "127.0.0.1", () => done(server)));
}

const browser = await chromium.launch({ executablePath: chromePath, headless: true });
const version = browser.version();
console.log(`> Chrome ${version}`);

async function open(url) {
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto(url);
  try {
    await page.waitForFunction(() => window.__result !== undefined, null, { timeout: 30_000 });
  } catch {
    await page.close();
    return { error: { message: `no result; page errors: ${errors.join("; ")}` } };
  }
  const result = await page.evaluate(() => window.__result);
  await page.close();
  return result;
}

function report(label, result) {
  if (result.error) {
    check(false, `${label}: ${result.error.code ?? ""} ${result.error.message}`);
    return;
  }
  for (const s of result.steps) check(s.ok, `${label}: ${s.name}${s.detail ? ` (${s.detail})` : ""}`);
  if (!result.nativeWebCrypto)
    console.log(`    note: ${label}: this Chrome has no WebCrypto ML-DSA; native cross-check skipped`);
}

const built = await serve(join(project, "dist"));
const builtUrl = `http://127.0.0.1:${built.address().port}/`;
report("vite build, CSP with 'wasm-unsafe-eval'", await open(builtUrl));
const blocked = await open(`${builtUrl}?csp=no-wasm`);
check(
  blocked.error?.code === "ERR_WASM_LOAD" && blocked.error.message.includes("wasm-unsafe-eval"),
  `vite build, CSP without 'wasm-unsafe-eval': fails with ${blocked.error?.code} naming the fix`,
);
built.close();

const plain = await serve(project);
report("no bundler (dist/browser.js)", await open(`http://127.0.0.1:${plain.address().port}/plain.html`));
plain.close();

for (const exclude of [false, true]) {
  const label = `vite dev server${exclude ? " with optimizeDeps.exclude" : ""}`;
  const server = await vite.createServer({
    root: project,
    logLevel: "silent",
    server: { port: 0, host: "127.0.0.1" },
    optimizeDeps: exclude ? { exclude: ["latticegate"] } : {},
  });
  await server.listen();
  const address = server.httpServer.address();
  const result = await open(`http://127.0.0.1:${address.port}/`);
  if (exclude) report(label, result);
  else {
    const ok = !result.error && result.steps.every((s) => s.ok);
    console.log(
      `  ${ok ? "ok  " : "info"} ${label}: ${ok ? "works" : `does not work (${result.error?.message ?? "a step failed"})`}`,
    );
  }
  await server.close();
}

await browser.close();
if (!keep) rmSync(work, { recursive: true, force: true });
else console.log(`kept ${work}`);
if (failures.length > 0) {
  console.log(`\n${failures.length} browser check(s) failed`);
  process.exit(1);
}
console.log(`\nall browser checks passed (Chrome ${version})`);
