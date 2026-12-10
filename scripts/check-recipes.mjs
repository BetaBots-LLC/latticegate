#!/usr/bin/env node
// Runs every code example in docs/recipes/*.md, so that what a reader (or an
// AI assistant) copies from a recipe works as written.
//
//   node scripts/check-recipes.mjs           TypeScript blocks: type-check, then run each
//   node scripts/check-recipes.mjs --rust    also compile and run the Rust blocks
//
// TypeScript: every block fenced ```ts (or ```typescript) is written to its
// own ES module under target/check-recipes/ts, type-checked with the
// TypeScript compiler of packages/latticegate under `strict` and
// `noUncheckedIndexedAccess`, and run with Node.js (which strips the types;
// a block that imports node:test runs under `node --test`),
// importing "latticegate" and "latticegate-aws-kms" from the built workspace
// packages (and @aws-sdk/client-kms from the latter's devDependencies), and the
// frameworks (hono, express, fastify, @tanstack/react-start, koa, elysia,
// better-auth), zod, jose (for the guide that migrates from it) and the
// OpenTelemetry API and metrics SDK (for the telemetry recipe) from
// packages/latticegate's devDependencies. A block fails if it does not
// type-check, throws, rejects, or exits with a non-zero status. Blocks
// fenced ```ts no-run are fragments: they are counted, not run.
//
// A ```ts block on the line after `<!-- tested: <path> -->` (the path
// relative to the Markdown file) shows a file of the repository instead:
// the block must equal that file, or its region between `// readme:start`
// and `// readme:end`, as in the package README. The file, not the block,
// is type-checked (with the other files of its recipe, in one directory, so
// that they can import each other as "./name.ts") and run, under
// `node --test` if it imports node:test.
//
// Each block runs as a deployment would provide it (the fixture,
// target/check-recipes/ts/fixture.mjs, loaded with --import):
// ISSUER_PRIVATE_JWK holds a fresh private JWK, SESSION_SECRET 32 random
// bytes, and https://id.example.com/.well-known/jwks.json answers with that
// key's public JWK Set. Fake identity providers stand in for Clerk, Auth0,
// Supabase Auth, WorkOS, Firebase Authentication, Amazon Cognito, Microsoft
// Entra ID, Okta and Keycloak in the exchange recipes: their keys are made
// with WebCrypto, their JWK Sets are served at the URLs the providers
// document, and CLERK_SESSION_TOKEN, AUTH0_ACCESS_TOKEN, SUPABASE_ACCESS_TOKEN,
// WORKOS_ACCESS_TOKEN, FIREBASE_ID_TOKEN, COGNITO_ACCESS_TOKEN,
// ENTRA_ACCESS_TOKEN, OKTA_ACCESS_TOKEN and KEYCLOAK_ACCESS_TOKEN each hold a
// fresh token of one of them, as the provider would hand it to an app.
// Every other network request is refused, except to loopback addresses, so a
// block cannot depend on the internet. The local stand-in for AWS KMS
// (tools/kms-stand-in) runs for the whole check, and every block runs with
// the environment an AWS SDK client reads pointed at it
// (AWS_ENDPOINT_URL_KMS, AWS_REGION, dummy static credentials, no shared
// config files), ISSUER_KMS_KEY_ID naming its ML-DSA-65 key and
// ISSUER_KEY_THUMBPRINT pinning it, so the recipe for AWS KMS runs as
// written with the real SDK clients.
//
// Rust (--rust): every block fenced ```rust is a complete program with
// `fn main`. Each becomes an example of a throwaway crate under
// target/check-recipes/rust that depends on the workspace crates
// (latticegate-jose with the `classical` feature, latticegate,
// latticegate-policy, latticegate-tower with `axum`, `fetch`, `telemetry`
// and `tonic`, latticegate-actix with `fetch`), latticegate-aws-kms
// (signers/aws-kms, outside the workspace) with aws-sdk-kms and aws-config,
// plus axum, actix-web (with
// its macros), tonic (with its transport), tonic-health (a generated gRPC
// service for the gRPC recipe), tokio, tokio-stream, tower, serde (with
// `derive`, for claims types of your own), serde_json and
// metrics-exporter-prometheus (a `metrics` recorder, for the telemetry
// recipe), and is built and run. Blocks fenced ```rust no-run are
// fragments.
//
// Needs: the built packages (pnpm --filter latticegate build, then
// pnpm --filter latticegate-aws-kms build); for --rust, cargo. Exit status 1
// if any block fails.

import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { basename, dirname, join, relative } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const recipesDir = join(root, "docs", "recipes");
const workDir = join(root, "target", "check-recipes");
const packageDir = join(root, "packages", "latticegate");
const awsKmsDir = join(root, "packages", "aws-kms");
const withRust = process.argv.includes("--rust");
const unknownFlags = process.argv.slice(2).filter((arg) => arg !== "--rust");
if (unknownFlags.length > 0) {
  console.error(`unknown argument ${unknownFlags.join(" ")}; the only option is --rust`);
  process.exit(2);
}

/** Fenced blocks of a Markdown file: { lang, flags, code, line } (line of the first code line, 1-based). */
function blocks(text) {
  const found = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const open = /^(```+)\s*([A-Za-z0-9_+-]*)\s*(.*)$/.exec(lines[i] ?? "");
    if (!open) continue;
    const fence = open[1] ?? "```";
    const lang = (open[2] ?? "").toLowerCase();
    const flags = (open[3] ?? "").split(/\s+/).filter(Boolean);
    const body = [];
    let j = i + 1;
    while (j < lines.length && !(lines[j] ?? "").startsWith(fence)) {
      body.push(lines[j] ?? "");
      j++;
    }
    const tested = /^<!-- tested: (\S+) -->$/.exec((lines[i - 1] ?? "").trim())?.[1];
    found.push({ lang, flags, code: `${body.join("\n")}\n`, line: i + 2, tested });
    i = j;
  }
  return found;
}

/** Loaded with --import before every TypeScript block: what a deployment would provide. */
const FIXTURE = `// Generated by scripts/check-recipes.mjs. See its header.
import { jwk } from "latticegate";

process.env.ISSUER_PRIVATE_JWK ??= JSON.stringify(await jwk.generate());
process.env.SESSION_SECRET ??= Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
process.env.BETTER_AUTH_SECRET ??= Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
const jwks = JSON.stringify(await jwk.keySet([await jwk.toPublic(process.env.ISSUER_PRIVATE_JWK)]));
const JWKS_URL = "https://id.example.com/.well-known/jwks.json";

// Fake identity providers for docs/recipes/exchange-*.md (no network): a key pair each, the JWK Set
// at the documented URL, and one fresh token each, signed with WebCrypto.
const enc = (value) => Buffer.from(typeof value === "string" ? value : JSON.stringify(value)).toString("base64url");
async function fakeProvider(alg, kid, publishAlg = true) {
  const pair = await crypto.subtle.generateKey(
    alg === "RS256"
      ? { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }
      : { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const { kty, n, e, crv, x, y } = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const key = Object.fromEntries(
    Object.entries({ kty, n, e, crv, x, y, kid, alg: publishAlg ? alg : undefined, use: "sig" }).filter(([, v]) => v !== undefined),
  );
  const sign = async (claims) => {
    const input = enc({ alg, kid, typ: "JWT" }) + "." + enc(claims);
    const algorithm = alg === "RS256" ? { name: "RSASSA-PKCS1-v1_5" } : { name: "ECDSA", hash: "SHA-256" };
    const signature = await crypto.subtle.sign(algorithm, pair.privateKey, new TextEncoder().encode(input));
    return input + "." + Buffer.from(signature).toString("base64url");
  };
  return { jwks: JSON.stringify({ keys: [key] }), sign };
}
const now = Math.floor(Date.now() / 1000);
const clerk = await fakeProvider("RS256", "ins_2recipe");
const auth0 = await fakeProvider("RS256", "auth0-recipe-key");
const supabase = await fakeProvider("ES256", "supabase-recipe-key");
const workos = await fakeProvider("RS256", "sso_oidc_key_pair_recipe");
const firebase = await fakeProvider("RS256", "firebase-recipe-key");
const cognito = await fakeProvider("RS256", "cognito-recipe-key=");
const entra = await fakeProvider("RS256", "entra-recipe-key", false); // Entra's key documents have no alg
const okta = await fakeProvider("RS256", "okta-recipe-key");
const keycloak = await fakeProvider("ES256", "keycloak-recipe-key");
const ENTRA_TENANT = "aaaabbbb-0000-cccc-1111-dddd2222eeee";
const PROVIDER_JWKS = new Map([
  ["https://clerk.example.com/.well-known/jwks.json", clerk.jwks],
  ["https://example.us.auth0.com/.well-known/jwks.json", auth0.jwks],
  ["https://abcdefghijklmnopqrst.supabase.co/auth/v1/.well-known/jwks.json", supabase.jwks],
  ["https://api.workos.com/sso/jwks/client_123456789", workos.jwks],
  ["https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com", firebase.jwks],
  ["https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE/.well-known/jwks.json", cognito.jwks],
  ["https://login.microsoftonline.com/" + ENTRA_TENANT + "/discovery/v2.0/keys", entra.jwks],
  ["https://example.okta.com/oauth2/default/v1/keys", okta.jwks],
  ["https://keycloak.example.com/realms/myrealm/protocol/openid-connect/certs", keycloak.jwks],
]);
// Claims as each provider documents them (see the presets' sources in packages/latticegate/src/exchange.ts).
process.env.CLERK_SESSION_TOKEN ??= await clerk.sign({
  azp: "https://app.example.com", exp: now + 60, fva: [0, -1], iat: now, iss: "https://clerk.example.com",
  jti: "c0ffee", nbf: now - 10, sid: "sess_2recipe", sub: "user_2recipe", v: 2,
});
process.env.AUTH0_ACCESS_TOKEN ??= await auth0.sign({
  iss: "https://example.us.auth0.com/", sub: "auth0|recipe", aud: ["https://api.example.com", "https://example.us.auth0.com/userinfo"],
  azp: "recipe-client-id", iat: now, exp: now + 86400, scope: "openid profile read:orders",
});
process.env.SUPABASE_ACCESS_TOKEN ??= await supabase.sign({
  aal: "aal1", amr: [{ method: "password", timestamp: now }], app_metadata: { provider: "email", providers: ["email"] },
  aud: "authenticated", email: "user@example.com", exp: now + 3600, iat: now, is_anonymous: false,
  iss: "https://abcdefghijklmnopqrst.supabase.co/auth/v1", phone: "", role: "authenticated",
  session_id: "4f6c1f0e-2f5e-4a1e-9c1d-1a2b3c4d5e6f", sub: "8d7c6b5a-4e3f-4a2b-9c1d-0e1f2a3b4c5d", user_metadata: {},
});
process.env.WORKOS_ACCESS_TOKEN ??= await workos.sign({
  iss: "https://api.workos.com/user_management/client_123456789", sub: "user_01HRECIPE", client_id: "client_123456789",
  org_id: "org_01HRECIPE", role: "member", permissions: ["orders:read"], sid: "session_01HRECIPE", jti: "01HRECIPE",
  exp: now + 300, iat: now, auth_time: now,
});
process.env.FIREBASE_ID_TOKEN ??= await firebase.sign({
  iss: "https://securetoken.google.com/my-project-1234", aud: "my-project-1234", auth_time: now, user_id: "Kq9T2bV8yXcQ1fW3",
  sub: "Kq9T2bV8yXcQ1fW3", iat: now, exp: now + 3600, email: "user@example.com", email_verified: true,
  firebase: { identities: { email: ["user@example.com"] }, sign_in_provider: "password" },
});
process.env.COGNITO_ACCESS_TOKEN ??= await cognito.sign({
  sub: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "cognito:groups": ["orders-readers"],
  iss: "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE", version: 2, client_id: "1example23456789",
  origin_jti: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee1", token_use: "access", scope: "openid orders/read", auth_time: now,
  exp: now + 3600, iat: now, jti: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee2", username: "my-test-user",
});
process.env.ENTRA_ACCESS_TOKEN ??= await entra.sign({
  aud: "11112222-bbbb-3333-cccc-4444dddd5555", iss: "https://login.microsoftonline.com/" + ENTRA_TENANT + "/v2.0",
  iat: now, nbf: now, exp: now + 3600, azp: "6e74172b-be56-4843-9ff4-e66a39bb12e3", azpacr: "0", name: "Abe Lincoln",
  oid: "690222be-ff1a-4d56-abd1-7e4f7d38e474", preferred_username: "abeli@example.com", scp: "Orders.Read",
  sub: "HKZpfaHyWadeOouYlitjrI-KffTm222X5rrV3xDqfKQ", tid: ENTRA_TENANT, uti: "fqiBqXLPj0eQa82S-IYFAA", ver: "2.0",
});
process.env.OKTA_ACCESS_TOKEN ??= await okta.sign({
  ver: 1, jti: "AT.recipe", iss: "https://example.okta.com/oauth2/default", aud: "api://default", iat: now,
  exp: now + 3600, cid: "0oacqf8qaJw56czJi0g4", uid: "00ujmkLgOxD0LYK5y0g4", scp: ["openid", "orders:read"],
  auth_time: now, sub: "user@example.com",
});
process.env.KEYCLOAK_ACCESS_TOKEN ??= await keycloak.sign({
  exp: now + 300, iat: now, auth_time: now, jti: "onrtac:recipe", iss: "https://keycloak.example.com/realms/myrealm",
  aud: ["orders-service", "account"], sub: "f1e2d3c4-b5a6-4789-9abc-def012345678", typ: "Bearer", azp: "frontend-client",
  sid: "3c2b1a09-8f7e-4d6c-b5a4-938271605f4e", realm_access: { roles: ["orders-reader"] },
  resource_access: { account: { roles: ["manage-account"] } }, scope: "openid profile email", preferred_username: "john",
});

const realFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const url = new URL(input instanceof Request ? input.url : String(input));
  if (url.href === JWKS_URL) {
    return new Response(jwks, { headers: { "content-type": "application/json", "cache-control": "public, max-age=300" } });
  }
  if (PROVIDER_JWKS.has(url.href)) {
    return new Response(PROVIDER_JWKS.get(url.href), { headers: { "content-type": "application/json" } });
  }
  if (url.hostname === "127.0.0.1" || url.hostname === "localhost" || url.hostname === "[::1]") {
    return realFetch(input, init);
  }
  throw new TypeError("recipe checks have no network: " + url.origin + " is not served");
};
`;

const recipeFiles = readdirSync(recipesDir)
  .filter((name) => name.endsWith(".md"))
  .sort();

const tsBlocks = [];
const testedFiles = [];
const rustBlocks = [];
let tsFragments = 0;
let rustFragments = 0;
const problems = [];

for (const name of recipeFiles) {
  const path = join(recipesDir, name);
  const found = blocks(readFileSync(path, "utf8"));
  let runnableTs = 0;
  for (const block of found) {
    const where = `${relative(root, path)}:${block.line}`;
    if (block.lang === "ts" || block.lang === "typescript") {
      if (block.tested !== undefined) {
        // The block shows a file; the file is what runs.
        const source = join(dirname(path), block.tested);
        if (!existsSync(source)) {
          problems.push(`${where}: <!-- tested: ${block.tested} --> names a file that does not exist`);
          continue;
        }
        const text = readFileSync(source, "utf8");
        const region = text.includes("// readme:start\n")
          ? text.split("// readme:start\n")[1]?.split("// readme:end")[0]
          : text;
        if (region === undefined || region.replace(/\n$/, "") !== block.code.replace(/\n$/, "")) {
          problems.push(`${where}: the block differs from ${relative(root, source)}; copy the file's region into it`);
        }
        runnableTs++;
        testedFiles.push({ source, where, recipe: name.replace(/\.md$/, "") });
      } else if (block.flags.includes("no-run")) {
        tsFragments++;
      } else {
        runnableTs++;
        tsBlocks.push({ ...block, where, id: `${name.replace(/\.md$/, "")}-${block.line}` });
      }
    } else if (block.lang === "rust") {
      if (block.flags.includes("no-run")) {
        rustFragments++;
      } else {
        rustBlocks.push({ ...block, where, id: `${name.replace(/\.md$/, "").replace(/-/g, "_")}_${block.line}` });
      }
    }
  }
  const runnableRust = found.filter((block) => block.lang === "rust" && !block.flags.includes("no-run")).length;
  if (name !== "README.md" && runnableTs + runnableRust === 0) {
    problems.push(`${relative(root, path)}: no runnable TypeScript or Rust block; every recipe has one`);
  }
}

// ---------------------------------------------------------------- TypeScript

if (!existsSync(join(packageDir, "dist", "node.js")) || !existsSync(join(packageDir, "dist", "index.d.ts"))) {
  console.error("packages/latticegate is not built. Run: pnpm install && pnpm --filter latticegate build");
  process.exit(1);
}
if (!existsSync(join(awsKmsDir, "dist", "index.js"))) {
  console.error("packages/aws-kms is not built. Run: pnpm --filter latticegate-aws-kms build");
  process.exit(1);
}

// The local stand-in for AWS KMS, for the whole check; every block gets the
// environment an AWS SDK client reads, pointed at it.
const standIn = spawn(process.execPath, [join(root, "tools", "kms-stand-in", "kms-stand-in.mjs")], {
  stdio: ["pipe", "pipe", "inherit"],
});
const standInReady = await new Promise((resolve, reject) => {
  standIn.once("exit", (code) => reject(new Error(`the KMS stand-in exited with status ${code}`)));
  createInterface({ input: standIn.stdout }).once("line", (line) => resolve(JSON.parse(line)));
});
const blockEnv = {
  ...process.env,
  NODE_OPTIONS: "",
  AWS_ENDPOINT_URL_KMS: standInReady.endpoint,
  AWS_REGION: standInReady.region,
  AWS_ACCESS_KEY_ID: "AKIDSTANDIN",
  AWS_SECRET_ACCESS_KEY: "stand-in-secret-not-a-credential",
  AWS_SESSION_TOKEN: undefined,
  AWS_PROFILE: undefined,
  AWS_CONFIG_FILE: join(workDir, "no-aws-config"),
  AWS_SHARED_CREDENTIALS_FILE: join(workDir, "no-aws-credentials"),
  AWS_EC2_METADATA_DISABLED: "true",
  ISSUER_KMS_KEY_ID: "alias/latticegate-65",
  ISSUER_KEY_THUMBPRINT: standInReady.thumbprints["alias/latticegate-65"],
};
const stopStandIn = () => {
  standIn.stdin.end();
  standIn.kill();
};

const tsDir = join(workDir, "ts");
rmSync(tsDir, { recursive: true, force: true });
mkdirSync(join(tsDir, "node_modules", "@tanstack"), { recursive: true });
mkdirSync(join(tsDir, "node_modules", "@types"), { recursive: true });
mkdirSync(join(tsDir, "node_modules", "@opentelemetry"), { recursive: true });
mkdirSync(join(tsDir, "node_modules", "@aws-sdk"), { recursive: true });
symlinkSync(packageDir, join(tsDir, "node_modules", "latticegate"), "dir");
symlinkSync(awsKmsDir, join(tsDir, "node_modules", "latticegate-aws-kms"), "dir");
symlinkSync(
  join(awsKmsDir, "node_modules", "@aws-sdk", "client-kms"),
  join(tsDir, "node_modules", "@aws-sdk", "client-kms"),
  "dir",
);
// The frameworks the recipes use, from packages/latticegate's devDependencies.
for (const name of [
  "hono",
  "express",
  "fastify",
  "@tanstack/react-start",
  "koa",
  "elysia",
  "@types/express",
  "@types/koa",
  "better-auth",
  "zod",
  "jose",
  "@opentelemetry/api",
  "@opentelemetry/sdk-metrics",
]) {
  const source = join(packageDir, "node_modules", name);
  if (!existsSync(source)) {
    console.error(`${name} is not installed in packages/latticegate; run: pnpm install`);
    process.exit(1);
  }
  symlinkSync(source, join(tsDir, "node_modules", name), "dir");
}
writeFileSync(join(tsDir, "fixture.mjs"), FIXTURE);
for (const block of tsBlocks) {
  block.file = join(tsDir, `${block.id}.mts`);
  writeFileSync(block.file, block.code);
}
// The files that tested blocks show, one directory per recipe (an ES module package), as they are in the repository.
const testedDirs = new Map();
for (const tested of testedFiles) {
  const dir = join(tsDir, "tested", tested.recipe);
  const from = testedDirs.get(tested.recipe);
  if (from !== undefined && from !== dirname(tested.source)) {
    problems.push(`${tested.where}: the tested files of a recipe must be in one directory, to import each other`);
  }
  testedDirs.set(tested.recipe, dirname(tested.source));
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify({ type: "module" }));
  tested.file = join(dir, basename(tested.source));
  writeFileSync(tested.file, readFileSync(tested.source, "utf8"));
}
writeFileSync(
  join(tsDir, "tsconfig.json"),
  JSON.stringify(
    {
      compilerOptions: {
        target: "ES2022",
        module: "NodeNext",
        moduleResolution: "NodeNext",
        lib: ["ES2022", "DOM"],
        types: ["node"],
        typeRoots: [join(packageDir, "node_modules", "@types")],
        strict: true,
        noUncheckedIndexedAccess: true,
        noEmit: true,
        allowImportingTsExtensions: true,
        skipLibCheck: true,
      },
      include: ["*.mts", "tested/**/*.ts"],
    },
    null,
    2,
  ),
);

const tsc = join(packageDir, "node_modules", ".bin", "tsc");
if (tsBlocks.length + testedFiles.length > 0) {
  const checked = spawnSync(tsc, ["-p", join(tsDir, "tsconfig.json")], { cwd: tsDir, encoding: "utf8" });
  if (checked.error) {
    problems.push(`cannot run the TypeScript compiler (${checked.error.message}); run pnpm install`);
  } else if (checked.status !== 0) {
    const output = `${checked.stdout}${checked.stderr}`;
    const reported = new Set();
    for (const line of output.split("\n")) {
      const testedMatch = /^(.*?tested\/.*?\.ts)\((\d+),(\d+)\): (error .*)$/.exec(line.trim());
      const tested = testedFiles.find((t) => testedMatch?.[1] !== undefined && t.file.endsWith(testedMatch[1]));
      if (testedMatch && tested) {
        problems.push(`${relative(root, tested.source)}:${testedMatch[2]}: type error: ${testedMatch[4]}`);
        tested.typeError = true;
        reported.add(tested.file);
        continue;
      }
      const match = /^(.*?\.mts)\((\d+),(\d+)\): (error .*)$/.exec(line.trim());
      if (!match) continue;
      const block = tsBlocks.find((b) => b.file.endsWith(match[1] ?? "\0") || (match[1] ?? "").endsWith(`${b.id}.mts`));
      const at = block ? `docs/recipes/${block.id.replace(/-\d+$/, "")}.md:${block.line + Number(match[2]) - 1}` : match[1];
      problems.push(`${at}: type error: ${match[4]}`);
      if (block) reported.add(block.id);
    }
    if (reported.size === 0) problems.push(`type check failed:\n${output}`);
    for (const block of tsBlocks) if (reported.has(block.id)) block.typeError = true;
  }
}

let tsPassed = 0;
for (const block of tsBlocks) {
  // A block written as tests (node:test) runs under the test runner, as its reader would run it: `node --test`.
  const asTest = /from "node:test"/.test(block.code) ? ["--test"] : [];
  const run = spawnSync(process.execPath, ["--import", "./fixture.mjs", ...asTest, block.file], {
    cwd: tsDir,
    encoding: "utf8",
    timeout: 120_000,
    env: blockEnv,
  });
  if (run.error || run.status !== 0) {
    const output = `${run.stdout ?? ""}${run.stderr ?? ""}`.trim().split("\n").slice(-15).join("\n    ");
    problems.push(`${block.where}: the block ${run.error ? `could not run (${run.error.message})` : `exited with status ${run.status}`}:\n    ${output}`);
  } else if (!block.typeError) {
    tsPassed++;
    console.log(`ok   ${block.where}`);
  }
}

let testedPassed = 0;
for (const tested of testedFiles) {
  const asTest = /from "node:test"/.test(readFileSync(tested.file, "utf8")) ? ["--test"] : [];
  const run = spawnSync(process.execPath, ["--import", "../../fixture.mjs", ...asTest, tested.file], {
    cwd: dirname(tested.file),
    encoding: "utf8",
    timeout: 120_000,
    env: blockEnv,
  });
  const shown = relative(root, tested.source);
  if (run.error || run.status !== 0) {
    const output = `${run.stdout ?? ""}${run.stderr ?? ""}`.trim().split("\n").slice(-15).join("\n    ");
    problems.push(`${tested.where}: ${shown} ${run.error ? `could not run (${run.error.message})` : `exited with status ${run.status}`}:\n    ${output}`);
  } else if (!tested.typeError) {
    testedPassed++;
    console.log(`ok   ${tested.where} (${shown})`);
  }
}

// ---------------------------------------------------------------------- Rust

let rustPassed = 0;
if (withRust && rustBlocks.length > 0) {
  const crateDir = join(workDir, "rust");
  rmSync(join(crateDir, "examples"), { recursive: true, force: true });
  mkdirSync(join(crateDir, "examples"), { recursive: true });
  mkdirSync(join(crateDir, "src"), { recursive: true });
  const crates = (name) => JSON.stringify(join(root, "crates", name));
  writeFileSync(
    join(crateDir, "Cargo.toml"),
    [
      "# Generated by scripts/check-recipes.mjs: the Rust blocks of docs/recipes as examples.",
      "[package]",
      'name = "check-recipes"',
      'version = "0.0.0"',
      'edition = "2024"',
      "publish = false",
      "",
      "[workspace]",
      "",
      "[dependencies]",
      `latticegate-jose = { path = ${crates("jose")}, features = ["classical"] }`,
      `latticegate = { path = ${crates("latticegate")}, features = ["slh-dsa"] }`,
      `latticegate-policy = { path = ${crates("policy")} }`,
      `latticegate-tower = { path = ${crates("tower")}, features = ["axum", "fetch", "telemetry", "tonic"] }`,
      `latticegate-actix = { path = ${crates("actix")}, features = ["fetch"] }`,
      `latticegate-aws-kms = { path = ${JSON.stringify(join(root, "signers", "aws-kms"))} }`,
      'aws-sdk-kms = { version = "1.76", default-features = false, features = ["default-https-client", "rt-tokio"] }',
      'aws-config = { version = "1.13", features = ["behavior-version-latest"] }',
      'axum = { version = "0.8", default-features = false, features = ["tokio", "http1"] }',
      'actix-web = { version = "4.21", default-features = false, features = ["macros"] }',
      'tonic = { version = "0.14.5", default-features = false, features = ["transport", "router", "codegen"] }',
      'tonic-health = { version = "0.14.5", default-features = false }',
      'tokio-stream = { version = "0.1.16", default-features = false, features = ["net"] }',
      'tokio = { version = "1", features = ["macros", "rt-multi-thread", "net"] }',
      'tower = { version = "0.5", default-features = false, features = ["util"] }',
      'serde = { version = "1", features = ["derive"] }',
      'serde_json = "1"',
      'metrics-exporter-prometheus = { version = "0.19", default-features = false }',
      "",
    ].join("\n"),
  );
  writeFileSync(join(crateDir, "src", "lib.rs"), "//! Empty: the recipes are the examples.\n");
  // The workspace's lock file pins the versions; cargo adds what is missing.
  if (existsSync(join(root, "Cargo.lock"))) {
    writeFileSync(join(crateDir, "Cargo.lock"), readFileSync(join(root, "Cargo.lock")));
  }
  for (const block of rustBlocks) writeFileSync(join(crateDir, "examples", `${block.id}.rs`), block.code);
  const built = spawnSync("cargo", ["build", "--quiet", "--examples"], { cwd: crateDir, encoding: "utf8" });
  if (built.error || built.status !== 0) {
    problems.push(`Rust blocks do not compile:\n${built.error?.message ?? ""}${built.stderr ?? ""}`);
  } else {
    for (const block of rustBlocks) {
      const run = spawnSync("cargo", ["run", "--quiet", "--example", block.id], {
        cwd: crateDir,
        encoding: "utf8",
        timeout: 120_000,
        env: blockEnv,
      });
      if (run.error || run.status !== 0) {
        const output = `${run.stdout ?? ""}${run.stderr ?? ""}`.trim().split("\n").slice(-15).join("\n    ");
        problems.push(`${block.where}: the Rust block exited with status ${run.status}:\n    ${output}`);
      } else {
        rustPassed++;
        console.log(`ok   ${block.where} (rust)`);
      }
    }
  }
}

stopStandIn();
for (const problem of problems) console.log(`FAIL ${problem}`);
const rustSummary = withRust
  ? `; ${rustPassed}/${rustBlocks.length} Rust blocks compiled and ran, ${rustFragments} Rust fragments`
  : `; ${rustBlocks.length} Rust blocks not checked (pass --rust)`;
console.log(
  `${tsPassed}/${tsBlocks.length} TypeScript blocks type-checked and ran, ${testedPassed}/${testedFiles.length} tested files ` +
    `type-checked and ran, ${tsFragments} fragments (ts no-run) skipped${rustSummary}; ${problems.length} problem(s)`,
);
process.exit(problems.length > 0 ? 1 : 0);
