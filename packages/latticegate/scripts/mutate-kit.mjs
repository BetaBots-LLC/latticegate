#!/usr/bin/env node
// Mutation check for the auth kit: breaks one security-relevant line of the
// built package at a time (in dist/, which the tests import), runs the test
// file that should notice, and restores the line. Every mutant must make a
// test fail; a mutant that survives is reported and the script exits 1.
// Run `pnpm build` first. Usage: node scripts/mutate-kit.mjs
//
// Not listed, because no behaviour can tell it apart (an equivalent mutant):
// dropping `return` before `reply.send()` in the Fastify hook. Fastify stops
// the hook chain once a reply has been sent inside an async hook, with or
// without the return.

import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const packageDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/** [what the line does, dist file, exact text, replacement, test file] */
const MUTANTS = [
  [
    "cold start: concurrent callers share the fetch in flight",
    "jwks.js",
    "        if (inflight !== undefined)\n            return inflight;\n        if (lastFailure",
    "        if (lastFailure",
    "test/jwks.test.ts",
  ],
  [
    "unknown kid: concurrent refetches share the fetch in flight",
    "jwks.js",
    "        if (inflight !== undefined)\n            return inflight;\n        if (now() < blockedUntil)",
    "        if (now() < blockedUntil)",
    "test/jwks.test.ts",
  ],
  [
    "unknown kid: no refetch within the cool-down",
    "jwks.js",
    "        if (now() < blockedUntil)\n            return Promise.resolve(seen);",
    "        if (false)\n            return Promise.resolve(seen);",
    "test/jwks.test.ts",
  ],
  [
    "a failed fetch counts toward the cool-down",
    "jwks.js",
    "blockedUntil = Math.max(blockedUntil, startedAt + cooldownMs);",
    "void 0;",
    "test/jwks.test.ts",
  ],
  [
    "no keys past maxAge",
    "jwks.js",
    "if (cached !== undefined && t - cached.fetchedAt < maxAgeMs) {",
    "if (cached !== undefined) {",
    "test/jwks.test.ts",
  ],
  [
    "F6: a failed early refresh keeps the set only within maxAge",
    "jwks.js",
    "if (cached !== undefined && now() - cached.fetchedAt < maxAgeMs)\n                        return cached.snapshot;",
    "if (cached !== undefined)\n                        return cached.snapshot;",
    "test/jwks.test.ts",
  ],
  ["M10: the early refresh respects the cool-down", "jwks.js", " && t >= blockedUntil) {", ") {", "test/jwks.test.ts"],
  [
    "M11: an expired set is not refetched within the cool-down after a failure",
    "jwks.js",
    "if (lastFailure !== undefined && t < blockedUntil) {",
    "if (false) {",
    "test/jwks.test.ts",
  ],
  [
    "a set with private key material is refused",
    "jwks.js",
    "        if (secret !== undefined) {",
    "        if (false) {",
    "test/jwks.test.ts",
  ],
  [
    "plain http to a non-loopback host is refused",
    "jwks.js",
    'if (url.protocol === "http:" && !allowHttp && !isLoopback(url.hostname)) {',
    "if (false) {",
    "test/jwks.test.ts",
  ],
  [
    "F7/M7: the 127.0.0.0/8 pattern is anchored",
    "jwks.js",
    "/^127\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}$/",
    "/127\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}/",
    "test/jwks.test.ts",
  ],
  [
    "F7/M8: exactly localhost, not *.localhost",
    "jwks.js",
    'return hostname === "localhost" ||',
    'return hostname.endsWith("localhost") ||',
    "test/jwks.test.ts",
  ],
  [
    "a refused refetch keeps the cached set",
    "jwks.js",
    "lastFailure = asJwksError(error, shown);",
    "cached = undefined; lastFailure = asJwksError(error, shown);",
    "test/jwks.test.ts",
  ],
  ["two keys with one kid refuse the set", "jwks.js", "if (kids.has(key.kid)) {", "if (false) {", "test/jwks.test.ts"],
  [
    "redirects stay on the configured origin",
    "jwks.js",
    "if (next.origin !== configured.origin) {",
    "if (false) {",
    "test/jwks.test.ts",
  ],
  ["M9: at most 5 redirects", "jwks.js", "    if (hop >= MAX_REDIRECTS)", "    if (false)", "test/jwks.test.ts"],
  [
    "error messages hide a URL's query string",
    "jwks.js",
    // biome-ignore lint/suspicious/noTemplateCurlyInString: the literal source text to find in dist/jwks.js
    'return `${url.protocol}//${url.host}${url.pathname}${url.search === "" ? "" : "?…"}`;',
    "return url.href;",
    "test/jwks.test.ts",
  ],
  [
    "M12: the fetch is aborted once the attempt settles",
    "jwks.js",
    "        controller.abort(); // stops reading",
    "        void 0; // stops reading",
    "test/jwks.test.ts",
  ],
  [
    "M13: the Content-Length check",
    "jwks.js",
    "if (Number.isFinite(declared) && declared > MAX_JWKS_BYTES) {",
    "if (false) {",
    "test/jwks.test.ts",
  ],
  ["M18: the streaming body cap", "jwks.js", "if (total > MAX_JWKS_BYTES) {", "if (false) {", "test/jwks.test.ts"],
  [
    "M14: use and key_ops are honoured",
    "jwks.js",
    "const signing = (key.use",
    "const signing = true || (key.use",
    "test/jwks.test.ts",
  ],
  ["M15: response.redirected is refused", "jwks.js", "if (response.redirected || (", "if ((", "test/jwks.test.ts"],
  [
    "the session tag must verify",
    "session.js",
    "return ok ? storeKey(idText) : null;",
    "return storeKey(idText);",
    "test/session.test.ts",
  ],
  [
    "the session cookie is HttpOnly",
    "session.js",
    "Path=/; HttpOnly; Secure; SameSite=",
    "Path=/; Secure; SameSite=",
    "test/session.test.ts",
  ],
  [
    "F1: cookie pairs split on ';' only",
    "http.js",
    'let end = header.indexOf(";", start);',
    'let end = [header.indexOf(";", start), header.indexOf(",", start)].filter((i) => i !== -1).sort((a, b) => a - b)[0] ?? -1;',
    "test/session.test.ts",
  ],
  [
    "F3: update writes only if the session still exists",
    "session.js",
    'if (!(await store.replace(id, next, ttl(next))))\n                ended("update()");',
    "await store.replace(id, next, ttl(next));",
    "test/session.test.ts",
  ],
  [
    "F3: only the rotation that deleted the old ID issues a new one",
    "session.js",
    'if (!(await store.delete(id)))\n                ended("rotate()");',
    "await store.delete(id);",
    "test/session.test.ts",
  ],
  [
    "F10: destroy works from a copy of the session object",
    "session.js",
    'typeof target === "object" && target !== null && typeof target.id === "string"',
    "false",
    "test/session.test.ts",
  ],
  [
    "F11: the tag covers a label and the cookie name",
    "session.js",
    // biome-ignore lint/suspicious/noTemplateCurlyInString: the literal source text to find in dist/session.js
    "encoder.encode(`${MAC_LABEL}\\0${cookieName}\\0${idText}`)",
    // biome-ignore lint/suspicious/noTemplateCurlyInString: the replacement source text
    "encoder.encode(`v1.${idText}`)",
    "test/session.test.ts",
  ],
  [
    "M6: the manager's copy of the secret is wiped",
    "session.js",
    ".finally(() => secret.fill(0));",
    ".finally(() => undefined);",
    "test/session.test.ts",
  ],
  [
    "the audience option is enforced",
    "auth.js",
    "...(anyAudience ? { anyAudience: true } : { audience: audience }),",
    "...{ anyAudience: true },",
    "test/auth.test.ts",
  ],
  [
    "required scopes are checked",
    "auth.js",
    "const missing = scopes.filter((scope) => !granted.includes(scope));",
    "const missing = [];",
    "test/auth.test.ts",
  ],
  [
    "malformed credentials are answered 400 invalid_request",
    "auth.js",
    'code === "ERR_BEARER_MULTIPLE" || code === "ERR_BEARER_MALFORMED"',
    'code === "ERR_BEARER_MULTIPLE"',
    "test/auth.test.ts",
  ],
  [
    "M4: the profile's verify decision is used",
    "auth.js",
    'if ((await check(profile, algorithm, "verify", { date: day })).permitted)',
    "if (true)",
    "test/auth.test.ts",
  ],
  [
    "F5: a failed policy evaluation is not kept",
    "auth.js",
    "if (decided === entry)",
    "if (false)",
    "test/auth.test.ts",
  ],
  [
    "F5: a key source from another package copy is refused",
    "auth.js",
    'if (typeof keys.current === "function") {',
    "if (false) {",
    "test/auth.test.ts",
  ],
  [
    "only the Bearer scheme is accepted",
    "http.js",
    'if (scheme.toLowerCase() !== "bearer") {',
    "if (false) {",
    "test/auth.test.ts",
  ],
  ["two Authorization headers are refused", "http.js", "if (values.length > 1)", "if (false)", "test/adapters.test.ts"],
  [
    "M1: a second Bearer after a comma",
    "http.js",
    '    if (hasSecondBearer(value))\n        throw multiple("the Authorization header carries more than one Bearer token");\n',
    "",
    "test/auth.test.ts",
  ],
  ["M2: the b64token syntax", "http.js", "if (!isB64Token(token))", "if (false)", "test/auth.test.ts"],
  [
    "M3: headersDistinct is read (Node.js keeps only the first header)",
    "http.js",
    "        if (Array.isArray(values))\n            return values",
    "        if (false)\n            return values",
    "test/adapters.test.ts",
  ],
  [
    "bytes that are not visible ASCII are refused",
    "http.js",
    "if (!isFieldChar(raw.charCodeAt(i))) {",
    "if (false) {",
    "test/auth.test.ts",
  ],
  [
    "F2: an over-long Authorization value is refused before parsing",
    "http.js",
    "if (raw.length > MAX_AUTHORIZATION_LENGTH) {",
    "if (false) {",
    "test/auth.test.ts",
  ],
  [
    "F2: the trim is linear (the earlier regular expression restored)",
    "http.js",
    "    let start = 0;\n    let end = raw.length;\n    while (start < end && isWsp(raw.charCodeAt(start)))\n        start++;\n    while (end > start && isWsp(raw.charCodeAt(end - 1)))\n        end--;\n    const value = raw.slice(start, end);",
    '    const value = raw.replace(/^[ \\t]+|[ \\t]+$/g, "");',
    "test/auth.test.ts",
  ],
  [
    "F4: the caller cannot set exp, iat or nbf",
    "issuer.js",
    "if (claims[claim] !== undefined) {",
    "if (false) {",
    "test/issuer.test.ts",
  ],
  [
    "F4: a configured audience cannot be overridden",
    "issuer.js",
    "if (claims.aud !== undefined && JSON.stringify(claims.aud) !== JSON.stringify(audience)) {",
    "if (false) {",
    "test/issuer.test.ts",
  ],
  [
    "M19: every token gets a jti",
    "issuer.js",
    "full.jti ??= base64url(randomBytes(16));",
    "void 0;",
    "test/issuer.test.ts",
  ],
  ["Hono: a planted auth value is cleared", "hono.js", 'c.set("auth", undefined);', "void 0;", "test/adapters.test.ts"],
  ["Express: a planted auth value is cleared", "express.js", "delete req.auth;", "void 0;", "test/adapters.test.ts"],
  [
    "Fastify: a planted auth value is cleared",
    "fastify.js",
    "request.auth = null;",
    "void 0;",
    "test/adapters.test.ts",
  ],
];

const vitest = join(packageDir, "node_modules/.bin/vitest");
const rows = [];
let survivors = 0;
for (const [what, file, find, replace, test] of MUTANTS) {
  const path = join(packageDir, "dist", file);
  const original = readFileSync(path, "utf8");
  const count = original.split(find).length - 1;
  if (count !== 1) {
    console.error(
      `dist/${file}: expected the text of "${what}" exactly once, found it ${count} times; rebuild or update this script`,
    );
    process.exit(2);
  }
  let status;
  try {
    writeFileSync(path, original.replace(find, replace));
    status = spawnSync(vitest, ["run", test, "--testTimeout=20000", "--hookTimeout=20000"], {
      cwd: packageDir,
      encoding: "utf8",
      env: { ...process.env, FUZZ_SEED: "1" },
    }).status;
  } finally {
    writeFileSync(path, original);
  }
  const killed = status !== 0;
  if (!killed) survivors += 1;
  rows.push(`| ${what} | \`dist/${file}\` | \`${test}\` | ${killed ? "fails (killed)" : "PASSES (survived)"} |`);
  console.error(`${killed ? "killed  " : "SURVIVED"} ${what}`);
}
console.log("| Line broken | File | Test run | Result |\n| --- | --- | --- | --- |");
for (const row of rows) console.log(row);
if (survivors > 0) {
  console.log(`\n${survivors} mutant(s) survived`);
  process.exit(1);
}
console.log(`\nall ${rows.length} mutants killed`);
