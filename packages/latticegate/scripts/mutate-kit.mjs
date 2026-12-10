#!/usr/bin/env node
// Mutation check for the auth kit: breaks one security-relevant line of the
// built package at a time (in dist/, which the tests import), runs the test
// file that should notice, and restores the line. Every mutant must make a
// test fail; a mutant that survives is reported and the script exits 1.
// Run `pnpm build` first. Usage:
//
//   node scripts/mutate-kit.mjs [--shard i/n] [--list] [text]
//
// With a text, only the mutants whose description contains it. With
// --shard i/n, only the i-th of n shards of those: the mutants at positions
// i, i + n, i + 2n, ... (counting from 1), so that the n shards together run
// each mutant exactly once (CI runs one shard per job). --list prints the
// mutants it would run, without running them. Selecting no mutant is an error.
//
// Not listed, because no behaviour can tell it apart (an equivalent mutant):
// dropping `return` before `reply.send()` in the Fastify hook. Fastify stops
// the hook chain once a reply has been sent inside an async hook, with or
// without the return. In latticegate/exchange: dropping the classical
// verifier's own expiry check (the exp cap refuses the same tokens with the
// same code, ERR_JWT_EXPIRED: the two are defence in depth), and the
// signature-length check before crypto.subtle.verify (WebCrypto refuses a
// signature of the wrong length itself).
// In src/seed.ts, the check that JSON.parse of the text with the seed
// replaced agrees with the original on every member but priv is defence in
// depth: one replaced occurrence that makes priv the empty string can only
// be priv's own value, so the checks before it already leave nothing else
// changed.
// In src/util.ts, suggestAlgorithm's refusal to suggest anything for HS*,
// ES256K and secp256k1 is defence in depth: no post-quantum name has their
// digits, so the parameter-set rule already leaves them without a suggestion.

import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const packageDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/**
 * [what the line does, dist file, exact text, replacement, test file]. A
 * mutant of several lines gives lists of texts and replacements, and may
 * give a list of files, one per text.
 */
const MUTANTS = [
  [
    "cold start: concurrent callers share the fetch in flight",
    "keycache.js",
    "        if (inflight !== undefined)\n            return inflight;\n        if (lastFailure",
    "        if (lastFailure",
    "test/jwks.test.ts",
  ],
  [
    "unknown kid: concurrent refetches share the fetch in flight",
    "keycache.js",
    "        if (inflight !== undefined)\n            return inflight;\n        if (now() < blockedUntil)",
    "        if (now() < blockedUntil)",
    "test/jwks.test.ts",
  ],
  [
    "unknown kid: no refetch within the cool-down",
    "keycache.js",
    "        if (now() < blockedUntil)\n            return Promise.resolve(seen);",
    "        if (false)\n            return Promise.resolve(seen);",
    "test/jwks.test.ts",
  ],
  [
    "a failed fetch counts toward the cool-down",
    "keycache.js",
    "blockedUntil = Math.max(blockedUntil, startedAt + cooldownMs);",
    "void 0;",
    "test/jwks.test.ts",
  ],
  [
    "no keys past maxAge",
    "keycache.js",
    "if (cached !== undefined && t - cached.fetchedAt < maxAgeMs) {",
    "if (cached !== undefined) {",
    "test/jwks.test.ts",
  ],
  [
    "F6: a failed early refresh keeps the set only within maxAge",
    "keycache.js",
    "if (cached !== undefined && now() - cached.fetchedAt < maxAgeMs)\n                        return cached.snapshot;",
    "if (cached !== undefined)\n                        return cached.snapshot;",
    "test/jwks.test.ts",
  ],
  [
    "M10: the early refresh respects the cool-down",
    "keycache.js",
    " && t >= blockedUntil) {",
    ") {",
    "test/jwks.test.ts",
  ],
  [
    "M11: an expired set is not refetched within the cool-down after a failure",
    "keycache.js",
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
    "keycache.js",
    'if (url.protocol === "http:" && !allowHttp && !isLoopback(url.hostname)) {',
    "if (false) {",
    "test/jwks.test.ts",
  ],
  [
    "F7/M7: the 127.0.0.0/8 pattern is anchored",
    "keycache.js",
    "/^127\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}$/",
    "/127\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}/",
    "test/jwks.test.ts",
  ],
  [
    "F7/M8: exactly localhost, not *.localhost",
    "keycache.js",
    'return hostname === "localhost" ||',
    'return hostname.endsWith("localhost") ||',
    "test/jwks.test.ts",
  ],
  [
    "a refused refetch keeps the cached set",
    "keycache.js",
    "lastFailure = asJwksError(error, shown);",
    "cached = undefined; lastFailure = asJwksError(error, shown);",
    "test/jwks.test.ts",
  ],
  ["two keys with one kid refuse the set", "jwks.js", "if (kids.has(key.kid)) {", "if (false) {", "test/jwks.test.ts"],
  [
    "redirects stay on the configured origin",
    "keycache.js",
    "if (next.origin !== configured.origin) {",
    "if (false) {",
    "test/jwks.test.ts",
  ],
  ["M9: at most 5 redirects", "keycache.js", "    if (hop >= MAX_REDIRECTS)", "    if (false)", "test/jwks.test.ts"],
  [
    "error messages hide a URL's query string",
    "keycache.js",
    // biome-ignore lint/suspicious/noTemplateCurlyInString: the literal source text to find in dist/jwks.js
    'return `${url.protocol}//${url.host}${url.pathname}${url.search === "" ? "" : "?…"}`;',
    "return url.href;",
    "test/jwks.test.ts",
  ],
  [
    "M12: the fetch is aborted once the attempt settles",
    "keycache.js",
    "        controller.abort(); // stops reading",
    "        void 0; // stops reading",
    "test/jwks.test.ts",
  ],
  [
    "M13: the Content-Length check",
    "keycache.js",
    "if (Number.isFinite(declared) && declared > MAX_JWKS_BYTES) {",
    "if (false) {",
    "test/jwks.test.ts",
  ],
  ["M18: the streaming body cap", "keycache.js", "if (total > MAX_JWKS_BYTES) {", "if (false) {", "test/jwks.test.ts"],
  [
    "M14: use and key_ops are honoured",
    "jwks.js",
    "const signing = (key.use",
    "const signing = true || (key.use",
    "test/jwks.test.ts",
  ],
  ["M15: response.redirected is refused", "keycache.js", "if (response.redirected || (", "if ((", "test/jwks.test.ts"],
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
    '    if (hasSecondBearer(value))\n        throw multiple("the Authorization header carries more than one credential");\n',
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
    "F4/P4: aud in the claims is refused, even the configured one",
    "issuer.js",
    "if (claims.aud !== undefined) {",
    "if (false) {",
    "test/issuer.test.ts",
  ],
  [
    "M19: every token gets a fresh jti",
    "issuer.js",
    "const full = { ...claims, iss: issuer, aud: audience, jti: base64url(randomBytes(16)) };",
    "const full = { ...claims, iss: issuer, aud: audience };",
    "test/issuer.test.ts",
  ],
  [
    "P4: iss in the claims is refused, even the issuer's own",
    "issuer.js",
    "if (claims.iss !== undefined) {",
    "if (false) {",
    "test/issuer.test.ts",
  ],
  ["P1: the issuer owns jti", "issuer.js", "if (claims.jti !== undefined) {", "if (false) {", "test/issuer.test.ts"],
  [
    "P2: sub is required, a non-empty string",
    "issuer.js",
    'if (typeof claims.sub !== "string" || claims.sub === "") {',
    "if (false) {",
    "test/issuer.test.ts",
  ],
  [
    "P3: scope is an RFC 6749 scope string",
    "issuer.js",
    "if (claims.scope !== undefined && !isScope(claims.scope)) {",
    "if (false) {",
    "test/issuer.test.ts",
  ],
  [
    "P3: no leading or double space in scope",
    "issuer.js",
    "            if (afterSpace)\n                return false; // a leading or a double space",
    "            if (false)\n                return false; // a leading or a double space",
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
  [
    "#59: Fastify's plugin checks in onRequest, before the body is parsed (the hook back in preHandler)",
    "fastify.js",
    'fastify.addHook("onRequest", handler);',
    'fastify.addHook("preHandler", handler);',
    "test/adapters.test.ts",
  ],
  ["Koa: a planted auth value is cleared", "koa.js", "delete ctx.state.auth;", "void 0;", "test/adapters.test.ts"],
  [
    "Koa: a refusal ends the request (the middleware after it does not run)",
    "koa.js",
    "            ctx.body = body;\n            return;\n",
    "            ctx.body = body;\n",
    "test/adapters.test.ts",
  ],
  [
    "Koa: the Node.js request is read (ctx.headers keeps only the first Authorization header)",
    "koa.js",
    "authenticator.authenticate(ctx.req)",
    "authenticator.authenticate(ctx.headers)",
    "test/adapters.test.ts",
  ],
  [
    "Elysia: a planted auth value is cleared (derive)",
    "elysia.js",
    "delete context.auth;\n        if (early !== undefined)",
    "void 0;\n        if (early !== undefined)",
    "test/elysia.test.ts",
  ],
  [
    "Elysia: a refusal ends the request (status returned from derive)",
    "elysia.js",
    "return status(failure.status, failure.body);",
    "return {};",
    "test/elysia.test.ts",
  ],
  [
    "Elysia: the refusal carries WWW-Authenticate, Retry-After and Cache-Control",
    "elysia.js",
    "Object.assign(set.headers, failure.headers);",
    "void 0;",
    "test/elysia.test.ts",
  ],
  ["NestJS: a planted auth value is cleared", "nestjs.js", "delete request.auth;", "void 0;", "test/adapters.test.ts"],
  [
    "NestJS: a refusal stops the request (the guard returns false)",
    "nestjs.js",
    "                return false;\n",
    "                return true;\n",
    "test/adapters.test.ts",
  ],
  [
    "NestJS: Fastify's raw request is read (request.headers keeps only the first Authorization header)",
    "nestjs.js",
    "authenticator.authenticate(node)",
    "authenticator.authenticate(request)",
    "test/adapters.test.ts",
  ],
  [
    "NestJS: the guard waits until its answer has gone out (else Nest answers a second time)",
    "nestjs.js",
    '    if (raw.writableFinished === true || raw.destroyed === true || typeof raw.once !== "function")\n        return;',
    "    return;",
    "test/adapters.test.ts",
  ],
  ["NestJS: HTTP contexts only", "nestjs.js", 'if (type !== "http") {', "if (false) {", "test/adapters.test.ts"],
  // The early forms of #60: NestJS's auth.middleware and Elysia's auth.onRequest, before the body is parsed.
  [
    "#60 NestJS: auth.middleware refuses before the body is parsed (its refusal left to the guard, after the parser)",
    "nestjs.js",
    "refuse(res, authenticator.failure(error));",
    "next();",
    "test/adapters.test.ts",
  ],
  [
    "#60 NestJS: auth.middleware's refusal carries WWW-Authenticate, Retry-After and Cache-Control",
    "nestjs.js",
    "    for (const [name, value] of Object.entries(headers))\n        res.setHeader(name, value);\n",
    "",
    "test/adapters.test.ts",
  ],
  [
    "#60 NestJS: auth.middleware clears a planted value",
    "nestjs.js",
    "delete incoming.auth;",
    "void 0;",
    "test/adapters.test.ts",
  ],
  [
    "#60 NestJS: the guard takes only the token its middleware verified, never a value planted on the request",
    "nestjs.js",
    "const early = verified.get(node);",
    "const early = verified.get(node) ?? node.auth;",
    "test/adapters.test.ts",
  ],
  [
    "#60 NestJS: the guard requires the middleware's token, or verifies the request itself",
    "nestjs.js",
    "if (early !== undefined) {",
    "if (true) {",
    "test/adapters.test.ts",
  ],
  [
    "#60 Elysia: auth.onRequest refuses before the body is parsed (its refusal left to derive, after the parser)",
    "elysia.js",
    "return status(refusal.status, refusal.body);",
    "return undefined;",
    "test/elysia.test.ts",
  ],
  [
    "#60 Elysia: auth.onRequest's refusal carries WWW-Authenticate, Retry-After and Cache-Control",
    "elysia.js",
    "Object.assign(set.headers, refusal.headers);",
    "void 0;",
    "test/elysia.test.ts",
  ],
  [
    "#60 Elysia: auth.onRequest clears a planted value",
    "elysia.js",
    "delete context.auth;\n        return authenticator.authenticate(request).then((auth) => {\n            verified.set(request, auth);",
    "void 0;\n        return authenticator.authenticate(request).then((auth) => {\n            verified.set(request, auth);",
    "test/elysia.test.ts",
  ],
  [
    "#60 Elysia: derive takes only the token auth.onRequest verified, never a value planted in the context",
    "elysia.js",
    "const early = verified.get(request);",
    "const early = verified.get(request) ?? context.auth;",
    "test/elysia.test.ts",
  ],
  [
    "#60 Elysia: derive requires the hook's token, or verifies the request itself",
    "elysia.js",
    "if (early !== undefined)\n            return Promise.resolve({ auth: early });",
    "if (true)\n            return Promise.resolve({ auth: early });",
    "test/elysia.test.ts",
  ],
  // latticegate/sveltekit, /h3, /astro and /react-router (#29)
  [
    "SvelteKit: a planted auth value is cleared",
    "sveltekit.js",
    "delete slot.auth;",
    "void 0;",
    "test/sveltekit.test.ts",
  ],
  [
    "SvelteKit: a refusal ends the request (the route does not run)",
    "sveltekit.js",
    "            return jsonResponse(status, headers, body);",
    "            return resolve(event);",
    "test/sveltekit.test.ts",
  ],
  [
    "SvelteKit: adapter-node's platform.req is read (event.request keeps one Authorization field)",
    "sveltekit.js",
    "authenticator.authenticate(nodeRequest(event.platform) ?? request)",
    "authenticator.authenticate(request)",
    "test/sveltekit.test.ts",
  ],
  [
    "SvelteKit: from(event) answers only for requests this hook verified",
    "sveltekit.js",
    "? verified.get(locals) : undefined) ??",
    "? locals.auth : undefined) ??",
    "test/sveltekit.test.ts",
  ],
  ["H3: a planted auth value is cleared", "h3.js", "delete slot.auth;", "void 0;", "test/h3.test.ts"],
  [
    "H3: a refusal ends the request (the middleware returns its answer)",
    "h3.js",
    "return result instanceof Response ? result : undefined;",
    "return undefined;",
    "test/h3.test.ts",
  ],
  [
    "H3: auth.protect(fn) does not run fn after a refusal",
    "h3.js",
    "return result instanceof Response ? result : fn(event, result);",
    "return fn(event, result);",
    "test/h3.test.ts",
  ],
  [
    "H3: H3 1's Node.js request is read",
    "h3.js",
    'if (typeof node === "object" && node !== null && typeof node.headers === "object" && node.headers !== null) {',
    "if (false) {",
    "test/h3.test.ts",
  ],
  [
    "H3: H3 2's Fetch request is read",
    "h3.js",
    'if (typeof Request !== "undefined" && event.req instanceof Request)',
    "if (false)",
    "test/h3.test.ts",
  ],
  ["Astro: a planted auth value is cleared", "astro.js", "delete slot.auth;", "void 0;", "test/astro.test.ts"],
  [
    "Astro: a refusal ends the request (the endpoint does not run)",
    "astro.js",
    "            return jsonResponse(status, headers, body);",
    "            return next();",
    "test/astro.test.ts",
  ],
  [
    "Astro: from(context) answers only for requests this middleware verified",
    "astro.js",
    "? verified.get(locals) : undefined) ??",
    "? locals.auth : undefined) ??",
    "test/astro.test.ts",
  ],
  [
    "React Router: auth.protect(fn) throws the refusal (fn does not run)",
    "react-router.js",
    "        if (result instanceof Response)\n            throw result;",
    "        if (false)\n            throw result;",
    "test/react-router.test.ts",
  ],
  [
    "React Router: the middleware returns the refusal (no loader or action runs)",
    "react-router.js",
    "        if (result instanceof Response)\n            return result;",
    "        if (false)\n            return result;",
    "test/react-router.test.ts",
  ],
  [
    "React Router: a planted value under auth.context is cleared",
    "react-router.js",
    "        context.set(key, undefined);",
    "        void 0;",
    "test/react-router.test.ts",
  ],
  [
    "React Router: from(context) answers only with a token the adapter verified",
    "react-router.js",
    "value !== null && verified.has(value))",
    "value !== null && true)",
    "test/react-router.test.ts",
  ],
  // latticegate/exchange and latticegate/better-auth
  [
    "exchange: alg only from the provider's allow-list",
    "classical.js",
    "if (!policy.algorithms.includes(alg)) {",
    "if (false) {",
    "test/exchange-cases.test.ts",
  ],
  [
    "exchange: the provider's audience rule (aud, or azp for Clerk)",
    "classical.js",
    "if (!values.some((v) => rule.values.includes(v))) {",
    "if (false) {",
    "test/exchange-cases.test.ts",
  ],
  [
    "exchange: iss compared exactly",
    "classical.js",
    "if (iss !== policy.issuer) {",
    "if (false) {",
    "test/exchange-cases.test.ts",
  ],
  [
    "exchange: the signature is verified",
    "classical.js",
    "if (problem !== undefined) {",
    "if (false) {",
    "test/exchange-cases.test.ts",
  ],
  [
    "exchange: RSA keys under 2048 bits are refused",
    "classical.js",
    "        if (bits < MIN_RSA_BITS)",
    "        if (false)",
    "test/exchange-cases.test.ts",
  ],
  [
    "exchange: the key is selected by kid among the provider's keys",
    "classical.js",
    "return candidates.find((key) => key.kid === envelope.kid);",
    "return candidates[0];",
    "test/exchange-cases.test.ts",
  ],
  [
    "exchange: duplicate JSON member names are refused",
    "classical.js",
    "if (name === undefined || names.has(name))",
    "if (name === undefined)",
    "test/exchange.test.ts",
  ],
  [
    "exchange: private key material refuses the provider's whole set",
    "classical.js",
    "        if (secret !== undefined) {",
    "        if (false) {",
    "test/exchange-cases.test.ts",
  ],
  [
    "exchange: the classical key set is marked as such",
    "classical.js",
    "    markClassical(cache);",
    "    void 0;",
    "test/exchange.test.ts",
  ],
  [
    "exchange: jwt.verify refuses a classical key set",
    "jwt.js",
    "if (isClassicalKeySource(publicKeys)) {",
    "if (false) {",
    "test/exchange.test.ts",
  ],
  [
    "exchange: requireAuth refuses a classical key set",
    "auth.js",
    "if (isClassicalKeySource(keys))",
    "if (false)",
    "test/exchange.test.ts",
  ],
  [
    "exchange: a minted token never outlives the provider token",
    "exchange.js",
    "const lifetime = Math.min(expiresIn, Math.floor(verified.expiresAt) - nowSeconds);",
    "const lifetime = expiresIn;",
    "test/exchange-cases.test.ts",
  ],
  [
    "exchange: mapClaims cannot set a claim the exchange owns",
    "exchange.js",
    "if (OWNED_CLAIMS.includes(name)) {",
    "if (false) {",
    "test/exchange-cases.test.ts",
  ],
  [
    "exchange: no scope outside the policy",
    "exchange.js",
    "const refused = scopes.filter((scope) => !permitted.includes(scope));",
    "const refused = [];",
    "test/exchange-cases.test.ts",
  ],
  [
    "exchange: a preset's kind rules refuse (Clerk JWT-template tokens, Supabase API keys, ...)",
    "exchange-preset.js",
    "if (holds(rule.refuse, claims)) {",
    "if (false) {",
    "test/exchange-cases.test.ts",
  ],
  [
    "exchange: a kind rule's nonEmptyString test (a Clerk token without sid)",
    "exchange-preset.js",
    'if (condition.isNot === "nonEmptyString" && typeof value === "string" && value !== "")',
    'if (condition.isNot === "nonEmptyString")',
    "test/exchange-cases.test.ts",
  ],
  [
    "exchange: authorizedParties are exact origins",
    "exchange-preset.js",
    "if (parsed === undefined || parsed.origin !== party) {",
    "if (parsed === undefined) {",
    "test/exchange-cases.test.ts",
  ],
  [
    "exchange: the issuer differs from the provider's",
    "exchange.js",
    "if (issuer === provider.issuer) {",
    "if (false) {",
    "test/exchange-cases.test.ts",
  ],
  [
    "exchange: a repeated parameter is refused",
    "exchange.js",
    "if (seen.has(name)) {",
    "if (false) {",
    "test/exchange-cases.test.ts",
  ],
  [
    "exchange: the body limit while streaming",
    "exchange.js",
    "if (total > MAX_EXCHANGE_BODY)",
    "if (false)",
    "test/exchange-http.test.ts",
  ],
  [
    "exchange: an Authorization header (client authentication) is refused",
    "exchange.js",
    'if (input.headers.get("authorization") !== null) {',
    "if (false) {",
    "test/exchange-cases.test.ts",
  ],
  [
    "exchange: POST only",
    "exchange.js",
    'if (input.method !== "POST") {',
    "if (false) {",
    "test/exchange-cases.test.ts",
  ],
  [
    "better-auth: the session is read from the store, not the cookie cache",
    "better-auth.js",
    'sensitiveSessionMiddleware } from "better-auth/api";',
    'sessionMiddleware as sensitiveSessionMiddleware } from "better-auth/api";',
    "test/better-auth.test.ts",
  ],
  [
    "better-auth: the token endpoint has no HTTP route",
    "better-auth.js",
    "createAuthEndpoint.serverOnly({",
    'createAuthEndpoint("/latticegate/token", {',
    "test/better-auth.test.ts",
  ],
  [
    "better-auth: the token call takes no parameters",
    "better-auth.js",
    "if (given.length > 0) {",
    "if (false) {",
    "test/better-auth.test.ts",
  ],
  [
    "better-auth: mapClaims cannot set the plugin's claims",
    "better-auth.js",
    "if (OWNED.includes(name)) {",
    "if (false) {",
    "test/better-auth.test.ts",
  ],
  [
    "review: a token without kid is ambiguous when the provider has several keys of its algorithm",
    "classical.js",
    "if (candidates.length > 1)",
    "if (false)",
    "test/exchange-cases.test.ts",
  ],
  [
    "review: RSA moduli over 8192 bits are skipped",
    "classical.js",
    "if (bits > MAX_RSA_BITS)",
    "if (false)",
    "test/exchange-cases.test.ts",
  ],
  [
    "review: an RSA n with a leading zero byte is skipped",
    "classical.js",
    "if (n[0] === 0)",
    "if (false)",
    "test/exchange-cases.test.ts",
  ],
  [
    "review: a provider set of more than 32 keys is refused",
    "classical.js",
    "if (entries.length > MAX_JWKS_KEYS) {",
    "if (false) {",
    "test/exchange-cases.test.ts",
  ],
  [
    "review: an aud array of more than 64 entries is refused",
    "classical.js",
    "value.length <= MAX_AUDIENCES &&",
    "",
    "test/exchange-cases.test.ts",
  ],
  [
    "review: keys of an algorithm the preset does not allow are skipped",
    "classical.js",
    "if (!algorithms.includes(alg))",
    "if (false)",
    "test/exchange-cases.test.ts",
  ],
  [
    "F1: a sender-constrained token (cnf) is refused",
    "classical.js",
    'if (Object.hasOwn(claims, "cnf")) {',
    "if (false) {",
    "test/exchange-cases.test.ts",
  ],
  [
    "F1: authorization_details is refused",
    "classical.js",
    'if (Object.hasOwn(claims, "authorization_details")) {',
    "if (false) {",
    "test/exchange-cases.test.ts",
  ],
  [
    "F3: ID-token claims (nonce, at_hash, c_hash, s_hash) are refused",
    "classical.js",
    'for (const name of ["nonce", "at_hash", "c_hash", "s_hash"]) {',
    "for (const name of []) {",
    "test/exchange-cases.test.ts",
  ],
  [
    "F2: the actor (act.sub) is read from the provider token",
    "classical.js",
    "actor: actorOf(claims, policy),",
    "actor: undefined,",
    "test/exchange-cases.test.ts",
  ],
  [
    "F7: Ed25519 keys of small order are refused",
    "classical.js",
    "if (ED_SMALL_ORDER_Y.includes(y))",
    "if (false)",
    "test/exchange-hardening.test.ts",
  ],
  [
    "F7: non-canonical Ed25519 encodings are refused",
    "classical.js",
    "if (y >= ED_P)",
    "if (false)",
    "test/exchange-hardening.test.ts",
  ],
  [
    "F7: P-256 points off the curve are refused",
    "classical.js",
    "if (!onP256(x, y))",
    "if (false)",
    "test/exchange-hardening.test.ts",
  ],
  [
    "review: a byte order mark is refused",
    "classical.js",
    "ignoreBOM: true",
    "ignoreBOM: false",
    "test/exchange-cases.test.ts",
  ],
  [
    "review: Supabase tokens need a session_id",
    "exchange-presets.js",
    '"claim": "session_id",',
    '"claim": "sub",',
    "test/exchange-cases.test.ts",
  ],
  [
    "review: + in the form body is a space",
    "exchange.js",
    'decodeURIComponent(text.replaceAll("+", " "))',
    "decodeURIComponent(text)",
    "test/exchange-cases.test.ts",
  ],
  [
    "review: the slow-body timeout",
    "exchange.js",
    "), EXCHANGE_BODY_TIMEOUT_MS);",
    "), 2147483647);",
    "test/exchange-http.test.ts",
  ],
  [
    "F4: nodeHandler writes nothing once something else answered",
    "exchange.js",
    "if (!writable(res))",
    "if (false)",
    "test/exchange-http.test.ts",
  ],
  [
    "F6: the exchange copies audiences at creation",
    "exchange.js",
    "Object.freeze([...options.audiences])",
    "options.audiences",
    "test/exchange-hardening.test.ts",
  ],
  [
    "F6: the exchange copies its key at creation",
    "exchange.js",
    'const keyText = typeof options.key === "string" ? options.key : json(options.key, "options.key");',
    "const keyText = options.key;",
    "test/exchange-hardening.test.ts",
  ],
  [
    "F9: Auth0 machine-to-machine tokens only on request",
    "exchange-presets.js",
    '"equals": "client-credentials"',
    '"equals": "no-such-grant"',
    "test/exchange-cases.test.ts",
  ],
  [
    "F11b: Supabase anonymous users only on request",
    "exchange-presets.js",
    '"claim": "is_anonymous",',
    '"claim": "no_such_claim",',
    "test/exchange-cases.test.ts",
  ],
  [
    'F2: actors: "refuse" refuses',
    "exchange.js",
    'if (verified.actor !== undefined && actors === "refuse") {',
    "if (false) {",
    "test/exchange-cases.test.ts",
  ],
  [
    "F2: the minted token carries act",
    "exchange.js",
    "...(verified.actor === undefined ? {} : { act: { sub: verified.actor } }),",
    "",
    "test/exchange-restrictions.test.ts",
  ],
  [
    "F10: onExchange is called",
    "exchange.js",
    "await onExchange(event);",
    "void event;",
    "test/exchange-cases.test.ts",
  ],
  [
    "F5: a scopes function's result is used as serialised",
    "exchange.js",
    "allowed = scopeList(plainCopy(returned));",
    "allowed = scopeList(returned);",
    "test/exchange-hardening.test.ts",
  ],
  [
    "F5: mapClaims claims are checked after serialisation",
    "exchange.js",
    "for (const name of Object.keys(copy)) {",
    "for (const name of Object.keys(value)) {",
    "test/exchange-hardening.test.ts",
  ],
  [
    "F3: oidc requires typ at+jwt unless untyped tokens are allowed",
    "exchange-preset.js",
    'const types = untyped ? [...new Set([...typed, "jwt"])] : typed;',
    'const types = [...typed, "jwt"];',
    "test/exchange-cases.test.ts",
  ],
  [
    // Two sites: the copy at creation and the local each protect this alone.
    "F6: createIssuer reads expiresIn once",
    "issuer.js",
    [
      "options = { ...options }; // one read of each option",
      "const expiresIn = signOptions?.expiresIn ?? defaultExpiresIn;",
    ],
    ["void 0; // one read of each option", "const expiresIn = signOptions?.expiresIn ?? options.expiresIn;"],
    "test/exchange-hardening.test.ts",
  ],
  [
    "F6: createAuthenticator copies static keys",
    "auth.js",
    "return { keys: text, staticAlgorithms };",
    "return { keys: keys, staticAlgorithms };",
    "test/exchange-hardening.test.ts",
  ],
  [
    "F6: createRemoteJwkSet reads the fetch option once",
    "keycache.js",
    "            fetchImpl,\n",
    "            fetchImpl: options?.fetch,\n",
    "test/exchange-hardening.test.ts",
  ],
  [
    "review: better-auth caps mapClaims at 4096 bytes",
    "better-auth.js",
    "if (new TextEncoder().encode(text).length > MAX_CLAIMS_BYTES) {",
    "if (false) {",
    "test/better-auth.test.ts",
  ],
  [
    "F5: better-auth checks mapClaims after serialisation",
    "better-auth.js",
    "for (const name of Object.keys(copy)) {",
    "for (const name of Object.keys(value)) {",
    "test/better-auth.test.ts",
  ],
  [
    "F8: better-auth keeps the session token from mapClaims",
    "better-auth.js",
    "const { token: _secret, ...sessionCopy } = session;",
    "const sessionCopy = session;",
    "test/better-auth.test.ts",
  ],
  [
    "F11c: better-auth refuses to start without a session store",
    "better-auth.js",
    "if (!stored.database && !stored.secondaryStorage) {",
    "if (false) {",
    "test/better-auth.test.ts",
  ],
  [
    "F2: better-auth carries the impersonator in act",
    "better-auth.js",
    "...(acting === undefined ? {} : { act: { sub: acting } }),",
    "",
    "test/better-auth.test.ts",
  ],
  [
    'F2: better-auth actors: "refuse"',
    "better-auth.js",
    'if (acting !== undefined && actors === "refuse") {',
    "if (false) {",
    "test/better-auth.test.ts",
  ],
  // Claims schemas, the test issuer, rotated session secrets, error links
  [
    "claims: a schema's output may not change a protected claim",
    "claims.js",
    "if (fromSchema !== undefined && !sameJson(fromSchema, fromToken)) {",
    "if (false) {",
    "test/claims.test.ts",
  ],
  [
    "claims: protected claims a schema left out come back from the token",
    "claims.js",
    "            typed[name] = fromToken;",
    "            void 0;",
    "test/claims.test.ts",
  ],
  [
    "claims: a schema's issues refuse the token",
    "claims.js",
    "        if (issues)\n            paths = describePaths(issues);",
    "        if (false)\n            paths = describePaths(issues);",
    "test/claims.test.ts",
  ],
  [
    "claims: the schema validates a copy of the claims",
    "claims.js",
    "schema.validate(structuredClone(claims))",
    "schema.validate(claims)",
    "test/claims.test.ts",
  ],
  [
    "claims: issue paths only, never a message (which may quote a value)",
    "claims.js",
    "            paths.push(text);",
    '            paths.push(text + " " + String(issue?.message));',
    "test/claims.test.ts",
  ],
  [
    "claims: jwt.verify applies the schema",
    "jwt.js",
    "return { ...verified, claims: await applyClaimsSchema(schema, verified.claims) };",
    "return verified;",
    "test/claims.test.ts",
  ],
  [
    "claims: the authenticator applies the schema",
    "auth.js",
    "const claims = schema === undefined ? verified.claims : await applyClaimsSchema(schema, verified.claims);",
    "const claims = verified.claims;",
    "test/claims.test.ts",
  ],
  [
    "Express: from(req) answers only for requests this middleware verified",
    "express.js",
    "const from = (req) => verified.get(req) ??",
    "const from = (req) => verified.get(req) ?? req.auth ??",
    "test/claims.test.ts",
  ],
  [
    "Fastify: from(request) answers only for requests this hook verified",
    "fastify.js",
    "const from = (request) => verified.get(request) ??",
    "const from = (request) => verified.get(request) ?? request.auth ??",
    "test/claims.test.ts",
  ],
  [
    "Koa: from(ctx) answers only for requests this middleware verified",
    "koa.js",
    "const from = (ctx) => verified.get(ctx) ??",
    "const from = (ctx) => verified.get(ctx) ?? ctx.state.auth ??",
    "test/claims.test.ts",
  ],
  [
    "NestJS: from(req) answers only for requests this guard or its middleware verified",
    "nestjs.js",
    "const from = (request) => verified.get(nodeRequest(request)) ??",
    "const from = (request) => verified.get(nodeRequest(request)) ?? request.auth ??",
    "test/claims.test.ts",
  ],
  [
    "#13: a cookie verifies under any listed secret",
    "session.js",
    "await Promise.all(keys.map(async (key) =>",
    "await Promise.all(keys.slice(0, 1).map(async (key) =>",
    "test/session.test.ts",
  ],
  [
    "#13: the tag is checked under every secret, whichever matches (no early exit)",
    "session.js",
    'const results = await Promise.all(keys.map(async (key) => crypto.subtle.verify("HMAC", await key, given, input)));\n        const ok = results.includes(true);',
    'let ok = false;\n        for (const key of keys) { if (await crypto.subtle.verify("HMAC", await key, given, input)) { ok = true; break; } }',
    "test/session.test.ts",
  ],
  [
    "#13: every secret in the list has at least 32 bytes",
    "session.js",
    "    if (bytes.length < 32)\n        refuse(",
    '    if (bytes.length < 32 && !name.endsWith("]"))\n        refuse(',
    "test/session.test.ts",
  ],
  [
    "A1: the test issuer runs only in a test run",
    "testing.js",
    "if (allow !== true && testRun() === undefined) {",
    "if (false) {",
    "test/testing.test.ts",
  ],
  [
    "testing: every token is marked latticegate_test_token",
    "testing.js",
    "const marked = { ...claims, [MARKER]: true };",
    "const marked = { ...claims };",
    "test/testing.test.ts",
  ],
  [
    "testing: its fetch serves the JWK Set only, at jwksUri",
    "testing.js",
    'if (target?.href === jwksUri && (method === "GET" || method === "HEAD")) {',
    "if (true) {",
    "test/testing.test.ts",
  ],
  [
    "testing: an expired token is past any clock tolerance",
    "testing.js",
    "(lifetime + 3600) * 1000",
    "(lifetime + 60) * 1000",
    "test/testing.test.ts",
  ],
  // The adapter kit (latticegate/testing): a check of the runner that always passed would pass every adapter.
  [
    "kit: the status is compared",
    "testing.js",
    "if (answer.status !== spec.status) {",
    "if (false) {",
    "test/adapter-kit.test.ts",
  ],
  [
    "kit: the codes onError received are compared",
    "testing.js",
    "if (codes.length !== expectedCodes.length || codes.some((code, i) => code !== expectedCodes[i])) {",
    "if (false) {",
    "test/adapter-kit.test.ts",
  ],
  [
    "kit: header values are compared exactly",
    "testing.js",
    "if (value !== null && actual !== value) {",
    "if (false) {",
    "test/adapter-kit.test.ts",
  ],
  [
    "kit: a header that must be absent is absent",
    "testing.js",
    "if (value === null && actual !== undefined)\n",
    "if (false)\n",
    "test/adapter-kit.test.ts",
  ],
  [
    "kit: the body is compared",
    "testing.js",
    "if (spec.body !== undefined && !sameJson(answer.body, spec.body)) {",
    "if (false) {",
    "test/adapter-kit.test.ts",
  ],
  [
    "kit: a refusal never says why",
    "testing.js",
    "if (leaked.length > 0) {",
    "if (false) {",
    "test/adapter-kit.test.ts",
  ],
  [
    "kit: a refusal never echoes the request",
    "testing.js",
    "if (everything.includes(value.slice(i, i + 16).toLowerCase()))",
    "if (false)",
    "test/adapter-kit.test.ts",
  ],
  [
    "kit: a planted value must be gone after a refusal",
    "testing.js",
    "else if (answer.auth !== undefined && answer.auth !== null) {",
    "else if (false) {",
    "test/adapter-kit.test.ts",
  ],
  [
    "kit: a planted case needs auth reported",
    "testing.js",
    "if (!answer.reportedAuth) {",
    "if (false) {",
    "test/adapter-kit.test.ts",
  ],
  [
    "kit: the outage takes the keys offline",
    "testing.js",
    "        state.down = true;\n",
    "",
    "test/adapter-kit.test.ts",
  ],
  [
    "kit: the body cases send their body",
    "testing.js",
    "...(spec.requestBody === undefined ? {} : { body: spec.requestBody }),",
    "...({}),",
    "test/adapter-kit.test.ts",
  ],
  [
    "kit: a refusal never echoes the request's body",
    "testing.js",
    "...(spec.requestBody === undefined ? [] : [spec.requestBody]),",
    "",
    "test/adapter-kit.test.ts",
  ],
  [
    "kit: two Authorization headers are two fields",
    "testing.js",
    'refused("two Authorization headers", [...bearer(valid), ...bearer(valid)],',
    'refused("two Authorization headers", [...bearer(valid)],',
    "test/adapter-kit.test.ts",
  ],
  [
    "kit: cases come from adapterCases for this fixture",
    "testing.js",
    "if (known === undefined || known.state !== state) {",
    "if (known === undefined) {",
    "test/adapter-kit.test.ts",
  ],
  [
    "kit: the fixture runs only in a test run",
    "testing.js",
    "refuseOutsideTests(given?.dangerouslyAllowOutsideTests);",
    "void 0;",
    "test/adapter-kit.test.ts",
  ],
  [
    "kit: the fixture's tokens are marked latticegate_test_token",
    "testing.js",
    "const marked = (claims) => ({ ...claims, [MARKER]: true });",
    "const marked = (claims) => ({ ...claims });",
    "test/adapter-kit.test.ts",
  ],
  [
    "errors: docs links to the code's anchor",
    "errors.js",
    // biome-ignore lint/suspicious/noTemplateCurlyInString: the literal source text to find in dist/errors.js
    "return `${ERRORS_PAGE}#${code.toLowerCase()}`;",
    // biome-ignore lint/suspicious/noTemplateCurlyInString: the replacement source text
    "return `${ERRORS_PAGE}#${code}`;",
    "test/errors.test.ts",
  ],
  [
    "P7: a real verifier refuses a test token",
    "jwt.js",
    "if (Object.hasOwn(verified.claims, TEST_TOKEN_CLAIM) && !acceptsTestTokens(publicKeys)) {",
    "if (false) {",
    "test/testing.test.ts",
  ],
  [
    "P7: only the test issuer's authenticatorOptions() accept its tokens",
    "testing.js",
    "            markTestKeys(keys); // the one key set whose verifiers accept test tokens",
    "            void 0;",
    "test/testing.test.ts",
  ],
  [
    "option names: no did-you-mean on a tie",
    "util.js",
    "        else if (distance === bestDistance && best !== undefined) {",
    "        else if (false) {",
    "test/policy.test.ts",
  ],
  [
    "P8: the Auth0 machine-token refusal advises a user's token before the weakening option",
    "exchange-presets.js",
    "send a signed-in user's access token. Only if this service's configuration is the mistake and your services are built for machine subjects, set allowClientCredentials",
    "set allowClientCredentials",
    "test/advice.test.ts",
  ],
  // The independent review of the developer-experience pack (A1-A12) and its surviving mutants
  [
    "A2: issuer.sign signs one plain copy of the claims",
    "issuer.js",
    'const claims = plainCopy(given, "claims");',
    "const claims = given;",
    "test/issuer.test.ts",
  ],
  [
    "A3: a real issuer refuses the test marker",
    "issuer.js",
    "if (Object.hasOwn(claims, TEST_TOKEN_CLAIM) && !signsTestTokens(self)) {",
    "if (false) {",
    "test/issuer.test.ts",
  ],
  [
    "A2: tokenFor marks one plain copy",
    "testing.js",
    'const claims = plainCopy(given, "claims");',
    "const claims = given;",
    "test/testing.test.ts",
  ],
  [
    "A6: the test issuer's http only for loopback",
    "testing.js",
    '(parsed.protocol === "http:" && isLoopback(parsed.hostname))',
    'parsed.protocol === "http:"',
    "test/testing.test.ts",
  ],
  [
    "A6: the test issuer's jwksUri is normalised",
    "testing.js",
    // biome-ignore lint/suspicious/noTemplateCurlyInString: the literal source text to find in dist/testing.js
    "const jwksUri = new URL(`${withoutTrailingSlash(issuer)}/.well-known/jwks.json`).href;",
    // biome-ignore lint/suspicious/noTemplateCurlyInString: the replacement source text
    "const jwksUri = `${withoutTrailingSlash(issuer)}/.well-known/jwks.json`;",
    "test/testing.test.ts",
  ],
  [
    "A5: issue paths escape all but visible ASCII",
    "claims.js",
    "const piece = code >= 0x20 && code <= 0x7e && code !== 0x5c ? char :",
    "const piece = code >= 0x20 ? char :",
    "test/claims.test.ts",
  ],
  ["A8: roles is protected", "claims.js", '    "roles",\n', "", "test/claims.test.ts"],
  ["A8: acr is protected", "claims.js", '    "acr",\n', "", "test/claims.test.ts"],
  ["review: client_id is protected", "claims.js", '    "client_id",\n', "", "test/claims.test.ts"],
  ["review: cnf is protected", "claims.js", '    "cnf",\n', "", "test/claims.test.ts"],
  [
    "A9: an asynchronous schema is time-limited",
    "claims.js",
    "return await Promise.race([value, limit]);",
    "return await value;",
    "test/claims.test.ts",
  ],
  [
    "A10: validate is read once, at creation",
    "claims.js",
    "validate: (input) => bound.call(props, input),",
    "validate: (input) => props.validate(input),",
    "test/claims.test.ts",
  ],
  [
    "review: sameJson compares array lengths",
    "claims.js",
    "return a.length === b.length && a.every(",
    "return a.every(",
    "test/claims.test.ts",
  ],
  [
    "review: sameJson compares key counts",
    "claims.js",
    "return (keysA.length === keysB.length &&",
    "return (true &&",
    "test/claims.test.ts",
  ],
  [
    "review: sameJson tells an array from an object",
    "claims.js",
    "if (Array.isArray(a) !== Array.isArray(b))\n        return false;",
    "if (false)\n        return false;",
    "test/claims.test.ts",
  ],
  [
    "review: at most five paths in a message",
    "claims.js",
    'const shown = paths.slice(0, MAX_PATHS).join(", ");',
    'const shown = paths.join(", ");',
    "test/claims.test.ts",
  ],
  [
    "review: the vendor name is capped",
    "claims.js",
    'vendor: typeof vendor === "string" ? printable(vendor, MAX_VENDOR) : "unknown",',
    'vendor: typeof vendor === "string" ? vendor : "unknown",',
    "test/claims.test.ts",
  ],
  [
    "review: issues that are not an array still refuse",
    "claims.js",
    "    if (!Array.isArray(issues))\n",
    "    if (false)\n",
    "test/claims.test.ts",
  ],
  [
    "review: copies made before a refused secret are wiped",
    "session.js",
    "bytes.fill(0); // the copies made so far",
    "void 0; // the copies made so far",
    "test/session.test.ts",
  ],
  [
    "A11: the copy of a refused secret is wiped",
    "session.js",
    "bytes?.fill(0); // the copy of a refused secret is wiped too",
    "void 0; // the copy of a refused secret is wiped too",
    "test/session.test.ts",
  ],
  // latticegate/client: where the token goes, redirects, and one refresh.
  [
    "client: the origin check compares origins exactly, not a prefix of the URL",
    "client.js",
    "        if (!origins.has(new URL(base.url).origin))\n            return send(base);",
    "        if (![...origins].some((origin) => base.url.startsWith(origin)))\n            return send(base);",
    "test/client.test.ts",
  ],
  [
    "client: the origin check compares the whole origin, not the host",
    "client.js",
    "        if (!origins.has(new URL(base.url).origin))\n            return send(base);",
    "        if (![...origins].some((origin) => new URL(origin).hostname === new URL(base.url).hostname))\n            return send(base);",
    "test/client.test.ts",
  ],
  [
    "client: the token is attached only after the origin check",
    "client.js",
    "        if (!origins.has(new URL(base.url).origin))\n            return send(base);",
    '        const early = await getToken();\n        if (!origins.has(new URL(base.url).origin))\n            return send(typeof early === "string" ? new Request(base, { headers: withToken(base.headers, early) }) : base);',
    "test/client.test.ts",
  ],
  [
    "client: a request's own Authorization header is refused, never replaced",
    "client.js",
    '        if (base.headers.has("authorization")) {',
    "        if (false) {",
    "test/client.test.ts",
  ],
  [
    "client: plain http only to loopback hosts",
    "client.js",
    '    if (url.protocol === "http:" && !isLoopback(url.hostname)) {',
    "    if (false) {",
    "test/client.test.ts",
  ],
  [
    "client: the 127.0.0.0/8 pattern is anchored",
    "client.js",
    "/^127\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}$/",
    "/127\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}/",
    "test/client.test.ts",
  ],
  [
    "client: exactly localhost, not *.localhost",
    "client.js",
    'return hostname === "localhost" ||',
    'return hostname.endsWith("localhost") ||',
    "test/client.test.ts",
  ],
  [
    "client: a request with the token is sent with redirect: manual, never followed by the runtime",
    "client.js",
    'new Request(base, { headers: withToken(base.headers, token), redirect: "manual" })',
    'new Request(base, { headers: withToken(base.headers, token), redirect: "follow" })',
    "test/client.test.ts",
  ],
  [
    "client: a redirect to an origin that is not listed is refused, not followed with the header",
    "client.js",
    "            if (!origins.has(next.origin)) {",
    "            if (false) {",
    "test/client.test.ts",
  ],
  [
    "client: at most five redirects are followed",
    "client.js",
    "            if (hops >= MAX_REDIRECTS) {",
    "            if (false) {",
    "test/client.test.ts",
  ],
  [
    "client: a redirect to a URL with credentials is refused",
    "client.js",
    '            if (next.username !== "" || next.password !== "") {',
    "            if (false) {",
    "test/client.test.ts",
  ],
  [
    "client: only a 401 refreshes",
    "client.js",
    "    if (response.status !== 401)\n        return false;\n",
    "",
    "test/client.test.ts",
  ],
  [
    'client: only a Bearer challenge with error="invalid_token" refreshes',
    "client.js",
    'challenge.scheme === "bearer" && challenge.params.get("error") === "invalid_token"',
    'challenge.scheme !== ""',
    "test/client.test.ts",
  ],
  [
    "client: one refresh is shared by every refused request",
    "client.js",
    "            const outcome = refreshing ?? (sentEpoch < epoch && last !== undefined ? last : sharedRefresh(refresh));",
    "            const outcome = sharedRefresh(refresh);",
    "test/client.test.ts",
  ],
  [
    "client: a request refused after a refresh ended takes its outcome, and starts no other",
    "client.js",
    "            const outcome = refreshing ?? (sentEpoch < epoch && last !== undefined ? last : sharedRefresh(refresh));",
    "            const outcome = refreshing ?? sharedRefresh(refresh);",
    "test/client.test.ts",
  ],
  [
    "client: a request is sent again once, never in a loop",
    "client.js",
    "            return await follow(attempt(base.url, base, fresh, body, base.method, false), base, fresh, kept);",
    [
      "            for (let again = fresh; ;) {",
      "                const response = await follow(attempt(base.url, base, again, body, base.method, false), base, again, kept);",
      "                if (!mustRefresh(response)) return response;",
      "                const next = await sharedRefresh(refresh);",
      "                if (next === undefined) return response;",
      "                again = next;",
      "            }",
    ].join("\n"),
    "test/client.test.ts",
  ],
  // The telemetry option (#35): attribute values from closed sets only, and nothing thrown into the request path.
  [
    "telemetry: the algorithm is mapped to the closed set (the raw alg passed through)",
    "telemetry.js",
    "const name = algorithmName(result.alg);",
    'const name = typeof result.alg === "string" ? result.alg : "other";',
    "test/telemetry.test.ts",
  ],
  [
    "telemetry: the error code, never the message (the message passed and recorded as error.type)",
    ["auth.js", "telemetry.js"],
    ["code: failure.code });", "[ERROR_TYPE]: errorType(result.code) }"],
    ["code: failure.message });", "[ERROR_TYPE]: String(result.code) }"],
    "test/telemetry.test.ts",
  ],
  [
    "telemetry: a refused token's header is read to label the refusal",
    "auth.js",
    "observe({ outcome, alg: headerAlgorithm(token), code: failure.code });",
    "observe({ outcome, alg: undefined, code: failure.code });",
    "test/telemetry.test.ts",
  ],
  [
    "telemetry: what a meter, a span or an exporter throws is ignored",
    "telemetry.js",
    "function quietly(step) {\n    try {\n        step();\n    }\n    catch {",
    "function quietly(step) {\n    {\n        step();\n    }\n    if (false) {",
    "test/telemetry.test.ts",
  ],
  [
    "telemetry: a tracer whose startSpan throws is ignored",
    "telemetry.js",
    "        const span = tracer.startSpan(name, { kind: 0 });\n        return typeof span",
    '        throw new Error("startSpan");\n        return typeof span',
    "test/telemetry.test.ts",
  ],
  [
    "telemetry: a refusal ends its span with the error status",
    "telemetry.js",
    "        if (failed)\n            span.setStatus({ code: 2 });",
    "        if (false)\n            span.setStatus({ code: 2 });",
    "test/telemetry.test.ts",
  ],
  [
    "telemetry: a JWK Set fetch is labelled by its cause (unknown_kid)",
    "keycache.js",
    'observe?.(unknownKid ? "unknown_kid" : early ? "refresh" : "load");',
    'observe?.(early ? "refresh" : "load");',
    "test/telemetry.test.ts",
  ],
  [
    "client: a body is kept no further than maxReplayBytes",
    "client.js",
    "                if (size > limit) {",
    "                if (false) {",
    "test/client.test.ts",
  ],
  // The runtime's own ML-DSA and ML-KEM (decision record 0014): the self-test, the captured
  // functions, the split of jwt.verify, jwt.sign and the JWK functions around the primitive,
  // the switch, throws and self-contradictions.
  [
    "runtime crypto: a failed self-test keeps the runtime off (the self-test skipped)",
    "primitives.js",
    '    if (outcome.passed && typeof api !== "string") {',
    '    if (typeof api !== "string") {',
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: the self-test's known public key is compared",
    "primitives.js",
    '    if (!equal(await publicBytes(api, key, "verify"), publicKey)) {\n        return fail(`key generation',
    "    if (false) {\n        return fail(`key generation",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: the self-test's known signature must verify",
    "primitives.js",
    "if (knownVerifies !== true)",
    "if (false)",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: the self-test's changed signature must not verify",
    "primitives.js",
    "if (changed !== false)",
    "if (false)",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: the self-test's signature of the wrong length must not verify",
    "primitives.js",
    "            if (verdict === true)",
    "            if (false)",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: the self-test's invalid encapsulation key must be refused",
    "primitives.js",
    "    if (!refused)",
    "    if (false)",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: only the captured functions are used (the self-test checked them)",
    "primitives.js",
    "        return await onRuntime(decision.api);",
    "        return await onRuntime(capture());",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: info() gets frozen copies, not the decisions",
    "primitives.js",
    "    return view(await decisionFor(algorithm));",
    "    return await decisionFor(algorithm);",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: a throw is retried in the core for that call, not taken as a disagreement",
    "primitives.js",
    "        if (isDisagreement(error)) {",
    "        if (true) {",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: forced to the runtime, a throw fails that call instead of running it in WebAssembly",
    "primitives.js",
    "        if (forced) {\n            throw new LatticegateError(",
    "        if (false) {\n            throw new LatticegateError(",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: forced to the runtime, a parameter set it cannot run is an error",
    "primitives.js",
    '    if (decision.path === "none")\n        throw unavailable(algorithm, decision.reason);',
    "",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: forced to the runtime, a call it cannot make exactly (a context) is an error",
    "primitives.js",
    // biome-ignore lint/suspicious/noTemplateCurlyInString: the literal source text to find in dist/primitives.js
    "        if (forced)\n            throw unavailable(algorithm, `forced to the runtime, but ${cannot}`);",
    "",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: a context the runtime cannot pass is not sent to it",
    "primitives.js",
    "options.context !== undefined && options.context.length > 0 && decision.contexts === false",
    "false",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: a self-contradiction takes the runtime off for the parameter set",
    "primitives.js",
    "    disabled.set(algorithm, off);",
    "    void off;",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: the core checks an ML-KEM key before the runtime sees it",
    "mlkem.js",
    "{ check: () => run(() => mlkemCheckPublicKey(name, key)) }",
    "{}",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: mldsa.verify's wrong-length signature is invalid without asking the runtime",
    "mldsa.js",
    'checked && !sized(name, "signature", sig)',
    "false",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: jwt.verify's wrong-length signature is invalid without asking the runtime",
    "jwt-split.js",
    "    if (signature.length !== expected)\n        return false;",
    "",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: jwt.verify uses the runtime path (onRuntimePath answers false)",
    "jwt-split.js",
    '    return paths.some((state) => state.path !== "wasm");',
    "    return false;",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: jwt.verify's runtime path verifies on the runtime (not always in the core)",
    "jwt-split.js",
    "(api) => runtimeCrypto.mldsaVerify(api, algorithm, publicKey, message, signature, EMPTY)",
    "() => coreVerify(algorithm, publicKey, message, signature)",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: jwt.verify throws the core's refusal of a check after the signature (a runtime verdict trusted)",
    "jwt-split.js",
    "    if (prepared.refusal !== undefined)\n        throw fromWasm(prepared.refusal);\n    if (typeof prepared.result",
    "    if (typeof prepared.result",
    "test/crypto-differential.test.ts",
  ],
  [
    "runtime crypto: jwt.verify refuses a signature the primitive refused",
    "jwt-split.js",
    "    if (valid !== true)\n        throw fromWasm(prepared.invalid);",
    "",
    "test/crypto-differential.test.ts",
  ],
  [
    "runtime crypto: the verdict needs an explicit word from the core when no check is left",
    "jwt-split.js",
    "        if (signatureChecked === true)\n            return true;\n        throw internal(",
    "        return true;\n        throw internal(",
    "test/jwt-split.test.ts",
  ],
  [
    "runtime crypto: a partial signature check from the core is ERR_INTERNAL, not accepted",
    "jwt-split.js",
    '        throw internal("latticegate\'s core returned an incomplete signature check");',
    "        return true;",
    "test/jwt-split.test.ts",
  ],
  [
    "runtime crypto: jwt.sign and the JWK functions check that the seed's public key is pub",
    "private-key.js",
    "    if (derived.length !== prepared.publicKey.length || !derived.every((b, i) => b === prepared.publicKey[i])) {",
    "    if (false) {",
    "test/crypto-differential.test.ts",
  ],
  [
    "runtime crypto: a priv that is not canonical is the core's refusal, without the seed",
    "private-key.js",
    "        if (seed === undefined)\n            throw fromWasm(prepared.seedError);",
    "",
    "test/crypto-differential.test.ts",
  ],
  [
    "runtime crypto: forced to the runtime, a JWK the split cannot take is refused",
    "private-key.js",
    "        if (forced)\n            throw cannot(",
    "        if (false)\n            throw cannot(",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: init({ crypto }) and LATTICEGATE_CRYPTO are obeyed (the forced switch ignored)",
    "crypto-mode.js",
    "fixed = fromOption ?? fromEnvironment ?? {",
    "fixed = {",
    "test/crypto-path.test.ts",
  ],
  [
    "runtime crypto: the Node.js entry reads LATTICEGATE_CRYPTO",
    "node.js",
    "setEnvironmentPath(environmentPath());",
    "void environmentPath;",
    "test/crypto-path.test.ts",
  ],
  // Remote signers (decision record 0019).
  [
    "signer: a token is returned only if its signature verifies under the key read at creation",
    "issuer.js",
    "        await verifyJwt(token, publicKey, {",
    "        if (false) await verifyJwt(token, publicKey, {",
    "test/signer.test.ts",
  ],
  [
    "signer: a signature of the wrong length is refused",
    "issuer.js",
    "    if (signature.length !== signatureLength) {",
    "    if (false) {",
    "test/signer.test.ts",
  ],
  [
    "signer: the signature is copied before it is checked (a signer that changes it later changes nothing)",
    "issuer.js",
    "        copy = Uint8Array.prototype.slice.call(result);",
    "        copy = result instanceof Uint8Array ? result : Uint8Array.prototype.slice.call(result);",
    "test/signer.test.ts",
  ],
  [
    "signer: an answer after the deadline (a signer that blocked the event loop) is discarded",
    "issuer.js",
    "    if (performance.now() >= due)",
    "    if (false)",
    "test/signer.test.ts",
  ],
  [
    "signer: the deadline rejects before the abort, whose listeners may throw",
    "issuer.js",
    "            reject(error);\n            try {\n                controller.abort(error);",
    "            controller.abort(error);\n            reject(error);\n            try {",
    "test/signer.test.ts",
  ],
  [
    "signer: past maxSignaturesInFlight, a signature is refused without asking the signer",
    "issuer.js",
    "    if (remote.slots.inFlight >= remote.maxInFlight) {",
    "    if (false) {",
    "test/signer.test.ts",
  ],
  [
    "signer: a signing input over the signer's limit is refused before it is sent",
    "issuer.js",
    "    if (remote.maxMessageLength !== undefined && message.length > remote.maxMessageLength) {",
    "    if (false) {",
    "test/signer.test.ts",
  ],
  [
    "signer: the signer's algorithm must be its public key's, checked at creation",
    "issuer.js",
    "    if (key.alg !== remote.algorithm) {",
    "    if (false) {",
    "test/signer.test.ts",
  ],
  [
    "signer: what sign resolves to must be a Uint8Array (an array of the right bytes is refused)",
    "issuer.js",
    "        copy = Uint8Array.prototype.slice.call(result);",
    "        copy = new Uint8Array(result);",
    "test/signer.test.ts",
  ],
];

const usage = "usage: node scripts/mutate-kit.mjs [--shard i/n] [--list] [text]";
let only;
let shard;
let list = false;
const args = process.argv.slice(2);
for (let i = 0; i < args.length; i += 1) {
  if (args[i] === "--list") list = true;
  else if (args[i] === "--shard" && args[i + 1] !== undefined && !args[i + 1].startsWith("--")) shard = args[++i];
  else if (only === undefined && !args[i].startsWith("--")) only = args[i];
  else {
    console.error(usage);
    process.exit(2);
  }
}
let selected = MUTANTS.filter(([what]) => only === undefined || what.includes(only));
if (shard !== undefined) {
  const [, index, count] = (/^(\d+)\/(\d+)$/.exec(shard) ?? []).map(Number);
  if (!(index >= 1 && index <= count)) {
    console.error(`--shard ${shard}: give i/n with 1 <= i <= n\n${usage}`);
    process.exit(2);
  }
  selected = selected.filter((_, position) => position % count === index - 1);
}
if (selected.length === 0) {
  console.error(`no mutant selected (of ${MUTANTS.length}): check the text and the shard`);
  process.exit(1);
}
if (list) {
  for (const [what] of selected) console.log(what);
  process.exit(0);
}

const vitest = join(packageDir, "node_modules/.bin/vitest");
const rows = [];
let survivors = 0;
let hung = 0;
for (const [what, file, find, replace, test] of selected) {
  // A mutant is one replacement, or a list of them when one line alone is not enough, in one file or one file each.
  const finds = Array.isArray(find) ? find : [find];
  const replaces = Array.isArray(replace) ? replace : [replace];
  const files = Array.isArray(file) ? file : finds.map(() => file);
  const originals = new Map(files.map((name) => [name, readFileSync(join(packageDir, "dist", name), "utf8")]));
  const mutated = new Map(originals);
  for (const [index, text] of finds.entries()) {
    const name = files[index];
    const count = originals.get(name).split(text).length - 1;
    if (count !== 1) {
      console.error(
        `dist/${name}: expected the text of "${what}" exactly once, found it ${count} times; rebuild or update this script`,
      );
      process.exit(2);
    }
    mutated.set(name, mutated.get(name).replace(text, replaces[index]));
  }
  let run;
  try {
    for (const [name, text] of mutated) writeFileSync(join(packageDir, "dist", name), text);
    // Bounded: a mutant must make a test fail, not hang it. A run still going after ten minutes is stopped and
    // reported, and the script fails, so that the hang is fixed in the test rather than counted as a kill.
    run = spawnSync(vitest, ["run", test, "--testTimeout=20000", "--hookTimeout=20000"], {
      cwd: packageDir,
      encoding: "utf8",
      env: { ...process.env, FUZZ_SEED: "1" },
      timeout: 600_000,
      killSignal: "SIGKILL",
    });
  } finally {
    for (const [name, text] of originals) writeFileSync(join(packageDir, "dist", name), text);
  }
  const timedOut = run.error !== undefined && /ETIMEDOUT/.test(String(run.error));
  const killed = !timedOut && run.status !== 0;
  if (timedOut) hung += 1;
  else if (!killed) survivors += 1;
  const shown = [...originals.keys()].map((name) => `\`dist/${name}\``).join(", ");
  const result = timedOut ? "HANGS (a test waits without a limit)" : killed ? "fails (killed)" : "PASSES (survived)";
  rows.push(`| ${what} | ${shown} | \`${test}\` | ${result} |`);
  console.error(`${timedOut ? "HANGS   " : killed ? "killed  " : "SURVIVED"} ${what}`);
}
console.log("| Line broken | File | Test run | Result |\n| --- | --- | --- | --- |");
for (const row of rows) console.log(row);
if (survivors > 0 || hung > 0) {
  console.log(`\n${survivors} mutant(s) survived, ${hung} hung`);
  process.exit(1);
}
const of = shard === undefined ? "" : ` (shard ${shard} of the ${MUTANTS.length})`;
console.log(`\nall ${rows.length} mutants killed${of}`);
