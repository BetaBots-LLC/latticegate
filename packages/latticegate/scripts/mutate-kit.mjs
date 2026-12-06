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
// without the return. In latticegate/exchange: dropping the classical
// verifier's own expiry check (the exp cap refuses the same tokens with the
// same code, ERR_JWT_EXPIRED: the two are defence in depth), and the
// signature-length check before crypto.subtle.verify (WebCrypto refuses a
// signature of the wrong length itself).

import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const packageDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/** [what the line does, dist file, exact text, replacement, test file] */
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
  // latticegate/exchange and latticegate/better-auth
  [
    "exchange: alg only from the provider's allow-list",
    "classical.js",
    "if (!policy.algorithms.includes(alg)) {",
    "if (false) {",
    "test/exchange.test.ts",
  ],
  [
    "exchange: the provider's audience rule (aud, or azp for Clerk)",
    "classical.js",
    "if (!values.some((v) => rule.values.includes(v))) {",
    "if (false) {",
    "test/exchange.test.ts",
  ],
  [
    "exchange: iss compared exactly",
    "classical.js",
    "if (iss !== policy.issuer) {",
    "if (false) {",
    "test/exchange.test.ts",
  ],
  [
    "exchange: the signature is verified",
    "classical.js",
    "if (problem !== undefined) {",
    "if (false) {",
    "test/exchange.test.ts",
  ],
  [
    "exchange: RSA keys under 2048 bits are refused",
    "classical.js",
    "        if (bits < MIN_RSA_BITS)",
    "        if (false)",
    "test/exchange.test.ts",
  ],
  [
    "exchange: the key is selected by kid among the provider's keys",
    "classical.js",
    "return candidates.find((key) => key.kid === envelope.kid);",
    "return candidates[0];",
    "test/exchange.test.ts",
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
    "test/exchange.test.ts",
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
    "test/exchange.test.ts",
  ],
  [
    "exchange: mapClaims cannot set a claim the exchange owns",
    "exchange.js",
    "if (OWNED_CLAIMS.includes(name)) {",
    "if (false) {",
    "test/exchange.test.ts",
  ],
  [
    "exchange: no scope outside the policy",
    "exchange.js",
    "const refused = scopes.filter((scope) => !permitted.includes(scope));",
    "const refused = [];",
    "test/exchange.test.ts",
  ],
  [
    "exchange: Clerk JWT-template tokens (no sid) are refused",
    "exchange.js",
    'if (typeof claims.sid !== "string" || claims.sid === "") {',
    "if (false) {",
    "test/exchange.test.ts",
  ],
  [
    "exchange: the issuer differs from the provider's",
    "exchange.js",
    "if (issuer === provider.issuer) {",
    "if (false) {",
    "test/exchange.test.ts",
  ],
  [
    "exchange: a repeated parameter is refused",
    "exchange.js",
    "if (seen.has(name)) {",
    "if (false) {",
    "test/exchange-http.test.ts",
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
    "test/exchange-http.test.ts",
  ],
  [
    "exchange: POST only",
    "exchange.js",
    'if (input.method !== "POST") {',
    "if (false) {",
    "test/exchange-http.test.ts",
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
    "test/exchange-hardening.test.ts",
  ],
  [
    "review: RSA moduli over 8192 bits are skipped",
    "classical.js",
    "if (bits > MAX_RSA_BITS)",
    "if (false)",
    "test/exchange-hardening.test.ts",
  ],
  [
    "review: an RSA n with a leading zero byte is skipped",
    "classical.js",
    "if (n[0] === 0)",
    "if (false)",
    "test/exchange-hardening.test.ts",
  ],
  [
    "review: a provider set of more than 32 keys is refused",
    "classical.js",
    "if (entries.length > MAX_JWKS_KEYS) {",
    "if (false) {",
    "test/exchange-hardening.test.ts",
  ],
  [
    "review: an aud array of more than 64 entries is refused",
    "classical.js",
    "value.length <= MAX_AUDIENCES &&",
    "",
    "test/exchange-hardening.test.ts",
  ],
  [
    "review: keys of an algorithm the preset does not allow are skipped",
    "classical.js",
    "if (!algorithms.includes(alg))",
    "if (false)",
    "test/exchange-hardening.test.ts",
  ],
  [
    "F1: a sender-constrained token (cnf) is refused",
    "classical.js",
    'if (Object.hasOwn(claims, "cnf")) {',
    "if (false) {",
    "test/exchange-restrictions.test.ts",
  ],
  [
    "F1: authorization_details is refused",
    "classical.js",
    'if (Object.hasOwn(claims, "authorization_details")) {',
    "if (false) {",
    "test/exchange-restrictions.test.ts",
  ],
  [
    "F3: ID-token claims (nonce, at_hash, c_hash, s_hash) are refused",
    "classical.js",
    'for (const name of ["nonce", "at_hash", "c_hash", "s_hash"]) {',
    "for (const name of []) {",
    "test/exchange-restrictions.test.ts",
  ],
  [
    "F2: the actor (act.sub) is read from the provider token",
    "classical.js",
    "actor: actorOf(claims, policy),",
    "actor: undefined,",
    "test/exchange-restrictions.test.ts",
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
    "test/exchange-hardening.test.ts",
  ],
  [
    "review: Supabase tokens need a session_id",
    "exchange.js",
    'if (typeof claims.session_id !== "string" || claims.session_id === "") {',
    "if (false) {",
    "test/exchange.test.ts",
  ],
  [
    "review: + in the form body is a space",
    "exchange.js",
    'decodeURIComponent(text.replaceAll("+", " "))',
    "decodeURIComponent(text)",
    "test/exchange-http.test.ts",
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
    "exchange.js",
    "if (machine && !allowClientCredentials) {",
    "if (false) {",
    "test/exchange-restrictions.test.ts",
  ],
  [
    "F11b: Supabase anonymous users only on request",
    "exchange.js",
    "if (claims.is_anonymous !== undefined && claims.is_anonymous !== false && !allowAnonymous) {",
    "if (false) {",
    "test/exchange-restrictions.test.ts",
  ],
  [
    'F2: actors: "refuse" refuses',
    "exchange.js",
    'if (verified.actor !== undefined && actors === "refuse") {',
    "if (false) {",
    "test/exchange-restrictions.test.ts",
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
    "test/exchange-restrictions.test.ts",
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
    "exchange.js",
    'types: untyped ? [...new Set([typed, "jwt"])] : [typed],',
    'types: [typed, "jwt"],',
    "test/exchange.test.ts",
  ],
  [
    "F6: createIssuer reads expiresIn once",
    "issuer.js",
    "const expiresIn = signOptions?.expiresIn ?? defaultExpiresIn;",
    "const expiresIn = signOptions?.expiresIn ?? options.expiresIn;",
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
