#!/usr/bin/env node
// Exports the adapter kit's request cases (adapterCases in src/testing.ts)
// to vectors/adapter-cases/cases.json, which other languages read: the Go
// module's middleware tests run every case against a net/http server, the
// Python package's against FastAPI, Starlette, Django and Flask, and the
// Rust adapters' against axum, actix-web and tonic. The format is described
// in vectors/README.md.
//
// No token is stored: a compact JWT in a tracked file reads as a leaked
// credential to secret scanners (scripts/check-no-token-fixtures.py). Each
// token is stored as the key that signs it, its header members other than
// alg and kid, its claims with iat and exp as offsets from the time of the
// test, and the changes made to it after signing; header values and paths
// that carry a token, or a slice of one, are lists of text and token parts.
// Each language signs the tokens at test time with keys it makes.
//
// The cases are read from the built package (dist/testing.js), so build it
// first: pnpm --filter latticegate build.
//
// Usage:
//   node packages/latticegate/scripts/export-adapter-cases.mjs           write the file
//   node packages/latticegate/scripts/export-adapter-cases.mjs --check   exit 1 if it differs from the kit

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const packageDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = resolve(packageDir, "../..");
const OUTPUT = "vectors/adapter-cases/cases.json";
const FORMAT = "latticegate-adapter-cases/v1";

const args = process.argv.slice(2);
const check = args.length === 1 && args[0] === "--check";
if (args.length > 0 && !check) {
  console.error("usage: node packages/latticegate/scripts/export-adapter-cases.mjs [--check]");
  process.exit(2);
}

const dist = join(packageDir, "dist");
if (!existsSync(join(dist, "testing.js"))) {
  console.error("export-adapter-cases: dist/testing.js is missing; run pnpm --filter latticegate build first");
  process.exit(2);
}
const { createAdapterFixture, adapterCases } = await import(pathToFileURL(join(dist, "testing.js")).href);
const { jwk, mldsa } = await import(pathToFileURL(join(dist, "index.js")).href);

/** What runCase and the fixture do that the cases do not carry, read from the kit's source. */
function kitConstants() {
  const source = readFileSync(join(packageDir, "src/testing.ts"), "utf8");
  const find = (pattern, what) => {
    const match = source.match(pattern);
    if (match === null) {
      throw new Error(`src/testing.ts: ${what} not found; update export-adapter-cases.mjs to the kit`);
    }
    return match;
  };
  const leaks = JSON.parse(find(/const LEAKS = (\[[^\]]*\]);/, "LEAKS")[1]);
  const down = Number(
    find(/if \(state\.down\) return new Response\("down", \{ status: (\d+) \}\)/, "the outage status")[1],
  );
  const advance = find(/state\.down = true;\s*state\.now \+= ([\d_]+);/, "the outage's clock advance")[1];
  const after = find(/state\.down = false;\s*state\.now \+= ([\d_]+);/, "the clock advance after the outage")[1];
  const ms = (text) => Number(text.replaceAll("_", "")) / 1000;
  return { leaks, down, advance: ms(advance), after: ms(after) };
}

const decoder = new TextDecoder("utf-8", { fatal: true });
function decodeSegment(segment) {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) return undefined;
  try {
    const value = JSON.parse(decoder.decode(Buffer.from(segment, "base64url")));
    return typeof value === "object" && value !== null && !Array.isArray(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

/** A compact JWS: three base64url parts, the first two JSON objects. */
function asJws(text) {
  const parts = text.split(".");
  if (parts.length !== 3) return undefined;
  const header = decodeSegment(parts[0]);
  const payload = decodeSegment(parts[1]);
  if (header === undefined || payload === undefined || !/^[A-Za-z0-9_-]*$/.test(parts[2])) return undefined;
  return { header, payload, signature: parts[2] };
}

const sortKeys = (object) =>
  Object.fromEntries(
    Object.keys(object)
      .sort()
      .map((key) => [key, object[key]]),
  );

async function exportCases() {
  const constants = kitConstants();
  const fixture = await createAdapterFixture({ dangerouslyAllowOutsideTests: true });
  const options = fixture.authenticatorOptions();
  const cases = await adapterCases(fixture);
  const fixtureSet = await options.keys.current();
  if (fixtureSet.keys.length !== 1) throw new Error("the fixture's JWK Set has more than one key");
  const fixtureKey = await jwk.toPublicKey(fixtureSet.keys[0]);

  // Pass 1: every token in a header value or a path.
  const tokens = new Map(); // compact text -> { id, jws }
  const strings = cases.flatMap((c) => [c.request.path, ...c.request.headers.map(([, value]) => value)]);
  for (const text of strings) {
    for (const run of text.match(/[A-Za-z0-9_.-]+/g) ?? []) {
      const jws = asJws(run);
      if (jws !== undefined && !tokens.has(run)) tokens.set(run, { id: `token-${tokens.size + 1}`, jws });
    }
  }
  const first = cases[0];
  const firstToken = first?.request.headers[0]?.[1].slice("Bearer ".length);
  if (first?.name !== "a valid token" || !tokens.has(firstToken)) {
    throw new Error('the first case is not "a valid token" with a Bearer token; update export-adapter-cases.mjs');
  }
  const t0 = tokens.get(firstToken).jws.payload.iat;

  // How each token is made.
  const keys = { fixture: { algorithm: fixtureKey.algorithm, published: true } };
  const unpublished = new Map(); // kid -> key id
  const specs = {};
  for (const [text, { id, jws }] of tokens) {
    const sibling = [...tokens].find(
      ([other, entry]) =>
        other !== text &&
        other.slice(0, other.lastIndexOf(".")) === text.slice(0, text.lastIndexOf(".")) &&
        entry.jws.signature.slice(1) === jws.signature.slice(1),
    );
    if (sibling !== undefined && !(await signedByFixture(text, jws))) {
      specs[id] = { from: sibling[1].id, change: "signature-first-character" };
      continue;
    }
    // Another token's header and signature on changed claims: the claims changed after signing.
    const twin = [...tokens].find(
      ([other, entry]) =>
        other !== text &&
        entry.jws.signature === jws.signature &&
        other.slice(0, other.indexOf(".")) === text.slice(0, text.indexOf(".")),
    );
    if (twin !== undefined && !(await signedByFixture(text, jws))) {
      const original = twin[1].jws.payload;
      const changed = Object.fromEntries(
        Object.entries(jws.payload).filter(([name, value]) => JSON.stringify(original[name]) !== JSON.stringify(value)),
      );
      if (
        Object.keys(original).some((name) => !Object.hasOwn(jws.payload, name)) ||
        Object.keys(changed).some((name) => ["iat", "exp", "jti"].includes(name))
      ) {
        throw new Error(`${id}: claims removed, or a time or jti changed, after signing; extend the format first`);
      }
      specs[id] = { from: twin[1].id, change: "claims", claims: sortKeys(changed) };
      continue;
    }
    const { iat, exp, jti, ...claims } = jws.payload;
    if (!Number.isSafeInteger(iat) || !Number.isSafeInteger(exp)) throw new Error(`${id}: no integer iat and exp`);
    const spec = {};
    const { alg, kid, ...rest } = jws.header;
    if (["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"].includes(alg)) {
      if (await signedByFixture(text, jws)) {
        spec.key = "fixture";
      } else {
        if (!unpublished.has(kid)) {
          const name = `unpublished-${unpublished.size + 1}`;
          unpublished.set(kid, name);
          keys[name] = { algorithm: alg, published: false };
        }
        spec.key = unpublished.get(kid);
        if (keys[spec.key].algorithm !== alg) throw new Error(`${id}: two algorithms under one kid`);
      }
      spec.header = sortKeys(rest);
    } else {
      const header = { ...jws.header };
      if (header.kid === fixtureKey.kid) header.kid = { keyIdOf: "fixture" };
      spec.header = sortKeys(header);
      spec.signature = jws.signature;
    }
    spec.claims = sortKeys(claims);
    spec.times = { iat: Math.round((iat - t0) / 60) * 60, exp: Math.round((iat - t0) / 60) * 60 + (exp - iat) };
    spec.jti = jti !== undefined;
    specs[id] = spec;
  }

  // Pass 2: header values and paths as text and token parts.
  const partials = new Map(); // token id -> ends of slices seen so far
  const partsOf = (text) => {
    const parts = [];
    let literal = "";
    const flush = () => {
      if (literal !== "") parts.push(literal);
      literal = "";
    };
    let p = 0;
    outer: while (p < text.length) {
      let best;
      for (const [token, { id }] of tokens) {
        if (text.startsWith(token, p) && (best === undefined || token.length > best.token.length)) {
          best = { token, id };
        }
      }
      if (best !== undefined) {
        flush();
        parts.push({ token: best.id });
        p += best.token.length;
        continue;
      }
      for (const [token, { id }] of tokens) {
        for (const from of partials.get(id) ?? []) {
          const rest = token.slice(from);
          if (rest.length > 0 && text.startsWith(rest, p)) {
            flush();
            parts.push({ token: id, from });
            p += rest.length;
            continue outer;
          }
        }
        let n = 0;
        while (p + n < text.length && n < token.length && text[p + n] === token[n]) n++;
        if (n >= 16) {
          flush();
          parts.push({ token: id, to: n });
          partials.set(id, [...(partials.get(id) ?? []), n]);
          p += n;
          continue outer;
        }
      }
      literal += text[p];
      p++;
    }
    flush();
    return parts.length === 1 && typeof parts[0] === "string" ? parts[0] : parts;
  };

  const exported = cases.map((c) => {
    const request = {
      method: c.request.method,
      path: partsOf(c.request.path),
      headers: c.request.headers.map(([name, value]) => [name, partsOf(value)]),
    };
    if (c.request.plant !== undefined) request.plant = c.request.plant;
    if (c.request.body !== undefined) request.body = c.request.body;
    const out = { name: c.name, request, status: c.status, headers: c.headers, checkBody: c.body !== undefined };
    if (c.body !== undefined) out.body = c.body;
    out.code = c.code;
    out.outage = c.code === "ERR_JWKS_UNAVAILABLE";
    return out;
  });

  return {
    format: FORMAT,
    generated:
      "by packages/latticegate/scripts/export-adapter-cases.mjs from adapterCases in packages/latticegate/src/testing.ts; do not edit",
    fixture: {
      issuer: fixture.issuer,
      audience: fixture.audience,
      scopes: [...fixture.scopes],
      path: fixture.path,
      subject: fixture.subject,
      jwksUri: options.keys.url,
      outage: { jwksStatus: constants.down, advanceSeconds: constants.advance, afterSeconds: constants.after },
    },
    refusalMustNotContain: constants.leaks,
    keys,
    tokens: specs,
    cases: exported,
  };

  async function signedByFixture(text, jws) {
    if (jws.header.alg !== fixtureKey.algorithm) return false;
    try {
      const input = text.slice(0, text.lastIndexOf("."));
      return await mldsa.verify(
        fixtureKey.algorithm,
        fixtureKey.publicKey,
        new TextEncoder().encode(input),
        new Uint8Array(Buffer.from(jws.signature, "base64url")),
      );
    } catch {
      return false;
    }
  }
}

const document = await exportCases();
const text = `${JSON.stringify(document, null, 1)}\n`;
const path = join(repoRoot, OUTPUT);
if (check) {
  const current = existsSync(path) ? readFileSync(path, "utf8") : undefined;
  if (current !== text) {
    console.error(
      `${OUTPUT} differs from the adapter kit's cases (src/testing.ts); run node packages/latticegate/scripts/export-adapter-cases.mjs`,
    );
    process.exit(1);
  }
  console.log(`${OUTPUT} is up to date (${document.cases.length} cases)`);
} else {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
  console.log(`wrote ${OUTPUT} (${document.cases.length} cases, ${Object.keys(document.tokens).length} tokens)`);
}
