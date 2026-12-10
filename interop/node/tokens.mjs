// The npm package's side of the token interop of scripts/interop.sh: tokens
// and JWKs cross between TypeScript (the latticegate npm package, built in
// packages/latticegate/dist), Go (../go-tokens) and Rust (../src/tokens.rs)
// in every direction.
//
//   node tokens.mjs emit CASES.json [N]        write keys and tokens: for each ML-DSA parameter set,
//                                              N keys, a valid token per key and the mutations of it,
//                                              each with the error code a verifier must give
//   node tokens.mjs check CASES.json OUT.json  import another implementation's keys and verify its
//                                              tokens; write what agreed
//   node tokens.mjs matrix RESULTS.json...     print the results of every direction
//
// Formats latticegate-token-cases/v1 and latticegate-token-results/v1 (../README.md).
// Exit status: 0 when everything agreed, 1 on any disagreement (with OUT.json
// written), 2 on a usage or I/O error, or when the package is not built.

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const CASES_FORMAT = "latticegate-token-cases/v1";
const RESULTS_FORMAT = "latticegate-token-results/v1";
const ISSUER = "https://tokens.interop.example";
const AUDIENCE = "interop-api";
const NOW = 1_767_225_600; // 2026-01-01T00:00:00Z
const ALGORITHMS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

const usage = () => {
  console.error("usage: node tokens.mjs emit CASES.json [N] | check CASES.json RESULTS.json | matrix RESULTS.json...");
  process.exit(2);
};
const [command, ...args] = process.argv.slice(2);
if (command === undefined) usage();

if (command === "matrix") {
  matrix(args);
  process.exit(0);
}

const dist = resolve(dirname(fileURLToPath(import.meta.url)), "../../packages/latticegate/dist/node.js");
if (!existsSync(dist)) {
  console.error("tokens.mjs: packages/latticegate/dist is missing; run pnpm install && pnpm --filter latticegate build");
  process.exit(2);
}
const { jwk, jwt, mldsa } = await import(pathToFileURL(dist).href);
const pkg = JSON.parse(readFileSync(join(dirname(dist), "..", "package.json"), "utf8"));
const IMPLEMENTATION = `typescript (latticegate ${pkg.version} npm package, Node.js ${process.version})`;

const encoder = new TextEncoder();
const b64 = (bytes) => Buffer.from(bytes).toString("base64url");
const b64json = (text) => b64(encoder.encode(text));

function validClaims(alg, i) {
  return {
    iss: ISSUER,
    sub: `user-${i}-${alg}`,
    aud: AUDIENCE,
    iat: NOW,
    exp: NOW + 300,
    scope: "orders:read",
    n: i,
    name: 'ünïcødé ✓ "quoted" \\ /  ',
    nested: { list: [1, 2.5, true, null, { deep: "x" }] },
  };
}

async function emit(path, n) {
  const file = {
    format: CASES_FORMAT,
    producer: IMPLEMENTATION,
    issuer: ISSUER,
    audience: AUDIENCE,
    now: NOW,
    keys: [],
    jwks: null,
    tokens: [],
  };
  const publicKeys = [];
  for (const [ai, alg] of ALGORITHMS.entries()) {
    const other = ALGORITHMS[(ai + 1) % ALGORITHMS.length];
    for (let i = 0; i < n; i++) {
      const privateJwk = await jwk.generate(alg);
      const publicJwk = await jwk.toPublic(privateJwk);
      const thumbprint = await jwk.thumbprint(publicJwk);
      file.keys.push({ algorithm: alg, private_jwk: privateJwk, public_jwk: publicJwk, thumbprint });
      publicKeys.push(publicJwk);
      const { privateKey: seed } = await jwk.toKeyPair(privateJwk);
      const kid = publicJwk.kid ?? thumbprint;
      const claims = validClaims(alg, i);
      const valid = await jwt.sign(claims, privateJwk, { type: "at+jwt" });
      const add = (mutation, token, expect, sub) =>
        file.tokens.push({ algorithm: alg, case: i, mutation, token, expect, ...(sub === undefined ? {} : { sub }) });
      add("none", valid, "accept", claims.sub);
      const [h, p, s] = valid.split(".");
      const signature = Buffer.from(s, "base64url");
      signature[signature.length - 1] ^= 1;
      add("signature: last byte flipped", `${h}.${p}.${b64(signature)}`, "ERR_JWT_SIGNATURE_INVALID");
      const changed = { ...validClaims(alg, i), sub: `${claims.sub}-x` };
      add("payload: sub changed, signature kept", `${h}.${b64json(JSON.stringify(changed))}.${s}`, "ERR_JWT_SIGNATURE_INVALID");
      add(
        `header: alg switched to ${other}, signature kept`,
        `${b64json(JSON.stringify({ alg: other, kid, typ: "at+jwt" }))}.${p}.${s}`,
        "ERR_JWT_KEY_NOT_FOUND",
      );
      add(
        "header: alg none, signature removed",
        `${b64json('{"alg":"none","typ":"at+jwt"}')}.${p}.`,
        "ERR_JWT_ALGORITHM_NOT_ALLOWED",
      );
      add(
        "header: kid unknown, signature kept",
        `${b64json(JSON.stringify({ alg, kid: "unknown", typ: "at+jwt" }))}.${p}.${s}`,
        "ERR_JWT_KEY_NOT_FOUND",
      );
      add("five parts (the shape of a JWE)", `${valid}.a.b`, "ERR_JWT_MALFORMED");
      add("signature: padding appended", `${valid}=`, "ERR_JWT_MALFORMED");
      add("longer than 16384 bytes", valid + "A".repeat(16384), "ERR_JWT_TOO_LARGE");

      // Raw-signed: hedged ML-DSA with the empty context over any header and payload text.
      const raw = async (header, payload) => {
        const input = `${b64json(header)}.${b64json(payload)}`;
        const sig = await mldsa.sign(alg, seed, encoder.encode(input));
        return `${input}.${b64(sig)}`;
      };
      const plain = JSON.stringify({ alg, kid, typ: "at+jwt" });
      const base = `"iss":${JSON.stringify(ISSUER)},"sub":"user-${i}","aud":${JSON.stringify(AUDIENCE)}`;
      const signedCases = [
        ["signed: expired", plain, `{${base},"iat":${NOW - 1000},"exp":${NOW - 700}}`, "ERR_JWT_EXPIRED"],
        [
          "signed: another audience",
          plain,
          `{"iss":${JSON.stringify(ISSUER)},"sub":"u","aud":"other-api","exp":${NOW + 300}}`,
          "ERR_JWT_AUDIENCE_MISMATCH",
        ],
        [
          "signed: another issuer",
          plain,
          `{"iss":"https://other.example","sub":"u","aud":${JSON.stringify(AUDIENCE)},"exp":${NOW + 300}}`,
          "ERR_JWT_UNKNOWN_ISSUER",
        ],
        ["signed: typ JWT", JSON.stringify({ alg, kid, typ: "JWT" }), `{${base},"exp":${NOW + 300}}`, "ERR_JWT_TYPE_MISMATCH"],
        ["signed: a claim named twice", plain, `{${base},"sub":"admin","exp":${NOW + 300}}`, "ERR_JWT_MALFORMED"],
        ["signed: exp a string", plain, `{${base},"exp":"soon"}`, "ERR_JWT_INVALID_CLAIM"],
        ["signed: no exp", plain, `{${base}}`, "ERR_JWT_MISSING_CLAIM"],
        ["signed: nbf in the future", plain, `{${base},"nbf":${NOW + 600},"exp":${NOW + 900}}`, "ERR_JWT_NOT_YET_VALID"],
        ["signed: iat in the future", plain, `{${base},"iat":${NOW + 600},"exp":${NOW + 900}}`, "ERR_JWT_ISSUED_IN_FUTURE"],
        [
          "signed: crit names an unknown extension",
          JSON.stringify({ alg, kid, typ: "at+jwt", crit: ["x-ext"], "x-ext": 1 }),
          `{${base},"exp":${NOW + 300}}`,
          "ERR_JWT_CRITICAL_HEADER",
        ],
        [
          "signed: b64 false",
          JSON.stringify({ alg, kid, typ: "at+jwt", crit: ["b64"], b64: false }),
          `{${base},"exp":${NOW + 300}}`,
          "ERR_JWT_UNENCODED_PAYLOAD",
        ],
      ];
      for (const [mutation, header, payload, expect] of signedCases) {
        add(mutation, await raw(header, payload), expect);
      }
    }
  }
  file.jwks = await jwk.keySet(publicKeys);
  writeFileSync(path, JSON.stringify(file, null, 1));
}

async function check(path, out) {
  const file = JSON.parse(readFileSync(path, "utf8"));
  if (file.format !== CASES_FORMAT) throw new Error(`${path} has format ${file.format}, not ${CASES_FORMAT}`);
  const rows = new Map();
  const disagreements = [];
  const record = (operation, ok, why) => {
    const row = rows.get(operation) ?? { operation, agreed: 0, disagreed: 0 };
    rows.set(operation, row);
    if (ok) row.agreed++;
    else {
      row.disagreed++;
      disagreements.push(`${operation}: ${why}`);
    }
  };
  const attempt = async (work) => {
    try {
      return { value: await work() };
    } catch (error) {
      return { error };
    }
  };
  for (const [index, key] of file.keys.entries()) {
    const publicKey = await attempt(async () => ({
      thumbprint: await jwk.thumbprint(key.public_jwk),
      parts: await jwk.toPublicKey(key.public_jwk),
    }));
    record(
      "public JWK: imported, thumbprint is the producer's and the kid",
      publicKey.error === undefined &&
        publicKey.value.thumbprint === key.thumbprint &&
        publicKey.value.parts.kid === key.thumbprint,
      `key ${index}: ${publicKey.error?.message}`,
    );
    const pair = await attempt(() => jwk.toKeyPair(key.private_jwk));
    const derived = await attempt(async () =>
      Buffer.from(await mldsa.getPublicKey(key.algorithm, pair.value.privateKey)).toString("base64url"),
    );
    record(
      "private JWK: imported, the public key derived from its seed is pub",
      pair.error === undefined && derived.error === undefined && derived.value === key.public_jwk.pub,
      `key ${index}: ${pair.error?.message ?? derived.error?.message}`,
    );
  }
  const set = await attempt(() => jwk.keySet(file.jwks.keys));
  record(
    "JWK Set: every key imported",
    set.error === undefined && set.value.keys.length === file.keys.length,
    String(set.error?.message),
  );
  const options = {
    algorithms: ALGORITHMS,
    issuer: file.issuer,
    audience: file.audience,
    typ: "at+jwt",
    currentDate: new Date(file.now * 1000),
  };
  for (const token of file.tokens) {
    const label = `${token.algorithm} case ${token.case}, ${token.mutation}`;
    const result = await attempt(() => jwt.verify(token.token, file.jwks, options));
    if (token.expect === "accept") {
      const payload = JSON.parse(Buffer.from(token.token.split(".")[1], "base64url").toString("utf8"));
      record(
        "valid tokens: verified, claims as signed",
        result.error === undefined &&
          result.value.claims.sub === token.sub &&
          result.value.algorithm === token.algorithm &&
          result.value.claims.name === payload.name,
        `${label}: ${result.error?.code} ${result.error?.message}`,
      );
      continue;
    }
    const got = result.error?.code ?? "accepted";
    record(
      "mutated tokens: refused with the producer's code",
      got === token.expect,
      `${label}: got ${got}, expected ${token.expect}`,
    );
  }
  const results = {
    format: RESULTS_FORMAT,
    producer: file.producer,
    checker: IMPLEMENTATION,
    rows: [...rows.values()],
    disagreements,
  };
  writeFileSync(out, JSON.stringify(results, null, 1));
  for (const row of results.rows) {
    console.log(`${row.operation.padEnd(70)} ${row.agreed} agreed, ${row.disagreed} disagreed`);
  }
  for (const d of disagreements) console.log(`DISAGREED ${d}`);
  return disagreements.length === 0;
}

function matrix(paths) {
  const short = (name) => name.split(" ")[0];
  const lines = [];
  let total = 0;
  let failed = 0;
  for (const path of paths) {
    const results = JSON.parse(readFileSync(path, "utf8"));
    if (results.format !== RESULTS_FORMAT) continue;
    const cells = results.rows.map((row) => {
      total += row.agreed + row.disagreed;
      failed += row.disagreed;
      return `${row.operation.split(":")[0]} ${row.disagreed === 0 ? `ok ${row.agreed}` : `DISAGREED ${row.disagreed}/${row.agreed + row.disagreed}`}`;
    });
    lines.push(`${`${short(results.producer)} -> ${short(results.checker)}`.padEnd(24)} ${cells.join("; ")}`);
    for (const d of results.disagreements) lines.push(`    ${d}`);
  }
  console.log("Tokens and JWKs across implementations (producer -> checker):");
  for (const line of lines) console.log(line);
  console.log(`${total - failed} of ${total} checks agreed`);
}

try {
  if (command === "emit" && (args.length === 1 || args.length === 2)) {
    const n = args.length === 2 ? Number(args[1]) : 4;
    if (!Number.isSafeInteger(n) || n < 1) usage();
    await emit(args[0], n);
  } else if (command === "check" && args.length === 2) {
    process.exitCode = (await check(args[0], args[1])) ? 0 : 1;
  } else {
    usage();
  }
} catch (error) {
  console.error(`tokens.mjs: ${error instanceof Error ? error.stack : error}`);
  process.exit(2);
}
