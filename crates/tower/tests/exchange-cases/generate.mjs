// Generates cases.json: the token-exchange cases that the TypeScript tests
// (packages/latticegate/test/exchange-cases.test.ts) and the Rust tests
// (crates/tower/tests/exchange_cases.rs) both run, and that the differential
// test (exchange_differential.rs) mutates and sends to both implementations.
//
//   pnpm --filter latticegate build
//   node crates/tower/tests/exchange-cases/generate.mjs
//
// Fake identity providers: RSA, P-256, P-384 and Ed25519 key pairs made with
// WebCrypto here, their public JWKs published in the file, and every provider
// token signed here once. Neither library signs with a classical algorithm;
// the private keys are not written anywhere. The clock of every case is NOW,
// so the tokens never expire.
//
// The expectations are those of the TypeScript tests the cases came from
// (each case names its source). The one exception is the "corpus" group
// (from exchange-differential.test.ts): its expected outcome is what the
// TypeScript exchange answered when this file was generated, which that test
// compares with panva's jose; for Rust it is the answer to agree with.
//
// Rerunning makes new keys, so every token changes; the cases do not.

import { createHash, createPublicKey } from "node:crypto";
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "../../../..");
const driver = await import(join(root, "packages/latticegate/test/exchange-cases.ts"));

const NOW = 1_767_225_600; // 2026-01-01T00:00:00Z
const EDGE = "https://edge.example.com";
const FORM = "application/x-www-form-urlencoded";
const GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS = "urn:ietf:params:oauth:token-type:access_token";

const b64 = (value) => Buffer.from(typeof value === "string" ? value : JSON.stringify(value)).toString("base64url");
const bytes64 = (value) => Buffer.from(value instanceof ArrayBuffer ? new Uint8Array(value) : value).toString("base64url");

// ------------------------------------------------------------------ keys

const published = {};

async function providerKey(alg, kid, options = {}) {
  let pair;
  if (alg === "RS256") {
    pair = await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: options.bits ?? 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    );
  } else if (alg === "ES256") {
    pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: options.curve ?? "P-256" }, true, [
      "sign",
      "verify",
    ]);
  } else {
    pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  }
  const exported = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const jwk = { kid, use: "sig", alg };
  for (const name of ["kty", "n", "e", "crv", "x", "y"]) if (exported[name] !== undefined) jwk[name] = exported[name];
  return { alg, kid, privateKey: pair.privateKey, publicKey: pair.publicKey, jwk };
}

/** A key published under `name` in the file's `keys`. */
async function named(name, alg, kid, options) {
  const key = await providerKey(alg, kid, options);
  published[name] = key.jwk;
  return key;
}

async function signature(key, input) {
  const algorithm =
    key.alg === "RS256"
      ? { name: "RSASSA-PKCS1-v1_5" }
      : key.alg === "ES256"
        ? { name: "ECDSA", hash: key.hash ?? "SHA-256" }
        : { name: "Ed25519" };
  return bytes64(await crypto.subtle.sign(algorithm, key.privateKey, new TextEncoder().encode(input)));
}

/** Signs `claims` with `key`; `header` adds to or replaces `{ alg, kid, typ: "JWT" }` (undefined removes). */
async function sign(key, claims, header = {}) {
  const h = b64({ alg: key.alg, kid: key.kid, typ: "JWT", ...header });
  const p = b64(claims);
  return `${h}.${p}.${await signature(key, `${h}.${p}`)}`;
}

/** A token whose header and payload are exactly the given texts or bytes. */
async function raw(key, header, payload) {
  const h = Buffer.from(header).toString("base64url");
  const p = Buffer.from(payload).toString("base64url");
  return `${h}.${p}.${await signature(key, `${h}.${p}`)}`;
}

async function hmacToken(secret, claims, header, hash = "SHA-256") {
  const key = await crypto.subtle.importKey("raw", new Uint8Array(secret), { name: "HMAC", hash }, false, ["sign"]);
  const h = b64(header);
  const p = b64(claims);
  return `${h}.${p}.${bytes64(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${h}.${p}`)))}`;
}

async function publicKeyEncodings(key) {
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", key.publicKey));
  const node = createPublicKey({ key: Buffer.from(spki), format: "der", type: "spki" });
  const pem = node.export({ type: "spki", format: "pem" }).toString();
  const enc = new TextEncoder();
  const out = {
    "PEM (SPKI)": enc.encode(pem),
    "PEM (SPKI) without the final newline": enc.encode(pem.trimEnd()),
    "DER (SPKI)": spki,
    "JWK JSON": enc.encode(JSON.stringify(key.jwk)),
    "JWK Set JSON": enc.encode(JSON.stringify({ keys: [key.jwk] })),
  };
  if (key.alg === "RS256") {
    out["PEM (PKCS#1)"] = enc.encode(node.export({ type: "pkcs1", format: "pem" }).toString());
    out["DER (PKCS#1)"] = new Uint8Array(node.export({ type: "pkcs1", format: "der" }));
    out["modulus bytes"] = new Uint8Array(Buffer.from(String(key.jwk.n), "base64url"));
    out["modulus base64url text"] = enc.encode(String(key.jwk.n));
  }
  return out;
}

const keys = {
  rsa: await named("rsa", "RS256", "ins_rsa"),
  rsa2: await named("rsa2", "RS256", "ins_rsa_2"),
  rsaOther: await providerKey("RS256", "ins_other"),
  ec: await named("ec", "ES256", "sb_ec"),
  ed: await named("ed", "EdDSA", "ed_1"),
  weak: await named("weak", "RS256", "weak", { bits: 1024 }),
  p384: await named("p384", "ES256", "p384", { curve: "P-384" }),
  attacker: await providerKey("RS256", "attacker"),
};
keys.p384.hash = "SHA-256";

// ------------------------------------------------------------------ providers

const CLERK = {
  frontendApi: "https://clerk.example.com",
  party: "https://app.example.com",
  claims: (extra = {}) => ({
    azp: "https://app.example.com",
    exp: NOW + 60,
    fva: [0, -1],
    iat: NOW,
    iss: "https://clerk.example.com",
    jti: "c0ffee",
    nbf: NOW - 10,
    sid: "sess_2abc",
    sub: "user_2abc",
    v: 2,
    ...extra,
  }),
};
const AUTH0 = {
  domain: "example.us.auth0.com",
  audience: "https://api.example.com",
  claims: (extra = {}) => ({
    iss: "https://example.us.auth0.com/",
    sub: "auth0|123456",
    aud: ["https://api.example.com", "https://example.us.auth0.com/userinfo"],
    azp: "my_client_id",
    iat: NOW,
    exp: NOW + 86_400,
    scope: "openid profile read:orders",
    ...extra,
  }),
};
const SUPABASE = {
  projectUrl: "https://abcdefghijklmnopqrst.supabase.co",
  claims: (extra = {}) => ({
    aal: "aal1",
    amr: [{ method: "password", timestamp: NOW - 100 }],
    app_metadata: { provider: "email", providers: ["email"] },
    aud: "authenticated",
    email: "user@example.com",
    exp: NOW + 3600,
    iat: NOW,
    is_anonymous: false,
    iss: "https://abcdefghijklmnopqrst.supabase.co/auth/v1",
    phone: "",
    role: "authenticated",
    session_id: "123e4567-e89b-12d3-a456-426614174000",
    sub: "123e4567-e89b-12d3-a456-426614174001",
    user_metadata: {},
    ...extra,
  }),
};
const OIDC = {
  claims: (extra = {}) => ({ iss: "https://idp.example.com", sub: "u1", aud: "api://orders", iat: NOW, exp: NOW + 600, ...extra }),
};

const upstreams = {
  clerk: { preset: "clerk", options: { frontendApi: CLERK.frontendApi, authorizedParties: [CLERK.party] } },
  auth0: { preset: "auth0", options: { domain: AUTH0.domain, audience: AUTH0.audience } },
  supabase: { preset: "supabase", options: { projectUrl: SUPABASE.projectUrl } },
  oidcEs256: {
    preset: "oidc",
    options: {
      issuer: "https://idp.example.com",
      jwksUri: "https://idp.example.com/jwks",
      algorithms: ["ES256"],
      audience: "api://orders",
    },
  },
  oidcEdDsa: {
    preset: "oidc",
    options: {
      issuer: "https://idp.example.com",
      jwksUri: "https://idp.example.com/jwks",
      algorithms: ["EdDSA"],
      audience: "api://orders",
    },
  },
};
const issuerOf = {
  clerk: "https://clerk.example.com",
  auth0: "https://example.us.auth0.com/",
  supabase: "https://abcdefghijklmnopqrst.supabase.co/auth/v1",
  oidcEs256: "https://idp.example.com",
  oidcEdDsa: "https://idp.example.com",
};
const keyOf = { clerk: "rsa", auth0: "rsa", supabase: "ec", oidcEs256: "ec", oidcEdDsa: "ed" };
const claimsOf = { clerk: CLERK.claims, auth0: AUTH0.claims, supabase: SUPABASE.claims, oidcEs256: OIDC.claims, oidcEdDsa: OIDC.claims };
const typedOf = (preset) => (preset.startsWith("oidc") ? { typ: "at+jwt" } : {});

/** A setup of `preset` with its key published and the given changes. */
const setup = (preset, extra = {}) => ({ ...upstreams[preset], jwks: [keyOf[preset]], ...extra });
/** A token of `preset`'s provider with claims and header changes. */
const token = (preset, claims = {}, header = {}) =>
  sign(keys[keyOf[preset]], { ...claimsOf[preset](), ...claims }, { ...typedOf(preset), ...header });

const exchange = (tokenText, expect, extra = {}) => ({ exchange: { token: tokenText, ...extra }, expect });
const refused = (code, more = {}) => ({ ok: false, code, ...more });
const accepted = (more = {}) => ({ ok: true, ...more });
const TWO = ["orders-api", "billing-api"];

// ------------------------------------------------------------------ cases

const cases = [];
const add = (name, source, theSetup, steps, extra = {}) => cases.push({ name, source, setup: theSetup, steps, ...extra });

// exchange.test.ts: presets accept their provider's tokens
for (const preset of ["clerk", "auth0", "supabase", "oidcEs256", "oidcEdDsa"]) {
  const key = keys[keyOf[preset]];
  add(
    `${preset}: a valid token is exchanged for an ML-DSA access token`,
    "exchange.test.ts: presets accept their provider's tokens",
    setup(preset, { audiences: TWO }),
    [
      exchange(await token(preset), accepted({
        result: { audience: "orders-api", subject: claimsOf[preset]().sub, actor: null, scope: null },
        claims: {
          iss: EDGE,
          aud: "orders-api",
          iat: NOW,
          sub: claimsOf[preset]().sub,
          latticegate_upstream: { iss: issuerOf[preset], alg: key.alg },
        },
        claimKeys: ["aud", "exp", "iat", "iss", "jti", "latticegate_upstream", "sub"],
        reported: [],
      }), { audience: "orders-api" }),
    ],
  );
}

// exchange.test.ts: algorithm confusion
for (const preset of ["clerk", "auth0", "supabase"]) {
  const steps = [];
  for (const target of [keys.rsa, keys.ec]) {
    for (const [encoding, secret] of Object.entries(await publicKeyEncodings(target))) {
      for (const hash of ["SHA-256", "SHA-384", "SHA-512"]) {
        const alg = `HS${hash.slice(4)}`;
        steps.push(
          exchange(
            await hmacToken(secret, claimsOf[preset](), { alg, kid: target.kid, typ: "JWT" }, hash),
            refused("ERR_JWT_ALGORITHM_NOT_ALLOWED", { messageContains: ["shared secret"], note: `${target.alg} public key, ${encoding}` }),
            { audience: "orders-api" },
          ),
        );
      }
    }
  }
  add(
    `${preset}: an HS* token keyed with the provider's public key, in every common encoding, is refused unfetched`,
    "exchange.test.ts: algorithm confusion",
    setup(preset, { audiences: TWO, jwks: ["rsa", "ec"] }),
    steps,
    { fetches: 0 },
  );
}
add(
  "supabase: an HS256 token says to switch the project to asymmetric signing keys",
  "exchange.test.ts: algorithm confusion",
  setup("supabase", { audiences: TWO }),
  [
    exchange(
      await hmacToken(new TextEncoder().encode("super-secret-jwt-token"), SUPABASE.claims(), { alg: "HS256", typ: "JWT" }),
      refused("ERR_JWT_ALGORITHM_NOT_ALLOWED", { messageContains: ["asymmetric JWT signing keys"] }),
      { audience: "orders-api" },
    ),
  ],
);
add(
  "supabase: a project that publishes no key (still on HS256) is refused with the same advice",
  "exchange.test.ts: algorithm confusion",
  setup("supabase", { audiences: TWO, jwks: { document: { keys: [] } } }),
  [
    exchange(
      await token("supabase"),
      refused("ERR_JWKS_INVALID", { messageContains: ["asymmetric JWT signing keys"], status: 503, error: "temporarily_unavailable" }),
      { audience: "orders-api" },
    ),
  ],
);
{
  const claims = b64(AUTH0.claims());
  const steps = [];
  for (const alg of ["none", "None", "NONE", "nOnE"]) {
    const header = b64({ alg, typ: "JWT" });
    steps.push(exchange(`${header}.${claims}.`, refused("ERR_JWT_MALFORMED"), { audience: "orders-api" }));
    steps.push(exchange(`${header}.${claims}.${b64("x")}`, refused("ERR_JWT_ALGORITHM_NOT_ALLOWED"), { audience: "orders-api" }));
  }
  add("alg none, with and without a signature, in any spelling, is refused", "exchange.test.ts: algorithm confusion", setup("auth0", { audiences: TWO }), steps, { fetches: 0 });
}
add(
  "RS256 where only ES256 is allowed is refused before any key is fetched",
  "exchange.test.ts: algorithm confusion",
  setup("oidcEs256", { audiences: TWO }),
  [exchange(await sign(keys.rsa, { iss: "https://idp.example.com", sub: "u", aud: "api://orders", exp: NOW + 60 }), refused("ERR_JWT_ALGORITHM_NOT_ALLOWED"), { audience: "orders-api" })],
  { fetches: 0 },
);
{
  const steps = [exchange(await sign(keys.ec, CLERK.claims()), refused("ERR_JWT_ALGORITHM_NOT_ALLOWED"), { audience: "orders-api" })];
  for (const alg of ["PS256", "RS384", "RS512", "ES384", "ES512", "ES256K", "EdDSA", "Ed25519", "ML-DSA-65", "RSA1_5"]) {
    steps.push(exchange(await sign(keys.rsa, CLERK.claims(), { alg }), refused("ERR_JWT_ALGORITHM_NOT_ALLOWED"), { audience: "orders-api" }));
  }
  add("ES256 and other algorithms where only RS256 is allowed are refused before any key is fetched", "exchange.test.ts: algorithm confusion", setup("clerk", { audiences: TWO }), steps, { fetches: 0 });
}
{
  const embedded = {
    jwk: keys.attacker.jwk,
    jku: "https://attacker.example/jwks.json",
    x5u: "https://attacker.example/cert.pem",
    x5c: ["MIIB"],
  };
  const steps = [];
  for (const [name, value] of Object.entries(embedded)) {
    steps.push(exchange(await sign(keys.attacker, CLERK.claims(), { [name]: value }), refused("ERR_JWT_KEY_NOT_FOUND"), { audience: "orders-api" }));
    steps.push(exchange(await sign({ ...keys.attacker, kid: "ins_rsa" }, CLERK.claims(), { [name]: value }), refused("ERR_JWT_SIGNATURE_INVALID"), { audience: "orders-api" }));
  }
  add("an attacker's key named in jwk, jku, x5u or x5c is never used or fetched", "exchange.test.ts: algorithm confusion", setup("clerk", { audiences: TWO }), steps, {
    fetchedUrls: [`${CLERK.frontendApi}/.well-known/jwks.json`],
  });
}
{
  const other = await sign(keys.rsaOther, CLERK.claims());
  add(
    "the kid of another provider's key is not found, and causes at most one refetch per cool-down",
    "exchange.test.ts: algorithm confusion",
    setup("clerk", { audiences: TWO }),
    Array.from({ length: 5 }, () => exchange(other, refused("ERR_JWT_KEY_NOT_FOUND"), { audience: "orders-api" })),
    { fetches: 2 },
  );
}
add(
  "a 1024-bit RSA key in the provider's set is never used",
  "exchange.test.ts: algorithm confusion",
  setup("clerk", { audiences: TWO, jwks: ["weak", "rsa"] }),
  [
    exchange(await sign(keys.weak, CLERK.claims()), refused("ERR_JWT_KEY_NOT_FOUND"), { audience: "orders-api" }),
    exchange(await sign(keys.rsa, CLERK.claims()), accepted(), { audience: "orders-api" }),
  ],
);
add(
  "a set of only weak keys is refused",
  "exchange.test.ts: algorithm confusion",
  setup("clerk", { audiences: TWO, jwks: ["weak"] }),
  [exchange(await sign(keys.weak, CLERK.claims()), refused("ERR_JWKS_INVALID", { messageContains: ["1024 bits"] }), { audience: "orders-api" })],
);
{
  const lying = [
    keys.p384,
    { ...keys.rsa, kid: "rsa-says-es256", jwk: { ...keys.rsa.jwk, kid: "rsa-says-es256", alg: "ES256" } },
    { ...keys.ec, kid: "ec-says-rs256", jwk: { ...keys.ec.jwk, kid: "ec-says-rs256", alg: "RS256" } },
    { ...keys.ec, kid: "ec-says-p384", jwk: { ...keys.ec.jwk, kid: "ec-says-p384", crv: "P-384" } },
    { ...keys.rsa, kid: "rsa-enc", jwk: { ...keys.rsa.jwk, kid: "rsa-enc", use: "enc" } },
    { ...keys.rsa, kid: "rsa-sign-only", jwk: { ...keys.rsa.jwk, kid: "rsa-sign-only", key_ops: ["sign"] } },
    { ...keys.rsa, kid: "rsa-e3", jwk: { ...keys.rsa.jwk, kid: "rsa-e3", e: "Aw" } },
  ];
  const steps = [];
  for (const key of lying) steps.push(exchange(await sign(key, SUPABASE.claims()), refused("ERR_JWT_KEY_NOT_FOUND"), { audience: "orders-api", note: key.kid }));
  steps.push(exchange(await sign(keys.ec, SUPABASE.claims()), accepted(), { audience: "orders-api" }));
  add(
    "an EC key on another curve, and a JWK whose alg, curve, use, key_ops or exponent disagree, are never used",
    "exchange.test.ts: algorithm confusion",
    setup("supabase", { audiences: TWO, jwks: { document: { keys: [...lying.map((k) => k.jwk), keys.ec.jwk] } } }),
    steps,
  );
}
{
  const exported = await crypto.subtle.exportKey(
    "jwk",
    (
      await crypto.subtle.generateKey(
        { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
        true,
        ["sign"],
      )
    ).privateKey,
  );
  const variants = [
    ["a leaked RSA private key", { ...exported, kid: "leaked" }],
    ["a symmetric key", { kty: "oct", k: "c2VjcmV0", kid: "hmac" }],
    ["only d", { ...keys.rsa.jwk, kid: "only-d", d: "AQAB" }],
  ];
  for (const [what, extra] of variants) {
    add(
      `private or symmetric key material refuses the provider's whole set: ${what}`,
      "exchange.test.ts: algorithm confusion",
      setup("clerk", { audiences: TWO, jwks: { document: { keys: [keys.rsa.jwk, extra] } } }),
      [
        exchange(await sign(keys.rsa, CLERK.claims()), refused("ERR_JWKS_INVALID", {
          messageContains: ["private or symmetric key material"],
          messageExcludes: [String(exported.d).slice(0, 20)],
        }), { audience: "orders-api" }),
      ],
    );
  }
}
add(
  "a set with duplicate member names is refused",
  "exchange.test.ts: algorithm confusion",
  setup("clerk", { audiences: TWO, jwks: { text: `{"keys":[${JSON.stringify(keys.rsa.jwk).replace('"kid":', '"kid":"x","kid":')}]}` } }),
  [exchange(await sign(keys.rsa, CLERK.claims()), refused("ERR_JWKS_INVALID"), { audience: "orders-api" })],
);
add(
  "a set with two usable keys with one kid is refused",
  "exchange.test.ts: algorithm confusion",
  setup("clerk", { audiences: TWO, jwks: { document: { keys: [keys.rsa.jwk, { ...keys.rsa.jwk }] } } }),
  [exchange(await sign(keys.rsa, CLERK.claims()), refused("ERR_JWKS_INVALID"), { audience: "orders-api" })],
);
{
  const good = await token("clerk");
  const [h = "", p = "", sig = ""] = good.split(".");
  const envelope = [
    [`${good}.`, "ERR_JWT_MALFORMED"],
    [`${h}.${p}.${sig}.${sig}.${sig}`, "ERR_JWT_MALFORMED"],
    [`${h}.${p}`, "ERR_JWT_MALFORMED"],
    [`${h}=.${p}.${sig}`, "ERR_JWT_MALFORMED"],
    [`${h}.${p}.${sig}=`, "ERR_JWT_MALFORMED"],
    [`${h.replace(/-/g, "+")}+.${p}.${sig}`, "ERR_JWT_MALFORMED"],
    [`.${p}.${sig}`, "ERR_JWT_MALFORMED"],
    [`${h}..${sig}`, "ERR_JWT_MALFORMED"],
    [`${b64("[1]")}.${p}.${sig}`, "ERR_JWT_MALFORMED"],
    [`${b64('{"alg":"RS256","alg":"RS256"}')}.${p}.${sig}`, "ERR_JWT_MALFORMED"],
    [`${b64('{"alg":"RS256","a\\u006cg":"RS256"}')}.${p}.${sig}`, "ERR_JWT_MALFORMED"],
    [`${h}.${b64('{"sub":"a","sub":"b"}')}.${sig}`, "ERR_JWT_MALFORMED"],
    [`${b64({ alg: "RS256", kid: "ins_rsa", crit: ["exp"] })}.${p}.${sig}`, "ERR_JWT_CRITICAL_HEADER"],
    [`${b64({ alg: "RS256", kid: "ins_rsa", b64: false, crit: ["b64"] })}.${p}.${sig}`, "ERR_JWT_CRITICAL_HEADER"],
    [`${b64({ alg: "RS256", kid: "ins_rsa", b64: true })}.${p}.${sig}`, "ERR_JWT_UNENCODED_PAYLOAD"],
    [`${b64({ alg: "RS256", kid: 7 })}.${p}.${sig}`, "ERR_JWT_MALFORMED"],
    [`${b64({ alg: "RS256", kid: "ins_rsa", typ: "at+jwt" })}.${p}.${sig}`, "ERR_JWT_TYPE_MISMATCH"],
    [`${b64({ alg: "RS256", kid: "ins_rsa", typ: 1 })}.${p}.${sig}`, "ERR_JWT_TYPE_MISMATCH"],
    [`${b64({ kid: "ins_rsa" })}.${p}.${sig}`, "ERR_JWT_MALFORMED"],
    ["x".repeat(16_385), "ERR_JWT_TOO_LARGE"],
    [`${b64(`{${'"a":['.repeat(40)}${"]".repeat(40)}}`)}.${p}.${sig}`, "ERR_JWT_MALFORMED"],
    [`${Buffer.from([0x7b, 0xff, 0x7d]).toString("base64url")}.${p}.${sig}`, "ERR_JWT_MALFORMED"],
  ];
  const steps = envelope.map(([text, code]) => exchange(text, refused(code), { audience: "orders-api" }));
  for (const typ of ["JWT", "jwt", "application/JWT", undefined]) {
    steps.push(exchange(await token("clerk", {}, { typ }), accepted(), { audience: "orders-api" }));
  }
  add("the JOSE envelope is checked strictly; the provider's typ (JWT in any case, or none) is accepted", "exchange.test.ts: algorithm confusion", setup("clerk", { audiences: TWO }), steps);
}

// exchange.test.ts: token-kind confusion, per preset
add("auth0: ID tokens, other APIs, no typ, the issuer without its slash; both access token profiles", "exchange.test.ts: token-kind confusion", setup("auth0", { audiences: TWO }), [
  exchange(await token("auth0", { aud: "my_client_id", nonce: "n-0S6_WzA2Mj", name: "Jane" }), refused("ERR_JWT_AUDIENCE_MISMATCH"), { audience: "orders-api" }),
  exchange(await token("auth0", { aud: "https://billing.example.com" }), refused("ERR_JWT_AUDIENCE_MISMATCH"), { audience: "orders-api" }),
  exchange(await token("auth0", { aud: "https://api.example.com/" }), refused("ERR_JWT_AUDIENCE_MISMATCH"), { audience: "orders-api" }),
  exchange(await token("auth0", { aud: undefined }), refused("ERR_JWT_MISSING_CLAIM"), { audience: "orders-api" }),
  exchange(await token("auth0", { aud: [1] }), refused("ERR_JWT_INVALID_CLAIM"), { audience: "orders-api" }),
  exchange(await token("auth0", {}, { typ: undefined }), refused("ERR_JWT_TYPE_MISMATCH"), { audience: "orders-api" }),
  exchange(await token("auth0", { iss: "https://example.us.auth0.com" }), refused("ERR_JWT_UNKNOWN_ISSUER"), { audience: "orders-api" }),
  exchange(await hmacToken(new Uint8Array(32), AUTH0.claims(), { alg: "HS256", typ: "JWT" }), refused("ERR_JWT_ALGORITHM_NOT_ALLOWED", { messageContains: ["RS256"] }), { audience: "orders-api" }),
  exchange(await token("auth0", { aud: AUTH0.audience }, { typ: "at+jwt" }), accepted(), { audience: "orders-api" }),
  exchange(await token("auth0", { client_id: "my_client_id", jti: "j" }, { typ: "at+jwt" }), accepted(), { audience: "orders-api" }),
]);
add("clerk: no azp, another azp, a JWT-template token, a pending session", "exchange.test.ts: token-kind confusion", setup("clerk", { audiences: TWO }), [
  exchange(await token("clerk", { azp: undefined }), refused("ERR_JWT_MISSING_CLAIM"), { audience: "orders-api" }),
  exchange(await token("clerk", { azp: "https://evil.example.com" }), refused("ERR_JWT_AUDIENCE_MISMATCH"), { audience: "orders-api" }),
  exchange(await token("clerk", { azp: "https://app.example.com/" }), refused("ERR_JWT_AUDIENCE_MISMATCH"), { audience: "orders-api" }),
  exchange(await token("clerk", { azp: ["https://app.example.com"] }), refused("ERR_JWT_INVALID_CLAIM"), { audience: "orders-api" }),
  exchange(await token("clerk", { sid: undefined, v: undefined }), refused("ERR_EXCHANGE_TOKEN_KIND"), { audience: "orders-api" }),
  exchange(await token("clerk", { sts: "pending" }), refused("ERR_EXCHANGE_TOKEN_KIND", { messageContains: ["pending"] }), { audience: "orders-api" }),
  exchange(await token("clerk", { iss: "https://clerk.example.com/" }), refused("ERR_JWT_UNKNOWN_ISSUER"), { audience: "orders-api" }),
  exchange(await token("clerk", { sts: "active" }), accepted(), { audience: "orders-api" }),
]);
add("supabase: API keys, service_role, OAuth-client tokens, the anon audience, anonymous users", "exchange.test.ts: token-kind confusion", setup("supabase", { audiences: TWO }), [
  exchange(await token("supabase", { role: "service_role", session_id: undefined, ref: "abcdefghijklmnopqrst" }), refused("ERR_EXCHANGE_TOKEN_KIND"), { audience: "orders-api" }),
  exchange(await token("supabase", { role: "anon" }), refused("ERR_EXCHANGE_TOKEN_KIND"), { audience: "orders-api" }),
  exchange(await token("supabase", { client_id: "9a8b7c6d" }), refused("ERR_EXCHANGE_TOKEN_KIND"), { audience: "orders-api" }),
  exchange(await token("supabase", { aud: "anon" }), refused("ERR_JWT_AUDIENCE_MISMATCH"), { audience: "orders-api" }),
  exchange(await token("supabase", { iss: "https://abcdefghijklmnopqrst.supabase.co" }), refused("ERR_JWT_UNKNOWN_ISSUER"), { audience: "orders-api" }),
  exchange(await token("supabase", { is_anonymous: true }), refused("ERR_EXCHANGE_TOKEN_KIND"), { audience: "orders-api" }),
  exchange(await token("supabase", { session_id: undefined }), refused("ERR_EXCHANGE_TOKEN_KIND"), { audience: "orders-api" }),
]);
add("supabase: anonymous users are exchanged with allowAnonymous", "exchange.test.ts: token-kind confusion", setup("supabase", { audiences: TWO, options: { projectUrl: SUPABASE.projectUrl, allowAnonymous: true } }), [
  exchange(await token("supabase", { is_anonymous: true }), accepted(), { audience: "orders-api" }),
]);
{
  const steps = [];
  for (const typ of ["logout+jwt", "secevent+jwt", "dpop+jwt", "id_token+jwt", "JOSE", "JWT", undefined]) {
    steps.push(exchange(await token("oidcEs256", {}, { typ }), refused("ERR_JWT_TYPE_MISMATCH"), { audience: "orders-api" }));
  }
  steps.push(exchange(await token("oidcEs256", {}, { typ: "application/AT+JWT" }), accepted(), { audience: "orders-api" }));
  add("oidc: typ at+jwt is required by default", "exchange.test.ts: token-kind confusion", setup("oidcEs256", { audiences: TWO }), steps);
  const untypedSteps = [
    exchange(await token("oidcEs256", {}, { typ: "JWT" }), accepted(), { audience: "orders-api" }),
    exchange(await token("oidcEs256", {}, { typ: undefined }), accepted(), { audience: "orders-api" }),
    exchange(await token("oidcEs256", {}, { typ: "at+jwt" }), accepted(), { audience: "orders-api" }),
    exchange(await token("oidcEs256", {}, { typ: "logout+jwt" }), refused("ERR_JWT_TYPE_MISMATCH"), { audience: "orders-api" }),
  ];
  for (const name of ["nonce", "at_hash", "c_hash", "s_hash"]) {
    untypedSteps.push(exchange(await token("oidcEs256", { [name]: "x" }, { typ: "JWT" }), refused("ERR_EXCHANGE_TOKEN_KIND"), { audience: "orders-api" }));
  }
  add(
    "oidc: untyped tokens only with allowUntypedTokens, and ID-token claims still refused",
    "exchange.test.ts: token-kind confusion",
    setup("oidcEs256", { audiences: TWO, options: { ...upstreams.oidcEs256.options, audience: ["api://orders"], allowUntypedTokens: true } }),
    untypedSteps,
  );
  add(
    "oidc: a custom typ",
    "exchange.test.ts: token-kind confusion",
    setup("oidcEs256", { audiences: TWO, options: { ...upstreams.oidcEs256.options, typ: "application/okta-internal-at+jwt" } }),
    [
      exchange(await token("oidcEs256", {}, { typ: "okta-internal-at+jwt" }), accepted(), { audience: "orders-api" }),
      exchange(await token("oidcEs256", {}, { typ: "at+jwt" }), refused("ERR_JWT_TYPE_MISMATCH"), { audience: "orders-api" }),
    ],
  );
}

// exchange.test.ts: claims
{
  const header = b64({ alg: "RS256", kid: "ins_rsa", typ: "JWT" });
  const huge = b64(JSON.stringify(AUTH0.claims()).replace(`"exp":${NOW + 86_400}`, '"exp":1e999'));
  const steps = [
    exchange(await token("auth0", { exp: NOW - 61 }), refused("ERR_JWT_EXPIRED")),
    exchange(await token("auth0", { exp: NOW - 30 }), refused("ERR_JWT_EXPIRED")),
    exchange(await token("auth0", { exp: NOW }), refused("ERR_JWT_EXPIRED")),
    exchange(await token("auth0", { exp: undefined }), refused("ERR_JWT_MISSING_CLAIM")),
    exchange(await token("auth0", { exp: String(NOW + 60) }), refused("ERR_JWT_INVALID_CLAIM")),
    exchange(await token("auth0", { exp: null }), refused("ERR_JWT_INVALID_CLAIM")),
    exchange(`${header}.${huge}.${await signature(keys.rsa, `${header}.${huge}`)}`, refused("ERR_JWT_INVALID_CLAIM")),
    exchange(await token("auth0", { nbf: NOW + 61 }), refused("ERR_JWT_NOT_YET_VALID")),
    exchange(await token("auth0", { nbf: NOW + 59 }), accepted()),
    exchange(await token("auth0", { iat: NOW + 61 }), refused("ERR_JWT_ISSUED_IN_FUTURE")),
    exchange(await token("auth0", { sub: undefined }), refused("ERR_JWT_MISSING_CLAIM")),
  ];
  for (const sub of ["", 42, "x".repeat(513)]) steps.push(exchange(await token("auth0", { sub }), refused("ERR_JWT_INVALID_CLAIM")));
  for (const step of steps) step.exchange.audience = "orders-api";
  add("claims: exp past, within the tolerance, missing, a string, null or not finite; nbf and iat in the future; sub", "exchange.test.ts: claims", setup("auth0", { audiences: TWO }), steps);
}
{
  const steps = [];
  for (const remaining of [1, 2, 59, 299.9, 300, 301, 86_400, 10 ** 12]) {
    const lifetime = Math.min(300, Math.floor(remaining));
    steps.push(
      exchange(await token("auth0", { exp: NOW + remaining }), accepted({
        result: { expiresIn: lifetime, expiresAt: NOW + lifetime },
        claims: { exp: NOW + lifetime, iat: NOW },
      }), { audience: "orders-api" }),
    );
  }
  add("the minted exp is never later than the provider token's exp, nor than now + expiresIn", "exchange.test.ts: claims", setup("auth0", { audiences: TWO, expiresIn: 300 }), steps);
}
for (const name of ["iss", "sub", "aud", "exp", "iat", "nbf", "jti", "scope", "act", "may_act", "cnf", "typ", "alg", "kid", "latticegate_upstream", "latticegate_test_token"]) {
  add(
    `mapClaims cannot set ${name}, a claim the exchange owns`,
    "exchange.test.ts: claims",
    setup("auth0", { audiences: TWO, mapClaims: { returns: { org: "acme", [name]: "x" } } }),
    [exchange(await token("auth0"), refused("ERR_CONFIGURATION", { messageContains: [JSON.stringify(name)], status: 500, error: "server_error" }), { audience: "orders-api" })],
  );
}
add("mapClaims adds claims", "exchange.test.ts: claims", setup("auth0", { audiences: TWO, mapClaims: { returns: { org: "org_9", permissions: ["read:orders"] } } }), [
  exchange(await token("auth0", { org_id: "org_9" }), accepted({ claims: { org: "org_9", permissions: ["read:orders"], sub: AUTH0.claims().sub, iss: EDGE } }), { audience: "orders-api" }),
]);
add("mapClaims returning more than 4096 bytes of claims is refused", "exchange.test.ts: claims", setup("auth0", { audiences: TWO, mapClaims: { returns: { big: "x".repeat(5000) } } }), [
  exchange(await token("auth0"), refused("ERR_CONFIGURATION"), { audience: "orders-api" }),
]);
add("when mapClaims throws, the subject is refused", "exchange.test.ts: claims", setup("auth0", { audiences: TWO, mapClaims: { throws: "user is banned" } }), [
  exchange(await token("auth0"), refused("ERR_EXCHANGE_DENIED", { error: "invalid_request", status: 400, messageContains: ["user is banned"] }), { audience: "orders-api" }),
]);
add("scopes: nothing by default", "exchange.test.ts: claims", setup("auth0", { audiences: TWO }), [
  exchange(await token("auth0"), accepted({ result: { scope: null }, absentClaims: ["scope"] }), { audience: "orders-api" }),
  exchange(await token("auth0"), refused("ERR_EXCHANGE_SCOPE"), { audience: "orders-api", scope: "read:orders" }),
]);
{
  const steps = [
    exchange(await token("auth0"), accepted({ result: { scope: "orders:read" }, claims: { scope: "orders:read" } }), { audience: "orders-api", scope: "orders:read" }),
    exchange(await token("auth0"), refused("ERR_EXCHANGE_SCOPE"), { audience: "orders-api", scope: "orders:read admin" }),
  ];
  for (const malformed of [" orders:read", "orders:read ", "orders:read  orders:write", 'a"b', "a\\b", "é", "a\tb"]) {
    steps.push(exchange(await token("auth0"), refused("ERR_EXCHANGE_SCOPE"), { audience: "orders-api", scope: malformed }));
  }
  steps.push(exchange(await token("auth0"), accepted({ result: { scope: "orders:read" } }), { audience: "orders-api", scope: "orders:read orders:read" }));
  add("scopes: only what is requested, never outside the policy", "exchange.test.ts: claims", setup("auth0", { audiences: TWO, scopes: ["orders:read", "orders:write"] }), steps);
}
add("scopes: per subject, from the provider token's scope claim", "exchange.test.ts: claims", setup("auth0", { audiences: TWO, scopes: { fromClaim: "scope" } }), [
  exchange(await token("auth0", { scope: "read:orders" }), accepted({ result: { scope: "read:orders" } }), { audience: "orders-api", scope: "read:orders" }),
  exchange(await token("auth0", { scope: "read:orders" }), refused("ERR_EXCHANGE_SCOPE"), { audience: "orders-api", scope: "write:orders" }),
]);
add("scopes: a function that returns something other than scope names refuses the subject", "exchange.test.ts: claims", setup("auth0", { audiences: TWO, scopes: { returns: ["has space"] } }), [
  exchange(await token("auth0"), refused("ERR_EXCHANGE_DENIED"), { audience: "orders-api", scope: "x" }),
]);
add("scopes: a function that throws refuses the subject", "exchange.test.ts: claims", setup("auth0", { audiences: TWO, scopes: { throws: "lookup failed" } }), [
  exchange(await token("auth0"), refused("ERR_EXCHANGE_DENIED"), { audience: "orders-api", scope: "x" }),
]);
add("audiences: one per token, from the allow-list only", "exchange.test.ts: claims", setup("auth0", { audiences: TWO }), [
  exchange(await token("auth0"), refused("ERR_EXCHANGE_TARGET", { status: 400, error: "invalid_target" }), { audience: "payments-api" }),
  exchange(await token("auth0"), refused("ERR_EXCHANGE_TARGET")),
  exchange(await token("auth0"), accepted({ result: { audience: "billing-api" }, claims: { aud: "billing-api" } }), { audience: "billing-api" }),
]);
add("audiences: with one, it may be left out", "exchange.test.ts: claims", setup("auth0", { audiences: ["orders-api"] }), [
  exchange(await token("auth0"), accepted({ result: { audience: "orders-api" } })),
]);
add(
  "a provider outage answers 503 with Retry-After, then recovers after the cool-down",
  "exchange.test.ts: configuration",
  setup("clerk", { audiences: TWO, jwks: { status: 502, body: "down" } }),
  [
    exchange(await token("clerk"), refused("ERR_JWKS_UNAVAILABLE", { status: 503, error: "temporarily_unavailable", retryAfter: true }), { audience: "orders-api" }),
    { provider: ["rsa"] },
    exchange(await token("clerk"), refused("ERR_JWKS_UNAVAILABLE"), { audience: "orders-api", fetchesAfter: 1 }),
    { advance: 31 },
    exchange(await token("clerk", { exp: NOW + 600, iat: NOW + 31 }), accepted(), { audience: "orders-api" }),
  ],
);

// exchange-hardening.test.ts
add("F7: a token with R = identity, S = 0 under small-order Ed25519 keys is refused with the set", "exchange-hardening.test.ts: F7", {
  ...upstreams.oidcEdDsa,
  jwks: {
    document: {
      keys: [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
      ].map((hex, i) => ({ kty: "OKP", crv: "Ed25519", x: Buffer.from(hex, "hex").toString("base64url"), kid: `small-${i}`, alg: "EdDSA" })),
    },
  },
}, [
  exchange(
    `${b64({ alg: "EdDSA", kid: "small-0", typ: "at+jwt" })}.${b64({ iss: "https://idp.example.com", sub: "anyone", aud: "api://orders", iat: NOW, exp: NOW + 600 })}.${Buffer.concat([Buffer.from("0100000000000000000000000000000000000000000000000000000000000000", "hex"), Buffer.alloc(32)]).toString("base64url")}`,
    refused("ERR_JWKS_INVALID", { messageContains: ["small order"] }),
  ),
]);
{
  const one = Buffer.alloc(32);
  one[31] = 1;
  add("F7: a P-256 key off the curve is never imported", "exchange-hardening.test.ts: F7", setup("oidcEs256", {
    jwks: { document: { keys: [{ kty: "EC", crv: "P-256", x: one.toString("base64url"), y: one.toString("base64url"), kid: "sb_ec" }] } },
  }), [exchange(await token("oidcEs256"), refused("ERR_JWKS_INVALID", { messageContains: ["not a point of the curve"] }))]);
}
add("a token without kid when the provider has several keys of its algorithm is ambiguous", "exchange-hardening.test.ts: the classical verifier's limits", setup("clerk", { jwks: ["rsa", "rsa2"] }), [
  exchange(await sign(keys.rsa, CLERK.claims(), { kid: undefined }), refused("ERR_JWT_AMBIGUOUS_KEY")),
]);
add("a token without kid is fine when the provider has one key of its algorithm", "exchange-hardening.test.ts: the classical verifier's limits", setup("clerk"), [
  exchange(await sign(keys.rsa, CLERK.claims(), { kid: undefined }), accepted()),
]);
{
  const n = Buffer.from(String(keys.rsa.jwk.n), "base64url");
  const huge = Buffer.concat([Buffer.from([0x80]), Buffer.alloc(1024, 0xab)]);
  add("RSA moduli over 8192 bits are skipped", "exchange-hardening.test.ts: the classical verifier's limits", setup("clerk", { jwks: { document: { keys: [{ ...keys.rsa.jwk, n: huge.toString("base64url") }] } } }), [
    exchange(await sign(keys.rsa, CLERK.claims()), refused("ERR_JWKS_INVALID", { messageContains: ["8200 bits"] })),
  ]);
  add("RSA moduli with a leading zero byte are skipped", "exchange-hardening.test.ts: the classical verifier's limits", setup("clerk", { jwks: { document: { keys: [{ ...keys.rsa.jwk, n: Buffer.concat([Buffer.alloc(1), n]).toString("base64url") }] } } }), [
    exchange(await sign(keys.rsa, CLERK.claims()), refused("ERR_JWKS_INVALID", { messageContains: ["leading zero"] })),
  ]);
}
add("a provider set of more than 32 keys is refused", "exchange-hardening.test.ts: the classical verifier's limits", setup("clerk", { jwks: { document: { keys: Array.from({ length: 33 }, (_, i) => ({ ...keys.rsa.jwk, kid: `k${i}` })) } } }), [
  exchange(await sign(keys.rsa, CLERK.claims()), refused("ERR_JWKS_INVALID", { messageContains: ["33 keys"] })),
]);
{
  const many = [...Array.from({ length: 64 }, (_, i) => `x${i}`), AUTH0.audience];
  add("an aud array of more than 64 entries is refused", "exchange-hardening.test.ts: the classical verifier's limits", setup("auth0"), [
    exchange(await token("auth0", { aud: many }), refused("ERR_JWT_INVALID_CLAIM")),
    exchange(await token("auth0", { aud: many.slice(1) }), accepted()),
  ]);
}
add("keys of an algorithm the preset does not allow are skipped", "exchange-hardening.test.ts: the classical verifier's limits", setup("clerk", { jwks: ["ec"] }), [
  exchange(await sign(keys.rsa, CLERK.claims()), refused("ERR_JWKS_INVALID", { messageContains: ["may not use"] })),
]);
{
  const bom = Buffer.from([0xef, 0xbb, 0xbf]);
  add("a header or payload with a byte order mark is refused", "exchange-hardening.test.ts: the classical verifier's limits", setup("clerk"), [
    exchange(await raw(keys.rsa, Buffer.concat([bom, Buffer.from(JSON.stringify({ alg: "RS256", kid: "ins_rsa" }))]), JSON.stringify(CLERK.claims())), refused("ERR_JWT_MALFORMED")),
    exchange(await raw(keys.rsa, JSON.stringify({ alg: "RS256", kid: "ins_rsa" }), Buffer.concat([bom, Buffer.from(JSON.stringify(CLERK.claims()))])), refused("ERR_JWT_MALFORMED")),
  ]);
}

// exchange-restrictions.test.ts
const restrictionPresets = { clerk: "clerk", auth0: "auth0", supabase: "supabase", oidc: "oidcEs256" };
for (const [label, preset] of Object.entries(restrictionPresets)) {
  add(`F1 ${label}: sender-constrained tokens (cnf) and authorization_details are refused`, "exchange-restrictions.test.ts: F1", setup(preset), [
    exchange(await token(preset, { cnf: { jkt: "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" } }), refused("ERR_EXCHANGE_TOKEN_KIND", { messageContains: ["cannot check that proof"] })),
    exchange(await token(preset, { cnf: { "x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2" } }), refused("ERR_EXCHANGE_TOKEN_KIND")),
    exchange(await token(preset, { cnf: {} }), refused("ERR_EXCHANGE_TOKEN_KIND")),
    exchange(await token(preset, { authorization_details: [{ type: "payment_initiation" }] }), refused("ERR_EXCHANGE_TOKEN_KIND")),
  ]);
  const idSteps = [];
  for (const name of ["nonce", "at_hash", "c_hash", "s_hash"]) {
    idSteps.push(exchange(await token(preset, { [name]: "x" }), refused("ERR_EXCHANGE_TOKEN_KIND", { messageContains: ["ID tokens"] })));
  }
  add(`F3 ${label}: nonce, at_hash, c_hash and s_hash are refused`, "exchange-restrictions.test.ts: F3", setup(preset), idSteps);
}
add("F3 oidc: an ID token whose aud is the configured value is refused even when untyped tokens are allowed", "exchange-restrictions.test.ts: F3", {
  preset: "oidc",
  options: { issuer: "https://login.example.com/v2.0", jwksUri: "https://login.example.com/keys", algorithms: ["ES256"], audience: "client-123", allowUntypedTokens: true },
  jwks: ["ec"],
}, [
  exchange(await sign(keys.ec, { iss: "https://login.example.com/v2.0", sub: "u1", aud: "client-123", nonce: "n-0S6", iat: NOW, exp: NOW + 600, at_hash: "x", email: "a@b" }), refused("ERR_EXCHANGE_TOKEN_KIND")),
]);
const impersonation = { act: { iss: "https://dashboard.clerk.com", sid: "sess_imp", sub: "user_admin" } };
add("F2: a Clerk impersonation token mints a token whose act.sub is the impersonator, and nothing else of act", "exchange-restrictions.test.ts: F2", setup("clerk"), [
  exchange(await token("clerk", impersonation), accepted({ result: { subject: CLERK.claims().sub, actor: "user_admin" }, claims: { act: { sub: "user_admin" }, sub: CLERK.claims().sub } })),
  exchange(await token("clerk"), accepted({ result: { actor: null }, absentClaims: ["act"] })),
]);
add("F2: actors refuse refuses impersonated and agent sessions", "exchange-restrictions.test.ts: F2", setup("clerk", { actors: "refuse" }), [
  exchange(await token("clerk", impersonation), refused("ERR_EXCHANGE_TOKEN_KIND")),
  exchange(await token("clerk"), accepted()),
]);
{
  const steps = [];
  for (const act of ["user_admin", { iss: "x" }, { sub: "" }, { sub: 1 }, [{ sub: "a" }], null]) {
    steps.push(exchange(await token("auth0", { act }), refused("ERR_JWT_INVALID_CLAIM")));
  }
  steps.push(exchange(await token("auth0", { act: { sub: "agent_1", act: { sub: "user_root" } } }), accepted({ claims: { act: { sub: "agent_1" } } })));
  steps.push(exchange(await token("auth0", { may_act: { sub: "someone" } }), accepted({ absentClaims: ["may_act"] })));
  add("F2: a malformed act is refused; prior actors and may_act are not copied", "exchange-restrictions.test.ts: F2", setup("auth0"), steps);
}
add("F2: mapClaims cannot set act", "exchange-restrictions.test.ts: F2", setup("auth0", { mapClaims: { returns: { act: { sub: "forged" } } } }), [
  exchange(await token("auth0"), refused("ERR_CONFIGURATION")),
]);
{
  const m2m = { sub: "CS2MNgcX1@clients", gty: "client-credentials", azp: "CS2MNgcX1" };
  add("F9: Auth0 machine-to-machine tokens are refused by default", "exchange-restrictions.test.ts: F9", setup("auth0"), [
    exchange(await token("auth0", m2m), refused("ERR_EXCHANGE_TOKEN_KIND")),
    exchange(await token("auth0", { sub: "CS2MNgcX1@clients" }), refused("ERR_EXCHANGE_TOKEN_KIND")),
    exchange(await token("auth0", { gty: "client-credentials" }), refused("ERR_EXCHANGE_TOKEN_KIND")),
    exchange(await token("auth0", { gty: "refresh_token" }), accepted()),
  ]);
  add("F9: Auth0 machine-to-machine tokens are exchanged with allowClientCredentials", "exchange-restrictions.test.ts: F9", setup("auth0", { options: { domain: AUTH0.domain, audience: AUTH0.audience, allowClientCredentials: true } }), [
    exchange(await token("auth0", m2m), accepted({ result: { subject: "CS2MNgcX1@clients" } })),
  ]);
}
add("F11b: Supabase anonymous users only on request", "exchange-restrictions.test.ts: F11b", setup("supabase"), [
  exchange(await token("supabase", { is_anonymous: true }), refused("ERR_EXCHANGE_TOKEN_KIND")),
  exchange(await token("supabase", { is_anonymous: "true" }), refused("ERR_EXCHANGE_TOKEN_KIND")),
  exchange(await token("supabase", { is_anonymous: false }), accepted()),
]);
{
  const first = await token("supabase");
  const [h, p, sig] = first.split(".");
  const rawSig = Buffer.from(sig, "base64url");
  const n = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
  const s = BigInt(`0x${rawSig.subarray(32).toString("hex")}`);
  const twin = `${h}.${p}.${Buffer.concat([rawSig.subarray(0, 32), Buffer.from((n - s).toString(16).padStart(64, "0"), "hex")]).toString("base64url")}`;
  const id = (parts) => `${parts[0]}:${createHash("sha256").update(parts.join("\0")).digest("base64url")}`;
  const issuer = `${SUPABASE.projectUrl}/auth/v1`;
  const signedId = id(["signed", issuer, `${h}.${p}`]);
  add("F10: onExchange gets one stable id per provider token, the same for its high-S twin, and can refuse reuse", "exchange-restrictions.test.ts: F10", setup("supabase", { onExchange: "refuseRepeats" }), [
    exchange(first, accepted()),
    exchange(twin, refused("ERR_EXCHANGE_DENIED", { messageContains: ["exchanged before"] })),
    exchange(await token("supabase", { jti: "j-1" }), accepted()),
    exchange(await token("supabase", { jti: "j-1", iat: NOW - 1 }), refused("ERR_EXCHANGE_DENIED")),
    exchange(await token("supabase", { jti: "j-2" }), accepted()),
  ], {
    events: [
      { id: signedId, issuer, subject: SUPABASE.claims().sub, audience: "orders-api", expiresAt: NOW + 3600, actor: null },
      { id: signedId },
      { id: id(["jti", issuer, "j-1"]) },
      { id: id(["jti", issuer, "j-1"]) },
      { id: id(["jti", issuer, "j-2"]) },
    ],
  });
  const clerkToken = await token("clerk", { jti: undefined });
  add("onExchange identifies a token without jti by its sid and iat", "exchange-restrictions.test.ts: F10", setup("clerk", { onExchange: "refuseRepeats" }), [
    exchange(clerkToken, accepted()),
  ], { events: [{ id: id(["sid", CLERK.frontendApi, "sess_2abc", String(NOW)]), subject: "user_2abc", expiresAt: NOW + 60 }] });
  // The identifier from sid and iat at the boundaries where both languages write iat alike: an integer of
  // magnitude at most 2^53 - 1, however the token spells it (a fraction of zero, an exponent, -0).
  const iatTexts = ["-9007199254740991", "-0", "0", "1767225600.0", "1.7672256e9", "1767225599"];
  const boundarySteps = [];
  const boundaryEvents = [];
  for (const [index, text] of iatTexts.entries()) {
    const sid = `sess_boundary_${index}`;
    const payload = JSON.stringify(CLERK.claims({ jti: undefined, sid, iat: 1234567 })).replace('"iat":1234567', `"iat":${text}`);
    boundarySteps.push(exchange(await raw(keys.rsa, JSON.stringify({ alg: "RS256", kid: "ins_rsa", typ: "JWT" }), payload), accepted(), { note: `iat ${text}` }));
    boundaryEvents.push({ id: id(["sid", CLERK.frontendApi, sid, String(JSON.parse(text))]) });
  }
  add("onExchange identifiers from sid and iat agree for integer iat up to 2^53 - 1, however spelt", "issue 33 review: shared identifiers", setup("clerk", { onExchange: "refuseRepeats" }), boundarySteps, { events: boundaryEvents });
}

// A claim value cannot forge or reorder a log line (issue 33 review): control, separator and
// bidirectional characters are left out of every message, in both languages.
{
  const forged = "https://clerk.example.com\u0085forged\u202e line\u2028two\u2066x\u009f";
  add("a claim value cannot forge or reorder a log line through an error message", "issue 33 review: quote", setup("clerk"), [
    exchange(await token("clerk", { iss: forged }), refused("ERR_JWT_UNKNOWN_ISSUER", {
      reported: ["ERR_JWT_UNKNOWN_ISSUER"],
      reportedMessageContains: ['"https://clerk.example.comforged linetwox"'],
      reportedMessageExcludes: ["\u0085", "\u202e", "\u2028", "\u2066", "\u009f"],
      messageContains: ['"https://clerk.example.comforged linetwox"'],
    })),
  ]);
}

// exchange-http.test.ts
{
  const http = (pairs, extra = {}) => ({
    http: {
      method: "POST",
      headers: [["content-type", FORM]],
      body: pairs.map(([n, v]) => `${encodeURIComponent(n)}=${encodeURIComponent(v)}`).join("&"),
      ...extra,
    },
  });
  const subject = await sign(keys.rsa, CLERK.claims({ exp: NOW + 300 }));
  const g = ["grant_type", GRANT];
  const s = ["subject_token", subject];
  const t = ["subject_token_type", ACCESS];
  const basic = (more = []) => [g, s, t, ...more];
  const form = (pairs) => pairs.map(([n, v]) => `${encodeURIComponent(n)}=${encodeURIComponent(v)}`).join("&");
  const httpSetup = (extra = {}) => setup("clerk", { scopes: ["orders:read"], ...extra });
  const ok = (more = {}) => ({ status: 200, ...more });
  const no = (status, error, code) => ({ status, error, code, reported: [code] });
  add("HTTP: a valid request is answered as RFC 8693, Section 2.2.1 says", "exchange-http.test.ts: the token endpoint", httpSetup(), [
    { ...http(basic([["audience", "orders-api"], ["scope", "orders:read"]])), expect: ok({ headers: { "cache-control": "no-store", pragma: "no-cache" }, bodyKeys: ["access_token", "expires_in", "issued_token_type", "scope", "token_type"], body: { issued_token_type: ACCESS, token_type: "Bearer", scope: "orders:read", expires_in: 300 } }) },
    { ...http(basic()), expect: ok({ bodyKeys: ["access_token", "expires_in", "issued_token_type", "token_type"] }) },
    { ...http(basic([["scope", ""], ["foo", "bar"]])), expect: ok() },
    { ...http([g, s, ["subject_token_type", "urn:ietf:params:oauth:token-type:jwt"]]), expect: ok() },
    ...[`${FORM}; charset=UTF-8`, `${FORM};charset="utf-8"`, "Application/X-WWW-Form-URLEncoded"].map((type) => ({ ...http(basic(), { headers: [["content-type", type]] }), expect: ok() })),
    { ...http(basic([["requested_token_type", ACCESS]])), expect: ok() },
  ]);
  const malformed = [
    ["no content type", { headers: [] }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["JSON", { headers: [["content-type", "application/json"]], body: JSON.stringify({ grant_type: GRANT }) }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["multipart", { headers: [["content-type", "multipart/form-data; boundary=x"]] }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["latin-1 form", { headers: [["content-type", `${FORM}; charset=iso-8859-1`]] }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["two content types", { headers: [["content-type", FORM], ["content-type", "application/json"]] }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["client authentication", { headers: [["content-type", FORM], ["authorization", "Basic Y2xpZW50OnNlY3JldA=="]] }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["bearer header", { headers: [["content-type", FORM], ["authorization", `Bearer ${subject}`]] }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["no grant_type", { body: form([s, t]) }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["authorization_code", { body: form([["grant_type", "authorization_code"], s, t]) }, no(400, "unsupported_grant_type", "ERR_EXCHANGE_GRANT_TYPE")],
    ["client_credentials", { body: form([["grant_type", "client_credentials"]]) }, no(400, "unsupported_grant_type", "ERR_EXCHANGE_GRANT_TYPE")],
    ["no subject_token", { body: form([g, t]) }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["empty subject_token", { body: form([g, ["subject_token", ""], t]) }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["no subject_token_type", { body: form([g, s]) }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["an ID token type", { body: form([g, s, ["subject_token_type", "urn:ietf:params:oauth:token-type:id_token"]]) }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["a refresh token type", { body: form([g, s, ["subject_token_type", "urn:ietf:params:oauth:token-type:refresh_token"]]) }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["a SAML type", { body: form([g, s, ["subject_token_type", "urn:ietf:params:oauth:token-type:saml2"]]) }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["requested jwt", { body: form(basic([["requested_token_type", "urn:ietf:params:oauth:token-type:jwt"]])) }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["requested id_token", { body: form(basic([["requested_token_type", "urn:ietf:params:oauth:token-type:id_token"]])) }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["subject_token twice", { body: form(basic([s])) }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["grant_type twice", { body: form(basic([g])) }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["scope twice", { body: form(basic([["scope", "orders:read"], ["scope", "orders:read"]])) }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["an unknown parameter twice", { body: form(basic([["foo", "1"], ["foo", "2"]])) }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["a name spelt two ways", { body: `${form(basic())}&subject%5Ftoken=x` }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["audience twice", { body: form(basic([["audience", "orders-api"], ["audience", "orders-api"]])) }, no(400, "invalid_target", "ERR_EXCHANGE_TARGET")],
    ["another audience", { body: form(basic([["audience", "payments-api"]])) }, no(400, "invalid_target", "ERR_EXCHANGE_TARGET")],
    ["a resource", { body: form(basic([["resource", "https://orders.example.com"]])) }, no(400, "invalid_target", "ERR_EXCHANGE_TARGET")],
    ["an actor token", { body: form(basic([["actor_token", subject], ["actor_token_type", ACCESS]])) }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["a client secret", { body: form(basic([["client_id", "c"], ["client_secret", "s3cret-value-123456789012345"]])) }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["a client assertion", { body: form(basic([["client_assertion", "x"]])) }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["a scope outside the policy", { body: form(basic([["scope", "orders:write"]])) }, no(400, "invalid_scope", "ERR_EXCHANGE_SCOPE")],
    ["a malformed scope", { body: form(basic([["scope", "orders:read  x"]])) }, no(400, "invalid_scope", "ERR_EXCHANGE_SCOPE")],
    ["a forged subject token", { body: form([g, ["subject_token", `${subject.slice(0, -4)}AAAA`], t]) }, no(400, "invalid_request", "ERR_JWT_SIGNATURE_INVALID")],
    ["garbage", { body: form([g, ["subject_token", "not-a-token"], t]) }, no(400, "invalid_request", "ERR_JWT_MALFORMED")],
    ["an empty pair", { body: `${form(basic())}&&a=1` }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["a pair without =", { body: `${form(basic())}&flag` }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["a trailing &", { body: `${form(basic())}&` }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["a bad percent escape", { body: `${form(basic())}&a=%zz` }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["a percent escape that is not UTF-8", { body: `${form(basic())}&a=%ff` }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["a raw space", { body: `${form(basic())}&a=b c` }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["a raw non-ASCII byte", { body: undefined, bodyHex: Buffer.concat([Buffer.from(`${form(basic())}&a=`), Buffer.from([0xc3, 0xa9])]).toString("hex") }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["an empty body", { body: "" }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["a declared body over the limit", { headers: [["content-type", FORM], ["content-length", "32769"]] }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
    ["an overlong UTF-8 escape", { body: `${form(basic())}&x=%C0%AF` }, no(400, "invalid_request", "ERR_EXCHANGE_REQUEST")],
  ];
  add(
    "HTTP: every malformed request is refused with the RFC's code, a generic description and no-store",
    "exchange-http.test.ts: the token endpoint",
    httpSetup(),
    malformed.map(([note, change, expect]) => {
      const step = http(basic(), change);
      if (change.body === undefined && change.bodyHex !== undefined) delete step.http.body;
      return { ...step, note, expect };
    }),
  );
  add("HTTP: other methods get 405 and Allow: POST", "exchange-http.test.ts: the token endpoint", httpSetup(), ["GET", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH"].map((method) => ({
    http: { method, headers: [["content-type", FORM]], body: method === "GET" || method === "HEAD" ? null : form(basic()) },
    expect: { status: 405, error: method === "HEAD" ? undefined : "invalid_request", headers: { allow: "POST" }, reported: ["ERR_EXCHANGE_REQUEST"] },
  })));
  add("HTTP: 503 with Retry-After when the provider's keys cannot be fetched", "exchange-http.test.ts: the token endpoint", httpSetup({ jwks: { status: 500, body: "" } }), [
    { ...http(basic()), expect: { status: 503, error: "temporarily_unavailable", retryAfter: true, code: "ERR_JWKS_UNAVAILABLE" } },
  ]);
  add("HTTP: parameters come from the body only; the URL query is ignored", "exchange-http.test.ts: parameters, CORS and form decoding", httpSetup(), [
    { http: { method: "POST", url: `/oauth/token?${new URLSearchParams({ grant_type: GRANT, subject_token: subject, subject_token_type: ACCESS })}`, headers: [["content-type", FORM]], body: "" }, expect: no(400, "invalid_request", "ERR_EXCHANGE_REQUEST") },
    { http: { method: "POST", url: `/oauth/token?${new URLSearchParams({ audience: "admin-api", scope: "orders:write" })}`, headers: [["content-type", FORM]], body: form(basic()) }, expect: ok({ bodyKeys: ["access_token", "expires_in", "issued_token_type", "token_type"] }) },
  ]);
  add("HTTP: + in the form body is a space (RFC 6749, Appendix B), as is %20", "exchange-http.test.ts: parameters, CORS and form decoding", httpSetup({ scopes: ["orders:read", "orders:write"] }), [
    { http: { method: "POST", headers: [["content-type", FORM]], body: `${form(basic())}&scope=orders:read+orders:write` }, expect: ok({ body: { scope: "orders:read orders:write" } }) },
    { http: { method: "POST", headers: [["content-type", FORM]], body: `${form(basic())}&scope=orders:read%20orders:write` }, expect: ok({ body: { scope: "orders:read orders:write" } }) },
  ]);
  add("HTTP: no CORS header, to a preflight or to a cross-origin POST", "exchange-http.test.ts: parameters, CORS and form decoding", httpSetup(), ["OPTIONS", "POST"].map((method) => ({
    http: { method, headers: [["origin", "https://evil.example"], ["content-type", FORM], ["access-control-request-method", "POST"]], body: method === "POST" ? form(basic()) : null },
    expect: { status: method === "POST" ? 200 : 405, noAccessControl: true },
  })));
}

// exchange-differential.test.ts: the corpus, answered by the TypeScript exchange
{
  const ISS = "https://idp.example.com";
  const AUD = "api://orders";
  const AT = "at+jwt";
  const ck = {
    rsa: await named("rsa-1", "RS256", "rsa-1"),
    rsa2: await named("rsa-2", "RS256", "rsa-2"),
    ec: await named("ec-1", "ES256", "ec-1"),
    ed: await named("ed-1", "EdDSA", "ed-1"),
  };
  const claims = (extra = {}) => ({ iss: ISS, sub: "u1", aud: AUD, iat: NOW, exp: NOW + 600, ...extra });
  const signed = (key, body, header = {}) => raw(key, JSON.stringify({ alg: key.alg, kid: key.kid, typ: AT, ...header }), JSON.stringify(body));
  const nonCanonical = (part) => {
    const unused = (part.length * 6) % 8;
    if (unused === 0) return undefined;
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    return `${part.slice(0, -1)}${alphabet[alphabet.indexOf(part.at(-1) ?? "A") | 1]}`;
  };
  const corpus = [];
  for (const key of [ck.rsa, ck.ec, ck.ed]) {
    const k = key.alg;
    const addToken = (name, text) => corpus.push([`${name} (${k})`, text]);
    const valid = await signed(key, claims());
    const [h = "", p = "", s = ""] = valid.split(".");
    addToken("valid", valid);
    addToken("valid, aud array", await signed(key, claims({ aud: ["x", AUD] })));
    addToken("valid, embedded jwk ignored", await signed(key, claims(), { jwk: key.jwk }));
    addToken("valid, whitespace in JSON", await raw(key, ` { "alg" : "${k}" , "kid" : "${key.kid}" , "typ" : "at+jwt" } `, ` ${JSON.stringify(claims(), null, 2)} `));
    addToken("valid, fractional exp", await signed(key, claims({ exp: NOW + 600.5 })));
    addToken("valid, exp 2^53 + 1", await raw(key, JSON.stringify({ alg: k, kid: key.kid, typ: AT }), JSON.stringify(claims()).replace(`"exp":${NOW + 600}`, '"exp":9007199254740993')));
    addToken("valid, __proto__ claim", await raw(key, JSON.stringify({ alg: k, kid: key.kid, typ: AT }), `{"__proto__":{"sub":"admin"},${JSON.stringify(claims()).slice(1)}`));
    addToken("valid, nbf at the tolerance", await signed(key, claims({ nbf: NOW + 60 })));
    addToken("valid, iat at the tolerance", await signed(key, claims({ iat: NOW + 60 })));
    addToken("valid, -0 nbf", await raw(key, JSON.stringify({ alg: k, kid: key.kid, typ: AT }), `{"nbf":-0,${JSON.stringify(claims()).slice(1)}`));
    addToken("tampered payload", `${h}.${b64(claims({ sub: "admin" }))}.${s}`);
    addToken("tampered header", `${b64({ alg: k, kid: key.kid, typ: AT, x: 1 })}.${p}.${s}`);
    addToken("signature cut by 4", `${h}.${p}.${s.slice(0, -4)}`);
    addToken("signature empty", `${h}.${p}.`);
    addToken("signature padded", `${h}.${p}.${s}=`);
    addToken("signature one byte longer", `${h}.${p}.${Buffer.concat([Buffer.from(s, "base64url"), Buffer.alloc(1)]).toString("base64url")}`);
    addToken("signature all zero", `${h}.${p}.${Buffer.alloc(Buffer.from(s, "base64url").length).toString("base64url")}`);
    for (const [where, spelt] of [["header", nonCanonical(h)], ["payload", nonCanonical(p)], ["signature", nonCanonical(s)]]) {
      if (spelt === undefined) continue;
      addToken(`non-canonical base64url in the ${where}`, where === "header" ? `${spelt}.${p}.${s}` : where === "payload" ? `${h}.${spelt}.${s}` : `${h}.${p}.${spelt}`);
    }
    addToken("header padded", `${h}=.${p}.${s}`);
    addToken("four parts", `${valid}.${s}`);
    addToken("alg none", `${b64({ alg: "none", typ: AT })}.${p}.`);
    for (const alg of ["HS256", "RS384", "PS256", "ES384", "ES256K", "Ed25519", "ML-DSA-65"]) addToken(`alg ${alg}`, `${b64({ alg, kid: key.kid, typ: AT })}.${p}.${s}`);
    addToken("kid unknown", await signed({ ...key, kid: "nope" }, claims()));
    addToken("kid of another algorithm's key", await signed({ ...key, kid: k === "ES256" ? "rsa-1" : "ec-1" }, claims()));
    addToken("typ JWT", await signed(key, claims(), { typ: "JWT" }));
    addToken("typ missing", await signed(key, claims(), { typ: undefined }));
    addToken("typ not a string", await signed(key, claims(), { typ: 1 }));
    addToken("crit exp", await signed(key, claims(), { crit: ["exp"] }));
    addToken("b64 true without crit", await signed(key, claims(), { b64: true }));
    addToken("exp missing", await signed(key, claims({ exp: undefined })));
    addToken("exp a string", await signed(key, claims({ exp: String(NOW + 600) })));
    addToken("exp past", await signed(key, claims({ exp: NOW - 120 })));
    addToken("exp at the tolerance", await signed(key, claims({ exp: NOW - 60 })));
    addToken("exp within the clock tolerance", await signed(key, claims({ exp: NOW - 30 })));
    addToken("exp now", await signed(key, claims({ exp: NOW })));
    addToken("exp infinite (1e400)", await raw(key, JSON.stringify({ alg: k, kid: key.kid, typ: AT }), JSON.stringify(claims()).replace(`"exp":${NOW + 600}`, '"exp":1e400')));
    addToken("nbf past the tolerance", await signed(key, claims({ nbf: NOW + 61 })));
    addToken("iat in the future", await signed(key, claims({ iat: NOW + 61 })));
    addToken("iss other", await signed(key, claims({ iss: `${ISS}/` })));
    addToken("iss not a string", await signed(key, claims({ iss: 1 })));
    addToken("aud other", await signed(key, claims({ aud: "api://billing" })));
    addToken("aud empty array", await signed(key, claims({ aud: [] })));
    addToken("aud array with a non-string", await signed(key, claims({ aud: [1, AUD] })));
    addToken("aud array of 65", await signed(key, claims({ aud: [...Array.from({ length: 64 }, (_, i) => `x${i}`), AUD] })));
    addToken("sub missing", await signed(key, claims({ sub: undefined })));
    addToken("sub empty", await signed(key, claims({ sub: "" })));
    addToken("sub not a string", await signed(key, claims({ sub: 1 })));
    addToken("duplicate claim", await raw(key, JSON.stringify({ alg: k, kid: key.kid, typ: AT }), `{"sub":"a",${JSON.stringify(claims()).slice(1)}`));
    addToken("escaped duplicate member", await raw(key, JSON.stringify({ alg: k, kid: key.kid, typ: AT }), `{"\\u0073ub":"a",${JSON.stringify(claims()).slice(1)}`));
    addToken("duplicate header member", await raw(key, `{"alg":"${k}","kid":"x","kid":"${key.kid}","typ":"at+jwt"}`, JSON.stringify(claims())));
    addToken("byte order mark in the header", await raw(key, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(JSON.stringify({ alg: k, kid: key.kid, typ: AT }))]), JSON.stringify(claims())));
    addToken("byte order mark in the payload", await raw(key, JSON.stringify({ alg: k, kid: key.kid, typ: AT }), Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(JSON.stringify(claims()))])));
    addToken("nested 40 levels", await raw(key, JSON.stringify({ alg: k, kid: key.kid, typ: AT }), `${JSON.stringify(claims()).slice(0, -1)},"x":${"[".repeat(40)}${"]".repeat(40)}}`));
    addToken("payload not UTF-8", `${h}.${Buffer.from([0x7b, 0xff, 0x7d]).toString("base64url")}.${s}`);
    addToken("ID-token claim nonce", await signed(key, claims({ nonce: "n" })));
    addToken("ID-token claim at_hash", await signed(key, claims({ at_hash: "x" })));
    addToken("sender-constrained (cnf)", await signed(key, claims({ cnf: { jkt: "x" } })));
    addToken("act without sub", await signed(key, claims({ act: { iss: "x" } })));
    if (k === "ES256") {
      const sig = Buffer.from(s, "base64url");
      const n = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
      const twinS = (n - BigInt(`0x${sig.subarray(32).toString("hex")}`)).toString(16).padStart(64, "0");
      addToken("valid, the other spelling of the signature (n - s)", `${h}.${p}.${Buffer.concat([sig.subarray(0, 32), Buffer.from(twinS, "hex")]).toString("base64url")}`);
      const der = Buffer.concat([Buffer.from([0x30, 0x44, 0x02, 0x20]), sig.subarray(0, 32), Buffer.from([0x02, 0x20]), sig.subarray(32)]);
      addToken("ECDSA signature in DER", `${h}.${p}.${der.toString("base64url")}`);
    }
  }
  const all = { preset: "oidc", options: { issuer: ISS, jwksUri: `${ISS}/jwks`, algorithms: ["RS256", "ES256", "EdDSA"], audience: AUD } };
  const groups = [
    ["corpus: RS256, ES256 and EdDSA tokens against a set of two RSA keys, one P-256 and one Ed25519 key", { ...all, jwks: ["rsa-1", "rsa-2", "ec-1", "ed-1"] }, [
      ...corpus,
      ["no kid, several keys of its algorithm (RS256)", await signed(ck.rsa, claims(), { kid: undefined })],
    ]],
    ["corpus: keys without kid", { ...all, jwks: { document: { keys: [{ ...ck.rsa.jwk, kid: undefined }, { ...ck.ec.jwk, kid: undefined }] } } }, [
      ["valid, no kid in token or set (RS256)", await signed(ck.rsa, claims(), { kid: undefined })],
      ["kid in token, none in the set (RS256)", await signed(ck.rsa, claims())],
    ]],
    ["corpus: two keys with one kid", { ...all, jwks: { document: { keys: [ck.rsa.jwk, { ...ck.rsa2.jwk, kid: "rsa-1" }] } } }, [
      ["two keys with one kid (RS256)", await signed(ck.rsa, claims())],
    ]],
  ];
  for (const [name, groupSetup, tokens] of groups) {
    const built = await driver.build({ now: NOW, edge: EDGE, keys: published }, groupSetup);
    const steps = [];
    for (const [note, text] of tokens) {
      const outcome = await driver.step(built, { exchange: { token: text } });
      if (note.startsWith("valid") && !outcome.ok) throw new Error(`corpus: ${note} was refused: ${outcome.code}`);
      steps.push({ exchange: { token: text }, note, expect: outcome.ok ? { ok: true } : { ok: false, code: outcome.code } });
    }
    add(name, "exchange-differential.test.ts: the corpus (expected: the TypeScript answer when generated)", groupSetup, steps);
  }
}

// ------------------------------------------------------------------ presets and configuration

const presets = [
  { preset: "clerk", options: upstreams.clerk.options, expect: { provider: "clerk", issuer: "https://clerk.example.com", jwksUri: "https://clerk.example.com/.well-known/jwks.json", algorithms: ["RS256"], accepts: "Clerk session tokens (RS256) with an active session, requested from one of authorizedParties" } },
  { preset: "auth0", options: upstreams.auth0.options, expect: { provider: "auth0", issuer: "https://example.us.auth0.com/", jwksUri: "https://example.us.auth0.com/.well-known/jwks.json", algorithms: ["RS256"], accepts: 'Auth0 access tokens (RS256) whose aud includes "https://api.example.com"; not ID tokens' } },
  { preset: "supabase", options: upstreams.supabase.options, expect: { provider: "supabase", issuer: "https://abcdefghijklmnopqrst.supabase.co/auth/v1", jwksUri: "https://abcdefghijklmnopqrst.supabase.co/auth/v1/.well-known/jwks.json", algorithms: ["ES256", "RS256"], accepts: 'Supabase Auth access tokens of signed-in users (aud "authenticated"), ES256 or RS256' } },
  { preset: "oidc", options: { issuer: "i", jwksUri: "http://127.0.0.1:9/j", algorithms: ["RS256"], audience: "a" }, expect: { provider: "oidc", issuer: "i", jwksUri: "http://127.0.0.1:9/j", algorithms: ["RS256"] } },
  { preset: "oidc", options: { issuer: "https://idp.example.com", jwksUri: "https://idp.example.com/jwks", algorithms: ["ES256", "RS256", "ES256"], audience: ["a", "b"], allowUntypedTokens: true }, expect: { algorithms: ["ES256", "RS256"], accepts: 'JWT access tokens of "https://idp.example.com" (ES256, RS256) whose aud includes "a" or "b", typ "at+jwt", JWT or none; never ID tokens' } },
  { preset: "clerk", options: { frontendApi: "HTTPS://Clerk.Example.COM:443", authorizedParties: ["https://app.example.com"] }, expect: { issuer: "https://clerk.example.com" } },
];
const config = [
  { preset: "clerk", options: { frontendApi: "http://clerk.example.com", authorizedParties: ["https://a.example"] }, error: "https" },
  { preset: "clerk", options: { frontendApi: "https://clerk.example.com/x", authorizedParties: ["https://a.example"] }, error: "origin" },
  { preset: "clerk", options: { frontendApi: "https://clerk.example.com", authorizedParties: [] }, error: "authorizedParties is required" },
  { preset: "clerk", options: { frontendApi: "https://clerk.example.com", authorizedParties: ["https://a.example/"] }, error: "origin" },
  { preset: "clerk", options: { frontendApi: "https://c.example", authorizedParties: ["x"], secretKey: "sk" }, error: "no Clerk secret" },
  { preset: "auth0", options: { domain: "https://example.auth0.com", audience: "a" }, error: "without https" },
  { preset: "auth0", options: { domain: "example.auth0.com/x", audience: "a" }, error: "without https" },
  { preset: "auth0", options: { domain: "example.auth0.com", audience: "" }, error: "Identifier" },
  { preset: "auth0", options: { domain: "example.auth0.com", audience: "a", clientId: "c" }, error: "API Identifier" },
  { preset: "auth0", options: { domain: AUTH0.domain, audience: "a", allowClientCredentials: "yes" }, error: "true or false" },
  { preset: "supabase", options: { projectUrl: "https://x.supabase.co/auth/v1" }, error: "origin" },
  { preset: "supabase", options: { projectUrl: "https://x.supabase.co", jwtSecret: "s" }, error: "HS256" },
  ...[[], ["HS256"], ["none"], ["PS256"], ["RS256", "HS256"], "RS256"].map((algorithms) => ({ preset: "oidc", options: { issuer: "i", jwksUri: "https://i.example/j", algorithms, audience: "a" }, error: "HMAC" })),
  { preset: "oidc", options: { issuer: "i", jwksUri: "http://i.example/j", algorithms: ["RS256"], audience: "a" }, error: "https" },
  { preset: "oidc", options: { issuer: "i", jwksUri: "https://i.example/j", algorithms: ["RS256"], audience: [] }, error: "audience" },
];
const exchangeConfig = [
  { change: { issuer: "" }, error: "issuer is required" },
  { change: { issuer: CLERK.frontendApi }, error: "must differ" },
  { change: { audiences: [] }, error: "audiences is required" },
  { change: { audiences: ["a", "a"] }, error: "each once" },
  { change: { expiresIn: 86_401 }, error: "between 1 and 86400" },
  { change: { clockTolerance: 601 }, error: "between 0 and 600" },
  { change: { scopes: ["a b"] }, error: "scope names" },
];

const restrictingClaims = {
  iss: "checked",
  aud: "checked",
  azp: "checked",
  exp: "checked",
  nbf: "checked",
  iat: "checked",
  sub: "carried",
  cnf: "refused",
  authorization_details: "refused",
  act: "carried",
  may_act: "ignored",
  scope: "ignored",
  client_id: "ignored",
  "nonce, at_hash, c_hash, s_hash": "refused",
  jti: "ignored",
  "auth_time, acr, amr": "ignored",
};

const file = {
  about: [
    "Token-exchange cases shared by the TypeScript tests (packages/latticegate/test/exchange-cases.test.ts) and the Rust",
    "tests (crates/tower/tests/exchange_cases.rs); generated by generate.mjs, which says how. Each case names the test it",
    "came from. A setup builds an exchange (preset and options, audiences, policies; jwks is what the provider's JWK Set URL",
    "answers: key names of `keys`, a document, a text or a status); steps run on it in order, at the clock `now`.",
  ],
  version: 1,
  now: NOW,
  edge: EDGE,
  keys: published,
  restrictingClaims,
  presets,
  config,
  exchangeConfig,
  cases,
};
const out = join(here, "cases.json");
writeFileSync(out, `${JSON.stringify(file, null, 1)}\n`);
console.log(`wrote ${out}: ${cases.length} cases, ${cases.reduce((n, c) => n + c.steps.length, 0)} steps`);
