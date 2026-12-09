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
//
// The file holds no compact JWS. Secret scanners (GitHub's push protection,
// and those of anyone who vendors the crate, whose package includes the
// tests) read a token whose iss is a real identity provider's, such as
// login.microsoftonline.com, as a leaked credential, though every token here
// is a throwaway signed with a key made above. So each token is stored once,
// in the table `tokens` at the top of the file, as its header and payload
// JSON texts and its signature (a segment that is not the canonical base64url
// of UTF-8 text, a deliberately malformed one, as the hex of its characters),
// and every string that held it holds `{{jws:<index>}}` instead, form bodies
// and headers included. Both languages' loaders put the tokens back before a
// case runs (resolveTokens in packages/latticegate/test/exchange-cases.ts;
// exchange_support/resolve.rs in Rust, which the fuzz fixtures include as
// well). Before writing, this script rebuilds every string from the stored
// form and fails unless it is byte for byte the original, and fails if any
// string of the file still contains a compact JWS; both test suites check
// the second again, and scripts/check-no-token-fixtures.py looks for
// provider tokens in every tracked file.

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
// The six providers of issue 32. Each fake token has the claims of the provider's documented example (see the
// sources of each preset in crates/tower/src/exchange/presets.json).
const WORKOS = {
  clientId: "client_123456789",
  issuer: "https://api.workos.com/user_management/client_123456789",
  jwks: "https://api.workos.com/sso/jwks/client_123456789",
  claims: (extra = {}) => ({
    iss: "https://api.workos.com/user_management/client_123456789",
    sub: "user_01HBEQKA6K4QJAS93VPE39W1JT",
    client_id: "client_123456789",
    org_id: "org_01HRDMC6CM357W30QMHMQ96Q0S",
    role: "member",
    roles: ["member"],
    permissions: ["posts:read", "posts:write"],
    sid: "session_01HQSXZGF8FHF7A9ZZFCW4387R",
    jti: "01HQSXZXPPFPKMDD32RKTFY6PV",
    exp: NOW + 300,
    iat: NOW,
    auth_time: NOW - 60,
    ...extra,
  }),
};
const FIREBASE = {
  projectId: "my-project-1234",
  jwks: "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com",
  claims: (extra = {}) => ({
    iss: "https://securetoken.google.com/my-project-1234",
    aud: "my-project-1234",
    auth_time: NOW - 100,
    user_id: "Kq9T2bV8yXcQ1fW3",
    sub: "Kq9T2bV8yXcQ1fW3",
    iat: NOW,
    exp: NOW + 3600,
    email: "user@example.com",
    email_verified: true,
    firebase: { identities: { email: ["user@example.com"] }, sign_in_provider: "password" },
    ...extra,
  }),
};
const COGNITO = {
  region: "us-east-1",
  userPoolId: "us-east-1_EXAMPLE",
  clientId: "1example23456789",
  issuer: "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE",
  claims: (extra = {}) => ({
    sub: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    "cognito:groups": ["testgroup"],
    iss: "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE",
    version: 2,
    client_id: "1example23456789",
    origin_jti: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee1",
    event_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee2",
    token_use: "access",
    scope: "openid profile email",
    auth_time: NOW - 60,
    exp: NOW + 3600,
    iat: NOW,
    jti: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee3",
    username: "my-test-user",
    ...extra,
  }),
};
const ENTRA = {
  tenantId: "aaaabbbb-0000-cccc-1111-dddd2222eeee",
  audience: "11112222-bbbb-3333-cccc-4444dddd5555",
  issuer: "https://login.microsoftonline.com/aaaabbbb-0000-cccc-1111-dddd2222eeee/v2.0",
  jwks: "https://login.microsoftonline.com/aaaabbbb-0000-cccc-1111-dddd2222eeee/discovery/v2.0/keys",
  claims: (extra = {}) => ({
    aud: "11112222-bbbb-3333-cccc-4444dddd5555",
    iss: "https://login.microsoftonline.com/aaaabbbb-0000-cccc-1111-dddd2222eeee/v2.0",
    iat: NOW,
    nbf: NOW,
    exp: NOW + 3900,
    aio: "AXQAi/8IAAAA",
    azp: "6e74172b-be56-4843-9ff4-e66a39bb12e3",
    azpacr: "0",
    name: "Abe Lincoln",
    oid: "690222be-ff1a-4d56-abd1-7e4f7d38e474",
    preferred_username: "abeli@example.com",
    rh: "I",
    scp: "access_as_user",
    sub: "HKZpfaHyWadeOouYlitjrI-KffTm222X5rrV3xDqfKQ",
    tid: "aaaabbbb-0000-cccc-1111-dddd2222eeee",
    uti: "fqiBqXLPj0eQa82S-IYFAA",
    ver: "2.0",
    ...extra,
  }),
};
const OKTA = {
  domain: "example.okta.com",
  audience: "api://default",
  jwks: "https://example.okta.com/oauth2/default/v1/keys",
  claims: (extra = {}) => ({
    ver: 1,
    jti: "AT.0mP4JKAZX1iACIT4vbEDF7LpvDVjxypPMf0D7uX39RE",
    iss: "https://example.okta.com/oauth2/default",
    aud: "api://default",
    iat: NOW,
    exp: NOW + 3600,
    cid: "0oacqf8qaJw56czJi0g4",
    uid: "00ujmkLgOxD0LYK5y0g4",
    scp: ["openid", "email"],
    auth_time: NOW - 60,
    sub: "user@example.com",
    ...extra,
  }),
};
const KEYCLOAK = {
  url: "https://keycloak.example.com",
  realm: "myrealm",
  audience: "orders-service",
  jwks: "https://keycloak.example.com/realms/myrealm/protocol/openid-connect/certs",
  claims: (extra = {}) => ({
    exp: NOW + 300,
    iat: NOW,
    auth_time: NOW - 30,
    jti: "onrtac:7b0e2c6a-3d1f-4c2e-9a8b-1f2e3d4c5b6a",
    iss: "https://keycloak.example.com/realms/myrealm",
    aud: ["orders-service", "account"],
    sub: "f1e2d3c4-b5a6-4789-9abc-def012345678",
    typ: "Bearer",
    azp: "frontend-client",
    sid: "3c2b1a09-8f7e-4d6c-b5a4-938271605f4e",
    acr: "1",
    "allowed-origins": ["https://app.example.com"],
    realm_access: { roles: ["default-roles-myrealm", "offline_access", "uma_authorization"] },
    resource_access: { account: { roles: ["manage-account", "manage-account-links", "view-profile"] } },
    scope: "openid profile email",
    email_verified: true,
    preferred_username: "john",
    ...extra,
  }),
};

keys.workos = await named("workos", "RS256", "sso_oidc_key_pair_01HXYZ");
keys.firebase = await named("firebase", "RS256", "81805e76fd5fa2fd91c2bb39e4b7ef05469bddce");
keys.cognito = await named("cognito", "RS256", "1234example=");
keys.entra = await named("entra", "RS256", "Xqtg30yHerhLh5UO88-4NMblzWA");
keys.okta = await named("okta", "RS256", "okta-sig-1");
keys.keycloak = await named("keycloak", "ES256", "kc-es256-1");
// Microsoft Entra's key documents have no alg, and carry x5t, x5c and issuer members.
{
  const { alg: _alg, ...rest } = published.entra;
  published.entra = { ...rest, x5t: rest.kid, x5c: ["MIIDBTCCAe2gAwIBAgIQXqtg30yHerhLh5UO88"], issuer: ENTRA.issuer };
}
// A Keycloak realm also publishes its encryption key (use enc, RSA-OAEP), which the exchange skips.
published["keycloak-enc"] = { ...keys.rsa2.jwk, kid: "kc-enc-1", use: "enc", alg: "RSA-OAEP" };

const upstreams = {
  clerk: { preset: "clerk", options: { frontendApi: CLERK.frontendApi, authorizedParties: [CLERK.party] } },
  auth0: { preset: "auth0", options: { domain: AUTH0.domain, audience: AUTH0.audience } },
  supabase: { preset: "supabase", options: { projectUrl: SUPABASE.projectUrl } },
  workos: { preset: "workos", options: { clientId: WORKOS.clientId, issuer: WORKOS.issuer, algorithms: ["RS256"] } },
  firebase: { preset: "firebase", options: { projectId: FIREBASE.projectId } },
  cognito: { preset: "cognito", options: { region: COGNITO.region, userPoolId: COGNITO.userPoolId, clientId: COGNITO.clientId } },
  entra: { preset: "entra", options: { tenantId: ENTRA.tenantId, audience: ENTRA.audience } },
  okta: { preset: "okta", options: { domain: OKTA.domain, audience: OKTA.audience } },
  keycloak: { preset: "keycloak", options: { url: KEYCLOAK.url, realm: KEYCLOAK.realm, audience: KEYCLOAK.audience, algorithms: ["ES256"] } },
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
  workos: WORKOS.issuer,
  firebase: "https://securetoken.google.com/my-project-1234",
  cognito: COGNITO.issuer,
  entra: ENTRA.issuer,
  okta: "https://example.okta.com/oauth2/default",
  keycloak: "https://keycloak.example.com/realms/myrealm",
  oidcEs256: "https://idp.example.com",
  oidcEdDsa: "https://idp.example.com",
};
const keyOf = {
  clerk: "rsa",
  auth0: "rsa",
  supabase: "ec",
  workos: "workos",
  firebase: "firebase",
  cognito: "cognito",
  entra: "entra",
  okta: "okta",
  keycloak: "keycloak",
  oidcEs256: "ec",
  oidcEdDsa: "ed",
};
const claimsOf = {
  clerk: CLERK.claims,
  auth0: AUTH0.claims,
  supabase: SUPABASE.claims,
  workos: WORKOS.claims,
  firebase: FIREBASE.claims,
  cognito: COGNITO.claims,
  entra: ENTRA.claims,
  okta: OKTA.claims,
  keycloak: KEYCLOAK.claims,
  oidcEs256: OIDC.claims,
  oidcEdDsa: OIDC.claims,
};
// What each fake provider's JWK Set URL serves (its key; Keycloak's encryption key too).
const jwksOf = { keycloak: ["keycloak", "keycloak-enc"] };
const typedOf = (preset) => (preset.startsWith("oidc") ? { typ: "at+jwt" } : {});
/** The six presets of issue 32. */
const ISSUE_32 = ["workos", "firebase", "cognito", "entra", "okta", "keycloak"];

/** A setup of `preset` with its key published and the given changes. */
const setup = (preset, extra = {}) => ({ ...upstreams[preset], jwks: jwksOf[preset] ?? [keyOf[preset]], ...extra });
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
for (const preset of ["clerk", "auth0", "supabase", ...ISSUE_32, "oidcEs256", "oidcEdDsa"]) {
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
for (const preset of ["clerk", "auth0", "supabase", ...ISSUE_32]) {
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

// Issue 32: the presets workos, firebase, cognito, entra, okta and keycloak. Each refuses what the oidc preset
// refuses (the generic case below, and the algorithm-confusion and restriction cases above and below), and its
// provider's own refusals: another tenant (project, user pool, realm, environment), another audience (or app
// client), an expired token, the wrong kind of token, and the quirks its documentation names.
const kc = (step, extra = {}) => ({ ...step, exchange: { ...step.exchange, audience: "orders-api" }, ...extra });
const attackers = { RS256: keys.attacker, ES256: await providerKey("ES256", "attacker-ec") };
for (const preset of ISSUE_32) {
  const key = keys[keyOf[preset]];
  const claims = claimsOf[preset];
  const other = key.alg === "ES256" ? "PS256" : "ES256";
  const valid = await token(preset);
  const [h = "", , s = ""] = valid.split(".");
  const attacker = attackers[key.alg];
  const steps = [
    exchange(await token(preset, { exp: NOW - 61 }), refused("ERR_JWT_EXPIRED")),
    exchange(await token(preset, { exp: undefined }), refused("ERR_JWT_MISSING_CLAIM")),
    exchange(await token(preset, { exp: String(NOW + 60) }), refused("ERR_JWT_INVALID_CLAIM")),
    exchange(await token(preset, { nbf: NOW + 61 }), refused("ERR_JWT_NOT_YET_VALID")),
    exchange(await token(preset, { iat: NOW + 61 }), refused("ERR_JWT_ISSUED_IN_FUTURE")),
    exchange(await token(preset, { sub: undefined }), refused("ERR_JWT_MISSING_CLAIM")),
    exchange(await token(preset, { sub: "" }), refused("ERR_JWT_INVALID_CLAIM")),
    exchange(await token(preset, { iss: `${issuerOf[preset]}/` }), refused("ERR_JWT_UNKNOWN_ISSUER")),
    exchange(await token(preset, { iss: undefined }), refused("ERR_JWT_MISSING_CLAIM")),
    exchange(`${b64({ alg: "none", typ: "JWT" })}.${b64(claims())}.`, refused("ERR_JWT_MALFORMED")),
    exchange(`${b64({ alg: "none", typ: "JWT" })}.${b64(claims())}.${b64("x")}`, refused("ERR_JWT_ALGORITHM_NOT_ALLOWED")),
    exchange(await hmacToken(new Uint8Array(32), claims(), { alg: "HS256", typ: "JWT" }), refused("ERR_JWT_ALGORITHM_NOT_ALLOWED")),
    exchange(await sign(key, claims(), { alg: other }), refused("ERR_JWT_ALGORITHM_NOT_ALLOWED")),
    exchange(await token(preset, {}, { typ: "logout+jwt" }), refused("ERR_JWT_TYPE_MISMATCH")),
    exchange(await token(preset, {}, { typ: "id_token+jwt" }), refused("ERR_JWT_TYPE_MISMATCH")),
    exchange(await token(preset, {}, { crit: ["exp"] }), refused("ERR_JWT_CRITICAL_HEADER")),
    exchange(await sign(attacker, claims(), { jku: "https://attacker.example/jwks.json" }), refused("ERR_JWT_KEY_NOT_FOUND")),
    exchange(await sign({ ...attacker, kid: key.kid }, claims(), { jwk: attacker.jwk }), refused("ERR_JWT_SIGNATURE_INVALID")),
    exchange(await sign({ ...key, kid: "rotated-away" }, claims()), refused("ERR_JWT_KEY_NOT_FOUND")),
    exchange(`${h}.${b64(claims({ sub: "admin" }))}.${s}`, refused("ERR_JWT_SIGNATURE_INVALID")),
    exchange(await token(preset, { act: { iss: "x" } }), refused("ERR_JWT_INVALID_CLAIM")),
    exchange(await token(preset, { act: { sub: "support-agent-7" } }), accepted({ result: { actor: "support-agent-7" }, claims: { act: { sub: "support-agent-7" } } })),
    exchange(await token(preset), accepted({ result: { subject: claims().sub, upstream: { issuer: issuerOf[preset], algorithm: key.alg } } })),
  ];
  add(`${preset}: refuses what the oidc preset refuses (times, sub, iss, alg, typ, crit, keys, signature, act)`, "issue 32: presets", setup(preset), steps.map((s) => kc(s)));
}
{
  const t = (claims = {}, header = {}) => token("workos", claims, header);
  add("workos: the documented key set; another environment, another application, no session", "issue 32: presets", setup("workos", { audiences: TWO }), [
    kc(exchange(await t(), accepted({ result: { subject: WORKOS.claims().sub } }))),
    kc(exchange(await t({ iss: "https://api.workos.com/user_management/client_987654321" }), refused("ERR_JWT_UNKNOWN_ISSUER"))),
    kc(exchange(await t({ client_id: "client_987654321" }), refused("ERR_JWT_AUDIENCE_MISMATCH", { messageContains: ["another app"] }))),
    kc(exchange(await t({ client_id: undefined }), refused("ERR_JWT_MISSING_CLAIM", { messageContains: ["client_id"] }))),
    kc(exchange(await t({ client_id: ["client_123456789"] }), refused("ERR_JWT_INVALID_CLAIM"))),
    kc(exchange(await t({ sid: undefined }), refused("ERR_EXCHANGE_TOKEN_KIND", { messageContains: ["AuthKit session"] }))),
    kc(exchange(await t({ sid: "" }), refused("ERR_EXCHANGE_TOKEN_KIND"))),
    kc(exchange(await t({ exp: NOW - 120 }), refused("ERR_JWT_EXPIRED"))),
    // A JWT template may add an aud, a restriction the preset can neither check nor carry: refused.
    kc(exchange(await t({ aud: "https://api.example.com" }), refused("ERR_EXCHANGE_TOKEN_KIND", { messageContains: ["JWT template"] }))),
    kc(exchange(await t({ act: { sub: "admin@foocorp.com" } }), accepted({ result: { actor: "admin@foocorp.com" } }))),
    kc(exchange(await t({}, { typ: undefined }), accepted())),
    kc(exchange(await t({}, { typ: "at+jwt" }), accepted())),
  ], { fetchedUrls: [WORKOS.jwks] });
}
{
  const t = (claims = {}, header = {}) => token("firebase", claims, header);
  const project = (id) => ({ iss: `https://securetoken.google.com/${id}`, aud: id });
  add("firebase: the documented key set; another project, session cookies, custom tokens, tenants, anonymous users", "issue 32: presets", setup("firebase", { audiences: TWO }), [
    kc(exchange(await t(), accepted({ result: { subject: FIREBASE.claims().sub } }))),
    kc(exchange(await t(project("another-project")), refused("ERR_JWT_UNKNOWN_ISSUER"))),
    kc(exchange(await t({ aud: "another-project" }), refused("ERR_JWT_AUDIENCE_MISMATCH"))),
    kc(exchange(await t({ aud: undefined }), refused("ERR_JWT_MISSING_CLAIM"))),
    kc(exchange(await t({ iss: "https://session.firebase.google.com/my-project-1234", exp: NOW + 1_209_600 }), refused("ERR_JWT_UNKNOWN_ISSUER", { messageContains: ["session cookies", "getIdToken()"] }))),
    kc(exchange(await t({ iss: "https://session.firebase.google.com/another-project" }), refused("ERR_JWT_UNKNOWN_ISSUER", { messageExcludes: ["session cookies"] }))),
    kc(exchange(await t({ iss: "firebase-adminsdk-abcde@my-project-1234.iam.gserviceaccount.com", aud: "https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit", uid: "Kq9T2bV8yXcQ1fW3" }), refused("ERR_JWT_UNKNOWN_ISSUER"))),
    kc(exchange(await t({ firebase: { identities: {}, sign_in_provider: "anonymous" }, email: undefined, email_verified: undefined }), refused("ERR_EXCHANGE_TOKEN_KIND", { messageContains: ["anonymous"] }))),
    kc(exchange(await t({ firebase: { identities: {}, sign_in_provider: "password", tenant: "tenant2-m6tyz" } }), refused("ERR_EXCHANGE_TOKEN_KIND", { messageContains: ["Identity Platform tenant"] }))),
    kc(exchange(await t({ firebase: { sign_in_provider: "password", tenant: null } }), refused("ERR_EXCHANGE_TOKEN_KIND"))),
    // A firebase claim that is not an object has no members to match: neither rule holds.
    kc(exchange(await t({ firebase: ["anonymous", "tenant"] }), accepted())),
    kc(exchange(await t({ firebase: undefined }), accepted())),
    kc(exchange(await t({ firebase: { sign_in_provider: "custom" } }), accepted())),
    kc(exchange(await t({ exp: NOW - 120 }), refused("ERR_JWT_EXPIRED"))),
    kc(exchange(await t({}, { typ: undefined }), accepted())),
  ], { fetchedUrls: [FIREBASE.jwks] });
  // Firebase's "Verify ID tokens" lists auth_time among the claims a verifier checks: "Must be in the past".
  const infinite = JSON.stringify(FIREBASE.claims()).replace(`"auth_time":${NOW - 100}`, '"auth_time":1e400');
  add("firebase: auth_time is required, a number, and not later than now plus the clock tolerance", "issue 32: presets (auth_time)", setup("firebase"), [
    kc(exchange(await t({ auth_time: undefined }), refused("ERR_JWT_MISSING_CLAIM", { messageContains: ["auth_time", "getIdToken()"] }))),
    kc(exchange(await t({ auth_time: String(NOW - 100) }), refused("ERR_JWT_INVALID_CLAIM", { messageContains: ["auth_time"] }))),
    kc(exchange(await t({ auth_time: null }), refused("ERR_JWT_INVALID_CLAIM"))),
    kc(exchange(await t({ auth_time: true }), refused("ERR_JWT_INVALID_CLAIM"))),
    kc(exchange(await t({ auth_time: { seconds: NOW } }), refused("ERR_JWT_INVALID_CLAIM"))),
    kc(exchange(await t({ auth_time: [NOW] }), refused("ERR_JWT_INVALID_CLAIM"))),
    kc(exchange(await raw(keys.firebase, JSON.stringify({ alg: "RS256", kid: keys.firebase.kid, typ: "JWT" }), infinite), refused("ERR_JWT_INVALID_CLAIM"))),
    kc(exchange(await t({ auth_time: NOW + 61 }), refused("ERR_JWT_ISSUED_IN_FUTURE", { messageContains: ["auth_time", "check the clocks"] }))),
    kc(exchange(await t({ auth_time: NOW + 60.5 }), refused("ERR_JWT_ISSUED_IN_FUTURE"))),
    kc(exchange(await t({ auth_time: NOW + 86_400 }), refused("ERR_JWT_ISSUED_IN_FUTURE"))),
    // Checked after iat and before the audience: a token wrong in both is refused for auth_time.
    kc(exchange(await t({ auth_time: NOW + 61, aud: "another-project" }), refused("ERR_JWT_ISSUED_IN_FUTURE"))),
    kc(exchange(await t({ auth_time: NOW + 61, iat: NOW + 61 }), refused("ERR_JWT_ISSUED_IN_FUTURE", { messageContains: ["issued at"] }))),
    kc(exchange(await t({ auth_time: NOW + 60 }), accepted()), { note: "exactly at the tolerance" }),
    kc(exchange(await t({ auth_time: NOW + 59.5 }), accepted())),
    kc(exchange(await t({ auth_time: NOW }), accepted())),
    kc(exchange(await t({ auth_time: NOW - 30 * 86_400 }), accepted())),
    kc(exchange(await t({ auth_time: 0 }), accepted())),
  ]);
  add("firebase: auth_time with the exchange's own clock tolerance", "issue 32: presets (auth_time)", setup("firebase", { clockTolerance: 0 }), [
    kc(exchange(await t({ auth_time: NOW + 1 }), refused("ERR_JWT_ISSUED_IN_FUTURE"))),
    kc(exchange(await t({ auth_time: NOW }), accepted()), { note: "exactly at the tolerance" }),
  ]);
  add("auth_time is the firebase preset's: other presets neither require nor check it", "issue 32: presets (auth_time)", setup("okta"), [
    kc(exchange(await token("okta", { auth_time: NOW + 86_400 }), accepted())),
    kc(exchange(await token("okta", { auth_time: "yesterday" }), accepted())),
    kc(exchange(await token("okta", { auth_time: undefined }), accepted())),
  ]);
  add("firebase: anonymous users are exchanged with allowAnonymous; tenant users still are not", "issue 32: presets", setup("firebase", { options: { projectId: FIREBASE.projectId, allowAnonymous: true } }), [
    kc(exchange(await t({ firebase: { identities: {}, sign_in_provider: "anonymous" } }), accepted())),
    kc(exchange(await t({ firebase: { identities: {}, sign_in_provider: "anonymous", tenant: "tenant2-m6tyz" } }), refused("ERR_EXCHANGE_TOKEN_KIND"))),
  ]);
}
{
  const t = (claims = {}, header = {}) => token("cognito", claims, header);
  const m2m = { sub: COGNITO.clientId, username: undefined, "cognito:groups": undefined, origin_jti: undefined, event_id: undefined, auth_time: undefined, scope: "orders/read" };
  const updated = "https://issuer-cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE";
  add("cognito: the documented key set; another user pool or app client, ID tokens, resource-bound and machine tokens", "issue 32: presets", setup("cognito", { audiences: TWO }), [
    kc(exchange(await t(), accepted({ result: { subject: COGNITO.claims().sub } }))),
    kc(exchange(await t({ iss: "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_OTHERPOOL" }), refused("ERR_JWT_UNKNOWN_ISSUER"))),
    kc(exchange(await t({ iss: "https://cognito-idp.eu-west-1.amazonaws.com/us-east-1_EXAMPLE" }), refused("ERR_JWT_UNKNOWN_ISSUER"))),
    kc(exchange(await t({ iss: updated }), refused("ERR_JWT_UNKNOWN_ISSUER", { messageContains: ["updatedIssuer: true"] }))),
    kc(exchange(await t({ client_id: "9other87654321" }), refused("ERR_JWT_AUDIENCE_MISMATCH"))),
    // The ID token: aud is the app client, token_use is "id", and there is no client_id.
    kc(exchange(await t({ client_id: undefined, aud: COGNITO.clientId, token_use: "id", "cognito:username": "my-test-user", username: undefined, email: "user@example.com" }), refused("ERR_JWT_MISSING_CLAIM", { messageContains: ["access token"] }))),
    kc(exchange(await t({ token_use: "id" }), refused("ERR_EXCHANGE_TOKEN_KIND", { messageContains: ["token_use"] }))),
    kc(exchange(await t({ token_use: undefined }), refused("ERR_EXCHANGE_TOKEN_KIND"))),
    kc(exchange(await t({ aud: "https://api.example.com" }), refused("ERR_EXCHANGE_TOKEN_KIND", { messageContains: ["resource binding"] }))),
    kc(exchange(await t(m2m), refused("ERR_EXCHANGE_TOKEN_KIND", { messageContains: ["machine-to-machine"] }))),
    kc(exchange(await t({ exp: NOW - 120 }), refused("ERR_JWT_EXPIRED"))),
    kc(exchange(await t({}, { typ: undefined }), accepted())),
  ], { fetchedUrls: [`${COGNITO.issuer}/.well-known/jwks.json`] });
  add("cognito: machine-to-machine tokens with allowClientCredentials; several app clients", "issue 32: presets", setup("cognito", {
    options: { region: COGNITO.region, userPoolId: COGNITO.userPoolId, clientId: ["0another1234567", COGNITO.clientId], allowClientCredentials: true },
  }), [
    kc(exchange(await t(m2m), accepted({ result: { subject: COGNITO.clientId } }))),
    kc(exchange(await t({ client_id: "0another1234567" }), accepted())),
    kc(exchange(await t({ token_use: "id" }), refused("ERR_EXCHANGE_TOKEN_KIND"))),
  ]);
  add("cognito: a user pool with the updated issuer", "issue 32: presets", setup("cognito", {
    options: { region: COGNITO.region, userPoolId: COGNITO.userPoolId, clientId: COGNITO.clientId, updatedIssuer: true },
  }), [
    kc(exchange(await t({ iss: updated }), accepted({ claims: { latticegate_upstream: { iss: updated, alg: "RS256" } } }))),
    kc(exchange(await t(), refused("ERR_JWT_UNKNOWN_ISSUER", { messageContains: ["leave updatedIssuer out"] }))),
  ], { fetchedUrls: [`${updated}/.well-known/jwks.json`] });
}
{
  const t = (claims = {}, header = {}) => token("entra", claims, header);
  const otherTenant = "bbbbcccc-1111-dddd-2222-eeee3333ffff";
  const app = { scp: undefined, roles: ["Orders.Read.All"], idtyp: "app", sub: "690222be-ff1a-4d56-abd1-7e4f7d38e474", name: undefined, preferred_username: undefined };
  const idToken = { scp: undefined, azp: undefined, azpacr: undefined, aio: undefined, uti: undefined, email: "abeli@example.com" };
  add("entra: a key set without alg; another tenant, v1.0 tokens, Microsoft Graph, other APIs, ID tokens, application tokens", "issue 32: presets", setup("entra", { audiences: TWO }), [
    kc(exchange(await t(), accepted({ result: { subject: ENTRA.claims().sub } }))),
    kc(exchange(await t({ iss: `https://login.microsoftonline.com/${otherTenant}/v2.0`, tid: otherTenant }), refused("ERR_JWT_UNKNOWN_ISSUER"))),
    kc(exchange(await t({ iss: "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0", tid: "9188040d-6c67-4c5b-b112-36a304b66dad" }), refused("ERR_JWT_UNKNOWN_ISSUER"))),
    kc(exchange(await t({ iss: `https://sts.windows.net/${ENTRA.tenantId}/`, ver: "1.0", aud: "api://11112222-bbbb-3333-cccc-4444dddd5555", appid: ENTRA.claims().azp, azp: undefined }), refused("ERR_JWT_UNKNOWN_ISSUER", { messageContains: ["requestedAccessTokenVersion", "Microsoft Graph"] }))),
    kc(exchange(await t({ iss: `https://sts.windows.net/${otherTenant}/` }), refused("ERR_JWT_UNKNOWN_ISSUER", { messageExcludes: ["requestedAccessTokenVersion"] }))),
    kc(exchange(await t({ aud: "00000003-0000-0000-c000-000000000000", scp: "User.Read" }), refused("ERR_JWT_AUDIENCE_MISMATCH", { messageContains: ["Microsoft Graph"] }))),
    kc(exchange(await t({ aud: "https://graph.microsoft.com", scp: "User.Read" }), refused("ERR_JWT_AUDIENCE_MISMATCH"))),
    kc(exchange(await t({ aud: "22223333-cccc-4444-dddd-5555eeee6666" }), refused("ERR_JWT_AUDIENCE_MISMATCH"))),
    kc(exchange(await t({ aud: "11112222-BBBB-3333-CCCC-4444DDDD5555" }), refused("ERR_JWT_AUDIENCE_MISMATCH"))),
    kc(exchange(await t(idToken), refused("ERR_EXCHANGE_TOKEN_KIND", { messageContains: ["neither scp nor roles"] }))),
    kc(exchange(await t({ ...idToken, nonce: "123523" }), refused("ERR_EXCHANGE_TOKEN_KIND"))),
    kc(exchange(await t(app), refused("ERR_EXCHANGE_TOKEN_KIND", { messageContains: ["client credentials"] }))),
    kc(exchange(await t({ scp: "" }), refused("ERR_EXCHANGE_TOKEN_KIND"))),
    kc(exchange(await t({ roles: ["Orders.Admin"] }), accepted())),
    kc(exchange(await t({ exp: NOW - 120 }), refused("ERR_JWT_EXPIRED"))),
    // Microsoft documents typ as always JWT.
    kc(exchange(await t({}, { typ: undefined }), refused("ERR_JWT_TYPE_MISMATCH"))),
    kc(exchange(await t({}, { typ: "at+jwt" }), refused("ERR_JWT_TYPE_MISMATCH"))),
  ], { fetchedUrls: [ENTRA.jwks] });
  add("entra: application tokens with allowClientCredentials; ID tokens still refused; a tenant ID in capitals", "issue 32: presets", setup("entra", {
    options: { tenantId: ENTRA.tenantId.toUpperCase(), audience: ENTRA.audience.toUpperCase(), allowClientCredentials: true },
  }), [
    kc(exchange(await t(app), accepted({ result: { subject: app.sub } }))),
    kc(exchange(await t(idToken), refused("ERR_EXCHANGE_TOKEN_KIND"))),
    kc(exchange(await t(), accepted())),
  ], { fetchedUrls: [ENTRA.jwks] });
}
{
  const t = (claims = {}, header = {}) => token("okta", claims, header);
  const machine = { uid: undefined, sub: OKTA.claims().cid, scp: ["orders.read"], auth_time: undefined };
  add("okta: the documented key set; the org authorization server, other servers and orgs, other audiences, ID tokens, machine tokens", "issue 32: presets", setup("okta", { audiences: TWO }), [
    kc(exchange(await t(), accepted({ result: { subject: OKTA.claims().sub } }))),
    kc(exchange(await t({ iss: "https://example.okta.com" }, { typ: undefined }), refused("ERR_JWT_UNKNOWN_ISSUER", { messageContains: ["org authorization server"] }))),
    kc(exchange(await t({ iss: "https://example.okta.com/oauth2/aus1a2b3c4d5e6f7g8h9" }), refused("ERR_JWT_UNKNOWN_ISSUER", { messageExcludes: ["org authorization server"] }))),
    kc(exchange(await t({ iss: "https://other.okta.com/oauth2/default" }), refused("ERR_JWT_UNKNOWN_ISSUER"))),
    kc(exchange(await t({ aud: "api://billing" }), refused("ERR_JWT_AUDIENCE_MISMATCH"))),
    // The ID token: aud is the client ID, with nonce and at_hash, and no cid or uid.
    kc(exchange(await t({ aud: "0oacqf8qaJw56czJi0g4", cid: undefined, uid: undefined, scp: undefined, nonce: "n-0S6", at_hash: "x", idp: "00oidp" }), refused("ERR_JWT_AUDIENCE_MISMATCH"))),
    kc(exchange(await t({ cid: undefined, uid: undefined, scp: undefined }), refused("ERR_EXCHANGE_TOKEN_KIND", { messageContains: ["cid"] }))),
    kc(exchange(await t(machine), refused("ERR_EXCHANGE_TOKEN_KIND", { messageContains: ["no user is bound"] }))),
    kc(exchange(await t({ exp: NOW - 120 }), refused("ERR_JWT_EXPIRED"))),
    kc(exchange(await t({ aud: ["api://default", "api://other"] }), accepted())),
    kc(exchange(await t({}, { typ: undefined }), accepted())),
    kc(exchange(await t({}, { typ: "application/okta-internal-at+jwt" }), refused("ERR_JWT_TYPE_MISMATCH"))),
  ], { fetchedUrls: [OKTA.jwks] });
  add("okta: another custom authorization server; machine tokens with allowClientCredentials", "issue 32: presets", setup("okta", {
    options: { domain: "Login.Example.com", authorizationServerId: "aus1a2b3c4d5e6f7g8h9", audience: "https://api.example.com", allowClientCredentials: true },
  }), [
    kc(exchange(await t({ ...machine, iss: "https://login.example.com/oauth2/aus1a2b3c4d5e6f7g8h9", aud: "https://api.example.com" }), accepted({ result: { subject: OKTA.claims().cid } }))),
    kc(exchange(await t({ iss: "https://login.example.com/oauth2/default", aud: "https://api.example.com" }), refused("ERR_JWT_UNKNOWN_ISSUER"))),
  ], { fetchedUrls: ["https://login.example.com/oauth2/aus1a2b3c4d5e6f7g8h9/v1/keys"] });
}
{
  const t = (claims = {}, header = {}) => token("keycloak", claims, header);
  add("keycloak: the documented key set (its encryption key skipped); other realms, account-only and missing aud, ID tokens, the realm's algorithm", "issue 32: presets", setup("keycloak", { audiences: TWO }), [
    kc(exchange(await t(), accepted({ result: { subject: KEYCLOAK.claims().sub } }))),
    kc(exchange(await t({ iss: "https://keycloak.example.com/realms/otherrealm" }), refused("ERR_JWT_UNKNOWN_ISSUER"))),
    kc(exchange(await t({ iss: "https://keycloak.example.com/auth/realms/myrealm" }), refused("ERR_JWT_UNKNOWN_ISSUER"))),
    kc(exchange(await t({ aud: "account" }), refused("ERR_JWT_AUDIENCE_MISMATCH", { messageContains: ["Audience mapper", "azp"] }))),
    kc(exchange(await t({ aud: undefined }), refused("ERR_JWT_MISSING_CLAIM", { messageContains: ["lightweight access token"] }))),
    kc(exchange(await t({ aud: "frontend-client", typ: "ID", nonce: "n-0S6", at_hash: "x", azp: "frontend-client" }), refused("ERR_JWT_AUDIENCE_MISMATCH"))),
    kc(exchange(await t({ typ: "ID", nonce: "n-0S6" }), refused("ERR_EXCHANGE_TOKEN_KIND"))),
    kc(exchange(await sign(keys.rsa2, { ...KEYCLOAK.claims() }, { kid: "kc-enc-1" }), refused("ERR_JWT_ALGORITHM_NOT_ALLOWED"))),
    kc(exchange(await hmacToken(new Uint8Array(32), KEYCLOAK.claims(), { alg: "HS512", typ: "JWT" }, "SHA-512"), refused("ERR_JWT_ALGORITHM_NOT_ALLOWED", { messageContains: ["Default Signature Algorithm"] }))),
    kc(exchange(await t({ exp: NOW - 120 }), refused("ERR_JWT_EXPIRED"))),
    kc(exchange(await t({ aud: "orders-service" }), accepted())),
    kc(exchange(await t({}, { typ: undefined }), accepted())),
  ], { fetchedUrls: [KEYCLOAK.jwks] });
  add("keycloak: a server under a path, RS256; the encryption key is never used for signatures", "issue 32: presets", setup("keycloak", {
    options: { url: "https://Example.com/auth/", realm: "my-realm.v2", audience: "orders-service", algorithms: ["RS256"] },
    jwks: { document: { keys: [published["keycloak-enc"], published.rsa] } },
  }), [
    kc(exchange(await sign(keys.rsa, KEYCLOAK.claims({ iss: "https://example.com/auth/realms/my-realm.v2" })), accepted())),
    kc(exchange(await sign({ ...keys.rsa2, kid: "kc-enc-1" }, KEYCLOAK.claims({ iss: "https://example.com/auth/realms/my-realm.v2" })), refused("ERR_JWT_KEY_NOT_FOUND"))),
  ], { fetchedUrls: ["https://example.com/auth/realms/my-realm.v2/protocol/openid-connect/certs"] });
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
const restrictionPresets = {
  clerk: "clerk",
  auth0: "auth0",
  supabase: "supabase",
  ...Object.fromEntries(ISSUE_32.map((preset) => [preset, preset])),
  oidc: "oidcEs256",
};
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
  { preset: "workos", options: upstreams.workos.options, expect: { provider: "workos", issuer: WORKOS.issuer, jwksUri: WORKOS.jwks, algorithms: ["RS256"], accepts: 'WorkOS AuthKit session access tokens of "https://api.workos.com/user_management/client_123456789" (RS256) issued to "client_123456789"' } },
  { preset: "workos", options: { clientId: "client_01J", issuer: "https://auth.example.com", algorithms: ["ES256", "RS256", "ES256"] }, expect: { issuer: "https://auth.example.com", jwksUri: "https://api.workos.com/sso/jwks/client_01J", algorithms: ["ES256", "RS256"] } },
  { preset: "firebase", options: upstreams.firebase.options, expect: { provider: "firebase", issuer: "https://securetoken.google.com/my-project-1234", jwksUri: FIREBASE.jwks, algorithms: ["RS256"], accepts: 'Firebase Authentication ID tokens (RS256) of the project "my-project-1234"; not session cookies, not tenant users' } },
  { preset: "firebase", options: { projectId: "my-project-1234", allowAnonymous: true }, expect: { accepts: 'Firebase Authentication ID tokens (RS256) of the project "my-project-1234", anonymous users included; not session cookies, not tenant users' } },
  { preset: "cognito", options: upstreams.cognito.options, expect: { provider: "cognito", issuer: COGNITO.issuer, jwksUri: `${COGNITO.issuer}/.well-known/jwks.json`, algorithms: ["RS256"], accepts: 'Amazon Cognito access tokens (RS256) of the user pool "us-east-1_EXAMPLE" whose client_id is "1example23456789"; not ID tokens' } },
  { preset: "cognito", options: { region: "eu-west-1", userPoolId: "eu-west-1_AbC", clientId: ["a1", "b2"], updatedIssuer: true }, expect: { issuer: "https://issuer-cognito-idp.eu-west-1.amazonaws.com/eu-west-1_AbC", jwksUri: "https://issuer-cognito-idp.eu-west-1.amazonaws.com/eu-west-1_AbC/.well-known/jwks.json", accepts: 'Amazon Cognito access tokens (RS256) of the user pool "eu-west-1_AbC" whose client_id is "a1" or "b2"; not ID tokens' } },
  { preset: "entra", options: upstreams.entra.options, expect: { provider: "entra", issuer: ENTRA.issuer, jwksUri: ENTRA.jwks, algorithms: ["RS256"], accepts: 'Microsoft Entra ID v2.0 access tokens (RS256) of the tenant "aaaabbbb-0000-cccc-1111-dddd2222eeee" for the API "11112222-bbbb-3333-cccc-4444dddd5555"; not v1.0 tokens, not ID tokens' } },
  { preset: "entra", options: { tenantId: "AAAABBBB-0000-CCCC-1111-DDDD2222EEEE", audience: ENTRA.audience }, expect: { issuer: ENTRA.issuer } },
  { preset: "okta", options: upstreams.okta.options, expect: { provider: "okta", issuer: "https://example.okta.com/oauth2/default", jwksUri: OKTA.jwks, algorithms: ["RS256"], accepts: 'Okta access tokens (RS256) of the authorization server "default" whose aud is "api://default"; not the org authorization server\'s, not ID tokens' } },
  { preset: "okta", options: { domain: "id.example.com", authorizationServerId: "aus1a2b3c4d5e6f7g8h9", audience: "a" }, expect: { issuer: "https://id.example.com/oauth2/aus1a2b3c4d5e6f7g8h9", jwksUri: "https://id.example.com/oauth2/aus1a2b3c4d5e6f7g8h9/v1/keys" } },
  { preset: "keycloak", options: upstreams.keycloak.options, expect: { provider: "keycloak", issuer: "https://keycloak.example.com/realms/myrealm", jwksUri: KEYCLOAK.jwks, algorithms: ["ES256"], accepts: 'Keycloak access tokens of the realm "myrealm" (ES256) whose aud includes "orders-service"' } },
  ...[
    ["https://keycloak.example.com/", "https://keycloak.example.com"],
    ["HTTPS://KC.Example.com:443/auth", "https://kc.example.com/auth"],
    ["https://kc.example.com:8443/id/auth/", "https://kc.example.com:8443/id/auth"],
    ["http://localhost:8080", "http://localhost:8080"],
  ].map(([url, root]) => ({ preset: "keycloak", options: { url, realm: "r", audience: "s", algorithms: ["RS256"] }, expect: { issuer: `${root}/realms/r`, jwksUri: `${root}/realms/r/protocol/openid-connect/certs` } })),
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
  // Issue 32: every required option fails at construction, saying what to pass.
  { preset: "workos", options: {}, error: "options.clientId must be your WorkOS client ID" },
  { preset: "workos", options: { clientId: "https://api.workos.com/sso/jwks/client_1", issuer: "i", algorithms: ["RS256"] }, error: "options.clientId must be your WorkOS client ID" },
  { preset: "workos", options: { clientId: "client_1", algorithms: ["RS256"] }, error: "options.issuer is required" },
  { preset: "workos", options: { clientId: "client_1", issuer: "https://api.workos.com/user_management/client_1" }, error: "WorkOS does not document" },
  { preset: "workos", options: { clientId: "client_1", issuer: "i", algorithms: ["HS256"] }, error: "HMAC" },
  { preset: "workos", options: { clientId: "client_1", issuer: "i", algorithms: ["RS256"], audience: "x" }, error: "compares their client_id" },
  { preset: "firebase", options: {}, error: "options.projectId must be your Firebase project ID" },
  { preset: "firebase", options: { projectId: "https://my-project-1234.firebaseapp.com" }, error: "options.projectId must be your Firebase project ID" },
  { preset: "firebase", options: { projectId: ".." }, error: "options.projectId must be your Firebase project ID" },
  { preset: "firebase", options: { projectId: "p", tenantId: "tenant2-m6tyz" }, error: "Identity Platform tenants are not supported" },
  { preset: "firebase", options: { projectId: "p", allowAnonymous: 1 }, error: "true or false" },
  { preset: "cognito", options: {}, error: "options.region must be the AWS Region" },
  { preset: "cognito", options: { region: "us-east-1", clientId: "c" }, error: "options.userPoolId must be your user pool ID" },
  { preset: "cognito", options: { region: "us-east-1", userPoolId: "us-east-1_EXAMPLE/x", clientId: "c" }, error: "options.userPoolId must be your user pool ID" },
  { preset: "cognito", options: { region: "us-east-1.evil.example/", userPoolId: "us-east-1_EXAMPLE", clientId: "c" }, error: "options.region must be the AWS Region" },
  { preset: "cognito", options: { region: "us-east-1", userPoolId: "us-east-1_EXAMPLE" }, error: "options.clientId is required" },
  { preset: "cognito", options: { region: "us-east-1", userPoolId: "us-east-1_EXAMPLE", clientId: [] }, error: "options.clientId is required" },
  { preset: "cognito", options: { region: "us-east-1", userPoolId: "us-east-1_EXAMPLE", clientId: "c", audience: "c" }, error: "client_id, not aud" },
  { preset: "entra", options: { audience: "11112222-bbbb-3333-cccc-4444dddd5555" }, error: "options.tenantId must be your Directory (tenant) ID" },
  ...["common", "organizations", "consumers", "contoso.onmicrosoft.com", "aaaabbbb-0000-cccc-1111-dddd2222eeeex", "{aaaabbbb-0000-cccc-1111-dddd2222eeee}"].map((tenantId) => ({
    preset: "entra",
    options: { tenantId, audience: "11112222-bbbb-3333-cccc-4444dddd5555" },
    error: '"common", "organizations" and "consumers" are not tenants',
  })),
  { preset: "entra", options: { tenantId: "aaaabbbb-0000-cccc-1111-dddd2222eeee", audience: "api://orders" }, error: "options.audience must be your API's Application (client) ID" },
  { preset: "entra", options: { tenantId: "aaaabbbb-0000-cccc-1111-dddd2222eeee", clientId: "x" }, error: "pass your API's Application (client) ID as audience" },
  { preset: "entra", options: { tenant: "x" }, error: "did you mean tenantId" },
  { preset: "okta", options: { audience: "api://default" }, error: "options.domain must be your Okta domain" },
  { preset: "okta", options: { domain: "https://example.okta.com", audience: "api://default" }, error: "without https://" },
  { preset: "okta", options: { domain: "example.okta.com", authorizationServerId: "default/v1", audience: "api://default" }, error: "options.authorizationServerId must be the ID of your custom authorization server" },
  { preset: "okta", options: { domain: "example.okta.com", authorizationServerId: "", audience: "api://default" }, error: "options.authorizationServerId must be the ID of your custom authorization server" },
  { preset: "okta", options: { domain: "example.okta.com" }, error: "options.audience is required" },
  { preset: "okta", options: { domain: "example.okta.com", audience: "a", issuer: "https://example.okta.com" }, error: "the issuer is https://<domain>/oauth2/<authorizationServerId>" },
  { preset: "keycloak", options: { realm: "r", audience: "s", algorithms: ["RS256"] }, error: "options.url must be your Keycloak server's URL" },
  ...["https://kc.example.com/a/../b", "https://kc.example.com/a//b", "https://kc.example.com/a?x=1", "https://kc.example.com/a%20b", "https://kc.example.com/#f", "https://kc.example.com\\auth"].map((url) => ({
    preset: "keycloak",
    options: { url, realm: "r", audience: "s", algorithms: ["RS256"] },
    error: "options.url must be your Keycloak server's URL",
  })),
  { preset: "keycloak", options: { url: "http://kc.example.com", realm: "r", audience: "s", algorithms: ["RS256"] }, error: "https" },
  { preset: "keycloak", options: { url: "https://kc.example.com", realm: "my realm", audience: "s", algorithms: ["RS256"] }, error: "use the oidc preset" },
  { preset: "keycloak", options: { url: "https://kc.example.com", realm: "r", audience: "account", algorithms: ["RS256"] }, error: "Account Console" },
  { preset: "keycloak", options: { url: "https://kc.example.com", realm: "r", audience: "", algorithms: ["RS256"] }, error: "options.audience is required" },
  { preset: "keycloak", options: { url: "https://kc.example.com", realm: "r", audience: "s" }, error: "Default Signature Algorithm" },
  { preset: "keycloak", options: { url: "https://kc.example.com", realm: "r", audience: "s", algorithms: ["RS256"], serverUrl: "x" }, error: "did you mean url?" },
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
  client_id: "checked",
  "nonce, at_hash, c_hash, s_hash": "refused",
  jti: "ignored",
  auth_time: "checked",
  "acr, amr": "ignored",
};

const about = [
  "Token-exchange cases shared by the TypeScript tests (packages/latticegate/test/exchange-cases.test.ts) and the Rust",
  "tests (crates/tower/tests/exchange_cases.rs); generated by generate.mjs, which says how. Each case names the test it",
  "came from. A setup builds an exchange (preset and options, audiences, policies; jwks is what the provider's JWK Set URL",
  "answers: key names of `keys`, a document, a text or a status); steps run on it in order, at the clock `now`.",
  "Provider tokens are stored in parts, in `tokens`, so that secret scanners do not take them for leaked credentials:",
  "`{{jws:<index>}}` in any string stands for base64url(header) + \".\" + base64url(payload) + \".\" + signature of that",
  "entry (header and payload are UTF-8 JSON texts; headerSegmentHex or payloadSegmentHex give a segment's characters",
  "in hex instead, for a segment that is not canonical base64url). Readers put the tokens back before running a case.",
];
const original = { about, version: 1, now: NOW, edge: EDGE, keys: published, restrictingClaims, presets, config, exchangeConfig, cases };

// Every compact JWS goes to the table; see the header of this file.
const stored = [];
const storedIndex = new Map();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
/** A segment as the table keeps it: the JSON text it encodes, or the hex of its characters if it is not canonical. */
function part(name, segment) {
  const bytes = Buffer.from(segment, "base64url");
  let text;
  try {
    text = textDecoder.decode(bytes);
  } catch {
    text = undefined;
  }
  const canonical = text !== undefined && bytes.toString("base64url") === segment && Buffer.from(text, "utf8").equals(bytes);
  return canonical ? { [name]: text } : { [`${name}SegmentHex`]: Buffer.from(segment, "latin1").toString("hex") };
}
function store(token) {
  if (!storedIndex.has(token)) {
    const [header = "", payload = "", signature = ""] = token.split(".");
    storedIndex.set(token, stored.length);
    stored.push({ ...part("header", header), ...part("payload", payload), signature });
  }
  return storedIndex.get(token);
}
function replaceTokens(value) {
  if (typeof value === "string") {
    if (/\{\{jws:\d+\}\}/.test(value)) throw new Error(`a case string contains a placeholder: ${value.slice(0, 80)}`);
    let text = value;
    for (let found = driver.findCompactJws(text); found !== undefined; found = driver.findCompactJws(text)) {
      text = `${text.slice(0, found.start)}${driver.placeholder(store(text.slice(found.start, found.end)))}${text.slice(found.end)}`;
    }
    return text;
  }
  if (Array.isArray(value)) return value.map(replaceTokens);
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(
      Object.entries(value).map(([key, inner]) => {
        if (driver.findCompactJws(key) !== undefined) throw new Error(`a member name holds a compact JWS: ${key.slice(0, 80)}`);
        return [key, replaceTokens(inner)];
      }),
    );
  }
  return value;
}
const { about: _about, version, ...body } = replaceTokens(original);
const file = { about, version, tokens: stored, ...body };
// Byte for byte: every token and the whole file rebuild from the stored form.
for (const [token, index] of storedIndex) {
  if (driver.rebuildToken(stored[index]) !== token) throw new Error(`token ${index} does not rebuild from its parts`);
}
if (JSON.stringify(driver.resolveCaseFile(structuredClone(file))) !== JSON.stringify(original)) {
  throw new Error("the stored file does not rebuild to the original cases");
}
for (const text of driver.stringsOf(file)) {
  if (driver.findCompactJws(text) !== undefined) throw new Error(`a compact JWS is left in the file: ${text.slice(0, 80)}`);
}
const out = join(here, "cases.json");
writeFileSync(out, `${JSON.stringify(file, null, 1)}\n`);
console.log(
  `wrote ${out}: ${cases.length} cases, ${cases.reduce((n, c) => n + c.steps.length, 0)} steps, ${stored.length} tokens stored in parts`,
);
