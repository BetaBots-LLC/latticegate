// Fixtures for the token-exchange tests: fake identity providers whose keys
// are made with WebCrypto (RSA, P-256, Ed25519), a JWK Set endpoint with a
// call counter, and a signer for provider tokens with any header and claims.
// Nothing here touches the network.

import { createPublicKey } from "node:crypto";
import { jwk, type PrivateJwk } from "../dist/node.js";

/** The exchange's clock in these tests (the start of the test file, in whole seconds), so tokens are fresh for verifiers on the real clock too. */
export const NOW_MS = Math.floor(Date.now() / 1000) * 1000;
export const NOW = NOW_MS / 1000;

export const b64 = (value: unknown): string =>
  Buffer.from(typeof value === "string" ? value : JSON.stringify(value)).toString("base64url");
export const bytes64 = (value: Uint8Array | ArrayBuffer): string =>
  Buffer.from(value instanceof ArrayBuffer ? new Uint8Array(value) : value).toString("base64url");

export type Alg = "RS256" | "ES256" | "EdDSA";

export interface ProviderKey {
  readonly alg: Alg;
  readonly kid: string;
  readonly privateKey: CryptoKey;
  readonly publicKey: CryptoKey;
  /** The public JWK as a provider publishes it. */
  readonly jwk: Record<string, unknown>;
}

/** A key pair for `alg` (RSA 2048 by default, or `bits`; P-256, or `curve`), with a published JWK. */
export async function providerKey(
  alg: Alg,
  kid: string,
  options: { bits?: number; curve?: "P-256" | "P-384" | "P-521" } = {},
): Promise<ProviderKey> {
  let pair: CryptoKeyPair;
  if (alg === "RS256") {
    pair = (await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: options.bits ?? 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
  } else if (alg === "ES256") {
    pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: options.curve ?? "P-256" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
  } else {
    pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  }
  const exported = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as Record<string, unknown>;
  const published: Record<string, unknown> = { kid, use: "sig", alg };
  for (const name of ["kty", "n", "e", "crv", "x", "y"])
    if (exported[name] !== undefined) published[name] = exported[name];
  if (alg === "ES256" && options.curve !== undefined && options.curve !== "P-256") published.alg = "ES256";
  return { alg, kid, privateKey: pair.privateKey, publicKey: pair.publicKey, jwk: published };
}

/** Signs `claims` with `key` as a compact JWS; `header` adds to or replaces `{ alg, kid, typ: "JWT" }`. */
export async function sign(
  key: ProviderKey,
  claims: Record<string, unknown> | string,
  header: Record<string, unknown> = {},
): Promise<string> {
  const h = b64({ alg: key.alg, kid: key.kid, typ: "JWT", ...header });
  const p = b64(claims);
  return `${h}.${p}.${await signature(key, `${h}.${p}`)}`;
}

/** The base64url signature of `input` with `key` (ECDSA in the raw r||s form JWS uses). */
export async function signature(key: ProviderKey, input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const algorithm =
    key.alg === "RS256"
      ? { name: "RSASSA-PKCS1-v1_5" }
      : key.alg === "ES256"
        ? { name: "ECDSA", hash: "SHA-256" }
        : { name: "Ed25519" };
  return bytes64(await crypto.subtle.sign(algorithm, key.privateKey, data));
}

/** An HS256 (or HS384/HS512) token whose HMAC key is `secret`. */
export async function hmacToken(
  secret: Uint8Array,
  claims: Record<string, unknown>,
  header: Record<string, unknown>,
  hash: "SHA-256" | "SHA-384" | "SHA-512" = "SHA-256",
): Promise<string> {
  const key = await crypto.subtle.importKey("raw", new Uint8Array(secret), { name: "HMAC", hash }, false, ["sign"]);
  const h = b64(header);
  const p = b64(claims);
  return `${h}.${p}.${bytes64(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${h}.${p}`)))}`;
}

/** Every common encoding of an RSA public key, as bytes an HMAC-confused verifier might use as the secret. */
export async function publicKeyEncodings(key: ProviderKey): Promise<Record<string, Uint8Array>> {
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", key.publicKey));
  const node = createPublicKey({ key: Buffer.from(spki), format: "der", type: "spki" });
  const pemSpki = node.export({ type: "spki", format: "pem" }).toString();
  const encoder = new TextEncoder();
  const out: Record<string, Uint8Array> = {
    "PEM (SPKI)": encoder.encode(pemSpki),
    "PEM (SPKI) without the final newline": encoder.encode(pemSpki.trimEnd()),
    "DER (SPKI)": spki,
    "JWK JSON": encoder.encode(JSON.stringify(key.jwk)),
    "JWK Set JSON": encoder.encode(JSON.stringify({ keys: [key.jwk] })),
  };
  if (key.alg === "RS256") {
    out["PEM (PKCS#1)"] = encoder.encode(node.export({ type: "pkcs1", format: "pem" }).toString());
    out["DER (PKCS#1)"] = new Uint8Array(node.export({ type: "pkcs1", format: "der" }));
    out["modulus bytes"] = new Uint8Array(Buffer.from(String(key.jwk.n), "base64url"));
    out["modulus base64url text"] = encoder.encode(String(key.jwk.n));
  }
  return out;
}

/** A fake provider: serves `keys` (or `document`) at any URL, counting fetches and recording URLs. */
export function fakeJwks(keys: readonly ProviderKey[] | (() => unknown)) {
  const state = {
    calls: 0,
    urls: [] as string[],
    /** Replaces the answer (for outages, refusals). */
    answer: undefined as (() => Response | Promise<Response>) | undefined,
  };
  const document = () => (typeof keys === "function" ? keys() : { keys: keys.map((k) => k.jwk) });
  const fetch = async (url: string, _init: RequestInit): Promise<Response> => {
    state.calls += 1;
    state.urls.push(url);
    if (state.answer !== undefined) return state.answer();
    return Response.json(document());
  };
  return Object.assign(state, { fetch });
}

/** A fresh ML-DSA signing key for the exchange (shared across tests: key generation costs a millisecond). */
let exchangeKey: Promise<PrivateJwk> | undefined;
export const mintingKey = (): Promise<PrivateJwk> => {
  exchangeKey ??= jwk.generate("ML-DSA-65");
  return exchangeKey;
};

/** Standard claims of each provider's accepted token, at {@link NOW}. */
export const CLERK = {
  frontendApi: "https://clerk.example.com",
  party: "https://app.example.com",
  claims: (extra: Record<string, unknown> = {}) => ({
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
export const AUTH0 = {
  domain: "example.us.auth0.com",
  audience: "https://api.example.com",
  claims: (extra: Record<string, unknown> = {}) => ({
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
export const SUPABASE = {
  projectUrl: "https://abcdefghijklmnopqrst.supabase.co",
  claims: (extra: Record<string, unknown> = {}) => ({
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
