// latticegate/exchange and the kit's factories, hardened after review
// (findings F5, F6, F7): what mapClaims and a scopes function return is
// checked after serialisation; every factory copies its options at creation;
// Ed25519 keys of small order or with a non-canonical encoding, and P-256
// points off the curve, are never imported. Also the classical verifier's
// limits that no earlier test pinned down (several keys and no kid, RSA
// modulus bounds and encoding, set size, aud array size, keys of an algorithm
// the preset does not allow, a byte order mark).

import { describe, expect, it } from "vitest";
import { createAuthenticator } from "../dist/auth.js";
import { ed25519KeyProblem, importClassicalKey, onP256 } from "../dist/classical.js";
import { auth0, clerk, createTokenExchange, oidc, type TokenExchangeOptions } from "../dist/exchange.js";
import { createIssuer } from "../dist/issuer.js";
import { createRemoteJwkSet } from "../dist/jwks.js";
import { jwk, jwt } from "../dist/node.js";
import {
  AUTH0,
  b64,
  CLERK,
  fakeJwks,
  mintingKey,
  NOW,
  NOW_MS,
  type ProviderKey,
  providerKey,
  sign,
  signature,
} from "./exchange-helpers.js";
import { rejects } from "./kit-helpers.js";

const EDGE = "https://edge.example.com";
const rsa = providerKey("RS256", "ins_rsa");
const rsa2 = providerKey("RS256", "ins_rsa_2");
const ec = providerKey("ES256", "ec_1");

async function clerkExchange(published: ProviderKey[] | (() => unknown), options: Partial<TokenExchangeOptions> = {}) {
  return createTokenExchange({
    upstream: clerk({ frontendApi: CLERK.frontendApi, authorizedParties: [CLERK.party] }),
    issuer: EDGE,
    key: await mintingKey(),
    audiences: ["orders-api"],
    fetch: fakeJwks(published).fetch,
    now: () => NOW_MS,
    ...options,
  });
}

const payload = (token: string) =>
  JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString()) as Record<string, unknown>;

describe("F5: mapClaims and scopes results are checked after serialisation", () => {
  it("an object with toJSON, or a Proxy, cannot slip an owned claim past the check", async () => {
    const key = await rsa;
    const injected = { scope: "admin:all", jti: "fixed", cnf: { jkt: "x" }, act: { sub: "x" } };
    const tricks = [
      () => ({ toJSON: () => injected }),
      () => new Proxy({}, { get: (_target, name) => (name === "toJSON" ? () => injected : undefined) }),
      () => ({ toJSON: () => [1] }),
      () => ({ toJSON: () => "scope" }),
    ];
    for (const trick of tricks) {
      const exchange = await clerkExchange([key], { mapClaims: trick as never });
      await rejects(exchange.exchange(await sign(key, CLERK.claims())), "ERR_CONFIGURATION");
    }
    // A toJSON that serialises to allowed claims is used as serialised.
    const fine = await clerkExchange([key], { mapClaims: () => ({ toJSON: () => ({ org: "acme" }) }) as never });
    expect(payload((await fine.exchange(await sign(key, CLERK.claims()))).accessToken).org).toBe("acme");
  });

  it("a scopes function's result must serialise to scope names; anything else refuses the subject", async () => {
    const key = await rsa;
    for (const result of [["has space"], "orders:read", { toJSON: () => ["orders:read", 'a"b'] }, [1]]) {
      const exchange = await clerkExchange([key], { scopes: () => result as never });
      await rejects(
        exchange.exchange(await sign(key, CLERK.claims()), { scope: "orders:read" }),
        "ERR_EXCHANGE_DENIED",
      );
    }
    const viaJson = await clerkExchange([key], { scopes: () => ({ toJSON: () => ["orders:read"] }) as never });
    expect((await viaJson.exchange(await sign(key, CLERK.claims()), { scope: "orders:read" })).scope).toBe(
      "orders:read",
    );
  });
});

describe("F6: every factory copies its options at creation", () => {
  it("createTokenExchange: audiences, the key and previousKeys", async () => {
    const key = await rsa;
    const audiences = ["orders-api", "billing-api"];
    const signing = { ...(await mintingKey()) };
    const previous = [await jwk.toPublic(await jwk.generate())];
    const exchange = createTokenExchange({
      upstream: auth0({ domain: AUTH0.domain, audience: AUTH0.audience }),
      issuer: EDGE,
      key: signing,
      audiences,
      previousKeys: previous,
      fetch: fakeJwks([key]).fetch,
      now: () => NOW_MS,
    });
    audiences.push("admin-api");
    (signing as { priv: string }).priv = "A".repeat(43);
    previous.push(await jwk.toPublic(await jwk.generate()));
    expect(exchange.audiences).toEqual(["orders-api", "billing-api"]);
    expect(Object.isFrozen(exchange.audiences)).toBe(true);
    const token = await sign(key, AUTH0.claims());
    await rejects(exchange.exchange(token, { audience: "admin-api" }), "ERR_EXCHANGE_TARGET");
    const set = await exchange.jwks();
    expect(set.keys).toHaveLength(2);
    for (const audience of ["orders-api", "billing-api"]) {
      const minted = await exchange.exchange(token, { audience });
      await jwt.verify(minted.accessToken, set, {
        algorithms: ["ML-DSA-65"],
        issuer: EDGE,
        audience,
        currentDate: new Date(NOW_MS),
      });
    }
  });

  it("createIssuer: expiresIn and nextKeys", async () => {
    const options = {
      issuer: "https://id.example.com",
      key: await jwk.generate(),
      audience: "orders-api",
      expiresIn: 60,
      nextKeys: [await jwk.toPublic(await jwk.generate())],
    };
    const pending = createIssuer(options);
    options.nextKeys.push(await jwk.toPublic(await jwk.generate())); // while the key is being checked
    const issuer = await pending;
    options.expiresIn = 86_400;
    const claims = payload(await issuer.sign({ sub: "a" }));
    expect((claims.exp as number) - (claims.iat as number)).toBe(60);
    expect((await issuer.jwks()).keys).toHaveLength(2);
  });

  it("createAuthenticator: static keys", async () => {
    const real = await jwk.generate();
    const attacker = await jwk.generate();
    const set = { keys: [await jwk.toPublic(real)] };
    const auth = createAuthenticator({ issuer: "https://id.example.com", audience: "orders-api", keys: set as never });
    set.keys.push(await jwk.toPublic(attacker));
    const forged = await jwt.sign({ iss: "https://id.example.com", aud: "orders-api", sub: "x" }, attacker, {
      type: "at+jwt",
    });
    await rejects(auth.authenticate({ authorization: `Bearer ${forged}` }), "ERR_JWT_KEY_NOT_FOUND");
  });

  it("createRemoteJwkSet: the fetch option", async () => {
    const issuer = await createIssuer({ issuer: "https://id.example.com", key: await jwk.generate(), audience: "a" });
    let used = "original";
    const options = {
      fetch: async () => {
        used = "original";
        return issuer.jwksResponse();
      },
    };
    const keys = createRemoteJwkSet("https://id.example.com/jwks", options);
    options.fetch = async () => {
      used = "replaced";
      return issuer.jwksResponse();
    };
    await keys.current();
    expect(used).toBe("original");
  });
});

describe("F7: Ed25519 keys of small order or non-canonical, and P-256 points off the curve, are never imported", () => {
  // The eight points of small order (libsodium's blocklist) and non-canonical encodings of them (y + p).
  const SMALL_ORDER = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  ];
  const NON_CANONICAL = [
    "0100000000000000000000000000000000000000000000000000000000000080", // identity with the sign bit
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p + 1
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = 2^255 - 1
  ];
  const jwkOf = (hex: string, kid: string) => ({
    kty: "OKP",
    crv: "Ed25519",
    x: Buffer.from(hex, "hex").toString("base64url"),
    kid,
    alg: "EdDSA",
  });

  it("every small-order and non-canonical encoding is refused; real keys are not", async () => {
    for (const hex of [...SMALL_ORDER, ...NON_CANONICAL]) {
      expect(ed25519KeyProblem(Uint8Array.from(Buffer.from(hex, "hex"))), hex).toMatch(/small order|non-canonical/);
      expect(typeof (await importClassicalKey(jwkOf(hex, "k"), ["EdDSA"])), hex).toBe("string");
    }
    for (let i = 0; i < 20; i++) {
      const key = await providerKey("EdDSA", `real-${i}`);
      const x = Uint8Array.from(Buffer.from(String(key.jwk.x), "base64url"));
      expect(ed25519KeyProblem(x)).toBeUndefined();
    }
  });

  it("a token with R = identity, S = 0 under a small-order key is refused (it verifies on some runtimes' WebCrypto)", async () => {
    const identity = SMALL_ORDER[0] as string;
    const exchange = createTokenExchange({
      upstream: oidc({
        issuer: "https://idp.example.com",
        jwksUri: "https://idp.example.com/jwks",
        algorithms: ["EdDSA"],
        audience: "api://orders",
      }),
      issuer: EDGE,
      key: await mintingKey(),
      audiences: ["orders-api"],
      fetch: fakeJwks(() => ({ keys: SMALL_ORDER.map((hex, i) => jwkOf(hex, `small-${i}`)) })).fetch,
      now: () => NOW_MS,
    });
    const h = b64({ alg: "EdDSA", kid: "small-0", typ: "at+jwt" });
    const p = b64({ iss: "https://idp.example.com", sub: "anyone", aud: "api://orders", iat: NOW, exp: NOW + 600 });
    const forged = `${h}.${p}.${Buffer.concat([Buffer.from(identity, "hex"), Buffer.alloc(32)]).toString("base64url")}`;
    const error = await rejects(exchange.exchange(forged), "ERR_JWKS_INVALID");
    expect(error.message).toContain("small order");
  });

  it("a P-256 key off the curve is refused at import", async () => {
    const one = Buffer.alloc(32);
    one[31] = 1;
    expect(onP256(one, one)).toBe(false);
    const p = Buffer.from("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", "hex");
    const key = await ec;
    const x = Buffer.from(String(key.jwk.x), "base64url");
    const y = Buffer.from(String(key.jwk.y), "base64url");
    expect(onP256(x, y)).toBe(true);
    expect(onP256(p, y)).toBe(false); // a coordinate not below p
    const result = await importClassicalKey(
      { kty: "EC", crv: "P-256", x: one.toString("base64url"), y: one.toString("base64url") },
      ["ES256"],
    );
    expect(result).toBe("a P-256 key that is not a point of the curve");
  });
});

describe("the classical verifier's limits", () => {
  it("a token without kid when the provider has several keys of its algorithm is ambiguous", async () => {
    const exchange = await clerkExchange([await rsa, await rsa2]);
    await rejects(
      exchange.exchange(await sign(await rsa, CLERK.claims(), { kid: undefined })),
      "ERR_JWT_AMBIGUOUS_KEY",
    );
    const single = await clerkExchange([await rsa]);
    await single.exchange(await sign(await rsa, CLERK.claims(), { kid: undefined }));
  });

  it("RSA moduli over 8192 bits or with a leading zero byte are skipped", async () => {
    const key = await rsa;
    const n = Buffer.from(String(key.jwk.n), "base64url");
    const huge = Buffer.concat([Buffer.from([0x80]), Buffer.alloc(1024, 0xab)]); // 8200 bits
    const big = await clerkExchange(() => ({ keys: [{ ...key.jwk, n: huge.toString("base64url") }] }));
    expect((await rejects(big.exchange(await sign(key, CLERK.claims())), "ERR_JWKS_INVALID")).message).toContain(
      "8200 bits",
    );
    const padded = await clerkExchange(() => ({
      keys: [{ ...key.jwk, n: Buffer.concat([Buffer.alloc(1), n]).toString("base64url") }],
    }));
    expect((await rejects(padded.exchange(await sign(key, CLERK.claims())), "ERR_JWKS_INVALID")).message).toContain(
      "leading zero",
    );
  });

  it("a provider set of more than 32 keys is refused", async () => {
    const key = await rsa;
    const exchange = await clerkExchange(() => ({
      keys: Array.from({ length: 33 }, (_, i) => ({ ...key.jwk, kid: `k${i}` })),
    }));
    expect((await rejects(exchange.exchange(await sign(key, CLERK.claims())), "ERR_JWKS_INVALID")).message).toContain(
      "33 keys",
    );
  });

  it("an aud array of more than 64 entries is refused", async () => {
    const key = await rsa;
    const exchange = createTokenExchange({
      upstream: auth0({ domain: AUTH0.domain, audience: AUTH0.audience }),
      issuer: EDGE,
      key: await mintingKey(),
      audiences: ["orders-api"],
      fetch: fakeJwks([key]).fetch,
      now: () => NOW_MS,
    });
    const many = [...Array.from({ length: 64 }, (_, i) => `x${i}`), AUTH0.audience];
    await rejects(exchange.exchange(await sign(key, AUTH0.claims({ aud: many }))), "ERR_JWT_INVALID_CLAIM");
    await exchange.exchange(await sign(key, AUTH0.claims({ aud: many.slice(1) })));
  });

  it("keys of an algorithm the preset does not allow are skipped", async () => {
    const exchange = await clerkExchange([await ec]);
    const error = await rejects(exchange.exchange(await sign(await rsa, CLERK.claims())), "ERR_JWKS_INVALID");
    expect(error.message).toContain("may not use");
  });

  it("a header or payload with a byte order mark is refused", async () => {
    const key = await rsa;
    const exchange = await clerkExchange([key]);
    const bom = Buffer.from([0xef, 0xbb, 0xbf]);
    const h = Buffer.concat([bom, Buffer.from(JSON.stringify({ alg: "RS256", kid: "ins_rsa" }))]).toString("base64url");
    const p = b64(CLERK.claims());
    await rejects(exchange.exchange(`${h}.${p}.${await signature(key, `${h}.${p}`)}`), "ERR_JWT_MALFORMED");
    const h2 = b64({ alg: "RS256", kid: "ins_rsa" });
    const p2 = Buffer.concat([bom, Buffer.from(JSON.stringify(CLERK.claims()))]).toString("base64url");
    await rejects(exchange.exchange(`${h2}.${p2}.${await signature(key, `${h2}.${p2}`)}`), "ERR_JWT_MALFORMED");
  });
});
