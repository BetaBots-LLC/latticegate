// latticegate/issuer: issuing tokens, publishing keys, and the rotation
// procedure of the README, end to end through a remote JWK Set.

import { describe, expect, it } from "vitest";
import { createIssuer, jwksHeaders } from "../dist/issuer.js";
import { jwk, jwt, LatticegateError } from "../dist/node.js";
import { AUDIENCE, fixture, ISSUER, rejects } from "./kit-helpers.js";

const decode = (token: string) => {
  const [h = "", p = ""] = token.split(".");
  return {
    header: JSON.parse(Buffer.from(h, "base64url").toString()),
    claims: JSON.parse(Buffer.from(p, "base64url").toString()),
  };
};

describe("createIssuer", () => {
  it("takes the private JWK as an object or as its JSON text (an environment variable)", async () => {
    const key = await jwk.generate("ML-DSA-65");
    for (const given of [key, JSON.stringify(key)]) {
      const issuer = await createIssuer({ issuer: ISSUER, key: given, audience: AUDIENCE });
      expect(issuer.keyId).toBe(key.kid);
      expect(issuer.keyId).toBe(await jwk.thumbprint(key));
      expect(issuer.algorithm).toBe("ML-DSA-65");
      expect(issuer.publicKey).toEqual(await jwk.toPublic(key));
      expect(issuer.publicKey).not.toHaveProperty("priv");
      expect(JSON.stringify(issuer)).not.toContain(key.priv);
    }
  });

  it("issues RFC 9068-shaped access tokens: typ at+jwt, its own iss, aud, iat, five-minute exp, random jti", async () => {
    const issuer = await createIssuer({
      issuer: ISSUER,
      key: await jwk.generate(),
      audience: AUDIENCE,
    });
    const one = decode(await issuer.sign({ sub: "alice", scope: "orders:read" }));
    const two = decode(await issuer.sign({ sub: "alice", scope: "orders:read" }));
    expect(one.header).toEqual({ alg: "ML-DSA-65", kid: issuer.keyId, typ: "at+jwt" });
    expect(one.claims).toMatchObject({ iss: ISSUER, aud: AUDIENCE, sub: "alice", scope: "orders:read" });
    expect(one.claims.exp - one.claims.iat).toBe(300);
    expect(one.claims.jti).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(one.claims.jti).not.toBe(two.claims.jti);
  });

  it("lets claims choose jti, and options the lifetime and the time of issue", async () => {
    const issuer = await createIssuer({
      issuer: ISSUER,
      audience: ["billing", "a"],
      key: await jwk.generate(),
      expiresIn: 120,
    });
    expect(decode(await issuer.sign({ jti: "fixed" })).claims).toMatchObject({ aud: ["billing", "a"], jti: "fixed" });
    const short = decode(await issuer.sign({})).claims;
    expect(short.exp - short.iat).toBe(120);
    const custom = decode(await issuer.sign({}, { expiresIn: 30 })).claims;
    expect(custom.exp - custom.iat).toBe(30);
    const dated = decode(await issuer.sign({}, { currentDate: new Date(1_000_000_000_000) })).claims;
    expect(dated.iat).toBe(1_000_000_000);
    const typed = await createIssuer({
      issuer: ISSUER,
      key: await jwk.generate(),
      type: "JWT",
      audience: "a",
    });
    expect(decode(await typed.sign({})).header.typ).toBe("JWT");
  });

  it("owns the time claims: exp, iat and nbf from the caller are refused; iat is always set (finding F4)", async () => {
    const issuer = await createIssuer({
      issuer: ISSUER,
      key: await jwk.generate(),
      audience: AUDIENCE,
    });
    for (const claims of [
      { sub: "u", exp: 4_102_444_800 },
      { sub: "u", iat: 0, exp: 4_102_444_800 },
      { sub: "u", exp: "4102444800" },
      { sub: "u", nbf: 0 },
      { sub: "u", iat: 4_102_444_700 },
    ]) {
      const error = await rejects(issuer.sign(claims as never), "ERR_INVALID_ARGUMENT");
      expect(error.message).toContain("use the expiresIn option (seconds, at most 86400)");
    }
    const longest = decode(await issuer.sign({ sub: "u" }, { expiresIn: 86_400 })).claims;
    expect(longest.exp - longest.iat).toBe(86_400);
    expect(Math.abs(longest.iat - Date.now() / 1000)).toBeLessThan(5);
    await rejects(issuer.sign({ sub: "u" }, { expiresIn: 86_401 }), "ERR_INVALID_ARGUMENT");
  });

  it("with an audience option, refuses another aud in the claims and accepts the same one (finding F4)", async () => {
    const issuer = await createIssuer({
      issuer: ISSUER,
      key: await jwk.generate(),
      audience: AUDIENCE,
    });
    expect((await rejects(issuer.sign({ aud: "billing-api" }), "ERR_INVALID_ARGUMENT")).message).toContain(
      "create another issuer for that audience",
    );
    await rejects(issuer.sign({ aud: [AUDIENCE, "billing-api"] }), "ERR_INVALID_ARGUMENT");
    expect(decode(await issuer.sign({ aud: AUDIENCE })).claims.aud).toBe(AUDIENCE);
    expect(decode(await issuer.sign({})).claims.aud).toBe(AUDIENCE);
  });

  it("requires an audience at creation, so that sign({ sub }) cannot fail later (U9)", async () => {
    const error = await rejects(
      createIssuer({ issuer: ISSUER, key: await jwk.generate() } as never),
      "ERR_CONFIGURATION",
    );
    expect(error.message).toContain("options.audience is required");
    expect(error.message).toContain("one issuer per audience");
  });

  it("refuses tokens it must not issue", async () => {
    const issuer = await createIssuer({ issuer: ISSUER, audience: AUDIENCE, key: await jwk.generate() });
    expect((await rejects(issuer.sign({ iss: "https://evil.example" }), "ERR_INVALID_ARGUMENT")).message).toContain(
      "create another issuer",
    );
    await rejects(issuer.sign({}, { audience: "b" } as never), "ERR_INVALID_ARGUMENT");
    await rejects(issuer.sign({}, { expiresIn: 86_401 }), "ERR_INVALID_ARGUMENT");
    await rejects(issuer.sign(null as never), "ERR_INVALID_ARGUMENT");
  });

  it("says how to make a key when ISSUER_PRIVATE_JWK is not set, and refuses keys that cannot sign", async () => {
    const missing = await rejects(
      createIssuer({ issuer: ISSUER, audience: AUDIENCE, key: process.env.LATTICEGATE_TEST_UNSET }),
      "ERR_CONFIGURATION",
    );
    expect(missing.message).toContain("jwk.generate()");
    const publicOnly = await jwk.toPublic(await jwk.generate());
    expect(
      (
        await rejects(
          createIssuer({ issuer: ISSUER, audience: AUDIENCE, key: publicOnly as never }),
          "ERR_CONFIGURATION",
        )
      ).message,
    ).toContain("public JWK");
    await rejects(createIssuer({ issuer: ISSUER, audience: AUDIENCE, key: "{not json" }), "ERR_CONFIGURATION");
    const key = await jwk.generate();
    const wrongPub = { ...key, pub: (await jwk.generate()).pub };
    await rejects(createIssuer({ issuer: ISSUER, audience: AUDIENCE, key: wrongPub }), "ERR_CONFIGURATION");
    await rejects(createIssuer({ issuer: "", audience: AUDIENCE, key }), "ERR_CONFIGURATION");
    await rejects(createIssuer({ issuer: ISSUER, key, audience: [] }), "ERR_CONFIGURATION");
    await rejects(createIssuer({ issuer: ISSUER, audience: AUDIENCE, key, expiresIn: 300_000 }), "ERR_CONFIGURATION");
    await rejects(
      createIssuer({ issuer: ISSUER, audience: AUDIENCE, key, privateKey: key } as never),
      "ERR_CONFIGURATION",
    );
    expect(
      (
        await rejects(
          createIssuer({ issuer: ISSUER, audience: AUDIENCE, key, secret: "x" } as never),
          "ERR_CONFIGURATION",
        )
      ).message,
    ).toContain("never with a shared secret");
  });

  it("publishes previous and next keys, and refuses private material or duplicates among them", async () => {
    const current = await jwk.generate("ML-DSA-65");
    const previous = await jwk.generate("ML-DSA-44");
    const next = await jwk.generate("ML-DSA-87");
    const issuer = await createIssuer({
      issuer: ISSUER,
      audience: AUDIENCE,
      key: current,
      previousKeys: [JSON.stringify(await jwk.toPublic(previous))],
      nextKeys: [await jwk.toPublic(next)],
    });
    const set = await issuer.jwks();
    expect(set.keys.map((k) => k.kid)).toEqual([current.kid, next.kid, previous.kid]);
    expect(JSON.stringify(set)).not.toContain('"priv"');

    for (const option of ["previousKeys", "nextKeys"] as const) {
      const privateEntry = await rejects(
        createIssuer({ issuer: ISSUER, audience: AUDIENCE, key: current, [option]: [previous] }),
        "ERR_CONFIGURATION",
      );
      expect(privateEntry.message).toContain(`options.${option}[0] contains private key material (priv)`);
      expect(privateEntry.message).toContain("jwk.toPublic");
      await rejects(
        createIssuer({ issuer: ISSUER, audience: AUDIENCE, key: current, [option]: [JSON.stringify(previous)] }),
        "ERR_CONFIGURATION",
      );
      await rejects(
        createIssuer({ issuer: ISSUER, audience: AUDIENCE, key: current, [option]: [{ kty: "oct", k: "c2VjcmV0" }] }),
        "ERR_CONFIGURATION",
      );
      const duplicate = await rejects(
        createIssuer({ issuer: ISSUER, audience: AUDIENCE, key: current, [option]: [await jwk.toPublic(current)] }),
        "ERR_CONFIGURATION",
      );
      expect(duplicate.message).toContain("already published");
      await rejects(
        createIssuer({ issuer: ISSUER, audience: AUDIENCE, key: current, [option]: [{ kty: "AKP" }] }),
        "ERR_CONFIGURATION",
      );
    }
  });

  it("serves the set with cache headers", async () => {
    const issuer = await createIssuer({ issuer: ISSUER, audience: AUDIENCE, key: await jwk.generate() });
    const response = await issuer.jwksResponse();
    expect(Object.fromEntries(response.headers)).toEqual(jwksHeaders);
    expect(jwksHeaders["cache-control"]).toBe("public, max-age=300");
    expect(await response.json()).toEqual(await issuer.jwks());
    expect(Object.isFrozen(jwksHeaders)).toBe(true);
  });
});

describe("rotation, end to end through a remote JWK Set", () => {
  it("switch with previousKeys: new tokens verify after one refetch, old ones until they expire, then the old key goes", async () => {
    const f = await fixture();
    const oldIssuer = f.issuer;
    const oldToken = await oldIssuer.sign({ sub: "alice" }, { expiresIn: 300 });
    await f.verify(oldToken);
    expect(f.endpoint.calls).toBe(1);

    // Step 1 and 2: a new key signs; the old public key stays published.
    const nextKey = await jwk.generate();
    f.serve(
      await createIssuer({
        issuer: ISSUER,
        key: nextKey,
        audience: AUDIENCE,
        previousKeys: [oldIssuer.publicKey],
      }),
    );
    const newToken = await f.issuer.sign({ sub: "bob" });
    expect((await f.verify(newToken)).keyId).toBe(nextKey.kid);
    expect(f.endpoint.calls).toBe(2);
    expect((await f.verify(oldToken)).keyId).toBe(oldIssuer.keyId);

    // The old token expires on its own...
    const later = new Date(Date.now() + 361_000);
    await rejects(f.verify(oldToken, later), "ERR_JWT_EXPIRED");

    // Step 3: after that, the old key is dropped; once caches refresh it no longer verifies anything.
    f.serve(await createIssuer({ issuer: ISSUER, key: nextKey, audience: AUDIENCE }));
    f.time.advance(301);
    const resigned = await jwt.sign({ iss: ISSUER, sub: "alice", aud: AUDIENCE }, f.privateKey, { type: "at+jwt" });
    await rejects(f.verify(resigned), "ERR_JWT_KEY_NOT_FOUND");
    expect((await f.verify(newToken)).claims.sub).toBe("bob");
  });

  it("pre-published with nextKeys: the switch needs no refetch at all", async () => {
    const f = await fixture();
    const nextKey = await jwk.generate();
    f.serve(
      await createIssuer({
        issuer: ISSUER,
        key: f.privateKey,
        audience: AUDIENCE,
        nextKeys: [await jwk.toPublic(nextKey)],
      }),
    );
    await f.verify(await f.issuer.sign({ sub: "alice" }));
    expect(f.endpoint.calls).toBe(1);
    const current = f.issuer;
    f.serve(
      await createIssuer({
        issuer: ISSUER,
        key: nextKey,
        audience: AUDIENCE,
        previousKeys: [current.publicKey],
      }),
    );
    expect((await f.verify(await f.issuer.sign({ sub: "bob" }))).keyId).toBe(nextKey.kid);
    expect(f.endpoint.calls).toBe(1);
  });

  it("an issuer error is a LatticegateError with a stable code", async () => {
    const error = await rejects(createIssuer(null as never), "ERR_CONFIGURATION");
    expect(error).toBeInstanceOf(LatticegateError);
  });
});
