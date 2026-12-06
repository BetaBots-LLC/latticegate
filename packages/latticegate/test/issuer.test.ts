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

  it("lets options choose the lifetime and the time of issue; an audience list is every token's aud", async () => {
    const issuer = await createIssuer({
      issuer: ISSUER,
      audience: ["billing", "a"],
      key: await jwk.generate(),
      expiresIn: 120,
    });
    expect(decode(await issuer.sign({ sub: "u" })).claims).toMatchObject({ aud: ["billing", "a"] });
    const short = decode(await issuer.sign({ sub: "u" })).claims;
    expect(short.exp - short.iat).toBe(120);
    const custom = decode(await issuer.sign({ sub: "u" }, { expiresIn: 30 })).claims;
    expect(custom.exp - custom.iat).toBe(30);
    const dated = decode(await issuer.sign({ sub: "u" }, { currentDate: new Date(1_000_000_000_000) })).claims;
    expect(dated.iat).toBe(1_000_000_000);
    // Access tokens only: the typ header is always at+jwt, as verifiers require (and as Rust's AccessTokenIssuer does).
    const error = await rejects(
      createIssuer({ issuer: ISSUER, key: await jwk.generate(), type: "JWT", audience: "a" } as never),
      "ERR_CONFIGURATION",
    );
    expect(error.message).toContain('typed "at+jwt"');
  });

  it("owns jti: a caller's jti is refused, even a plausible one; every token gets a fresh one (P1)", async () => {
    const issuer = await createIssuer({ issuer: ISSUER, audience: AUDIENCE, key: await jwk.generate() });
    for (const jti of ["fixed", "", 7]) {
      const error = await rejects(issuer.sign({ sub: "u", jti } as never), "ERR_INVALID_ARGUMENT");
      expect(error.message).toContain("claims.jti is set by the issuer");
    }
    const ids = new Set<string>();
    for (let i = 0; i < 20; i++) ids.add(decode(await issuer.sign({ sub: "u" })).claims.jti);
    expect(ids.size).toBe(20);
  });

  it("requires sub, a non-empty string (RFC 9068, Section 2.2) (P2)", async () => {
    const issuer = await createIssuer({ issuer: ISSUER, audience: AUDIENCE, key: await jwk.generate() });
    for (const [claims, said] of [
      [{}, "missing"],
      [{ sub: "" }, "empty"],
      [{ sub: 42 }, "a number"],
      [{ sub: ["alice"] }, "an array"],
      [{ sub: null }, "null"],
      [{ sub: { id: "alice" } }, "an object"],
    ] as const) {
      const error = await rejects(issuer.sign(claims as never), "ERR_INVALID_ARGUMENT");
      expect(error.message).toContain(`claims.sub is ${said}`);
      expect(error.message).toContain("{ sub: user.id }");
    }
    expect(decode(await issuer.sign({ sub: "service:billing" })).claims.sub).toBe("service:billing");
  });

  it("accepts only an RFC 6749 scope string: names separated by single spaces (P3)", async () => {
    const issuer = await createIssuer({ issuer: ISSUER, audience: AUDIENCE, key: await jwk.generate() });
    for (const scope of ["orders:read", "orders:read orders:write", "a!#$%&'()*+,-./:;<=>?@[]^_`{|}~"]) {
      expect(decode(await issuer.sign({ sub: "u", scope })).claims.scope).toBe(scope);
    }
    for (const scope of [
      "",
      " orders:read",
      "orders:read ",
      "orders:read  orders:write",
      "orders:read\torders:write",
      'orders:"read"',
      "orders\\read",
      "commandes:lecture-é",
      "orders:read\n",
      ["orders:read"],
      42,
    ]) {
      const error = await rejects(issuer.sign({ sub: "u", scope } as never), "ERR_INVALID_ARGUMENT");
      expect(error.message).toContain("RFC 6749, Section 3.3");
    }
    // Linear in the length: a long run of spaces is refused at once.
    const started = performance.now();
    await rejects(issuer.sign({ sub: "u", scope: `a${" ".repeat(100_000)}b` }), "ERR_INVALID_ARGUMENT");
    expect(performance.now() - started).toBeLessThan(50);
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

  it("sets iss and aud itself: both are refused in the claims, even with its own values (finding F4, P4)", async () => {
    const issuer = await createIssuer({
      issuer: ISSUER,
      key: await jwk.generate(),
      audience: AUDIENCE,
    });
    expect((await rejects(issuer.sign({ sub: "u", aud: "billing-api" }), "ERR_INVALID_ARGUMENT")).message).toContain(
      "create another issuer with the same key",
    );
    await rejects(issuer.sign({ sub: "u", aud: [AUDIENCE, "billing-api"] }), "ERR_INVALID_ARGUMENT");
    expect((await rejects(issuer.sign({ sub: "u", aud: AUDIENCE }), "ERR_INVALID_ARGUMENT")).message).toContain(
      "claims.aud is set by the issuer",
    );
    expect((await rejects(issuer.sign({ sub: "u", iss: ISSUER }), "ERR_INVALID_ARGUMENT")).message).toContain(
      "claims.iss is set by the issuer",
    );
    expect(decode(await issuer.sign({ sub: "u" })).claims).toMatchObject({ iss: ISSUER, aud: AUDIENCE });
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
    expect(
      (await rejects(issuer.sign({ sub: "u", iss: "https://evil.example" }), "ERR_INVALID_ARGUMENT")).message,
    ).toContain("create another issuer");
    await rejects(issuer.sign({ sub: "u" }, { audience: "b" } as never), "ERR_INVALID_ARGUMENT");
    await rejects(issuer.sign({ sub: "u" }, { expiresIn: 86_401 }), "ERR_INVALID_ARGUMENT");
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

describe("issuer.sign signs one plain copy of the claims (review A2)", () => {
  const verifyFor = async (issuer: Awaited<ReturnType<typeof createIssuer>>, token: string, audience: string) =>
    jwt.verify(token, await issuer.jwks(), { algorithms: ["ML-DSA-65"], issuer: ISSUER, audience, typ: "at+jwt" });

  it("a toJSON cannot choose aud, exp, iss or jti", async () => {
    const issuer = await createIssuer({ issuer: ISSUER, key: await jwk.generate(), audience: AUDIENCE });
    const claims = {
      sub: "u",
      toJSON() {
        return { sub: "u", iss: ISSUER, aud: "billing-api", exp: 4_102_444_800, jti: "chosen" };
      },
    };
    const error = await rejects(issuer.sign(claims as never), "ERR_INVALID_ARGUMENT");
    expect(error.message).toMatch(/claims\.(iss|aud|exp|jti) is set by the issuer/);
    // What toJSON returns is what is checked and signed: a harmless one is signed as it says.
    const harmless = { sub: "x", toJSON: () => ({ sub: "from-toJSON" }) };
    expect(decode(await issuer.sign(harmless as never)).claims.sub).toBe("from-toJSON");
  });

  it("a getter that answers differently on a second read, and a Proxy, are read once", async () => {
    const issuer = await createIssuer({ issuer: ISSUER, key: await jwk.generate(), audience: AUDIENCE });
    let reads = 0;
    const claims = { sub: "u" };
    Object.defineProperty(claims, "exp", { enumerable: true, get: () => (reads++ === 0 ? undefined : 4_102_444_800) });
    const token = await issuer.sign(claims);
    const { exp, iat } = decode(token).claims;
    expect(exp - iat).toBe(300);
    expect(reads).toBe(1);
    let proxyReads = 0;
    const proxy = new Proxy(
      { sub: "u", aud: undefined as unknown },
      {
        get(target, key, receiver) {
          if (key === "aud") return proxyReads++ === 0 ? undefined : "billing-api";
          return Reflect.get(target, key, receiver);
        },
      },
    );
    const proxied = await issuer.sign(proxy as never);
    expect(decode(proxied).claims.aud).toBe(AUDIENCE);
    await rejects(verifyFor(issuer, proxied, "billing-api"), "ERR_JWT_AUDIENCE_MISMATCH");
  });

  it("refuses a class instance, an array and a function", async () => {
    const issuer = await createIssuer({ issuer: ISSUER, key: await jwk.generate(), audience: AUDIENCE });
    class Claims {
      sub = "u";
    }
    expect((await rejects(issuer.sign(new Claims() as never), "ERR_INVALID_ARGUMENT")).message).toContain(
      "plain object",
    );
    await rejects(issuer.sign([] as never), "ERR_INVALID_ARGUMENT");
    await rejects(issuer.sign((() => ({ sub: "u" })) as never), "ERR_INVALID_ARGUMENT");
    const nullPrototype = Object.assign(Object.create(null) as Record<string, unknown>, { sub: "u" });
    expect(decode(await issuer.sign(nullPrototype as never)).claims.sub).toBe("u");
  });
});

describe("a real issuer never mints the test marker (review A3)", () => {
  it("refuses latticegate_test_token in the claims, whatever its value", async () => {
    const issuer = await createIssuer({ issuer: ISSUER, key: await jwk.generate(), audience: AUDIENCE });
    for (const value of [true, false, "yes", null]) {
      const error = await rejects(issuer.sign({ sub: "u", latticegate_test_token: value }), "ERR_INVALID_ARGUMENT");
      expect(error.message).toContain("marks the tokens of a test issuer");
    }
  });
});

describe("the same rules as Rust's AccessTokenIssuer (docs/parity.md)", () => {
  it("refuses an empty or non-string client_id, and a token no default verifier would accept, naming its largest claim", async () => {
    const issuer = await createIssuer({ issuer: ISSUER, key: await jwk.generate(), audience: AUDIENCE });
    for (const client_id of ["", 7]) {
      const error = await rejects(issuer.sign({ sub: "u", client_id } as never), "ERR_INVALID_ARGUMENT");
      expect(error.message).toContain("client_id");
    }
    expect(decode(await issuer.sign({ sub: "u", client_id: "orders-web" })).claims.client_id).toBe("orders-web");
    const error = await rejects(issuer.sign({ sub: "u", profile: "x".repeat(12_000) }), "ERR_INVALID_ARGUMENT");
    expect(error.message).toMatch(/more than the 16384 a verifier accepts by default.*largest claim is "profile"/);
  });
});
