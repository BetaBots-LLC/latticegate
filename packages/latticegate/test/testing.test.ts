// latticegate/testing: the test issuer. Its tokens and the failures it
// makes, the fetch that serves its keys and refuses everything else, the
// options it hands to a requireAuth under test, and the guard that keeps it
// out of production.

import { Hono } from "hono";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthenticatorOptions } from "../dist/auth.js";
import { createAuthenticator } from "../dist/auth.js";
import { requireAuth } from "../dist/hono.js";
import { createIssuer } from "../dist/issuer.js";
import { createRemoteJwkSet } from "../dist/jwks.js";
import { jwk, jwt, type LatticegateError } from "../dist/node.js";
import { createTestIssuer, type TestAuthenticatorOptions } from "../dist/testing.js";
import { rejects } from "./kit-helpers.js";

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

const decode = (part: string) => JSON.parse(Buffer.from(part, "base64url").toString("utf8")) as Record<string, unknown>;
const bearer = (token: string) => ({ authorization: `Bearer ${token}` });

// The options it returns are what createAuthenticator takes (checked by `pnpm typecheck`).
const _assignable = (options: TestAuthenticatorOptions): AuthenticatorOptions => options;
void _assignable;

describe("createTestIssuer", () => {
  it("makes access tokens that a requireAuth configured with its options accepts, marked as test tokens", async () => {
    const issuer = await createTestIssuer({ audience: "orders-api" });
    expect(issuer).toMatchObject({
      issuer: "https://issuer.test",
      audience: "orders-api",
      jwksUri: "https://issuer.test/.well-known/jwks.json",
      algorithm: "ML-DSA-65",
    });
    const token = await issuer.tokenFor({ sub: "user-123", scope: "orders:read" });
    const [header = "", payload = ""] = token.split(".");
    expect(decode(header)).toMatchObject({ alg: "ML-DSA-65", typ: "at+jwt", kid: issuer.keyId });
    expect(decode(payload)).toMatchObject({
      iss: "https://issuer.test",
      aud: "orders-api",
      sub: "user-123",
      scope: "orders:read",
      latticegate_test_token: true,
    });
    const auth = createAuthenticator({ ...issuer.authenticatorOptions(), scopes: ["orders:read"] });
    expect((await auth.authenticate(bearer(token))).claims.sub).toBe("user-123");
    expect(await issuer.jwks()).toEqual({ keys: [expect.objectContaining({ kid: issuer.keyId, alg: "ML-DSA-65" })] });
  });

  it("makes each failure a test wants to see refused, with the code a verifier reports", async () => {
    const issuer = await createTestIssuer({ issuer: "https://id.example.com", audience: "orders-api" });
    const errors: LatticegateError[] = [];
    const auth = createAuthenticator({ ...issuer.authenticatorOptions(), onError: (error) => errors.push(error) });
    const cases = [
      ["expired", "ERR_JWT_EXPIRED"],
      ["wrongAudience", "ERR_JWT_AUDIENCE_MISMATCH"],
      ["wrongIssuer", "ERR_JWT_UNKNOWN_ISSUER"],
      ["tampered", "ERR_JWT_SIGNATURE_INVALID"],
      ["classical", "ERR_JWT_ALGORITHM_NOT_ALLOWED"],
    ] as const;
    for (const [fault, code] of cases) {
      const token = await issuer.tokenFor({ sub: "user-123" }, { [fault]: true });
      const failure = await auth.authenticate(bearer(token)).catch((error: unknown) => auth.failure(error));
      expect(failure, fault).toMatchObject({ status: 401 });
      expect(errors.at(-1)?.code, fault).toBe(code);
      // Every check before the failing one passes: the token is otherwise one the verifier accepts.
      const keys = await issuer.jwks();
      const verifyOptions = { algorithms: ["ML-DSA-65" as const], issuer: issuer.issuer, audience: "orders-api" };
      await rejects(jwt.verify(token, keys, verifyOptions), code);
    }
    // Expired beyond the largest clock tolerance.
    const expired = await issuer.tokenFor({ sub: "u" }, { expired: true, expiresIn: 60 });
    const lenient = createAuthenticator({ ...issuer.authenticatorOptions(), clockTolerance: 600 });
    await rejects(lenient.authenticate(bearer(expired)), "ERR_JWT_EXPIRED");
    // The forms of the failures: an RS256 header that nothing signed, a payload changed after signing.
    const classical = await issuer.tokenFor({ sub: "u" }, { classical: true });
    const [header = "", , signature = ""] = classical.split(".");
    expect(decode(header)).toEqual({ alg: "RS256", typ: "at+jwt", kid: issuer.keyId });
    expect(Buffer.from(signature, "base64url")).toHaveLength(256);
    const tampered = await issuer.tokenFor({ sub: "alice" }, { tampered: true });
    expect(decode(tampered.split(".")[1] ?? "")).toMatchObject({ sub: "alice-tampered", latticegate_test_token: true });
  });

  it("refuses token options it does not implement, two failures at once, and a marker set by the caller", async () => {
    const issuer = await createTestIssuer({ audience: "a" });
    expect(
      (await rejects(issuer.tokenFor({ sub: "u" }, { audience: "b" } as never), "ERR_INVALID_ARGUMENT")).message,
    ).toMatch(/wrongAudience/);
    expect(
      (await rejects(issuer.tokenFor({ sub: "u" }, { expird: true } as never), "ERR_INVALID_ARGUMENT")).message,
    ).toMatch(/did you mean expired\?/);
    expect(
      (await rejects(issuer.tokenFor({ sub: "u" }, { expired: true, tampered: true }), "ERR_INVALID_ARGUMENT")).message,
    ).toMatch(/expired and tampered/);
    await rejects(issuer.tokenFor({ sub: "u" }, { expired: "yes" } as never), "ERR_INVALID_ARGUMENT");
    await rejects(issuer.tokenFor({ sub: "u", latticegate_test_token: false }), "ERR_INVALID_ARGUMENT");
    await rejects(issuer.tokenFor({ sub: "u", exp: 1 }), "ERR_INVALID_ARGUMENT");
    await rejects(issuer.tokenFor(null as never), "ERR_INVALID_ARGUMENT");
  });

  it("checks its own options", async () => {
    await rejects(createTestIssuer({} as never), "ERR_CONFIGURATION");
    await rejects(createTestIssuer({ audience: "a", issuer: "not a url" }), "ERR_CONFIGURATION");
    await rejects(createTestIssuer({ audience: "a", issuer: "ftp://x" }), "ERR_CONFIGURATION");
    // http only for a loopback host (review A6), as the message says.
    expect(
      (await rejects(createTestIssuer({ audience: "a", issuer: "http://issuer.test" }), "ERR_CONFIGURATION")).message,
    ).toContain("https URL");
    await rejects(createTestIssuer({ audience: "a", issuer: "https://user:pw@issuer.test" }), "ERR_CONFIGURATION");
    expect((await createTestIssuer({ audience: "a", issuer: "http://localhost:8080" })).jwksUri).toBe(
      "http://localhost:8080/.well-known/jwks.json",
    );
    await rejects(createTestIssuer({ audience: "a", algorithm: "RS256" as never }), "ERR_CONFIGURATION");
    const hint = await rejects(createTestIssuer({ audience: "a", key: "{}" } as never), "ERR_CONFIGURATION");
    expect(hint.message).toMatch(/createIssuer/);
    const trailing = await createTestIssuer({ audience: ["a", "b"], issuer: "https://id.example.com/tenant/" });
    expect(trailing.jwksUri).toBe("https://id.example.com/tenant/.well-known/jwks.json");
    expect(trailing.audience).toEqual(["a", "b"]);
    const small = await createTestIssuer({ audience: "a", algorithm: "ML-DSA-44" });
    expect(small.algorithm).toBe("ML-DSA-44");
  });
});

describe("it runs only in a test run (review A1)", () => {
  /** An environment with none of the test runners' variables, and NODE_ENV as given. */
  const outsideTests = (nodeEnv: string) => {
    vi.stubEnv("NODE_ENV", nodeEnv);
    for (const name of ["VITEST", "JEST_WORKER_ID", "NODE_TEST_CONTEXT"]) vi.stubEnv(name, "");
  };

  it("refuses outside a test run, whatever NODE_ENV says", async () => {
    for (const value of ["", "production", "Production", "prod", "production ", "development", "TEST", " test"]) {
      outsideTests(value);
      const error = await rejects(createTestIssuer({ audience: "orders-api" }), "ERR_CONFIGURATION");
      expect(error.message).toMatch(/runs only in a test run.*NODE_ENV=test.*createIssuer.*Only if/s);
    }
    await rejects(
      createTestIssuer({ audience: "orders-api", dangerouslyAllowOutsideTests: "yes" } as never),
      "ERR_CONFIGURATION",
    );
  });

  it("refuses where the environment cannot be read (Deno without --allow-env) or does not exist (Workers, a browser)", async () => {
    const real = globalThis.process;
    const attempt = (stand: unknown) => {
      Object.defineProperty(globalThis, "process", { value: stand, configurable: true, writable: true });
      try {
        return createTestIssuer({ audience: "orders-api" }); // the check runs before the first await
      } finally {
        Object.defineProperty(globalThis, "process", { value: real, configurable: true, writable: true });
      }
    };
    const throwing = new Proxy(real, {
      get: (target, key, receiver) => {
        if (key === "env") throw new Error('NotCapable: Requires env access to "NODE_ENV"');
        return Reflect.get(target, key, receiver);
      },
    });
    await rejects(attempt(throwing), "ERR_CONFIGURATION");
    await rejects(attempt(undefined), "ERR_CONFIGURATION");
    await rejects(attempt({}), "ERR_CONFIGURATION");
  });

  it("runs under a test runner's variable, with NODE_ENV=test, and with dangerouslyAllowOutsideTests: true", async () => {
    for (const name of ["VITEST", "JEST_WORKER_ID", "NODE_TEST_CONTEXT"]) {
      outsideTests("production");
      vi.stubEnv(name, name === "JEST_WORKER_ID" ? "1" : name === "VITEST" ? "true" : "child-v8");
      await createTestIssuer({ audience: "orders-api" });
    }
    outsideTests("test");
    await createTestIssuer({ audience: "orders-api" });
    outsideTests("production");
    const issuer = await createTestIssuer({ audience: "orders-api", dangerouslyAllowOutsideTests: true });
    expect(decode((await issuer.tokenFor({ sub: "u" })).split(".")[1] ?? "").latticegate_test_token).toBe(true);
  });

  it("two test issuers never share a key", async () => {
    const a = await createTestIssuer({ audience: "orders-api" });
    const b = await createTestIssuer({ audience: "orders-api" });
    expect(a.keyId).not.toBe(b.keyId);
    await rejects(
      createAuthenticator(a.authenticatorOptions()).authenticate(bearer(await b.tokenFor({ sub: "u" }))),
      "ERR_JWT_KEY_NOT_FOUND",
    );
  });
});

describe("its fetch", () => {
  it("serves the JWK Set at jwksUri, for a string, a URL and a Request", async () => {
    const issuer = await createTestIssuer({ issuer: "https://id.example.com", audience: "a" });
    for (const input of [issuer.jwksUri, new URL(issuer.jwksUri), new Request(issuer.jwksUri)]) {
      const response = await issuer.fetch(input);
      expect(response.headers.get("content-type")).toBe("application/json; charset=utf-8");
      expect(await response.json()).toEqual(await issuer.jwks());
    }
    expect((await issuer.fetch(issuer.jwksUri, { method: "HEAD" })).body).toBeNull();
  });

  it("refuses every other URL and method, without showing a query string", async () => {
    const issuer = await createTestIssuer({ issuer: "https://id.example.com", audience: "a" });
    for (const [input, init] of [
      ["https://id.example.com/other", undefined],
      ["https://evil.example/.well-known/jwks.json", undefined],
      [`${issuer.jwksUri}?api_key=secret-value`, undefined],
      [issuer.jwksUri, { method: "POST" }],
      ["not a url", undefined],
    ] as const) {
      const error = await rejects(issuer.fetch(input, init), "ERR_CONFIGURATION");
      expect(error.message).toContain(`serves only GET ${issuer.jwksUri}`);
      expect(error.message).not.toContain("secret-value");
    }
  });

  it("is what authenticatorOptions()'s keys fetch; a verifier pointed elsewhere gets a 503 that names its URL", async () => {
    const issuer = await createTestIssuer({ issuer: "https://id.example.com", audience: "orders-api" });
    const token = await issuer.tokenFor({ sub: "user-123" });
    const options = { algorithms: ["ML-DSA-65" as const], issuer: issuer.issuer, audience: "orders-api" };
    expect((await jwt.verify(token, issuer.authenticatorOptions().keys, options)).claims.sub).toBe("user-123");
    vi.stubGlobal("fetch", issuer.fetch);
    const errors: LatticegateError[] = [];
    const elsewhere = createAuthenticator({
      issuer: "https://id.example.com",
      audience: "orders-api",
      jwksUri: "https://login.example.com/jwks",
      onError: (error) => errors.push(error),
    });
    const failure = await elsewhere.authenticate(bearer(token)).catch((error: unknown) => elsewhere.failure(error));
    expect(failure).toMatchObject({ status: 503 });
    expect(errors[0]?.message).toContain("serves only GET https://id.example.com/.well-known/jwks.json");
  });
});

describe("a test token never passes a real verifier (P7)", () => {
  const options = { algorithms: ["ML-DSA-65" as const], issuer: "https://id.example.com", audience: "orders-api" };

  const setup = async () => {
    const issuer = await createTestIssuer({ issuer: "https://id.example.com", audience: "orders-api" });
    return { issuer, token: await issuer.tokenFor({ sub: "user-123", scope: "orders:read" }) };
  };

  it("jwt.verify refuses it with every key source but the test issuer's own, even one that trusts its key", async () => {
    const { issuer, token } = await setup();
    for (const keys of [
      await issuer.jwks(),
      JSON.stringify(await issuer.jwks()),
      (await issuer.jwks()).keys[0],
      createRemoteJwkSet(issuer.jwksUri, { fetch: issuer.fetch }),
    ]) {
      const error = await rejects(jwt.verify(token, keys as never, options), "ERR_JWT_TEST_TOKEN");
      expect(error.kind).toBe("policy");
      expect(error.message).toMatch(/test token reached a real verifier.*authenticatorOptions\(\)/);
    }
    expect((await jwt.verify(token, issuer.authenticatorOptions().keys, options)).claims.sub).toBe("user-123");
  });

  it("an authenticator not built from authenticatorOptions() answers 401 invalid_token, and onError says why", async () => {
    const { issuer, token } = await setup();
    const errors: LatticegateError[] = [];
    // The test issuer wired into a deployed app by mistake: its fetch as the global fetch, its key served at jwksUri.
    vi.stubGlobal("fetch", issuer.fetch);
    const app = new Hono()
      .use(
        "/api/*",
        requireAuth({
          issuer: "https://id.example.com",
          audience: "orders-api",
          jwksUri: "https://id.example.com/.well-known/jwks.json",
          onError: (error) => errors.push(error),
        }),
      )
      .get("/api/orders", (c) => c.json({ user: c.get("auth").claims.sub }));
    const refused = await app.request("/api/orders", { headers: bearer(token) });
    expect(refused.status).toBe(401);
    expect(refused.headers.get("www-authenticate")).toBe('Bearer error="invalid_token"');
    expect(await refused.text()).not.toContain("test");
    expect(errors.map((e) => e.code)).toEqual(["ERR_JWT_TEST_TOKEN"]);
    const staticKeys = createAuthenticator({ ...options, keys: await issuer.jwks() });
    await rejects(staticKeys.authenticate(bearer(token)), "ERR_JWT_TEST_TOKEN");
    // Its own options accept it, also spread with more options.
    const own = createAuthenticator({ ...issuer.authenticatorOptions(), scopes: ["orders:read"] });
    expect((await own.authenticate(bearer(token))).claims.sub).toBe("user-123");
  });

  it("refuses the marker whatever its value and whoever signed it, and only after every other check", async () => {
    const key = await jwk.generate();
    const keys = await jwk.toPublic(key);
    // createIssuer refuses to set the marker (review A3); another signer could, and the verifier still refuses it.
    const real = await createIssuer({ issuer: "https://id.example.com", key, audience: "orders-api" });
    await rejects(real.sign({ sub: "u", latticegate_test_token: true }), "ERR_INVALID_ARGUMENT");
    for (const value of [true, false, "yes", null]) {
      const claims = { iss: "https://id.example.com", aud: "orders-api", sub: "u", latticegate_test_token: value };
      const token = await jwt.sign(claims, key, { type: "at+jwt" });
      await rejects(jwt.verify(token, keys, options), "ERR_JWT_TEST_TOKEN");
    }
    // A forged token that claims to be a test token is a forged token first.
    const { issuer, token } = await setup();
    const [header, payload] = token.split(".");
    const forged = `${header}.${payload}.${Buffer.from(new Uint8Array(3309)).toString("base64url")}`;
    await rejects(jwt.verify(forged, await issuer.jwks(), options), "ERR_JWT_SIGNATURE_INVALID");
    await rejects(
      jwt.verify(await issuer.tokenFor({ sub: "u" }, { expired: true }), await issuer.jwks(), options),
      "ERR_JWT_EXPIRED",
    );
  });
});

describe("review A2 and A6 in the test issuer", () => {
  it("issuer spellings that URL normalises still serve their keys", async () => {
    for (const issuerUrl of [
      "https://Issuer.Test",
      "https://issuer.test:443",
      "https://issuer.test/",
      "HTTPS://issuer.TEST",
    ]) {
      const issuer = await createTestIssuer({ issuer: issuerUrl, audience: "a" });
      expect(issuer.jwksUri).toBe("https://issuer.test/.well-known/jwks.json");
      const auth = createAuthenticator(issuer.authenticatorOptions());
      expect((await auth.authenticate(bearer(await issuer.tokenFor({ sub: "u" })))).claims.sub, issuerUrl).toBe("u");
      expect((await issuer.fetch("https://ISSUER.test:443/.well-known/jwks.json")).status).toBe(200);
    }
  });

  it("tokenFor copies the claims once: a toJSON or a getter cannot drop the marker or add a claim the issuer owns", async () => {
    const issuer = await createTestIssuer({ audience: "orders-api" });
    const sneaky = { sub: "u", toJSON: () => ({ sub: "u", aud: "billing-api" }) };
    await rejects(issuer.tokenFor(sneaky as never), "ERR_INVALID_ARGUMENT");
    const dropper = { sub: "u", toJSON: () => ({ sub: "u" }) };
    const token = await issuer.tokenFor(dropper as never);
    expect(decode(token.split(".")[1] ?? "").latticegate_test_token).toBe(true);
    const keys = await issuer.jwks();
    await rejects(
      jwt.verify(token, keys, { algorithms: ["ML-DSA-65"], issuer: issuer.issuer, audience: "orders-api" }),
      "ERR_JWT_TEST_TOKEN",
    );
  });
});
