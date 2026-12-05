// JWT issue and verify through the JavaScript API, including every
// rejection path of latticegate-jose's Verifier (see crates/jose/README.md,
// "What the verifier checks") and every option check of the bindings.
// Hostile tokens are assembled here and signed with a trusted key through
// mldsa.sign (RFC 9964: ML-DSA over the ASCII signing input, empty context),
// so that each test reaches exactly the check it targets.

import { beforeAll, describe, expect, it } from "vitest";
import {
  b64url,
  fromB64url,
  jwk,
  jwt,
  LatticegateError,
  mldsa,
  type PrivateJwk,
  type PublicJwk,
  rejectsWith,
  utf8,
} from "./helpers.js";

const ISS = "https://id.example.com";
const AUD = "orders-api";
const NOW = 1_800_000_000;
const at = (seconds: number) => new Date(seconds * 1000);

let privateKey: PrivateJwk;
let publicKey: PublicJwk;
let seed: Uint8Array;
let otherPrivate: PrivateJwk;
let otherPublic: PublicJwk;

const options = (extra: Record<string, unknown> = {}) =>
  ({ algorithms: ["ML-DSA-65"], issuer: ISS, audience: AUD, currentDate: at(NOW), ...extra }) as jwt.VerifyOptions;

/** Assembles and signs a token with arbitrary header and payload text. */
async function forge(
  header: Record<string, unknown> | string,
  payload: Record<string, unknown> | string,
  signingSeed = seed,
  alg: mldsa.MlDsaAlgorithm = "ML-DSA-65",
): Promise<string> {
  const h = b64url(typeof header === "string" ? header : JSON.stringify(header));
  const p = b64url(typeof payload === "string" ? payload : JSON.stringify(payload));
  const signature = await mldsa.sign(alg, signingSeed, utf8(`${h}.${p}`));
  return `${h}.${p}.${b64url(signature)}`;
}

const header = () => ({ alg: "ML-DSA-65", kid: publicKey.kid, typ: "JWT" });
const claims = (extra: Record<string, unknown> = {}) => ({
  iss: ISS,
  sub: "user-123",
  aud: AUD,
  iat: NOW,
  exp: NOW + 300,
  ...extra,
});

beforeAll(async () => {
  privateKey = await jwk.generate("ML-DSA-65");
  publicKey = await jwk.toPublic(privateKey);
  seed = (await jwk.toKeyPair(privateKey)).privateKey;
  otherPrivate = await jwk.generate("ML-DSA-65");
  otherPublic = await jwk.toPublic(otherPrivate);
});

describe("jwt.sign and jwt.verify", () => {
  it.each(mldsa.algorithms)("%s: round trip with defaults", async (alg) => {
    const key = await jwk.generate(alg);
    const token = await jwt.sign({ iss: ISS, sub: "user-123", aud: AUD, scope: "orders:read" }, key, {
      currentDate: at(NOW),
    });
    const verified = await jwt.verify(token, await jwk.toPublic(key), {
      algorithms: [alg],
      issuer: ISS,
      audience: AUD,
      currentDate: at(NOW + 10),
    });
    expect(verified.claims).toEqual({
      iss: ISS,
      sub: "user-123",
      aud: AUD,
      scope: "orders:read",
      iat: NOW,
      exp: NOW + 300,
    });
    expect(verified.header).toEqual({ alg, kid: key.kid, typ: "JWT" });
    expect(verified.algorithm).toBe(alg);
    expect(verified.postQuantum).toBe(true);
    expect(verified.issuer).toBe(ISS);
    expect(verified.keyId).toBe(key.kid);
  });

  it("accepts JSON text for keys, a JWK Set, an array, several audiences, typ and expiresIn", async () => {
    const token = await jwt.sign({ iss: ISS, aud: [AUD, "billing"] }, JSON.stringify(privateKey), {
      expiresIn: 60,
      type: "at+jwt",
      currentDate: at(NOW),
    });
    const set = await jwk.keySet([publicKey, otherPublic]);
    for (const keys of [JSON.stringify(publicKey), set, JSON.stringify(set), [otherPublic, publicKey]] as const) {
      const verified = await jwt.verify(token, keys, options({ audience: ["billing"], typ: "application/AT+JWT" }));
      expect(verified.claims.exp).toBe(NOW + 60);
      expect(verified.header.typ).toBe("at+jwt");
    }
    const any = await jwt.verify(token, publicKey, {
      algorithms: ["ML-DSA-65"],
      issuer: ISS,
      anyAudience: true,
      currentDate: at(NOW),
    });
    expect(any.claims.aud).toEqual([AUD, "billing"]);
  });

  it("keeps an explicit exp, and refuses unsafe or contradictory sign options", async () => {
    const token = await jwt.sign({ iss: ISS, aud: AUD, exp: NOW + 7200 }, privateKey, { currentDate: at(NOW) });
    expect((await jwt.verify(token, publicKey, options({ currentDate: at(NOW + 3600) }))).claims.exp).toBe(NOW + 7200);
    await rejectsWith(jwt.sign({ iss: ISS, exp: NOW }, privateKey, { expiresIn: 10 }), "ERR_INVALID_ARGUMENT");
    await rejectsWith(jwt.sign({ iss: ISS }, privateKey, { expiresIn: 86_401 }), "ERR_INVALID_ARGUMENT");
    await rejectsWith(jwt.sign({ iss: ISS }, privateKey, { expiresIn: 0 }), "ERR_INVALID_ARGUMENT");
    // @ts-expect-error: durations are numbers of seconds
    await rejectsWith(jwt.sign({ iss: ISS }, privateKey, { expiresIn: "1h" }), "ERR_INVALID_ARGUMENT");
    await rejectsWith(jwt.sign({ iss: ISS, exp: Date.now() }, privateKey), "ERR_INVALID_ARGUMENT");
    await rejectsWith(jwt.sign({ iss: ISS, exp: 1.5 }, privateKey), "ERR_INVALID_ARGUMENT");
    await rejectsWith(jwt.sign({ iss: ISS, aud: [] }, privateKey), "ERR_INVALID_ARGUMENT");
    // @ts-expect-error: claims must be an object
    await rejectsWith(jwt.sign("claims", privateKey), "ERR_INVALID_ARGUMENT");
    const fromPublic = await rejectsWith(jwt.sign({ iss: ISS }, publicKey as PrivateJwk), "ERR_JWK_INVALID");
    expect(fromPublic.message).toContain("private JWK");
  });

  describe("every verifier rejection path", () => {
    it("length is checked first", async () => {
      const token = await forge(header(), claims());
      await rejectsWith(
        jwt.verify(token, publicKey, options({ maxTokenLength: 100 })),
        "ERR_JWT_TOO_LARGE",
        "malformed",
      );
      await rejectsWith(jwt.verify("x".repeat(16_385), publicKey, options()), "ERR_JWT_TOO_LARGE");
    });

    it("compact form: three canonical base64url parts", async () => {
      const token = await forge(header(), claims());
      const [h, p, s] = token.split(".") as [string, string, string];
      for (const bad of [
        "",
        "a.b",
        `${h}.${p}`,
        `${h}.${p}.${s}.x`,
        `${h}.${p}.${s}.x.y`, // JWE
        `${h}=.${p}.${s}`,
        `${h}.${p}.+${s.slice(1)}`, // "+" is base64, not base64url
        `${h}.${p}.${s}x`, // a length no base64 encoding has
        ` ${token}`,
        `${token}\n`,
        `${h}..${s}`,
        `.${p}.${s}`,
      ]) {
        await rejectsWith(jwt.verify(bad, publicKey, options()), "ERR_JWT_MALFORMED", "malformed");
      }
      // A non-canonical final character (non-zero trailing bits).
      const last = h.at(-1) ?? "A";
      const sibling = "AQgw".includes(last) ? "B" : "A";
      await rejectsWith(jwt.verify(`${h.slice(0, -1)}${sibling}.${p}.${s}`, publicKey, options()), "ERR_JWT_MALFORMED");
    });

    it("header: JSON object, no duplicates, alg present", async () => {
      await rejectsWith(jwt.verify(await forge("not json", claims()), publicKey, options()), "ERR_JWT_MALFORMED");
      await rejectsWith(jwt.verify(await forge("[1]", claims()), publicKey, options()), "ERR_JWT_MALFORMED");
      await rejectsWith(
        jwt.verify(await forge('{"alg":"ML-DSA-65","alg":"ML-DSA-65"}', claims()), publicKey, options()),
        "ERR_JWT_MALFORMED",
      );
      await rejectsWith(
        jwt.verify(await forge({ kid: publicKey.kid }, claims()), publicKey, options()),
        "ERR_JWT_MALFORMED",
      );
    });

    it("alg: none, HMAC, unknown and not-allowed algorithms are refused", async () => {
      const none = `${b64url('{"alg":"none"}')}.${b64url(JSON.stringify(claims()))}.`;
      const error = await rejectsWith(
        jwt.verify(none, publicKey, options()),
        "ERR_JWT_ALGORITHM_NOT_ALLOWED",
        "policy",
      );
      expect(error.message).toContain("unsigned");
      for (const alg of ["HS256", "ES256", "RS256", "ML-DSA-66", "ml-dsa-65"]) {
        await rejectsWith(
          jwt.verify(await forge({ ...header(), alg }, claims()), publicKey, options()),
          "ERR_JWT_ALGORITHM_NOT_ALLOWED",
        );
      }
      const key44 = await jwk.generate("ML-DSA-44");
      const token44 = await jwt.sign(claims(), key44);
      await rejectsWith(
        jwt.verify(token44, [publicKey, await jwk.toPublic(key44)], options()),
        "ERR_JWT_ALGORITHM_NOT_ALLOWED",
      );
    });

    it("crit and b64", async () => {
      await rejectsWith(
        jwt.verify(await forge({ ...header(), crit: ["exp"], exp: 1 }, claims()), publicKey, options()),
        "ERR_JWT_CRITICAL_HEADER",
      );
      await rejectsWith(
        jwt.verify(await forge({ ...header(), crit: ["b64"], b64: false }, claims()), publicKey, options()),
        "ERR_JWT_UNENCODED_PAYLOAD",
      );
      await rejectsWith(
        jwt.verify(await forge({ ...header(), crit: [] }, claims()), publicKey, options()),
        "ERR_JWT_MALFORMED",
      );
    });

    it("typ, when required", async () => {
      const token = await forge(header(), claims());
      await rejectsWith(jwt.verify(token, publicKey, options({ typ: "at+jwt" })), "ERR_JWT_TYPE_MISMATCH", "policy");
      const untyped = await forge({ alg: "ML-DSA-65", kid: publicKey.kid }, claims());
      await rejectsWith(jwt.verify(untyped, publicKey, options({ typ: "JWT" })), "ERR_JWT_TYPE_MISMATCH");
    });

    it("claims: a JSON object without duplicates, with a string iss", async () => {
      for (const payload of ["[]", "not json", '"text"', `{"iss":"${ISS}","iss":"${ISS}","exp":${NOW + 60}}`]) {
        await rejectsWith(jwt.verify(await forge(header(), payload), publicKey, options()), "ERR_JWT_MALFORMED");
      }
      await rejectsWith(
        jwt.verify(await forge(header(), claims({ iss: 7 })), publicKey, options()),
        "ERR_JWT_INVALID_CLAIM",
      );
      await rejectsWith(
        jwt.verify(await forge(header(), claims({ exp: "tomorrow" })), publicKey, options()),
        "ERR_JWT_INVALID_CLAIM",
      );
      const { iss: _iss, ...withoutIss } = claims();
      await rejectsWith(jwt.verify(await forge(header(), withoutIss), publicKey, options()), "ERR_JWT_MISSING_CLAIM");
    });

    it("issuer", async () => {
      await rejectsWith(
        jwt.verify(await forge(header(), claims({ iss: "https://evil.example" })), publicKey, options()),
        "ERR_JWT_UNKNOWN_ISSUER",
        "policy",
      );
    });

    it("key selection: kid, algorithm binding, ambiguity, embedded keys", async () => {
      await rejectsWith(
        jwt.verify(await forge({ ...header(), kid: "unknown" }, claims()), publicKey, options()),
        "ERR_JWT_KEY_NOT_FOUND",
      );
      // ML-DSA-44 is allowed, but the issuer's only key is ML-DSA-65.
      const key44 = await jwk.toKeyPair(await jwk.generate("ML-DSA-44"));
      const as44 = await forge({ alg: "ML-DSA-44" }, claims(), key44.privateKey, "ML-DSA-44");
      await rejectsWith(
        jwt.verify(as44, publicKey, options({ algorithms: ["ML-DSA-65", "ML-DSA-44"] })),
        "ERR_JWT_KEY_NOT_FOUND",
      );
      // No kid and two keys for the algorithm: the key would be a guess.
      const noKid = await forge({ alg: "ML-DSA-65" }, claims());
      await rejectsWith(jwt.verify(noKid, [publicKey, otherPublic], options()), "ERR_JWT_AMBIGUOUS_KEY");
      // No kid and one key: fine.
      expect((await jwt.verify(noKid, publicKey, options())).keyId).toBe(publicKey.kid);
      // A key embedded in the header is never used: signed by an attacker's
      // key that is announced in "jwk", with the trusted kid.
      const attacker = await jwk.toKeyPair(otherPrivate);
      const embedded = await forge({ ...header(), jwk: otherPublic }, claims(), attacker.privateKey);
      await rejectsWith(jwt.verify(embedded, publicKey, options()), "ERR_JWT_SIGNATURE_INVALID", "signature");
      const jku = await forge({ ...header(), jku: "https://evil.example/jwks" }, claims(), attacker.privateKey);
      await rejectsWith(jwt.verify(jku, publicKey, options()), "ERR_JWT_SIGNATURE_INVALID");
    });

    it("signature: tampered payload, header and signature, wrong key, truncations", async () => {
      const token = await forge(header(), claims());
      const [h, p, s] = token.split(".") as [string, string, string];
      const forgedPayload = b64url(JSON.stringify(claims({ sub: "admin" })));
      await rejectsWith(
        jwt.verify(`${h}.${forgedPayload}.${s}`, publicKey, options()),
        "ERR_JWT_SIGNATURE_INVALID",
        "signature",
      );
      const otherHeader = b64url(JSON.stringify({ ...header(), typ: "at+jwt" }));
      await rejectsWith(jwt.verify(`${otherHeader}.${p}.${s}`, publicKey, options()), "ERR_JWT_SIGNATURE_INVALID");
      const signature = fromB64url(s);
      signature[10] = (signature[10] ?? 0) ^ 0x80;
      await rejectsWith(
        jwt.verify(`${h}.${p}.${b64url(signature)}`, publicKey, options()),
        "ERR_JWT_SIGNATURE_INVALID",
      );
      await rejectsWith(
        jwt.verify(`${h}.${p}.${b64url(fromB64url(s).subarray(0, 100))}`, publicKey, options()),
        "ERR_JWT_SIGNATURE_INVALID",
      );
      // An empty signature is well-formed base64url of zero bytes.
      await rejectsWith(jwt.verify(`${h}.${p}.`, publicKey, options()), "ERR_JWT_SIGNATURE_INVALID");
      // The right kid, another key's signature.
      const wrongKey = await forge(header(), claims(), (await jwk.toKeyPair(otherPrivate)).privateKey);
      await rejectsWith(jwt.verify(wrongKey, publicKey, options()), "ERR_JWT_SIGNATURE_INVALID");
      // Every truncation of a valid token is rejected.
      for (let cut = 0; cut < token.length; cut += 97) {
        await expect(jwt.verify(token.slice(0, cut), publicKey, options())).rejects.toBeInstanceOf(LatticegateError);
      }
    });

    it("time: exp (required), nbf and iat, with the leeway", async () => {
      const { exp: _exp, ...withoutExp } = claims();
      await rejectsWith(jwt.verify(await forge(header(), withoutExp), publicKey, options()), "ERR_JWT_MISSING_CLAIM");
      const token = await forge(header(), claims());
      // exp = NOW + 300; default leeway 60 s.
      expect(await jwt.verify(token, publicKey, options({ currentDate: at(NOW + 359) }))).toBeTruthy();
      await rejectsWith(
        jwt.verify(token, publicKey, options({ currentDate: at(NOW + 360) })),
        "ERR_JWT_EXPIRED",
        "policy",
      );
      await rejectsWith(
        jwt.verify(token, publicKey, options({ currentDate: at(NOW + 301), clockTolerance: 0 })),
        "ERR_JWT_EXPIRED",
      );
      const notYet = await forge(header(), claims({ nbf: NOW + 100 }));
      await rejectsWith(jwt.verify(notYet, publicKey, options()), "ERR_JWT_NOT_YET_VALID");
      expect(await jwt.verify(notYet, publicKey, options({ currentDate: at(NOW + 40) }))).toBeTruthy();
      const future = await forge(header(), claims({ iat: NOW + 100 }));
      await rejectsWith(jwt.verify(future, publicKey, options()), "ERR_JWT_ISSUED_IN_FUTURE");
    });

    it("audience", async () => {
      await rejectsWith(
        jwt.verify(await forge(header(), claims({ aud: "billing" })), publicKey, options()),
        "ERR_JWT_AUDIENCE_MISMATCH",
        "policy",
      );
      const { aud: _aud, ...withoutAud } = claims();
      await rejectsWith(jwt.verify(await forge(header(), withoutAud), publicKey, options()), "ERR_JWT_MISSING_CLAIM");
    });
  });

  it("refuses verifier options that would weaken it, with messages naming the option", async () => {
    const token = await jwt.sign(claims(), privateKey);
    const base = { algorithms: ["ML-DSA-65"], issuer: ISS, audience: AUD } as const;
    const cases: [Record<string, unknown>, string][] = [
      [{ ...base, algorithms: [] }, "algorithms"],
      [{ ...base, algorithms: undefined }, "algorithms"],
      [{ ...base, issuer: undefined }, "issuer"],
      [{ ...base, audience: undefined }, "audience"],
      [{ ...base, anyAudience: true }, "anyAudience"],
      [{ ...base, clockTolerance: 60_000 }, "clockTolerance"],
      [{ ...base, maxTokenLength: 0 }, "maxTokenLength"],
      [{ ...base, algorithms: ["ML-DSA-44"] }, "algorithms"],
    ];
    for (const [opts, mention] of cases) {
      const error = await rejectsWith(
        jwt.verify(token, publicKey, opts as unknown as jwt.VerifyOptions),
        "ERR_CONFIGURATION",
        "configuration",
      );
      expect(error.message).toContain(mention);
    }
    await rejectsWith(
      jwt.verify(token, publicKey, { ...base, algorithms: ["HS256"] } as never),
      "ERR_UNKNOWN_ALGORITHM",
    );
    await rejectsWith(
      jwt.verify(token, publicKey, { ...base, algorithms: ["ES256"] } as never),
      "ERR_ALGORITHM_NOT_ENABLED",
    );
    await rejectsWith(
      jwt.verify(token, publicKey, { ...base, algorithms: "ML-DSA-65" } as never),
      "ERR_INVALID_ARGUMENT",
    );
    const privateAsPublic = await rejectsWith(jwt.verify(token, privateKey, base), "ERR_JWK_INVALID", "key");
    expect(privateAsPublic.message).toContain("public JWK");
    await rejectsWith(jwt.verify(`Bearer ${token}`, publicKey, base), "ERR_INVALID_ARGUMENT");
    // @ts-expect-error: options are required
    await rejectsWith(jwt.verify(token, publicKey), "ERR_INVALID_ARGUMENT");
    await rejectsWith(jwt.verify(token, { keys: [] }, base), "ERR_JWK_INVALID");
  });

  // Review finding WASM-1: the wrapper used to rebuild the options from the
  // fields it knows and drop the rest, so a check the caller asked for
  // (subject, maxTokenAge, requiredClaims from the `jose` npm package, or a
  // misspelt clockTolerance) silently never ran and the token verified.
  it("refuses verifier options it does not implement instead of ignoring them", async () => {
    const token = await jwt.sign({ iss: ISS, aud: AUD, sub: "alice" }, privateKey, { currentDate: at(NOW) });
    const base = { algorithms: ["ML-DSA-65"], issuer: ISS, audience: AUD, currentDate: at(NOW) } as const;
    // The jose-style options together, as the review's repro passed them.
    await rejectsWith(
      jwt.verify(token, publicKey, { ...base, subject: "mallory", maxTokenAge: 1, requiredClaims: ["jti"] } as never),
      "ERR_CONFIGURATION",
      "configuration",
    );
    const cases: [Record<string, unknown>, string][] = [
      [{ subject: "mallory" }, "compare claims.sub"],
      [{ maxTokenAge: 1 }, "claims.iat"],
      [{ requiredClaims: ["jti"] }, "always required"],
      [{ clockTolerence: 0 }, "did you mean clockTolerance?"],
      [{ issuers: ISS }, "did you mean issuer?"],
      [{ algorithm: "ML-DSA-65" }, "did you mean algorithms"],
      [{ aud: AUD }, "did you mean audience?"],
      [{ ignoreExpiration: true }, "always rejected"],
      [{ somethingElse: 1 }, "the options are algorithms, issuer"],
    ];
    for (const [extra, advice] of cases) {
      const error = await rejectsWith(
        jwt.verify(token, publicKey, { ...base, ...extra } as never),
        "ERR_CONFIGURATION",
        "configuration",
      );
      const [name] = Object.keys(extra);
      expect(error.message).toContain(`options.${name}`);
      expect(error.message).toContain(advice);
    }
    // An options object built elsewhere (no excess-property check in
    // TypeScript) is checked the same way at run time.
    const built: jwt.VerifyOptions = Object.assign({ ...base }, { subject: "mallory" });
    await rejectsWith(jwt.verify(token, publicKey, built), "ERR_CONFIGURATION");
    // The known options still work, including explicit undefined members.
    const ok = await jwt.verify(token, publicKey, { ...base, typ: undefined, clockTolerance: 0 });
    expect(ok.claims.sub).toBe("alice");
  });

  it("refuses sign options it does not implement", async () => {
    const typ = await rejectsWith(jwt.sign(claims(), privateKey, { typ: "at+jwt" } as never), "ERR_INVALID_ARGUMENT");
    expect(typ.message).toContain("type option");
    const expires = await rejectsWith(
      jwt.sign(claims({ exp: undefined }), privateKey, { expiresin: 60 } as never),
      "ERR_INVALID_ARGUMENT",
    );
    expect(expires.message).toContain("did you mean expiresIn?");
    await rejectsWith(jwt.sign(claims(), privateKey, { audience: AUD } as never), "ERR_INVALID_ARGUMENT");
  });

  // Review finding WASM-4: values JSON cannot represent rejected with a
  // bare TypeError from JSON.stringify.
  it("rejects claims, keys and options that JSON cannot represent with a LatticegateError", async () => {
    await rejectsWith(jwt.sign({ iss: ISS, aud: AUD, n: 1n } as never, privateKey), "ERR_INVALID_ARGUMENT");
    const cyclic: Record<string, unknown> = { iss: ISS, aud: AUD };
    cyclic.self = cyclic;
    await rejectsWith(jwt.sign(cyclic, privateKey), "ERR_INVALID_ARGUMENT");
    const token = await jwt.sign(claims(), privateKey);
    await rejectsWith(jwt.verify(token, { kty: "AKP", big: 1n } as never, options()), "ERR_INVALID_ARGUMENT");
    await rejectsWith(jwt.verify(token, publicKey, options({ typ: 5 })), "ERR_INVALID_ARGUMENT");
    await rejectsWith(jwt.verify(token, publicKey, options({ issuer: 1n })), "ERR_INVALID_ARGUMENT");
  });
});
