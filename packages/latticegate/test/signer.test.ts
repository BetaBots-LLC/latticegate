// createIssuer with a signer (decision record 0019): a key held in a
// key-management service. The issuer verifies every signature it gets back
// with the public key the signer stated when the issuer was created, so a
// wrong, truncated or over-long signature, one by another key, a signer
// that throws or does not answer, and a public key that changes all end in
// a typed error and no token. What the signer states is checked when the
// issuer is created; a signing input over the signer's limit is refused
// before anything is sent. The same cases as crates/jose/tests/signer.rs.

import { describe, expect, it, vi } from "vitest";
import { createIssuer, type IssuerOptions, type Signer, type SignerSignOptions } from "../dist/issuer.js";
import { type JwsAlgorithm, jwk, jwt, LatticegateError, mldsa, type PublicJwk } from "../dist/node.js";
import { AUDIENCE, ISSUER, rejects } from "./kit-helpers.js";

/**
 * Settles as `promise` does, or rejects after `ms` milliseconds: no test waits on the issuer without a limit of
 * its own, so a signature that never ends fails its test by this assertion instead of hanging the run.
 */
async function within<T>(promise: Promise<T>, ms = 10_000): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(
      () => reject(new Error(`did not settle within ${ms} ms: the issuer's deadline did not hold`)),
      ms,
    );
  });
  try {
    return await Promise.race([promise, limit]);
  } finally {
    clearTimeout(timer);
  }
}

type Behaviour =
  | "honest"
  | "wrong-message"
  | "truncated"
  | "over-long"
  | "other-key"
  | "changes-key"
  | "unavailable"
  | "refused"
  | "foreign-refused"
  | "throws"
  | "hangs"
  | "not-bytes";

interface Fake {
  readonly signer: Signer;
  readonly sent: Uint8Array[];
  readonly publicKey: PublicJwk;
  readonly aborted: () => number;
  readonly reads: () => Record<string, number>;
}

async function fake(
  behaviour: Behaviour,
  algorithm: JwsAlgorithm = "ML-DSA-65",
  maxMessageLength?: number,
): Promise<Fake> {
  const pair = await mldsa.generateKeyPair(algorithm);
  const other = await mldsa.generateKeyPair(algorithm);
  const publicKey = await jwk.fromPublicKey(algorithm, pair.publicKey);
  const otherPublic = await jwk.fromPublicKey(algorithm, other.publicKey);
  const sent: Uint8Array[] = [];
  const reads: Record<string, number> = { algorithm: 0, publicKey: 0, maxMessageLength: 0, sign: 0 };
  let aborted = 0;
  const sign = async (message: Uint8Array, options: SignerSignOptions): Promise<Uint8Array> => {
    expect(options.signal).toBeInstanceOf(AbortSignal);
    sent.push(message.slice());
    switch (behaviour) {
      case "honest":
        return mldsa.sign(algorithm, pair.privateKey, message);
      case "wrong-message":
        return mldsa.sign(algorithm, pair.privateKey, "other bytes");
      case "truncated":
        return (await mldsa.sign(algorithm, pair.privateKey, message)).subarray(1);
      case "over-long": {
        const signature = await mldsa.sign(algorithm, pair.privateKey, message);
        return new Uint8Array([...signature, 0]);
      }
      case "other-key":
      case "changes-key":
        return mldsa.sign(algorithm, other.privateKey, message);
      case "unavailable":
        throw new LatticegateError(
          "ERR_SIGNER_UNAVAILABLE",
          "the service is throttling: try again later",
          "unavailable",
        );
      case "refused":
        throw new LatticegateError("ERR_SIGNER_REFUSED", "the key is disabled: enable it or rotate", "configuration");
      case "foreign-refused":
        // A LatticegateError of another copy of the package: matched by name and code.
        throw Object.assign(new Error("the key is pending deletion: cancel it or rotate"), {
          name: "LatticegateError",
          code: "ERR_SIGNER_REFUSED",
        });
      case "throws":
        throw new TypeError("socket hang up\nat line 2");
      case "hangs":
        return new Promise<Uint8Array>((_resolve, reject) => {
          options.signal.addEventListener("abort", () => {
            aborted++;
            reject(options.signal.reason);
          });
        });
      case "not-bytes":
        // The right bytes, in an array: refused, because sign must resolve to a Uint8Array.
        return Array.from(await mldsa.sign(algorithm, pair.privateKey, message)) as unknown as Uint8Array;
    }
  };
  const signer: Signer = {
    get algorithm() {
      reads.algorithm = (reads.algorithm ?? 0) + 1;
      return algorithm;
    },
    get publicKey() {
      reads.publicKey = (reads.publicKey ?? 0) + 1;
      return behaviour === "changes-key" && (reads.publicKey ?? 0) > 1 ? otherPublic : publicKey;
    },
    get maxMessageLength() {
      reads.maxMessageLength = (reads.maxMessageLength ?? 0) + 1;
      return maxMessageLength;
    },
    get sign() {
      reads.sign = (reads.sign ?? 0) + 1;
      return sign;
    },
  };
  return { signer, sent, publicKey, aborted: () => aborted, reads: () => ({ ...reads }) };
}

const options = (signer: Signer, more: Partial<IssuerOptions> = {}): IssuerOptions => ({
  issuer: ISSUER,
  audience: AUDIENCE,
  signer,
  ...more,
});

const verify = async (token: string, keys: Awaited<ReturnType<Awaited<ReturnType<typeof createIssuer>>["jwks"]>>) =>
  jwt.verify(token, keys, {
    algorithms: ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
    issuer: ISSUER,
    audience: AUDIENCE,
    typ: "at+jwt",
  });

describe("createIssuer with a signer", () => {
  it("issues tokens that verify with the published set; what is sent is exactly the signing input", async () => {
    for (const algorithm of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const) {
      const { signer, sent, publicKey } = await fake("honest", algorithm);
      const issuer = await createIssuer(options(signer));
      expect(issuer.algorithm).toBe(algorithm);
      expect(issuer.keyId).toBe(await jwk.thumbprint(publicKey));
      expect(issuer.publicKey).toEqual({ ...publicKey, kid: issuer.keyId });
      expect(sent).toHaveLength(0); // nothing is signed to create the issuer
      const token = await within(issuer.sign({ sub: "user-123", scope: "orders:read" }));
      const verified = await verify(token, await issuer.jwks());
      expect(verified.claims).toMatchObject({ sub: "user-123", iss: ISSUER, aud: AUDIENCE });
      expect(verified.header).toEqual({ alg: algorithm, kid: issuer.keyId, typ: "at+jwt" });
      expect(sent).toHaveLength(1);
      const input = token.slice(0, token.lastIndexOf("."));
      expect(new TextDecoder().decode(sent[0])).toBe(input);
      // The lifetime and the time of one token, as with a local key.
      const dated = await within(
        issuer.sign({ sub: "u" }, { expiresIn: 60, currentDate: new Date(1_800_000_000_000) }),
      );
      const claims = JSON.parse(Buffer.from(dated.split(".")[1] ?? "", "base64url").toString());
      expect(claims.exp - claims.iat).toBe(60);
      expect(claims.iat).toBe(1_800_000_000);
    }
  });

  it("uses the public key's kid when it has one", async () => {
    const { signer, publicKey } = await fake("honest");
    const labelled: Signer = {
      algorithm: signer.algorithm,
      publicKey: { ...publicKey, kid: "kms-2026-12" },
      sign: signer.sign,
    };
    const issuer = await createIssuer(options(labelled));
    expect(issuer.keyId).toBe("kms-2026-12");
    const token = await within(issuer.sign({ sub: "u" }));
    expect((await verify(token, await issuer.jwks())).keyId).toBe("kms-2026-12");
  });

  it("refuses a wrong signature and returns no token", async () => {
    const { signer, sent } = await fake("wrong-message");
    const issuer = await createIssuer(options(signer));
    const error = await rejects(within(issuer.sign({ sub: "u" })), "ERR_SIGNER_SIGNATURE_INVALID");
    expect(error.kind).toBe("configuration");
    expect(error.message).toMatch(/does not verify/);
    expect(error.message).toMatch(/no token was issued/);
    expect(sent).toHaveLength(1);
  });

  it("refuses truncated and over-long signatures by their length", async () => {
    for (const [behaviour, length] of [
      ["truncated", 3308],
      ["over-long", 3310],
    ] as const) {
      const issuer = await createIssuer(options((await fake(behaviour)).signer));
      const error = await rejects(within(issuer.sign({ sub: "u" })), "ERR_SIGNER_SIGNATURE_INVALID");
      expect(error.message).toContain(`returned ${length} bytes`);
      expect(error.message).toContain("3309");
    }
  });

  it("refuses a signature by another key, and an answer that is not bytes", async () => {
    for (const behaviour of ["other-key", "not-bytes"] as const) {
      const issuer = await createIssuer(options((await fake(behaviour)).signer));
      await rejects(within(issuer.sign({ sub: "u" })), "ERR_SIGNER_SIGNATURE_INVALID");
    }
  });

  it("reads the public key once: a key that changes afterwards changes nothing it publishes", async () => {
    const { signer, publicKey, reads } = await fake("changes-key");
    const issuer = await createIssuer(options(signer));
    expect(issuer.publicKey.pub).toBe(publicKey.pub);
    expect((await issuer.jwks()).keys).toHaveLength(1);
    await rejects(within(issuer.sign({ sub: "u" })), "ERR_SIGNER_SIGNATURE_INVALID");
    await rejects(within(issuer.sign({ sub: "u" })), "ERR_SIGNER_SIGNATURE_INVALID");
    // Every member is read once, when the issuer is created.
    expect(reads()).toEqual({ algorithm: 1, publicKey: 1, maxMessageLength: 1, sign: 1 });
  });

  it("keeps the meaning of the signer's own errors, and makes anything else thrown ERR_SIGNER_UNAVAILABLE", async () => {
    const unavailable = await rejects(
      within((await createIssuer(options((await fake("unavailable")).signer))).sign({ sub: "u" })),
      "ERR_SIGNER_UNAVAILABLE",
    );
    expect(unavailable.kind).toBe("unavailable");
    const refused = await rejects(
      within((await createIssuer(options((await fake("refused")).signer))).sign({ sub: "u" })),
      "ERR_SIGNER_REFUSED",
    );
    expect(refused.kind).toBe("configuration");
    const foreign = await rejects(
      within((await createIssuer(options((await fake("foreign-refused")).signer))).sign({ sub: "u" })),
      "ERR_SIGNER_REFUSED",
    );
    expect(foreign).toBeInstanceOf(LatticegateError);
    expect(foreign.message).toContain("pending deletion");
    const thrown = await rejects(
      within((await createIssuer(options((await fake("throws")).signer))).sign({ sub: "u" })),
      "ERR_SIGNER_UNAVAILABLE",
    );
    expect(thrown.message).toContain("TypeError: socket hang up?at line 2");
    expect(thrown.message).toContain("503");
    // Rebuilt from its code and a cleaned message: the signer's error is not kept as the cause.
    expect(thrown.cause).toBeUndefined();
  });

  it("gives up on a signer that does not answer within signerTimeout, and aborts it", async () => {
    const { signer, aborted } = await fake("hangs");
    const issuer = await createIssuer(options(signer, { signerTimeout: 0.2 }));
    const started = Date.now();
    const error = await rejects(within(issuer.sign({ sub: "u" })), "ERR_SIGNER_UNAVAILABLE");
    expect(Date.now() - started).toBeGreaterThanOrEqual(190);
    expect(error.message).toContain("no answer within 0.2 s (signerTimeout)");
    expect(aborted()).toBe(1);
  });

  it("refuses a signing input over the signer's limit before anything is sent", async () => {
    const { signer, sent } = await fake("honest", "ML-DSA-65", 600);
    const issuer = await createIssuer(options(signer));
    await within(issuer.sign({ sub: "u" }));
    expect(sent).toHaveLength(1);
    const error = await rejects(within(issuer.sign({ sub: "u", profile: "x".repeat(500) })), "ERR_INVALID_ARGUMENT");
    expect(error.message).toContain("600 bytes the signer signs whole");
    expect(error.message).toContain('"profile"');
    await rejects(within(issuer.sign({ sub: "u", profile: "x".repeat(20_000) })), "ERR_INVALID_ARGUMENT");
    expect(sent).toHaveLength(1);
  });

  it("keeps every check of the claims, before anything is sent", async () => {
    const { signer, sent } = await fake("honest");
    const issuer = await createIssuer(options(signer));
    await rejects(within(issuer.sign({ sub: "u", iss: ISSUER })), "ERR_INVALID_ARGUMENT");
    await rejects(within(issuer.sign({ sub: "" })), "ERR_INVALID_ARGUMENT");
    await rejects(within(issuer.sign({ sub: "u" }, { expiresIn: 86_401 })), "ERR_INVALID_ARGUMENT");
    await rejects(within(issuer.sign({ sub: "u", latticegate_test_token: true })), "ERR_INVALID_ARGUMENT");
    expect(sent).toHaveLength(0);
  });
});

describe("what a signer hands back cannot reach past the issuer's checks", () => {
  it("rebuilds a signer's error: its code, a cleaned and clipped message, no cause, no other property", async () => {
    const { signer, publicKey } = await fake("honest");
    const leaky = Object.assign(
      new LatticegateError(
        "ERR_SIGNER_REFUSED",
        `AccessDenied for arn:aws:iam::111122223333:role/issuer\r\nRequestId: 1234 ${"x".repeat(500)}`,
        "configuration",
        { cause: new Error("the SDK's own error") },
      ),
      { $metadata: { requestId: "1234" }, roleArn: "arn:aws:iam::111122223333:role/issuer" },
    );
    const issuer = await createIssuer(
      options({
        algorithm: "ML-DSA-65",
        publicKey,
        sign: async () => {
          throw leaky;
        },
      }),
    );
    void signer;
    const error = await rejects(within(issuer.sign({ sub: "u" })), "ERR_SIGNER_REFUSED");
    expect(error).not.toBe(leaky);
    expect(error.cause).toBeUndefined();
    expect(Object.keys(error)).not.toContain("roleArn");
    expect(Object.keys(error)).not.toContain("$metadata");
    expect(error.message).not.toMatch(/[\r\n]/);
    expect(error.message).toContain("AccessDenied for arn");
    expect(error.message).not.toContain("x".repeat(250));
  });

  it("turns what a hostile signer hands back into a signer error: a Proxy, a throwing getter", async () => {
    const { publicKey } = await fake("honest");
    const pair = await mldsa.generateKeyPair("ML-DSA-65");
    const proxied = await createIssuer(
      options({
        algorithm: "ML-DSA-65",
        publicKey,
        sign: async (message) => new Proxy(await mldsa.sign("ML-DSA-65", pair.privateKey, message), {}),
      }),
    );
    await rejects(within(proxied.sign({ sub: "u" })), "ERR_SIGNER_SIGNATURE_INVALID");
    const unreadable = await createIssuer(
      options({
        algorithm: "ML-DSA-65",
        publicKey,
        sign: async () => {
          throw Object.defineProperty(new Error(), "message", {
            get() {
              throw new TypeError("a getter that throws");
            },
          });
        },
      }),
    );
    const error = await rejects(within(unreadable.sign({ sub: "u" })), "ERR_SIGNER_UNAVAILABLE");
    expect(error.message).toContain("could not be read");
  });

  it("signs and verifies with its own copy of the public key: changing issuer.publicKey changes nothing", async () => {
    const { signer } = await fake("honest");
    const issuer = await createIssuer(options(signer));
    (issuer.publicKey as { kid?: string }).kid = "someone-else";
    (issuer.publicKey as { pub?: string }).pub = "AAAA";
    const token = await within(issuer.sign({ sub: "u" }));
    const verified = await verify(token, await issuer.jwks());
    expect(verified.keyId).toBe(issuer.keyId);
    expect(verified.header.kid).not.toBe("someone-else");
  });

  it("copies the signature: a signer that changes its buffer after it resolves changes no token", async () => {
    // The signer keeps zeroing the bytes it returned for many microtask turns after resolving: whenever
    // that starts, the issuer returns a token that verifies, or none (ERR_SIGNER_SIGNATURE_INVALID),
    // never one that does not verify; once the issuer has taken its copy, it always returns a valid one.
    const pair = await mldsa.generateKeyPair("ML-DSA-65");
    const publicKey = await jwk.fromPublicKey("ML-DSA-65", pair.publicKey);
    const outcomes: string[] = [];
    for (let delay = 0; delay <= 40; delay++) {
      const issuer = await createIssuer(
        options({
          algorithm: "ML-DSA-65",
          publicKey,
          sign: async (message) => {
            const signature = await mldsa.sign("ML-DSA-65", pair.privateKey, message);
            let turns = 0;
            const scribble = () => {
              if (turns >= delay) signature.fill(0);
              if (turns++ < delay + 200) queueMicrotask(scribble);
            };
            queueMicrotask(scribble);
            return signature;
          },
        }),
      );
      try {
        const token = await within(issuer.sign({ sub: "u" }));
        await verify(token, await issuer.jwks());
        outcomes.push("token");
      } catch (error) {
        expect((error as LatticegateError).code).toBe("ERR_SIGNER_SIGNATURE_INVALID");
        outcomes.push("refused");
      }
    }
    const firstToken = outcomes.indexOf("token");
    expect(firstToken, outcomes.join(" ")).toBeGreaterThanOrEqual(0);
    expect(
      outcomes.slice(firstToken).every((outcome) => outcome === "token"),
      outcomes.join(" "),
    ).toBe(true);
  });

  it("leaves no unhandled rejection when a signer settles after the deadline", async () => {
    const { publicKey } = await fake("honest");
    const unhandled: unknown[] = [];
    const listener = (reason: unknown) => unhandled.push(reason);
    process.on("unhandledRejection", listener);
    try {
      for (const settle of ["reject", "resolve"] as const) {
        const issuer = await createIssuer(
          options(
            {
              algorithm: "ML-DSA-65",
              publicKey,
              sign: () =>
                new Promise<Uint8Array>((resolve, reject) =>
                  setTimeout(
                    () => (settle === "reject" ? reject(new Error("late")) : resolve(new Uint8Array(3309))),
                    150,
                  ),
                ),
            },
            { signerTimeout: 0.05 },
          ),
        );
        await rejects(within(issuer.sign({ sub: "u" })), "ERR_SIGNER_UNAVAILABLE");
      }
      await new Promise((resolve) => setTimeout(resolve, 300));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", listener);
    }
  });

  it("discards an answer that comes after the deadline from a signer that blocked the event loop", async () => {
    // The timer cannot fire while the signer blocks; its answer then settles first, and is discarded. The bytes
    // are not a signature: taken, they would end in ERR_SIGNER_SIGNATURE_INVALID.
    const { publicKey } = await fake("honest");
    let aborted = false;
    const issuer = await createIssuer(
      options(
        {
          algorithm: "ML-DSA-65",
          publicKey,
          sign: (_message, { signal }) => {
            signal.addEventListener("abort", () => {
              aborted = true;
            });
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 150);
            return Promise.resolve(new Uint8Array(3309));
          },
        },
        { signerTimeout: 0.05 },
      ),
    );
    const error = await rejects(within(issuer.sign({ sub: "u" })), "ERR_SIGNER_UNAVAILABLE");
    expect(error.message).toContain("no answer within 0.05 s (signerTimeout)");
    expect(aborted).toBe(false);
  });

  it("keeps the deadline when the signal's listeners throw, or answer from the abort", async () => {
    const { publicKey } = await fake("honest");
    // A signer that answers from its abort listener answers too late: the deadline passed first.
    const answersOnAbort = await createIssuer(
      options(
        {
          algorithm: "ML-DSA-65",
          publicKey,
          sign: (_message, { signal }) =>
            new Promise<Uint8Array>((resolve) => {
              signal.addEventListener("abort", () => resolve(new Uint8Array(3309)));
            }),
        },
        { signerTimeout: 0.05 },
      ),
    );
    await rejects(within(answersOnAbort.sign({ sub: "u" })), "ERR_SIGNER_UNAVAILABLE");
    // Where a listener's error escapes abort() (Node.js reports it later, as an uncaught exception), the deadline
    // still ends the call. Only the issuer's controller throws: the test runner aborts controllers of its own (on a
    // test's timeout, before it fails the test), and one that threw there would hang the run.
    let theirs: AbortSignal | undefined;
    let threw = 0;
    const original = AbortController.prototype.abort;
    const abort = vi.spyOn(AbortController.prototype, "abort").mockImplementation(function (
      this: AbortController,
      reason?: unknown,
    ) {
      if (this.signal === theirs) {
        threw++;
        throw new Error("a listener of the signal threw");
      }
      original.call(this, reason);
    });
    try {
      const issuer = await createIssuer(
        options(
          {
            algorithm: "ML-DSA-65",
            publicKey,
            sign: (_message, { signal }) => {
              theirs = signal;
              return new Promise<Uint8Array>(() => undefined);
            },
          },
          { signerTimeout: 0.05 },
        ),
      );
      const error = await rejects(within(issuer.sign({ sub: "u" })), "ERR_SIGNER_UNAVAILABLE");
      expect(error.message).toContain("no answer within 0.05 s (signerTimeout)");
      expect(threw).toBe(1);
    } finally {
      abort.mockRestore();
    }
  });

  it("refuses at once, without asking the signer, past maxSignaturesInFlight", async () => {
    const { signer, sent } = await fake("hangs");
    const issuer = await createIssuer(options(signer, { signerTimeout: 0.2, maxSignaturesInFlight: 2 }));
    const results = await Promise.allSettled(Array.from({ length: 5 }, () => within(issuer.sign({ sub: "u" }))));
    const messages = results.map((result) => (result.status === "rejected" ? (result.reason as Error).message : ""));
    expect(messages.filter((message) => message.includes("maxSignaturesInFlight"))).toHaveLength(3);
    expect(messages.filter((message) => message.includes("no answer within 0.2 s"))).toHaveLength(2);
    expect(sent).toHaveLength(2);
    // The slots are free again.
    await rejects(within(issuer.sign({ sub: "u" })), "ERR_SIGNER_UNAVAILABLE");
    expect(sent).toHaveLength(3);
  });
});

describe("what a signer states is checked when the issuer is created", () => {
  it("refuses an algorithm that is not ML-DSA, or not its public key's", async () => {
    const { signer, publicKey, sent } = await fake("honest");
    for (const algorithm of ["RS256", "ML-DSA-66", undefined]) {
      await rejects(
        createIssuer(options({ ...signer, algorithm: algorithm as JwsAlgorithm, publicKey, sign: signer.sign })),
        "ERR_CONFIGURATION",
      );
    }
    const mismatch = await rejects(
      createIssuer(options({ algorithm: "ML-DSA-44", publicKey, sign: signer.sign })),
      "ERR_CONFIGURATION",
    );
    expect(mismatch.message).toContain("ML-DSA-44");
    expect(mismatch.message).toContain("ML-DSA-65");
    expect(sent).toHaveLength(0);
  });

  it("refuses a public key that is not one, or that holds private material", async () => {
    const { signer } = await fake("honest");
    const privateJwk = await jwk.generate();
    for (const publicKey of [undefined, "a key", { kty: "AKP", alg: "ML-DSA-65", pub: "AAAA" }, privateJwk]) {
      await rejects(
        createIssuer(options({ algorithm: "ML-DSA-65", publicKey: publicKey as PublicJwk, sign: signer.sign })),
        "ERR_CONFIGURATION",
      );
    }
  });

  it("refuses a sign that is not a function, a limit that is not a byte count, a timeout out of range", async () => {
    const { signer, publicKey } = await fake("honest");
    await rejects(
      createIssuer(options({ algorithm: "ML-DSA-65", publicKey, sign: "nope" } as unknown as Signer)),
      "ERR_CONFIGURATION",
    );
    for (const maxMessageLength of [0, 1.5, "4096", -1]) {
      await rejects(
        createIssuer(options({ algorithm: "ML-DSA-65", publicKey, sign: signer.sign, maxMessageLength } as Signer)),
        "ERR_CONFIGURATION",
      );
    }
    for (const signerTimeout of [0, 61, "5", Number.NaN]) {
      await rejects(createIssuer(options(signer, { signerTimeout: signerTimeout as number })), "ERR_CONFIGURATION");
    }
    for (const maxSignaturesInFlight of [0, 10_001, 1.5, "8"]) {
      await rejects(
        createIssuer(options(signer, { maxSignaturesInFlight: maxSignaturesInFlight as number })),
        "ERR_CONFIGURATION",
      );
    }
  });

  it("takes one key or one signer, and signerTimeout only with a signer", async () => {
    const { signer } = await fake("honest");
    const key = await jwk.generate();
    const both = await rejects(createIssuer({ ...options(signer), key }), "ERR_CONFIGURATION");
    expect(both.message).toContain("both given");
    const pointless = await rejects(
      createIssuer({ issuer: ISSUER, audience: AUDIENCE, key, signerTimeout: 5 }),
      "ERR_CONFIGURATION",
    );
    expect(pointless.message).toContain("has none");
    const pointlessBound = await rejects(
      createIssuer({ issuer: ISSUER, audience: AUDIENCE, key, maxSignaturesInFlight: 8 }),
      "ERR_CONFIGURATION",
    );
    expect(pointlessBound.message).toContain("has none");
    const none = await rejects(createIssuer({ issuer: ISSUER, audience: AUDIENCE }), "ERR_CONFIGURATION");
    expect(none.message).toContain("signer");
  });

  it("refuses the signer's key published twice, and rotates as with local keys", async () => {
    const current = await fake("honest");
    const next = await fake("honest");
    await rejects(createIssuer(options(current.signer, { nextKeys: [current.publicKey] })), "ERR_CONFIGURATION");
    const step1 = await createIssuer(options(current.signer, { nextKeys: [next.publicKey] }));
    const oldToken = await within(step1.sign({ sub: "u" }));
    const step2 = await createIssuer(options(next.signer, { previousKeys: [current.publicKey] }));
    const newToken = await within(step2.sign({ sub: "u" }));
    for (const token of [oldToken, newToken]) {
      await verify(token, await step1.jwks());
      await verify(token, await step2.jwks());
    }
  });
});
