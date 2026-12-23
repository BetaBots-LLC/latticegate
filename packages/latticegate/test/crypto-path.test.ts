// Decision record 0014: the runtime's own ML-DSA and ML-KEM, chosen per
// parameter set by a known-answer self-test, behind the same API. These
// tests use fresh copies of the built package (test/copies.ts), each with
// its own switch and self-test results, and change this realm's
// crypto.subtle to play runtimes that lack an algorithm, cannot pass
// contexts, accept every signature, or fail after their self-test.

import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { copyOn, dirOf, flipBase64, freshCopy, plantVectors, runtimeHasMlDsaAndMlKem } from "./copies.js";

const has = await runtimeHasMlDsaAndMlKem();
const ALGORITHMS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] as const;

/** Rejects with a LatticegateError of `code`; returns it. */
async function rejects(promise: Promise<unknown>, code: string): Promise<Error & { code: string; kind: string }> {
  const error = await promise.then(
    () => expect.fail(`expected ${code}`),
    (e: unknown) => e as Error & { code: string; kind: string },
  );
  expect(error.code, error.message).toBe(code);
  return error;
}

type Method = "importKey" | "sign" | "verify" | "encapsulateBits" | "decapsulateBits";
const subtle = globalThis.crypto.subtle as unknown as Record<Method, (...args: unknown[]) => Promise<unknown>>;
const patched: Method[] = [];

/** Replaces one method of this realm's crypto.subtle until the test ends. */
function patch(
  method: Method,
  replacement: (original: (...args: unknown[]) => Promise<unknown>, ...args: unknown[]) => Promise<unknown>,
) {
  const original = Object.getPrototypeOf(subtle)[method] as (...args: unknown[]) => Promise<unknown>;
  Object.defineProperty(subtle, method, {
    configurable: true,
    value: (...args: unknown[]) => replacement((...a: unknown[]) => original.apply(subtle, a), ...args),
  });
  patched.push(method);
}

afterEach(() => {
  for (const method of patched.splice(0)) delete (subtle as Partial<Record<Method, unknown>>)[method];
});

const notSupported = () => Promise.reject(new DOMException("Unrecognized algorithm name", "NotSupportedError"));

describe("the switch", () => {
  it('init({ crypto: "wasm" }) forces latticegate\'s WebAssembly for every parameter set', async () => {
    const lg = await copyOn("wasm");
    const result = await lg.info();
    expect(result.backend).toBe("wasm");
    expect(result.crypto).toBe("wasm");
    for (const algorithm of ALGORITHMS) {
      expect(result.primitives[algorithm]).toMatchObject({
        path: "wasm",
        reason: 'forced by init({ crypto: "wasm" })',
      });
    }
    // and it works
    const pair = await lg.mldsa.generateKeyPair("ML-DSA-65");
    expect(
      await lg.mldsa.verify("ML-DSA-65", pair.publicKey, "m", await lg.mldsa.sign("ML-DSA-65", pair.privateKey, "m")),
    ).toBe(true);
  });

  it("LATTICEGATE_CRYPTO=wasm forces WebAssembly; init({ crypto }) takes precedence over it", async () => {
    const fromEnvironment = await freshCopy({ env: { LATTICEGATE_CRYPTO: "wasm" } });
    const result = await fromEnvironment.info();
    expect(result.crypto).toBe("wasm");
    expect(result.primitives["ML-KEM-768"].reason).toBe("forced by LATTICEGATE_CRYPTO=wasm");
    const overridden = await freshCopy({ env: { LATTICEGATE_CRYPTO: "wasm" } });
    await overridden.init({ crypto: "auto" });
    expect((await overridden.info()).crypto).toBe("auto");
  });

  it("an invalid LATTICEGATE_CRYPTO is an error at the first operation that names the values", async () => {
    const lg = await freshCopy({ env: { LATTICEGATE_CRYPTO: "native" } });
    const error = await rejects(lg.mldsa.generateKeyPair("ML-DSA-65"), "ERR_CONFIGURATION");
    expect(error.message).toContain("LATTICEGATE_CRYPTO");
    expect(error.message).toContain("auto, wasm or runtime");
    await rejects(lg.info(), "ERR_CONFIGURATION");
    // An explicit option wins over the bad variable.
    const fixed = await freshCopy({ env: { LATTICEGATE_CRYPTO: "native" } });
    await fixed.init({ crypto: "wasm" });
    expect((await fixed.info()).crypto).toBe("wasm");
  });

  it("init({ crypto }) is checked, and cannot change the path once an operation has run", async () => {
    const lg = await freshCopy({ env: { LATTICEGATE_CRYPTO: undefined } });
    await rejects(lg.init({ crypto: "native" as never }), "ERR_INVALID_ARGUMENT");
    await rejects(lg.init({ crypto: "wasm", cryptography: "x" } as never), "ERR_INVALID_ARGUMENT");
    await lg.mlkem.generateKeyPair("ML-KEM-768");
    await rejects(lg.init({ crypto: "wasm" }), "ERR_CONFIGURATION");
    await lg.init({ crypto: "auto" }); // the same value is fine
    await lg.init(); // and so is loading again
  });
});

describe.skipIf(!has)(`the runtime path, ${process.version} crypto.subtle`, () => {
  it("auto: every parameter set this runtime has runs there after passing its self-test, and info() says so", async () => {
    const lg = await freshCopy({ env: { LATTICEGATE_CRYPTO: undefined } });
    const result = await lg.info();
    expect(result.crypto).toBe("auto");
    expect(result.backend).toBe("runtime");
    for (const algorithm of ALGORITHMS) {
      const entry = result.primitives[algorithm];
      expect(entry.path, entry.reason).toBe("runtime");
      expect(entry.implementation).toContain(`Node.js ${process.versions.node}`);
      expect(entry.reason).toContain("passed the known-answer self-test");
      expect(entry.selfTest?.passed).toBe(true);
      expect(entry.selfTest?.vectors.join(" ")).toMatch(/NIST ACVP-Server [0-9a-f]{12} ML-(DSA|KEM)-keyGen/);
    }
    expect(result.primitives["ML-DSA-65"].contexts).toBe(true);
    expect(result.components.map((c) => c.name)).toContain(result.primitives["ML-DSA-65"].implementation);
  });

  it("a planted wrong known answer: that parameter set is refused the runtime path, info() says why, and it still works", async () => {
    const lg = await freshCopy({
      env: { LATTICEGATE_CRYPTO: undefined },
      mutate: (copy) =>
        plantVectors(copy, (v) => {
          const dsa = v["ML-DSA-65"] as Record<string, Record<string, string>>;
          (dsa.keyGen as Record<string, string>).publicKey = flipBase64(dsa.keyGen?.publicKey ?? "", 9);
          const dsa44 = v["ML-DSA-44"] as Record<string, Record<string, string>>;
          (dsa44.signature as Record<string, string>).signature = flipBase64(dsa44.signature?.signature ?? "", 50);
          const kem = v["ML-KEM-768"] as Record<string, Record<string, string>>;
          (kem.decapsulation as Record<string, string>).rejectionSecret = flipBase64(
            kem.decapsulation?.rejectionSecret ?? "",
          );
        }),
    });
    const result = await lg.info();
    expect(result.backend).toBe("mixed");
    const why = (algorithm: (typeof ALGORITHMS)[number]) => result.primitives[algorithm];
    expect(why("ML-DSA-65")).toMatchObject({ path: "wasm", selfTest: { passed: false } });
    expect(why("ML-DSA-65").reason).toMatch(
      /failed the known-answer self-test: key generation from the seed of NIST ACVP-Server \w+ ML-DSA-keyGen-FIPS204 tcId 26 gave a different public key/,
    );
    expect(why("ML-DSA-44").path).toBe("wasm");
    expect(why("ML-DSA-44").reason).toMatch(
      /the signature of NIST ACVP-Server \w+ ML-DSA-sigGen-FIPS204 tcId 6 does not verify/,
    );
    expect(why("ML-KEM-768").path).toBe("wasm");
    expect(why("ML-KEM-768").reason).toContain("gave a different implicit-rejection secret");
    for (const algorithm of ["ML-DSA-87", "ML-KEM-512", "ML-KEM-1024"] as const)
      expect(why(algorithm).path).toBe("runtime");
    // The refused sets run in WebAssembly, with results the runtime accepts.
    const reference = await copyOn("runtime");
    const pair = await lg.mldsa.generateKeyPair("ML-DSA-65");
    const signature = await lg.mldsa.sign("ML-DSA-65", pair.privateKey, "planted");
    expect(await reference.mldsa.verify("ML-DSA-65", pair.publicKey, "planted", signature)).toBe(true);
  });

  it("a planted wrong known answer under LATTICEGATE_CRYPTO=runtime: calls of that set fail with ERR_CONFIGURATION, others run", async () => {
    const lg = await freshCopy({
      env: { LATTICEGATE_CRYPTO: "runtime" },
      mutate: (copy) =>
        plantVectors(copy, (v) => {
          const kem = v["ML-KEM-1024"] as Record<string, Record<string, string>>;
          (kem.keyGen as Record<string, string>).publicKey = flipBase64(kem.keyGen?.publicKey ?? "", 3);
        }),
    });
    const error = await rejects(lg.mlkem.generateKeyPair("ML-KEM-1024"), "ERR_CONFIGURATION");
    expect(error.message).toContain("forced by LATTICEGATE_CRYPTO=runtime, but");
    expect(error.message).toContain("gave a different encapsulation key");
    expect(error.message).toContain("auto");
    expect((await lg.info()).primitives["ML-KEM-1024"].path).toBe("none");
    const pair = await lg.mlkem.generateKeyPair("ML-KEM-768");
    expect(pair.privateKey.length).toBe(64);
  });

  it("a runtime that lacks a parameter set: auto uses WebAssembly for it; runtime is an error that says so", async () => {
    patch("importKey", (original, format, data, algorithm, ...rest) =>
      (algorithm as { name: string }).name === "ML-KEM-512"
        ? notSupported()
        : original(format, data, algorithm, ...rest),
    );
    const auto = await freshCopy({ env: { LATTICEGATE_CRYPTO: "auto" } });
    const result = await auto.info();
    expect(result.primitives["ML-KEM-512"].path).toBe("wasm");
    expect(result.primitives["ML-KEM-512"].reason).toMatch(
      /cannot run it: its crypto.subtle has no ML-KEM-512 with "raw-seed" keys \(NotSupportedError/,
    );
    expect(result.primitives["ML-KEM-512"].selfTest).toBeUndefined();
    expect(result.primitives["ML-KEM-768"].path).toBe("runtime");
    const pair = await auto.mlkem.generateKeyPair("ML-KEM-512");
    const sent = await auto.mlkem.encapsulate("ML-KEM-512", pair.publicKey);
    expect(await auto.mlkem.decapsulate("ML-KEM-512", pair.privateKey, sent.ciphertext)).toEqual(sent.sharedSecret);

    const forced = await freshCopy({ env: { LATTICEGATE_CRYPTO: "runtime" } });
    const error = await rejects(forced.mlkem.encapsulate("ML-KEM-512", pair.publicKey), "ERR_CONFIGURATION");
    expect(error.message).toMatch(
      /ML-KEM-512 cannot run here: forced by LATTICEGATE_CRYPTO=runtime, but .* has no ML-KEM-512/,
    );
    // An argument the core refuses is still the core's error, not the switch's.
    await rejects(forced.mlkem.encapsulate("ML-KEM-512", new Uint8Array(3)), "ERR_INVALID_LENGTH");
    expect((await forced.mlkem.generateKeyPair("ML-KEM-1024")).algorithm).toBe("ML-KEM-1024");
  });

  it("a runtime that accepts every signature fails the self-test", async () => {
    patch("verify", () => Promise.resolve(true));
    const lg = await freshCopy({ env: { LATTICEGATE_CRYPTO: undefined } });
    const result = await lg.info();
    for (const algorithm of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const) {
      expect(result.primitives[algorithm].path).toBe("wasm");
      expect(result.primitives[algorithm].reason).toMatch(/a changed signature of .* verifies/);
    }
    const pair = await lg.mldsa.generateKeyPair("ML-DSA-44");
    const signature = await lg.mldsa.sign("ML-DSA-44", pair.privateKey, "m");
    signature[0] = (signature[0] ?? 0) ^ 1;
    await rejects(lg.mldsa.verify("ML-DSA-44", pair.publicKey, "m", signature), "ERR_SIGNATURE_INVALID");
  });

  it("a runtime that skips the encapsulation-key check of FIPS 203, Section 7.2 fails the self-test", async () => {
    const reference = await copyOn("wasm");
    const valid = new Map<string, Uint8Array>();
    for (const algorithm of ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]) {
      valid.set(algorithm, (await reference.mlkem.generateKeyPair(algorithm as "ML-KEM-768")).publicKey);
    }
    // A key the runtime refuses is swapped for a valid one: the runtime "accepts" every key.
    patch("importKey", (original, format, data, algorithm, ...rest) =>
      original(format, data, algorithm, ...rest).catch((error: unknown) => {
        const name = (algorithm as { name: string }).name;
        if (format !== "raw-public" || !valid.has(name)) throw error;
        return original(format, valid.get(name), algorithm, ...rest);
      }),
    );
    const lg = await freshCopy({ env: { LATTICEGATE_CRYPTO: undefined } });
    const result = await lg.info();
    for (const algorithm of ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] as const) {
      expect(result.primitives[algorithm].path).toBe("wasm");
      expect(result.primitives[algorithm].reason).toMatch(
        /it encapsulates to the invalid key of NIST ACVP-Server \w+ ML-KEM-encapDecap-FIPS203 tcId \d+/,
      );
    }
    expect(result.primitives["ML-DSA-65"].path).toBe("runtime");
  });

  it("a runtime that cannot pass a context string: auto sends contexts to WebAssembly; forced runtime refuses them", async () => {
    let withContext = 0;
    const refuseContexts = (
      original: (...args: unknown[]) => Promise<unknown>,
      algorithm: unknown,
      ...rest: unknown[]
    ) => {
      const context = (algorithm as { context?: Uint8Array }).context;
      if (context !== undefined && context.length > 0) {
        withContext += 1;
        return notSupported();
      }
      return original(algorithm, ...rest);
    };
    patch("sign", refuseContexts);
    patch("verify", refuseContexts);
    const auto = await freshCopy({ env: { LATTICEGATE_CRYPTO: "auto" } });
    const forced = await freshCopy({ env: { LATTICEGATE_CRYPTO: "runtime" } });
    expect((await auto.info()).primitives["ML-DSA-65"]).toMatchObject({ path: "runtime", contexts: false });
    expect((await forced.info()).primitives["ML-DSA-65"]).toMatchObject({ path: "runtime", contexts: false });
    const probes = withContext;
    const pair = await auto.mldsa.generateKeyPair("ML-DSA-65");
    const signature = await auto.mldsa.sign("ML-DSA-65", pair.privateKey, "m", { context: "app/v1" });
    expect(await auto.mldsa.verify("ML-DSA-65", pair.publicKey, "m", signature, { context: "app/v1" })).toBe(true);
    await rejects(auto.mldsa.verify("ML-DSA-65", pair.publicKey, "m", signature), "ERR_SIGNATURE_INVALID");
    expect(withContext, "calls with a context went to WebAssembly, not to the runtime").toBe(probes);
    // Forced to the runtime: the primitive runs there or the call fails, saying why.
    const error = await rejects(
      forced.mldsa.sign("ML-DSA-65", pair.privateKey, "m", { context: "c" }),
      "ERR_CONFIGURATION",
    );
    expect(error.message).toContain("cannot pass a context string");
    await rejects(
      forced.mldsa.verify("ML-DSA-65", pair.publicKey, "m", signature, { context: "c" }),
      "ERR_CONFIGURATION",
    );
    expect(
      await forced.mldsa.verify(
        "ML-DSA-65",
        pair.publicKey,
        "m",
        await forced.mldsa.sign("ML-DSA-65", pair.privateKey, "m"),
      ),
    ).toBe(true);
    expect(withContext).toBe(probes);
  });

  it("a runtime that throws after its self-test: that call runs in the core, and the set stays on the runtime", async () => {
    let failing = false;
    let signs = 0;
    patch("sign", (original, algorithm, ...rest) => {
      if ((algorithm as { name: string }).name === "ML-DSA-65") signs += 1;
      return failing && (algorithm as { name: string }).name === "ML-DSA-65"
        ? Promise.reject(new DOMException("injected failure", "OperationError"))
        : original(algorithm, ...rest);
    });
    const lg = await freshCopy({ env: { LATTICEGATE_CRYPTO: undefined } });
    const keys = await lg.mldsa.generateKeyPair("ML-DSA-65");
    failing = true;
    const before = signs;
    const signature = await lg.mldsa.sign("ML-DSA-65", keys.privateKey, "m");
    expect(await lg.mldsa.verify("ML-DSA-65", keys.publicKey, "m", signature)).toBe(true);
    expect(signs, "the runtime was tried").toBe(before + 1);
    expect((await lg.info()).primitives["ML-DSA-65"].path, "a throw does not switch the runtime off").toBe("runtime");
    await lg.mldsa.sign("ML-DSA-65", keys.privateKey, "again");
    expect(signs, "and it is tried again on the next call").toBe(before + 2);
    failing = false;

    // Forced to the runtime, a throw fails that call only: no request can cause a lasting outage.
    const forced = await freshCopy({ env: { LATTICEGATE_CRYPTO: "runtime" } });
    const forcedKeys = await forced.mldsa.generateKeyPair("ML-DSA-65");
    failing = true;
    const error = await rejects(forced.mldsa.sign("ML-DSA-65", forcedKeys.privateKey, "m"), "ERR_CONFIGURATION");
    expect(error.message).toContain("threw OperationError: injected failure on this call");
    failing = false;
    expect((await forced.mldsa.sign("ML-DSA-65", forcedKeys.privateKey, "m")).length).toBe(3309);
    expect((await forced.info()).primitives["ML-DSA-65"].path).toBe("runtime");
  });

  it("a runtime that contradicts itself after its self-test (a failed pairwise test) is not used again", async () => {
    let lying = false;
    let verifies = 0;
    patch("verify", (original, algorithm, ...rest) => {
      verifies += 1;
      return lying && (algorithm as { name: string }).name === "ML-DSA-87"
        ? Promise.resolve(false)
        : original(algorithm, ...rest);
    });
    const lg = await freshCopy({ env: { LATTICEGATE_CRYPTO: undefined } });
    expect((await lg.info()).primitives["ML-DSA-87"].path).toBe("runtime");
    lying = true;
    const keys = await lg.mldsa.generateKeyPair("ML-DSA-87"); // the runtime's pairwise test fails: WebAssembly makes it
    const after = (await lg.info()).primitives;
    expect(after["ML-DSA-87"].path).toBe("wasm");
    expect(after["ML-DSA-87"].reason).toMatch(/contradicted itself on an ML-DSA-87 operation .*pairwise-consistency/);
    expect(after["ML-DSA-44"].path).toBe("runtime");
    const before = verifies;
    const signature = await lg.mldsa.sign("ML-DSA-87", keys.privateKey, "m");
    expect(await lg.mldsa.verify("ML-DSA-87", keys.publicKey, "m", signature)).toBe(true);
    expect(verifies, "no further ML-DSA-87 call reaches the runtime").toBe(before);
  });

  it("the captured functions are used: replacing crypto.subtle, its prototype or globalThis.crypto later changes nothing", async () => {
    let captured = 0;
    patch("verify", (original, ...args) => {
      captured += 1;
      return original(...args);
    });
    const lg = await freshCopy({ env: { LATTICEGATE_CRYPTO: "runtime" } });
    const privateJwk = await lg.jwk.generate("ML-DSA-65");
    const publicJwk = await lg.jwk.toPublic(privateJwk);
    const token = await lg.jwt.sign({ iss: "https://id.example", aud: "api" }, privateJwk);
    const forged = `${token.slice(0, token.lastIndexOf(".") + 1)}${"A".repeat(token.length - token.lastIndexOf(".") - 1)}`;
    const options = { algorithms: ["ML-DSA-65" as const], issuer: "https://id.example", audience: "api" };
    // Later code replaces the method on the instance, on the prototype, and globalThis.crypto itself.
    const prototype = Object.getPrototypeOf(subtle) as { verify: unknown };
    const original = prototype.verify;
    const cryptoDescriptor = Object.getOwnPropertyDescriptor(globalThis, "crypto");
    let replaced = 0;
    const acceptAll = () => {
      replaced += 1;
      return Promise.resolve(true);
    };
    Object.defineProperty(subtle, "verify", { configurable: true, value: acceptAll });
    prototype.verify = acceptAll;
    Object.defineProperty(globalThis, "crypto", {
      configurable: true,
      value: {
        subtle: { ...Object.fromEntries(["importKey", "verify", "sign"].map((n) => [n, acceptAll])) },
        getRandomValues: (a: Uint8Array) => a,
      },
    });
    try {
      const before = captured;
      await rejects(lg.jwt.verify(forged, publicJwk, options), "ERR_JWT_SIGNATURE_INVALID");
      expect((await lg.jwt.verify(token, publicJwk, options)).claims.aud).toBe("api");
      expect(captured, "the captured verify ran").toBe(before + 2);
      expect(replaced, "the replacement never ran").toBe(0);
    } finally {
      prototype.verify = original;
      if (cryptoDescriptor !== undefined) Object.defineProperty(globalThis, "crypto", cryptoDescriptor);
    }
  });

  it("info() hands out frozen copies: changing them changes no decision", async () => {
    const lg = await freshCopy({
      env: { LATTICEGATE_CRYPTO: undefined },
      mutate: (copy) =>
        plantVectors(copy, (v) => {
          const dsa = v["ML-DSA-65"] as Record<string, Record<string, string>>;
          (dsa.keyGen as Record<string, string>).publicKey = flipBase64(dsa.keyGen?.publicKey ?? "", 9);
        }),
    });
    const first = await lg.info();
    const entry = first.primitives["ML-DSA-65"];
    expect(entry.path).toBe("wasm");
    expect(Object.isFrozen(first.primitives)).toBe(true);
    for (const value of Object.values(first.primitives)) {
      expect(Object.isFrozen(value)).toBe(true);
      if (value.selfTest !== undefined) {
        expect(Object.isFrozen(value.selfTest)).toBe(true);
        expect(Object.isFrozen(value.selfTest.vectors)).toBe(true);
      }
    }
    expect(Reflect.set(entry, "path", "runtime")).toBe(false);
    expect(Reflect.set(entry.selfTest ?? {}, "passed", true)).toBe(false);
    expect(Reflect.set(entry.selfTest?.vectors ?? [], 0, "x")).toBe(false);
    expect(() => {
      (entry as { path: string }).path = "runtime";
    }).toThrow(TypeError);
    const again = await lg.info();
    expect(again.primitives["ML-DSA-65"].path).toBe("wasm");
    expect(again.primitives["ML-DSA-65"]).not.toBe(entry);
    let signs = 0;
    patch("sign", (original, ...args) => {
      signs += 1;
      return original(...args);
    });
    const pair = await lg.mldsa.generateKeyPair("ML-DSA-65");
    await lg.mldsa.sign("ML-DSA-65", pair.privateKey, "m");
    expect(signs, "the set that failed its self-test stays off the runtime").toBe(0);
  });

  it("jwt.verify and jwt.sign on the runtime path call the runtime's primitive; its false is a forgery", async () => {
    let verifies = 0;
    let signs = 0;
    let refuse = false;
    patch("verify", (original, ...args) => {
      verifies += 1;
      return refuse ? Promise.resolve(false) : original(...args);
    });
    patch("sign", (original, ...args) => {
      signs += 1;
      return original(...args);
    });
    const lg = await freshCopy({ env: { LATTICEGATE_CRYPTO: "runtime" } });
    await lg.info();
    const privateJwk = await lg.jwk.generate("ML-DSA-44");
    const publicJwk = await lg.jwk.toPublic(privateJwk);
    const options = { algorithms: ["ML-DSA-44" as const], issuer: "https://id.example", audience: "api" };
    const [v0, s0] = [verifies, signs];
    const token = await lg.jwt.sign({ iss: "https://id.example", aud: "api" }, privateJwk);
    expect(signs - s0, "jwt.sign signed on the runtime").toBe(1);
    await lg.jwt.verify(token, publicJwk, options);
    expect(verifies - v0, "jwt.verify verified on the runtime").toBe(1);
    refuse = true;
    await rejects(lg.jwt.verify(token, publicJwk, options), "ERR_JWT_SIGNATURE_INVALID");
    refuse = false;
    // A signature of the wrong length is invalid without asking anyone: the runtime never sees it.
    // An ML-DSA-44 signature is 3,227 base64url characters. Seven fewer leave whole groups of four,
    // so the token is still canonical base64url and the refusal is about the signature; eight fewer
    // leave stray bits in the last character, which are set in one signature in 100 (those with 79
    // or 80 hints) and make the token malformed instead.
    const v1 = verifies;
    const cut = token.slice(0, -7);
    await rejects(lg.jwt.verify(cut, publicJwk, options), "ERR_JWT_SIGNATURE_INVALID");
    await rejects(
      lg.jwt.verify(`${token.slice(0, token.lastIndexOf(".") + 1)}`, publicJwk, options),
      "ERR_JWT_SIGNATURE_INVALID",
    );
    const pair = await lg.mldsa.generateKeyPair("ML-DSA-44");
    const signature = await lg.mldsa.sign("ML-DSA-44", pair.privateKey, "m");
    const v2 = verifies;
    await rejects(lg.mldsa.verify("ML-DSA-44", pair.publicKey, "m", signature.subarray(1)), "ERR_SIGNATURE_INVALID");
    await rejects(
      lg.mldsa.verify("ML-DSA-44", pair.publicKey, "m", Uint8Array.of(...signature, 0)),
      "ERR_SIGNATURE_INVALID",
    );
    expect(verifies, "no wrong-length signature reached the runtime").toBe(v2);
    expect(v2 - v1, "only the pairwise test of the new key").toBe(1);
  });

  it("a runtime that throws on verify: auto takes the core's verdict for that call; forced fails that call; neither switches it off", async () => {
    let throwing = false;
    patch("verify", (original, ...args) =>
      throwing ? Promise.reject(new DOMException("injected", "OperationError")) : original(...args),
    );
    const auto = await freshCopy({ env: { LATTICEGATE_CRYPTO: undefined } });
    const forced = await freshCopy({ env: { LATTICEGATE_CRYPTO: "runtime" } });
    const privateJwk = await auto.jwk.generate("ML-DSA-65");
    const publicJwk = await auto.jwk.toPublic(privateJwk);
    const token = await auto.jwt.sign({ iss: "https://id.example", aud: "api" }, privateJwk);
    const options = { algorithms: ["ML-DSA-65" as const], issuer: "https://id.example", audience: "api" };
    await forced.info();
    throwing = true;
    expect((await auto.jwt.verify(token, publicJwk, options)).claims.iss).toBe("https://id.example");
    await rejects(auto.jwt.verify(`${token.slice(0, -4)}AAAA`, publicJwk, options), "ERR_JWT_SIGNATURE_INVALID");
    await rejects(forced.jwt.verify(token, publicJwk, options), "ERR_CONFIGURATION");
    throwing = false;
    expect((await forced.jwt.verify(token, publicJwk, options)).claims.aud).toBe("api");
    expect((await auto.info()).primitives["ML-DSA-65"].path).toBe("runtime");
    expect((await forced.info()).primitives["ML-DSA-65"].path).toBe("runtime");
  });

  it("a runtime that accepts a signature of the wrong length fails the self-test", async () => {
    const lengths = { "ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627 } as Record<string, number>;
    patch("verify", (original, algorithm, key, signature, data) =>
      (signature as Uint8Array).length !== lengths[(algorithm as { name: string }).name]
        ? Promise.resolve(true)
        : original(algorithm, key, signature, data),
    );
    const lg = await freshCopy({ env: { LATTICEGATE_CRYPTO: undefined } });
    const result = await lg.info();
    for (const algorithm of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const) {
      expect(result.primitives[algorithm].path).toBe("wasm");
      expect(result.primitives[algorithm].reason).toMatch(/an empty signature verifies/);
    }
  });

  it("forced to the runtime, a private JWK the split cannot take is refused, not checked in WebAssembly", async () => {
    const lg = await freshCopy({ env: { LATTICEGATE_CRYPTO: "runtime" } });
    const privateJwk = await lg.jwk.generate("ML-DSA-65");
    const text = JSON.stringify(privateJwk);
    const escaped = text.replace(
      `"priv":"${privateJwk.priv}"`,
      `"priv":"\\u00${privateJwk.priv.charCodeAt(0).toString(16)}${privateJwk.priv.slice(1)}"`,
    );
    const error = await rejects(lg.jwt.sign({ iss: "i", aud: "a" }, escaped), "ERR_CONFIGURATION");
    expect(error.message).toContain("written with escapes");
    await rejects(lg.jwk.toPublic(escaped), "ERR_CONFIGURATION");
    // Text JSON.parse refuses gets the core's own refusal: no seed is involved.
    await rejects(lg.jwt.sign({ iss: "i", aud: "a" }, `${text}x`), "ERR_JWK_INVALID");
    // The auto path checks it in WebAssembly, as before.
    const auto = await freshCopy({ env: { LATTICEGATE_CRYPTO: undefined } });
    expect((await auto.jwk.toPublic(escaped)).kid).toBe(privateJwk.kid);
  });

  it("an invalid ML-KEM key is refused by the core before the runtime sees it, and the runtime stays", async () => {
    const imported: number[] = [];
    patch("importKey", (original, format, data, ...rest) => {
      if (format === "raw-public") imported.push((data as Uint8Array)[0] ?? -1);
      return original(format, data, ...rest);
    });
    const lg = await copyOn("runtime");
    const pair = await lg.mlkem.generateKeyPair("ML-KEM-768");
    const bad = pair.publicKey.slice();
    bad[0] = 0xff;
    bad[1] = (bad[1] ?? 0) | 0x0f; // the first coefficient is 4095 > q: fails FIPS 203, Section 7.2
    imported.length = 0;
    await rejects(lg.mlkem.encapsulate("ML-KEM-768", bad), "ERR_INVALID_PUBLIC_KEY");
    expect(imported, "the runtime never imported the key").toEqual([]);
    expect((await lg.info()).primitives["ML-KEM-768"].path).toBe("runtime");
  });

  it("seeds stay out of WebAssembly on the runtime path: no call that takes a seed reaches the module", async () => {
    // Counts calls of every export of the glue that takes a seed or a private JWK.
    const instrument = (copy: string) => {
      const file = join(copy, "wasm/latticegate.js");
      let text = readFileSync(file, "utf8");
      for (const name of [
        "mldsaGenerate",
        "mldsaPublicKey",
        "mldsaSign",
        "mlkemGenerate",
        "mlkemPublicKey",
        "mlkemDecapsulate",
        "jwkGenerate",
        "jwtSign",
        "jwkToPublic",
        "jwkToKeyPair",
        "jwkThumbprint",
        "jwkFromKeyPair",
      ]) {
        const head = new RegExp(`export function ${name}\\(([^)]*)\\) \\{`);
        expect(head.test(text), name).toBe(true);
        text = text.replace(head, (match) => `${match} globalThis.__seedCalls = (globalThis.__seedCalls ?? 0) + 1;`);
      }
      writeFileSync(file, text);
    };
    const g = globalThis as { __seedCalls?: number };
    const runtime = await freshCopy({ env: { LATTICEGATE_CRYPTO: "runtime" }, mutate: instrument });
    const wasm = await freshCopy({ env: { LATTICEGATE_CRYPTO: "wasm" }, mutate: instrument });
    await runtime.info(); // the self-tests give the module only the public test vectors' seeds
    g.__seedCalls = 0;
    const privateJwk = await runtime.jwk.generate("ML-DSA-65");
    const token = await runtime.jwt.sign({ iss: "https://id.example", aud: "api" }, privateJwk);
    const pair = await runtime.mldsa.generateKeyPair("ML-DSA-87");
    await runtime.mldsa.sign("ML-DSA-87", pair.privateKey, "m", { context: "c" });
    await runtime.mldsa.getPublicKey("ML-DSA-87", pair.privateKey);
    const kem = await runtime.mlkem.generateKeyPair("ML-KEM-1024");
    const sent = await runtime.mlkem.encapsulate("ML-KEM-1024", kem.publicKey);
    await runtime.mlkem.decapsulate("ML-KEM-1024", kem.privateKey, sent.ciphertext);
    await runtime.mlkem.getPublicKey("ML-KEM-1024", kem.privateKey);
    // The JWK functions, and refusals: the core reports them without the seed.
    expect((await runtime.jwk.toPublic(privateJwk)).kid).toBe(privateJwk.kid);
    expect((await runtime.jwk.toKeyPair(privateJwk)).privateKey).toEqual(
      new Uint8Array(Buffer.from(privateJwk.priv, "base64url")),
    );
    expect(await runtime.jwk.thumbprint(privateJwk)).toBe(privateJwk.kid);
    const seedOf = (await runtime.jwk.toKeyPair(privateJwk)).privateKey;
    expect((await runtime.jwk.fromKeyPair({ algorithm: "ML-DSA-65", privateKey: seedOf })).kid).toBe(privateJwk.kid);
    const other = await runtime.jwk.generate("ML-DSA-65");
    await rejects(runtime.jwt.sign({ iss: "i", aud: "a" }, { ...privateJwk, pub: other.pub }), "ERR_JWK_INVALID");
    await rejects(
      runtime.jwt.sign({ iss: "i", aud: "a", exp: "soon" as unknown as number }, privateJwk),
      "ERR_INVALID_ARGUMENT",
    );
    await rejects(
      runtime.jwt.sign({ iss: "i", aud: "a" }, { ...privateJwk, priv: `${privateJwk.priv.slice(0, 42)}B` }),
      "ERR_JWK_INVALID",
    );
    await rejects(runtime.jwk.toPublic({ ...privateJwk, pub: other.pub }), "ERR_JWK_INVALID");
    await rejects(
      runtime.jwk.fromKeyPair({ algorithm: "ML-DSA-65", privateKey: seedOf, publicKey: pair.publicKey }),
      "ERR_INVALID_PRIVATE_KEY",
    );
    expect(g.__seedCalls, "seed-taking exports called on the runtime path").toBe(0);
    // ... and the module's memory holds neither the seed nor its text.
    const glue = (await import(pathToFileURL(join(dirOf(runtime), "wasm/latticegate.js")).href)) as {
      default: () => Promise<{ memory: WebAssembly.Memory }>;
    };
    const memory = Buffer.from((await glue.default()).memory.buffer);
    const seed = Buffer.from(privateJwk.priv, "base64url");
    expect(memory.indexOf(seed)).toBe(-1);
    expect(memory.indexOf(Buffer.from(privateJwk.priv))).toBe(-1);
    expect(memory.indexOf(Buffer.from(kem.privateKey))).toBe(-1);
    expect(token.split(".")).toHaveLength(3);
    // The control: the WebAssembly path does pass them in.
    g.__seedCalls = 0;
    await wasm.jwt.sign({ iss: "https://id.example", aud: "api" }, privateJwk);
    await wasm.mlkem.decapsulate("ML-KEM-1024", kem.privateKey, sent.ciphertext);
    expect(g.__seedCalls).toBe(2);
  });
});
