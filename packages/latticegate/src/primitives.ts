/**
 * Where each ML-DSA and ML-KEM operation runs (decision record 0014): in the
 * JavaScript runtime's own implementation (WebCrypto's "Modern Algorithms":
 * `crypto.subtle` with `raw-seed` keys) when it has the parameter set and
 * passes a known-answer self-test at first use, otherwise in latticegate's
 * Rust core compiled to WebAssembly. The core is the reference: a runtime
 * call that throws is made again in the core for that call, and a runtime
 * that contradicts itself is not used again. The runtime's WebCrypto
 * functions are captured before the self-test, and only those are used.
 * Not exported by the package; `info().primitives` reports frozen copies of
 * what this module decided.
 *
 * Only the primitive operation runs on the runtime. Everything around it
 * (JOSE, JWK parsing, policy, every argument check) stays in the core, and
 * an input the core would refuse never reaches the runtime: the callers send
 * it to the core, which refuses it with its own error.
 *
 * @module
 */

import { cryptoSetting } from "./crypto-mode.js";
import { LatticegateError } from "./errors.js";
import { ready } from "./loader.js";
import { run } from "./util.js";
import { mldsaSign, mldsaVerify, mlkemDecapsulate, mlkemEncapsulate } from "./wasm/latticegate.js";

/** The parameter sets that can run on either path. */
export type PrimitiveAlgorithm = "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" | "ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024";

export const PRIMITIVE_ALGORITHMS: readonly PrimitiveAlgorithm[] = Object.freeze([
  "ML-DSA-44",
  "ML-DSA-65",
  "ML-DSA-87",
  "ML-KEM-512",
  "ML-KEM-768",
  "ML-KEM-1024",
]);

/** Where one parameter set runs, and why: an entry of `info().primitives`. */
export interface PrimitivePath {
  /**
   * `"runtime"`: the JavaScript runtime's own implementation, which passed
   * the self-test; `"wasm"`: latticegate's Rust core compiled to
   * WebAssembly; `"none"`: `LATTICEGATE_CRYPTO=runtime` (or
   * `init({ crypto: "runtime" })`) forces the runtime, which cannot run this
   * parameter set, so every call of it fails with `ERR_CONFIGURATION`.
   */
  readonly path: "runtime" | "wasm" | "none";
  /** The implementation that runs it, said plainly. */
  readonly implementation: string;
  /** Why this path: the switch, a missing algorithm, or the self-test's outcome. */
  readonly reason: string;
  /**
   * Whether the runtime passes FIPS 204 context strings (ML-DSA on the
   * runtime path only). Where it does not, calls with a non-empty context
   * run in WebAssembly.
   */
  readonly contexts?: boolean;
  /** The self-test, when one ran: its vectors and how long it took. */
  readonly selfTest?: { readonly passed: boolean; readonly milliseconds: number; readonly vectors: readonly string[] };
}

const WASM_IMPLEMENTATION = "latticegate's Rust core (WebAssembly)";
const EMPTY = new Uint8Array(0);

// ------------------------------------------------------------- WebCrypto

/** The WICG "Modern Algorithms" additions to SubtleCrypto (not yet in lib.dom.d.ts). */
interface ModernSubtle {
  importKey(
    format: "raw-seed" | "raw-public",
    data: Uint8Array,
    algorithm: { name: string },
    extractable: boolean,
    usages: string[],
  ): Promise<CryptoKey>;
  exportKey(format: "raw-public", key: CryptoKey): Promise<ArrayBuffer>;
  getPublicKey(key: CryptoKey, usages: string[]): Promise<CryptoKey>;
  sign(algorithm: { name: string; context?: Uint8Array }, key: CryptoKey, data: Uint8Array): Promise<ArrayBuffer>;
  verify(
    algorithm: { name: string; context?: Uint8Array },
    key: CryptoKey,
    signature: Uint8Array,
    data: Uint8Array,
  ): Promise<boolean>;
  encapsulateBits(
    algorithm: { name: string },
    key: CryptoKey,
  ): Promise<{ ciphertext: ArrayBuffer; sharedKey: ArrayBuffer }>;
  decapsulateBits(algorithm: { name: string }, key: CryptoKey, ciphertext: Uint8Array): Promise<ArrayBuffer>;
}

const METHODS = [
  "importKey",
  "exportKey",
  "getPublicKey",
  "sign",
  "verify",
  "encapsulateBits",
  "decapsulateBits",
] as const;

/**
 * The runtime's WebCrypto functions, bound to its `crypto.subtle` once, when
 * a parameter set's path is decided and before its self-test runs. The
 * self-test checks exactly these functions, and only these are used
 * afterwards: code that later replaces `crypto.subtle`, its methods or
 * `globalThis.crypto` (a mock, a polyfill, a compromised dependency) does
 * not change what runs. Code that ran before the decision can have replaced
 * them already; nothing in JavaScript can prevent that.
 */
export type RuntimeApi = Readonly<Pick<ModernSubtle, (typeof METHODS)[number]>>;

/** The functions of this realm's `crypto.subtle` now, bound; or why there are none. */
function capture(): RuntimeApi | string {
  const subtle = (globalThis as { crypto?: { subtle?: unknown } }).crypto?.subtle as
    | Record<string, unknown>
    | undefined;
  if (typeof subtle !== "object" || subtle === null) return "it has no crypto.subtle";
  const api: Record<string, unknown> = {};
  for (const name of METHODS) {
    const method = subtle[name];
    if (typeof method !== "function") return `its crypto.subtle has no ${name} (WICG Modern Algorithms)`;
    api[name] = method.bind(subtle);
  }
  return Object.freeze(api) as unknown as RuntimeApi;
}

const bytes = (buffer: ArrayBuffer): Uint8Array => new Uint8Array(buffer);
const params = (name: string, context: Uint8Array): { name: string; context?: Uint8Array } =>
  context.length === 0 ? { name } : { name, context };

function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return difference === 0;
}

/** Fresh random bytes from `crypto.getRandomValues`, looked up at each call, as the core does. */
function random(length: number): Uint8Array {
  return (globalThis as { crypto: Crypto }).crypto.getRandomValues(new Uint8Array(length));
}

/** A definite answer of the runtime that contradicts itself (a failed pairwise-consistency test). */
const DISAGREEMENT = Symbol("disagreement");
function disagree(what: string): never {
  throw Object.assign(new Error(what), { [DISAGREEMENT]: true });
}
const isDisagreement = (error: unknown): boolean =>
  typeof error === "object" && error !== null && (error as Record<symbol, unknown>)[DISAGREEMENT] === true;

async function dsaPrivateKey(api: RuntimeApi, algorithm: string, seed: Uint8Array): Promise<CryptoKey> {
  return api.importKey("raw-seed", seed, { name: algorithm }, false, ["sign"]);
}

async function publicBytes(api: RuntimeApi, privateKey: CryptoKey, usage: string): Promise<Uint8Array> {
  return bytes(await api.exportKey("raw-public", await api.getPublicKey(privateKey, [usage])));
}

async function kemPrivateKey(api: RuntimeApi, algorithm: string, seed: Uint8Array): Promise<CryptoKey> {
  return api.importKey("raw-seed", seed, { name: algorithm }, false, ["decapsulateBits"]);
}

/**
 * The ML-DSA and ML-KEM operations on the runtime's own implementation,
 * through the functions captured for the parameter set. Keys are
 * non-extractable and live for one call; seeds and secrets made here are
 * wiped on every path except the one that returns them.
 */
export const runtimeCrypto = Object.freeze({
  /** The public key of a 32-byte seed. */
  async mldsaPublicKey(api: RuntimeApi, algorithm: string, seed: Uint8Array): Promise<Uint8Array> {
    return publicBytes(api, await dsaPrivateKey(api, algorithm, seed), "verify");
  },

  /** A new key pair from a fresh seed, with the pairwise-consistency test the core also makes. */
  async mldsaGenerate(
    api: RuntimeApi,
    algorithm: string,
  ): Promise<{ algorithm: string; publicKey: Uint8Array; privateKey: Uint8Array }> {
    const seed = random(32);
    try {
      const key = await dsaPrivateKey(api, algorithm, seed);
      const publicKey = await publicBytes(api, key, "verify");
      const message = random(32);
      const signature = new Uint8Array(await api.sign({ name: algorithm }, key, message));
      const verifier = await api.importKey("raw-public", publicKey, { name: algorithm }, false, ["verify"]);
      if ((await api.verify({ name: algorithm }, verifier, signature, message)) !== true) {
        disagree("a key it made failed its pairwise-consistency test");
      }
      return { algorithm, publicKey, privateKey: seed };
    } catch (error) {
      seed.fill(0);
      throw error;
    }
  },

  /**
   * A seed imported once for a call: its public key, and hedged signing with
   * the same non-extractable key.
   */
  async mldsaOpen(
    api: RuntimeApi,
    algorithm: string,
    seed: Uint8Array,
  ): Promise<{ publicKey: Uint8Array; sign(message: Uint8Array, context: Uint8Array): Promise<Uint8Array> }> {
    const key = await dsaPrivateKey(api, algorithm, seed);
    const publicKey = await publicBytes(api, key, "verify");
    return {
      publicKey,
      sign: async (message, context) => bytes(await api.sign(params(algorithm, context), key, message)),
    };
  },

  /** Hedged ML-DSA.Sign with `context`. */
  async mldsaSign(
    api: RuntimeApi,
    algorithm: string,
    seed: Uint8Array,
    message: Uint8Array,
    context: Uint8Array,
  ): Promise<Uint8Array> {
    const key = await dsaPrivateKey(api, algorithm, seed);
    return bytes(await api.sign(params(algorithm, context), key, message));
  },

  /** ML-DSA.Verify with `context`: `true` only for an answer that is exactly `true`. */
  async mldsaVerify(
    api: RuntimeApi,
    algorithm: string,
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
    context: Uint8Array,
  ): Promise<boolean> {
    const key = await api.importKey("raw-public", publicKey, { name: algorithm }, false, ["verify"]);
    return (await api.verify(params(algorithm, context), key, signature, message)) === true;
  },

  /** A new key pair from a fresh 64-byte seed, with the pairwise-consistency test the core also makes. */
  async mlkemGenerate(
    api: RuntimeApi,
    algorithm: string,
  ): Promise<{ algorithm: string; publicKey: Uint8Array; privateKey: Uint8Array }> {
    const seed = random(64);
    let sent: { ciphertext: Uint8Array; sharedSecret: Uint8Array } | undefined;
    let secret: Uint8Array | undefined;
    try {
      const key = await kemPrivateKey(api, algorithm, seed);
      const publicKey = await publicBytes(api, key, "encapsulateBits");
      sent = await runtimeCrypto.mlkemEncapsulate(api, algorithm, publicKey);
      secret = bytes(await api.decapsulateBits({ name: algorithm }, key, sent.ciphertext));
      if (!equal(secret, sent.sharedSecret)) disagree("a key it made failed its pairwise-consistency test");
      return { algorithm, publicKey, privateKey: seed };
    } catch (error) {
      seed.fill(0);
      throw error;
    } finally {
      secret?.fill(0);
      sent?.sharedSecret.fill(0);
    }
  },

  /** The encapsulation key of a 64-byte seed. */
  async mlkemPublicKey(api: RuntimeApi, algorithm: string, seed: Uint8Array): Promise<Uint8Array> {
    return publicBytes(api, await kemPrivateKey(api, algorithm, seed), "encapsulateBits");
  },

  /** Encapsulation to `publicKey`, which the core has checked (FIPS 203, Section 7.2). */
  async mlkemEncapsulate(
    api: RuntimeApi,
    algorithm: string,
    publicKey: Uint8Array,
  ): Promise<{ ciphertext: Uint8Array; sharedSecret: Uint8Array }> {
    const key = await api.importKey("raw-public", publicKey, { name: algorithm }, false, ["encapsulateBits"]);
    const result = await api.encapsulateBits({ name: algorithm }, key);
    return { ciphertext: bytes(result.ciphertext), sharedSecret: bytes(result.sharedKey) };
  },

  /** Decapsulation with implicit rejection. */
  async mlkemDecapsulate(
    api: RuntimeApi,
    algorithm: string,
    seed: Uint8Array,
    ciphertext: Uint8Array,
  ): Promise<Uint8Array> {
    const key = await kemPrivateKey(api, algorithm, seed);
    return bytes(await api.decapsulateBits({ name: algorithm }, key, ciphertext));
  },
});

// ------------------------------------------------------------- self-test

/** What the runtime is, for `info()` and messages. */
export function runtimeName(): string {
  const g = globalThis as {
    Deno?: { version?: { deno?: string } };
    Bun?: { version?: string };
    process?: { versions?: { node?: string; openssl?: string } };
    navigator?: { userAgent?: string };
  };
  if (typeof g.Deno?.version?.deno === "string") return `Deno ${g.Deno.version.deno}`;
  if (typeof g.Bun?.version === "string") return `Bun ${g.Bun.version}`;
  const node = g.process?.versions?.node;
  if (typeof node === "string") {
    const openssl = g.process?.versions?.openssl;
    return `Node.js ${node}${typeof openssl === "string" ? ` (OpenSSL ${openssl})` : ""}`;
  }
  const agent = g.navigator?.userAgent;
  if (agent === "Cloudflare-Workers") return "Cloudflare Workers (workerd)";
  if (typeof agent === "string") {
    for (const [brand, pattern] of [
      ["Edge", /Edg\/(\d+)/],
      ["Chrome", /Chrome\/(\d+)/],
      ["Firefox", /Firefox\/(\d+)/],
      ["Safari", /Version\/([\d.]+).*Safari\//],
    ] as const) {
      const match = pattern.exec(agent);
      if (match) return `${brand} ${match[1]}`;
    }
  }
  return "this JavaScript runtime";
}

const decode = (base64: string): Uint8Array => Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
const flipped = (value: Uint8Array, at: number): Uint8Array => {
  const copy = value.slice();
  copy[at % copy.length] = (copy[at % copy.length] ?? 0) ^ 0x01;
  return copy;
};

/** The self-test's outcome for one parameter set. */
type Outcome =
  | { readonly passed: true; readonly contexts?: boolean; readonly vectors: readonly string[] }
  | {
      readonly passed: false;
      readonly unavailable: boolean;
      readonly reason: string;
      readonly vectors: readonly string[];
    };

const describeError = (error: unknown): string =>
  error instanceof Error ? `${error.name}: ${error.message}` : String(error);

/**
 * Whether the runtime has this parameter set with seed import at all,
 * before the vectors are loaded: imports an all-zero seed.
 */
async function probe(api: RuntimeApi, algorithm: PrimitiveAlgorithm): Promise<string | undefined> {
  try {
    if (algorithm.startsWith("ML-DSA")) await dsaPrivateKey(api, algorithm, new Uint8Array(32));
    else await kemPrivateKey(api, algorithm, new Uint8Array(64));
    return undefined;
  } catch (error) {
    return `its crypto.subtle has no ${algorithm} with "raw-seed" keys (${describeError(error)})`;
  }
}

/**
 * The known-answer test of decision record 0014 for one ML-DSA parameter
 * set. Throws, or returns a failure, on the first thing that is not exactly
 * as the vectors and the WebAssembly reference say.
 */
async function testMlDsa(
  api: RuntimeApi,
  algorithm: PrimitiveAlgorithm,
  v: import("./selftest-vectors.js").MlDsaVectors,
): Promise<Outcome> {
  const used = [v.keyGen.source, v.signature.source];
  const fail = (reason: string): Outcome => ({ passed: false, unavailable: false, reason, vectors: used });
  // 1. Key generation from a fixed seed gives the known public key.
  const seed = decode(v.keyGen.seed);
  const publicKey = decode(v.keyGen.publicKey);
  const key = await dsaPrivateKey(api, algorithm, seed);
  if (!equal(await publicBytes(api, key, "verify"), publicKey)) {
    return fail(`key generation from the seed of ${v.keyGen.source} gave a different public key`);
  }
  const ownPublic = await api.importKey("raw-public", publicKey, { name: algorithm }, false, ["verify"]);
  // 2. A known signature verifies; a changed one, or one under another context, does not.
  const known = {
    key: await api.importKey("raw-public", decode(v.signature.publicKey), { name: algorithm }, false, ["verify"]),
    message: decode(v.signature.message),
    context: decode(v.signature.context),
    signature: decode(v.signature.signature),
  };
  let contexts = true;
  let knownVerifies: boolean;
  try {
    knownVerifies = await api.verify(params(algorithm, known.context), known.key, known.signature, known.message);
  } catch (error) {
    // A runtime that cannot pass a context string (FIPS 204, Section 5.2) refuses one with
    // NotSupportedError; it is used for the empty context only (decision 5).
    if (!(error instanceof Error && error.name === "NotSupportedError")) throw error;
    contexts = false;
    knownVerifies = true;
  }
  if (contexts) {
    if (knownVerifies !== true) return fail(`the signature of ${v.signature.source} does not verify`);
    const changed = await api.verify(
      params(algorithm, known.context),
      known.key,
      flipped(known.signature, 100),
      known.message,
    );
    if (changed !== false) return fail(`a changed signature of ${v.signature.source} verifies`);
    const otherContext = await api.verify(
      params(algorithm, flipped(known.context, 0)),
      known.key,
      known.signature,
      known.message,
    );
    if (otherContext !== false) return fail(`the signature of ${v.signature.source} verifies under another context`);
  }
  // 3. Signatures cross between the runtime and the WebAssembly reference, in both directions,
  //    with and without a context, and the runtime's signing is hedged.
  const message = known.message.length > 0 ? known.message : EMPTY;
  for (const context of contexts ? [EMPTY, known.context] : [EMPTY]) {
    const ours = new Uint8Array(await api.sign(params(algorithm, context), key, message));
    const again = new Uint8Array(await api.sign(params(algorithm, context), key, message));
    if (equal(ours, again)) return fail("two signatures of one message are equal: its signing is not hedged");
    if (mldsaVerify(algorithm, publicKey, message, ours, context) !== true) {
      return fail("a signature it made does not verify under latticegate's WebAssembly implementation");
    }
    const reference = mldsaSign(algorithm, seed, message, context);
    if ((await api.verify(params(algorithm, context), ownPublic, reference, message)) !== true) {
      return fail("a signature latticegate's WebAssembly implementation made does not verify");
    }
    if ((await api.verify(params(algorithm, context), ownPublic, flipped(reference, 7), message)) !== false) {
      return fail("a changed signature verifies");
    }
    // 4. A signature of the wrong length does not verify (FIPS 204, Algorithm 3: it is false, or refused).
    for (const [what, wrong] of [
      ["an empty signature", EMPTY],
      ["a signature one byte short", reference.subarray(0, reference.length - 1)],
      ["a signature one byte long", Uint8Array.of(...reference, 0)],
    ] as const) {
      let verdict: unknown = false;
      try {
        verdict = await api.verify(params(algorithm, context), ownPublic, wrong, message);
      } catch {
        verdict = false;
      }
      if (verdict === true) return fail(`${what} verifies`);
    }
  }
  return { passed: true, contexts, vectors: used };
}

/** The known-answer test of decision record 0014 for one ML-KEM parameter set. */
async function testMlKem(
  api: RuntimeApi,
  algorithm: PrimitiveAlgorithm,
  v: import("./selftest-vectors.js").MlKemVectors,
): Promise<Outcome> {
  const used = [v.keyGen.source, v.invalidPublicKey.source, v.decapsulation.source];
  const fail = (reason: string): Outcome => ({ passed: false, unavailable: false, reason, vectors: used });
  // 1. Key generation from a fixed seed gives the known encapsulation key.
  const seed = decode(v.keyGen.seed);
  const publicKey = decode(v.keyGen.publicKey);
  const key = await kemPrivateKey(api, algorithm, seed);
  if (!equal(await publicBytes(api, key, "encapsulateBits"), publicKey)) {
    return fail(`key generation from the seed of ${v.keyGen.source} gave a different encapsulation key`);
  }
  // 2. An encapsulation key that fails the check of FIPS 203, Section 7.2 is refused.
  let refused = false;
  try {
    await runtimeCrypto.mlkemEncapsulate(api, algorithm, decode(v.invalidPublicKey.publicKey));
  } catch {
    refused = true;
  }
  if (!refused) return fail(`it encapsulates to the invalid key of ${v.invalidPublicKey.source}`);
  // 3. Known ciphertexts decapsulate to the known secrets, including by implicit rejection.
  const known = await kemPrivateKey(api, algorithm, decode(v.decapsulation.seed));
  const secret = bytes(await api.decapsulateBits({ name: algorithm }, known, decode(v.decapsulation.ciphertext)));
  if (!equal(secret, decode(v.decapsulation.sharedSecret))) {
    return fail(`the ciphertext of ${v.decapsulation.source} gave a different shared secret`);
  }
  const rejection = bytes(
    await api.decapsulateBits({ name: algorithm }, known, decode(v.decapsulation.modifiedCiphertext)),
  );
  if (!equal(rejection, decode(v.decapsulation.rejectionSecret))) {
    return fail(`the modified ciphertext of ${v.decapsulation.source} gave a different implicit-rejection secret`);
  }
  // 4. Encapsulations cross between the runtime and the WebAssembly reference, in both directions.
  const ours = await runtimeCrypto.mlkemEncapsulate(api, algorithm, publicKey);
  const again = await runtimeCrypto.mlkemEncapsulate(api, algorithm, publicKey);
  if (equal(ours.ciphertext, again.ciphertext)) return fail("two encapsulations are equal: it is not randomized");
  if (!equal(mlkemDecapsulate(algorithm, seed, ours.ciphertext), ours.sharedSecret)) {
    return fail("latticegate's WebAssembly implementation decapsulates its ciphertext to another secret");
  }
  const reference = mlkemEncapsulate(algorithm, publicKey) as { ciphertext: Uint8Array; sharedSecret: Uint8Array };
  const decapsulated = bytes(await api.decapsulateBits({ name: algorithm }, key, reference.ciphertext));
  if (!equal(decapsulated, reference.sharedSecret)) {
    return fail("it decapsulates a ciphertext of latticegate's WebAssembly implementation to another secret");
  }
  return { passed: true, vectors: used };
}

/** The self-test of the captured functions `api` for one parameter set. */
async function selfTest(api: RuntimeApi, algorithm: PrimitiveAlgorithm): Promise<Outcome> {
  const missing = await probe(api, algorithm);
  if (missing !== undefined) return { passed: false, unavailable: true, reason: missing, vectors: [] };
  try {
    const { vectors } = await import("./selftest-vectors.js");
    return algorithm.startsWith("ML-DSA")
      ? await testMlDsa(api, algorithm, vectors[algorithm as "ML-DSA-65"])
      : await testMlKem(api, algorithm, vectors[algorithm as "ML-KEM-768"]);
  } catch (error) {
    return { passed: false, unavailable: false, reason: `it threw ${describeError(error)}`, vectors: [] };
  }
}

// ------------------------------------------------------------- decisions

/**
 * What was decided for a parameter set. Private: `info()` gets frozen
 * copies ({@link view}), so that nothing outside this module can change a
 * decision.
 */
interface Decision {
  readonly path: "runtime" | "wasm" | "none";
  readonly implementation: string;
  readonly reason: string;
  readonly contexts?: boolean;
  readonly selfTest?: { readonly passed: boolean; readonly milliseconds: number; readonly vectors: readonly string[] };
  /** The captured functions the self-test checked; only for `path: "runtime"`. */
  readonly api?: RuntimeApi;
}

const decisions = new Map<PrimitiveAlgorithm, Promise<Decision>>();
/** Parameter sets taken off the runtime after a disagreement, with the reason. */
const disabled = new Map<PrimitiveAlgorithm, Decision>();

async function decide(algorithm: PrimitiveAlgorithm): Promise<Decision> {
  const setting = cryptoSetting();
  await ready(); // the self-test compares with the WebAssembly reference
  if (setting.path === "wasm") {
    return { path: "wasm", implementation: WASM_IMPLEMENTATION, reason: `forced by ${setting.source}` };
  }
  const runtime = `${runtimeName()} crypto.subtle`;
  const api = capture();
  const started = performance.now();
  const outcome: Outcome =
    typeof api === "string"
      ? { passed: false, unavailable: true, reason: api, vectors: [] }
      : await selfTest(api, algorithm);
  const milliseconds = Math.round((performance.now() - started) * 100) / 100;
  const selfTestInfo =
    outcome.vectors.length > 0 ? { passed: outcome.passed, milliseconds, vectors: outcome.vectors } : undefined;
  if (outcome.passed && typeof api !== "string") {
    return {
      path: "runtime",
      implementation: runtime,
      reason:
        setting.path === "runtime"
          ? `forced by ${setting.source}; ${runtime} passed the known-answer self-test`
          : `${runtime} has ${algorithm} and passed the known-answer self-test`,
      ...(outcome.contexts === undefined ? {} : { contexts: outcome.contexts }),
      ...(selfTestInfo === undefined ? {} : { selfTest: selfTestInfo }),
      api,
    };
  }
  const why = outcome.passed
    ? "it could not be captured"
    : outcome.unavailable
      ? `${runtimeName()} cannot run it: ${outcome.reason}`
      : `${runtime} failed the known-answer self-test: ${outcome.reason}`;
  return {
    path: setting.path === "runtime" ? "none" : "wasm",
    implementation: setting.path === "runtime" ? runtime : WASM_IMPLEMENTATION,
    reason: setting.path === "runtime" ? `forced by ${setting.source}, but ${why}` : why,
    ...(selfTestInfo === undefined ? {} : { selfTest: selfTestInfo }),
  };
}

/** The decision for `algorithm`, made (with its self-test) at the first call. */
function decisionFor(algorithm: PrimitiveAlgorithm): Promise<Decision> {
  const off = disabled.get(algorithm);
  if (off !== undefined) return Promise.resolve(off);
  let decision = decisions.get(algorithm);
  if (decision === undefined) {
    decision = decide(algorithm);
    decisions.set(algorithm, decision);
    // A failure to decide (an invalid LATTICEGATE_CRYPTO, the module not loading) is not remembered.
    decision.catch(() => decisions.delete(algorithm));
  }
  return decision;
}

/** A frozen copy of a decision, without the captured functions: what leaves this module. */
function view(decision: Decision): PrimitivePath {
  const { path, implementation, reason, contexts, selfTest } = decision;
  return Object.freeze({
    path,
    implementation,
    reason,
    ...(contexts === undefined ? {} : { contexts }),
    ...(selfTest === undefined
      ? {}
      : {
          selfTest: Object.freeze({
            passed: selfTest.passed,
            milliseconds: selfTest.milliseconds,
            vectors: Object.freeze([...selfTest.vectors]),
          }),
        }),
  });
}

/** Where `algorithm` runs, deciding (and running its self-test) at the first call: a frozen copy. */
export async function pathFor(algorithm: PrimitiveAlgorithm): Promise<PrimitivePath> {
  return view(await decisionFor(algorithm));
}

/** Whether `name` is a parameter set that can run on either path. */
export function isPrimitive(name: string): name is PrimitiveAlgorithm {
  return (PRIMITIVE_ALGORITHMS as readonly string[]).includes(name);
}

/** Forced to the runtime, a call it cannot make: `ERR_CONFIGURATION`, saying why. */
function unavailable(algorithm: string, why: string): LatticegateError {
  return new LatticegateError(
    "ERR_CONFIGURATION",
    `${algorithm} cannot run here: ${why}. Unset LATTICEGATE_CRYPTO (or set it, or init({ crypto }), to "auto") to ` +
      "use latticegate's WebAssembly implementation where the runtime's own cannot be used",
    "configuration",
  );
}

/** What the runtime path cannot do exactly for one call: it then runs in WebAssembly, or fails if forced. */
export interface Unsupported {
  readonly unsupported: string;
}

/**
 * Runs one operation on the path chosen for `algorithm` (decision record
 * 0014).
 *
 * - `onRuntime` is `undefined` for an input the core refuses (the callers'
 *   checks of names and lengths): the core then refuses it with its own
 *   error, and no primitive runs anywhere.
 * - `{ unsupported }` is a call the runtime cannot make exactly (a context it
 *   cannot pass): in WebAssembly, or, forced to the runtime,
 *   `ERR_CONFIGURATION`.
 * - `options.check` runs in the core before the runtime is called (a check
 *   the core makes and the runtime must not be trusted with); its refusal is
 *   the call's error. `options.context` is the call's FIPS 204 context.
 *
 * A runtime operation that throws is retried in the core for that call
 * only (forced to the runtime: `ERR_CONFIGURATION` for that call); the
 * parameter set stays on the runtime, so that no request can switch it off.
 * Only a definite answer that contradicts itself (a failed
 * pairwise-consistency test) takes the set off the runtime for the rest of
 * the process.
 */
export async function onPath<T>(
  algorithm: string,
  onRuntime: ((api: RuntimeApi) => Promise<T>) | Unsupported | undefined,
  onCore: () => Promise<T>,
  options: { readonly check?: () => Promise<unknown>; readonly context?: Uint8Array } = {},
): Promise<T> {
  if (onRuntime === undefined || !isPrimitive(algorithm)) return onCore();
  const decision = await decisionFor(algorithm);
  if (decision.path === "wasm") return onCore();
  if (decision.path === "none") throw unavailable(algorithm, decision.reason);
  const forced = cryptoSetting().path === "runtime";
  const cannot =
    "unsupported" in onRuntime
      ? onRuntime.unsupported
      : options.context !== undefined && options.context.length > 0 && decision.contexts === false
        ? `${decision.implementation} cannot pass a context string`
        : undefined;
  if (cannot !== undefined) {
    if (forced) throw unavailable(algorithm, `forced to the runtime, but ${cannot}`);
    return onCore();
  }
  if (typeof onRuntime !== "function" || decision.api === undefined) {
    throw new LatticegateError(
      "ERR_INTERNAL",
      `${algorithm} is on the runtime path without its captured functions; this is a bug in latticegate, please report it`,
      "internal",
    );
  }
  await options.check?.();
  try {
    return await onRuntime(decision.api);
  } catch (error) {
    // The core's refusal, decided with the runtime's answer (a public key that is not pub): the call's error.
    if (error instanceof LatticegateError) throw error;
    if (isDisagreement(error)) {
      const off: Decision = {
        path: forced ? "none" : "wasm",
        implementation: forced ? decision.implementation : WASM_IMPLEMENTATION,
        reason:
          `${decision.implementation} contradicted itself on an ${algorithm} operation ` +
          `(${describeError(error)}), so it is no longer used in this process`,
      };
      disabled.set(algorithm, off);
      if (forced) throw unavailable(algorithm, off.reason);
      return onCore();
    }
    if (forced) {
      throw new LatticegateError(
        "ERR_CONFIGURATION",
        `${algorithm}: ${decision.implementation} threw ${describeError(error)} on this call, and ` +
          `${cryptoSetting().source} forbids running it in WebAssembly instead. Retry the call; set the switch to ` +
          `"auto" to let latticegate's WebAssembly take over a call the runtime fails`,
        "configuration",
        { cause: error },
      );
    }
    return onCore(); // this call only: a throw is not an answer
  }
}

/** The decision for every parameter set (running the self-tests not yet run), for `info()`: frozen copies. */
export async function allPaths(): Promise<Readonly<Record<PrimitiveAlgorithm, PrimitivePath>>> {
  const entries = await Promise.all(
    PRIMITIVE_ALGORITHMS.map(async (algorithm) => [algorithm, await pathFor(algorithm)] as const),
  );
  return Object.freeze(Object.fromEntries(entries) as Record<PrimitiveAlgorithm, PrimitivePath>);
}

/** The WebAssembly reference, for callers that hold the inputs of a check already made. */
export function coreVerify(
  algorithm: string,
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  return run(() => mldsaVerify(algorithm, publicKey, message, signature, EMPTY));
}
