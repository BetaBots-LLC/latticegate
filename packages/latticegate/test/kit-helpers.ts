// Fixtures for the auth-kit tests (jwks, issuer, session, auth, adapters):
// an issuer with a real ML-DSA key, a fake JWK Set endpoint with a call
// counter and full control over its answers, a settable clock, and token
// forgers. No test sleeps: time is the injected clock or vitest's fake timers.

import { expect } from "vitest";
import { createIssuer, type Issuer } from "../dist/issuer.js";
import { createRemoteJwkSet, type RemoteJwkSetOptions } from "../dist/jwks.js";
import { jwk, jwt, LatticegateError, type PrivateJwk } from "../dist/node.js";
import { expectSafeAdvice } from "./advice.js";

export const ISSUER = "https://id.example.com";
export const JWKS_URL = "https://id.example.com/.well-known/jwks.json";
export const AUDIENCE = "orders-api";

export const b64 = (value: unknown): string =>
  Buffer.from(typeof value === "string" ? value : JSON.stringify(value)).toString("base64url");

/** A settable clock in milliseconds. */
export function clock(start = Date.UTC(2026, 11, 5, 12)) {
  let t = start;
  return {
    now: () => t,
    advance: (seconds: number) => {
      t += seconds * 1000;
    },
  };
}

/** A promise you resolve or reject from outside. */
export function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

type Answer = (init: RequestInit) => Response | Promise<Response>;

/**
 * A fake JWK Set endpoint. By default it answers with `serve()` (the
 * current issuer's set). `answer` replaces that; `calls` counts fetches and
 * `inits` keeps what each fetch was given (redirect mode, signal, headers).
 */
export function fakeEndpoint(serve: () => Promise<Response>) {
  const state = {
    calls: 0,
    inits: [] as RequestInit[],
    urls: [] as string[],
    answer: undefined as Answer | undefined,
  };
  const fetch = async (url: string, init: RequestInit): Promise<Response> => {
    state.calls += 1;
    state.inits.push(init);
    state.urls.push(url);
    return state.answer === undefined ? serve() : state.answer(init);
  };
  return Object.assign(state, { fetch });
}

/** An issuer, a remote key set over a fake endpoint, and a clock. */
export async function fixture(options: Omit<RemoteJwkSetOptions, "fetch" | "now"> = {}, key?: PrivateJwk) {
  const privateKey = key ?? (await jwk.generate("ML-DSA-65"));
  let issuer: Issuer = await createIssuer({ issuer: ISSUER, key: privateKey, audience: AUDIENCE });
  const endpoint = fakeEndpoint(() => issuer.jwksResponse());
  const time = clock();
  const keys = createRemoteJwkSet(JWKS_URL, { ...options, fetch: endpoint.fetch, now: time.now });
  return {
    privateKey,
    get issuer() {
      return issuer;
    },
    /** Serves another issuer's set from now on (a rotation). */
    serve(next: Issuer) {
      issuer = next;
    },
    endpoint,
    time,
    keys,
    verify: (token: string, currentDate?: Date) =>
      jwt.verify(token, keys, {
        algorithms: ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
        issuer: ISSUER,
        audience: AUDIENCE,
        ...(currentDate === undefined ? {} : { currentDate }),
      }),
  };
}

/** A token from our issuer's URL, signed with a key nobody published (a made-up kid). */
export async function unknownKidToken(algorithm: "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" = "ML-DSA-65") {
  return jwt.sign({ iss: ISSUER, sub: "mallory", aud: AUDIENCE }, await jwk.generate(algorithm), { type: "at+jwt" });
}

/** A JWS whose header claims a classical (or no) algorithm, with a plausible payload and signature. */
export function classicalToken(alg: string, kid?: string): string {
  const now = Math.floor(Date.now() / 1000);
  const header = b64({ alg, typ: "at+jwt", ...(kid === undefined ? {} : { kid }) });
  const payload = b64({ iss: ISSUER, sub: "mallory", aud: AUDIENCE, iat: now, exp: now + 300, scope: "orders:read" });
  return `${header}.${payload}.${alg === "none" ? "" : b64("signature-bytes-that-are-not-checked-by-anyone")}`;
}

/** Changes one character of the signature. */
export function tamper(token: string): string {
  const [h, p, s = ""] = token.split(".");
  return `${h}.${p}.${s.startsWith("A") ? "B" : "A"}${s.slice(1)}`;
}

/** Asserts a rejection with this code, and returns the error. */
export async function rejects(promise: Promise<unknown>, code: string): Promise<LatticegateError> {
  let caught: unknown;
  try {
    await promise;
  } catch (error) {
    caught = error;
  }
  expect(caught, `expected ${code}`).toBeInstanceOf(LatticegateError);
  const error = caught as LatticegateError;
  expect(error.code, error.message).toBe(code);
  expect(error.message.length).toBeGreaterThan(20);
  expectSafeAdvice(error.message);
  return error;
}

/** Asserts that `call` throws a LatticegateError whose message matches `message`, and whose advice is safe. */
export function throws(call: () => unknown, message: RegExp): LatticegateError {
  let caught: unknown;
  try {
    call();
  } catch (error) {
    caught = error;
  }
  expect(caught, `expected a throw matching ${message}`).toBeInstanceOf(LatticegateError);
  const error = caught as LatticegateError;
  expect(error.message).toMatch(message);
  expectSafeAdvice(error.message);
  return error;
}

/** mulberry32: a small seeded PRNG, so a failing fuzz input can be replayed with FUZZ_SEED. */
export function prng(seed: number) {
  let state = seed | 0;
  const next = () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (n: number) => Math.floor(next() * n);
  const from = (alphabet: string, n: number) =>
    Array.from({ length: n }, () => alphabet[int(alphabet.length)] ?? "").join("");
  return { next, int, from };
}

export const FUZZ_SEED = Number(process.env.FUZZ_SEED ?? Math.floor(Math.random() * 2 ** 31));
