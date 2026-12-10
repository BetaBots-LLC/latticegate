// Fixtures for the auth-kit tests (jwks, issuer, session, auth, adapters):
// an issuer with a real ML-DSA key, a fake JWK Set endpoint with a call
// counter and full control over its answers, a settable clock, and token
// forgers. No test sleeps: time is the injected clock or vitest's fake timers.
// At the end, the adapter kit of latticegate/testing as this repository's
// adapter tests run it.

import { request as httpRequest } from "node:http";
import { expect } from "vitest";
import type { AuthenticatorOptions } from "../dist/auth.js";
import { createIssuer, type Issuer } from "../dist/issuer.js";
import { createRemoteJwkSet, type RemoteJwkSetOptions } from "../dist/jwks.js";
import { jwk, jwt, LatticegateError, type PrivateJwk } from "../dist/node.js";
import {
  type AdapterAnswer,
  type AdapterReport,
  type AdapterRequest,
  checkAdapter,
  createAdapterFixture,
} from "../dist/testing.js";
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

// ------------------------------------------------------------ the adapter kit

/** How many cases the adapter kit has: every adapter run here must be checked with all of them. */
export const KIT_CASES = 57;

/** The names of the kit's two cases about the body: a POST without a token, with a body the framework cannot parse. */
export const BODY_CASES = {
  unknownType: "POST without a token, with a body of a type the server cannot parse: refused before the body is parsed",
  invalidJson: "POST without a token, with JSON that does not parse: refused before the body is parsed",
} as const;

/** The answer of a Fetch Response, as the kit takes it. */
export const fetchAnswer = async (response: Response): Promise<AdapterAnswer> => ({
  status: response.status,
  headers: response.headers,
  body: await response.text(),
});

/**
 * Sends a request of the kit over a real socket: header fields exactly as
 * given (a repeated name stays two fields), the method and path as given,
 * and the body, if the request has one. A POST, PUT or PATCH says its
 * `Content-Length` (0 without a body), as fetch and curl send it; without
 * it Node.js would send a chunked body.
 */
export const overHttp = (port: number, request: Pick<AdapterRequest, "method" | "path" | "headers" | "body">) =>
  new Promise<AdapterAnswer & { headers: Record<string, string>; body: unknown }>((resolve, reject) => {
    const length =
      request.body !== undefined || ["POST", "PUT", "PATCH"].includes(request.method)
        ? ["content-length", String(Buffer.byteLength(request.body ?? ""))]
        : [];
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port,
        path: request.path,
        method: request.method,
        // A raw header list (repeated names stay separate fields); Node.js then adds no Host header itself.
        headers: ["host", `127.0.0.1:${port}`, ...length, ...request.headers.flat()],
      },
      (res) => {
        let text = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => {
          text += chunk;
        });
        res.on("end", () => {
          const headers: Record<string, string> = {};
          for (const [name, value] of Object.entries(res.headers)) {
            if (typeof value === "string") headers[name] = value;
          }
          resolve({
            status: res.statusCode ?? 0,
            headers,
            body: text === "" ? null : text.startsWith("{") ? JSON.parse(text) : text,
          });
        });
      },
    );
    req.on("error", reject);
    req.end(request.body);
  });

/** A Fetch Request for a request of the kit, with its body if it has one. */
export const fetchRequest = (request: AdapterRequest, origin = "https://app.example"): Request =>
  new Request(`${origin}${request.path}`, {
    method: request.method,
    headers: new Headers(request.headers),
    ...(request.body === undefined ? {} : { body: request.body }),
  });

/**
 * The kit's planted cases, for an app under test: `planted` is what code
 * before the adapter puts where the adapter keeps its result, and the app
 * calls `record` with what is there once the answer has gone out, for every
 * request. `send` wraps a sender so that it reports that value. It waits
 * for the record of every request, so that a hook which runs after the
 * answer (Node.js `finish`, Fastify `onResponse`) still counts and is never
 * taken for the next request's; it fails if the record never comes.
 */
export function plantSlot() {
  let planted: object | undefined;
  let recorded: ((value: unknown) => void) | undefined;
  let after: Promise<unknown> = Promise.resolve(undefined);
  return {
    get planted() {
      return planted;
    },
    record(value: unknown) {
      recorded?.(value);
      recorded = undefined;
    },
    send(send: (request: AdapterRequest) => Promise<AdapterAnswer>) {
      return async (request: AdapterRequest): Promise<AdapterAnswer> => {
        planted = request.plant;
        after = new Promise((resolve) => {
          recorded = resolve;
        });
        const answer = await send(request);
        let timer: ReturnType<typeof setTimeout> | undefined;
        const auth = await Promise.race([
          after,
          new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error("the app never recorded auth after the answer")), 2000);
          }),
        ]).finally(() => clearTimeout(timer));
        return request.plant === undefined ? answer : { ...answer, auth };
      };
    },
  };
}

/**
 * The kit's fixture, and the options to build the adapter under test from:
 * the fixture's, with every message `onError` receives kept. `check` runs
 * every case through `send` and expects all of them to pass, every message
 * to say what to do (P8: never advice that weakens a check first), and the
 * report to have every case. For a gap the documentation states (a
 * framework that parses the body before the adapter can run), `failing`
 * names the cases that fail and the status the framework answers instead:
 * those must fail with exactly that status, so that the test notices when
 * the gap closes, and every other case must pass.
 */
export async function adapterKit() {
  const fixture = await createAdapterFixture();
  const base = fixture.authenticatorOptions();
  const messages: string[] = [];
  const options: AuthenticatorOptions = {
    ...base,
    onError: (error, request) => {
      messages.push(error.message);
      base.onError(error, request);
    },
  };
  const check = async (
    send: (request: AdapterRequest) => Promise<AdapterAnswer>,
    failing: Readonly<Record<string, number>> = {},
  ): Promise<AdapterReport> => {
    messages.length = 0;
    const report = await checkAdapter({ fixture, send });
    expect(report.results).toHaveLength(KIT_CASES);
    if (Object.keys(failing).length === 0) expect(report.ok, report.summary).toBe(true);
    const unexpected = report.failed.filter((result) => !Object.hasOwn(failing, result.name));
    expect(
      unexpected.map((result) => result.name),
      report.summary,
    ).toEqual([]);
    for (const [name, status] of Object.entries(failing)) {
      const result = report.results.find((item) => item.name === name);
      expect(result, `no case named ${name}`).toBeDefined();
      expect(result?.ok, `${name} passes now: the gap is closed, remove it from failing`).toBe(false);
      expect(result?.answer?.status, name).toBe(status);
    }
    expect(messages.length).toBeGreaterThan(0);
    for (const message of messages) {
      expect(message.length).toBeGreaterThan(20);
      expectSafeAdvice(message);
    }
    return report;
  };
  return { fixture, options, check };
}

/** Over a real HTTP stack, a HEAD answer has no body: the HEAD cases of a report say so. */
export function expectHeadWithoutBody(report: AdapterReport): void {
  const heads = report.results.filter((result) => result.name.startsWith("HEAD "));
  expect(heads.length).toBeGreaterThan(0);
  for (const head of heads) expect(head.answer?.body, head.name).toBeNull();
}
