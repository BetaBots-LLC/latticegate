// The TypeScript side of the token-exchange cases shared with the Rust crate
// latticegate-tower: crates/tower/tests/exchange-cases/cases.json. It builds
// an exchange from a case's setup, runs its steps and reports what happened,
// in the shape the Rust runner (crates/tower/tests/exchange_cases.rs) uses
// too. exchange-cases.test.ts checks the outcomes against the file;
// the Rust differential test (crates/tower/tests/exchange_differential.rs)
// runs this file with Node.js to answer the same requests:
//
//   node packages/latticegate/test/exchange-cases.ts differential <requests.json> <outcomes.json>
//
// It imports only the built package and Node.js built-ins, so Node.js runs
// it as is (type stripping). Nothing here touches the network: the provider's
// JWK Set is answered by a fake fetch, and the clock is the file's.

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createTokenExchange, type TokenExchange, type TokenExchangeOptions } from "../dist/exchange.js";
import { preset } from "../dist/exchange-preset.js";
import { PRESETS } from "../dist/exchange-presets.js";
import { jwk, jwt, LatticegateError, type PrivateJwk } from "../dist/node.js";

const here = dirname(fileURLToPath(import.meta.url));
/** The shared case file. */
export const CASES_PATH = join(here, "../../../crates/tower/tests/exchange-cases/cases.json");

// ------------------------------------------------------------------ provider tokens stored in parts
//
// The case file holds no compact JWS: secret scanners (GitHub's push
// protection, and those of anyone who vendors the crate) read a token whose
// iss is a real identity provider's as a leaked credential. Each token is
// stored once, in the file's `tokens` table, as its header and payload JSON
// texts and its signature; the strings that held it hold `{{jws:<index>}}`
// instead. The Rust loader (crates/tower/tests/exchange_support) does the
// same as resolveTokens.

/** One token of the table: each of its first two segments as the JSON text it encodes, or, when the segment is not the canonical base64url of UTF-8 text (a deliberately malformed one), as the hex of the segment's characters. */
export interface StoredToken {
  readonly header?: string;
  readonly headerSegmentHex?: string;
  readonly payload?: string;
  readonly payloadSegmentHex?: string;
  readonly signature: string;
}

/** The placeholder of the token at `index` of the table; no string of the cases contains one otherwise. */
export const placeholder = (index: number): string => `{{jws:${index}}}`;

const PLACEHOLDER = /\{\{jws:(\d+)\}\}/g;

function segment(text: string | undefined, hex: string | undefined): string {
  if (text !== undefined) return Buffer.from(text, "utf8").toString("base64url");
  if (hex !== undefined) return Buffer.from(hex, "hex").toString("latin1");
  throw new Error("a stored token has neither the JSON text nor the hex of a segment");
}

/** The compact JWS a stored token stands for, byte for byte. */
export function rebuildToken(token: StoredToken): string {
  return `${segment(token.header, token.headerSegmentHex)}.${segment(token.payload, token.payloadSegmentHex)}.${token.signature}`;
}

/** `value` with every placeholder in every string replaced by its token (a deep copy). */
export function resolveTokens<T>(value: T, tokens: readonly StoredToken[]): T {
  const rebuilt = tokens.map(rebuildToken);
  const walk = (item: unknown): unknown => {
    if (typeof item === "string") {
      return item.replace(PLACEHOLDER, (_, index: string) => {
        const token = rebuilt[Number(index)];
        if (token === undefined) throw new Error(`cases.json: no token ${index} in the table`);
        return token;
      });
    }
    if (Array.isArray(item)) return item.map(walk);
    if (typeof item === "object" && item !== null) {
      return Object.fromEntries(Object.entries(item).map(([key, inner]) => [key, walk(inner)]));
    }
    return item;
  };
  return walk(value) as T;
}

/** A parsed case file with its placeholders resolved and its `tokens` table removed: what every reader runs. */
export function resolveCaseFile<T extends object>(raw: T & { readonly tokens?: readonly StoredToken[] }): T {
  const { tokens = [], ...rest } = raw;
  return resolveTokens(rest as T, tokens);
}

/** The shared case file, resolved. */
export function loadCaseFile<T extends object>(path: string = CASES_PATH): T {
  return resolveCaseFile(JSON.parse(readFileSync(path, "utf8")) as T);
}

const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/**
 * Whether a segment looks like an encoded JSON object to a token scanner:
 * it begins with `eyJ` (base64url of `{"`), or it is base64url (leniently:
 * unused bits ignored) of UTF-8 text that parses as a JSON object, after a
 * byte order mark if there is one.
 */
function objectSegment(text: string): boolean {
  if (text.startsWith("eyJ")) return true;
  if (text === "" || text.length % 4 === 1) return false;
  try {
    const value: unknown = JSON.parse(decoder.decode(Buffer.from(text, "base64url")).replace(/^\uFEFF/, ""));
    return typeof value === "object" && value !== null && !Array.isArray(value);
  } catch {
    return false;
  }
}

/**
 * The first compact JWS in `text` and where it is: in a run of base64url
 * characters and dots, three consecutive dot-separated segments whose
 * second looks like an encoded JSON object, and whose first does too, or
 * from one of its four-character boundaries on (a scanner finds the token
 * that starts there: a header after a byte order mark, for example). The
 * rule the case file keeps (no string may contain one), which both
 * languages' tests check; it covers more than a valid JWS, so that nothing
 * a secret scanner reads as a token stays inline.
 */
export function findCompactJws(text: string): { readonly start: number; readonly end: number } | undefined {
  for (const run of text.matchAll(/[A-Za-z0-9_.-]+/g)) {
    const segments = run[0].split(".");
    let offset = run.index;
    for (let i = 0; i + 2 < segments.length; i++) {
      const [first = "", second = "", third = ""] = segments.slice(i, i + 3);
      let firstLooks = false;
      for (let from = 0; from < first.length && !firstLooks; from += 4) firstLooks = objectSegment(first.slice(from));
      if (firstLooks && objectSegment(second)) {
        return { start: offset, end: offset + first.length + second.length + third.length + 2 };
      }
      offset += first.length + 1;
    }
  }
  return undefined;
}

/** Every string of `value`, object member names included. */
export function* stringsOf(value: unknown): Generator<string> {
  if (typeof value === "string") yield value;
  else if (Array.isArray(value)) for (const item of value) yield* stringsOf(item);
  else if (typeof value === "object" && value !== null) {
    for (const [key, inner] of Object.entries(value)) {
      yield key;
      yield* stringsOf(inner);
    }
  }
}

/** What the provider's JWK Set URL answers. */
export type Answer =
  | readonly string[]
  | { readonly document: unknown }
  | { readonly text: string }
  | { readonly status: number; readonly body?: string };

export interface Setup {
  readonly preset: string;
  readonly options: Readonly<Record<string, unknown>>;
  readonly audiences?: readonly string[];
  readonly expiresIn?: number;
  readonly clockTolerance?: number;
  readonly actors?: "carry" | "refuse";
  readonly scopes?:
    | readonly string[]
    | { readonly returns: unknown }
    | { readonly throws: string }
    | { readonly fromClaim: string };
  readonly mapClaims?: { readonly returns: unknown } | { readonly throws: string };
  readonly onExchange?: "refuseRepeats";
  readonly jwks: Answer;
}

export interface HttpRequest {
  readonly method: string;
  readonly url?: string;
  readonly headers: readonly (readonly [string, string])[];
  readonly body?: string | null;
  readonly bodyHex?: string;
}

export type Step =
  | { readonly exchange: { readonly token: string; readonly audience?: string; readonly scope?: string } }
  | { readonly http: HttpRequest }
  | { readonly advance: number }
  | { readonly provider: Answer };

/** What a request step gave, in the shape both languages report. */
export interface Outcome {
  readonly ok: boolean;
  /** The code of the refusal, for an exchange step or an HTTP refusal. */
  readonly code?: string;
  readonly message?: string;
  /** The HTTP status (an HTTP step), or the status `failure()` gives (an exchange step). */
  readonly status?: number;
  /** The RFC 6749 `error`, as above. */
  readonly error?: string;
  readonly retryAfter?: number;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: Readonly<Record<string, unknown>>;
  readonly result?: {
    readonly subject: string;
    readonly actor: string | null;
    readonly scope: string | null;
    readonly expiresIn: number;
    readonly expiresAt: number;
    readonly audience: string;
    readonly upstream: { readonly issuer: string; readonly algorithm: string };
  };
  /** The minted token's verified claims. */
  readonly claims?: Readonly<Record<string, unknown>>;
  /** The codes reported to onError during the step. */
  readonly reported: readonly string[];
  /** The messages reported to onError during the step. */
  readonly reportedMessages: readonly string[];
}

export interface Event {
  readonly id: string;
  readonly issuer: string;
  readonly subject: string;
  readonly actor: string | null;
  readonly audience: string;
  readonly expiresAt: number;
}

export interface CaseFile {
  readonly now: number;
  readonly edge: string;
  readonly keys: Readonly<Record<string, Record<string, unknown>>>;
}

let mintingKey: Promise<PrivateJwk> | undefined;

const isList = (value: unknown): value is readonly string[] => Array.isArray(value);

/** An exchange built from `setup`, with its fake provider, clock and records. */
export async function build(file: CaseFile, setup: Setup) {
  mintingKey ??= jwk.generate("ML-DSA-65");
  const state = {
    clockMs: file.now * 1000,
    answer: setup.jwks,
    fetches: 0,
    urls: [] as string[],
    reported: [] as string[],
    reportedMessages: [] as string[],
    events: [] as Event[],
  };
  const respond = (answer: Answer): Response => {
    if (isList(answer)) {
      return Response.json({ keys: answer.map((name) => file.keys[name]) });
    }
    if ("document" in answer) return Response.json(answer.document);
    if ("text" in answer) return new Response(answer.text, { headers: { "content-type": "application/json" } });
    return new Response(answer.body ?? "", { status: answer.status });
  };
  const data = PRESETS.find((candidate) => candidate.name === setup.preset);
  if (data === undefined) throw new Error(`no preset ${setup.preset}`);
  const seen = new Set<string>();
  const options: TokenExchangeOptions = {
    upstream: preset(data, setup.options),
    issuer: file.edge,
    key: await mintingKey,
    audiences: setup.audiences ?? ["orders-api"],
    ...(setup.expiresIn === undefined ? {} : { expiresIn: setup.expiresIn }),
    ...(setup.clockTolerance === undefined ? {} : { clockTolerance: setup.clockTolerance }),
    ...(setup.actors === undefined ? {} : { actors: setup.actors }),
    ...(setup.scopes === undefined ? {} : { scopes: scopesOption(setup.scopes) }),
    ...(setup.mapClaims === undefined ? {} : { mapClaims: mapOption(setup.mapClaims) }),
    ...(setup.onExchange === undefined
      ? {}
      : {
          onExchange: (event) => {
            state.events.push({ ...event, actor: event.actor ?? null });
            if (seen.has(event.id)) throw new Error("this token was exchanged before");
            seen.add(event.id);
          },
        }),
    onError: (error) => {
      state.reported.push(error.code);
      state.reportedMessages.push(error.message);
    },
    now: () => state.clockMs,
    fetch: async (url: string) => {
      state.fetches += 1;
      state.urls.push(url);
      return respond(state.answer);
    },
  };
  const tokens: TokenExchange = createTokenExchange(options);
  return { tokens, state, file };
}

function scopesOption(scopes: NonNullable<Setup["scopes"]>): TokenExchangeOptions["scopes"] {
  if (isList(scopes)) return scopes;
  if ("returns" in scopes) return () => scopes.returns as never;
  if ("throws" in scopes) {
    return () => {
      throw new Error(scopes.throws);
    };
  }
  const claim = scopes.fromClaim;
  return (claims) => (typeof claims[claim] === "string" ? (claims[claim] as string).split(" ") : []);
}

function mapOption(map: NonNullable<Setup["mapClaims"]>): TokenExchangeOptions["mapClaims"] {
  if ("returns" in map) return () => map.returns as never;
  return () => {
    throw new Error(map.throws);
  };
}

type Built = Awaited<ReturnType<typeof build>>;

/** Runs one step; a request step gives an outcome, the others change the setup's state. */
export async function step(built: Built, current: Step): Promise<Outcome | undefined> {
  const { tokens, state, file } = built;
  if ("advance" in current) {
    state.clockMs += current.advance * 1000;
    return undefined;
  }
  if ("provider" in current) {
    state.answer = current.provider;
    return undefined;
  }
  state.reported.length = 0;
  state.reportedMessages.length = 0;
  const reportedMessages = () => [...state.reportedMessages];
  if ("exchange" in current) {
    const { token, audience, scope } = current.exchange;
    try {
      const minted = await tokens.exchange(token, {
        ...(audience === undefined ? {} : { audience }),
        ...(scope === undefined ? {} : { scope }),
      });
      const { claims } = await jwt.verify(minted.accessToken, await tokens.jwks(), {
        algorithms: ["ML-DSA-65"],
        issuer: file.edge,
        audience: minted.audience,
        typ: "at+jwt",
        currentDate: new Date(state.clockMs),
      });
      return {
        ok: true,
        result: {
          subject: minted.subject,
          actor: minted.actor ?? null,
          scope: minted.scope ?? null,
          expiresIn: minted.expiresIn,
          expiresAt: minted.expiresAt,
          audience: minted.audience,
          upstream: { issuer: minted.upstream.issuer, algorithm: minted.upstream.algorithm },
        },
        claims: claims as Record<string, unknown>,
        reported: [...state.reported],
        reportedMessages: reportedMessages(),
      };
    } catch (error) {
      if (!(error instanceof LatticegateError)) throw error;
      const failure = tokens.failure(error);
      return {
        ok: false,
        code: error.code,
        message: error.message,
        status: failure.status,
        error: failure.body.error,
        ...(failure.headers["retry-after"] === undefined ? {} : { retryAfter: Number(failure.headers["retry-after"]) }),
        reported: [...state.reported],
        reportedMessages: reportedMessages(),
      };
    }
  }
  const request = current.http;
  const headers = new Headers();
  for (const [name, value] of request.headers) headers.append(name, value);
  const body =
    request.bodyHex !== undefined ? new Uint8Array(Buffer.from(request.bodyHex, "hex")) : (request.body ?? null);
  const response = await tokens.handler(
    new Request(`${file.edge}${request.url ?? "/oauth/token"}`, { method: request.method, headers, body }),
  );
  const text = await response.text();
  const responseHeaders: Record<string, string> = {};
  response.headers.forEach((value, name) => {
    responseHeaders[name] = value;
  });
  const parsed = (request.method === "HEAD" || text === "" ? {} : JSON.parse(text)) as Record<string, unknown>;
  const ok = response.status === 200;
  let claims: Record<string, unknown> | undefined;
  if (ok && typeof parsed.access_token === "string") {
    const payload = JSON.parse(Buffer.from(parsed.access_token.split(".")[1] ?? "", "base64url").toString());
    ({ claims } = await jwt.verify(parsed.access_token, await tokens.jwks(), {
      algorithms: ["ML-DSA-65"],
      issuer: file.edge,
      audience: String((payload as { aud?: unknown }).aud),
      typ: "at+jwt",
      currentDate: new Date(state.clockMs),
    }));
  }
  return {
    ok,
    ...(ok ? {} : { code: state.reported[state.reported.length - 1] ?? "" }),
    status: response.status,
    ...(ok ? {} : { error: String(parsed.error ?? "") }),
    ...(responseHeaders["retry-after"] === undefined ? {} : { retryAfter: Number(responseHeaders["retry-after"]) }),
    headers: responseHeaders,
    body: parsed,
    ...(claims === undefined ? {} : { claims: claims as Record<string, unknown> }),
    reported: [...state.reported],
    reportedMessages: reportedMessages(),
  };
}

/** The parts of an outcome both languages must agree on (the differential test compares these). */
export function comparable(outcome: Outcome): Record<string, unknown> {
  const claims = outcome.claims === undefined ? undefined : { ...outcome.claims };
  if (claims !== undefined) delete claims.jti;
  return {
    ok: outcome.ok,
    code: outcome.code ?? null,
    status: outcome.status ?? null,
    error: outcome.error ?? null,
    result: outcome.result ?? null,
    claims: claims ?? null,
  };
}

/** `node exchange-cases.ts differential <in> <out>`: answers the Rust differential test's requests. */
async function main(args: readonly string[]): Promise<number> {
  if (args[0] !== "differential" || args.length !== 3) {
    console.error("usage: node exchange-cases.ts differential <requests.json> <outcomes.json>");
    return 2;
  }
  // The Rust test writes resolved requests; resolving again keeps any stored token working.
  const input = resolveCaseFile(
    JSON.parse(readFileSync(args[1] as string, "utf8")) as {
      readonly file: CaseFile;
      readonly runs: readonly { readonly setup: Setup; readonly steps: readonly Step[] }[];
      readonly tokens?: readonly StoredToken[];
    },
  );
  const runs: (Record<string, unknown> | null)[][] = [];
  for (const run of input.runs) {
    const built = await build(input.file, run.setup);
    const outcomes: (Record<string, unknown> | null)[] = [];
    for (const each of run.steps) {
      const outcome = await step(built, each);
      outcomes.push(outcome === undefined ? null : comparable(outcome));
    }
    runs.push(outcomes);
  }
  writeFileSync(args[2] as string, `${JSON.stringify({ runs })}\n`);
  return 0;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).then(
    (status) => process.exit(status),
    (error: unknown) => {
      console.error(error);
      process.exit(2);
    },
  );
}
