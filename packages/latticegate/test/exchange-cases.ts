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
  const input = JSON.parse(readFileSync(args[1] as string, "utf8")) as {
    readonly file: CaseFile;
    readonly runs: readonly { readonly setup: Setup; readonly steps: readonly Step[] }[];
  };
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
