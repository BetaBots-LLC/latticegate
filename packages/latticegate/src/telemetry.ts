/**
 * The `telemetry` option of `latticegate/auth` and `latticegate/jwks`:
 * OpenTelemetry metrics and spans, with no dependency on OpenTelemetry (the
 * structural types below fit `@opentelemetry/api`). Attribute values come
 * from the closed sets here only (docs/telemetry.md, docs/telemetry.json);
 * nothing thrown by a meter, tracer or exporter reaches the request path.
 * Not exported by the package (its types are).
 *
 * @module
 */

import { configurationError } from "./errors.js";
import { knownOptions } from "./util.js";

/** Attributes as this package records them: closed sets of strings. */
export type TelemetryAttributes = Readonly<Record<string, string>>;

/** The options this package passes when it creates an instrument (a subset of OpenTelemetry's `MetricOptions`). */
export interface TelemetryInstrumentOptions {
  readonly description?: string;
  readonly unit?: string;
  /** `0` is `ValueType.INT`, `1` is `ValueType.DOUBLE`. */
  readonly valueType?: 0 | 1;
  readonly advice?: { readonly explicitBucketBoundaries?: number[] };
}

/** The part of an OpenTelemetry `Counter` this package uses. */
export interface TelemetryCounter {
  add(value: number, attributes?: TelemetryAttributes): void;
}

/** The part of an OpenTelemetry `Histogram` this package uses. */
export interface TelemetryHistogram {
  record(value: number, attributes?: TelemetryAttributes): void;
}

/** The part of an OpenTelemetry `Meter` (`metrics.getMeter(...)` of `@opentelemetry/api`) this package uses. */
export interface TelemetryMeter {
  createCounter(name: string, options?: TelemetryInstrumentOptions): TelemetryCounter;
  createHistogram(name: string, options?: TelemetryInstrumentOptions): TelemetryHistogram;
}

/** The part of an OpenTelemetry `Span` this package uses. */
export interface TelemetrySpan {
  setAttribute(key: string, value: string): unknown;
  /** Called with `{ code: 2 }` (`SpanStatusCode.ERROR`), and never with a message. */
  setStatus(status: { readonly code: 2 }): unknown;
  end(): void;
}

/** The part of an OpenTelemetry `Tracer` (`trace.getTracer(...)` of `@opentelemetry/api`) this package uses. */
export interface TelemetryTracer {
  /** Called with `{ kind: 0 }` (`SpanKind.INTERNAL`). */
  startSpan(name: string, options?: { readonly kind?: 0 }): TelemetrySpan;
}

/**
 * The `telemetry` option: an OpenTelemetry `Meter`, a `Tracer`, or both.
 * The names of what is recorded, and every value an attribute can take, are
 * in the telemetry reference (https://latticegate.dev/docs/reference/telemetry).
 */
export interface TelemetryOptions {
  /** Records the counters and the histogram, for example `metrics.getMeter("latticegate")`. */
  readonly meter?: TelemetryMeter;
  /** Records a span per verification and per JWK Set fetch, for example `trace.getTracer("latticegate")`. */
  readonly tracer?: TelemetryTracer;
}

// ------------------------------------------------------- names: API, see docs/telemetry.md

export const VERIFICATIONS = "latticegate.verifications";
export const VERIFICATION_DURATION = "latticegate.verification.duration";
export const JWKS_FETCHES = "latticegate.jwks.fetches";
export const VERIFY_SPAN = "latticegate.verify";
export const JWKS_FETCH_SPAN = "latticegate.jwks.fetch";

export const OUTCOME = "latticegate.verification.outcome";
export const ALGORITHM_NAME = "latticegate.algorithm.name";
export const ALGORITHM_CLASS = "latticegate.algorithm.class";
export const ERROR_TYPE = "error.type";
export const FETCH_OUTCOME = "latticegate.jwks.fetch.outcome";
export const FETCH_REASON = "latticegate.jwks.fetch.reason";

export const INSTRUMENTS = {
  [VERIFICATIONS]: {
    unit: "{verification}",
    description:
      "Token verifications, one per request the middleware authenticates, by outcome, algorithm, algorithm class and the error code of a refusal",
  },
  [VERIFICATION_DURATION]: {
    unit: "s",
    description: "Time to authenticate a request, waiting for the issuer's keys included",
  },
  [JWKS_FETCHES]: {
    unit: "{fetch}",
    description: "Fetches of the issuer's JWK Set, by outcome and by what caused them",
  },
} as const;

/** Seconds, from 100 µs to the 5-second fetch timeout. */
export const DURATION_BUCKETS = [
  0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5,
];

export type Outcome = "accepted" | "refused" | "unavailable" | "error";
export const OUTCOMES: readonly Outcome[] = ["accepted", "refused", "unavailable", "error"];

export const ALGORITHM_NAMES = [
  "ML-DSA-44",
  "ML-DSA-65",
  "ML-DSA-87",
  "ES256",
  "ES384",
  "ES512",
  "ES256K",
  "EdDSA",
  "Ed25519",
  "Ed448",
  "RS256",
  "RS384",
  "RS512",
  "PS256",
  "PS384",
  "PS512",
  "HS256",
  "HS384",
  "HS512",
  "none",
  "other",
] as const;

export type AlgorithmClass = "post-quantum" | "classical" | "symmetric" | "none" | "unknown";
export const ALGORITHM_CLASSES: readonly AlgorithmClass[] = [
  "post-quantum",
  "classical",
  "symmetric",
  "none",
  "unknown",
];

export const VERIFICATION_ERROR_TYPES = [
  "ERR_BEARER_MISSING",
  "ERR_BEARER_MULTIPLE",
  "ERR_BEARER_MALFORMED",
  "ERR_JWT_TOO_LARGE",
  "ERR_JWT_MALFORMED",
  "ERR_JWT_ALGORITHM_NOT_ALLOWED",
  "ERR_JWT_CRITICAL_HEADER",
  "ERR_JWT_UNENCODED_PAYLOAD",
  "ERR_JWT_TYPE_MISMATCH",
  "ERR_JWT_INVALID_CLAIM",
  "ERR_JWT_MISSING_CLAIM",
  "ERR_JWT_UNKNOWN_ISSUER",
  "ERR_JWT_KEY_NOT_FOUND",
  "ERR_JWT_AMBIGUOUS_KEY",
  "ERR_JWT_SIGNATURE_INVALID",
  "ERR_JWT_EXPIRED",
  "ERR_JWT_NOT_YET_VALID",
  "ERR_JWT_ISSUED_IN_FUTURE",
  "ERR_JWT_AUDIENCE_MISMATCH",
  "ERR_JWT_CLAIMS_REJECTED",
  "ERR_JWT_TEST_TOKEN",
  "ERR_INSUFFICIENT_SCOPE",
  "ERR_JWKS_UNAVAILABLE",
  "ERR_JWKS_INVALID",
  "ERR_JWK_INVALID",
  "ERR_CONFIGURATION",
  "ERR_PROFILE_INVALID",
  "ERR_UNKNOWN_PROFILE",
  "ERR_WASM_LOAD",
  "ERR_RANDOM_SOURCE",
  "ERR_INTERNAL",
  "_OTHER",
] as const;

export type FetchOutcome = "fetched" | "failed" | "refused";
export const FETCH_OUTCOMES: readonly FetchOutcome[] = ["fetched", "failed", "refused"];
export type FetchReason = "load" | "refresh" | "unknown_kid";
export const FETCH_REASONS: readonly FetchReason[] = ["load", "refresh", "unknown_kid"];
export const FETCH_ERROR_TYPES = ["ERR_JWKS_UNAVAILABLE", "ERR_JWKS_INVALID"] as const;

export const MAX_HEADER_CHARS = 4096;

const NAMES: ReadonlySet<string> = new Set(ALGORITHM_NAMES);
const ERROR_TYPES: ReadonlySet<string> = new Set(VERIFICATION_ERROR_TYPES);

/** Its exact name if listed, else `other`. */
export function algorithmName(alg: unknown): (typeof ALGORITHM_NAMES)[number] {
  return typeof alg === "string" && alg !== "other" && NAMES.has(alg)
    ? (alg as (typeof ALGORITHM_NAMES)[number])
    : "other";
}

export function algorithmClass(name: (typeof ALGORITHM_NAMES)[number]): AlgorithmClass {
  if (name.startsWith("ML-DSA-")) return "post-quantum";
  if (name.startsWith("HS")) return "symmetric";
  if (name === "none") return "none";
  if (name === "other") return "unknown";
  return "classical";
}

export function errorType(code: unknown): (typeof VERIFICATION_ERROR_TYPES)[number] {
  return typeof code === "string" && ERROR_TYPES.has(code)
    ? (code as (typeof VERIFICATION_ERROR_TYPES)[number])
    : "_OTHER";
}

/** A refused token's `alg`, read WITHOUT verifying, only as a label; decoded as the Rust crate does. */
export function headerAlgorithm(token: string | undefined): unknown {
  if (token === undefined) return undefined;
  const end = token.indexOf(".");
  if (end <= 0 || end > MAX_HEADER_CHARS) return undefined;
  try {
    const binary = atob(token.slice(0, end).replace(/-/g, "+").replace(/_/g, "/"));
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    const header: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
    return typeof header === "object" && header !== null && Object.hasOwn(header, "alg")
      ? (header as { alg: unknown }).alg
      : undefined;
  } catch {
    return undefined;
  }
}

// ------------------------------------------------------- recording

/** How one verification ended. */
export interface VerificationResult {
  readonly outcome: Outcome;
  /** The `alg` of the verified token, or of the refused token's header (unverified). */
  readonly alg: unknown;
  /** The error code of a refusal. */
  readonly code?: unknown;
}

/** Times one verification; the function it returns records how it ended, once. Never throws. */
export type VerificationTelemetry = () => (result: VerificationResult) => void;
/** Times one JWK Set fetch; the function it returns records how it ended, once. Never throws. */
export type FetchTelemetry = (reason: FetchReason) => (outcome: FetchOutcome) => void;

interface Checked {
  readonly meter: TelemetryMeter | undefined;
  readonly tracer: TelemetryTracer | undefined;
}

const HINTS: Readonly<Record<string, string>> = {
  meterProvider: 'pass a Meter: meter: meterProvider.getMeter("latticegate")',
  tracerProvider: 'pass a Tracer: tracer: tracerProvider.getTracer("latticegate")',
  attributes: "attributes are fixed; name the service with your OpenTelemetry resource (service.name)",
};

function check(value: unknown, path: string): Checked | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    configurationError(`${path} must be { meter, tracer }: an OpenTelemetry Meter, a Tracer, or both`);
  }
  knownOptions(value, ["meter", "tracer"], path, "ERR_CONFIGURATION", HINTS);
  const { meter, tracer } = value as { meter?: unknown; tracer?: unknown };
  if (meter === undefined && tracer === undefined) {
    configurationError(`${path} has neither meter nor tracer; pass one or both, or leave ${path} out`);
  }
  const has = (target: unknown, method: string) =>
    typeof target === "object" && target !== null && typeof (target as Record<string, unknown>)[method] === "function";
  if (meter !== undefined && !(has(meter, "createCounter") && has(meter, "createHistogram"))) {
    configurationError(`${path}.meter must be an OpenTelemetry Meter, such as metrics.getMeter("latticegate")`);
  }
  if (tracer !== undefined && !has(tracer, "startSpan")) {
    configurationError(`${path}.tracer must be an OpenTelemetry Tracer, such as trace.getTracer("latticegate")`);
  }
  return { meter: meter as TelemetryMeter | undefined, tracer: tracer as TelemetryTracer | undefined };
}

function instrument<T>(path: string, create: () => T, method: "add" | "record"): T {
  let made: T;
  try {
    made = create();
  } catch (error) {
    return configurationError(
      `${path} could not create an instrument (${error instanceof Error ? error.name : typeof error}); pass a Meter from @opentelemetry/api`,
    );
  }
  if (typeof (made as Record<string, unknown> | null)?.[method] !== "function") {
    configurationError(`${path} returned an instrument without ${method}(); pass a Meter from @opentelemetry/api`);
  }
  return made;
}

function quietly(step: () => void): void {
  try {
    step();
  } catch {
    // Telemetry never changes an answer.
  }
}

const now = (): number => (typeof performance === "object" ? performance.now() : Date.now());

function startSpan(tracer: TelemetryTracer | undefined, name: string): TelemetrySpan | undefined {
  if (tracer === undefined) return undefined;
  try {
    const span = tracer.startSpan(name, { kind: 0 });
    return typeof span === "object" && span !== null ? span : undefined;
  } catch {
    return undefined;
  }
}

function endSpan(span: TelemetrySpan | undefined, attributes: TelemetryAttributes, failed: boolean): void {
  if (span === undefined) return;
  quietly(() => {
    for (const [key, value] of Object.entries(attributes)) span.setAttribute(key, value);
    if (failed) span.setStatus({ code: 2 });
  });
  quietly(() => span.end());
}

/** Checks `createAuthenticator`'s option (ERR_CONFIGURATION) and creates its instruments. */
export function verificationTelemetry(value: unknown, path: string): VerificationTelemetry | undefined {
  const checked = check(value, path);
  if (checked === undefined) return undefined;
  const { meter, tracer } = checked;
  const counter =
    meter === undefined
      ? undefined
      : instrument(
          `${path}.meter`,
          () => meter.createCounter(VERIFICATIONS, { ...INSTRUMENTS[VERIFICATIONS], valueType: 0 }),
          "add",
        );
  const histogram =
    meter === undefined
      ? undefined
      : instrument(
          `${path}.meter`,
          () =>
            meter.createHistogram(VERIFICATION_DURATION, {
              ...INSTRUMENTS[VERIFICATION_DURATION],
              valueType: 1,
              advice: { explicitBucketBoundaries: [...DURATION_BUCKETS] },
            }),
          "record",
        );
  return () => {
    const started = now();
    const span = startSpan(tracer, VERIFY_SPAN);
    let done = false;
    return (result) => {
      if (done) return;
      done = true;
      quietly(() => {
        const name = algorithmName(result.alg);
        const timing: TelemetryAttributes = {
          [OUTCOME]: OUTCOMES.includes(result.outcome) ? result.outcome : "error",
          [ALGORITHM_NAME]: name,
          [ALGORITHM_CLASS]: algorithmClass(name),
        };
        const attributes: TelemetryAttributes =
          result.outcome === "accepted" ? timing : { ...timing, [ERROR_TYPE]: errorType(result.code) };
        if (counter !== undefined) quietly(() => counter.add(1, attributes));
        if (histogram !== undefined) quietly(() => histogram.record(Math.max(0, now() - started) / 1000, timing));
        endSpan(span, attributes, result.outcome !== "accepted");
      });
    };
  };
}

/** Checks `createRemoteJwkSet`'s option (ERR_CONFIGURATION) and creates its counter. */
export function fetchTelemetry(value: unknown, path: string): FetchTelemetry | undefined {
  const checked = check(value, path);
  if (checked === undefined) return undefined;
  const { meter, tracer } = checked;
  const counter =
    meter === undefined
      ? undefined
      : instrument(
          `${path}.meter`,
          () => meter.createCounter(JWKS_FETCHES, { ...INSTRUMENTS[JWKS_FETCHES], valueType: 0 }),
          "add",
        );
  return (reason) => {
    const span = startSpan(tracer, JWKS_FETCH_SPAN);
    let done = false;
    return (outcome) => {
      if (done) return;
      done = true;
      quietly(() => {
        const attributes: TelemetryAttributes = {
          [FETCH_OUTCOME]: outcome,
          [FETCH_REASON]: reason,
          ...(outcome === "fetched"
            ? {}
            : { [ERROR_TYPE]: outcome === "refused" ? "ERR_JWKS_INVALID" : "ERR_JWKS_UNAVAILABLE" }),
        };
        if (counter !== undefined) quietly(() => counter.add(1, attributes));
        endSpan(span, attributes, outcome !== "fetched");
      });
    };
  };
}
