// The telemetry option of latticegate/auth and latticegate/jwks against the
// real OpenTelemetry API and SDK (development dependencies only; the package
// depends on neither): the structural types accept a real Meter and Tracer;
// the exact instruments, units, descriptions, spans, attribute keys and
// values are those of docs/telemetry.json, the list the Rust test and the
// reference page (docs/telemetry.md) are checked against too; planted values
// (the token and its parts, every claim, the kid, the key, the JWK Set URL
// with its query, the Authorization header, every error message) appear
// nowhere in what the in-memory exporters received; ten thousand made-up
// `alg` values cannot create a new attribute set; a meter, a tracer or an
// exporter that throws changes no answer.

import { readFileSync, writeFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { type Meter, metrics, type Tracer, trace } from "@opentelemetry/api";
import {
  AggregationTemporality,
  DataPointType,
  InMemoryMetricExporter,
  MeterProvider,
  type MetricData,
  PeriodicExportingMetricReader,
} from "@opentelemetry/sdk-metrics";
import {
  InMemorySpanExporter,
  type ReadableSpan,
  SimpleSpanProcessor,
  type SpanExporter,
  TracerProvider,
} from "@opentelemetry/sdk-trace";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  type AuthenticatorOptions,
  createAuthenticator,
  type TelemetryMeter,
  type TelemetryOptions,
  type TelemetryTracer,
} from "../dist/auth.js";
import { createIssuer } from "../dist/issuer.js";
import { createRemoteJwkSet, type TelemetryOptions as JwksTelemetryOptions } from "../dist/jwks.js";
import { jwk, type LatticegateError } from "../dist/node.js";
import * as names from "../dist/telemetry.js";
import { b64, clock, prng, throws } from "./kit-helpers.js";

// ------------------------------------------------- compile-time: the real types fit

// A Meter and a Tracer of @opentelemetry/api are accepted where the package
// asks for its structural types (tsc -p test/tsconfig.json checks this file).
const realMeter: Meter = metrics.getMeter("type-check");
const realTracer: Tracer = trace.getTracer("type-check");
const asMeter: TelemetryMeter = realMeter;
const asTracer: TelemetryTracer = realTracer;
const asOptions: TelemetryOptions = { meter: realMeter, tracer: realTracer };
const asJwksOptions: JwksTelemetryOptions = asOptions;
void [asMeter, asTracer, asJwksOptions];

// ------------------------------------------------- the shared list

interface Signals {
  attributes: Record<string, { brief: string; values: string[] }>;
  metrics: {
    name: string;
    instrument: "counter" | "histogram";
    unit: string;
    rustUnit: string;
    description: string;
    attributes: Record<string, string>;
    errorTypes?: string[];
    maxAttributeSets: number;
    buckets?: number[];
  }[];
  spans: {
    name: string;
    kind: string;
    attributes: Record<string, string>;
    errorTypes?: string[];
    errorStatus: string;
  }[];
}

const SIGNALS_PATH = new URL("../../../docs/telemetry.json", import.meta.url);
const DOCS_PATH = new URL("../../../docs/telemetry.md", import.meta.url);
const signals = JSON.parse(readFileSync(SIGNALS_PATH, "utf8")) as Signals;

// ------------------------------------------------- an SDK with in-memory exporters

function sdk(spanExporter: SpanExporter = new InMemorySpanExporter()) {
  const metricExporter = new InMemoryMetricExporter(AggregationTemporality.CUMULATIVE);
  const reader = new PeriodicExportingMetricReader({ exporter: metricExporter, exportIntervalMillis: 3_600_000 });
  const meterProvider = new MeterProvider({ readers: [reader] });
  const tracerProvider = new TracerProvider({ spanProcessors: [new SimpleSpanProcessor({ exporter: spanExporter })] });
  return {
    telemetry: { meter: meterProvider.getMeter("latticegate"), tracer: tracerProvider.getTracer("latticegate") },
    /** The metrics of the last collection. */
    async metrics(): Promise<MetricData[]> {
      await reader.forceFlush();
      const all = metricExporter.getMetrics();
      return (all.at(-1)?.scopeMetrics ?? []).flatMap((scope) => scope.metrics);
    },
    spans(): ReadableSpan[] {
      return spanExporter instanceof InMemorySpanExporter ? spanExporter.getFinishedSpans() : [];
    },
    /** Everything both exporters received, as text. */
    async everything(): Promise<string> {
      await reader.forceFlush();
      const spans = this.spans().map((span) => ({
        name: span.name,
        kind: span.kind,
        attributes: span.attributes,
        status: span.status,
        events: span.events.map((event) => ({ name: event.name, attributes: event.attributes })),
        links: span.links,
        scope: span.instrumentationScope,
        resource: span.resource.attributes,
      }));
      return JSON.stringify({ metrics: metricExporter.getMetrics(), spans });
    },
    async close() {
      await meterProvider.shutdown();
      await tracerProvider.shutdown();
    },
  };
}

type Sdk = ReturnType<typeof sdk>;
const open: Sdk[] = [];
afterEach(async () => {
  for (const s of open.splice(0)) await s.close();
  vi.unstubAllGlobals();
});
const newSdk = (exporter?: SpanExporter) => {
  const s = sdk(exporter);
  open.push(s);
  return s;
};

// ------------------------------------------------- the scenarios

const PLANTED_ISSUER = "https://planted-issuer-7f3a9c.example/tenant-0d1e";
const PLANTED_AUDIENCE = "planted-audience-5b8e21";
const PLANTED_SUBJECT = "planted-subject-c4e19a77";
const PLANTED_CLAIM = "planted-claim-value-31d7c0";
const PLANTED_SCOPE = "planted:scope-a90b";
const PLANTED_URL = "https://planted-jwks-6c2d.example/keys/jwks.json?planted_query=s3cret-4b1f9e";

const bearer = (token: string) => new Headers({ authorization: `Bearer ${token}` });

/** A JWS with this header and plausible claims, not signed by anyone. */
function unsigned(header: Record<string, unknown>): string {
  const now = Math.floor(Date.now() / 1000);
  const claims = { iss: PLANTED_ISSUER, sub: PLANTED_SUBJECT, aud: PLANTED_AUDIENCE, iat: now, exp: now + 300 };
  return `${b64(header)}.${b64(claims)}.${b64("signature-bytes-that-nobody-checks")}`;
}

/**
 * Every signal: an accepted token, the refusals, a rotation whose refetch
 * fails, a refused set, a recovery and an early refresh. Returns the values
 * that must appear nowhere, and what each request was answered.
 */
async function runScenarios(s: Sdk) {
  const key = await jwk.generate("ML-DSA-65");
  const issuer = await createIssuer({ issuer: PLANTED_ISSUER, key, audience: PLANTED_AUDIENCE });
  const other = await createIssuer({
    issuer: PLANTED_ISSUER,
    key: { ...(await jwk.generate("ML-DSA-65")), kid: "planted-kid-unknown-77aa" },
    audience: PLANTED_AUDIENCE,
  });
  const publicKey = issuer.publicKey;
  const set = JSON.stringify(await issuer.jwks());
  const privateSet = JSON.stringify({
    keys: [{ ...publicKey, priv: "planted-private-c0ffee" }],
  });
  const time = clock();
  let calls = 0;
  const fetch = async (): Promise<Response> => {
    calls += 1;
    if (calls === 2) return new Response("planted-error-body", { status: 500 });
    return new Response(calls === 3 ? privateSet : set, { headers: { "content-type": "application/json" } });
  };
  const errors: LatticegateError[] = [];
  const keys = createRemoteJwkSet(PLANTED_URL, { fetch, now: time.now, telemetry: s.telemetry });
  const auth = createAuthenticator({
    issuer: PLANTED_ISSUER,
    audience: PLANTED_AUDIENCE,
    keys,
    telemetry: s.telemetry,
    onError: (error) => {
      errors.push(error);
    },
  });
  const answer = async (headers: Headers) => {
    try {
      await auth.authenticate(headers);
      return 200;
    } catch (error) {
      return auth.failure(error).status;
    }
  };

  const valid = await issuer.sign({ sub: PLANTED_SUBJECT, org: PLANTED_CLAIM, scope: PLANTED_SCOPE });
  const expired = await issuer.sign(
    { sub: PLANTED_SUBJECT, org: PLANTED_CLAIM },
    { currentDate: new Date(Date.now() - 7_200_000) },
  );
  const [h, p, sig = ""] = valid.split(".");
  const tampered = `${h}.${p}.${sig.startsWith("A") ? "B" : "A"}${sig.slice(1)}`;
  const unknownKid = await other.sign({ sub: PLANTED_SUBJECT, org: PLANTED_CLAIM });
  const classical = unsigned({ alg: "ES256", kid: "planted-kid-es256-0f0f", typ: "at+jwt" });
  const madeUp = unsigned({ alg: "planted-alg-1d2c3b", typ: "at+jwt" });

  const statuses: Record<string, number> = {};
  statuses.valid = await answer(bearer(valid)); // fetch 1: load
  statuses.expired = await answer(bearer(expired));
  statuses.tampered = await answer(bearer(tampered));
  statuses.classical = await answer(bearer(classical));
  statuses.madeUp = await answer(bearer(madeUp));
  statuses.missing = await answer(new Headers());
  statuses.basic = await answer(new Headers({ authorization: "Basic cGxhbnRlZC1iYXNpYy11c2VyOnBhc3M=" }));
  statuses.malformed = await answer(new Headers({ authorization: "Bearer planted,comma" }));
  statuses.unknownKid = await answer(bearer(unknownKid)); // fetch 2: unknown_kid, fails
  time.advance(301);
  statuses.refusedSet = await answer(bearer(valid)); // fetch 3: load, refused
  time.advance(31);
  statuses.recovered = await answer(bearer(valid)); // fetch 4: load
  time.advance(250);
  statuses.refreshed = await answer(bearer(valid)); // fetch 5: refresh
  expect(calls).toBe(5);
  expect(statuses).toEqual({
    valid: 200,
    expired: 401,
    tampered: 401,
    classical: 401,
    madeUp: 401,
    missing: 401,
    basic: 401,
    malformed: 400,
    unknownKid: 401,
    refusedSet: 503,
    recovered: 200,
    refreshed: 200,
  });

  // A broken configuration answered 500 (outcome "error"): a claims schema whose output changes sub.
  const broken = createAuthenticator({
    issuer: PLANTED_ISSUER,
    audience: PLANTED_AUDIENCE,
    keys: [publicKey],
    telemetry: s.telemetry,
    claims: {
      "~standard": {
        version: 1,
        vendor: "test",
        validate: (value: unknown) => ({ value: { ...(value as object), sub: "someone-else" } }),
      },
    },
    onError: (error: LatticegateError) => {
      errors.push(error);
    },
  } as unknown as AuthenticatorOptions);
  await expect(broken.authenticate(bearer(valid))).rejects.toMatchObject({ code: "ERR_CONFIGURATION" });

  const planted: string[] = [
    PLANTED_ISSUER,
    PLANTED_AUDIENCE,
    PLANTED_SUBJECT,
    PLANTED_CLAIM,
    PLANTED_SCOPE,
    PLANTED_URL,
    "planted-jwks-6c2d",
    "planted_query",
    "s3cret-4b1f9e",
    "planted-kid-unknown-77aa",
    "planted-kid-es256-0f0f",
    "planted-alg-1d2c3b",
    "planted-private-c0ffee",
    "planted-error-body",
    "cGxhbnRlZC1iYXNpYy11c2VyOnBhc3M=",
    "planted,comma",
    "planted",
    "someone-else",
  ];
  for (const token of [valid, expired, tampered, unknownKid, classical, madeUp]) {
    planted.push(token, `Bearer ${token}`, ...token.split("."));
    // Every string the token carries: header and claims.
    for (const part of token.split(".").slice(0, 2)) {
      const json = JSON.parse(Buffer.from(part, "base64url").toString("utf8")) as Record<string, unknown>;
      for (const value of Object.values(json)) if (typeof value === "string" && value.length > 8) planted.push(value);
    }
  }
  // The key: its JWK, every member, its kid.
  planted.push(JSON.stringify(publicKey), issuer.keyId);
  for (const value of Object.values(publicKey)) {
    if (typeof value === "string" && value.length > 8) planted.push(value, value.slice(0, 40));
  }
  // Every error message, as onError received it.
  expect(errors.length).toBeGreaterThanOrEqual(10);
  for (const error of errors) planted.push(error.message);
  return { planted, errors };
}

/** Every data point of every metric: name, kind, attributes. */
function points(collected: MetricData[]) {
  return collected.flatMap((metric) =>
    metric.dataPoints.map((point) => ({
      name: metric.descriptor.name,
      attributes: point.attributes as Record<string, string>,
      value: point.value,
    })),
  );
}

/** The labels of one data point or span: exactly the documented keys, values from the closed sets. */
function checkAttributes(
  attributes: Record<string, unknown>,
  documented: Record<string, string>,
  errorTypes: string[] | undefined,
  what: string,
) {
  const succeeded = Object.values(attributes).some((v) => v === "accepted" || v === "fetched");
  const expected = Object.entries(documented)
    .filter(([, rule]) => rule === "always" || !succeeded)
    .map(([key]) => key)
    .sort();
  expect(Object.keys(attributes).sort(), what).toEqual(expected);
  for (const [key, value] of Object.entries(attributes)) {
    const allowed = key === "error.type" && errorTypes !== undefined ? errorTypes : signals.attributes[key]?.values;
    expect(allowed, `${what}: ${key}`).toContain(value);
    expect(typeof value === "string" && value.length <= 32 && /^[\x20-\x7e]*$/.test(value), `${what}: ${key}`).toBe(
      true,
    );
  }
  const name = attributes[names.ALGORITHM_NAME];
  if (typeof name === "string") {
    expect(attributes[names.ALGORITHM_CLASS], what).toBe(names.algorithmClass(names.algorithmName(name)));
  }
}

// ------------------------------------------------- the docs table, generated from the list

const code = (value: string) => `\`${value}\``;

function docsTable(): string {
  const rule = (attributes: Record<string, string>) =>
    Object.entries(attributes)
      .map(([key, when]) => (when === "always" ? code(key) : `${code(key)} (${when})`))
      .join(", ");
  const lines = [
    "| Instrument | Kind | Unit (Rust `metrics`) | Description | Attributes | Attribute sets, at most |",
    "| --- | --- | --- | --- | --- | ---: |",
    ...signals.metrics.map(
      (m) =>
        `| ${code(m.name)} | ${m.instrument} | ${code(m.unit)} (${code(m.rustUnit)}) | ${m.description} | ${rule(m.attributes)} | ${m.maxAttributeSets.toLocaleString("en-US")} |`,
    ),
    "",
    "| Span | Kind | Attributes | Error status |",
    "| --- | --- | --- | --- |",
    ...signals.spans.map((s) => `| ${code(s.name)} | ${s.kind} | ${rule(s.attributes)} | ${s.errorStatus} |`),
    "",
    "| Attribute | Meaning | Values |",
    "| --- | --- | --- |",
    ...Object.entries(signals.attributes).map(
      ([key, a]) => `| ${code(key)} | ${a.brief} | ${a.values.map(code).join(", ")} |`,
    ),
    "",
    `\`latticegate.jwks.fetches\` and \`latticegate.jwks.fetch\` take only ${signals.metrics
      .find((m) => m.name === "latticegate.jwks.fetches")
      ?.errorTypes?.map(code)
      .join(" and ")} as \`error.type\`. The histogram's advised bucket boundaries, in seconds: ${signals.metrics
      .find((m) => m.instrument === "histogram")
      ?.buckets?.join(", ")}.`,
  ];
  return lines.join("\n");
}

// ------------------------------------------------- tests

describe("telemetry", () => {
  it("the code's names and closed sets are the documented ones, and so is the reference page", () => {
    expect(names.OUTCOMES).toEqual(signals.attributes[names.OUTCOME]?.values);
    expect(names.ALGORITHM_NAMES).toEqual(signals.attributes[names.ALGORITHM_NAME]?.values);
    expect(names.ALGORITHM_CLASSES).toEqual(signals.attributes[names.ALGORITHM_CLASS]?.values);
    expect(names.VERIFICATION_ERROR_TYPES).toEqual(signals.attributes[names.ERROR_TYPE]?.values);
    expect(names.FETCH_OUTCOMES).toEqual(signals.attributes[names.FETCH_OUTCOME]?.values);
    expect(names.FETCH_REASONS).toEqual(signals.attributes[names.FETCH_REASON]?.values);
    expect(names.FETCH_ERROR_TYPES).toEqual(signals.metrics[2]?.errorTypes);
    expect(Object.keys(signals.attributes).sort()).toEqual(
      [
        names.OUTCOME,
        names.ALGORITHM_NAME,
        names.ALGORITHM_CLASS,
        names.ERROR_TYPE,
        names.FETCH_OUTCOME,
        names.FETCH_REASON,
      ].sort(),
    );
    expect(signals.metrics.map((m) => m.name)).toEqual([
      names.VERIFICATIONS,
      names.VERIFICATION_DURATION,
      names.JWKS_FETCHES,
    ]);
    for (const m of signals.metrics) {
      expect(names.INSTRUMENTS[m.name as keyof typeof names.INSTRUMENTS]).toEqual({
        unit: m.unit,
        description: m.description,
      });
    }
    expect(signals.metrics[1]?.buckets).toEqual(names.DURATION_BUCKETS);
    expect(signals.spans.map((s) => s.name)).toEqual([names.VERIFY_SPAN, names.JWKS_FETCH_SPAN]);
    // The cardinality bounds follow from the closed sets.
    const size = (key: string) => signals.attributes[key]?.values.length ?? 0;
    const outcomes = size(names.OUTCOME);
    const algs = size(names.ALGORITHM_NAME);
    expect(signals.metrics[0]?.maxAttributeSets).toBe(outcomes * algs * (size(names.ERROR_TYPE) + 1));
    expect(signals.metrics[1]?.maxAttributeSets).toBe(outcomes * algs);
    expect(signals.metrics[2]?.maxAttributeSets).toBe(
      size(names.FETCH_OUTCOME) * size(names.FETCH_REASON) * ((signals.metrics[2]?.errorTypes?.length ?? 0) + 1),
    );
    // docs/telemetry.md shows the generated table (UPDATE_TELEMETRY_DOCS=1 rewrites it).
    const docs = readFileSync(DOCS_PATH, "utf8");
    const markers = /<!-- telemetry:table:start -->\n[\s\S]*?<!-- telemetry:table:end -->/;
    expect(markers.test(docs), "docs/telemetry.md has the table markers").toBe(true);
    const updated = docs.replace(
      markers,
      () => `<!-- telemetry:table:start -->\n${docsTable()}\n<!-- telemetry:table:end -->`,
    );
    if (process.env.UPDATE_TELEMETRY_DOCS === "1") writeFileSync(DOCS_PATH, updated);
    expect(
      docs,
      "docs/telemetry.md is out of date: run UPDATE_TELEMETRY_DOCS=1 vitest run test/telemetry.test.ts",
    ).toBe(updated);
  });

  it("records exactly the documented instruments, units, descriptions, spans and attribute values", async () => {
    const s = newSdk();
    await runScenarios(s);
    const collected = await s.metrics();
    // Instruments: names, kinds, units, descriptions, value types, buckets.
    expect(collected.map((m) => m.descriptor.name).sort()).toEqual(signals.metrics.map((m) => m.name).sort());
    for (const documented of signals.metrics) {
      const metric = collected.find((m) => m.descriptor.name === documented.name);
      expect(metric?.descriptor.unit, documented.name).toBe(documented.unit);
      expect(metric?.descriptor.description, documented.name).toBe(documented.description);
      if (documented.instrument === "counter") {
        expect(metric?.dataPointType).toBe(DataPointType.SUM);
        expect(metric?.dataPointType === DataPointType.SUM && metric.isMonotonic).toBe(true);
        expect(metric?.descriptor.valueType).toBe(0);
      } else {
        expect(metric?.dataPointType).toBe(DataPointType.HISTOGRAM);
        const point = metric?.dataPoints[0]?.value as { buckets: { boundaries: number[] } } | undefined;
        expect(point?.buckets.boundaries).toEqual(documented.buckets);
      }
      for (const point of metric?.dataPoints ?? []) {
        checkAttributes(point.attributes, documented.attributes, documented.errorTypes, documented.name);
      }
      expect(metric?.dataPoints.length ?? 0).toBeLessThanOrEqual(documented.maxAttributeSets);
    }
    // The specific codes and labels of the scenarios (a mapping that lost them would collapse to _OTHER).
    const verifications = points(collected).filter((p) => p.name === names.VERIFICATIONS);
    const has = (attributes: Record<string, string>) =>
      verifications.some((p) => Object.entries(attributes).every(([k, v]) => p.attributes[k] === v));
    for (const [outcome, alg, error] of [
      ["accepted", "ML-DSA-65", undefined],
      ["refused", "ML-DSA-65", "ERR_JWT_EXPIRED"],
      ["refused", "ML-DSA-65", "ERR_JWT_SIGNATURE_INVALID"],
      ["refused", "ES256", "ERR_JWT_ALGORITHM_NOT_ALLOWED"],
      ["refused", "other", "ERR_JWT_ALGORITHM_NOT_ALLOWED"],
      ["refused", "other", "ERR_BEARER_MISSING"],
      ["refused", "other", "ERR_BEARER_MALFORMED"],
      ["refused", "ML-DSA-65", "ERR_JWT_KEY_NOT_FOUND"],
      ["unavailable", "ML-DSA-65", "ERR_JWKS_INVALID"],
      ["error", "ML-DSA-65", "ERR_CONFIGURATION"],
    ] as const) {
      expect(
        has({ [names.OUTCOME]: outcome, [names.ALGORITHM_NAME]: alg, ...(error ? { [names.ERROR_TYPE]: error } : {}) }),
        `${outcome} ${alg} ${error}`,
      ).toBe(true);
    }
    expect(verifications.find((p) => p.attributes[names.ALGORITHM_NAME] === "ES256")?.attributes).toMatchObject({
      [names.ALGORITHM_CLASS]: "classical",
    });
    const fetches = points(collected).filter((p) => p.name === names.JWKS_FETCHES);
    expect(
      fetches.map((p) => [p.attributes[names.FETCH_OUTCOME], p.attributes[names.FETCH_REASON], p.value]).sort(),
    ).toEqual(
      [
        ["failed", "unknown_kid", 1],
        ["fetched", "load", 2],
        ["fetched", "refresh", 1],
        ["refused", "load", 1],
      ].sort(),
    );
    // Spans: names, kind internal, exactly their attributes, ERROR status unless accepted or fetched, no message, no events.
    const spans = s.spans();
    expect([...new Set(spans.map((span) => span.name))].sort()).toEqual(signals.spans.map((x) => x.name).sort());
    for (const span of spans) {
      const documented = signals.spans.find((x) => x.name === span.name);
      if (documented === undefined) throw new Error(span.name);
      expect(span.kind).toBe(0);
      checkAttributes(span.attributes, documented.attributes, documented.errorTypes, span.name);
      const succeeded =
        span.attributes[names.OUTCOME] === "accepted" || span.attributes[names.FETCH_OUTCOME] === "fetched";
      expect(span.status, span.name).toEqual(succeeded ? { code: 0 } : { code: 2 });
      expect(span.events).toEqual([]);
      expect(span.links).toEqual([]);
    }
    expect(spans.filter((span) => span.name === names.VERIFY_SPAN)).toHaveLength(
      verifications.reduce((n, p) => n + (p.value as number), 0),
    );
  });

  it("puts no token, claim, key, URL or error message in anything the exporters receive", async () => {
    const s = newSdk();
    const { planted } = await runScenarios(s);
    const everything = await s.everything();
    expect(everything).toContain(names.VERIFICATIONS);
    expect(everything).toContain(names.JWKS_FETCH_SPAN);
    const vocabulary = new Set<string>(Object.values(signals.attributes).flatMap((a) => a.values));
    const found = planted.filter((value) => value !== "" && !vocabulary.has(value) && everything.includes(value));
    expect(found).toEqual([]);
  });

  it("ten thousand made-up alg values cannot create an attribute set", async () => {
    const s = newSdk();
    const key = await jwk.generate("ML-DSA-65");
    const auth = createAuthenticator({
      issuer: PLANTED_ISSUER,
      audience: PLANTED_AUDIENCE,
      keys: [await jwk.toPublic(key)],
      telemetry: s.telemetry,
    });
    const random = prng(20_261_208);
    const near = [
      "ml-dsa-65",
      "ML-DSA-65 ",
      " ML-DSA-65",
      "ML-DSA-650",
      "ML‐DSA‐65",
      "ＭＬ-DSA-65",
      "ML-DSA-65\u0000",
      "rs256",
      "ES256\n",
      "NONE",
      "None",
      "__proto__",
      "constructor",
      "toString",
      "hasOwnProperty",
      "other",
      "OTHER",
      "_OTHER",
      "",
    ];
    const unicode = ["é", "日本", "😀", "‮", "́", "﻿", "\u{10ffff}", "𝔄", "\ud800"];
    const madeUp: unknown[] = [];
    for (let i = 0; i < 10_000; i++) {
      switch (i % 7) {
        case 0:
          madeUp.push(near[random.int(near.length)]);
          break;
        case 1:
          madeUp.push(
            random.from(
              "!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~",
              1 + random.int(24),
            ),
          );
          break;
        case 2:
          madeUp.push(Array.from({ length: 1 + random.int(16) }, () => String.fromCharCode(random.int(32))).join(""));
          break;
        case 3:
          madeUp.push(Array.from({ length: 1 + random.int(8) }, () => unicode[random.int(unicode.length)]).join(""));
          break;
        case 4:
          madeUp.push("A".repeat(256 + random.int(20_000)));
          break;
        case 5:
          madeUp.push([random.int(1e9), null, true, ["ML-DSA-65"], { name: "ML-DSA-65" }, -1.5][random.int(6)]);
          break;
        default:
          madeUp.push(`made-up-${i}-${random.int(1e9)}`);
      }
    }
    expect(new Set(madeUp.map((v) => JSON.stringify(v))).size).toBeGreaterThan(5_000);
    const claims = b64({ iss: PLANTED_ISSUER, sub: "u", aud: PLANTED_AUDIENCE, exp: 4_102_444_800 });
    for (const alg of madeUp) {
      const token = `${b64({ alg, typ: "at+jwt" })}.${claims}.${b64("sig")}`;
      await expect(auth.authenticate(bearer(token))).rejects.toBeDefined();
    }
    const collected = await s.metrics();
    const counted = points(collected).filter((p) => p.name === names.VERIFICATIONS);
    expect(counted.reduce((n, p) => n + (p.value as number), 0)).toBe(10_000);
    expect(counted.length).toBeLessThanOrEqual(signals.metrics[0]?.maxAttributeSets ?? 0);
    // Stronger: every made-up value is `other`; only the error code (not allowed, too large, malformed) varies.
    expect([...new Set(counted.map((p) => p.attributes[names.ALGORITHM_NAME]))]).toEqual(["other"]);
    expect(counted.length).toBeLessThanOrEqual(3);
    for (const span of s.spans()) {
      for (const value of Object.values(span.attributes)) {
        expect(typeof value === "string" && value.length <= 32 && /^[\x20-\x7e]*$/.test(value)).toBe(true);
      }
    }
    // The mapping itself, on the values that reached it.
    for (const alg of madeUp) expect(names.algorithmName(alg)).toBe("other");
  });

  it("a meter, a tracer or an exporter that throws changes no answer", async () => {
    const key = await jwk.generate("ML-DSA-65");
    const issuer = await createIssuer({ issuer: PLANTED_ISSUER, key, audience: PLANTED_AUDIENCE });
    const keys = [await jwk.toPublic(key)];
    const valid = await issuer.sign({ sub: "u" });
    const requests = [bearer(valid), bearer("not-a-token"), new Headers(), bearer(unsigned({ alg: "ES256" }))];
    const answers = async (telemetry: TelemetryOptions | undefined) => {
      const auth = createAuthenticator({
        issuer: PLANTED_ISSUER,
        audience: PLANTED_AUDIENCE,
        keys,
        ...(telemetry === undefined ? {} : { telemetry }),
      });
      const out: (number | string)[] = [];
      for (const request of requests) {
        try {
          const result = await auth.authenticate(request);
          out.push(result.claims.sub ?? "");
        } catch (error) {
          out.push(auth.failure(error).status);
        }
      }
      return out;
    };
    const boom = () => {
      throw new Error("planted telemetry failure");
    };
    const expected = await answers(undefined);
    expect(expected).toEqual(["u", 401, 401, 401]);
    const throwingMeter: TelemetryMeter = {
      createCounter: () => ({ add: boom }),
      createHistogram: () => ({ record: boom }),
    };
    const throwingTracer: TelemetryTracer = { startSpan: boom };
    const throwingSpan: TelemetryTracer = {
      startSpan: () => ({ setAttribute: boom, setStatus: boom, end: boom }),
    };
    const throwingExporter: SpanExporter = { export: boom, shutdown: async () => undefined };
    for (const telemetry of [
      { meter: throwingMeter },
      { tracer: throwingTracer },
      { tracer: throwingSpan },
      { meter: throwingMeter, tracer: throwingSpan },
      newSdk(throwingExporter).telemetry,
    ]) {
      expect(await answers(telemetry)).toEqual(expected);
    }
  });

  it("checks the option when the authenticator or the key set is created", () => {
    const base = { issuer: PLANTED_ISSUER, audience: PLANTED_AUDIENCE, keys: "{}" };
    const create = (telemetry: unknown) => () =>
      createAuthenticator({ ...base, telemetry } as unknown as AuthenticatorOptions);
    throws(create({}), /neither meter nor tracer/);
    throws(create("meter"), /must be \{ meter, tracer \}/);
    throws(create({ meter: {} }), /must be an OpenTelemetry Meter/);
    throws(create({ tracer: { startSpan: 1 } }), /must be an OpenTelemetry Tracer/);
    throws(create({ meterProvider: {} }), /meterProvider\.getMeter/);
    throws(
      create({ meter: { createCounter: () => ({}), createHistogram: () => ({ record() {} }) } }),
      /instrument without add\(\)/,
    );
    throws(
      create({
        meter: {
          createCounter: () => {
            throw new Error("x");
          },
          createHistogram: () => ({ record() {} }),
        },
      }),
      /could not create an instrument/,
    );
    throws(
      () => createAuthenticator({ ...base, meter: realMeter } as unknown as AuthenticatorOptions),
      /telemetry: \{ meter/,
    );
    throws(() => createRemoteJwkSet("https://id.example.com/jwks", { telemetry: {} }), /neither meter nor tracer/);
  });

  it("passes the option on to the key set it makes from jwksUri", async () => {
    const s = newSdk();
    const key = await jwk.generate("ML-DSA-65");
    const issuer = await createIssuer({ issuer: PLANTED_ISSUER, key, audience: PLANTED_AUDIENCE });
    vi.stubGlobal("fetch", async () => issuer.jwksResponse());
    const auth = createAuthenticator({
      issuer: PLANTED_ISSUER,
      audience: PLANTED_AUDIENCE,
      jwksUri: "https://planted-jwks-6c2d.example/jwks.json",
      telemetry: s.telemetry,
    });
    await auth.authenticate(bearer(await issuer.sign({ sub: "u" })));
    const fetches = points(await s.metrics()).filter((p) => p.name === names.JWKS_FETCHES);
    expect(fetches.map((p) => p.attributes)).toEqual([
      { [names.FETCH_OUTCOME]: "fetched", [names.FETCH_REASON]: "load" },
    ]);
    expect(s.spans().map((span) => span.name)).toEqual([names.JWKS_FETCH_SPAN, names.VERIFY_SPAN]);
  });

  it("costs an app that does not use it at most the stated size, and the root entry and the exchange nothing", () => {
    const dist = new URL("../dist/", import.meta.url);
    const closure = (entry: string, seen = new Set<string>()): Set<string> => {
      if (seen.has(entry)) return seen;
      seen.add(entry);
      const text = readFileSync(new URL(entry, dist), "utf8");
      for (const [, target] of text.matchAll(/(?:from|import)\s*"\.\/([\w/-]+\.js)"/g)) closure(target ?? "", seen);
      return seen;
    };
    // The budget stated in docs/decisions/0011-telemetry.md: 3,600 bytes gzip (-9) for dist/telemetry.js.
    expect(gzipSync(readFileSync(new URL("telemetry.js", dist)), { level: 9 }).length).toBeLessThanOrEqual(3_600);
    for (const entry of [
      "node.js",
      "browser.js",
      "workerd.js",
      "exchange.js",
      "client.js",
      "issuer.js",
      "session.js",
    ]) {
      expect(closure(entry).has("telemetry.js"), entry).toBe(false);
    }
    expect(closure("auth.js").has("telemetry.js")).toBe(true);
  });

  it("reads the algorithm of a refused token's header as the Rust crate does", () => {
    const header = (value: string) => Buffer.from(value).toString("base64url");
    expect(names.headerAlgorithm(`${header('{"alg":"ES256"}')}.e30.`)).toBe("ES256");
    expect(names.headerAlgorithm(header('{"alg":"ES256"}'))).toBeUndefined(); // no dot
    expect(names.headerAlgorithm(".e30.")).toBeUndefined();
    expect(names.headerAlgorithm(`${header('[{"alg":"ES256"}]')}.e30.`)).toBeUndefined();
    expect(names.headerAlgorithm(`${header('﻿{"alg":"ES256"}')}.e30.`)).toBeUndefined(); // a BOM is not JSON
    expect(names.headerAlgorithm(`${Buffer.from([0x7b, 0xff, 0x7d]).toString("base64url")}.e30.`)).toBeUndefined();
    expect(names.headerAlgorithm(`${"A".repeat(names.MAX_HEADER_CHARS + 1)}.e30.`)).toBeUndefined();
    // Either alphabet and padding, as atob and the Rust crate's decoder accept them.
    const standard = Buffer.from('{"alg":"PS256","x":"??>"}').toString("base64");
    expect(names.headerAlgorithm(`${standard}.e30.`)).toBe("PS256");
    expect(names.algorithmName("__proto__")).toBe("other");
    expect(names.algorithmName("other")).toBe("other");
    expect(names.algorithmClass("HS256")).toBe("symmetric");
    expect(names.algorithmClass("none")).toBe("none");
    expect(names.algorithmClass("Ed448")).toBe("classical");
    expect(names.errorType("ERR_SOMETHING_NEW")).toBe("_OTHER");
    expect(names.errorType("constructor")).toBe("_OTHER");
  });
});
