# Watch a migration

**Use it when** your services are moving from classical tokens (ES256,
RS256) to ML-DSA and you want to see, on a dashboard, how much traffic is
still classical, so that you know when classical acceptance can be switched
off. The middleware records it for you with OpenTelemetry: the counter
`latticegate.verifications` has the attribute `latticegate.algorithm.class`
(`post-quantum`, `classical`, ...), and the share of classical tokens is one
query over it. The names and every attribute value are in the
[telemetry reference](../telemetry.md); attributes never carry the token,
a claim, a key or an error message.

How the pieces fit:

- **TypeScript.** The npm package verifies ML-DSA tokens only. A classical
  token that reaches `requireAuth` / `createAuthenticator` is refused, and
  counted with outcome `refused`, its algorithm (`ES256`) and the class
  `classical` (`error.type` `ERR_JWT_ALGORITHM_NOT_ALLOWED`). If you route
  classical tokens to your existing library first
  ([Verify during a migration](migration-verify.md)), the authenticator
  never sees them: the share is the router's `counts`.
- **Rust.** `latticegate-jose`'s migration verifier accepts classical tokens
  under its `MigrationPhase`; `latticegate_tower::telemetry::verify` records
  each one as outcome `accepted` and class `classical` (feature
  `telemetry`). `AuthLayer` accepts post-quantum tokens only, so in front of
  it classical tokens are refusals, as in TypeScript.

Either way the query counts every outcome: the question is what clients
still send, not what is let through.

## TypeScript: turn it on and read the share

Pass a `Meter` (and, for spans, a `Tracer`) of `@opentelemetry/api`; the
package itself has no dependency on OpenTelemetry. In production the meter
comes from your SDK setup and its exporter (OTLP, Prometheus). Here an
in-memory exporter shows what is recorded:

```ts
import {
  AggregationTemporality,
  InMemoryMetricExporter,
  MeterProvider,
  PeriodicExportingMetricReader,
} from "@opentelemetry/sdk-metrics";
import { createAuthenticator } from "latticegate/auth";
import { createIssuer } from "latticegate/issuer";

const exporter = new InMemoryMetricExporter(AggregationTemporality.CUMULATIVE);
const reader = new PeriodicExportingMetricReader({ exporter, exportIntervalMillis: 60_000 });
const meter = new MeterProvider({ readers: [reader] }).getMeter("latticegate");

const auth = createAuthenticator({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  telemetry: { meter }, // and tracer: trace.getTracer("latticegate") for a span per request
});

/** What a client that has not switched yet sends: a token its old issuer signed with ES256. */
async function legacyToken(): Promise<string> {
  const { privateKey } = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const part = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const claims = { iss: "https://id.example.com", sub: "legacy-client", aud: "orders-api", iat: now, exp: now + 300 };
  const input = `${part({ alg: "ES256", typ: "at+jwt" })}.${part(claims)}`;
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, new TextEncoder().encode(input));
  return `${input}.${Buffer.from(signature).toString("base64url")}`;
}

// Some traffic: three requests with an ML-DSA token, one with a classical token.
const issuer = await createIssuer({ issuer: "https://id.example.com", key: process.env.ISSUER_PRIVATE_JWK, audience: "orders-api" });
for (const token of [await issuer.sign({ sub: "a" }), await issuer.sign({ sub: "b" }), await issuer.sign({ sub: "c" }), await legacyToken()]) {
  try {
    await auth.authenticate(new Headers({ authorization: `Bearer ${token}` }));
  } catch (error) {
    auth.failure(error); // refused: the classical token (401)
  }
}

// What the exporter received, and the share the queries below compute over time.
await reader.forceFlush();
const verifications = exporter
  .getMetrics()
  .at(-1)
  ?.scopeMetrics.flatMap((scope) => scope.metrics)
  .find((metric) => metric.descriptor.name === "latticegate.verifications");
const count = (algorithmClass: string) =>
  (verifications?.dataPoints ?? [])
    .filter((point) => point.attributes["latticegate.algorithm.class"] === algorithmClass)
    .reduce((sum, point) => sum + Number(point.value), 0);
for (const point of verifications?.dataPoints ?? []) console.log(point.attributes, point.value);
const share = count("classical") / (count("classical") + count("post-quantum"));
console.log(`classical share: ${(100 * share).toFixed(1)}%`); // 25.0%
```

It prints one line per attribute set, such as
`{ 'latticegate.verification.outcome': 'refused', 'latticegate.algorithm.name': 'ES256', 'latticegate.algorithm.class': 'classical', 'error.type': 'ERR_JWT_ALGORITHM_NOT_ALLOWED' } 1`,
then `classical share: 25.0%`.

## Rust: the migration verifier, counted

`Cargo.toml` (the `classical` feature of `latticegate-jose` needs Rust 1.87;
any `metrics` recorder works, here the Prometheus one, from 0.2.0):

```toml
latticegate-jose = { version = "0.2", features = ["classical"] }
latticegate-tower = { version = "0.2", features = ["telemetry"] }
metrics-exporter-prometheus = { version = "0.19", default-features = false }
```

```rust
use latticegate_jose::{
    Algorithm, Claims, FixedClock, Issuer, MigrationPhase, SigningKey, Verifier, classical, profile,
};
use latticegate_tower::telemetry;
use metrics_exporter_prometheus::PrometheusBuilder;

/// The ES256 example of RFC 7515 (Appendix A.3) and its key stand in for a legacy token and the
/// old issuer's key: issuer "joe", expiring at 1300819380, without an audience.
const LEGACY_TOKEN: &str = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
const LEGACY_KEY: &str = r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Install the recorder first: from then on every verification is counted. A Prometheus
    // endpoint would serve this text; here it is printed.
    let prometheus = PrometheusBuilder::new().install_recorder()?;
    telemetry::describe(); // units and descriptions (building an AuthLayer or RemoteJwks does it too)

    let clock = FixedClock(1_300_819_000); // just before the legacy token expires
    let new_key = SigningKey::generate(Algorithm::MlDsa65)?;
    let verifier = Verifier::builder()
        .allow(profile::PQ_WEB)
        .allow(&[Algorithm::Es256]) // what the old issuer signs with
        .phase(MigrationPhase::AcceptClassicalAndPostQuantum)
        .issuer(
            Issuer::new("joe")
                .key(new_key.verifying_key())
                .classical_key(classical::from_jwk_as(LEGACY_KEY, Algorithm::Es256)?),
        )
        .any_audience() // the RFC's token has no aud; name your API's audience instead
        .clock(clock)
        .build()?;

    let new_token = new_key.sign_jwt(&Claims::new_at("joe", "user-123", "orders-api", &clock))?;
    for token in [LEGACY_TOKEN, &new_token, &new_token, &new_token] {
        let verified = telemetry::verify::<Claims>(&verifier, token)?;
        assert_eq!(verified.post_quantum, token != LEGACY_TOKEN);
    }
    print!("{}", prometheus.render());
    Ok(())
}
```

It prints the counter and the histogram in Prometheus's text format, with
the attributes as labels (dots become underscores), among them:

```text
# HELP latticegate_verifications Token verifications, one per request the middleware authenticates, by outcome, algorithm, algorithm class and the error code of a refusal
# TYPE latticegate_verifications counter
latticegate_verifications{latticegate_verification_outcome="accepted",latticegate_algorithm_name="ML-DSA-65",latticegate_algorithm_class="post-quantum"} 3
latticegate_verifications{latticegate_verification_outcome="accepted",latticegate_algorithm_name="ES256",latticegate_algorithm_class="classical"} 1
```

## The query: share of classical tokens over time

The same question in two query languages. Both count every outcome. Both
were run, as written, on 2026-12-08 against data this package exported: four
minutes of traffic through `createAuthenticator` (the built package, with the
OpenTelemetry SDK 3.1.2 and its OTLP exporter) in which the share of classical
tokens fell from 50% to 0%, sent to the OpenTelemetry Collector (contrib
0.141.0), which exported it to Prometheus 3.8.0 and to ClickHouse 25.10. The
results are below each query.

**PromQL** (Prometheus, Grafana Mimir, and any backend that stores
OpenTelemetry metrics as Prometheus series). Through the OpenTelemetry
Collector, Prometheus's OTLP receiver or the OpenTelemetry Prometheus
exporter, the counter is named `latticegate_verifications_total`; the Rust
`metrics-exporter-prometheus` names it `latticegate_verifications`, as
printed above: use that name there.

```promql
sum(rate(latticegate_verifications_total{latticegate_algorithm_class="classical"}[5m]))
/
sum(rate(latticegate_verifications_total{latticegate_algorithm_class=~"classical|post-quantum"}[5m]))
```

Over that run, sampled every 30 seconds, it fell from 0.468 to 0.249 (with
`[1m]` instead of `[5m]`: from 0.468 to 0.066). By service, add `by (job)`
to both sums when Prometheus receives OTLP itself (it puts the resource
attribute `service.name` in `job`; through the Collector's Prometheus
exporter, as here, it is `exported_job`); by algorithm, add
`by (latticegate_algorithm_name)` to the first. Switch classical acceptance
off when this stays at zero for longer than the longest lifetime of a
classical token.

**SQL** for ClickHouse, as the OpenTelemetry Collector's `clickhouse`
exporter stores metrics (table `otel_metrics_sum`, cumulative values, one
row per series and export): the increase of each series per minute, then
the share.

```sql
WITH increases AS (
    SELECT
        toStartOfMinute(TimeUnix) AS minute,
        Attributes['latticegate.algorithm.class'] AS class,
        max(Value) - lagInFrame(max(Value), 1, 0) OVER (
            PARTITION BY ResourceAttributes, Attributes ORDER BY minute
        ) AS increase
    FROM otel_metrics_sum
    WHERE MetricName = 'latticegate.verifications'
    GROUP BY minute, ResourceAttributes, Attributes
)
SELECT
    minute,
    sumIf(increase, class = 'classical')
        / sumIf(increase, class IN ('classical', 'post-quantum')) AS classical_share
FROM increases
GROUP BY minute
ORDER BY minute
```

Over the same run it returned 0.47, 0.375, 0.25, 0.125 and 0.031 for the
five minutes. A counter that restarts at zero (a process restart) gives a
negative increase for one minute in this query; PromQL's `rate` handles
resets itself.

## What can go wrong

| Symptom | Cause | Fix |
| --- | --- | --- |
| No `latticegate.*` metrics | No `telemetry` option (TypeScript), no `telemetry` feature or no recorder installed (Rust) | Pass `telemetry: { meter }`; enable the feature and install a recorder before the first request |
| Units and descriptions missing in Rust | The recorder was installed after the layer was built | Call `latticegate_tower::telemetry::describe()` after installing it |
| The share stays at zero in TypeScript although old clients exist | Classical tokens are routed to another library before the authenticator | Count them in the router ([migration-verify.md](migration-verify.md)) |
| Many `other` algorithm names | Clients send tokens with algorithms this project does not name, or no token | `latticegate.verifications` by `error.type` says which: `ERR_BEARER_MISSING`, `ERR_JWT_MALFORMED`, ... |
| [`ERR_CONFIGURATION`](../errors.md#err_configuration) at start-up | `telemetry` is not `{ meter, tracer }`, or not an OpenTelemetry `Meter`/`Tracer` | Pass `metrics.getMeter("latticegate")` and `trace.getTracer("latticegate")` |
