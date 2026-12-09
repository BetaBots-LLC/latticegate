// README, "Telemetry". Run by test/readme.test.ts.
// readme:start
import { metrics, trace } from "@opentelemetry/api";
import { createAuthenticator } from "latticegate/auth";

export const auth = createAuthenticator({
  issuer: "https://id.example.com",
  audience: "orders-api",
  jwksUri: "https://id.example.com/.well-known/jwks.json",
  // The meter and tracer of your OpenTelemetry SDK; requireAuth takes the same option.
  telemetry: { meter: metrics.getMeter("latticegate"), tracer: trace.getTracer("latticegate") },
});
// readme:end
