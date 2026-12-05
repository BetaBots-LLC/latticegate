/** policy_check, policy_describe and token_budget. @module */

import type { CallToolResult, McpServer } from "@modelcontextprotocol/server";
import { type PolicyDecision, policy, type SizeCheck, type TokenBudget } from "latticegate";
import * as z from "zod";
import { failureFrom, ok } from "../result.js";
import { date, profile, strict } from "../schemas.js";

const NOTICE =
  "Profiles are the latticegate project's reading of published guidance. Adopting one does not make a product compliant with, approved under, or certified against any of the documents it cites.";

const basisEntry = z.object({ id: z.string(), source: z.string(), url: z.string(), note: z.string() });

const decisionOutput = z.object({
  profile: z.string(),
  algorithm: z.string(),
  use: z.string(),
  date: z.string(),
  decision: z.enum(["allowed", "deprecated", "denied"]),
  permitted: z.boolean(),
  reason: z.string().nullable(),
  reasonText: z.string().nullable(),
  until: z.string().nullable(),
  quantum: z.string(),
  basis: z.array(basisEntry),
  message: z.string(),
  notice: z.string(),
});

function decisionContent(d: PolicyDecision) {
  return {
    profile: d.profile,
    algorithm: d.algorithm,
    use: d.use,
    date: d.date,
    decision: d.decision,
    permitted: d.permitted,
    reason: d.reason,
    reasonText: d.reasonText,
    until: d.until,
    quantum: d.quantum,
    basis: d.basis.map(({ id, source, url, note }) => ({ id, source, url, note })),
    message: d.message,
    notice: NOTICE,
  };
}

const transitional = z.object({
  algorithms: z.array(z.string()),
  deprecatedAfter: z.string(),
  disallowedAfter: z.string(),
  use: z.string(),
  note: z.string(),
});

const sizeCheck = z.object({
  component: z.string(),
  severity: z.enum(["error", "info"]),
  limitBytes: z.number().nullable(),
  measuredBytes: z.number(),
  excessBytes: z.number(),
  algorithm: z.string(),
  exceeded: z.boolean(),
  explanation: z.string(),
  url: z.string().nullable(),
});

function sizeCheckContent(check: SizeCheck) {
  return {
    component: check.component,
    severity: check.severity,
    limitBytes: check.limitBytes,
    measuredBytes: check.measuredBytes,
    excessBytes: check.excessBytes,
    algorithm: check.algorithm,
    exceeded: check.exceeded,
    explanation: check.explanation,
    url: check.url,
  };
}

const MAX_CLAIMS_JSON = 65_536;
const bytes = (name: string) =>
  z
    .number()
    .int(`${name} must be a whole number of bytes`)
    .min(0, `${name} must not be negative`)
    .max(1_000_000, `${name} above 1,000,000 bytes is not a real request`);

export function registerPolicyTools(server: McpServer): void {
  server.registerTool(
    "policy_check",
    {
      title: "Check an algorithm against a policy profile",
      description: [
        "Decides whether an algorithm may be used for a purpose under one of latticegate's policy profiles, on a date, with the reason and the published sources. Use it instead of guessing which algorithms to allow in a verifier or until when classical algorithms (ES256, RS256) may still be accepted during a migration.",
        'Input: { profile: "pq-web" | "compat" | "nist-default" | "cnsa2-strict" | "cnsa2-transitional" | "eu-hybrid", algorithm: an exact registry name such as "ML-DSA-65", "ML-DSA-87", "ES256", "RS256", "Ed25519", "ML-KEM-768", "X25519MLKEM768", use: "sign" | "verify" | "key-establishment", date?: "YYYY-MM-DD" (default today, UTC) }.',
        'Returns: decision "allowed", "deprecated" (still accepted; the last day is in until) or "denied"; permitted (true for allowed and deprecated); reason and reasonText; quantum ("vulnerable", "resistant" or "hybrid"); basis (the published sources). The same answer as policy.check() in the npm package and `latticegate policy check`.',
      ].join("\n"),
      inputSchema: strict({
        profile,
        algorithm: z
          .string()
          .min(1)
          .max(32, "algorithm names are at most 32 characters")
          .regex(
            /^[A-Za-z0-9-]+$/,
            'algorithm names are letters, digits and hyphens, for example "ML-DSA-65" or "ES256"',
          )
          .describe('Exact, case-sensitive algorithm name, for example "ML-DSA-65" or "ES256".'),
        use: z.enum(["sign", "verify", "key-establishment"]).describe("What the algorithm is used for."),
        date: date.optional(),
      }),
      outputSchema: decisionOutput,
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ profile: name, algorithm, use, date: day }): Promise<CallToolResult> => {
      try {
        const d = await policy.check(name, algorithm, use, day === undefined ? undefined : { date: day });
        const lines = [
          d.message,
          `decision: ${d.decision}${d.until ? ` (accepted until ${d.until})` : ""}; permitted: ${d.permitted}`,
          `quantum: ${d.quantum}`,
          ...(d.reasonText ? [`reason: ${d.reasonText}`] : []),
          ...(d.basis.length > 0
            ? ["sources:", ...d.basis.map((entry) => `  [${entry.id}] ${entry.source} <${entry.url}>`)]
            : []),
          NOTICE,
        ];
        return ok(lines.join("\n"), decisionContent(d));
      } catch (error) {
        return failureFrom(error, "policy_check");
      }
    },
  );

  server.registerTool(
    "policy_describe",
    {
      title: "Describe a policy profile",
      description: [
        "Describes one of latticegate's policy profiles: which signature and key-establishment algorithms it allows, its default signature algorithm for new keys, the classical algorithms it tolerates and the dates after which they are deprecated and then disallowed, its token rules (maximum token size, whether a signed token may go in a cookie) and its minimum TLS version. Use it to choose a profile or to configure a verifier's algorithm allow-list from a profile.",
        'Input: { profile: "pq-web" | "compat" | "nist-default" | "cnsa2-strict" | "cnsa2-transitional" | "eu-hybrid" }.',
        "Returns the profile summary that policy.describe() returns in the npm package.",
      ].join("\n"),
      inputSchema: strict({ profile }),
      outputSchema: z.object({
        name: z.string(),
        title: z.string(),
        status: z.string(),
        revised: z.string(),
        audience: z.string(),
        description: z.string(),
        signatures: z.object({
          allowed: z.array(z.string()),
          default: z.string(),
          transitional: z.array(transitional),
        }),
        keyEstablishment: z.object({ allowed: z.array(z.string()), transitional: z.array(transitional) }),
        tokens: z.object({
          maxTokenBytes: z.number(),
          cookie: z.string(),
          maxLifetimeSeconds: z.number().nullable(),
        }),
        tls: z.object({ minVersion: z.string() }),
        notice: z.string(),
      }),
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ profile: name }): Promise<CallToolResult> => {
      try {
        const p = await policy.describe(name);
        const groups = (list: typeof p.signatures.transitional) =>
          list.map(({ algorithms, deprecatedAfter, disallowedAfter, use, note }) => ({
            algorithms: [...algorithms],
            deprecatedAfter,
            disallowedAfter,
            use,
            note,
          }));
        const structured = {
          name: p.name,
          title: p.title,
          status: p.status,
          revised: p.revised,
          audience: p.audience,
          description: p.description,
          signatures: {
            allowed: [...p.signatures.allowed],
            default: p.signatures.default,
            transitional: groups(p.signatures.transitional),
          },
          keyEstablishment: {
            allowed: [...p.keyEstablishment.allowed],
            transitional: groups(p.keyEstablishment.transitional),
          },
          tokens: {
            maxTokenBytes: p.tokens.maxTokenBytes,
            cookie: p.tokens.cookie,
            maxLifetimeSeconds: p.tokens.maxLifetimeSeconds,
          },
          tls: { minVersion: p.tls.minVersion },
          notice: NOTICE,
        };
        const describeGroups = (list: ReturnType<typeof groups>, showUse: boolean) =>
          list.map(
            (g) =>
              `  ${g.algorithms.join(", ")}${showUse ? ` (${g.use})` : ""}: deprecated after ${g.deprecatedAfter}, disallowed after ${g.disallowedAfter}`,
          );
        const lines = [
          `${p.name}: ${p.title} (${p.status}, revised ${p.revised})`,
          `for: ${p.audience}`,
          p.description,
          `signatures allowed: ${p.signatures.allowed.join(", ")}; default for new keys: ${p.signatures.default}`,
          ...(p.signatures.transitional.length > 0
            ? ["classical signatures tolerated:", ...describeGroups(structured.signatures.transitional, true)]
            : ["classical signatures tolerated: none"]),
          `key establishment allowed, in order of preference: ${p.keyEstablishment.allowed.join(", ")}`,
          ...(p.keyEstablishment.transitional.length > 0
            ? [
                "classical key establishment tolerated:",
                ...describeGroups(structured.keyEstablishment.transitional, false),
              ]
            : []),
          `tokens: at most ${p.tokens.maxTokenBytes} bytes; cookies may carry: ${p.tokens.cookie}`,
          `minimum TLS version: ${p.tls.minVersion}`,
          NOTICE,
        ];
        return ok(lines.join("\n"), structured);
      } catch (error) {
        return failureFrom(error, "policy_describe");
      }
    },
  );

  server.registerTool(
    "token_budget",
    {
      title: "Will post-quantum tokens fit?",
      description: [
        "Computes the worst-case size of a JWT under a policy profile (over every signature algorithm the profile accepts) and checks it against the documented limits of browser cookies (RFC 6265: 4,096 bytes), nginx, Apache httpd, Node.js, HAProxy, Envoy, AWS ALB, API Gateway and CloudFront, Cloudflare and HTTP/2, and against the profile's own maximum token size. Use it before putting ML-DSA tokens in cookies or headers: an ML-DSA-65 JWT is about 4.7 KB.",
        'Input: { profile, claims?: the claims object you will sign (measured as JSON; iat and exp are added as jwt.sign adds them) OR payloadBytes?: integer, transport?: "bearer" (default, Authorization: Bearer) | "cookie" | "dpop", otherHeaderBytes?: integer (the request\'s other header lines), requestLineBytes?: integer, cookieName?: string, cookieAttributes?: string, kid?: string or false, typ?: string or false, date?: "YYYY-MM-DD" }. Give exactly one of claims and payloadBytes.',
        "Returns: fits (true if no limit that rejects requests is exceeded), worst (largest algorithm and its token size), sizes per algorithm, findings (the exceeded limits, each with an explanation and its source URL), checks (every limit), and advice. The same answer as policy.tokenBudget() in the npm package and `latticegate doctor`.",
      ].join("\n"),
      inputSchema: strict({
        profile,
        claims: z
          .record(z.string().max(256), z.unknown())
          .optional()
          .describe(
            'The claims you will sign, for example { "iss": "https://id.example.com", "sub": "user-123", "aud": "orders-api" }.',
          ),
        payloadBytes: bytes("payloadBytes").optional().describe("The claims' JSON size in bytes, instead of claims."),
        transport: z.enum(["bearer", "cookie", "dpop"]).optional().describe('How the token travels. Default "bearer".'),
        otherHeaderBytes: bytes("otherHeaderBytes")
          .optional()
          .describe(
            "Bytes of the request's other header lines (cookies, user agent, tracing), for limits on all headers.",
          ),
        requestLineBytes: bytes("requestLineBytes")
          .optional()
          .describe("Bytes of the request line, for limits that include it."),
        cookieName: z
          .string()
          .min(1)
          .max(256)
          .optional()
          .describe('Cookie name for transport "cookie". Default "session".'),
        cookieAttributes: z
          .string()
          .max(1024)
          .optional()
          .describe('Cookie attributes for transport "cookie". Default "; Path=/; Secure; HttpOnly; SameSite=Lax".'),
        kid: z
          .union([z.string().max(256), z.literal(false)])
          .optional()
          .describe("The header's kid, or false for none. Default: a 43-character thumbprint, as jwk.generate makes."),
        typ: z
          .union([z.string().max(64), z.literal(false)])
          .optional()
          .describe('The header\'s typ, or false. Default "JWT".'),
        date: date.optional(),
      }).superRefine((input, ctx) => {
        if ((input.claims === undefined) === (input.payloadBytes === undefined)) {
          ctx.addIssue({
            code: "custom",
            message: "give exactly one of claims (an object) and payloadBytes (a number)",
          });
        }
        if (input.claims !== undefined) {
          let size = Number.POSITIVE_INFINITY;
          try {
            size = JSON.stringify(input.claims).length;
          } catch {
            // not serializable: reported below
          }
          if (!(size <= MAX_CLAIMS_JSON)) {
            ctx.addIssue({ code: "custom", message: `claims must be JSON of at most ${MAX_CLAIMS_JSON} characters` });
          }
        }
      }),
      outputSchema: z.object({
        profile: z.string(),
        date: z.string(),
        transport: z.string(),
        fits: z.boolean(),
        worst: z
          .object({ algorithm: z.string(), tokenBytes: z.number(), proofBytes: z.number().nullable() })
          .nullable(),
        sizes: z.array(z.object({ algorithm: z.string(), tokenBytes: z.number(), proofBytes: z.number().nullable() })),
        findings: z.array(sizeCheck),
        checks: z.array(sizeCheck),
        advice: z.array(z.string()),
        notice: z.string(),
      }),
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async (input): Promise<CallToolResult> => {
      const { profile: name, date: day, transport = "bearer", ...rest } = input;
      try {
        const budget: TokenBudget = await policy.tokenBudget(
          name,
          { ...rest, transport },
          day === undefined ? undefined : { date: day },
        );
        const advice: string[] = [];
        if (!budget.fits && transport === "cookie") {
          advice.push(
            "Keep the token out of the cookie: store it on the server and give the browser an opaque session cookie (recipe: server-side-session).",
          );
        }
        if (!budget.fits) {
          advice.push(
            "Raise the limits named in findings, keep claims small, or use a smaller parameter set if the profile allows it.",
          );
        }
        if (budget.findings.some((f) => f.severity === "info")) {
          advice.push("Findings of severity info (HTTP/2 header table) cost speed only; requests are not rejected.");
        }
        const structured = {
          profile: budget.profile,
          date: budget.date,
          transport,
          fits: budget.fits,
          worst:
            budget.worst === null
              ? null
              : {
                  algorithm: budget.worst.algorithm,
                  tokenBytes: budget.worst.tokenBytes,
                  proofBytes: budget.worst.proofBytes,
                },
          sizes: budget.sizes.map((s) => ({
            algorithm: s.algorithm,
            tokenBytes: s.tokenBytes,
            proofBytes: s.proofBytes,
          })),
          findings: budget.findings.map(sizeCheckContent),
          checks: budget.checks.map(sizeCheckContent),
          advice,
          notice: NOTICE,
        };
        const lines = [
          `${budget.fits ? "FITS" : "DOES NOT FIT"}: profile ${budget.profile} on ${budget.date}, sent as ${transport}`,
          ...structured.sizes.map(
            (s) =>
              `  ${s.algorithm}: token ${s.tokenBytes} bytes${s.proofBytes ? `, DPoP proof ${s.proofBytes} bytes` : ""}`,
          ),
          ...(budget.findings.length > 0
            ? [
                "exceeded:",
                ...budget.findings.map(
                  (f) => `  [${f.severity}] ${f.component}: ${f.explanation}${f.url ? ` <${f.url}>` : ""}`,
                ),
              ]
            : ["no limit exceeded"]),
          ...advice,
        ];
        return ok(lines.join("\n"), structured);
      } catch (error) {
        return failureFrom(error, "token_budget");
      }
    },
  );
}
