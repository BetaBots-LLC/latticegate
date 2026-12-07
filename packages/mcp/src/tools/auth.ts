/**
 * auth_check: what the middleware (`createAuthenticator`, and so
 * `requireAuth` in every adapter, and `latticegate-tower`, which answers the
 * same table) does with one request, computed by running it.
 *
 * @module
 */

import type { CallToolResult, McpServer } from "@modelcontextprotocol/server";
import { type JwsAlgorithm, LatticegateError, type VerificationKeys } from "latticegate";
import { type AuthenticatorOptions, createAuthenticator } from "latticegate/auth";
import * as z from "zod";
import { describedErrorSchema, describeError, displayJson, errorLines, failure, ok } from "../result.js";
import { MAX_TOKEN_CHARS, profile, SIGNATURE_ALGORITHMS, strict } from "../schemas.js";
import { keysSchema, redactPrivateKeys } from "./jwt.js";

/**
 * An authenticator that is never asked to authenticate: only its `failure`
 * mapping is used, to say how the middleware answers a given error. It
 * fetches nothing (a remote set is fetched on first use only).
 */
const mapping = createAuthenticator({
  issuer: "https://issuer.invalid",
  audience: "mapping-only",
  jwksUri: "https://issuer.invalid/.well-known/jwks.json",
});

/** How the middleware answers an error with this code and kind: status and headers. */
export function middlewareAnswer(code: string, kind: string): { status: number; headers: Record<string, string> } {
  const answer = mapping.failure(
    new LatticegateError(code as LatticegateError["code"], "", kind as LatticegateError["kind"]),
  );
  return { status: answer.status, headers: { ...answer.headers } };
}

const header = z
  .string()
  .max(MAX_TOKEN_CHARS + 64, "an Authorization header longer than 65,600 characters is not a JWT");

export function registerAuthTools(server: McpServer): void {
  server.registerTool(
    "auth_check",
    {
      title: "What does the middleware answer?",
      description: [
        "Runs latticegate's API middleware on one request and reports what the client would get and what onError would log. It is createAuthenticator from latticegate/auth, which requireAuth in latticegate/hono, /express, /fastify, /tanstack-start, /koa, /elysia and /nestjs wraps; the Rust layer latticegate-tower answers with the same statuses. Use it to find out why an API answers 400, 401, 403 or 503 for a request (the response itself never says), or to check a token against an API's exact settings, including the defaults: typ at+jwt and the pq-web algorithms.",
        'Input: { authorization?: the Authorization header value, for example "Bearer eyJ..." (an array of strings for repeated headers; leave it out for a request without one); keys: the issuer\'s public JWK, an array of them or its JWK Set, as an object or JSON text (the tool fetches nothing, so give the keys jwksUri would return); issuer; audience OR anyAudience: true; scopes?: required scopes; typ?: required token type (default "at+jwt"); algorithms? OR profile? (default: the pq-web profile); clockTolerance?: seconds }.',
        "Returns: status (200 when the request would reach your handler), headers (WWW-Authenticate, Retry-After, Cache-Control), body (the generic JSON body), logged (what onError receives: code, kind, message, means, fix, possibleForgery, docs), and for 200 the verified subject, scopes, algorithm and claims. Options the middleware refuses at start-up (the factory throws, or ready() rejects) are a tool error with the same error object.",
      ].join("\n"),
      inputSchema: strict({
        authorization: z
          .union([header, z.array(header).min(1).max(4)])
          .optional()
          .describe('The Authorization header, for example "Bearer <token>". Omit it for a request without one.'),
        keys: keysSchema,
        issuer: z.string().min(1).max(2048).describe("The exact iss of the tokens, as the API is configured."),
        audience: z
          .union([z.string().min(1).max(2048), z.array(z.string().min(1).max(2048)).min(1).max(32)])
          .optional()
          .describe("The API's name in aud. Required unless anyAudience is true."),
        anyAudience: z.boolean().optional().describe("true only if the issuer issues tokens for this API alone."),
        scopes: z
          .array(z.string().min(1).max(128))
          .max(32)
          .optional()
          .describe('Scopes every request must have, for example ["orders:read"]. Missing ones give 403.'),
        typ: z.string().min(1).max(64).optional().describe('The required typ header. Default "at+jwt".'),
        algorithms: z
          .array(z.enum(SIGNATURE_ALGORITHMS))
          .min(1)
          .max(3)
          .optional()
          .describe("The accepted algorithms. Default: what the pq-web profile allows today."),
        profile: profile.optional(),
        clockTolerance: z
          .number()
          .int("clockTolerance is a whole number of seconds")
          .min(0)
          .max(600, "clockTolerance is in seconds (not milliseconds) and at most 600")
          .optional(),
      }),
      outputSchema: z.object({
        status: z.number(),
        headers: z.record(z.string(), z.string()),
        body: z.object({ error: z.string(), message: z.string() }).nullable(),
        logged: describedErrorSchema.nullable(),
        verified: z
          .object({
            subject: z.string().nullable(),
            scopes: z.array(z.string()),
            algorithm: z.string(),
            keyId: z.string().nullable(),
            claims: z.record(z.string(), z.unknown()),
          })
          .nullable(),
      }),
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async (input): Promise<CallToolResult> => {
      let logged: LatticegateError | undefined;
      let auth: ReturnType<typeof createAuthenticator>;
      try {
        auth = createAuthenticator({
          issuer: input.issuer,
          keys: input.keys as VerificationKeys,
          ...(input.audience !== undefined && { audience: input.audience }),
          ...(input.anyAudience !== undefined && { anyAudience: input.anyAudience }),
          ...(input.scopes !== undefined && { scopes: input.scopes }),
          ...(input.typ !== undefined && { typ: input.typ }),
          ...(input.algorithms !== undefined && { algorithms: input.algorithms as JwsAlgorithm[] }),
          ...(input.profile !== undefined && { profile: input.profile }),
          ...(input.clockTolerance !== undefined && { clockTolerance: input.clockTolerance }),
          onError: (error) => {
            logged = error;
          },
        } as AuthenticatorOptions);
      } catch (error) {
        if (!(error instanceof LatticegateError)) throw error;
        const described = describeError(error);
        return failure(
          [
            "auth_check could not build the middleware: these options would stop your server at start-up (this is not about the request).",
            ...errorLines(described),
          ].join("\n"),
          { error: described },
        );
      }
      // What `await auth.ready()` at start-up reports: a profile that cannot load, static keys of no accepted algorithm.
      const notReady = await auth.ready().then(
        () => undefined,
        (error: unknown) => error,
      );
      if (notReady !== undefined) {
        if (!(notReady instanceof LatticegateError)) throw notReady;
        const described = describeError(notReady);
        return failure(
          [
            "auth_check: this configuration fails `await auth.ready()` at start-up (onError also receives it when the middleware is created); served anyway, every request would get 500. This is not about the request.",
            ...errorLines(described),
          ].join("\n"),
          { error: described },
        );
      }
      logged = undefined;
      const request = input.authorization === undefined ? {} : { authorization: input.authorization };
      try {
        const result = await auth.authenticate(request);
        const claims = redactPrivateKeys(result.claims) as Record<string, unknown>;
        const verified = {
          subject: typeof result.claims.sub === "string" ? result.claims.sub : null,
          scopes: [...result.scopes],
          algorithm: result.algorithm,
          keyId: result.keyId,
          claims,
        };
        return ok(
          [
            `200: the request reaches your handler, with the verified token (algorithm ${result.algorithm}, key ${JSON.stringify(result.keyId)}).`,
            `subject: ${JSON.stringify(verified.subject)}; scopes: ${JSON.stringify(verified.scopes)}`,
            "claims:",
            displayJson(claims),
          ].join("\n"),
          { status: 200, headers: {}, body: null, logged: null, verified },
        );
      } catch (error) {
        const answer = auth.failure(error);
        const reason = logged ?? (error instanceof LatticegateError ? error : undefined);
        const described = reason === undefined ? null : describeError(reason);
        const lines = [
          `${answer.status}: what the client gets (the response never says why).`,
          ...Object.entries(answer.headers).map(([name, value]) => `${name}: ${value}`),
          `body: ${JSON.stringify(answer.body)}`,
          ...(described === null ? [] : ["what onError receives, for your log only:", ...errorLines(described)]),
        ];
        return ok(lines.join("\n"), {
          status: answer.status,
          headers: { ...answer.headers },
          body: { error: answer.body.error, message: answer.body.message },
          logged: described,
          verified: null,
        });
      }
    },
  );
}
