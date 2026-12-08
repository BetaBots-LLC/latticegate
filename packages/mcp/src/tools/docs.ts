/** explain_error, list_recipes, get_recipe and the document resources. @module */

import type { CallToolResult, McpServer } from "@modelcontextprotocol/server";
import * as z from "zod";
import { ERROR_ENTRIES, ERRORS_MD, LLMS_TXT, RECIPE_IDS, RECIPES } from "../generated/docs.js";
import { failure, ok } from "../result.js";
import { strict } from "../schemas.js";
import { middlewareAnswer } from "./auth.js";

export const RESOURCE_URIS = {
  llms: "latticegate://llms.txt",
  errors: "latticegate://docs/errors.md",
  recipe: (id: string) => `latticegate://recipes/${id}`,
} as const;

function distance(a: string, b: string): number {
  let previous = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const current = [i];
    for (let j = 1; j <= b.length; j++) {
      current[j] = Math.min(
        (previous[j] ?? 0) + 1,
        (current[j - 1] ?? 0) + 1,
        (previous[j - 1] ?? 0) + (a[i - 1] === b[j - 1] ? 0 : 1),
      );
    }
    previous = current;
  }
  return previous[b.length] ?? Number.POSITIVE_INFINITY;
}

/** `ERR_JWT_EXPIRED` from "ERR_JWT_EXPIRED", "err_jwt_expired", "jwt-expired" or "JWT_EXPIRED". */
function normalizeCode(input: string): string {
  const upper = input
    .trim()
    .toUpperCase()
    .replace(/[-\s]+/g, "_");
  return upper.startsWith("ERR_") ? upper : `ERR_${upper}`;
}

const recipeSummary = z.object({
  id: z.string(),
  title: z.string(),
  summary: z.string(),
  uri: z.string(),
  url: z.string(),
});

export function registerDocTools(server: McpServer): void {
  server.registerTool(
    "explain_error",
    {
      title: "Explain a latticegate error code",
      description: [
        "Explains an error code of the latticegate npm package (LatticegateError.code, such as ERR_JWT_EXPIRED or ERR_CONFIGURATION): what it means, the most likely cause, what to change, its kind, whether it means possible forgery (only ERR_JWT_SIGNATURE_INVALID and ERR_SIGNATURE_INVALID do), how the API middleware (requireAuth, createAuthenticator, latticegate-tower) answers it (computed by the middleware's own failure mapping), and the matching Rust error variant and CLI exit status. The text is the entry of docs/errors.md.",
        'Input: { code: the error code, for example "ERR_JWT_AUDIENCE_MISMATCH" (case-insensitive; the ERR_ prefix may be left out) }.',
        "Returns: code, kind, raisedBy, means, cause, fix, possibleForgery, middleware ({ status, headers }: what a client gets when the middleware meets this error; the body never names the code), rust, cli, url and the full Markdown section.",
      ].join("\n"),
      inputSchema: strict({
        code: z.string().min(1).max(64).describe('An error code such as "ERR_JWT_EXPIRED".'),
      }),
      outputSchema: z.object({
        code: z.string(),
        kind: z.string(),
        raisedBy: z.string(),
        means: z.string(),
        cause: z.string(),
        fix: z.string(),
        possibleForgery: z.boolean(),
        middleware: z.object({ status: z.number(), headers: z.record(z.string(), z.string()) }),
        rust: z.object({ jose: z.string(), core: z.string() }),
        cli: z.string(),
        url: z.string(),
        markdown: z.string(),
      }),
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ code }): Promise<CallToolResult> => {
      const wanted = normalizeCode(code);
      const entry = ERROR_ENTRIES.find((candidate) => candidate.code === wanted);
      if (entry === undefined) {
        const closest = [...ERROR_ENTRIES]
          .map((candidate) => ({ code: candidate.code, d: distance(wanted, candidate.code) }))
          .sort((a, b) => a.d - b.d)
          .slice(0, 3)
          .map((candidate) => candidate.code);
        return failure(
          `That is not an error code of the latticegate npm package. Closest: ${closest.join(", ")}. All codes: ${ERROR_ENTRIES.map((e) => e.code).join(", ")}.`,
          { error: { code: "unknown-code", closest, known: ERROR_ENTRIES.map((e) => e.code) } },
        );
      }
      const middleware = middlewareAnswer(entry.code, entry.kind);
      const shownHeaders = Object.entries(middleware.headers)
        .filter(([name]) => name !== "cache-control")
        .map(([name, value]) => `${name}: ${value}`);
      const lines = [
        `${entry.code} (kind ${entry.kind})${entry.possibleForgery ? ": POSSIBLE FORGERY OR TAMPERING" : ""}`,
        `raised by: ${entry.raisedBy}`,
        `what it means: ${entry.means}`,
        `most likely cause: ${entry.cause}`,
        `what to change: ${entry.fix}`,
        `the API middleware answers it with ${middleware.status}${shownHeaders.length > 0 ? ` (${shownHeaders.join("; ")})` : ""}${
          middleware.status === 500 ? ", a problem on the server's side" : ""
        }; the response never names the code, onError receives it`,
        `Rust: latticegate_jose::Error ${entry.rust.jose}; latticegate::Error ${entry.rust.core}`,
        `CLI: ${entry.cli}`,
        `docs: ${entry.url}`,
      ];
      return ok(lines.join("\n"), { ...entry, middleware, rust: { ...entry.rust } });
    },
  );

  const summaries = RECIPES.map((recipe) => ({
    id: recipe.id,
    title: recipe.title,
    summary: recipe.summary,
    uri: RESOURCE_URIS.recipe(recipe.id),
    url: recipe.url,
  }));

  server.registerTool(
    "list_recipes",
    {
      title: "List the latticegate recipes",
      description: [
        "Lists the task recipes of latticegate: protect an API with the middleware (Hono, Express, Fastify, TanStack Start, Koa, Elysia, NestJS, any Request handler), protect an API in any other framework (SvelteKit, React Router, Astro, Nuxt, Next.js), write and test an adapter for another framework with the adapter kit (checkAdapter), protect an axum API (Rust), issue access tokens with createIssuer (Rust: AccessTokenIssuer), typed claims with a Standard Schema, test protected routes with createTestIssuer, exchange Clerk, Auth0 or Supabase tokens for post-quantum tokens, Better Auth, call one service from another, keep the token on the server behind a session cookie, publish a JWK Set, rotate a signing key, handle errors (400/401/403/503), sign and verify one token, verify during a migration from classical tokens, choose a policy profile, check token sizes, sign bytes with a context, establish a shared secret with ML-KEM. Every recipe's TypeScript and Rust code is run in the project's CI, so it is the safest code to start from; start with protect-an-api.",
        "Input: {} (no fields).",
        "Returns: recipes, each with id (pass it to get_recipe), title, summary (when to use it), uri (the MCP resource) and url (the page on GitHub).",
      ].join("\n"),
      inputSchema: strict({}),
      outputSchema: z.object({ recipes: z.array(recipeSummary) }),
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async (): Promise<CallToolResult> =>
      ok(
        [
          "latticegate recipes (call get_recipe with an id for the full page):",
          ...summaries.map((r) => `- ${r.id}: ${r.title}. ${r.summary}`),
        ].join("\n"),
        { recipes: summaries },
      ),
  );

  server.registerTool(
    "get_recipe",
    {
      title: "Get a latticegate recipe",
      description: [
        "Returns one recipe as Markdown: when to use it, complete code (TypeScript first; Rust and command line where they exist), and what can go wrong with links to the error reference. Copy the code from here rather than writing it from memory.",
        `Input: { id: one of ${RECIPE_IDS.map((id) => JSON.stringify(id)).join(", ")} }. list_recipes describes each.`,
        "Returns: id, title, summary, uri, url and markdown.",
      ].join("\n"),
      inputSchema: strict({
        id: z.enum(RECIPE_IDS).describe("The recipe id from list_recipes."),
      }),
      outputSchema: recipeSummary.extend({ markdown: z.string() }),
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ id }): Promise<CallToolResult> => {
      const recipe = RECIPES.find((candidate) => candidate.id === id);
      if (recipe === undefined) {
        return failure(`no recipe ${JSON.stringify(id)}; call list_recipes`, { error: { code: "unknown-recipe" } });
      }
      return ok(recipe.markdown, {
        id: recipe.id,
        title: recipe.title,
        summary: recipe.summary,
        uri: RESOURCE_URIS.recipe(recipe.id),
        url: recipe.url,
        markdown: recipe.markdown,
      });
    },
  );

  server.registerResource(
    "llms.txt",
    RESOURCE_URIS.llms,
    {
      title: "latticegate llms.txt",
      description:
        "The rules and quick starts for assistants writing code that uses latticegate, with links to every guide.",
      mimeType: "text/markdown",
    },
    async (uri) => ({ contents: [{ uri: uri.href, mimeType: "text/markdown", text: LLMS_TXT }] }),
  );

  server.registerResource(
    "errors",
    RESOURCE_URIS.errors,
    {
      title: "latticegate error reference",
      description:
        "Every error code of the npm package: what it means, the likely cause, what to change, and the Rust and CLI equivalents.",
      mimeType: "text/markdown",
    },
    async (uri) => ({ contents: [{ uri: uri.href, mimeType: "text/markdown", text: ERRORS_MD }] }),
  );

  for (const recipe of RECIPES) {
    server.registerResource(
      `recipe-${recipe.id}`,
      RESOURCE_URIS.recipe(recipe.id),
      { title: `Recipe: ${recipe.title}`, description: recipe.summary, mimeType: "text/markdown" },
      async (uri) => ({ contents: [{ uri: uri.href, mimeType: "text/markdown", text: recipe.markdown }] }),
    );
  }
}
