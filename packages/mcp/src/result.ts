/**
 * Tool results: every result carries human-readable text and the same
 * information as structured content. Errors are results with `isError`, so
 * that the assistant sees them and can correct its call.
 *
 * @module
 */

import type { CallToolResult } from "@modelcontextprotocol/server";
import { LatticegateError } from "latticegate";
import * as z from "zod";
import { ERROR_ENTRIES } from "./generated/docs.js";

/** A successful result. */
export function ok(text: string, structured: Record<string, unknown>): CallToolResult {
  return { content: [{ type: "text", text }], structuredContent: structured };
}

/** A failed call: what went wrong and what to do next. */
export function failure(text: string, structured: Record<string, unknown>): CallToolResult {
  return { content: [{ type: "text", text }], structuredContent: structured, isError: true };
}

/** The structured description of a `LatticegateError`, with the fix from docs/errors.md. */
export interface DescribedError {
  readonly code: string;
  readonly kind: string;
  readonly message: string;
  readonly means: string | null;
  readonly fix: string | null;
  readonly possibleForgery: boolean;
  readonly docs: string | null;
}

/** The schema of {@link DescribedError}, for output schemas. */
export const describedErrorSchema = z.object({
  code: z.string(),
  kind: z.string(),
  message: z.string(),
  means: z.string().nullable(),
  fix: z.string().nullable(),
  possibleForgery: z.boolean(),
  docs: z.string().nullable(),
});

/** Describes a `LatticegateError` with its entry in docs/errors.md. */
export function describeError(error: LatticegateError): DescribedError {
  const entry = ERROR_ENTRIES.find((candidate) => candidate.code === error.code);
  return {
    code: error.code,
    kind: error.kind,
    message: error.message,
    means: entry?.means ?? null,
    fix: entry?.fix ?? null,
    possibleForgery: entry?.possibleForgery ?? false,
    docs: entry?.url ?? null,
  };
}

/** Lines of text for a described error. */
export function errorLines(described: DescribedError): string[] {
  return [
    `${described.code} (kind ${described.kind})${described.possibleForgery ? ": POSSIBLE FORGERY OR TAMPERING" : ""}`,
    `message: ${described.message}`,
    ...(described.means ? [`means: ${described.means}`] : []),
    ...(described.fix ? [`fix: ${described.fix}`] : []),
    ...(described.docs ? [`docs: ${described.docs}`] : []),
  ];
}

/**
 * The result for an error thrown by the latticegate package: the code, the
 * kind, the message (which never contains key material) and the fix. Any
 * other error becomes a generic failure whose text does not repeat the
 * error's message, which could carry input.
 */
export function failureFrom(error: unknown, action: string): CallToolResult {
  if (error instanceof LatticegateError) {
    const described = describeError(error);
    return failure([`${action} failed.`, ...errorLines(described)].join("\n"), { error: described });
  }
  return failure(
    `${action} failed with an unexpected error. This is a bug in latticegate-mcp; please report it at https://github.com/BetaBots-LLC/latticegate/issues.`,
    { error: { code: "ERR_INTERNAL", kind: "internal", message: "unexpected error in latticegate-mcp" } },
  );
}

/** `value` as JSON for display in text, at most `limit` characters. Escapes control characters. */
export function displayJson(value: unknown, limit = 4000): string {
  const text = JSON.stringify(value, null, 2) ?? "null";
  return text.length <= limit
    ? text
    : `${text.slice(0, limit)}\n... (${text.length - limit} more characters not shown)`;
}
