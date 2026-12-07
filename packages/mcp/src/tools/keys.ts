/**
 * generate_signing_key: the one tool that writes a file. The private JWK
 * goes to a new file with mode 0600 and nowhere else: not into the result,
 * not into an error message, not into a log line.
 *
 * @module
 */

import { existsSync } from "node:fs";
import { type FileHandle, open, unlink } from "node:fs/promises";
import { dirname, isAbsolute, join, normalize } from "node:path";
import type { CallToolResult, McpServer } from "@modelcontextprotocol/server";
import { jwk } from "latticegate";
import * as z from "zod";
import { failure, failureFrom, ok } from "../result.js";
import { signatureAlgorithm, strict } from "../schemas.js";

/** The git work tree that contains `directory`, if any. */
function gitWorkTree(directory: string): string | null {
  let current = directory;
  for (;;) {
    if (existsSync(join(current, ".git"))) return current;
    const parent = dirname(current);
    if (parent === current) return null;
    current = parent;
  }
}

/** A message for a file-system error code that names the path, never the content. */
function fileError(code: string | undefined, path: string): string {
  switch (code) {
    case "EEXIST":
      return `${path} already exists; generate_signing_key never overwrites a file. Choose a new path. To replace a key that is in use, rotate it (recipe rotate-signing-key) instead of overwriting it.`;
    case "ENOENT":
      return `the directory ${dirname(path)} does not exist; create it first, or choose a path in an existing directory`;
    case "ENOTDIR":
      return `a part of ${dirname(path)} is not a directory; choose a path in an existing directory`;
    case "EACCES":
    case "EPERM":
      return `no permission to create ${path}; choose a directory you can write to`;
    case "EISDIR":
      return `${path} is a directory; give a file path, for example ${join(path, "issuer.jwk")}`;
    case "EROFS":
      return `${path} is on a read-only file system`;
    case "ENOSPC":
      return `no space left to write ${path}`;
    default:
      return `could not write ${path} (${code ?? "unknown error"}); nothing was kept`;
  }
}

export function registerKeyTools(server: McpServer): void {
  server.registerTool(
    "generate_signing_key",
    {
      title: "Generate an ML-DSA signing key into a file",
      description: [
        "Generates a new ML-DSA signing key and writes its private JWK (RFC 9964 AKP key; the private part is a 32-byte seed) to a NEW file with mode 0600 (owner read/write only). It refuses to overwrite an existing file and never returns the private key: the result holds only the public JWK, the key ID and the path. Use it to create an issuer key for development or to hand to a secret manager; move the file's contents into your secret manager and never commit it.",
        'Input: { path: an absolute file path that does not exist yet, in an existing directory (for example "/home/me/secrets/issuer.jwk"); algorithm?: "ML-DSA-65" (default), "ML-DSA-44" or "ML-DSA-87" }.',
        "Returns: path, algorithm, kid (the RFC 7638 thumbprint), publicJwk (safe to publish: give it to verifiers or serve it in a JWK Set), mode, gitWorkTree (set if the file is inside a git work tree, which it should not be), and next steps.",
      ].join("\n"),
      inputSchema: strict({
        path: z
          .string()
          .min(1)
          .max(4096)
          .describe("Absolute path of the new private key file. It must not exist; its directory must."),
        algorithm: signatureAlgorithm.optional(),
      }),
      outputSchema: z.object({
        path: z.string(),
        algorithm: z.string(),
        kid: z.string(),
        publicJwk: z.object({ kty: z.string(), alg: z.string(), kid: z.string().optional(), pub: z.string() }),
        mode: z.string(),
        gitWorkTree: z.string().nullable(),
        next: z.array(z.string()),
      }),
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    },
    async ({ path: requested, algorithm = "ML-DSA-65" }): Promise<CallToolResult> => {
      if (requested.includes("\0")) {
        return failure("path contains a NUL character; give a plain absolute file path", {
          error: { code: "invalid-path" },
        });
      }
      if (!isAbsolute(requested)) {
        return failure(
          "path must be absolute (for example /home/me/secrets/issuer.jwk): the server's working directory is chosen by your MCP client, so a relative path could land anywhere",
          { error: { code: "invalid-path" } },
        );
      }
      const path = normalize(requested);
      let handle: FileHandle | undefined;
      try {
        handle = await open(path, "wx", 0o600);
      } catch (error) {
        const code = (error as { code?: string }).code;
        return failure(`generate_signing_key wrote nothing: ${fileError(code, path)}`, {
          error: { code: code === "EEXIST" ? "file-exists" : "cannot-create-file", path },
        });
      }
      let publicJwk: Awaited<ReturnType<typeof jwk.toPublic>>;
      try {
        await handle.chmod(0o600);
        const privateJwk = await jwk.generate(algorithm);
        publicJwk = await jwk.toPublic(privateJwk);
        await handle.writeFile(`${JSON.stringify(privateJwk)}\n`, "utf8");
        await handle.close();
        handle = undefined;
      } catch (error) {
        await handle?.close().catch(() => undefined);
        await unlink(path).catch(() => undefined);
        const code = (error as { code?: string }).code;
        return typeof code === "string" && code.startsWith("E")
          ? failure(`generate_signing_key wrote nothing: ${fileError(code, path)}`, {
              error: { code: "cannot-write-file", path },
            })
          : failureFrom(error, "generate_signing_key");
      }
      const tree = gitWorkTree(dirname(path));
      const next = [
        "Move the file's contents into your secret manager as ISSUER_PRIVATE_JWK and delete the file.",
        `Issue tokens with createIssuer from latticegate/issuer: const issuer = await createIssuer({ issuer: "https://id.example.com", key: process.env.ISSUER_PRIVATE_JWK, audience: "orders-api" }); then await issuer.sign({ sub, scope }) gives a ${algorithm} access token (typ at+jwt). audience is required; set lifetimes with expiresIn, never exp/iat/nbf in the claims.`,
        "Serve issuer.jwksResponse() at GET /.well-known/jwks.json (recipe publish-jwks); it publishes the public JWK above.",
        'Protect APIs with const auth = requireAuth({ issuer, audience, jwksUri: "https://id.example.com/.well-known/jwks.json", scopes }) from latticegate/hono, /express, /fastify, /tanstack-start, /koa, /elysia or /nestjs, and await auth.ready() at start-up (recipe protect-an-api); in Rust, AuthLayer (recipe protect-an-axum-api).',
      ];
      const lines = [
        `Wrote a new ${algorithm} private key to ${path} (mode 0600, owner read/write only). It is a secret: never commit it, paste it into chat, or put it in client-side code.`,
        ...(tree === null
          ? []
          : [
              `WARNING: ${path} is inside the git work tree ${tree}. Add it to .gitignore or move it out before you commit anything.`,
            ]),
        ...(process.platform === "win32"
          ? ["WARNING: on Windows the file gets the directory's default permissions; mode 0600 is not enforced."]
          : []),
        `key ID (kid): ${publicJwk.kid ?? ""}`,
        "public JWK (safe to publish):",
        JSON.stringify(publicJwk),
        "next:",
        ...next.map((step) => `- ${step}`),
        "latticegate is experimental and unaudited; do not rely on it to protect production secrets yet.",
      ];
      return ok(lines.join("\n"), {
        path,
        algorithm,
        kid: publicJwk.kid ?? "",
        publicJwk: { kty: publicJwk.kty, alg: publicJwk.alg, kid: publicJwk.kid, pub: publicJwk.pub },
        mode: "0600",
        gitWorkTree: tree,
        next,
      });
    },
  );
}
