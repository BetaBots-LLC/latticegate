// The published entry point: `latticegate-mcp` (dist/index.js) over stdio,
// as `npx -y latticegate-mcp` runs it. `pnpm test` builds dist first.

import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { describe, expect, it } from "vitest";
import { TOOL_NAMES } from "../src/server.js";

const bin = join(dirname(dirname(fileURLToPath(import.meta.url))), "dist", "index.js");

describe("latticegate-mcp over stdio", () => {
  it("starts, lists its tools, answers a call and stays quiet on stderr", async () => {
    expect(existsSync(bin), "dist/index.js is missing: run pnpm build").toBe(true);
    const transport = new StdioClientTransport({ command: process.execPath, args: [bin], stderr: "pipe" });
    const errorOutput: string[] = [];
    transport.stderr?.on("data", (chunk: Buffer) => errorOutput.push(chunk.toString("utf8")));
    const client = new Client({ name: "stdio-test", version: "0.0.0" });
    await client.connect(transport);
    try {
      expect(client.getServerVersion()?.name).toBe("latticegate-mcp");
      const { tools } = await client.listTools();
      expect(tools.map((tool) => tool.name).sort()).toEqual([...TOOL_NAMES].sort());
      const result = (await client.callTool({
        name: "policy_check",
        arguments: { profile: "cnsa2-strict", algorithm: "ML-DSA-65", use: "sign" },
      })) as { structuredContent?: Record<string, unknown> };
      expect(result.structuredContent?.decision).toBe("denied");
    } finally {
      await client.close();
    }
    expect(errorOutput.join("")).toBe("");
  });
});
