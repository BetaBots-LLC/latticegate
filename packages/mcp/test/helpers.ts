import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { createServer } from "../src/server.js";

export interface ToolResult {
  readonly content: readonly { readonly type: string; readonly text?: string }[];
  readonly structuredContent?: Record<string, unknown>;
  readonly isError?: boolean;
}

/** Every tool result and resource text seen by a test, for the private-key scan. */
export const transcript: string[] = [];

/** A client connected in memory to a fresh server. */
export async function connect() {
  const server = createServer();
  const client = new Client({ name: "latticegate-mcp-test", version: "0.0.0" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  return {
    client,
    async call(name: string, args?: Record<string, unknown>): Promise<ToolResult> {
      const result = (await client.callTool({ name, arguments: args ?? {} })) as ToolResult;
      transcript.push(JSON.stringify(result));
      return result;
    },
    async close() {
      await client.close();
      await server.close();
    },
  };
}

/** The text content of a tool result. */
export function text(result: ToolResult): string {
  return result.content.map((block) => block.text ?? "").join("\n");
}
