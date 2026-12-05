#!/usr/bin/env node
/**
 * The `latticegate-mcp` command: serves the latticegate MCP server over
 * stdio. Standard output carries only MCP messages; diagnostics go to
 * standard error and never include request contents, which could hold a
 * key or a token.
 *
 * @module
 */

import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { createServer } from "./server.js";

const handle = serveStdio(() => createServer(), {
  onerror: (error) => {
    // The error's message can quote the offending input (a JSON parser
    // does), so only its type is printed.
    console.error(`latticegate-mcp: a message could not be processed (${error.name}); it was dropped`);
  },
});

const stop = () => {
  void handle.close().finally(() => process.exit(0));
};
process.on("SIGINT", stop);
process.on("SIGTERM", stop);
