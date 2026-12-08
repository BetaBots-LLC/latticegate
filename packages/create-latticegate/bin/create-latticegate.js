#!/usr/bin/env node
// The command that `npm create latticegate` (and pnpm, yarn and bun create) runs. src/main.js
// does the work; templates.json holds what it writes.
import { main } from "../src/main.js";

process.exitCode = await main({
  argv: process.argv.slice(2),
  cwd: process.cwd(),
  env: process.env,
  stdin: process.stdin,
  stdout: process.stdout,
  stderr: process.stderr,
});
