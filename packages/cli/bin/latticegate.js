#!/usr/bin/env node
// The `latticegate` command of the npm package latticegate-cli.
//
// The binary itself is in one of this package's optional dependencies,
// latticegate-cli-<platform>-<arch>; npm installs only the one whose `os` and
// `cpu` match. This script finds it, checks that it is the same version as
// this package, and runs it with the same arguments, standard streams and
// exit status. A binary ended by a signal ends this process with the same
// signal, and a signal sent to this process is passed on to the binary.
// Nothing is downloaded and nothing runs at install time
// (docs/decisions/0008-command-line-tool-on-npm-and-binstall.md).
//
// No dependencies: Node.js 20 or later and nothing else.

import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { constants } from "node:os";
import { dirname, join } from "node:path";

const require = createRequire(import.meta.url);
const self = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const args = process.argv.slice(2);

const RELEASES = "https://github.com/BetaBots-LLC/latticegate/releases";
const FROM_SOURCE = "cargo install latticegate-cli --locked";
const REINSTALL = `npm install latticegate-cli@${self.version}`;

// Exit status 5, as the tool itself uses when the operating system fails it.
// With --json, standard output carries exactly one JSON object, as the tool
// promises; `command` is null because the command line was not parsed.
function fail(code, message, hint) {
  const end = args.indexOf("--");
  if ((end === -1 ? args : args.slice(0, end)).includes("--json")) {
    const error = { code, message, hint };
    process.stdout.write(`${JSON.stringify({ schema: 1, command: null, ok: false, exit_code: 5, error })}\n`);
  } else {
    process.stderr.write(`error: ${message}\nhint: ${hint}\n`);
  }
  process.exit(5);
}

const name = `latticegate-cli-${process.platform}-${process.arch}`;
const available = Object.keys(self.optionalDependencies ?? {});
if (!available.includes(name)) {
  const platforms = available.map((n) => n.replace("latticegate-cli-", "")).join(", ");
  fail(
    "unsupported-platform",
    `latticegate-cli ${self.version} has no prebuilt binary for ${process.platform} on ${process.arch}; it has binaries for ${platforms}`,
    `build the tool from source with \`${FROM_SOURCE}\` (Rust 1.85 or later), or see whether an archive at ${RELEASES} runs here`,
  );
}

let manifest;
try {
  manifest = require.resolve(`${name}/package.json`);
} catch {
  fail(
    "binary-not-installed",
    `the package ${name}, which holds the binary for this platform, is not installed`,
    `npm installs it with latticegate-cli unless optional dependencies are left out (--omit=optional, --no-optional, or an "omit" setting in .npmrc): reinstall with \`${REINSTALL}\`, or use \`${FROM_SOURCE}\` or an archive from ${RELEASES}`,
  );
}

const { version } = JSON.parse(readFileSync(manifest, "utf8"));
if (version !== self.version) {
  fail(
    "binary-version-mismatch",
    `latticegate-cli ${self.version} found ${name} ${version}; the two must be the same version`,
    `reinstall so that npm picks the matching binary: \`${REINSTALL}\``,
  );
}

const binary = join(dirname(manifest), "bin", process.platform === "win32" ? "latticegate.exe" : "latticegate");
const child = spawn(binary, args, { stdio: "inherit" });

// On Unix, pass on the signals that end a program. Ctrl-C reaches the binary
// directly (it is in the terminal's foreground process group); getting it
// twice ends it just the same. On Windows the console sends Ctrl-C and
// Ctrl-Break to both processes: this one waits for the binary's exit status.
const relayed = process.platform === "win32" ? ["SIGINT", "SIGBREAK"] : ["SIGHUP", "SIGINT", "SIGQUIT", "SIGTERM"];
for (const signal of relayed) {
  process.on(signal, () => {
    if (process.platform !== "win32" && child.exitCode === null && child.signalCode === null) child.kill(signal);
  });
}

child.on("error", (error) =>
  fail(
    "binary-not-started",
    `could not start ${binary}: ${error.message}`,
    `reinstall with \`${REINSTALL}\`, or use \`${FROM_SOURCE}\` or an archive from ${RELEASES}`,
  ),
);

child.on("exit", (code, signal) => {
  if (signal) {
    for (const s of relayed) process.removeAllListeners(s);
    // The shell's convention, in case the signal does not end this process
    // (Node.js ignores SIGPIPE, for one).
    process.exitCode = 128 + (constants.signals[signal] ?? 0);
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 1);
});
