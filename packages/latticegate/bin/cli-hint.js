#!/usr/bin/env node
// `npx latticegate …` runs this: the package is the library. The command-line
// tool is the package latticegate-cli (docs/decisions/0008). Kept under 1 kB.
const a = process.argv.slice(2);
const s = a.length && a.every((x) => /^[\w@%+=:,./-]+$/.test(x)) ? ` ${a.join(" ")}` : a.length ? " …" : " --help";
process.stderr.write(
  `error: the npm package latticegate is the JavaScript library, not the command-line tool\nhint: run \`npx latticegate-cli${s}\`, or \`npm install --save-dev latticegate-cli\` and then \`npx latticegate${s}\`\n`,
);
process.exitCode = 2;
