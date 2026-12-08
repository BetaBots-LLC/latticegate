// The transformation of src/transform.js on every template, and the checks of --url and of the
// audience. Run with `node --test test/*.test.mjs`.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  adapt,
  audienceFrom,
  EXAMPLE_AUDIENCE,
  EXAMPLE_ISSUER,
  KEY_COMMENT,
  KEY_COMMENT_IN_PROJECT,
  missing,
  parseOrigin,
} from "../src/transform.js";

const templates = JSON.parse(readFileSync(new URL("../templates.json", import.meta.url), "utf8"));
const examples = [
  ["issuer", templates.issuer],
  ...templates.frameworks.flatMap((framework) => [
    ["protect", framework.protect],
    ["test", framework.test],
  ]),
];

test("every template still has what the rules replace", () => {
  for (const [kind, example] of examples) assert.deepEqual(missing(kind, example.text), [], example.source);
});

test("the result differs from the example only in the header, the URL, the audience and the key comment", () => {
  const url = "https://api.shop.example";
  for (const [, example] of examples) {
    const out = adapt(example.text, { source: example.source, url, audience: "shop" });
    const [header, body] = [out.split("\n").slice(0, 3), out.split("\n").slice(3).join("\n")];
    assert.equal(header[0], `// From ${example.source} in`);
    assert.match(header[1], /^\/\/ https:\/\/github\.com\/BetaBots-LLC\/latticegate, where a test runs it\./);
    assert.ok(header.every((line) => line.startsWith("// ")));
    assert.ok(!out.includes(EXAMPLE_ISSUER), example.source);
    assert.ok(!out.includes(`"${EXAMPLE_AUDIENCE}"`), example.source);
    assert.ok(!out.includes(KEY_COMMENT), example.source);
    // Undo the three replacements: the example comes back exactly.
    const undone = body
      .replaceAll(KEY_COMMENT_IN_PROJECT, KEY_COMMENT)
      .replaceAll('"shop"', `"${EXAMPLE_AUDIENCE}"`)
      .replaceAll(url, EXAMPLE_ISSUER);
    assert.equal(undone, `${example.text}\n`, example.source);
  }
  const issuer = adapt(templates.issuer.text, { source: "x", url, audience: "shop" });
  assert.match(issuer, /issuer: "https:\/\/api\.shop\.example"/);
  assert.match(issuer, new RegExp(KEY_COMMENT_IN_PROJECT));
  const hono = templates.frameworks.find((framework) => framework.id === "hono");
  assert.match(
    adapt(hono.protect.text, { source: "x", url, audience: "shop" }),
    /jwksUri: "https:\/\/api\.shop\.example\/\.well-known\/jwks\.json"/,
  );
});

test("--url: an origin, https or plain http on this machine", () => {
  assert.deepEqual(parseOrigin("https://api.example.com/"), { url: "https://api.example.com" });
  assert.deepEqual(parseOrigin("http://localhost:5173"), { url: "http://localhost:5173" });
  assert.deepEqual(parseOrigin("http://127.0.0.1:3000"), { url: "http://127.0.0.1:3000" });
  assert.deepEqual(parseOrigin("http://[::1]:3000"), { url: "http://[::1]:3000" });
  for (const bad of ["http://api.example.com", "https://x.example/path", "https://x.example/?a=1", "ftp://x", "x"]) {
    assert.ok(parseOrigin(bad).error, bad);
  }
});

test("the audience comes from the package name, else the folder", () => {
  assert.equal(audienceFrom("@acme/Orders API"), "orders-api");
  assert.equal(audienceFrom(undefined, "My Shop!"), "my-shop");
  assert.equal(audienceFrom("", "---"), "api");
});

test("an example that lost what a rule replaces is reported, with the rule", () => {
  const hono = templates.frameworks.find((framework) => framework.id === "hono");
  const changed = hono.protect.text.replaceAll('"orders-api"', '"billing-api"');
  assert.deepEqual(missing("protect", changed), ['it no longer contains "orders-api" (rule 3: the audience)']);
});
