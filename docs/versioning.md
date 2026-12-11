---
title: Versioning and stability
status: living document
date: 2026-12-05
---

# Versioning and stability

What a version number of latticegate promises, and what it does not.

## One version for everything

All crates and all npm packages share one version number and are released
together ([releasing.md](releasing.md)). A given version of the npm package
is built from the crates of the same version, and so is the binary in each
package of the command-line tool (`latticegate-cli` and its platform
packages).

Versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html):

| While the version is | A breaking change may come in | A fix or addition comes in |
| --- | --- | --- |
| `0.y.z` (now) | a minor release (`0.1` → `0.2`) | a patch release (`0.1.0` → `0.1.1`) |
| `1.0.0` and later | a major release only | minor (additions) or patch (fixes) |

Depend on `0.2` in Cargo (`latticegate-jose = "0.2"`) and `^0.2.0` in npm:
both stay within one minor version.

## Version numbers follow evidence, not features

The number says how much has been checked, not how much has been built
([compliance.md](compliance.md), [roadmap.md](roadmap.md)):

- Every `0.x` release is **experimental and unaudited**.
- **1.0 of the primitives waits for an independent audit** of a tagged
  commit, with the report published.
- A release never claims validation, certification or approval that it does
  not have.

## What counts as a breaking change

These are API; changing them is a breaking change:

- Public Rust items and their behaviour; exported TypeScript functions, their
  options and what they return.
- **Error codes** (`ERR_*`) and error kinds, and the Rust error variants.
  New codes may be added in a minor release.
- **HTTP answers of the middleware**: which status and `WWW-Authenticate`
  value a kind of failure gets.
- **Where `latticegate/client` sends the token**: which origins get it, which
  redirects it follows with it, and which answers make it call `refresh`
  ([ADR 0010](decisions/0010-a-client-fetch-in-the-npm-package.md)). Sending
  the token anywhere new is a breaking change, never a fix.
- **The command-line tool**: commands, flags, exit statuses, and the members
  of `--json` output. New members may be added.
- **Telemetry** ([telemetry.md](telemetry.md)): the names of the
  instruments and spans the `telemetry` option and feature record
  (`latticegate.verifications`, `latticegate.verification.duration`,
  `latticegate.jwks.fetches`, `latticegate.verify`, `latticegate.jwks.fetch`),
  their kinds and units, the attribute keys, which attribute each one
  carries, and the values each attribute can take, as listed in
  [telemetry.json](telemetry.json). A new value of a closed set (a new error
  code, a new algorithm name) may come in a minor release, with the
  documented cardinality bound raised; a removed or renamed one is a
  breaking change. The wording of the descriptions and the advised
  histogram buckets are not API.
- **Formats that leave the process**: token and JWK encodings (fixed by
  RFC 9964 in any case), PKCS#8 and SPKI encodings, and the session cookie
  format (`v1.<id>.<tag>`: a change gets a new version prefix, and old
  cookies stop verifying, which signs users out).
- **Defaults that decide what is accepted**: the default algorithm, token
  lifetime and type, clock tolerance, cache lifetimes and limits.
- **Raising the minimum supported Rust version** (1.85; 1.87 with the
  `classical` feature) or the minimum Node.js version (20).

These are not API and may change in any release:

- **The text of error messages.** Match on codes.
- Anything behind the `hazmat` feature, anything documented as internal, and
  the WebAssembly binding crate (`bindings/wasm`), which only the npm package
  uses.
- Performance, binary size and the exact machine code, although the
  constant-time checks must keep passing.
- The MCP server's tool descriptions and text output; its tool names and
  input schemas are API.

## The adapter kit

The cases of the adapter kit (`adapterCases` and `checkAdapter` in
`latticegate/testing`, [Write an adapter](recipes/write-an-adapter.md)) are
API with a rule of their own, because a new case can make an adapter that
passed fail:

- **Adding a case is a minor release** (`0.1` → `0.2` now, `1.1` → `1.2`
  after 1.0), never a patch, and the changelog lists the case under
  "Added". The exception is a case that comes with a security fix, which
  is released as that fix is (below).
- **An adapter that passed must be run again.** Passing the kit means
  passing the kit of one version: after a minor release, run the new
  version's kit against the adapter before saying it passes that version.
  The list of adapters maintained elsewhere names the version each passed.
- **Removing a case, or accepting an answer a case refuses, is a breaking
  change.**
- The wording of case names, problems and the report's `summary` may
  change in any release, like error messages; assert `report.ok`.

## Security fixes

A fix for a vulnerability is released as a patch version even when it changes
behaviour: a verifier that starts refusing something it should always have
refused is a fix, not a breaking change. The changelog says so under
"Security", and the advisory explains what changed
([SECURITY.md](../SECURITY.md)). Only the latest release receives fixes while
the project is at `0.x`.

## Policy profiles change with the guidance they encode

A profile (`cnsa2-strict`, `nist-default`, `pq-web`, ...) is data with a
`revised` date and a source for every rule ([profiles.md](profiles.md)). When
the published guidance changes, or a date in it passes, a profile changes
with it, in a minor or patch release, and the changelog lists it under
"Policy". Software that must not change behaviour without a decision should
ship its own profile file rather than rely on a built-in name; the format is
stable within a major version (`schema = 1`).

## Algorithms from drafts

An algorithm specified only by an Internet-Draft (today: X-Wing) is behind a
feature that is off by default, names the draft revision it implements, and
may change or be removed in a minor release when the draft does.

## Deprecation

Before something is removed, it is marked deprecated (`#[deprecated]`,
`@deprecated`, a warning from the command-line tool) for at least one minor
release, with the replacement named, unless keeping it would be unsafe.
