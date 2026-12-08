# create-latticegate

Post-quantum access tokens in your app, in one command: a signing key kept
out of git, an issuer that signs ML-DSA tokens and publishes its JWK Set,
[`requireAuth`](https://latticegate.dev/docs/start) on one route, and a test
of that route. Every file it writes is an example that the
[latticegate](https://github.com/BetaBots-LLC/latticegate) repository tests,
the same code the [quick starts](https://latticegate.dev/docs/start) show.

> [!warning] Experimental and unaudited
> latticegate's ML-DSA has not been independently audited and is not FIPS
> 140-3 validated. See [Compliance and claims](https://latticegate.dev/docs/concepts/compliance).

> [!note] Not in 0.1.1
> This package is published from the next release on. Until then, follow the
> [quick start](https://latticegate.dev/docs/start) for your framework.

## Run it

```sh
npm create latticegate            # or: pnpm create latticegate, yarn create latticegate, bun create latticegate
npm create latticegate my-app     # a new app in ./my-app
```

In a project with a `package.json`, it adds to that project; in an empty
folder (a README, a licence and `.git` are fine), it makes a minimal app.
Then:

```sh
npm test                                         # the route's test, with latticegate/testing
npm run dev                                      # a new app: the JWK Set and the route on one port (3000 here)
curl -i http://localhost:3000/api/orders         # 401: no token
curl -i -H "Authorization: Bearer $(npm run -s token)" http://localhost:3000/api/orders   # 200
```

Node.js 20 or later (20.6 or later for the minimal apps' `--env-file`, and
what the framework needs).

## Frameworks

It finds the framework in `package.json` and asks only when it cannot tell:

| Framework | Found by | Quick start |
| --- | --- | --- |
| Hono | `hono` | [/docs/start/hono](https://latticegate.dev/docs/start/hono) |
| Express | `express` | [/docs/start/express](https://latticegate.dev/docs/start/express) |
| Fastify | `fastify` | [/docs/start/fastify](https://latticegate.dev/docs/start/fastify) |
| TanStack Start | `@tanstack/react-start` | [/docs/start/tanstack-start](https://latticegate.dev/docs/start/tanstack-start) |
| Koa | `koa` | [/docs/start/koa](https://latticegate.dev/docs/start/koa) |
| Elysia | `elysia` | [/docs/start/elysia](https://latticegate.dev/docs/start/elysia) |
| NestJS | `@nestjs/core` | [/docs/start/nestjs](https://latticegate.dev/docs/start/nestjs) |
| SvelteKit | `@sveltejs/kit` | [/docs/start/sveltekit](https://latticegate.dev/docs/start/sveltekit) |
| H3 | `h3` | [/docs/start/h3](https://latticegate.dev/docs/start/h3) |
| Astro | `astro` | [/docs/start/astro](https://latticegate.dev/docs/start/astro) |
| React Router (framework mode) | `@react-router/dev` | [/docs/start/react-router](https://latticegate.dev/docs/start/react-router) |

With several of them, or in an empty folder, it shows a numbered list on a
terminal; elsewhere, pass `--framework <name>` (the first column, in lower
case with hyphens: `tanstack-start`, `react-router`). For a new app,
TanStack Start is the suggestion. A project that has none of them gets no
framework from the starter: install yours first.

## What it writes

| File | What it is | From |
| --- | --- | --- |
| `src/latticegate/issuer.ts` | The issuer: `tokenFor(userId)` signs a five-minute ML-DSA access token, `jwksRoute()` answers `GET /.well-known/jwks.json` | `examples/kit/issuer.ts` |
| `src/latticegate/orders.ts` | `requireAuth` on `GET /api/orders` | `examples/kit/<framework>.ts` |
| `src/latticegate/orders.test.ts` | Its test, with real ML-DSA tokens from `latticegate/testing` and no network | `examples/kit/testing-<framework>.ts` |
| `.latticegate/issuer.env` | The development signing key, `ISSUER_PRIVATE_JWK=...`, mode 0600 | made by `jwk.generate()` of the installed `latticegate` |

(`app/latticegate/` for React Router.) The files under `examples/kit/` are
in [the repository](https://github.com/BetaBots-LLC/latticegate/tree/main/packages/latticegate/examples/kit),
where a test runs each one. The starter changes four things in them: a
header that names the example, the issuer URL (`http://localhost` and the
framework's development port: 3000, or 5173 for SvelteKit and React Router,
4321 for Astro; or `--url`), the audience (your package's name) and the
comment on the key.

A new app also gets `package.json`, `tsconfig.json`, `.gitignore`, the
framework's own files that serve the JWK Set route and the protected route
on one port (`src/server.ts` for Hono, Express, Fastify, Koa, Elysia and H3;
the routes and config of TanStack Start, SvelteKit, Astro and React Router;
`src/main.ts` for NestJS), `src/latticegate/token.ts`, which prints a
token to try the route with (`npm run token`), and a `README.md` with the
commands above and what the two requests print (left alone if the folder
has one). What it makes for each framework but TanStack Start is in the
repository's [`examples/`](https://github.com/BetaBots-LLC/latticegate/tree/main/examples)
folder, as it writes it, without the key.

In an existing project, mount the two routes yourself: serve `jwksRoute()`
at `/.well-known/jwks.json` and use the `requireAuth` of `orders.ts` on your
routes. The starter prints where.

## What it never does

- **Overwrite a file**, or change one it did not create. Two exceptions,
  printed before they happen: it adds the line `.latticegate/` to
  `.gitignore`, and adds `latticegate`, `vitest` and a `test` script to
  `package.json`, each only if absent.
- **Put the key in a tracked file.** `.latticegate/` is ignored by git; the
  code reads the key from the environment variable `ISSUER_PRIVATE_JWK`. The
  key in `.latticegate/issuer.env` is for development: in production, keep
  `ISSUER_PRIVATE_JWK` in your secret manager.
- **Run anything but your package manager**, to install (the one your
  lockfile names, or the one you ran it with). It sends nothing anywhere
  itself.
- **Change anything the second time.** Run it again and it says there is
  nothing to do.

## Options

| Option | What it does |
| --- | --- |
| `[directory]` | Where (default: the current folder). |
| `--framework <name>` | The framework, when `package.json` does not say. |
| `--dry-run` | Print what it would write and run, and change nothing. |
| `--no-install` | Do not run the package manager; print the command. Run the starter again after the install: it makes the key and changes nothing else. |
| `--url <origin>` | Where the app runs; the issuer URL and the JWK Set URL are made from it. https, or http for `localhost`, `127.0.0.1` and `[::1]`. |
| `--latticegate <spec>` | Install `latticegate` from this version, tarball or folder, to try a build of your own. |

## Why it works this way

[ADR 0009](https://latticegate.dev/docs/project/decisions/0009-starter-create-latticegate):
why it is a package of its own, how its files are made from the tested
examples and checked for drift, and how each framework is tested end to end.

## Licence

MIT OR Apache-2.0.
