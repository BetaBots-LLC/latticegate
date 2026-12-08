# latticegate.dev

The website of latticegate: the landing page, the documentation, the token
playground, the privacy notice, the terms and the contact page. TanStack Start, prerendered to static
files; no server code runs in production.

> [!note] The documentation is not written here
> Every page under `/docs` is built from a Markdown file elsewhere in the
> repository. [docs.manifest.ts](docs.manifest.ts) says which file is
> published at which path. A new file under `docs/` must be added there, or
> to its `unpublished` list; the build fails otherwise.

## Commands

Run from the repository root.

```sh
pnpm install
pnpm --filter latticegate-site dev         # http://localhost:3050
pnpm --filter latticegate-site test        # build, check every page, link and companion file, then the playground in Chrome
pnpm --filter latticegate-site typecheck
pnpm --filter latticegate-site lint
```

The build writes the static site to `site/.output/public`.

## What the build produces

- A page for `/`, every document in the manifest, `/privacy`, `/terms`,
  `/contact` and a 404 page. The quick starts (`/docs/start` and
  `/docs/start/<framework>`) have no Markdown file: `plugins/start-pages.ts`
  writes them from [start.manifest.ts](start.manifest.ts) and the
  repository's tested examples, and `scripts/check-build.ts` confirms that
  every code block on them, and every tab of a code block anywhere, is a file
  a test runs. To add a framework, add its entry there.
- For search engines: a title, description, canonical address and structured
  data on every page, `sitemap.xml` and `robots.txt`.
- For AI assistants: `/llms.txt`, `/llms-full.txt` and a Markdown copy of
  every page (the page's address with `.md` added).
- A search index, loaded in the browser on first use. What a visitor types is
  not sent anywhere.
- `/playground`, the token playground: it reads, verifies and sizes a token
  with the npm package `latticegate` (the version `package.json` pins, from
  the npm registry, so that the site builds without Rust), compiled to
  WebAssembly. It is the only page that loads the package and its `.wasm`
  file, and the only one whose Content-Security-Policy allows WebAssembly
  compilation and requests to `https:` addresses (`src/lib/csp.ts`);
  `scripts/check-build.ts` checks both. `scripts/test-playground.ts` drives it
  in headless Chrome with the network blocked after the page has loaded
  (`CHROME_PATH` names the browser if it is not in the usual place).

The site sets no cookies, loads nothing from other origins and runs no
analytics. The playground sends one request to another origin, a JWK Set
address the reader types, and only when they press its Fetch button. The one thing it keeps in the browser is the framework and
identity provider a reader picks (localStorage, `src/lib/choice.ts`), so that
the tabs of the next page show the same; the privacy notice says so. The privacy notice says so, and
`scripts/check-build.ts` fails the build if a page loads anything from
another origin.

## Hosting

The site is hosted on Vercel. [vercel.json](vercel.json) is generated
(`pnpm --filter latticegate-site vercel-json`) and holds the build commands,
the redirects and the security headers. Its install and build commands name
the pnpm version themselves (`npx pnpm@10...`): Vercel takes its pnpm from the
`package.json` next to the lockfile, and the repository root has none. The
project settings that are not in that file:

| Setting | Value |
| --- | --- |
| Root Directory | `site`, with "Include files outside the root directory in the Build Step" on |
| Framework Preset | Other |
| Node.js Version | 24.x or later (`package.json` asks for 24 or later) |
| Environment variable `VERCEL_DEEP_CLONE` | `true`: asks for the full git history, so that each page shows the date its source last changed. Not in Vercel's documentation; it was checked on the first deployment, where pages showed their own dates. Without the full history a page shows a later date than it should, and nothing else breaks |
| Environment variable `SITE_URL` | `https://latticegate.dev` (optional; it is the default for production builds) |
| Domains | `latticegate.dev`, and `www.latticegate.dev` redirecting to it |
| Web Analytics, Speed Insights | off (the privacy notice says they are not used) |

## Before changing the legal pages

`src/routes/privacy.tsx` and `src/routes/terms.tsx` describe what the site
does. If the site starts to do something they say it does not (a form, an
analytics script, another hosting provider), change the page in the same
pull request and set a new `LEGAL_EFFECTIVE_DATE` in `src/site.ts`.

Design decisions: [DESIGN.md](DESIGN.md).
