// Prints the vercel.json this site needs; `node scripts/vercel-json.ts > vercel.json`.
// scripts/check-build.ts compares the committed vercel.json with this output,
// so the header policy cannot drift from src/lib/csp.ts.

import { headerPolicy, headerPolicyFor, pageAllowances } from "../src/lib/csp.ts";

const permissionsPolicy = [
  "accelerometer=()",
  "autoplay=()",
  "bluetooth=()",
  "browsing-topics=()",
  "camera=()",
  "clipboard-read=()",
  "clipboard-write=(self)",
  "display-capture=()",
  "encrypted-media=()",
  "fullscreen=()",
  "geolocation=()",
  "gyroscope=()",
  "hid=()",
  "idle-detection=()",
  "magnetometer=()",
  "microphone=()",
  "midi=()",
  "payment=()",
  "picture-in-picture=()",
  "publickey-credentials-create=()",
  "publickey-credentials-get=()",
  "screen-wake-lock=()",
  "serial=()",
  "usb=()",
  "xr-spatial-tracking=()",
].join(", ");

const header = (key: string, value: string) => ({ key, value });

// The paths whose Content-Security-Policy header allows more (src/lib/csp.ts),
// and a source for every other path. Each response gets exactly one policy
// header: two would both be enforced, the stricter winning.
const widerPolicyPaths = Object.keys(pageAllowances);
const otherPaths = `/((?!${widerPolicyPaths.map((path) => `${path.slice(1)}$`).join("|")}).*)`;

// Vercel chooses its pnpm from the package.json next to the lockfile. This
// repository's root has none, so Vercel falls back to an old pnpm that
// cannot read the lockfile. The commands therefore name the version
// themselves: the pnpm 10 that CI uses (.github/actions/setup-js).
const PNPM = "npx --yes pnpm@10.34.9";

export const vercelJson = {
  $schema: "https://openapi.vercel.sh/vercel.json",
  framework: null,
  installCommand: `${PNPM} install --frozen-lockfile --filter latticegate-site`,
  buildCommand: `${PNPM} run build`,
  outputDirectory: ".output/public",
  cleanUrls: true,
  trailingSlash: false,
  redirects: [
    {
      source: "/:path*",
      has: [{ type: "host", value: "www\\.latticegate\\.dev" }],
      destination: "https://latticegate.dev/:path*",
      permanent: true,
    },
  ],
  headers: [
    {
      source: "/(.*)",
      headers: [
        header("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
        header("X-Content-Type-Options", "nosniff"),
        header("Referrer-Policy", "strict-origin-when-cross-origin"),
        header("Permissions-Policy", permissionsPolicy),
        header("Cross-Origin-Opener-Policy", "same-origin"),
        header("X-Frame-Options", "DENY"),
      ],
    },
    { source: otherPaths, headers: [header("Content-Security-Policy", headerPolicy)] },
    ...widerPolicyPaths.map((path) => ({
      source: path,
      headers: [header("Content-Security-Policy", headerPolicyFor(path))],
    })),
    {
      source: "/((?!assets/|og/).*)",
      headers: [header("Cache-Control", "public, max-age=0, must-revalidate")],
    },
    {
      source: "/assets/(.*)",
      headers: [header("Cache-Control", "public, max-age=31536000, immutable")],
    },
    {
      source: "/og/(.*)",
      headers: [header("Cache-Control", "public, max-age=86400")],
    },
    {
      source: "/(.*)\\.md",
      headers: [header("Content-Type", "text/markdown; charset=utf-8")],
    },
    {
      source: "/(llms|llms-full)\\.txt",
      headers: [header("Content-Type", "text/plain; charset=utf-8")],
    },
    {
      source: "/.well-known/security.txt",
      headers: [header("Content-Type", "text/plain; charset=utf-8")],
    },
    {
      source: "/sitemap.xml",
      headers: [header("Content-Type", "application/xml; charset=utf-8")],
    },
    {
      source: "/manifest.webmanifest",
      headers: [header("Content-Type", "application/manifest+json; charset=utf-8")],
    },
  ],
};

if (import.meta.url === `file://${process.argv[1]}`) {
  process.stdout.write(`${JSON.stringify(vercelJson, null, 2)}\n`);
}
