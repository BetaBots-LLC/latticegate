// The two values every absolute URL and every dated file of the site derive
// from, resolved once at build time. Shared by vite.config.ts and
// scripts/check-build.ts so that the check expects what the build wrote.

/** The production origin. A production build uses it unless SITE_URL says otherwise. */
export const PRODUCTION_SITE_URL = "https://latticegate.dev";
/** The development server's origin. */
export const DEVELOPMENT_SITE_URL = "http://localhost:3050";

/**
 * The public origin: SITE_URL if set (scheme and host, and port, nothing
 * else), otherwise https://latticegate.dev for a production build and
 * http://localhost:3050 for the development server.
 */
export const resolveSiteUrl = (production: boolean, value = process.env.SITE_URL): string => {
  if (value === undefined || value.trim() === "") return production ? PRODUCTION_SITE_URL : DEVELOPMENT_SITE_URL;
  const raw = value.trim();
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`SITE_URL "${raw}" is not a URL. Set it to the public origin, for example https://example.org.`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error(`SITE_URL "${raw}" must start with https:// (or http:// for a local preview).`);
  }
  if (raw.endsWith("/")) {
    throw new Error(`SITE_URL "${raw}" ends with a slash. Remove it: ${raw.replace(/\/+$/, "")}`);
  }
  if (url.pathname !== "/" || url.search !== "" || url.hash !== "" || url.username !== "" || url.password !== "") {
    throw new Error(
      `SITE_URL "${raw}" has a path, query or credentials. The site must be served from the root of an origin, ` +
        "because /robots.txt and /.well-known/security.txt only work there. Use the origin alone, for example https://example.org.",
    );
  }
  return url.origin;
};

/**
 * The time the build is made, as an ISO string. SOURCE_DATE_EPOCH (seconds,
 * the reproducible-builds convention) pins it.
 */
export const resolveBuildTime = (epoch = process.env.SOURCE_DATE_EPOCH): string => {
  if (epoch === undefined || epoch.trim() === "") return new Date().toISOString();
  const seconds = Number(epoch);
  if (!Number.isInteger(seconds) || seconds < 0) {
    throw new Error(`SOURCE_DATE_EPOCH "${epoch}" must be a whole number of seconds since 1970.`);
  }
  return new Date(seconds * 1000).toISOString();
};
