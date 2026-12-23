/**
 * Which requests `requireAuth(options).under("/api")` covers, for the
 * adapters of the frameworks that route by file (`latticegate/sveltekit`,
 * `latticegate/astro`), where a hook sees every request and has to decide.
 *
 * The decision never rests on the request path as the client spelled it. A
 * router decodes a path before it matches (`/%61pi/orders` is `/api/orders`
 * to SvelteKit), strips a base path, and may be told to serve another route
 * (`reroute`, a rewrite); a comparison with the raw path misses all three,
 * and what it misses is served without a token. So a request is covered
 * when either of these is at or below a prefix:
 *
 * - the route the framework matched, with the request's parameters filled
 *   in (what will run, however the request was spelled), read both as it
 *   was reached and with any of its optional and rest parameters left out:
 *   the route `/[[lang]]/api/orders` is `/api/orders` in every language;
 * - the request path, at every level of percent-decoding.
 *
 * Both lean toward covering: a route this module cannot read, or a path
 * encoded more deeply than any client encodes one, is covered, so that a
 * mistake here costs a 401, never an open route.
 *
 * What it cannot see is not covered, and the adapters' documentation says
 * so: a route with a required parameter in front of the prefix
 * (`/[lang]/api/orders` is never at or below `/api`), and a parameter whose
 * text a matcher replaced on a route reached through `reroute`.
 *
 * Not exported by the package.
 *
 * @module
 */

import { configurationError } from "./errors.js";

/** The test `under(...)` runs for each request. */
export interface PathScope {
  /** The prefixes as given, for messages. */
  readonly prefixes: readonly string[];
  /**
   * Whether a request path, as its URL has it (percent-encoded), is at or
   * below a prefix. With `dotted`, a dot separates segments as a slash
   * does, in the path and in the prefixes: for a name a framework builds
   * with dots (Astro's `admin.users.purge`), which a prefix may spell
   * either way.
   */
  readonly path: (pathname: string, dotted?: boolean) => boolean;
  /**
   * Whether a matched route is at or below a prefix: `id` in the syntax of
   * SvelteKit route ids (`/(group)/api/[id]`, `[[optional]]`, `[...rest]`,
   * `[name=matcher]`, `[x+2e]`), of which Astro's route patterns are a
   * part, and `params` the request's parameters. The route is read with
   * its parameters filled in, and again with each choice of its optional
   * and rest parameters left out.
   */
  readonly route: (id: string, params: unknown) => boolean;
}

/**
 * How many times a path is percent-decoded before it is given up on. A
 * client that means its request encodes once; a path that still changes
 * after this many rounds is covered without looking further.
 */
const MAX_DECODE_ROUNDS = 8;

/**
 * How many optional and rest parameters of one route are tried left out
 * (two readings each, so 64 readings of a route at most). A route with
 * more of them than that is covered without looking further.
 */
const MAX_LEFT_OUT = 6;

/** A prefix: `/`, or segments of unreserved ASCII (RFC 3986, Section 2.3), with or without a trailing slash. */
const PREFIX = /^\/(?:[A-Za-z0-9._~-]+(?:\/[A-Za-z0-9._~-]+)*\/?)?$/;

/**
 * Checks the prefixes given to `under(...)` and returns the test. Throws
 * `ERR_CONFIGURATION` for a prefix that would cover nothing, or something
 * other than what it says: `what` is the call as messages show it, such as
 * `requireAuth(options).under`.
 */
export function pathScope(given: readonly unknown[], what: string): PathScope {
  if (given.length === 0) {
    configurationError(
      `${what}() needs the paths to protect, such as ${what}("/api"); without it nothing would be protected. ` +
        "To protect every request, use the hook itself",
    );
  }
  const prefixes: string[] = [];
  const wanted: string[][] = [];
  // The same prefixes with a dot read as a slash.
  const wantedDotted: string[][] = [];
  for (const prefix of given) {
    if (typeof prefix !== "string") {
      return configurationError(
        `${what}() takes path prefixes as strings, such as ${what}("/api", "/admin"), got ${Array.isArray(prefix) ? "an array (spread it: ...paths)" : typeof prefix}`,
      );
    }
    const shown = JSON.stringify(prefix.slice(0, 80));
    if (!prefix.startsWith("/")) {
      configurationError(`${what}(${shown}): a path prefix starts with "/", such as "/api"`);
    }
    if (/[*:[\](){}?#]/.test(prefix)) {
      configurationError(
        `${what}(${shown}): give a plain path prefix, not a pattern. "/api" already covers /api and everything below it; ` +
          "a route with a parameter is covered through the part of its path before the parameter",
      );
    }
    const segments = prefix.split("/").filter((segment) => segment !== "");
    if (!PREFIX.test(prefix) || segments.some((segment) => segment === "." || segment === "..")) {
      configurationError(
        `${what}(${shown}): a path prefix is made of plain segments (letters, digits, "-", ".", "_", "~"), such as "/api" or ` +
          '"/admin/reports", written as the route is named and not percent-encoded. For any other route, check the token in ' +
          "the route itself with auth.from(...)",
      );
    }
    prefixes.push(prefix);
    wanted.push(segments.map((segment) => segment.toLowerCase()));
    wantedDotted.push(
      prefix
        .toLowerCase()
        .split(/[/.]/)
        .filter((segment) => segment !== ""),
    );
  }

  /** Whether `segments` is at or below one of `under`. Letter case is not told apart: the difference is never worth an open route. */
  const below = (under: readonly (readonly string[])[], segments: readonly string[]): boolean =>
    under.some(
      (prefix) =>
        segments.length >= prefix.length && prefix.every((segment, i) => segments[i]?.toLowerCase() === segment),
    );

  /**
   * Whether a path, read both as it stands and with its `.` and `..`
   * segments resolved, is at or below a prefix. A backslash separates
   * segments, repeated separators count once, and tabs and line breaks are
   * dropped, as URL parsers do (WHATWG URL, Section 4.4).
   */
  const covers = (path: string): boolean => {
    const segments = path
      .replace(/[\t\n\r]/g, "")
      .split(/[/\\]/)
      .filter((segment) => segment !== "");
    if (below(wanted, segments)) return true;
    const resolved: string[] = [];
    for (const segment of segments) {
      if (segment === ".") continue;
      if (segment === "..") resolved.pop();
      else resolved.push(segment);
    }
    return below(wanted, resolved);
  };

  /**
   * The same with a dot as one more separator. One reading is enough: no
   * segment is `.` or `..` when the dots separate, and a name of any
   * length costs one pass, however many dots it has.
   */
  const coversDotted = (path: string): boolean =>
    below(
      wantedDotted,
      path
        .replace(/[\t\n\r]/g, "")
        .split(/[/\\.]/)
        .filter((segment) => segment !== ""),
    );

  const path = (pathname: string, dotted = false): boolean => {
    if (typeof pathname !== "string") return true;
    const test = dotted ? coversDotted : covers;
    let current = pathname;
    for (let round = 0; round <= MAX_DECODE_ROUNDS; round++) {
      if (test(current)) return true;
      const decoded = decodeAscii(current);
      if (decoded === current) return false;
      current = decoded;
    }
    return true;
  };

  const route = (id: string, params: unknown): boolean => {
    if (typeof id !== "string") return true;
    const readings = routeReadings(id, params);
    return readings === undefined || readings.some(covers);
  };

  return Object.freeze({ prefixes: Object.freeze(prefixes), path, route });
}

/**
 * One level of percent-decoding, for the escapes of ASCII characters only
 * (`%00` to `%7F`). A prefix is ASCII, so no other escape can turn a path
 * into one that is at or below it; and this decoding has no input it fails
 * on, where `decodeURIComponent` gives up on the whole path for one byte
 * that is not UTF-8 (so that `/100%25`, once decoded, would stop it).
 */
function decodeAscii(text: string): string {
  return text.replace(/%([0-7][0-9A-Fa-f])/g, (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));
}

/**
 * A parameter or an escape in a segment of a route id, as SvelteKit reads
 * them (`segment_pattern` in its `src/utils/routing.js`): `[x+2e]` and
 * `[u+d83e-dd2a]` stand for the characters with those code points;
 * `[name]`, `[[name]]` (optional) and `[...name]` (rest) for a parameter,
 * each with an optional `=matcher`.
 */
const PLACEHOLDER = /\[([ux])\+([^\]]+)\]|\[(\[)?(\.\.\.)?([\w-]+?)(?:=[\w-]+)?\]\]?/g;

/** A piece of a route id's segment: its text for this request, and whether it is a parameter the route also matches without. */
interface Piece {
  readonly text: string;
  readonly leftOut: boolean;
}

/**
 * The paths a route id stands for with the request's parameters filled in:
 * `/(app)/[section]/orders` with `{ section: "api" }` is `/api/orders`. The
 * first is the route as it was reached. The others leave out optional
 * (`[[name]]`) and rest (`[...name]`) parameters, in every combination: a
 * route matches without them too, so `/[[lang]]/api/orders` reached as
 * `/en/api/orders` is also `/api/orders`, and a prefix that covers one
 * spelling of a route covers the others. `undefined` when it cannot be
 * told: syntax this function does not know, a parameter whose text is not
 * there to read, or more parameters to leave out than {@link MAX_LEFT_OUT}.
 */
function routeReadings(id: string, params: unknown): string[] | undefined {
  const values = typeof params === "object" && params !== null ? (params as Record<string, unknown>) : {};
  const segments: Piece[][] = [];
  let choices = 0;
  for (const segment of id.split("/")) {
    // SvelteKit's route groups name no part of the path.
    if (segment === "" || /^\([^)]+\)$/.test(segment)) continue;
    const pieces: Piece[] = [];
    let last = 0;
    for (const match of segment.matchAll(PLACEHOLDER)) {
      const fixed = segment.slice(last, match.index);
      if (/[[\]]/.test(fixed)) return undefined;
      pieces.push({ text: fixed, leftOut: false });
      last = match.index + match[0].length;
      const [, escaped, code, optional, rest, name] = match;
      if (escaped !== undefined) {
        try {
          const points = (code as string).split("-").map((point) => Number.parseInt(point, 16));
          pieces.push({ text: String.fromCodePoint(...points), leftOut: false });
        } catch {
          return undefined;
        }
        continue;
      }
      const value = Object.hasOwn(values, name as string) ? values[name as string] : undefined;
      const mayBeAbsent = optional !== undefined || rest !== undefined;
      let text: string;
      if (typeof value === "string") text = value;
      else if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") {
        text = String(value);
      } else if (value === undefined && mayBeAbsent) {
        // An optional or a rest parameter that matched nothing.
        text = "";
      } else {
        // A required parameter that is not there, or a value a matcher made that is not the text it matched.
        return undefined;
      }
      const leftOut = mayBeAbsent && text !== "";
      if (leftOut) choices += 1;
      pieces.push({ text, leftOut });
    }
    const fixed = segment.slice(last);
    if (/[[\]]/.test(fixed)) return undefined;
    pieces.push({ text: fixed, leftOut: false });
    segments.push(pieces);
  }
  if (choices > MAX_LEFT_OUT) return undefined;
  const readings: string[] = [];
  // Bit n of `choice` says whether the nth optional or rest parameter is left out; 0 is the route as it was reached.
  for (let choice = 0; choice < 2 ** choices; choice++) {
    let nth = 0;
    const out: string[] = [];
    for (const pieces of segments) {
      let text = "";
      for (const piece of pieces) {
        if (!piece.leftOut) text += piece.text;
        else {
          if (Math.floor(choice / 2 ** nth) % 2 === 0) text += piece.text;
          nth += 1;
        }
      }
      out.push(text);
    }
    readings.push(`/${out.join("/")}`);
  }
  return readings;
}
