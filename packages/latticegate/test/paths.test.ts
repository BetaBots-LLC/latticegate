// The test behind requireAuth(options).under(...) of latticegate/sveltekit and latticegate/astro
// (src/paths.ts): which request paths and which matched routes are at or below a prefix. The
// adapters' own tests run it through SvelteKit's and Astro's request handling.

import { describe, expect, it } from "vitest";
import { pathScope } from "../dist/paths.js";
import { throws } from "./kit-helpers.js";

const WHAT = "requireAuth(options).under";
const scope = (...prefixes: string[]) => pathScope(prefixes, WHAT);

describe("under(...): the prefixes", () => {
  it("refuses a call that would protect nothing, or something other than it says", () => {
    throws(() => scope(), /needs the paths to protect.*under\("\/api"\).*use the hook itself/);
    throws(() => scope("api"), /a path prefix starts with "\/"/);
    throws(() => scope(""), /a path prefix starts with "\/"/);
    for (const pattern of ["/api/*", "/api/:id", "/api/[id]", "/(app)/api", "/api/{id}", "/api?x=1", "/api#x"]) {
      throws(() => scope(pattern), /a plain path prefix, not a pattern.*"\/api" already covers/);
    }
    for (const odd of ["/%61pi", "/api//orders", "/caf\u00e9", "/api/../admin", "/./api", "/a b", "/api\\orders"]) {
      throws(() => scope(odd), /made of plain segments.*not percent-encoded.*auth\.from/);
    }
    throws(() => pathScope([["/api"]], WHAT), /as strings.*got an array \(spread it: \.\.\.paths\)/);
    throws(() => pathScope([undefined], WHAT), /as strings.*got undefined/);
    // One bad prefix among good ones is still refused.
    throws(() => scope("/api", "admin"), /a path prefix starts with "\/"/);
  });

  it("takes plain prefixes, with or without a trailing slash", () => {
    expect(scope("/api", "/admin/reports/", "/.well-known", "/v1.2_x~y-z").prefixes).toEqual([
      "/api",
      "/admin/reports/",
      "/.well-known",
      "/v1.2_x~y-z",
    ]);
    // "/" is every request.
    expect(scope("/").path("/anything/at/all")).toBe(true);
    expect(scope("/").path("")).toBe(true);
  });
});

describe("under(...): the request path", () => {
  const api = scope("/api");

  it("covers the prefix and everything below it, by whole segments", () => {
    for (const path of ["/api", "/api/", "/api/orders", "/api/orders/7/lines", "/api/orders/"]) {
      expect(api.path(path), path).toBe(true);
    }
    for (const path of ["/", "", "/apis", "/api-docs", "/api.json", "/apiary/x", "/v1/api", "/public/api/orders"]) {
      expect(api.path(path), path).toBe(false);
    }
    // A prefix of two segments, and several prefixes.
    const two = scope("/admin/reports/", "/api");
    expect(two.path("/admin/reports")).toBe(true);
    expect(two.path("/admin/reports/2026")).toBe(true);
    expect(two.path("/api/x")).toBe(true);
    expect(two.path("/admin")).toBe(false);
    expect(two.path("/admin/users")).toBe(false);
  });

  it("covers every spelling a router may read as the prefix", () => {
    for (const path of [
      // percent-encoded letters, once and more than once
      "/%61pi/orders",
      "/ap%69/orders",
      "/%61%70%69/orders",
      "/%2561pi/orders",
      "/%252561pi/orders",
      // an encoded separator, a backslash, repeated separators
      "/api%2Forders",
      "/api%2forders",
      "%2Fapi%2Forders",
      "/api%5Corders",
      "\\api\\orders",
      "//api/orders",
      "///api//orders",
      "/%2Fapi/orders",
      // no leading separator
      "api/orders",
      // letter case
      "/API/orders",
      "/Api",
      "/%41%50%49/orders",
      // dot segments, plain (a URL parser resolves these) and encoded
      "/x/../api/orders",
      "/./api/orders",
      "/x/%2e%2e/api/orders",
      "/x/%252e%252e/api/orders",
      "/x/..%2Fapi/orders",
      // a path that leaves the prefix again is still below it as it stands
      "/api/../public",
      // tabs and line breaks, which URL parsers drop
      "/a%09pi/orders",
      "/ap%0Ai/orders",
      "/a\tpi/orders",
    ]) {
      expect(api.path(path), path).toBe(true);
    }
  });

  it("reads through escapes that are not valid, and covers a path encoded too deeply to read", () => {
    // An escape that is not one, or not UTF-8, stops nothing: the rest of the path is still decoded.
    for (const path of ["/%61pi/%zz", "/%61pi/%", "/%ff/../%61pi", "/%61pi/%E0%A4%A", "/api/100%25"]) {
      expect(api.path(path), path).toBe(true);
    }
    // Still encoded after eight rounds of decoding.
    const deep = (rounds: number, to: string) => `/%${"25".repeat(rounds)}${to}/orders`;
    expect(api.path(deep(7, "61pi"))).toBe(true);
    expect(api.path(deep(7, "61bc"))).toBe(false); // decodes to /abc/orders within the rounds
    expect(api.path(deep(40, "61bc"))).toBe(true);
    // Not a string at all.
    expect(api.path(undefined as never)).toBe(true);
  });

  it("leaves other paths alone, whatever their encoding", () => {
    for (const path of [
      "/public",
      "/%70ublic",
      "/shop/items",
      "/caf%C3%A9",
      "/a%20b",
      "/x/../public",
      // an encoded percent sign decodes to a bare one, which is not an escape
      "/100%25",
      "/sale/50%25-off",
      // not valid percent-encoding, and not below the prefix by any reading
      "/%",
      "/%zz/public",
      "/public/%E0%A4%A",
      "/%ff",
    ]) {
      expect(api.path(path), path).toBe(false);
    }
  });

  it("reads a dot as a slash where it is asked to, in the path and in the prefixes", () => {
    const both = scope("/_actions/admin.users", "/_actions/reports/monthly", "/v1.2");
    // A name of groups joined with dots, under a prefix spelled either way.
    for (const path of [
      "/_actions/admin.users",
      "/_actions/admin.users.purge",
      "/_actions/admin/users/purge",
      "/_actions/admin.users/purge",
      "/_actions/reports.monthly",
      "/_actions/reports.monthly.send",
      "/_Actions/ADMIN.Users.purge",
      "/_actions/.admin..users",
      "/_actions/admin%2Eusers.purge",
      "/_actions/%2561dmin%252Eusers",
      "/_actions/admin\\users",
      "/v1/2/x",
    ]) {
      expect(both.path(path, true), path).toBe(true);
    }
    for (const path of [
      "/_actions/admin",
      "/_actions/admin.user",
      "/_actions/admin.userss",
      "/_actions/users.admin",
      "/_actions/reports",
      "/_actions/x.admin.users",
      "/_actionsx/admin.users",
      "/v1",
    ]) {
      expect(both.path(path, true), path).toBe(false);
    }
    // Without being asked, a dot is part of a segment, as in any path.
    expect(both.path("/_actions/admin.users.purge")).toBe(false);
    expect(both.path("/_actions/admin.users/purge")).toBe(true);
    expect(both.path("/_actions/admin/users")).toBe(false);
    expect(both.path("/v1.2/x")).toBe(true);
    expect(both.path("/v1/2")).toBe(false);
    // A name is read once, whatever the number of its dots, and one encoded too deeply to read is covered.
    const name = `/_actions/${"a.".repeat(5000)}z`;
    expect(both.path(name, true)).toBe(false);
    expect(scope(`/_actions/${"a/".repeat(40)}z`).path(name, true)).toBe(false);
    expect(scope(`/_actions/${"a/".repeat(40)}`).path(name, true)).toBe(true);
    expect(both.path(`/_actions/x%${"25".repeat(40)}2E`, true)).toBe(true);
    expect(both.path(undefined as never, true)).toBe(true);
  });
});

describe("under(...): the matched route", () => {
  const api = scope("/api");

  it("goes by the route's path: groups dropped, parameters and escapes filled in", () => {
    const covered: [string, object?][] = [
      ["/api"],
      ["/api/orders"],
      ["/api/orders/[id]", { id: "7" }],
      ["/(members)/api/orders"],
      ["/(a)/(b)/api/(c)/orders"],
      ["/API/orders"],
      // a parameter that holds the prefix
      ["/[section]/orders", { section: "api" }],
      ["/[section=word]/orders", { section: "API" }],
      ["/[[lang]]/api/orders", {}],
      ["/[[lang]]/[section]/x", { section: "api" }],
      ["/[...rest]", { rest: "api/orders" }],
      ["/[...rest]", { rest: "api" }],
      ["/[...rest=any]/tail", { rest: "api/a/b" }],
      // escapes: [x+61] is "a", [u+0061] too
      ["/[x+61]pi/orders"],
      ["/[u+0061]pi/orders"],
      ["/[x+61][x+70][x+69]"],
      // a parameter that brings its own separator
      ["/[section]/x", { section: "api/orders" }],
      // a number or a boolean a matcher made
      ["/api/[id=integer]", { id: 7 }],
    ];
    for (const [id, params] of covered) expect(api.route(id, params), id).toBe(true);
  });

  it("reads a route with its optional and rest parameters left out too", () => {
    // /[[lang]]/api/orders is /api/orders in every language: what stands in front does not move it out.
    const covered: [string, object][] = [
      ["/[[lang]]/api/orders", { lang: "en" }],
      ["/[[lang=lang]]/api/orders", { lang: "zzz" }],
      ["/[...locale]/api/orders", { locale: "en" }],
      ["/[...locale]/api/orders", { locale: "a/b/c" }],
      ["/(app)/[[lang]]/(members)/api/[id]", { lang: "de", id: "7" }],
      // any choice of them: the first alone, the second alone, both
      ["/[[a]]/[[b]]/api/x", { a: "one", b: "two" }],
      ["/[[a]]/[...b]/api/x", { a: "one", b: "two/three" }],
    ];
    for (const [id, params] of covered) expect(api.route(id, params), id).toBe(true);
    // A prefix of two segments, reached by leaving out one parameter and keeping the other.
    const localized = "/[[lang]]/[[region]]/api/x";
    expect(scope("/en/api").route(localized, { lang: "en", region: "us" })).toBe(true);
    expect(scope("/us/api").route(localized, { lang: "en", region: "us" })).toBe(true);
    expect(scope("/fr/api").route(localized, { lang: "en", region: "us" })).toBe(false);
    // A required parameter is never left out: this route is not at /api by any reading.
    expect(api.route("/[lang]/api/orders", { lang: "en" })).toBe(false);
    expect(api.route("/[lang]/[[region]]/api/orders", { lang: "en", region: "us" })).toBe(false);
    // Leaving parameters out makes no route something it is not.
    const open: [string, object][] = [
      ["/[[lang]]/about", { lang: "en" }],
      ["/[...rest]/docs", { rest: "x/y" }],
      ["/shop/[[page]]", { page: "2" }],
      ["/[[lang]]/[...rest]", { lang: "en", rest: "docs/api" }],
      ["/v1/[[lang]]/api", { lang: "en" }],
    ];
    for (const [id, params] of open) expect(api.route(id, params), id).toBe(false);
    // More of them than are tried: covered rather than read in part.
    const names = ["a", "b", "c", "d", "e", "f", "g"];
    const values = Object.fromEntries(names.map((name) => [name, "x"]));
    expect(api.route(`/${names.map((name) => `[[${name}]]`).join("/")}/public`, values)).toBe(true);
    expect(
      api.route(
        `/${names
          .slice(1)
          .map((name) => `[[${name}]]`)
          .join("/")}/public`,
        values,
      ),
    ).toBe(false);
  });

  it("covers a route it cannot read", () => {
    const unreadable: [string, unknown][] = [
      // a required parameter that is not there
      ["/[section]/orders", {}],
      ["/[section]/orders", undefined],
      ["/[section]/orders", null],
      ["/[section]/orders", "api"],
      // a value that is not the text it matched
      ["/[section=thing]/orders", { section: { name: "api" } }],
      ["/[section]/orders", { section: ["api"] }],
      // syntax that is not SvelteKit's or Astro's
      ["/[section/orders", { section: "x" }],
      ["/section]/orders", {}],
      ["/[x+zz]pi", {}],
      ["/[x+110000]", {}],
    ];
    for (const [id, params] of unreadable) expect(api.route(id, params), id).toBe(true);
    expect(api.route(undefined as never, {})).toBe(true);
  });

  it("leaves other routes alone", () => {
    const open: [string, object?][] = [
      ["/"],
      ["/public"],
      ["/apis"],
      ["/(api)/public"], // a group named api names no path
      ["/[x+2e]well-known/jwks.json"],
      ["/[section]/orders", { section: "shop" }],
      ["/[[lang]]/about", {}],
      ["/[[lang]]/about", { lang: "en" }],
      ["/[...rest]", { rest: "" }],
      ["/[...rest]", {}],
      ["/[...rest]", { rest: "docs/api/intro" }],
      ["/[year=integer]/[month=integer]", { year: 2026, month: 12 }],
      ["/blog/[slug]", { slug: "api" }],
      ["/v1/api/[id]", { id: "api" }],
      // a parameter whose value looks like syntax is text, not syntax
      ["/[slug]/x", { slug: "[section]" }],
      // two parameters in one segment
      ["/[a]-[b]/x", { a: "api", b: "x" }],
    ];
    for (const [id, params] of open) expect(api.route(id, params), id).toBe(false);
  });

  it("does not take a parameter from the prototype chain", () => {
    // No own "section": the route cannot be read, so it is covered rather than read as /shop/orders.
    expect(api.route("/[section]/orders", Object.create({ section: "shop" }) as object)).toBe(true);
  });
});
