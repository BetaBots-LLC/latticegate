// latticegate/client: createAuthFetch against real HTTP servers on loopback,
// one origin listed (the API) and one not (the other origin). Every server
// records what it receives, raw headers included, so that each test can say
// that a planted token never reached the other origin: through a redirect, a
// Request object, a relative URL, a URL with credentials, an origin that
// differs only by port, scheme, trailing dot, case or a prefix. Then the
// single refresh under concurrency, the challenge parser, abort signals,
// request bodies, typed errors, and readAuthFailure against the answers of
// latticegate/auth itself.

import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createAuthenticator } from "../dist/auth.js";
import {
  type AuthFetchOptions,
  createAuthFetch,
  DEFAULT_MAX_REPLAY_BYTES,
  MAX_REDIRECTS,
  readAuthFailure,
} from "../dist/client.js";
import { LatticegateError } from "../dist/node.js";
import { createTestIssuer } from "../dist/testing.js";
import { expectSafeAdvice } from "./advice.js";
import { deferred, rejects, throws } from "./kit-helpers.js";

/** The token every test plants; it must never reach the other origin. */
const PLANTED = "planted.token-Z3J1bnQ~+/=";
const FRESH = "fresh.token-0123456789";

interface Received {
  readonly host: string;
  readonly method: string;
  readonly path: string;
  readonly authorization: string | null;
  readonly contentType: string | null;
  readonly raw: string;
  readonly body: Buffer;
}
type Handler = (req: IncomingMessage, res: ServerResponse, body: Buffer) => unknown;

/** A server on 127.0.0.1 that records every request and answers with its current `handle`. */
async function recordingServer() {
  const received: Received[] = [];
  const state: { handle: Handler } = { handle: (_req, res) => res.end("ok") };
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      received.push({
        host: req.headers.host ?? "",
        method: req.method ?? "",
        path: req.url ?? "",
        authorization: req.headers.authorization ?? null,
        contentType: req.headers["content-type"] ?? null,
        raw: `${req.method} ${req.url}\n${req.rawHeaders.join("\n")}\n${body.toString("latin1")}`,
        body,
      });
      Promise.resolve(state.handle(req, res, body)).catch(() => res.destroy());
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    port,
    url: `http://127.0.0.1:${port}`,
    received,
    state,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

type Recording = Awaited<ReturnType<typeof recordingServer>>;
let api: Recording;
let other: Recording;

beforeAll(async () => {
  api = await recordingServer();
  other = await recordingServer();
});
afterAll(async () => {
  await api.close();
  await other.close();
});

/** The API's default answer: 200 for the fresh token, 401 invalid_token for any other, 401 Bearer without one. */
const ordersHandler =
  (valid: () => string): Handler =>
  (req, res) => {
    const authorization = req.headers.authorization;
    if (authorization === `Bearer ${valid()}`) {
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ orders: [] }));
    } else if (authorization === undefined) {
      res.writeHead(401, { "www-authenticate": "Bearer", "content-type": "application/json" });
      res.end(JSON.stringify({ error: "unauthorized", message: "Authentication required." }));
    } else {
      res.writeHead(401, { "www-authenticate": 'Bearer error="invalid_token"', "content-type": "application/json" });
      res.end(JSON.stringify({ error: "invalid_token", message: "The access token is not valid." }));
    }
  };

beforeEach(() => {
  api.received.length = 0;
  other.received.length = 0;
  api.state.handle = ordersHandler(() => PLANTED);
  other.state.handle = (_req, res) => res.writeHead(200).end("other");
});

const consoleCalls: unknown[][] = [];
beforeEach(() => {
  consoleCalls.length = 0;
  for (const method of ["log", "info", "warn", "error", "debug"] as const) {
    vi.spyOn(console, method).mockImplementation((...args: unknown[]) => {
      consoleCalls.push(args);
    });
  }
});
afterEach(() => {
  vi.restoreAllMocks();
  // The client writes nothing to the console, and so cannot log a token.
  expect(consoleCalls).toEqual([]);
  // The other origin never receives the planted token, by any route, in any header or body.
  for (const request of other.received) {
    expect(request.raw).not.toContain(PLANTED);
    expect(request.raw).not.toContain(FRESH);
    expect(request.authorization).toBeNull();
  }
});

/** createAuthFetch with the API listed and a token getter that counts its calls. */
function client(overrides: Partial<AuthFetchOptions> = {}, token: () => string | null = () => PLANTED) {
  const calls = { getToken: 0, refresh: 0 };
  const fetch = createAuthFetch({
    origins: [api.url],
    getToken: () => {
      calls.getToken += 1;
      return token();
    },
    refresh: async () => {
      calls.refresh += 1;
      return FRESH;
    },
    ...overrides,
  });
  return { fetch, calls };
}

/** Rejects with the error the promise rejects with (any error, not only LatticegateError). */
async function failure(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  throw new Error("expected a rejection");
}

/** An error of the client says nothing of the token: message, toString, stack and every own property. */
function expectNoToken(error: unknown): void {
  const e = error as Record<string, unknown> & Error;
  const own = Object.getOwnPropertyNames(e).map((name) => String(e[name]));
  for (const text of [e.message, String(e), e.stack ?? "", ...own]) {
    expect(text).not.toContain(PLANTED);
    expect(text).not.toContain(FRESH);
  }
}

describe("configuration", () => {
  const getToken = () => PLANTED;

  it("is synchronous, and returns a frozen function with nothing on it", () => {
    const fetch = createAuthFetch({ origins: ["https://api.example.com"], getToken });
    expect(typeof fetch).toBe("function");
    expect(fetch).not.toBeInstanceOf(Promise);
    expect(Object.isFrozen(fetch)).toBe(true);
    expect(Object.getOwnPropertyNames(fetch).sort()).toEqual(["length", "name"]);
    expect(String(fetch)).not.toContain(PLANTED);
    expect(JSON.stringify(fetch)).toBeUndefined();
  });

  it("requires origins: a non-empty list, with no default", () => {
    for (const origins of [undefined, [], "https://api.example.com", null, {}]) {
      throws(
        () => createAuthFetch({ origins, getToken } as unknown as AuthFetchOptions),
        /options\.origins is required/,
      );
    }
    throws(() => createAuthFetch(undefined as unknown as AuthFetchOptions), /createAuthFetch needs/);
  });

  it("refuses wildcards, paths, queries, credentials, other schemes and plain http to anything but loopback", () => {
    const refused: [unknown, RegExp][] = [
      ["https://*.example.com", /no wildcards/],
      ["*", /no wildcards/],
      ["https://api.example.com/v1", /without a path, query or fragment: write "https:\/\/api\.example\.com"/],
      ["https://api.example.com/?x=1", /without a path/],
      ["https://api.example.com/#f", /without a path/],
      ["https://user:pass@api.example.com", /user name or password/],
      ["api.example.com", /not an absolute URL/],
      ["localhost:3000", /not a localhost: URL/],
      ["ftp://api.example.com", /not a ftp: URL/],
      ["http://api.example.com", /uses http: anyone on the network path could read the token/],
      ["http://localhost.:3000", /uses http/],
      ["http://app.localhost:3000", /uses http/],
      ["http://127.0.0.1.evil.example", /uses http/],
      ["http://10.0.0.1", /uses http/],
      [42, /must be an origin/],
    ];
    for (const [origin, message] of refused) {
      const error = throws(() => createAuthFetch({ origins: [origin as string], getToken }), message);
      expect(error.code).toBe("ERR_CONFIGURATION");
      expect(error.kind).toBe("configuration");
    }
    // The index of the bad entry is named.
    throws(
      () => createAuthFetch({ origins: ["https://a.example", "https://*.b.example"], getToken }),
      /options\.origins\[1\]/,
    );
  });

  it("accepts https, http on loopback, URL objects and a trailing slash, compared as origins", async () => {
    for (const origin of [
      "https://api.example.com",
      "https://api.example.com/",
      "https://API.Example.COM:443",
      new URL("https://api.example.com"),
      "http://localhost:3000",
      "http://127.0.0.1:8080",
      "http://127.1.2.3",
      "http://[::1]:8080",
    ]) {
      expect(typeof createAuthFetch({ origins: [origin], getToken })).toBe("function");
    }
    // Normalised: default port, host case.
    const seen: string[] = [];
    const fetch = createAuthFetch({
      origins: ["https://API.example.com:443/"],
      getToken,
      fetch: async (request) => {
        seen.push(request.headers.get("authorization") ?? "none");
        return new Response("ok");
      },
    });
    await fetch("https://api.example.com/orders");
    await fetch("https://api.example.com:443/orders");
    await fetch("https://api.example.com:8443/orders");
    expect(seen).toEqual([`Bearer ${PLANTED}`, `Bearer ${PLANTED}`, "none"]);
  });

  it("refuses functions that are not functions, and a bad maxReplayBytes", () => {
    throws(
      () => createAuthFetch({ origins: [api.url], getToken: PLANTED } as unknown as AuthFetchOptions),
      /options\.getToken must be a function/,
    );
    throws(
      () => createAuthFetch({ origins: [api.url] } as unknown as AuthFetchOptions),
      /options\.getToken must be a function/,
    );
    throws(
      () => createAuthFetch({ origins: [api.url], getToken, refresh: FRESH } as unknown as AuthFetchOptions),
      /options\.refresh must be a function/,
    );
    throws(
      () => createAuthFetch({ origins: [api.url], getToken, fetch: "fetch" } as unknown as AuthFetchOptions),
      /options\.fetch must be a function/,
    );
    for (const maxReplayBytes of [-1, 1.5, Number.POSITIVE_INFINITY, Number.NaN, "1"]) {
      throws(
        () => createAuthFetch({ origins: [api.url], getToken, maxReplayBytes } as unknown as AuthFetchOptions),
        /maxReplayBytes must be a whole number/,
      );
    }
    expect(DEFAULT_MAX_REPLAY_BYTES).toBe(1_048_576);
  });

  it("refuses unknown options, with the name other libraries use", () => {
    const cases: [string, RegExp][] = [
      ["allowedOrigins", /did you mean origins\?/],
      ["getTokn", /did you mean getToken\?/],
      ["baseURL", /full URLs/],
      ["token", /pass getToken/],
      ["retries", /sent again once/],
      ["dangerouslyAllowHttp", /loopback hosts only/],
      ["something", /the options are origins, getToken, refresh, fetch, maxReplayBytes/],
    ];
    for (const [name, message] of cases) {
      const error = throws(
        () => createAuthFetch({ origins: [api.url], getToken, [name]: true } as unknown as AuthFetchOptions),
        message,
      );
      expect(error.message).toContain(`options.${name} is not an option of createAuthFetch`);
      expect(error.code).toBe("ERR_CONFIGURATION");
    }
  });

  it("reads each option once", async () => {
    let reads = 0;
    const options = {
      get origins() {
        reads += 1;
        return reads === 1 ? [api.url] : [other.url];
      },
      getToken,
    };
    const fetch = createAuthFetch(options);
    await fetch(`${api.url}/orders`);
    await fetch(`${other.url}/x`);
    expect(api.received[0]?.authorization).toBe(`Bearer ${PLANTED}`);
    expect(other.received[0]?.authorization).toBeNull();
    expect(reads).toBe(1);
  });
});

describe("the token goes to the listed origins and nowhere else", () => {
  it("attaches the token to a request to the listed origin", async () => {
    const { fetch, calls } = client();
    const response = await fetch(`${api.url}/orders`);
    expect(response.status).toBe(200);
    expect(api.received).toHaveLength(1);
    expect(api.received[0]?.authorization).toBe(`Bearer ${PLANTED}`);
    expect(calls.getToken).toBe(1);
  });

  it("passes a request to another origin to fetch unchanged, without asking for the token", async () => {
    const { fetch, calls } = client();
    const response = await fetch(`${other.url}/hook?q=1`, {
      method: "PUT",
      headers: { "x-custom": "kept", "content-type": "text/plain" },
      body: "payload",
    });
    expect(await response.text()).toBe("other");
    expect(other.received).toHaveLength(1);
    expect(other.received[0]).toMatchObject({ method: "PUT", path: "/hook?q=1", authorization: null });
    expect(other.received[0]?.raw).toContain("x-custom\nkept");
    expect(other.received[0]?.body.toString()).toBe("payload");
    expect(calls.getToken).toBe(0);
  });

  it("never sends the planted token to the other origin, whatever the form of the input", async () => {
    const { fetch } = client();
    await fetch(`${other.url}/string`);
    await fetch(new URL(`${other.url}/url`));
    await fetch(new Request(`${other.url}/request`));
    await fetch(new Request(`${other.url}/request-post`, { method: "POST", body: "b" }));
    await fetch(`${other.url}/init`, { headers: new Headers({ accept: "application/json" }) });
    expect(other.received.map((r) => r.path)).toEqual(["/string", "/url", "/request", "/request-post", "/init"]);
  });

  it("refuses a relative URL where fetch does (Node.js has no base URL): nothing is sent", async () => {
    const { fetch, calls } = client();
    const error = await failure(fetch("/orders"));
    expect(error).toBeInstanceOf(TypeError);
    expect(calls.getToken).toBe(0);
    expect(api.received).toHaveLength(0);
    expect(other.received).toHaveLength(0);
  });

  it("refuses a URL with credentials where fetch does: nothing is sent to either origin", async () => {
    const { fetch, calls } = client();
    for (const url of [
      `http://user:pass@127.0.0.1:${other.port}/`,
      `http://127.0.0.1:${api.port}@127.0.0.1:${other.port}/`,
      `http://user@127.0.0.1:${api.port}/orders`,
    ]) {
      expect(await failure(fetch(url)), url).toBeInstanceOf(TypeError);
    }
    expect(calls.getToken).toBe(0);
    expect(api.received).toHaveLength(0);
    expect(other.received).toHaveLength(0);
  });

  it("an origin that differs only by port gets nothing", async () => {
    // Same host, the other server's port.
    const { fetch } = client();
    await fetch(`http://127.0.0.1:${other.port}/port`);
    expect(other.received[0]?.path).toBe("/port");
  });

  it("an origin that differs only by scheme gets nothing", async () => {
    // https://127.0.0.1:<other> is listed; the request goes to http://127.0.0.1:<other>.
    const { fetch } = client({ origins: [`https://127.0.0.1:${other.port}`] });
    await fetch(`http://127.0.0.1:${other.port}/scheme`);
    expect(other.received[0]?.path).toBe("/scheme");
  });

  it("an origin of which a listed one is a prefix gets nothing", async () => {
    // http://127.0.0.1:5432 is a prefix of http://127.0.0.1:54321; here the listed origin is a prefix of the other's.
    const prefix = `http://127.0.0.1:${String(other.port).slice(0, -1)}`;
    expect(`${other.url}/`.startsWith(prefix)).toBe(true);
    const { fetch } = client({ origins: [prefix] });
    await fetch(`${other.url}/prefix`);
    expect(other.received[0]?.path).toBe("/prefix");
  });

  it("an origin that differs only by a trailing dot gets nothing", async () => {
    // localhost. is not localhost: another origin, which a resolver may send anywhere.
    const { fetch } = client({ origins: [`http://localhost:${other.port}`] });
    try {
      await fetch(`http://localhost.:${other.port}/dot`);
    } catch {
      // This machine does not resolve "localhost."; then nothing was sent at all.
    }
    for (const request of other.received) expect(request.host).toBe(`localhost.:${other.port}`);
  });

  it("case: the URL parser's origin decides, so a listed origin in other case is the same origin, and the other's is not", async () => {
    const { fetch } = client({ origins: [`http://LOCALHOST:${api.port}`] });
    await fetch(`http://LocalHost:${api.port}/orders`);
    expect(api.received[0]?.authorization).toBe(`Bearer ${PLANTED}`);
    await fetch(`http://LOCALHOST:${other.port}/case`);
    expect(other.received[0]?.path).toBe("/case");
  });

  it("a Request object for the listed origin gets the token", async () => {
    const { fetch } = client();
    const response = await fetch(new Request(`${api.url}/orders`, { headers: { accept: "application/json" } }));
    expect(response.status).toBe(200);
    expect(api.received[0]?.authorization).toBe(`Bearer ${PLANTED}`);
    expect(api.received[0]?.raw).toContain("accept\napplication/json");
  });

  it("refuses a request to the listed origin that already has an Authorization header, and sends nothing", async () => {
    const { fetch, calls } = client();
    for (const call of [
      () => fetch(`${api.url}/orders`, { headers: { Authorization: "Bearer mine" } }),
      () => fetch(new Request(`${api.url}/orders`, { headers: { authorization: "Basic dXNlcjpwYXNz" } })),
    ]) {
      const error = await rejects(call(), "ERR_INVALID_ARGUMENT");
      expect(error.message).toMatch(/already has an Authorization header/);
      expect(error.message).not.toContain("mine");
      expect(error.message).not.toContain("dXNlcjpwYXNz");
    }
    expect(calls.getToken).toBe(0);
    expect(api.received).toHaveLength(0);
  });

  it("leaves a request to another origin with its own Authorization header as it is", async () => {
    const { fetch } = client();
    await fetch(`${other.url}/own`, { headers: { authorization: "Bearer its-own" } });
    expect(other.received[0]?.raw).toContain("Bearer its-own");
    // The afterEach check of the other origin is about our tokens; this header is the caller's.
    other.received.length = 0;
  });

  it("refuses mode no-cors to the listed origin, where the header would be dropped", async () => {
    const { fetch } = client();
    await rejects(fetch(`${api.url}/orders`, { mode: "no-cors" }), "ERR_INVALID_ARGUMENT");
    expect(api.received).toHaveLength(0);
  });

  it("several listed origins each get the token; nothing else does", async () => {
    const { fetch } = client({ origins: [api.url, "https://api.example.com"] });
    await fetch(`${api.url}/orders`);
    await fetch(`${other.url}/x`);
    expect(api.received[0]?.authorization).toBe(`Bearer ${PLANTED}`);
    expect(other.received[0]?.authorization).toBeNull();
  });
});

/**
 * A fetch over node:http that follows redirects keeping every header,
 * Authorization included, as some runtimes did and as no runtime is trusted
 * not to. It honours redirect: "manual" and "error".
 */
async function forwardingFetch(request: Request): Promise<Response> {
  let url = new URL(request.url);
  let method = request.method;
  const headers: Record<string, string> = Object.fromEntries(request.headers);
  let body = request.body === null ? undefined : Buffer.from(await request.arrayBuffer());
  for (let hop = 0; hop < 20; hop++) {
    const res = await new Promise<IncomingMessage>((resolve, reject) => {
      const outgoing = httpRequest(url, { method, headers: { ...headers, host: url.host } }, resolve);
      outgoing.on("error", reject);
      outgoing.end(body);
    });
    const status = res.statusCode ?? 0;
    const location = res.headers.location;
    if ([301, 302, 303, 307, 308].includes(status) && location !== undefined && request.redirect !== "manual") {
      res.resume();
      if (request.redirect === "error") throw new TypeError("redirect");
      url = new URL(location, url);
      if (status === 303) {
        method = "GET";
        body = undefined;
      }
      continue;
    }
    const chunks: Buffer[] = [];
    for await (const chunk of res) chunks.push(chunk as Buffer);
    const out = new Headers();
    for (const [name, value] of Object.entries(res.headers)) {
      for (const item of Array.isArray(value) ? value : [value]) if (item !== undefined) out.append(name, item);
    }
    return new Response(Buffer.concat(chunks), { status, headers: out });
  }
  throw new TypeError("too many redirects");
}

describe("redirects never carry the token to another origin", () => {
  const redirectTo = (status: number, location: () => string): Handler => {
    return (req, res) => {
      if (req.url === "/start") res.writeHead(status, { location: location() }).end();
      else ordersHandler(() => PLANTED)(req, res, Buffer.alloc(0));
    };
  };

  it("the test's forwarding fetch does forward Authorization across origins on its own (the runtime the wrapper must not rely on)", async () => {
    api.state.handle = redirectTo(302, () => `${other.url}/landing`);
    const response = await forwardingFetch(
      new Request(`${api.url}/start`, { headers: { authorization: "Bearer not-the-planted-one" } }),
    );
    expect(response.status).toBe(200);
    expect(other.received[0]?.authorization).toBe("Bearer not-the-planted-one");
    other.received.length = 0;
  });

  for (const [name, fetch] of [
    ["the runtime's fetch", undefined],
    ["a fetch that forwards Authorization on redirects", forwardingFetch],
  ] as const) {
    for (const status of [301, 302, 303, 307, 308]) {
      it(`a ${status} from the listed origin to another is refused, and the other origin receives nothing (${name})`, async () => {
        api.state.handle = redirectTo(status, () => `${other.url}/landing`);
        const { fetch: authFetch } = client(fetch === undefined ? {} : { fetch });
        const error = await rejects(authFetch(`${api.url}/start`), "ERR_CLIENT_REDIRECT_REFUSED");
        expect(error.kind).toBe("client");
        expect(error.message).toContain(`redirected to ${other.url}, which is not in options.origins`);
        expectNoToken(error);
        expect(api.received).toHaveLength(1);
        expect(api.received[0]?.authorization).toBe(`Bearer ${PLANTED}`);
        expect(other.received).toHaveLength(0);
      });
    }
  }

  it("a redirect to the same host on another port, or to http from a listed https origin, is another origin", async () => {
    api.state.handle = redirectTo(307, () => `http://localhost:${other.port}/landing`);
    const { fetch } = client({ origins: [api.url, `https://localhost:${other.port}`] });
    await rejects(fetch(`${api.url}/start`), "ERR_CLIENT_REDIRECT_REFUSED");
    expect(other.received).toHaveLength(0);
  });

  it("follows a redirect within the listed origin with the token, as many as five times", async () => {
    api.state.handle = (req, res) => {
      const hop = Number(/^\/hop\/(\d+)$/.exec(req.url ?? "")?.[1]);
      if (hop < 5) res.writeHead(302, { location: `/hop/${hop + 1}` }).end();
      else ordersHandler(() => PLANTED)(req, res, Buffer.alloc(0));
    };
    const { fetch } = client();
    const response = await fetch(`${api.url}/hop/0`);
    expect(response.status).toBe(200);
    expect(response.url).toBe(`${api.url}/hop/5`);
    expect(api.received.map((r) => r.authorization)).toEqual(Array(6).fill(`Bearer ${PLANTED}`));
  });

  it(`refuses a sixth redirect: at most ${MAX_REDIRECTS} are followed`, async () => {
    api.state.handle = (req, res) => {
      const hop = Number(/^\/hop\/(\d+)$/.exec(req.url ?? "")?.[1]);
      if (hop < 10) res.writeHead(302, { location: `/hop/${hop + 1}` }).end();
      else res.writeHead(200).end("too far");
    };
    const { fetch } = client();
    const error = await rejects(fetch(`${api.url}/hop/0`), "ERR_CLIENT_REDIRECT_REFUSED");
    expect(error.message).toContain("more than 5 times");
    expect(api.received).toHaveLength(MAX_REDIRECTS + 1);
  });

  it("follows a redirect to another listed origin with the token", async () => {
    api.state.handle = redirectTo(302, () => `${other.url}/listed-too`);
    const seen: string[] = [];
    other.state.handle = (req, res) => {
      seen.push(req.headers.authorization ?? "none");
      res.end("ok");
    };
    const fetch = createAuthFetch({ origins: [api.url, other.url], getToken: () => "second.listed" });
    expect((await fetch(`${api.url}/start`)).status).toBe(200);
    expect(seen).toEqual(["Bearer second.listed"]);
    other.received.length = 0; // listed here: the afterEach check is for the tests where it is not
  });

  it("307 and 308 keep the method and the body; 303, and 301 and 302 after a POST, become a GET without a body", async () => {
    for (const [status, method, expected] of [
      [307, "POST", "POST"],
      [308, "PUT", "PUT"],
      [303, "POST", "GET"],
      [303, "PUT", "GET"],
      [301, "POST", "GET"],
      [302, "POST", "GET"],
      [302, "PUT", "PUT"],
    ] as const) {
      api.received.length = 0;
      api.state.handle = (req, res) => {
        if (req.url === "/start") res.writeHead(status, { location: "/target" }).end();
        else res.end("done");
      };
      const { fetch } = client();
      const response = await fetch(`${api.url}/start`, {
        method,
        headers: { "content-type": "application/json", "content-language": "en", "x-kept": "1" },
        body: '{"n":1}',
      });
      expect(response.status, `${status} ${method}`).toBe(200);
      const target = api.received[1];
      expect(target?.method, `${status} ${method}`).toBe(expected);
      expect(target?.authorization).toBe(`Bearer ${PLANTED}`);
      expect(target?.raw).toContain("x-kept\n1");
      if (expected === "GET") {
        expect(target?.body.length).toBe(0);
        expect(target?.contentType).toBeNull();
        expect(target?.raw).not.toContain("content-language");
      } else {
        expect(target?.body.toString()).toBe('{"n":1}');
        expect(target?.contentType).toBe("application/json");
      }
    }
  });

  it("redirect: manual returns the redirect itself, and follows nothing", async () => {
    api.state.handle = redirectTo(302, () => `${other.url}/landing`);
    const { fetch } = client();
    const response = await fetch(`${api.url}/start`, { redirect: "manual" });
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe(`${other.url}/landing`);
    expect(other.received).toHaveLength(0);
  });

  it('redirect: "error" refuses any redirect', async () => {
    api.state.handle = redirectTo(307, () => "/orders");
    const { fetch } = client();
    await rejects(fetch(`${api.url}/start`, { redirect: "error" }), "ERR_CLIENT_REDIRECT_REFUSED");
    expect(api.received).toHaveLength(1);
  });

  it("a redirect without Location is the answer; a Location that is not http(s), or has credentials, is refused", async () => {
    api.state.handle = (_req, res) => res.writeHead(302).end("no location");
    const { fetch } = client();
    const answer = await fetch(`${api.url}/start`);
    expect(answer.status).toBe(302);
    expect(await answer.text()).toBe("no location"); // the answer, so its body can be read
    await rejects(fetch(`${api.url}/start`, { redirect: "error" }), "ERR_CLIENT_REDIRECT_REFUSED");
    for (const location of ["javascript:alert(1)", "data:text/plain,x", `http://u:p@127.0.0.1:${api.port}/orders`]) {
      api.state.handle = (_req, res) => res.writeHead(302, { location }).end();
      await rejects(fetch(`${api.url}/start`), "ERR_CLIENT_REDIRECT_REFUSED");
    }
  });

  it("a request to another origin is followed by the runtime as fetch would, and the token is never added", async () => {
    other.state.handle = (req, res) => {
      if (req.url === "/bounce") res.writeHead(302, { location: `${api.url}/orders` }).end();
      else res.end("other");
    };
    const { fetch, calls } = client();
    const response = await fetch(`${other.url}/bounce`);
    expect(response.status).toBe(401); // the API saw no token
    expect(api.received[0]?.authorization).toBeNull();
    expect(calls.getToken).toBe(0);
  });
});

describe("refresh once, retry once", () => {
  it("50 concurrent requests refused at once: refresh is called once, and each request is sent again once", async () => {
    let valid = PLANTED;
    let refused = 0;
    const allRefused = deferred<void>();
    api.state.handle = (req, res, body) => {
      if (req.headers.authorization !== `Bearer ${valid}`) {
        refused += 1;
        if (refused === 50) allRefused.resolve();
      }
      ordersHandler(() => valid)(req, res, body);
    };
    let refreshes = 0;
    const fetch = createAuthFetch({
      origins: [api.url],
      getToken: () => PLANTED,
      refresh: async () => {
        refreshes += 1;
        // Every request is waiting for this refresh before it resolves.
        await allRefused.promise;
        return FRESH;
      },
    });
    valid = FRESH;
    const responses = await Promise.all(Array.from({ length: 50 }, (_, i) => fetch(`${api.url}/orders?i=${i}`)));
    expect(responses.map((r) => r.status)).toEqual(Array(50).fill(200));
    expect(refreshes).toBe(1);
    expect(api.received).toHaveLength(100);
    const byRequest = new Map<string, (string | null)[]>();
    for (const r of api.received) byRequest.set(r.path, [...(byRequest.get(r.path) ?? []), r.authorization]);
    expect(byRequest.size).toBe(50);
    for (const sent of byRequest.values()) expect(sent).toEqual([`Bearer ${PLANTED}`, `Bearer ${FRESH}`]);
  });

  it("refused one after another: the refresh is still called once, and later refusals use its token", async () => {
    api.state.handle = ordersHandler(() => FRESH);
    const { fetch, calls } = client();
    const responses = await Promise.all(Array.from({ length: 50 }, (_, i) => fetch(`${api.url}/orders?i=${i}`)));
    expect(responses.every((r) => r.status === 200)).toBe(true);
    expect(calls.refresh).toBe(1);
    expect(api.received).toHaveLength(100);
  });

  it("a request refused after the refresh ended uses the new token without another refresh", async () => {
    const release = deferred<void>();
    api.state.handle = async (req, res, body) => {
      if (req.url === "/slow") await release.promise;
      ordersHandler(() => FRESH)(req, res, body);
    };
    const { fetch, calls } = client();
    const slow = fetch(`${api.url}/slow`);
    await vi.waitFor(() => expect(api.received).toHaveLength(1));
    expect((await fetch(`${api.url}/orders`)).status).toBe(200); // refused, refreshed, sent again
    expect(calls.refresh).toBe(1);
    release.resolve();
    expect((await slow).status).toBe(200);
    expect(calls.refresh).toBe(1);
    expect(api.received.filter((r) => r.path === "/slow").map((r) => r.authorization)).toEqual([
      `Bearer ${PLANTED}`,
      `Bearer ${FRESH}`,
    ]);
  });

  it("a second 401 is returned as it is: never a loop", async () => {
    // Refuses every token, until the sixth request: a client that loops would get a 200.
    api.state.handle = (req, res, body) => {
      if (api.received.length >= 6) res.end("looped");
      else ordersHandler(() => "nothing-is-valid")(req, res, body);
    };
    let n = 0;
    const fetch = createAuthFetch({
      origins: [api.url],
      getToken: () => PLANTED,
      refresh: () => `${FRESH}${n++}`,
    });
    const response = await fetch(`${api.url}/orders`);
    expect(response.status).toBe(401);
    expect(response.headers.get("www-authenticate")).toBe('Bearer error="invalid_token"');
    expect(await response.json()).toEqual({ error: "invalid_token", message: "The access token is not valid." });
    expect(n).toBe(1);
    expect(api.received).toHaveLength(2);
  });

  it("no refresh for a 401 without invalid_token, a 403, a 400 or a 503", async () => {
    const answers: [number, Record<string, string>][] = [
      [401, { "www-authenticate": "Bearer" }],
      [401, { "www-authenticate": 'Basic realm="x"' }],
      [401, {}],
      [401, { "www-authenticate": 'Bearer error="invalid_request"' }],
      [403, { "www-authenticate": 'Bearer error="insufficient_scope", scope="orders:write"' }],
      [403, { "www-authenticate": 'Bearer error="invalid_token"' }],
      [400, { "www-authenticate": 'Bearer error="invalid_request"' }],
      [503, { "retry-after": "30" }],
      [500, {}],
    ];
    for (const [status, headers] of answers) {
      api.received.length = 0;
      api.state.handle = (_req, res) => res.writeHead(status, headers).end();
      const { fetch, calls } = client();
      const response = await fetch(`${api.url}/orders`);
      expect(response.status, JSON.stringify(headers)).toBe(status);
      expect(calls.refresh, JSON.stringify(headers)).toBe(0);
      expect(api.received).toHaveLength(1);
    }
  });

  it("reads WWW-Authenticate properly: several challenges, quoted strings, case-insensitive names", async () => {
    const challenges: [string | string[], boolean][] = [
      ['Bearer error="invalid_token"', true],
      ["Bearer error=invalid_token", true],
      ['BEARER ERROR="invalid_token"', true],
      ['bearer realm="api", Error="invalid_token", error_description="expired"', true],
      ['Basic realm="a, b", Bearer error="invalid_token"', true],
      ['Basic realm="say \\"hi\\", Bearer error=\\"invalid_token\\"", Bearer error="invalid_token"', true],
      ['Negotiate abc==, Bearer realm="x" , error = "invalid_token"', true],
      [['Basic realm="x"', 'Bearer error="invalid_token"'], true],
      ['DPoP error="invalid_token"', false],
      ['Bearer realm="error=\\"invalid_token\\""', false],
      ['Basic realm="x", error="invalid_token"', false],
      ['Negotiate abc==, error="invalid_token"', false],
      ['Bearer error="invalid_token", error="insufficient_scope"', false],
      ['Bearer error="invalid_tokens"', false],
      ['Bearer error="Invalid_Token"', false],
      ['Bearer error="invalid_token', false],
      ["Bearer error=", false],
      ['Bearerx error="invalid_token"', false],
      ["", false],
    ];
    for (const [header, refreshes] of challenges) {
      api.received.length = 0;
      api.state.handle = (_req, res) => {
        res.statusCode = 401;
        if (header !== "") res.setHeader("www-authenticate", header);
        res.end();
      };
      const { fetch, calls } = client();
      await fetch(`${api.url}/orders`);
      expect(calls.refresh, JSON.stringify(header)).toBe(refreshes ? 1 : 0);
    }
  });

  it("reads a hostile WWW-Authenticate in linear time", async () => {
    for (const header of [
      `Bearer ${'a="\\'.repeat(20_000)}`,
      `Bearer ${",".repeat(60_000)} error="invalid_token"`,
      `Bearer ${"x=y ".repeat(15_000)}`,
      `${"a ".repeat(30_000)}`,
    ]) {
      const response = new Response(null, { status: 401, headers: { "www-authenticate": header } });
      const started = performance.now();
      await readAuthFailure(response);
      expect(performance.now() - started).toBeLessThan(200);
    }
  });

  it("without refresh, every 401 is returned as it is", async () => {
    api.state.handle = ordersHandler(() => FRESH);
    const { fetch } = client({ refresh: undefined });
    const response = await fetch(`${api.url}/orders`);
    expect(response.status).toBe(401);
    expect(api.received).toHaveLength(1);
  });

  it("refresh that resolves to null ends the session: each waiting request gets its 401, after one call", async () => {
    const gate = deferred<void>();
    api.state.handle = (req, res, body) => {
      if (api.received.length === 10) gate.resolve();
      ordersHandler(() => FRESH)(req, res, body);
    };
    let refreshes = 0;
    const fetch = createAuthFetch({
      origins: [api.url],
      getToken: () => PLANTED,
      refresh: async () => {
        refreshes += 1;
        await gate.promise;
        return null;
      },
    });
    const responses = await Promise.all(Array.from({ length: 10 }, () => fetch(`${api.url}/orders`)));
    expect(responses.map((r) => r.status)).toEqual(Array(10).fill(401));
    expect(await responses[0]?.json()).toEqual({ error: "invalid_token", message: "The access token is not valid." });
    expect(refreshes).toBe(1);
    expect(api.received).toHaveLength(10);
  });

  it("a refresh that fails rejects every request refused before it ended with the same error; a later request refreshes again", async () => {
    const cause = new Error("the auth server is down");
    const gate = deferred<void>();
    let refreshes = 0;
    let refused = 0;
    api.state.handle = (req, res, body) => {
      if (req.headers.authorization !== `Bearer ${FRESH}` && ++refused === 10) gate.resolve();
      ordersHandler(() => FRESH)(req, res, body);
    };
    const fetch = createAuthFetch({
      origins: [api.url],
      getToken: () => PLANTED,
      refresh: async () => {
        refreshes += 1;
        if (refreshes === 1) {
          await gate.promise;
          throw cause;
        }
        return FRESH;
      },
    });
    const outcomes = await Promise.allSettled(Array.from({ length: 10 }, () => fetch(`${api.url}/orders`)));
    const errors = outcomes.map((o) => (o.status === "rejected" ? o.reason : o.value));
    expect(errors[0]).toBeInstanceOf(LatticegateError);
    for (const error of errors) expect(error).toBe(errors[0]);
    const error = errors[0] as LatticegateError;
    expect(error.code).toBe("ERR_CLIENT_REFRESH_FAILED");
    expect(error.kind).toBe("client");
    expect(error.cause).toBe(cause);
    expect(error.docs).toBe("https://latticegate.dev/docs/reference/errors#err_client_refresh_failed");
    expectSafeAdvice(error.message);
    expect(refreshes).toBe(1);
    expect(api.received).toHaveLength(10);
    // Not retried in a loop: the next request starts a fresh refresh.
    expect((await fetch(`${api.url}/orders`)).status).toBe(200);
    expect(refreshes).toBe(2);
  });

  it("refresh that resolves to something other than a token is a failure that does not show it", async () => {
    api.state.handle = ordersHandler(() => FRESH);
    for (const value of ["", "two words", "line\r\nX-Injected: 1", 42, {}, ["t"], `${PLANTED} `]) {
      api.received.length = 0;
      const { fetch } = client({ refresh: async () => value as string });
      const error = await rejects(fetch(`${api.url}/orders`), "ERR_CLIENT_REFRESH_FAILED");
      expectNoToken(error);
      expect(error.message).not.toContain("X-Injected");
      expect(api.received).toHaveLength(1);
    }
  });

  it("getToken returning null sends the request without a token, and its 401 is not refreshed", async () => {
    const { fetch, calls } = client({}, () => null);
    const response = await fetch(`${api.url}/orders`);
    expect(response.status).toBe(401);
    expect(api.received[0]?.authorization).toBeNull();
    expect(calls.refresh).toBe(0);
    // Even a 401 invalid_token: no token was sent, so none can be refreshed.
    api.state.handle = (_req, res) => res.writeHead(401, { "www-authenticate": 'Bearer error="invalid_token"' }).end();
    const undefinedToken = client({}, () => undefined as unknown as null);
    expect((await undefinedToken.fetch(`${api.url}/orders`)).status).toBe(401);
    expect(undefinedToken.calls.refresh).toBe(0);
  });

  it("getToken and refresh may be async", async () => {
    api.state.handle = ordersHandler(() => FRESH);
    const fetch = createAuthFetch({
      origins: [api.url],
      getToken: async () => {
        await new Promise((resolve) => setTimeout(resolve, 5));
        return PLANTED;
      },
      refresh: async () => {
        await new Promise((resolve) => setTimeout(resolve, 5));
        return FRESH;
      },
    });
    expect((await fetch(`${api.url}/orders`)).status).toBe(200);
  });

  it("getToken that fails rejects with ERR_CLIENT_TOKEN_FAILED, sends nothing, and is called again only by the next request", async () => {
    const cause = new Error("storage unavailable");
    let calls = 0;
    const fetch = createAuthFetch({
      origins: [api.url],
      getToken: () => {
        calls += 1;
        throw cause;
      },
      refresh: () => FRESH,
    });
    const error = await rejects(fetch(`${api.url}/orders`), "ERR_CLIENT_TOKEN_FAILED");
    expect(error.cause).toBe(cause);
    expect(error.kind).toBe("client");
    expect(calls).toBe(1);
    expect(api.received).toHaveLength(0);
    const asynchronous = createAuthFetch({ origins: [api.url], getToken: async () => Promise.reject(cause) });
    expect((await rejects(asynchronous(`${api.url}/orders`), "ERR_CLIENT_TOKEN_FAILED")).cause).toBe(cause);
    await rejects(fetch(`${api.url}/orders`), "ERR_CLIENT_TOKEN_FAILED");
    expect(calls).toBe(2);
  });

  it("getToken that returns something other than a token is refused, without showing it", async () => {
    for (const value of ["", "has space", "crlf\r\nX-Injected: 1", "tab\t", "ünïcode", "a=b", 42, {}, true]) {
      const { fetch } = client({}, () => value as string);
      const error = await rejects(fetch(`${api.url}/orders`), "ERR_CLIENT_TOKEN_FAILED");
      expect(error.message).not.toContain(String(value).trim() || "\0");
    }
    expect(api.received).toHaveLength(0);
  });
});

describe("abort signals", () => {
  it("an aborted waiter rejects with its reason; the shared refresh goes on for the others", async () => {
    const gate = deferred<void>();
    let refused = 0;
    api.state.handle = (req, res, body) => {
      if (req.headers.authorization === `Bearer ${PLANTED}` && ++refused === 10) gate.resolve();
      ordersHandler(() => FRESH)(req, res, body);
    };
    const finish = deferred<string>();
    let refreshes = 0;
    const fetch = createAuthFetch({
      origins: [api.url],
      getToken: () => PLANTED,
      refresh: () => {
        refreshes += 1;
        return finish.promise;
      },
    });
    const controller = new AbortController();
    const requests = Array.from({ length: 10 }, (_, i) =>
      fetch(`${api.url}/orders?i=${i}`, i === 3 ? { signal: controller.signal } : {}),
    );
    await gate.promise;
    await vi.waitFor(() => expect(refreshes).toBe(1));
    controller.abort();
    const aborted = await failure(requests[3] as Promise<Response>);
    expect((aborted as Error).name).toBe("AbortError");
    finish.resolve(FRESH);
    const rest = await Promise.all(requests.filter((_, i) => i !== 3));
    expect(rest.map((r) => r.status)).toEqual(Array(9).fill(200));
    expect(refreshes).toBe(1);
    expect(api.received.filter((r) => r.authorization === `Bearer ${FRESH}`)).toHaveLength(9);
  });

  it("an aborted signal rejects before anything is sent; abort during getToken rejects too", async () => {
    const { fetch, calls } = client();
    const reason = new Error("stop");
    expect(await failure(fetch(`${api.url}/orders`, { signal: AbortSignal.abort(reason) }))).toBe(reason);
    expect(calls.getToken).toBe(0);
    const slow = deferred<string>();
    const controller = new AbortController();
    const waiting = createAuthFetch({ origins: [api.url], getToken: () => slow.promise })(`${api.url}/orders`, {
      signal: controller.signal,
    });
    controller.abort(reason);
    expect(await failure(waiting)).toBe(reason);
    slow.resolve(PLANTED);
    expect(api.received).toHaveLength(0);
  });

  it("an abort while the request is in flight rejects as fetch does", async () => {
    const never = deferred<void>();
    api.state.handle = async (_req, res) => {
      await never.promise;
      res.end();
    };
    const { fetch } = client();
    const controller = new AbortController();
    const pending = fetch(`${api.url}/orders`, { signal: controller.signal });
    await vi.waitFor(() => expect(api.received).toHaveLength(1));
    controller.abort();
    expect(((await failure(pending)) as Error).name).toBe("AbortError");
    never.resolve();
  });
});

describe("request bodies", () => {
  const refuseFirst = (): Handler => (req, res, body) => ordersHandler(() => FRESH)(req, res, body);

  it("a body is sent again after the refresh, byte for byte, with its headers", async () => {
    api.state.handle = refuseFirst();
    const { fetch } = client();
    const bodies: [BodyInit, string | null][] = [
      ['{"item":"widget"}', "text/plain;charset=UTF-8"],
      [new URLSearchParams({ a: "1", b: "two words" }), "application/x-www-form-urlencoded;charset=UTF-8"],
      [new Blob([new Uint8Array([0, 1, 2, 255])], { type: "application/octet-stream" }), "application/octet-stream"],
      [new Uint8Array([9, 8, 7]), null],
    ];
    for (const [body, contentType] of bodies) {
      api.received.length = 0;
      const response = await fetch(`${api.url}/orders`, { method: "POST", body });
      expect(response.status).toBe(200);
      expect(api.received).toHaveLength(2);
      const [first, again] = api.received;
      expect(again?.body.equals(first?.body ?? Buffer.alloc(1))).toBe(true);
      expect(first?.contentType).toBe(contentType);
      expect(again?.contentType).toBe(contentType);
      expect(again?.authorization).toBe(`Bearer ${FRESH}`);
    }
  });

  it("a multipart body is sent again with the boundary its Content-Type names", async () => {
    api.state.handle = refuseFirst();
    const { fetch } = client();
    const form = new FormData();
    form.append("name", "widget");
    form.append("file", new Blob(["file contents"]), "a.txt");
    expect((await fetch(`${api.url}/upload`, { method: "PUT", body: form })).status).toBe(200);
    const [first, again] = api.received;
    expect(again?.contentType).toBe(first?.contentType);
    const boundary = /boundary=(.+)$/.exec(again?.contentType ?? "")?.[1] ?? "none";
    expect(again?.body.toString()).toContain(`--${boundary}`);
    expect(again?.body.equals(first?.body ?? Buffer.alloc(0))).toBe(true);
  });

  it("a stream body, and the body of a Request object, are kept up to the limit and sent again", async () => {
    api.state.handle = refuseFirst();
    const { fetch } = client();
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("chunk one, "));
        controller.enqueue(new TextEncoder().encode("chunk two"));
        controller.close();
      },
    });
    const init = { method: "POST", body: stream, duplex: "half" } as RequestInit;
    expect((await fetch(`${api.url}/stream`, init)).status).toBe(200);
    expect(api.received.map((r) => r.body.toString())).toEqual(["chunk one, chunk two", "chunk one, chunk two"]);
    api.received.length = 0;
    const request = new Request(`${api.url}/request`, { method: "PATCH", body: "from a Request" });
    expect((await fetch(request)).status).toBe(200);
    expect(api.received.map((r) => [r.method, r.body.toString()])).toEqual([
      ["PATCH", "from a Request"],
      ["PATCH", "from a Request"],
    ]);
  });

  it("a body over maxReplayBytes is sent once; after the refresh the request rejects with ERR_CLIENT_BODY_NOT_REPLAYABLE", async () => {
    api.state.handle = refuseFirst();
    let current = PLANTED;
    const fetch = createAuthFetch({
      origins: [api.url],
      getToken: () => current,
      refresh: async () => {
        current = FRESH;
        return FRESH;
      },
      maxReplayBytes: 16,
    });
    const big = "x".repeat(64);
    const error = await rejects(
      fetch(`${api.url}/orders`, { method: "POST", body: big }),
      "ERR_CLIENT_BODY_NOT_REPLAYABLE",
    );
    expect(error.kind).toBe("client");
    expect(error.message).toContain("maxReplayBytes (16)");
    expectNoToken(error);
    expect(api.received).toHaveLength(1);
    expect(api.received[0]?.body.toString()).toBe(big);
    // The new token is in place: sending the request again works.
    expect((await fetch(`${api.url}/orders`, { method: "POST", body: big })).status).toBe(200);
    // A stream over the limit: the same; it is read no further than the limit for the copy.
    api.received.length = 0;
    current = PLANTED;
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        for (let i = 0; i < 10; i++) controller.enqueue(new Uint8Array(10).fill(i));
        controller.close();
      },
    });
    await rejects(
      fetch(`${api.url}/orders`, { method: "POST", body: stream, duplex: "half" } as RequestInit),
      "ERR_CLIENT_BODY_NOT_REPLAYABLE",
    );
    expect(api.received).toHaveLength(1);
    expect(api.received[0]?.body.length).toBe(100);
  });

  it("maxReplayBytes: 0 keeps no body, and an empty body still replays", async () => {
    api.state.handle = refuseFirst();
    const { fetch } = client({ maxReplayBytes: 0 });
    await rejects(fetch(`${api.url}/orders`, { method: "POST", body: "x" }), "ERR_CLIENT_BODY_NOT_REPLAYABLE");
    api.received.length = 0;
    const second = client({ maxReplayBytes: 0 });
    expect((await second.fetch(`${api.url}/orders`, { method: "POST", body: "" })).status).toBe(200);
    expect((await second.fetch(`${api.url}/orders`, { method: "DELETE" })).status).toBe(200);
  });

  it("a 307 that must send a body over the limit again is refused", async () => {
    api.state.handle = (req, res) => {
      if (req.url === "/start") res.writeHead(307, { location: "/target" }).end();
      else res.end("done");
    };
    const { fetch } = client({ maxReplayBytes: 4 });
    await rejects(fetch(`${api.url}/start`, { method: "POST", body: "too long" }), "ERR_CLIENT_BODY_NOT_REPLAYABLE");
    expect(api.received).toHaveLength(1);
  });
});

describe("against latticegate/auth", () => {
  it("an expired token is refreshed once and the request succeeds; the server's codes read as typed values", async () => {
    const issuer = await createTestIssuer({ audience: "orders-api" });
    const auth = createAuthenticator({ ...issuer.authenticatorOptions(), scopes: ["orders:read"] });
    api.state.handle = async (req, res) => {
      try {
        const result = await auth.authenticate(req);
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ user: result.claims.sub }));
      } catch (error) {
        const { status, headers, body } = auth.failure(error);
        res.writeHead(status, { ...headers, "content-type": "application/json" }).end(JSON.stringify(body));
      }
    };
    const claims = { sub: "user-123", scope: "orders:read" };
    let token = await issuer.tokenFor(claims, { expired: true });
    let refreshes = 0;
    const fetch = createAuthFetch({
      origins: [api.url],
      getToken: () => token,
      refresh: async () => {
        refreshes += 1;
        token = await issuer.tokenFor(claims);
        return token;
      },
    });
    const response = await fetch(`${api.url}/api/orders`);
    expect(await response.json()).toEqual({ user: "user-123" });
    expect(refreshes).toBe(1);
    // The other answers of latticegate/auth, read back.
    const noScope = await issuer.tokenFor({ sub: "user-123" });
    const refusal = await readAuthFailure(
      await createAuthFetch({ origins: [api.url], getToken: () => noScope })(`${api.url}/api/orders`),
    );
    expect(refusal).toEqual({
      status: 403,
      error: "insufficient_scope",
      message: "The access token does not allow this request.",
      scopes: ["orders:read"],
      retryAfter: null,
      challenge: { error: "insufficient_scope", scope: "orders:read" },
    });
    expect(await readAuthFailure(await fetch(`${api.url}/api/orders`))).toBeNull(); // 200: not a refusal
    const anonymous = await readAuthFailure(
      await createAuthFetch({ origins: [api.url], getToken: () => null })(`${api.url}/api/orders`),
    );
    expect(anonymous).toMatchObject({ status: 401, error: "unauthorized", challenge: {} });
  });
});

describe("readAuthFailure", () => {
  const auth = createAuthenticator({ issuer: "https://id.example.com", audience: "orders-api", keys: "{}" });
  const answer = (code: Parameters<typeof make>[0]) => {
    const { status, headers, body } = auth.failure(make(code));
    return new Response(JSON.stringify(body), { status, headers: { ...headers, "content-type": "application/json" } });
  };
  function make(code: "ERR_BEARER_MISSING" | "ERR_BEARER_MALFORMED" | "ERR_JWT_EXPIRED" | "ERR_JWKS_UNAVAILABLE") {
    const kind = { ERR_BEARER_MISSING: "request", ERR_BEARER_MALFORMED: "request", ERR_JWT_EXPIRED: "policy" } as const;
    return new LatticegateError(code, "x", code === "ERR_JWKS_UNAVAILABLE" ? "unavailable" : kind[code]);
  }

  it("reads each answer of latticegate/auth into its code", async () => {
    expect(await readAuthFailure(answer("ERR_BEARER_MISSING"))).toEqual({
      status: 401,
      error: "unauthorized",
      message: "Authentication required.",
      scopes: [],
      retryAfter: null,
      challenge: {},
    });
    expect(await readAuthFailure(answer("ERR_BEARER_MALFORMED"))).toMatchObject({
      status: 400,
      error: "invalid_request",
      challenge: { error: "invalid_request" },
    });
    expect(await readAuthFailure(answer("ERR_JWT_EXPIRED"))).toMatchObject({
      status: 401,
      error: "invalid_token",
      message: "The access token is not valid.",
    });
    expect(await readAuthFailure(answer("ERR_JWKS_UNAVAILABLE"))).toMatchObject({
      status: 503,
      error: "temporarily_unavailable",
      retryAfter: 30,
      challenge: null,
    });
    const internal = auth.failure(new Error("bug"));
    expect(
      await readAuthFailure(
        new Response(JSON.stringify(internal.body), { status: 500, headers: { "content-type": "application/json" } }),
      ),
    ).toMatchObject({ status: 500, error: "server_error", message: "Internal error." });
  });

  it("never throws on bodies that are not latticegate's, and leaves the body readable", async () => {
    const cases: [BodyInit | null, Record<string, string>][] = [
      ["<html>502 Bad Gateway</html>", { "content-type": "text/html" }],
      ['{"error":"invalid_token","message":"x"}', { "content-type": "text/plain" }],
      ["[1,2]", { "content-type": "application/json" }],
      ['{"error":7,"message":"x"}', { "content-type": "application/json" }],
      ['{"error":"invalid_token"}', { "content-type": "application/json" }],
      ["{not json", { "content-type": "application/json" }],
      [new Uint8Array([0x7b, 0xff, 0x7d]), { "content-type": "application/json" }],
      [`{"error":"invalid_token","message":"${"m".repeat(9000)}"}`, { "content-type": "application/json" }],
      [null, { "content-type": "application/json" }],
    ];
    for (const [body, headers] of cases) {
      const response = new Response(body, { status: 401, headers });
      const info = await readAuthFailure(response);
      expect(info?.message, String(body)).toBeNull();
      expect(info?.status).toBe(401);
      if (body !== null) expect((await response.arrayBuffer()).byteLength).toBeGreaterThan(0);
    }
    // A body already read: no message, no throw.
    const used = new Response('{"error":"invalid_token","message":"m"}', {
      status: 401,
      headers: { "content-type": "application/json" },
    });
    await used.text();
    expect((await readAuthFailure(used))?.message).toBeNull();
    // Problem JSON, and control characters removed from the message.
    const problem = new Response(JSON.stringify({ error: "invalid_request", message: "bad\u0000\u001b[31m request" }), {
      status: 400,
      headers: { "content-type": "application/problem+json; charset=utf-8" },
    });
    expect(await readAuthFailure(problem)).toMatchObject({ error: "invalid_request", message: "bad[31m request" });
  });

  it("keeps unknown codes out of error, and reads Retry-After as seconds", async () => {
    const custom = new Response(JSON.stringify({ error: "custom", message: "m" }), {
      status: 418,
      headers: { "content-type": "application/json", "www-authenticate": 'Bearer error="custom_error"' },
    });
    expect(await readAuthFailure(custom)).toMatchObject({
      error: null,
      message: "m",
      challenge: { error: "custom_error" },
    });
    const inFuture = new Date(Date.now() + 120_000).toUTCString();
    const dated = await readAuthFailure(new Response(null, { status: 503, headers: { "retry-after": inFuture } }));
    expect(dated?.retryAfter).toBeGreaterThan(100);
    expect(dated?.retryAfter).toBeLessThanOrEqual(120);
    expect(
      (await readAuthFailure(new Response(null, { status: 503, headers: { "retry-after": "soon" } })))?.retryAfter,
    ).toBeNull();
    expect(await readAuthFailure(new Response("ok"))).toBeNull();
    expect(await readAuthFailure(new Response(null, { status: 302 }))).toBeNull();
  });

  it("refuses something that is not a Response", async () => {
    for (const value of [undefined, null, "401", { status: 401 }]) {
      await rejects(readAuthFailure(value as unknown as Response), "ERR_INVALID_ARGUMENT");
    }
  });
});

describe("the token never leaks", () => {
  it("is in no error of the client, and in nothing it returns", async () => {
    const errors: unknown[] = [];
    const capture = async (promise: Promise<unknown>) => errors.push(await failure(promise));
    const { fetch } = client({ maxReplayBytes: 1 });
    api.state.handle = (req, res) => {
      if (req.url === "/out") res.writeHead(302, { location: `${other.url}/x` }).end();
      else ordersHandler(() => "never")(req, res, Buffer.alloc(0));
    };
    await capture(fetch(`${api.url}/out`));
    await capture(fetch(`${api.url}/orders`, { method: "POST", body: "too long" }));
    await capture(fetch(`${api.url}/orders`, { headers: { authorization: `Bearer ${PLANTED}` } }));
    await capture(client({ refresh: () => Promise.reject(new Error("down")) }).fetch(`${api.url}/orders`));
    await capture(client({}, () => `${PLANTED} x`).fetch(`${api.url}/orders`));
    expect(errors).toHaveLength(5);
    for (const error of errors) {
      expect(error).toBeInstanceOf(LatticegateError);
      expectNoToken(error);
      expectSafeAdvice((error as Error).message);
    }
    expect(Object.keys(fetch)).toEqual([]);
  });
});
