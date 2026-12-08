---
title: "ADR 0010: A client fetch in the npm package — latticegate/client attaches the token to listed origins and refreshes it once"
status: proposed
date: 2026-12-08
---

# ADR 0010: A client `fetch` in the npm package, `latticegate/client`

## Context

Everything in the kit so far is for the server: it issues tokens, verifies
them and answers refusals. The other half of every integration, the code
that calls a protected API, is written by hand in each project: attach the
access token, notice a 401, get a new token once rather than once per
concurrent request, send the request again, and give up cleanly. It is the
same thirty lines everywhere, and the place where refresh storms and tokens
sent to the wrong origin come from (issue 42). Nothing in those lines is
specific to post-quantum tokens.

The maintainer accepted the proposal. Five questions had to be settled:

1. **Where it lives**, and what it may load.
2. **Where the token may go**, and what happens to a request that already
   carries an `Authorization` header.
3. **Redirects**, which runtimes treat differently.
4. **Refresh**: when, how often, and what happens to requests that cannot
   be sent again.
5. **Errors**, and keeping the token out of them.

## Decision

### 1. A subpath of the same package, with no dependency and no WebAssembly

`latticegate/client` exports `createAuthFetch(options)`, which returns a
function with the signature of `fetch`, and `readAuthFailure(response)`.
It is a subpath of the `latticegate` package, as the rest of the kit is,
not a package of its own: one version, one changelog, and the error codes
of one `ErrorCode` type.

It imports only the package's error class (`dist/client.js` and
`dist/errors.js`): not the root entry, not `#platform`, not the
WebAssembly module or its glue, and no cryptography. A browser bundle that
imports only `latticegate/client` contains no `.wasm` file and none of the
module's code; `scripts/test-exports.mjs` checks its import graph and builds
such an app with Vite to check the bundle, and `scripts/size.mjs` prints its
size. It uses only `fetch`, `Request`, `Response`, `Headers`, `URL` and
`AbortSignal`, so it runs in browsers, Node.js 20 or later, Deno, Bun and
Cloudflare Workers; the export checks run it in Node.js, Deno and Bun,
`scripts/test-browser.mjs` in Chrome without a bundler, and
`scripts/test-workerd.mjs` in workerd. The members of a `Request` that a
runtime may leave out (`mode`, `cache`, `credentials`, `referrer` and the
like) are read guarded and passed on only when they differ from the default.

`createAuthFetch` only checks its options, so it is synchronous: a mistake
fails at start-up (`ERR_CONFIGURATION`), as `createAuthenticator` does.

### 2. The token goes to the listed origins, exactly, and nowhere else

`origins` is required: a list of exact origins (scheme, host and port), as
strings or `URL`s, compared as the URL parser serialises them (so
`https://API.example.com:443` is `https://api.example.com`). There are no
wildcards, no suffix or prefix matching, no paths (an origin with a path is
refused with the origin to write, since the token goes to the whole origin),
and no default: not even the page's own origin, which on a page served from
a CDN is rarely the API. `http:` is refused when the client is created,
except for `localhost`, `127.0.0.0/8` and `[::1]`, the loopback rule of
`latticegate/jwks`; there is no option to allow more.

The origin checked is the one `fetch` uses: the client builds the `Request`
from the caller's input first (resolving a relative URL against the page, as
`fetch` does, and refusing a URL with a user name or password, as `fetch`
does) and sends that very `Request`, so what is checked is what is sent. A
request to any other origin is passed to `fetch` unchanged, and `getToken`
is not called for it.

**A request to a listed origin that already has an `Authorization` header is
refused** (`ERR_INVALID_ARGUMENT`, nothing sent), always: the client never
replaces a header the caller set, and never sends one it did not set to an
origin it manages. The rule is the factory's, decided once, not guessed per
request from the header's value. A request to an origin that is not listed
keeps its own header, since it passes unchanged. A request in mode `no-cors`
to a listed origin is refused too: the browser would drop the header.

### 3. Redirects: the client follows them itself, only to listed origins

A request that carries the token is sent with `redirect: "manual"`. No
runtime is relied on to strip `Authorization` on a cross-origin redirect
(they differ, and a custom `fetch` may not); the client sees every redirect
and decides:

- to a listed origin: followed by the client, with the token, at most **5**
  times (the cap of `latticegate/jwks`); 301 and 302 after a `POST`, and 303,
  become a `GET` without the body and its headers, as in Fetch's
  "HTTP-redirect fetch"; 307 and 308 send the body again (rule 4);
- to an origin that is not listed: **refused**
  (`ERR_CLIENT_REDIRECT_REFUSED`), not followed without the token. Nothing is
  sent to the target: neither the token nor the request, its body or its
  other headers. A caller that trusts the target passes `redirect: "manual"`,
  gets the 3xx response and fetches the `Location` itself;
- a sixth redirect, a `Location` that is not http(s) or holds credentials,
  and any redirect of a request made with `redirect: "error"`: refused;
- in a browser, a manual redirect is an opaque response that hides its
  target, so every redirect of a request with the token is refused there.

`redirect: "manual"` from the caller returns the 3xx response as it is.

The tests run a server on the listed origin that redirects to a second
server on another origin, which records everything it receives: with the
runtime's `fetch` and with a `fetch` written to forward `Authorization` on
redirects (which it does, as the test shows first), the second server
receives nothing, for 301, 302, 303, 307 and 308.

### 4. Refresh once, retry once

Only a **401 whose `WWW-Authenticate` has a `Bearer` challenge with
`error="invalid_token"`** calls `refresh`. The header is parsed as RFC 9110,
Section 11.6.1 writes it: several challenges (and several header fields)
separated by commas, a `token68` or parameters, values as tokens or quoted
strings with `\` escapes and commas inside, schemes and parameter names
compared case-insensitively, the value `invalid_token` exactly; a parameter
given twice counts as absent; one pass, linear in the length, read up to
8,192 characters. A 401 without that challenge, a 403 (`insufficient_scope`),
a 400 and a 503 are returned without a refresh, and so is every answer to a
request sent without a token.

`refresh` is called **once for every request refused while it runs**; each is
sent again **once** with the token it resolved to, and its answer, a second
401 included, is returned as it is: never a loop. A request that took its
token before a refresh ended and is refused after it takes that refresh's
outcome (its token, the end of the session, or its error) and starts no
other, so a burst of requests refused one after another costs one refresh.
A request sent after a refresh ended starts a new one if it is refused.

- **`getToken` may return a token or `null`/`undefined`.** `null` means
  there is no token: **the request is sent without one** and its 401 is
  returned as it is (`refresh` is not called, since no token was refused).
  This keeps "no session" apart from "expired token", sends public requests
  as they are, and leaves an app that wants to obtain a token first free to
  do it in `getToken`, which may be async.
- **`refresh` resolves to the new token, or to `null`** when there is none
  (the session is over): each waiting request then gets its 401 back, which
  the app handles as it handles signing out.
- **Failures.** `getToken` or `refresh` throwing or rejecting, or giving
  something other than a bearer token (RFC 6750, Section 2.1 characters,
  which also keeps CR, LF and spaces out of the header), rejects with
  `ERR_CLIENT_TOKEN_FAILED` or `ERR_CLIENT_REFRESH_FAILED`, the original
  error as `cause`. A refresh that fails rejects every request refused before
  it ended with **the same error object**, and none is sent again; neither
  is retried.
- **Abort.** The request's `signal` is honoured while waiting for
  `getToken`, the refresh and the body, as `fetch` honours it; an aborted
  request rejects with the signal's reason. The refresh is shared, so an
  aborted waiter does not cancel it for the others.
- **Bodies.** A request with a body is cloned before it is sent, and the
  clone is read alongside the send, **up to `maxReplayBytes` (default
  1 MiB)**: then it is cancelled, so memory stays bounded whatever the body
  (a stream, a file, the body of a `Request` object). Within the limit, the
  body is sent again as those bytes with the same headers (a multipart body
  keeps the boundary its `Content-Type` names). Over the limit, a request
  that must be sent again rejects with `ERR_CLIENT_BODY_NOT_REPLAYABLE`
  rather than send an empty or partial body; after a refresh, that happens
  once the new token is in place, so sending the request again works. The
  first send is the caller's own body, unchanged: a body Chrome would send in
  one piece is not turned into a stream, which Chrome refuses over HTTP/1.1
  (the browser test sends `POST`s again over HTTP/1.1).

### 5. Typed errors, and no token in them

The client's own failures have stable codes of a new kind, `client`:
`ERR_CLIENT_TOKEN_FAILED`, `ERR_CLIENT_REFRESH_FAILED`,
`ERR_CLIENT_BODY_NOT_REPLAYABLE` and `ERR_CLIENT_REDIRECT_REFUSED`.
Configuration mistakes are `ERR_CONFIGURATION`, and a request the caller
built wrongly (its own `Authorization` header, `no-cors`) is
`ERR_INVALID_ARGUMENT`, as everywhere else in the package; network errors,
aborts and URLs `fetch` itself refuses reject as `fetch` rejects. Each code
is in [docs/errors.md](../errors.md).

`readAuthFailure(response)` reads what `latticegate/auth` answers (its JSON
body `{ "error", "message" }`, the `Bearer` challenge, `Retry-After`) into
`{ status, error, message, scopes, retryAfter, challenge }`, `error` being
one of the codes the server sends (`unauthorized`, `invalid_request`,
`invalid_token`, `insufficient_scope`, `temporarily_unavailable`,
`server_error`) or `null`. It never throws because of the body: a body that
is not latticegate's (HTML, other JSON, more than 8 KiB, invalid UTF-8,
already read) leaves `message` `null`. It reads a clone, so the caller can
still read the body.

**The token never leaks into errors, logs or `toString`.** No message
contains it (a value `getToken` or `refresh` gave is described by its type,
never shown), no property of an error holds it, the client logs nothing, and
the function it returns is frozen, with no property but `name` and `length`.
The tests check every error they produce, and the console.

## Alternatives considered

| Option | Why not |
| --- | --- |
| A package of its own (`latticegate-client`) | A second version and changelog for thirty lines, and its error codes outside the package's `ErrorCode`. The subpath already loads nothing else. |
| The page's origin by default, or suffix matching (`*.example.com`) | The page's origin is often a CDN, not the API; a suffix lets any subdomain, including one taken over, receive the token. An explicit list is one line. |
| Overwrite a caller's `Authorization` header, or keep it | Overwriting hides a bug; keeping it sends a credential the client did not set to an origin it manages. Refusing says which. |
| `redirect: "follow"` and the runtime's stripping of `Authorization` | Runtimes differ, and a custom `fetch` may forward the header; the test's forwarding `fetch` does. |
| Follow a redirect to another origin without the token | It still sends the request, its body and its other headers somewhere nobody listed. The caller who wants it uses `redirect: "manual"`. |
| `redirect: "error"` for every request with the token | Breaks harmless same-origin redirects (a trailing slash, http to https on a listed origin) outside browsers. |
| Refresh before sending when `getToken` returns `null` | Turns every request of a signed-out user into a refresh call; `getToken` may obtain a token itself if the app wants that. |
| Refresh on any 401 | A 401 without `invalid_token` means no or another credential; refreshing would hide a missing sign-in and call the refresh endpoint for every anonymous request. |
| Keep every body in memory | An upload of any size would be held twice. A stated limit, and a typed error past it, keep memory bounded and the failure explicit. |
| A retry count option | One retry after a refresh is all a refresh can fix; more is a loop with extra steps. |
| Helpers for TanStack Query (`queryFn`) or route loaders | Out of scope for now; the issue says they could follow, over this function. |

## Consequences

- A new public subpath, `latticegate/client`, and a new error kind,
  `client`, with four codes: API from 0.2.0 ([versioning.md](../versioning.md)),
  including the rules above (which origins get the token, which redirects
  are followed, when `refresh` is called).
- The package now has code that runs in browsers as a matter of course. It
  stays free of the WebAssembly module; the export checks fail if its import
  graph grows beyond the error class, and the browser test runs it in
  Chrome.
- TypeScript only: the Rust crates have no client ([parity.md](../parity.md)).
- The TanStack Start example keeps the token on the server, so it uses the
  client where the token is, in the backend-for-frontend's call to the
  orders service, not in the page.
- `scripts/mutate-kit.mjs` breaks the lines that keep the token in place
  (the origin check, its order, the redirect mode and target check, the
  redirect cap, the challenge check, the shared refresh, the single retry,
  the replay limit), and a test fails for each.
