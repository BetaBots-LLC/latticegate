// latticegate/jwks: the remote JWK Set. Every rule of the module
// documentation, attacked: concurrent cold starts, floods of made-up key
// IDs, rotations, failing and hanging issuers, oversized and wrong
// documents, private keys, redirects, plain http. Time is an injected clock
// (and vitest's fake timers for the fetch timeout); nothing sleeps.

import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { gzipSync } from "node:zlib";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createIssuer } from "../dist/issuer.js";
import { createRemoteJwkSet, MAX_JWKS_BYTES, MAX_JWKS_KEYS } from "../dist/jwks.js";
import { jwk, jwt, LatticegateError } from "../dist/node.js";
import {
  AUDIENCE,
  clock,
  deferred,
  fakeEndpoint,
  fixture,
  ISSUER,
  JWKS_URL,
  rejects,
  unknownKidToken,
} from "./kit-helpers.js";

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const json = (body: unknown, init: ResponseInit = {}) =>
  new Response(typeof body === "string" ? body : JSON.stringify(body), { status: 200, ...init });

/** A set that a fake endpoint can serve, from public JWKs plus anything else. */
const setOf = (...keys: unknown[]) => ({ keys });

describe("one fetch, shared", () => {
  it("20 concurrent cold requests make exactly one fetch, and all verify", async () => {
    const f = await fixture();
    const gate = deferred<void>();
    const serve = () => f.issuer.jwksResponse();
    f.endpoint.answer = async () => {
      await gate.promise; // the fetch is still in flight while all 20 arrive
      return serve();
    };
    const token = await f.issuer.sign({ sub: "alice" });
    const pending = Array.from({ length: 20 }, () => f.verify(token));
    await Promise.resolve();
    expect(f.endpoint.calls).toBe(1);
    gate.resolve();
    const results = await Promise.all(pending);
    expect(results.map((r) => r.claims.sub)).toEqual(Array(20).fill("alice"));
    expect(f.endpoint.calls).toBe(1);
  });

  it("later requests use the cache while it is fresh", async () => {
    const f = await fixture();
    const token = await f.issuer.sign({ sub: "alice" });
    await f.verify(token);
    for (let i = 0; i < 10; i++) {
      f.time.advance(20);
      await f.verify(token);
    }
    expect(f.endpoint.calls).toBe(1); // 200 s: still inside maxAge (300 s) and before the early refresh (240 s)
  });

  it("current() exposes the validated, frozen set", async () => {
    const f = await fixture();
    const set = await f.keys.current();
    expect(set.keys).toEqual([f.issuer.publicKey]);
    expect(Object.isFrozen(set)).toBe(true);
    expect(Object.isFrozen(set.keys)).toBe(true);
    expect(f.keys.url).toBe(JWKS_URL);
    expect(f.keys.cooldown).toBe(30);
  });
});

describe("unknown key IDs: at most one fetch per cool-down", () => {
  it("a flood of made-up kids inside and after the cool-down", async () => {
    const f = await fixture();
    const valid = await f.issuer.sign({ sub: "alice" });
    await f.verify(valid);
    expect(f.endpoint.calls).toBe(1);

    const forged = await Promise.all(Array.from({ length: 20 }, () => unknownKidToken()));
    // 20 concurrent tokens with 20 different unknown kids: one refetch, shared.
    const first = await Promise.allSettled(forged.map((t) => f.verify(t)));
    expect(f.endpoint.calls).toBe(2);
    for (const r of first) expect((r as PromiseRejectedResult).reason.code).toBe("ERR_JWT_KEY_NOT_FOUND");

    // Inside the cool-down: no fetch at all, however many arrive.
    for (const step of [1, 5, 10, 13]) {
      f.time.advance(step);
      await Promise.allSettled(forged.map((t) => f.verify(t)));
    }
    expect(f.endpoint.calls).toBe(2);

    // After it: exactly one more.
    f.time.advance(2);
    const after = await Promise.allSettled(forged.map((t) => f.verify(t)));
    expect(f.endpoint.calls).toBe(3);
    for (const r of after) expect((r as PromiseRejectedResult).reason.code).toBe("ERR_JWT_KEY_NOT_FOUND");

    // Genuine tokens were never affected.
    expect((await f.verify(valid)).claims.sub).toBe("alice");
    expect(f.endpoint.calls).toBe(3);
  });

  it("tokens of another issuer or algorithm never cause a fetch (refused before key selection)", async () => {
    const f = await fixture();
    await f.keys.current();
    const otherIssuer = await jwt.sign({ iss: "https://evil.example", aud: AUDIENCE }, await jwk.generate());
    await rejects(f.verify(otherIssuer), "ERR_JWT_UNKNOWN_ISSUER");
    const narrow = jwt.verify(await unknownKidToken("ML-DSA-87"), f.keys, {
      algorithms: ["ML-DSA-65"],
      issuer: ISSUER,
      audience: AUDIENCE,
    });
    await rejects(narrow, "ERR_JWT_ALGORITHM_NOT_ALLOWED");
    expect(f.endpoint.calls).toBe(1);
  });

  it("picks up a rotated key with one refetch; tokens of the old key keep verifying", async () => {
    const f = await fixture();
    const old = await f.issuer.sign({ sub: "alice" });
    await f.verify(old);
    const nextKey = await jwk.generate("ML-DSA-65");
    f.serve(
      await createIssuer({
        issuer: ISSUER,
        key: nextKey,
        audience: AUDIENCE,
        previousKeys: [f.issuer.publicKey],
      }),
    );
    const rotated = await f.issuer.sign({ sub: "bob" });
    const verified = await f.verify(rotated);
    expect(verified.keyId).toBe(nextKey.kid);
    expect(f.endpoint.calls).toBe(2);
    expect((await f.verify(old)).claims.sub).toBe("alice");
    expect(f.endpoint.calls).toBe(2);
  });

  it("20 concurrent tokens of a just-rotated key all wait for the one refetch, and all verify", async () => {
    const f = await fixture();
    await f.verify(await f.issuer.sign({ sub: "alice" }));
    const nextKey = await jwk.generate();
    f.serve(
      await createIssuer({ issuer: ISSUER, key: nextKey, audience: AUDIENCE, previousKeys: [f.issuer.publicKey] }),
    );
    const gate = deferred<void>();
    f.endpoint.answer = async () => {
      await gate.promise; // the refetch is still in flight while all 20 arrive
      return f.issuer.jwksResponse();
    };
    const token = await f.issuer.sign({ sub: "bob" });
    const pending = Promise.all(Array.from({ length: 20 }, () => f.verify(token)));
    for (let i = 0; i < 20; i++) await Promise.resolve();
    gate.resolve();
    expect((await pending).map((r) => r.keyId)).toEqual(Array(20).fill(nextKey.kid));
    expect(f.endpoint.calls).toBe(2);
  });

  it("requests whose key is cached never wait behind someone else's refetch, and never get 503 while it cools down", async () => {
    const f = await fixture();
    const valid = await f.issuer.sign({ sub: "alice" });
    await f.verify(valid);
    const gate = deferred<Response>();
    f.endpoint.answer = () => gate.promise;
    const forged = f.verify(await unknownKidToken()).catch((error: unknown) => error);
    for (let i = 0; i < 100 && f.endpoint.calls < 2; i++) await new Promise((resolve) => setImmediate(resolve));
    expect(f.endpoint.calls).toBe(2); // the refetch is in flight, and hangs
    expect((await f.verify(valid)).claims.sub).toBe("alice"); // answered from the cache meanwhile
    gate.reject(new TypeError("fetch failed"));
    expect(((await forged) as LatticegateError).code).toBe("ERR_JWT_KEY_NOT_FOUND");
    f.time.advance(5); // cooling down after the failed refetch
    expect((await f.verify(valid)).claims.sub).toBe("alice");
    await rejects(f.verify(await unknownKidToken()), "ERR_JWT_KEY_NOT_FOUND");
    expect(f.endpoint.calls).toBe(2);
  });

  it("a successful scheduled fetch does not start a cool-down: a rotation right after it is picked up at once", async () => {
    const f = await fixture();
    await f.keys.current(); // the routine fetch
    const nextKey = await jwk.generate();
    f.serve(await createIssuer({ issuer: ISSUER, key: nextKey, audience: AUDIENCE }));
    f.time.advance(1);
    expect((await f.verify(await f.issuer.sign({ sub: "bob" }))).keyId).toBe(nextKey.kid);
    expect(f.endpoint.calls).toBe(2);
  });
});

describe("failures fail closed and are rate-limited", () => {
  it("a fetch that throws synchronously, or a body that fails, does not poison the shared attempt", async () => {
    const issuer = await createIssuer({ issuer: ISSUER, key: await jwk.generate(), audience: AUDIENCE });
    const time = clock();
    let calls = 0;
    const answers: (() => Response)[] = [
      () => {
        throw new Error("the custom fetch threw synchronously");
      },
      () =>
        new Response(
          new ReadableStream({
            pull(controller) {
              controller.error(new Error("connection reset while reading the body"));
            },
          }),
          { status: 200 },
        ),
    ];
    const keys = createRemoteJwkSet(JWKS_URL, {
      now: time.now,
      // Not async: a synchronous throw must still become a rejection.
      fetch: ((_url: string) => {
        calls += 1;
        const answer = answers[calls - 1];
        if (answer === undefined) return issuer.jwksResponse();
        return Promise.resolve(answer());
      }) as never,
    });
    const verify = async () =>
      jwt.verify(await issuer.sign({ sub: "alice" }), keys, {
        algorithms: ["ML-DSA-65"],
        issuer: ISSUER,
        audience: AUDIENCE,
      });
    for (const expected of [/threw synchronously/, /connection reset/]) {
      const results = await Promise.allSettled(Array.from({ length: 10 }, verify));
      for (const r of results) {
        expect(r.status).toBe("rejected");
        expect(((r as PromiseRejectedResult).reason as LatticegateError).message).toMatch(expected);
      }
      await rejects(verify(), "ERR_JWKS_UNAVAILABLE"); // cooling down, not hanging
      time.advance(31);
    }
    expect(calls).toBe(2);
    expect((await verify()).claims.sub).toBe("alice");
    expect(calls).toBe(3);
  });

  it("a refused refetch never replaces the good cached set; it is reported, and a fix is picked up after the cool-down", async () => {
    const reported: LatticegateError[] = [];
    const key = await jwk.generate();
    const good = await createIssuer({ issuer: ISSUER, key, audience: AUDIENCE });
    let serving: () => Promise<Response> = () => good.jwksResponse();
    const endpoint = fakeEndpoint(() => serving());
    const time = clock();
    const keys = createRemoteJwkSet(JWKS_URL, {
      fetch: endpoint.fetch,
      now: time.now,
      onError: (error) => {
        reported.push(error);
      },
    });
    const verify = (token: string) =>
      jwt.verify(token, keys, { algorithms: ["ML-DSA-65"], issuer: ISSUER, audience: AUDIENCE });
    const valid = await good.sign({ sub: "alice" });
    await verify(valid);

    // The issuer now publishes a second key under the same kid (and the next key).
    const next = await jwk.generate();
    const impostor = { ...(await jwk.toPublic(await jwk.generate())), kid: key.kid };
    serving = async () => json({ keys: [good.publicKey, impostor, await jwk.toPublic(next)] });
    const rotated = await jwt.sign({ iss: ISSUER, sub: "bob", aud: AUDIENCE }, next, { type: "at+jwt" });
    await rejects(verify(rotated), "ERR_JWT_KEY_NOT_FOUND"); // the refetch it caused was refused
    expect(reported.map((e) => e.code)).toEqual(["ERR_JWKS_INVALID"]);
    expect(reported[0]?.message).toContain("two keys with the kid");
    expect((await verify(valid)).claims.sub).toBe("alice"); // the previous set is still served
    expect(endpoint.calls).toBe(2);

    // The issuer fixes its set; after the cool-down the next unknown kid picks it up.
    serving = async () => json({ keys: [good.publicKey, await jwk.toPublic(next)] });
    time.advance(10);
    await rejects(verify(rotated), "ERR_JWT_KEY_NOT_FOUND");
    expect(endpoint.calls).toBe(2);
    time.advance(21);
    expect((await verify(rotated)).keyId).toBe(next.kid);
    expect(reported).toHaveLength(1);

    // A cold start with a refused set fails closed.
    const cold = createRemoteJwkSet(JWKS_URL, {
      fetch: async () => json({ keys: [good.publicKey, impostor] }),
      onError: (error) => {
        reported.push(error);
      },
    });
    await rejects(
      jwt.verify(valid, cold, { algorithms: ["ML-DSA-65"], issuer: ISSUER, audience: AUDIENCE }),
      "ERR_JWKS_INVALID",
    );
    expect(reported).toHaveLength(1); // the verification reported it; the hook is for failures nobody sees
  });

  it("never shows a URL's query string or user information in an error", async () => {
    const secretUrl = "https://id.example.com/jwks?api_key=S3CRET-KEY-VALUE";
    const messages: string[] = [];
    const collect = async (answer: () => Response | Promise<Response>) => {
      const keys = createRemoteJwkSet(secretUrl, { fetch: async () => answer() });
      const error = await keys.current().catch((e: unknown) => e);
      expect(error).toBeInstanceOf(LatticegateError);
      for (let e: unknown = error; e instanceof Error; e = (e as { cause?: unknown }).cause) {
        if (e instanceof LatticegateError) messages.push(e.message);
      }
    };
    await collect(() => {
      throw new TypeError(`fetch to ${secretUrl} and https://user:pw@id.example.com/x?token=S3CRET-KEY-VALUE failed`);
    });
    await collect(() => new Response("x", { status: 500 }));
    await collect(() => json("not json"));
    await collect(() => json({ keys: [] }));
    await collect(() => new Response(null, { status: 302, headers: { location: "/next?api_key=S3CRET-KEY-VALUE" } }));
    try {
      createRemoteJwkSet("http://id.example.com/jwks?api_key=S3CRET-KEY-VALUE");
    } catch (error) {
      messages.push((error as Error).message);
    }
    try {
      createRemoteJwkSet("not a url?api_key=S3CRET-KEY-VALUE");
    } catch (error) {
      messages.push((error as Error).message);
    }
    expect(messages.length).toBeGreaterThanOrEqual(7);
    for (const message of messages) {
      expect(message).not.toContain("S3CRET");
      expect(message).not.toContain("user:pw");
    }
    expect(messages.some((m) => m.includes("https://id.example.com/jwks?…"))).toBe(true);
  });

  it("a failing issuer: one fetch for 10 concurrent requests, none within the cool-down, ERR_JWKS_UNAVAILABLE", async () => {
    const f = await fixture();
    const token = await f.issuer.sign({ sub: "alice" });
    f.endpoint.answer = () => {
      throw new TypeError("fetch failed: connect ECONNREFUSED 10.0.0.7:8443");
    };
    const results = await Promise.allSettled(Array.from({ length: 10 }, () => f.verify(token)));
    expect(f.endpoint.calls).toBe(1);
    for (const r of results) {
      const error = (r as PromiseRejectedResult).reason as LatticegateError;
      expect(error).toBeInstanceOf(LatticegateError);
      expect(error.code).toBe("ERR_JWKS_UNAVAILABLE");
      expect(error.kind).toBe("unavailable");
    }
    for (let i = 0; i < 5; i++) {
      f.time.advance(5);
      const error = await rejects(f.verify(token), "ERR_JWKS_UNAVAILABLE");
      expect(error.message).toMatch(/not retried for another \d+ s/);
    }
    expect(f.endpoint.calls).toBe(1);
    f.time.advance(6); // 31 s after the failed attempt
    f.endpoint.answer = undefined;
    expect((await f.verify(token)).claims.sub).toBe("alice");
    expect(f.endpoint.calls).toBe(2);
  });

  it("never verifies with keys older than maxAge, even when the refresh fails", async () => {
    const f = await fixture();
    const token = await f.issuer.sign({ sub: "alice" });
    await f.verify(token);
    f.endpoint.answer = () => json("down", { status: 503 });
    f.time.advance(301);
    const error = await rejects(f.verify(token, new Date()), "ERR_JWKS_UNAVAILABLE");
    expect(error.message).toContain("answered 503");
  });

  it("refreshes early in the last minute; a failed early refresh keeps the fresh set and is retried after the cool-down", async () => {
    const f = await fixture();
    const token = await f.issuer.sign({ sub: "alice" });
    await f.verify(token);
    f.time.advance(239);
    await f.verify(token);
    expect(f.endpoint.calls).toBe(1);
    f.endpoint.answer = () => json("down", { status: 500 });
    f.time.advance(2); // 241 s: early refresh, which fails
    expect((await f.verify(token)).claims.sub).toBe("alice");
    expect(f.endpoint.calls).toBe(2);
    f.time.advance(10);
    await f.verify(token);
    expect(f.endpoint.calls).toBe(2); // cooling down
    f.endpoint.answer = undefined;
    f.time.advance(21); // 272 s
    await f.verify(token);
    expect(f.endpoint.calls).toBe(3);
    f.time.advance(250); // 522 s: the set fetched at 272 s is 250 s old, fresh
    await f.verify(token);
    expect(f.endpoint.calls).toBe(4); // and in its early-refresh window again
  });

  it("an early refresh that fails after maxAge has passed fails closed; only the request that started it waits (finding F6)", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const f = await fixture({ maxAge: 300, cooldown: 30, timeout: 2 });
    const token = await f.issuer.sign({ sub: "alice" });
    await f.verify(token);
    f.endpoint.answer = (init) =>
      new Promise<never>((_, reject) => init.signal?.addEventListener("abort", () => reject(new Error("aborted"))));
    f.time.advance(299.5); // inside the early-refresh window, 0.5 s before maxAge
    let firstSettled = false;
    const first = f.verify(token).then(
      () => "verified",
      (error: LatticegateError) => error.code,
    );
    first.finally(() => {
      firstSettled = true;
    });
    // A concurrent request does not wait for the refresh: the set is still current for it.
    expect((await f.verify(token)).claims.sub).toBe("alice");
    expect(firstSettled).toBe(false);
    f.time.advance(1); // maxAge passes while the first request waits
    await vi.advanceTimersByTimeAsync(2_000); // the refresh times out
    expect(await first).toBe("ERR_JWKS_UNAVAILABLE"); // not verified with a set older than maxAge
    await rejects(f.verify(token), "ERR_JWKS_UNAVAILABLE");
    expect(f.endpoint.calls).toBe(2);
  });

  it("a clock set back does not keep a set past maxAge: a set fetched after now is fetched again", async () => {
    const f = await fixture();
    const token = await f.issuer.sign({ sub: "alice" });
    await f.verify(token);
    expect(f.endpoint.calls).toBe(1);
    // The clock was an hour ahead when the set was fetched, and is corrected. Without the rule the
    // set would count as fresh for an hour and maxAge: a withdrawn key would stay trusted that long.
    f.time.advance(-3600);
    expect((await f.verify(token)).claims.sub).toBe("alice");
    expect(f.endpoint.calls).toBe(2);
    // From then on its age is counted from the new fetch.
    f.time.advance(200);
    await f.verify(token);
    expect(f.endpoint.calls).toBe(2);
    f.time.advance(101); // 301 s
    await f.verify(token);
    expect(f.endpoint.calls).toBe(3);

    // Set back while the issuer is down: no keys (not the old set), and one try per cool-down.
    f.time.advance(-3600);
    f.endpoint.answer = () => json("down", { status: 503 });
    await rejects(f.verify(token), "ERR_JWKS_UNAVAILABLE");
    expect(f.endpoint.calls).toBe(4);
    f.time.advance(10);
    expect((await rejects(f.verify(token), "ERR_JWKS_UNAVAILABLE")).message).toMatch(/not retried for another 20 s/);
    expect(f.endpoint.calls).toBe(4);
    f.time.advance(21);
    f.endpoint.answer = undefined;
    expect((await f.verify(token)).claims.sub).toBe("alice");
    expect(f.endpoint.calls).toBe(5);
  });

  it("a clock set back does not stretch a cool-down: the wait is never more than one cool-down", async () => {
    // After a failure: the next try is one cool-down from the new time, not an hour and 30 s away.
    const f = await fixture();
    const token = await f.issuer.sign({ sub: "alice" });
    f.endpoint.answer = () => json("down", { status: 503 });
    await rejects(f.verify(token), "ERR_JWKS_UNAVAILABLE");
    expect(f.endpoint.calls).toBe(1);
    f.time.advance(-3600);
    expect((await rejects(f.verify(token), "ERR_JWKS_UNAVAILABLE")).message).toMatch(/not retried for another 30 s/);
    f.time.advance(29);
    await rejects(f.verify(token), "ERR_JWKS_UNAVAILABLE");
    expect(f.endpoint.calls).toBe(1);
    f.time.advance(2);
    f.endpoint.answer = undefined;
    expect((await f.verify(token)).claims.sub).toBe("alice");
    expect(f.endpoint.calls).toBe(2);

    // After a fetch for an unknown key ID: a rotated key is picked up one cool-down later at most.
    const g = await fixture();
    await g.verify(await g.issuer.sign({ sub: "alice" }));
    await rejects(g.verify(await unknownKidToken()), "ERR_JWT_KEY_NOT_FOUND");
    expect(g.endpoint.calls).toBe(2);
    g.time.advance(-3600); // the set is fetched again (it was fetched after now) ...
    await g.verify(await g.issuer.sign({ sub: "alice" }));
    expect(g.endpoint.calls).toBe(3);
    const nextKey = await jwk.generate("ML-DSA-65");
    g.serve(await createIssuer({ issuer: ISSUER, key: nextKey, audience: AUDIENCE }));
    const rotated = await g.issuer.sign({ sub: "bob" });
    await rejects(g.verify(rotated), "ERR_JWT_KEY_NOT_FOUND"); // ... and the cool-down still holds,
    expect(g.endpoint.calls).toBe(3);
    g.time.advance(31); // for 30 s from the new time, not for an hour
    expect((await g.verify(rotated)).keyId).toBe(nextKey.kid);
    expect(g.endpoint.calls).toBe(4);
  });

  it("fetches again once maxAge is over", async () => {
    const f = await fixture({ maxAge: 60, cooldown: 10 });
    const token = await f.issuer.sign({ sub: "alice" });
    await f.verify(token);
    f.time.advance(39);
    await f.verify(token);
    expect(f.endpoint.calls).toBe(1);
    f.time.advance(22); // 61 s
    await f.verify(token);
    expect(f.endpoint.calls).toBe(2);
  });

  it("aborts a hanging fetch at the timeout, through its AbortSignal, without real waiting", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const f = await fixture({ timeout: 5 });
    const token = await f.issuer.sign({ sub: "alice" });
    let signal: AbortSignal | undefined;
    f.endpoint.answer = (init) => {
      signal = init.signal ?? undefined;
      return new Promise<never>(() => undefined); // ignores the signal and never answers
    };
    const pending = f.verify(token).catch((error: unknown) => error);
    await vi.advanceTimersByTimeAsync(4_999);
    expect(signal?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    const error = (await pending) as LatticegateError;
    expect(error.code).toBe("ERR_JWKS_UNAVAILABLE");
    expect(error.message).toContain("within 5 s");
    expect(signal?.aborted).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
    await rejects(f.verify(token), "ERR_JWKS_UNAVAILABLE"); // the timed-out attempt counts toward the cool-down
    expect(f.endpoint.calls).toBe(1);
  });

  it("the timeout also covers a body that trickles in forever", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const f = await fixture({ timeout: 2 });
    const token = await f.issuer.sign({ sub: "alice" });
    f.endpoint.answer = () =>
      new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('{"keys":['));
          },
        }),
        { status: 200 },
      );
    const pending = f.verify(token).catch((error: unknown) => error);
    await vi.advanceTimersByTimeAsync(2_000);
    expect(((await pending) as LatticegateError).code).toBe("ERR_JWKS_UNAVAILABLE");
  });

  it("leaves no timer behind after a successful fetch (nothing keeps Node.js alive)", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval"] });
    const f = await fixture();
    await f.verify(await f.issuer.sign({ sub: "alice" }));
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe("what the endpoint sends is checked", () => {
  const refused = async (answer: () => Response | Promise<Response>, code: string, message: RegExp) => {
    const f = await fixture();
    f.endpoint.answer = answer;
    const error = await rejects(f.verify(await f.issuer.sign({ sub: "alice" })), code);
    expect(error.message).toMatch(message);
    expect(error.kind).toBe("unavailable");
    return f;
  };

  it("refuses a body larger than the cap, by Content-Length and while streaming", async () => {
    await refused(
      () => json("{}", { headers: { "content-length": String(MAX_JWKS_BYTES + 1) } }),
      "ERR_JWKS_INVALID",
      /131073 bytes, more than the 131072/,
    );
    let cancelled = false;
    const chunk = new Uint8Array(16_384).fill(0x20);
    await refused(
      () =>
        new Response(
          new ReadableStream({
            pull(controller) {
              controller.enqueue(chunk);
            },
            cancel() {
              cancelled = true;
            },
          }),
          { status: 200 },
        ),
      "ERR_JWKS_INVALID",
      /more than the 131072 bytes/,
    );
    expect(cancelled).toBe(true);
  });

  it("stops reading an endless body at the limit, without waiting for the timeout", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const f = await fixture({ timeout: 5 });
    let pulled = 0;
    let cancelled = false;
    let signal: AbortSignal | undefined;
    f.endpoint.answer = (init) => {
      signal = init.signal ?? undefined;
      return new Response(
        new ReadableStream({
          pull(controller) {
            // The test's own budget: if the cap is broken, fail fast here instead of reading forever.
            if (pulled > 4 * MAX_JWKS_BYTES) {
              controller.error(new Error("test budget exceeded: the 128 KiB cap did not stop the read"));
              return;
            }
            pulled += 4096;
            controller.enqueue(new Uint8Array(4096).fill(0x20));
          },
          cancel() {
            cancelled = true;
          },
        }),
        { status: 200 },
      );
    };
    const error = await rejects(f.keys.current(), "ERR_JWKS_INVALID"); // no timer was advanced
    expect(error.message).toContain("more than the 131072 bytes");
    expect(cancelled).toBe(true);
    expect(signal?.aborted).toBe(true); // the fetch itself is aborted, not only the reader (mutant M12)
    expect(pulled).toBeLessThanOrEqual(MAX_JWKS_BYTES + 3 * 4096);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("measures a compressed answer after decompression: a gzip bomb stops at the limit", async () => {
    const bomb = gzipSync(Buffer.alloc(20 * 1024 * 1024, 0x20)); // 20 MiB of spaces in about 20 KB
    expect(bomb.length).toBeLessThan(MAX_JWKS_BYTES);
    const server = createServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json", "content-encoding": "gzip" }).end(bomb);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const { port } = server.address() as AddressInfo;
      const started = Date.now();
      const error = await rejects(createRemoteJwkSet(`http://127.0.0.1:${port}/jwks`).current(), "ERR_JWKS_INVALID");
      expect(error.message).toContain("more than the 131072 bytes");
      expect(Date.now() - started).toBeLessThan(2_000);
    } finally {
      server.close();
    }
  });

  it("accepts a set of 32 ML-DSA-87 keys and refuses 33 keys", async () => {
    const keys = await Promise.all(
      Array.from({ length: MAX_JWKS_KEYS }, async () => jwk.toPublic(await jwk.generate("ML-DSA-87"))),
    );
    const body = JSON.stringify(setOf(...keys), null, 1);
    expect(body.length).toBeLessThan(MAX_JWKS_BYTES);
    const f = await fixture();
    f.endpoint.answer = () => json(body);
    expect((await f.keys.current()).keys).toHaveLength(32);
    await refused(() => json(setOf(...keys, keys[0])), "ERR_JWKS_INVALID", /33 keys, more than the 32/);
  });

  it("refuses what is not a JSON object with a keys array", async () => {
    const cases: [() => Response, RegExp][] = [
      [() => json("<html>Login</html>"), /is not JSON/],
      [() => new Response(new Uint8Array([0x7b, 0xff, 0x7d]), { status: 200 }), /is not JSON \(UTF-8\)/],
      [() => json([]), /is not a JSON object/],
      [() => json("null"), /is not a JSON object/],
      [() => json({}), /has no "keys" array/],
      [() => json({ keys: {} }), /has no "keys" array/],
      [
        () => json({ keys: ["x", null, []] }),
        /no usable ML-DSA signing key \(only keys\[0\] \(not a JSON object\), keys\[1\]/,
      ],
      [() => json({ keys: [] }), /has no usable ML-DSA signing key \(it is empty\)/],
      [() => new Response(null, { status: 200 }), /is not JSON/],
    ];
    for (const [answer, message] of cases) await refused(answer, "ERR_JWKS_INVALID", message);
  });

  it("refuses an answer other than 200", async () => {
    for (const status of [204, 206, 401, 404, 500, 503]) {
      await refused(
        () => new Response(status === 204 ? null : "x", { status }),
        "ERR_JWKS_UNAVAILABLE",
        new RegExp(`answered ${status}`),
      );
    }
  });

  it("refuses the whole set when any entry holds private or symmetric key material", async () => {
    const f0 = await fixture();
    const publicKey = f0.issuer.publicKey;
    const cases: [unknown, RegExp][] = [
      [f0.privateKey, /keys\[1\], priv/],
      [{ kty: "RSA", n: "AQAB", e: "AQAB", d: "AQAB" }, /keys\[1\], d\)/],
      [{ kty: "EC", crv: "P-256", x: "AA", y: "AA", d: "AA" }, /keys\[1\], d\)/],
      [{ kty: "oct", k: "c2VjcmV0" }, /keys\[1\], kty: oct/],
      [{ kty: "RSA", n: "AQAB", e: "AQAB", p: "AQAB" }, /keys\[1\], p\)/],
    ];
    for (const [secret, message] of cases) {
      const error = await refused(() => json(setOf(publicKey, secret)), "ERR_JWKS_INVALID", message);
      void error;
    }
    const f = await refused(() => json(setOf(publicKey, f0.privateKey)), "ERR_JWKS_INVALID", /compromised/);
    expect(f.endpoint.calls).toBe(1);
  });

  it("skips keys of other algorithms and uses, and refuses a set without any ML-DSA key", async () => {
    const f = await fixture();
    const rsa = { kty: "RSA", alg: "RS256", kid: "r1", n: "AQAB", e: "AQAB", use: "sig" };
    const ec = { kty: "EC", crv: "P-256", alg: "ES256", kid: "e1", x: "AA", y: "AA" };
    const okp = { kty: "OKP", crv: "Ed25519", kid: "o1", x: "AA" };
    const slh = { kty: "AKP", alg: "SLH-DSA-SHA2-128s", kid: "s1", pub: "AA" };
    const encryption = { ...f.issuer.publicKey, kid: "enc", use: "enc" };
    const verifyOnly = { ...f.issuer.publicKey, kid: "sign-only", key_ops: ["sign"] };
    f.endpoint.answer = () => json(setOf(rsa, ec, okp, slh, encryption, verifyOnly, f.issuer.publicKey));
    expect((await f.verify(await f.issuer.sign({ sub: "alice" }))).claims.sub).toBe("alice");
    expect((await f.keys.current()).keys).toEqual([f.issuer.publicKey]);
    await refused(
      () => json(setOf(rsa, ec)),
      "ERR_JWKS_INVALID",
      /no usable ML-DSA signing key \(only RSA\/RS256, EC\/ES256\)/,
    );
    // Keys for encryption or for signing only are not considered at all (mutant M14), before any import.
    await refused(
      () => json(setOf(encryption, verifyOnly)),
      "ERR_JWKS_INVALID",
      /no usable ML-DSA signing key \(only AKP\/ML-DSA-65, AKP\/ML-DSA-65\)/,
    );
  });

  it("skips an ML-DSA key that does not import, and entries that are not objects; refuses a set left empty", async () => {
    const f = await fixture();
    const broken = { ...f.issuer.publicKey, kid: "broken", pub: f.issuer.publicKey.pub.slice(0, -4) };
    f.endpoint.answer = () => json(setOf("not a key", broken, f.issuer.publicKey));
    expect((await f.verify(await f.issuer.sign({ sub: "alice" }))).claims.sub).toBe("alice");
    expect((await f.keys.current()).keys).toEqual([f.issuer.publicKey]);
    await refused(() => json(setOf(broken)), "ERR_JWKS_INVALID", /keys\[0\] \(an ML-DSA key that does not import/);
  });
});

describe("transport rules", () => {
  it("refuses redirects unless allowed, in every form they can arrive", async () => {
    const f = await fixture();
    expect(f.endpoint.calls).toBe(0);
    f.endpoint.answer = () => new Response(null, { status: 302, headers: { location: "https://evil.example/jwks" } });
    const refused = await rejects(f.keys.current(), "ERR_JWKS_UNAVAILABLE");
    expect(refused.message).toContain("answered with a redirect");
    expect(refused.message).toContain("allowRedirects: true");
    // The redirect is refused here, from the response. The runtime is asked not to follow it with
    // "manual", never with "error": Cloudflare Workers rejects that value unless a compatibility
    // flag is set, so that every fetch of the set failed there (scripts/test-workerd.mjs runs it).
    expect(f.endpoint.inits.map((init) => init.redirect)).toEqual(["manual"]);
    expect(f.endpoint.urls).toEqual([JWKS_URL]); // where it leads was not fetched

    const answers: (() => Response)[] = [
      ...[301, 302, 303, 307, 308].map(
        (status) => () =>
          new Response(JSON.stringify(setOf(f.issuer.publicKey)), { status, headers: { location: "/k" } }),
      ),
      // What a browser gives for "manual": status 0, nothing to read.
      () => Object.defineProperties(new Response(null), { type: { value: "opaqueredirect" }, status: { value: 0 } }),
      // A fetch that followed the redirect all the same.
      () => Object.defineProperty(json(setOf(f.issuer.publicKey)), "redirected", { value: true }),
    ];
    for (const answer of answers) {
      const g = await fixture();
      g.endpoint.answer = answer;
      const error = await rejects(g.keys.current(), "ERR_JWKS_UNAVAILABLE");
      expect(error.message).toContain("answered with a redirect");
      expect(g.endpoint.urls).toEqual([JWKS_URL]);
      // Nothing of the refused answer is kept: the next request has no keys either.
      g.time.advance(31);
      g.endpoint.answer = () => json("down", { status: 503 });
      await rejects(g.verify(await g.issuer.sign({ sub: "alice" })), "ERR_JWKS_UNAVAILABLE");
    }

    // A fetch passed in that fails for a redirect by itself: the same advice. Any other failure: none of it.
    const own = await fixture();
    own.endpoint.answer = () => {
      throw new TypeError("fetch failed", { cause: new Error("unexpected redirect") });
    };
    expect((await rejects(own.keys.current(), "ERR_JWKS_UNAVAILABLE")).message).toContain("allowRedirects: true");
    const down = await fixture();
    down.endpoint.answer = () => {
      throw new TypeError("fetch failed: connect ECONNREFUSED 10.0.0.7:8443");
    };
    expect((await rejects(down.keys.current(), "ERR_JWKS_UNAVAILABLE")).message).not.toContain("allowRedirects");
  });

  it("with allowRedirects, follows redirects one hop at a time, on the configured origin only", async () => {
    const issuer = await createIssuer({ issuer: ISSUER, key: await jwk.generate(), audience: AUDIENCE });
    /** An endpoint that redirects `JWKS_URL` through `hops` and then serves the set. */
    const via = (...hops: string[]) => {
      const endpoint = fakeEndpoint(async () => issuer.jwksResponse());
      const routes = new Map([
        [JWKS_URL, hops[0]],
        ...hops.map((hop, i) => [new URL(hop, JWKS_URL).href, hops[i + 1]] as const),
      ]);
      endpoint.answer = () => {
        const url = endpoint.urls.at(-1) ?? "";
        const next = routes.get(url);
        return next === undefined
          ? issuer.jwksResponse()
          : new Response(null, { status: 302, headers: { location: next } });
      };
      return { endpoint, keys: createRemoteJwkSet(JWKS_URL, { allowRedirects: true, fetch: endpoint.fetch }) };
    };
    const same = via("/keys/v2.json", "https://id.example.com/keys/v3.json");
    expect((await same.keys.current()).keys).toHaveLength(1);
    expect(same.endpoint.urls).toEqual([
      JWKS_URL,
      "https://id.example.com/keys/v2.json",
      "https://id.example.com/keys/v3.json",
    ]);
    expect(same.endpoint.inits.map((init) => init.redirect)).toEqual(["manual", "manual", "manual"]);

    for (const [hops, message] of [
      [["http://id.example.com/jwks"], /to plain http/],
      [["http://127.0.0.1/jwks"], /to plain http/],
      [["https://evil.example/jwks"], /to another origin \(https:\/\/evil\.example\/jwks\)/],
      [["https://id.example.com:8443/jwks"], /to another origin/],
      [["//evil.example/jwks"], /to another origin/],
      [["/1", "/2", "/3", "/4", "/5", "/6"], /more than 5 times/],
    ] as const) {
      const refused = via(...hops);
      const error = await rejects(refused.keys.current(), "ERR_JWKS_UNAVAILABLE");
      expect(error.message, hops.join(" ")).toMatch(message);
      expect(refused.endpoint.urls.some((url) => !url.startsWith("https://id.example.com/"))).toBe(false);
    }
    const noLocation = fakeEndpoint(async () => new Response(null, { status: 307 }));
    const missing = createRemoteJwkSet(JWKS_URL, { allowRedirects: true, fetch: noLocation.fetch });
    expect((await rejects(missing.current(), "ERR_JWKS_UNAVAILABLE")).message).toContain("without a Location header");
  });

  it("refuses http URLs except for loopback hosts or with dangerouslyAllowHttp", () => {
    const configError = (fn: () => unknown, message: RegExp) => {
      let caught: unknown;
      try {
        fn();
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(LatticegateError);
      expect((caught as LatticegateError).code).toBe("ERR_CONFIGURATION");
      expect((caught as LatticegateError).message).toMatch(message);
    };
    configError(() => createRemoteJwkSet("http://id.example.com/jwks"), /uses http.*Use https/);
    configError(() => createRemoteJwkSet("http://10.0.0.7/jwks"), /uses http/);
    configError(() => createRemoteJwkSet("http://localhost.evil.example/jwks"), /uses http/);
    configError(() => createRemoteJwkSet("http://128.0.0.1/jwks"), /uses http/);
    // Finding F7: exactly localhost, 127.0.0.0/8 and [::1]; names a resolver may send anywhere are refused.
    for (const url of [
      "http://x.localhost/jwks",
      "http://app.localhost/jwks",
      "http://localhost./jwks",
      "http://127.0.0.1.evil.example/jwks",
      "http://evil.example.127.0.0.1/jwks",
      "http://127.0.0.1.nip.io/jwks",
      "http://[::ffff:127.0.0.1]/jwks",
      "http://0.0.0.0/jwks",
      "http://localhost.evil.example/jwks",
    ]) {
      configError(() => createRemoteJwkSet(url), /uses http|is not an absolute URL/);
    }
    configError(() => createRemoteJwkSet("https://user:pass@id.example.com/jwks"), /user name or password/);
    configError(() => createRemoteJwkSet("ftp://id.example.com/jwks"), /must be an https URL/);
    configError(() => createRemoteJwkSet("/.well-known/jwks.json"), /not an absolute URL/);
    configError(() => createRemoteJwkSet(undefined as unknown as string), /must be a string/);
    for (const url of [
      "http://localhost:3030/.well-known/jwks.json",
      "http://127.0.0.1/jwks",
      "http://127.8.9.10/jwks",
      "http://[::1]:8080/jwks",
      "http://127.1/jwks", // the URL parser normalises it to 127.0.0.1
      "http://2130706433/jwks",
      "http://LOCALHOST/jwks",
      "https://id.example.com/jwks#fragment",
    ]) {
      expect(createRemoteJwkSet(url).url).toBe(new URL(url.replace(/#.*$/, "")).href);
    }
    expect(createRemoteJwkSet("http://issuer.internal/jwks", { dangerouslyAllowHttp: true }).url).toBe(
      "http://issuer.internal/jwks",
    );
  });

  it("refuses unknown options and durations that cannot be right", () => {
    const code = (fn: () => unknown) => {
      try {
        fn();
      } catch (error) {
        return [(error as LatticegateError).code, (error as LatticegateError).message];
      }
      return ["no error", ""];
    };
    expect(code(() => createRemoteJwkSet(JWKS_URL, { cacheMaxAge: 60 } as never))).toEqual([
      "ERR_CONFIGURATION",
      expect.stringContaining("did you mean maxAge"),
    ]);
    expect(code(() => createRemoteJwkSet(JWKS_URL, { allowHttp: true } as never))[1]).toContain("dangerouslyAllowHttp");
    expect(code(() => createRemoteJwkSet(JWKS_URL, { maxAge: 300_000 }))[1]).toContain("seconds, not milliseconds");
    expect(code(() => createRemoteJwkSet(JWKS_URL, { timeout: 5000 }))[1]).toContain("at most 30 (cooldown)");
    expect(code(() => createRemoteJwkSet(JWKS_URL, { cooldown: 10, timeout: 11 }))[1]).toContain(
      "at most 10 (cooldown)",
    );
    expect(code(() => createRemoteJwkSet(JWKS_URL, { cooldown: 0.5 }))[1]).toContain("at least 1");
    expect(code(() => createRemoteJwkSet(JWKS_URL, { maxAge: 3600, cooldown: 301 }))[1]).toContain("at most 300");
    expect(code(() => createRemoteJwkSet(JWKS_URL, { maxAge: 86_401 }))[1]).toContain("at most 86400");
    expect(code(() => createRemoteJwkSet(JWKS_URL, { onError: "log" } as never))[1]).toContain("must be a function");
    expect(code(() => createRemoteJwkSet(JWKS_URL, { maxAge: 10 }))[1]).toContain("less than the default cooldown");
    expect(code(() => createRemoteJwkSet(JWKS_URL, { maxAge: 10, cooldown: 2 }))[1]).toContain(
      "less than the default timeout",
    );
    expect(code(() => createRemoteJwkSet(JWKS_URL, { maxAge: 60, cooldown: 61 }))[1]).toContain("at most 60");
    expect(code(() => createRemoteJwkSet(JWKS_URL, { maxAge: 0 }))[0]).toBe("ERR_CONFIGURATION");
    expect(code(() => createRemoteJwkSet(JWKS_URL, { cooldown: -1 }))[0]).toBe("ERR_CONFIGURATION");
    expect(code(() => createRemoteJwkSet(JWKS_URL, { fetch: "fetch" as never }))[0]).toBe("ERR_CONFIGURATION");
    expect(code(() => createRemoteJwkSet(JWKS_URL, { dangerouslyAllowHttp: "yes" as never }))[0]).toBe(
      "ERR_CONFIGURATION",
    );
  });

  it("works against a real HTTP server, and a real redirect is refused", async () => {
    const issuer = await createIssuer({ issuer: ISSUER, key: await jwk.generate(), audience: AUDIENCE });
    const set = JSON.stringify(await issuer.jwks());
    let requests = 0;
    const server = createServer((req, res) => {
      requests += 1;
      if (req.url === "/moved") {
        res.writeHead(301, { location: "/.well-known/jwks.json" }).end();
        return;
      }
      res.writeHead(200, { "content-type": "application/json" }).end(set);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const { port } = server.address() as AddressInfo;
      const keys = createRemoteJwkSet(`http://127.0.0.1:${port}/.well-known/jwks.json`);
      const token = await issuer.sign({ sub: "alice" });
      const verified = await jwt.verify(token, keys, { algorithms: ["ML-DSA-65"], issuer: ISSUER, audience: AUDIENCE });
      expect(verified.claims.sub).toBe("alice");
      const moved = createRemoteJwkSet(`http://127.0.0.1:${port}/moved`);
      expect((await rejects(moved.current(), "ERR_JWKS_UNAVAILABLE")).message).toContain("redirect");
      const followed = createRemoteJwkSet(`http://127.0.0.1:${port}/moved`, { allowRedirects: true });
      expect((await followed.current()).keys).toHaveLength(1);
      expect(requests).toBe(4);
    } finally {
      server.close();
    }
  });

  it("uses globalThis.fetch, looked up at each fetch, and sends Accept for JWK Sets", async () => {
    const issuer = await createIssuer({ issuer: ISSUER, key: await jwk.generate(), audience: AUDIENCE });
    const endpoint = fakeEndpoint(() => issuer.jwksResponse());
    const keys = createRemoteJwkSet(JWKS_URL, { now: clock().now });
    vi.stubGlobal("fetch", endpoint.fetch);
    await keys.current();
    expect(endpoint.urls).toEqual([JWKS_URL]);
    expect(endpoint.inits[0]?.method).toBe("GET");
    expect(endpoint.inits[0]?.headers).toEqual({ accept: "application/jwk-set+json, application/json" });
    expect(endpoint.inits[0]?.signal).toBeInstanceOf(AbortSignal);
  });
});
