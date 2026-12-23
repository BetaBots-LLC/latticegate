// latticegate/session: the opaque session cookie. Exact cookie attributes,
// seeded fuzzing of the cookie parser and the HMAC check, expiry, the
// bounded store, ID rotation, and the configuration errors.

import { createHash, createHmac } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { LatticegateError } from "../dist/node.js";
import {
  COOKIE_LIMIT_BYTES,
  createMemorySessionStore,
  createSessionManager,
  type SessionStore,
  type StoredSession,
} from "../dist/session.js";
import { expectSafeAdvice } from "./advice.js";
import { FUZZ_SEED, prng, rejects } from "./kit-helpers.js";

afterEach(() => {
  vi.restoreAllMocks();
});

const secret = () => crypto.getRandomValues(new Uint8Array(32));
const manager = <T = unknown>(options: Partial<Parameters<typeof createSessionManager>[0]> = {}) =>
  createSessionManager<T>({ secret: secret(), store: createMemorySessionStore(), ...options });
const cookieValue = (setCookie: string) => /^__Host-[^=]+=([^;]*);/.exec(setCookie)?.[1] ?? "";
const withCookie = (cookie: string) => new Request("https://app.example/", { headers: { cookie } });
const advance = (seconds: number) => {
  const real = Date.now.bind(Date);
  const base = real();
  vi.spyOn(Date, "now").mockImplementation(() => base + seconds * 1000 + (real() - base));
};
/**
 * A store over a Map that keeps the contract (add, replace and delete are
 * atomic and report whether they acted) but never expires anything itself,
 * with optional latency and failures per operation, to interleave real calls.
 */
const mapStore = (hooks: Partial<Record<"get" | "add" | "replace" | "delete", (id: string) => unknown>> = {}) => {
  const records = new Map<string, string>();
  const calls: string[] = [];
  const store: SessionStore = {
    get: async (id) => {
      calls.push("get");
      const text = records.get(id); // read first, then the latency: the answer may be stale when it arrives
      await hooks.get?.(id);
      return text === undefined ? null : (JSON.parse(text) as StoredSession);
    },
    add: async (id, record) => {
      calls.push("add");
      await hooks.add?.(id);
      if (records.has(id)) return false;
      records.set(id, JSON.stringify(record));
      return true;
    },
    replace: async (id, record) => {
      calls.push("replace");
      await hooks.replace?.(id);
      if (!records.has(id)) return false;
      records.set(id, JSON.stringify(record));
      return true;
    },
    delete: async (id) => {
      calls.push("delete");
      await hooks.delete?.(id);
      return records.delete(id);
    },
  };
  return { store, records, calls };
};
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
/**
 * Holds one store operation open: `entered` resolves when the operation has
 * begun, and it goes on after `release()`. The order of two calls is then
 * decided by the test, not by timers (which a busy machine delays).
 */
const latch = () => {
  let release = () => {};
  let enter = () => {};
  const released = new Promise<void>((resolve) => {
    release = resolve;
  });
  const entered = new Promise<void>((resolve) => {
    enter = resolve;
  });
  return {
    entered,
    release,
    hook: () => {
      enter();
      return released;
    },
  };
};
const pairOf = (setCookie: string) => setCookie.split(";")[0] ?? "";
const cookieValueOfPair = (pair: string) => pair.slice(pair.indexOf("=") + 1);
const trimWsp = (text: string) => text.replace(/^[ \t]+/, "").replace(/[ \t]+$/, "");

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
  expectSafeAdvice((caught as LatticegateError).message);
};

describe("the cookie", () => {
  it("is __Host-session=v1.<id>.<tag> with exactly these attributes", async () => {
    const sessions = manager();
    const { setCookie, session } = await sessions.create({ userId: "u1" });
    expect(setCookie).toMatch(
      /^__Host-session=v1\.[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}; Max-Age=28800; Path=\/; HttpOnly; Secure; SameSite=Lax$/,
    );
    expect(sessions.clearCookie).toBe("__Host-session=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax");
    expect(sessions.cookieName).toBe("__Host-session");
    expect(sessions.cookieAttributes).toBe("Path=/; HttpOnly; Secure; SameSite=Lax");
    expect(session.expiresAt - session.createdAt).toBe(28_800);
    expect(cookieValue(setCookie).length).toBe(90);

    const custom = manager({ name: "sid", maxAge: 900, sameSite: "Strict" });
    expect((await custom.create(null)).setCookie).toMatch(
      /^__Host-sid=v1\.[\w-]{43}\.[\w-]{43}; Max-Age=900; Path=\/; HttpOnly; Secure; SameSite=Strict$/,
    );
  });

  it("offers no way to drop HttpOnly, Secure or __Host-, or to widen it", () => {
    for (const [option, hint] of [
      ["httpOnly", /always HttpOnly/],
      ["secure", /always Secure/],
      ["domain", /no Domain/],
      ["path", /Path=\//],
    ] as const) {
      configError(() => manager({ [option]: false } as never), hint);
    }
    configError(() => manager({ sameSite: "None" as never }), /SameSite=None/);
    configError(() => manager({ name: "a b" }), /cookie name/);
    configError(() => manager({ name: "x;Domain=evil.example" }), /cookie name/);
  });

  it("never carries data: options that would put a value in the cookie are refused with the pattern", () => {
    for (const option of ["token", "value", "payload", "stateless", "cookieValue"]) {
      configError(() => manager({ [option]: "eyJ..." } as never), /opaque reference.*in the store on the server/);
    }
  });

  it("refuses a cookie larger than the 4096-byte floor", () => {
    let caught: unknown;
    try {
      manager({ name: "n".repeat(COOKIE_LIMIT_BYTES) });
    } catch (error) {
      caught = error;
    }
    expect((caught as LatticegateError).code).toBe("ERR_COOKIE_TOO_LARGE");
    expect((caught as LatticegateError).message).toMatch(/4096.*RFC 6265.*token in the session data, on the server/);
  });
});

describe("the secret", () => {
  it("must be at least 32 bytes, and the error says how to make one", () => {
    const how = /at least 32 random bytes.*randomBytes\(32\)\.toString\('base64url'\)/;
    configError(() => manager({ secret: new Uint8Array(31).fill(7) }), how);
    configError(() => manager({ secret: Buffer.from(secret().subarray(0, 31)).toString("base64url") }), how);
    configError(() => manager({ secret: undefined }), /missing/);
    configError(() => manager({ secret: "" }), /missing/);
    configError(() => manager({ secret: "not base64url!".repeat(4) }), /base64url/);
    configError(() => manager({ secret: new Uint8Array(32) }), /same byte repeated/);
    configError(() => manager({ secret: 12345 as never }), /base64url text or a Uint8Array/);
    expect(() => manager({ secret: Buffer.from(secret()).toString("base64url") })).not.toThrow();
  });

  it("is copied: the caller's bytes are left alone", async () => {
    const bytes = secret();
    const copy = new Uint8Array(bytes);
    const sessions = manager({ secret: bytes });
    await sessions.create(1);
    expect(bytes).toEqual(copy);
  });
});

describe("reading", () => {
  it("finds the session from a Request, Headers, a Node.js request or a header object", async () => {
    const sessions = manager<{ n: number }>();
    const { setCookie } = await sessions.create({ n: 1 });
    const pair = setCookie.split(";")[0] ?? "";
    const forms = [
      withCookie(`theme=dark; ${pair}; other=1`),
      new Headers({ cookie: pair }),
      { headers: { cookie: `a=b; ${pair}` }, headersDistinct: { cookie: [`a=b; ${pair}`] } },
      { cookie: pair },
      { Cookie: [pair] },
    ];
    for (const form of forms) expect((await sessions.read(form))?.data).toEqual({ n: 1 });
  });

  it("refuses two cookies of the same name", async () => {
    const sessions = manager();
    const one = (await sessions.create(1)).setCookie.split(";")[0];
    const two = (await sessions.create(2)).setCookie.split(";")[0];
    expect(await sessions.read(withCookie(`${one}; ${two}`))).toBeNull();
    expect(await sessions.read(withCookie(`${one}; ${one}`))).toBeNull();
  });

  it("checks the tag with crypto.subtle.verify", async () => {
    const sessions = manager();
    const { setCookie } = await sessions.create(1);
    const verify = vi.spyOn(crypto.subtle, "verify");
    await sessions.read(withCookie(setCookie.split(";")[0] ?? ""));
    expect(verify).toHaveBeenCalledWith("HMAC", expect.anything(), expect.any(Uint8Array), expect.any(Uint8Array));
  });

  it(`seeded fuzzing: 1,500 random, mutated and well-formed-but-forged cookies are all refused (seed ${FUZZ_SEED})`, async () => {
    const rand = prng(FUZZ_SEED);
    const sessions = manager();
    const other = manager(); // same format, another secret
    const { setCookie } = await sessions.create({ admin: true });
    const value = cookieValue(setCookie);
    const foreign = cookieValue((await other.create({ admin: true })).setCookie);
    const [, id = "", tag = ""] = value.split(".");
    const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const VISIBLE = Array.from({ length: 94 }, (_, i) => String.fromCharCode(0x21 + i))
      .join("")
      .replace(/[;,]/g, "");
    const mutate = (s: string) => {
      const i = rand.int(s.length);
      return s.slice(0, i) + rand.from(`${B64}.`, 1 + rand.int(3)) + s.slice(i + 1 + rand.int(3));
    };
    // The tag's last character carries 2 spare bits; spellings with them set are refused.
    const spare = tag.slice(0, 42) + B64[B64.indexOf(tag[42] ?? "A") + 1];
    const inputs = [
      ...Array.from({ length: 300 }, () => rand.from(VISIBLE, rand.int(120))),
      ...Array.from({ length: 400 }, () => mutate(value)),
      ...Array.from({ length: 300 }, () => `v1.${rand.from(B64, 43)}.${rand.from(B64, 43)}`),
      ...Array.from({ length: 200 }, () => `v1.${id}.${rand.from(B64, 43)}`),
      ...Array.from({ length: 200 }, () => `v1.${rand.from(B64, 43)}.${tag}`),
      ...Array.from({ length: 100 }, () => `v${rand.int(10)}.${id}.${tag}`),
      foreign,
      `v1.${id}.${spare}`,
      `v1.${id}.${tag}.`,
      `v1.${id}`,
      `v1..${tag}`,
      `"${value}"`,
      "",
    ];
    expect(inputs.length).toBeGreaterThan(1_500);
    // Whitespace around a cookie value is not part of it (RFC 6265, Section 5.2): the same cookie.
    inputs.push(value, `${value} `, ` ${value}`);
    // A generated input can be the genuine value (for example "v1" + the real ID and tag); it must then be accepted.
    const genuine = (input: string) => trimWsp(input) === value;
    let refused = 0;
    for (const input of inputs) {
      const session = await sessions.read(withCookie(`__Host-session=${input}`));
      if (genuine(input)) {
        expect(session, `seed ${FUZZ_SEED}, input ${JSON.stringify(input)}`).not.toBeNull();
        continue;
      }
      expect(session, `seed ${FUZZ_SEED}, input ${JSON.stringify(input)}`).toBeNull();
      refused += 1;
    }
    expect(refused).toBe(inputs.filter((input) => !genuine(input)).length);
    expect(refused).toBeGreaterThan(1_400);
  });
});

describe("lifetime and storage", () => {
  it("accepts a session until its absolute lifetime ends, then refuses and deletes it", async () => {
    const store = createMemorySessionStore();
    const sessions = manager({ store, maxAge: 900 });
    const { setCookie } = await sessions.create(1);
    const request = withCookie(setCookie.split(";")[0] ?? "");
    advance(899);
    expect(await sessions.read(request)).not.toBeNull();
    vi.restoreAllMocks();
    advance(901);
    expect(await sessions.read(request)).toBeNull();
  });

  it("refuses a session whose stored record has expired even if the store still returns it", async () => {
    const { store, records, calls } = mapStore();
    const sessions = manager({ store, maxAge: 60 });
    const { setCookie } = await sessions.create(1);
    advance(61);
    expect(await sessions.read(withCookie(pairOf(setCookie)))).toBeNull();
    expect(calls.filter((c) => c === "delete")).toHaveLength(1);
    expect(records.size).toBe(0);
  });

  it("the memory store is bounded: when full, a new session ends the oldest", async () => {
    const sessions = manager<string>({ store: createMemorySessionStore({ maxSessions: 3 }) });
    const cookies = [];
    for (const user of ["u0", "u1", "u2", "u3"])
      cookies.push((await sessions.create(user)).setCookie.split(";")[0] ?? "");
    expect(await sessions.read(withCookie(cookies[0] ?? ""))).toBeNull();
    const rest = await Promise.all(cookies.slice(1).map((c) => sessions.read(withCookie(c))));
    expect(rest.map((s) => s?.data)).toEqual(["u1", "u2", "u3"]);
    configError(() => createMemorySessionStore({ maxSessions: 0 }), /at least 1/);
    configError(() => createMemorySessionStore({ max: 1 } as never), /not an option/);
  });

  it("stores only hashes of session IDs (bound to the cookie name), and JSON", async () => {
    const ttls: number[] = [];
    const { store, records } = mapStore({
      add: () => {
        ttls.push(3600);
      },
    });
    const sessions = manager({ store, maxAge: 3600 });
    const { setCookie, session } = await sessions.create({ token: "eyJ.secret.token" });
    const [, id = ""] = cookieValue(setCookie).split(".");
    const [key] = [...records.keys()];
    expect(key).toBe(
      createHash("sha256").update(`latticegate-session-store/v1\0__Host-session\0${id}`).digest("base64url"),
    );
    expect(session.id).toBe(key);
    expect(ttls).toEqual([3600]);
    expect(JSON.stringify([...records])).not.toContain(id);
    expect(setCookie).not.toContain("eyJ");
    await rejects(sessions.create({ big: 1n }), "ERR_INVALID_ARGUMENT");
  });

  it("rotates the ID on a privilege change: new cookie, old one dead, data and expiry kept", async () => {
    const sessions = manager<{ role: string }>();
    const first = await sessions.create({ role: "user" });
    const oldRequest = withCookie(first.setCookie.split(";")[0] ?? "");
    const read = await sessions.read(oldRequest);
    if (read === null) throw new Error("no session");
    const rotated = await sessions.rotate(read, { role: "admin" });
    expect(cookieValue(rotated.setCookie)).not.toBe(cookieValue(first.setCookie));
    expect(rotated.session.expiresAt).toBe(first.session.expiresAt);
    expect(await sessions.read(oldRequest)).toBeNull();
    expect((await sessions.read(withCookie(rotated.setCookie.split(";")[0] ?? "")))?.data).toEqual({ role: "admin" });
    const kept = await sessions.rotate(rotated.session);
    expect(kept.session.data).toEqual({ role: "admin" });
    // The old session objects are dead: updating them cannot bring the old ID back.
    await rejects(sessions.update(read, { role: "admin" }), "ERR_SESSION_GONE");
    await rejects(sessions.update(rotated.session, { role: "x" }), "ERR_SESSION_GONE");
    expect(await sessions.read(oldRequest)).toBeNull();
  });

  it("updates data in place, and an update racing a sign-out does not revive the session", async () => {
    const sessions = manager<{ n: number }>();
    const { setCookie, session } = await sessions.create({ n: 1 });
    const request = withCookie(setCookie.split(";")[0] ?? "");
    const updated = await sessions.update(session, { n: 2 });
    expect(updated.expiresAt).toBe(session.expiresAt);
    expect((await sessions.read(request))?.data).toEqual({ n: 2 });
    expect(await sessions.destroy(request)).toBe(sessions.clearCookie);
    await rejects(sessions.update(updated, { n: 3 }), "ERR_SESSION_GONE");
    expect(await sessions.read(request)).toBeNull();
  });

  it("destroys by session or by request, and ignores a forged cookie", async () => {
    const sessions = manager();
    const a = await sessions.create("a");
    const b = await sessions.create("b");
    expect(await sessions.destroy(a.session)).toBe(sessions.clearCookie);
    expect(await sessions.read(withCookie(a.setCookie.split(";")[0] ?? ""))).toBeNull();
    expect(await sessions.destroy(withCookie("__Host-session=v1.forged.forged"))).toBe(sessions.clearCookie);
    expect((await sessions.read(withCookie(b.setCookie.split(";")[0] ?? "")))?.data).toBe("b");
    await rejects(sessions.update({ data: 1, createdAt: 0, expiresAt: 2e9 } as never, 2), "ERR_INVALID_ARGUMENT");
  });

  it("refuses a store without the three methods, and unknown options", () => {
    configError(() => createSessionManager({ secret: secret(), store: {} as never }), /createMemorySessionStore/);
    configError(() => manager({ maxAge: 900_000_000 }), /seconds, not milliseconds/);
    configError(() => manager({ maxAge: 30 }), /between 60/);
    configError(() => manager({ ttl: 60 } as never), /did you mean maxAge/);
  });
});

describe("cookie parsing against sibling cookies (finding F1)", () => {
  it("a comma inside another cookie's value does not start a __Host-session pair (the reviewer's proof of concept)", async () => {
    const sessions = manager<{ user: string }>();
    const attacker = cookieValue((await sessions.create({ user: "mallory" })).setCookie);
    // Set from a sibling subdomain: `pref=x,__Host-session=<attacker's value>; Domain=example.com`.
    const injected = `pref=x,__Host-session=${attacker}`;
    expect(await sessions.read(withCookie(injected))).toBeNull();
    const victim = await sessions.create({ user: "alice" });
    const both = await sessions.read(withCookie(`${injected}; ${pairOf(victim.setCookie)}`));
    expect(both?.data).toEqual({ user: "alice" }); // not signed out, not signed in as mallory
    const after = await sessions.read(withCookie(`${pairOf(victim.setCookie)}; ${injected}`));
    expect(after?.data).toEqual({ user: "alice" });
  });

  it("is strict: exact name, ';' only, values as sent, a pair without '=' ignored, duplicates refused", async () => {
    const sessions = manager<{ user: string }>();
    const value = cookieValue((await sessions.create({ user: "alice" })).setCookie);
    const read = async (cookie: string) => (await sessions.read(withCookie(cookie)))?.data.user ?? null;
    expect(await read(`__Host-session=${value}`)).toBe("alice");
    expect(await read(` __Host-session = ${value} `)).toBe("alice"); // spaces around name and value are not part of them
    expect(await read(`a=1;__Host-session=${value};b`)).toBe("alice");
    for (const cookie of [
      `__host-session=${value}`, // names are case-sensitive
      `__HOST-SESSION=${value}`,
      `__Host-session="${value}"`, // no unquoting
      `__Host-session=${value}=`,
      `__Host-session=${value},x`,
      `x__Host-session=${value}`,
      `__Host-session${value}`, // no "="
      `__Host-session=${value}; __Host-session=${value}`, // duplicates
      `__Host-session=${value}, __Host-session=${value}`,
      `a=b, __Host-session=${value}`, // joined with ", ": belongs to a's value
      `__Host-session\t=${value}`,
    ]) {
      expect(await read(cookie), cookie).toBe(cookie === `__Host-session\t=${value}` ? "alice" : null);
    }
  });

  it(`seeded fuzzing: attacker-chosen sibling cookies around the genuine one never change who is signed in (seed ${FUZZ_SEED})`, async () => {
    const rand = prng(FUZZ_SEED);
    const sessions = manager<{ user: string }>();
    const attacker = cookieValue((await sessions.create({ user: "mallory" })).setCookie);
    const victim = pairOf((await sessions.create({ user: "alice" })).setCookie);
    const names = [
      "pref",
      "__host-session",
      "__Host-Session",
      "__HOST-session",
      "__Host-session2",
      "x__Host-session",
      "a",
      "_ga",
    ];
    const pieces = [
      ",",
      '"',
      "=",
      " ",
      "\t",
      "__Host-session",
      `__Host-session=${attacker}`,
      attacker,
      "v1.",
      ".",
      "==",
    ];
    const sibling = () => {
      const name = names[rand.int(names.length)] ?? "a";
      const value = Array.from({ length: 1 + rand.int(5) }, () => pieces[rand.int(pieces.length)]).join("");
      if (rand.int(10) !== 0) return `${name}=${value}`;
      // A cookie without a name is sent as its value alone. Browsers refuse a nameless
      // cookie whose value starts with "__Host-" (RFC 6265bis, cookie name prefixes), so a sibling
      // cannot send one; any other nameless value can appear.
      return trimWsp(value).toLowerCase().startsWith("__host-") ? `x${value}` : value;
    };
    for (let round = 0; round < 400; round++) {
      const pairs = Array.from({ length: 1 + rand.int(6) }, sibling);
      const withVictim = [...pairs];
      withVictim.splice(rand.int(pairs.length + 1), 0, victim);
      const separator = rand.int(2) === 0 ? "; " : ";";
      const signedIn = await sessions.read(withCookie(withVictim.join(separator)));
      expect(signedIn?.data.user, `seed ${FUZZ_SEED}, ${withVictim.join(separator).slice(0, 200)}`).toBe("alice");
      const signedOut = await sessions.read(withCookie(pairs.join(separator)));
      expect(signedOut, `seed ${FUZZ_SEED}, ${pairs.join(separator).slice(0, 200)}`).toBeNull();
    }
  });

  it("parses a 64 KiB Cookie header of attacker-chosen pairs in linear time", async () => {
    const sessions = manager<{ user: string }>();
    const victim = pairOf((await sessions.create({ user: "alice" })).setCookie);
    for (const filler of [
      ";".repeat(65_536),
      "=".repeat(65_536),
      " ".repeat(65_536),
      "a,".repeat(32_768),
      `${"x".repeat(65_536)}=`,
    ]) {
      const started = performance.now();
      expect((await sessions.read(withCookie(`${filler}; ${victim}`)))?.data.user).toBe("alice");
      expect(performance.now() - started).toBeLessThan(50);
    }
  });
});

describe("store races and failures (finding F3)", () => {
  it("an update that races a sign-out does not bring the session back (store with latency)", async () => {
    const reading = latch();
    const { store } = mapStore({ get: reading.hook });
    const sessions = manager<{ refreshed?: boolean }>({ store });
    const { session, setCookie } = await sessions.create({});
    const request = withCookie(pairOf(setCookie));
    const update = sessions.update(session, { refreshed: true }).catch((error: unknown) => error);
    await reading.entered; // the update is waiting for its read, which already holds the record
    await sessions.destroy(request);
    reading.release();
    expect(((await update) as LatticegateError).code).toBe("ERR_SESSION_GONE");
    expect(await sessions.read(request)).toBeNull();
  });

  it("a sign-out between update's read and its write: the conditional write stores nothing", async () => {
    const writing = latch();
    const { store, records } = mapStore({ replace: writing.hook });
    const sessions = manager<{ refreshed?: boolean }>({ store });
    const { session, setCookie } = await sessions.create({});
    const request = withCookie(pairOf(setCookie));
    const update = sessions.update(session, { refreshed: true }).catch((error: unknown) => error);
    await writing.entered; // the read is done; the write is in flight
    await sessions.destroy(request);
    writing.release();
    expect(((await update) as LatticegateError).code).toBe("ERR_SESSION_GONE");
    expect(records.size).toBe(0);
    expect(await sessions.read(request)).toBeNull();
  });

  it("two concurrent rotations of one session: exactly one succeeds, and only its ID is valid", async () => {
    const { store } = mapStore({ get: () => sleep(10), delete: () => sleep(10) });
    const sessions = manager<{ role: string }>({ store });
    const { session, setCookie } = await sessions.create({ role: "user" });
    const results = await Promise.allSettled([
      sessions.rotate(session, { role: "admin" }),
      sessions.rotate(session, { role: "admin" }),
    ]);
    const won = results.filter((r) => r.status === "fulfilled");
    expect(won).toHaveLength(1);
    expect(
      ((results.find((r) => r.status === "rejected") as PromiseRejectedResult).reason as LatticegateError).code,
    ).toBe("ERR_SESSION_GONE");
    expect(await sessions.read(withCookie(pairOf(setCookie)))).toBeNull();
    const issued = (won[0] as PromiseFulfilledResult<{ setCookie: string }>).value;
    expect((await sessions.read(withCookie(pairOf(issued.setCookie))))?.data).toEqual({ role: "admin" });
  });

  it("rotate with a failing delete issues nothing; with a failing add, neither ID is valid", async () => {
    let failDelete = false;
    let failAdd = false;
    const { store, calls } = mapStore({
      delete: () => {
        if (failDelete) throw new Error("redis down");
      },
      add: () => {
        if (failAdd) throw new Error("redis down");
      },
    });
    const sessions = manager({ store });
    const first = await sessions.create({ n: 1 });
    failDelete = true;
    await expect(sessions.rotate(first.session)).rejects.toThrow("redis down");
    expect(calls.filter((c) => c === "add")).toHaveLength(1); // nothing new was issued
    failDelete = false;
    failAdd = true;
    await expect(sessions.rotate(first.session)).rejects.toThrow("redis down");
    expect(await sessions.read(withCookie(pairOf(first.setCookie)))).toBeNull();
  });

  it("destroy never returns the clearing cookie for a session it could not delete", async () => {
    const { store } = mapStore({
      delete: () => {
        throw new Error("redis down");
      },
    });
    const sessions = manager({ store });
    const { session, setCookie } = await sessions.create(1);
    await expect(sessions.destroy(session)).rejects.toThrow("redis down");
    await expect(sessions.destroy(withCookie(pairOf(setCookie)))).rejects.toThrow("redis down");
  });

  it("the memory store's add, replace and delete report whether they acted", async () => {
    const store = createMemorySessionStore();
    const record = { data: 1, createdAt: 0, expiresAt: 4_000_000_000 };
    expect(await store.replace("k", record, 60)).toBe(false);
    expect(await store.add("k", record, 60)).toBe(true);
    expect(await store.add("k", record, 60)).toBe(false);
    expect(await store.replace("k", { ...record, data: 2 }, 60)).toBe(true);
    expect((await store.get("k"))?.data).toBe(2);
    expect(await store.delete("k")).toBe(true);
    expect(await store.delete("k")).toBe(false);
    configError(
      () => createSessionManager({ secret: secret(), store: { get() {}, set() {}, delete() {} } as never }),
      /add, replace and delete/,
    );
  });
});

describe("session objects and copies (finding F10)", () => {
  it("update, rotate and destroy work from a copy of the session object", async () => {
    const sessions = manager<{ n: number }>();
    const a = await sessions.create({ n: 1 });
    const copy = structuredClone(a.session);
    expect((await sessions.update(copy, { n: 2 })).data).toEqual({ n: 2 });
    const b = await sessions.create({ n: 3 });
    expect(await sessions.destroy({ ...b.session })).toBe(sessions.clearCookie);
    expect(await sessions.read(withCookie(pairOf(b.setCookie)))).toBeNull();
    const rotated = await sessions.rotate(JSON.parse(JSON.stringify(a.session)));
    expect(await sessions.read(withCookie(pairOf(a.setCookie)))).toBeNull();
    expect((await sessions.read(withCookie(pairOf(rotated.setCookie))))?.data).toEqual({ n: 2 });
    await rejects(
      sessions.destroy({ data: 1, createdAt: 0, expiresAt: 4e9, id: "not a key" } as never),
      "ERR_INVALID_ARGUMENT",
    );
  });
});

describe("the tag is bound to a label and the cookie name (finding F11)", () => {
  it("two managers sharing a secret and a store refuse each other's cookies", async () => {
    const shared = secret();
    const { store } = mapStore();
    const a = createSessionManager<string>({ secret: new Uint8Array(shared), store, name: "a" });
    const b = createSessionManager<string>({ secret: new Uint8Array(shared), store, name: "b" });
    const value = cookieValue((await a.create("for a")).setCookie);
    expect(await a.read(withCookie(`__Host-a=${value}`))).not.toBeNull();
    expect(await b.read(withCookie(`__Host-b=${value}`))).toBeNull();
  });

  it("a tag over the bare ID (the earlier input) does not verify", async () => {
    const raw = secret();
    const sessions = createSessionManager({ secret: new Uint8Array(raw), store: createMemorySessionStore() });
    const value = cookieValue((await sessions.create(1)).setCookie);
    const [, id = ""] = value.split(".");
    const old = createHmac("sha256", raw).update(`v1.${id}`).digest("base64url");
    expect(await sessions.read(withCookie(`__Host-session=v1.${id}.${old}`))).toBeNull();
    const labelled = createHmac("sha256", raw)
      .update(`latticegate-session/v1\0__Host-session\0${id}`)
      .digest("base64url");
    expect(`v1.${id}.${labelled}`).toBe(value);
  });
});

describe("the secret after import", () => {
  it("is wiped from the manager's copy once WebCrypto has imported it (mutant M6)", async () => {
    const importKey = vi.spyOn(crypto.subtle, "importKey");
    const sessions = createSessionManager({ secret: secret(), store: createMemorySessionStore() });
    await sessions.create(1);
    const copy = importKey.mock.calls.at(-1)?.[1] as Uint8Array;
    expect(copy).toBeInstanceOf(Uint8Array);
    expect(copy.length).toBe(32);
    expect(copy.every((b) => b === 0)).toBe(true);
  });
});

describe("a session that no longer exists: ERR_SESSION_GONE (issue #7)", () => {
  const gone = async (promise: Promise<unknown>) => {
    const error = await rejects(promise, "ERR_SESSION_GONE");
    expect(error.kind).toBe("policy");
    expect(error.message).toMatch(/clearCookie/);
    return error;
  };

  it("update and rotate of a session after destroy; destroy again only clears the cookie", async () => {
    const sessions = manager<{ n: number }>();
    const { session } = await sessions.create({ n: 1 });
    await sessions.destroy(session);
    await gone(sessions.update(session, { n: 2 }));
    await gone(sessions.rotate(session));
    expect(await sessions.destroy(session)).toBe(sessions.clearCookie);
  });

  it("update and rotate of a session after rotate; destroy of the old one only clears the cookie", async () => {
    const sessions = manager<{ n: number }>();
    const { session } = await sessions.create({ n: 1 });
    const rotated = await sessions.rotate(session);
    await gone(sessions.update(session, { n: 2 }));
    await gone(sessions.rotate(session));
    expect(await sessions.destroy(session)).toBe(sessions.clearCookie);
    expect((await sessions.update(rotated.session, { n: 3 })).data).toEqual({ n: 3 });
  });

  it("update and rotate of a session after expiry; destroy only clears the cookie", async () => {
    const sessions = manager<{ n: number }>({ maxAge: 60 });
    const { session } = await sessions.create({ n: 1 });
    advance(61);
    await gone(sessions.update(session, { n: 2 }));
    await gone(sessions.rotate(session));
    expect(await sessions.destroy(session)).toBe(sessions.clearCookie);
  });

  it("sign-out is idempotent: two concurrent destroy(session) calls both clear the cookie (review A11)", async () => {
    const { store } = mapStore({ delete: () => sleep(5) });
    const sessions = manager<{ n: number }>({ store });
    const { session, setCookie } = await sessions.create({ n: 1 });
    const results = await Promise.all([sessions.destroy(session), sessions.destroy({ ...session })]);
    expect(results).toEqual([sessions.clearCookie, sessions.clearCookie]);
    expect(await sessions.read(withCookie(pairOf(setCookie)))).toBeNull();
  });

  it("destroy(request) never rejects for what the client sent: an ended session, no cookie, a forged one", async () => {
    const sessions = manager();
    const { session, setCookie } = await sessions.create(1);
    await sessions.destroy(session);
    expect(await sessions.destroy(withCookie(pairOf(setCookie)))).toBe(sessions.clearCookie);
    expect(await sessions.destroy(new Request("https://app.example/"))).toBe(sessions.clearCookie);
    expect(await sessions.destroy(withCookie("__Host-session=v1.forged.forged"))).toBe(sessions.clearCookie);
  });

  it("a session that is not one (a wrong argument) is still ERR_INVALID_ARGUMENT", async () => {
    const sessions = manager();
    await rejects(sessions.update({ id: "nope" } as never, 1), "ERR_INVALID_ARGUMENT");
    await rejects(sessions.rotate({} as never), "ERR_INVALID_ARGUMENT");
  });
});

describe("rotating the secret without signing anyone out (issue #13)", () => {
  const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");

  it("a cookie made under the old secret verifies while the old secret is listed, and not once it is removed", async () => {
    const oldSecret = secret();
    const newSecret = secret();
    const { store } = mapStore();
    const before = createSessionManager<string>({ secret: b64(oldSecret), store });
    const oldCookie = pairOf((await before.create("signed with the old secret")).setCookie);

    // Step 2 of the procedure: the new secret signs, the old one still verifies.
    const during = createSessionManager<string>({ secret: [b64(newSecret), b64(oldSecret)], store });
    expect((await during.read(withCookie(oldCookie)))?.data).toBe("signed with the old secret");
    const newCookie = pairOf((await during.create("signed with the new secret")).setCookie);
    const [, id = ""] = cookieValueOfPair(newCookie).split(".");
    const expected = createHmac("sha256", newSecret)
      .update(`latticegate-session/v1\0__Host-session\0${id}`)
      .digest("base64url");
    expect(cookieValueOfPair(newCookie)).toBe(`v1.${id}.${expected}`); // the first secret signs

    // Step 1 (several servers): the new secret listed second verifies before it signs.
    const announced = createSessionManager<string>({ secret: [b64(oldSecret), b64(newSecret)], store });
    expect((await announced.read(withCookie(newCookie)))?.data).toBe("signed with the new secret");

    // Step 3: the old secret removed; its cookies no longer verify, the new ones do.
    const after = createSessionManager<string>({ secret: b64(newSecret), store });
    expect(await after.read(withCookie(oldCookie))).toBeNull();
    expect((await after.read(withCookie(newCookie)))?.data).toBe("signed with the new secret");
  });

  it("verification checks the tag under every secret, whichever matches, so its time does not say which one did", async () => {
    const secrets = [secret(), secret(), secret()];
    const { store } = mapStore();
    const signers = secrets.map((s) => createSessionManager<number>({ secret: new Uint8Array(s), store }));
    const cookies = await Promise.all(signers.map(async (m, i) => pairOf((await m.create(i)).setCookie)));
    const sessions = createSessionManager<number>({ secret: secrets.map((s) => new Uint8Array(s)), store });
    const verify = vi.spyOn(crypto.subtle, "verify");
    const forged = `__Host-session=v1.${"A".repeat(43)}.${"A".repeat(43)}`;
    for (const [index, cookie] of [...cookies, forged].entries()) {
      verify.mockClear();
      const read = await sessions.read(withCookie(cookie));
      expect(read?.data ?? null).toBe(index < 3 ? index : null);
      expect(verify).toHaveBeenCalledTimes(3); // one HMAC check per secret, for the first, the last and none
    }
  });

  it("refuses a secret shorter than 32 bytes anywhere in the list, a missing entry, duplicates and more than four", () => {
    const good = () => b64(secret());
    configError(() => manager({ secret: [good(), b64(new Uint8Array(31).fill(7))] }), /secret\[1\] is 31 bytes/);
    configError(() => manager({ secret: [b64(new Uint8Array(16).fill(7)), good()] }), /secret\[0\] is 16 bytes/);
    configError(() => manager({ secret: [good(), undefined] }), /secret\[1\] is missing.*remove it from the list/);
    configError(() => manager({ secret: [undefined, good()] }), /secret\[0\] is missing/);
    configError(() => manager({ secret: [] }), /empty list/);
    const same = good();
    configError(() => manager({ secret: [same, same] }), /secret\[1\] is the same secret as options.secret\[0\]/);
    configError(() => manager({ secret: [good(), good(), good(), good(), good()] }), /at most 4/);
    configError(() => manager({ secrets: [good()] } as never), /did you mean secret\?/);
    expect(() => manager({ secret: [good(), good(), good(), good()] })).not.toThrow();
  });

  it("wipes its copy of a refused secret, and the copies made before a refused entry of a list (review A11)", async () => {
    const wiped: Uint8Array[] = [];
    const fill = Uint8Array.prototype.fill;
    vi.spyOn(Uint8Array.prototype, "fill").mockImplementation(function (this: Uint8Array, ...args) {
      if (args[0] === 0) wiped.push(new Uint8Array(this));
      return fill.apply(this, args as Parameters<typeof fill>);
    });
    const first = secret();
    const short = new Uint8Array(31).fill(7);
    configError(() => manager({ secret: [new Uint8Array(first), short] }), /secret\[1\] is 31 bytes/);
    const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);
    expect(wiped.some((copy) => same(copy, first))).toBe(true); // the copy of the accepted first entry
    expect(wiped.some((copy) => same(copy, short))).toBe(true); // the copy of the refused one
    wiped.length = 0;
    const repeated = new Uint8Array(32).fill(9);
    configError(() => manager({ secret: new Uint8Array(repeated) }), /same byte repeated/);
    expect(wiped.some((copy) => same(copy, repeated))).toBe(true);
  });

  it("wipes the manager's copy of every secret once imported", async () => {
    const importKey = vi.spyOn(crypto.subtle, "importKey");
    const sessions = createSessionManager({ secret: [secret(), secret()], store: createMemorySessionStore() });
    await sessions.create(1);
    const copies = importKey.mock.calls.slice(-2).map((call) => call[1] as Uint8Array);
    expect(copies).toHaveLength(2);
    for (const copy of copies) expect(copy.every((b) => b === 0)).toBe(true);
  });
});
