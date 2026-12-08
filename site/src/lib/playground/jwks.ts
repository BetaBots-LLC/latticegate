// The one request the playground can make on its own: fetching a JWK Set
// from the address the reader typed, when they press the button. It goes to
// that address only (no redirect is followed), carries no cookie, no
// referrer and nothing the reader pasted, and its answer is checked for
// secrets like anything pasted.

import { refusalMessage, secretInText } from "./secrets";

export type FetchedKeys =
  | { ok: true; text: string; keys: { kid: string; alg: string; kty: string }[] }
  | { ok: false; problem: string };

const MAX_BYTES = 1_048_576;

/** Checks the address before anything is sent. */
export const jwksUrlProblem = (address: string): string | undefined => {
  let url: URL;
  try {
    url = new URL(address.trim());
  } catch {
    return "Enter a whole address, starting with https://.";
  }
  if (url.protocol !== "https:") return "Enter an https:// address: a JWK Set is served over HTTPS.";
  if (url.username || url.password) return "Leave the user name and password out of the address.";
  return undefined;
};

const describe = (value: unknown) => {
  const record = (typeof value === "object" && value !== null ? value : {}) as Record<string, unknown>;
  const text = (member: string) => (typeof record[member] === "string" ? (record[member] as string) : "");
  return { kid: text("kid"), alg: text("alg"), kty: text("kty") };
};

/** Reads a JWK Set (or one JWK) from text: what it holds, or what is wrong with it. */
export const readKeys = (text: string): FetchedKeys => {
  const refusal = secretInText(text);
  if (refusal) return { ok: false, problem: refusalMessage(refusal) };
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { ok: false, problem: 'This is not JSON. A public key is a JWK, a JSON object such as {"kty":"AKP",…}.' };
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return { ok: false, problem: "This is not a JWK or a JWK Set: both are JSON objects." };
  }
  const keys = (value as { keys?: unknown }).keys;
  if (keys === undefined) return { ok: true, text, keys: [describe(value)] };
  if (!Array.isArray(keys)) return { ok: false, problem: '“keys” is not a list: a JWK Set is {"keys": [ … ]}.' };
  return { ok: true, text, keys: keys.map(describe) };
};

/** Fetches the JWK Set at `address`, once. */
export const fetchJwks = async (address: string): Promise<FetchedKeys> => {
  const problem = jwksUrlProblem(address);
  if (problem) return { ok: false, problem };
  let response: Response;
  try {
    response = await fetch(address.trim(), {
      method: "GET",
      mode: "cors",
      credentials: "omit",
      cache: "no-store",
      redirect: "manual",
      referrerPolicy: "no-referrer",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(10_000),
    });
  } catch (error) {
    if ((error as Error).name === "TimeoutError") {
      return { ok: false, problem: "No answer within 10 seconds. Check the address, or copy the JSON and paste it." };
    }
    return {
      ok: false,
      problem:
        "Your browser could not read that address. The server may not let other sites read it (CORS), or the address may be wrong. Open it in a new tab, copy the JSON, and paste it under “Paste a key”.",
    };
  }
  if (response.type === "opaqueredirect") {
    return {
      ok: false,
      problem:
        "That address redirects elsewhere. Enter the address it redirects to: the playground sends a request only to the address you typed.",
    };
  }
  if (!response.ok) return { ok: false, problem: `The server answered HTTP ${response.status}. Check the address.` };
  const text = await response.text();
  if (text.length > MAX_BYTES) return { ok: false, problem: "The answer is larger than 1 MiB: that is not a JWK Set." };
  return readKeys(text);
};
