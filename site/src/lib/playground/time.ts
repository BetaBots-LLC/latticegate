// The time claims of a token (exp, nbf, iat: seconds since 1970) in words
// relative to now, and as dates in the reader's time zone.

import { useSyncExternalStore } from "react";

const UNITS: [number, string][] = [
  [365 * 86_400, "year"],
  [30 * 86_400, "month"],
  [86_400, "day"],
  [3_600, "hour"],
  [60, "minute"],
  [1, "second"],
];

/** "3 minutes", "1 hour", "42 seconds": the largest whole unit. */
export const duration = (seconds: number): string => {
  const abs = Math.abs(Math.round(seconds));
  for (const [size, unit] of UNITS) {
    if (abs >= size || size === 1) {
      const count = Math.floor(abs / size);
      return `${count.toLocaleString("en-GB")} ${unit}${count === 1 ? "" : "s"}`;
    }
  }
  return `${abs} seconds`;
};

const dateFormat = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "long",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  timeZoneName: "short",
});

/** A NumericDate claim as a date in the reader's time zone. */
export const dateOf = (seconds: number) => dateFormat.format(new Date(seconds * 1000));

export type TimeClaim = { name: "exp" | "nbf" | "iat"; label: string; seconds: number; words: string; date: string };

const isTime = (value: unknown): value is number => typeof value === "number" && Number.isFinite(value);

/** exp, nbf and iat, each in words relative to `now` (milliseconds) and as a date. */
export const timeClaims = (claims: Record<string, unknown>, now: number): { rows: TimeClaim[]; problems: string[] } => {
  const rows: TimeClaim[] = [];
  const problems: string[] = [];
  const at = now / 1000;
  const { exp, nbf, iat } = claims;
  for (const [name, value] of [
    ["exp", exp],
    ["nbf", nbf],
    ["iat", iat],
  ] as const) {
    if (value !== undefined && !isTime(value))
      problems.push(
        `${name} is not a number of seconds since 1970, so verifiers refuse the token: the issuer must fix it.`,
      );
  }
  if (isTime(exp)) {
    const left = exp - at;
    rows.push({
      name: "exp",
      label: "Expires",
      seconds: exp,
      words: left > 0 ? `Valid for ${duration(left)} more` : `Expired ${duration(left)} ago`,
      date: dateOf(exp),
    });
  } else if (exp === undefined) {
    problems.push("No expiry (exp): latticegate refuses a token without one. Issue tokens with exp.");
  }
  if (isTime(nbf)) {
    const until = nbf - at;
    rows.push({
      name: "nbf",
      label: "Not before",
      seconds: nbf,
      words: until > 0 ? `Not valid until ${dateOf(nbf)}, in ${duration(until)}` : `Valid since ${duration(until)} ago`,
      date: dateOf(nbf),
    });
  }
  if (isTime(iat)) {
    const since = at - iat;
    rows.push({
      name: "iat",
      label: "Issued",
      seconds: iat,
      words: since >= 0 ? `Issued ${duration(since)} ago` : `Issued in the future, ${duration(since)} from now`,
      date: dateOf(iat),
    });
  }
  return { rows, problems };
};

// The current time, for the words above: one clock for the page, ticking
// once a second while something on the page reads it.
let now = 0;
const listeners = new Set<() => void>();
let timer: ReturnType<typeof setInterval> | undefined;

const subscribe = (listener: () => void) => {
  listeners.add(listener);
  if (!timer) {
    now = Date.now();
    timer = setInterval(() => {
      now = Date.now();
      for (const notify of listeners) notify();
    }, 1000);
  }
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0 && timer) {
      clearInterval(timer);
      timer = undefined;
    }
  };
};

const snapshot = () => {
  // Cached between ticks, as useSyncExternalStore requires.
  if (now === 0) now = Date.now();
  return now;
};

/** Milliseconds since 1970, updated every second; 0 while rendering on the server. */
export const useNow = () => useSyncExternalStore(subscribe, snapshot, () => 0);
