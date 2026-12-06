// The rule every error message keeps (review item P8): advice never weakens a
// check first. A message may name an option that weakens a check only as a
// conditional alternative ("Only if this service's configuration is the
// mistake, ..."), never as the first thing to do. The helpers that assert a
// refusal (rejects, rejectsWith) and the onError collectors check every
// message the suite produces with it.

import { expect } from "vitest";

/** Options that weaken a check. */
export const WEAKENING_OPTIONS = [
  "anyAudience",
  "allowUntypedTokens",
  "dangerouslyAllowHttp",
  "allowRedirects",
  "allowClientCredentials",
  "allowAnonymous",
  "dangerouslyAllowOutsideTests",
] as const;

/**
 * Advice that widens what a verifier accepts, in the words the messages
 * use for it (the verifier options of jwt.verify, from the WebAssembly
 * binding): held to the same rule as the options above.
 */
export const WEAKENING_ACTIONS: readonly RegExp[] = [
  /add (it|the keys' algorithm|an algorithm) to (the )?algorithms( option)?/i,
  /(change|set) the (typ|audience|issuer|algorithms) option/i,
  /raise the maxTokenLength/i,
];

const firstOf = (text: string, marks: readonly string[], from = 0): number => {
  const found = marks.map((mark) => text.indexOf(mark, from)).filter((index) => index !== -1);
  return found.length === 0 ? text.length : Math.min(...found);
};

/**
 * The weakening option `message` recommends first, or without a condition,
 * or `undefined`. Sentences end at ". ", "; ", "(" and ")"; the advice
 * starts after the first "; ", ": " or ". ". An occurrence is advice that
 * weakens a check if it is in the first sentence of the advice, or in a
 * sentence without "if" ("only if this service's configuration is the
 * mistake", "if the issuer issues tokens for this service alone").
 * Not advice: occurrences in the description (the option a configuration
 * error is about), after "options." (the option being reported) and in a
 * list of the options a function takes. A did-you-mean that names a
 * weakening option must say "only if" in the same sentence.
 */
export function weakeningAdvice(message: string): string | undefined {
  const adviceStart = firstOf(message, ["; ", ": ", ". "]);
  const boundaries = [". ", "; ", "(", ")"];
  const firstSentenceEnd = firstOf(message, boundaries, adviceStart + 2);
  const occurrences: [string, number][] = [];
  for (const name of WEAKENING_OPTIONS) {
    for (let i = message.indexOf(name); i !== -1; i = message.indexOf(name, i + name.length))
      occurrences.push([name, i]);
  }
  for (const action of WEAKENING_ACTIONS) {
    for (const match of message.matchAll(new RegExp(action.source, "gi")))
      occurrences.push([match[0], match.index ?? 0]);
  }
  for (const [name, i] of occurrences) {
    if (i < adviceStart) continue;
    const before = message.slice(0, i);
    if (before.endsWith("options.")) continue;
    const start = Math.max(...boundaries.map((mark) => before.lastIndexOf(mark)), 0);
    const sentence = message.slice(start, firstOf(message, boundaries, i));
    if (/the options are/i.test(sentence)) continue;
    // A did-you-mean of a weakening option says when it is right ("Only if you really mean to ...").
    if (before.endsWith("did you mean ")) {
      if (!/only if/i.test(sentence)) return name;
      continue;
    }
    if (i < firstSentenceEnd || !/\bif\b/i.test(sentence)) return name;
  }
  return undefined;
}

/** Asserts that `message` does not recommend weakening a check first. */
export function expectSafeAdvice(message: string): void {
  expect(weakeningAdvice(message), `advice that weakens a check first: ${message}`).toBeUndefined();
}
