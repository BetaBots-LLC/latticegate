// Step 4: the migration switch. The policy profile decides which algorithms
// may sign and verify, and until when; this module asks the package and
// turns the answers into a table for the page.

import { type JwsAlgorithm, mldsa, type PolicyDecision, policy } from "latticegate";
import type { DemoProfile } from "./config.server";

/** Algorithms shown in the table: the three ML-DSA sets and classical ones a migration meets. */
const SHOWN = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ES256", "RS256", "PS256", "Ed25519"] as const;

export interface DecisionCell {
  readonly decision: PolicyDecision["decision"];
  readonly until: string | null;
  readonly reason: string | null;
}

export interface ProfileView {
  readonly name: DemoProfile;
  readonly title: string;
  readonly status: string;
  readonly description: string;
  /** What new tokens are signed with. */
  readonly signingAlgorithm: string;
  /** Every signature algorithm the profile lets a verifier accept today, classical ones included. */
  readonly policyAcceptsToday: readonly string[];
  /** What this example's verifier accepts: the post-quantum part of the above. */
  readonly verifierAccepts: readonly JwsAlgorithm[];
  readonly cookieRule: string;
  readonly maxTokenBytes: number;
  /** Today, then the day after each date on which the profile tightens. */
  readonly dates: readonly string[];
  readonly rows: readonly {
    readonly algorithm: string;
    readonly quantum: PolicyDecision["quantum"];
    /** One entry per date. */
    readonly sign: readonly DecisionCell[];
    readonly verify: readonly DecisionCell[];
  }[];
}

export async function describeProfile(profile: DemoProfile, today = new Date()): Promise<ProfileView> {
  const summary = await policy.describe(profile);
  const todayText = today.toISOString().slice(0, 10);
  const changes = summary.signatures.transitional.flatMap((group) => [group.deprecatedAfter, group.disallowedAfter]);
  const dates = [todayText, ...[...new Set(changes)].sort().map(dayAfter)].filter((date) => date >= todayText);

  const cell = (d: PolicyDecision): DecisionCell => ({ decision: d.decision, until: d.until, reason: d.reasonText });
  const rows = await Promise.all(
    SHOWN.map(async (algorithm) => {
      const sign = await Promise.all(dates.map((date) => policy.check(profile, algorithm, "sign", { date })));
      const verify = await Promise.all(dates.map((date) => policy.check(profile, algorithm, "verify", { date })));
      return { algorithm, quantum: verify[0]?.quantum ?? "vulnerable", sign: sign.map(cell), verify: verify.map(cell) };
    }),
  );

  const acceptsToday = [...summary.signatures.allowed, ...summary.signatures.transitional.flatMap((g) => g.algorithms)];
  const policyAcceptsToday: string[] = [];
  for (const algorithm of new Set(acceptsToday)) {
    if ((await policy.check(profile, algorithm, "verify", { date: todayText })).permitted) {
      policyAcceptsToday.push(algorithm);
    }
  }

  return {
    name: profile,
    title: summary.title,
    status: summary.status,
    description: summary.description,
    signingAlgorithm: summary.signatures.default,
    policyAcceptsToday,
    verifierAccepts: mldsa.algorithms.filter((algorithm) => policyAcceptsToday.includes(algorithm)),
    cookieRule: summary.tokens.cookie,
    maxTokenBytes: summary.tokens.maxTokenBytes,
    dates,
    rows,
  };
}

function dayAfter(date: string): string {
  const next = new Date(`${date}T00:00:00Z`);
  next.setUTCDate(next.getUTCDate() + 1);
  return next.toISOString().slice(0, 10);
}
