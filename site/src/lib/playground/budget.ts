// Does a pasted token fit the limits of browsers, servers and proxies? The
// limits, which of them apply to a header and which to a cookie, and how much
// each adds to the token (header name, "Bearer ", the cookie's name and
// attributes) all come from the package: policy.tokenBudget and its table of
// documented limits. The page keeps no table of its own.
//
// tokenBudget sizes the worst token a profile allows; every measurement it
// makes is that token's length plus a fixed overhead. The page therefore
// moves each measurement by the difference between that token and the
// pasted one, which gives the exact figure for the pasted token, whatever
// its algorithm.

import type { SizeCheck, TokenBudget } from "latticegate";
import { latticegate } from "./engine";

export type LimitRow = {
  id: string;
  component: string;
  /** How the token travels: `Authorization: Bearer`, or a cookie. */
  carriedIn: "header" | "cookie";
  limit: number;
  measured: number;
  /** `error`: refused or dropped above the limit; `info`: only slower. */
  severity: "error" | "info";
  url: string | null;
};

const rowsOf = (budget: TokenBudget, tokenBytes: number, carriedIn: LimitRow["carriedIn"]): LimitRow[] =>
  budget.checks
    .filter((check): check is SizeCheck & { source: { type: "limit"; id: string } } => check.source.type === "limit")
    .flatMap((check) => {
      const sized = budget.sizes.find((size) => size.algorithm === check.algorithm);
      if (!sized || check.limitBytes === null) return [];
      return [
        {
          id: check.source.id,
          component: check.component,
          carriedIn,
          limit: check.limitBytes,
          measured: check.measuredBytes - sized.tokenBytes + tokenBytes,
          severity: check.severity,
          url: check.url,
        },
      ];
    });

/**
 * Every documented limit for a token of `tokenBytes` bytes whose claims are
 * `payloadBytes` bytes: as `Authorization: Bearer`, and the limits that apply
 * only to a cookie (named "session", with Path, Secure, HttpOnly and
 * SameSite, the package's defaults).
 */
export const limitsFor = async (tokenBytes: number, payloadBytes: number): Promise<LimitRow[]> => {
  const lg = await latticegate();
  // The profile only decides which algorithms are sized; any one will do.
  const [bearer, cookie] = await Promise.all([
    lg.policy.tokenBudget("pq-web", { payloadBytes, transport: "bearer" }),
    lg.policy.tokenBudget("pq-web", { payloadBytes, transport: "cookie" }),
  ]);
  const headerRows = rowsOf(bearer, tokenBytes, "header");
  const inHeader = new Set(headerRows.map((row) => row.id));
  const cookieRows = rowsOf(cookie, tokenBytes, "cookie").filter((row) => !inHeader.has(row.id));
  return [...cookieRows, ...headerRows];
};
