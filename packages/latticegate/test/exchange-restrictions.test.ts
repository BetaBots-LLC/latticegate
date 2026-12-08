// latticegate/exchange: claims that restrict or qualify a provider's token
// (review findings F1, F2, F3, F9, F10, F11b), where a case needs code. A
// restriction the exchange cannot enforce is refused, never dropped
// (sender-constrained tokens, authorization_details, ID tokens); someone
// acting for the subject (act) is carried or refused, never hidden; machine
// and anonymous subjects only on request; onExchange sees one stable id per
// provider token, however its signature is spelt. Those cases, the table of
// restricting claims included, are in the file shared with the Rust crate,
// crates/tower/tests/exchange-cases/cases.json, run by exchange-cases.test.ts.
// Here: the table is frozen, an actors value TypeScript can get wrong, and
// mapClaims reading act.

import { describe, expect, it } from "vitest";
import {
  auth0,
  clerk,
  createTokenExchange,
  oidc,
  RESTRICTING_CLAIMS,
  supabase,
  type TokenExchangeOptions,
  type Upstream,
} from "../dist/exchange.js";
import {
  AUTH0,
  CLERK,
  fakeJwks,
  mintingKey,
  NOW,
  NOW_MS,
  type ProviderKey,
  providerKey,
  SUPABASE,
  sign,
} from "./exchange-helpers.js";

const EDGE = "https://edge.example.com";
const rsa = providerKey("RS256", "ins_rsa");
const ec = providerKey("ES256", "ec_1");

type Preset = "clerk" | "auth0" | "supabase" | "oidc";

async function setup(preset: Preset, options: Partial<TokenExchangeOptions> = {}, upstreamOverride?: Upstream) {
  const key: ProviderKey = preset === "clerk" || preset === "auth0" ? await rsa : await ec;
  const upstream =
    upstreamOverride ??
    (preset === "clerk"
      ? clerk({ frontendApi: CLERK.frontendApi, authorizedParties: [CLERK.party] })
      : preset === "auth0"
        ? auth0({ domain: AUTH0.domain, audience: AUTH0.audience })
        : preset === "supabase"
          ? supabase({ projectUrl: SUPABASE.projectUrl })
          : oidc({
              issuer: "https://idp.example.com",
              jwksUri: "https://idp.example.com/jwks",
              algorithms: ["ES256"],
              audience: "api://orders",
            }));
  const exchange = createTokenExchange({
    upstream,
    issuer: EDGE,
    key: await mintingKey(),
    audiences: ["orders-api"],
    fetch: fakeJwks([key]).fetch,
    now: () => NOW_MS,
    ...options,
  });
  const claims =
    preset === "clerk"
      ? CLERK.claims
      : preset === "auth0"
        ? AUTH0.claims
        : preset === "supabase"
          ? SUPABASE.claims
          : (extra: Record<string, unknown> = {}) => ({
              iss: "https://idp.example.com",
              sub: "u1",
              aud: "api://orders",
              iat: NOW,
              exp: NOW + 600,
              ...extra,
            });
  const header = preset === "oidc" ? { typ: "at+jwt" } : {};
  return {
    exchange,
    token: (extra: Record<string, unknown> = {}) => sign(key, { ...claims(), ...extra }, header),
  };
}

const _PRESETS: readonly Preset[] = ["clerk", "auth0", "supabase", "oidc"];
const payload = (token: string) =>
  JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString()) as Record<string, unknown>;

describe("F1: the table of restricting claims", () => {
  it("is frozen (its content is checked against the shared file)", () => {
    expect(Object.isFrozen(RESTRICTING_CLAIMS)).toBe(true);
  });
});

describe("F2: someone acting for the subject is carried, or refused, never hidden", () => {
  it("actors must be carry or refuse", () => {
    expect(() =>
      createTokenExchange({
        upstream: clerk({ frontendApi: CLERK.frontendApi, authorizedParties: [CLERK.party] }),
        issuer: EDGE,
        key: "{}",
        audiences: ["a"],
        actors: "drop" as never,
      }),
    ).toThrowError(/actors must be/);
  });

  it("mapClaims sees act; the minted token carries act.sub only", async () => {
    const s = await setup("auth0", {
      mapClaims: (claims) => ({ actorSeen: (claims.act as { sub?: string })?.sub ?? null }),
    });
    const minted = await s.exchange.exchange(await s.token({ act: { sub: "agent_1", act: { sub: "user_root" } } }));
    expect(payload(minted.accessToken)).toMatchObject({ act: { sub: "agent_1" }, actorSeen: "agent_1" });
    expect(payload(minted.accessToken).act).toEqual({ sub: "agent_1" }); // prior actors are not copied
  });
});
