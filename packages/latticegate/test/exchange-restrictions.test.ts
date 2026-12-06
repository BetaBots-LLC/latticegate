// latticegate/exchange: claims that restrict or qualify a provider's token
// (review findings F1, F2, F3, F9, F10, F11b). A restriction the exchange
// cannot enforce is refused, never dropped: sender-constrained tokens (cnf),
// authorization_details, ID tokens; someone acting for the subject (act) is
// carried into the minted token or refused, never hidden; machine-to-machine
// and anonymous subjects only on request; onExchange sees one stable id per
// provider token, however its signature is spelt.

import { describe, expect, it } from "vitest";
import {
  auth0,
  clerk,
  createTokenExchange,
  type ExchangeEvent,
  oidc,
  RESTRICTING_CLAIMS,
  supabase,
  type TokenExchangeOptions,
  type Upstream,
} from "../dist/exchange.js";
import { jwt } from "../dist/node.js";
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
import { rejects } from "./kit-helpers.js";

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

const PRESETS: readonly Preset[] = ["clerk", "auth0", "supabase", "oidc"];
const payload = (token: string) =>
  JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString()) as Record<string, unknown>;

describe("F1: a sender-constrained token is refused, never unbound", () => {
  for (const preset of PRESETS) {
    it(`${preset}: DPoP (cnf.jkt) and mutual-TLS (cnf["x5t#S256"]) bound tokens, and authorization_details`, async () => {
      const s = await setup(preset);
      const dpop = await rejects(
        s.exchange.exchange(await s.token({ cnf: { jkt: "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" } })),
        "ERR_EXCHANGE_TOKEN_KIND",
      );
      expect(dpop.message).toContain("cannot check that proof");
      await rejects(
        s.exchange.exchange(await s.token({ cnf: { "x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2" } })),
        "ERR_EXCHANGE_TOKEN_KIND",
      );
      // Any cnf, even one the exchange does not know the shape of.
      await rejects(s.exchange.exchange(await s.token({ cnf: {} })), "ERR_EXCHANGE_TOKEN_KIND");
      await rejects(
        s.exchange.exchange(await s.token({ authorization_details: [{ type: "payment_initiation" }] })),
        "ERR_EXCHANGE_TOKEN_KIND",
      );
    });
  }

  it("the README's table of restricting claims is the code's", () => {
    const actions = Object.fromEntries(RESTRICTING_CLAIMS.map((rule) => [rule.claim, rule.action]));
    expect(actions).toMatchObject({
      cnf: "refused",
      authorization_details: "refused",
      act: "carried",
      may_act: "ignored",
      "nonce, at_hash, c_hash, s_hash": "refused",
      aud: "checked",
      exp: "checked",
    });
    expect(Object.isFrozen(RESTRICTING_CLAIMS)).toBe(true);
  });
});

describe("F3: ID tokens are never exchanged, in any preset", () => {
  for (const preset of PRESETS) {
    it(`${preset}: nonce, at_hash, c_hash and s_hash are refused`, async () => {
      const s = await setup(preset);
      for (const name of ["nonce", "at_hash", "c_hash", "s_hash"]) {
        const error = await rejects(s.exchange.exchange(await s.token({ [name]: "x" })), "ERR_EXCHANGE_TOKEN_KIND");
        expect(error.message).toContain("ID tokens");
      }
    });
  }

  it("oidc: an ID token whose aud is the configured value (a client ID) is refused even when untyped tokens are allowed", async () => {
    const key = await ec;
    const exchange = createTokenExchange({
      upstream: oidc({
        issuer: "https://login.example.com/v2.0",
        jwksUri: "https://login.example.com/keys",
        algorithms: ["ES256"],
        audience: "client-123",
        allowUntypedTokens: true,
      }),
      issuer: EDGE,
      key: await mintingKey(),
      audiences: ["orders-api"],
      fetch: fakeJwks([key]).fetch,
      now: () => NOW_MS,
    });
    const idToken = await sign(key, {
      iss: "https://login.example.com/v2.0",
      sub: "u1",
      aud: "client-123",
      nonce: "n-0S6",
      iat: NOW,
      exp: NOW + 600,
      at_hash: "x",
      email: "a@b",
    });
    await rejects(exchange.exchange(idToken), "ERR_EXCHANGE_TOKEN_KIND");
  });
});

describe("F2: someone acting for the subject is carried, or refused, never hidden", () => {
  const impersonation = { act: { iss: "https://dashboard.clerk.com", sid: "sess_imp", sub: "user_admin" } };

  it("a Clerk impersonation token mints a token whose act.sub is the impersonator (and nothing else of act)", async () => {
    const s = await setup("clerk");
    const minted = await s.exchange.exchange(await s.token(impersonation));
    expect(minted.subject).toBe(CLERK.claims().sub);
    expect(minted.actor).toBe("user_admin");
    const claims = payload(minted.accessToken);
    expect(claims.act).toEqual({ sub: "user_admin" });
    expect(claims.sub).toBe(CLERK.claims().sub);
    // A service sees it with its default settings.
    const { claims: verified } = await jwt.verify(minted.accessToken, await s.exchange.jwks(), {
      algorithms: ["ML-DSA-65"],
      issuer: EDGE,
      audience: "orders-api",
      currentDate: new Date(NOW_MS),
    });
    expect(verified.act).toEqual({ sub: "user_admin" });
    // Without act, no act.
    expect(payload((await s.exchange.exchange(await s.token())).accessToken).act).toBeUndefined();
  });

  it('actors: "refuse" refuses impersonated and agent sessions', async () => {
    const s = await setup("clerk", { actors: "refuse" });
    await rejects(s.exchange.exchange(await s.token(impersonation)), "ERR_EXCHANGE_TOKEN_KIND");
    await s.exchange.exchange(await s.token());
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

  it("a malformed act is refused; mapClaims sees act but cannot set it; may_act is not copied", async () => {
    const s = await setup("auth0", {
      mapClaims: (claims) => ({ actorSeen: (claims.act as { sub?: string })?.sub ?? null }),
    });
    for (const act of ["user_admin", { iss: "x" }, { sub: "" }, { sub: 1 }, [{ sub: "a" }], null]) {
      await rejects(s.exchange.exchange(await s.token({ act })), "ERR_JWT_INVALID_CLAIM");
    }
    const minted = await s.exchange.exchange(await s.token({ act: { sub: "agent_1", act: { sub: "user_root" } } }));
    expect(payload(minted.accessToken)).toMatchObject({ act: { sub: "agent_1" }, actorSeen: "agent_1" });
    expect(payload(minted.accessToken).act).toEqual({ sub: "agent_1" }); // prior actors are not copied
    const mayAct = await s.exchange.exchange(await s.token({ may_act: { sub: "someone" } }));
    expect(payload(mayAct.accessToken).may_act).toBeUndefined();
    const owner = await setup("auth0", { mapClaims: () => ({ act: { sub: "forged" } }) });
    await rejects(owner.exchange.exchange(await owner.token()), "ERR_CONFIGURATION");
  });
});

describe("F9: Auth0 machine-to-machine tokens only on request", () => {
  it("client-credentials tokens are refused by default and exchanged with allowClientCredentials", async () => {
    const s = await setup("auth0");
    const m2m = { sub: "CS2MNgcX1@clients", gty: "client-credentials", azp: "CS2MNgcX1" };
    await rejects(s.exchange.exchange(await s.token(m2m)), "ERR_EXCHANGE_TOKEN_KIND");
    await rejects(s.exchange.exchange(await s.token({ sub: "CS2MNgcX1@clients" })), "ERR_EXCHANGE_TOKEN_KIND");
    await rejects(s.exchange.exchange(await s.token({ gty: "client-credentials" })), "ERR_EXCHANGE_TOKEN_KIND");
    // Password and refresh-token grants are users' tokens.
    await s.exchange.exchange(await s.token({ gty: "refresh_token" }));
    const allowed = await setup(
      "auth0",
      {},
      auth0({ domain: AUTH0.domain, audience: AUTH0.audience, allowClientCredentials: true }),
    );
    expect((await allowed.exchange.exchange(await allowed.token(m2m))).subject).toBe("CS2MNgcX1@clients");
    expect(() => auth0({ domain: AUTH0.domain, audience: "a", allowClientCredentials: "yes" as never })).toThrowError(
      /true or false/,
    );
  });
});

describe("F11b: Supabase anonymous users only on request", () => {
  it("is_anonymous: true is refused by default and exchanged with allowAnonymous", async () => {
    const s = await setup("supabase");
    await rejects(s.exchange.exchange(await s.token({ is_anonymous: true })), "ERR_EXCHANGE_TOKEN_KIND");
    await rejects(s.exchange.exchange(await s.token({ is_anonymous: "true" })), "ERR_EXCHANGE_TOKEN_KIND");
    await s.exchange.exchange(await s.token({ is_anonymous: false }));
    const allowed = await setup("supabase", {}, supabase({ projectUrl: SUPABASE.projectUrl, allowAnonymous: true }));
    await allowed.exchange.exchange(await allowed.token({ is_anonymous: true }));
  });
});

describe("F10: replay", () => {
  it("onExchange gets one stable id per provider token, the same for its high-S twin, and can refuse reuse", async () => {
    const seen = new Set<string>();
    const events: ExchangeEvent[] = [];
    const s = await setup("supabase", {
      onExchange: (event) => {
        events.push(event);
        if (seen.has(event.id)) throw new Error("this token was exchanged before");
        seen.add(event.id);
      },
    });
    const token = await s.token();
    await s.exchange.exchange(token);
    // The other spelling of the same ES256 signature, (r, n - s), verifies too.
    const [h, p, sig] = token.split(".") as [string, string, string];
    const raw = Buffer.from(sig, "base64url");
    const n = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    const sValue = BigInt(`0x${raw.subarray(32).toString("hex")}`);
    const twin = `${h}.${p}.${Buffer.concat([raw.subarray(0, 32), Buffer.from((n - sValue).toString(16).padStart(64, "0"), "hex")]).toString("base64url")}`;
    expect(twin).not.toBe(token);
    const error = await rejects(s.exchange.exchange(twin), "ERR_EXCHANGE_DENIED");
    expect(error.message).toContain("exchanged before");
    expect(events).toHaveLength(2);
    expect(events[0]?.id).toBe(events[1]?.id);
    expect(events[0]).toMatchObject({
      issuer: `${SUPABASE.projectUrl}/auth/v1`,
      subject: SUPABASE.claims().sub,
      audience: "orders-api",
      expiresAt: NOW + 3600,
      actor: undefined,
    });
    // A token with a jti is identified by issuer and jti; another token gets another id.
    await s.exchange.exchange(await s.token({ jti: "j-1" }));
    await rejects(s.exchange.exchange(await s.token({ jti: "j-1", iat: NOW - 1 })), "ERR_EXCHANGE_DENIED");
    await s.exchange.exchange(await s.token({ jti: "j-2" }));
    expect(new Set(events.map((e) => e.id)).size).toBe(3);
    expect(events.map((e) => e.id.split(":")[0])).toEqual(["signed", "signed", "jti", "jti", "jti"]);
  });
});
