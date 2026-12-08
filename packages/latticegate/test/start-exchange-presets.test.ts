// The token exchanges that latticegate.dev's quick starts show for WorkOS, Firebase Authentication,
// Amazon Cognito, Microsoft Entra ID, Okta and Keycloak (examples/kit/exchange-*.ts), run here so
// that every code block of those pages comes from a tested file. Each is driven against a fake
// provider (WebCrypto keys, no network) at the JWK Set URL the provider documents: a valid token is
// exchanged, and one the preset exists to refuse is refused. The presets' every check is in the
// shared cases (crates/tower/tests/exchange-cases/cases.json).

import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { jwk, jwt } from "../dist/node.js";
import { NOW, type ProviderKey, providerKey, sign } from "./exchange-helpers.js";

type Edge = { request(path: string, init?: RequestInit): Response | Promise<Response> };

const ENTRA_TENANT = "aaaabbbb-0000-cccc-1111-dddd2222eeee";
const URLS = {
  workos: "https://api.workos.com/sso/jwks/client_123456789",
  firebase: "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com",
  cognito: "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE/.well-known/jwks.json",
  entra: `https://login.microsoftonline.com/${ENTRA_TENANT}/discovery/v2.0/keys`,
  okta: "https://example.okta.com/oauth2/default/v1/keys",
  keycloak: "https://keycloak.example.com/realms/myrealm/protocol/openid-connect/certs",
} as const;

describe("the quick starts' token exchange at the edge, for the presets of issue 32", () => {
  const realFetch = globalThis.fetch;
  const keys = new Map<string, ProviderKey>();
  const published = new Map<string, Record<string, unknown>>();

  beforeAll(async () => {
    process.env.EXCHANGE_PRIVATE_JWK ??= JSON.stringify(await jwk.generate());
    for (const [name, url] of Object.entries(URLS)) {
      const key = await providerKey("RS256", `${name}-start`);
      keys.set(name, key);
      // Microsoft Entra ID's key documents have no alg.
      const { alg: _alg, ...withoutAlg } = key.jwk;
      published.set(url, name === "entra" ? withoutAlg : key.jwk);
    }
    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      const key = published.get(url);
      return key ? Response.json({ keys: [key] }) : realFetch(input, init);
    });
  });

  afterAll(() => {
    vi.unstubAllGlobals();
  });

  const keyOf = (name: string) => {
    const key = keys.get(name);
    if (!key) throw new Error(`no fake provider ${name}`);
    return key;
  };

  const post = (edge: Edge, subjectToken: string) =>
    edge.request("/oauth/token", {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
        subject_token: subjectToken,
        subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
        audience: "orders-api",
      }),
    });

  /** Exchanges `subjectToken` at the edge's token endpoint; returns the minted token's claims. */
  const exchange = async (edge: Edge, subjectToken: string) => {
    const response = await post(edge, subjectToken);
    expect(response.status).toBe(200);
    const { access_token } = (await response.json()) as { access_token: string };
    const published = await (await edge.request("/.well-known/jwks.json")).json();
    const { claims } = await jwt.verify(access_token, published, {
      algorithms: ["ML-DSA-65"],
      issuer: "https://edge.example.com",
      audience: "orders-api",
      typ: "at+jwt",
    });
    return claims;
  };

  const refused = async (edge: Edge, subjectToken: string) => (await post(edge, subjectToken)).status;

  it("WorkOS: a session's access token is exchanged; one issued to another application is refused", async () => {
    const { edge } = await import("../examples/kit/exchange-workos.js");
    const iss = "https://api.workos.com/user_management/client_123456789";
    const claims = {
      iss,
      sub: "user_01HSTART",
      client_id: "client_123456789",
      sid: "session_01HSTART",
      iat: NOW,
      exp: NOW + 300,
    };
    expect(await exchange(edge, await sign(keyOf("workos"), claims))).toMatchObject({
      sub: "user_01HSTART",
      latticegate_upstream: { iss, alg: "RS256" },
    });
    expect(await refused(edge, await sign(keyOf("workos"), { ...claims, client_id: "client_987654321" }))).toBe(400);
  });

  it("Firebase: an ID token is exchanged; a session cookie is refused", async () => {
    const { edge } = await import("../examples/kit/exchange-firebase.js");
    const iss = "https://securetoken.google.com/my-project-1234";
    const claims = {
      iss,
      aud: "my-project-1234",
      sub: "uid-start",
      iat: NOW,
      exp: NOW + 3600,
      auth_time: NOW,
      firebase: { sign_in_provider: "password", identities: {} },
    };
    expect(await exchange(edge, await sign(keyOf("firebase"), claims))).toMatchObject({
      sub: "uid-start",
      latticegate_upstream: { iss, alg: "RS256" },
    });
    const cookie = { ...claims, iss: "https://session.firebase.google.com/my-project-1234" };
    expect(await refused(edge, await sign(keyOf("firebase"), cookie))).toBe(400);
  });

  it("Amazon Cognito: an access token is exchanged; an ID token is refused", async () => {
    const { edge } = await import("../examples/kit/exchange-cognito.js");
    const iss = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE";
    const claims = {
      iss,
      sub: "aaaaaaaa-start",
      client_id: "1example23456789",
      token_use: "access",
      username: "start-user",
      iat: NOW,
      exp: NOW + 3600,
    };
    expect(await exchange(edge, await sign(keyOf("cognito"), claims))).toMatchObject({
      sub: "aaaaaaaa-start",
      latticegate_upstream: { iss, alg: "RS256" },
    });
    const idToken = { ...claims, client_id: undefined, aud: "1example23456789", token_use: "id" };
    expect(await refused(edge, await sign(keyOf("cognito"), idToken))).toBe(400);
  });

  it("Microsoft Entra ID: a v2.0 access token for the API is exchanged (keys without alg); a v1.0 token is refused", async () => {
    const { edge } = await import("../examples/kit/exchange-entra.js");
    const iss = `https://login.microsoftonline.com/${ENTRA_TENANT}/v2.0`;
    const claims = {
      iss,
      aud: "11112222-bbbb-3333-cccc-4444dddd5555",
      sub: "entra-start",
      tid: ENTRA_TENANT,
      scp: "access_as_user",
      ver: "2.0",
      iat: NOW,
      exp: NOW + 3600,
    };
    expect(await exchange(edge, await sign(keyOf("entra"), claims))).toMatchObject({
      sub: "entra-start",
      latticegate_upstream: { iss, alg: "RS256" },
    });
    const v1 = { ...claims, iss: `https://sts.windows.net/${ENTRA_TENANT}/`, ver: "1.0" };
    expect(await refused(edge, await sign(keyOf("entra"), v1))).toBe(400);
  });

  it("Okta: an access token of the default authorization server is exchanged; the org server's is refused", async () => {
    const { edge } = await import("../examples/kit/exchange-okta.js");
    const iss = "https://example.okta.com/oauth2/default";
    const claims = {
      iss,
      aud: "api://default",
      sub: "user@example.com",
      cid: "0oastart",
      uid: "00ustart",
      iat: NOW,
      exp: NOW + 3600,
    };
    expect(await exchange(edge, await sign(keyOf("okta"), claims))).toMatchObject({
      sub: "user@example.com",
      latticegate_upstream: { iss, alg: "RS256" },
    });
    const org = { ...claims, iss: "https://example.okta.com" };
    expect(await refused(edge, await sign(keyOf("okta"), org))).toBe(400);
  });

  it("Keycloak: an access token for the service is exchanged; one whose aud is only account is refused", async () => {
    const { edge } = await import("../examples/kit/exchange-keycloak.js");
    const iss = "https://keycloak.example.com/realms/myrealm";
    const claims = {
      iss,
      aud: ["orders-service", "account"],
      azp: "frontend-client",
      sub: "kc-start",
      typ: "Bearer",
      iat: NOW,
      exp: NOW + 300,
    };
    expect(await exchange(edge, await sign(keyOf("keycloak"), claims))).toMatchObject({
      sub: "kc-start",
      latticegate_upstream: { iss, alg: "RS256" },
    });
    expect(await refused(edge, await sign(keyOf("keycloak"), { ...claims, aud: "account" }))).toBe(400);
  });
});
