// Everything this example reads from the environment, in one place.
// The `.server.ts` suffix makes TanStack Start refuse to bundle this file
// (or anything that imports it) into browser code.

import { randomBytes } from "node:crypto";

/** The three migration stages this example demonstrates. */
export const PROFILES = ["compat", "pq-web", "cnsa2-strict"] as const;
export type DemoProfile = (typeof PROFILES)[number];

export interface Config {
  /** The policy profile: which algorithms may sign and verify, and until when. */
  readonly profile: DemoProfile;
  /** Where this app is served. Also the token issuer (`iss`). */
  readonly origin: string;
  readonly issuer: string;
  /**
   * Where the orders service fetches the issuer's keys. Configured, never
   * derived from a request: a verifier that builds this URL from the `Host`
   * header lets anyone point it at their own keys.
   */
  readonly jwksUrl: string;
  /** Where the backend-for-frontend calls the orders service. */
  readonly serviceUrl: string;
  /** The issuer's private JWK (JSON) from a secret store, or undefined to make a demo key at start-up. */
  readonly issuerPrivateJwk: string | undefined;
  /** HMAC-SHA-256 key that protects session references. */
  readonly sessionSecret: Uint8Array;
  /** Whether `sessionSecret` came from the environment (`false`: random per process). */
  readonly sessionSecretFromEnv: boolean;
}

/** Reads the configuration. Every variable is optional: the defaults are the safe ones. */
export function configFromEnv(env: NodeJS.ProcessEnv = process.env): Config {
  const profile = env.LATTICEGATE_PROFILE ?? "pq-web";
  if (!isDemoProfile(profile)) {
    throw new Error(
      `LATTICEGATE_PROFILE=${JSON.stringify(profile)} is not one this example supports. ` +
        `Use one of: ${PROFILES.join(", ")} (or leave it unset for pq-web).`,
    );
  }
  const origin = (env.PUBLIC_ORIGIN ?? `http://localhost:${env.PORT ?? "3030"}`).replace(/\/+$/, "");
  const secret = env.SESSION_SECRET;
  return {
    profile,
    origin,
    issuer: origin,
    jwksUrl: `${origin}/.well-known/jwks.json`,
    serviceUrl: `${origin}/api/orders`,
    issuerPrivateJwk: env.ISSUER_PRIVATE_JWK || undefined,
    sessionSecret: secret === undefined || secret === "" ? new Uint8Array(randomBytes(32)) : sessionSecret(secret),
    sessionSecretFromEnv: secret !== undefined && secret !== "",
  };
}

export function isDemoProfile(value: string): value is DemoProfile {
  return (PROFILES as readonly string[]).includes(value);
}

function sessionSecret(value: string): Uint8Array {
  const bytes = new Uint8Array(Buffer.from(value, "base64url"));
  if (bytes.length < 32 || Buffer.from(bytes).toString("base64url") !== value) {
    throw new Error(
      "SESSION_SECRET must be at least 32 random bytes, base64url without padding. " +
        "Make one with: node -e \"console.log(crypto.randomBytes(32).toString('base64url'))\"",
    );
  }
  return bytes;
}
