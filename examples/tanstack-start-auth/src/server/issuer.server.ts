// Step 1: the token issuer. One ML-DSA signing key; latticegate/issuer signs
// access tokens with it (RFC 9068 shape: typ at+jwt, iss, aud, iat, exp,
// jti) and publishes its public half as a JWK Set (RFC 9964 `AKP` keys).
// What this file adds is the example's policy: which algorithm the profile
// wants, and a demo key when none is configured.

import { type JwsAlgorithm, type JwtClaims, jwk, mldsa, type PublicJwk, policy } from "latticegate";
import { createIssuer as createTokenIssuer, type IssueOptions, type Issuer as TokenIssuer } from "latticegate/issuer";
import { BROWSER_AUDIENCE, SERVICE_AUDIENCE } from "~/audiences";
import type { DemoProfile } from "./config.server";

export interface Issuer {
  readonly issuer: string;
  readonly algorithm: JwsAlgorithm;
  readonly publicJwk: PublicJwk;
  /** `env`: loaded from ISSUER_PRIVATE_JWK. `generated`: a demo key made from a random seed at start-up. */
  readonly keySource: "env" | "generated";
  /** The latticegate issuer for the orders service's audience: `sign`, `jwks`, `jwksResponse`. */
  readonly tokens: TokenIssuer;
  /**
   * Step 5's tokens: the same key, but their own `iss` (`<issuer>/browser-demo`),
   * their own `aud` and 60 seconds, so that no verifier of the real issuer
   * accepts them.
   */
  readonly browserDemo: TokenIssuer;
  /**
   * Signs an access token for `claims.aud` (default: the orders service). A
   * latticegate issuer is made for one audience, so this keeps one per
   * audience, all with the same key.
   */
  sign(claims: JwtClaims, options?: IssueOptions): Promise<string>;
}

/**
 * Creates the issuer. The algorithm comes from the policy profile: the
 * profile's default for new signing keys (ML-DSA-65 for pq-web and compat,
 * ML-DSA-87 for cnsa2-strict). A key loaded from the environment must be one
 * the profile allows for signing, or start-up fails with what to do instead.
 */
export async function createIssuer(options: {
  profile: DemoProfile;
  issuer: string;
  privateJwk: string | undefined;
}): Promise<Issuer> {
  const { profile, issuer } = options;
  const summary = await policy.describe(profile);
  const wanted = mldsa.algorithms.find((algorithm) => algorithm === summary.signatures.default);
  if (wanted === undefined) {
    throw new Error(`profile ${profile} signs with ${summary.signatures.default}, which is not ML-DSA`);
  }

  let privateJwk: string;
  let keySource: Issuer["keySource"];
  if (options.privateJwk !== undefined) {
    // Production shape: the private JWK ({kty:"AKP", alg, kid, pub, priv})
    // lives in a secret store and reaches the process as configuration.
    privateJwk = options.privateJwk;
    keySource = "env";
  } else {
    // Demo shape: a fresh 32-byte seed. The seed IS the private key
    // (FIPS 204 key generation from ξ; RFC 9964 `priv`). Restarting the
    // server makes a new key, which invalidates every token and session.
    const seed = crypto.getRandomValues(new Uint8Array(32));
    try {
      privateJwk = JSON.stringify(await jwk.fromKeyPair({ algorithm: wanted, privateKey: seed }));
    } finally {
      seed.fill(0); // best effort: the JWK's `priv` string is a copy JavaScript cannot wipe
    }
    keySource = "generated";
  }

  const publicJwk = await jwk.toPublic(privateJwk); // validates the JWK, including pub-matches-priv
  const decision = await policy.check(profile, publicJwk.alg, "sign");
  if (!decision.permitted) {
    throw new Error(
      `ISSUER_PRIVATE_JWK holds an ${publicJwk.alg} key, but profile ${profile} does not allow ${publicJwk.alg} ` +
        `for signing (${decision.reasonText ?? decision.decision}). Make an ${wanted} key for this profile:\n` +
        `  node -e "import('latticegate').then(async ({ jwk }) => console.log(JSON.stringify(await jwk.generate('${wanted}'))))"\n` +
        "or unset ISSUER_PRIVATE_JWK to use a demo key.",
    );
  }
  const tokens = await createTokenIssuer({ issuer, key: privateJwk, audience: SERVICE_AUDIENCE });
  const byAudience = new Map<string, Promise<TokenIssuer>>([[SERVICE_AUDIENCE, Promise.resolve(tokens)]]);
  const forAudience = (audience: string) => {
    let found = byAudience.get(audience);
    if (found === undefined) {
      found = createTokenIssuer({ issuer, key: privateJwk, audience });
      byAudience.set(audience, found);
    }
    return found;
  };
  const browserDemo = await createTokenIssuer({
    issuer: `${issuer}/browser-demo`,
    key: privateJwk,
    audience: BROWSER_AUDIENCE,
    expiresIn: 60,
  });
  return {
    issuer,
    algorithm: publicJwk.alg,
    publicJwk,
    keySource,
    tokens,
    browserDemo,
    async sign(claims, signOptions) {
      const { aud, ...rest } = claims;
      if (aud !== undefined && typeof aud !== "string") {
        throw new Error("this example signs for one audience at a time");
      }
      // The latticegate issuer sets aud itself (and refuses it in the claims): pick the issuer by it.
      return (await forAudience(aud ?? SERVICE_AUDIENCE)).sign(rest, signOptions);
    },
  };
}
