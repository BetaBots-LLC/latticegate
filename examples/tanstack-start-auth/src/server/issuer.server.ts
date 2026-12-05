// Step 1: the token issuer. One ML-DSA signing key, its public half
// published as a JWK Set (RFC 9964 `AKP` keys), and a function that signs
// short-lived access tokens.

import { type JwkSet, type JwsAlgorithm, type JwtClaims, jwk, jwt, mldsa, type PublicJwk, policy } from "latticegate";
import type { DemoProfile } from "./config.server";

export interface Issuer {
  readonly issuer: string;
  readonly algorithm: JwsAlgorithm;
  readonly publicJwk: PublicJwk;
  /** What `/.well-known/jwks.json` serves. */
  readonly jwks: JwkSet;
  /** `env`: loaded from ISSUER_PRIVATE_JWK. `generated`: a demo key made from a random seed at start-up. */
  readonly keySource: "env" | "generated";
  /**
   * Signs an access token (`typ: at+jwt`, RFC 9068). `iss` is this issuer
   * unless `options.issuer` names another one (step 5's demo tokens only).
   */
  sign(claims: JwtClaims, options?: { expiresIn?: number; issuer?: string }): Promise<string>;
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
  return {
    issuer,
    algorithm: publicJwk.alg,
    publicJwk,
    jwks: await jwk.keySet([publicJwk]),
    keySource,
    sign: (claims, signOptions) =>
      jwt.sign({ ...claims, iss: signOptions?.issuer ?? issuer }, privateJwk, {
        type: "at+jwt",
        ...(signOptions?.expiresIn === undefined ? {} : { expiresIn: signOptions.expiresIn }),
      }),
  };
}
