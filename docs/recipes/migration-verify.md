# Verify during a migration

**Use it when** your issuer signs ES256 or RS256 tokens today and you are
moving it to ML-DSA. For a while your APIs must accept both. Move verifiers
first (they must accept ML-DSA before any issuer sends it), then issuers,
then switch classical acceptance off per API. Classical algorithms are
quantum-vulnerable: accept them for verification only, for a bounded time,
and never sign new tokens with them.

> [!warning] What the TypeScript package does not do
> The npm package `latticegate` verifies ML-DSA tokens only. It contains no
> classical algorithm (passing `"ES256"` in `algorithms` is
> [`ERR_ALGORITHM_NOT_ENABLED`](../errors.md#err_algorithm_not_enabled)), no
> migration phase and no verifier metrics. The one verifier that accepts
> classical and post-quantum tokens side by side, under one policy, is the
> Rust crate `latticegate-jose` with its `classical` feature (also in the
> CLI). The middleware (`requireAuth`, `createAuthenticator`, and
> `AuthLayer` in `latticegate-tower`) accepts post-quantum tokens only, by
> design. In TypeScript, keep your existing JWT library for the classical
> tokens and route to it as shown below; once classical traffic has stopped,
> replace the router with the middleware ([Protect an API](protect-an-api.md)).
> If the classical tokens come from an identity provider you keep (Clerk,
> Auth0, Supabase Auth, any OpenID Connect provider), `latticegate/exchange`
> verifies them once at your edge and mints ML-DSA tokens for your services
> instead ([Exchange a Clerk session token](exchange-clerk-token.md)).

## Rust: the migration verifier

`Cargo.toml` (the `classical` feature is off by default and needs Rust 1.87):

```toml
latticegate-jose = { version = "0.1", features = ["classical"] }
```

```rust
use latticegate_jose::{
    Algorithm, Claims, Error, Issuer, JwkSet, MigrationPhase, SigningKey, Verifier, profile,
};

/// The issuer's published JWK Set during the migration: its existing ES256 key
/// (here the example key of RFC 7515, Appendix A.3) and its new ML-DSA-65 key.
fn issuer_jwks(ml_dsa: &SigningKey) -> String {
    let es256 = r#"{"kty":"EC","crv":"P-256","alg":"ES256","kid":"legacy-es256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;
    format!(r#"{{"keys":[{es256},{}]}}"#, ml_dsa.verifying_key().to_jwk())
}

fn migrating_verifier(jwks: &str) -> Result<Verifier, Error> {
    Verifier::builder()
        .allow(profile::PQ_WEB)
        .allow(&[Algorithm::Es256]) // exactly what your issuer signs with today
        .phase(MigrationPhase::AcceptClassicalAndPostQuantum) // the second, deliberate statement
        .issuer(Issuer::new("https://id.example.com").key_set(JwkSet::from_json(jwks)?))
        .audience("orders-api")
        .build()
}

fn main() -> Result<(), Error> {
    let key = SigningKey::generate(Algorithm::MlDsa65)?;
    let verifier = migrating_verifier(&issuer_jwks(&key))?;

    let token = key.sign_jwt(&Claims::new("https://id.example.com", "user-123", "orders-api"))?;
    let verified = verifier.verify(&token)?;
    if !verified.post_quantum {
        // Log verified.algorithm, verified.issuer and verified.key_id: who still sends classical tokens?
    }

    // Meter: when `classical` stays at zero for longer than your longest token lifetime, switch off.
    let metrics = verifier.metrics();
    println!("post-quantum {} / classical {} / rejected {}", metrics.post_quantum, metrics.classical, metrics.rejected);

    // The end state is the default phase, PostQuantumOnly. A configuration that still allows a
    // classical algorithm there does not build, so a forgotten line cannot reopen the classical path.
    let leftover = Verifier::builder()
        .allow(profile::PQ_WEB)
        .allow(&[Algorithm::Es256])
        .issuer(Issuer::new("https://id.example.com").key(key.verifying_key()))
        .audience("orders-api")
        .build();
    assert!(matches!(leftover, Err(Error::Configuration(_))));
    Ok(())
}
```

While a verifier accepts classical tokens, every trusted classical key can
forge tokens for its issuer once classical signatures can be forged, even
if that issuer already signs everything with ML-DSA. Pin each issuer that
has finished migrating with `Issuer::post_quantum_only()` (its classical
keys are then ignored) and keep the window short. The full walkthrough,
including several issuers, is in the
[`latticegate-jose` README](../../crates/jose/README.md#migration-walkthrough).

## TypeScript: route classical tokens to your existing library

Send every token to `latticegate` unless its header names one of the
classical algorithms you still accept; send those to the verifier you use
today, pinned to those algorithms. The header is read without verifying,
which is safe here because it only chooses which verifier runs, and each
verifier enforces its own algorithms, issuer, audience and keys. A dated
policy decision says until when classical tokens are accepted at all.

```ts
import { jwt, policy, type JwtClaims, type VerificationKeys } from "latticegate";
import { createIssuer } from "latticegate/issuer";
import { createRemoteJwkSet } from "latticegate/jwks";

type ClassicalVerifier = (token: string) => Promise<JwtClaims>;

/** The token's alg header, decoded WITHOUT verifying. It only picks which verifier runs. */
function unverifiedAlg(token: string): string {
  try {
    const header = (token.split(".")[0] ?? "").replace(/-/g, "+").replace(/_/g, "/");
    const { alg } = JSON.parse(atob(header)) as { alg?: unknown };
    return typeof alg === "string" ? alg : "";
  } catch {
    return ""; // not a JWS: latticegate rejects it below
  }
}

export function createMigratingVerifier(options: {
  issuer: string;
  audience: string;
  postQuantumKeys: VerificationKeys; // the issuer's ML-DSA keys: createRemoteJwkSet(its JWK Set URL)
  classicalAlgorithms: readonly string[]; // what the issuer signs with today, for example ["ES256"]
  verifyClassical: ClassicalVerifier; // your existing library, pinned to classicalAlgorithms
  profile: "compat" | "nist-default"; // decides until when classical tokens are accepted
}) {
  const counts = { postQuantum: 0, classical: 0 };

  async function verify(token: string): Promise<JwtClaims> {
    const alg = unverifiedAlg(token);
    if (!options.classicalAlgorithms.includes(alg)) {
      const { claims } = await jwt.verify(token, options.postQuantumKeys, {
        algorithms: ["ML-DSA-65"],
        issuer: options.issuer,
        audience: options.audience,
        typ: "at+jwt", // createIssuer's access tokens
      });
      counts.postQuantum++;
      return claims;
    }
    const decision = await policy.check(options.profile, alg, "verify");
    if (!decision.permitted) throw new Error(`${alg} tokens are no longer accepted: ${decision.message}`);
    const claims = await options.verifyClassical(token);
    counts.classical++; // log the issuer and key: who still sends classical tokens?
    return claims;
  }

  return { verify, counts };
}

// Try it. The classical verifier here is a stand-in; use your existing library (fragment below).
const issuer = await createIssuer({ issuer: "https://id.example.com", key: process.env.ISSUER_PRIVATE_JWK, audience: "orders-api" });
const verifier = createMigratingVerifier({
  issuer: "https://id.example.com",
  audience: "orders-api",
  postQuantumKeys: createRemoteJwkSet("https://id.example.com/.well-known/jwks.json"),
  classicalAlgorithms: ["ES256"],
  verifyClassical: async () => {
    throw new Error("no classical verifier in this demo");
  },
  profile: "compat",
});
const token = await issuer.sign({ sub: "user-123" });
console.log((await verifier.verify(token)).sub, verifier.counts);

// Ask today when the classical path closes under the profile.
for (const date of ["2030-12-31", "2031-01-01", "2036-01-01"]) {
  const { decision, until } = await policy.check("compat", "ES256", "verify", { date });
  console.log(date, decision, until ?? "");
}
```

With the [`jose`](https://github.com/panva/jose) package as the existing
verifier:

```ts no-run
import { createRemoteJWKSet, jwtVerify } from "jose";

const legacyKeys = createRemoteJWKSet(new URL("https://id.example.com/.well-known/jwks.json"));
const verifyClassical = async (token: string) =>
  (await jwtVerify(token, legacyKeys, { algorithms: ["ES256"], issuer: "https://id.example.com", audience: "orders-api" })).payload;
```

When `counts.classical` stays at zero for longer than the longest
classical token lifetime, delete the classical branch and the old library.

## Command line

The CLI accepts classical tokens only when built with the `classical`
feature (`cargo install latticegate-cli --locked --features classical`; the
prebuilt binaries on GitHub Releases have it) and run with
`--accept-classical` and the classical algorithm in the allow-list. Here `jwks.json` holds the issuer's ES256 and ML-DSA-65 public
keys and `legacy.jwt` is an ES256 token:

```console
$ latticegate jwt verify --key jwks.json --issuer https://id.example.com --audience orders-api legacy.jwt
error: token rejected: the token's algorithm "ES256" is not in the allow-list (ML-DSA-65, ML-DSA-44, from profile pq-web)
hint: if you expect this algorithm, pass --alg for it or choose a profile that accepts it
$ latticegate jwt verify --key jwks.json --alg ML-DSA-65 --alg ES256 --accept-classical --issuer https://id.example.com --audience orders-api legacy.jwt
warning: accepting quantum-vulnerable algorithms (ES256) during a migration; anyone who can forge them can forge tokens for this issuer
warning: accepted a token signed with ES256, which is quantum-vulnerable, only because of --accept-classical
Valid token.
  algorithm:  ES256 (QUANTUM-VULNERABLE)
  issuer:     https://id.example.com
  key:        JWK Set with 2 usable key(s)
  subject:    user-456
  allow-list: ML-DSA-65, ES256 (from --alg)
  issued:     2026-12-05T15:47:37Z (now)
  expires:    2026-12-05T15:52:37Z (in 5m 0s)
claims:
{
  "aud": "orders-api",
  "exp": 1796485957,
  "iat": 1796485657,
  "iss": "https://id.example.com",
  "sub": "user-456"
}
```

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| `"ES256"` in the npm package's `algorithms` | [`ERR_ALGORITHM_NOT_ENABLED`](../errors.md#err_algorithm_not_enabled) | The npm package has no classical algorithms; route classical tokens as above, or use the Rust verifier. |
| Classical tokens reach a post-quantum-only verifier | [`ERR_JWT_ALGORITHM_NOT_ALLOWED`](../errors.md#err_jwt_algorithm_not_allowed) | Expected after the switch; during the window, route them to the classical verifier. |
| Rust: a classical algorithm allowed without the migration phase | [`ERR_CONFIGURATION`](../errors.md#err_configuration) (`Error::Configuration`) | Add `.phase(MigrationPhase::AcceptClassicalAndPostQuantum)`, or remove the classical algorithm. |
| A classical key published without `alg` is ignored | — (`JwkSet::skipped` says why) | Publish `alg`, or load with `JwkSet::from_json_with_default_algorithm`. |
| The profile's date for the algorithm has passed | `decision.permitted === false` | The transition is over: stop accepting that algorithm. |
