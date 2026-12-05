# Rotate a signing key

**Use it when** you replace the issuer's signing key on a schedule, after a
suspected leak, or to move to another parameter set (ML-DSA-65 to
ML-DSA-87). A rotation must not refuse a single valid token, so the next key
is published before it signs, and the old key stays published until its
last token has expired. Tokens find their key by `kid`; the default `kid` is
the key's RFC 9964 thumbprint, so every new key has a new one.
`createIssuer` takes `nextKeys` and `previousKeys` for exactly this.

The order, with the default caches:

1. **Publish the next key** next to the current one (`nextKeys`). Nothing
   signs with it yet.
2. **Wait until every verifier has the new set**: the JWK Set's `max-age`
   (300 s) plus a verifier's cache (`maxAge`, 300 s), so 10 minutes. Then
   **sign with the next key** and keep the old public key published
   (`previousKeys`).
3. **Wait until the old key's last token has expired** (its lifetime, 300 s,
   plus the verifiers' clock tolerance, 60 s), then **stop publishing it**
   and delete the old private key.

If you skip step 1, verifiers still pick up the new key with one refetch the
first time a token names it, unless they refetched within the last cool-down
(30 s); then they refuse tokens of the new key until it ends. After a leak,
skip the waiting: remove the leaked key at once and accept that its tokens
are refused and their users sign in again.

## TypeScript

```ts
import { jwk } from "latticegate";
import { createAuthenticator } from "latticegate/auth";
import { createIssuer, type Issuer } from "latticegate/issuer";

const settings = { issuer: "https://id.example.com", audience: "orders-api" };
const current = await jwk.generate(); // in production: both private keys come from your secret manager
const next = await jwk.generate();

// 1. Publish the next key next to the current one. Nothing signs with it yet.
const step1 = await createIssuer({ ...settings, key: current, nextKeys: [await jwk.toPublic(next)] });
// 2. Ten minutes later: sign with the next key; keep the old public key so its tokens still verify.
const step2 = await createIssuer({ ...settings, key: next, previousKeys: [await jwk.toPublic(current)] });
// 3. Six minutes after that: stop publishing the old key, and delete its private key.
const step3 = await createIssuer({ ...settings, key: next });

/** What a verifier answers for `token` when the issuer publishes `issuer.jwks()`. */
async function status(issuer: Issuer, token: string): Promise<number> {
  const auth = createAuthenticator({ ...settings, keys: await issuer.jwks() });
  const request = new Request("https://api.example.com/orders", { headers: { authorization: `Bearer ${token}` } });
  return auth.authenticate(request).then(
    () => 200,
    (error) => auth.failure(error).status,
  );
}

const oldToken = await step1.sign({ sub: "user-123" });
const newToken = await step2.sign({ sub: "user-123" });
console.log("step 1 publishes", (await step1.jwks()).keys.length, "keys; old token:", await status(step1, oldToken)); // 2 keys; 200
console.log("step 2: old token", await status(step2, oldToken), "new token", await status(step2, newToken)); // 200 200
console.log("step 3: old token", await status(step3, oldToken), "new token", await status(step3, newToken)); // 401 200
```

Moving to another parameter set is the same rotation, with one step in
front: every verifier must accept the new algorithm before any token uses
it. Check that your profile permits it, widen the verifiers' `algorithms`
(or switch their `profile`), deploy them, and only then publish and sign:

```ts
import { jwk, policy } from "latticegate";
import { createAuthenticator } from "latticegate/auth";
import { createIssuer } from "latticegate/issuer";

const decision = await policy.check("nist-default", "ML-DSA-87", "sign");
if (!decision.permitted) throw new Error(decision.message);

const oldKey = await jwk.generate("ML-DSA-65");
const newKey = await jwk.generate("ML-DSA-87"); // a new seed: never reuse a seed across parameter sets
const issuer = await createIssuer({
  issuer: "https://id.example.com",
  audience: "orders-api",
  key: newKey,
  previousKeys: [await jwk.toPublic(oldKey)],
});

// Verifiers first: accept both while tokens of the old key are still in flight.
const auth = createAuthenticator({
  issuer: "https://id.example.com",
  audience: "orders-api",
  keys: await issuer.jwks(),
  algorithms: ["ML-DSA-65", "ML-DSA-87"],
});
const token = await issuer.sign({ sub: "user-123" });
const { algorithm } = await auth.authenticate(new Request("https://api.example.com/", { headers: { authorization: `Bearer ${token}` } }));
console.log(algorithm); // "ML-DSA-87"; drop "ML-DSA-65" from algorithms once its tokens have expired
```

## Rust

`latticegate-jose` has no issuer object; publish both keys in the set and
sign with the next one:

```rust
use latticegate_jose::{Algorithm, Claims, Error, Issuer, JwkSet, SigningKey, Verifier, profile};

fn verifier_for(set: JwkSet) -> Result<Verifier, Error> {
    Verifier::builder()
        .allow(profile::PQ_WEB)
        .issuer(Issuer::new("https://id.example.com").key_set(set))
        .audience("orders-api")
        .build()
}

fn main() -> Result<(), Error> {
    let claims = Claims::new("https://id.example.com", "user-123", "orders-api");
    let current = SigningKey::generate(Algorithm::MlDsa65)?;
    let old_token = current.sign_jwt(&claims)?;

    // Publish both, then sign with the next key.
    let next = SigningKey::generate(Algorithm::MlDsa65)?;
    let both = JwkSet::new().with_key(next.verifying_key()).with_key(current.verifying_key());
    let new_token = next.sign_jwt(&claims)?;
    let during = verifier_for(both)?;
    assert!(during.verify(&old_token).is_ok() && during.verify(&new_token).is_ok());

    // After the old key's tokens have expired, publish only the next key.
    let after = verifier_for(JwkSet::new().with_key(next.verifying_key()))?;
    assert!(matches!(after.verify(&old_token), Err(Error::KeyNotFound { .. })));
    assert!(after.verify(&new_token).is_ok());
    println!("rotated from {} to {}", current.kid(), next.kid());
    Ok(())
}
```

Services behind `AuthLayer` (`latticegate-tower`) pick up the new set with
the same rules as the TypeScript kit: within the cache lifetime, or at once
by one refetch when a token names an unknown key (at most one per
cool-down).

## Command line

The CLI makes the next key and prints key IDs; publishing is the issuer's
job (`nextKeys`, `previousKeys`).

```console
$ latticegate keygen --out issuer-next.jwk
Generated an ML-DSA-65 key pair (jwk format).
  private key: issuer-next.jwk (owner-only, mode 0600)   keep it secret
  public key:  issuer-next.pub.jwk
  key ID:      tsEGMujpwhCleZbv3dMr6qZhysxBGgGiPobL-7vANZQ   (RFC 7638 thumbprint)
Next: latticegate jwt sign --key issuer-next.jwk --claims claims.json
$ latticegate jwk thumbprint issuer.pub.jwk
5ptAqzcUItS7Uhv-ubnKvk0_-QwtedwOrE3pRjydUFo
```

## What can go wrong

| Symptom | Code | Fix |
| --- | --- | --- |
| Tokens of the new key are refused right after the switch | [`ERR_JWT_KEY_NOT_FOUND`](../errors.md#err_jwt_key_not_found) | You signed before verifiers had the set. Publish with `nextKeys` first and wait. |
| Old tokens are refused before they expire | [`ERR_JWT_KEY_NOT_FOUND`](../errors.md#err_jwt_key_not_found) | The old key left the set too early; keep it in `previousKeys` for the token lifetime plus the clock tolerance. |
| New-algorithm tokens are refused | [`ERR_JWT_ALGORITHM_NOT_ALLOWED`](../errors.md#err_jwt_algorithm_not_allowed) | Widen every verifier's `algorithms` (or `profile`) before signing with the new algorithm. |
| `createIssuer` refuses the keys | [`ERR_CONFIGURATION`](../errors.md#err_configuration) | A private JWK in `nextKeys` or `previousKeys`, or one key listed twice. |
