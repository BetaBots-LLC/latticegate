# Sign tokens with a key in AWS KMS

> [!note] Not in 0.1.1
> The `signer` option, `latticegate-aws-kms` (npm) and `latticegate-aws-kms`
> (crates.io) are published with the next release.

**Use it when** your signing key must stay in a key-management service: a
policy, an auditor or your own threat model says the private key may not be
in the issuer's memory, its environment or its secret store. AWS KMS signs
with ML-DSA ([its documentation](https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html)),
so the issuer can hand it each token to sign. Everything else stays as it
is: verifiers see ordinary ML-DSA tokens and the same JWK Set.

What changes, and why ([ADR 0019](../decisions/0019-remote-signers.md)):

- **What leaves the process**: each token's signing input, its header and
  its claims, goes to KMS to be signed (`MessageType: RAW`). Keep secrets
  out of claims, as you would anyway: tokens are readable by whoever holds
  them.
- **Every signature is checked.** The issuer verifies each signature KMS
  returns with the public key it read when it started, through the same
  verifier that checks tokens, before it returns a token. A wrong key or
  region fails on the first token, never with a token that does not verify.
- **A size limit**: KMS signs messages of up to 4096 bytes. A token whose
  signing input is longer is refused before anything is sent
  (`ERR_INVALID_ARGUMENT` naming its largest claim). Typical access tokens
  use a few hundred bytes of it.
- **Latency**: one call to KMS per token. Each call is priced and counts
  against the account's KMS request quota. At most 128 signatures wait at
  once (`maxSignaturesInFlight`, `max_signatures_in_flight`); one more is
  refused at once with `ERR_SIGNER_UNAVAILABLE`.
- **Not yet exercised against the real service.** The signers are tested
  with the real AWS SDK clients against a local stand-in that signs with
  latticegate's own ML-DSA, so the tests cannot show a difference from what
  KMS really signs for a `RAW` message. Such a difference would end in
  `ERR_SIGNER_SIGNATURE_INVALID` for every token, not in an accepted token.
  Before relying on it, run the opt-in test or record a vector with your key
  (the packages' READMEs say how).

## The key

Create an asymmetric signing key with an ML-DSA key spec, and let the
issuer's role read its public key and sign with it:

```sh
aws kms create-key --key-spec ML_DSA_65 --key-usage SIGN_VERIFY --description "token issuer"
aws kms create-alias --alias-name alias/token-issuer --target-key-id <KeyId from the output>
```

```json
{
  "Effect": "Allow",
  "Action": ["kms:GetPublicKey", "kms:Sign"],
  "Resource": "arn:aws:kms:<region>:<account>:key/<key-id>"
}
```

The signer resolves an alias once, at start-up, and signs with the key ARN
it found. Grant by key ARN: a key policy that matches on
`kms:RequestAlias` does not match its `Sign` requests.

**Pin the key in production.** Whatever key the client reaches at start-up
becomes the key the issuer publishes, and the client follows
`AWS_ENDPOINT_URL_KMS`, the shared config's `endpoint_url` and the Region of
its environment. Take the key's thumbprint once, from a trusted environment
(`await jwk.thumbprint(signer.publicKey)`, or
`signer.public_key().thumbprint()` in Rust), keep it in your configuration,
and pass it as `expectedThumbprint` (`expected_thumbprint`): a signer that
finds another key is not made. A key ARN or key ID as the identifier is
checked against the ARN KMS answers as well; an alias cannot be.

## TypeScript

`npm install latticegate latticegate-aws-kms @aws-sdk/client-kms`. The
client is yours: region, credentials, retries and timeouts come from the
environment as for any AWS SDK client.

```ts
import { KMSClient } from "@aws-sdk/client-kms";
import { jwt, LatticegateError } from "latticegate";
import { createIssuer } from "latticegate/issuer";
import { createAwsKmsSigner } from "latticegate-aws-kms";

const kmsKeyId = process.env.ISSUER_KMS_KEY_ID; // "alias/token-issuer", or the key's ARN
if (kmsKeyId === undefined) throw new Error("set ISSUER_KMS_KEY_ID");

// At start-up: reads the public key once and checks it is an ML-DSA signing key, and the one you expect.
const expectedThumbprint = process.env.ISSUER_KEY_THUMBPRINT; // recommended in production (see above)
const signer = await createAwsKmsSigner({
  client: new KMSClient({}),
  kmsKeyId,
  ...(expectedThumbprint === undefined ? {} : { expectedThumbprint }),
});
const issuer = await createIssuer({ issuer: "https://id.example.com", audience: "orders-api", signer });
console.log("signing with", signer.keyArn, "as kid", issuer.keyId); // the ARN for your logs; never in tokens

// After sign-in: one KMS call per token.
async function tokenFor(userId: string): Promise<Response> {
  try {
    const token = await issuer.sign({ sub: userId, scope: "orders:read" });
    return Response.json({ access_token: token, token_type: "Bearer" });
  } catch (error) {
    if (error instanceof LatticegateError && error.code === "ERR_SIGNER_UNAVAILABLE") {
      return new Response(null, { status: 503, headers: { "retry-after": "5" } }); // KMS did not answer: try later
    }
    throw error; // ERR_SIGNER_REFUSED, ERR_SIGNER_SIGNATURE_INVALID: a configuration to fix, not a request to retry
  }
}

const answer = await tokenFor("user-123");
const { access_token } = (await answer.json()) as { access_token: string };
// Verifiers see an ordinary ML-DSA token and the usual JWK Set (serve issuer.jwksResponse()).
const { claims } = await jwt.verify(access_token, await issuer.jwks(), {
  algorithms: ["ML-DSA-65"],
  issuer: "https://id.example.com",
  audience: "orders-api",
  typ: "at+jwt",
});
console.log(claims.sub); // user-123
```

## Rust

`cargo add latticegate-jose latticegate-aws-kms aws-sdk-kms aws-config tokio`.
The issuer signs with `sign_async`; with a signer, the synchronous `sign`
refuses and says so.

```rust
use latticegate_aws_kms::AwsKmsSigner;
use latticegate_jose::{AccessClaims, AccessTokenIssuer, Issuer, Verifier, profile};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Region, credentials, retries and timeouts: the AWS SDK's, from the environment.
    let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let kms_key_id = std::env::var("ISSUER_KMS_KEY_ID")?; // "alias/token-issuer", or the key's ARN

    // At start-up: reads the public key once and checks it is an ML-DSA signing key,
    // and the one you expect (recommended in production, see above).
    let mut builder = AwsKmsSigner::builder(aws_sdk_kms::Client::new(&config), kms_key_id);
    if let Ok(thumbprint) = std::env::var("ISSUER_KEY_THUMBPRINT") {
        builder = builder.expected_thumbprint(thumbprint);
    }
    let signer = builder.build().await?;
    println!("signing with {}", signer.key_arn()); // for your logs; never in tokens
    let issuer = AccessTokenIssuer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .signer(signer)
        .build()?;

    // After sign-in: one KMS call per token. Error::SignerUnavailable: KMS did not
    // answer (answer 503 with Retry-After); SignerRefused, SignerSignatureInvalid:
    // a configuration to fix, not a request to retry.
    let claims = AccessClaims::new("user-123").scope("orders:read");
    let token = issuer.sign_async(&claims).await?;

    // Verifiers see an ordinary ML-DSA token and the usual JWK Set.
    let verifier = Verifier::builder()
        .allow(profile::PQ_WEB)
        .issuer(Issuer::new("https://id.example.com").key_set(issuer.jwk_set()))
        .audience("orders-api")
        .require_type("at+jwt")
        .build()?;
    let verified = verifier.verify(&token)?;
    println!("{}", verified.claims.sub.unwrap_or_default());
    Ok(())
}
```

## Rotation

Asymmetric KMS keys have no automatic or on-demand rotation
([AWS: rotate keys](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html)):
a rotation is a new KMS key, introduced with the three steps of
[Rotate a signing key](rotate-signing-key.md):

1. Create the next key and make a second signer for it. Publish its public
   key next to the current one: `nextKeys: [nextSigner.publicKey]`
   (`.next_key(next_signer.public_key())`). Nothing signs with it yet.
2. Ten minutes later, sign with the next signer and keep the old public key
   published: `signer: nextSigner, previousKeys: [currentSigner.publicKey]`.
   Point the alias at the new key now, if you use one: a running issuer
   keeps signing with the key it resolved at start-up.
3. Once the old key's last token has expired (its lifetime plus the
   verifiers' clock tolerance), stop publishing it. Then disable the old KMS
   key and schedule its deletion; never before its last token expired.

The issuer cannot see a key's state. If the key is disabled or scheduled
for deletion, every token fails with `ERR_SIGNER_REFUSED` (Rust
`Error::SignerRefused`), no other key is tried, and tokens already issued
keep verifying, since the JWK Set still serves the public key.

## What can go wrong

| Symptom | Code | What to do |
| --- | --- | --- |
| KMS throttles, times out (`signerTimeout`, 5 s by default) or is down; too many signatures waiting | [`ERR_SIGNER_UNAVAILABLE`](../errors.md#err_signer_unavailable) | Answer 503 with `Retry-After`; check KMS's health, your request quota and the client's credentials |
| The key is disabled, pending deletion, missing, or the role may not use it | [`ERR_SIGNER_REFUSED`](../errors.md#err_signer_refused) | Fix the key or the policy; retrying will not help |
| A signature that does not verify under the key read at start-up | [`ERR_SIGNER_SIGNATURE_INVALID`](../errors.md#err_signer_signature_invalid) | Check the key identifier, the region and the endpoint; if they are right, stop issuing and investigate |
| The key is not an ML-DSA signing key, or not the one pinned | [`ERR_CONFIGURATION`](../errors.md#err_configuration), at start-up | Create the key with `--key-spec ML_DSA_65 --key-usage SIGN_VERIFY`; check the identifier, the endpoint and the Region |
| A signing input over 4096 bytes | [`ERR_INVALID_ARGUMENT`](../errors.md#err_invalid_argument) | Keep claims small; put large data behind an identifier |

latticegate makes no claim about AWS KMS beyond what AWS documents
([compliance.md](../compliance.md#remote-signers-aws-kms)).
