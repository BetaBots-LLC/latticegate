# latticegate-aws-kms

A [`latticegate-jose`](https://crates.io/crates/latticegate-jose) signer for
AWS KMS: issue post-quantum access tokens (ML-DSA, RFC 9964) with a key held
in AWS KMS. `AccessTokenIssuerBuilder::signer` takes it instead of a
`SigningKey`, and the issuer verifies every signature KMS returns before it
issues a token
([ADR 0019](https://latticegate.dev/docs/project/decisions/0019-remote-signers)).

> [!note] Not in 0.1.1
> This crate is published with the next release.

> [!warning] Status: experimental, unaudited, not yet exercised against AWS KMS
> latticegate is unaudited. This crate makes no claim about AWS KMS beyond
> what AWS documents
> ([compliance.md](https://latticegate.dev/docs/concepts/compliance)).
> It has not yet been exercised against the real service: its tests run the
> real AWS SDK client against a local stand-in that signs with
> latticegate's own ML-DSA. A mismatch with what KMS signs would end in
> `Error::SignerSignatureInvalid` for every token, not in an accepted token.
> An opt-in test and a recorder of real signatures are described under
> [Repository layout](#repository-layout).

## Install

```sh
cargo add latticegate-jose latticegate-aws-kms aws-sdk-kms aws-config tokio
```

Rust 1.94.1 or later, the minimum of the `aws-sdk-kms` this crate is
tested with (the core crates of latticegate need 1.85). It accepts
`aws-sdk-kms` 1.76.0 or later, the first release with ML-DSA, and depends on
it without its default features: the client, its HTTP stack, credentials,
Region, retries and timeouts are yours, as for any AWS SDK client. Before
`aws-sdk-kms` 1.136 its default features include `rustls`, the legacy HTTPS
client on rustls 0.21 (RUSTSEC-2026-0098 and -0099); the tests here use
`default-features = false, features = ["default-https-client", "rt-tokio"]`,
which keeps the current client only. **Run it
in a Tokio runtime**: the SDK's default client panics when polled outside
one (the issuer turns a panicking signer into `Error::SignerUnavailable`).

## Use

```rust no_run
use latticegate_aws_kms::AwsKmsSigner;
use latticegate_jose::{AccessClaims, AccessTokenIssuer};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;

    // At start-up: reads the key's public key once and checks it is the key you expect.
    let signer = AwsKmsSigner::builder(aws_sdk_kms::Client::new(&config), "alias/token-issuer")
        .expected_thumbprint(std::env::var("ISSUER_KEY_THUMBPRINT")?) // recommended in production
        .build()
        .await?;
    let issuer = AccessTokenIssuer::builder()
        .issuer("https://id.example.com")
        .audience("orders-api")
        .signer(signer)
        .build()?;

    // After sign-in: one KMS Sign call per token.
    let token = issuer.sign_async(&AccessClaims::new("user-123").scope("orders:read")).await?;
    Ok(())
}
```

The complete, tested example, with errors and rotation, is the recipe
[Sign tokens with a key in AWS KMS](https://latticegate.dev/docs/recipes/sign-with-aws-kms).

`AwsKmsSigner::new(client, kms_key_id)` (or `AwsKmsSigner::builder(client,
kms_key_id).kid(..).expected_thumbprint(..).timeout(..).build()`):

- calls `GetPublicKey` once and checks that the key is an asymmetric
  signing key (`KeyUsage` `SIGN_VERIFY`) with key spec `ML_DSA_44`,
  `ML_DSA_65` or `ML_DSA_87`, signing algorithm `ML_DSA_SHAKE_256`, and a
  public key that is a SubjectPublicKeyInfo of that parameter set (RFC 9881,
  read with `latticegate`'s strict DER parser); otherwise
  `Error::Configuration`;
- checks that the key is the one you meant: when the identifier is a key ARN
  or a key ID, the ARN KMS answers must be that key's; with
  `expected_thumbprint` (the RFC 9964 thumbprint of the public key, from
  `signer.public_key().thumbprint()` in a trusted environment, once), the
  public key must have it. Without a pin, whatever key the client reaches at
  start-up (another endpoint from `AWS_ENDPOINT_URL_KMS` or the shared
  config, another account) becomes the key the issuer publishes: pin it in
  production;
- states the key's public key with its RFC 9964 thumbprint as `kid` (or
  yours), and `max_message_len` 4096, KMS's limit for a `RAW` message;
  `key_arn()` is the key's ARN, for your logs, never in tokens or the JWK
  Set;
- signs with `Sign`, `MessageType::Raw`,
  `SigningAlgorithmSpec::MlDsaShake256` and the **key ARN** it read at
  start-up, not the alias, so pointing an alias at another key does not
  change the key a running issuer signs with; and checks that every answer
  names that key and that algorithm.

The role needs `kms:GetPublicKey` and `kms:Sign` on the key's ARN. A key
policy that matches on `kms:RequestAlias` does not match these `Sign`
requests: grant by key ARN.

## What leaves the process

Each token's signing input, its header and claims, goes to KMS. A token
whose signing input is over 4096 bytes is refused by the issuer before
anything is sent (`Error::Configuration`, naming its largest claim).

## Errors

| `latticegate_jose::Error` | When | What to do |
| --- | --- | --- |
| `SignerUnavailable` | KMS throttled, timed out (the issuer's `signer_timeout`, default 5 s), was unreachable or failed inside; the client found no credentials now; more than `max_signatures_in_flight` (default 128) signatures were waiting | Answer 503 with `Retry-After`; check KMS's health, your request quota and the client's credentials |
| `SignerRefused` | The key is disabled, pending deletion or missing, or the role may not use it | Fix the key or the policy; retrying will not help |
| `SignerSignatureInvalid` | KMS answered for another key or algorithm, or the issuer's check of the signature failed | Check the key identifier, the Region and the endpoint |
| `Configuration` | At start-up: a key that is not an ML-DSA signing key, an answer for another key than a key ARN or key ID names, a public key without the expected thumbprint | Create the key with `--key-spec ML_DSA_65 --key-usage SIGN_VERIFY`; check the identifier, the endpoint and the Region |

Messages name the KMS error code and what to do; they never contain the
key's ARN, the account or the message that was to be signed.

## Repository layout

This crate is outside latticegate's Cargo workspace, with its own
`Cargo.lock` and `deny.toml`, so that the AWS SDK enters neither the
workspace's lockfile and dependency checks nor its minimum Rust version.
Its tests run the real AWS SDK client against a local stand-in for KMS
([`tools/kms-stand-in`](https://github.com/BetaBots-LLC/latticegate/tree/main/tools/kms-stand-in)),
which needs Node.js and the built npm packages:

```sh
pnpm install && pnpm --filter latticegate build && pnpm --filter latticegate-aws-kms build
cargo test --workspace --locked --manifest-path signers/aws-kms/Cargo.toml
```

The stand-in signs with the same ML-DSA as the verifiers, so these tests
cannot show a difference from what KMS really signs; two things can, and
neither runs in CI:

- `tests/real_kms.rs`, ignored unless run with `--ignored` and
  `LATTICEGATE_AWS_KMS_TEST_KEY` naming a key (credentials and Region from
  the default chain);
- `node scripts/record-aws-kms-vector.mjs`, with the same variable, records
  one real signature (public data only) in `vectors/aws-kms/`, which turns
  on the offline test of the workspace member `recorded/` (and its
  TypeScript twin), verifying it with the ordinary verifier. Until a file is
  recorded, that test is reported as ignored.

The crate's lockfile follows the npm side's waiting period: no dependency
younger than 14 days, except where a version floor of the workspace or a
yank requires one ([releasing.md](https://latticegate.dev/docs/project/releasing)).

## Licence

MIT or Apache-2.0, at your option.
