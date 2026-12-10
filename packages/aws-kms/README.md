# latticegate-aws-kms

A [latticegate](https://github.com/BetaBots-LLC/latticegate/tree/main/packages/latticegate)
signer for AWS KMS: issue post-quantum access tokens (ML-DSA, RFC 9964) with
a key held in AWS KMS. `createIssuer` from `latticegate/issuer` takes
it as `signer` instead of a private key, and verifies every signature KMS
returns before it issues a token
([ADR 0019](https://latticegate.dev/docs/project/decisions/0019-remote-signers)).

> [!note] Not in 0.1.1
> This package is published with the next release.

> [!warning] Status: experimental, unaudited, not yet exercised against AWS KMS
> latticegate is unaudited. This package makes no claim about AWS KMS
> beyond what AWS documents
> ([compliance.md](https://latticegate.dev/docs/concepts/compliance)).
> It has not yet been exercised against the real service: its tests run the
> real AWS SDK client against a local stand-in that signs with
> latticegate's own ML-DSA. A mismatch with what KMS signs would end in
> `ERR_SIGNER_SIGNATURE_INVALID` for every token, not in an accepted token.
> An opt-in test and a recorder of real signatures are described under
> [Tests](#tests).

## Install

```sh
npm install latticegate latticegate-aws-kms @aws-sdk/client-kms
```

`latticegate` and `@aws-sdk/client-kms` are peer dependencies: you make
and configure the KMS client, as for any AWS SDK client. Node.js 20 or
later.

## Use

```ts no-run
import { KMSClient } from "@aws-sdk/client-kms";
import { createIssuer } from "latticegate/issuer";
import { createAwsKmsSigner } from "latticegate-aws-kms";

// At start-up: reads the key's public key once and checks it.
const signer = await createAwsKmsSigner({
  client: new KMSClient({}), // region, credentials, retries and timeouts: yours
  kmsKeyId: "alias/token-issuer", // a key ID, key ARN, alias name or alias ARN
  expectedThumbprint: process.env.ISSUER_KEY_THUMBPRINT, // the key you expect: recommended in production
});
const issuer = await createIssuer({ issuer: "https://id.example.com", audience: "orders-api", signer });

// After sign-in: one KMS Sign call per token.
const token = await issuer.sign({ sub: "user-123", scope: "orders:read" });
```

The complete, tested example, with errors and rotation, is the recipe
[Sign tokens with a key in AWS KMS](https://latticegate.dev/docs/recipes/sign-with-aws-kms).

`createAwsKmsSigner({ client, kmsKeyId, kid?, expectedThumbprint?, timeout? })`:

- calls `GetPublicKey` once (within `timeout` seconds, default 5) and checks
  that the key is an asymmetric signing key (`KeyUsage` `SIGN_VERIFY`) with
  key spec `ML_DSA_44`, `ML_DSA_65` or `ML_DSA_87`, signing algorithm
  `ML_DSA_SHAKE_256`, and a public key that is a SubjectPublicKeyInfo of
  that parameter set (RFC 9881); otherwise it rejects with
  `ERR_CONFIGURATION`;
- checks that the key is the one you meant: when `kmsKeyId` is a key ARN or
  a key ID, the ARN KMS answers must be that key's; with
  `expectedThumbprint` (the RFC 9964 thumbprint of the public key, from
  `await jwk.thumbprint(signer.publicKey)` in a trusted environment, once),
  the public key must have it. Without a pin, whatever key the client
  reaches at start-up (another endpoint from `AWS_ENDPOINT_URL_KMS` or the
  shared config, another account) becomes the key the issuer publishes:
  pin it in production;
- resolves to a `Signer` with `algorithm`, `publicKey` (a public JWK; `kid`
  only if you pass one, so tokens carry the key's RFC 9964 thumbprint by
  default), `maxMessageLength` (4096, KMS's limit for a `RAW` message) and
  `keyArn` (the key's ARN, for your logs; never in tokens or the JWK Set);
- signs with `Sign`, `MessageType: "RAW"`, `SigningAlgorithm:
  "ML_DSA_SHAKE_256"` and the **key ARN** it read at start-up, not the
  alias, so pointing an alias at another key does not change the key a
  running issuer signs with; and checks that every answer names that key
  and that algorithm.

The role needs `kms:GetPublicKey` and `kms:Sign` on the key's ARN. A key
policy that matches on `kms:RequestAlias` does not match these `Sign`
requests: grant by key ARN.

## What leaves the process

Each token's signing input, its header and claims, goes to KMS. Keep
secrets out of claims, as you would anyway: tokens are readable by whoever
holds them. A token whose signing input is over 4096 bytes is refused by
the issuer before anything is sent (`ERR_INVALID_ARGUMENT`, naming its
largest claim).

## Errors

| Code | When | What to do |
| --- | --- | --- |
| `ERR_SIGNER_UNAVAILABLE` | KMS throttled, timed out (`signerTimeout` of `createIssuer`, default 5 s), was unreachable or failed inside; the client found no credentials now; more than `maxSignaturesInFlight` (default 128) signatures were waiting | Answer 503 with `Retry-After`; check KMS's health, your request quota and the client's credentials |
| `ERR_SIGNER_REFUSED` | The key is disabled, pending deletion or missing, or the role may not use it (`DisabledException`, `KMSInvalidStateException`, `NotFoundException`, `AccessDeniedException`, ...) | Fix the key or the policy; retrying will not help |
| `ERR_SIGNER_SIGNATURE_INVALID` | KMS answered for another key or algorithm, or the issuer's check of the signature failed | Check the key identifier, the Region and the endpoint |
| `ERR_CONFIGURATION` | At start-up: options, a key that is not an ML-DSA signing key, an answer for another key than a key ARN or key ID names, a public key without the expected thumbprint | Create the key with `--key-spec ML_DSA_65 --key-usage SIGN_VERIFY`; check `kmsKeyId`, the endpoint and the Region |

Messages name the KMS error code and what to do; they never contain the
key's ARN, the account or the message that was to be signed. Every code is
in the [error reference](https://latticegate.dev/docs/reference/errors).

## Tests

`pnpm --filter latticegate-aws-kms test` runs the real AWS SDK client
against a local stand-in for KMS
([`tools/kms-stand-in`](https://github.com/BetaBots-LLC/latticegate/tree/main/tools/kms-stand-in)):
a loopback server that speaks the KMS protocol, signs with latticegate's own
ML-DSA and can be told to misbehave (a wrong signature, a signature by
another key, one byte short or long, another algorithm, another key's ARN,
a key that changes, refusals, throttling, a slow answer). It needs the built
`latticegate` package (`pnpm --filter latticegate build`). Nothing reaches
AWS. The stand-in signs with the same ML-DSA as the verifiers, so these
tests cannot show a difference from what KMS really signs; two things can:

- an opt-in test against a real key, skipped unless
  `LATTICEGATE_AWS_KMS_TEST_KEY` names one (credentials and Region from the
  SDK's default chain; never in CI);
- `node scripts/record-aws-kms-vector.mjs`, with the same variable, records
  one real signature (public data only) in `vectors/aws-kms/`, which turns on
  an offline test in both languages that verifies it with the ordinary
  verifier. Until a file is recorded, that test is reported as skipped.

## Licence

MIT or Apache-2.0, at your option.
