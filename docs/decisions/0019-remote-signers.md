---
title: "ADR 0019: Remote signers: the issuer signs through a key-management service and verifies what it gets back"
status: proposed
date: 2026-12-09
---

# ADR 0019: Remote signers

## Context

`createIssuer` (TypeScript) and `AccessTokenIssuer` (Rust) hold the private
key in the process: a seed ([ADR 0004](0004-seed-only-private-keys.md))
that the application loads from its secret store. Many teams must keep
signing keys in a key-management service or a hardware module instead, and
AWS KMS signs with ML-DSA. Issue 37 asks for a signer interface in both
languages ("given the bytes to sign, return the signature", asynchronous,
with the public key and key ID available up front) that the issuer takes in
place of a key; a first implementation for AWS KMS, outside the core
packages; and an issuer that verifies every signature it gets back before
it returns a token, so that a misconfigured key or region fails at once. It
asks for a decision first on the shape of the interface (pre-hash or
external μ changes what leaves the process), where implementations live,
and how key rotation works when the key is remote.

## Facts

Read on 2026-12-09.

**AWS KMS and ML-DSA**, from AWS's documentation:

- Key specs `ML_DSA_44`, `ML_DSA_65`, `ML_DSA_87`; "AWS KMS supports the
  ML_DSA_SHAKE_256 signing algorithm for all of the ML-DSA key specs"; "The
  private key that generates signatures never leaves AWS KMS unencrypted"
  ([key spec reference](https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html#key-spec-mldsa)).
- "AWS KMS supports asymmetric key signatures for messages up to 4 KB using
  the `RAW` message type. For larger messages, you must externally compute
  the 64-byte message representation μ … Use the `EXTERNAL_MU` message type
  … The signatures produced by the externally computed μ are the same as the
  `RAW` ones when using the same message and private key. Note that this
  signing is different from the pre-hash ML-DSA or HashML-DSA"
  ([ML-DSA keys in AWS KMS](https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html)).
  The same page: "AWS KMS creates and protects all ML-DSA keys and signature
  operations in FIPS 140-3 Security Level 3 validated hardware security
  modules" (AWS's statement, not this project's).
- `Sign` ([API reference](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html)):
  request `KeyId`, `Message` (blob, "Minimum length of 1. Maximum length of
  4096"), `MessageType` (`RAW | DIGEST | EXTERNAL_MU`; for `EXTERNAL_MU`
  "the length of the `Message` value must be 64 bytes"), `SigningAlgorithm`,
  `GrantTokens`, `DryRun`; response `KeyId` ("The Amazon Resource Name (key
  ARN) of the asymmetric KMS key that was used to sign the message"),
  `Signature` (at most 6144 bytes), `SigningAlgorithm`. Errors include
  `DisabledException`, `KMSInvalidStateException`, `NotFoundException`,
  `InvalidKeyUsageException` (HTTP 400) and `KeyUnavailableException`,
  `KMSInternalException`, `DependencyTimeoutException` (HTTP 500). There is
  **no context-string parameter**.
- The context is empty: for `EXTERNAL_MU`, "construct a message prefix. The
  prefix contains a domain separator, the length of any context, and the
  context. The default for the domain separator and context length is
  zero", which is RFC 9964's empty context. Signing is **hedged**: "AWS KMS
  supports a hedged variant of ML-DSA signing, as described in … FIPS 204
  section 3.4" ([offline verification](https://docs.aws.amazon.com/kms/latest/developerguide/offline-operations.html#mldsa-offline-verification)).
- `GetPublicKey` ([API reference](https://docs.aws.amazon.com/kms/latest/APIReference/API_GetPublicKey.html))
  answers `PublicKey`, "a DER-encoded X.509 public key, also known as
  `SubjectPublicKeyInfo` (SPKI), as defined in RFC 5280", with `KeyId` (the
  key ARN), `KeySpec`, `KeyUsage` and `SigningAlgorithms`.
- Key stores: "Custom key stores support only symmetric encryption KMS
  keys" ([key type reference](https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-compare.html)),
  so ML-DSA keys live in the AWS KMS key store; the same page lets
  multi-Region keys be asymmetric.
- Rotation: "Neither automatic nor on-demand key rotation is supported for
  the following types of KMS keys, but you can rotate these KMS keys
  manually: Asymmetric KMS keys, HMAC KMS keys, KMS keys in custom key
  stores"; manual rotation is a new key, with aliases pointed at it
  ([rotating keys](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html)).
- CloudTrail's example entry for `Sign` records `messageType`, `keyId` and
  `signingAlgorithm` among its `requestParameters`, not the message
  ([CloudTrail: Sign](https://docs.aws.amazon.com/kms/latest/developerguide/ct-sign.html)).
  That is an example, not a statement of what is kept.
- **Not established**: in which Regions ML-DSA keys are available today.
  The ML-KEM section says "ML-KEM keys are not available in the China
  Regions"; the ML-DSA section has no such note, and AWS's launch
  announcement of June 2025 named US West (N. California) and Europe
  (Milan) "with the remaining commercial AWS Regions to follow". Nothing
  below depends on it: a key spec a Region does not offer fails when the key
  is created, before latticegate is involved.

**The SDKs**:

- `@aws-sdk/client-kms` (AWS SDK for JavaScript v3), Apache-2.0, Node.js 20
  or later; 3.1188.0 is the latest on npm (2026-12-09); the tests use
  3.1180.0 (2026-11-29), old enough for pnpm's minimum release age. It
  speaks the AWS JSON 1.1 protocol (`AwsJson1_1Protocol`,
  `X-Amz-Target: TrentService.Sign`). `new SignCommand({ KeyId, Message,
  MessageType, SigningAlgorithm })` resolves to `{ KeyId, Signature,
  SigningAlgorithm }`, `GetPublicKeyCommand({ KeyId })` to `{ KeyId,
  KeySpec, KeyUsage, PublicKey, SigningAlgorithms }`, blobs as
  `Uint8Array`; `client.send(command, { abortSignal })` cancels a call
  (the SDK's models, through Context7, and the installed package).
- `aws-sdk-kms` (AWS SDK for Rust) 1.136.0 is the latest (crates.io,
  2026-12-09), Apache-2.0, `rust-version` 1.94.1, as `aws-config` 1.14.0 and
  the `aws-smithy-*` crates. The first release with the ML-DSA key specs,
  `ML_DSA_SHAKE_256` and `EXTERNAL_MU` is 1.76.0 (2025-06-12; its
  `src/types/_key_spec.rs`, `_signing_algorithm_spec.rs` and
  `_message_type.rs` have them, 1.75.0's do not): the crate's floor. Its
  lockfile pins 1.134.0 (2026-11-25), the newest at least 14 days old. `client.sign().key_id(..).message(Blob)
  .message_type(MessageType::Raw).signing_algorithm(SigningAlgorithmSpec::MlDsaShake256)
  .send().await` returns `SignOutput` or an `SdkError` (`ServiceError`,
  `TimeoutError`, `DispatchFailure`, `ResponseError`,
  `ConstructionFailure`); error codes through `ProvideErrorMetadata`. Its
  default features add an HTTP client (hyper, rustls) and Tokio; with
  `default-features = false` it builds requests for a client someone else
  configured. Resolved for this repository (2026-12-09), the lockfile of a
  crate that uses it, with `aws-config` and Tokio for its tests, holds 201
  packages, 38 of them not in the workspace's `Cargo.lock`; without default
  features, the SDK adds 20 crates (`aws-sdk-kms`, `aws-smithy-*`,
  `aws-sigv4`, `aws-types`, ...) to what the workspace already builds.

**This repository**: [ADR 0014](0014-runtime-cryptography-in-javascript.md)
split signing into "prepare the bytes" and "run the primitive" for the
JavaScript runtime's own ML-DSA: `DetachedSigningKey` and
`jws::UnsignedJws` in `latticegate-jose`, behind the
`hazmat-external-signature` feature, and the WebAssembly export
`jwtSignPrepare`, which builds `jwt.sign`'s signing input from a private
JWK whose seed is held elsewhere. `latticegate-mldsa` computes and signs an
external μ behind its `hazmat` feature, and `latticegate`'s AWS-LC backend
refuses external μ ([ADR 0016](0016-a-second-backend-aws-lc.md)). Both
issuers rotate with `nextKeys`/`next_key` and `previousKeys`/`previous_key`
and publish the signing key's public key first; a key's `kid` is the JWK's
`kid` if it has one, otherwise its RFC 9964 thumbprint.

## Decision

### 1. The interface carries the raw signing input, and only that

A signer receives the exact JWS signing input, `BASE64URL(header) '.'
BASE64URL(claims)` (RFC 7515, Section 5.1), and returns an ML-DSA signature
of it with the empty context (RFC 9964, Section 5). AWS KMS is called with
`MessageType: RAW`. There is no external-μ form and no pre-hash form, and
no option to choose one.

What leaves the process is therefore the token's header (`alg`, `kid`,
`typ`) and its claims (`sub`, `scope`, `client_id`, the caller's own claims,
`iss`, `aud`, `iat`, `exp`, `jti`). That is the cost of this decision, and it
is stated in the recipe and the threat model. The reasons:

- It is the operation RFC 9964 and the local path perform: pure ML-DSA of
  the signing input. The service computes μ itself, including `tr`, the
  hash of the public key it holds, so a service signing with another key
  produces a signature that fails verification rather than one bound to
  the key the issuer believes in.
- External μ is ML-DSA's internals (FIPS 204, Algorithm 7, lines 6 and 7).
  In this repository it exists only behind `hazmat` in `latticegate-mldsa`,
  the AWS-LC backend refuses it, and the npm package exposes nothing of the
  kind (ADR 0014, decision 5). Offering it would put a hazmat function
  behind a public, non-hazmat interface.
- With external μ the service signs a 64-byte value it cannot interpret,
  and the claims stay local. Neither form lets the service restrict what it
  signs (a key policy cannot see the message), so external μ protects the
  claims' confidentiality from the provider, not the signatures' meaning.
  Access tokens carry identifiers and scopes, not secrets: they are
  readable by everyone who holds them.
- Access tokens fit. RAW takes 1 to 4096 bytes; a typical access token's
  signing input is 300 to 600 bytes.

**The size limit.** A signer states the longest message it signs whole
(`maxMessageLength` / `Signer::max_message_len`; 4096 for AWS KMS). The
issuer computes the signing input first and refuses a token whose input is
longer, **before anything is sent**: never cut, never switched to another
form. The error is the one the issuer gives for a token too large for the
verifiers (`ERR_INVALID_ARGUMENT` in TypeScript, `Error::Configuration` in
Rust), naming the signer's limit and the largest claim, with "keep access
tokens small, and put large data behind an identifier". Against the
verifiers' 16,384-byte limit: a 4096-byte signing input makes tokens of
7,324 (ML-DSA-44), 8,509 (ML-DSA-65) and 10,267 (ML-DSA-87) bytes, so with
AWS KMS the signer's limit binds first. The verifiers' limit is still
checked first, so a token over both gets the usual message.

### 2. Safe by construction, with no hazmat

The signer interface is public API, not `hazmat`: whatever a signer does,
the issuer returns only tokens that verify under the key it publishes.

- **Read once, checked at creation.** The issuer reads the signer's
  algorithm, public key and message limit once, when it is created
  (`createIssuer` is asynchronous, `AccessTokenIssuerBuilder::build` is
  synchronous; both before the first request), and checks there that the
  algorithm is ML-DSA-44, -65 or -87, that it is the public key's (the JWK's
  `alg` in TypeScript, `VerifyingKey::algorithm` in Rust), and that the
  limit is above zero. The `alg` header is written from that algorithm, so
  the three agree by construction. TypeScript reads each member of the
  signer object once, `sign` included, so a getter cannot answer
  differently later. The public key the tokens name and are verified with
  is the issuer's own frozen copy; `issuer.publicKey` is a separate copy, so
  changing it changes neither the header nor the check (Rust hands out
  clones of a private `VerifyingKey`). Exactly one of a key and a signer;
  the signer's time limit and bound on signatures in flight only with a
  signer; the signer's public key counts in the duplicate check of the
  published keys. Nothing is signed to create an issuer.
- **Every signature verified, by the token verifier.** After the signer
  answers, the issuer checks the signature's length, assembles the token,
  and verifies it with the public key read at creation, through the same
  code that verifies tokens: Rust builds a `Verifier` that allows the
  signer's algorithm, trusts this issuer with that one key, requires the
  token's audience and `at+jwt`, with the token's `iat` as the current time;
  TypeScript calls `jwt.verify` with the same options. Only a token that
  passes is returned. The cost is one ML-DSA verification per token (a
  fraction of a millisecond: ADR 0014's measurements), beside a network
  round trip to the service.
- **Every failure typed, no token.** Three new error codes, in both
  languages:

  | Case | TypeScript code (kind) | Rust `latticegate_jose::Error` (`kind()`) |
  | --- | --- | --- |
  | The signer threw, timed out, or the service answered that it cannot sign now (throttling, internal error, network) | `ERR_SIGNER_UNAVAILABLE` (`unavailable`) | `SignerUnavailable` (`Unavailable`, a new `ErrorKind`) |
  | The service refused, and trying again will not help (disabled, pending deletion, missing, no permission, wrong key usage) | `ERR_SIGNER_REFUSED` (`configuration`) | `SignerRefused` (`Configuration`) |
  | A wrong, truncated or over-long signature, one by another key, a public key that changed, an answer naming another key or algorithm, an answer that is not bytes | `ERR_SIGNER_SIGNATURE_INVALID` (`configuration`) | `SignerSignatureInvalid` (`Configuration`) |

  Not kind `signature`: that kind says a received token may be forged, and
  here no token exists. A signer reports why it did not sign with a
  `LatticegateError` carrying one of these codes (TypeScript; anything else
  thrown is `ERR_SIGNER_UNAVAILABLE`) or a `SignerError` (Rust:
  `Unavailable`, `Refused`, `InvalidResponse`). Either way the issuer
  rebuilds the error: the code, and the signer's text cut to 300 characters
  with control and non-ASCII characters replaced, inside the issuer's own
  advice; in TypeScript no `cause` and no other property of the thrown
  value is kept (a wrapped SDK error may carry ARNs, account and request
  identifiers), and reading the thrown value (a getter, a Proxy) cannot
  escape as anything but `ERR_SIGNER_UNAVAILABLE`. Each message says what
  to do next: retry later and answer 503; fix the key or its policy; check
  the key identifier, the Region and the endpoint, and if they are right
  treat the signing path as faulty and stop issuing.
- **A deadline, in both languages.** `signerTimeout` (seconds) and
  `signer_timeout` (a `Duration`): 5 seconds by default, as a JWK Set
  fetch, more than zero and at most 60. TypeScript races the signer with a
  timer and aborts the `AbortSignal` it passed to `sign`; Rust drops (so
  cancels) the signer's future. A signer that answers after the deadline
  answers no one.
- **A bound on signatures in flight.** `maxSignaturesInFlight` and
  `max_signatures_in_flight`: 128 by default, from 1 to 10,000. One more
  fails at once with `ERR_SIGNER_UNAVAILABLE`, without asking the signer.
  A flood of requests while the service is slow or throttling (the SDKs
  retry, so one `Sign` can take seconds) then ties up neither the service's
  quota nor the issuer's memory, and in Rust no more than that many futures
  wait on the timer. 128 is the in-flight count of about 2,500 signatures a
  second at 50 ms each, so it binds when the service stalls or throttles,
  rarely in normal operation (the account's KMS request quota for ML-DSA
  was not established here); an issuer that needs more says so.
- **A panicking signer** (Rust) ends its signature with `SignerUnavailable`,
  not the caller's task: the issuer polls the signer's future inside
  `catch_unwind` with `AssertUnwindSafe`, which is sound here because after a
  panic the future is never polled again (it is dropped, inside
  `catch_unwind` too) and the issuer shares no state with the signer's code.
  Builds with `panic = "abort"` abort as they would anywhere. The AWS SDK's
  default client panics when polled outside a Tokio runtime; the AWS crate's
  documentation says to run it in one.
- **Copies.** TypeScript passes the signer a copy of the message and takes
  a copy of the signature (`Uint8Array.prototype.slice`, which refuses a
  Proxy or an array), so a signer that changes either afterwards changes
  nothing checked or returned; a test changes the returned buffer at every
  later microtask turn and finds every token valid. In Rust the signature
  is an owned `Vec<u8>`.

### 3. The key ID

As for a local key: the public key's `kid` if the signer's public key
carries one, otherwise its RFC 9964 thumbprint. The AWS signers state the
public key without a `kid` by default, so tokens carry the thumbprint and a
new KMS key gets a new `kid`, which rotation needs. A `kid` option sets
another. The caller ties the `kid` to the remote key through the signer's
`keyArn` / `key_arn()`, the ARN `GetPublicKey` answered, for logs and
inventories. The ARN is never put in tokens or in the JWK Set by default:
it names the account and the Region.

### 4. Rotation when the key is remote

- **A rotation is a new KMS key**, since AWS KMS does not rotate
  asymmetric keys. It is introduced with the issuer's three steps, as for a
  local key: (1) make a second signer for the new key and publish its public
  key as a next key; (2) after the verifiers' caches have it (the JWK Set's
  `max-age` plus their cache, ten minutes with the defaults), sign with the
  new signer and publish the old public key as a previous key; (3) when the
  old key's last token has expired (its lifetime plus the verifiers' clock
  tolerance: at most 86,400 + 600 seconds after the switch), stop
  publishing it. Only then disable the old KMS key and schedule its
  deletion.
- **The ARN is fixed at start-up.** The AWS signers resolve the key
  identifier once (`GetPublicKey`) and sign with the key ARN it answered,
  then check that each `Sign` answer names that ARN and `ML_DSA_SHAKE_256`.
  Pointing an alias at the new key therefore changes nothing for a running
  issuer, which keeps signing with the key it publishes; a restart picks up
  the new key, which must have been published first. The cost: a key policy
  that matches on `kms:RequestAlias` does not match these `Sign` requests;
  grant by key ARN (the README and the recipe say so).
- **The key found at start-up is the one meant.** Whatever key the client
  reaches when the signer is made becomes the key the issuer publishes, and
  the client follows `AWS_ENDPOINT_URL_KMS`, the shared config's
  `endpoint_url` and its Region. So when the identifier is a key ARN, the ARN
  `GetPublicKey` answers must equal it, and when it is a key ID (or a
  multi-Region key ID), the answered ARN must end with it; an alias can name
  any key. The optional pin `expectedThumbprint` / `expected_thumbprint`
  (the public key's RFC 9964 thumbprint, RFC 7638) is checked at start-up
  too; the recipe recommends it for production.
- **What the issuer cannot know**: the key's state (enabled, disabled,
  pending deletion, unavailable) until a call fails. Then every token fails
  with `ERR_SIGNER_REFUSED` (disabled, pending deletion, missing, denied) or
  `ERR_SIGNER_UNAVAILABLE` (throttled, unavailable, unreachable). The issuer
  never falls back to another key or to a local key, retries nothing beyond
  the client's own retry policy, and keeps publishing the public key, so
  tokens already issued keep verifying until they expire. An issuer has one
  signer: failing over between two keys would put two signing keys in
  service at once, and is not offered.

### 5. Where implementations live

The interface is in the core packages, which gain no dependency:
`latticegate-jose` (the trait `Signer`, `SignFuture`, `SignerError`,
`AccessTokenIssuerBuilder::signer`, `AccessTokenIssuer::sign_async`) and
`latticegate/issuer` (the type `Signer`, `createIssuer({ signer })`). The
AWS implementations are packages of their own:

- **Rust: `latticegate-aws-kms` in `signers/aws-kms/`, a crate outside the
  Cargo workspace with its own `Cargo.lock` and `deny.toml`**, as
  `bindings/python` and `fuzz/` are. It depends on `aws-sdk-kms` with
  default features off (from 1.76.0, the first release with ML-DSA) and
  takes an `aws_sdk_kms::Client` the caller made. Its `rust-version` is that
  of the SDK it is tested with, 1.94.1. Its lockfile follows the waiting
  period of the npm side: no dependency younger than 14 days, except where a
  floor of the workspace or a yank requires one ([releasing.md](../releasing.md)).
  The published crate holds its sources and README only (`include`); its
  tests, which run a script of the repository, and the workspace member
  `recorded/` (below) are not published. A workspace member was the
  alternative and was rejected: it would add the SDK's 38 packages to the
  workspace's `Cargo.lock` and its `cargo deny` check (and to every
  Dependabot update of it), break `cargo +1.85 check --workspace` (the MSRV
  job), and compile the SDK in every workspace build and test; a feature of
  `latticegate-jose` would do the same, and would tie the SDK's MSRV and
  its release pace to the core crate's. Users who do not depend on
  `latticegate-aws-kms` get none of the SDK in any of these layouts: the
  gain is the repository's own checks, lockfile and MSRV line. The price is paid at release:
  `scripts/publish-crates.sh` publishes it by `--manifest-path`, after
  `latticegate-jose` and `latticegate` (it cannot be in `cargo publish
  --workspace`), never below 0.2.0, the first core with `Signer`; its dry
  run builds the crate as packaged against the workspace's packaged crates
  (patched in for crates.io), so that a crate that would not build fails
  before anything is uploaded; its first version is published by hand
  ([releasing.md](../releasing.md)); its lockfile is updated on its own
  (`cargo update --manifest-path signers/aws-kms/Cargo.toml`, and a
  Dependabot entry); `scripts/check-release-version.py` keeps its version
  in step; CI runs its own job.
- **TypeScript: `latticegate-aws-kms` in `packages/aws-kms/`**, a pnpm
  workspace member like `latticegate-mcp`, with `@aws-sdk/client-kms` and
  `latticegate` as peer dependencies: the application installs the SDK it
  already configures, and `latticegate` installs nothing new.
- **The local stand-in for KMS** (`tools/kms-stand-in/`) is one program for
  both languages' tests: a loopback HTTP server on Node.js that speaks AWS
  JSON 1.1 for `GetPublicKey` and `Sign`, signs with this repository's
  first-party ML-DSA (the npm package forced to its WebAssembly build) and
  encodes public keys with Node.js's own WebCrypto, so the two SPKI parsers
  are checked against an encoder that is neither. The Rust tests therefore
  need Node.js and the npm build; the CI job has both. The same program
  runs the AWS recipe in `scripts/check-recipes.mjs`.

### 6. Asynchrony in Rust, without a runtime

`Signer::sign` returns `SignFuture<'a>`, a `Pin<Box<dyn Future<Output =
Result<Vec<u8>, SignerError>> + Send + 'a>>`: object-safe (the issuer holds
an `Arc<dyn Signer>`), sendable between threads, and from the standard
library only. An `async fn` in the trait was not chosen: it is not
object-safe, and Rust 1.85 cannot require its future to be `Send`. So
`latticegate-jose` keeps no runtime dependency and its MSRV of 1.85.

The issuer's deadline needs a timer, and the standard library has none
without a thread. One timer thread per process keeps every remote
signature's deadline: started at the first remote signature, it holds a heap
of deadlines and sleeps on a condition variable until the earliest, then
wakes the futures whose deadlines passed. A signature that ends first drops
its deadline, which the heap holds weakly and prunes when it is mostly dead
entries, so memory follows the signatures waiting. The thread's own
failures fail closed: if it cannot be started, the signature fails with
`SignerUnavailable` before the signer is asked (the next one tries again);
if it panics, every signature waiting fails at once with that error and the
next one starts a new thread. The first design, a helper thread per
signature, was dropped after review: a flood of requests while the service
throttled would have parked one thread per signature until the process hit
its thread limit. Unit tests hold that 4,000 signatures waiting at once on a
signer that never answers use one thread, all end at the deadline, and leave
nothing in the heap; that a planted panic of the timer fails the waiting
signature at once and a new thread takes over; and that a timer that cannot
start fails closed. The timer wakes each task inside `catch_unwind`: a waker
that panics (an executor's bug, a closed channel) keeps no other signature
waiting, does not end the thread, and, when the thread is already unwinding,
does not abort the process. The thread belongs to the process that started
it: a child made with `fork` starts its own at its first remote signature
(the timer records the process ID), but a fork while another thread holds
the timer's lock leaves that lock held in the child, so forking a process
once it signs remotely is not supported.

The deadline is looked at before the signer is polled and again when it
answers: the signer is not polled once its deadline has passed, and an
answer that arrives after it is discarded (`SignerUnavailable`). Neither
`sign` nor its future may block the thread (a synchronous HSM or PKCS#11
call, blocking HTTP): the issuer cannot interrupt such a call, which holds
the caller's task and its executor thread for as long as it lasts; the
trait's documentation says so, and that blocking work belongs on a thread
of its own (`spawn_blocking`). The AWS signer does not block. TypeScript
keeps the same order: its timer rejects before it aborts the signal (so a
listener that throws, or answers from the abort, changes nothing), and an
answer from a signer that blocked the event loop past the deadline is
discarded too.

`AccessTokenIssuer::sign_async` and `sign_with_async` sign with either kind
of key. The synchronous API is unchanged for local keys: `sign`,
`sign_with`, `sign_with_rng` and `sign_test_token` do exactly what they
did. On an issuer built with a signer they return `Error::Configuration`
naming `sign_async`, and send nothing; `signs_remotely()` tells the two
apart. The token exchange of `latticegate-tower` and its `TestIssuer` build
their own issuers from local keys and are unaffected.

### 7. The AWS signers' answers, the same in both languages

| What happened | TypeScript | Rust |
| --- | --- | --- |
| The service refused with `DisabledException`, `KMSInvalidStateException`, `NotFoundException`, `InvalidArnException`, `AccessDeniedException`, `InvalidKeyUsageException`, `UnsupportedOperationException`, `InvalidGrantTokenException`, `ValidationException`, `UnrecognizedClientException`, `InvalidSignatureException`, `IncompleteSignatureException` or `MissingAuthenticationTokenException` | `ERR_SIGNER_REFUSED` | `SignerRefused` |
| Any other service error (`ThrottlingException`, `KMSInternalException`, `KeyUnavailableException`, `DependencyTimeoutException`, an unknown code) | `ERR_SIGNER_UNAVAILABLE` | `SignerUnavailable` |
| No answer, a network or TLS failure, a time-out (`TimeoutError`, `AbortError`; `TimeoutError`, `DispatchFailure`, `ResponseError`) | `ERR_SIGNER_UNAVAILABLE` | `SignerUnavailable` |
| No credentials now (`CredentialsProviderError`: a metadata service or STS that did not answer, or none configured; in Rust a dispatch failure) | `ERR_SIGNER_UNAVAILABLE` (was `ERR_SIGNER_REFUSED` before review) | `SignerUnavailable` |
| A request the client cannot build (no Region, no asynchronous sleep) | `ERR_SIGNER_UNAVAILABLE` (a plain error) | `SignerUnavailable` (`ConstructionFailure`; was `SignerRefused` before review) |
| A `Sign` answer for another key ARN or algorithm, or without a signature | `ERR_SIGNER_SIGNATURE_INVALID` | `SignerSignatureInvalid` |
| At start-up: not an ML-DSA signing key, an answer for another key than a key ARN or key ID names, a thumbprint other than the pinned one | `ERR_CONFIGURATION` | `Configuration` |

Messages name the service's error code and HTTP status and what to do, never
the key's ARN, the account, a request identifier, the message or the
signature.

### 8. Not yet exercised against the real service

Both AWS signers are tested with the real SDK clients against the local
stand-in, which signs with the same first-party ML-DSA that both verifiers
use. No test here can therefore show a difference between what KMS really
signs for a `RAW` message (its context, its message encoding) and what the
verifiers expect; that they agree rests on AWS's documentation (Facts). A
difference would end in `SignerSignatureInvalid` for every token, never in
an accepted token, because every signature is verified. Two tools close the
gap with a real key, and neither runs in CI: an opt-in test in each
language (skipped unless `LATTICEGATE_AWS_KMS_TEST_KEY` names a key; the
default credential chain), and `scripts/record-aws-kms-vector.mjs`, which
records one real signature, public data only, in `vectors/aws-kms/`. A
recorded file turns on an offline test in both languages that verifies it
with the ordinary verifier; without one, that test reports itself as
skipped (vitest) and ignored (cargo, with the reason), not as passed.

### 9. What is not promised

Nothing about the service's implementation, its validation status, its side
channels, its availability or what it records: those are the provider's,
in the provider's words, attributed ([compliance.md](../compliance.md)). A
key "never leaves" only as AWS documents it: "never leaves AWS KMS
unencrypted". Signing through KMS makes no build of latticegate validated,
and the issuer's checks are about the answers it gets, not about how they
were made. The Go module and the Python package have no signers
([parity.md](../parity.md)).

## Consequences

- One network round trip, one priced request and one unit of the account's
  KMS request quota per token; one local verification per token.
- Three new error codes in `docs/errors.md`, and `ErrorKind::Unavailable`
  in Rust; `createIssuer`'s `key` is optional (with `signer` as the other
  choice), which changes no existing call.
- Two packages to release, one outside the Cargo workspace (above), and a
  CI job that builds both and runs them against the stand-in.
- One timer thread in a process that signs remotely, started at the first
  remote signature, and at most 128 signatures (by default) waiting per
  issuer.
- The tests that the issue asked for: a fake signer returning a wrong
  signature is refused, in both languages (`crates/jose/tests/signer.rs`,
  `packages/latticegate/test/signer.test.ts`), with the other cases above;
  both AWS signers against the stand-in with the real SDK clients
  (`signers/aws-kms/tests/stand_in.rs`, `packages/aws-kms/test/aws-kms.test.ts`);
  tokens issued through it verify with the other language's ordinary
  verifier (`signers/aws-kms/tests/cross_language.rs`); and the recipe
  [Sign tokens with a key in AWS KMS](../recipes/sign-with-aws-kms.md), run
  in CI against the stand-in.

## Alternatives considered

- **External μ by default, or as an option the signer declares.** Keeps the
  claims local and lifts the 4096-byte limit; rejected for now (decision 1).
  If it is wanted, the core computes μ (never the caller), the signer
  declares the forms it accepts, and the issuer's verification stays
  exactly as it is.
- **The hazmat split of ADR 0014** (`UnsignedJws`, `jwtSignPrepare` with an
  application's own signing): it checks nothing the signer returns but the
  length, and it is hazmat. The issuer reuses its signing-input builder
  internally, not its trust.
- **Verifying with KMS's `Verify`**: a second call per token, and the
  service would check itself.
- **A probe signature at start-up**: it would sign a message that is not a
  token with the token key, need `kms:Sign` and the network before the
  first request, and add nothing the first token's verification does not
  check. `GetPublicKey` at start-up already catches a missing key, a wrong
  key spec, a wrong Region and missing read permission.
- **Signing with the alias each time**: honours `kms:RequestAlias`
  policies, but a re-pointed alias would make the running issuer sign with
  a key it does not publish, and every token would fail until a restart.

## Revisit when

- Tokens need signing inputs over 4096 bytes, or teams require that claims
  not reach the provider: add external μ as above.
- Another provider signs with ML-DSA (Google Cloud KMS, Azure Key Vault, a
  PKCS#11 module): a package of its own over the same interface.
- AWS adds a context parameter to `Sign`, or rotation of asymmetric keys.
