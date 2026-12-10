---
title: Compliance and claims
status: living document
date: 2026-12-04
---

# Compliance and claims

What this project may truthfully say about itself, what it may not, and what
it would take to change that. Sources for everything here are in
[research/05-fips203-204-conformance.md](research/05-fips203-204-conformance.md)
(sections 7 to 9) and [research/02-nsa-cnsa-mandates.md](research/02-nsa-cnsa-mandates.md).

## The short version

| Statement | True today? |
| --- | --- |
| Implements ML-KEM (FIPS 203) and ML-DSA (FIPS 204), all parameter sets | Yes |
| Tested against NIST ACVP sample vectors, Wycheproof and C2SP CCTV at the commits pinned in [`vectors/PINS.txt`](../vectors/PINS.txt) | Yes |
| Each normative requirement of the standards is mapped to code and a test | Yes: `CONFORMANCE.md` in each primitive crate |
| Independently audited | **No** |
| CAVP algorithm certificates | **No** |
| FIPS 140-3 validated | **No** |
| Supports the CNSA 2.0 algorithms ML-KEM-1024 and ML-DSA-87 | Yes (this is a statement about algorithms, not an approval) |

> [!warning] Words this project does not use about itself
> "FIPS validated", "FIPS certified", "FIPS compliant" without qualification,
> "NSA approved", "CNSA 2.0 compliant", "audited", "quantum-proof",
> "guaranteed constant-time".
>
> NIST's validation programme treats non-validated cryptography as providing
> no protection for federal purposes, and reserves "FIPS 140-3 Validated" for
> modules that hold a certificate. Both standards also say that conformance
> "does not ensure that a particular implementation is secure".

## If you need validated cryptography now

Use a module that holds a certificate covering the algorithms you need, in an
operating environment listed on that certificate. As of December 2026 the
open-source modules whose FIPS 140-3 certificates include ML-KEM and ML-DSA
are AWS-LC, the Go Cryptographic Module and the OpenSSL FIPS provider. Each
certificate covers one exact build on specific platforms, and the build a
package manager gives you is often not that build:
[research/G2](research/G2-fips-boundary-of-chosen-backends.md) works through
what each certificate actually covers. This project's
toolkit is designed to run on top of such a module through its backend
interface ([ADR 0002](decisions/0002-first-party-primitives-with-a-backend-seam.md)).
The first such backend, AWS-LC through `aws-lc-rs` (the `aws-lc` feature),
exists; it does not make any build validated (next section).

## The `aws-lc` backend

With the `aws-lc` feature of `latticegate`
([ADR 0016](decisions/0016-a-second-backend-aws-lc.md)), ML-DSA and ML-KEM
run in AWS-LC, through `aws-lc-rs`. That code belongs to AWS. The wording
that holds for it:

- "ML-DSA and ML-KEM run in AWS-LC, through aws-lc-rs: another project's
  code, which this project has not reviewed." The maturity label is
  "third-party — not reviewed by this project"; `is_audited()` and
  `is_validated()` are `false`, meaning that this project makes neither
  claim.
- "Tested by this project through its own API": the NIST ACVP vectors where
  the API can express them (the counts are in `crates/latticegate/tests/acvp.rs`),
  the Wycheproof vectors, and the cross-checks against the first-party
  backend (`crates/latticegate/tests/aws_lc.rs`, `scripts/interop.sh`).
- What AWS states, attributed and linked, for example: AWS-LC's
  [FIPS.md](https://github.com/aws/aws-lc/blob/main/crypto/fipsmodule/FIPS.md)
  says "NIST has awarded the FIPS module of AWS-LC the following validation
  certificates", including "AWS-LC-FIPS v4.0 (dynamic library): certificate
  #5595" and "(static library): certificate #5596". The `aws-lc` feature
  builds the non-FIPS `aws-lc-sys`, which is not one of those modules, and
  whether ML-KEM and ML-DSA are inside a certificate's boundary is recorded
  in ADR 0016 as AWS and NIST state it, not as this project's claim.
- Which AWS-LC is linked, as it is: "AWS-LC 5.12.0, the non-FIPS build
  (aws-lc-sys) … not an AWS-LC-FIPS module", or, when another crate of the
  build enabled `aws-lc-rs/fips`, "AWS-LC-FIPS … (aws-lc-fips-sys, in FIPS
  mode)" (`backend::active().fips_mode()`), always followed by "this
  project makes no FIPS 140-3 validation claim and no audit claim for any
  build". FIPS mode is a mode of the library, not a validation.

Not: "FIPS validated", "FIPS compliant", "uses a FIPS module", "audited" or
"constant-time" about a build with this backend, and nothing that suggests
this project vouches for AWS-LC's code. A deployment that needs a validated
module must build and run the exact module a certificate names, in the
operating environments it lists ([research/G2](research/G2-fips-boundary-of-chosen-backends.md)),
and confirm that with its own assessor.

## The npm package and the runtime's own implementation

Where a JavaScript runtime has ML-DSA or ML-KEM in its own WebCrypto and
passes a known-answer self-test, the npm package runs those operations there
([ADR 0014](decisions/0014-runtime-cryptography-in-javascript.md)). That
code belongs to the runtime (OpenSSL in Node.js, BoringSSL in Chrome and
Cloudflare Workers, aws-lc-rs in Deno). The wording that holds for it:

- "Runs in the runtime's own implementation, after it reproduced NIST ACVP
  and Wycheproof known answers and latticegate's own results at first use."
- "Not reviewed by this project."
- Whatever the runtime's own documentation says about its timing or its
  validation, attributed to that runtime. A certificate covers one exact
  build in a stated mode; this package does not determine whether the
  runtime it runs in is that build or in that mode, so `info().validated`
  stays `false` on this path too.

Not: "FIPS validated", "constant-time" or "audited" about the runtime path,
and nothing that suggests this project vouches for the runtime's code.

## Remote signers (AWS KMS)

An issuer can sign through a key held by a key-management service
([ADR 0019](decisions/0019-remote-signers.md); `latticegate-aws-kms` for AWS
KMS). The signature is then made by the service, with its implementation,
not by latticegate's. The wording that holds for it:

- "Signs through AWS KMS; latticegate verifies every signature KMS returns
  with the key's public key before it issues a token." The check is about
  the answers the issuer gets, not about how they were made.
- What AWS states, attributed and linked, for example: "AWS KMS creates and
  protects all ML-DSA keys and signature operations in FIPS 140-3 Security
  Level 3 validated hardware security modules", and "The private key that
  generates signatures never leaves AWS KMS unencrypted"
  ([ML-DSA keys in AWS KMS](https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html),
  [key spec reference](https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html#key-spec-mldsa)).
  Quote them as AWS's, with the date read.
- What leaves the process: each token's header and claims, to the service.

Not: "FIPS validated", "HSM-backed and compliant", "the key never leaves"
beyond AWS's own words, or anything that makes AWS's statements this
project's. latticegate has not reviewed AWS KMS's implementation, its side
channels or what it records, and a build of latticegate that signs through
KMS is no more validated than one that does not.

## What the standards require, and where it is handled

The primitives implement the requirements that fall to an implementation and
document the ones that fall to the caller. The per-crate `CONFORMANCE.md`
files are the detailed record; the points that most often go wrong are:

| Requirement | Where |
| --- | --- |
| ML-KEM encapsulation keys are checked before use (FIPS 203 §7.2) | An `EncapsulationKey` can only be constructed through the check |
| ML-KEM decapsulation keys and ciphertexts are checked (FIPS 203 §7.3) | Key import performs the hash check; the ciphertext length is part of the type or checked |
| Implicit rejection reveals nothing (FIPS 203 §6.3) | Constant-time comparison over the whole ciphertext and constant-time selection |
| Randomness comes from an approved generator and failure is an error (FIPS 203 §3.3, FIPS 204 §3.6.1) | Every draw goes through `SecureRandom`; the operating-system source is the default. Whether that source is an *approved* RBG is a property of the platform, and in a validated module, of the module |
| Internal, derandomized functions are for testing only (FIPS 203 §3.3, FIPS 204 §6) | Behind the `hazmat` Cargo feature |
| ML-DSA signing is hedged by default (FIPS 204 §3.4) | `sign` always draws fresh randomness; deterministic signing is `hazmat` |
| Malformed signatures and hints are rejected (FIPS 204 Algorithms 21, 27) | Strict decoding, tested with Wycheproof's malformed-hint vectors |
| Intermediate values are destroyed (FIPS 203 §3.3, FIPS 204 §3.6.3) | Secret intermediates are zeroized; limits of what software can guarantee are in the threat model |
| No floating point | Denied by a workspace-wide lint |

## FIPS 140-3 items a validated module would add

These are requirements on a *module*, not on an algorithm implementation, and
they are listed so that nobody mistakes their absence for an oversight:

- Power-up known-answer self-tests for key generation, encapsulation,
  decapsulation (including the implicit-rejection path), signing and
  verification.
- A defined module boundary, an approved mode indicator, and an approved
  entropy source with its own certificate.
- A pairwise consistency test on every generated key pair. The primitives
  already run one in `generate`.
- CAVP testing against NIST's production server by an accredited laboratory.

## The path to stronger claims

1. Human line-by-line review of the primitives
   ([status](ai-assistance.md#human-review-status)).
2. An independent audit of a tagged commit, with the arithmetic in scope, and
   the report published unedited.
3. CAVP algorithm certificates, through an accredited laboratory.
4. FIPS 140-3 module validation, if and when there is a sponsor for it. This
   takes on the order of a year after submission for comparable open-source
   modules.

Each step changes one row of the table at the top of this page, with a link
to the evidence.
