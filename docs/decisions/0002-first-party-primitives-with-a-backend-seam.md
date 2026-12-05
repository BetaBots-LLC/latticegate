---
title: "ADR 0002: First-party primitives, behind a seam that also admits validated backends"
status: accepted
date: 2026-12-04
---

# ADR 0002: First-party primitives, behind a backend seam

## Context

The project's founding goal includes its own implementation of ML-KEM and
ML-DSA. The research commissioned for this project argues *against* making a
new implementation the default for anyone with something to lose, and that
argument deserves to be stated at full strength
([research/03-implementations-landscape.md](../research/03-implementations-landscape.md),
section Q5; [research/09-language-choice.md](../research/09-language-choice.md)):

- **Consolidation.** The C ecosystem has converged on mlkem-native and
  mldsa-native, which carry memory-safety proofs for the C and
  functional-correctness and secret-independence proofs for the assembly, and
  which AWS-LC, liboqs and others import unmodified. PQClean was retired in
  their favour.
- **Validated modules exist.** AWS-LC, the Go standard library and OpenSSL
  hold FIPS 140-3 certificates that cover ML-KEM and ML-DSA. A new module
  starts from zero and validation takes more than a year.
- **New code repeats old bugs.** In a single month a pure-Rust ML-DSA crate
  shipped a secret-dependent division and two verifier bugs. Auditors have
  shown AI-assisted code reintroducing the division leak. This project is
  AI-assisted; see [the disclosure](../ai-assistance.md).
- **Maintenance is the usual cause of death**, not cryptanalysis.

The same research records the case for independent implementations:

- **Shared code means shared bugs.** The division and compiler-branch leaks
  spread through every fork of one reference implementation; implementations
  written independently from the specification did not have them.
- **One C codebase is now the default ML-KEM** for much of the ecosystem. A
  logic error there would be everywhere at once, and differential testing
  needs at least two independent implementations to mean anything.
- **There is a real gap.** No independently audited pure-Rust implementation
  covers both algorithms; the validated C module cannot be built for
  WebAssembly with its side-channel protections or its validation intact; and
  JavaScript implementations do not claim constant-time behaviour. Browser,
  edge-runtime and embedded users have no well-assured option.
- **A side-channel-first implementation is a research contribution** in its
  own right, and it is the founder's field.

## Decision

1. **We write and maintain first-party implementations** of ML-KEM and ML-DSA
   in safe, `no_std` Rust, from the standards, with side-channel resistance as
   the primary design constraint (see [ADR 0003](0003-constant-time-strategy.md)).

2. **Everything above the primitives talks to a backend interface**, not to
   the first-party crates directly. The toolkit, the command-line tool, the
   bindings and the gateway select a backend by configuration:

   | Backend | Purpose | Status |
   | --- | --- | --- |
   | `native` | The first-party crates. The only option for WebAssembly and `no_std`; the subject of this project's audit and verification work. | Implemented; **unaudited** |
   | `aws-lc` | AWS-LC through `aws-lc-rs`: an independently developed, widely deployed implementation for server use, an oracle for differential tests, and the starting point for deployments that need a FIPS 140-3 validated module. A certificate covers one exact build on listed operating environments, and a default crate build is not that build; see [research/G2](../research/G2-fips-boundary-of-chosen-backends.md) before claiming anything. | Planned |
   | platform | Native providers where they exist (Web Crypto, `node:crypto`, CryptoKit, the Go standard library in the Go SDK). | Planned |

3. **Maturity is stated per backend and per target, never for "the project"**:
   `experimental` → `audit pending` → `audited` (with a link to the public
   report) → `validated` (with a certificate number). Until an independent
   audit of the `native` backend is published, documentation and the
   command-line tool say plainly that it must not be relied on to protect
   production secrets, and point to a validated backend.

4. **The first-party implementation earns trust by evidence that others can
   re-run**, not by assertion:
   - every official vector suite (NIST ACVP, Wycheproof, CCTV) as a
     release-blocking test, with exact case counts asserted;
   - differential tests against independent implementations;
   - constant-time checks on compiled binaries and a division scan;
   - a conformance table that maps each normative requirement of FIPS 203 and
     FIPS 204 to the code that enforces it and the test that checks it;
   - a threat model that says what is not protected.

5. **An independent audit is a precondition for a 1.0 release** of the
   primitives, and its scope must include the arithmetic.

## Consequences

- We carry the cost of maintaining cryptographic code. That cost is accepted
  deliberately and is the reason the dependency count, the amount of code and
  the number of supported backends per release are kept small.
- Users are never forced to choose between this project's toolkit and
  validated cryptography.
- The first-party implementation and the validated one check each other in
  continuous integration, which is worth more than either alone.
- "Compliant" is not a word this project uses about itself without a
  qualifier. The primitives *implement* FIPS 203 and FIPS 204 and are *tested
  against* NIST's sample vectors. Only a module with a certificate is
  *validated*. See [compliance.md](../compliance.md).

## Revisit if

- An audit finds the first-party implementation unsound in ways that cannot
  be fixed without a redesign: then wrap a verified implementation and retire
  ours.
- A verified, audited pure-Rust implementation with the same reach appears and
  is maintained: then adopting it may serve users better than competing with
  it.
