---
title: Threat model
status: living document
date: 2026-12-04
---

# Threat model

What the first-party primitives are designed to withstand, what they are not,
and what a deployment has to provide for itself. The background for every
entry is in
[research/04-implementation-security.md](research/04-implementation-security.md)
and [research/G4-side-channel-evaluation-and-masking-sota.md](research/G4-side-channel-evaluation-and-masking-sota.md).

> [!warning] Status
> The primitives are unaudited. This document describes design intent and the
> evidence gathered so far. It is not a statement that the goals are met.

## What is protected

- **Long-term secrets**: ML-KEM decapsulation keys, ML-DSA signing keys and
  SLH-DSA signing keys (SK.seed and SK.prf), and the seeds they are derived
  from.
- **Per-operation secrets**: the randomness of key generation, encapsulation
  and signing; the shared secret; every intermediate value of decapsulation
  and signing, including the candidates an ML-DSA signer rejects and the
  WOTS+ and FORS secret values and chain values that SLH-DSA signing derives
  from SK.seed but does not publish.
- **The integrity of verification**: no malformed key, ciphertext or
  signature may be accepted, and none may cause a panic.

## Adversaries

| Adversary | Capability | Position |
| --- | --- | --- |
| Quantum, later | Records traffic and public keys today; has a cryptographically relevant quantum computer in the future | **In scope**: this is what ML-KEM, ML-DSA and SLH-DSA are for |
| Network | Sends chosen keys, ciphertexts and signatures; measures response times remotely | **In scope** |
| Local, unprivileged | Shares the machine; measures timing precisely, including through shared caches | **In scope for secret-dependent branches, memory accesses and divisions**; see limits below |
| Physical | Measures power or electromagnetic emanations, or injects faults (voltage, clock, laser, Rowhammer) | **Out of scope**, with two partial mitigations noted below |
| Privileged | Reads process memory, swap or core dumps | **Out of scope**; zeroization reduces exposure but cannot prevent it |

## Design goals for in-scope adversaries

1. **No secret-dependent control flow, memory access or division** in key
   generation, encapsulation, decapsulation and signing, on the supported
   targets. Checked on compiled binaries
   ([ADR 0003](decisions/0003-constant-time-strategy.md)).
2. **Decapsulation never reveals whether a ciphertext was valid.** The
   comparison covers every byte of the ciphertext, the substitute secret is
   always computed, and the choice between the two is a constant-time select.
3. **Signing reveals only what the scheme makes public.** The number of
   attempts and the outcome of each rejection test are public by design; which
   coefficient or which bound triggered a rejection is not revealed, and
   rejected candidates are destroyed. The complete list of disclosed values is
   the set of `DECLASSIFY:` comments in the source.
4. **Every input is validated.** Encapsulation keys pass the modulus check
   before they can be used; imported private keys are range- and
   consistency-checked (an expanded ML-KEM key must satisfy the relation
   `t̂ = Â ∘ ŝ + ê` with small `s` and `e`, under either backend, which
   refuses a secret part that does not belong to its public part but says
   nothing about who made the key or how good it is, and leaves `z`
   unchecked
   ([ADR 0021](decisions/0021-expanded-ml-kem-key-import-check.md)).
   **Limit:** whether that import succeeds is a function of the secret
   part once the public part is not the one the key was made with. Someone
   who can write a stored expanded key without reading it (encryption
   without integrity protection, for example: `ek` and `H(ek)` are public)
   can change `t̂`, recompute `H(ek)` and learn one coefficient of `e` per
   two or three imports: about 1 800 imports give an ML-KEM-768 key. With
   the same access they could already make decapsulation a
   decryption-failure oracle, if they could also see whether decapsulations
   of their ciphertexts succeed; the import is cheaper and needs no such
   access. Store expanded keys with integrity protection (an AEAD or a MAC),
   keep seeds, or import with `from_expanded_bytes_expecting`, which
   compares the encapsulation key you expect before anything that depends
   on the secret part runs. An SLH-DSA private key, which RFC 9909 stores
   whole, has its PK.root recomputed (its SK.prf cannot be checked).
   Signature and hint encodings are parsed strictly; lengths are exact.
5. **Randomness failures are errors**, never silent fallbacks, and every
   random value comes from the operating system's interface on each call:
   latticegate keeps no generator state of its own for `fork` or a
   virtual-machine snapshot to duplicate. Where that interface runs its
   generator inside the process (Windows, Apple's systems, browsers), that
   state is the system's to protect.
6. **Signing is hedged**: fresh randomness is mixed into every signature, as
   FIPS 204 recommends. Deterministic signing exists only for known-answer
   tests.
7. **Secrets are zeroized** when the values holding them are dropped, and
   secret types cannot be cloned, compared with `==` or printed.

## Limits

> [!warning] What "constant-time" does not cover
> - **Processors.** Software cannot make an instruction constant-time. Integer
>   multiplication is assumed to take data-independent time, which is false on
>   some older and embedded cores. On AArch64, the architecture only promises
>   data-independent timing when the `DIT` bit is set; on recent Intel
>   processors the equivalent mode is controlled by the operating system.
>   Data-dependent prefetchers and frequency scaling have leaked secrets from
>   code with no secret-dependent branches.
> - **The AArch64 `DIT` bit** is set around operations on secret data only in
>   builds with the `dit` feature, which is off by default (since 0.1.1;
>   [ADR 0007](decisions/0007-data-independent-timing-on-aarch64.md)). With
>   it, on a processor that has the bit, the architecture's promise holds for
>   the instructions it lists while ML-KEM and ML-DSA work on a private key
>   or a shared secret. It does not cover division (the primitives contain
>   none), branches, memory addresses, caches, speculation or the
>   data-memory-dependent prefetcher of Apple M1 and M2 processors, and it
>   does not cover verification, the session-cookie HMAC, the classical
>   verifiers or the WebAssembly build. `latticegate info` and
>   `latticegate::backend::active()` say whether it is on. Nothing is set on
>   x86-64.
> - **Compilers.** The checks cover the compiler versions, targets and
>   optimisation levels in the test matrix, not all of them.
> - **WebAssembly and JavaScript.** A just-in-time compiler recompiles the
>   code, and linear memory is readable by the embedding page. The WebAssembly
>   build makes **no timing guarantee**. Keep long-term private keys on a
>   server or in a platform authenticator, and prefer the platform's own
>   implementation where one exists.
> - **The JavaScript runtime's own ML-DSA and ML-KEM.** Where the npm
>   package uses them ([ADR 0014](decisions/0014-runtime-cryptography-in-javascript.md);
>   `info().primitives` says where), the operation runs in someone else's
>   code: OpenSSL in Node.js, BoringSSL in Chrome and Cloudflare Workers,
>   aws-lc-rs and the `fips203` crate in Deno. This project has not reviewed
>   it, and makes no claim about its timing, its side-channel behaviour or
>   its validation beyond what that runtime documents. What this project
>   checks is its answers: a known-answer self-test at first use, and a
>   comparison with the Rust core in CI. A runtime that answers the self-test
>   correctly and fails afterwards is caught only where it throws (that call
>   is made in the core) or contradicts itself; one that accepts a forged
>   signature after passing would not be caught at run time.
>   The runtime's `crypto.subtle` functions are captured before the
>   self-test and only those are used, so code that replaces them later
>   changes nothing; code in the same realm that runs before the first use
>   can replace them first, and nothing in JavaScript prevents that
>   (`init({ crypto: "wasm" })` avoids the runtime path altogether).
>   On that path seeds are held by the runtime, as non-extractable keys for
>   one call, and do not enter WebAssembly memory, refused calls included,
>   except for a call the runtime threw on (made again in the core), a
>   private JWK whose `priv` the package cannot cut out of its text exactly
>   (checked whole in the core, under `auto` only) and text that is not JSON.
>   Seeds held in a `Uint8Array` are wiped; strings cannot be wiped: the
>   caller's JWK, the copy of `priv` that `JSON.parse` makes, and the `priv`
>   of a JWK the package returns stay in the heap until it is reused.
> - **The Go module's ML-DSA** (`go/`, since 0.2.0;
>   [ADR 0015](decisions/0015-go-module.md)) is Go's own `crypto/mldsa`.
>   This project has not reviewed it and makes no claim about its timing or
>   side-channel behaviour beyond what the Go project documents; what it
>   checks is its answers (RFC 9964's examples byte for byte, and tokens
>   across Go, Rust and TypeScript in `scripts/interop.sh`). Go cannot wipe
>   a seed: `crypto/mldsa` holds it, and the garbage collector may have
>   copied it; the module only keeps it out of `fmt`, `log/slog` and
>   `encoding/json`.
> - **The `aws-lc` backend.** With the `aws-lc` feature of the Rust crates
>   ([ADR 0016](decisions/0016-a-second-backend-aws-lc.md)), ML-DSA and
>   ML-KEM key handling, signing, verification, encapsulation, decapsulation
>   and their randomness run in AWS-LC (AWS's code: its ML-KEM imported from
>   mlkem-native, its ML-DSA from mldsa-native), compiled from source by
>   `aws-lc-sys` (on Windows x86-64, possibly from the prebuilt NASM objects
>   that crate ships). This project has not reviewed that code, and its own
>   timing checks (`scripts/ct-valgrind.sh`, `scripts/check-no-division.sh`)
>   cover only the first-party primitives. AWS's documentation read for ADR
>   0016 makes no statement about the timing of ML-KEM or ML-DSA in AWS-LC;
>   this project makes none either. What this project checks is the answers:
>   the NIST ACVP and Wycheproof vectors through its API, agreement with the
>   first-party backend (keys, signatures and encapsulations crossing in both
>   directions), the interop harness and the fuzz targets; and, in every
>   process, a self-test of the AWS-LC actually linked (known answers and
>   keys it must refuse) before its first key. A secret key in
>   AWS-LC lives in AWS-LC's memory, which it wipes when it frees the key;
>   the copy of the ML-DSA seed this crate keeps for export is zeroized as
>   before. Nothing falls back to the first-party code: an operation AWS-LC
>   cannot do is refused.
> - **Speculative execution** is not addressed.

> [!warning] Physical attacks are out of scope
> Power and electromagnetic analysis recover ML-KEM and ML-DSA keys from
> unprotected implementations with few traces, including from the *rejected*
> iterations of ML-DSA signing, and published attacks continue to defeat
> masked implementations. No certification scheme currently certifies a
> side-channel-resistance claim for a software library. This project does not
> claim resistance to power, electromagnetic or fault attacks.
>
> Two properties help against some fault attacks without amounting to
> resistance: hedged signing removes the class of attacks that need the same
> message signed twice with the same randomness, and ML-DSA key generation
> checks each new key pair by using it once. (SLH-DSA key generation makes
> only the minimal check FIPS 140-3 IG 10.3.A permits for it, which detects
> a memory fault and nothing else.) Devices that face a physical adversary
> need hardware designed and evaluated for it.
>
> Hash-based signatures have a fault attack of their own: Castelnovi,
> Martinelli and Prest, "Grafting Trees: a Fault Attack against the SPHINCS
> framework" (PQCrypto 2018). A fault while SLH-DSA signs a layer below the
> top makes one WOTS+ key sign two different values, the faulty one and the
> correct root that other signatures carry; with the extra chain values that
> reveals, an attacker can graft a tree of their own onto the hypertree and
> forge signatures. One faulty signature can suffice. Hedged signing changes
> which signatures share a WOTS+ key with the faulty one, not whether one
> does: the keys of the upper layers are shared by many signatures whatever
> the randomness, so hedging does not stop the attack.
> `latticegate-slhdsa` does not detect faults (it does not verify its
> signatures before returning them); its README says so.

> [!warning] Memory hygiene is best effort
> Zeroization clears the values the library owns. It cannot reach copies the
> compiler made in registers or on the stack, memory already written to swap,
> or core dumps.

## The token exchange: a classical trust root

`latticegate/exchange` (npm) verifies an identity provider's RS256, ES256
or EdDSA token and mints an ML-DSA token for one internal service
([ADR 0006](decisions/0006-token-exchange-accepts-classical-signatures.md)).
It is the one place the project trusts a classical signature.

- **What it trusts.** The provider's public keys, fetched over https from
  the URL the preset names, and the provider's signature over each token.
  Everything a minted token says about the user (`sub`, an actor, the
  mapped claims) is only as true as that signature.
- **What an attacker with a large quantum computer, or with the provider's
  private key, can do.** Forge provider tokens for any user, which the
  exchange will exchange: the services behind it then accept tokens for
  that user. Post-quantum signatures behind the exchange do not change
  this; they remove the classical signature from every hop after the
  exchange, so that the provider's key is the only one left to forge.
- **What it limits.** Each minted token is for one service, lives five
  minutes by default and never past the provider token's `exp`, grants no
  scope the policy does not allow, and records its classical origin
  (`latticegate_upstream`). Tokens the provider restricted are refused
  rather than unbound (sender-constrained `cnf`, `authorization_details`,
  ID tokens), and impersonation is carried (`act`) rather than hidden. The
  exchange's endpoint authenticates no client: the provider's token is the
  credential, so anyone holding one can exchange it, any number of times
  until it expires, unless the application refuses reuse in `onExchange`.
  A provider session revoked after an exchange keeps its minted tokens
  valid until they expire. An attacker who can make the exchange fetch
  other keys (a compromised DNS or TLS path to the provider) is in the same
  position as one who holds the provider's key.
- **When it ends.** When a provider signs with ML-DSA, its tokens can be
  verified directly and the exchange removed; until then, it is the one
  place to change.

## What a deployment must provide

- **A trustworthy random source.** The library calls the operating system; if
  that source is weak, so are the keys.
- **Key management.** Storage, access control, rotation and destruction of
  seeds are the application's job. Stored keys need integrity protection as
  well as confidentiality (an AEAD or a MAC, not encryption alone): an
  expanded ML-KEM key that can be altered unnoticed can be recovered
  through the answers of its import (design goal 4,
  [ADR 0021](decisions/0021-expanded-ml-kem-key-import-check.md)). An issuer
  can instead sign through a key held by a key-management service
  ([ADR 0019](decisions/0019-remote-signers.md)): the seed is then never in
  the process, each token's header and claims leave it for the service to
  sign, and the issuer verifies every signature it gets back with the public
  key it read at start-up before it returns a token. The service's own
  protection of the key, its side channels and its availability are the
  provider's, not this project's.
- **Protocol-level protections.** Replay, downgrade and key-binding attacks
  are addressed by the protocols built on the primitives, and in this project
  by the toolkit layer (explicit algorithm allow-lists, key identifiers bound
  to algorithms), not by the primitives.
- **Ephemeral ML-KEM keys where the protocol allows.** Several
  implementation attacks on ML-KEM need many decapsulations under one key.
  NIST's guidance for KEMs is to use an ephemeral key pair for one key
  establishment and destroy it.
- **Agility.** Assumptions change: in December 2026 U.S. agencies reported
  that AI systems had produced results affecting "some cryptography currently
  in use", and urged faster migration. Deployments should be able to change
  algorithms by configuration; that is what the policy profiles are for.

## Further reading

- A. Shaller, L. Zamir, M. Nojoumian, "Roadmap of post-quantum cryptography
  standardization: Side-channel attacks and countermeasures", *Information
  and Computation*, vol. 295, part B, 2023.
- The attack catalogue and reviewer checklist in
  [research/04-implementation-security.md](research/04-implementation-security.md).
