---
title: Research index
date: 2026-12-04
status: research
---

# Research

The evidence base for this project's design decisions, as of **2026-12-04**.

> [!warning] How to read these reports
> They were compiled by AI research agents from public sources and then
> fact-checked by independent agents instructed to assume errors
> ([how this project uses AI](../ai-assistance.md)). Across the twelve main
> reports the fact-check re-verified 425 claims against primary sources,
> corrected 127 of them in place and marked 141 as unverifiable; each report
> ends with its verification log. Claims marked **(UNVERIFIED)** could not be
> confirmed from a primary source. The field moved during the week this was
> written. Before relying on a fact, follow its citation.

## Reports

| Report | Question it answers |
| --- | --- |
| [01 NIST standards](01-nist-standards.md) | Exact status of FIPS 203/204/205, errata, IR 8547 transition dates, SP 800-227, what NIST's FAQ allows (seeds, external μ) |
| [02 NSA, CNSA 2.0 and mandates](02-nsa-cnsa-mandates.md) | The December 2026 NSA advisory, CNSA 2.0 suite and dates, EO 14412 and OMB M-26-15, positions of other governments and of industry |
| [03 Implementations landscape](03-implementations-landscape.md) | Who implements ML-KEM and ML-DSA, what is audited, verified or validated, recurring bug classes, and whether another implementation is a good idea |
| [04 Implementation security](04-implementation-security.md) | Catalogue of side-channel, fault and implementation bugs with countermeasures; what is secret and what is public; constant-time engineering and verification in Rust; reviewer checklist |
| [05 FIPS 203/204 conformance](05-fips203-204-conformance.md) | Every normative requirement with an ID, the algorithm index, errata, ACVP and other vector suites, FIPS 140-3 rules, and which claims an unvalidated library may make |
| [06 Auth token migration](06-auth-token-migration.md) | RFC 9964 (ML-DSA for JOSE/COSE), token sizes against real limits, what is already quantum-safe, migration patterns, library and identity-provider support |
| [07 TLS, PKI and SSH](07-tls-pki-ssh.md) | Hybrid TLS (RFC 10024), post-quantum certificates, deployment status across stacks, SSH and messaging precedents |
| [08 Hybrids and encodings](08-hybrids-encodings.md) | Hybrid KEM constructions byte by byte, X-Wing, composite signatures, PKIX/JWK/COSE key formats, test vectors |
| [09 Language choice](09-language-choice.md) | Rust, C, Go and Zig compared on memory safety, constant-time control, verification, reach, validation and ecosystem |
| [10 Gateway landscape](10-gateway-landscape.md) | Post-quantum support in proxies and identity-aware proxies, and what a post-quantum-first gateway should do |
| [11 Governance and audits](11-oss-governance-audit.md) | What "audited" means, cost and funding, supply-chain practice, licences and patents, export control, norms for AI-assisted code |
| [12 Frontend and mobile](12-frontend-mobile.md) | Web Crypto and runtime support, WebAssembly caveats, packaging, mobile platform support, when frontend code needs post-quantum cryptography |

Gap reports, commissioned after a critic read the twelve together. Where they
differ from an earlier report, the gap report is the later and better-sourced
reading.

| Report | Gap it closes |
| --- | --- |
| [G1 NSA primary texts](G1-nsa-primary-and-revised-deprecation-timeline.md) | What the NSA advisory and CNSA 2.0 FAQ v2.2 actually say, read from the documents themselves |
| [G2 FIPS boundary of backends](G2-fips-boundary-of-chosen-backends.md) | Exactly which builds and operating environments the AWS-LC, Go and OpenSSL certificates cover |
| [G3 Hybrid and parameter defaults](G3-hybrid-and-parameter-default-interop.md) | Which defaults can be validated and hardware-backed |
| [G4 Side-channel evaluation and masking](G4-side-channel-evaluation-and-masking-sota.md) | State of masked implementations, attacks on them, and what can be certified |
| [G5 Auth protocol identifiers](G5-auth-protocol-pq-identifiers.md) | Post-quantum identifiers in OAuth, OpenID, SAML, WebAuthn and FIDO profiles |
| [G6 Gateway base and prior art](G6-gateway-base-and-prior-art.md) | Tested post-quantum behaviour of proxy frameworks, and existing profile projects |
| [G7 SLH-DSA in the profile sources](G7-slh-dsa-in-the-profile-sources.md) | What each source of a policy profile says about SLH-DSA, quoted from the documents (2026-12-08) |

## Where the reports disagree

The critic found these conflicts. Recording them is more useful than hiding
them.

| Topic | Conflict | Resolution |
| --- | --- | --- |
| ML-DSA signing-loop bound | 04 says a bounded loop needs at least 814 iterations; 01 and 05 report NIST's erratum raising it to 821 | 821. The primitives do not bound the loop |
| Compiler-introduced Kyber branch | 03 cites CVE-2024-36405; 04 and 09 cite CVE-2024-37880 | CVE-2024-37880, checked against NVD |
| Web Crypto in Chrome | 03 says not shipped; 06 and 12 confirm stable in Chrome 155 | Shipped (06, 12) |
| C2SP CCTV ML-KEM vectors | 04 and 08 list them as gates; 05 shows the key-generation-dependent files predate the final standard | Use only the files that remain valid for final FIPS 203; the accumulated digests for the final standard come from the Go standard library's tests |
| NSA advisory content | 02 relied on conflicting press reports | Settled by G1 from the primary documents |
| FIPS certificate reached through `aws-lc-rs` | 03, 05 and 09 disagree | G2: the certificates cover one specific build on specific platforms; no published crate builds exactly that source |
| Default ML-DSA parameter set | 44 (06, 10), 65 (03, 08, 12) | G3: 65 and 87 are the only sets every hardware key store supports; 44 only where size dominates and keys are in software |
| Default application-layer KEM | X-Wing (03, 08, 12) is not yet validatable (05) | G3: composite ML-KEM with the same wire bytes is the validatable form; X-Wing stays draft-pinned |
| Gateway base | Pingora with rustls (09) vs an own core on rustls (10) | G6 built and tested Pingora: its rustls build negotiates no post-quantum key exchange |
| Writing a first-party implementation | 04 assumes it; 03, 09, 11 and G4 advise against making it the default | Not a research question. Decided in [ADR 0002](../decisions/0002-first-party-primitives-with-a-backend-seam.md) |
| OpenSSH version enabling hybrid ML-DSA host keys by default | 10.5 (07) vs 10.6 (08) | Unresolved; check the release notes before relying on it |
