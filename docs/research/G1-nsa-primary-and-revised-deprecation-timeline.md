---
title: "G1: NSA primary texts (CSA PP-26-4956, CNSA 2.0 FAQ v2.2) and NIST's promised revised deprecation timeline"
date: 2026-12-04
status: research
---

# G1: What the NSA and NIST primary texts actually say

All sources were accessed 2026-12-04.

**Method.** Automated fetches of media.defense.gov return 403. Both NSA PDFs were therefore opened in a real Chrome session through the Claude-in-Chrome extension. The advisory (7 pages, 192,974 bytes) and the FAQ (31 pages, 386,784 bytes) were then text-extracted in-page from their own ToUnicode maps. The extraction was cross-checked against rendered screenshots of every advisory page. The quotes below are therefore **primary**, not reconstructed. The NSA press release and the NIST statement were also read in the browser. The session's web-search budget ran out before this task began, so discovery here used direct fetches of known URLs only (see Open questions).

## Summary

- **The identifier is now confirmed from the primary.** Every page footer of the advisory reads "PP-26- 4956 | December 2026 Ver 1.0". The title is "Immediate Actions to Push Toward Post-Quantum", and it is a "National Security Agency | Cybersecurity Advisory" ([1]). The FAQ's own footer reads "U/OO/6072712-26 | PP-26-3194 | October 2026 Ver. 2.2". It is 31 pages and sits at the 2022-dated media.defense.gov path ([2]). NSA reuses that path, and the advisory's own reference [2] points to it ([1]).
- **The secondary-source conflict is resolved.** The advisory PDF contains six actions: inventory, TLS 1.3, PQC CAs and roots, certificates/PKI/code-signing, software/firmware updates, and triage plus live detection. The Quantum Insider's six "different" actions come from the **press release** (2026-12-02), not the advisory ([3], [17]). Both documents are real, and they list different things.
- **(a) Hybrid TLS.** The advisory says, verbatim: "If needing a hybrid key exchange, configure according to IETF RFC 10024 specifications." It names **no group** ([1]). For NSS, the FAQ says only NSA-identified hybrids count as "CNSA 2.0 compliant". NSA's own TLS profile (-06) accepts **only ML-KEM-1024** ([2], [9]). **Reading:** RFC 10024 hybrid is *tolerated as a transitional step*, but it is **not** declared CNSA 2.0 compliant for NSS. X25519MLKEM768 and SecP256r1MLKEM768 contain non-CNSA components, and the same advisory flags X25519/EdDSA/non-P-384/521 curves as "not approved".
- **(b) Composite certificates.** These are **discouraged, not formally prohibited.** The FAQ says: "NSS systems using PKI should not use novel mechanisms to support multiple algorithms within a single certificate." NSA prescribes a **parallel PKI** instead ([2]). Composite ML-DSA is now RFC 10073 (Nov 2026) ([12]), so the word "novel" is now debatable. The FAQ also forbids "any non-standardized QR solution on NSS mission systems" ([2]).
- **(c) P-256, X25519 and Ed25519.** No primary source contains a new earlier date. The advisory lists "elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA" among algorithms "not approved in CNSA 2.0 or CNSA 1.0" ([1]). For NSS this is long-standing policy: "Since 2016, small elliptic curves have been deprecated in NSS" ([2]). For everyone else, **IR 8547 final (2026-10-27) still says "Deprecated after 2030 / Disallowed after 2035"** ([4]). NIST (2026-12-03) says it "will soon release a revised and more aggressive deprecation timeline". **No dates have been published as of 2026-12-04** ([5], [6], [7]).
- **(d) Compliance-claim wording.** NSA does not define a vendor-claim formula. It does say: "NSS is only considered compliant and quantum resistant when using CNSA 2.0 algorithms in an NSA-approved manner, such as when validated against an appropriate NIAP Protection Profile." The FAQ also says "something marketed as hybrid or composite does not necessarily make it quantum resistant." Any algorithm called Kyber/Dilithium that is not FIPS 203/204 "is not CNSA 2.0 compliant" ([2]). Both PDFs carry a disclaimer that they "shall not be used for advertising or product endorsement purposes" ([1], [2]).
- **The FAQ v2.2 dates are unchanged.** They are 2027-01-01 (new acquisitions), 2030-12-31 (phase out equipment that cannot support CNSA 2.0, and "encryption to be broadly QR by default"), and 2031-12-31 ("CNSA 2.0 algorithms are mandated"). NSA "does not anticipate any changes at this time" to its timelines ([2]).
- **The trigger was lattice research, not an elliptic-curve break.** The trigger is Anthropic's 2026-11-30 lattice papers. Their own README says they "are not practical for the parameter sets of ML-KEM and ML-DSA" ([19], [20]). NIST "remains confident in the security of our post-quantum cryptography standards" ([5]). Valsorda's claim that P-256/X25519/Ed25519 are "likely broken or significantly weaker" is **his inference**. It is not stated in any government primary ([13]).
- **Non-NSS federal guidance explicitly models X25519 + ML-KEM-768 hybrid.** M-26-15 (2026-06-24) gives "a traditional group (e.g., x25519) and a PQC KEM (e.g., FIPS 203 ML-KEM-768)". It requires TLS 1.3 "not later than January 2, 2030", and it "does not apply to national security systems" ([15]). The NSS and FCEB profiles really do diverge.
- **The advisory adds two small points beyond CNSA 1.0.** First, it implicitly accepts **P-521** ("other than P-384 or P-521"), whereas its own CNSA 1.0 table lists only P-384. Second, it allows **RSA-2048 roots** in a footnote: "2K may be required for legacy support in certain instances" ([1]).

## 1. Document identity and the conflicting secondary accounts

| Item | Primary evidence | Notes |
|---|---|---|
| Advisory | "National Security Agency \| Cybersecurity Advisory"; footer "PP-26- 4956 \| December 2026 Ver 1.0"; 7 pages; URL `media.defense.gov/2026/Dec/01/2004039413/...` ([1]) | No day-of-month in the PDF. The URL path says Dec/01, and the press release is dated "Dec. 2, 2026" ([3]). Report 02's "PP-26-4956" is **confirmed**. Reports 10 and 12 can drop their UNVERIFIED tag. |
| FAQ | "Cybersecurity Information Sheet"; footer "U/OO/6072712-26 \| PP-26-3194 \| October 2026 Ver. 2.2"; 31 pages ([2]) | The QCR's "2022 path vs v2.2" worry is resolved: the PDF at that path *is* v2.2 ([2], [16]). |
| Press release | "PRESS RELEASE \| Dec. 2, 2026 — NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems" ([3]) | Lists six "additionally… prioritize" actions (inventory; QR firmware and roots of trust; CNSA 2.0 in acquisitions; fielded-equipment plans; crypto agility; track and report) and three steps. **No TLS, no RFC 10024.** |
| Joint statement | ONCD + NSA + CISA, 2026-12-02: "American SI companies have disclosed discoveries that impact the security of some cryptography currently in use"; the advances "do not present an immediate and widespread threat" ([8]) | Names no algorithm. |

**How the conflict arose.** The Quantum Insider placed the *press-release* list directly after a mention of the advisory and did not separate the two ([17]). QCR, dev.to and Valsorda quoted the *advisory* ([16], [14], [13]). QCR's wording "approved post-quantum or hybrid key-exchange profiles (IETF RFC 10024)" is QCR's own summary, **not advisory text** ([16]). The advisory's actual wording appears below.

### 1.1 The advisory's six actions (verbatim headings, [1])

1. "Inventory where cryptography is currently used". Record algorithms "particularly checking for algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography)."
2. "Move TLS services to TLS 1.3 with approved crypto profiles". The full sub-bullet text is in §2.
3. "Stand up PQC Certificate Authorities and roots of trust". "Verify the use of RSA 3K³ or P-384 as the base size for roots when updating infrastructure." Footnote 3: "2K may be required for legacy support in certain instances."
4. "Replace or reconfigure certificates, PKI, and code signing". "Replace or reissue certificates that rely on deprecated algorithms with approved algorithms and PQC algorithms as new hardware allows." "Update configurations to remove references to old certificate chains or trust anchors."
5. "Update and upgrade software and firmware to enable PQC". "After upgrading, configure the product to exclusively use the approved cryptography profile. Do not leave non-PQC defaults in place."
6. "Triage non-upgradable systems and add live detection for residual weak cryptography". "An interim solution may be to update to use CNSA 1.0 algorithms." "Deploy live traffic detection tuned to identify weak, legacy cryptography still in use."

**Scope.** Footnote 1 reads: "When noting PQC throughout, CNSA 2.0 is the guidance specific for NSS." The introduction says the actions should be "in line with Executive Order 14412" ([1]). The audience is therefore *organizations generally*, with CNSA 2.0 overlaid for NSS. The appendix reproduces CNSA 2.0 (CNSSP 15, March 2025) and CNSA 1.0 (CNSSP 15, October 2016) tables. They contain only P-384 for ECDH and ECDSA, and RSA/DH ≥3072 ([1]).

> [!note]
> The advisory's "Purpose" paragraph says it was developed in furtherance of NSA's "cybersecurity and super intelligence (SI) missions". The FAQ's Purpose paragraph omits "SI" ([1], [2]). This shows the advisory was written in direct response to the SI disclosure.

## 2. (a) Is RFC 10024 hybrid key exchange accepted for NSS?

**Advisory text, action 2, verbatim ([1]):**

> • Upgrade and configure them, where possible, to use TLS 1.3². [4] This includes:
> ▪ Enabling PQC settings where available; otherwise configure to the strongest approved classical options. See the Appendix for CNSA 1.0-approved algorithms.
>  ◆ If needing a hybrid key exchange, configure according to IETF RFC 10024 specifications. [5]
> ▪ Removing all weaker elliptic-curve and deprecated DH options (e.g., IKE groups 22-24) from cipher suite and key exchange preferences.
> • Where TLS 1.3 is not possible, ensure use of TLS 1.2 and follow CNSA suite 1.0 guidelines.

Reference [4] is "Internet-Draft Commercial National Security Algorithm (CNSA) Suite 2.0 Profile for TLS 1.3. 2026." Reference [5] is "RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3" ([1]).

**What RFC 10024 defines** (Standards Track, August 2026) ([10]):

| Group | Codepoint | IANA Recommended | CNSA status of components |
|---|---|---|---|
| X25519MLKEM768 | 0x11EC (4588) | Y | X25519 is not CNSA; ML-KEM-768 is not CNSA (CNSA 2.0 requires ML-KEM-1024) ([1], [2]) |
| SecP256r1MLKEM768 | 0x11EB (4587) | N | P-256 is not CNSA 1.0; ML-KEM-768 is not CNSA |
| SecP384r1MLKEM1024 | 0x11ED (4589) | N | P-384 is CNSA 1.0; ML-KEM-1024 is CNSA 2.0 |

RFC 10024 does not mention CNSA ([10]).

**What the FAQ v2.2 says about hybrids, verbatim ([2]):**

- "NSA has confidence in CNSA 2.0 algorithms and will not require NSS developers to use hybrid certified products for security purposes. However, product availability and interoperability requirements may lead to adopting hybrid solutions in specific cases."
- "NSA recognizes that some protocols may require using hybrid-like constructions to accommodate the larger sizes of ML-KEM-1024 or ML-DSA-87 … In these cases, where NSA worked with SDO and provided public guidance on hybrid use, only the hybrid solution identified by NSA would be considered 'CNSA 2.0 compliant.'"
- The only worked example of a recommended hybrid is **IKEv2**: "NSA's CNSA 2.0 Profile of this solution will continue using CNSA 1.0 key establishment algorithms but fortified by key establishment using ML-KEM-1024." TLS is never mentioned in the FAQ. A full-text search of the extracted FAQ found no occurrences of "TLS", "X25519", "P-256" or "10024" ([2]).
- "Do not use any non-standardized QR solution on NSS mission systems except for those exceptions NSA specifically recommends …"

**NSA's own TLS profile** is draft-becker-cnsa2-tls-profile-06 (A. Becker and M. Jenkins, NSA-CCSS; 2026-10-30; Independent Submission, Informational, "not endorsed by the IETF") ([9], [21]). It says: "ML-KEM-1024 MUST be the first (most preferred) item in named_group_list". It also says: "Any algorithm other than ML-KEM-1024 offered by the client MUST NOT be accepted by a CNSA TLS server establishing a CNSA-compliant connection." Nothing in it mentions hybrid, X25519 or P-384 ([9]). Separately, a GitHub issue reports that NIAP **TD1069** (2026-11-10) lists only ML-KEM-1024 as "CNSA 2.0 compliant". The same issue reports that TD1069 classifies SecP384r1MLKEM1024 as non-compliant ([22]). This is a **secondary** account: the NIAP page is JS-rendered, and it did not render in a browser on 2026-12-04 ([23]).

**Verdict for (a).**

| Context | X25519MLKEM768 | SecP256r1MLKEM768 | SecP384r1MLKEM1024 | Pure ML-KEM-1024 |
|---|---|---|---|---|
| NSS, claiming "CNSA 2.0 compliant" TLS | No | No | **Not identified as compliant.** NSA TLS draft -06 and (per secondary) TD1069 allow only ML-KEM-1024 | **Yes** ([9]) |
| NSS, interim ("if needing a hybrid") | Conflicts with the advisory's own "not approved" curve list and "remove weaker EC" bullet | Same conflict | **Only defensible hybrid**: both components are CNSA-suite algorithms ([1]) | — |
| Non-NSS (FCEB/commercial) | Explicitly modelled in M-26-15 ([15]); IANA Recommended=Y ([10]); Valsorda reads the advisory as endorsing it ([13]) | FIPS-approved-component option ([10]) | OK | OK |

> [!warning]
> Valsorda reads the RFC 10024 sentence as NSA "now endorsing" X25519MLKEM768 ([13]). That is plausible for the advisory's *general* audience. It cannot be extended to NSS. For NSS, the same paragraph orders removal of "all weaker elliptic-curve … options", the same document lists X25519/EdDSA as "not approved", and the FAQ limits "CNSA 2.0 compliant" to hybrids NSA itself identifies. **Do not tell users that X25519MLKEM768 is NSA-approved for NSS.**

## 3. (b) Are composite or multi-algorithm certificates disallowed for NSS?

FAQ v2.2, "Hybrids and composites", verbatim ([2]):

- Definition: "In some circumstances, such as in forums discussing public key certificates, the word 'composite' is used instead. This document uses the two terms interchangeably."
- "Q: I don't want to tear out my quantum-vulnerable root of trust today. Do I need to use a composite signature? A: No." NSA says historical transitions used "standing up a parallel PKI using the new cryptographic algorithm rather than attempting to add an additional algorithm into an existing PKI structure. PKI transitions will use existing formats, simply replacing the algorithms with the new CNSA 2.0 options". Some devices "may have two identity credentials (one from each chain) for interoperability until the transition completes."
- "**NSS systems using PKI should not use novel mechanisms to support multiple algorithms within a single certificate.**"
- "If I use a hybrid solution in my NSS, am I quantum resistant? … something marketed as hybrid or composite does not necessarily make it quantum resistant."
- Hybrid complexity: "hybrids may be no stronger, or possibly even weaker, than their individual components."

**Verdict for (b).** The language is normative "should not", not "must not". It sits alongside a "Do not use any non-standardized QR solution" rule. In practice this is a **strong prohibition for NSS PKI**, because NIAP validation is required (CNSSP 11) and NSA's certificate profile is pure ML-DSA-87. The draft-becker TLS profile requires certificates "signed by ML-DSA-87" ([9]). One counter-point: composite ML-DSA is now **RFC 10073** (Proposed Standard, November 2026) ([12]). A vendor could argue that it is no longer "non-standardized" or "novel". NSA has not addressed RFC 10073. The FAQ predates it (October 2026). Treat composite certificates as **out of profile for NSS** until NSA says otherwise. The advisory itself says nothing about composites. It tells organizations to "Stand up PQC Certificate Authorities" and to "remove references to old certificate chains", which is the parallel-PKI model ([1]).

## 4. (c) Are P-256, X25519 and Ed25519 being deprecated earlier than IR 8547?

| Authority | Text | Date | Applies to |
|---|---|---|---|
| NIST IR 8547 (final) | ECDSA "≥ 112 bits", EdDSA "≥ 128 bits", ECDH/MQV, FFDH, RSA: "Deprecated after 2030 / Disallowed after 2035". "NIST will deprecate all quantum-vulnerable cryptography after 2030 and disallow its use under NIST standards and guidelines after 2035." ([4], [6]) | 2026-10-27 | NIST standards and FIPS validation |
| NIST statement | "NIST is assessing the adequacy of current quantum-vulnerable encryption standards and will soon release a revised and more aggressive deprecation timeline that emphasizes PQC deployment." It also says organizations "should aggressively accelerate their planned transition". **No dates, no algorithms named.** ([5]) | 2026-12-03 | All |
| NIST news feed | No revised timeline, IR 8547 revision or SP 800-131A item between 2026-11-15 and 2026-12-04. The only new transition-adjacent item is "NIST Will Revise SP 800-52 Rev. 2" (2026-11-19): TLS 1.2 moves from "should" to "may", the minimum security level rises to 128 bits, and post-quantum support is added. No dates. ([7], [24]) | checked 2026-12-04 | — |
| NSA advisory | Lists "elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA" as "not approved in CNSA 2.0 or CNSA 1.0". **No date.** ([1]) | Dec 2026 | NSS inventory |
| NSA FAQ v2.2 | "Since 2016, small elliptic curves have been deprecated in NSS. With the signing of CNSSP 15 in 2025, exemptions to this were revoked. Currently, compliant devices should be using either Curve P-384, RSA with at least a 3072-bit modulus, or an NSA-approved alternative." ([2]) | Oct 2026 | NSS |
| NSA FAQ v2.2 | Cites IR 8547 as "NISTIR 8647" (sic): NIST "will disallow quantum-vulnerable algorithms in NIST validation processes in 2035" ([2]) | Oct 2026 | — |
| M-26-15 | Quantum-resistant key establishment for HVAs and high-impact systems by 2030-12-31; Phase 4 signatures in 2031; TLS 1.3 by 2030-01-02; uses x25519 as the example classical half ([15]) | 2026-06-24 | FCEB, not NSS |
| EO 14412 | HVAs and high-impact systems: PQC key establishment by 2030-12-31, PQC signatures by 2031-12-31; contractors by 2030-12-31 ([11]) | 2026-06-22 | FCEB, not NSS |

**Verdict for (c).** As of 2026-12-04, **no government primary sets an earlier date for P-256, X25519 or Ed25519.** For NSS they have *already* been non-compliant since 2016 (P-256) and were never in CNSA (X25519, Ed25519). The advisory's list restates that; it is not new policy. For non-NSS, IR 8547's 2030/2035 dates remain the only published NIST dates. NIST has **explicitly promised to shorten them**, with no date given. The 2026-11-30 Anthropic results concern *lattices*, not elliptic curves. They are "asymptotic, and the algorithms are not practical for the parameter sets of ML-KEM and ML-DSA" ([20]). PQShield estimates more than 2^1000 steps for NIST parameters ([19]). Nothing found states why NIST now wants a "more aggressive" schedule for *quantum-vulnerable* algorithms. The statement cites only "rapid advances that SI is demonstrating" ([5]).

> [!warning]
> **The IR 8547 2030/2035 table must be treated as provisional.** NIST has said in writing that a more aggressive timeline is coming "soon" ([5]). Any hard-coded "deprecated after 2030" date in the policy engine is likely to be wrong within weeks.

## 5. (d) What claim wording does NSA allow for "CNSA 2.0 compliant"?

NSA publishes **no vendor-claim formula, logo or self-attestation scheme**. The constraints are these ([2] unless noted):

1. **Who decides.** "NSS is only considered compliant and quantum resistant when using CNSA 2.0 algorithms in an NSA-approved manner, such as when validated against an appropriate NIAP Protection Profile." Also: "Developers are expected to determine that the cryptography underlying their choices complies with CNSA 2.0, but NSA reserves the authority to determine the appropriateness of these choices if they are not built off certified products."
2. **Validation required for NSS use.** CNSSP 11 requires NIAP (and, where applicable, FIPS) validation. A "CNSA-capable product" may not be used without NIAP/CSfC. In 2027, "NIAP will no longer accept products for certification that have not started their quantum transition". NIAP archiving of partially-QR certificates is expected "to start in late 2027".
3. **Naming.** "any algorithm that is called CRYSTALS-Kyber or CRYSTALS-Dilithium but does not adhere to FIPS 203 or 204 is not CNSA 2.0 compliant."
4. **Hybrids.** Only "the hybrid solution identified by NSA would be considered 'CNSA 2.0 compliant.'" Also: "something marketed as hybrid or composite does not necessarily make it quantum resistant."
5. **"Full QR" vs "partial QR".** Systems that offer QR encryption before QR identity "will sometimes advertise as 'partially QR.' A system is considered 'fully QR' when all the cryptographic services it provides are resistant…"
6. **Parameters.** ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512; LMS/XMSS single-tree only ("HSS and XMSSMT are not allowed"); SLH-DSA "is not approved for any use in NSS"; HashML-DSA "Not at the present time"; SHA-3/SHAKE not general-purpose; no FN-DSA, HQC or on-ramp signatures.
7. **Protocol-level wording (NSA TLS draft).** "If any aspect of CNSA compliance is not achieved, the connection is not CNSA compliant." Also: "Any connection negotiated to TLS version 1.2 or lower cannot be CNSA compliant." Compliance is a property of a *connection* or *configuration*, not of a library ([9]).
8. **Endorsement.** Both PDFs say the guidance "shall not be used for advertising or product endorsement purposes" ([1], [2]).

**Practical wording for an open-source library.** The supportable claims are of this kind: "implements the CNSA 2.0 algorithm suite (ML-KEM-1024, ML-DSA-87, …) per FIPS 203/204". Another is "the `cnsa2` profile configures TLS 1.3 per draft-becker-cnsa2-tls-profile-06". The project must **not** say "CNSA 2.0 compliant", "NSA-approved" or "quantum-resistant for NSS". Those are determinations reserved to NSA/NIAP and to validated products ([2]). "FIPS 203/204 conformant (ACVP-vector tested)" is fine. "FIPS 140-3 validated" requires a CMVP certificate.

## Implications for the project

1. **Update reports 02, 10 and 12 now.** PP-26-4956 and FAQ v2.2 (PP-26-3194) are confirmed primaries. Replace QCR's paraphrase with the verbatim "If needing a hybrid key exchange, configure according to IETF RFC 10024 specifications." Re-attribute The Quantum Insider's list to the **press release**.
2. **Split the CNSA profiles exactly along NSA's own line.** `cnsa2-strict`: TLS 1.3 only, ML-KEM-1024 only, ML-DSA-87 certificates, TLS_AES_256_GCM_SHA384, reject everything else (mirrors draft-becker-06). `cnsa2-transitional`: allows **SecP384r1MLKEM1024 only** as the hybrid, plus P-384/RSA-3072 classical fallback. Label it "NSS interim per PP-26-4956 action 2; not CNSA 2.0 compliant per FAQ v2.2". **Never** allow X25519MLKEM768 or SecP256r1MLKEM768 in any `cnsa2-*` profile.
3. **Keep X25519MLKEM768 as the default for `nist-default` / `fceb`.** M-26-15 models x25519 + ML-KEM-768, and RFC 10024 marks it Recommended=Y. Cite M-26-15, not the NSA advisory, as its justification.
4. **No composite certificates in `cnsa2-*`.** Ship a "parallel PKI / dual-chain" migration mode as the NSS path (FAQ v2.2). Offer RFC 10073 composite only under `eu-hybrid` / `nist-default`, with a lint warning that NSA "should not" applies.
5. **Make the deprecation table data, not code, and version it.** Store IR 8547 dates as `{source: "NIST IR 8547 (2026-10-27)", status: "provisional — NIST 2026-12-03 promised revision"}`. Ship the policy engine with a `--as-of` date and a signed, updatable policy bundle, so the expected NIST revision is a data update, not a release.
6. **Model NSS curve rules separately from NIST dates.** In `cnsa2-*`, P-256, X25519, Ed25519, P-224 and RSA<3072 are rejected **today**, with no date logic. Allow P-521 where the advisory does ("other than P-384 or P-521"). Allow RSA-2048 roots only behind an explicit `legacy_roots` flag that cites footnote 3.
7. **README claim language.** Say "implements CNSA 2.0 algorithms" and "configures to the NSA CNSA 2.0 TLS profile draft". Never say "CNSA 2.0 compliant", "NSA-approved" or "NIAP-ready". Add the NSA disclaimer that NSA guidance "shall not be used for advertising". Quote FAQ §"Hybrids and composites" in the docs.
8. **Add "live detection" and "no non-PQC defaults" as first-class features.** The gateway and toolkit should emit telemetry for any negotiated non-PQC group or signature (advisory action 6). Ship a "PQ-required" switch, because action 5 says: "Do not leave non-PQC defaults in place."
9. **Don't market an "SI broke elliptic curves" narrative.** The primaries name no broken algorithm. The Anthropic papers are lattice-asymptotic, and NIST and PQShield affirm ML-KEM/ML-DSA. Credibility with auditors depends on not amplifying Valsorda's inference as fact.
10. **Track three pending primaries weekly:** the NIST revised deprecation timeline, the SP 800-52r3 draft, and the NIAP TD1069 text. Also watch whether NSA issues guidance on RFC 10073 or on TLS hybrids.

## Open questions

1. When will NIST publish the "revised and more aggressive deprecation timeline", and in what vehicle (IR 8547 revision, SP 800-131A Rev. 3, a CSRC notice)? Will it single out 112-bit or 128-bit classical strength, or P-256/X25519 specifically? Nothing was published as of 2026-12-04 ([5], [7]). This could not be searched further because the session's web-search budget was exhausted.
2. Does NIAP TD1069 really classify SecP384r1MLKEM1024 as non-CNSA-compliant ([22])? The NIAP page did not render, either through an automated fetch or in Chrome on 2026-12-04.
3. Will NSA treat RFC 10073 composite ML-DSA as still "novel" for NSS, or address it in FAQ v2.3?
4. What exactly changed between FAQ v2.1 and v2.2 in the hybrid section? Report 02 says the wording was "tightened". v2.1 was not re-read here, so that claim stays UNVERIFIED.
5. The advisory's "P-384 or P-521" goes beyond its own CNSA 1.0 table, which lists P-384 only. Is P-521 acceptable for NSS ECDH/ECDSA under CNSSP 15 (March 2025)? CNSSP 15 itself was not fetchable (TLS certificate error on cnss.gov).
6. Is there any non-lattice element of the "SI discoveries" that prompted NIST's statement about *quantum-vulnerable* algorithm lifetimes? The joint statement names none ([8]).

## Sources

1. NSA, Cybersecurity Advisory "Immediate Actions to Push Toward Post-Quantum", PP-26-4956, Dec 2026 Ver 1.0 (read in Chrome; full text extracted) — https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF — all advisory quotes, references [1]–[6], appendix tables, disclaimer
2. NSA, "Commercial National Security Algorithm Suite 2.0 and Quantum Computing Frequently Asked Questions", U/OO/6072712-26 | PP-26-3194 | October 2026 Ver. 2.2, 31 pp. (read in Chrome; full text extracted) — https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF — hybrid/composite, compliance, timelines, curve history, SLH-DSA/HashML-DSA/LMS rules
3. NSA press release, "NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems", 2026-12-02 (read in Chrome) — https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/ — the six press-release actions; source of the Quantum Insider list
4. NIST IR 8547 (final), "Transition to Post-Quantum Cryptography Standards", October 2026 (PDF text extracted) — https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf — Tables 2 and 4 (2030/2035), EdDSA ≥128, ML-KEM-768 default, hybrid §3.2
5. NIST, "NIST Statement on Implications of Recent Research on Cryptographic Security", 2026-12-03 (read in Chrome) — https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security — "revised and more aggressive deprecation timeline"; no dates
6. NIST CSRC, IR 8547 publication page — https://csrc.nist.gov/pubs/ir/8547/final — final dated 10/27/26; no revision notice
7. NIST CSRC News — https://csrc.nist.gov/news — no revised timeline item through 2026-12-04
8. CISA/ONCD/NSA, "Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities", 2026-12-02 — https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities — SI disclosure wording; no algorithms named
9. draft-becker-cnsa2-tls-profile-06 (NSA-CCSS), 2026-10-30 — https://www.ietf.org/ietf-ftp/internet-drafts/draft-becker-cnsa2-tls-profile-06.html — ML-KEM-1024-only, ML-DSA-87, compliance statements
10. RFC 10024, "Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3", August 2026 — https://www.rfc-editor.org/rfc/rfc10024.html — groups, codepoints, Recommended flags
11. Executive Order 14412, "Securing the Nation Against Advanced Cryptographic Attacks", 2026-06-22 — https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/ — FCEB 2030/2031 deadlines; NSS excluded from HVA review
12. RFC 10073, "Composite ML-DSA for Use in X.509 PKI", November 2026, Proposed Standard — https://www.rfc-editor.org/info/rfc10073 — composite now standardized
13. F. Valsorda, "What to Make of the NSA Advisory", 2026-12-02 — https://words.filippo.io/nsa-advisory/ — X25519MLKEM768 reading; 256-bit-curve inference (his, not NSA's)
14. dev.to, "NSA's Post-Quantum Advisory: Six Steps and One Catch" — https://dev.to/jamilxt/nsas-post-quantum-advisory-six-steps-and-one-catch-39hi — secondary quotes (now matched to primary); no P-256 date; "should not" ≠ ban
15. OMB M-26-15, "Execution of the Migration to Post-Quantum Cryptography", 2026-06-24 (PDF text extracted) — https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf — x25519 + ML-KEM-768 hybrid example; TLS 1.3 by 2030-01-02; not NSS
16. Quantum Computing Report, NSA advisory coverage, 2026-12-02 — https://quantumcomputingreport.com/nsa-advises-immediate-acceleration-of-post-quantum-cryptography-transition-ahead-of-2027-cnsa-2-0-procurement-mandate/ — PP-26-4956/PP-26-3194 ids; its TLS line is a paraphrase
17. The Quantum Insider, 2026-12-02 — https://thequantuminsider.com/2026/12/02/nsa-faster-post-quantum-cryptography-migration/ — six actions matching the press release; no TLS/RFC 10024
18. NIST PQC landing page — https://www.nist.gov/pqc — 2026-12-03 statement is the only Nov–Dec item
19. PQShield, "Did Anthropic break PQC? No, far from it", 2026-12-01 — https://pqshield.com/publications/did-anthropic-break-pqc-no-far-from-it-and-here-is-why/ — papers dated 2026-11-30; >2^1000 for NIST parameters; no classical impact
20. Anthropic, formal-math `lattices/` README — https://github.com/anthropics/formal-math/tree/main/lattices — four lattice papers; "not practical for the parameter sets of ML-KEM and ML-DSA"
21. IETF Datatracker, draft-becker-cnsa2-tls-profile — https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/ — version -06, Independent Submission, not IETF-endorsed
22. GitHub sbom-tools issue #486 — https://github.com/sbom-tool/sbom-tools/issues/486 — secondary summary of NIAP TD1069 (2026-11-10)
23. NIAP TD1069 — https://www.niap-ccevs.org/technical-decisions/TD1069 — page blank in Chrome on 2026-12-04 (not read)
24. NIST CSRC, "NIST Will Revise SP 800-52 Rev. 2", 2026-11-19 — https://csrc.nist.gov/News/2026/nist-will-revise-tls-guidelines — TLS 1.2 "may", 128-bit minimum, PQ support; no dates
25. Anthropic, formal-math repository root — https://github.com/anthropics/formal-math — no elliptic-curve or discrete-log project

## Verification of the 8 most load-bearing claims (re-checked 2026-12-04)

| # | Claim | Result | Source |
|---|---|---|---|
| 1 | Advisory footer "PP-26- 4956 \| December 2026 Ver 1.0" | Confirmed visually (zoomed screenshot of p.1 footer) and by text extraction on all 7 pages | [1] |
| 2 | Exact sentence "If needing a hybrid key exchange, configure according to IETF RFC 10024 specifications. [5]"; no group named | Confirmed (screenshot p.2 and extraction) | [1] |
| 3 | Advisory flags "elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA" as not approved in CNSA 2.0/1.0 | Confirmed (screenshot p.1 and extraction) | [1] |
| 4 | FAQ: "only the hybrid solution identified by NSA would be considered 'CNSA 2.0 compliant.'" | Confirmed (extraction, p.28) | [2] |
| 5 | FAQ: "NSS systems using PKI should not use novel mechanisms to support multiple algorithms within a single certificate." | Confirmed (extraction, p.30) | [2] |
| 6 | FAQ dates 2027-01-01 / 2030-12-31 / 2031-12-31, and "does not anticipate any changes at this time" | Confirmed (extraction, pp.17–23) | [2] |
| 7 | NIST 2026-12-03 promises a revised, more aggressive timeline with no dates; no follow-up published as of 2026-12-04 | Confirmed (statement read in Chrome; CSRC news and nist.gov/pqc checked) | [5], [7], [18] |
| 8 | IR 8547 final: ECDSA/EdDSA/ECDH/RSA "Deprecated after 2030 / Disallowed after 2035" | Confirmed (pdftotext of the final PDF, Tables 2 and 4) | [4] |
