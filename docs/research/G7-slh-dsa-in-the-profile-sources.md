---
title: "G7: What the sources of the policy profiles say about SLH-DSA"
date: 2026-12-08
status: research
---

# G7: What the sources of the policy profiles say about SLH-DSA

Access date for every source: 2026-12-08, unless a line says otherwise.
Each quotation was read in the document itself (PDF text extracted with
`pdftotext`), except the NSA FAQ, which `media.defense.gov` refuses to
automated fetches (HTTP 403 again on 2026-12-08); its text is the one read
in a browser on 2026-12-04 and recorded in
[G1](G1-nsa-primary-and-revised-deprecation-timeline.md). The rules this
note supports are the `[[signatures.detached]]` groups of
`crates/policy/profiles/*.toml` (decision record 0012). A source that does
not address SLH-DSA allows nothing: profiles built on it deny SLH-DSA.

## Summary

| Source | What it says about SLH-DSA | Profiles |
| --- | --- | --- |
| FIPS 205 (August 2024) | §11: "This standard approves 12 parameter sets for use with SLH-DSA." Table 2 gives the six SHAKE sets: categories 1 (128s, 128f), 3 (192s, 192f) and 5 (256s, 256f) | nist-default, pq-web, compat |
| NIST IR 8547 (final, 2026-10-27) | Table 3, "Post-quantum digital signature algorithms", lists SLH-DSA-SHA2/SHAKE-128[s/f] (category 1), -192[s/f] (3) and -256[s/f] (5) beside ML-DSA, LMS/HSS and XMSS/XMSS^MT. §4: organizations may keep using quantum-vulnerable signatures "as they migrate to the post-quantum signatures identified in Table 3" | nist-default, pq-web, compat |
| OMB M-26-15 (2026-06-24) | Appendix A, §1 "PQC ALGORITHM SELECTION": "FIPS 205 SLH-DSA (Digital Signature Algorithm)". Pros: "Hash-based approach, robust fallback independent of lattice/code assumptions." Cons: "Larger signatures (tens of KB), slower signing." | nist-default |
| NSA CNSA 2.0 FAQ v2.2 (October 2026) | SLH-DSA "is not approved for any use in NSS". The hash-based signatures of CNSA 2.0 are LMS and XMSS, single tree only ("HSS and XMSSMT are not allowed") | cnsa2-strict, cnsa2-transitional: denied |
| BSI TR-02102-1, version 2026-01 | Table 5.3 lists "SLH-DSA in the 'hedged'-variant" among the recommended quantum-safe signatures. §5.3.4: hash-based signatures "can, provided that the implementation security of stateful and stateless hash-based mechanisms is carefully considered, in principle also be used alone (i.e. not in hybrid form) and serve as a good method for generating long-term secure signatures." §5.3.4.1, Table 5.6: "This Technical Guideline recommends the 'hedged'-variant of SLH-DSA and all parameter sets corresponding to NIST Security Strength Categories 3 and 5" (-192s, -192f, -256s, -256f, SHA2 and SHAKE). Remark 5.9: "The 'pure'-version of SLH-DSA is preferred." | eu-hybrid: 192 and 256 sets permitted, 128 sets denied |
| ANSSI, 2023 follow-up (2023-12-21) | §2: "For contexts where one can afford SPHINCS+, ANSSI considers that this signature is a relevant and conservative option. Hybridation for SPHINCS+ may also be optional." §4: end products shall implement hybridation "except if the quantum mitigation only relies on hash-based signatures like XMSS, LMS or SPHINCS+ for which hybridation is optional" | eu-hybrid |
| ANSSI, 2022 views | Hash-based signatures are "an exception for hybridation": ANSSI "estimates that these algorithms could be used today without hybridation", with a "limited" application range | eu-hybrid (consistent with the 2023 follow-up) |
| EU coordinated roadmap v1.1 (2025-06-11) | Names no signature algorithm. SLH-DSA, SPHINCS+ and hash-based signatures do not appear (text searched) | eu-hybrid: not a basis for any SLH-DSA rule |

## Notes

- **The SHA-2 sets.** Every source above covers the SHA-2 and SHAKE sets
  alike. latticegate implements the SHAKE sets only (decision record 0012),
  so the profiles name only those.
- **Tokens.** No source defines SLH-DSA for JOSE or COSE, and IANA has
  registered no identifier (draft-ietf-cose-sphincs-plus-11, 2026-11-19, is
  an Internet-Draft). Every permitting rule is for detached signatures
  (files, releases, firmware, documents); the token budgets never include
  SLH-DSA.
- **pq-web and compat** are this project's profiles. Permitting SLH-DSA for
  detached signatures there is this project's judgement from FIPS 205 and
  NIST IR 8547 Table 3, as the profile text says.
- **BSI's category 1 sets.** Table 5.6 lists only categories 3 and 5;
  eu-hybrid therefore denies SLH-DSA-SHAKE-128s and -128f, as it denies
  ML-DSA-44.

## Sources

1. NIST FIPS 205, Stateless Hash-Based Digital Signature Standard, August
   2024 — https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf
2. NIST IR 8547, Transition to Post-Quantum Cryptography Standards, final,
   October 2026 — https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
3. OMB M-26-15, Execution of the Migration to Post-Quantum Cryptography,
   2026-06-24 — https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf
4. NSA, CNSA 2.0 and Quantum Computing FAQ, Ver. 2.2, October 2026 —
   https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF
   (read in a browser on 2026-12-04; see G1)
5. BSI TR-02102-1, Cryptographic Mechanisms: Recommendations and Key
   Lengths, version 2026-01 —
   https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf
   (the PDF is served with `?__blob=publicationFile`)
6. ANSSI, ANSSI views on the Post-Quantum Cryptography transition (2023
   follow up), 2023-12-21 —
   https://messervices.cyber.gouv.fr/documents-guides/follow_up_position_paper_on_post_quantum_cryptography.pdf
7. ANSSI, ANSSI views on the Post-Quantum Cryptography transition, 2022 —
   https://messervices.cyber.gouv.fr/guides/en-anssi-views-post-quantum-cryptography-transition
8. NIS Cooperation Group, A Coordinated Implementation Roadmap for the
   Transition to Post-Quantum Cryptography, v1.1, 2025-06-11 —
   https://ec.europa.eu/newsroom/dae/redirection/document/117507
