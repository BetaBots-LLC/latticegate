---
title: "NSA CNSA 2.0 and government / industry PQC mandates — state as of 2026-12-04"
date: 2026-12-04
status: research
dimension: "NSA CNSA 2.0 and government / industry mandates"
access_date: 2026-12-04
---

# NSA CNSA 2.0 and government / industry PQC mandates

All sources accessed 2026-12-04 unless noted. **Method note:** nsa.gov and media.defense.gov return HTTP 403 to automated fetches, so the two newest NSA primaries (advisory PP-26-4956 and CNSA 2.0 FAQ v2.2) could not be read directly. Their content below is reconstructed from at least two independent secondary sources that quote them, and is marked as such. The web-search budget for this session ran out partway through. Items that could only have been confirmed by more searching are marked **(UNVERIFIED)**.

## Summary

- **The newest NSA action is 2–3 days old.** On 2026-12-01/02 NSA published Cybersecurity Advisory **PP-26-4956, "Immediate Actions to Push Toward Post-Quantum"**, telling NSS owners and vendors to "immediately accelerate migration to post-quantum cryptography" ([QCR](https://quantumcomputingreport.com/nsa-advises-immediate-acceleration-of-post-quantum-cryptography-transition-ahead-of-2027-cnsa-2-0-procurement-mandate/), [PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)). The same day, ONCD, NSA and CISA said "American SI companies" (developers of "so-called 'frontier' models") had disclosed discoveries that "impact the security of some cryptography currently in use", while stating that these advances "do not present an immediate and widespread threat to that cryptography" ([CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)).
- **The CNSA 2.0 suite is unchanged:** AES-256, SHA-384/512, ML-KEM-1024, ML-DSA-87, and LMS/XMSS (single-tree only) for firmware. SHA3-384/512 is allowed only inside hardware. HashML-DSA and SLH-DSA are not allowed ([NSA RSAC 2026 slides](https://cryptologicfoundation.org/wp-content/uploads/2026/03/Dr.-Morgan-Stern-QRC_NCF_Conf_20260317.published.pdf), [keylength](https://www.keylength.com/en/nsa/)).
- **The hard NSS dates are 2027-01-01, 2030-12-31 and 2031-12-31.** From 2027-01-01, new NSS acquisitions must be CNSA 2.0 compliant. Equipment that cannot support CNSA 2.0 is phased out by 2030-12-31. CNSA 2.0 is mandatory by 2031-12-31. NSM-10 keeps 2035 as the overall end date ([keylength](https://www.keylength.com/en/nsa/), [Stern slides](https://cryptologicfoundation.org/wp-content/uploads/2026/03/Dr.-Morgan-Stern-QRC_NCF_Conf_20260317.published.pdf)).
- **NSA's hybrid position has moved slightly.** It still does not require hybrid. The December advisory reportedly allows a hybrid key exchange "according to IETF **RFC 10024**". RFC 10024 is the August 2026 standard that defines X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html), [Valsorda](https://words.filippo.io/nsa-advisory/)). The NSA-authored CNSA TLS profile draft still accepts **only** ML-KEM-1024 ([draft-becker-cnsa2-tls-profile-06](https://www.ietf.org/ietf-ftp/internet-drafts/draft-becker-cnsa2-tls-profile-06.html)).
- **Civilian federal systems now have dated deadlines.** **EO 14412** (signed 2026-06-22) and **OMB M-26-15** (2026-06-24) require HVAs and high-impact systems to use PQC for key establishment by **2030-12-31** and for signatures by **2031-12-31**. Separately, M-26-15 (restating EO 14306, not EO 14412, which does not mention TLS) requires agencies to support TLS 1.3 by **2030-01-02**. The FAR Council must propose a rule making contractors comply with FIPS by 2030-12-31 ([EO](https://www.govinfo.gov/content/pkg/DCPD-202600417/html/DCPD-202600417.htm), [M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)).
- **M-26-15 names our use case.** It says: "API gateways and application workloads must be configured to issue and validate PQC-signed tokens" (JWTs) ([M-26-15 App. A §7](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)).
- **NIST IR 8547 is final as of 2026-10-27.** All quantum-vulnerable public-key algorithms are deprecated after 2030 and disallowed after 2035. **ML-KEM-768 is the NIST default**, and hybrids are accommodated in FIPS 140 validation ([IR 8547 final](https://csrc.nist.gov/pubs/ir/8547/final)).
- **Allies split on hybrid.** BSI (TR-02102-1 v2026-01) and ANSSI *require or recommend* hybrid for both KEMs and signatures. The EU roadmap recommends "standardised and tested hybrid solutions". NSA does not require hybrid. NIST leaves the choice to each application. NCSC, EU, Canada and Australia set 2030–2035 milestones ([BSI](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf), [EU](https://ec.europa.eu/newsroom/dae/redirection/document/117507)).
- **Industry is moving earlier than governments, and authentication is now the priority.** Google set **2029** (2026-03-25). Cloudflare set 2029 (2026-04-07), then moved to **2027** after the December disclosures. Microsoft targets early adoption by 2029 and completion by 2033. 73% of human traffic to Cloudflare is already PQ-encrypted ([Google](https://blog.google/innovation-and-ai/technology/safety-security/cryptography-migration-timeline/), [Cloudflare](https://blog.cloudflare.com/pq-is-still-safe/)).
- **Threat estimates keep falling.** RSA-2048 needs fewer than 1M noisy qubits for under a week (Gidney 2025). ECDLP-256 needs fewer than 500k physical qubits for minutes (Google, 2026-03-31), or about 26k neutral-atom qubits for days (Cain, Preskill, Endres et al., arXiv 2603.28627, 2026-03-30; "Oratomic" affiliation UNVERIFIED). Anthropic's 2026-11-30 lattice result is theoretical, at more than 2^1000 operations for standardized parameters (PQShield estimate), but Anthropic itself said it lowered its long-term confidence in structured lattices (Anthropic statement as reported by secondary coverage; the PQShield page does not contain this phrase) ([Gidney](https://arxiv.org/abs/2505.15917), [Google Research](https://research.google/blog/safeguarding-cryptocurrency-by-disclosing-quantum-vulnerabilities-responsibly/), [PQShield](https://pqshield.com/publications/did-anthropic-break-pqc-no-far-from-it-and-here-is-why/)).

---

## 1. Most recent NSA publications and statements (as of 2026-12-04)

### 1.1 Chronology of NSA / joint items, last ~12 months

| Date | Item | Key content | Source |
|---|---|---|---|
| 2025-01-13 | CNSA 2.0 FAQ update (v2.0 → v2.1, dated Dec 2024) announced on pqc-forum by NSA's Morgan Stern | Adds FIPS references and updated timelines, specifies which NIST signatures are allowed in NSS, allows SHA-3 for internal hardware checks, and adds "context on NSA's views on hybrid systems" | [pqc-forum](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/sS47RFCdJ74) |
| 2025-03-04 | CNSSP 15 update published, deprecating CNSA 1.0 and setting CNSA 2.0 transition dates | Stern slides: "2025 CNSSP-15 updated to deprecate CNSA 1.0 and provide timelines for transition to CNSA 2.0" | [Stern slides](https://cryptologicfoundation.org/wp-content/uploads/2026/03/Dr.-Morgan-Stern-QRC_NCF_Conf_20260317.published.pdf); release date per NSA resources page as returned by search (page 403 to fetch) |
| 2026-03-17 | NSA talk "CNSA 2.0 and New Security Requirements" (RSAC / NCF) | Suite table. "We do not anticipate any major revisions to this list". "CNSA supports ML-DSA-87, not HashML-DSA-87". "DoW PKI plans to stand up an quantum resistant root in 2027". "All NSA-authored Protection Profiles will be rewritten by the end of this year" | [Stern slides](https://cryptologicfoundation.org/wp-content/uploads/2026/03/Dr.-Morgan-Stern-QRC_NCF_Conf_20260317.published.pdf) |
| 2026-06 (date per NSA) / published 2026-10-01 | Rewritten NSA QKD/QC position; launch of NSA **PQC Resource Hub** | Keeps opposition to QKD for NSS. Press release restates CNSSP 15: new commercial NSS must support QR algorithms from 2027, and legacy is phased out by 2030 | [postquantum.com](https://postquantum.com/quantum-policy/nsa-qkd-guidance-rewrite/) (secondary; NSA [press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4615285/nsa-announces-post-quantum-cryptography-measures-to-safeguard-national-security/) 403) |
| 2026-10 | **CNSA 2.0 FAQ v2.2**, "U/OO/6072712-26 \| PP-26-3194 \| October 2026" | Hybrid language tightened (see §2.3). Dates 2027/2030/2031 retained | PDF URL (UNVERIFIED: 403 on fetch; QCR notes its own "v2.2" link points to a 2022-dated path, so the URL/version mapping is unconfirmed) `media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF`, quoted in [GitHub #486](https://github.com/sbom-tool/sbom-tools/issues/486) and [dev.to](https://dev.to/jamilxt/nsas-post-quantum-advisory-six-steps-and-one-catch-39hi) |
| 2026-10-30 | draft-becker-cnsa2-tls-profile-06 (NSA authors Becker, Jenkins) | ML-KEM-1024, ML-DSA-87 and TLS_AES_256_GCM_SHA384 only | [IETF](https://www.ietf.org/ietf-ftp/internet-drafts/draft-becker-cnsa2-tls-profile-06.html) |
| 2026-11-04 (NSA table date; ASD PDF says "First published: July 2026") | Joint ASD ACSC / CISA / NSA "Post-Quantum Questions to Ask Your Vendors" plus quick-reference list | Vendor CBOM, firmware PQC-signature capability, roadmap to end-2030 | [CISA](https://www.cisa.gov/resources-tools/resources/post-quantum-questions-ask-your-vendors), [NSA PR](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4641375/nsa-joins-asds-acsc-and-cisa-to-provide-practical-questions-to-evaluate-third-p/) (search-returned; date conflict unresolved) |
| 2026-11-10 | NIAP **TD1069** "Addition of CNSA 2.0 Algorithms to TLS Functional Package" | Per the issue author, ML-KEM-1024 is the only CNSA 2.0 compliant group | [GitHub #486](https://github.com/sbom-tool/sbom-tools/issues/486) citing [TD1069](https://www.niap-ccevs.org/technical-decisions/TD1069) (page is JS-rendered; body not readable) |
| **2026-12-01/02** | **CSA PP-26-4956 "Immediate Actions to Push Toward Post-Quantum"** plus NSA press release "NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems" | See §1.2 | [PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), [PR](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) (both 403; content via secondaries) |
| **2026-12-02** | **Joint Statement from ONCD, NSA and CISA on Recent Advances in Cryptographic and Cybersecurity Capabilities** | "American SI companies" (the statement applies "frontier" to their models) disclosed discoveries that "impact the security of some cryptography currently in use". The agencies say these "do not present an immediate and widespread threat". Cites EO 14412 | [CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities) (fetched), [NSA mirror](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/) |
| 2026-12-03 | Industry joint statement: Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI, Oracle | "We strongly support the guidance issued by the U.S. government urging organizations to move to the algorithms…" No dates | [Security Magazine](https://www.securitymagazine.com/articles/102765-security-leaders-discuss-tech-giants-joint-statement-on-pqc), [The Record](https://therecord.media/cisa-oncd-nsa-cryptography-warnings-quantum-resistance-guidance) |

### 1.2 PP-26-4956 "Immediate Actions to Push Toward Post-Quantum" (page count UNVERIFIED)

The primary PDF returned 403. The content below agrees across [Quantum Computing Report](https://quantumcomputingreport.com/nsa-advises-immediate-acceleration-of-post-quantum-cryptography-transition-ahead-of-2027-cnsa-2-0-procurement-mandate/), [dev.to](https://dev.to/jamilxt/nsas-post-quantum-advisory-six-steps-and-one-catch-39hi), [Valsorda](https://words.filippo.io/nsa-advisory/) and [The Record](https://therecord.media/cisa-oncd-nsa-cryptography-warnings-quantum-resistance-guidance). The actions are ordered to "emphasize quick wins with the broadest reach first":

1. **Inventory**: "inventorying cryptographic algorithms and dependencies across TLS, IPsec, SSH, PKI, and code signing". "Record the key establishment, signature and certificate algorithms per system" (wording as quoted by dev.to).
2. **TLS 1.3**: "upgrading servers to TLS 1.3 with approved post-quantum or hybrid key-exchange profiles (IETF RFC 10024)". Valsorda quotes it as "configure according to IETF RFC 10024 specifications" for hybrid. Remove weak curves and deprecated DH groups. Use TLS 1.2 with CNSA 1.0 only where 1.3 is impossible.
3. **PQC CAs and roots of trust**: "Verify the use of RSA 3K or P-384 as the base size for roots when updating infrastructure". A footnote says 2K may be needed for legacy.
4. **Reissue certificates and re-sign firmware**, and remove old trust anchors.
5. **Update software and firmware**: "Do not leave non-PQC defaults in place."
6. **Triage non-upgradable systems**: segment them, and deploy "live traffic detection tuned to identify weak, legacy cryptography still in use."

It also cites both "Harvest Now, Decrypt Later" and "**Trust Now, Forge Later**" ([QCR](https://quantumcomputingreport.com/nsa-advises-immediate-acceleration-of-post-quantum-cryptography-transition-ahead-of-2027-cnsa-2-0-procurement-mandate/)). It warns that firmware signatures and hardware roots of trust "may be difficult or impossible to update after acquisition" ([The Quantum Insider](https://thequantuminsider.com/2026/12/02/nsa-faster-post-quantum-cryptography-migration/)).

> [!warning] Conflicting accounts of the six actions
> The Quantum Insider lists six *different* headings: inventory; prioritize QR firmware and roots of trust; put CNSA 2.0 in acquisitions; transition plans; capacity headroom; track and report. It also says TLS and hybrid are "not mentioned". Three other sources quote TLS 1.3 and RFC 10024 text verbatim. The verbatim quotes are more credible, but **the primary PDF must be read before we quote it in project docs.**

> [!warning] Disputed reading: are 256-bit curves suspect?
> Valsorda reads the inventory examples, the "RSA 3K or P-384" floor and the AI-lab disclosures as implying that "256-bit elliptic curves are likely broken or significantly weaker than we thought" ([words.filippo.io](https://words.filippo.io/nsa-advisory/), 2026-12-02). **NSA has not confirmed this.** The joint statement says only "no immediate and widespread threat". Separately, on 2026-11-30 Anthropic published *quantum* lattice results, not ECC results. The Record says it is unconfirmed whether the government warning refers to them ([The Record](https://therecord.media/cisa-oncd-nsa-cryptography-warnings-quantum-resistance-guidance)). Treat P-256/X25519 as **"under a cloud" but not officially deprecated beyond existing CNSA rules.** CNSA already excluded P-256 and allowed only P-384/P-521 under CNSA 1.0.

### 1.3 CSfC and NIAP

- **NIAP:** CNSA 2.0 compliance and NIAP Protection Profiles are required for new NSS acquisitions from 2027-01-01. NIAP begins archiving legacy certificates in late 2027 ([QCR](https://quantumcomputingreport.com/nsa-advises-immediate-acceleration-of-post-quantum-cryptography-transition-ahead-of-2027-cnsa-2-0-procurement-mandate/); *secondary*). NSA said all NSA-authored PPs would be rewritten by end-2026 and "At a minimum, all require quantum resistant update functionality" ([Stern slides](https://cryptologicfoundation.org/wp-content/uploads/2026/03/Dr.-Morgan-Stern-QRC_NCF_Conf_20260317.published.pdf)). TD1069 (2026-11-10) adds CNSA 2.0 algorithms to the TLS Functional Package ([GitHub #486](https://github.com/sbom-tool/sbom-tools/issues/486)).
- **CSfC:** An NSA "CSfC Post Quantum Cryptography Guidance Addendum 1.0 Draft 5" exists at [nsa.gov](https://www.nsa.gov/Portals/75/documents/resources/everyone/csfc/capability-packages/CSfC%20Post%20Quantum%20Cryptography%20Guidance%20Addendum%201_0%20Draft%20_5.pdf) (returned by search; 403 on fetch). **Contents (UNVERIFIED).**
- **QKD:** NSA "does not recommend quantum key distribution (QKD) for NSS" ([QCR](https://quantumcomputingreport.com/nsa-advises-immediate-acceleration-of-post-quantum-cryptography-transition-ahead-of-2027-cnsa-2-0-procurement-mandate/)). The FAQ says NSS owners "should not use or research QKD at this time without consulting NSA directly" ([postquantum.com](https://postquantum.com/quantum-policy/nsa-qkd-guidance-rewrite/)).

---

## 2. CNSA 2.0 algorithm suite, timeline, and NSA positions

### 2.1 Algorithm suite (verified against NSA's own 2026-03-17 slide)

| Function | Algorithm | Spec | Notes |
|---|---|---|---|
| Symmetric encryption | AES-256 | FIPS 197 | |
| Hash | SHA-384 or SHA-512 | FIPS 180-4 | SHA-3 is "prohibited as a general-purpose hash" ([postquantum.com](https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/)) |
| Key establishment | **ML-KEM-1024** | FIPS 203 | "NSA requires the highest parameter sets only" (FAQ v2.1 via [postquantum.com](https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/)) |
| Signatures (all, incl. firmware) | **ML-DSA-87** | FIPS 204 | Pure mode only: "CNSA supports ML-DSA-87, not HashML-DSA-87" ([Stern](https://cryptologicfoundation.org/wp-content/uploads/2026/03/Dr.-Morgan-Stern-QRC_NCF_Conf_20260317.published.pdf)) |
| Software/firmware signing | LMS or XMSS ("LMS 256-192 recommended") | SP 800-208 | Single-tree only. **HSS and XMSS^MT are not allowed** ([keylength](https://www.keylength.com/en/nsa/), [Entrust via search](https://www.entrust.com/blog/2024/05/nsa-announces-update-to-commercial-national-security-algorithm-suite-2-0-and-quantum-computing-faq)) |
| Hashing inside hardware (e.g. secure boot) | SHA3-384 or SHA3-512 | FIPS 202 | Vendor discretion |

NSA's own slide says: "We do not anticipate any major revisions to this list over the course of the quantum resistance transition" ([Stern](https://cryptologicfoundation.org/wp-content/uploads/2026/03/Dr.-Morgan-Stern-QRC_NCF_Conf_20260317.published.pdf)).

- **SLH-DSA (FIPS 205)** "is explicitly not approved for any use in National Security Systems" (FAQ v2.1 as summarised by [postquantum.com](https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/); [keylength](https://www.keylength.com/en/nsa/): "SLH-DSA is not part of CNSA").
- **FN-DSA / HQC:** NSA "does not plan to add future NIST post-quantum standards to CNSA 2.0" ([postquantum.com](https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/)).
- **Pre-standard implementations** ("CRYSTALS-Kyber/Dilithium") "will not satisfy the requirement" (same source). wolfSSL reports that NSA does not approve non-FIPS-validated CNSA 2.0 algorithms, even in hybrid modes (search snippet from [wolfssl.com](https://www.wolfssl.com/?p=42117)).
- **HashML-DSA:** It was disallowed when FAQ v2.1 came out. Saarinen and Mattsson (Ericsson) asked NSA on the pqc-forum to name a preferred way to sign SHA-384/512 digests with ML-DSA ([pqc-forum](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/sS47RFCdJ74)). The industry answer is **external-μ** ML-DSA rather than HashML-DSA ([Valsorda right-answers](https://words.filippo.io/right-answers/)). RFC 9881 (ML-DSA in X.509, Oct 2025) says: "The HashML-DSA mode defined in Section 5.4 of [FIPS204] MUST NOT be used" ([RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)).

### 2.2 Timeline

**Policy-level dates (CNSSP 15 / FAQ v2.1–v2.2 / NSA 2026 slides):**

| Date | Requirement | Source |
|---|---|---|
| through 2025-12-31 | No mandatory transition. NIAP/CSfC-validated systems remain approved until their validation expires | [postquantum.com FAQ v2.1](https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/) |
| **2027-01-01** | "All new acquisitions for NSS must support CNSA 2.0 algorithms, unless an exception is explicitly noted." New NSS products should not have a burned-in root of trust that relies on quantum-vulnerable algorithms | [postquantum.com](https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/), [keylength](https://www.keylength.com/en/nsa/) |
| 2027 | DoW PKI stands up a quantum-resistant root | [Stern](https://cryptologicfoundation.org/wp-content/uploads/2026/03/Dr.-Morgan-Stern-QRC_NCF_Conf_20260317.published.pdf) |
| **2030-12-31** | Equipment and services that cannot support CNSA 2.0 are phased out. CNSA 1.0 is allowed only for fielded systems until then | [keylength](https://www.keylength.com/en/nsa/), [dev.to quoting FAQ v2.2](https://dev.to/jamilxt/nsas-post-quantum-advisory-six-steps-and-one-catch-39hi) |
| **2031-12-31** | CNSA 2.0 mandatory ("All NSS should be QR") | [Stern](https://cryptologicfoundation.org/wp-content/uploads/2026/03/Dr.-Morgan-Stern-QRC_NCF_Conf_20260317.published.pdf), [QCR](https://quantumcomputingreport.com/nsa-advises-immediate-acceleration-of-post-quantum-cryptography-transition-ahead-of-2027-cnsa-2-0-procurement-mandate/) |
| 2035 | NSM-10 national goal, and NIST's date for disallowing quantum-vulnerable public-key crypto | [Stern](https://cryptologicfoundation.org/wp-content/uploads/2026/03/Dr.-Morgan-Stern-QRC_NCF_Conf_20260317.published.pdf), [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) |

NSA adds a caveat: "Specific product lines or technologies and applications will possibly have their own timeline, but barring such separate guidance this is the default" ([Stern](https://cryptologicfoundation.org/wp-content/uploads/2026/03/Dr.-Morgan-Stern-QRC_NCF_Conf_20260317.published.pdf)).

**Per-product-category "support & prefer / exclusively use" table** (from the 2022 advisory and FAQ v2.1). Whether v2.2 keeps it verbatim is **UNVERIFIED**.

| Category | Support & prefer by | Exclusively use by |
|---|---|---|
| Software/firmware signing | 2025 | 2030 |
| Web browsers/servers, cloud services | 2025 | 2033 |
| Traditional networking (VPNs, routers) | 2026 | 2030 |
| Operating systems | 2027 | 2033 |
| Niche equipment (constrained devices, large PKI) | 2030 | 2033 |
| Custom apps and legacy equipment | update or replace by 2033 | — |

Sources: [postquantum.com FAQ v2.1 summary](https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/), consistent with the [Entrust 2022 summary](https://www.entrust.com/blog/2022/10/nsa-announces-new-post-quantum-resistant-algorithm-suite-2-0-and-transition-timetable) (search-returned).

> [!warning] Web servers and browsers under CNSA
> A PQC gateway that is sold into NSS is a "web server / cloud service". It should have *supported and preferred* CNSA 2.0 since 2025. From 2027-01-01 a *new acquisition* must be CNSA 2.0 capable, and by 2033 it must use CNSA 2.0 *exclusively*.

### 2.3 Hybrid vs pure PQ: NSA's position

- **Long-standing position (FAQ 2024 onward):** NSA "will not require NSS developers to use hybrid certified products for security purposes", because it has confidence in the CNSA 2.0 algorithms ([PQShield](https://pqshield.com/nsa-releases-update-to-cnsa-2-0/) and [Entrust](https://www.entrust.com/blog/2024/05/nsa-announces-update-to-commercial-national-security-algorithm-suite-2-0-and-quantum-computing-faq), both quoting the FAQ; search-returned). For IKEv2, NSA expects CNSA 1.0 to stay as a hybrid layer with ML-KEM-1024 (RFC 9370) "indefinitely" (PQShield summary).
- **FAQ v2.2 (Oct 2026) as quoted by third parties:**
  - "where NSA worked with SDO and provided public guidance on hybrid use … only the hybrid solution identified by NSA would be considered 'CNSA 2.0 compliant'"
  - "NSS is only considered compliant and quantum resistant when using CNSA 2.0 algorithms in an NSA-approved manner, such as when validated against an appropriate NIAP Protection Profile" ([GitHub #486](https://github.com/sbom-tool/sbom-tools/issues/486))
  - "something marketed as hybrid or composite does not necessarily make it quantum resistant"
  - "NSS systems using PKI should not use novel mechanisms to support multiple algorithms within a single certificate" ([dev.to](https://dev.to/jamilxt/nsas-post-quantum-advisory-six-steps-and-one-catch-39hi))
  - In practice, this means **NSA discourages composite and multi-algorithm certificates for NSS.**
- **PP-26-4956 (Dec 2026):** "If needing a hybrid key exchange, configure according to IETF RFC 10024" ([dev.to](https://dev.to/jamilxt/nsas-post-quantum-advisory-six-steps-and-one-catch-39hi), [Valsorda](https://words.filippo.io/nsa-advisory/)). RFC 10024 (Standards Track, **August 2026**) defines X25519MLKEM768 (0x11EC), SecP256r1MLKEM768 (0x11EB) and **SecP384r1MLKEM1024 (0x11ED)** ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)). Only SecP384r1MLKEM1024 is built entirely from CNSA components. Valsorda reads the RFC 10024 reference as NSA "saying explicitly, against all its previous recommendations," that X25519MLKEM768 can be used, i.e. a reversal of its earlier anti-hybrid stance (paraphrase; he does not use the phrase "notable reversal"). That is a contested reading.
- **The CNSA TLS profile draft is stricter:** "Any algorithm other than ML-KEM-1024 offered by the client MUST NOT be accepted by a CNSA TLS server establishing a CNSA-compliant connection". ML-KEM-1024 is codepoint 0x0202. TLS_AES_256_GCM_SHA384 is the only suite. ML-DSA-87 (0x0906) is required for CertificateVerify. "Any connection negotiated to TLS version 1.2 or lower cannot be CNSA compliant" ([-06, 2026-10-30](https://www.ietf.org/ietf-ftp/internet-drafts/draft-becker-cnsa2-tls-profile-06.html); -05 was dated 2026-07-19). The draft "has not been shown to have IETF community consensus".
- **Pure ML-KEM in TLS:** draft-ietf-tls-mlkem-11 (dated 2026-09-17) is in the **RFC Editor queue** ("Awaiting First editor") as Informational. It has no RFC number yet ([datatracker](https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/)).

---

## 3. US federal (non-NSS) directives

| Instrument | Date | What it requires | Source |
|---|---|---|---|
| **NSM-10** | 2022-05-04 | National goal of "mitigating as much of the quantum risk as is feasible by 2035". Directs inventories | quoted in [M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf) |
| **OMB M-23-02** | 2022-11-18 | Agencies must designate a crypto inventory/migration lead within 30 days. Submit a prioritized inventory "By May 4, 2023, and annually thereafter until 2035". Funding assessment within 30 days of each inventory. Scope includes data "expected to remain mission-sensitive in 2035" | [M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf) |
| **Quantum Computing Cybersecurity Preparedness Act** | Pub. L. 117-260 (2022) | OMB must issue guidance directing agencies to prioritize systems and plan migration. M-26-15 says it fulfils this duty | [M-26-15 fn 3](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf) (congress.gov returned 403) |
| **EO 14144** | 2025-01 (exact date UNVERIFIED by fetch; believed 2025-01-16) | Original §4(f) on PQC (product list, TLS 1.3, solicitations) | struck and replaced by EO 14306 |
| **EO 14306** | 2025-06-06 | Replaces EO 14144 §4(f). CISA must by 2025-12-01 "release and thereafter regularly update a list of product categories in which products that support post-quantum cryptography (PQC) are widely available". NSA (NSS) and OMB (non-NSS) must issue requirements by 2025-12-01. Agencies must support "as soon as practicable, but not later than January 2, 2030, Transport Layer Security protocol version 1.3" | [whitehouse.gov](https://www.whitehouse.gov/presidential-actions/2025/06/sustaining-select-efforts-to-strengthen-the-nations-cybersecurity-and-amending-executive-order-13694-and-executive-order-14144/) |
| **CISA PQC product categories** | published 2026-01-23 | *Widely available:* PaaS/IaaS, chat/messaging, **web browsers, web servers**, data-at-rest/FDE. *Transitioning:* networking, SaaS, telecom, computers, peripherals, SAN, **ICAM software and hardware**, email/conferencing/file sharing, databases, password managers/AV, SIEM/IDS. OT/IoT excluded. Algorithms: ML-KEM, ML-DSA, SLH-DSA, SP 800-208 | [CISA](https://www.cisa.gov/resources-tools/resources/product-categories-technologies-use-post-quantum-cryptography-standards) |
| **EO 14412 "Securing the Nation Against Advanced Cryptographic Attacks"** | signed **2026-06-22**; 91 FR 38483 (2026-06-25) | §4: PQC migration leads within 30 days. OMB guidance within 90 days requiring HVAs and high-impact systems (non-NSS) to move to PQC **key establishment by 2030-12-31** and **signatures by 2031-12-31**. NIST PQC pilot by 2027-12-31. §5: NSA reports on NSS migration within 180 days (≈2026-12-19), then annually. **CISA+NIST publish minimum CBOM elements within 270 days (≈2027-03-19)**. §6: **NIST revises CMVP to speed validations within 180 days (≈2026-12-19)**. **FAR Council proposes a rule within 180 days requiring "covered contractors" "to comply by December 31, 2030, with NIST's FIPS"**. FAR rule on contractor VDPs covering crypto vulnerabilities within 270 days. TLS and hybrid are not mentioned | [govinfo](https://www.govinfo.gov/content/pkg/DCPD-202600417/html/DCPD-202600417.htm), [whitehouse.gov](https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/) |
| **OMB M-26-15 "Execution of the Migration to Post-Quantum Cryptography"** | **2026-06-24** | Objective: "mitigating as much quantum risk as feasible by December 31, 2030". Migration plan due within 120 days (≈2026-10-22). Five phases: P1 2026–27 discovery, P2 2027–28 pilots, **P3 2028–2030 PQC key establishment for priority systems**, **P4 2031 signatures**, P5 2035 full. Prioritize "logical access control systems based in asymmetric encryption (such as Public Key infrastructure)". GSA FICAM PQC working group within 60 days. TLS 1.3 by 2030-01-02. Does **not** apply to NSS | [M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf) |
| **NIST IR 8547 (final)** | **2026-10-27** | ECDSA, EdDSA, RSA, DH, ECDH and MQV are all "Deprecated after 2030 / Disallowed after 2035". This replaces the draft's earlier 112-bit split and SP 800-57's planned 2031 disallowance of 112-bit. "NIST recommends using ML-KEM-768 as the default parameter set". HQC will be approved once published. Hybrid KEM via SP 800-56C Z‖T, FIPS-validatable "as long as at least one of the inputs … comes from an approved key-establishment scheme". TLS hybrid guidance deferred to the next SP 800-52 revision | [NIST](https://csrc.nist.gov/pubs/ir/8547/final), [PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) |

**M-26-15 language that bears directly on authentication** (Appendix A §7):

- "API gateways and application workloads must be configured to issue and validate PQC-signed tokens" (JWTs).
- "Cryptographic device attestation, often rooted in a Trusted Platform Module (TPM), must be migrated to PQC algorithms".
- Network terminators, including "API proxies", "must be configured to support PQC-capable key exchanges".
- Crypto choice "must be specified in external configuration files, not compiled into the application binary".
- Inventory should feed a "central Cryptographic Bill of Materials (CBOM)".

On hybrid, M-26-15 calls it "an intricate and resource-intensive stopgap" that agencies "may choose" based on risk. Its worked TLS example is x25519 + ML-KEM-768, **not** CNSA's ML-KEM-1024.

> [!warning] Oddity in M-26-15
> Appendix A §2 says "Symmetric-key-based protocols should also be avoided". This contradicts NIST IR 8547 §4.1.3, which says symmetric primitives are "significantly less vulnerable", and NCSC/EU guidance. It is probably a drafting error. Do not cite it as policy without checking for an erratum.

**Other 2026 federal actions:**

- FedRAMP: M-26-15 says "CISA and the Department of War (DOW), in coordination with GSA, will lead PQC migration efforts for FedRAMP-authorized cloud service providers" and multi-agency SaaS/PaaS/IaaS. No FedRAMP control baseline change was found **(UNVERIFIED)**.
- A June 2026 "DoW PQC Strategy" is reported by [postquantum.com](https://postquantum.com/cnsa-2-0/complete-guide/) **(UNVERIFIED; search budget exhausted)**.
- Whether the FAR proposed rule and the CMVP revision (both due ≈2026-12-19) have been published: **UNVERIFIED**.

---

## 4. International guidance

| Jurisdiction | Timeline | Parameters | Hybrid stance | Source |
|---|---|---|---|---|
| **UK NCSC** (v1.0, 2025-03-20) | **2028**: define goals, full discovery, initial plan. **2031**: early highest-priority migrations done, roadmap refined. **2035**: "Complete migration to PQC of all your systems, services and products" | Names ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS. The timelines page names no parameter sets | Neutral: notes browsers use a "hybrid" ML-KEM mechanism | [NCSC](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines). NCSC CEO Richard Horne said the NSA advisory supports the UK timeline ([VentureBeat](https://venturebeat.com/security/nsa-cites-ai-discoveries-in-encryption-warning-as-a-cryptographer-says-the-threat-may-not-require-quantum-computers)) |
| **EU coordinated roadmap** (document v1.1 dated 11.06.2025, announced 2025-06-23; NIS Cooperation Group PQC Workstream) | Milestones **31.12.2026**: national strategies and first steps. **31.12.2030**: "The PQC transition for high-risk use cases has been completed". **31.12.2035**: as many systems as feasible. CRA applies from 11.12.2027 | No technical recommendations yet | "recommended to use standardised and tested hybrid solutions, whenever feasible and suitable". Quantum-vulnerable mechanisms "shall not be used stand-alone after the end of 2030" for high-risk, and after 2035 for medium-risk | [EU roadmap PDF](https://ec.europa.eu/newsroom/dae/redirection/document/117507), [press](https://digital-strategy.ec.europa.eu/en/news/eu-reinforces-its-cybersecurity-post-quantum-cryptography) |
| **Germany BSI TR-02102-1** (v2026-01, 23.01.2026) | Classical-only key agreement recommended "only until the end of 2031". Very-high-protection systems should move by end-2030. Classical signatures until end-2035 | ML-KEM-768/1024 (not 512). FrodoKEM-976/1344. Classic McEliece, but a newer advisory says it "should no longer be used for new developments". ML-DSA-65/87 hedged. SLH-DSA 192/256 s/f hedged. LMS/HSS, XMSS/XMSS^MT. "pure" preferred over pre-hash | **Hybrid recommended for KEMs** ("should be used in 'hybrid' form"). **Signatures**: "recommends the use of a quantum-safe signature scheme only in combination with a classic signature scheme". Hash-based schemes may be used alone | [BSI TR-02102-1](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf) |
| **France ANSSI** (views paper; site date 2022-01-04, with a 2023 follow-up not fetched) | Phase 1 (now): PQ optional defence-in-depth. Phase 2 (≥2025): PQ claimable, hybrid mandatory. Phase 3 (≥2030): standalone PQ optional | Prefers "NIST level V" where possible; AES-256 and SHA2-384 | Hybrid "will be mandatory for phases 1 and 2". Optional for hash-based signatures | [ANSSI](https://messervices.cyber.gouv.fr/guides/en-anssi-views-post-quantum-cryptography-transition) |
| **Canada CCCS ITSM.40.001** (2025-06-23) | Departmental plans by **April 2026** with annual reporting. High-priority systems by **end-2031**. Rest by **end-2035**. Vulnerable algorithms must be disabled, isolated or tunnelled, not merely supported alongside PQC | Defers to ITSP.40.111. CMVP-validated modules | Not explicit. Legacy may "tunnel traffic within a PQC-protected encapsulation layer" | [CCCS](https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001) |
| **Australia ASD** | ASD's vendor-questions guidance asks whether roadmaps support PQC "by the end of 2030". ASD ISM historically names ML-KEM-1024 and ML-DSA-87 **(UNVERIFIED: cyber.gov.au timed out)** | — | — | [cyber.gov.au vendor questions](https://www.cyber.gov.au/business-government/secure-design/quantum/post-quantum-questions-to-ask-your-vendors) (search-returned) |
| **Netherlands** | **UNVERIFIED.** The AIVD/TNO/CWI PQC Migration Handbook exists, but its URL could not be confirmed | — | — | — |
| **Japan** | **UNVERIFIED.** No primary source retrieved | — | — | — |
| **South Korea (KpqC)** | The KpqC site shows a 2026-04-22 notice on "KpqC algorithm standardization". Selected algorithms and national timeline **UNVERIFIED** | — | — | [kpqc.or.kr](https://kpqc.or.kr/) |
| **China** | **UNVERIFIED.** China runs its own PQC algorithm call (ICCS, 2025), not NIST adoption. Not retrieved | — | — | — |
| **Singapore (MAS)** | Advisory MAS/TCRS/2024/01 "Addressing the Cybersecurity Risks Associated with Quantum" (2024-02-20). Measures are in the PDF, not fetched | — | — | [MAS](https://www.mas.gov.sg/regulation/circulars/advisory-on-addressing-the-cybersecurity-risks-associated-with-quantum) |

**Where they differ (decision-relevant):**

1. **Parameters.** CNSA (and reportedly ASD) require Category 5: ML-KEM-1024 and ML-DSA-87. NIST's default is ML-KEM-768. BSI excludes ML-KEM-512 and ML-DSA-44. Industry (Cloudflare, Valsorda) defaults to ML-DSA-44 and ML-KEM-768.
2. **Hybrid.** BSI and ANSSI require or recommend hybrid for KEM *and* signatures. The EU recommends hybrid. NIST is neutral but FIPS-validatable. NSA does not require it, prefers pure CNSA, accepts RFC 10024 hybrids for key exchange, and discourages multi-algorithm certificates.
3. **Dates.** The US (high-sensitivity civilian systems) and the EU (high-risk) both use **end-2030** for confidentiality. NSS uses 2027 for acquisitions and 2031 for full transition. The UK and Canada use 2031 for priority systems. Everyone uses **2035** as the end state.

---

## 5. Industry drivers

| Actor | Key agreement | Authentication / signatures | Source |
|---|---|---|---|
| **Google** | Already deployed (Chrome X25519MLKEM768) | "We're setting a timeline for post-quantum cryptography migration to 2029" (2026-03-25). "Adjusted its threat model to prioritize PQC migration for authentication services". Android 17 integrates ML-DSA | [blog.google](https://blog.google/innovation-and-ai/technology/safety-security/cryptography-migration-timeline/) |
| **Cloudflare** | Over 65% of human traffic was PQ-encrypted in April 2026 and **73%** on 2026-12-01. Automatic PQ to origins since 2026-09-08 | Roadmap (2026-04-07): mid-2026 ML-DSA to origins (shipped 2026-07-29, with ML-DSA-44 recommended and seed-only keys), mid-2027 **Merkle Tree Certificates** for visitors, early-2028 Cloudflare One, 2029 full. **Accelerated "from 2029 to 2027"** on 2026-12-03 | [roadmap](https://blog.cloudflare.com/post-quantum-roadmap/), [pq-is-still-safe](https://blog.cloudflare.com/pq-is-still-safe/), [origins](https://blog.cloudflare.com/post-quantum-authentication-to-origins/), [ML-DSA](https://blog.cloudflare.com/ml-dsa-will-have-to-do/) |
| **AWS** | ML-KEM hybrid on KMS, ACM and Secrets Manager endpoints (2025-04-07, non-FIPS endpoints). CloudFront, IAM, KMS and S3 use hybrid ECDH+ML-KEM | ML-DSA in KMS GA (2025-06-13). Private CA ML-DSA (2025-11-17). Session authentication is the lowest urgency ("in the fullness of time"). No completion dates published | [AWS PQC](https://aws.amazon.com/security/post-quantum-cryptography/) |
| **Microsoft** | SymCrypt ML-KEM. Hybrid TLS in SymCrypt-OpenSSL 1.9.0 | "aiming to enable early adoption of quantum-safe capabilities by 2029"; completion by **2033** | [Microsoft, 2025-08-20](https://www.microsoft.com/en-us/security/blog/2025/08/20/quantum-safe-security-progress-towards-next-generation-cryptography/) |
| **Apple** | iOS/iPadOS/macOS/visionOS 26 "automatically advertise support for hybrid, quantum-secure key exchange in TLS 1.3" (X25519MLKEM768) | Not addressed | [Apple, 2026-06-18](https://support.apple.com/en-us/122756) |
| **Chrome Root Program** | — | A separate "quantum-resistant program" uses Merkle Tree Certificates. Claim that Chrome will distrust P-256 CA keys from 2027-03-15 is **UNVERIFIED** (attributed to a Valsorda follow-up not found on his index) | [Chrome Root Program](https://googlechrome.github.io/chromerootprogram/) |
| **CA/Browser Forum** | — | **No PQC or ML-DSA ballot as of 2026-12-04.** The only algorithm ballot is SC097 (SHA-1 sunset, 2026-01-24) | [cabforum ballots](https://cabforum.org/working-groups/server/ballots/) |
| **PCI DSS 4.x** | Requirement 12.3.3 (cryptographic cipher-suite/protocol inventory, reviewed annually; mandatory from 2025-03-31) | **UNVERIFIED in this session.** The PCI SSC primary was not retrieved | — |
| **Financial sector** | MAS advisory (2024-02-20) verified as existing. G7 Cyber Expert Group and Europol Quantum Safe Financial Forum statements **UNVERIFIED** | — | [MAS](https://www.mas.gov.sg/regulation/circulars/advisory-on-addressing-the-cybersecurity-risks-associated-with-quantum) |

Signature-ecosystem facts:

- Cloudflare says ML-DSA-44 adds a 1,312-byte public key and a 2,420-byte signature, compared with 32 and 64 bytes for Ed25519.
- NIST's additional-signature round 3 has nine schemes. Cloudflare projects FN-DSA "widespread availability unlikely before 2033".
- Reportedly, "HAWK was withdrawn in July 2026 after Anthropic found a vulnerability in it" ([PQShield](https://pqshield.com/publications/did-anthropic-break-pqc-no-far-from-it-and-here-is-why/)). Cloudflare's 2026-07-09 post still listed HAWK, so this is **contested**.

---

## 6. Threat-timeline evidence; HNDL vs TNFL

### 6.1 Resource estimates

| Date | Result | Target | Source |
|---|---|---|---|
| 2025-05-21 | Under 1M noisy qubits; "factored in less than a week". Assumes 0.1% gate error and a 1 µs surface-code cycle (down from 20M qubits in 2019) | RSA-2048 | [Gidney, arXiv 2505.15917](https://arxiv.org/abs/2505.15917) |
| 2026-03-30 | About 10,000 reconfigurable atomic qubits suffice for Shor at crypto scale. P-256 DLOG "could be just a few days" with 26,000 qubits. RSA-2048 takes 1–2 orders of magnitude longer | P-256, RSA-2048 | [Cain, Xu, King, Picard, Levine, Endres, Preskill, Huang, Bluvstein, arXiv 2603.28627 (affiliations not shown on abstract page; "Oratomic" UNVERIFIED)](https://arxiv.org/abs/2603.28627) |
| 2026-03-31 | ECDLP-256 with under 1,200 logical qubits and 90M Toffoli (or under 1,450 and 70M). Under 500k physical superconducting qubits. "A few minutes". About a 20× reduction | P-256 / secp256k1 | [Google Research](https://research.google/blog/safeguarding-cryptocurrency-by-disclosing-quantum-vulnerabilities-responsibly/) |
| 2026-11-30 | Anthropic: four papers, including "Galactic quasi-polynomial quantum algorithms for integral and module lattices". Applies only at very large ring degree; more than 2^1000 quantum operations for ML-KEM/ML-DSA parameters (PQShield estimate). No classical improvement. Anthropic's own statement (per secondary coverage, not the PQShield page) says the work lowered its long-term confidence in structured lattices. Drafts reportedly shared with the US government and a "Cryptography Incident Review Group" (UNVERIFIED: not in PQShield; VentureBeat returned 429) | ML-KEM / ML-DSA (theoretical) | [PQShield](https://pqshield.com/publications/did-anthropic-break-pqc-no-far-from-it-and-here-is-why/), [VentureBeat](https://venturebeat.com/security/nsa-cites-ai-discoveries-in-encryption-warning-as-a-cryptographer-says-the-threat-may-not-require-quantum-computers), [Cloudflare](https://blog.cloudflare.com/pq-is-still-safe/) |

M-26-15 says: "A CRQC is not yet known to exist, but steady advancements in the quantum computing field may yield a CRQC in the coming decade". It also says a CRQC could "thwart existing authentication protocols … take control of or impersonate devices, systems, and people" ([M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)). Cloudflare reads Google's 2029 move as implying a Q-Day possibly "as soon as 2030" ([Cloudflare](https://blog.cloudflare.com/post-quantum-roadmap/)).

Counter-evidence and disagreement:

- Aaronson calls the Anthropic result "not an imminent danger" but warns that constants get improved ([VentureBeat](https://venturebeat.com/security/nsa-cites-ai-discoveries-in-encryption-warning-as-a-cryptographer-says-the-threat-may-not-require-quantum-computers)).
- Valsorda suspects a *classical* break of 256-bit ECC. The government has not confirmed this ([words.filippo.io](https://words.filippo.io/nsa-advisory/)).
- Cloudflare says "AI doesn't change whether a cryptographic system is secure" ([Cloudflare](https://blog.cloudflare.com/pq-is-still-safe/)).

### 6.2 HNDL vs "Trust Now, Forge Later" for authentication

- **HNDL** applies to key establishment and drives the earlier confidentiality deadlines: end-2030 in the US and EU. NIST IR 8547 says it expects "to prioritize the migration to quantum-resistant key-establishment schemes … to protect against 'harvest now, decrypt later' attacks, particularly in … TLS and … IKE" ([IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)).
- **TNFL** is named in NSA's December advisory ([QCR](https://quantumcomputingreport.com/nsa-advises-immediate-acceleration-of-post-quantum-cryptography-transition-ahead-of-2027-cnsa-2-0-procurement-mandate/)). It applies to anything verified long after signing: firmware roots of trust, CA roots, long-lived certificates, signed documents and tokens with long validity.
- **NSA's network-effect argument** is central for an auth toolkit. "Authentication: If even a single identity is quantum vulnerable, the whole network is". "If you have transitioned 99% of a large network, there is still a large number of devices one can masquerade as". "Little short of revoking/expiring quantum vulnerable credentials will bring you quantum resistance". The notional schedule ends with "Year 4+: Consider turning off your traditional PKI root" ([Stern slides](https://cryptologicfoundation.org/wp-content/uploads/2026/03/Dr.-Morgan-Stern-QRC_NCF_Conf_20260317.published.pdf)).
- **Cloudflare makes the same point:** verifiers "must also stop trusting quantum-vulnerable mechanisms, or attackers can downgrade connections" ([Cloudflare origins](https://blog.cloudflare.com/post-quantum-authentication-to-origins/)). Supporting PQ while still accepting classical gives no protection once a CRQC exists.
- **Industry has re-prioritized authentication.** Google prioritizes authentication. Cloudflare says "An imminent Q-Day flips the script", because broken authentication is worse than exposed data. M-26-15 still schedules signatures one year after key establishment (2031).

---

## Implications for the project

1. **Ship named policy profiles as first-class config, not ad-hoc flags.** At minimum:
   - `cnsa2` (strict): ML-KEM-1024 only; ML-DSA-87 pure (no HashML-DSA); LMS/XMSS single-tree for firmware; AES-256-GCM; SHA-384/512; TLS 1.3 only with TLS_AES_256_GCM_SHA384; no composite certificates.
   - `cnsa2-hybrid-kex`: SecP384r1MLKEM1024 per RFC 10024, for PP-26-4956's "if needing a hybrid".
   - `nist-default`: X25519MLKEM768 for key exchange; ML-DSA-44 or 65 for signatures.
   - `eu-bsi-anssi`: hybrid KEM and composite or dual signatures required; ML-KEM ≥768; ML-DSA ≥65.
   M-26-15 requires the algorithm choice to come from "external configuration files". Make that the architecture.
2. **Build a PQ-only acceptance mode ("verifier lockdown") and present it as the main migration step.** NSA and Cloudflare both say classical acceptance must be turned off or a CRQC can still forge or downgrade. The toolkit's migration states should be explicit: `classical → dual-issue → PQ-preferred → PQ-required`. Add downgrade telemetry, which matches PP-26-4956 action 6, "live traffic detection".
3. **Make "issue and validate PQC-signed tokens at API gateways" (M-26-15 App. A §7) the flagship use case.** JWT/JWS/COSE with ML-DSA, in pure mode with external-μ for pre-hashing. Never default to HashML-DSA: CNSA forbids it and RFC 9881 says "MUST NOT" in X.509. Store keys in seed-only format; Cloudflare accepts only that.
4. **Plan for FIPS 140-3 from day one.** The FAR rule will require contractors to comply with FIPS by 2030-12-31, CNSA requires validated products, and CCCS requires CMVP. Either define a clean module boundary that can be validated (watch the CMVP process revision due ≈2026-12-19) or offer a backend that wraps already-validated modules. An unvalidated library will be excluded from federal and NSS procurement no matter how good its code is.
5. **Emit a CBOM natively.** CISA/NIST minimum CBOM elements are due ≈2027-03-19. M-26-15 wants an automated central CBOM. NSA action 1 and the ASD/CISA/NSA vendor questions ask vendors for one. Track the CISA spec when it appears.
6. **Treat 256-bit classical curves as suspect in defaults.** Where a profile needs a classical hybrid half, prefer P-384 for government profiles and keep X25519 for the commercial default. Make it a one-line policy change to drop P-256/X25519/Ed25519 if the December disclosures turn out to be classical ECC attacks.
7. **Keep algorithm agility across mathematical families.** The Anthropic result targets structured lattices only. HQC and SLH-DSA are unaffected, and BSI and NIST support them. Design the KEM/signature interfaces so HQC (once a FIPS) and SLH-DSA or LMS drop in. Leave them out of the `cnsa2` profile, because NSA rejects SLH-DSA and future NIST algorithms.
8. **Put side-channel claims in the audit story.** NIST IR 8547 warns that early implementations "may introduce additional security risks, such as those arising from implementation errors or side-channel vulnerabilities". The founder's side-channel background is a real differentiator. Publish constant-time and masking evidence alongside conformance (ACVP) results.
9. **For the gateway product, target the CNSA TLS profile and the CISA "widely available" categories.** Web servers and browsers are already "widely available", so procurement will expect PQC. NSS web servers have a 2033 exclusive-use date and need NIAP PP and TD1069 alignment. Merkle Tree Certificates (Chrome and Cloudflare, 2027) are the commercial PQ-auth path to watch.
10. **Market to the real deadlines.** NSS acquisitions from 2027-01-01. Civilian HVAs: key establishment by 2030-12-31 and signatures by 2031-12-31. Federal TLS 1.3 by 2030-01-02. EU high-risk by 2030-12-31. Google and Cloudflare commercial pressure: 2027–2029.

## Open questions

1. What exactly do PP-26-4956 and CNSA FAQ v2.2 say about hybrid? Is RFC 10024 endorsed for NSS key exchange, or only for non-NSS? Secondary accounts disagree, and the primaries returned 403. Someone with browser access needs to read them.
2. What did the "frontier SI companies" disclose? A classical weakness in 256-bit ECC (Valsorda's reading) would require moving to PQ-only or P-384 much sooner than any current mandate. Anthropic's lattice papers, which are theoretical, may or may not be what was disclosed.
3. Have the FAR proposed rule (contractor FIPS compliance by 2030) and the NIST CMVP process revision been published (both due ≈2026-12-19)? What does "covered contractor" cover? It could pull in SaaS vendors that use our library.
4. Does the FAQ v2.2 per-category table (2025/2026/2027 "support & prefer", 2030/2033 "exclusive") still stand? Or has NSA collapsed it into 2027/2030/2031, as the March 2026 slides suggest?
5. What is the state of PQC in the auth standards the toolkit depends on: JOSE/COSE ML-DSA, WebAuthn/FIDO PQ, OIDC, and Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs)? Is the claimed Chrome distrust of P-256 CA keys from 2027-03-15 real?
6. These items remain unverified: Japan, South Korea (KpqC selections), China, Netherlands, ASD ISM parameter mandates, PCI DSS 12.3.3 wording, and G7 or financial-sector roadmaps. They need a follow-up pass once search budget is available.

## Sources

1. NSA CSA PP-26-4956 "Immediate Actions to Push Toward Post-Quantum" (2026-12-01) — https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF — the advisory itself (403 to fetch; existence and title from search)
2. NSA press release "NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems" (2026-12-02) — https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/ — release date and framing (search-returned; 403)
3. CISA, Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities (2026-12-02) — https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities — SI disclosures, "no immediate and widespread threat", EO 14412
4. NSA mirror of the joint statement — https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/ — same (search-returned)
5. Quantum Computing Report, NSA advisory coverage (2026-12-02) — https://quantumcomputingreport.com/nsa-advises-immediate-acceleration-of-post-quantum-cryptography-transition-ahead-of-2027-cnsa-2-0-procurement-mandate/ — six actions verbatim, RFC 10024, TNFL, FAQ v2.2 PP-26-3194, QKD
6. The Quantum Insider (2026-12-02) — https://thequantuminsider.com/2026/12/02/nsa-faster-post-quantum-cryptography-migration/ — alternative action list, firmware/RoT emphasis
7. dev.to, "NSA's Post-Quantum Advisory: Six Steps and One Catch" — https://dev.to/jamilxt/nsas-post-quantum-advisory-six-steps-and-one-catch-39hi — advisory and FAQ v2.2 quotes on hybrid and PKI
8. F. Valsorda, "What to Make of the NSA Advisory" (2026-12-02) — https://words.filippo.io/nsa-advisory/ — advisory quotes (RFC 10024, RSA 3K/P-384), 256-bit-curve interpretation
9. The Record (2026-12-02/03) — https://therecord.media/cisa-oncd-nsa-cryptography-warnings-quantum-resistance-guidance — agencies, industry signatories, Anthropic linkage unconfirmed
10. VentureBeat (2026-12-02) — https://venturebeat.com/security/nsa-cites-ai-discoveries-in-encryption-warning-as-a-cryptographer-says-the-threat-may-not-require-quantum-computers — expert reactions (Aaronson, NCSC Horne, CIRG)
11. Executive Order 14412 (GovInfo DCPD-202600417, signed 2026-06-22) — https://www.govinfo.gov/content/pkg/DCPD-202600417/html/DCPD-202600417.htm — all EO 14412 deadlines
12. White House, EO 14412 page — https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/ — official publication (search-returned)
13. OMB M-26-15 (2026-06-24) — https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf — phases, JWT and API-gateway requirement, hybrid, TLS 1.3, CBOM (full text read)
14. NIST IR 8547 final (2026-10-27) — https://csrc.nist.gov/pubs/ir/8547/final — status and abstract
15. NIST IR 8547 PDF — https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf — deprecation tables, ML-KEM-768 default, hybrid text (full text read)
16. NIST IR 8547 ipd page — https://csrc.nist.gov/pubs/ir/8547/ipd — draft history, obsoleted 2026-10-27
17. NSA CNSA 2.0 FAQ v2.2 PDF — URL (UNVERIFIED; 403, and the 2022 path vs. v2.2 label is inconsistent per QCR) media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF — identity "PP-26-3194 | October 2026" (search snippet; QCR independently cites "October 2026 CNSA 2.0 FAQ (PP-26-3194)")
18. keylength.com NSA page (v40.8, 2026-12-04) — https://www.keylength.com/en/nsa/ — suite table, timeline, FAQ v2.2 citation
19. postquantum.com, CNSA 2.0 FAQ v2.1 summary — https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/ — SLH-DSA, HashML-DSA, LMS/XMSS, category table, enforcement dates
20. NIST pqc-forum "Updates to the CNSA 2.0 FAQ" (2025-01-13) — https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/sS47RFCdJ74 — NSA's description of the update; HashML-DSA debate
21. GitHub sbom-tools issue #486 (2026-12-04) — https://github.com/sbom-tool/sbom-tools/issues/486 — FAQ v2.2 hybrid quotes; NIAP TD1069
22. NIAP TD1069 — https://www.niap-ccevs.org/technical-decisions/TD1069 — referenced (JS-rendered, body not readable)
23. postquantum.com, NSA QKD rewrite (2026-10-03) — https://postquantum.com/quantum-policy/nsa-qkd-guidance-rewrite/ — 2026-10-01 hub, QKD stance, CNSSP 15 dates
24. M. Stern (NSA), "CNSA 2.0 and New Security Requirements" slides (2026-03-17) — https://cryptologicfoundation.org/wp-content/uploads/2026/03/Dr.-Morgan-Stern-QRC_NCF_Conf_20260317.published.pdf — suite, 2027/2030/2031/2035, auth network effect, HashML-DSA, DoW PKI 2027, PP rewrites (full text read)
25. draft-becker-cnsa2-tls-profile-06 (2026-10-30) — https://www.ietf.org/ietf-ftp/internet-drafts/draft-becker-cnsa2-tls-profile-06.html — CNSA TLS 1.3 MUSTs
26. draft-becker-cnsa2-tls-profile-05 (2026-07-19) — https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-05.html — version history
27. RFC 10024 (Aug 2026) — https://www.rfc-editor.org/rfc/rfc10024.html — hybrid TLS groups and codepoints
28. draft-ietf-tls-mlkem datatracker — https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/ — pure ML-KEM TLS in RFC Editor queue
29. RFC 9881 (Oct 2025) — https://www.rfc-editor.org/rfc/rfc9881.html — ML-DSA in X.509; HashML-DSA MUST NOT
30. EO 14306 (2025-06-06) — https://www.whitehouse.gov/presidential-actions/2025/06/sustaining-select-efforts-to-strengthen-the-nations-cybersecurity-and-amending-executive-order-13694-and-executive-order-14144/ — CISA list, TLS 1.3 by 2030-01-02, replaces EO 14144 §4(f)
31. CISA, Product Categories for Technologies That Use PQC Standards (2026-01-23) — https://www.cisa.gov/resources-tools/resources/product-categories-technologies-use-post-quantum-cryptography-standards — category lists
32. CISA, Post-Quantum Questions to Ask Your Vendors — https://www.cisa.gov/resources-tools/resources/post-quantum-questions-ask-your-vendors — joint vendor guidance (search-returned)
33. NSA PR, joins ASD/CISA on vendor questions — https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4641375/nsa-joins-asds-acsc-and-cisa-to-provide-practical-questions-to-evaluate-third-p/ — (search-returned)
34. ASD, Post-quantum questions to ask your vendors — https://www.cyber.gov.au/business-government/secure-design/quantum/post-quantum-questions-to-ask-your-vendors — end-2030 roadmap question (search-returned; fetch timed out)
35. OMB M-23-02 (2022-11-18) — https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf — inventory requirements, NSM-10 quotes
36. UK NCSC, PQC migration timelines (2025-03-20) — https://www.ncsc.gov.uk/guidance/pqc-migration-timelines — 2028/2031/2035
37. EU Coordinated Implementation Roadmap PDF — https://ec.europa.eu/newsroom/dae/redirection/document/117507 — milestones and hybrid wording (full text read)
38. EU press release (2025-06-23) — https://digital-strategy.ec.europa.eu/en/news/eu-reinforces-its-cybersecurity-post-quantum-cryptography — 2026/2030 milestones
39. EU roadmap landing page — https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography — publication context
40. BSI TR-02102-1 v2026-01 — https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf — parameters, hybrid, 2031/2035 (full text read)
41. ANSSI views on the PQC transition — https://messervices.cyber.gouv.fr/guides/en-anssi-views-post-quantum-cryptography-transition — hybrid mandatory, phases
42. Canada CCCS ITSM.40.001 — https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001 — 2026/2031/2035
43. MAS Advisory MAS/TCRS/2024/01 — https://www.mas.gov.sg/regulation/circulars/advisory-on-addressing-the-cybersecurity-risks-associated-with-quantum — financial-sector advisory exists
44. KpqC — https://kpqc.or.kr/ — 2026-04-22 standardization notice
45. C. Gidney, arXiv 2505.15917 (2025-05-21) — https://arxiv.org/abs/2505.15917 — RSA-2048 under 1M qubits
46. Google Research (2026-03-31) — https://research.google/blog/safeguarding-cryptocurrency-by-disclosing-quantum-vulnerabilities-responsibly/ — ECDLP-256 estimates
47. Cain et al., arXiv 2603.28627 (2026-03-30) — https://arxiv.org/abs/2603.28627 — 10k–26k neutral-atom qubits
48. F. Valsorda, CRQC timelines (2026-04-06) — https://words.filippo.io/crqc-timeline/ — synthesis of 2026 estimates
49. F. Valsorda, (Post-Quantum) Cryptographic Right Answers (2026-10-12) — https://words.filippo.io/right-answers/ — external-μ, ML-DSA-44, hybrid KEX vs signatures
50. Google, PQC migration timeline 2029 (2026-03-25) — https://blog.google/innovation-and-ai/technology/safety-security/cryptography-migration-timeline/ — Google target, auth priority
51. Cloudflare, "Cloudflare targets 2029 for full post-quantum security" (2026-04-07) — https://blog.cloudflare.com/post-quantum-roadmap/ — milestones, 65% PQ
52. Cloudflare, "Post-quantum cryptography is still safe" (2026-12-01, updated 12-03) — https://blog.cloudflare.com/pq-is-still-safe/ — acceleration to 2027, 73% PQ, Anthropic assessment
53. Cloudflare, "Why we cannot wait for better post-quantum signature algorithms" (2026-07-09) — https://blog.cloudflare.com/ml-dsa-will-have-to-do/ — ML-DSA sizes, signature-standard timelines
54. Cloudflare, EO 14412 analysis (2026-06-23) — https://blog.cloudflare.com/post-quantum-eo-2026/ — FAR and contractor implications, downgrade
55. Cloudflare, PQ authentication to origins (2026-07-29) — https://blog.cloudflare.com/post-quantum-authentication-to-origins/ — ML-DSA-44 recommended, seed-only keys, stop trusting classical
56. Cloudflare post-quantum tag index — https://blog.cloudflare.com/tag/post-quantum/ — 2026 post chronology
57. AWS post-quantum cryptography page — https://aws.amazon.com/security/post-quantum-cryptography/ — workstreams and dated launches
58. Microsoft Security blog (2025-08-20) — https://www.microsoft.com/en-us/security/blog/2025/08/20/quantum-safe-security-progress-towards-next-generation-cryptography/ — 2029/2033
59. Apple Support 122756 (2026-06-18) — https://support.apple.com/en-us/122756 — OS 26 hybrid TLS
60. CA/Browser Forum server ballots — https://cabforum.org/working-groups/server/ballots/ — no PQC ballots
61. Chrome Root Program — https://googlechrome.github.io/chromerootprogram/ — quantum-resistant program via MTCs
62. PQShield, "Did Anthropic break PQC? No…" (2026-12-01) — https://pqshield.com/publications/did-anthropic-break-pqc-no-far-from-it-and-here-is-why/ — scope of Anthropic result, HAWK claim
63. Security Magazine (2026-12-04) — https://www.securitymagazine.com/articles/102765-security-leaders-discuss-tech-giants-joint-statement-on-pqc — industry joint statement
64. PQShield, NSA CNSA 2.0 update — https://pqshield.com/nsa-releases-update-to-cnsa-2-0/ — FAQ hybrid quote, IKEv2 hybrid (search-returned)
65. Entrust, NSA CNSA 2.0 FAQ update (2024-05) — https://www.entrust.com/blog/2024/05/nsa-announces-update-to-commercial-national-security-algorithm-suite-2-0-and-quantum-computing-faq — hybrid quote, LMS/XMSS single-tree (search-returned)
66. postquantum.com CNSA 2.0 complete guide — https://postquantum.com/cnsa-2-0/complete-guide/ — DoW PQC Strategy claim (search-returned; UNVERIFIED)

## Verification log

Adversarial fact-check, 2026-12-04. Primary sources were fetched wherever reachable. nsa.gov and media.defense.gov still return 403, so PP-26-4956 and FAQ v2.2 remain secondary-only.

| # | Claim | Verdict | Source used |
|---|---|---|---|
| 1 | RFC 10024: Standards Track, August 2026; X25519MLKEM768 = 0x11EC (4588), SecP256r1MLKEM768 = 0x11EB (4587), SecP384r1MLKEM1024 = 0x11ED (4589) | Confirmed | https://www.rfc-editor.org/rfc/rfc10024.html |
| 2 | draft-ietf-tls-mlkem-11 (dated 2026-09-17) is in the RFC Editor queue ("Awaiting First editor"), Informational, with no RFC number; MLKEM1024 = 0x0202 | Confirmed | https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/ |
| 3 | draft-becker-cnsa2-tls-profile-06 is dated 2026-10-30 (authors Becker and Jenkins, NSA); "Any algorithm other than ML-KEM-1024…MUST NOT be accepted"; ML-KEM-1024 {0x0202}; TLS_AES_256_GCM_SHA384 only; ML-DSA-87 {0x0906}; TLS ≤1.2 cannot be compliant; the draft "has not been shown to have IETF community consensus" | Confirmed | https://www.ietf.org/ietf-ftp/internet-drafts/draft-becker-cnsa2-tls-profile-06.html |
| 4 | draft-becker-cnsa2-tls-profile-05 is dated 2026-07-19 | Confirmed | https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-05.html |
| 5 | NIST IR 8547 final was published 2026-10-27; ECDSA/EdDSA/RSA/DH/ECDH/MQV at ≥112 bits are deprecated after 2030 and disallowed after 2035 (replacing SP 800-57's planned 2031 disallowance); "NIST recommends using ML-KEM-768 as the default parameter set"; HQC will be approved once published; Z‖T hybrid validates if at least one input is approved; TLS hybrid guidance deferred to the next SP 800-52 revision; side-channel warning; HNDL/TLS/IKE priority; symmetric primitives "significantly less vulnerable" (§4.1.3) | Confirmed | https://csrc.nist.gov/pubs/ir/8547/final and https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf |
| 6 | Joint ONCD/NSA/CISA statement of 2026-12-02 | Partly wrong. The date, "do not present an immediate and widespread threat" and the EO 14412 citation are confirmed. The statement says "American SI companies" (the word "frontier" describes their models) and "some cryptography currently in use", not "some cryptographic systems" | https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities |
| 7 | EO 14412: signed 2026-06-22, 91 FR 38483 (2026-06-25); PQC key establishment by 2030-12-31 and signatures by 2031-12-31 for HVAs and high-impact systems; OMB guidance within 90 days; NIST pilot done by 2027-12-31; NSA report within 180 days; CBOM guidance within 270 days; CMVP revision within 180 days; FAR rule requiring "covered contractors to comply by December 31, 2030, with NIST's FIPS"; VDP rule within 270 days; no mention of TLS or hybrid | Confirmed | https://www.govinfo.gov/content/pkg/DCPD-202600417/html/DCPD-202600417.htm ; FR citation via federalregister.gov doc 2026-12909 (search result) |
| 8 | Summary says EO 14412 and M-26-15 both require TLS 1.3 by 2030-01-02 | Wrong attribution, now corrected. TLS 1.3 comes from EO 14306 and is restated in M-26-15 §4; EO 14412 does not mention TLS | govinfo EO 14412; M-26-15 PDF |
| 9 | M-26-15: dated 2026-06-24; does not apply to NSS; objective "by December 31, 2030"; plans due in 120 days; GSA FICAM working group within 60 days; phases 2026–27 / 2027–28 / 2028–2030 / 2031 / 2035; App. A §7 "API gateways and application workloads must be configured to issue and validate PQC-signed tokens", TPM attestation and API proxies; "external configuration files"; App. A §2 "Symmetric-key-based protocols should also be avoided"; hybrid "intricate and resource-intensive stopgap"; TLS example x25519 + ML-KEM-768; "A CRQC is not yet known to exist" | Confirmed (full text extracted) | https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf |
| 10 | EO 14306: signed 2025-06-06; replaces EO 14144 §4(f); CISA product list and NSA/OMB requirements by 2025-12-01; TLS 1.3 "not later than January 2, 2030" | Confirmed | https://www.whitehouse.gov/presidential-actions/2025/06/sustaining-select-efforts-to-strengthen-the-nations-cybersecurity-and-amending-executive-order-13694-and-executive-order-14144/ |
| 11 | Stern (NSA) 2026-03-17 slides: CNSA 2.0 table (AES-256, SHA-384/512, ML-KEM-1024, ML-DSA-87, LMS/XMSS with "LMS 256-192 recommended", SHA3-384/512 for internal hardware); "We do not anticipate any major revisions"; "CNSA supports ML-DSA-87, not HashML-DSA-87"; DoW PKI QR root in 2027; PP rewrite; timeline 2027/2030/2031/2035; network-effect authentication quotes; "Year 4+" | Confirmed. The slides give years only; the exact days come from keylength. The slide labels 2035 "NIST proposed date disallowing quantum vulnerable public key" (NSM-10 2035 is on a separate history slide) | https://cryptologicfoundation.org/wp-content/uploads/2026/03/Dr.-Morgan-Stern-QRC_NCF_Conf_20260317.published.pdf |
| 12 | CNSA dates 2027-01-01 / 2030-12-31 / 2031-12-31; HSS and XMSS^MT not allowed; SLH-DSA not part of CNSA; SHA3 hardware-only; FAQ v2.2 (10/2026) cited | Confirmed (secondary aggregator; NSA primary 403) | https://www.keylength.com/en/nsa/ |
| 13 | RFC 9881 (Oct 2025, Standards Track): "The HashML-DSA mode defined in Section 5.4 of [FIPS204] MUST NOT be used" | Confirmed. OIDs: id-ml-dsa-44/65/87 = 2.16.840.1.101.3.4.3.17/.18/.19 | https://www.rfc-editor.org/rfc/rfc9881.html |
| 14 | "The newest NSA action is 7 days old" | Wrong, now corrected. As of 2026-12-04, an item published 2026-12-01/02 is 2–3 days old | Dates per QCR / CISA |
| 15 | PP-26-4956 identifier and title, TNFL, RFC 10024 in action 2, QKD stance, NIAP archiving late 2027 | Confirmed by secondary sources only; primary 403 | https://quantumcomputingreport.com/nsa-advises-immediate-acceleration-of-post-quantum-cryptography-transition-ahead-of-2027-cnsa-2-0-procurement-mandate/ |
| 16 | Advisory quotes: "If needing a hybrid key exchange, configure according to IETF RFC 10024"; "quick wins with the broadest reach first"; "Do not leave non-PQC defaults in place"; "live traffic detection…"; FAQ v2.2 "marketed as hybrid or composite…" and "novel mechanisms…single certificate" | Confirmed as present in dev.to (secondary). The inventory quote "Record which algorithms each system uses…" was not verbatim and is now corrected to "Record the key establishment, signature and certificate algorithms per system" | https://dev.to/jamilxt/nsas-post-quantum-advisory-six-steps-and-one-catch-39hi |
| 17 | Valsorda: RFC 10024 quote; "RSA 3K or P-384" with the 2K legacy footnote; the 256-bit-curves reading is his, not NSA's | Confirmed. The quoted phrase "a notable reversal of NSA's earlier anti-hybrid stance" does not appear and has been replaced with a real quote | https://words.filippo.io/nsa-advisory/ |
| 18 | The Quantum Insider lists six different actions and does not mention TLS/hybrid; "may be difficult or impossible to update after acquisition" | Confirmed | https://thequantuminsider.com/2026/12/02/nsa-faster-post-quantum-cryptography-migration/ |
| 19 | TD1069 (2026-11-10): ML-KEM-1024 is the only CNSA-compliant group; FAQ v2.2 hybrid quotes | Confirmed as the issue's text only. TD1069 itself not read (JS-rendered) | https://github.com/sbom-tool/sbom-tools/issues/486 |
| 20 | CISA PQC product categories (2026-01-23): widely-available and transitioning lists; OT/IoT excluded; ML-KEM/ML-DSA/SLH-DSA/SP 800-208 | Confirmed | https://www.cisa.gov/resources-tools/resources/product-categories-technologies-use-post-quantum-cryptography-standards |
| 21 | Cloudflare: 73% PQ human traffic; accelerated from 2029 to 2027 (update of 2026-12-03); "AI doesn't change whether a cryptographic system is secure"; roadmap of 2026-04-07 (>65%, mid-2026/mid-2027 MTC/early-2028/2029); origins post of 2026-07-29 (ML-DSA-44 recommended, seed-only keys, remove trust in classical) | Confirmed. The quote "as early as 2030" is actually "as soon as 2030" and has been corrected | https://blog.cloudflare.com/pq-is-still-safe/ , https://blog.cloudflare.com/post-quantum-roadmap/ , https://blog.cloudflare.com/post-quantum-authentication-to-origins/ |
| 22 | Google 2029 timeline (2026-03-25); authentication prioritized; Android 17 ML-DSA | Confirmed | https://blog.google/innovation-and-ai/technology/safety-security/cryptography-migration-timeline/ |
| 23 | Microsoft: early adoption by 2029, completion by 2033; SymCrypt-OpenSSL 1.9.0 hybrid TLS | Confirmed | https://www.microsoft.com/en-us/security/blog/2025/08/20/quantum-safe-security-progress-towards-next-generation-cryptography/ |
| 24 | Apple OS 26 advertises X25519MLKEM768 (2026-06-18) | Confirmed | https://support.apple.com/en-us/122756 |
| 25 | Gidney 2025: <1M noisy qubits, <1 week, 0.1% gate error, 1 µs cycle, versus 20M in 2019 | Confirmed | https://arxiv.org/abs/2505.15917 |
| 26 | Google Research 2026-03-31: <1,200 logical qubits/90M Toffoli or <1,450/70M; <500k physical; minutes; ~20× | Confirmed | https://research.google/blog/safeguarding-cryptocurrency-by-disclosing-quantum-vulnerabilities-responsibly/ |
| 27 | arXiv 2603.28627 (2026-03-30): 10k atomic qubits; P-256 in days with 26k; RSA 1–2 orders of magnitude longer | Confirmed. The "Oratomic" affiliation is not shown on the abstract page and is marked UNVERIFIED | https://arxiv.org/abs/2603.28627 |
| 28 | Anthropic result: four papers, title, >2^1000 operations, HAWK withdrawn July 2026 (per PQShield) | Confirmed as PQShield's claims. The phrase "lower[s] long-term confidence in structured lattices" is not in PQShield; it is reportedly Anthropic's own statement and has been re-attributed. The "Cryptography Incident Review Group" is UNVERIFIED | https://pqshield.com/publications/did-anthropic-break-pqc-no-far-from-it-and-here-is-why/ ; web search of secondary coverage |
| 29 | The Record: industry signatories (Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI, Oracle); Anthropic link unconfirmed | Confirmed | https://therecord.media/cisa-oncd-nsa-cryptography-warnings-quantum-resistance-guidance |
| 30 | EU roadmap milestones 31.12.2026/2030/2035; "standardised and tested hybrid solutions"; "shall not be used stand-alone after the end of 2030" (high-risk) and 2035 (medium-risk) | Confirmed. The document is v1.1 dated 11.06.2025; the date has been clarified | https://ec.europa.eu/newsroom/dae/redirection/document/117507 |
| 31 | NCSC timelines (2025-03-20): 2028/2031/2035; no parameter sets; hybrid only mentioned for browsers | Confirmed | https://www.ncsc.gov.uk/guidance/pqc-migration-timelines |

**URL resolution spot-check (HTTP status, 2026-12-04):** These returned 200: NIAP TD1069, words.filippo.io/right-answers, pqshield (both), Cloudflare ml-dsa-will-have-to-do and post-quantum-eo-2026, Apple 122756, postquantum.com (all three), Security Magazine, CCCS, ANSSI, BSI PDF URL (returned non-PDF content to curl), Chrome Root Program, CA/B Forum ballots, words.filippo.io/crqc-timeline, the becker -05 draft, the pqc-forum thread, AWS PQC, KpqC and MAS. These returned 403: both media.defense.gov PDFs and the Entrust 2024 blog. VentureBeat returned 429. **Not content-checked:** BSI TR-02102-1 claims, ANSSI, CCCS, ASD, AWS dates, CA/B Forum "no PQC ballot", Chrome Root Program, PCI DSS, the FAQ v2.1 per-category table, and postquantum.com's FAQ v2.1 quotes (SLH-DSA "explicitly not approved", "highest parameter sets only", SHA-3 "prohibited as a general-purpose hash").
