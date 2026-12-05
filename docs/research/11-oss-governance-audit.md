---
title: "Running a credible open-source PQC project: audits, governance, legal"
date: 2026-12-04
status: research
dimension: 11-oss-governance-audit
accessed: 2026-12-04
---

# Running a credible open-source PQC project: audits, governance, legal

All sources accessed 2026-12-04. Bracketed numbers like [S12] point to the numbered **Sources** list at the end. "(UNVERIFIED)" marks a claim I could not confirm from a primary source in this session, with the reason. Midway through, the session's web-search budget ran out. After that, only direct fetches of known URLs were possible, so some items are marked UNVERIFIED for that reason alone.

## Summary

- **An audit is a scoped, dated, named engagement with a public report. It is not a property of the library.** Strong reference points: the Trail of Bits review of Go's FIPS-module crypto (12 engineer-weeks, 3 engineers for 1 month, 1 low and 5 informational findings, report public, TLS and X.509 explicitly out of scope) [S10][S11], and Trail of Bits' review of "portions" of liboqs (5 engineer-weeks, April 2025) [S12][S13].
- **Budget $30k–$200k for a first audit.** That is OSTIF's published range [S15]. For an ML-KEM + ML-DSA core, my estimate is roughly 4–8 engineer-weeks, about $60k–$150k. Hardware side-channel (power/EM) lab work is not included and would be scoped separately.
- **Formal verification is now part of the bar, and so is honest communication about it.** mlkem-native publishes a SOUNDNESS.md listing what is proved, what is assumed and the residual risks [S20]. In 2026 a public dispute over libcrux ("Verification Theatre", 13 bugs outside or inside the verified boundary) showed what happens when that boundary is overstated [S22][S23].
- **The Linux Foundation PQCA has a defined path:** Incubation → Growth → Impact. Admission needs a two-thirds TAC vote. Impact requires a threat model, a vulnerability history, and an **external audit history with results** [S17]. The PQ Code Package already hosts mlkem-native (Apache-2.0/ISC/MIT, v2.1.0, CBMC + HOL Light proofs) [S18][S19].
- **Funding: no single route fits a brand-new US-based project.** Sovereign Tech Fund requires an *established* project and a >€50k scope [S26]. NLnet first grants are €5k–€50k, need a "strong European dimension", and have a GenAI-disclosure policy; next deadline 2027-01-03 [S27][S28]. Alpha-Omega has no open application form [S29]. OSTIF is the most practical audit broker [S15].
- **Supply-chain expectations have hardened into named controls:** the OpenSSF OSPS Baseline (version 2026-08-28; signed releases at Level 2, SBOM and threat modelling at Level 3) [S31], Scorecard [S32], the Best Practices badge (14-day initial response, no medium-or-higher vulnerability left unpatched more than 60 days after it is public) [S33], SLSA v1.2 [S34][S35], and GitHub as a CNA for CVEs [S37].
- **Patents:** NIST holds two royalty-free licences (the US "Ding" portfolio and the French CNRS portfolio) that put enforcement in abeyance for any implementer of Kyber **"as published by NIST"**. For the US portfolio, other standards are covered "only to the extent identical with parameters of the standard prescribed by NIST" [S6]. NIST published no equivalent licence summary for Dilithium/ML-DSA [S5]. Use Apache-2.0 (with its explicit patent grant) [S8], dual-licensed with MIT.
- **US export control:** since 2021-03-29, publicly available source code implementing *standard/published* cryptography needs **no** BIS email. Notification to `crypt@bis.doc.gov` and `enc@nsa.gov` is now required only for "non-standard cryptography" [S1][S2][S3]. Some guidance, such as the ASF page frozen at May 2019, still tells projects to notify [S41].
- **The norms on AI-assisted code split in 2026.** GCC declines "legally significant" LLM-generated contributions and requires an `Assisted-by:` tag [S43]. The Linux kernel moved to *deprecate* its Assisted-by tag in October 2026 [S44][S45]. NLnet requires disclosure and will not pay for purely AI-generated outcomes [S28]. At the same time, the vendor AISLE reports that its AI analyzer found all 12 CVEs in OpenSSL's January 2026 release, including an ML-DSA truncation bug [S47][S48]. On 2026-12-02, ONCD, NSA and CISA said that American AI companies "have disclosed discoveries that impact the security of some cryptography currently in use" [S49].
- **Wording should follow a public assurance ladder.** Use the established vocabulary ("never been independently audited!" [S24], "not production quality" [S14], Go's `inprocess` vs `certified` [S25]). Never say "FIPS compliant" or "audited" without a certificate number or a dated, scoped report link.

## 1. What "audited" legitimately means for a crypto library

### 1.1 Scope is the claim

An audit result is meaningful only together with its **scope, date, commit hash, auditor, effort and report**. Worked examples:

| Engagement | Date | Effort | Scope stated | Result | Public? |
|---|---|---|---|---|---|
| Trail of Bits → Go crypto (for Google) | 2025-03 review, Go blog 2025-05-19 | "Three Trail of Bits engineers … for one month" [S10]; listed as 12 (engineer-weeks) [S11][S12] | FIPS-module primitives incl. ML-KEM, ECDSA, RSA, Ed25519, AES modes, SHA-2/3, DRBG, bigint/EC assembly; "Higher level protocols like TLS and X.509 were not in scope" [S10] | "6 issues: 1 low, and 5 informational" [S11]; TOB-GOCL-2 (Power ISA P-256 not constant-time) → CVE-2025-22866 [S10] | Yes, PDF in trailofbits/publications [S11] |
| Trail of Bits → Open Quantum Safe liboqs | 2025-04 | 5 [S12] | "portions of liboqs" [S13] | Not summarised on the OQS page [S13] | Yes [S12] |
| Private Internet Access → libsodium | (date not on page) | — | "a complete security audit" [S39] | — | Referenced from docs [S39] |

The Trail of Bits publications index defines the unit only in its case-studies intro: "Level of effort is in engineer-weeks" [S12]. Reading the review rows as engineer-weeks is an inference, but it agrees with the Go blog's 3 engineers × 1 month [S10].

What the Go audit modelled well. The Go team fixed informational constant-time issues anyway: even where inputs were public, they chose to "make the method constant time anyway" to prevent future misuse [S10]. It assigned a CVE only where the code was supported, and it published the report and fix commits [S10].

### 1.2 Who performs audits

From the sources fetched, these firms had published cryptography reviews:

- **Trail of Bits** has a large public "Cryptography Reviews" table: Go crypto 2025-03, liboqs 2025-04, and in 2026 SimpleX Chat, Anza BLS, NEAR, Ripple and others [S12].
- **Symbolic Software** (Paris). Its "Crucible" work (2026-03-23) says "We tested 15 ML-KEM and ML-DSA implementations across 5 languages" and reported "two conformance gaps and no security vulnerabilities" [S21]. It also lists "Our Audit of Massa Labs' Post-Quantum Encryption Library", dated 2026-11-30 [S21].
- **zkSecurity** lists "Post-Quantum" as a focus area. No PQC report was visible on the page I fetched [S40].
- **NCC Group**'s public-reports index showed no ML-KEM/ML-DSA report when fetched [S38].
- **Cure53, Kudelski, Quarkslab, X41, Least Authority:** (UNVERIFIED) I could not confirm a published ML-KEM or ML-DSA audit by any of these firms. The search budget ran out before I could check their report indexes. They remain plausible bidders through OSTIF's RfP process [S15].
- **Cryspen** is a vendor of verified code (libcrux), not a neutral auditor. Treat it as a peer project, not an audit source (see §1.4).

OSTIF does not use a fixed firm. It "sends the RfP to its network" and selects on cost and expertise [S15]. It also runs an annual "Open Call for Security Firms" [S16].

### 1.3 Cost and duration

- OSTIF: initial audits "could range anywhere from $30k to $200k" [S15].
- OSTIF case: a firm quoted **$143,000** unscoped. After OSTIF scoping and a competitive discount, the final cost was **$71,000**. The AWS-funded programme's average was about **$74,000 per engagement**. These figures come from OSTIF materials surfaced by search [S16]. I did not open the individual PDFs, so treat the exact figures as reported by OSTIF.
- Size reference: Cryspen's RWC 2025 slides describe libcrux ML-KEM as "Pure Rust code: 16 KLOC". That comes from a search snippet; I did not open the slides (UNVERIFIED in detail) [S22].
- **My estimate (not sourced):** a source-code review of a single-language ML-KEM + ML-DSA core is 4–8 engineer-weeks. Add 1–3 weeks for each additional language binding or SIMD backend. Fix verification is a separate step. Physical side-channel testing (power, EM, fault) is a different engagement with lab time and is usually not included in a code audit. mlkem-native explicitly scopes itself to "timing side-channels only" [S19].
- Disclosure clock: OSTIF follows "90 days (+30 days if needed and requested in advance)" and expects remediation *during* the audit [S15].

### 1.4 What auditors and funders want to see first

OSTIF asks maintainers for: project and source links and docs, existing practices and previous reviews, "security documentation, such as a security.md file", a detailed questionnaire, designated contacts, participation in meetings, and resolution of findings [S15].

For a PQC library, do this before engagement:

1. **Threat model and attack-surface analysis.** This also satisfies OSPS-SA-03.01/03.02 [S31] and the PQCA Impact criteria [S17].
2. **Spec traceability.** Map every function to its FIPS 203 or FIPS 204 algorithm number. The model is mlkem-native's SOUNDNESS.md, which separates (A) whether the spec matches requirements, (B) whether the model matches the real system, and (C) whether the proof infrastructure is sound [S20].
3. **Vectors.**
   - NIST ACVP. The demo ACVTS server is "available at no cost". Only NVLAP labs can use the production server to obtain listed certificates [S42].
   - Wycheproof, now community-managed under C2SP, which covers ML-KEM and ML-DSA [S46].
   - C2SP CCTV, which has ML-KEM and ML-DSA directories [S36].
4. **Constant-time evidence.** For example, mlkem-native tests "absence of secret-dependent branches, memory-access patterns and variable-latency instructions" with valgrind across compilers and flags, and proves its assembly in HOL Light [S19].
5. **Fuzzing and SAST in CI.** These map to Scorecard's Fuzzing and SAST checks [S32].
6. **A written verification boundary**, if any formal methods are used. This is the main lesson from the 2026 libcrux dispute:
   - Kobeissi's *Verification Theatre* (IACR ePrint 2026/192) reports 13 vulnerabilities: 9 in unverified code and 4 in verified spec or proof code. The ML-KEM ones were "a wrong decompression constant, a missing inverse NTT, and a false serialization proof" [S23].
   - Cryspen's response (2026-02-12) conceded that "a proof for the F\* code does not translate to an unconditional mathematical proof for the deployed executable". It also said the team does "not prove formal guarantees of side-channel resistance for the compiled executable" [S22].

> [!warning] Overclaiming verification is now an active attack surface for reputation
> Since February 2026, adversarial researchers check verification claims against the code. If you write "formally verified ML-KEM", it will be read as covering every line that ships. Publish a SOUNDNESS-style boundary document from day one [S20][S22][S23].

## 2. Funding routes for audits and maintenance

| Route | Fit for a new US project | Key requirements (quoted where possible) | Status as of 2026-12-04 |
|---|---|---|---|
| **OSTIF** | Best broker for an audit | 7-step flow: intake → questionnaire → RfP → sourcing → kickoff → review and fixes → publication. Costs $30k–$200k; OSTIF helps find sponsors [S15] | Intake form at ostif.org/get-an-audit [S15] |
| **Sovereign Tech Fund** (Germany) | Not yet | Must be "established, not a prototype or recently launched", with ecosystem impact. Estimated cost must exceed **€50,000** ("current minimum commission threshold"). Security audits "may also be included where necessary". Applications "exclusively through our application platform" [S26] | No nationality restriction stated; "invests globally" for German/European competitiveness [S26] |
| **Sovereign Tech Resilience** | Later | Offers "code security audits to reduce high-risk vulnerabilities", tech-debt work and a bug/fix bounty [S30] | Eligibility not stated on page [S30] |
| **Sovereign Tech Standards** | Possibly, for IETF work (e.g. JOSE/COSE PQ drafts) | Supports maintainers doing IETF/W3C/ISO work [S30] | Pilot applications opened May 2026; "The standards pilot program is running from June 2026 through June 2027" [S30]. Whether a new round will open is not stated |
| **NLnet** (NGI and other funds) | Weak: "strong European dimension" required for EU-backed funds | First grant **€5,000–€50,000**. "Proposals and projects should be made by humans, not AI". Open licences required [S27] | "Next deadline: January 3rd 2027 12:00 CET" [S27]. GenAI policy in force from 2025-12-08, current version 2026-01-26 (UNVERIFIED: the policy page body did not render on re-fetch either) [S28] |
| **Alpha-Omega** (OpenSSF) | Only by relationship | Over $7M annual budget. No public application process; contact info@alpha-omega.dev [S29] | No open call found [S29] |
| **OpenSSF** | Tooling, not money | Scorecard, Best Practices badge, OSPS Baseline [S31][S32][S33] | — |
| **PQCA / PQ Code Package** | Strategic home | Proposal via GitHub, TAC presentation, **two TAC sponsors**, charter with IP policy, transfer of name and accounts to the LF, PQCA Code of Conduct, "Prominent display of the project's stage". "Projects are accepted via a two-thirds supermajority vote of the TAC" [S17] | Membership via LFX enrolment [S18] |

PQCA stage criteria [S17]:

- **Incubation:** common criteria only.
- **Growth:** adds production use by at least 2 independent end users, a stable API and a substantial commit flow.
- **Impact:** adds a governing body of at least 5 members, no more than ⅓ from one employer; a public adopters list; a documented security policy; a threat model; a vulnerability reporting process; a vulnerability history; "external audit history with results"; and any certifications such as FIPS 140.

A project may jump straight from Incubation to Impact if it meets all the requirements [S17].

> [!warning] Single-founder governance is a hard blocker for Impact-stage status
> The ⅓-per-employer rule and the 5-member governing body mean a one-person LLC cannot reach PQCA Impact. The policy's own example is "If there are 5 governing members, 2 may be from the same employer", so a 5-member body needs at least 3 members not employed by the LLC. Recruit co-maintainers from other organisations early [S17].

## 3. Supply-chain and release practices expected today

### 3.1 Named control sets

- **OpenSSF OSPS Baseline.** Current version 2026-08-28 [S31]. Earlier 2026-02-19 and 2025-02-25 versions are mentioned (UNVERIFIED: the versions index returned 404 on re-check). It has 8 families (AC, BR, DO, GV, LE, QA, SA, VM). Controls relevant here:
  - OSPS-AC-01.01: MFA, passkeys acceptable (L1).
  - OSPS-AC-03.01: on direct commits to the primary branch, "an enforcement mechanism MUST prevent the change from being applied" (L1).
  - OSPS-BR-06.01: signed releases or a signed hash manifest (L2).
  - OSPS-QA-02.02: SBOM for compiled assets (L3).
  - OSPS-VM-02.01: security contacts in the project documentation (L1).
  - OSPS-VM-04.02: VEX for non-affecting vulnerabilities (L3).
  - OSPS-SA-03.02: threat modelling of critical paths (L3).
  - OSPS-QA-07.01: non-author human approval (L3).

  The Baseline "maps to" the CRA, NIST SSDF and ISO 27001 but "does not replace certifications or audits" [S50]. It has no crypto-specific controls [S31].
- **OpenSSF Best Practices badge.** Crypto criteria include:
  - "MUST use, by default, only cryptographic protocols and algorithms that are publicly published and reviewed by experts".
  - Default key lengths must meet "NIST minimum requirements through the year 2030".
  - CSPRNG for keys and nonces.

  Response criteria: initial response "MUST be less than or equal to 14 days"; "MUST be no unpatched vulnerabilities of medium or higher severity" public for more than 60 days; static analysis MUST run before major releases [S33].
- **OpenSSF Scorecard.** Checks include Signed-Releases (scores higher with SLSA provenance), Branch-Protection, Fuzzing, SAST, Pinned-Dependencies, Token-Permissions, Security-Policy, Code-Review ("Bot approvals don't count"), CII-Best-Practices, Vulnerabilities (OSV), Dangerous-Workflow, Contributors (multi-org) and SBOM [S32].
- **SLSA.**
  - v1.2 was announced in November 2025. It is "backwards compatible with v1.1" and adds the Source Track [S34].
  - Build L1: automatically generated provenance.
  - Build L2: a hosted platform that will "Generate and sign the provenance itself".
  - Build L3: signing secrets kept inaccessible to user-defined build steps [S35].
- **Reproducible builds.** Same source, environment and instructions produce "bit-for-bit identical copies" [S51]. This matters most for WASM and npm artefacts, because users cannot easily inspect them.

### 3.2 Language-ecosystem tooling

- **Rust**
  - cargo-vet matches dependencies "against a set of audits". Audits can be shared across organisations and done relative to the previous version [S52].
  - cargo-audit checks `Cargo.lock` against the RustSec advisory database [S53].
  - cargo-deny (licence, bans, advisories): (UNVERIFIED) not fetched this session.
- **Dependency minimisation.** OSPS-QA-02.01 asks for a direct-dependency list, and OSPS-DO-06.01 asks for documentation of how dependencies are selected and tracked [S31]. RustCrypto's `ml-kem` 0.3.4 is a useful model: `default = ["alloc"]`, with everything else (pkcs8, pem, zeroize, getrandom, hazmat) opt-in [S54].
- **CBOM.** CycloneDX's Cryptography Bill of Materials catalogues "algorithms, keys, certificates, and their relationships to software components". CycloneDX positions it explicitly as a tool for the quantum-safe transition [S55]. CBOM was introduced in CycloneDX v1.6 (released 2024-04-09), which was later ratified as Ecma standard ECMA-424 [S76]. A migration toolkit should both *emit* a CBOM and *consume* one.

### 3.3 Security policy, disclosure and CVEs

- GitHub "is a CVE Numbering Authority (CNA)". It reserves a CVE through a repository security advisory without publishing it, and it "cannot assign CVEs to your project if it is covered by another CNA" [S37].
- Models to copy:
  - mlkem-native routes reports through GitHub private vulnerability reporting [S19].
  - liboqs says draft GitHub advisories are "the only channel for private vulnerability reports", supports only the latest release, and runs no bug bounty [S14b].
- **Bug bounties are now a liability for small projects.** curl ended its bounty on 2026-01-31. Its confirmed rate had been "somewhere north of 15%" in previous years; "Starting 2025, the confirmed-rate plummeted to below 5%". The post says curl will "continue to immediately ban and publicly ridicule everyone who submits AI slop" [S56].
- **EU Cyber Resilience Act.**
  - Manufacturers must report actively exploited vulnerabilities from **2026-09-11**.
  - "open-source software stewards are subject to reporting obligations" under Art. 24(3) "from 11 December 2027" [S57].
  - A secondary source warns that an entity not established as a steward may be treated as a manufacturer, which would apply the September 2026 date [S58]. This matters once the project or the LLC monetises the gateway.

## 4. Licensing and patents

### 4.1 Licence choices in comparable libraries

| Library | Licence | Source |
|---|---|---|
| RustCrypto `ml-kem` | `Apache-2.0 OR MIT` | [S24][S54] |
| mlkem-native (PQCA) | Apache-2.0, ISC, MIT badges (docs CC-BY-4.0) | [S19] |
| liboqs | MIT (some bundled third-party parts differ) | [S14] |
| BoringSSL | Apache-2.0. Commit "Switch the license to Apache 2.0, matching OpenSSL upstream"; formerly OpenSSL/SSLeay + ISC | [S9] |
| libsodium | ISC | [S59] |
| Go `crypto/*` | BSD-3-Clause (UNVERIFIED this session) | — |

**Why Apache-2.0 matters for crypto.** Each contributor grants a "perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable" patent licence. That licence terminates for anyone who sues claiming the Work infringes [S8]. MIT and ISC carry no explicit patent grant. A dual `Apache-2.0 OR MIT` licence, as RustCrypto uses, keeps GPLv2 compatibility through MIT while offering Apache's patent terms. Triple-licensing with ISC, as mlkem-native does, maximises reuse in C ecosystems [S19].

### 4.2 Patents on ML-KEM

The facts, from NIST's "PQC License Summary & Excerpts" [S6]:

- NIST signed **two** licences: a "US Portfolio" (U.S. Pat. No. 9,246,675 and related; the footnote notes "The Algo Consulting, Inc. agreement") and a "French Portfolio" (EP 2537284, FR 2956541, US 9,094,189 and related).
- Licensors "place into abeyance any right of enforcement of the LICENSED PATENTS against any IMPLEMENTER and their end-users" on a royalty-free basis, worldwide.
- The licences benefit "any implementer of the CRYSTALS-KYBER algorithm **as published by NIST**".
- Under the **US Portfolio**, the "PQC ALGORITHM" includes SDO standards and regulations "**only to the extent identical with parameters of the standard prescribed by NIST**". The French Portfolio's definition is broader: "any standard based on a selected post-quantum cryptography algorithm".
- CNRS's own press release on the 2022-07-05 agreement says implementers "will not need a separate license under the CNRS patent family" [S7].

The disagreements:

- Lyubashevsky and Stehlé called the CNRS applicability claim "baseless" (pqc-forum, 2021) [S60].
- D. J. Bernstein's patent timeline asks why NIST did not post the full signed licences. It also lists as open whether NIST evaluated a patent claim by Yunlei Zhao [S61]. This is a critic's document; it was surfaced by search and not fetched by me.
- A 2026 law-firm commentary says the licences "are not a blanket freedom-to-operate for every ML-KEM product" [S62] (search snippet only).

**ML-DSA.** NIST's selected-algorithms page lists IP statements for Dilithium but **no licence summary** [S5]. The fetched Dilithium IP-statement PDF is a scanned form. I could read the template language ("I do not hold and do not intend to hold any patent…") but not which boxes were ticked (UNVERIFIED) [S63]. No public reporting found in this session identifies a patent assertion against Dilithium (UNVERIFIED; the search budget was exhausted).

### 4.3 Hybrids (X-Wing)

- X-Wing is `draft-connolly-cfrg-xwing-kem-11`, published 2026-09-23 and expiring 2027-03-27. It is still an Internet-Draft, not an RFC, and not a CFRG research-group document. The document header names the Crypto Forum workgroup and intended status Informational, but the datatracker lists it as an "Active Internet-Draft (individual)" in the **Independent Submission** RFC stream (ISE state "Submission Received"). It is "built on X25519 and ML-KEM-768" [S64].
- age already ships an MLKEM768-X25519 (X-Wing) recipient [S65].
- The IETF IPR-disclosure search returned HTTP 403 to my fetch (UNVERIFIED).
- **Analysis (mine, not legal advice):** X-Wing calls unmodified ML-KEM-768, so the ML-KEM component plausibly stays inside the "identical with parameters" clause. The combiner and X25519 sit outside the Kyber licences' field of use. X25519 is widely regarded as unencumbered. Get counsel's opinion before marketing "royalty-free hybrid".

## 5. US export controls for publishing open-source crypto from the US

The current regulation text is 15 CFR § 742.15(b), via Cornell LII [S2].

- (b)(1): "publicly available" ECCN 5D002 source code is not subject to the EAR, "Subject to the notification requirements of paragraph (b)(2)". It stays publicly available "even if it is subject to an express agreement for the payment of a licensing fee or royalty".
- (b)(2): notification applies only to publicly available 5D002 source code that "provides or performs" **non-standard cryptography**. For that code, "you must notify BIS and the ENC Encryption Request Coordinator via email of the internet location" (or send a copy). Re-notify when the URL changes or the cryptographic functionality changes. Addresses: **crypt@bis.doc.gov** and **enc@nsa.gov**.
- **The definition** (15 CFR 772.1): "Non-standard cryptography" means cryptography "involving the incorporation or use of proprietary or unpublished cryptographic functionality, including encryption algorithms or protocols that have not been adopted or approved by a duly recognized international standards body (e.g., IEEE, IETF, ISO, ITU, ETSI, 3GPP, TIA, and GSMA) and have not otherwise been published" [S4].
- **Change history.** The rule "Implementation of Wassenaar Arrangement 2019 Plenary Decisions" (86 FR 16482) took effect **2021-03-29**. It eliminated email notification for publicly available source code except non-standard cryptography, with an estimated "80% reduction in notifications" [S3].
- **Object code.** Under § 734.7(b), published 5D002 software "remains subject to the EAR" unless it is publicly available object code whose corresponding source meets § 742.15(b) [S66]. BIS's page confirms that object code is excluded when its source is publicly available, and adds that calling open-source code "does not make an item publicly available": a new product must be evaluated as a whole [S67].
- **Counter-evidence.** BIS's own explainer still says source code is excluded once "the email notification is sent under section 742.15(b)", without the non-standard qualifier [S67]. The ASF's crypto page "describes the current state of regulations in May, 2019" and still requires notification before posting [S41]. A one-time courtesy email is cheap insurance. It is not required for FIPS 203/204 code.
- **Last 6 months.** (UNVERIFIED) I could not run a search for 2026 amendments to Part 740/742 affecting PQC software; the search budget was exhausted. Re-check the eCFR "up to date as of" banner before launch. The eCFR fetch redirected to an anti-bot page.

> [!warning] When notification *does* apply
> A novel, unpublished combiner, a custom KDF construction, or an experimental scheme in an `experimental/` folder could count as "non-standard" until its specification is published. Publish the specification (for example an IETF draft or a repo spec) at the same time as the code, or send the two emails.

## 6. AI-assisted code and AI-assisted review: norms as of 2026-12-04

### 6.1 Project policies

| Project or funder | Policy | Source |
|---|---|---|
| **GCC** (news 2026-07-29) | Declines "any legally significant contributions which include LLM-generated content". Legally significant LLM-generated test cases may be accepted. "The commit message for any contribution of LLM-generated content must include an "Assisted-by:" tag". "An LLM may not commit code" to the repository; only a human adds Signed-off-by. Accessibility and language aids are exempt if the contributor verifies the output; research, bug discovery, patch review and debugging are exempt as long as their output does not go into project contributions. Page last modified 2026-07-29; to be reviewed by the start of 2027 | [S43] |
| **Linux kernel** (docs 7.4-rc5) | "AI agents MUST NOT add Signed-off-by tags. Only humans can legally certify the Developer Certificate of Origin". The current page no longer mentions Assisted-by [S44]. The Maintainers Summit "reached consensus to deprecate the Assisted-by Tag" (reported 2026-10-14). Pinchart objected: "I'm not happy removing the tag without adding another mechanism for required disclosure" | [S44][S45] |
| **NLnet** (funder) | Disclosure required; per-commit logging preferred. "Outcomes purely generated by AI are not allowed to be submitted as work eligible for payment". Proposals "made by humans, not AI" | [S27][S28] |
| **curl** | Bug bounty ended 2026-01-31 because of AI slop | [S56] |
| Codeberg, OpenJDK, QGIS, Gentoo, NetBSD | Various bans, reported second-hand (UNVERIFIED primaries) | [S68] |

I found **no crypto-library-specific AI policy** from OpenSSL, libsodium, BoringSSL, RustCrypto or the PQCA (UNVERIFIED; the search budget was exhausted before I could check their CONTRIBUTING files).

### 6.2 Evidence on quality

- **AI as a finder works in crypto code.** AISLE reports that its analyzer found all 12 CVEs in OpenSSL's January 2026 release. One was CVE-2025-15469, "silent truncation in ML-DSA post-quantum signatures". OpenSSL's CTO praised "the high quality of the reports" [S47]. OpenSSL's vulnerability page credits "Anthropic's OSS Scanner" on Moderate-severity 2026 CVEs, alongside human researchers [S48]. Caveat: much of this is vendor self-reporting, and OpenSSL credits named humans [S47][S48].
- **AI as a debugger.** Filippo Valsorda (2025-11-01) had Claude Code find bugs in his Go ML-DSA implementation. He stressed it worked because it was "a well-scoped issue with failing tests". He "threw the fix away" and rewrote it, calling Claude's fix "mediocre" [S69].
- **AI as a source of noise.** curl's valid-report rate collapsed under AI-generated submissions [S56].
- **Cryptanalytic stakes.** On 2026-12-02, ONCD, NSA and CISA said frontier models have "demonstrated the capability to solve some of the most complex and previously unsolved problems in the field of mathematics", and that American AI companies "have disclosed discoveries that impact the security of some cryptography currently in use". Their assessment: recent advances "do not present an immediate and widespread threat to that cryptography". The statement cites EO 14412, "Securing the Nation Against Advanced Cryptographic Attacks" [S49]. NSA's accompanying advisory (secondary summary only) urges operators to "immediately accelerate" PQC migration and flags curves other than P-384/P-521 (UNVERIFIED: the NSA primary was not reachable) [S70]. That makes AI-assisted cryptanalysis mainstream news. It will raise scrutiny of how AI is used *inside* a crypto library.

### 6.3 Honest positioning for a project that uses AI assistance

1. **Disclose in a policy file (`AI_POLICY.md`).** State which tools were used, for what (scaffolding, test generation, review, docs), and that a named human authored or approved every line in the constant-time core.
2. **Use an `Assisted-by:` trailer per commit.** It costs little, satisfies GCC and NLnet-style expectations [S28][S43], and keeps the option of contributing upstream to stricter projects.
3. **Keep a human sign-off and DCO.** Machines never sign off [S44].
4. **Use AI review as an extra layer, never as the audit.** Do not write "AI-audited". A third-party human audit remains the credential PQCA Impact and funders recognise [S17].
5. **Know the copyright risk.** GCC's rule rests on copyright ("legally significant") concerns [S43]. If AI-generated code is not copyrightable, the licence grant over those portions may be weaker. (UNVERIFIED: the current US Copyright Office position was not fetched this session.)

## 7. API design for misuse resistance

- **Go cryptography principles,** in priority order: Secure, Safe, Practical, Modern.
  - Aim for "easy—not just possible—to use securely".
  - "unsafe functionality, if at all available, should require explicit acknowledgement in the API".
  - "Modern doesn't mean experimental".
  - An "insecure implementation or unsafe API will not be considered, even if it enables more use cases" [S71].
- **Tink:** "secure and simple APIs reduce common pitfalls", "users should be able to change keys and algorithms in a simple way", code "whose security can be reviewed locally", and dangerous APIs separated so they can be monitored [S72].
- **libsodium:** emphasises "security and ease of use" and high-level operations, as a portable fork of NaCl [S39].
- **pyca/cryptography hazmat:** "This is a "Hazardous Materials" module. … You should ONLY use it if you're 100% absolutely sure that you know what you're doing" [S73].
- **RustCrypto `ml-kem`:** the `hazmat` feature only enables deterministic encapsulation: "Do NOT enable unless you know what you are doing" [S24].
- **rustls:** since 0.24, users "must explicitly provide a crypto provider". aws-lc-rs is recommended, and ring has "a more limited feature set". The API "may evolve" [S74].
- **age:** fixed recipient types, including X-Wing. The spec says a file SHOULD NOT also be encrypted to non-PQ recipients [S65].
- **Concrete PQC misuse classes to design out:**
  - Message truncation in ML-DSA signing (the OpenSSL CVE-2025-15469 class) [S47].
  - Mixing PQ and classical recipients [S65].
  - Exposing deterministic or derandomised internals [S24].
  - Unvalidated encapsulation keys (use the Wycheproof and CCTV vectors) [S36][S46].
- **Versioning, MSRV, stability.**
  - RustCrypto: "MSRV increases are not considered breaking changes and can happen in patch releases"; `ml-kem` 0.3.4 has rust-version 1.87 [S24][S54].
  - mlkem-native: v2.0.0 broke the API; the `release/v1.3` branch receives bug fixes only "through February 2027", with a published support window [S75].
  - liboqs supports only the latest release [S14b].
- **Documentation standard.** Each public API needs:
  - The FIPS section it implements.
  - Its side-channel posture.
  - Its verification status, following Cryspen: "Each addition to the repository must also document its verification status" [S22].
  - Its stability tier.

## 8. Naming and positioning: maturity without overclaiming

Observed vocabulary:

- **Experimental / research.** liboqs: "WE DO NOT CURRENTLY RECOMMEND RELYING ON THIS LIBRARY IN A PRODUCTION ENVIRONMENT" and "should not be considered 'production quality'" [S14][S13].
- **Unaudited.** RustCrypto: "The implementation contained in this crate has never been independently audited!" and "USE AT YOUR OWN RISK!" [S24].
- **Verified, with a boundary.** mlkem-native: "Formal verification is never absolute", and its C proofs are "fundamentally weaker than for the assembly proofs" [S20].
- **Audited, scoped.** Go names the auditor, effort, scope, exclusions and findings [S10].
- **Validated.** Go separates `inprocess` (on the CMVP Modules In Process List) from `certified` (has a CMVP certificate). It cites cert #5247 for module v1.0.0 and #5581 for v1.26.0. It also warns that validation "may not—on its own—satisfy all relevant regulatory requirements" [S25].
- **PQCA** requires "Prominent display of the project's stage" [S17].

Recommended public ladder:

| Label | What must be true | Evidence to link |
|---|---|---|
| `experimental` | Code exists | — |
| `conformant` | Passes ACVP demo, Wycheproof and CCTV vectors in CI | CI badge, vector commit hashes [S36][S42][S46] |
| `ct-tested` | Empirical constant-time tests (valgrind or similar) across compilers and flags | Test matrix [S19] |
| `verified (scope X)` | Machine-checked proofs, with a boundary document | SOUNDNESS-style file [S20] |
| `externally reviewed` | Third-party audit of a tagged commit | Report PDF, firm, dates, engineer-weeks, scope and exclusions [S10][S12] |
| `CAVP-tested` / `CMVP in process` / `CMVP validated` | Lab-issued certificate | Certificate numbers only [S25][S42] |

Words to avoid: "military-grade", "NSA-approved", "FIPS compliant" (without a certificate), "fully audited", "quantum-proof".

## Implications for the project

1. **Do not write a new ML-KEM/ML-DSA core in month one if "audited" is the goal.** mlkem-native and mldsa-native (PQCA; Apache-2.0/ISC/MIT; HOL Light-proved assembly; v2.1.0 is mlkem-native's 26 Nov 2026 release, and mldsa-native's version, licence and proof coverage were not checked (UNVERIFIED)) already sit where an audit would land [S19][S75]. Spend the founder's side-channel expertise reviewing and extending them, for example power/EM evaluation, which they mark out of scope [S19]. Make the differentiated product the **auth-migration toolkit and gateway**. If a pure implementation (e.g. Rust) is still wanted, treat it as a second, labelled `experimental` track.
2. **Licence everything `Apache-2.0 OR MIT`** [S8][S54]. Add ISC only if C-ecosystem reuse needs it [S19]. Require DCO sign-off, not a CLA, to stay PQCA-friendly [S17][S44].
3. **Ship a security baseline before the first tag:**
   - SECURITY.md with GitHub private reporting and CVEs through GitHub's CNA [S37].
   - Branch protection plus MFA [S31].
   - Pinned actions.
   - Scorecard in CI [S32].
   - Signed releases with SLSA Build L3 provenance [S35].
   - Reproducible WASM/npm builds [S51].
   - cargo-vet/cargo-audit [S52][S53].
   - SBOM plus CBOM output [S55].
   - Target OSPS Baseline L2 at v0.1 and L3 before any audit [S31].
4. **Write the audit pack now:** threat model, FIPS 203/204 traceability matrix, ACVP/Wycheproof/CCTV CI, CT test matrix, fuzzing, and a SOUNDNESS.md-style boundary file [S15][S20][S36][S42][S46].
5. **Get one OSTIF intake meeting in Q1 2027,** with a scoped RfP. Budget **$60k–$150k** (my estimate inside OSTIF's $30k–$200k range) for one language's core plus bindings [S15]. Publish the report unedited with the commit hash.
6. **Apply to PQCA as an Incubation project** once two TAC sponsors are lined up. To keep Impact reachable, build a governing body of at least 5, with at least 3 members from outside the LLC (no employer may hold more than ⅓; the policy allows 2 of 5) [S17].
7. **Do not plan on STF, NLnet or Alpha-Omega for year one.**
   - STF needs an "established" project and more than €50k of scope [S26].
   - NLnet needs a European dimension and follows its GenAI rules [S27][S28].
   - Alpha-Omega has no open call [S29].
   - Instead: OSTIF-brokered sponsorship, corporate sponsors (cloud/CDN vendors), and Sovereign Tech Standards for IETF JOSE/COSE PQ work [S30].
8. **Export control:**
   - No BIS email is needed for FIPS 203/204 code [S2][S3].
   - Publish the spec for any custom hybrid or combiner *before or with* the code, otherwise it may be "non-standard" [S4].
   - Optionally send a one-time courtesy email to crypt@bis.doc.gov and enc@nsa.gov listing the repo URL [S2].
   - Revisit if the LLC sells the gateway commercially. That is a different EAR analysis, plus CRA "manufacturer" status from 2026-09-11 [S57][S58].
9. **Adopt an explicit `AI_POLICY.md` plus `Assisted-by:` trailers.** Keep constant-time and arithmetic code human-authored and reviewed line by line. Use AI for test generation, fuzz harnesses and secondary review. Never write "AI-audited" [S28][S43][S45][S69].
10. **Use the maturity ladder in the README, crate metadata and docs site.** Never say "FIPS compliant" or "audited" without a certificate number or a dated report link [S10][S24][S25].

## Open questions

1. Will the project build on PQCA's mlkem-native/mldsa-native (fastest route to credible assurance), or own a new core (more control, longer road to "audited")? This decision changes the audit scope and the budget several times over.
2. Does the X-Wing combiner fall within the US-portfolio "identical with parameters" clause, and are there IETF IPR disclosures on the X-Wing draft? The datatracker IPR search returned 403. Get counsel's opinion.
3. Does the LLC intend to monetise the gateway? If so, CRA manufacturer duties (from 2026-09-11) and commercial EAR classification apply, not steward/open-source treatment.
4. Were there BIS/EAR amendments in the last 6 months touching publicly available PQC source? Not verified; the search budget was exhausted.
5. What is the current US Copyright Office position on AI-generated code, and how does it interact with the Apache patent and copyright grants for AI-assisted files?
6. Which audit firms have public ML-KEM/ML-DSA reports (Cure53, Kudelski, Quarkslab, X41, Least Authority, NCC)? None could be confirmed in this session.

## Sources

1. BIS: Encryption items NOT subject to the EAR — https://www.bis.gov/learn-support/encryption-controls/encryption-items-not-subject-to-ear — object-code rule, Note 2; wording still implies notification (counter-evidence). *(Cited as S67 in the body; S1 is the same page.)*
2. 15 CFR § 742.15 (Cornell LII) — https://www.law.cornell.edu/cfr/text/15/742.15 — current (b)(1)/(b)(2) text, non-standard trigger, crypt@bis.doc.gov and enc@nsa.gov.
3. Federal Register 86 FR 16482, 2021-03-29 (2021-05481) — https://www.govinfo.gov/content/pkg/FR-2021-03-29/html/2021-05481.htm — elimination of notification except non-standard crypto; "80% reduction".
4. 15 CFR § 772.1 definitions (Cornell LII) — https://www.law.cornell.edu/cfr/text/15/772.1 — definition of "Non-standard cryptography".
5. NIST CSRC Selected Algorithms 2022 — https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/Selected-Algorithms-2022 — licence summary listed for Kyber only; IP statements for both.
6. NIST PQC License Summary & Excerpts (PDF) — https://csrc.nist.gov/csrc/media/Projects/post-quantum-cryptography/documents/selected-algos-2022/nist-pqc-license-summary-and-excerpts.pdf — licence terms, portfolios, field of use, "identical with parameters".
7. CNRS press release on the NIST–CNRS–Limoges licence — https://www.cnrs.fr/en/press/license-agreement-between-nist-cnrs-and-university-limoges-international-impact-french — 2022-07-05 agreement (search-surfaced).
8. Apache License 2.0 — https://www.apache.org/licenses/LICENSE-2.0 — §3 patent grant and termination.
9. BoringSSL relicensing commit — https://boringssl.googlesource.com/boringssl/+/33d1049b1f730d2725bb09b2256fd5fe4c46b17e — switch to Apache-2.0 (search-surfaced).
10. Go blog, "Go Cryptography Security Audit" (2025-05-19) — https://go.dev/blog/tob-crypto-audit — scope, effort, findings, CVE handling.
11. Trail of Bits library: Go Crypto Libraries — https://www.trailofbits.com/library/go-crypto-libraries/ — 2025-03, 12 weeks, 6 issues, PDF link.
12. Trail of Bits publications index — https://github.com/trailofbits/publications/blob/master/README.md and https://github.com/trailofbits/publications — liboqs 2025-04 (5), Go 2025-03 (12), engineer-weeks unit, 2026 crypto reviews.
13. OQS liboqs security page — https://openquantumsafe.org/liboqs/security.html — Trail of Bits reviewed "portions"; "not production quality".
14. liboqs README — https://github.com/open-quantum-safe/liboqs — production disclaimer, MIT. (S14b) liboqs SECURITY.md — https://github.com/open-quantum-safe/liboqs/blob/main/SECURITY.md — latest-release-only support, GitHub advisories, no bounty.
15. OSTIF, Get an Audit — https://ostif.org/get-an-audit/ — process, $30k–$200k, 90+30-day disclosure, maintainer prerequisites.
16. OSTIF homepage and impact materials — https://ostif.org/ ; https://ostif.org/?p=3252 ; https://ostif.org/wp-content/uploads/2024/01/Amazon-Web-Services-AWS-Security-Audit-Impact-Report-.pdf — open call for firms; $143k→$71k example; $74k average (search-surfaced figures).
17. PQCA Project Lifecycle Policy — https://pqca.github.io/TAC/Processes/Project_Lifecycle.html — stages, ⅔ vote, Impact requirements including external audits.
18. PQCA homepage — https://pqca.org/ — OQS and PQ Code Package; LFX membership.
19. mlkem-native repo and README — https://github.com/pq-code-package/mlkem-native ; https://raw.githubusercontent.com/pq-code-package/mlkem-native/main/README.md — licences, CBMC/HOL Light, valgrind CT testing, timing-only scope.
20. mlkem-native SOUNDNESS.md — https://raw.githubusercontent.com/pq-code-package/mlkem-native/main/SOUNDNESS.md — proved/assumed/residual-risk model.
21. Symbolic Software, "Crucible" — https://symbolic.software/tags/crucible/ — 15 ML-KEM/ML-DSA implementations, 2 conformance gaps (2026-03-23).
22. Cryspen, "The strengths and limits of formal verification" (2026-02-12) — https://pereq.eu/blog/strengths-and-limitations/ (redirected from cryspen.com) — concessions; per-addition verification status.
23. Kobeissi, "Verification Theatre", IACR ePrint 2026/192 — https://eprint.iacr.org/2026/192 — 13 vulnerabilities across the verification boundary.
24. RustCrypto `ml-kem` README — https://github.com/RustCrypto/KEMs/tree/master/ml-kem — "never been independently audited!", MSRV policy, hazmat feature, dual licence.
25. Go FIPS 140-3 page — https://go.dev/doc/security/fips140 — CMVP #5247 and #5581, `inprocess` vs `certified`, regulatory caveat.
26. Sovereign Tech Fund — https://www.sovereign.tech/programs/fund — eligibility, €50k threshold, audits may be included.
27. NLnet, Apply for a grant — https://nlnet.nl/propose/ — €5k–€50k, European dimension, 2027-01-03 deadline, humans not AI.
28. NLnet GenAI policy — https://nlnet.nl/foundation/policies/generativeAI/ — in force 2025-12-08, version 2026-01-26; disclosure; pure-AI outcomes ineligible (search-surfaced; the page body did not render on fetch).
29. Alpha-Omega — https://alpha-omega.dev/ — budget, contact, no open application.
30. Sovereign Tech Agency programmes — https://www.sovereign.tech/programs — Resilience (audits), Standards (May 2026–June 2027).
31. OpenSSF OSPS Baseline v2026-08-28 — https://baseline.openssf.org/versions/2026-08-28 — control IDs and levels.
32. OpenSSF Scorecard checks — https://github.com/ossf/scorecard/blob/main/docs/checks.md — check definitions.
33. OpenSSF Best Practices criteria — https://www.bestpractices.dev/en/criteria/0 — crypto and vulnerability-response criteria.
34. SLSA v1.2 announcement — https://slsa.dev/blog/2025/11/announce-slsa-v1.2 — November 2025, Source Track, backward compatible (search-surfaced).
35. SLSA v1.2 Build Track basics — https://slsa.dev/spec/v1.2/build-track-basics — L1–L3 definitions.
36. C2SP CCTV — https://github.com/C2SP/CCTV — ML-KEM/ML-DSA vector directories.
37. GitHub Docs, repository security advisories — https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/about-repository-security-advisories — GitHub as CNA.
38. NCC Group research, Public Reports — https://www.nccgroup.com/research-blog/?research=Public+Reports — no PQC report visible.
39. libsodium documentation — https://libsodium.gitbook.io/doc — design goals; PIA-sponsored audit.
40. zkSecurity reports — https://www.zksecurity.xyz/reports/ — PQ listed as a focus area; no PQC report visible.
41. ASF, Handling cryptography in an ASF release — https://infra.apache.org/crypto.html — May 2019 guidance still requires notification (counter-evidence).
42. NIST CAVP — https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program — free demo ACVTS; production only via NVLAP labs.
43. GCC AI policy — https://gcc.gnu.org/ai-policy.html (announced 2026-07-29 on https://gcc.gnu.org/) — normative text.
44. Linux kernel, AI Coding Assistants (7.4-rc5) — https://docs.kernel.org/process/coding-assistants.html — no AI Signed-off-by; no Assisted-by on the current page.
45. The Register, kernel drops Assisted-by (2026-10-14) — https://www.theregister.com/ai-and-ml/2026/10/14/linux-kernel-devs-drop_obligatory_confession_of_ai_tool_usage/5303140 — summit consensus, objections.
46. C2SP Wycheproof — https://github.com/C2SP/wycheproof — ML-KEM/ML-DSA coverage, community-managed.
47. AISLE, "12 out of 12 OpenSSL vulnerabilities" (2026-01-26) — https://aisle.com/blog/aisle-discovered-12-out-of-12-openssl-vulnerabilities — CVE list including the ML-DSA truncation; maintainer quotes.
48. OpenSSL vulnerabilities page — https://openssl-library.org/news/vulnerabilities/ — 2026 credits including "Anthropic's OSS Scanner" and Aisle Research.
49. CISA/NSA/ONCD joint statement (2026-12-02) — https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities — AI and cryptography statement; EO 14412.
50. OpenSSF blog, guide to the OSPS Baseline (2026-01-07) — https://openssf.org/blog/2026/01/07/your-guide-to-the-openssf-osps-baseline-for-more-secure-open-source-projects/ — mapping to the CRA and SSDF; not a replacement for audits.
51. Reproducible Builds definition — https://reproducible-builds.org/docs/definition/ — definition.
52. cargo-vet book — https://mozilla.github.io/cargo-vet/ — shared and relative audits.
53. RustSec — https://rustsec.org/ — advisory database, cargo-audit.
54. RustCrypto `ml-kem` Cargo.toml — https://github.com/RustCrypto/KEMs/blob/master/ml-kem/Cargo.toml — v0.3.4, MSRV 1.87, features, licence.
55. CycloneDX CBOM — https://cyclonedx.org/capabilities/cbom/ — CBOM scope, PQC transition.
56. curl, "The end of the curl bug bounty" (2026-01-26) — https://daniel.haxx.se/blog/2026/01/26/the-end-of-the-curl-bug-bounty/ — dates, confirmed-rate collapse.
57. European Commission, CRA reporting — https://digital-strategy.ec.europa.eu/en/policies/cra-reporting — manufacturers 2026-09-11; stewards 2027-12-11.
58. anwalt.de, CRA reporting for stewards — https://www.anwalt.de/rechtstipps/cyber-resilience-act-reporting-for-open-source-software-stewards-11-september-2026-or-11-december-2027-282162.html — steward-versus-manufacturer risk (search snippet; fetch returned 403).
59. libsodium LICENSE — https://github.com/jedisct1/libsodium/blob/master/LICENSE — ISC.
60. pqc-forum, Lyubashevsky and Stehlé on CNRS patent non-applicability — https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/2Xv0mrF9lVo/m/e0oKQhIIBwAJ — "baseless" (search-surfaced).
61. D. J. Bernstein, patent timeline — https://cr.yp.to/2025/patent-timeline.html — open questions, Zhao claim (search-surfaced; critic's view).
62. National Law Review / Sheppard Mullin, NIST PQC patent licences — https://natlawreview.com/article/navigating-legal-safety-net-nists-post-quantum-cryptography-patent-licenses — "not a blanket freedom-to-operate" (search snippet).
63. CRYSTALS-Dilithium IP statements (PDF) — https://csrc.nist.gov/csrc/media/Projects/post-quantum-cryptography/documents/selected-algos-2022/final-ip-statements/CRYSTALS-Dilithium-Statements-final.pdf — template text readable; tick-boxes not machine-readable.
64. IETF datatracker, draft-connolly-cfrg-xwing-kem (‑11) — https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/ ; https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html — status and dates (search-surfaced).
65. age v1 spec (C2SP) — https://github.com/C2SP/C2SP/blob/main/age.md — X-Wing recipient; SHOULD NOT mix PQ and non-PQ recipients.
66. 15 CFR § 734.7 (Cornell LII) — https://www.law.cornell.edu/cfr/text/15/734.7 — "published", including internet posting; (b) encryption carve-back.
67. Same as source 1 (BIS page) — object code, Note 2, wording discrepancy.
68. Hackaday on Codeberg, and secondary reports on OpenJDK/QGIS — https://hackaday.com/2026/07/24/codeberg-bans-cryptocurrency-and-llm-generated-code-projects/ — bans (secondary; UNVERIFIED primaries).
69. Filippo Valsorda, "Claude Code can debug low-level cryptography" (2025-11-01) — https://words.filippo.io/claude-debugging/ — AI debugging evidence and caveats.
70. ComplexDiscovery summary of the NSA/CISA/ONCD 2026-12-02 releases — https://complexdiscovery.com/nsa-cisa-and-the-white-house-cyber-office-say-ai-firms-disclosed-discoveries-affecting-some-cryptography-in-use/ — NSA advisory summary and primary links (the NSA site returned 403 to my fetch).
71. Go Cryptography Principles — https://go.googlesource.com/proposal/+/master/design/cryptography-principles.md — Secure/Safe/Practical/Modern.
72. Tink, What is Tink? — https://developers.google.com/tink/what-is.md.txt — design goals.
73. pyca/cryptography hazmat primitives — https://cryptography.io/en/latest/hazmat/primitives/ — hazmat warning.
74. rustls README — https://github.com/rustls/rustls — provider model, API stability.
75. mlkem-native releases — https://github.com/pq-code-package/mlkem-native/releases — v2.1.0 (26 Nov), v2.0.0 breaking, v1.3 support to February 2027.
76. OWASP, "CycloneDX v1.6 Released" (2024-04-09) — https://owasp.org/blog/2024/04/09/CycloneDX-v1.6-Released — CBOM introduced in v1.6; ECMA-424 ratification (added by the fact-checker; search-confirmed).

## Verification log

Fact-check run 2026-12-04, using independent re-fetches of primary sources. Verdicts: **confirmed**, **corrected** (the text above has been edited), or **unverified** (left marked).

| # | Claim | Verdict | Source used |
|---|---|---|---|
| 1 | 15 CFR 742.15(b)(2): notification only for publicly available 5D002 source code with "non-standard cryptography"; send to crypt@bis.doc.gov and enc@nsa.gov | Confirmed | https://www.law.cornell.edu/cfr/text/15/742.15 |
| 2 | 86 FR 16482, effective 2021-03-29, eliminated notification except for non-standard crypto; "80% reduction" | Confirmed | https://www.govinfo.gov/content/pkg/FR-2021-03-29/html/2021-05481.htm |
| 3 | The BIS explainer still says source is excluded once notified under 742.15(b), with no non-standard qualifier; object-code rule; "merely because it incorporates or calls to publicly available open source code" | Confirmed | https://www.bis.gov/learn-support/encryption-controls/encryption-items-not-subject-to-ear |
| 4 | NIST Kyber licences: patent numbers (US 9,246,675; EP 2537284; FR 2956541; US 9,094,189), "place into abeyance", "as published by NIST", US-portfolio "only to the extent identical with parameters", broader French definition, Algo Consulting footnote | Confirmed (PDF text extracted locally). The name "Ding" for the US portfolio does not appear in the PDF | https://csrc.nist.gov/csrc/media/Projects/post-quantum-cryptography/documents/selected-algos-2022/nist-pqc-license-summary-and-excerpts.pdf |
| 5 | Go/Trail of Bits audit: 3 engineers for 1 month, 1 low and 5 informational findings, TLS/X.509 out of scope, TOB-GOCL-2 → CVE-2025-22866, "constant time anyway" | Confirmed | https://go.dev/blog/tob-crypto-audit |
| 6 | Trail of Bits index: Go crypto 2025-03 (12), liboqs 2025-04 (5), "Level of effort is in engineer-weeks", 2026 reviews | Confirmed | https://github.com/trailofbits/publications/blob/master/README.md |
| 7 | PQCA lifecycle: two TAC sponsors, ⅔ vote, Impact = ≥5 governing members with ≤⅓ per employer, audits "including their goals and results", Incubation → Impact jump allowed | Confirmed. Recommendation 6 corrected: the policy allows 2 of 5 from one employer, so 3 outside members suffice, not 4 | https://pqca.github.io/TAC/Processes/Project_Lifecycle.html |
| 8 | OSPS Baseline 2026-08-28, 8 families, control IDs and levels | Confirmed. VM-02.01 wording corrected (security contacts only, not "and CVD policy"). Earlier version dates unverified | https://baseline.openssf.org/versions/2026-08-28 |
| 9 | OpenSSF blog: the Baseline "does not replace certifications or audits" | Confirmed (2026-01-07) | https://openssf.org/blog/2026/01/07/your-guide-to-the-openssf-osps-baseline-for-more-secure-open-source-projects/ |
| 10 | Best Practices badge: ≤14-day response, 60-day medium+ rule, crypto_published, key length "through the year 2030" | Confirmed | https://www.bestpractices.dev/en/criteria/0 |
| 11 | SLSA v1.2 announced November 2025 (2025-11-24), adds Source Track, backwards compatible with v1.1 | Confirmed | https://slsa.dev/blog/2025/11/announce-slsa-v1.2 |
| 12 | CRA: manufacturer reporting from 2026-09-11; steward Art. 24(3) reporting from 2027-12-11 | Confirmed | https://digital-strategy.ec.europa.eu/en/policies/cra-reporting |
| 13 | GitHub is a CNA; reserving a CVE does not publish; cannot assign CVEs if another CNA covers the project | Confirmed | https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/about-repository-security-advisories |
| 14 | Go FIPS: CMVP #5247 (v1.0.0) and #5581 (v1.26.0), inprocess/certified, regulatory caveat | Confirmed | https://go.dev/doc/security/fips140 |
| 15 | mlkem-native v2.1.0 (26 Nov), v2.0.0 breaking, release/v1.3 supported "until February 2027 (inclusive)"; Apache-2.0/ISC/MIT; valgrind CT; timing-only scope; private reporting | Confirmed | https://github.com/pq-code-package/mlkem-native/releases ; https://raw.githubusercontent.com/pq-code-package/mlkem-native/main/README.md |
| 16 | RustCrypto ml-kem 0.3.4, rust-version 1.87, `Apache-2.0 OR MIT`, `default = ["alloc"]`, hazmat, "never been independently audited!", MSRV policy | Confirmed | https://raw.githubusercontent.com/RustCrypto/KEMs/master/ml-kem/Cargo.toml ; https://github.com/RustCrypto/KEMs/tree/master/ml-kem |
| 17 | X-Wing draft -11 described as an "individual, Informational CFRG draft" | Corrected. Published 2026-09-23, expires 2027-03-27, not an RFC; the datatracker shows the Independent Submission stream (ISE "Submission Received"), not a CFRG RG document | https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/ ; https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html |
| 18 | Kobeissi, ePrint 2026/192: 13 vulnerabilities (9 unverified, 4 verified), with the three ML-KEM examples | Confirmed | https://eprint.iacr.org/2026/192 |
| 19 | Cryspen response 2026-02-12, with the three quoted sentences | Confirmed (author Karthikeyan Bhargavan) | https://pereq.eu/blog/strengths-and-limitations/ |
| 20 | Symbolic Software Crucible quote and the 2026-11-30 PQ audit | Corrected (exact wording; the audit is of Massa Labs' library) | https://symbolic.software/tags/crucible/ |
| 21 | OSTIF $30k–$200k, 90+30-day disclosure, RfP to its network | Confirmed. The $143k→$71k and $74k-average figures were not re-checked (unverified) | https://ostif.org/get-an-audit/ |
| 22 | STF: not a prototype, >€50,000 threshold, audits "may also be included where necessary", invests globally | Confirmed | https://www.sovereign.tech/programs/fund |
| 23 | Sovereign Tech Standards pilot dates | Corrected: applications opened May 2026; pilot runs June 2026–June 2027 | https://www.sovereign.tech/programs |
| 24 | NLnet: €5k–€50k, 2027-01-03 12:00 CET deadline, European dimension, quote "Proposals must be made by humans, not AI" | Corrected quote: "Proposals and projects should be made by humans, not AI". GenAI-policy dates unverified (page body empty) | https://nlnet.nl/propose/ |
| 25 | Alpha-Omega budget over $7M; no public application; info@alpha-omega.dev | Confirmed | https://alpha-omega.dev/ |
| 26 | GCC AI policy wording | Partly corrected: the core quotes are confirmed, but "supporting human review, not replacing it" was not found; replaced with the page's exemptions. Page last modified 2026-07-29 | https://gcc.gnu.org/ai-policy.html |
| 27 | Kernel docs 7.4-rc5: no AI Signed-off-by, no Assisted-by on the page; The Register 2026-10-14 on deprecating the tag, with the Pinchart quote | Confirmed | https://docs.kernel.org/process/coding-assistants.html ; https://www.theregister.com/ai-and-ml/2026/10/14/linux-kernel-devs-drop_obligatory_confession_of_ai_tool_usage/5303140 |
| 28 | curl bounty end 2026-01-31; rate figures; "ban and publicly ridicule" | Corrected wording (the earlier rate was "north of 15%"; the drop started in 2025; a standing policy, not a threat) | https://daniel.haxx.se/blog/2026/01/26/the-end-of-the-curl-bug-bounty/ |
| 29 | AISLE: all 12 January 2026 OpenSSL CVEs; CVE-2025-15469 ML-DSA truncation (Low); OpenSSL CTO quote | Confirmed as AISLE's own claim. Now attributed to the vendor in the Summary | https://aisle.com/blog/aisle-discovered-12-out-of-12-openssl-vulnerabilities |
| 30 | OpenSSL page credits "Anthropic's OSS Scanner" on Moderate 2026 CVEs | Confirmed (two Moderate ECH CVEs seen) | https://openssl-library.org/news/vulnerabilities/ |
| 31 | CISA/NSA/ONCD 2026-12-02 quotes ("can solve some long-unsolved math problems", "affecting some cryptography") | Corrected: neither phrase is on the page; replaced with the exact wording. "an immediate and widespread threat to that cryptography" confirmed; EO 14412 confirmed | https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities |
| 32 | Valsorda 2025-11-01, Go ML-DSA, "well-scoped issue with failing tests", "threw the fix away", "mediocre" | Confirmed | https://words.filippo.io/claude-debugging/ |
| 33 | CycloneDX version that introduced CBOM | Resolved: v1.6 (2024-04-09), ECMA-424 | https://owasp.org/blog/2024/04/09/CycloneDX-v1.6-Released |
| 34 | CycloneDX CBOM page scope sentence and quantum-safe framing | Confirmed | https://cyclonedx.org/capabilities/cbom/ |
