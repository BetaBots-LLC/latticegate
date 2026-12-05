---
title: "G4: Masked and fault-hardened ML-KEM/ML-DSA software, attacks on masking, and the certification path for side-channel claims (state as of 2026-12-04)"
date: 2026-12-04
status: research
gap: "G4: physically hardened ML-KEM/ML-DSA software and how to evaluate or certify it"
supersedes: "report 04, open question 6"
---

All sources were accessed on 2026-12-04. Numbers in square brackets refer to [Sources](#sources). "(UNVERIFIED)" marks a claim I could not confirm from a primary source.

**Method note.** The shared web-search budget for the session ran out after nine searches in this pass. After that I fetched only primary URLs: ones the earlier searches returned, ones linked from fetched documents, or well-known canonical pages such as eprint IDs and GitHub repositories. eprint PDFs returned HTTP 403, so for papers other than 2025/276 the numbers come from the eprint abstract pages. For 2025/276 they come from the authors' CRYPTO 2025 slide deck. I extracted the NIST, JIL, ISO and survey PDFs locally with `pdftotext` and quote them verbatim. Everything I could not reach is listed under Open questions.

## Summary

- **No certification scheme will certify a "side-channel-resistant" claim for a software-only ML-KEM/ML-DSA library today.**
  - FIPS 140-3 treats non-invasive security as "N/A by default as there are currently no requirements in SP 800-140F" (CMVP Management Manual v2.8, 2026-11-20) [27].
  - SP 800-140F Rev. 1 has been an initial public draft since August 2021. Its latest planning note (2025-01-21) says only that NIST "continues to develop" it [29].
  - Any masking claim can only enter through ISO/IEC 19790 §7.12 "Mitigation of other attacks" (IG 12.A). There, the lab verifies the mechanisms "upon inspection of the modules design and documentation" [28].
- **Common Criteria (JIL/EUCC) is the only route to a high-assurance side-channel verdict, and it rates a product, not a library.**
  - The JIL attack-potential table maps "31 and above" points to "High" [34].
  - Its benchmark effort for AVA_VAN.5 testing of a new IC is "about 3 man months" [34].
  - JIL v3.2.1 (February 2024) does not mention lattice or post-quantum attacks once [34].
  - BSI's AIS 46 set has guides for RSA/DSA/DH, ECC and ML-based attacks, but none for PQC [36].
- **ISO/IEC 17825:2024 (2nd edition, 2024-01) is the TVLA-style standard, and it limits its own claims.** It says its assurance is "low to medium" and that "Level high is not reachable due to the closed-box approach". It also says closed-box testing does not account for countermeasures "such as random masking" [31]. Statistical critiques apply to the method: the 2016 edition [32] and repeated-look t-tests in 2026 [20].
- **Open-source masked ML-KEM on Cortex-M4 has existed since 2021–2022, but the code is frozen.**
  - Overhead is about 3.5–4.2× (first-order masked decaps: 3.1M cycles [6], 2,978,441 cycles [7], versus 707,827 cycles unprotected in today's pqm4 [22]).
  - The open code (mkm4, Bronchain–Cassiers arbitrary-order) is research-grade and named "Kyber" (mkm4 shows only Kyber768) [8][9].
  - pqm4 itself has no masked variants and will be archived "in or after January 2027" [21].
- **Masked ML-DSA is roughly an order of magnitude slower than unmasked.**
  - The 2025 CRYPTO paper reports 39.1M cycles for masked signing, rising to 52.0M with its countermeasure [3]. pqm4's unmasked ML-DSA-44 signs in 3.94M cycles (m4f) [22]. The ratio is my computation, and the parameter set of the masked port is not stated [3].
  - The only open high-order masked ML-DSA C code comes from Coron et al. (TCHES 2023/2024) [4].
- **Since 2025, attacks on masked lattice code have kept beating "provably secure in the probing model".**
  - Masked ML-DSA: first-order key recovery from 250–300 signatures, and second-order from 700, on Cortex-M3/M4 [3].
  - Masked Keccak inside ML-KEM decaps: plaintext-checking oracles up to 7 shares from about 50 executions (TCHES 2026) [12].
  - Encode-step lattice attacks on ML-KEM key generation (LightSec 2026) [39].
  - Template attacks broke a published fine-shuffling countermeasure (AFRICACRYPT 2026) [14].
  - Older but still relevant: deep learning against 5th-order masked Kyber [10], and fault plus side-channel analysis that defeats masking plus shuffling from one trace [11].
- **The certified PQC side-channel products that exist are hardware secure elements.**
  - Infineon TEGRION: ML-KEM, CC EAL6 from BSI, announced 2025-01-23 [38].
  - SEALSQ QS7001: CC EAL5+, in the "final phase" before ANSSI issues the certificate [39].
  - Caliptra's open Adams Bridge IP publishes TVLA results, but explicitly says it "is not formally proven to be secure under the robust probing model" [26].
- **Recommendation.** Do not write masked arithmetic for the server/browser core in v1. Treat "hardened" as a separate embedded research track with a published, reproducible evaluation harness. Never market it as "certified side-channel resistant". The only certifiable claims are FIPS 140-3 §7.12 documentation claims and a composite CC evaluation on top of a certified chip [27][28][34].

---

## 1. Open-source masked and fault-hardened ML-KEM/ML-DSA: what exists and what it costs

### 1.1 ML-KEM / Kyber masking line (Bos et al. onward)

| Work | Order | Platform | Cost | Evaluation | Code status |
|---|---|---|---|---|---|
| Bos, Gourjon, Renes, Schneider, van Vredendaal, "Masking Kyber: First- and Higher-Order Implementations", TCHES 2021 (ePrint 2021/483, revised 2021-08-02) [6] | 1st, 2nd, 3rd | Cortex-M0+, Cortex-M4F | First-order decaps "3.1 million cycles on the Cortex-M4F", about 3.5× over pqm4 | 100,000-trace test on M0+; scVerif mechanised proof in a fine-grained leakage model | Not stated on the abstract page (UNVERIFIED) |
| Heinz, Kannwischer, Land, Pöppelmann, Schwabe, Sprenkels, "First-Order Masked Kyber on ARM Cortex-M4" (ePrint 2022/058, revised 2023-12-11) [7] | 1st | Cortex-M4 (STM32F4 Discovery) | Kyber768 decaps **2,978,441 cycles** "including randomness generation" | t-test with 100,000 traces | "first liberally-licensed open-source" masked Kyber on M4. Repo `masked-kyber-m4/mkm4`: 11 commits; only the `crypto_kem/kyber768/m4` path is visible; never says "ML-KEM" [8] |
| Bronchain, Cassiers, "Bitslicing Arithmetic/Boolean Masking Conversions..." (ePrint 2022/158, TCHES 2022) [9] | Arbitrary | Cortex-M4 | Gadgets up to 25× faster. Kyber768 1.8× faster than the earlier-gadget version. "masked Keccak-f[1600] permutation is the main bottleneck" | — | Called the "first open-source embedded implementations" at arbitrary order (Kyber768, Saber) [9] |
| Ait Manssour, Ben El Haj Soulami, Duquesne, Fumaroli (Valeo / Rennes), AFRICACRYPT 2026 (ePrint 2026/934, 2026-05-11) [14] | 1st (masked fine-shuffling of the NTT) | Cortex-M4; attack on STM32F303 | About **25%** on full ML-KEM-768 decaps, versus 51% for the earlier bitwise fine-shuffling | Template attack breaks the earlier fine-shuffling scheme | Not stated |
| Buschkowski, Höher, Sasdrich, Güneysu (RUB), "A Billion Hard CRYSTALS" (ePrint 2026/1265, revised 2026-10-16) [16] | Arbitrary (hardware) | FPGA / NanGate45 | 54.1 kGE unmasked versus **125.4 kGE first-order** ML-KEM decaps core | FPGA TVLA with **10 million traces per order** at 1st and 2nd order | Built on the open-source HADES framework; no repo URL on the page |

**Current baseline for overhead.** Today's pqm4 lists ML-KEM-768 `m4fspeed` decaps at 707,827 cycles [22]. Against that, Heinz et al.'s 2.98M cycles is about **4.2×** (my arithmetic; the two figures come from different pqm4 eras). Bos et al. report 3.5× against their own baseline [6].

> [!warning] pqm4 is being archived and has no masked code
> The pqm4 README says: "pqm4 is no longer under active maintenance and we plan to archive it as read-only in or after January 2027", and "Please open any remaining pull requests by 30 November 2026." It points to the PQ Code Package (mlkem-native, mldsa-native) "for maintained implementations of standardized PQC that also cater to embedded use cases". Its only side-channel note concerns AES cache leakage; it does not mention masking [21].
>
> The maintained successors exclude physical attacks by design. mlkem-native and mldsa-native "target resistance against timing side-channels only". Power/EM and fault injection are "currently out of scope" [23][24].
>
> **Net effect: as of 2026-12-04, no maintained open-source FIPS 203/204 implementation offers a masked build.**

### 1.2 ML-DSA masking line

- **Azouaoui et al.** (NXP and UCLouvain), "Protecting Dilithium against Leakage: Revisited Sensitivity Analysis and Improved Implementations", TCHES 2023.4 (ePrint 2022/1406) [5].
  - The paper classifies which intermediates need protection and improves the conversion gadgets.
  - It states that "the randomized version of Dilithium can lead to significantly more efficient implementations" than the deterministic one [5].
  - The CRYPTO 2025 authors call it a "**Closed source** masked Dilithium" (slide 5, [3]).
- **Coron, Gérard, Lepoint, Trannoy, Zeitoun.** "Improved Gadgets for the High-Order Masking of Dilithium" appeared in TCHES 2023.4. "Improved High-Order Masked Generation of Masking Vector and Rejection Sampling in Dilithium" (ePrint 2024/1149) appeared in TCHES 2024 [4].
  - The gadgets are proven in the ISW t-probing model.
  - They come with "an open-source C implementation within a fully masked Dilithium implementation" [4].
  - This is the code the CRYPTO 2025 attack paper ported to Cortex-M3/M4 ("Ported implementation from [Cor+24]", slide 13 [3]).
- **Cost.** The CRYPTO 2025 countermeasure table (slide 23 [3]), verbatim:

| | Total signing (cycles) | masked_sample_y | seed_y |
|---|---|---|---|
| Original | 39,118,662.27 | 5,488,094 (14.02%) | 175,083 (0.44%) |
| With countermeasure | 52,031,577.69 | 17,779,727 (34.17%) | 701,690 (1.35%) |

  - For comparison, unprotected pqm4 `m4f` signing takes 3,943,121 cycles for ML-DSA-44 and 6,193,171 for ML-DSA-65 [22]. Masked signing is therefore roughly 6–13× slower, depending on which parameter set the port used. The slides do not state it (UNVERIFIED), and the code is generic C, not M4-optimised.
  - The abstract says the countermeasure "adds very little overhead" [2]. In the slide table, though, total signing time rises by **about 33%**. The countermeasure is cheap relative to a full masked implementation, but it is not free.
- **2026 hardware/software.** Coppa and Napoli (ePrint 2026/2933, 2026-11-18) use random-delay insertion in a Zynq accelerator. They report protected signing at 42.80 ms versus 40.64 ms unprotected software, and say TVLA was used [15]. Random delays are a hiding measure, not masking.

### 1.3 Open hardware: Caliptra Adams Bridge

- **Scope and licence.** Adams Bridge (CHIPS Alliance; Apache-2.0) is a "Post-Quantum Cryptography IP Core (ML-DSA and ML-KEM)". It targets ML-DSA-87 and ML-KEM-1024. The guide was last updated 2026-11-09 [25].
- **What is protected.** Its SCA document says masking covers point-wise multiplication and the first INTT stage, and shuffling covers the NTT, point-wise add/sub and the norm check. "Version 1.0 does not employ masking countermeasures for the A·y operation" [26].
- **TVLA setup.** Fixed-vs-random first-order Welch t-test with |t| ≥ 4.5, on a CW310 Bergen (Kintex K410T) at 10 MHz, captured with a PicoScope 6428E-D [26].
- **TVLA results.** Unprotected ML-DSA PWM leaks from about 5K traces and unprotected ML-KEM PWM from about 21K. "Masked + Shuffled builds withstand 1M traces (first order)". ML-DSA shows "minor excursions" (4.5 < |t| < 5.5) from about 275K traces [26].
- **Caveat.** The masking "is not formally proven to be secure under the robust probing model" [26].
- **Why it matters.** This is the best public template for *how to publish* an SCA evaluation of an open PQC implementation.

### 1.4 Fault hardening: the state of open code

- No maintained open-source ML-KEM/ML-DSA software claims fault resistance. mlkem-native and mldsa-native put it out of scope [23][24], and pqm4 says nothing about it [21].
- The fault attack catalogue, and the gap between verify-after-sign and nonce-weakening faults, is covered in report 04 §1.6. It is not repeated here.
- **New relevance.** Combined fault and side-channel attacks defeat stacked software countermeasures. Jendral, Ngo, Wang and Dubrova (HOST 2024; ePrint 2023/1587) use a voltage glitch to bypass shuffling. They then recover the ML-KEM message from a single trace of a masked and shuffled Kyber: success 0.122 without enumeration and 0.887 with 32 enumerated bits [11].
- **Conclusion.** Software fault hardening only means something against a stated fault model and a stated attack budget.

## 2. Attacks on masked implementations, 2025–2026 (plus the key 2022–2024 precursors)

| Date | Attack | Target | Data needed | Implication |
|---|---|---|---|---|
| 2025-02-18 (CRYPTO 2025; ePrint 2025/276, revised 2025-06-04) | Hermelink, Ning, Petri (MPI-SP), "Finding and Protecting the Weakest Link – On Side-Channel Attacks on y in Masked ML-DSA" [2][3] | Coron et al. masked ML-DSA ported to Cortex-M3/M4; Boolean shares of y | **1st order:** LSBs of y with 250 signatures (σ=12); HW(y) with 300 signatures (σ=4.74). **2nd order:** HW(m) with 700 signatures (σ≈1.5–1.65) (slide 14) | First-order leakage occurred in a "provably" masked implementation "due to compiler optimization, unexpected microarchitectural effects" (slide 21). Boolean masking of y "leaks more for all orders" (slide 15). The countermeasure "mitigates the attacks with the highest noise tolerance" [2] |
| May 2025 (EUROCRYPT 2025) | Hermelink et al., "A Generic Framework for Side-Channel Attacks Against LWE-Based Cryptosystems", DOI 10.1007/978-3-031-91101-9_1 (cited as open source in [3]) | Any LWE scheme; belief propagation | — | A reusable, **open-source attacker** the project should run against its own builds |
| 2026-04-20 (TCHES 2026; ePrint 2026/777, revised 2026-10-01) | Balon, Cassiers, Schoenauen, Standaert, "How Strong is the FO-Calypse, Really?" [12] | **Three open-source masked Keccak implementations** used in ML-KEM decaps re-encryption; Cortex-M4 | Profiled plaintext-checking oracles "up to 7 shares" from about **50 ML-KEM executions** | The authors conclude high security levels on such platforms "will be costly". Masking Keccak is the binding constraint. Shares the bottleneck identified by Bronchain–Cassiers [9] |
| 2026-05 (AFRICACRYPT 2026; ePrint 2026/934) | Ait Manssour et al. [14] | Bitwise fine-shuffling of the NTT (Ravi et al.) | Template attack aggregating 16 bitwise ANDs | Hiding-only countermeasures for the NTT get broken. Their replacement is a masked variant |
| 2026-09-01 (ePrint 2026/1851) | Magazin, Abdellatif (Ledger), open EM dataset [13] | Reference, pqm4, and **first-order masked mkm4** on STM32F407 (near-field EM) | 200k traces per implementation; both shares released for mkm4 | The first public EM dataset with *share-wise* masked ML-KEM traces. It is the obvious regression corpus |
| 2026-10-11 (LightSec 2026, CHES-affiliated) | SEALSQ, "Cross-information lattice attack on ML-KEM" [39] | ML-KEM **key generation encoding step** | Not stated | Key generation is also a target, not just decaps or signing. The blog does not say whether the target was masked |
| 2022-12 (ePrint 2022/1713) | Dubrova, Ngo, Gärtner, "Breaking a Fifth-Order Masked Implementation of CRYSTALS-Kyber by Copy-Paste" [10] | Masked Kyber up to order 5, Cortex-M4 | Deep learning with "recursive learning"; message bits recovered with >99% probability | Higher order alone does not save software on a noisy-but-not-noisy-enough MCU |
| 2023-10 (HOST 2024; ePrint 2023/1587) | Jendral et al. [11] | Masked and shuffled Kyber | One trace plus a voltage fault | Fault and SCA combined |

**Other context.**
- Dobias et al.'s SoK (ePrint 2025/1222) and Olaluwe et al. (ePrint 2025/1754) frame deep learning as working "even in the presence of countermeasures like masking and desynchronization". Neither abstract quantifies this [18][19].
- A search-result excerpt attributed to the SoK [18] says masking is "less efficient against single-trace attacks". The abstract page does not contain the sentence, and the PDF returned 403 (UNVERIFIED).

> [!warning] What "masked" means in 2026
> Every masked ML-DSA attack above was demonstrated on code with probing-model proofs [3][4]. The leaks came from compiler and micro-architectural effects that the proof model does not capture [3]. Adams Bridge's own document likewise disclaims robust-probing proofs [26].
>
> A masked build therefore earns a claim **only for a stated binary, compiler, core and noise level**. It never earns one for the source code.

## 3. Which evaluation methodologies a certification body would accept

### 3.1 FIPS 140-3 (CMVP): non-invasive security is currently empty

- **Default is N/A.** CMVP Management Manual **v2.8, dated 2026-11-20**, lines 2523–2525: "Section 6.8, Non-invasive security is N/A by default as there are currently no requirements in SP 800-140F. Any claims for non-invasive will be identified under Section 6.12." [27]
- **SP 800-140F displaces ISO Annex F.** The manual states: "NIST SP 800-140F replaces the approved non-invasive attack mitigation test metric requirements of ISO/IEC 19790:2012 Annex F... This document supersedes ISO/IEC 19790:2012 Annex F and ISO/IEC 24759:2017 paragraph 6.18" [27].
- **The Implementation Guidance agrees.** IG (last update **2026-12-03**): "The requirements of ISO/IEC 19790:2012 section 7.8 Non-invasive security are non-applicable until defined in SP 800-140F" [28].
- **IG 12.A** (unchanged since 2021-05-04) gives the only route. If a module was "purposely designed, built and publicly documented to mitigate one or more specific attacks", AS12.01–AS12.04 apply. The lab verifies the mitigations "upon inspection of the modules design and documentation (both proprietary and public)". Additional comment: "Until requirements of SP 800-140F are defined, non-invasive mechanisms fall under ISO/IEC 19790:2012 Section 7.12 Mitigation of other attacks." [28]
  - In other words, a masked library can *document* masking in its Security Policy, and the lab checks that the documentation matches the design.
  - No leakage-test pass/fail metric is applied.
- **SP 800-140F status.**
  - The final original was published March 2020 (search result, [30]).
  - **Rev. 1 has been an initial public draft since August 2021**. Comments closed 2021-09-20.
  - The planning note dated 2025-01-21 says NIST "continues to develop this publication" [29].
  - The Rev. 1 landing page does not mention ISO/IEC 17825 [29].
- **ISO/IEC 19790:2025.**
  - The IG cites "ISO/IEC 19790:2025 AS04.46" in an unrelated IG, so the 2025 edition exists [28].
  - The CMVP still tests against the 2012 edition and ISO/IEC 24759:2017 [27][28].
  - A secondary search result gave 2025-02-26 as the publication date and said FIPS 140-3 still did not reference it as of 2026-11-20. I could not reach iso.org (HTTP 403) to confirm the date or whether §7.8 changed (UNVERIFIED).
- **Software modules.** The manual says §7.7 Physical Security "must be designated as N/A if the cryptographic module is a software-only module" [27]. Non-invasive security is also N/A by default, so **a software library gets no FIPS 140-3 credit for masking at any level**. The most it gets is the §7.12 documentation entry.
- **Fees (NIST cost recovery, effective 2026-01-01).** A full submission costs **$16,000 (SL1), $17,000 (SL2), $17,500 (SL3), $19,000 (SL4)**. CCCS charges nothing [37][27]. Lab fees come on top and are not public.

### 3.2 ISO/IEC 17825:2024 (the TVLA-style standard)

- **Edition.** 2nd edition, **2024-01**, replacing 17825:2016 [31].
- **Scope, verbatim:** "specifies the non-invasive attack mitigation test metrics for determining conformance to the requirements specified in ISO/IEC 19790:2012 for security levels 3 and 4". It is to be used "in conjunction with ISO/IEC 24759:2017". The approach is "an efficient 'push-button' approach... repeatable and have moderate costs" [31].
- **Self-declared limits (Introduction), verbatim:**
  - "The level of assurance that can be reached with the methodology in this document is a 'controlled' level of 'reasonable' confidence level, which is the level low to medium. **Level high is not reachable due to the closed-box approach.**"
  - "Closed-box testing limits this methodology to exclusively test for leakage that does not account for specific features of a given algorithm's implementation (e.g. ... countermeasures, such as **random masking** ...)."
  - "More sophisticated attacks can be applied and succeed... for example the attacks that are particular to asymmetric ciphers (see 9.2)." [31]
- **Structure.**
  - §7.3 covers TA, SPA/SEMA and DPA/DEMA leakage analysis.
  - §9 covers "ASCA on asymmetric cryptography", including micro-architectural timing.
  - Annex A (normative) gives the pass/fail metrics. Annex D lists "Emerging attacks". Annex F covers a chosen-input method [31].
  - The publicly visible front matter does not mention lattice, PQC, Kyber or ML-KEM. I could not read the body of §9 or Annex D to check for PQC-specific content (UNVERIFIED).
- **Known methodological weaknesses.**
  - Whitnall and Oswald (ASIACRYPT 2019; ePrint 2019/1013) found "grave issues in the standard and its adaptation of the original TVLA guidelines" in the 2016 edition [32].
  - The Welch t-test methodology itself comes from Schneider and Moradi (CHES 2015; ePrint 2015/207), including higher-order and multivariate variants [33].
  - In 2026, Feretzakis and Papaspyridis (arXiv 2609.33597, 2026-09-27) showed that repeated-look |t| > 4.5 screening on ML-KEM EM traces gave false alarms in **2.7–12.9% of null replicates**, versus 0.0–4.7% for terminal-only screening. They propose anytime-valid e-process tests [20].
- **What it implies for the project.** A TVLA pass is evidence of no *first-order, closed-box, fixed-vs-random* leakage at N traces. It is not evidence of security against profiled or SASCA attacks. Those attacks are the ones that broke masked ML-DSA and masked Keccak [3][12].

### 3.3 Common Criteria / JIL / EUCC attack-potential rating

- **JIL "Application of Attack Potential to Smartcards and Similar Devices", v3.2.1, February 2024** [34]:
  - **Two-phase scoring.** "final attack potential = identification + exploitation". The table: 0–15 no rating, 16–20 Basic, 21–24 Enhanced-Basic, 25–30 Moderate, **31 and above High** (Table 14).
  - **Equipment classes.** Standard up to €10K, Specialized €10K–200K, Bespoke over €200K (Table 9). The cost is "only the purchasing market price of each equipment". A ChipWhisperer-class bench is "Standard". That is a problem for any implementation whose security depends on the attacker lacking a scope.
  - **Profiled and ML attacks.** For "template attacks, supervised machine learning or supervised deep learning approaches it is necessary to possess a sample where the secret information... can be set to arbitrary values or is known" (§113). Open samples matter. For an **open-source library, the attacker always has an open sample**, so the "Knowledge of TOE" and "Open samples" factors are minimised.
  - **Workload.** "evaluation testing from scratch for a new IC should take about **3 man months**". Composite evaluations on a certified IC take "1-3 man months" (§4).
  - **PQC coverage.** A text search of v3.2.1 finds **zero** occurrences of "lattice", "quantum", "Kyber" or "Dilithium" [34]. There is no PQC-specific rating guidance in the public JIL.
- **EUCC.** ENISA's "EUCC state-of-the-art document: attack potential to smart cards", v2 (February 2025), is based on the JIL document. I saw it only as a search result and could not open it (UNVERIFIED) [35].
- **BSI AIS 46.** BSI's side-channel page lists four documents: "Basics of Evaluating Side-Channel and Fault Attack Resistance", an RSA/DSA/DH guide (V2024-01), an ECC guide, and a guide on ML-based side-channel attacks [36]. **None covers lattice or PQC**. Searches for a PQC addendum found nothing [36].
- **What has been certified.**
  - Infineon TEGRION (Integrity Guard 32, 28 nm) with ML-KEM: "evaluated and certified by the German BSI under the German Certification scheme" at **CC EAL6**, announced **2025-01-23**. The BSI is quoted as stressing "resistance against classic attacks, like fault attacks" [38]. The press text names no AVA_VAN augmentation (UNVERIFIED that it is AVA_VAN.5, though EAL6 normally includes it).
  - SEALSQ QS7001 V1 (RISC-V secure element with ML-KEM and ML-DSA): CC EAL5+. SERMA ran the evaluation, and the product is in the "final phase" before ANSSI issues the certificate (blog, October 2026) [39].
  - **Both are hardware TOEs. No software-only PQC library has a CC certificate with a vulnerability analysis at AVA_VAN.5 that I could find.**

### 3.4 What a lab would actually accept for a PQC software claim (synthesis)

| Claim the project might make | Accepting authority | Method | Feasible for an OSS library? |
|---|---|---|---|
| "Constant-time on x86-64/aarch64" | None formally. FIPS 140-3 §7.12 documentation only | Binary-level CT tools, dudect-style timing tests (report 04) | Yes, and this is the core v1 claim |
| "First-order masked; no TVLA leakage at N traces on target T" | FIPS 140-3 §7.12 (documentation check) [28]; ISO/IEC 17825 at SL3/4 only once SP 800-140F adopts it, and it hasn't [27][29] | ISO/IEC 17825 Annex A metrics, plus a published dataset | Yes as a *published research artefact*. Not certifiable on its own |
| "Resists attackers with High attack potential" | CC (BSI, ANSSI, EUCC) via JIL [34] | Lab vulnerability analysis and penetration testing (AVA_VAN.5), including profiled and DL attacks | Only as a component of a vendor's hardware TOE (composite evaluation) |
| "Fault-resistant" | CC / JIL (fault injection is rated like SCA) [34]; FIPS 140-3 has no fault-test metric | Glitch, EM-FI and laser campaigns | Not for a portable library |

## 4. Lab cost and typical targets

- **Targets used in the 2025–2026 literature.**
  - STM32F407 Cortex-M4 for the EM dataset [13], and the STM32F4 Discovery for mkm4 [8].
  - Cortex-M3 and M4 for the masked ML-DSA attacks [3], STM32F303 for the fine-shuffling attack [14], and Cortex-M4 for masked Keccak [12].
  - CW310 Kintex FPGA for Adams Bridge [26].
  - pqm4's supported boards are all Cortex-M4: nucleo-l4r5zi (default), stm32f4discovery, nucleo-l476rg, cw308t-stm32f3, and mps2-an386 under QEMU [21].
  - mldsa-native ships an RV32IM backend, and both PQ Code Package libraries have an experimental Armv8.1-M (Helium) backend [23][24].
  - I found **no published masked ML-KEM/ML-DSA results on Cortex-M33 or on RISC-V MCUs** in this pass (UNVERIFIED that none exist).
- **Capture hardware.**
  - NewAE currently sells ChipWhisperer Husky (200 MS/s, 12-bit, Artix A35) and HuskyPlus (250 MS/s, Artix-7 A100T); prices are not shown [40].
  - NewAE's legacy docs list CW308 targets including STM32F and FE310 (RISC-V); no Cortex-M33 target is listed [41].
  - Under JIL, any bench costing up to €10K is "Standard" equipment [34]. I could not confirm current Husky or target prices (UNVERIFIED). Order of magnitude: a few thousand dollars for a scope, targets and probe. Adams Bridge used a PicoScope 6428E-D, a high-end scope [26].
- **Trace budgets.**
  - Academic first-order validation uses 100K traces [6][7]. Adams Bridge used 1M [26] and RUB 10M per order on FPGA [16].
  - Attacks on masked code needed only 250–700 signatures [3] or about 50 decapsulations [12]. This is why TVLA trace counts and attack data needs should not be conflated.
- **Third-party cost anchors.**
  - CMVP full-submission fee $16K–$19K [37], plus lab fees that are not published.
  - JIL AVA_VAN.5 testing of a new IC takes about 3 person-months [34]. At typical European lab day rates (UNVERIFIED; no primary source), that alone is in the low-to-mid six figures (€). A full CC evaluation, with ADV, ALC and site audits, costs more.
  - These are product-certification costs for a vendor's chip. They are not costs an OSS project would pay to "certify a library".

## 5. Mapping the founder's 2023 survey taxonomy to 2026 countermeasures

Shaller, Zamir and Nojoumian, "Roadmap of post-quantum cryptography standardization: Side-channel attacks and countermeasures", *Information and Computation* 295 (Part B), article 105112, DOI 10.1016/j.ic.2023.105112, dated 2023-12-01, NSF award 1801341 [1].
- **Attack classes (§2.2).** Power, timing, fault, electromagnetic, optical and acoustic.
- **Countermeasure families (§2.3).** "Masking, hiding, or randomizing".
- **Per-scheme tables.** Table 6 covers CRYSTALS-Kyber and Table 8 covers CRYSTALS-Dilithium [1].

| Survey entry (Table 6 / Table 8) | Survey's countermeasure | 2026 status | 2026 recommendation for this project |
|---|---|---|---|
| Kyber: single-trace NTT attack (Pessl–Primas 2019 [106 in survey]) | "Masking, Blinding, and Shuffling are recommended." | Shuffling-only NTT countermeasures keep being broken by template attacks. A masked fine-shuffle costs about 25% on decaps [14]. Masking alone does not stop single-trace SASCA (the survey's own Table 5, NTRU single-trace row: "Masking is not suﬃcient enough against SPA"; Table 8 says the same of the Dilithium NTT attack [1]) | Embedded profile: masked plus shuffled NTT. Evaluate with an open SASCA framework [3], not just TVLA |
| Kyber: fault on the nonce byte in Sample (Ravi et al. 2019 [105]) | Separate seeds for s and e; fault synchronisation | Still valid. FIPS 203 derives s and e from one seed with distinct nonces | Redundant nonce counters and checks (report 04). Do not claim fault resistance on general-purpose CPUs |
| Kyber: fault countermeasures for error samplers (Howe et al. 2019 [107]) | Repetition counting / mean–variance / χ² health tests on sampler output | Cheap and still applicable to CBD sampling | Offer as an optional "sampler health test" in the hardened embedded profile |
| Kyber/SABER: side-channel and fault on message decoding (Ravi et al., "Drop by drop" [103]) | "Random shuffling, less frequent updates and use of vectorized instructions" | Grown into the plaintext-checking-oracle line. Now works against **masked Keccak up to 7 shares with about 50 executions** [12]; clangover-type leaks (report 04) | Masked decoding and re-encryption must include a **masked Keccak**, which is the dominant cost [9][12] |
| Kyber/SABER: single-trace attack on message encoding (Sim et al. 2020 [101]) | "Shuffling and masking should help" | Encoding steps are still targets. Key generation encoding was attacked at LightSec 2026 [39] | Mask the encode/decode paths in keygen too, not only decaps |
| Dilithium: side-channel-assisted forgery (Ravi et al. 2018 [114]) | "better methods of protecting the secret key" | Masked ML-DSA exists [4][5], but y is the weak link: 250–700 signatures [3] | Use the [3] countermeasure (about 33% extra signing time [3]). Prefer arithmetic masking of y over Boolean where the analysis supports it [3] |
| Dilithium: single-trace NTT attack (Kim et al. [112]) | "New countermeasures need to be researched" | Partly answered by masked plus shuffled NTT in hardware [26]. Software evidence on M4 is still thin | Same as Kyber NTT row |
| Dilithium: CPA on polynomial multiplication (Fournaris et al. 2020 [113]) | (not stated) | Adams Bridge PWM leaks from about 5K traces unprotected and passes to 1M traces masked and shuffled (first order) [26] | Mask PWM; publish TVLA |
| Dilithium: loop-abort and zeroing faults (Espitau et al.; Bindel et al. [110][111]) | Check y ≠ 0 and similar zero checks | Still valid. 2024–2025 faults (skipped seed, skipped rejection) also produce *valid* signatures (report 04 §1.6) | Zero and weight checks on y, double-checked loop counters, hedged signing by default |

**What the survey anticipated that 2026 has confirmed.**
- Its Dilithium row says "New countermeasures need to be researched". That research has now arrived [3][4].
- Its Kyber single-trace row recommends masking plus shuffling. The 2026 literature shows those must be **jointly** designed: masked fine-shuffling [14], and masked plus shuffled hardware [26].
- The survey did not cover deep-learning profiling [10][19], the PC-oracle generalisation to masked Keccak [12], or combined fault-plus-SCA [11]. A follow-up paper by the founder that maps those three onto this taxonomy would make a credible "v2 roadmap" publication.

## Implications for the project

1. **Settle the 04-versus-09/11 conflict in favour of 09/11 for v1.**
   - Write no new arithmetic for server or browser builds. Wrap mlkem-native/mldsa-native or another audited core.
   - There is no certification upside to first-party masked Rust on application processors. FIPS 140-3 gives software no non-invasive credit [27][28].
   - Masking on out-of-order x86 and aarch64 cores with compilers in the loop is exactly where "provable" masking leaked [3].
2. **Make the side-channel differentiator an *evaluation* product, not an *implementation* claim.**
   - Ship `pqc-sca-lab`, an open, reproducible harness. It covers ChipWhisperer capture scripts for STM32F4 (Cortex-M4) and one RISC-V target [41], ISO/IEC 17825-style fixed-vs-random TVLA [31][33] with an anytime-valid variant [20], the open Hermelink et al. SASCA framework [3], and replay against the Ledger 2026/1851 dataset [13].
   - Publish results for mlkem-native/mldsa-native embedded builds. Nobody does this today; both libraries put power/EM out of scope [23][24].
3. **If a first-party hardened core is built (v2+), make it embedded-only and start from existing proven gadgets.**
   - Base ML-DSA on Coron et al.'s open high-order C [4] plus the CRYPTO 2025 y-countermeasure [2][3]. Base ML-KEM on Bronchain–Cassiers arbitrary-order bitsliced gadgets [9] or mkm4 [8], updated to FIPS 203.
   - Budget **about 4× for first-order ML-KEM decaps** [6][7][22] and **about 10× for masked ML-DSA signing** [3][22]. Treat the masked Keccak as the main cost and risk [9][12].
4. **Never use the words "side-channel resistant" or "certified" without a qualifier.**
   - Phrase claims like: "first-order masked; no |t|>4.5 leakage at 1M fixed-vs-random traces on STM32F407 @ X MHz, binary hash H, compiler C; SASCA (framework [3]) with N profiling traces failed/succeeded".
   - This follows Adams Bridge's publication style [26] and ISO/IEC 17825's own disclaimer that high assurance is "not reachable" [31].
5. **Write the FIPS 140-3 Security Policy so downstream vendors can claim §7.12.** Document the masking design per IG 12.A: attacks mitigated, mechanism and limits [28]. That is the only FIPS path, and it is a documentation exercise.
6. **Target CC through partners, not alone.** Offer the hardened embedded profile as a component for a vendor's composite evaluation on a certified secure element. JIL budgets 1–3 person-months of composite VAN.5 testing [34]. The OSS project supplies the design evidence and the leakage data; the vendor pays the lab.
7. **Threat-model scope (decision e).** For server, browser and WASM builds, claim timing only, as report 04 already says. For embedded hardened builds, claim a stated masking order against a stated noise level and stated trace budgets. Say explicitly that profiled and DL attacks with open samples are in scope for attackers [34] and that no fault resistance is claimed beyond listed checks.
8. **Audit scope (decision b).**
   - Split the audit. A code audit of the core covers CT and FIPS input validation.
   - A separate **SCA evaluation** by a lab of the embedded profile covers TVLA plus profiled attacks. JIL treats profiled and DL attacks as standard methodology [34], and ISO 17825 alone does not cover masking-specific attacks [31].
9. **Track three dates.**
   - pqm4 archive "in or after January 2027". Move benchmarking to PQ Code Package plus your own harness [21].
   - Any SP 800-140F Rev. 1 final [29].
   - FIPS 140-3 adoption of ISO/IEC 19790:2025 [27][28].
10. **Publish the founder's taxonomy update.** A 2027 "roadmap v2" paper mapping the 2023 survey rows to the 2025–2026 attacks and countermeasures in §5 builds the credibility the project's positioning depends on [1].

## Open questions

1. **Which masked ML-DSA parameter set and core produced the 39.1M / 52.0M-cycle figures?** I could not open the full text of ePrint 2025/276 (HTTP 403). The slides do not state it [3].
2. **Which three open-source masked Keccak implementations did Balon et al. break, and does their 7-share result transfer to Cortex-M33?** The abstract page does not name them [12].
3. **ISO/IEC 19790:2025: what changed in §7.8/§7.12, and has NIST announced a FIPS 140-3 transition to it?** iso.org returned 403, and only a secondary search result gave the 2025-02-26 date.
4. **Does a BSI/JHAS PQC side-channel rating guide or AIS 46 lattice addendum exist in draft?** None is public on the BSI page [36]. JHAS working documents are not public.
5. **Is there any public masked ML-KEM/ML-DSA result on Cortex-M33 (TrustZone-M) or RISC-V MCUs, and any masked implementation in Rust?** None was found before the search budget ran out.
6. **What do commercial SCA labs (e.g., Riscure/Keysight, SERMA, eShard, Brightsight) charge for a PQC TVLA-plus-profiled campaign on a single MCU target?** No primary pricing was found, so the cost range in §4 is an estimate.

## Sources

1. Shaller, Zamir, Nojoumian, "Roadmap of post-quantum cryptography standardization: Side-channel attacks and countermeasures", Information and Computation 295 (2023) 105112 — https://par.nsf.gov/biblio/10471464 (full text: https://par.nsf.gov/servlets/purl/10471464) — taxonomy, Tables 6 and 8, countermeasure recommendations.
2. Hermelink, Ning, Petri, "Finding and Protecting the Weakest Link – On Side-Channel Attacks on y in Masked ML-DSA", CRYPTO 2025, ePrint 2025/276 — https://eprint.iacr.org/2025/276 — abstract, dates, countermeasure claim.
3. Hermelink, Ning, Petri, CRYPTO 2025 slides (2025-08-18) — https://iacr.org/submit/files/slides/2025/crypto/crypto2025/276/276_slides.pdf — attack data (250/300/700 signatures), countermeasure cycle table, "[Cor+24]" port, Cortex-M3/M4, references to [Azo+23], [Cor+23], [Her+25].
4. Coron, Gérard, Lepoint, Trannoy, Zeitoun, ePrint 2024/1149 (TCHES 2024) — https://eprint.iacr.org/2024/1149 — open-source high-order masked Dilithium, ISW t-probing proofs.
5. Azouaoui et al., ePrint 2022/1406 (TCHES 2023.4) — https://eprint.iacr.org/2022/1406 — sensitivity analysis; randomized signing cheaper to protect.
6. Bos, Gourjon, Renes, Schneider, van Vredendaal, "Masking Kyber", TCHES 2021, ePrint 2021/483 — https://eprint.iacr.org/2021/483 — 3.1M cycles, 3.5×, orders 1–3, scVerif.
7. Heinz et al., "First-Order Masked Kyber on ARM Cortex-M4", ePrint 2022/058 — https://eprint.iacr.org/2022/058 — 2,978,441 cycles, 100K-trace t-test, open source.
8. mkm4 repository — https://github.com/masked-kyber-m4/mkm4 — code status, Kyber768, STM32F4 Discovery.
9. IACR News 2022-02-12: Bronchain, Cassiers, ePrint 2022/158 — https://iacr.org/news/item/17725 — arbitrary-order bitsliced gadgets; Keccak bottleneck; open source.
10. Dubrova, Ngo, Gärtner, ePrint 2022/1713 — https://eprint.iacr.org/2022/1713 — 5th-order masked Kyber broken by deep learning.
11. Jendral, Ngo, Wang, Dubrova, ePrint 2023/1587 (HOST 2024) — https://eprint.iacr.org/2023/1587 — fault plus SCA on masked and shuffled Kyber, single trace.
12. Balon, Cassiers, Schoenauen, Standaert, "How Strong is the FO-Calypse, Really?", ePrint 2026/777 (TCHES 2026) — https://eprint.iacr.org/2026/777 — PC oracles on masked Keccak, up to 7 shares, about 50 executions.
13. Magazin, Abdellatif (Ledger), "Open EM Side-Channel Dataset for ML-KEM (Kyber) Implementations", ePrint 2026/1851 — https://eprint.iacr.org/2026/1851 — 200K traces each, mkm4 share-wise.
14. Ait Manssour et al., ePrint 2026/934 (AFRICACRYPT 2026) — https://eprint.iacr.org/2026/934 — masked fine-shuffling, about 25% overhead; template attack on earlier scheme.
15. Coppa, Napoli, ePrint 2026/2933 — https://eprint.iacr.org/2026/2933 — ML-DSA HW/SW random-delay insertion, TVLA.
16. Buschkowski, Höher, Sasdrich, Güneysu, ePrint 2026/1265 — https://eprint.iacr.org/2026/1265 — arbitrary-order masked ML-KEM hardware, TVLA with 10M traces per order.
17. Gérard, Guerreau, ePrint 2025/1065 (CASCADE 2026) — https://eprint.iacr.org/2025/1065 — masked FrodoKEM, M4 assembly gadgets with micro-architectural fixes, TVLA on ChipWhisperer.
18. Dobias et al., "SoK: Reassessing Side-Channel Vulnerabilities and Countermeasures in PQC Implementations", ePrint 2025/1222 — https://eprint.iacr.org/2025/1222 — 2025 SoK framing.
19. Olaluwe et al., ePrint 2025/1754 — https://eprint.iacr.org/2025/1754 — DL profiling "even in the presence of countermeasures like masking".
20. Feretzakis, Papaspyridis, "The Price of Peeking", arXiv 2609.33597 (2026-09-27) — https://arxiv.org/abs/2609.33597 — repeated-look t-test false alarms of 2.7–12.9%.
21. pqm4 README — https://raw.githubusercontent.com/mupq/pqm4/master/README.md (repo https://github.com/mupq/pqm4) — archival notice, boards, no masking.
22. pqm4 benchmarks — https://github.com/mupq/pqm4/blob/master/benchmarks.md — ML-KEM-768 and ML-DSA-44/65 cycle counts.
23. mlkem-native — https://github.com/pq-code-package/mlkem-native — "timing side-channels only"; power/EM/fault out of scope; Armv8.1-M experimental.
24. mldsa-native — https://github.com/pq-code-package/mldsa-native — same scope; RV32IM backend.
25. Adams Bridge repository — https://github.com/chipsalliance/adams-bridge — ML-DSA-87 / ML-KEM-1024 IP, Apache-2.0, masking switch.
26. Adams Bridge SCA document — https://github.com/chipsalliance/adams-bridge/blob/main/docs/AdamsBridgeSCA.md — TVLA setup and results, caveats.
27. FIPS 140-3 CMVP Management Manual v2.8 (2026-11-20) — https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS-140-3-CMVP%20Management%20Manual.pdf — non-invasive N/A; SP 800-140F supersedes Annex F; software modules have no physical security; fees pointer.
28. FIPS 140-3 Implementation Guidance (last update 2026-12-03) — https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf — §7.8 non-applicable; IG 12.A; ISO/IEC 19790:2025 AS04.46 reference; ML-KEM/ML-DSA CASTs.
29. NIST SP 800-140F Rev. 1 initial public draft — https://csrc.nist.gov/pubs/sp/800/140/f/r1/ipd — August 2021 draft, 2025-01-21 planning note.
30. NIST SP 800-140F (final, March 2020; search result) — https://csrc.nist.gov/pubs/sp/800/140/f/final — original publication.
31. ISO/IEC 17825:2024 preview (front matter, scope) — https://assets.vde-verlag.de/iec-normen/preview-pdf/info_isoiec17825%7Bed2.0%7Den.pdf (ISO catalogue: https://www.iso.org/standard/82422.html) — edition, scope, "Level high is not reachable", masking caveat, table of contents.
32. Whitnall, Oswald, "A Critical Analysis of ISO 17825", ASIACRYPT 2019, ePrint 2019/1013 — https://eprint.iacr.org/2019/1013 — statistical critique.
33. Schneider, Moradi, "Leakage Assessment Methodology", CHES 2015, ePrint 2015/207 — https://eprint.iacr.org/2015/207 — t-test methodology, higher-order variants.
34. JIL, "Application of Attack Potential to Smartcards and Similar Devices" v3.2.1 (February 2024) — https://www.commoncriteriaportal.org/files/ccfiles/JIL-Application-of-Attack-Potential-to-Smartcards-v3.2.1.pdf — rating thresholds, equipment cost classes, 3 man-month VAN.5 workload, profiled attacks, no PQC content.
35. ENISA EUCC state-of-the-art: attack potential to smart cards v2 (February 2025; search result only) — https://certification.enisa.europa.eu/document/download/836d47eb-13cf-4415-beb6-df106582f1c1_en?filename=EUCC_state_of_the_art_attack+potential+to+smart+cards++v2+%28final.pdf&prefLang=bg — EUCC adoption of JIL.
36. BSI, Side-Channel Resistance (AIS 46 documents) — https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Informationen-und-Empfehlungen/Kryptografie/Seitenkanalresistenz/seitenkanalresistenz_node.html — four guides, none for PQC.
37. NIST CMVP Cost Recovery Fees (effective 2026-01-01) — https://csrc.nist.gov/Projects/cryptographic-module-validation-program/nist-cost-recovery-fees — $16K–$19K full submission.
38. Infineon/BSI press release (2025-01-23) via EE Journal — https://www.eejournal.com/industry_news/infineon-and-the-bsi-pave-the-way-for-a-quantum-resilient-future-worlds-first-common-criteria-certification-for-post-quantum-cryptography-algorithm-on-a-security-controller/ — CC EAL6 for ML-KEM on TEGRION.
39. SEALSQ blog, "ML-KEM side-channel security, LightSec 2026" — https://www.sealsq.com/sealsq-blog/ml-kem-side-channel-security-lightsec-2026 — keygen-encoding attack; QS7001 EAL5+ status.
40. NewAE ChipWhisperer — https://www.newae.com/chipwhisperer — Husky and HuskyPlus specs.
41. NewAE legacy documentation — https://rtfm.newae.com/ — CW308 targets (STM32F, FE310 RISC-V).
42. Internal: report 04, implementation security — [04-implementation-security.md](04-implementation-security.md) — fault-attack catalogue, FIPS 204 and SP 800-227 side-channel quotes (not re-fetched here).

### Re-verification log (8 most load-bearing claims)

| # | Claim | Re-check | Result |
|---|---|---|---|
| 1 | Non-invasive security is N/A by default; claims go under 6.12 | CMVP Management Manual v2.8 PDF text, lines 2523–2525 | Confirmed verbatim [27] |
| 2 | IG: §7.8 non-applicable until SP 800-140F; IG 12.A lab inspects design and documentation | IG PDF (last update 2026-12-03) | Confirmed verbatim [28] |
| 3 | SP 800-140F Rev. 1 is still a draft (August 2021), planning note 2025-01-21 | CSRC IPD page | Confirmed [29] |
| 4 | ISO/IEC 17825:2024 scope is SL3/4 of 19790:2012; "Level high is not reachable"; masking caveat | VDE preview PDF text | Confirmed verbatim [31] |
| 5 | JIL v3.2.1: High = 31+; €10K/€200K equipment classes; 3 man-months; no PQC terms | JIL PDF text and a term count | Confirmed [34] |
| 6 | pqm4 to be archived "in or after January 2027"; no masking | Raw README fetched twice | Confirmed verbatim [21] |
| 7 | Masked ML-DSA attacks need 250/300/700 signatures; countermeasure signing 39.1M → 52.0M cycles | Slides PDF text, slides 14 and 23 | Confirmed. Corrected my earlier reading of the abstract: "very little overhead" refers to the countermeasure, while total signing rises about 33% [3] |
| 8 | Infineon ML-KEM CC EAL6 from BSI, 2025-01-23 | EE Journal reprint of the press release (Infineon's own site refused the connection) | Confirmed; AVA_VAN augmentation not stated [38] |
