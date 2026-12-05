---
title: "NIST PQC standards — exact status and implementer requirements (as of 2026-12-04)"
date: 2026-12-04
status: research
dimension: "NIST PQC standards: exact status and requirements"
access_date: 2026-12-04
---

# NIST PQC standards: exact status and implementer requirements

All sources were accessed on 2026-12-04. Where I quote a NIST document, I downloaded the primary PDF or CSRC page and extracted the text. My web-search budget ran out partway through, so the last few items (NCCoE, CNSA) were checked only by fetching primary URLs directly. Gaps are marked **(UNVERIFIED)**.

## Summary

- **FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA)** were published 2024-08-13 and took effect 2024-08-14. All three are still the original editions. No revision has been issued. FIPS 203 and FIPS 204 each have an official "Errata (potential updates)" spreadsheet: 2 items for FIPS 203 and 12 for FIPS 204, the last added 2026-07-31. FIPS 205 has none. [1][2][3][4][5][8]
- **The FIPS 204 errata change one implementer-visible number.** The minimum allowable loop bound for `ML-DSA.Sign_internal` rises from **814 to 821**, because the expected repetitions were recomputed (4.36/5.14/3.91 instead of 4.25/5.1/3.85). [5]
- **NIST IR 8547 is now final.** It was published 2026-10-27 and dated October 2026. The final text flattens the draft's two-tier schedule. *All* quantum-vulnerable signature and key-establishment schemes at **≥112-bit** strength are now "**Deprecated after 2030, Disallowed after 2035**". The final text also adds "NIST recommends using **ML-KEM-768 as the default** parameter set". [9][10][11]
- **IR 8547 final is tied to new federal policy.** It implements **EO 14412** (2026-06-22) and **OMB M-26-15** (2026-06-24). These require high-value assets, high-impact systems and other systems with highly sensitive data to use PQC for key establishment by **2030-12-31** and for signatures by **2031-12-31**. Separately, the **TLS 1.3 by 2030-01-02** requirement comes from **EO 14306** (2025), restated in M-26-15, not from EO 14412. [10][31]
- **SP 800-227 (Recommendations for KEMs) is final** (2025-09-18). It sets 11 CMVP-testable "shall" requirements (RS1–RS11) and 5 "must" requirements (RM1–RM5). It approves KEM combiners derived from SP 800-56C and SP 800-133. It warns that the naive `KDF(K1, K2)` combiner "does not preserve IND-CCA security". [12][13]
- **SP 800-56C Rev. 2 (2020) is being revised** (decision announced 2026-01-06). The revision will let Z come from an approved KEM, allow more flexible hybrid formatting (IR 8547 final adds that `T||Z` ordering will be allowed), and add KMAC for extraction. No Rev. 3 draft has been published yet. [16][17][10]
- **FIPS 206 (FN-DSA/Falcon) has no public draft.** NIST described the Initial Public Draft (IPD) as "basically written, awaiting approval" in 2025, but csrc.nist.gov/pubs/fips/206/ipd returns 404 today. On 2026-09-28 NIST (Perlner, pqc-forum "New plan for FN-DSA") proposed changing the design to **fixed-point arithmetic for key generation and signing** (32.32 keygen, 64.64 signing), so the 2025 floating-point design preview is superseded [42]. **HQC** was selected 2025-03-11. A "FIPS that specifies HQC-KEM is under development", but no draft exists and csrc.nist.gov/pubs/fips/207/ipd returns 404. [20][21][10][22]
- **Additional signatures "on-ramp": Round 3** was announced 2026-05-14 (IR 8610) with nine candidates: FAEST, HAWK, MAYO, MQOM, QR-UOV, SDitH, SNOVA, SQIsign and UOV. **HAWK was withdrawn** by its team on 2026-07-29 after a key-recovery attack. Tweaked packages were due 2026-08-14, and the next conference is planned for H1 2027. [23][24][25][26]
- **The NIST FAQ, last revised 2026-06-16, makes seed-only private keys an acceptable key format.** That means 64-byte `(d,z)` for ML-KEM and 32-byte `ξ` for ML-DSA, including import and export between modules. A separate FAQ (2025-03-19) explicitly allows an **"external mu"** split interface for ML-DSA in FIPS-validated modules. [27][28]
- **Other documents in motion:**
  - SP 800-131A Rev. 3 is still a 2024 draft.
  - SP 800-57 Pt1 Rev. 6 IPD was published 2025-12-05 (comments closed 2026-02-05).
  - SP 800-133 Rev. 3 IPD was published 2026-04-17. It adds seed expansion for key-pair generation and KEM-based key generation.
  - SP 800-230 IPD was published 2026-04-13. It proposes six SLH-DSA parameter sets limited to 2^24 signatures.
  - CSWP 39 (crypto agility) is final, with an update dated 2026-06-29.
  - SP 1800-38 (NCCoE) is still listed on CSRC only as 2023 preliminary drafts.

  Sources: [14][15][18][19][29][30][32][33]

## 1. FIPS 203 / 204 / 205: status, dates, errata

### Status

| Standard | Algorithm | Draft (IPD) | Final published | Effective | Revision / update status (2026-12-04) |
|---|---|---|---|---|---|
| FIPS 203 | ML-KEM | 2023-08-24 | 2024-08-13 | 2024-08-14 | Original edition. Planning note 2025-11-17: "We've identified an issue that will be corrected in a future update/revision of this publication." [1] |
| FIPS 204 | ML-DSA, HashML-DSA | 2023-08-24 | 2024-08-13 | 2024-08-14 | Original edition. Planning note 2026-07-31: errata spreadsheet lists "several minor issues that will be corrected in a future update/revision". An FAQ was added 2025-01-31. [2] |
| FIPS 205 | SLH-DSA | 2023-08-24 | 2024-08-13 | 2024-08-14 | Original edition. No planning note or errata file. Related: SP 800-230 IPD (additional parameter sets). [3] |

The effective date comes from the Federal Register notice 2024-17956, published 2024-08-14: "FIPS 203, FIPS 204, and FIPS 205 are effective on August 14, 2024." [8]

Each errata spreadsheet's header says: "Potential corrections DO NOT introduce new technical requirements. Potential corrections ARE NOT official changes, but may be corrected in a future errata update of the publication." [4][5] The dates below are converted from Excel serial numbers in the official .xlsx files.

### FIPS 203 errata (file `fips-203-potential-updates.xlsx`) [4]

| # | Date identified | Location | Issue | Planned correction |
|---|---|---|---|---|
| 1 | 2025-03-31 | Appendix A | Algorithms 9 and 10 use the zeta values for i = 1…127, but Appendix A also lists the value 1 (i = 0). | Add the sentence: "The value 1, corresponding to i = 0, has been included so that i-th entry of the array would then equal ζ^BitRev_7(i)." |
| 2 | 2025-10-17 | §5.3, Algorithm 15 (K-PKE.Decrypt), line 7 | The comment reads "decode plaintext m from polynomial v", but v is not used. | The comment becomes "…from polynomial **w**." |

Neither item changes input/output behavior. Existing KATs and ACVP vectors stay valid.

### FIPS 204 errata (file `fips-204-potential-updates.xlsx`, "Last updated 7/31/2026") [5]

| # | Date identified | Location | Issue → planned correction |
|---|---|---|---|
| 1 | 2024-09-20 | §2.5 and §7.5, after eq. (2.1)/(7.1) | The text "where ζ_j = w(ζ^{2BitRev_8(i)+1}) mod q" evaluates w twice. Corrected to "ζ_j = ζ^{2BitRev_8(i)+1} mod q". |
| 2 | 2024-10-17 | §6.2, §6.3 | In the µ / Verify_internal descriptions, "message M" should be **M′**. |
| 3 | 2025-12-02 | Various | Broken intra-document links (Algorithms 4, 5, 9–14, 49; footnotes 1, 5, 6, 13). |
| 4 | 2025-12-02 | §2 | AES is in the acronyms list but never used, so it is removed. Bolding fixes for w[i] and v[0], v[1]. |
| 5 | 2025-12-02 | §3 | Footnote 2 bolding fix. **§3.3 defines c̃ as w1‖µ but it should be µ‖w1** (Algorithm 7 is already correct). |
| 6 | 2025-12-02 | §5 | Algorithms 1, 2 and 4 use undefined "NULL" for RBG failure. Changed to ⊥. |
| 7 | 2025-12-02 | §6 | "polynomial" should be "polynomial vector" for t and h. The **Algorithm 6 pseudocode says "PowerTwoRound" but it should be Power2Round**. Algorithm 8 line 7 has extra parentheses. |
| 8 | 2025-12-02 | §7 | The text above Algorithm 28 says w1Encode is used in ML-DSA.Sign. It is actually used in Sign_internal and Verify_internal. |
| 9 | 2025-12-02 | App. A (Montgomery) | Three problems: (a) the input upper bound is written as inclusive but should be exclusive; (b) the text doesn't say t needs the signed representative mod 2^32 with sign extension; (c) the output is said to be < 2q in absolute value when it is actually < q. **Appendix A will be rewritten to match the reference implementation.** |
| 10 | 2026-02-23 | §5.3, Algorithm 3 step 2 | Return "false" instead of ⊥ (for an over-long context string in Verify). |
| 11 | 2026-02-27 | §7.4, Algorithm 40 UseHint | The output bound is tightened to 0 ≤ r1 ≤ (q−1)/(2γ2) − 1. |
| 12 | 2026-07-31 | §4 Table 1, App. C Table 3 | Repetitions recomputed as **4.36, 5.14, 3.91** (previously 4.25, 5.1, 3.85) because line 28 of Algorithm 7 had not been taken into account. **The minimum allowable loop limit for `ML-DSA.Sign_internal` becomes 821 (was 814).** |

> [!warning] Implementation hazards in the FIPS 204 errata
> - **Item 12:** if you bound the signing loop at exactly the published 814, you are below the corrected minimum. FIPS 204 App. C says "Implementations should not bound the number of iterations… If an implementation bounds… it shall not use a limit lower than those presented in Table 3" [7]. Use **no bound**, or a bound of **≥ 821**. Keep the other bounds: RejBoundedPoly 481, RejNTTPoly 298 iterations / 894 bytes, SampleInBall 121 / 221 bytes. If a bound is hit, App. C requires that intermediates be destroyed and that the return value be identical for every such failure [7].
> - **Item 9:** if you port Montgomery reduction from the FIPS 204 text instead of the reference code, the result can be wrong at edge cases.
> - **Item 10:** Verify must return `false`, not an error, when the context string is longer than 255 bytes. This matters for APIs that map ⊥ to exceptions.

## 2. FIPS 206 (FN-DSA), HQC, and the additional-signatures on-ramp

### FIPS 206 / FN-DSA (Falcon)

- **Status today:** no Initial Public Draft. `https://csrc.nist.gov/pubs/fips/206/ipd` returns HTTP 404. The CSRC lists of draft publications (sorted by release date) and of PQC-tagged publications contain no FIPS 206 entry [34][35]. IR 8547 final (Oct 2026) says: "NIST is developing a FIPS that specifies a digital signature algorithm derived from FALCON" [10]. The PQC project page says "the Falcon digital signature algorithm and HQC key encapsulation mechanism were selected for ongoing standardization; that process is underway" [22].
- NIST's own status talk, "FIPS 206 Status Update" by Ray Perlner (2025), says: "We expect to release an Initial Public Draft soon… It's basically written, awaiting approval." [20] It previews these **provisional** design decisions (the arithmetic decision is now superseded; see the next bullet):
  - Signing uses IEEE-754 binary64 (native or emulated) and implementations are "expected to exactly match KATs". The FIPS will specify order of operations and forbid fused multiply-add. **Superseded:** NIST's 2026-09-28 pqc-forum post proposes that the FIPS specify one signing procedure validated by exact KAT match and "only allow the fixed-point types" (32.32 for keygen, 64.64 for signing); floating point might be re-allowed in KeyGen only [42].
  - Verification has no floating point.
  - **Only randomized signing is allowed.**
  - **Seeds must not be exported or used as the private key.** The reason given is that "Keygen does not guarantee seeds will always expand the same way".
  - The private key is (f, g, F) plus the hash tr.
  - Separate pure and pre-hash versions. A BUFF transform. An added infinity-norm check. 79-bit base sampler.
- Secondary sources (Wikipedia; trackers checked in Nov 2026) report that the draft was submitted for internal approval on 2025-08-28 and was still unreleased in late 2026. I did not confirm the 2025-08-28 date at a NIST source **(UNVERIFIED)**. NIST has not published a date commitment for the draft or the final standard.

### HQC (HQC-KEM)

- NIST announced HQC as the fifth algorithm on **2025-03-11**: "NIST plans to release a draft standard built around HQC for public comment in about a year… finalize the standard for release in 2027." HQC is a code-based backup to the lattice-based ML-KEM [21]. The status report is NIST IR 8545 (Round 4) [10].
- **Status today:** no draft. IR 8547 final says "A FIPS that specifies HQC-KEM is under development" and "After publication, HQC will also be an approved post-quantum key-establishment scheme" [10]. `csrc.nist.gov/pubs/fips/207/ipd` returns 404.
  - The number "FIPS 207" is **(UNVERIFIED)**. It appears only in secondary sources, not in any NIST document I fetched.
  - A secondary report says NIST favors seed-only HQC keys and would disallow caching expanded keys **(UNVERIFIED; not found at a primary source)**.
- NIST "has no current plans to select any additional KEMs for standardization, although that could change in the future" [10].

### Additional digital signatures ("on-ramp")

| Date | Event | Source |
|---|---|---|
| 2023-06 | Submission deadline. 40 Round 1 candidates announced 2023-07. | [24] |
| 2024-10 | 14 Round 2 candidates (IR 8528). | [24] |
| 2026-05-14 | **Round 3: FAEST, HAWK, MAYO, MQOM, QR-UOV, SDitH, SNOVA, SQIsign, UOV** (IR 8610). | [23][24] |
| 2026-07-29 | **HAWK withdrawn by its submitters.** NIST's Round 3 page reads: "The submission team has withdrawn HAWK from the additional digital signatures standardization process." The HAWK team cites "a new attack that approximately halves the block size required in lattice reduction" for recovering an equivalent private key. | [25][26] |
| 2026-08-14 | Deadline for tweaked Round 3 packages ("NIST expects any modifications to be relatively minor"). | [24] |
| H1 2027 | Next NIST PQC Standardization Conference. | [24] |

Eight candidates are still active. IR 8610 notes that SNOVA is "not… a stable form" and that parameters were broken during Round 2 [24]. The HAWK team's own site states the withdrawal date (2026-07-29), the mechanism, and that "Anthropic discovered a new attack" [26]. The pqc-forum posting date of 2026-07-28 is taken from secondary sources **(UNVERIFIED)**. NIST's Round 3 page confirms the withdrawal but gives no date [25].

**SLH-DSA extension (SP 800-230 IPD, 2026-04-13; comments closed 2026-06-12).** Six new parameter sets, `SLH-DSA-{SHA2,SHAKE}-{128,192,256}-24`. They are limited to 2^24 signatures per key and are "not approved for general-purpose use". Signature sizes are 3,856 / 7,752 / 14,944 bytes, compared with 7,856 / 16,224 / 29,792 bytes for the smallest FIPS 205 sets. Public keys are 32 / 48 / 64 bytes. NIST says users "must perform a thorough evaluation to ensure that the signature limit is never exceeded during any signing key's lifetime." [18][19]

## 3. SP 800-227: Recommendations for Key-Encapsulation Mechanisms

**Status:** final. Draft 2025-01-07, final **2025-09-18** (dated September 2025). Authors: Alagic, Barker, Chen, Moody, Robinson, Silberg, Waller [12].

### Requirements list (§1.3, quoted from the final)

The document labels testable requirements "RS" ("testable by a Cryptographic Module Validation Program (CMVP) validation lab") and non-testable ones "RM" [13].

| ID | Requirement |
|---|---|
| RS1 | Implementations "shall comply with a specific NIST FIPS or SP" (for example, FIPS 203). |
| RS2 | They "shall follow the guidelines given in FIPS 140-3… and associated implementation guidance". |
| RS3 | They "shall use approved components with security strengths that meet or exceed the required strength for each KEM parameter set". |
| RS4 | Random bits come from SP 800-90A/B/C. |
| RS5 | "Except for random seeds and data that can be easily computed from public information, all intermediate values… shall be destroyed before the algorithm terminates." |
| RS6 | **An ephemeral key pair "shall be used for only one execution of key-establishment via a KEM and shall be destroyed as soon as possible after its use."** |
| RS7 | When key confirmation uses a nonce, its length is at least the target security strength. |
| RS8 | The key-confirmation MAC and key are at least the application's security strength. |
| RS9 | The key-confirmation key is used only for key confirmation and then destroyed. |
| RS10 | An approved MAC is used: HMAC, AES-CMAC, KMAC, or AES-GMAC. |
| RS11 | The MAC tag is computed with a MacKey derived from the shared secret key. |
| RM1 | Implementations "must correctly implement the mathematical functionality". |
| RM2 | The parameter set has application-appropriate strength. |
| RM3 | **Encapsulating to a static key requires "assurance of the other party's ownership of the key"**, from a CA or from proof of possession plus identity. |
| RM4 | Devices are appropriately secured. |
| RM5 | The channel has an "application-appropriate notion of integrity". |

Key confirmation (§4.4) is "recommended but not required". The document's own text says "Requirements RS6, RS7, RS8, RS10, and RS11 pertain to key confirmation"; by content, RS7–RS11 are the key-confirmation requirements and RS6 (ephemeral single use) applies regardless, so treat RS6 as mandatory [13].

### Input checking and key-pair checks

SP 800-227 §3.2 defers the exact checks to the algorithm standard. It lists three cases in which re-checking is **not** required [13]:

1. The module generated the input itself and stored it tamper-proof.
2. The module checked the input once and stored it tamper-proof.
3. The input was imported from a trusted third party that gives assurance, and stored tamper-proof.

FIPS 203 specifies those checks [6]:

- **Encapsulation key check** (before Encaps):
  - Type check: length is 384k+32 bytes.
  - Modulus check: `ByteEncode12(ByteDecode12(ek[0:384k])) == ek[0:384k]`.
  - "ML-KEM.Encaps shall not be run with an encapsulation key that has not been checked."
- **Decapsulation input check**:
  - The ciphertext length is 32(d_u·k + d_v).
  - The dk length is 768k+96.
  - Hash check: `H(dk[384k : 768k+32]) == dk[768k+32 : 768k+64]`.
  - "**Ciphertext checking shall be performed with every execution of ML-KEM.Decaps**". The dk check may be done once.
- **Key pair check** is optional, for keys received from a third party. It has four parts: seed consistency (re-run `KeyGen_internal(d,z)`), the ek check, the dk check, and **pair-wise consistency** (encapsulate a random m with ek, decapsulate with dk, and compare K). FIPS 203 adds: "this checking process does not guarantee that the key pair is a properly produced output of ML-KEM.KeyGen."
- **RBG strength:** at least 128, 192 and 256 bits for ML-KEM-512, -768 and -1024 respectively. **No floating-point arithmetic.** The seed (d,z) may be stored but "shall be treated with the same safeguards as a decapsulation key" [6].

**Data formats.** SP 800-227 §3.2: the byte-array format "is required for testing but is not a requirement for internal storage, data import, or data export… some applications might call for storing keys using only a short seed" [13].

**Side channels and failures** (§3.3): modules "should be designed with appropriate countermeasures against side-channel attacks", including constant-time code and memory-leakage protection. "Leaking information about failures and aborts outside of the perimeter of the cryptographic module should be avoided." NIST declines to give universal guidance: "Universal guidelines are unlikely to be helpful… countermeasures are often costly" [13].

**Key reuse.** Ephemeral keys must be single-use (RS6). Static KEM keys are allowed, but the encapsulator needs ownership assurance (RM3, §4.5 proof of possession, §5.2.4 static-ephemeral example). NIST prefers IND-CCA KEMs: "Whenever possible, IND-CCA-secure KEMs should be used. For some specific applications (e.g., ephemeral key establishment), IND-CPA security might be sufficient" [13].

**Post-processing** (§4.3). A KEM output K may be used directly. It may be truncated or split into non-overlapping segments. It may also be used as a key-derivation key for SP 800-108, SP 800-56C or SP 800-133. With SP 800-56C, K is used "in place of the shared secret" Z [13].

### Composite / hybrid KEMs and approved combiners (§4.6)

- **Construction.** The composite key generation outputs `ek1‖ek2` and `dk1‖dk2`. Encaps outputs `c1‖c2` and `K ← KeyCombine(K1, K2, c1, c2, ek1, ek2, p)`. "The decapsulating party must retain a copy of [the composite encapsulation] key or maintain the ability to recreate it." X-Wing is cited as an example of a hybrid PQ/T KEM [13].
- **Approved combiners**:
  1. **SP 800-56C-derived:** `K ← KDM((S1,…,St), OtherInput)` is approved "for any t > 1 if at least one shared secret… is generated from the key-establishment methods in SP 800-56A or SP 800-56B or an approved KEM". With the two-step KDM, "extraction is performed with all shared secrets as the input". Ciphertexts, encapsulation keys and domain separators go in FixedInfo.
  2. **SP 800-133-derived:** concatenation, XOR, or HMAC extraction. These are only allowed when **every** component key is generated by an approved method. A concatenation combiner's output "should… [be] passed through a KDF before use" [13].
- **The CCA pitfall:** "the straightforward key combiner K ← KDF(K1, K2)… does not preserve IND-CCA security, regardless of the properties of the KDF". NIST "encourages" `KeyCombineCCA_H = H(K1, K2, c1, c2, ek1, ek2, domain_sep)` with H from the SHA-3 family. The paper cited shows this preserves IND-CCA in the random-oracle model. Including ek is not needed for that property but helps bind identities. `domain_sep` should identify the components, their order, the parameter set, the combiner and the KDF [13].
- **Encoding:** NIST distinguishes `H(x, y)` from `H(x‖y)`. Variable-length inputs need unambiguous length encoding [13].
- **Practical warning:** composite schemes add complexity and extra protocol choices, which can open "downgrade attacks" [13].

**Relation to SP 800-56C.** FIPS 203 says K "may be used as Z in the generic composite mode described in SP 800-56C" [6][10]. SP 800-56C Rev. 2 (2020-08-18) allows `Z′ = Z‖T` with Z from SP 800-56A/B and T from anywhere. The planned revision (§5 below) widens this to KEMs and both orderings [10][16][17].

## 4. NIST IR 8547: Transition to PQC Standards

**Status: final.** IPD 2024-11-12; final 2026-10-27 (dated October 2026; approved by the NIST Editorial Review Board 2026-10-21). The final adds David Cooper as an author. Its abstract explicitly "supports the implementation of Executive Order 14412 and OMB Memorandum M-26-15" [9][10].

### Tables in the final IR 8547 (Oct 2026), quoted [10]

**Table 2: Quantum-vulnerable digital signature algorithms**

| Family | Parameters | Transition |
|---|---|---|
| ECDSA [FIPS 186] | ≥ 112 bits of classical security strength | Deprecated after 2030; Disallowed after 2035 |
| EdDSA [FIPS 186] | ≥ 128 bits of classical security strength | Deprecated after 2030; Disallowed after 2035 |
| RSA [FIPS 186] | ≥ 112 bits of classical security strength | Deprecated after 2030; Disallowed after 2035 |

**Table 4: Quantum-vulnerable key-establishment schemes**

| Scheme | Parameters | Transition |
|---|---|---|
| Finite-field DH and MQV [SP 800-56A] | ≥ 112 bits | Deprecated after 2030; Disallowed after 2035 |
| Elliptic-curve DH and MQV [SP 800-56A] | ≥ 112 bits | Deprecated after 2030; Disallowed after 2035 |
| RSA [SP 800-56B] | ≥ 112 bits | Deprecated after 2030; Disallowed after 2035 |

**Table 3: PQ signatures** (security category in brackets)

- ML-DSA-44 (128-bit) [**cat 2**]. Footnote: "reduced to category 1 if an approved RBG with less than 192 bits of security is used".
- ML-DSA-65 (192-bit) [cat 3]; ML-DSA-87 (256-bit) [cat 5].
- SLH-DSA-{SHA2,SHAKE}-128[s/f] [cat 1]; -192[s/f] [cat 3]; -256[s/f] [cat 5].
- LMS/HSS and XMSS/XMSS^MT with SHA-256/192 or SHAKE256/192 [cat 3]; with SHA-256 or SHAKE256 [cat 5].

**Table 5: PQ key establishment:** ML-KEM-512 [cat 1], ML-KEM-768 [cat 3], ML-KEM-1024 [cat 5].

**Symmetric primitives.** NIST approved primitives with ≥128-bit strength are believed to meet at least Category 1. The 112-bit symmetric standards "will be disallowed in 2030". SHA-1 "will be disallowed for use in FIPS-validated cryptographic modules after 2030". SHA-224, SHA-512/224 and SHA3-224 have collision category <1. Ascon (SP 800-232) is added [10].

### What changed from the 2024 draft (diff of the two PDFs)

| Topic | IPD (2024-11) [11] | Final (2026-10) [10] |
|---|---|---|
| 112-bit classical (e.g., RSA-2048, P-224) | "Deprecated after 2030, Disallowed after 2035" | Same |
| ≥128-bit classical (P-256, RSA-3072, Ed25519, X25519/ECDH) | "**Disallowed after 2035**" only. No deprecation step. | **"Deprecated after 2030; Disallowed after 2035"** for all ≥112-bit. Final text: "NIST will instead deprecate all quantum-vulnerable digital signature algorithms after 2030". |
| ML-KEM default | not stated | "**NIST recommends using ML-KEM-768 as the default parameter set**" |
| Hybrid ordering | Z‖T only | SP 800-56C "will also be updated to reflect that… Z′=T‖Z is also allowed". The order "will need to be specified at the protocol level". |
| ML-DSA-44 RBG footnote | absent | present |
| Federal deadlines | NSM-10 (2035) | NSM-10's 2035 goal "remains in place". Also EO 14412 / M-26-15: HVA and high-impact systems move to PQC key establishment by **2030-12-31** and signatures by **2031-12-31**. TLS 1.3 support by **2030-01-02** (required by EO 14306 and M-26-15). |
| HQC | not selected yet | Selected. A FIPS for "HQC-KEM is under development". |
| CMVP | — | Per EO 14412, NIST is "revising Cryptographic Module Validation Program (CMVP) processes to accelerate the validation of cryptographic modules that implement PQC algorithms." |

### Other final-text points that affect a toolkit [10]

- **Authentication is treated differently from confidentiality.** "an authentication system remains secure as long as the cryptographic algorithms and keys used to perform the authentication are secure when the authentication is performed." Once a CRQC exists, "authentication using these algorithms will need to immediately transition". Signatures are "not vulnerable to HNDL attacks", but migrating them "is also urgent due to the longer duration and greater complexity".
- **Hybrids are explicitly temporary.** They are "typically expected to be temporary measures that lead to a second transition". Composite key establishment can be FIPS 140-validated "as long as at least one of the inputs… comes from an approved key-establishment scheme… even if other inputs are disallowed". Dual signatures are accommodated "provided that at least one component digital signature algorithm is NIST-approved".
- **Pre-hash digests:** the pre-hash for ML-DSA or SLH-DSA "must provide… at least the same classical security strength as the ML-DSA or SLH-DSA parameter set".
- **Application-specific overrides:** application-specific standards such as SP 800-52 (TLS) and FIPS 201 (PIV) "may specify earlier transitions". Guidance for hybrid TLS key exchange "will be reflected in the next revision of SP 800-52".

> [!warning] Disagreement between authorities
> NIST's general standards (IR 8547) still permit classical algorithms as *deprecated* until 2035. The federal operational policy (EO 14412 / OMB M-26-15) imposes 2030 and 2031 deadlines for high-value systems [10][31]. CSWP 39 upd1 (2026-06-29) was edited to stop describing the old "112-bit disallowed in 2031" plan and now defers to IR 8547 and SP 800-131A r3 [29]. A policy engine must model **both** layers: an "algorithm-standard" profile (IR 8547) and a "federal HVA" overlay (M-26-15). CNSA 2.0, the NSA profile for National Security Systems, is a third layer that this report does not cover. I could not fetch the NSA PDF (HTTP 403) **(UNVERIFIED here)**.

## 5. Hybrids, SP 800-56C, SP 800-208, SP 800-131A, SP 800-57, and FAQ answers that bind implementers

### NIST position on hybrids

- NIST leaves the hybrid decision to each application, "whether it can afford the implementation cost, performance reduction, and engineering complexity (including proper and independent security reviews)". NIST "will accommodate the use of a hybrid key-establishment mode and dual signatures in FIPS 140 validation when suitably combined with a NIST-approved scheme" [10][27].
- If each session uses a single algorithm, running classical and PQ PKIs side by side is "not considered hybrid" [10].
- OMB M-26-15 Appendix A also describes hybrid TLS 1.3. The two secrets are "combined (e.g., concatenated)". Agencies "may choose to implement hybrid architectures based on their own risk assessments" [31].

### SP 800-56C Rev. 2 (current) and the planned revision

- Rev. 2 was published 2020-08-18. Planning note 2026-01-06: "NIST has decided to revise this publication" [16].
- Goals of the revision, quoted from the 2026-01-06 announcement:
  - "Allow the shared secret Z to incorporate a shared secret obtained from an approved key-encapsulation mechanism (KEM)."
  - "Allow greater flexibility in the formatting of hybrid shared secrets."
  - "Approve KMAC… as an option in the two-step key derivation method, for the randomness extraction step."
- In the same announcement, SP 800-56A Rev. 3 gets an *update* (not a revision) to approve x-coordinate-only ECC implementations and align curves with SP 800-186. SP 800-56B Rev. 2 will not change for now; it will later be updated only to cite current references [17]. No SP 800-56C Rev. 3 draft is in the CSRC drafts list [34].
- Related drafts: **SP 800-133 Rev. 3 IPD** (2026-04-17; comments closed 2026-06-16) adds "seed expansion" for key-pair generation with "limited use of SHAKE and… DRBGs". It discusses KEMs as a key-generation option. It specifically asks how its requirements "fit with storing keys as seeds (e.g., for ML-KEM) and performing hybrid… implementations" [15]. SP 800-185 Rev. 1 (cSHAKE/KMAC) IPD and an SP 800-108 Rev. 2 pre-draft are also open [34] **(UNVERIFIED by fact-checker)**.

### SP 800-208 (LMS/HSS, XMSS/XMSS^MT)

- Final 2020-10-29, never revised [33]. IR 8547 final lists these schemes as approved at categories 3 and 5. It repeats that stateful hash-based signatures "are not intended for general use but may be useful for applications like software and firmware signing" because of the state requirement [10].
- The NIST FAQ adds that they are for "a limited range of signature applications, such as code signing" [27].

### SP 800-131A Rev. 3

- **Still an initial public draft** (2024-10-21; comments closed 2024-12-04). `/r3/final` returns 404 [14].
- The draft proposes:
  - retiring ECB for confidentiality and DSA signature generation;
  - retiring SHA-1 and 224-bit hashes, with the question "Does the retirement date of December 31, 2030, for the 224-bit hash functions pose…";
  - deprecating 112-bit classical signatures and key establishment after 2030, "rather than requiring a transition to the 128-bit security strength";
  - "Acceptable" for ML-DSA, SLH-DSA and SP 800-208 schemes.

  Sources: [14][36]
- IR 8547 final says SP 800-131A "will" be revised "with more detailed guidelines and schedules" [10]. Expect the final r3 to adopt IR 8547's flattened 2030/2035 schedule **(inference)**.

### SP 800-57 Part 1

- Rev. 5 (2020) is current. **Rev. 6 IPD** was published 2025-12-05 (comments closed 2026-02-05; comments posted 2026-03-02).
- It adds FIPS 203/204/205, Ascon and the PQC security categories. It **removes the approval-status time frames and refers to SP 800-131A** instead, and treats key-establishment and storage keys separately [32].

### FAQ and standard text answers that bind implementations

| Question | Answer (quoted or paraphrased) | Source |
|---|---|---|
| Seed vs expanded private key | "For both FIPS 203 and FIPS 204, a KeyGen seed is considered an acceptable alternative format for a key-pair, or for the private… key. In particular, generating the seed in one cryptographic module and then importing or exporting it into another cryptographic module is allowed." Decaps or Sign may take the seed directly if outputs are identical. "CAVP testing should be available… using the seeds as input." (Last revised **2026-06-16**.) | [27] |
| Seed protection | The seed "shall be treated with the same safeguards as a decapsulation key" (FIPS 203) / "private key" (FIPS 204). The FIPS 203 IPD→final change added domain separation (k) to K-PKE.KeyGen so that a seed expanded under the wrong parameter set gives an unrelated key. | [6][7] |
| External µ (ML-DSA) | "Computing mu in a different cryptographic module is explicitly permitted by FIPS 204 (see note on step 6 of Algorithm 7…)". A module may expose `ML-DSA.Sign_mu(sk, mu)` and `Sign_internal_mu(sk, mu, rnd)`. The signing module must pass SigGen with this modified interface. The µ module needs at least a validated SHAKE256. In the FAQ's examples the signing module generates rnd with its internal approved RBG; the FAQ shows this as the example design but does not state it as a separate "must". (Dated 2025-03-19 per the file name.) | [28][7] |
| Pure vs HashML-DSA | "In general, the 'pure' ML-DSA version is preferred." The OID should say which one is used and, for pre-hash, which hash. A key pair may be used for both, but "it is recommended that each key pair only be used for one version or the other". HashML-DSA uses a domain-separator byte of 1 (pure uses 0) and the DER OID of the hash. | [7] |
| Allowed pre-hash functions | Algorithm 4 shows SHA-256, SHA-512 and SHAKE128 (256-bit output) but "may be used with other hash functions or XOFs". The digest must be approved (FIPS 180/202) and give ≥ λ bits of collision and second-preimage strength, so the digest is ≥ 2λ bits: 256/384/512 for ML-DSA-44/65/87. SHA-256 is therefore only enough for ML-DSA-44. The pre-hash "must be computed within a FIPS 140-validated cryptographic module". | [7][10] |
| Context strings | 0–255 bytes, empty by default. "If a non-empty context string is to be used, this should either be indicated by the signature's identifier or by the application." Pure: `M′ = 0x00 ‖ len(ctx) ‖ ctx ‖ M`. | [7] |
| Deterministic vs hedged | Hedged is the default. Deterministic "should not be used on platforms where side-channel attacks are a concern". "Only implementing the hedged variant… is sufficient to guarantee interoperability." rnd "should ideally" come from an approved RBG, but "even a weak RBG may be preferable to the fully deterministic variants". Deterministic signing also leaks timing information about the *message*. | [7] |
| ML-DSA length checks | If an implementation accepts σ or pk of other lengths, "it shall return false". Otherwise strong unforgeability may suffer. | [7] |
| **Verification is sensitive** | Verification intermediates are sensitive "including the verification of signatures that are used as bearer tokens (i.e., authentication secrets)". | [7] |
| ML-DSA-44 RBG | "shall" have ≥128-bit RBG and "should" have ≥192-bit RBG; otherwise it is category 1. ML-DSA-65 and -87 need ≥192 and ≥256 bits. | [7][10] |
| ML-KEM-512 security | NIST maintains a dedicated FAQ PDF on Kyber-512. IR 8547 still lists ML-KEM-512 as category 1 and approved. | [27][10] |

## 6. Parameter sets (from FIPS 203 Tables 2–3 and FIPS 204 Tables 1–2)

I extracted the sizes from the FIPS PDFs. I then recomputed them from the FIPS size formulas as a cross-check:

- ek = 384k+32
- dk = 768k+96
- ct = 32(d_u·k+d_v)
- pk = 32+32k·(bitlen(q−1)−d)
- sk = 128+32((ℓ+k)·bitlen(2η)+dk)
- σ = λ/4+32ℓ(1+bitlen(γ1−1))+ω+k

All values match [6][7].

### ML-KEM (FIPS 203): n = 256, q = 3329

| Parameter set | k | η1 | η2 | d_u | d_v | RBG ≥ | Category | Encaps key (pk) | Decaps key (sk) | Ciphertext | Shared secret | Decaps failure |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ML-KEM-512 | 2 | 3 | 2 | 10 | 4 | 128 | 1 | 800 | 1632 | 768 | 32 | 2^−138.8 |
| ML-KEM-768 | 3 | 2 | 2 | 10 | 4 | 192 | 3 | 1184 | 2400 | 1088 | 32 | 2^−164.8 |
| ML-KEM-1024 | 4 | 2 | 2 | 11 | 5 | 256 | 5 | 1568 | 3168 | 1568 | 32 | 2^−174.8 |

Seed format: 64 bytes (d‖z). FIPS 203 says "NIST recommends using ML-KEM-768 as the default parameter set", and IR 8547 final repeats it. FIPS 203 also says "When initially establishing cryptographic protections for data, the strongest possible parameter set should be used" [6][10].

### ML-DSA (FIPS 204): q = 8380417, ζ = 1753, d = 13

| Parameter set | (k,ℓ) | η | τ | λ | γ1 | γ2 | β | ω | Category | Public key | Private key | Signature | Repetitions (FIPS / errata) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ML-DSA-44 | (4,4) | 2 | 39 | 128 | 2^17 | (q−1)/88 | 78 | 80 | 2 | 1312 | 2560 | 2420 | 4.25 / **4.36** |
| ML-DSA-65 | (6,5) | 4 | 49 | 192 | 2^19 | (q−1)/32 | 196 | 55 | 3 | 1952 | 4032 | 3309 | 5.1 / **5.14** |
| ML-DSA-87 | (8,7) | 2 | 60 | 256 | 2^19 | (q−1)/32 | 120 | 75 | 5 | 2592 | 4896 | 4627 | 3.85 / **3.91** |

Seed format: 32 bytes (ξ). ML-DSA has no "shared secret". The signing loop bound is ≥ 821 if bounded at all (errata) [5][7].

## 7. CSWP 39 (crypto agility) and NCCoE SP 1800-38 (migration to PQC)

### CSWP 39: Considerations for Achieving Crypto Agility

- **Status:** final 2025-12-19. Superseded in place by **CSWP 39 upd1** on 2026-06-29 [29]. The upd1 change (Appendix C) rewrites §2.3 so that it no longer says IR 8547 disallows 112-bit in 2031. It now refers to the "revised transition strategy" in IR 8547 and SP 800-131A r3 [30].
- **Main recommendations** [30]:
  - **Protocols** (§3): explicit algorithm identifiers; managed mandatory-to-implement sets; integrity protection of algorithm negotiation; advance notice of changes.
  - **Hybrids** (§3.2.4): prefer **separate classical and PQC roots of trust** over a hybrid root, because "once the traditional PKI is no longer needed, one can simply stop issuing certificates under the traditional root". Hybrids "increase protocol complexity".
  - **Implementations** (§4): use provider-style crypto APIs with administrator-set **policy** (e.g., allow decrypt-only for a retired algorithm); kernel APIs; **service mesh**; embedded and hardware constraints; a **"crypto gateway" / bump-in-the-wire** for legacy systems that "intercept[s] and perform[s] cryptographic functions externally".
  - **Organization** (§5): a governance loop.
    1. Identify standards and mandates.
    2. **Inventory cryptography with an asset-centric approach.**
    3. Fill tool gaps with "automated data and cryptographic discovery capabilities, including algorithms and key lengths".
    4. Use a "cryptographic policy-informed risk assessment engine" with **crypto-agility KPIs**.
    5. Prioritize, then migrate or compensate (zero trust).
  - **Future work** (§6): maturity models; "agility-aware design"; a **common crypto API**, which NIST says industry consortia "are in the best position" to develop.
- OMB M-26-15 Appendix A makes these points operational for agencies. It cites CSWP 39 and requires that "the choice of which algorithm or hybrid scheme to use must be specified in external configuration files, not compiled into the application binary". It also calls for an "Automated Cryptographic Inventory… dynamic, continuously updated" [31].

### NCCoE SP 1800-38 (Migration to Post-Quantum Cryptography)

- **Status on CSRC:** only preliminary drafts [37][38]:
  - **SP 1800-38A** (executive summary; 2023-04-24, comments closed 2023-06-08);
  - **SP 1800-38B** "Quantum Readiness: Cryptographic Discovery";
  - **SP 1800-38C** "Quantum Readiness: Testing Draft Standards for Interoperability and Performance" (B and C published 2023-12-19, comments closed 2024-02-20).

  No final volumes are listed. Companion **CSWP 48** maps the project's capabilities to CSF 2.0 and SP 800-53 (IPD 2025-09-18) [39] (page resolves; IPD date **UNVERIFIED** by fact-checker). The NCCoE project site returned HTTP 403 to automated fetches, so any updated drafts published only there are **(UNVERIFIED)**.
- **Recommendations:**
  - **38B** gives a functional test plan for discovery tools and a "multifaceted approach to start the discovery process that most organizations can start today", with an architecture that combines several discovery tools.
  - **38C** covers interoperability and performance testing of PQC in protocols, to cut duplicated testing across organizations [38].
- **Related, relevant to auth:**
  - **SP 800-78-6 and SP 800-73 (Parts 1 and 2) initial working drafts** (2026-06-12; "preliminary working materials, not formal public drafts"): PIV support for ML-DSA and ML-KEM using a "dual-stack model that preserves existing classical PIV keys and data objects" [40]. The "SP 800-73-6" revision number is **(UNVERIFIED)**; the CSRC page names only "SP 800-73 Part 1/Part 2".
  - **NIST IR 8587** (final 2026-09-15) on protecting identity and access tokens and assertions from forgery, covering key management and token verification [41].

## Implications for the project

1. **Implement exactly what is approved today: ML-KEM (all three parameter sets) and ML-DSA (all three, both pure and HashML-DSA).** Default to **ML-KEM-768** (NIST's stated default) and **ML-DSA-65**. Offer -1024 and -87 through the policy profile, not as the default; CNSA 2.0 profiles will likely need them, so check that in the NSA research dimension. Add SLH-DSA third (FIPS 205 is stable with no errata) as the non-lattice signature hedge. **Do not ship FN-DSA or HQC** until IPDs exist. Treat them as feature-flagged experiments, labelled "pre-standard".
2. **Make seed-only private keys the canonical storage and serialization format**: 64-byte `d‖z` and 32-byte `ξ`, as allowed by the FAQ revised 2026-06-16 [27]. Expanded keys are a cache, never an interchange format. Protect seeds as private keys. Note that FN-DSA will reportedly forbid seed export [20], so the key-format abstraction must be per-algorithm.
3. **Encode every FIPS "shall" as a test, keyed to its section number**, and run the tests in CI:
   - the ek modulus check;
   - the dk hash check and the ciphertext-length check on *every* Decaps;
   - ML-DSA `pk`/`σ` length checks that return `false`;
   - ctx ≤ 255 with Verify returning `false`, per the errata;
   - signing loop bound absent or ≥ **821**, with uniform failure behavior;
   - no floating point;
   - destruction (zeroization) of intermediates;
   - RBG strength per parameter set.

   Treat SP 800-227 RS1–RS11 and RM1–RM5 as an audit checklist, mapped to the code.
4. **Track errata as first-class artifacts.** Mirror the two official `.xlsx` errata files into the repo as JSON. Annotate the source wherever the code differs from the published FIPS text: Montgomery reduction (App. A), Power2Round, µ‖w1, and so on. Pin the errata version in release notes.
5. **The ML-DSA API should be hedged by default**, with deterministic signing only behind an explicit `unsafe_deterministic` flag and documented side-channel caveats. Pure ML-DSA is the default. HashML-DSA requires a separate key pair (enforce this in the key metadata). The API should accept only digests of at least 2λ bits. Provide an **external-µ API** (`sign_mu` / `verify_mu`) matching NIST's FAQ for HSM, KMS and remote-signer splits. Generating `rnd` in the signing component follows the FAQ's example design; it is a sound design choice, not a quoted NIST "must" [28].
6. **Treat verification as secret-dependent.** FIPS 204 flags verification of bearer-token signatures as sensitive [7]. For JWT, session and OIDC token checking, keep verification constant-time with respect to the signature and message, not only the key. This is a direct opening for the founder's side-channel expertise.
7. **Hybrid KEMs:** ship only combiners that preserve IND-CCA, `H(K1, K2, c1, c2, ek1, ek2, domain_sep)` with SHA3 (SP 800-227 §4.6.3). X-Wing and the IETF TLS hybrids belong in their own protocol-specific profiles. **Never expose `KDF(K1‖K2)` as a generic option.** Order the inputs as the protocol specifies (IR 8547 now allows `T‖Z`), and put a domain separator in every composite.
8. **The policy engine needs two layers:**
   - (a) the **NIST algorithm-standard layer**: IR 8547 Tables 2/4, with all classical ≥112-bit deprecated after 2030 and disallowed after 2035;
   - (b) **jurisdiction overlays**: OMB M-26-15 (PQC key establishment by 2030-12-31 and signatures by 2031-12-31 for HVA and high-impact systems; TLS 1.3 by 2030-01-02) and CNSA 2.0.

   Represent the dates as data, because SP 800-131A r3 and SP 800-56C r3 are still pending.
9. **Plan a FIPS 140-3 path from day one.** SP 800-227 RS2 and FIPS 204 §5.4 assume a validated module. An open-source library cannot claim validation by itself. Design a small "module boundary" crate or package that can be validated by CMVP (ACVP vectors, a self-test/KAT harness, zeroization), and keep the rest of the ecosystem outside it. EO 14412 says CMVP processes for PQC are being accelerated [10].
10. **Build the inventory and discovery tool (CBOM) and the config-driven agility layer into the toolkit early.** NIST CSWP 39, NCCoE SP 1800-38B and OMB M-26-15 all name automated inventory plus algorithm choice made in external configuration as the baseline expectation [30][31][38]. The later nginx/Caddy-style gateway maps directly onto CSWP 39's "crypto gateway" pattern.

## Open questions

1. **FIPS 206 IPD timing and final text:** NIST proposed fixed-point keygen and signing on 2026-09-28 [42]. Whether that lands in the IPD, plus key-recovery mode and the seed-export ban (not addressed in the 2026-09-28 post), are all still provisional [20][42].
2. **HQC draft FIPS:** its number (FIPS 207 is unconfirmed), its key format (seed-only is reported, not confirmed), and when its comment period opens.
3. **SP 800-56C Rev. 3 draft:** what "flexible formatting of hybrid shared secrets" means concretely, and whether X-Wing and the IETF TLS concatenation hybrids will be approved as written.
4. **SP 800-131A Rev. 3 final:** whether it adopts IR 8547 final's flattened deprecation of 128-bit classical algorithms after 2030, and what it says about SHA-1 and 224-bit hashes.
5. **Will NIST issue FIPS 204 Rev. 1 or an errata release?** The 12 items include a normative number (821). Also, will ACVP/CAVP add tests for the seed-input and external-µ interfaces (the FAQ says "should be available")?
6. **NCCoE SP 1800-38:** are there post-2023 updated drafts or finals on nccoe.nist.gov, which blocked automated access? And what are CNSA 2.0's current parameter and timeline requirements? (Out of scope here; the NSA PDF fetch returned 403.)

## Sources

1. FIPS 203 CSRC page — https://csrc.nist.gov/pubs/fips/203/final — dates, planning note 2025-11-17, related pubs.
2. FIPS 204 CSRC page — https://csrc.nist.gov/pubs/fips/204/final — dates, planning note 2026-07-31, FAQ note 2025-01-31.
3. FIPS 205 CSRC page — https://csrc.nist.gov/pubs/fips/205/final — dates, no errata, link to SP 800-230.
4. FIPS 203 errata spreadsheet — https://csrc.nist.gov/files/pubs/fips/203/final/docs/fips-203-potential-updates.xlsx — 2 errata items.
5. FIPS 204 errata spreadsheet — https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx — 12 errata items including loop bound 821.
6. FIPS 203 PDF — https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf — input checks, key-pair check, parameter tables, failure rates, ML-KEM-768 default, seed handling.
7. FIPS 204 PDF — https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf — hedged/deterministic, RBG strength, length checks, intermediate values, HashML-DSA, ctx, Tables 1–3.
8. Federal Register 2024-17956 (API record) — https://www.federalregister.gov/api/v1/documents/2024-17956.json — effective 2024-08-14.
9. NIST IR 8547 final CSRC page — https://csrc.nist.gov/pubs/ir/8547/final — final 2026-10-27, EO 14412 / M-26-15 linkage.
10. NIST IR 8547 final PDF — https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf — transition tables, hybrids, ML-KEM-768 default, federal deadlines, FN-DSA/HQC status.
11. NIST IR 8547 IPD PDF — https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf — the draft's two-tier tables (for the diff).
12. SP 800-227 CSRC page — https://csrc.nist.gov/pubs/sp/800/227/final — draft 2025-01-07, final 2025-09-18.
13. SP 800-227 PDF — https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf — RS/RM requirements, input checking, combiners, CCA warning.
14. SP 800-131A Rev. 3 IPD page — https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd — still draft (2024-10-21).
15. SP 800-133 Rev. 3 IPD page — https://csrc.nist.gov/pubs/sp/800/133/r3/ipd — seed expansion, KEM key generation, 2026-04-17.
16. SP 800-56C Rev. 2 page — https://csrc.nist.gov/pubs/sp/800/56/c/r2/final — planning note 2026-01-06 (to be revised).
17. NIST news "NIST to Update SP 800-56A and Revise 800-56C" — https://csrc.nist.gov/News/2026/nist-to-revise-key-establishment-recommendations — revision goals (KEM Z, hybrid formatting, KMAC).
18. SP 800-230 IPD page — https://csrc.nist.gov/pubs/sp/800/230/ipd — 2^24-limited SLH-DSA sets, dates.
19. SP 800-230 IPD PDF — https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-230.ipd.pdf — parameter table and sizes.
20. Perlner, "FIPS 206 Status Update" (NIST, 2025) — https://csrc.nist.gov/csrc/media/Presentations/2025/fips-206-fn-dsa-(falcon)/images-media/fips_206-perlner_2.1.pdf — IPD "awaiting approval", provisional FN-DSA design decisions.
21. NIST news "NIST Selects HQC as Fifth Algorithm" (2025-03-11) — https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption — HQC timeline.
22. NIST PQC project page — https://csrc.nist.gov/projects/post-quantum-cryptography — Falcon and HQC "underway".
23. NIST IR 8610 CSRC page — https://csrc.nist.gov/pubs/ir/8610/final — Round 3 candidates, 2026-05-14.
24. NIST IR 8610 PDF — https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8610.pdf — timeline, 2026-08-14 tweak deadline, 2027 conference.
25. NIST Round 3 Additional Signatures page — https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures — HAWK withdrawn.
26. HAWK official site — https://hawk-sign.info/ — withdrawal 2026-07-29 and reason.
27. NIST PQC FAQs — https://csrc.nist.gov/projects/post-quantum-cryptography/faqs — seed-format answer (rev. 2026-06-16), hybrids, stateful HBS.
28. NIST FAQ response on FIPS 204 §6 / external mu (2025-03-19) — https://csrc.nist.gov/csrc/media/Projects/post-quantum-cryptography/documents/faq/fips204-sec6-03192025.pdf — external-µ interfaces.
29. CSWP 39 upd1 CSRC page — https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final — final 2025-12-19, update 2026-06-29.
30. CSWP 39 upd1 PDF — https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.39-upd1.pdf — agility recommendations, Appendix C change.
31. OMB M-26-15 (2026-06-24) — https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf — federal deadlines, hybrid TLS, config-driven crypto, automated inventory.
32. SP 800-57 Pt1 Rev. 6 IPD page — https://csrc.nist.gov/pubs/sp/800/57/pt1/r6/ipd — 2025-12-05 draft contents.
33. SP 800-208 page — https://csrc.nist.gov/pubs/sp/800/208/final — final 2020-10-29, no revision.
34. CSRC draft-publications listing (sorted by release date) — https://csrc.nist.gov/publications/search?sortBy-lg=releasedate+DESC&status-lg=Draft — no FIPS 206/HQC/56C r3 drafts. SP 800-185r1, 800-108r2 pre-draft present.
35. CSRC "post-quantum" publication search — https://csrc.nist.gov/publications/search?keywords-lg=post-quantum&sortBy-lg=releasedate+DESC — latest PQC publications.
36. SP 800-131A Rev. 3 IPD PDF — https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar3.ipd.pdf — proposed 112-bit deprecation, PQC "Acceptable".
37. SP 1800-38A preliminary draft page — https://csrc.nist.gov/pubs/sp/1800/38/iprd — 2023-04-24.
38. SP 1800-38B/C preliminary draft page — https://csrc.nist.gov/pubs/sp/1800/38/iprd-(1) — 2023-12-19, discovery and interoperability volumes.
39. CSWP 48 IPD page — https://csrc.nist.gov/pubs/cswp/48/mapping-migration-to-pqc-project-capabilities-to-r/ipd — mapping to CSF/SP 800-53, 2025-09-18.
40. SP 800-78-6 initial working draft page — https://csrc.nist.gov/pubs/sp/800/78/6/iwd — PIV PQC (ML-DSA/ML-KEM) dual-stack, 2026-06-12.
41. NIST IR 8587 page — https://csrc.nist.gov/pubs/ir/8587/final — token/assertion protection, final 2026-09-15.
42. Perlner (NIST FIPS 206 team), pqc-forum "New plan for FN-DSA" (2026-09-28) — https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/7z-y5qp-W2Y/m/a11CmUsuBQAJ — fixed-point keygen (32.32) and signing (64.64); one KAT-validated signing procedure. (Added by fact-checker.)

Secondary sources (used only to find primaries; claims taken only from them are marked UNVERIFIED): Wikipedia "NIST Post-Quantum Cryptography Standardization" (https://en.wikipedia.org/wiki/NIST_Post-Quantum_Cryptography_Standardization), DigiCert FN-DSA blog (https://www.digicert.com/blog/quantum-ready-fndsa-nears-draft-approval-from-nist), freenode "seed-only keys for HQC" (https://freenode.net/article/nist-leans-toward-seed-only-keys-for-hqc-in-draft-fips-207), postquantum.com IR 8547 diff (https://postquantum.com/security-pqc/nist-ir-8547-final/), and HAWK-withdrawal coverage (https://www.postquantumsecurity.org/publications/ai_pqc_signature.html).

## Verification log

Adversarial fact-check run on 2026-12-04. Each claim was checked against a primary source fetched independently: the PDF text was extracted with pdftotext, and the `.xlsx` errata files were parsed directly with Excel serial dates converted. All 24 cited URLs that were spot-checked returned HTTP 200, except the two FIPS 206/207 IPD URLs and the SP 800-131A r3 `/final` URL, which the report correctly says return 404.

| # | Claim | Verdict | Source used |
|---|---|---|---|
| 1 | FIPS 203/204/205 published 2024-08-13, effective 2024-08-14; FR doc 2024-17956 quote | Confirmed | https://www.federalregister.gov/api/v1/documents/2024-17956.json ; https://csrc.nist.gov/pubs/fips/203/final |
| 2 | FIPS 203 planning note 2025-11-17; 2 errata items (2025-03-31 App. A zeta; 2025-10-17 Alg. 15 comment v→w) | Confirmed | https://csrc.nist.gov/files/pubs/fips/203/final/docs/fips-203-potential-updates.xlsx |
| 3 | FIPS 204 errata: 12 items, "Last updated 7/31/2026", dates and content of every row | Confirmed | https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx |
| 4 | Sign_internal loop bound 814→821; repetitions 4.36/5.14/3.91; other App. C bounds 481 / 298 (894 B) / 121 (221 B); uniform-failure rule | Confirmed (errata row 12 + FIPS 204 App. C Table 3) | fips-204-potential-updates.xlsx ; https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf |
| 5 | FIPS 205 has no errata file | Confirmed (no errata link on page) | https://csrc.nist.gov/pubs/fips/205/final |
| 6 | IR 8547 final 2026-10-27, ERB approval 2026-10-21, adds David Cooper, abstract cites EO 14412 / M-26-15 | Confirmed | https://csrc.nist.gov/pubs/ir/8547/final ; https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf |
| 7 | IR 8547 final Tables 2/4: all ≥112-bit (EdDSA ≥128) "Deprecated after 2030, Disallowed after 2035"; IPD had ≥128 "Disallowed after 2035" only | Confirmed | NIST.IR.8547.pdf ; https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf |
| 8 | IR 8547 final: ML-KEM-768 default; T‖Z ordering; ML-DSA-44 RBG footnote; HQC/FALCON FIPS "under development"; CMVP acceleration | Confirmed | NIST.IR.8547.pdf |
| 9 | Federal deadlines 2030-12-31 (KE), 2031-12-31 (sigs), TLS 1.3 by 2030-01-02 | Dates confirmed; **TLS 1.3 attribution corrected** to EO 14306 + M-26-15 (not EO 14412) | https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf ; NIST.IR.8547.pdf |
| 10 | M-26-15 Appendix A: hybrid TLS "combined (e.g., concatenated)"; config-file algorithm choice; automated inventory | Confirmed | M-26-15 PDF |
| 11 | SP 800-227 final 2025-09-18, draft 2025-01-07, authors; RS1–RS11 / RM1–RM5 texts | Confirmed; **key-confirmation RS list corrected** to the document's own wording | https://csrc.nist.gov/pubs/sp/800/227/final ; https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf |
| 12 | SP 800-227 `KDF(K1,K2)` "does not preserve IND-CCA security, regardless of the properties of the KDF"; KeyCombineCCA_H with SHA-3 | Confirmed | NIST.SP.800-227.pdf |
| 13 | FIPS 203 input checks (ek type/modulus, dk/ct type, hash check, "Ciphertext checking shall be performed with every execution", "shall not be run with an encapsulation key that has not been checked"), ML-KEM-768 default, "strongest possible parameter set" | Confirmed | https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf |
| 14 | ML-KEM and ML-DSA parameter tables (sizes, failure rates, k/ℓ/η/τ/β/ω) | Confirmed (FIPS text + size formulas recomputed) | NIST.FIPS.203.pdf ; NIST.FIPS.204.pdf |
| 15 | FIPS 204 quotes: bearer-token verification sensitive; length mismatch "shall return false"; hedged-only sufficient; pure preferred | Confirmed | NIST.FIPS.204.pdf |
| 16 | NIST FAQ seed-format answer, last revised 2026-06-16 | Confirmed | https://csrc.nist.gov/projects/post-quantum-cryptography/faqs |
| 17 | External-µ FAQ: interfaces Sign_mu / Sign_internal_mu, SHAKE256 requirement; "rnd must be generated in the signing module" | Interfaces confirmed; **"must" overstated, corrected** (example design only) | https://csrc.nist.gov/csrc/media/Projects/post-quantum-cryptography/documents/faq/fips204-sec6-03192025.pdf |
| 18 | FIPS 206: no IPD (404); Perlner 2025 provisional design (binary64, no FMA, randomized only, no seed export) | Confirmed as of 2025 slides; **stale: superseded by 2026-09-28 fixed-point plan** | https://csrc.nist.gov/csrc/media/Presentations/2025/fips-206-fn-dsa-(falcon)/images-media/fips_206-perlner_2.1.pdf ; https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/7z-y5qp-W2Y/m/a11CmUsuBQAJ |
| 19 | HQC selected 2025-03-11; "draft … in about a year"; "finalize … in 2027"; no draft today | Confirmed | https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption ; https://csrc.nist.gov/projects/post-quantum-cryptography |
| 20 | IR 8610 (May 2026): 9 Round 3 candidates, Round 2 ended 2026-05-14, tweaks due 2026-08-14, conference H1 2027, SNOVA not stable | Confirmed | https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8610.pdf |
| 21 | HAWK withdrawn 2026-07-29 after key-recovery attack ("approximately halves the block size") | Confirmed; attribution to Anthropic confirmed on HAWK team site | https://hawk-sign.info/ ; https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures |
| 22 | SP 800-230 IPD 2026-04-13, comments to 2026-06-12, six "-24" sets, sizes 3,856/7,752/14,944, pk 32/48/64 | Confirmed; quote wording corrected | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-230.ipd.pdf |
| 23 | SP 800-56C revision announcement 2026-01-06 and goals | Confirmed; "56B reaffirmed" **reworded** | https://csrc.nist.gov/News/2026/nist-to-revise-key-establishment-recommendations |
| 24 | SP 800-131A r3 still IPD (2024-10-21, comments to 2024-12-04) | Confirmed | https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd |
| 25 | SP 800-57 Pt1 r6 IPD 2025-12-05 / comments 2026-02-05 / posted 2026-03-02; SP 800-133 r3 IPD 2026-04-17, comments to 2026-06-16 | Confirmed | https://csrc.nist.gov/pubs/sp/800/57/pt1/r6/ipd ; https://csrc.nist.gov/pubs/sp/800/133/r3/ipd |
| 26 | CSWP 39 final 2025-12-19, upd1 2026-06-29 with Appendix C change re 2031 | Confirmed | https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final ; https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.39-upd1.pdf |
| 27 | SP 1800-38B/C preliminary drafts 2023-12-19, comments to 2024-02-20, no finals | Confirmed | https://csrc.nist.gov/pubs/sp/1800/38/iprd-(1) |
| 28 | IR 8587 final 2026-09-15; SP 800-78-6 IWD 2026-06-12 dual-stack | Confirmed; "SP 800-73-6" numbering left UNVERIFIED | https://csrc.nist.gov/pubs/ir/8587/final ; https://csrc.nist.gov/pubs/sp/800/78/6/iwd |

Still unverified after this pass: FN-DSA draft submitted for approval on 2025-08-28 (secondary sources only); the number "FIPS 207" for HQC; seed-only HQC keys; the pqc-forum HAWK post date 2026-07-28; the SP 800-185 r1 IPD and SP 800-108 r2 pre-draft status; the CSWP 48 IPD date; the "SP 800-73-6" numbering; the NCCoE-site-only drafts; and CNSA 2.0 requirements.
