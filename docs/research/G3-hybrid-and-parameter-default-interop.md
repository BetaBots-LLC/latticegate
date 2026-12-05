---
title: "G3: Which hybrid and parameter defaults can be FIPS-validated, hardware-backed and interoperable end to end"
date: 2026-12-04
status: research
accessed: 2026-12-04
scope: "IG D.S vs X-Wing and composite ML-KEM; SP 800-133r3 / SP 800-56Cr3; ML-DSA and ML-KEM parameter support in key stores, HSMs, KMS, IdPs and WebCrypto engines"
---

# G3: Hybrid and parameter defaults: FIPS validation, hardware backing and interop

## Summary

- **The latest IG still blocks X-Wing, and only because of key generation.** The FIPS 140-3 IG was last updated **2026-12-03**, and D.S was last modified 2026-11-20. Additional Comment 8b says X-Wing "cannot yet meet the requirements of Scenario 2 … although it uses an SP 800-56C one-step KDF as an approved combiner". The reason is that "seed expansion using SHAKE to generate the key pairs is not currently in SP 800-133" [1].
- **SP 800-133 Rev. 3 would probably fix this once final, but it is still a draft.** The IPD (2026-04-17; comments closed 2026-06-16) adds §4.2.2 seed expansion: "`K′ = XOF(seed || additional_input, L)`", naming SHAKE [3]. Filippo Valsorda's public comment reads X-Wing's seed derivation as "an XOF seed-expansion compliant with Section 4.2.2" [4]. NIST has not responded, and there is no second draft or final. The page history still shows only "04/17/26 … (Draft)" [2].
- **SP 800-56C Rev. 3 does not matter for X-Wing.** There is still no draft (planning note of 2026-01-06 only) [5][6]. IG D.S already allows "shared secrets … ordered arbitrarily" [1]. NIST has said it does "not propose to approve the X25519 and X448 key exchange schemes" (2025-07-29) [7]. Under any revision, X25519 stays "non-approved but allowed … no security claimed" [1].
- **Composite `id-MLKEM768-X25519-SHA3-256` (OID 1.3.6.1.5.5.7.6.58) is the validatable form of the same bytes.** Its combiner `SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label)` with label `5c2e2f2f5e5c` is byte-identical to X-Wing's. Its default KeyGen "calls the two key generation functions of the component algorithms independently" [11][13]. That avoids the SHAKE seed-expansion problem. Encapsulation keys and ciphertexts are wire-identical. Only the private-key format differs (96-byte `mlkemSeed || tradSK` vs a 32-byte seed) [11][13].
- **Composite ML-KEM is in the RFC Editor queue but has no RFC number.** IESG state is "RFC Ed Queue" and RFC Editor state is "In Progress", with RPC status "Awaiting Editor Assignment" since 2026-10-28. Revision **-24 was posted today (2026-12-04)** and changed only dates and regenerated test vectors [10][11].
- **CAVP is getting ready but has not approved anything yet.** ACVP-Server v1.1.0.44 (2026-12-01) adds X-Wing keyGen/encapDecap on **Demo only** and says it "will not be enabled on ACVTS Prod" while X-Wing is a draft. XECDH (X25519) testing went to Prod on 2026-06-01 [14][15].
- **The ML-DSA parameter set that is hardware-backed everywhere is 65, then 87. ML-DSA-44 is the one that is missing.** Apple Secure Enclave has only `MLDSA65`/`MLDSA87` [30]. Android 17 Keystore exposes "ML-DSA-65, and ML-DSA-87" [31]. AWS KMS, AWS CloudHSM, PKCS#11 3.2 and Thales Luna 7.9 cover 44/65/87 [22][24][21][20].
- **Cloud KMS support is uneven.** AWS KMS has ML-DSA-44/65/87 and ML-KEM-512/768/1024 in FIPS 140-3 Level 3 HSMs, but no hybrid and no X25519 [22][23]. Google Cloud KMS has ML-DSA, ML-KEM and X-Wing (`KEM_XWING`, "Recommended"), but **only at the `software` protection level** [26]. Azure Key Vault and Managed HSM list **no** PQC key types (pages updated 2026-11-17 and 2026-06-12) [27][28].
- **No HSM, KMS or PKCS#11 standard offers X-Wing as a hardware-held key.** PKCS#11 v3.2 (OASIS Standard, 2026-06-03) defines `CKM_ML_KEM`, `CKM_ML_DSA`, `CKA_SEED` and `C_EncapsulateKey`, with no hybrid mechanism [21]. A composite key can be split, with ML-KEM in the HSM or KMS and the classical half elsewhere. An X-Wing seed cannot be split.
- **IdP and WebCrypto support is new and concentrated in the last week.** authentik 2026.11.0 (2026-12-03) signs OIDC tokens with ML-DSA-44/65/87 from software keys [32][33]. Keycloak `main` has a generated ML-DSA key provider defaulting to **ML-DSA-65**, behind a feature flag and unreleased [34]. go-oidc v3.22.0 (2026-12-03) verifies ML-DSA-44/65/87 on Go 1.27+ [35]. Chrome 155 ships ML-KEM-768/1024, ML-DSA-44/65/87 and X-Wing [36]. Node, Bun and Workers have ML-KEM/ML-DSA but **no X-Wing** [38][39][40].

---

## 1. Can the app-layer hybrid KEM default be FIPS-validated?

### 1.1 What IG D.S says today (primary text)

The IG PDF fetched on 2026-12-04 reads "Last Update: December 3, 2026". D.S shows Original Publishing Date 2025-09-02 and Last Modified Date 2026-11-20 [1]. The parts that matter:

| Element | Exact wording / rule | Source |
|---|---|---|
| Scenario 1 | "shall show compliance with FIPS 203 and SP 800-227, which includes module implementation of the encapsulation and decapsulation key checks" | [1] |
| Scenario 2 definition | "Hybrid scheme that uses an approved ML-KEM … plus one (or more) non-ML-KEM to combine shared secrets via an approved key combiner as specified in SP 800-227 Section 4.6.2". The non-ML-KEM "may either be approved … or non-approved (e.g., X25519 or X448)". | [1] |
| Non-approved component | Classified as "non-approved but allowed algorithm with no security claimed". It "shall only be allowed within the context of an approved ML-KEM hybrid scheme". It cannot be "a separate and independent API call in cases such as a software library", and "It cannot be enforced by operator guidance". | [1] |
| Five mandatory items | (1) approved ML-KEM; (2) a non-ML-KEM; (3) an approved combiner; (4) "does not offer arbitrary hybrid scheme combinations but instead enforces a pre-defined set(s)"; (5) "the module controls, at minimum, the shared secret sequencing logic (e.g., concatenation ordering)" | [1] |
| Combiner option 1 | SP 800-56C one-step/two-step KDF over the concatenation. "Note, the shared secrets can be ordered arbitrarily (previously, SP 800-56C required that an approved shared secret must come first)". HKDF counts. The TLS 1.3 KDF CVL counts only inside TLS 1.3. | [1] |
| Combiner option 2 | SP 800-133 §6.3 (concatenation/XOR/HMAC). It "cannot combine shared secrets that are NOT already keys" "nor can it incorporate non-approved schemes", so it is **unusable with X25519**. | [1] |
| CAVP | Option 1: component testing plus KDA (or TLS 1.3 KDF CVL). Option 2: "end-to-end CAVP tests for the full KEM-Hybrid scheme … (if available within CAVP)". The IG "will be updated to reflect the specific CAVP tests after it becomes available". | [1] |
| AC 8a | "The TLS 1.3 hybrid key exchange (specified in RFC 10024) may meet the requirements of Scenario 2 … SecP256r1MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024." | [1] |
| **AC 8b** | "The X-Wing hybrid KEM … **cannot yet meet** the requirements of Scenario 2 of this IG although it uses an SP 800-56C one-step KDF as an approved combiner. At minimum, an update is needed to SP 800-133 to approve the X-Wing seed generation method, since seed expansion using SHAKE to generate the key pairs is not currently in SP 800-133." | [1] |
| 2026-11-20 change log | "(Admin update) Additional Comment 8b: Updated the draft hybrid TLS 1.3 RFC reference to the published RFC 10024. Included TLS 1.3 KDF CVL as a valid key combiner…". The log labels it 8b, but in the current text RFC 10024 is item **8a**. | [1] |

> [!warning] The blocker is key generation, not the combiner
> CMVP concedes that X-Wing's combiner is an approved SP 800-56C one-step KDF. The only blocker it names is the SHAKE256 expansion of the 32-byte seed into the ML-KEM `(d, z)` and the X25519 scalar [1]. X-Wing -11 specifies `expanded = SHAKE256(sk, 96*8)`, `ML-KEM-768.KeyGen_internal(expanded[0:32], expanded[32:64])`, `sk_X = expanded[64:96]` [13]. A hybrid with the **same combiner** and **independently generated** component keys has no such blocker.

A related rule from IG 10.3.A (modified 2026-08-19) eases seed storage: "For key pairs generated from stored seeds per FIPS 203 (section 3.3) or FIPS 204 (section 3.6.3) … Subsequent generations of the key pair from the stored seed are considered a reconstitution of the key pair and a PCT is not required" [1]. So X-Wing's re-expansion of the key on every decapsulation would not trigger repeated PCTs once seed expansion itself is approved.

### 1.2 Does SP 800-133 Rev. 3 (IPD) make X-Wing validatable?

**Status (checked 2026-12-04).** The IPD was published 2026-04-17 and comments closed 2026-06-16. A planning note of 2026-06-30 posted the received comments. The document history lists only the 04/17/26 draft, with no 2pd and no final [2]. The CSRC "drafts open for comment" list does not include SP 800-133 [8].

**What the IPD says (§4.2, lines 409–480 of the IPD text) [3]:**
- "Asymmetric key-pair generation algorithms may use random values derived from a KDK. Random values used to generate a key pair shall not be used for any other purpose."
- If multiple keys come from one derivation process, "the random values and keys shall be selected from disjointed (i.e., non-overlapping) segments of the key-derivation process output."
- §4.2.2 "Derivation of Initial Values Using Seed Expansion": "Examples of approved XOFs include SHAKE (see FIPS 202) and ASCON-XOF". The first approved method is "`K′ = XOF(seed || additional_input, L)`", where additional_input is "the optional unique value".
- "The original random value (i.e., the KDK) used for seed expansion shall not be used across multiple devices or parties."
- "The security strength supported by the underlying seed-expansion algorithm shall meet or exceed the security strength requirements of any keys generated."
- It "supersedes the requirement that seeds … be fresh … and obtained directly from an RBG, as stated in … FIPS 203, Sec. 3.3; FIPS 204, Sec. 3.6".
- The reviewer notes ask how the requirements "fit with storing keys as seeds (e.g., for ML-KEM) and performing hybrid (i.e., combined classical and post-quantum) implementations?" [2].

**Mapping X-Wing onto §4.2.2.** `SHAKE256(sk, 96)` is `XOF(seed || ε, 768 bits)`. The ML-KEM `(d, z)` and the X25519 scalar come from disjoint segments [0:64] and [64:96]. SHAKE256 strength (256-bit) exceeds ML-KEM-768's category 3 [13][3]. On a literal reading, the ML-KEM half becomes approved key generation.

**Public comments show the interpretation is not settled [4]:**
- **Valsorda (2026-04-22):** X-Wing's seed derivation (as re-specified in draft-irtf-cfrg-hybrid-kems-10 / concrete-hybrid-kems-03) "is an XOF seed-expansion compliant with Section 4.2.2". However, "the generation of the P-256/P-384 side of the same hybrid is not approved … This doesn't look easily solvable". The composite drafts "are out of scope, because they don't derive the ML-KEM or ML-DSA seeds". He asks NIST to state explicitly that deriving approved and non-approved keys from one KDK is acceptable, "Since this is the reality of all widely deployed approved + non-approved hybrids like X-Wing".
- **Google (2026-05-26):** asks NIST to move seed expansion into §5.2 as "generic approved KDMs" [4].
- Several commenters (Lightship, Thales, DEKRA, Bank of America and others) raise section renumbering, hybrid fail-closed behaviour, and per-component domain separation [4]. None of these comments has a NIST response yet.

**Verdict on (1a).** SP 800-133r3 as drafted is very likely sufficient for the ML-KEM half of X-Wing. CMVP said "at minimum, an update is needed to SP 800-133". Even after 800-133r3 is final, IG D.S AC 8b must still be rewritten before labs can claim it, and the X-Wing CAVP test (now Demo-only) must reach Prod [1][14]. No public date exists for either step. **(Forecast, not evidence:** given 800-133 r2's history, a final is plausible in 2027 and an IG update follows it, so plan for 6–18 months.)

### 1.3 Does SP 800-56C Rev. 3 matter?

- **Status:** "NIST has decided to revise this publication" (planning note 2026-01-06). No Rev. 3 draft is linked [5]. The announcement gives no draft timeline [6]. SP 800-56C is not on the open-drafts list [8].
- **Goals:** "Allow the shared secret Z to incorporate a shared secret obtained from an approved key-encapsulation mechanism (KEM)", "Allow greater flexibility in the formatting of hybrid shared secrets", and approve KMAC for extraction [6]. IR 8547 (final 2026-10-27) adds that "Z′=T||Z is also allowed" and that "The order of the shared secrets will need to be specified at the protocol level" [9].
- **Already superseded in practice:** IG D.S already lets SP 800-227 combiners order secrets arbitrarily [1]. IR 8547: "as long as at least one of the inputs to an approved composite (i.e., hybrid) key-establishment technique comes from an approved key-establishment scheme, the combination can be FIPS 140-validated, even if other inputs are disallowed" [9].
- **X25519 will stay non-approved.** NIST's 2025-07-29 proposal: "NIST does not propose to approve the X25519 and X448 key exchange schemes" [7]. The 2026-01-06 announcement repeats the goal to "Approve x-coordinate-only implementations of certain … ECC key-agreement schemes" and "Align with the curve requirements … in SP 800-186", without mentioning X25519 [6].

**Verdict on (1b):** 56Cr3 changes nothing for X-Wing or composite X25519 hybrids. The combiner already qualifies, and X25519 remains a no-security-claimed component under either revision.

### 1.4 Is composite `id-MLKEM768-X25519-SHA3-256` the validatable alternative?

**Status (datatracker API and history, 2026-12-04) [10]:**

| Field | Value |
|---|---|
| Current revision | **-24**, uploaded **2026-12-04** (expires 2027-06-07) |
| Stream / IESG state | "Submitted to IESG for Publication" / **"RFC Ed Queue"** |
| RFC Editor | state "In Progress"; RPC status "Awaiting Editor Assignment" (changed 2026-10-28) |
| IANA | Action "RFC-Ed-Ack"; Expert Reviews OK; Review "Version Changed - Review Needed" (because of -24) |
| Intended status | Proposed Standard; **no RFC number assigned** |
| -23 → -24 diff | Dates plus **regenerated example/test-vector values** (tradCT, tradPK, combined KDF inputs, shared secrets). No normative text change found by `diff` [11] |

> [!warning] Test vectors moved today
> Any implementation pinned to -23 example vectors will fail against -24. Pin the vector set to the draft revision and re-pull at AUTH48.

**Construction comparison (from the primary texts):**

| Property | X-Wing (draft-connolly-cfrg-xwing-kem-11) | Composite `id-MLKEM768-X25519-SHA3-256` (-24) |
|---|---|---|
| Combiner | `SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ XWingLabel)`, label `5c2e2f2f5e5c` [13] | `SHA3-256(mlkemSS ‖ tradSS ‖ tradCT ‖ tradPK ‖ Label)`, label "5c2e2f2f5e5c" (hex) [11] |
| Public key | `pk_M ‖ pk_X` (1216 B) [13] | `mlkemPK ‖ tradPK` [11] |
| Ciphertext | `ct_M ‖ ct_X` (1120 B) [13] | `mlkemCT ‖ tradCT` [11] |
| Private key | 32-byte seed, SHAKE256-expanded [13] | `mlkemSeed ‖ tradSK` (64 + 32 B) [11] |
| KeyGen | joint, from one seed [13] | "calls the two key generation functions of the component algorithms independently". The X-Wing-style joint keygen "is also allowed" [11] |
| Interop clause | — | "an X-Wing implementation is considered to be a compliant implementation of id-MLKEM768-X25519-SHA3-256, but id-MLKEM768-X25519-SHA3-256 might not be considered a compliant implementation of X-Wing" (App. E.1) [11] |
| FIPS argument | blocked by IG D.S AC 8b [1] | App. D: "can be certified under SP.800-56Cr2 One-Step Key Derivation Option 1: H(x) = hash(x)". The 4-byte counter is omitted per the IG. The KDF puts the secrets first so that "tradCT ‖ tradPK ‖ Label can be considered part of OtherInput" [11] |
| HSM splitting | impossible (one seed feeds both halves) | possible. The draft says component keys "MAY be stored in separate cryptographic modules" [11] |
| Status | ISE "Submission Received", rev -11 (2026-09-23), no RFC [12] | RFC Ed Queue, rev -24 [10] |

**Verdict on (1c): yes, with conditions.**
1. With independent ML-KEM KeyGen from an approved DRBG, the composite needs no SHAKE seed expansion. The X25519 half falls into "non-approved but allowed … no security claimed". The combiner is the same SP 800-56C one-step KDF that CMVP already accepts for X-Wing [1][11].
2. The **module** must meet all five Scenario 2 items: a fixed suite list, module-controlled ordering, and no standalone X25519 service in approved mode [1].
3. CAVP Option 1 requires KDA testing of the one-step KDF. ACVP has a `KDA-OneStepNoCounter-Sp800-56Cr2` vector set whose sample registration includes SHA3 aux functions [15]. Whether its `fixedInfoPattern` model can express `tradCT ‖ tradPK ‖ Label` exactly is **UNVERIFIED**; the lab may cover that part by code review, as the IG permits for "non-CAVP testable aspects" [1].
4. **Caveat:** no CMVP certificate yet lists a composite ML-KEM or X-Wing "KEM-Hybrid" service. Certs #5588 and #5450 list no hybrid entries [17][18]. "Validatable" means the IG path exists, not that it has been done.
5. **Stronger FIPS variant:** `id-MLKEM768-ECDH-P256-SHA3-256` makes both components approved (ECDH P-256 is IG D.F KAS-SSC). It is also recommended in -24 §10.3 alongside X-Wing [11]. On AWS, both halves can live in KMS: ML-KEM `Decapsulate` plus ECDH P-256 `DeriveSharedSecret`. KMS ECDH supports only NIST curves (and SM2 in China), **not X25519** [22][23].

### 1.5 CAVP and CMVP signals in the last 6 months

| Date | Event | Source |
|---|---|---|
| 2026-06-01 (Prod) | ACVP v1.1.0.42: **XECDH keyGen/keyVer/SSC (RFC 7748)** testing for curve25519/curve448 | [14] |
| 2026-08-17 (Prod) | ML-KEM encapDecap / ML-DSA sigGen **FIPS203/204-tr1** with `keyFormats` (seed, expanded or both) | [14] |
| 2026-08-19 | IG 10.3.A: PCT rule for "key pairs generated from stored seeds" | [1] |
| 2026-11-20 | IG D.S admin update: RFC 10024, TLS 1.3 KDF CVL as a combiner | [1] |
| 2026-11-23 (Demo) / 2026-12-01 (release) | ACVP v1.1.0.44: **X-WING keyGen/encapDecap 1.0** against draft -11. "As the X-Wing standard is currently a draft, these algorithms will not be enabled on ACVTS Prod." | [14] |
| 2026-12-03 | IG "Last Update" (2.3.B, D.U admin edits; D.S unchanged) | [1] |

The Demo X-Wing vectors are a strong sign that CMVP intends to approve X-Wing eventually. They are not approval.

### 1.6 Decision table: KEM constructions

| Construction | Validatable today (IG D.S) | After 800-133r3 final + IG edit | Key in HSM/KMS today | Wire-compatible with X-Wing peers | CNSA 2.0 |
|---|---|---|---|---|---|
| ML-KEM-768 / 1024 (pure) | **Yes** (Scenario 1) | Yes | **Yes** (AWS KMS 512/768/1024; Luna; Marvell LS2) [22][19][17] | No | 1024 only |
| TLS RFC 10024 groups | **Yes** (AC 8a, TLS 1.3 only) | Yes | n/a (ephemeral) | No | see report 02 |
| Composite `MLKEM768-X25519-SHA3-256`, independent keys | **Yes, in principle** (Scenario 2; no cert yet) | Yes | **Partly.** ML-KEM half in AWS KMS; X25519 half software (no KMS X25519) [23] | **Yes** (same pk/ct/ss) | No |
| Composite `MLKEM768-ECDH-P256-SHA3-256` | **Yes, in principle**, both components approved | Yes | **Yes, fully** on AWS KMS (ML-KEM + ECDH P-256) [22][23] | No (different suite) | No |
| Composite `MLKEM1024-ECDH-P384-SHA3-256` | Yes, in principle | Yes | Yes on AWS KMS | No | Hybrid not required; pure ML-KEM-1024 preferred |
| X-Wing (seed keygen) | **No** (AC 8b) | Likely yes | **No HSM.** GCP KMS `KEM_XWING` is software-only [26] | Yes | No |

---

## 2. Parameter support across hardware key stores, HSM/KMS, IdPs and WebCrypto

Legend: ✅ supported; ❌ not supported; ⚠️ partial or flagged; — not applicable; ? not verified.

### 2.1 ML-DSA (signatures)

| Platform (version / date) | Key protection | 44 | 65 | 87 | Notes | Src |
|---|---|---|---|---|---|---|
| Apple CryptoKit (OS 26.0) | software | ❌ | ✅ | ✅ | Top-level types `MLDSA65`, `MLDSA87` only | [29] |
| **Apple Secure Enclave** (OS 26.0) | hardware | ❌ | ✅ | ✅ | `SecureEnclave/MLDSA65`, `/MLDSA87`, `/MLKEM768`, `/MLKEM1024`, `/P256`. No X-Wing | [30] |
| **Android 17 Keystore** (blog 2026-03-25) | TEE ("isolating sensitive key material from the main operating system") | ❌ | ✅ | ✅ | "The SDK exposes both ML-DSA-65, and ML-DSA-87". StrongBox not mentioned | [31] |
| **AWS KMS** (GA 2025-06) | FIPS 140-3 L3 HSM | ✅ | ✅ | ✅ | `RAW` ≤ 4 KB or `EXTERNAL_MU` (64-byte μ). No export | [22] |
| **AWS CloudHSM** (Client SDK 5) | HSM | ✅ | ✅ | ✅ | Vendor mechanisms `CKM_CLOUDHSM_ML_DSA`, `CKM_CLOUDHSM_EXT_MU_ML_DSA`, `CKP_CLOUDHSM_ML_DSA_44/65/87`. Library is "compliant with version 2.40" of PKCS#11, **not 3.2 names** | [24] |
| **Google Cloud KMS** | **software only** | ✅ | ✅ | ✅ | `PQ_SIGN_ML_DSA_{44,65,87}` (+`_EXTERNAL_MU`). "You can use the algorithms in this table with the following protection levels: software" | [26] |
| **Azure Key Vault / Managed HSM** | — | ❌ | ❌ | ❌ | Only EC, RSA, oct (pages updated 2026-11-17 / 2026-06-12) | [27][28] |
| **PKCS#11 v3.2** (OASIS Standard 2026-06-03) | spec | ✅ | ✅ | ✅ | `CKK_ML_DSA`, `CKM_ML_DSA(_KEY_PAIR_GEN)`, `CKP_ML_DSA_44/65/87`, `CKM_HASH_ML_DSA_*`, `CKA_SEED` ("At least one of CKA_SEED and CKA_VALUE must be specified on C_CreateObject") | [21] |
| **Thales Luna** FW 7.9.0+ (2025-07) | HSM; Luna T7 is cert **#5450** (2026-07-29, L3) | ✅* | ✅* | ✅* | `CKM_ML_DSA` key length 1312–2592 bits (= ML-DSA-44…87 pk sizes; *inferred*); "FIPS approved? Yes". "wrapping-off of ML-DSA and ML-KEM keys is not supported" | [19][20][18] |
| **Marvell LS2 HSM Family** (cert **#5588**, 2026-11-16, L3) | HSM | ✅ | ✅ | ✅ | Hurst reports 44/65/87. The cert page lists ML-DSA KeyGen/SigGen/SigVer (A6877) without parameter sets | [16][17] |
| Other ML-DSA HSM certs: Kryptus #5282, Crypto4A #5497, Sansec #5503, JN TASS #5567 | HSM, L3 | ? | ? | ✅ | Hurst: "All six are Level 3 and cover ML-DSA-87" | [16] |
| **authentik 2026.11.0** (2026-12-03) | software (DB-stored certs) | ✅ | ✅ | ✅ | `JWTSigningKeyTypes` includes `Mldsa44/65/87`. PyJWT shim per RFC 9964. "ML-DSA will work in FIPS mode in an upcoming patch release". The release notes say ML-DSA passkeys are accepted "although no authenticator supports them yet" | [32][33] |
| **Keycloak `main`** (unreleased 27.0) | software (generated) or Java keystore | ✅ | ✅ (default) | ✅ | `GeneratedMlDsaKeyProviderFactory`: `DEFAULT_ALGORITHM = Algorithm.ML_DSA_65`. Gated by `FeatureHelper.isMlDsaOAuthEnabled()`. OIDC issue #43692 still open, `status/triage`. 27.0 notes: WebAuthn ML-DSA experimental (`--features=webauthn-ml-dsa`). Latest release is 26.8.2 (2026-11-05) | [34] |
| **go-oidc v3.22.0** (2026-12-03) | verifier | ✅ | ✅ | ✅ | `//go:build go1.27`, `crypto/mldsa`. The stub returns false on older Go | [35] |
| **Chrome/Edge WebCrypto M155** | software, non-extractable CryptoKey | ✅ | ✅ | ✅ | ChromeStatus lists desktop/android/webview 155 | [36] |
| Firefox | — | ? | ? | ? | ChromeStatus: "Despite being neutral, Firefox is shipping anyway". MDN BCD marks Firefox `encapsulate*` as "preview". Report 12 says ML-KEM only behind a pref | [36][37] |
| Safari / WebKit | — | ❌ | ❌ | ❌ | BCD `encapsulateBits`: `false`. WebKit position "Neutral" | [36][37] |
| **Cloudflare Workers** | software | ✅ | ✅ | ✅ | Compat flag. "ML-KEM-512 and the draft's other algorithms are not supported" | [39] |
| **Bun 1.4.0** (2026-08-20) | software | ✅ | ✅ | ✅ | `crypto.subtle` sign/verify | [38] |
| **Node.js** (`main` docs) | software | ✅ | ✅ | ✅ | Stability 1.1. Requires OpenSSL ≥ 3.5 per footnotes | [40] |
| WebAuthn platform authenticators | hardware | ❌ | ❌ | ❌ | "no authenticator supports them yet" (authentik, 2026-12-03) | [32] |

### 2.2 ML-KEM and hybrid KEMs

| Platform | 512 | 768 | 1024 | X-Wing | Composite / other hybrid | Key protection | Src |
|---|---|---|---|---|---|---|---|
| Apple CryptoKit (26.0) | ❌ | ✅ | ✅ | ✅ `XWingMLKEM768X25519` | — | software | [29] |
| Apple Secure Enclave | ❌ | ✅ | ✅ | ❌ | — | hardware | [30] |
| Android 17 Keystore | ❌ | ❌ | ❌ | ❌ | "Our roadmap further integrates post-quantum key encapsulation into KeyMint…" | — | [31] |
| AWS KMS | ✅ | ✅ | ✅ | ❌ | ❌ (ECDH P-256/384/521 separately via `DeriveSharedSecret`; no X25519). PQ-HPKE "closely tracking" | L3 HSM | [22][23] |
| AWS CloudHSM | ❌ | ❌ | ❌ | ❌ | ❌ | HSM | [24] |
| Google Cloud KMS | ❌ | ✅ | ✅ | ✅ `KEM_XWING` ("Recommended") | — | **software only** | [26] |
| Azure KV / MHSM | ❌ | ❌ | ❌ | ❌ | ❌ | — | [27][28] |
| PKCS#11 v3.2 | ✅ | ✅ | ✅ | ❌ | ❌ (no hybrid mechanism found) | spec | [21] |
| Thales Luna FW 7.9+ | ? | ? | ? | ❌ | vendor suites, e.g. "ECDH-P521-ML-KEM1024-SHA2-512" (cloning) | HSM | [19] |
| Marvell LS2 #5588 | ? | ? | ✅ (Hurst: HSMs cover ML-KEM-1024) | ❌ | none on cert | HSM | [16][17] |
| Chrome 155 WebCrypto | ❌ | ✅ | ✅ | ✅ | — | software | [36] |
| Workers | ❌ | ✅ | ✅ | ❌ | — | software | [39] |
| Bun 1.4 | ❌ | ✅ | ✅ | ❌ (not mentioned) | — | software | [38] |
| Node.js | ✅ | ✅ | ✅ | ❌ (not listed) | — | software | [40] |

### 2.3 What the matrices show

1. **ML-DSA-65 and ML-DSA-87 are the only sets present in every hardware-backed store examined** (Secure Enclave, Android Keystore, AWS KMS, CloudHSM, Luna, Marvell) [30][31][22][24][20][16]. ML-DSA-44 is missing from both phone keystores. A device-bound key (DPoP key, client-attestation key, passkey-like credential) cannot be ML-DSA-44 in hardware on iOS or Android today.
2. **Server-side token-signing keys can use any of the three** in AWS KMS or an HSM. The cookie-size argument for 44 (reports 06/10) is therefore achievable for **issuer** keys. GCP users get software-protected keys, and Azure users get no PQC KMS at all [26][27][28].
3. **X-Wing private keys cannot be hardware-backed anywhere** in this survey. Neither Apple SE, PKCS#11 3.2, AWS, Azure nor any HSM offers it. GCP offers it only at the software level [30][21][22][26]. Composite keys can put the ML-KEM half in AWS KMS, Secure Enclave or an HSM.
4. **Mechanism naming is fragmented.** CloudHSM uses `CKM_CLOUDHSM_*` vendor names, Luna and PKCS#11 3.2 use standard `CKM_ML_DSA`, and AWS KMS uses `ML_DSA_SHAKE_256` with `RAW` or `EXTERNAL_MU` [24][20][21][22]. External μ is the common denominator for large messages and remote HSMs.
5. **Key export and backup are restricted.** Luna 7.9 does not support wrapping-off ML-DSA or ML-KEM keys, and Azure, AWS KMS and Secure Enclave keys are non-exportable by design [19][22][27]. Rotation must be done by publishing overlapping JWKS keys, not by moving keys.
6. **FIPS-validated ML-DSA in hardware is only months old.** Six HSM certificates, all L3 and all covering ML-DSA-87, dated May–Nov 2026. 23 of 854 CMVP records list ML-KEM or ML-DSA [16].

---

## 3. Reconciling the conflicting defaults in reports 03–12

| Decision | Positions in prior reports | New evidence | Resolution |
|---|---|---|---|
| App-layer hybrid KEM | X-Wing default (03, 08, 12); FIPS-blocked or ISE-only (05, 08) | AC 8b blocks only X-Wing **keygen** [1]. Composite -24 is byte-identical on the wire and keygen-independent [11]. No HSM holds X-Wing keys [21][22][26][30] | **Wire suite `MLKEM768-X25519` (= X-Wing = composite .58 = HPKE 0x647A = JOSE HPKE-9). Default key format: composite independent keys. X-Wing 32-byte seed is an opt-in format** labelled "not FIPS-validatable until IG D.S AC 8b changes" |
| FIPS hybrid | — | ECDH P-256 is approved and AWS KMS-backable. X25519 will not be approved [7][23] | `fips` profile: `id-MLKEM768-ECDH-P256-SHA3-256` or pure ML-KEM-768 |
| CNSA | ML-KEM-1024 / ML-DSA-87 (02) | All 6 ML-DSA HSM certs cover ML-DSA-87 [16]. SE and Android support 87 [30][31] | `cnsa2` profile: pure ML-KEM-1024 + ML-DSA-87 |
| Signature default | ML-DSA-44 (06, 10: cookie and chain size); ML-DSA-65 (03, 08, 12) | 44 is absent from SE and Android Keystore [30][31]. Keycloak defaults to 65 [34]. BSI excludes 44 (report 02, not re-fetched) | **Default ML-DSA-65.** ML-DSA-44 is an opt-in `compact` profile for server-held issuer keys only, and the toolkit refuses it for device-bound keys and under the `bsi` profile |

---

## Implications for the project

1. **Separate the "suite" (wire format) from the "key format" (storage and keygen) in the API and in policy profiles.** The `MLKEM768-X25519` suite is defined once and accepts two private-key formats: `composite-v1` (64-byte ML-KEM seed ‖ X25519 sk, independent keygen) and `xwing-seed` (32 bytes). Each format gets its own FIPS-eligibility flag. Peers cannot tell them apart [11][13].
2. **Make `composite-v1` the default for the hybrid KEM.** It avoids a breaking change later. If CMVP approves X-Wing seed expansion, nothing on the wire changes. If it never does, users are already on the validatable path.
3. **Build the core so it can satisfy all five IG D.S Scenario 2 items:**
   - a closed suite registry, with no generic "combine any two KEMs" API;
   - concatenation and the SHA3-256 one-step KDF performed inside the core;
   - no exported X25519 primitive in `fips` mode [1].

   This turns "validatable" into something a lab can check.
4. **Ship profiles as data:**
   - `default`: MLKEM768-X25519 + ML-DSA-65;
   - `fips`: MLKEM768-ECDH-P256 composite or pure ML-KEM-768, plus ML-DSA-65;
   - `cnsa2`: ML-KEM-1024 + ML-DSA-87, no hybrid;
   - `compact`: ML-DSA-44, issuer keys only;
   - `bsi`: hybrid required, ML-KEM ≥ 768, ML-DSA ≥ 65.
5. **Make ML-DSA-65 the default signature everywhere.** Reject ML-DSA-44 at key-creation time when the key store is the Secure Enclave or Android Keystore, with a clear error rather than a silent software fallback [30][31].
6. **Write a `KeyStore` capability-probe layer** with drivers for:
   - AWS KMS (`RAW` / `EXTERNAL_MU`, ML-KEM `Decapsulate`, ECDH `DeriveSharedSecret`);
   - CloudHSM (vendor mechanisms);
   - PKCS#11 3.2 (`CKM_ML_DSA`, `CKM_ML_KEM`, `CKA_SEED`, `C_EncapsulateKey`);
   - Secure Enclave and Android Keystore;
   - GCP KMS, labelled **software**.

   Report `hardware_backed: false` truthfully for GCP and for WebCrypto. Azure returns `unsupported` [22][23][24][21][26][27].
7. **Implement external-μ signing in the core** (FIPS 204 §6.2 μ computation). It lets JWT/JWS bodies over 4 KB be signed by AWS KMS and remote HSMs, and it matches Luna and CloudHSM `EXT_MU` mechanisms [22][24][19].
8. **Do not promise key export or backup for PQ keys.** Base the migration guides on dual-publishing JWKS (`kty: AKP`), rotation windows and re-issuance, because Luna 7.9 cannot wrap off ML-DSA/ML-KEM keys and the KMS services do not export them [19][22].
9. **Add CI gates for:**
   - composite -24 vectors (re-pull at AUTH48);
   - X-Wing -11 vectors;
   - ACVTS **Demo** X-Wing keyGen/encapDecap;
   - `KDA-OneStepNoCounter`;
   - XECDH.

   Each gate is tagged with its draft revision [11][13][14][15].
10. **Ship IdP adapters as KMS/HSM signer plugins, not new IdPs.** authentik 2026.11 and Keycloak `main` sign with software-held ML-DSA keys. go-oidc 3.22 verifies only on Go 1.27+. An HSM-backed ML-DSA signer for these IdPs and a verifier shim for older runtimes are the clearest gaps to fill [32][33][34][35].
11. **On the frontend, use native WebCrypto for X-Wing encapsulation only on Chrome 155+.** Use the WASM core on Workers, Bun, Node and Firefox. Treat Safari as unsupported. Because encapsulation needs only the public key, browser clients interoperate with a server holding `composite-v1` keys [36][38][39][40].
12. **Watch the deciding documents:**
    - SP 800-133r3 2pd or final;
    - an IG D.S AC 8b revision;
    - ACVP X-Wing on Prod;
    - the composite ML-KEM RFC number;
    - an SP 800-56Cr3 draft;
    - Azure PQC key types.

    The first three together flip `xwing-seed` to FIPS-eligible.

## Open questions

1. When will NIST answer the SP 800-133r3 comments? Will the final text explicitly allow one KDK to seed both an approved and a non-approved key, as Valsorda requested [4]? Without that, an X-Wing claim may still face lab objections over the X25519 slice.
2. Can ACVP `KDA-OneStepNoCounter` registrations express `FixedInfo = tradCT ‖ tradPK ‖ Label` exactly, or will labs cover it by code review [15][1]? Nobody has a certificate showing either route yet.
3. Which parameter sets do the Kryptus, Crypto4A, Sansec and JN TASS certificates (#5282, #5497, #5503, #5567) and Luna #5450 actually list? The cert pages fetched here do not show parameter sets, and the security policies were not read [16][18].
4. Entrust nShield, Utimaco, Securosys, YubiHSM/YubiKey, TPM 2.0 and Windows CNG were **not checked**: the session's search budget ran out, and I did not guess vendor documentation URLs. Their ML-DSA-44 and ML-KEM support is UNVERIFIED.
5. Will Android add StrongBox (not only TEE) ML-DSA, ML-DSA-44, or Keystore ML-KEM? Will Apple add `MLDSA44` or a Secure Enclave X-Wing [31][30]?
6. Will Firefox ship ML-DSA/ML-KEM WebCrypto by default, and will Safari ship at all? The ChromeStatus note says Firefox "is shipping anyway", but MDN still says "preview" [36][37].

## Re-verification of load-bearing claims (2026-12-04)

| # | Claim | Result | Primary source |
|---|---|---|---|
| 1 | IG D.S AC 8b X-Wing "cannot yet meet" text; IG last update 2026-12-03; D.S modified 2026-11-20 | Confirmed verbatim from the PDF text. Corrected: the change log calls the RFC 10024 note "8b", but the current text numbers it 8a | [1] |
| 2 | SP 800-133r3 IPD §4.2.2 `XOF(seed ‖ additional_input, L)`; still IPD only | Confirmed from the IPD PDF and the CSRC page history | [2][3] |
| 3 | Valsorda comment: X-Wing seed derivation "compliant with Section 4.2.2"; P-256 side "not approved" | Confirmed verbatim | [4] |
| 4 | Composite -24 posted 2026-12-04; IESG "RFC Ed Queue"; no RFC number; combiner and label identical to X-Wing; OID .58 | Confirmed via the datatracker API and history, plus the -24 and X-Wing -11 text | [10][11][13] |
| 5 | NIST "does not propose to approve the X25519 and X448 key exchange schemes" | Confirmed (2025-07-29 page) | [7] |
| 6 | Secure Enclave has only MLDSA65/87 and MLKEM768/1024; Android 17 exposes ML-DSA-65/87 | Confirmed from the doc JSON and the blog | [30][31] |
| 7 | GCP KMS PQ algorithms are software-only, including `KEM_XWING`; Azure has no PQC | Confirmed from the raw page text ("protection levels: software") and both Azure pages | [26][27][28] |
| 8 | AWS KMS ML-DSA-44/65/87 and ML-KEM-512/768/1024 in L3 HSMs; DeriveSharedSecret NIST curves only | Confirmed from the developer guide and the API reference | [22][23] |
| 9 | authentik 2026.11.0 (2026-12-03) supports ML-DSA-44/65/87; Keycloak default ML-DSA-65; go-oidc v3.22.0 needs Go 1.27 | Confirmed from GitHub releases and source | [33][34][35] |

## Sources

1. NIST/CCCS, *Implementation Guidance for FIPS 140-3 and the CMVP*, Last Update 2026-12-03 — https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf — D.S text, AC 8a/8b, IG 10.3.A seed PCT rule, D.H, change log.
2. NIST SP 800-133 Rev. 3 IPD landing page — https://csrc.nist.gov/pubs/sp/800/133/r3/ipd — dates, reviewer questions, history (draft only).
3. NIST SP 800-133r3 ipd PDF — https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-133r3.ipd.pdf — §4.2, §4.2.2 seed expansion text.
4. Public Comments on NIST SP 800-133 Rev. 3 (IPD) — https://csrc.nist.gov/files/pubs/sp/800/133/r3/ipd/docs/sp800_133r3_comments_received.pdf — Valsorda, Google, Lightship and other comments on X-Wing and hybrids.
5. NIST SP 800-56C Rev. 2 page — https://csrc.nist.gov/pubs/sp/800/56/c/r2/final — 2026-01-06 planning note, no Rev. 3 draft.
6. NIST news, "NIST to Revise Key Establishment Recommendations" (2026-01-06) — https://csrc.nist.gov/News/2026/nist-to-revise-key-establishment-recommendations — 56C revision goals, 56A update goals.
7. NIST news, "NIST Proposes to Update SP 800-56A and Revise SP 800-56C" (2025-07-29) — https://www.nist.gov/news-events/news/2025/07/nist-proposes-update-sp-800-56a-and-revise-sp-800-56c — "does not propose to approve the X25519 and X448".
8. CSRC drafts open for comment (accessed 2026-12-04) — https://csrc.nist.gov/publications/drafts-open-for-comment — no 56C, 133 or 227 drafts open.
9. NIST IR 8547 final (2026-10-27) — https://csrc.nist.gov/pubs/ir/8547/final ; PDF https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf — §3.2.1 hybrid rules, ML-KEM-768 default, T‖Z ordering.
10. IETF datatracker, draft-ietf-lamps-pq-composite-kem (and /history/, API) — https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/ ; https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/history/ — states, -24 upload 2026-12-04.
11. draft-ietf-lamps-pq-composite-kem-24 (and -23 for diff) — https://www.ietf.org/archive/id/draft-ietf-lamps-pq-composite-kem-24.txt ; https://www.ietf.org/archive/id/draft-ietf-lamps-pq-composite-kem-23.txt — combiner, OIDs, KeyGen, App. D FIPS, App. E.1 X-Wing, §10.3 recommendations.
12. IETF datatracker, draft-connolly-cfrg-xwing-kem — https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/ — rev -11, ISE "Submission Received".
13. draft-connolly-cfrg-xwing-kem-11 — https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt — keygen expansion, combiner, label.
14. usnistgov/ACVP-Server releases (v1.1.0.41–.44) — https://github.com/usnistgov/ACVP-Server/releases — X-Wing Demo-only, XECDH, tr1 keyFormats.
15. usnistgov/ACVP-Server gen-val json-files — https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files — `X-WING-*`, `XECDH-*`, `KDA-OneStepNoCounter-Sp800-56Cr2` registration.
16. Ryan Hurst, "When can regulated systems move to post-quantum cryptography?" (2026-12-03) — https://unmitigatedrisk.com/2026/12/when-can-regulated-systems-move-to-post-quantum-cryptography/ — ML-DSA module and HSM certificate list and counts.
17. CMVP certificate #5588, Marvell LS2 HSM Family Module — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5588 — algorithms, date, no hybrid.
18. CMVP certificate #5450, Thales Luna T7 — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5450 — ML-DSA/ML-KEM on A7879/A7880.
19. Thales Luna HSM firmware 7.9.0 release notes — https://thalesdocs.com/gphsm/luna/7/docs/network/Content/CRN/Luna/firmware/7-9-0.htm — PQC mechanisms, no wrap-off, hybrid cipher-suite cloning.
20. Thales Luna CKM_ML_DSA mechanism page — https://thalesdocs.com/gphsm/luna/7/docs/network/Content/sdk/mechanisms/CKM_ML_DSA.htm — key length range, FIPS approved.
21. OASIS PKCS#11 Specification v3.2 (OASIS Standard, 2026-06-03) — https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.html — ML-DSA/ML-KEM mechanisms, CKA_SEED, C_EncapsulateKey, no hybrid.
22. AWS KMS Developer Guide, Post-quantum keys — https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html — ML-DSA-44/65/87, ML-KEM-512/768/1024, L3 HSMs, EXTERNAL_MU, PQ-HPKE note.
23. AWS KMS API Reference, DeriveSharedSecret — https://docs.aws.amazon.com/kms/latest/APIReference/API_DeriveSharedSecret.html — NIST curves and SM2 only.
24. AWS CloudHSM, PKCS#11 supported mechanisms (Client SDK 5) — https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-mechanisms.html — vendor ML-DSA mechanisms, PKCS#11 2.40.
25. AWS What's New, KMS ML-DSA (2025-06) — https://aws.amazon.com/about-aws/whats-new/2025/06/aws-kms-post-quantum-ml-dsa-digital-signatures — launch date (search-result only).
26. Google Cloud KMS, Key purposes and algorithms — https://docs.cloud.google.com/kms/docs/algorithms — PQ_SIGN_ML_DSA_*, KEM_XWING, ML_KEM_768/1024, software protection level.
27. Microsoft Learn, Azure Key Vault key types (updated 2026-11-17) — https://learn.microsoft.com/en-us/azure/key-vault/keys/about-keys-details — no PQC.
28. Microsoft Learn, Managed HSM key types (updated 2026-06-12) — https://learn.microsoft.com/en-us/azure/key-vault/managed-hsm/about-keys-details — no PQC.
29. Apple CryptoKit documentation JSON — https://developer.apple.com/tutorials/data/documentation/cryptokit.json — MLDSA65/87, MLKEM768/1024, XWingMLKEM768X25519.
30. Apple CryptoKit SecureEnclave documentation JSON — https://developer.apple.com/tutorials/data/documentation/cryptokit/secureenclave.json — SE MLDSA65/87, MLKEM768/1024, P256.
31. Google Security Blog, "Security for the quantum era: implementing PQC in Android" (2026-03-25) — https://blog.google/security/security-for-the-quantum-era-implementing-post-quantum-cryptography-in-android/ — Keystore ML-DSA-65/87, KEM roadmap.
32. authentik 2026.11 release notes — https://docs.goauthentik.io/releases/2026.11/ — ML-DSA token signing, DPoP, outposts, FIPS caveat, passkey caveat.
33. goauthentik/authentik source and release — https://github.com/goauthentik/authentik/blob/main/authentik/lib/jwt_mldsa.py ; https://github.com/goauthentik/authentik/blob/main/web/src/admin/common/certificate-key-types.ts ; https://github.com/goauthentik/authentik/releases/tag/version/2026.11.0 — ML-DSA-44/65/87, release 2026-12-03.
34. keycloak/keycloak source, notes and issue — https://github.com/keycloak/keycloak/blob/main/services/src/main/java/org/keycloak/keys/GeneratedMlDsaKeyProviderFactory.java ; https://github.com/keycloak/keycloak/blob/main/docs/documentation/release_notes/topics/27_0_0.adoc ; https://github.com/keycloak/keycloak/issues/43692 — default ML-DSA-65, feature flags, issue state.
35. coreos/go-oidc v3.22.0 and oidc/mldsa.go — https://github.com/coreos/go-oidc/releases/tag/v3.22.0 ; https://github.com/coreos/go-oidc/blob/main/oidc/mldsa.go — ML-DSA verification, Go 1.27 build tag.
36. ChromeStatus "Algorithm Updates in WebCrypto" (API v0) — https://chromestatus.com/feature/5198951632470016 — M155, algorithm list incl. X-Wing, Firefox/WebKit positions.
37. MDN browser-compat-data, api/SubtleCrypto.json — https://github.com/mdn/browser-compat-data/blob/main/api/SubtleCrypto.json — encapsulate* support (Chrome 155, Firefox preview, Safari false, Bun 1.4.0).
38. Bun v1.4 blog (2026-08-20) — https://bun.com/blog/bun-v1.4 — ML-DSA 44/65/87, ML-KEM 768/1024, no ML-KEM-512.
39. Cloudflare changelog, Web Crypto modern algorithms — https://developers.cloudflare.com/changelog/post/2026-09-28-webcrypto-modern-algorithms/ — Workers subset, "draft's other algorithms are not supported".
40. Node.js doc/api/webcrypto.md (main) — https://github.com/nodejs/node/blob/main/doc/api/webcrypto.md — ML-DSA-44/65/87, ML-KEM-512/768/1024, Stability 1.1.
41. Project report 02 — [02-nsa-cnsa-mandates.md](./02-nsa-cnsa-mandates.md) — CNSA 2.0 parameters, BSI exclusion of ML-DSA-44 (not re-fetched in this pass).
42. Project reports 05, 06, 08 and 12 — [05](./05-fips203-204-conformance.md), [06](./06-auth-token-migration.md), [08](./08-hybrids-encodings.md), [12](./12-frontend-mobile.md) — prior positions reconciled in §3.
