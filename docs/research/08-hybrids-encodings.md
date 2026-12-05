---
title: "Hybrid constructions, HPKE, and key/signature encodings for a PQC library"
date: 2026-12-04
status: research
dimension: 08-hybrids-encodings
access_date: 2026-12-04
---

# Hybrid constructions, HPKE, and key / signature encodings

All sources were accessed on 2026-12-04. Statuses are as shown on the live IETF Datatracker, RFC Editor, IANA, NIST, and GitHub pages on that date. Some claims come only from secondary sources, or the primary page could not be fetched. Those claims are marked **(UNVERIFIED)** or **(secondary)**.

> [!note] Search budget
> This session's web-search quota ran out partway through the research. All later facts come from direct fetches of primary documents: Datatracker, rfc-editor.org, ietf.org/archive, iana.org, nvlpubs.nist.gov, GitHub through the `gh` API, and openssh.org. The direct fetch of the NSA CNSA 2.0 FAQ PDF returned HTTP 403, so NSA wording below is taken from secondary quotations and is flagged.

## Summary

- **TLS hybrid is now an RFC.** RFC 10024 (Proposed Standard, August 2026) defines `X25519MLKEM768` (0x11EC, Recommended = **Y**), `SecP256r1MLKEM768` (0x11EB) and `SecP384r1MLKEM1024` (0x11ED). It combines secrets by plain concatenation into the TLS key schedule, using the framework in RFC 9954 (Informational, July 2026). Byte order is not uniform: the X25519 group puts ML-KEM first, and the two NIST-curve groups put ECDH first. [5][6]
- **X-Wing is still not an RFC.** draft-connolly-cfrg-xwing-kem-11 (2026-09-23) now sits in the Independent Submission stream. Its construction is fixed, and it is byte-identical to CFRG `MLKEM768-X25519` in draft-irtf-cfrg-concrete-hybrid-kems-04. Its HPKE codepoint 0x647A is already in the IANA registry. [1][4][17]
- **CFRG generic framework.** draft-irtf-cfrg-hybrid-kems-12 is stalled at "Waiting for Document Shepherd / Revised I-D Needed". It defines four frameworks (UG, UK, CG, CK) and two combiners: `UniversalCombiner`, which hashes everything, and `C2PRICombiner`, which drops ct_PQ and ek_PQ. [3]
- **Composite ML-KEM matches CFRG on the wire.** LAMPS Composite ML-KEM (draft-ietf-lamps-pq-composite-kem-24, 2026-12-04; IESG-approved and in the RFC Editor queue, no RFC number yet) uses `SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label)`. For the three overlapping instances it uses the same labels as CFRG. Ciphertexts, public keys and shared secrets therefore match CFRG, but private-key formats and OIDs differ. [10][4]
- **NIST approves this combiner shape.** SP 800-227 (final, 2025-09-18) approves `KDM((S1..St), OtherInput)` "for any t > 1 if at least one shared secret … is generated from … an approved KEM". It also warns that `KDF(K1, K2)` alone "does not preserve IND-CCA security". [31]
- **Composite ML-DSA is RFC 10073 (November 2026).** It defines 18 OIDs (1.3.6.1.5.5.7.6.37–.54). The signed message is `M' = "CompositeAlgorithmSignatures2025" || Label || len(ctx) || ctx || PH(M)`, and ML-DSA is called with `ctx = Label`. It is **not SUF-CMA**: "applications where SUF-CMA security is critical SHOULD NOT use Composite ML-DSA". [11]
- **Seed-only private keys are the convergent default.** RFC 9935 (ML-KEM PKIX, March 2026) and RFC 9881 (ML-DSA PKIX, October 2025) RECOMMEND seed-only PKCS#8 (`[0]` IMPLICIT, tag 0x80). RFC 9964 (JOSE/COSE ML-DSA + `AKP` key type, May 2026), HPKE-PQ, COSE-PQC-KEM, OpenPGP RFC 9980 and Composite ML-DSA/ML-KEM all *mandate* seeds. [12][13][24][15][21][29]
- **HPKE-PQ is still a draft.** draft-ietf-hpke-pq-05 assigns KEM IDs 0x0040–0x0042 (ML-KEM, Nsk = 64-byte seed), 0x0050/0x0051 (P-256/P-384 hybrids) and 0x647A (X-Wing, Nsk = 32). It also adds one-stage SHAKE/TurboSHAKE KDFs (0x0010–0x0013). The IANA registry already lists all of these. [15][17]
- **JOSE/COSE PQ HPKE is in progress.** draft-ietf-jose-hpke-pq-pqt-02 is in WG Last Call and defines `HPKE-8/9/10/12/13` (+ `-KE` variants). All use SHAKE256 and AES-256-GCM, and `HPKE-9` is X-Wing. The base JOSE and COSE HPKE drafts are classical only. [20][18][19]
- **CNSA 2.0 is pure-PQ by default.** NSA-authored TLS and PKIX profiles require ML-KEM-1024 and ML-DSA-87 only. Secondary reports say a 2026-12-01 NSA advisory points to RFC 10024 "if needing a hybrid key exchange" (UNVERIFIED in the primary). [52][53][51]

---

## 1. Hybrid KEM combiners

### 1.1 Status board (as of 2026-12-04)

| Spec | State on 2026-12-04 | Combiner | Ref |
|---|---|---|---|
| RFC 10024 (was draft-ietf-tls-ecdhe-mlkem) | Proposed Standard, August 2026 | `ss_A ‖ ss_B` fed into TLS 1.3 HKDF-Extract as the (EC)DHE input | [5] |
| RFC 9954 (was draft-ietf-tls-hybrid-design-16) | Informational, July 2026 | `concatenated_shared_secret = MyECDH.shared_secret ‖ MyPQKEM.shared_secret` | [6] |
| draft-ietf-tls-mlkem-11 (2026-09-16) | IESG-approved (IESG state "RFC Ed Queue"), Informational; RFC Editor "Awaiting First editor" | Pure ML-KEM groups 0x0200/0x0201/0x0202, Recommended = N | [7] |
| draft-connolly-cfrg-xwing-kem-11 (2026-09-23) | Individual, **ISE stream**, "Submission Received"; expires 2027-03-27 | `SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ 5c2e2f2f5e5c)` | [1] |
| draft-irtf-cfrg-hybrid-kems-12 (rev. 2026-07-06) | CFRG RG doc, "Waiting for Document Shepherd", "Revised I-D Needed" | UniversalCombiner / C2PRICombiner | [3] |
| draft-irtf-cfrg-concrete-hybrid-kems-04 (rev. 2026-07-06) | CFRG RG doc, same state | CG instances: MLKEM768-P256, MLKEM768-X25519 (= X-Wing), MLKEM1024-P384 | [4] |
| draft-ietf-lamps-pq-composite-kem-24 (2026-12-04) | IESG-approved for Proposed Standard (IESG state "RFC Ed Queue"); RFC Editor "Awaiting Editor Assignment"; no RFC number | `SHA3-256(mlkemSS ‖ tradSS ‖ tradCT ‖ tradPK ‖ Label)` | [10] |
| NIST SP 800-227 | Final, 2025-09-18 | Approves `K ← KDM((S1,…,St), OtherInput)` | [31] |

### 1.2 X-Wing: exact construction (draft -11)

From the draft text [1]:

```
XWingLabel = 5c2e2f2f5e5c            # ASCII "\./" || "/^\"  (6 bytes)

expandDecapsulationKey(sk):           # sk = 32 random bytes  (the ONLY stored private key)
  expanded = SHAKE256(sk, 96*8)       # 96 bytes
  (pk_M, sk_M) = ML-KEM-768.KeyGen_internal(expanded[0:32], expanded[32:64])   # d, z
  sk_X = expanded[64:96]
  pk_X = X25519(sk_X, X25519_BASE)
  return (sk_M, sk_X, pk_M, pk_X)

pk  = pk_M (1184) || pk_X (32)        # 1216 bytes
Encaps(pk):
  ek_X = random(32); ct_X = X25519(ek_X, BASE); ss_X = X25519(ek_X, pk_X)
  (ss_M, ct_M) = ML-KEM-768.Encaps(pk_M)
  ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)
  ct = ct_M (1088) || ct_X (32)       # 1120 bytes
```

- **Sizes.** sk 32, pk 1216, ct 1120, ss 32 bytes. A derandomized `EncapsulateDerand` takes a 64-byte `eseed` [1].
- **Key check.** "On ML-KEM encapsulation key check failure, the server MUST abort with an illegal_parameter alert". The change log (since -04) says the ML-KEM *decapsulation* key check "is not required" [1].
- **Label position.** The label moved to the end in -05 ("Move label at the end. As everything fits within a single block of SHA3-256, this does not make any difference") [1]. Composite ML-KEM -24 still says that X-Wing "has it at the beginning" (§ glossary). That remark is **stale**: the two constructions now hash identical byte strings [10][1].
- **PKIX.** The OID is `1.3.6.1.4.1.62253.25722` (private arc), and parameters MUST be absent. PKCS#8 `privateKey` holds the raw 32-byte seed, and the `publicKey` field "MUST be absent" [1].
- **Codepoints.** The draft *requests* HPKE KEM 0x647A and TLS group 0x647A ("25519 + 203"). IANA has registered the HPKE value, referencing draft -06 [17]. The TLS value is a request in the draft only. Deployed TLS uses 0x11EC, which is a *different* construction [5].
- **Security claim.** X-Wing is IND-CCA if ML-KEM-768 is IND-CCA and SHA3-256 is a PRF (standard model), or under strong DH on X25519 (ROM). The draft warns that "the X-Wing combiner cannot be assumed to be secure, when used with different KEMs" [2][1].
- **Test vectors.** They are in Appendix C of the draft, which carries a TODO to regenerate them, and in `spec/test-vectors.json` / `spec/test-vectors.txt` in `github.com/dconnolly/draft-connolly-cfrg-xwing-kem` [1][47].

### 1.3 CFRG generic and concrete hybrid KEMs

From draft-irtf-cfrg-hybrid-kems-12 [3]:

- **Key expansion.** `expandDecapsKey*(seed)`: `seed_full = PRG(seed)`, then `(seed_PQ, seed_T) = split(KEM_PQ.Nseed, T.Nseed, seed_full)`. The **PQ part comes first**. The decapsulation key *is* the seed (`Ndk = Nseed`).
- **Combiners.**
  - `UniversalCombiner = KDF(ss_PQ ‖ ss_T ‖ ct_PQ ‖ ct_T ‖ ek_PQ ‖ ek_T ‖ label)`. This is secure if either component is secure, with no extra assumptions.
  - `C2PRICombiner = KDF(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ label)`. This requires the PQ KEM to be IND-CCA, *or* the traditional part to be secure *and* the PQ KEM to have C2PRI (ciphertext second-preimage resistance). ML-KEM's C2PRI comes from the X-Wing analysis.
- **Binding.** The target is LEAK-BIND-K-PK / LEAK-BIND-K-CT. The draft notes that generating component keys separately weakens MAL-BIND-P-Q to LEAK-BIND-P-Q, which the shared-seed default avoids. The binding proofs are "informal sketches", with rigorous proofs deferred to a forthcoming paper.

Concrete instances from draft-irtf-cfrg-concrete-hybrid-kems-04 [4]. All use the CG framework with PRG = SHAKE-256 and KDF = SHA3-256.

| Instance | Label (hex) | Nseed | Nek | Nct | Ndk | Nss | PRG output split |
|---|---|---|---|---|---|---|---|
| MLKEM768-P256 | `4d4c4b454d3736382d50323536` ("MLKEM768-P256") | 32 | 1249 | 1153 | 32 | 32 | 64 (d‖z) + **128** (P-256 rejection-sampling, 4 × 32-byte tries) |
| MLKEM768-X25519 | `5c2e2f2f5e5c` | 32 | 1216 | 1120 | 32 | 32 | 64 + 32 (= X-Wing) |
| MLKEM1024-P384 | `4d4c4b454d313032342d50333834` ("MLKEM1024-P384") | 32 | 1665 | 1665 | 32 | 32 | 64 + **48** (one try; failure is negligible) |

- **P-256/P-384 scalars.** `RandomScalar` applies OS2IP (big-endian) to `Nscalar`-byte chunks and rejects 0 or values ≥ order.
- **Elements and secrets.** Elements are SEC1 *uncompressed* points (65/97 bytes). `ElementToSharedSecret` is the x-coordinate (32/48 bytes) [4].
- **X-Wing equivalence.** "MLKEM768-X25519 … is identical to the X-Wing construction" [4].
- **Errata in draft constants.** GitHub issue #54, "Various constants are inaccurate in latest draft" (opened and closed 2025-11, against an earlier revision), reported wrong constants in the *draft text* (not the test vectors), e.g. Nek/Nct for MLKEM1024-P384 corrected from 1629 to 1665 (= 1568 + 97) and MLKEM768-P256 from 1217/1121 to 1249/1153. -04 carries the corrected values. Pin the draft and vector version you test against [4 (issue)].
- **Test vectors.** `test-vectors.json` (≈186 KB) and `test-vectors.md` in `github.com/cfrg/draft-irtf-cfrg-concrete-hybrid-kems`, plus draft Appendix B [45].

### 1.4 The TLS concatenation combiner (RFC 10024 / RFC 9954)

| Group | Code | Rec. | Client key_share | Server key_share | Shared secret into HKDF-Extract |
|---|---|---|---|---|---|
| X25519MLKEM768 | 0x11EC (4588) | **Y** | ML-KEM-768 ek (1184) ‖ X25519 (32) = 1216 | ct (1088) ‖ X25519 (32) = 1120 | ML-KEM ss (32) ‖ X25519 ss (32) = 64 |
| SecP256r1MLKEM768 | 0x11EB (4587) | N | P-256 point (65) ‖ ek (1184) = 1249 | point (65) ‖ ct (1088) = 1153 | ECDH (32) ‖ ML-KEM (32) = 64 |
| SecP384r1MLKEM1024 | 0x11ED (4589) | N | P-384 point (97) ‖ ek (1568) = 1665 | point (97) ‖ ct (1568) = 1665 | ECDH (48) ‖ ML-KEM (32) = 80 |

Rules from the documents [5][6]:

- "the server MUST perform the encapsulation key check described in Section 7.2 of [FIPS 203]" and must send `illegal_parameter` on failure. The client must check the ciphertext length.
- RFC 9954 requires fixed-length shares and secrets. It treats the construction as a dual-PRF combiner (Bindel et al.), with the TLS transcript providing ciphertext/key binding. It notes that the NIST document (SP 800-56C) "lists simple concatenation as an approved method for generation of a hybrid shared secret", provided one of the constituent secrets comes from an approved method (paraphrase of the condition).

> [!warning] Byte order differs between groups and between protocols
> `X25519MLKEM768` puts ML-KEM **first**, which the RFC says is "reversed … for historical reasons". The two `SecP*` groups put ECDH **first**. CFRG, HPKE-PQ, composite KEM, SSH and OpenPGP all put PQ first. Do not write one generic "concat(pq, trad)" helper for every protocol. Make the order part of each suite definition. [5][4][26]

> [!warning] Do not reuse the TLS combiner outside TLS
> The X-Wing draft says the old TLS-only `X25519Kyber768Draft00` "should not be used outside of TLS, as it assumes the presence of the TLS transcript to ensure non malleability" [1]. The same reasoning applies to raw concatenation in RFC 10024. For application-layer KEM use, use X-Wing, CFRG concrete hybrids, or composite ML-KEM, which hash ct_T and pk_T.

### 1.5 Composite ML-KEM (LAMPS, draft -24)

- **OIDs.** 1.3.6.1.5.5.7.6.55–.66 [10]:
  - 768-level: MLKEM768-{RSA2048, RSA3072, RSA4096}, -X25519 (label `5c2e2f2f5e5c`), -ECDH-P256 ("MLKEM768-P256"), -ECDH-P384, -ECDH-brainpoolP256r1.
  - 1024-level: MLKEM1024-{RSA3072, ECDH-P384 ("MLKEM1024-P384"), ECDH-brainpoolP384r1, X448, ECDH-P521}.
- **Combiner.** `ss = SHA3-256(mlkemSS ‖ tradSS ‖ tradCT ‖ tradPK ‖ Label)`.
- **Serialization.**
  - pk = `mlkemPK ‖ tradPK` and ct = `mlkemCT ‖ tradCT`.
  - sk = `mlkemSeed (64 = d‖z) ‖ tradSK`. tradSK is a 32/56-byte raw X25519/X448 key, ECPrivateKey (RFC 5915) with NamedCurve and *no* publicKey, or RSAPrivateKey v0.
  - EC points are uncompressed without an OCTET STRING wrapper [10].
- **Decapsulation needs the traditional public key** (§10.4), because tradPK is not inside the composite private key. X-Wing re-derives it from the seed [10].
- **Relationship to CFRG.** For X25519, P-256 and P-384 the composite labels, combiner order and wire layout match CFRG concrete hybrids. The repository has `src/crossTestCRFGHybridKEM.py`, which cross-checks against the CFRG `test-vectors.json` (retrieved 2025-08-28) [44].
  - The documented difference is key generation: composite assumes components "generated independently", while X-Wing derives both from one seed.
  - In the draft's words: "an X-Wing implementation is considered to be a compliant implementation of id-MLKEM768-X25519-SHA3-256, but id-MLKEM768-X25519-SHA3-256 might not be considered a compliant implementation of X-Wing" (App. E.1) [10].
- **FIPS argument** (§10.1) [10]:
  - SHA3-256 qualifies as SP 800-56Cr2 One-Step Option 1. The 4-byte counter is omitted under FIPS 140-3 IG.
  - SP 800-227 lets the composite be certified "so long as either component is FIPS certified".
  - NIST's ACVP server now publishes a `KDA-OneStepNoCounter-Sp800-56Cr2` vector set [48], which is consistent with this certification route. Its use for composite KEMs specifically is my inference.
- **Recommended instances (§10.3):** `id-MLKEM768-X25519-SHA3-256` ("aka X-Wing") and `id-MLKEM768-ECDH-P256-SHA3-256`, and for Level-5-only deployments `id-MLKEM1024-ECDH-P384-SHA3-256` [10].
- **Test vectors.** `src/testvectors.json` and `src/testvectors_wrapped.json` in `github.com/lamps-wg/draft-composite-kem`, plus Appendix G [44].

### 1.6 What NIST and NSA accept

**NIST, SP 800-227 §4.6** [31]:
- It names X-Wing as an example of a hybrid PQ/T KEM.
- It approves combiner (14) `K ← KDM((S1,…,St), OtherInput)` "for any t > 1 if at least one shared secret … is generated from the key-establishment methods in SP 800-56A or SP 800-56B or an approved KEM". `OtherInput`/`FixedInfo` may carry "encapsulation keys, ciphertexts, parameter sets, and domain separators".
- It warns: "the straightforward key combiner K ← KDF(K1, K2) … does not preserve IND-CCA security, regardless of the properties of the KDF". NIST "encourages" `H(K1, K2, c1, c2, ek1, ek2, domain_sep)` with H from SHA-3.
- SP 800-133 concatenation/XOR combiners need *every* component to be approved, and the result "should" pass through a KDF.

**NIST on seeds:**
- FIPS 203 §3.3: "The seed (d, z) … can be stored for later expansion using ML-KEM.KeyGen_internal … it is sensitive data and shall be treated with the same safeguards as a decapsulation key" [32].
- SP 800-227: validation uses byte arrays, but that "is not a requirement for internal storage, data import, or data export … some applications might call for storing keys using only a short seed" [31].

**NSA, CNSA 2.0.** The primary FAQ PDF returned 403 to automated fetches. Secondary sources [50][51] quote the FAQ as saying:
- NSA "will not require NSS developers to use hybrid certified products for security purposes";
- "something marketed as hybrid or composite does not necessarily make it quantum resistant" **(UNVERIFIED: this wording is not on the PQShield page [50]; source unknown)**;
- IKEv2 is the standing exception (PQShield: "CNSA 1.0 algorithms cannot yet be fully replaced in IKEv2").

A 2026-12-04 secondary post [51] reports an NSA advisory, "Immediate Actions to Push Toward Post-Quantum" (2026-12-01), that says "If needing a hybrid key exchange, configure according to IETF RFC 10024". **(UNVERIFIED: primary not fetched.)**

The NSA-authored TLS profile draft-becker-cnsa2-tls-profile-06 (ISE, 2026-10-30) is stricter: "Any algorithm other than ML-KEM-1024 offered by the client MUST NOT be accepted". It requires ML-DSA-87 only, TLS_AES_256_GCM_SHA384, no HashML-DSA, and external-μ optional [52]. The PKIX profile draft-jenkins-cnsa2-pkix-profile-08 (2026-12-02) allows only ML-DSA-87 or ML-KEM-1024 subject keys and does not address composites [53].

> [!warning] NSA sources disagree
> The NSA profile drafts and the reported advisory point in different directions. Ship `SecP384r1MLKEM1024` as a "CNSA-transitional" profile and pure `MLKEM1024` as "CNSA-strict". Never label the hybrid as strict-compliant.

### 1.7 ML-KEM binding properties and why combiners differ

- **Cremers, Dax, Medinger,** "Keeping Up with the KEMs" (ePrint 2023/1933, rev. 16 on 2025-11-13). It defines the X-BIND-P-Q hierarchy (HON / LEAK / MAL) and the Tamarin models for it [34].
- **Schmieg,** "Unbindable Kemmy Schmidt" (ePrint 2024/523). It shows ML-KEM is **LEAK-BIND-K-CT and LEAK-BIND-K-PK** but **neither MAL-BIND-K-CT nor MAL-BIND-K-PK**, because an attacker can craft malformed *expanded* decapsulation keys. It reportedly notes that ML-KEM "without cached public key hashes is MAL-BIND-K-CT" **(UNVERIFIED: not in the ePrint abstract; the abstract only says binding can be shown when the attacker cannot manipulate the private key as liberally)** [35]. A pqc-forum proposal to derive z from d was set aside as non-FIPS-203 [37]. NIST hosted a 2025 talk on misbinding KEMs [36].
- **Consequences for combiners:**
  - With **seed-only** keys (`dk = d‖z` re-expanded through KeyGen_internal), the attacker cannot supply an inconsistent `H(ek)` or `z`. This closes the MAL gaps that depend on malformed expanded keys. This is the main reason every new spec mandates seeds.
  - C2PRI-style combiners (X-Wing, CFRG CG/CK, composite KEM) omit ct_PQ and ek_PQ. They rely on ML-KEM's FO re-encryption check, which gives C2PRI, and on ML-KEM's LEAK binding [3][1].
  - The UniversalCombiner and ETSI CatKDF hash everything and are robust for *any* PQ KEM [3][10].
  - HPKE-PQ asserts LEAK-BIND-K-PK and LEAK-BIND-K-CT for both ML-KEM and the hybrids [15].

---

## 2. HPKE with PQ and hybrid KEMs; JOSE/COSE

### 2.1 HPKE-PQ (draft-ietf-hpke-pq-05, 2026-07-06; WG document, no IESG state) and IANA

| KEM | ID | Nsecret | Nenc | Npk | Nsk | Private key | IANA ref (registry updated 2026-11-10) |
|---|---|---|---|---|---|---|---|
| ML-KEM-512 | 0x0040 | 32 | 768 | 800 | 64 | seed d‖z | draft-connolly-cfrg-hpke-mlkem-04 |
| ML-KEM-768 | 0x0041 | 32 | 1088 | 1184 | 64 | seed | same |
| ML-KEM-1024 | 0x0042 | 32 | 1568 | 1568 | 64 | seed | same |
| MLKEM768-P256 | 0x0050 | 32 | 1153 | 1249 | 32 | hybrid seed | draft-ietf-hpke-pq-04 |
| MLKEM1024-P384 | 0x0051 | 32 | 1665 | 1665 | 32 | hybrid seed | draft-ietf-hpke-pq-04 |
| MLKEM768-X25519 / X-Wing | 0x647A | 32 | 1120 | 1216 | 32 | hybrid seed | draft-connolly-cfrg-xwing-kem-06 |
| (legacy) X25519Kyber768Draft00 | 0x0030 | 64 | 1120 | 1216 | 2432 | — | draft-westerbaan-cfrg-hpke-xyber768d00-02; do not implement |

Sources: [15][17].

**New one-stage KDFs:** 0x0010 SHAKE128 (Nh 32), 0x0011 SHAKE256 (Nh 64), 0x0012 TurboSHAKE128, 0x0013 TurboSHAKE256 [17].

**DeriveKeyPair** [15]:
- ML-KEM: `dk = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 64)`.
- Hybrids: `seed = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)`, followed by the CFRG `DeriveKeyPair`.
- `suite_id` = `"KEM" ‖ I2OSP(kem_id, 2)`, for example `4b454d0041`.

**Other rules** [15]:
- Serialize and deserialize are the identity function.
- A failed encapsulation key check gives `EncapError`. A failed ciphertext, decapsulation key or hash check gives `DecapError`.
- **PQ KEMs have no AuthEncap**, so RFC 9180 auth modes do not migrate.

**Test vectors:** `test-vectors.json` in `github.com/hpkewg/hpke-pq` and draft Appendix A.1–A.13 [15][46]. Wycheproof also ships `hpke_mlkem{512,768,1024}_{encap,decrypt,sequence}_test.json` [41].

**Base HPKE (RFC 9180-bis).** draft-ietf-hpke-hpke-06 (2026-10-29) is IESG-approved (IESG state "RFC Ed Queue"), RFC Editor state "Awaiting Editor Assignment"; IANA already cites it as "RFC-ietf-hpke-hpke-06" in the HPKE registry. It will obsolete RFC 9180. It specifies only Base and PSK modes (Auth modes are reserved, not specified), adds single-shot APIs and an export-only AEAD 0xFFFF, and introduces one-stage KDFs. Its IANA state is "Waiting on Authors" [16].

> [!warning] Version skew in references
> IANA cites X-Wing **-06** for 0x647A and hpke-pq **-04** for 0x0050/0x0051. hpke-pq-05 normatively cites concrete-hybrid-kems **-03**, and the current version is -04 [17][15][4]. Check vectors from each source against one another before freezing.

### 2.2 JOSE / COSE

| Doc | State 2026-12-04 | What it defines |
|---|---|---|
| draft-ietf-jose-hpke-encrypt-22 | IESG-approved (IESG state "RFC Ed Queue"); RFC Editor "Awaiting Editor Assignment" | `HPKE-0..7` integrated, `HPKE-{0,1,2,3,5,7}-KE` key encryption; **classical DHKEM only**. Integrated: `enc`/`ek` MUST NOT be present. Key-encryption: `ek` = base64url(enc) [18] |
| draft-ietf-cose-hpke-27 | Waiting for AD go-ahead; IANA "Not OK" | COSE HPKE-0..7 (assumed 35–45) and -KE (46–53); `ek` header label assumed −4; **classical only** [19] |
| **draft-ietf-jose-hpke-pq-pqt-02** (2026-10-25) | **In WG Last Call** | `HPKE-8` = MLKEM768-P256, **`HPKE-9` = MLKEM768-X25519 (0x647A)**, `HPKE-10` = MLKEM1024-P384, `HPKE-12` = ML-KEM-768, `HPKE-13` = ML-KEM-1024, each with `-KE`. All use **KDF SHAKE256 (0x0011) + AEAD AES-256-GCM (0x0002)**. Keys use `kty: "AKP"` with `pub` = SerializePublicKey and `priv` = SerializePrivateKey (32-byte hybrid seed, 64-byte ML-KEM seed). Replaces draft-reddy-cose-jose-pqc-hybrid-hpke and draft-skokan-… [20][23] |
| draft-ietf-cose-pqc-kem-01 (2026-11-23) | WG draft; replaces draft-ietf-jose-pqc-kem (now COSE-only) | **Non-HPKE**: direct ML-KEM + KMAC256 (SP 800-108r1) and `+A128KW/A192KW/A256KW`. Values TBD1–6. `priv` MUST be the 64-octet `d‖z` seed [21][22] |

> [!note] Numbering gap
> The jose-hpke-pq-pqt numbering skips 11. The draft says "The Algorithm Name numbering has intentional gaps so that a given identifier always denotes the same" suite in JOSE and COSE, and "The gaps correspond to algorithms registered only in COSE for COSE-specific needs that do not apply to JOSE"; it does not name identifier 11 explicitly [20]. The COSE integer values for HPKE-8 and above are not yet assigned (UNVERIFIED: no COSE PQ-HPKE draft with values was found).

---

## 3. Composite ML-DSA and other hybrid signatures

### 3.1 RFC 10073: Composite ML-DSA for X.509 (Proposed Standard, November 2026)

**Construction** [11]:

```
Prefix = "CompositeAlgorithmSignatures2025"
       = 436F6D706F73697465416C676F726974686D5369676E61747572657332303235   (32 bytes)

Sign(sk, M, ctx):                          # |ctx| <= 255
  M' = Prefix || Label || len(ctx) (1 byte) || ctx || PH(M)
  (mldsaSeed, tradSK) = sk                 # mldsaSeed = 32-byte xi
  mldsaSK  = ML-DSA.KeyGen_internal(mldsaSeed)
  mldsaSig = ML-DSA.Sign(mldsaSK, M', ctx = Label)     # pure ML-DSA, ctx := Label
  tradSig  = Trad.Sign(tradSK, M')                     # e.g. ECDSA-with-SHA256 over M'
  return mldsaSig || tradSig
Verify: rebuild M', verify ML-DSA first, then trad; valid only if both pass.
```

**Serialization:**
- pk = `mldsaPK ‖ tradPK` (ML-DSA 1312/1952/2592 bytes).
- sk = `mldsaSeed(32) ‖ tradSK`.
- sig = `mldsaSig (2420/3309/4627) ‖ tradSig`.

**Traditional encodings:**
- ECDSA: uncompressed point; ECPrivateKey (RFC 5915) with NamedCurve and no publicKey; signature as DER `Ecdsa-Sig-Value`.
- EdDSA: raw RFC 8032 keys and signatures.
- RSA: RSAPublicKey / RSAPrivateKey v0.

Parsing relies on the fixed ML-DSA lengths. In X.509 the key and signature are raw BIT STRINGs [11].

**Selected OIDs and labels** (PH = pre-hash; full list .37–.54) [11]:

| OID | Name / Label | PH | Trad component |
|---|---|---|---|
| 1.3.6.1.5.5.7.6.39 | `COMPSIG-MLDSA44-Ed25519-SHA512` | SHA-512 | Ed25519 |
| 1.3.6.1.5.5.7.6.40 | `COMPSIG-MLDSA44-ECDSA-P256-SHA256` | SHA-256 | ecdsa-with-SHA256 / P-256 |
| 1.3.6.1.5.5.7.6.45 | `COMPSIG-MLDSA65-ECDSA-P256-SHA512` | SHA-512 | ecdsa-with-SHA256 / P-256 |
| 1.3.6.1.5.5.7.6.46 | `COMPSIG-MLDSA65-ECDSA-P384-SHA512` | SHA-512 | ecdsa-with-SHA384 / P-384 |
| 1.3.6.1.5.5.7.6.48 | `COMPSIG-MLDSA65-Ed25519-SHA512` | SHA-512 | Ed25519 |
| 1.3.6.1.5.5.7.6.41 | `COMPSIG-MLDSA65-RSA3072-PSS-SHA512` | SHA-512 | RSASSA-PSS 3072 |
| 1.3.6.1.5.5.7.6.49 | `COMPSIG-MLDSA87-ECDSA-P384-SHA512` | SHA-512 | ecdsa-with-SHA384 / P-384 |
| 1.3.6.1.5.5.7.6.51 | `COMPSIG-MLDSA87-Ed448-SHAKE256` | SHAKE256/64 | Ed448 |

**RFC recommendations (§10.4)** [11]:
- Default: `id-MLDSA65-ECDSA-P256-SHA512`.
- Bandwidth-sensitive: MLDSA44-ECDSA-P256-SHA256 or MLDSA44-Ed25519-SHA512.
- RSA environments: MLDSA65-RSA3072-PSS-SHA512.
- Level-5 only: MLDSA87-ECDSA-P384-SHA512.
- Needing SUF-CMA from the primitive: MLDSA65-Ed25519-SHA512.

**Security properties** [11]:
- **EUF-CMA:** the composite is EUF-CMA if either component is and PH is collision resistant.
- **SUF-CMA:** not provided. ECDSA malleability passes through, and component signatures can be mixed and matched across two signatures of the same M. "None are SUF-CMA secure against a quantum adversary". "Composite ML-DSA is NOT RECOMMENDED for use in applications where it has not been shown that EUF-CMA is acceptable".
- **Non-separability:**
  - It gives WNS for both components, because the static Prefix remains as evidence.
  - It gives "a limited form of SNS" for ML-DSA, because a stripped ML-DSA signature fails `Verify(M', ctx="")` (ctx was Label).
  - In X.509 the signed AlgorithmIdentifier yields SNS-like protection.
- **Key reuse:** component keys MUST NOT be reused standalone or in other composites. CAs should check revocation of both components.

**Pre-hash:** implementers MAY externalize PH as for RSA, ECDSA or HashML-DSA (§10.5). This is distinct from HashML-DSA, which RFC 9881 forbids in PKIX [11][13].

**Test vectors:** `src/testvectors.json` and `src/testvectors_wrapped.json` in `github.com/lamps-wg/draft-composite-sigs` (RFC cites commit f0627ab, 2026-01-07). Appendix E uses m = "The quick brown fox jumps over the lazy dog." with an empty ctx and a fixed ctx [11][43].

### 3.2 Other hybrid-signature work

- **RFC 9955, Hybrid Signature Spectrums** (Informational, July 2026) [30]:
  - Defines WNS ("artifacts exist in the message, signature, system, application, or protocol"), SNS ("cannot take a hybrid signature … and output a valid component signature") and Simultaneous Verification.
  - Concatenation without artifacts is not non-separable. Nesting can be tricked into outer-only verification.
  - It does not treat SUF-CMA.
- **JOSE/COSE composite:** draft-ietf-jose-pq-composite-sigs-07 (2026-11-23, WG draft) [25].
  - `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, with COSE values requested as −54 to −58.
  - Uses the RFC 10073 prefix and labels and `kty: "AKP"`. The ML-DSA part of `priv` MUST be the 32-byte seed.
  - **ECDSA is DER `Ecdsa-Sig-Value`, not the JOSE raw r‖s.**
- **TLS composite:** draft-ietf-tls-composite-mldsa-00 (2026-10-23) is **in WG Last Call**. It defines 16 SignatureSchemes with codepoints TBD1–16 (e.g. `mldsa44_ecdsa_secp256r1_sha256`) and requires an empty context [9].
- **TLS pure ML-DSA:** draft-ietf-tls-mldsa-06 (2026-09-11) is IESG-approved (IESG state "RFC Ed Queue", Informational), RFC Editor "blocked: Stream Hold". It defines mldsa44/65/87 = 0x0904/0x0905/0x0906, with FIPS 204 ctx MUST be empty [8].
- **OpenPGP, RFC 9980** (Proposed Standard, June 2026) [29]:
  - Composite signatures by algorithm ID: 30 = ML-DSA-65+Ed25519 (MUST), 31 = ML-DSA-87+Ed448 (SHOULD).
  - SLH-DSA IDs 32–34.
  - KEM IDs: 35 = ML-KEM-768+X25519 (MUST), 36 = ML-KEM-1024+X448 (SHOULD).
- **SSH:**
  - OpenSSH 10.6 (2026-10-06) enabled hybrid `ssh-mldsa44-ed25519`, after experimental support in 10.4. 10.6p2 (2026-11-05) allows it as a CA algorithm [28]. I found no IETF document defining this wire format (UNVERIFIED; search budget exhausted).
  - The individual draft-sfluhrer-ssh-mldsa-08 defines *pure* `ssh-mldsa-44/65/87` (SHOULD 65), with an empty ctx [27].

---

## 4. Byte-exact encodings

### 4.1 Raw encodings (FIPS 203/204)

| Object | ML-KEM-512 / 768 / 1024 | ML-DSA-44 / 65 / 87 |
|---|---|---|
| Public key | 800 / 1184 / 1568 (`384k+32`) | 1312 / 1952 / 2592 |
| Seed (private) | 64 = `d ‖ z` | 32 = `ξ` |
| Expanded private | 1632 / 2400 / 3168 (`768k+96`) | 2560 / 4032 / 4896 |
| Ciphertext / Signature | 768 / 1088 / 1568 | 2420 / 3309 / 4627 |

Sources: [12][13][32][33].

- **FIPS 203 encapsulation key check:** a type check (length `384k+32`) and a modulus check (`ByteEncode12(ByteDecode12(ek[0:384k])) == ek[0:384k]`). "ML-KEM.Encaps shall not be run with an encapsulation key that has not been checked". Assurance may come "through other means" [32].
- **FIPS 204 pure-mode message:** `M' = IntegerToBytes(0,1) ‖ IntegerToBytes(|ctx|,1) ‖ ctx ‖ M`, with |ctx| ≤ 255. `μ = H(tr ‖ M', 64)` "may optionally be computed in a different cryptographic module", which is the external-μ mode. ML-DSA "is designed to be strongly existentially unforgeable" (SUF-CMA) [33].

### 4.2 SubjectPublicKeyInfo / PKCS#8 (RFC 9935, RFC 9881, RFC 9909)

**OIDs:**
- ML-KEM-512/768/1024 = `2.16.840.1.101.3.4.4.{1,2,3}` [12].
- ML-DSA-44/65/87 = `2.16.840.1.101.3.4.3.{17,18,19}` [13].
- SLH-DSA is in RFC 9909 (Proposed Standard, December 2025) [14].
- AlgorithmIdentifier parameters **MUST be absent**. The public key goes *raw* in the BIT STRING, with no inner OCTET STRING.
- PEM labels are the generic `PUBLIC KEY` and `PRIVATE KEY` (the RFC appendices use only those) [12][13].

**Private-key CHOICE** (same shape for both algorithms):

```
ML-KEM-768-PrivateKey ::= CHOICE {
  seed        [0] IMPLICIT OCTET STRING (SIZE (64)),   -- raw tag 0x80
  expandedKey     OCTET STRING (SIZE (2400)),          -- tag 0x04
  both            SEQUENCE { seed OCTET STRING (SIZE (64)),
                             expandedKey OCTET STRING (SIZE (2400)) } }  -- tag 0x30
ML-DSA:  seed [0] SIZE (32) (0x80 0x20 …); expandedKey 2560/4032/4896
```

**DER prefixes.** These were verified by decoding the PEM examples in RFC 9935 App. C and RFC 9881 App. C.

| Object | DER prefix (hex) | Total length |
|---|---|---|
| ML-KEM-768 PKCS#8, seed | `30 54 02 01 00 30 0b 06 09 60 86 48 01 65 03 04 04 02 04 42 80 40` + 64 bytes | 86 |
| ML-KEM-768 SPKI | `30 82 04 b2 30 0b 06 09 60 86 48 01 65 03 04 04 02 03 82 04 a1 00` + 1184 bytes | 1206 |
| ML-DSA-65 PKCS#8, seed | `30 34 02 01 00 30 0b 06 09 60 86 48 01 65 03 04 03 12 04 22 80 20` + 32 bytes | 54 |
| ML-DSA-65 SPKI | `30 82 07 b2 30 0b 06 09 60 86 48 01 65 03 04 03 12 03 82 07 a1 00` + 1952 bytes | 1974 |

The other levels change only the OID's last byte and the lengths. ML-KEM-512 and -1024 seed keys are also 86 bytes, and ML-DSA-44 and -87 seed keys are also 54 bytes.

**Rules** [12][13]:
- The seed format is **RECOMMENDED**. Implementations are RECOMMENDED to retain and export the seed even when exporting the expanded key.
- Parsers "should use the context-specific tag … rather than any other heuristic like length".
- For `both`, the recipient SHOULD regenerate the expanded key from the seed and compare. On mismatch it "MUST reject".
- `publicKey` in OneAsymmetricKey MAY be present for consistency checks.
- HashML-DSA OIDs MUST NOT be used in PKIX, and ctx is empty.

**Examples and negative tests:**
- All examples derive from seed `000102…1e1f`.
- RFC 9935 App. C.4 and RFC 9881 App. C.4 give **inconsistent seed/expanded** "bad" keys [12][13].
- Repositories: `lamps-wg/kyber-certificates/example/` and `lamps-wg/dilithium-certificates/examples/` [54].

> [!warning] RFC 9881 internal inconsistency
> In the RFC text, §4 / Table 2 give `ML-DSA-87-PublicKey ::= OCTET STRING (SIZE (2592))`, but the Appendix A ASN.1 module line reads `SIZE (2602)`. 2592 is correct per FIPS 204. This is RFC Errata ID 8699 (Technical, **Verified** 2026-02-11), which corrects Appendix A to `SIZE (2592)`. Erratum 8700 (Editorial, Verified) also corrects the arc name to "nistAlgorithm(4)". Do not generate code from the published module without applying both. [13][errata]

**Composite and X-Wing PKIX.**
- Composite ML-DSA and ML-KEM keys are raw concatenations inside BIT STRING / OCTET STRING under their 1.3.6.1.5.5.7.6.x OIDs [11][10].
- X-Wing uses the 32-byte seed under `1.3.6.1.4.1.62253.25722`, and the PKCS#8 `publicKey` MUST be absent [1].

### 4.3 JOSE / COSE keys (RFC 9964, Proposed Standard, May 2026)

- **Algorithms:** JOSE `alg` = `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87`; COSE = −48 / −49 / −50 [24].
- **Key type:** `kty` `"AKP"` (COSE kty 7). `alg` is REQUIRED on the key. Members are `pub` (COSE −1) and `priv` (COSE −2).
- **`priv`:** "MUST be the seed and MUST have a length of 32 bytes". No expanded format is defined, by design [24].
- **JWK thumbprint (RFC 7638):** required members `alg`, `kty`, `pub`, hashed in lexicographic order `{"alg":…,"kty":"AKP","pub":…}`. The COSE thumbprint (RFC 9679) uses labels 1, 3, −1 [24].
- **Test vectors:** App. A has full ML-DSA-44/65/87 JWK, JWS, raw signing input and signature, plus COSE_Key and COSE_Sign1 examples. The `kid` values are AKP thumbprints [24].
- **The same `AKP` type is reused** for HPKE PQ/PQ-T keys (`alg` = `HPKE-9` etc.) [20], for COSE ML-KEM (64-byte seed) [21], and for composite signatures [25].

> [!warning] Two different ECDSA encodings in one token stack
> Classical JWS `ES256` uses raw 64-byte r‖s (RFC 7518). The composite `ML-DSA-65-ES256` ECDSA component is **DER** [25]. A shared "ECDSA signature" helper will produce wrong bytes in one of the two.

### 4.4 SSH and OpenPGP

- **SSH KEX, RFC 10042** (Informational, August 2026) [26]:
  - Methods: `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`.
  - Client sends `C_INIT = C_PK2 (ML-KEM ek) ‖ C_PK1`. Server replies `S_REPLY = S_CT2 ‖ S_PK1`.
  - `K = HASH(K_PQ ‖ K_CL)`, where K_PQ and K_CL are fixed-length big-endian byte strings, not mpints. K is then encoded as an SSH **string**, not an mpint, in H.
  - OpenSSH has used `mlkem768x25519-sha256` by default since 10.0 (2025-04-09) [28].
- **OpenPGP, RFC 9980** [29]:
  - `KEK = SHA3-256(mlkemKeyShare ‖ ecdhKeyShare ‖ ecdhCipherText ‖ ecdhPublicKey ‖ algId ‖ "OpenPGPCompositeKDFv1" ‖ 0x15)`.
  - Secret keys: ML-KEM is the 64-byte seed and ML-DSA is the 32-byte seed.
  - Test vectors (including intermediate `multiKeyCombine` values) are in Appendix A.

### 4.5 Interop pitfalls reported or visible in specs

1. **Seed vs expanded.**
   - OpenSSL supports `seed-priv` (both; this is the default output), `seed-only`, `priv-only`, legacy `oqskeypair` (dk‖ek), `bare-seed` and `bare-priv`.
   - With `prefer_seed` (the default), OpenSSL silently ignores the expanded half of a `both` key [38]. A peer that validates `both` consistency per RFC 9935/9881 behaves differently.
   - Go `crypto/mlkem` exposes **only** 64-byte seeds (`NewDecapsulationKey768(seed)`, `Bytes()`), and no ML-KEM-512 [39]. Go therefore cannot import an expanded-only key.
   - The IETF hackathon matrix requires providers to emit `_seed_priv.der`, `_expandedkey_priv.der` and `_both_priv.der` variants for exactly this reason [42].
2. **Inconsistent `both` encodings.** Both RFCs ship deliberately inconsistent examples (C.4). Reject on mismatch. Never "repair" a key by picking one half [12][13].
3. **Composite private-key format vs X-Wing.**
   - Composite `MLKEM768-X25519` sk = 64-byte ML-KEM seed ‖ 32-byte X25519 key (96 bytes). X-Wing sk = 32-byte master seed.
   - Shared secrets interoperate; private keys do not [10][1].
   - Composite decapsulation also needs the traditional public key supplied out of band [10].
4. **Stale cross-references:**
   - Composite KEM -24 still says X-Wing has its label first [10][1].
   - IANA HPKE references older drafts [17].
   - CFRG draft-text constants (Nek/Nct) were corrected in an earlier revision (issue #54, closed 2025-11) [4].
5. **TLS byte order.** X25519MLKEM768 is PQ-first, while the SecP* groups are ECDH-first (§1.4) [5].
6. **ML-DSA ctx.** TLS, X.509, JOSE (RFC 9964) and SSH all use an **empty** ctx. Composite uses ctx = Label for the ML-DSA half. Mixing these up gives signatures that verify nowhere [8][11][13][27].
7. **SUF assumptions.** Do not use composite signature bytes as a uniqueness or replay key (for example a JWT dedupe cache keyed on the signature) [11].

---

## 5. Test vectors (repositories and paths)

Most of these were confirmed through the GitHub API on 2026-12-04.

| Target | Location |
|---|---|
| ML-KEM / ML-DSA / SLH-DSA ACVP (FIPS validation) | `usnistgov/ACVP-Server` → `gen-val/json-files/ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203`, `ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204`, `ML-DSA-sigVer-FIPS204`, plus `*-tr1` variants and `KDA-OneStepNoCounter-Sp800-56Cr2` (repo pushed 2026-12-01) [48] |
| ML-KEM edge cases | `C2SP/CCTV/ML-KEM/` → `intermediate/`, `modulus/` (bad ek per position, q..2¹²−1), `strcmp/`, `unluckysample/`, plus accumulated tests linked from the README; `C2SP/CCTV/ML-DSA/` → `accumulated/`, `benchmark/` [40] |
| Wycheproof | `C2SP/wycheproof/testvectors_v1/` → `mlkem_{512,768,1024}_test.json`, `mlkem_*_encaps_test.json`, `mlkem_*_keygen_seed_test.json`, `mlkem_*_semi_expanded_decaps_test.json`; `mldsa_{44,65,87}_sign_seed_test.json`, `mldsa_*_sign_noseed_test.json`, `mldsa_*_verify_test.json`; `hpke_mlkem{512,768,1024}_{encap,decrypt,sequence}_test.json` (no X-Wing or composite files present) [41] |
| X-Wing | `dconnolly/draft-connolly-cfrg-xwing-kem/spec/test-vectors.json` and `test-vectors.txt`; X.509 sample `x509/xwing.priv`, `x509/xwing.pub`; draft App. C [47] |
| CFRG concrete hybrids | `cfrg/draft-irtf-cfrg-concrete-hybrid-kems/test-vectors.json`, `test-vectors.md`; draft App. B [45] |
| HPKE-PQ | `hpkewg/hpke-pq/test-vectors.json`, `test-vectors.md`; draft App. A [46] |
| Composite ML-KEM | `lamps-wg/draft-composite-kem/src/testvectors.json`, `testvectors_wrapped.json`, `crossTestCRFGHybridKEM.py` [44] |
| Composite ML-DSA | `lamps-wg/draft-composite-sigs/src/testvectors.json`, `testvectors_wrapped.json` (RFC 10073 App. E) [43] |
| PKIX ML-KEM / ML-DSA keys and certs | RFC 9935 App. C, RFC 9881 App. C (incl. C.4 bad keys); `lamps-wg/kyber-certificates/example/`, `lamps-wg/dilithium-certificates/examples/` [12][13][54] |
| Cross-vendor X.509 / CMS / JOSE-COSE artifacts | `IETF-Hackathon/pqc-certificates` → `providers/<name>/artifacts_certs_r5.zip`, `artifacts_cms_v3.zip`, `artifacts_jose_cose_v1.zip`; `docs/oids.json`; compatibility matrices at ietf-hackathon.github.io/pqc-certificates [42] |
| JOSE/COSE ML-DSA | RFC 9964 App. A [24] |
| OpenPGP PQC | RFC 9980 App. A [29] |
| TLS hybrid | No KAT appendix in RFC 10024 (21 KB text). Test through the component KATs plus interop (UNVERIFIED that no official TLS vectors exist) [5] |

---

## 6. Recommendation: what to implement first, with byte-level constructions

### (a) TLS (and the future proxy)

1. **`X25519MLKEM768` (0x11EC)**, which is mandatory to get right first.
   - Client: `key_exchange = ML-KEM-768.ek (1184) ‖ X25519.pub (32)`.
   - Server: run the FIPS 203 §7.2 encapsulation key check; on failure send `illegal_parameter`. Then `(ss_M, ct) = Encaps(ek)` and `key_exchange = ct (1088) ‖ X25519.pub (32)`.
   - Shared secret: `Z = ss_M (32) ‖ X25519(sk, peer) (32)`, which replaces the ECDHE secret in `HKDF-Extract(Derived-Secret, Z)` [5][6].
2. **`SecP256r1MLKEM768` (0x11EB)** for FIPS-module builds.
   - Shares: `P-256 uncompressed (65) ‖ ek (1184)` and `point (65) ‖ ct (1088)`.
   - Shared secret: `Z = ECDH_x (32) ‖ ss_M (32)` [5].
3. **`SecP384r1MLKEM1024` (0x11ED)** for "CNSA-transitional", and **`MLKEM1024` (0x0202)** for "CNSA-strict" [5][7][52].
4. **Signatures:**
   - Pure ML-DSA SignatureSchemes 0x0904–0x0906 with an empty ctx, plus RFC 9881 certificates [8][13].
   - Implement composite TLS signatures behind a feature flag only after codepoints are assigned. draft-ietf-tls-composite-mldsa is in WGLC with TBD codepoints [9].

### (b) Application-layer tokens (JWT/JWS/JWE, COSE, sessions, OIDC)

**Encryption / key wrap: HPKE + X-Wing.**

```
KEM  = 0x647A MLKEM768-X25519 (X-Wing, sk = 32-byte seed, pk 1216, enc 1120)
KDF  = 0x0011 SHAKE256 (one-stage)      AEAD = 0x0002 AES-256-GCM
JOSE alg = "HPKE-9" (integrated, single recipient) / "HPKE-9-KE" (multi-recipient CEK wrap; "ek" = b64url(enc))
JWK  = {"kty":"AKP","alg":"HPKE-9","pub":b64url(pk_M||pk_X),"priv":b64url(seed32)}
```

- Offer `HPKE-8` (MLKEM768-P256) for FIPS-only shops.
- Offer `HPKE-13` (ML-KEM-1024) for CNSA.
- Treat all of these as draft-pinned until jose-hpke-pq-pqt reaches the IESG [20][15][17].

**Signatures, default: pure ML-DSA-65** (RFC 9964).
- JWS signing input `SI = ASCII(b64url(header) ‖ "." ‖ b64url(payload))`.
- `sig = ML-DSA-65.Sign(sk, SI, ctx="")`, so internally `M' = 0x00 ‖ 0x00 ‖ SI`. The signature is 3309 bytes.
- JWK: `{"kty":"AKP","alg":"ML-DSA-65","pub":…,"priv":b64url(ξ32)}`.
- `kid` = RFC 7638 thumbprint over `{"alg","kty","pub"}` [24][33].

**Signatures, hybrid option: `ML-DSA-65-ES256`** (draft-ietf-jose-pq-composite-sigs-07, RFC 10073 construction). This is my derivation from [11][25]; verify it against the draft's vectors.

```
Label = "COMPSIG-MLDSA65-ECDSA-P256-SHA512"            (33 bytes)
M'    = 436F…3235 (32-byte Prefix) || Label || 0x00 (empty ctx) || SHA-512(SI)
s_pq  = ML-DSA-65.Sign(ξ-expanded sk, M', ctx = Label)   (3309 bytes)
s_ec  = DER(Ecdsa-Sig-Value) of ECDSA-P256-SHA256(M')    (≈70–72 bytes, NOT raw r||s)
sig   = s_pq || s_ec      ;  priv = ξ(32) || DER ECPrivateKey(P-256, no publicKey)
```

Document that composite JWS is EUF-CMA only [11].

### (c) CNSA 2.0-style pure deployments

- **Algorithms:** ML-KEM-1024 + ML-DSA-87 only; SHA-384 (or SHA-512) outside the primitives; AES-256-GCM; **no HashML-DSA**; seed-format keys [52][53].
- **Byte-level:**
  - TLS group 0x0202: client `ek (1568)`, server `ct (1568)`, `Z = ss (32)`.
  - SignatureScheme 0x0906, empty ctx, cert OID `2.16.840.1.101.3.4.3.19`, PKCS#8 seed `30 34 … 03 13 04 22 80 20 ‖ ξ`.
  - ML-KEM-1024 cert OID `2.16.840.1.101.3.4.4.3`.
  - HPKE KEM 0x0042, JOSE `HPKE-13`, COSE `ML-DSA-87` = −50 [7][8][13][12][17][20][24].
- **Hybrid exception path** (transition only, flagged non-strict):
  - TLS: `SecP384r1MLKEM1024`.
  - PKIX: `id-MLKEM1024-ECDH-P384-SHA3-256`, which gives `ss = SHA3-256(mlkemSS ‖ ecdhX(48) ‖ ephPoint(97) ‖ pubPoint(97) ‖ "MLKEM1024-P384")`.
  - Signatures: `id-MLDSA87-ECDSA-P384-SHA512` [5][10][11].

---

## Implications for the project

- **Make the seed the only canonical private-key form in the core.** Store 64-byte `d‖z` and 32-byte `ξ`. Expand on load. Import expanded or both keys only through an explicit "legacy import" API that runs the full RFC 9935/9881 consistency check and fails closed. This also removes the MAL-binding attack surface [35][12][13].
- **Build a suite registry, not a combiner helper.** Each suite (TLS 0x11EC, 0x11EB, 0x11ED; X-Wing; CFRG-P256 and P384; composite OIDs; SSH; OpenPGP) declares its byte order, label, KDF and key format as data. The orderings conflict across specs, so a single helper is a correctness hazard [5][4][10][26][29].
- **Implement X-Wing once and expose it under four names:** HPKE 0x647A, CFRG `MLKEM768-X25519`, JOSE `HPKE-9`, and (for shared-secret and wire compatibility) composite `id-MLKEM768-X25519-SHA3-256`. Keep composite private-key import separate, because it is 64‖32 bytes and not a 32-byte seed [1][4][10][20].
- **Mandatory CI gates:** ACVP JSON, CCTV `modulus/`, `strcmp/` and `unluckysample/`, all Wycheproof `mlkem_*`, `mldsa_*` and `hpke_mlkem*` files, RFC 9935/9881 App. C (including C.4 negative keys), composite `testvectors.json`, CFRG, HPKE-PQ and X-Wing JSON, and cross-provider artifacts from `IETF-Hackathon/pqc-certificates` [48][40][41][42][43][44][45][46][47].
- **Side-channel scope.** Constant-time obligations also cover the hybrid glue: P-256 and P-384 `RandomScalar` rejection loops (the branch on ≥ order), ML-KEM implicit rejection comparison (`strcmp` class bugs), and DER encoding of ECDSA in composites. Add dudect/ctgrind targets for those, not only for the NTT [4][40].
- **Two CNSA policy profiles:** `cnsa2-strict` (pure ML-KEM-1024 and ML-DSA-87, no hybrids) and `cnsa2-transitional` (SecP384r1MLKEM1024 and composite P-384). Cite the conflicting NSA sources in the profile docs [52][53][51].
- **Composite signatures in the auth toolkit.** Offer them only where EUF-CMA suffices. Never key replay caches on signature bytes. Default tokens to pure ML-DSA-65 with AKP JWKs [11][24].
- **Draft-pinned algorithms.** Mark HPKE-PQ, JOSE `HPKE-8..13`, composite JOSE/COSE, TLS ML-DSA, composite TLS and X-Wing as "draft-pinned" with the exact draft revision in code. Gate them behind a feature flag until RFC numbers or IANA codepoints are final [15][20][25][8][9][1].
- **Generate ASN.1 from corrected modules.** Apply verified RFC 9881 errata 8699 (`SIZE (2602)` → 2592) and 8700, and add a unit test that asserts 2592 [13].

## Open questions

1. Is the 2026-12-01 NSA advisory pointing to RFC 10024 real and current? What does CNSA 2.0 FAQ v2.2 say verbatim? The primary PDF was not fetchable (403), so this needs manual retrieval.
2. When will draft-irtf-cfrg-hybrid-kems and concrete-hybrid-kems leave "Revised I-D Needed"? Will X-Wing be published through the ISE as an RFC with TLS 0x647A, or will deployments stay on 0x11EC?
3. Will COSE assign integer values for HPKE-8/9/10/12/13, and will a COSE PQ-HPKE draft appear? Today only the JOSE document exists.
4. What is the wire specification for OpenSSH's `ssh-mldsa44-ed25519`? It is shipped in OpenSSH 10.6, but no IETF draft was located.
5. Does composite ML-KEM -24's independent-keygen model (LEAK-BIND only for separately generated keys, per CFRG) matter for authentication protocols that re-use KEM keys? Should the library default to joint-seed generation even for composites?
6. (Resolved: RFC 9881 Appendix A `SIZE (2602)` is Verified Erratum 8699.) Are other module/body mismatches present in RFC 9935 or RFC 10073?

## Sources

1. draft-connolly-cfrg-xwing-kem-11, X-Wing — https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/ and https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt — construction, label, OID, ISE status, change log.
2. Barbosa et al., "X-Wing: The Hybrid KEM You've Been Looking For", ePrint 2024/039 (CiC) — https://eprint.iacr.org/2024/039 — security theorems.
3. draft-irtf-cfrg-hybrid-kems-12 — https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/ and https://www.ietf.org/archive/id/draft-irtf-cfrg-hybrid-kems-12.html — UG/UK/CG/CK, combiners, binding.
4. draft-irtf-cfrg-concrete-hybrid-kems-04 — https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/ ; https://www.ietf.org/archive/id/draft-irtf-cfrg-concrete-hybrid-kems-04.txt ; issue #54 https://github.com/cfrg/draft-irtf-cfrg-concrete-hybrid-kems/issues/54 — instances, constants, RandomScalar.
5. RFC 10024, PQ/T Hybrid Key Agreement for TLS 1.3 — https://www.rfc-editor.org/rfc/rfc10024.html ; https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/ — codepoints, byte order, ek check.
6. RFC 9954, Hybrid Key Exchange in TLS 1.3 — https://datatracker.ietf.org/doc/rfc9954/ — concatenation combiner, fixed-length rule.
7. draft-ietf-tls-mlkem-11 — https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/ — pure ML-KEM groups.
8. draft-ietf-tls-mldsa-06 — https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/ — ML-DSA SignatureSchemes, empty ctx.
9. draft-ietf-tls-composite-mldsa-00 (replaces draft-reddy-tls-composite-mldsa) — https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/ ; https://datatracker.ietf.org/doc/draft-reddy-tls-composite-mldsa/ — WGLC, TBD codepoints.
10. draft-ietf-lamps-pq-composite-kem-24 — https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/ ; https://www.ietf.org/archive/id/draft-ietf-lamps-pq-composite-kem-24.txt — OIDs, combiner, FIPS argument, X-Wing comparison.
11. RFC 10073, Composite ML-DSA for X.509 — https://www.rfc-editor.org/rfc/rfc10073.html ; https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/ — prefix, labels, OIDs, SUF/WNS.
12. RFC 9935, ML-KEM in X.509 — https://datatracker.ietf.org/doc/draft-ietf-lamps-kyber-certificates/ ; https://www.rfc-editor.org/rfc/rfc9935.txt — OIDs, CHOICE, examples.
13. RFC 9881, ML-DSA in X.509 — https://datatracker.ietf.org/doc/draft-ietf-lamps-dilithium-certificates/ ; https://www.rfc-editor.org/rfc/rfc9881.txt — OIDs, CHOICE, 2602 typo.
14. RFC 9909, SLH-DSA in X.509 — https://datatracker.ietf.org/doc/draft-ietf-lamps-x509-slhdsa/ — status.
15. draft-ietf-hpke-pq-05 — https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/ ; https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html — KEM IDs, DeriveKeyPair, binding, vectors.
16. draft-ietf-hpke-hpke-06 — https://datatracker.ietf.org/doc/draft-ietf-hpke-hpke/ — RFC 9180-bis status and changes.
17. IANA HPKE registry (updated 2026-11-10) — https://www.iana.org/assignments/hpke/hpke.xhtml — registered KEM/KDF IDs.
18. draft-ietf-jose-hpke-encrypt-22 — https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-encrypt/ — JOSE HPKE algs and headers.
19. draft-ietf-cose-hpke-27 — https://datatracker.ietf.org/doc/draft-ietf-cose-hpke/ — COSE HPKE algs, `ek`.
20. draft-ietf-jose-hpke-pq-pqt-02 — https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-pq-pqt/ — HPKE-8..13, AKP keys, WGLC.
21. draft-ietf-cose-pqc-kem-01 — https://datatracker.ietf.org/doc/draft-ietf-cose-pqc-kem/ — direct ML-KEM + KMAC, 64-byte seed.
22. draft-ietf-jose-pqc-kem (replaced) — https://datatracker.ietf.org/doc/draft-ietf-jose-pqc-kem/ — lineage.
23. draft-reddy-cose-jose-pqc-hybrid-hpke (replaced) — https://datatracker.ietf.org/doc/draft-reddy-cose-jose-pqc-hybrid-hpke/ — lineage.
24. RFC 9964, ML-DSA for JOSE and COSE — https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/ ; https://www.rfc-editor.org/rfc/rfc9964.txt — AKP, thumbprints, seed-only.
25. draft-ietf-jose-pq-composite-sigs-07 — https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/ — composite JOSE algs, DER ECDSA.
26. RFC 10042, ML-KEM hybrid KEX for SSH — https://datatracker.ietf.org/doc/draft-ietf-sshm-mlkem-hybrid-kex/ ; https://www.rfc-editor.org/rfc/rfc10042.txt — methods, K derivation.
27. draft-sfluhrer-ssh-mldsa-08 — https://datatracker.ietf.org/doc/draft-sfluhrer-ssh-mldsa/ — pure ML-DSA in SSH.
28. OpenSSH release notes — https://www.openssh.org/releasenotes.html — mlkem768x25519 default (10.0), ssh-mldsa44-ed25519 (10.4/10.6/10.6p2).
29. RFC 9980, PQC in OpenPGP — https://datatracker.ietf.org/doc/draft-ietf-openpgp-pqc/ ; https://www.rfc-editor.org/rfc/rfc9980.txt — algorithm IDs, KEK combiner, seeds.
30. RFC 9955, Hybrid Signature Spectrums — https://datatracker.ietf.org/doc/draft-ietf-pquip-hybrid-signature-spectrums/ — WNS/SNS/SV.
31. NIST SP 800-227 (final 2025-09-18) — https://csrc.nist.gov/pubs/sp/800/227/final ; https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf — approved combiners, data formats.
32. FIPS 203 — https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf — seed storage, ek/dk checks.
33. FIPS 204 — https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf — M' format, external μ, SUF-CMA.
34. Cremers, Dax, Medinger, "Keeping Up with the KEMs", ePrint 2023/1933 — https://eprint.iacr.org/2023/1933 — binding notions.
35. Schmieg, "Unbindable Kemmy Schmidt", ePrint 2024/523 — https://eprint.iacr.org/2024/523 — ML-KEM LEAK vs MAL binding.
36. NIST presentation, Misbinding KEMs (2025) — https://csrc.nist.gov/Presentations/2025/misbinding-kems — context (search result only).
37. pqc-forum, "Generating ML-KEM z from d to prevent rebinding attacks" — https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/Hse_a9YoKEE/m/fN3qs1kdAgAJ — mitigation discussion (search result only).
38. OpenSSL EVP_PKEY-ML-KEM — https://docs.openssl.org/master/man7/EVP_PKEY-ML-KEM/ — PKCS#8 formats, prefer_seed.
39. Go crypto/mlkem — https://pkg.go.dev/crypto/mlkem — seed-only API.
40. C2SP CCTV ML-KEM — https://github.com/C2SP/CCTV/tree/main/ML-KEM — edge-case vectors.
41. C2SP Wycheproof testvectors_v1 — https://github.com/C2SP/wycheproof/tree/main/testvectors_v1 — ML-KEM/ML-DSA/HPKE files.
42. IETF-Hackathon pqc-certificates — https://github.com/IETF-Hackathon/pqc-certificates — interop artifacts, seed/expanded/both requirement.
43. lamps-wg/draft-composite-sigs — https://github.com/lamps-wg/draft-composite-sigs/tree/main/src — composite signature vectors.
44. lamps-wg/draft-composite-kem — https://github.com/lamps-wg/draft-composite-kem/tree/main/src — composite KEM vectors, CFRG cross-test.
45. cfrg/draft-irtf-cfrg-concrete-hybrid-kems — https://github.com/cfrg/draft-irtf-cfrg-concrete-hybrid-kems — test-vectors.json.
46. hpkewg/hpke-pq — https://github.com/hpkewg/hpke-pq — test-vectors.json.
47. dconnolly/draft-connolly-cfrg-xwing-kem — https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem — spec/test-vectors.json.
48. usnistgov/ACVP-Server — https://github.com/usnistgov/ACVP-Server — gen-val/json-files.
49. NSA CNSA 2.0 FAQ v2.2 (primary, fetch returned 403) — https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF — not read.
50. PQShield, "NSA Updates CNSA 2.0…" (2024-04-25) — https://pqshield.com/nsa-releases-update-to-cnsa-2-0/ — secondary FAQ quotes.
51. DEV Community, "NSA's Post-Quantum Advisory: Six Steps and One Catch" (2026-12-04) — https://dev.to/jamilxt/nsas-post-quantum-advisory-six-steps-and-one-catch-39hi — secondary report of 2026-12-01 advisory.
52. draft-becker-cnsa2-tls-profile-06 — https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/ — CNSA TLS (ML-KEM-1024 only).
53. draft-jenkins-cnsa2-pkix-profile-08 — https://datatracker.ietf.org/doc/draft-jenkins-cnsa2-pkix-profile/ — CNSA PKIX.
54. lamps-wg/kyber-certificates and lamps-wg/dilithium-certificates — https://github.com/lamps-wg/kyber-certificates ; https://github.com/lamps-wg/dilithium-certificates — example keys and certs.
55. [errata] RFC 9881 errata (IDs 8699, 8700, both Verified) — https://errata.rfc-editor.org/rfc9881

## Verification log

Independent fact-check on 2026-12-04 against primary sources (RFC text downloaded from rfc-editor.org and decoded locally where noted; Datatracker state pages; IANA; NIST PDFs extracted with pdftotext; GitHub API).

| # | Claim checked | Verdict | Source used |
|---|---|---|---|
| 1 | RFC 10024 exists (Standards Track, Aug 2026); 0x11EC (Y) / 0x11EB (N) / 0x11ED (N); X25519MLKEM768 is ML-KEM-first, SecP* are ECDH-first; "reversed … historical reasons"; server MUST do FIPS 203 §7.2 ek check → illegal_parameter | Confirmed | https://www.rfc-editor.org/rfc/rfc10024.html |
| 2 | RFC 9954 Informational, July 2026, from draft-ietf-tls-hybrid-design-16; `concatenated_shared_secret = MyECDH.shared_secret ‖ MyPQKEM.shared_secret` | Confirmed; the "NIST SP 800-56C approves…" quote was a paraphrase, replaced with the RFC's wording | https://datatracker.ietf.org/doc/rfc9954/ |
| 3 | RFC 10073 (Standards Track, Nov 2026): prefix and hex, M' layout, ctx = Label, 18 OIDs .37–.54 with the listed names, §10.4 recommendations, SUF-CMA quotes, test-vector commit f0627ab 2026-01-07 | Confirmed (prefix hex and 32/33-byte label lengths recomputed locally) | https://www.rfc-editor.org/rfc/rfc10073.txt |
| 4 | Composite ML-KEM -24 status "with the IESG" | **Wrong**: IESG state is "RFC Ed Queue" (approved), RFC Editor "Awaiting Editor Assignment"; corrected | https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/ |
| 5 | Composite ML-KEM -24 combiner, OIDs .55–.66, §10.3 recommended instances, glossary "X-Wing has it at the beginning", App. E.1 compliance sentence, "so long as either component is FIPS certified" | Confirmed | https://www.ietf.org/archive/id/draft-ietf-lamps-pq-composite-kem-24.txt |
| 6 | X-Wing -11: date 2026-09-23, ISE "Submission Received", expires 2027-03-27; label, combiner, OID 1.3.6.1.4.1.62253.25722, publicKey MUST be absent, 0x647A = 25519+203, illegal_parameter sentence, label-moved changelog, "cannot be assumed to be secure" and X25519Kyber768Draft00 quotes | Confirmed | https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/ ; https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt |
| 7 | IANA HPKE registry (updated 2026-11-10): 0x0040–0x0042, 0x0050/0x0051, 0x647A with sizes and references; KDFs 0x0010–0x0013 | Confirmed; **0x0030 Nsecret is 64, not 32** (corrected) | https://www.iana.org/assignments/hpke/hpke.xhtml |
| 8 | draft-irtf-cfrg-hybrid-kems-12 (2026-07-06) "Waiting for Document Shepherd" + "Revised I-D Needed" | Confirmed | https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/ |
| 9 | concrete-hybrid-kems-04 labels, Nek/Nct/Nseed, traditional seed 128/32/48, "identical to the X-Wing construction" | Confirmed | https://www.ietf.org/archive/id/draft-irtf-cfrg-concrete-hybrid-kems-04.txt |
| 10 | Issue #54 described as errata "in test vectors" | **Wrong framing**: it corrected constants in the draft text, closed 2025-11; corrected | https://github.com/cfrg/draft-irtf-cfrg-concrete-hybrid-kems/issues/54 |
| 11 | SP 800-227 final 2025-09-18; approval of combiner (14) "for any t > 1…"; KDF(K1,K2) "does not preserve IND-CCA security, regardless of the properties of the KDF"; X-Wing named; short-seed storage sentence; SP 800-133 rules | Confirmed (verbatim) | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf ; https://csrc.nist.gov/pubs/sp/800/227/final |
| 12 | FIPS 203 §3.3 seed-storage quote; "shall not be run with an encapsulation key that has not been checked"; FIPS 204 SUF-CMA design statement and external μ | Confirmed | https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf ; https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf |
| 13 | RFC 9935 (Mar 2026) / RFC 9881 (Oct 2025): OIDs, CHOICE, seed RECOMMENDED, tag-not-length parsing, MUST reject mismatch, C.4 inconsistent keys; the four DER prefixes and lengths (86/1206/54/1974) | Confirmed (DER prefixes decoded from the RFC PEM examples locally) | https://www.rfc-editor.org/rfc/rfc9935.txt ; https://www.rfc-editor.org/rfc/rfc9881.txt |
| 14 | RFC 9881 `SIZE (2602)` erratum status "UNVERIFIED" | **Resolved**: Verified Erratum 8699 (2026-02-11), plus 8700; corrected | https://errata.rfc-editor.org/rfc9881 |
| 15 | RFC 9964 (May 2026): COSE −48/−49/−50, AKP kty 7, pub −1 / priv −2, priv MUST be 32-byte seed, thumbprint members alg/kty/pub | Confirmed | https://www.rfc-editor.org/rfc/rfc9964.txt |
| 16 | RFC 9980 (June 2026): IDs 30/31 (MUST/SHOULD), 32–34 SLH-DSA, 35/36 (MUST/SHOULD); KEK formula with domSep and len 0x15; 64/32-byte seeds | Confirmed | https://www.rfc-editor.org/rfc/rfc9980.txt |
| 17 | RFC 10042 (Informational, Aug 2026): method names, C_INIT/S_REPLY order, K = HASH(K_PQ ‖ K_CL), K as string | Confirmed | https://www.rfc-editor.org/rfc/rfc10042.txt |
| 18 | OpenSSH 10.0 (2025-04-09) default mlkem768x25519-sha256; 10.4 (2026-07-06) experimental ML-DSA-44+Ed25519; 10.6 (2026-10-06) enables ssh-mldsa44-ed25519; 10.6p2 (2026-11-05) CA algorithm | Confirmed | https://www.openssh.org/releasenotes.html |
| 19 | Statuses of draft-ietf-tls-mlkem-11, draft-ietf-tls-mldsa-06, draft-ietf-hpke-hpke-06, draft-ietf-jose-hpke-encrypt-22 as "with the IESG" | **Wrong**: all four are IESG-approved ("RFC Ed Queue"); corrected. Codepoints 0x0904–0x0906 confirmed | https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/ ; https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/ ; https://datatracker.ietf.org/doc/draft-ietf-hpke-hpke/ ; https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-encrypt/ |
| 20 | hpke-pq-05 (2026-07-06, WG Document): DeriveKeyPair, identity serialization, no AuthEncap, LEAK-BIND claims, cites concrete -03, EncapError/DecapError | Confirmed | https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/ ; https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html |
| 21 | jose-hpke-pq-pqt-02 in WGLC, HPKE-8/9/10/12/13 (+KE), SHAKE256 + AES-256-GCM | Confirmed; the "skips 11" quote was not verbatim, replaced | https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-pq-pqt/ |
| 22 | cose-hpke-27: "Waiting for AD Go-Ahead", IANA Not OK, assumed values 35–45 / 46–53, ek −4, classical only | Confirmed | https://datatracker.ietf.org/doc/draft-ietf-cose-hpke/ |
| 23 | tls-composite-mldsa-00 in WGLC, 16 schemes TBD1–16, empty ctx | Confirmed | https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/ |
| 24 | jose-pq-composite-sigs-07 (2026-11-23): five algs, COSE −54…−58 requested, DER Ecdsa-Sig-Value, 32-byte ML-DSA seed | Confirmed | https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/ |
| 25 | becker-cnsa2-tls-profile-06 (2026-10-30) ML-KEM-1024-only quote, ML-DSA-87, TLS_AES_256_GCM_SHA384, no HashML-DSA, external μ allowed; jenkins-cnsa2-pkix-profile-08 (2026-12-02) only ML-DSA-87 / ML-KEM-1024, no composites | Confirmed | https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/ ; https://datatracker.ietf.org/doc/draft-jenkins-cnsa2-pkix-profile/ |
| 26 | NSA 2026-12-01 advisory "If needing a hybrid key exchange, configure according to IETF RFC 10024" | Secondary only: the dev.to post exists and quotes it, but the primary PDF it links (https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) returned 403 and a web search found no other copy. Still UNVERIFIED | https://dev.to/jamilxt/nsas-post-quantum-advisory-six-steps-and-one-catch-39hi |
| 27 | CNSA 2.0 FAQ quotes via PQShield | "will not require NSS developers to use hybrid certified products" and the IKEv2 point confirmed on PQShield (2024-04-25); "marketed as hybrid or composite" **not found** on it, marked UNVERIFIED | https://pqshield.com/nsa-releases-update-to-cnsa-2-0/ |
| 28 | Go crypto/mlkem: 768/1024 only, 64-byte d‖z seed constructors and Bytes(); OpenSSL ML-KEM formats and prefer_seed behaviour | Confirmed | https://pkg.go.dev/crypto/mlkem ; https://docs.openssl.org/master/man7/EVP_PKEY-ML-KEM/ |
| 29 | Wycheproof testvectors_v1 file list (no X-Wing/composite); ACVP-Server json-files incl. KDA-OneStepNoCounter-Sp800-56Cr2, pushed 2026-12-01 | Confirmed (GitHub API) | https://github.com/C2SP/wycheproof/tree/main/testvectors_v1 ; https://github.com/usnistgov/ACVP-Server |
| 30 | Schmieg ePrint 2024/523: ML-KEM neither MAL-BIND-K-CT nor MAL-BIND-K-PK; Cremers et al. 2023/1933 rev. 16 on 2025-11-13 | Confirmed; the "without cached public key hashes" quote is not in the abstract and is marked UNVERIFIED | https://eprint.iacr.org/2024/523 ; https://eprint.iacr.org/2023/1933 |
| 31 | RFC 9909 (Standards Track, Dec 2025); RFC 9955 (Informational, July 2026) | Confirmed (headers) | https://www.rfc-editor.org/rfc/rfc9909.txt ; https://www.rfc-editor.org/rfc/rfc9955.txt |

Not independently re-checked: draft-ietf-cose-pqc-kem-01 details, the hpkewg/hpke-pq, lamps-wg and dconnolly repository file paths, the CCTV directory layout, the IETF-Hackathon artifact names, the RFC 9955 definitions, the X-Wing security theorem statement in ePrint 2024/039, and the NIST "misbinding KEMs" presentation and pqc-forum thread (already flagged as search-result only).
