---
title: "Transport and PKI migration: TLS 1.3, X.509, SSH, messaging"
date: 2026-12-04
status: research
dimension: 07-tls-pki-ssh
access_date: 2026-12-04
---

# Transport and PKI migration: TLS 1.3, X.509, SSH, messaging

All sources were accessed on 2026-12-04. Numbered citations such as [S1] refer to the **Sources** list at the end. One limit applies to the whole report: the session's shared web-search budget ran out partway through. After that I could only fetch URLs I already knew or that earlier searches had returned. Items I could not confirm from a primary source are marked **(UNVERIFIED)**.

## Summary

- **Hybrid key exchange for TLS 1.3 is fully standardized.** RFC 9954 (hybrid design framework, Informational, July 2026) [S3] and RFC 10024 (ECDHE-MLKEM groups, Proposed Standard, August 2026) [S1][S2] cover it. `X25519MLKEM768` = `0x11EC` is the **only** ML-KEM group IANA marks Recommended = **Y** [S9].
- **Pure ML-KEM (`MLKEM512/768/1024` = `0x0200/0x0201/0x0202`) has been approved, but only as an Informational document with Recommended = N.** It is in the RFC Editor queue and has no RFC number yet [S4][S5]. Three WG Last Calls preceded the 2026-07-19 consensus call [S6], and D. J. Bernstein's appeals are still active (IAB appeal dated 2026-11-11) [S7].
- **ML-DSA in TLS 1.3 has registered codepoints** (`mldsa44/65/87` = `0x0904/0x0905/0x0906`, Recommended N) [S9]. The draft itself (draft-ietf-tls-mldsa-06) is **blocked in the RFC Editor queue ("Stream Hold")** [S10] while an appeal is pending [S7]. Composite ML-DSA for TLS is in WG Last Call and has no codepoints yet [S12].
- **The PKIX/CMS RFC set is complete for the three FIPS algorithms:** RFC 9881 (ML-DSA certificates) [S16], RFC 9882 (ML-DSA in CMS) [S17], RFC 9935 (ML-KEM certificates) [S18], RFC 9936 (ML-KEM in CMS) [S19], RFC 9909 (SLH-DSA certificates) [S20], RFC 9814 (SLH-DSA in CMS) [S21], RFC 10073 (Composite ML-DSA in X.509, November 2026) [S13] and RFC 10082 (Composite ML-DSA in CMS, November 2026) [S14]. Composite ML-KEM (-24) is in the RFC Editor queue [S15].
- **The public Web PKI will not use ML-DSA X.509 certificates first.** Chrome says it has "no immediate plan" to admit PQ X.509 certificates and is betting on Merkle Tree Certificates (MTCs) [S24]. The Quantum-resistant Root Store is planned for Q3 2027 [S24]. Chrome 150 supports ML-DSA in **private** PKIs [S25]. Cloudflare is becoming a public MTC CA [S27], and Let's Encrypt targets MTC staging in late 2026 [S28].
- **A new deadline for PKI inventory tools:** from **2027-03-15** (Chrome 164+), Chrome will reject chains that contain **any ECDSA P-256 CA key** (leaf keys are not affected). This was announced on 2026-12-03 [S26].
- **Adoption is client-driven.** About two-thirds of human HTTPS traffic to Cloudflare uses PQ key agreement: 67% reported in April 2026 [S34] (UNVERIFIED, search snippet of an X post; the primary Cloudflare figure is ">50%" at end of October 2025 [S33]), with secondary reports near 70% [UNVERIFIED for today's value]. Origin support is much lower (3.7% in 2025 [S33]). Chrome, Edge, Firefox, Safari 26, Go 1.24+, rustls, OpenSSL 3.5+, Node 22.20/24.5+, Caddy 2.10+, Traefik and nginx (with OpenSSL 3.5+) enable it by default [S31]. **Windows SChannel became GA on 2026-07-14 but is opt-in** [S50][S51].
- **ClientHello fragmentation is the main deployment hazard.** An ML-KEM key share pushes the ClientHello over one packet, and servers or middleboxes that do only one `read()` break [S53][S32]. A gateway product must handle this, and a scanner must test for it.
- **SSH is ahead of TLS on authentication.** OpenSSH 10.0 (2025-04-09) made `mlkem768x25519-sha256` the default. 10.1 warns about non-PQ key exchange [S54]. 10.5 (2026-08-11) **enables the hybrid `ssh-mldsa44-ed25519` signature by default**, and 10.6p2 (2026-11-05) allows it for CA signatures [S55]. The SSH ML-KEM hybrids are RFC 10042 (August 2026) [S56].
- **Messaging protocols show the design space:** Signal PQXDH (KEM secret appended after the DH outputs) [S60], Signal SPQR "Triple Ratchet" with ML-KEM-768, erasure-coded chunks and hax/F\* verification [S61], Apple PQ3 (Kyber-1024 initial, Kyber-768 ratchet, classical authentication) [S62], and MLS PQ ciphersuites (hybrid and pure, now on the IESG telechat on 2026-12-17) [S63]. All of them adopt PQ key agreement first and keep authentication classical for now.

## 1. TLS 1.3 PQ key exchange

### 1.1 Status of the documents (as of 2026-12-04)

| Document | What it does | Status today | Source |
|---|---|---|---|
| draft-ietf-tls-hybrid-design → **RFC 9954** | Generic framework for hybrid key exchange: concatenate the key shares and the shared secrets, then feed the result into the TLS 1.3 key schedule | Published **July 2026**, **Informational**. Authors: Stebila, Fluhrer, Gueron | [S3] |
| draft-ietf-tls-ecdhe-mlkem → **RFC 10024** | Defines `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` | Published **August 2026**, **Proposed Standard**. Authors: Kwiatkowski, Kampanakis, Westerbaan, Stebila. Last draft -05, datatracker updated 2026-08-10 | [S1][S65] |
| draft-ietf-tls-mlkem (pure ML-KEM) | `MLKEM512/768/1024` | **-11** (2026-09-16/17). IESG state **"RFC Ed Queue"**, RFC Editor state **"Awaiting First editor"**, intended **Informational**, no RFC number | [S4][S5] |
| **RFC 9846** (TLS 1.3 bis) | Base TLS 1.3 specification. RFC 10024 cites it for ECDHE validity checks | Published **July 2026**, Proposed Standard. **Obsoletes RFC 8446 and RFC 5246** | [S22][S2] |

### 1.2 IANA TLS Supported Groups (live registry)

| Value (dec / hex) | Name | Recommended | DTLS-OK | Reference |
|---|---|---|---|---|
| 512 / 0x0200 | MLKEM512 | N | Y | RFC-ietf-tls-mlkem-10 |
| 513 / 0x0201 | MLKEM768 | N | Y | RFC-ietf-tls-mlkem-10 |
| 514 / 0x0202 | MLKEM1024 | N | Y | RFC-ietf-tls-mlkem-10 |
| 4585 / 0x11E9 | SecP256r1MLKEM512 | N | Y | draft-rosomakho-tls-ecdhe-mlkem512-00 |
| 4586 / 0x11EA | MLKEM512X25519 | N | Y | draft-rosomakho-tls-ecdhe-mlkem512-00 |
| 4587 / 0x11EB | SecP256r1MLKEM768 | **N** | Y | RFC 10024 |
| 4588 / 0x11EC | **X25519MLKEM768** | **Y** | Y | RFC 10024 |
| 4589 / 0x11ED | SecP384r1MLKEM1024 | **N** | Y | RFC 10024 |
| 4590 / 0x11EE | curveSM2MLKEM768 | N | N | draft-yang-tls-hybrid-sm2-mlkem-03 |
| 4591 / 0x11EF | MLKEM1024X448 | N | Y | draft-preussmattsson-tls-mlkem1024-x448-01 |
| 25497 / 0x6399 | X25519Kyber768Draft00 (OBSOLETE) | **D** | Y | xyber768d00-02; RFC 10024 |

Source: [S9]. The hex values are converted from the decimal values that IANA lists. RFC 10024 itself gives `0x11EB`, `0x11EC` and `0x11ED` [S2].

> [!warning] Recommended = N does not mean "do not use"
> IANA's note says "N" "does not necessarily mean that it is flawed" [S9]. In practice, though, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` are the groups that FIPS and CNSA deployments need, and both carry N. A policy engine should not treat Recommended=Y as the only acceptable set.

### 1.3 Exact construction (RFC 10024, Section 4)

Quoted from the RFC text [S2]:

| Group | Client `key_exchange` | Server `key_exchange` | Shared secret fed into the key schedule |
|---|---|---|---|
| **X25519MLKEM768** (0x11EC) | `ML-KEM-768 ek (1184) ‖ X25519 pub (32)` = **1216 B** | `ML-KEM-768 ct (1088) ‖ X25519 pub (32)` = **1120 B** | `ML-KEM ss (32) ‖ X25519 ss (32)` = **64 B** |
| SecP256r1MLKEM768 (0x11EB) | `P-256 uncompressed point (65) ‖ ML-KEM-768 ek (1184)` = **1249 B** | `P-256 point (65) ‖ ML-KEM-768 ct (1088)` = **1153 B** | `ECDH ss (32) ‖ ML-KEM ss (32)` = 64 B |
| SecP384r1MLKEM1024 (0x11ED) | `P-384 point (97) ‖ ML-KEM-1024 ek (1568)` = **1665 B** | `P-384 point (97) ‖ ML-KEM-1024 ct (1568)` = **1665 B** | `ECDH ss (48) ‖ ML-KEM ss (32)` = **80 B** |

> [!warning] Inconsistent ordering is deliberate, and a known source of bugs
> RFC 10024: "the ML-KEM shared secret is placed first in X25519MLKEM768", whereas "the ECDHE shared secret is placed first in SecP256r1MLKEM768 and SecP384r1MLKEM1024". The RFC also notes for X25519MLKEM768 that "the order of shares in the concatenation has been reversed" [S2]. (The FIPS-approved component goes first in X25519MLKEM768. That rationale is not quoted from the RFC.) **An implementation that applies one ordering rule to all three groups will interoperate with nothing.** Ship KATs for all three groups.

Normative checks in RFC 10024 [S2]:
- The server "MUST perform the encapsulation key check" (the FIPS 203 input check) and aborts with `illegal_parameter` if it fails.
- The client "MUST check if the ciphertext length matches the selected group" (`illegal_parameter`).
- Any other ML-KEM decapsulation failure leads to `internal_error`.
- All ECDHE validity checks from RFC 9846 apply.
- Both sides perform "the all-zero shared secret check for X25519".
- Ephemeral scalars "should always be generated using a cryptographically secure RNG". RFC 10024 gives no ClientHello-size guidance.

The pure ML-KEM draft adds: "Implementations MUST NOT reuse randomness in the generation of ML-KEM ciphertexts", and it notes that the decapsulating peer can recover the encapsulation randomness `m` [S5]. At the chairs' request, text was added on raw PRNG output being disclosed through `m`, and "similar text will also go into the ECDHE-MLKEM document" [S6]. It did: RFC 10024 states that "The encapsulation randomness `m` in ML-KEM is an additional place where RNG output is disclosed to an active attacker" [S2].

> [!warning] Side-channel note for the project
> Because the decapsulating peer recovers the encapsulation randomness `m`, the client's raw RNG output is revealed to the server [S5][S6]. A library must never use an unwhitened DRBG output stream for `m` if the same stream feeds other secrets. Treat this as a design requirement, not a footnote.

### 1.4 Pure ML-KEM: the controversy and its outcome

- **Process:** The first WGLC (ending around 2025-11-26) found no consensus. A second WGLC on -05/-07 ended 2026-02-27, and a third on -08 ran 2026-06-24 to 2026-07-08 [S8][S6]. On **2026-07-19** chair Joseph Salowey declared rough consensus, saying "roughly 7/10 WG participants favor advancing the document". He also wrote that "By pure numbers, more people want to progress the document than not, but this alone does not constitute rough consensus" [S6]. The conditions were Informational track, explanatory text for the "N" value, and RNG-disclosure text. The chairs rejected the ISE stream and Experimental status [S6].
- **IESG:** IETF Last Call followed. GENART review gave "Ready w/nits" (2026-08-07) and SECDIR gave "Ready" (2026-08-12). The draft is now in the RFC Editor queue at -11 [S4]. One secondary source says the IESG approved it on 2026-09-03 and it entered the queue on 2026-09-08 [S8] (the date is not confirmed on datatracker).
- **Objections:** The objectors' view, per secondary reporting, is that pure ML-KEM is "a strict weakening of TLS 1.3 compared with hybrid" [S8]. D. J. Bernstein's IAB appeal (2026-11-11) asks the RFC Editor to **"pause processing" of both draft-ietf-tls-mlkem and draft-ietf-tls-mldsa**. It disputes the consensus ratio (the appeal computes 37/14 ≈ 2.64, with alternative counts of ≈3.36 and 3.7, against the chairs' "almost 4:1") and the RFC 2418 process [S7].
- **Counter-position:** Supporters argued the WGLC treated the draft as though it were headed for Internet Standard, which "It is not" [S8]. OpenSSL implements both and says "the default will remain hybrid until conservatism stops being the right call" [S40].
- **Why pure ML-KEM matters anyway:** BoringSSL defines `SSL_GROUP_MLKEM1024 0x0202` [S44]. Envoy's `CNSA2_202603` compliance policy allows "Only ML-KEM-1024 for key agreement" over "Only TLS 1.3, with AES-256-GCM" [S45]. Windows SChannel ships `mlkem512/768/1024` (disabled by default) [S51]. NSA CNSA 2.0 text could not be fetched (HTTP 403), so **the NSA's own wording on hybrid versus pure is (UNVERIFIED) in this report**. See the NSA dimension report.

## 2. PQ authentication in TLS

### 2.1 ML-DSA in TLS 1.3

- **Codepoints** (IANA SignatureScheme, live): `mldsa44 = 0x0904`, `mldsa65 = 0x0905`, `mldsa87 = 0x0906`, all Recommended **N**, reference draft-ietf-tls-mldsa-06 [S9]. BoringSSL defines `SSL_SIGN_ML_DSA_44 0x0904` and the matching constants for the other two [S44].
- **Draft status:** -06 (2026-09-11), intended Informational, IESG "RFC Ed Queue", **RFC Editor state "Blocked: Stream Hold"** [S10]. The hold matches Bernstein's IAB appeal against the draft's consensus call [S7].
- **Pure ML-DSA only:** The schemes use pure ML-DSA, not HashML-DSA (FIPS 204 Section 5.4), and they apply to TLS 1.3 only [S11, search-returned SECDIR review].
- **SLH-DSA codepoints** are also registered (`0x0911`–`0x091C`, 12 parameter sets, Recommended N, from draft-reddy-tls-slhdsa-01, an individual draft) [S9].

### 2.2 Composite signatures

- **X.509: RFC 10073** (November 2026, Proposed Standard; Ounsworth, Gray, Pala, Klaußner, Fluhrer) [S13]. **CMS: RFC 10082** (November 2026) [S14].
- **TLS: draft-ietf-tls-composite-mldsa-00** (2026-10-20/23) is **in WG Last Call**, intended Standards Track, and has **no codepoints yet** (TBD1–TBD16) [S12]. Proposed combinations include `mldsa44_ecdsa_secp256r1_sha256`, `mldsa65_ecdsa_secp384r1_sha512`, `mldsa87_ecdsa_secp384r1_sha512`, `mldsa44_ed25519_sha512`, `mldsa65_ed25519_sha512`, `mldsa87_ed448_shake256`, plus RSA-PKCS#1 v1.5 variants (allowed in `signature_algorithms_cert` only) and RSA-PSS variants [S12].
- **Composite ML-KEM** (draft-ietf-lamps-pq-composite-kem-24) has been submitted to the IESG and is in the RFC Editor queue ("Awaiting Editor Assignment") with OIDs `1.3.6.1.5.5.7.6.55`–`.66`, for example `id-MLKEM768-X25519-SHA3-256 = 1.3.6.1.5.5.7.6.58` [S15].
- **.NET 10** already ships `CompositeMLDsa` (built against composite-sigs draft 8, marked `[Experimental]` SYSLIB5006) [S52]. Because .NET implemented a pre-RFC draft, expect breaking changes against RFC 10073.

### 2.3 Merkle Tree Certificates (MTC)

- **Standard:** draft-ietf-plants-merkle-tree-certs, latest **-09** (updated 2026-12-02), IETF PLANTS WG, Standards Track. Authors: Benjamin (Google), O'Brien (Apple), Westerbaan and Valenta (Cloudflare), Valsorda (Geomys) [S23]. Apple co-authoring is a meaningful signal about Safari's eventual direction, but Apple has made no Safari commitment (UNVERIFIED).
- **Chrome's position (2026-02-27):** Chrome has "no immediate plan to add traditional X.509 certificates containing post-quantum cryptography" to its root store. It will support them "for use only in private PKIs". The phases are: Phase 1, a feasibility study with Cloudflare; Phase 2 (Q1 2027), inviting CT log operators; Phase 3 (Q3 2027), onboarding CAs into the Chrome **Quantum-resistant Root Store (CQRS)**, MTC-only [S24]. The "opt-in downgrade protection" detail is (UNVERIFIED). The Google post does not contain the phrase "last resort"; the closest wording is "fail safe", describing the traditional certificate backing each Phase 1 MTC connection [S24].
- **Testing program:** Chrome 150 adds ML-DSA in private PKI. The test root store works in Canary 152+ with flags `verify-mtcs` and `test-root-store`. Cosigners must implement at least draft -07 (-05 temporarily accepted, -06 not), and issuance logs should implement -09 and tlog-tiles. Standalone certificates need ≥2 cosignatures, using **ML-DSA-44** cosigning keys, with 7- or 47-day validity. Applications opened July 2026 and processing began 2026-07-31. DevTools shows "ML-DSA-44" and "X25519MLKEM768" [S25].
- **Experiment results (Cloudflare, 2026-09-29):** Cloudflare served MTCs to 50% of Chrome Beta 146 users for some free-plan domains, with "billions of MTCs served", winding down in August 2026. A landmark-relative certificate needs one public key, one signature and one inclusion proof (the proof itself is under 1 kB), and was 9% faster at the median than a classical chain. Cloudflare will become a CA offering "standard MTC issuance at no cost" and targets CQRS inclusion in early 2027 [S27].
- **Let's Encrypt (2026-06-03):** MTC staging is targeted for late 2026 and production for 2027. Let's Encrypt is not committing to ML-DSA X.509. Its arithmetic: ML-DSA-44 signature ≈ 2,420 B against 256 B (RSA-2048) and 64 B (P-256), so a typical handshake could exceed 10 KB [S28].

### 2.4 Handshake size (why authentication lags)

- Cloudflare (2025-10-28): swapping ML-DSA-44 into every signature adds **about 15 kB** to the handshake. Chrome's target is a ≤10% handshake-time regression, and a 9 kB chain causes about a 15% slowdown [S33].
- AuthKEM (draft-celi-wiggers-tls-authkem-08, 2026-10-30, **individual draft, no WG adoption**) replaces signatures with KEM encapsulation to the certificate key. Its table gives about 2,272 B for Kyber-768 authentication against 3,732 B for Dilithium-2. Its own caveat: "KEM-capable certificates are currently rare" [S29]. Treat KEMTLS/AuthKEM as research. There is no browser or CA path to deployment.

### 2.5 Root programs and the CA/Browser Forum

- **Chrome:** MTC-only quantum-resistant store, ML-DSA for private PKIs only [S24][S25].
- **Chrome P-256 CA deprecation (announced 2026-12-03):** "Starting at 00:00:00 UTC on March 15, 2027", Chrome 164+ blocks TLS server certificates whose chain to a Chrome root includes **any CA certificate with an ECDSA P-256 key**. About 330 subordinate CAs and 3 roots across 8 CA owners are affected, covering about 25% of unexpired TLS certificates. The stated reason is "the increasing urgency to move to post-quantum cryptography and, in the meantime, stronger classical algorithms". Leaf keys are not affected "for now" [S26].
- **CA/B Forum Baseline Requirements:** v2.3.2 (effective 2026-12-03). The portion I could read does not mention ML-DSA, SLH-DSA or ML-KEM [S30]. Whether §6.1.5/§7.1.3 permit PQ keys is **(UNVERIFIED)**, because the fetch was truncated. Nothing suggests the BRs permit them.
- **Mozilla and Apple root programs:** no primary statement found **(UNVERIFIED; search budget exhausted)**.

## 3. X.509 / CMS / PKIX: RFCs, OIDs, private keys

| Algorithm | Certificates | CMS | Date (cert / CMS) | OIDs |
|---|---|---|---|---|
| ML-DSA (FIPS 204) | **RFC 9881** | **RFC 9882** | Oct 2025 / Oct 2025 | `id-ml-dsa-44 = 2.16.840.1.101.3.4.3.17`, `-65 = .18`, `-87 = .19`. Parameters MUST be absent [S16] |
| ML-KEM (FIPS 203) | **RFC 9935** | **RFC 9936** | Mar 2026 / Mar 2026 | `id-alg-ml-kem-512 = 2.16.840.1.101.3.4.4.1`, `-768 = .4.2`, `-1024 = .4.3` [S18][S19] |
| SLH-DSA (FIPS 205) | **RFC 9909** | **RFC 9814** | Dec 2025 / Jul 2025 | `id-slh-dsa-sha2-128s = 2.16.840.1.101.3.4.3.20` … `id-slh-dsa-shake-256f = .31`. HashSLH-DSA OIDs are `.35`–`.46` [S20][S21] |
| Composite ML-DSA | **RFC 10073** | **RFC 10082** | Nov 2026 / Nov 2026 | see RFC [S13][S14] |
| Composite ML-KEM | draft-ietf-lamps-pq-composite-kem-24 (RFC Ed queue) | n/a | n/a | `1.3.6.1.5.5.7.6.55`–`.66` [S15] |

**Private-key formats** (`OneAsymmetricKey.privateKey`, a CHOICE):

| | `seed [0]` | `expandedKey` | `both` | Normative guidance |
|---|---|---|---|---|
| ML-DSA (RFC 9881 §6) | 32 B | 2560 / 4032 / 4896 B | SEQUENCE{seed, expandedKey} | "seed format is RECOMMENDED". Implementations SHOULD retain and export the seed. On `both`, the receiver "SHOULD perform a seed consistency check" and "MUST reject" if it fails [S16] |
| ML-KEM (RFC 9935) | 64 B (d‖z) | 1632 / 2400 / 3168 B | SEQUENCE{seed, expandedKey} | Seed RECOMMENDED. SHOULD retain and export the seed. Same consistency rule [S18] |
| SLH-DSA (RFC 9909) | n/a | `SK.seed‖SK.prf‖PK.seed‖PK.root` = 4n bytes | n/a | Single format [S20] |

Other PKIX rules worth enforcing in a linter:
- An **ML-DSA** keyUsage MUST include ≥1 of digitalSignature, nonRepudiation, keyCertSign or cRLSign, and MUST NOT include keyEncipherment, dataEncipherment, keyAgreement, encipherOnly or decipherOnly [S16].
- **HashML-DSA "MUST NOT be used"** for certificates, CRLs, OCSP and related PKIX uses [S16].
- If an **ML-KEM** certificate has keyUsage, "keyEncipherment MUST be the only key usage bit" [S18].
- **SLH-DSA**: pure keys and HashSLH-DSA keys are not interchangeable, so a CA "must choose one mode in advance" [S20].
- **Inconsistency (no filed erratum confirmed):** RFC 9881's Appendix A ASN.1 module declares `ML-DSA-87-PublicKey ::= OCTET STRING (SIZE (2602))`, while Section 4 / Table 2 (and the module's own comment) say 2592, the FIPS 204 value [S16]. Use 2592 and add a regression test.

## 4. Deployment reality

### 4.1 Traffic share

| Metric | Value | Date | Source |
|---|---|---|---|
| Human HTTPS to Cloudflare using PQ key agreement | ~67% (up from 32% in Jan 2025) **(UNVERIFIED)** | ~April 2026 | Cloudflare Radar post on X [S34] (search-returned only, not fetched) |
| Same metric | >50% | end 2025 | Cloudflare blog [S33] |
| Same metric | 70.3% / 71.2% | Jul / Oct 2026 | secondary aggregators **(UNVERIFIED)**. radar.cloudflare.com returned HTTP 403 |
| Origins supporting PQ key agreement | 3.7% | 2025 | [S33] |
| Origin support (other reports) | ~9% (Apr 2026), 18.3% (Oct 2026) | 2026 | secondary **(UNVERIFIED)** |

### 4.2 Clients

| Client | PQ key agreement | Default? | Source |
|---|---|---|---|
| Chrome / Edge | 131+ | Yes | [S31] |
| Firefox | 132+ desktop (TCP), 135+ HTTP/3, 145+ Android | Yes | [S31][S36][S37] |
| Safari / Apple OSes | 26+ | Yes. Apple documents X25519MLKEM768 "enabled by default for URLSession framework and the Network APIs" on iOS/iPadOS 26. Cloudflare lists macOS Tahoe 26 too | [S35][S31] |
| Tor Browser | 15.0+ | Yes | [S31] |
| Chrome ML-DSA | private PKI only, Chrome 150+ | n/a | [S25] |

### 4.3 Libraries and runtimes

| Library | Status | Source |
|---|---|---|
| **OpenSSL** | 3.5.0+: `X25519MLKEM768` default, and the default sends two key shares (X25519MLKEM768 + X25519). `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` (and `X448MLKEM1024`) are available from 3.5 as well (and are the ones usable under the FIPS provider). `curveSM2MLKEM768` was added in 4.0 (default provider only), and `MLKEM512X25519`/`SecP256r1MLKEM512` in 4.2 [EVP_PKEY-MLX-KEM(7)]. 4.0.0 (2026-04-14) adds ECH (RFC 9849). **4.1 (2026-10-23)** adds DTLS 1.3 and ML-DSA/ML-KEM optimizations and is supported until 2027-11-23. Standalone `MLKEM768` needs explicit `-groups` | [S31][S41][S42][S43][S40] |
| **BoringSSL** | `SSL_GROUP_X25519_MLKEM768 0x11ec`, `SSL_GROUP_MLKEM1024 0x0202`, ML-DSA sigalgs `0x0904–0x0906` | [S44] |
| **AWS-LC / s2n-tls** | All three RFC 10024 hybrids | [S31] |
| **Go crypto/tls** | 1.24+ X25519MLKEM768 default. **1.26 (Feb 2026)** also enables `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` by default. Opt-out with `tlssecpmlkem=0` / `tlsmlkem=0` or `CurvePreferences` | [S38][S39] |
| **rustls** | Default since 0.23.27. Current 0.23.48. aws-lc-rs is the default provider, `fips` feature available, `prefer-post-quantum` "now obsolete" | [S31][S46] |
| **Java (OpenJDK)** | 27+ (JEP 527), default on per Cloudflare. **JEP page returned 403, (UNVERIFIED)** | [S31] |
| **.NET 10** | `MLKem`, `MLDsa`, `SlhDsa`, `CompositeMLDsa` APIs, needing OpenSSL 3.5+ or Windows CNG with PQC. TLS group selection on Windows is governed by SChannel | [S52][S50] |
| **Windows SChannel** | **GA 2026-07-14**: "the PQC groups are not enabled by default". Groups: `x25519_mlkem768`, `secp256r1_mlkem768`, `secp384r1_mlkem1024`, `mlkem512/768/1024` | [S50][S51] |
| **Node.js** | 24.5.0+ and 22.20.0+ (bundled OpenSSL 3.5) | [S31] |
| **GnuTLS** | 3.8.9+ with leancrypto; SecP384r1MLKEM1024 from 3.8.9; ML-DSA in TLS 3.8.10+ | [S31] |
| **Botan** | 3.7.0+ | [S31] |
| **wolfSSL, NSS (standalone)** | Not verified from a primary source **(UNVERIFIED)** | n/a |

### 4.4 Servers, proxies, CDNs

| Product | Status | Source |
|---|---|---|
| **nginx** | Default when built with OpenSSL 3.5+ ("No config change is needed unless you set `ssl_ecdh_curve`"). Tested on 1.30.8. Recommended pinned form `ssl_ecdh_curve ?X25519MLKEM768/X25519:secp384r1:prime256v1;`. Distros: Debian 13, Ubuntu 26.04, RHEL/Alma/Rocky 10.1+, SLES 16, Alpine 3.22–3.24 by default. RHEL 9.8+ needs `update-crypto-policies --set DEFAULT:PQ`. Not available on Debian 12 or Ubuntu 22.04/24.04 | [S48] |
| **Caddy** | 2.10.0+ default. `curves` accepts `x25519mlkem768`. Docs: "It is recommended to not change the defaults" | [S31][S47] |
| **Traefik** | 3.4.2+ / 2.11.26+ default. `curvePreferences` from 3.5.0-rc.1 | [S31] |
| **Envoy** | Documented `ecdh_curves` defaults are X25519 and P-256 (FIPS: P-256). ML-KEM-1024 only via `CNSA2_202603`/`CNSA1_202603` compliance policies. Hybrid default **(UNVERIFIED)** | [S45] |
| **HAProxy, Apache httpd** | Depend on the linked OpenSSL. Exact directive behaviour **(UNVERIFIED)**: the docs fetch was truncated and search budget was exhausted | n/a |
| **Cloudflare → origin** | Automatic key exchange learns each origin's preference. A strict "Post-quantum hybrid" setting returns **525** when the origin lacks PQ. The default uses HelloRetryRequest fallback because the "fast" method broke **0.05%** of connections | [S32][S33] |

### 4.5 Breakage

> [!warning] ClientHello no longer fits in one packet
> "X25519 alone usually fits in one packet, but adding ML-KEM typically splits the ClientHello across two packets" [S32]. tldr.fail lists affected products: Vercel (patched 2023-08-23), Zscaler (patched 2023-09-28), Cisco (status unknown), Envoy (config fix only), **ingress-nginx TLS passthrough (unpatched)**, Lightspeed Rocket, Palo Alto (patched 2025-03-27), Broadcom ProxySG (7.3.22.1), Apache Traffic Server (patched 2025-06-25). The fix: keep calling `read()` until the record length (2-byte field at offset 3) is satisfied [S53].

- An nginx community report describes "no suitable key share" when pinning `ssl_ecdh_curve X25519MLKEM768;` alone on the nginx:1.31.0 Docker image (search-returned, [S48]-adjacent; secondary). The lesson: never pin a PQ-only list on a public server.
- QUIC/HTTP3: Firefox enabled ML-KEM in h3 later than over TCP (135+) [S31][S36]. QUIC-specific fragmentation details are **(UNVERIFIED)**.

## 5. SSH and other protocols

### 5.1 OpenSSH

| Version | Date | PQ change | Source |
|---|---|---|---|
| 9.0 | 2022-04 | `sntrup761x25519-sha512` default | [S54] |
| 9.9 | n/a | adds `mlkem768x25519-sha256` | [S54] |
| **10.0** | 2025-04-09 | `mlkem768x25519-sha256` becomes default | [S54][S55] |
| **10.1** | 2025-10-06 | Client warning: "** WARNING: connection is not using a post-quantum key exchange algorithm." Silence per host with `WarnWeakCrypto no-pq-kex` | [S54][S55] |
| 10.4 | 2026-07-06 | Experimental composite ML-DSA-44 + Ed25519 (`ssh-keygen -t mldsa44-ed25519`), per draft-miller-sshm-mldsa44-ed25519-composite-sigs | [S55] |
| **10.5** | 2026-08-11 | "enable hybrid post-quantum ssh-mldsa44-ed25519 signature algorithm" (drops the `@openssh.com` suffix, so experimental keys must be regenerated). Server-side `WarnWeakCrypto` on by default, logging non-PQ key exchange | [S55] |
| **10.6p2** | 2026-11-05 | `ssh-mldsa44-ed25519` allowed as a CA signature algorithm | [S55] |

Note: openssh.org/pq.html still says "OpenSSH will add support for post-quantum signature algorithms in the future" [S54], which is stale given 10.5. Release notes take precedence.

- **IETF:** **RFC 10042** (August 2026, Informational) defines `mlkem768x25519-sha256`, `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384` [S56].

### 5.2 Other protocols (brief)

- **IKEv2/IPsec:** RFC 9370 (May 2023) supports multiple key exchanges [S58]. draft-ietf-ipsecme-ikev2-mlkem-09 (2026-07-05) is in the RFC Editor queue ("In Progress (First Edit)"), Proposed Standard, with Transform Type 4 IDs **35/36/37 = ml-kem-512/768/1024** [S57].
- **WireGuard family:** WireGuard has no native PQ. Vendors negotiate a PQ-derived PSK on top. Mullvad's default KEM is `cme-mlkem` (Classic McEliece 460896 + ML-KEM-1024) via an ephemeral peer, and it is opt-in (page updated 2026-10-13) [S59]. Rosenpass, NordVPN and Tailscale were **(UNVERIFIED)**.
- **QUIC:** Uses the TLS 1.3 groups unchanged. Browser support follows the TLS stack [S31].
- **DNSSEC:** No PQ standard found. **(UNVERIFIED, not researched)** because the search budget was exhausted.

## 6. Messaging and E2EE precedents

| System | KEM | Hybrid? | Where PQ applies | Auth | Notable design points | Source |
|---|---|---|---|---|---|---|
| **Signal PQXDH** (rev 3, 2023-05-24, updated 2024-01-23) | Kyber-1024 as the example `pqkem` (refs FIPS 203 draft) | Yes: `SK = KDF(DH1‖DH2‖DH3[‖DH4]‖SS)`, with the KEM secret **last** | Initial key agreement ("Level 2") | Classical ("not quantum-secure") | For a generic IND-CCA KEM, `EncodeKEM(PQPKB)` must go in the AD to stop re-encapsulation attacks. Kyber binds the public key. Notes Kyber "is therefore not PA as is" | [S60] |
| **Signal SPQR / Triple Ratchet** (2025-10-02) | ML-KEM-768 (libcrux) | Yes: the SPQR output is mixed with the Double Ratchet key via KDF | Ongoing ratchet ("Level 3") | Classical | Erasure-coded chunks ("any 10 chunks in any order"). ProVerif models. Rust is translated with hax into F\* to prove the crate "panic free". Downgrade is possible only on the first exchange, and SPQR will be enforced later | [S61] |
| **Apple iMessage PQ3** (2024-02-21) | Kyber-1024 initial, **Kyber-768** ratchet | Yes, with P-256 ECDH ("purely additive") | Initial + ratchet ("Level 3") | ECDSA P-256 in Secure Enclave (classical) | PQ rekey about every 50 messages and "at least once every 7 days". Proofs by Stebila (game-based) and Basin–Linker–Sasse (Tamarin) | [S62] |
| **MLS PQ ciphersuites** (draft-ietf-mls-pq-ciphersuites-08, 2026-11-18) | ML-KEM-768/1024, hybrid (X25519/P-256/P-384) and pure | Both | Group key schedule | Ed25519/ECDSA, or ML-DSA-44/65/87 in suites `0x0020`–`0x0022` | IESG state "Waiting for AD Go-Ahead", on the **2026-12-17 telechat**, "IANA - Not OK". Suites `0x0020`–`0x0022` are `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44`, `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65`, `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87` | [S63] |
| **WhatsApp, Zoom** | n/a | n/a | n/a | n/a | Not verified from primary sources **(UNVERIFIED)**. The Zoom blog URL I tried returned 404 | n/a |

Lessons for application developers:
- (a) Everyone chose hybrid.
- (b) Everyone applied PQ to confidentiality first and kept authentication classical, explicitly because harvest-now-decrypt-later does not threaten signatures retroactively [S62][S54].
- (c) Bandwidth drove the parameter choices: Apple uses Kyber-768 in the ratchet and Signal chunks its ML-KEM values.
- (d) Formal verification is now expected, not exceptional (Tamarin, ProVerif, hax/F\*).

## 7. Practical guidance for app teams

### 7.1 Enabling hybrid TLS today

| Stack | What to do | Source |
|---|---|---|
| nginx + OpenSSL 3.5+ | Leave `ssl_ecdh_curve` unset, or use `?X25519MLKEM768/X25519:secp384r1:prime256v1`. Log `$ssl_curve` | [S48][S49] |
| Caddy ≥2.10 | Do nothing. Don't override `curves` | [S47] |
| Go ≥1.24 (≥1.26 for P-curve hybrids) | Do nothing. Don't set `CurvePreferences` to a classical-only list | [S38] |
| rustls ≥0.23.27 | Default. Keep the aws-lc-rs provider | [S31][S46] |
| Node ≥22.20 / ≥24.5 | Default via OpenSSL 3.5 | [S31] |
| Windows / IIS / Kestrel | `Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0`, then check with `Get-TlsEccCurve` | [S50] |
| RHEL 9.8+ | `update-crypto-policies --set DEFAULT:PQ` | [S48] |
| Behind Cloudflare | Origin needs OpenSSL 3.5+ or equivalent. Use the strict PQ setting only if a 525 on failure is acceptable | [S32] |

### 7.2 Verifying negotiation

- `openssl s_client -groups X25519MLKEM768 -tls1_3 -connect host:443 </dev/null | grep Negotiated` should print `Negotiated TLS1.3 group: X25519MLKEM768`. (The macOS LibreSSL `openssl` cannot do this.) [S48]
- `bssl client -curves X25519MLKEM768 -connect host:443` [S32].
- Chrome DevTools → Security tab shows the key exchange (for example X25519MLKEM768) [S25].
- Server-side: nginx `$ssl_curve` [S49]. OpenSSH 10.5+ server logs non-PQ key exchange via `WarnWeakCrypto` [S55].

### 7.3 What a scanner / inventory tool should check

1. **Supported groups offered or accepted**, by codepoint: `0x11EC/0x11EB/0x11ED`, `0x0200–0x0202`, and the obsolete `0x6399` (flag as **deprecated**, "D") [S9].
2. **The server's preferred group under a browser-like ClientHello**: whether it chooses PQ when the client offers PQ+classical shares, or forces a HelloRetryRequest.
3. **ClientHello fragmentation tolerance**: send the ClientHello split across TCP segments with a delay, the tldr.fail method [S53].
4. **Hybrid component validation**: reject malformed ML-KEM encapsulation keys, wrong ciphertext lengths and all-zero X25519, per RFC 10024 [S2].
5. **Certificate chain**: algorithm and size of every key and signature. **Flag any P-256 CA key in a chain to a Chrome root, which breaks on 2027-03-15** [S26]. Flag RSA/ECDSA leaf validity running past the org's PQ deadline. Record total chain bytes.
6. **PQ certificate linting** for private PKI: correct OIDs, absent parameters, keyUsage rules, seed-format private keys, seed/expanded consistency, no HashML-DSA in PKIX [S16][S18][S20].
7. **TLS version**: TLS 1.2 endpoints get no PQ protection (the hybrids are TLS 1.3 only) [S51].
8. **SSH**: offered KEX (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`), host-key algorithms (`ssh-mldsa44-ed25519`), OpenSSH version ≥10.0 [S54][S55].
9. **Compliance profiles**: CNSA 2.0 (TLS 1.3 + AES-256-GCM + ML-KEM-1024 only, matching Envoy's `CNSA2_202603` [S45]), FIPS (SecP256r1MLKEM768/SecP384r1MLKEM1024), and Web default (X25519MLKEM768).

## Implications for the project

1. **Do not write a new TLS stack.** Every major stack already negotiates RFC 10024 groups by default. The project's value is (a) an audited ML-KEM/ML-DSA core with first-class side-channel evidence, (b) **conformance KATs for the hybrid combiners** (three different byte orders), and (c) policy, scanning and migration tooling. The gateway should embed rustls (aws-lc-rs) or BoringSSL/AWS-LC, as Caddy does with Go's crypto/tls. It can later swap in the project's own KEM via a provider interface (rustls `CryptoProvider`, OpenSSL 3 provider).
2. **Ship three policy profiles as named, versioned presets:**
   - `web-default`: X25519MLKEM768 > X25519 > P-256.
   - `fips-hybrid`: SecP256r1MLKEM768 / SecP384r1MLKEM1024 > P-256 / P-384.
   - `cnsa2-2026`: TLS 1.3 only, AES-256-GCM, MLKEM1024 (pure) or SecP384r1MLKEM1024 under a transition flag.
   Mirror Envoy/BoringSSL's dated policy naming (`CNSA2_202603`) so that profiles are auditable.
3. **Treat pure ML-KEM as opt-in only, and document the dispute.** It is Informational, Recommended=N, and still under appeal [S4][S7]. Expose it only inside the CNSA profile.
4. **Do not promise PQ certificates for the public web.** Implement RFC 9881/9935/9909/10073 for **private PKI** (mTLS, service mesh, internal OIDC/JWT signing keys). Track MTCs (PLANTS -09) for public sites and plan to integrate with an MTC-issuing ACME CA (Cloudflare, Let's Encrypt) in 2027 [S24][S27][S28].
5. **Store private keys seed-only by default and import all three forms with a mandatory consistency check.** Reject `both` on mismatch [S16][S18]. That is stricter than the RFC's SHOULD, and it is the correct audit posture.
6. **Build the scanner first.** It is cheap, useful immediately, and creates the inventory that drives everything else. It must include the tldr.fail fragmentation probe and the **Chrome 2027-03-15 P-256 CA check** [S26][S53].
7. **The gateway must read ClientHellos across segments, buffer at least 16 KB plus record headers, and refuse PQ-only group pins on public listeners.** Passthrough mode must not repeat the ingress-nginx bug [S53].
8. **Model the auth-token toolkit on the messaging precedents:** hybrid KEM for confidentiality now, and hybrid (composite) signatures for long-lived identity keys. Prefer RFC 10073 composite ML-DSA over ad-hoc dual signatures. Mirror OpenSSH's `mldsa44-ed25519` choice for SSH certificates [S55][S13].
9. **Bake in RNG-disclosure hygiene.** ML-KEM encapsulation reveals `m` to the peer, so `m` must come from a dedicated, hashed DRBG output [S5][S6]. Add this to the side-channel and threat-model docs alongside timing and power analysis.
10. **Pin spec versions in CI.** TLS composite-ML-DSA has no codepoints yet [S12], and .NET's `CompositeMLDsa` targets composite draft 8 [S52]. Compliance claims will drift unless tests are keyed to RFC numbers and IANA snapshots.

## Open questions

1. Will draft-ietf-tls-mldsa and draft-ietf-tls-mlkem leave "Stream Hold" / the RFC Editor queue, or will the IAB appeal (2026-11-11) send them back to the WG [S7][S10]?
2. Do Mozilla and Apple root programs plan an MTC-based store, ML-DSA X.509, or both? No primary statement was found. Apple co-authoring the MTC draft suggests MTC [S23].
3. What exactly does NSA's newest CNSA 2.0 guidance say about hybrid versus pure ML-KEM-1024 in TLS, and does it accept SecP384r1MLKEM1024 during the transition? The primary PDF returned 403 here.
4. What is today's exact Cloudflare Radar PQ share (the Radar page returned 403), and how much of the remaining ~30% is bots/APIs versus old clients?
5. When will Windows SChannel and Envoy enable hybrid groups **by default** [S50][S45]?
6. Will the CA/B Forum BRs add any PQ algorithm, or will public PQ authentication be MTC-only under separate root-program rules [S30][S24]?

## Sources

All accessed 2026-12-04. "(search)" means the URL was returned by a WebSearch result and its content was taken from the result summary rather than a direct fetch.

1. RFC 10024 info page: https://www.rfc-editor.org/info/rfc10024. Title, authors, August 2026, Proposed Standard.
2. RFC 10024 text: https://www.rfc-editor.org/rfc/rfc10024.html. Codepoints, byte construction, ordering, validation, Recommended values.
3. RFC 9954 info page: https://www.rfc-editor.org/info/rfc9954. Hybrid design, July 2026, Informational.
4. draft-ietf-tls-mlkem datatracker: https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/. -11, RFC Ed Queue, Informational, review dates.
5. draft-ietf-tls-mlkem text: https://datatracker.ietf.org/doc/html/draft-ietf-tls-mlkem. Codepoints 0x0200–0x0202, randomness reuse.
6. TLS chairs' consensus call (2026-07-19): https://mailarchive.ietf.org/arch/msg/tls/tPe7m_vpmDco43588yVW3JWrb8U. Rough consensus, conditions.
7. IAB appeal artifact 322 (Bernstein, 2026-11-11): https://datatracker.ietf.org/group/iab/appeals/artifact/322. Appeal against mldsa consensus, pause request.
8. PostQuantum.com, "Pure ML-KEM for TLS 1.3 Reaches IETF Last Call" (secondary, search): https://postquantum.com/security-pqc/pure-mlkem-tls-last-call/. WGLC history, IESG approval date claim.
9. IANA TLS parameters: https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml. Supported Groups and SignatureScheme registries.
10. draft-ietf-tls-mldsa datatracker: https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/. -06, Stream Hold.
11. SECDIR review of draft-ietf-tls-mldsa-03 (search): https://datatracker.ietf.org/doc/review-ietf-tls-mldsa-03-secdir-lc-kaufman-2026-05-28/. Pure vs HashML-DSA, TLS 1.3 only.
12. draft-ietf-tls-composite-mldsa: https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/. -00, WGLC, TBD codepoints.
13. RFC 10073: https://www.rfc-editor.org/info/rfc10073. Composite ML-DSA X.509, November 2026.
14. RFC 10082: https://www.rfc-editor.org/info/rfc10082. Composite ML-DSA CMS, November 2026.
15. draft-ietf-lamps-pq-composite-kem: https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/. -24, RFC Ed queue, OIDs.
16. RFC 9881 text: https://www.rfc-editor.org/rfc/rfc9881.html. ML-DSA OIDs, private-key formats, keyUsage, HashML-DSA prohibition.
17. RFC 9882 (search): https://www.rfc-editor.org/rfc/rfc9882.html. ML-DSA in CMS, October 2025.
18. RFC 9935 text: https://www.rfc-editor.org/rfc/rfc9935.html. ML-KEM OIDs, private keys, keyUsage.
19. RFC 9936: https://www.rfc-editor.org/info/rfc9936. ML-KEM in CMS, March 2026.
20. RFC 9909 text: https://www.rfc-editor.org/rfc/rfc9909.html. SLH-DSA OIDs and private key, December 2025.
21. RFC 9814: https://www.rfc-editor.org/info/rfc9814. SLH-DSA in CMS, July 2025.
22. RFC 9846: https://www.rfc-editor.org/info/rfc9846. TLS 1.3 bis, July 2026, obsoletes RFC 8446.
23. draft-ietf-plants-merkle-tree-certs: https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/. -09, authors.
24. Google, "Cultivating a robust and efficient quantum-safe HTTPS" (2026-02-27): https://blog.google/security/cultivating-a-robust-and-efficient-quantum-safe-https/. Chrome MTC plan, phases.
25. Chrome Quantum-resistant Root Program testing: https://googlechrome.github.io/chromerootprogram/cqrp/testing/. Chrome 150 ML-DSA private PKI, Canary 152, cosigner rules.
26. CCADB Public, "Chrome will soon block certificate chains that include P-256 CA keys" (2026-12-03): https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o. P-256 CA block on 2027-03-15.
27. Cloudflare, "Building a post-quantum certificate authority with Merkle Tree Certificates" (2026-09-29): https://blog.cloudflare.com/pq-ca-with-mtcs/. Experiment results, Cloudflare as CA.
28. Let's Encrypt, "A Post-Quantum Future for Let's Encrypt" (2026-06-03): https://letsencrypt.org/2026/06/03/pq-certs. MTC timeline, size arithmetic.
29. draft-celi-wiggers-tls-authkem: https://datatracker.ietf.org/doc/draft-celi-wiggers-tls-authkem/. AuthKEM -08, individual draft.
30. CA/B Forum Baseline Requirements: https://cabforum.org/working-groups/server/baseline-requirements/requirements/. v2.3.2, no PQ seen in the fetched portion.
31. Cloudflare docs, PQC support: https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/. Browser, library and server version table.
32. Cloudflare docs, PQC to origin: https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/. Origin behaviour, 525, ClientHello split, bssl check.
33. Cloudflare, "State of the post-quantum Internet in 2025" (2025-10-28): https://blog.cloudflare.com/pq-2025/. Adoption >50%, 3.7% origins, 0.05% breakage, ~15 kB ML-DSA overhead.
34. Cloudflare Radar post on X (search): https://x.com/CloudflareRadar/status/2044364347183337528. ~67% of human HTTPS PQ (April 2026).
35. Apple Platform Security, TLS security: https://support.apple.com/guide/security/tls-security-sec100a75d12/web. iOS/iPadOS 26 X25519MLKEM768 default.
36. Mozilla Bugzilla 1919097 (search): https://bugzilla.mozilla.org/show_bug.cgi?id=1919097. Firefox desktop default (132).
37. Firefox enterprise policy PostQuantumKeyAgreementEnabled (search): https://firefox-admin-docs.mozilla.org/reference/policies/postquantumkeyagreementenabled/. Default hybrid.
38. Go 1.26 release notes: https://go.dev/doc/go1.26. SecP256r1MLKEM768 and SecP384r1MLKEM1024 default, `tlssecpmlkem`.
39. Go crypto/tls defaults.go (search): https://go.googlesource.com/go/+/HEAD/src/crypto/tls/defaults.go. Default curve order.
40. OpenSSL Corporation, "Hybrid by default, standalone by choice" (2026-07-06): https://openssl-corporation.org/blog/hybrid-by-default.html. OpenSSL default and pure ML-KEM position.
41. OpenSSL PR #26801 (search): https://github.com/openssl/openssl/pull/26801. Default group list and two key shares.
42. Help Net Security, OpenSSL 4.0.0 (search, secondary): https://www.helpnetsecurity.com/2026/04/14/openssl-4-0-0-released/. 4.0.0 on 2026-04-14, ECH.
43. OpenSSL 4.1 final release: https://openssl-library.org/post/2026-10-23-openssl-41-final-release/. 4.1 on 2026-10-23, PQ optimizations, support dates.
44. BoringSSL ssl.h: https://boringssl.googlesource.com/boringssl/+/HEAD/include/openssl/ssl.h. SSL_GROUP_X25519_MLKEM768, SSL_GROUP_MLKEM1024, ML-DSA sigalgs.
45. Envoy TLS common.proto docs: https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto. ecdh_curves defaults, CNSA2_202603 policy.
46. rustls docs: https://docs.rs/rustls/latest/rustls/. 0.23.48, providers, FIPS, obsolete prefer-post-quantum.
47. Caddy tls directive: https://caddyserver.com/docs/caddyfile/directives/tls. `x25519mlkem768` curve option.
48. NGINX blog, "PQC support in NGINX": https://blog.nginx.org/blog/pqc-nginx. Config, distros, s_client verification.
49. NGINXaaS PQC quickstart (search): https://docs.nginx.com/nginxaas/aws/quickstart/pqc/. `$ssl_curve` logging.
50. Microsoft Tech Community, "ASP.NET, Kestrel and Schannel GA with TLS 1.3 PQC" (2026-07-14): https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/asp-net-kestrel-and-schannel-ga-with-tls-1-3-post-quantum-cryptography/4536649. GA, opt-in, PowerShell.
51. Microsoft Learn, TLS Supported Groups in Windows 11 24H2+: https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later. Group list, disabled by default.
52. Microsoft Learn, What's new in .NET 10 libraries: https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/libraries. MLKem, MLDsa, SlhDsa, CompositeMLDsa.
53. tldr.fail: https://tldr.fail/. ClientHello split bug, affected vendors, test method.
54. OpenSSH, Post-quantum cryptography: https://www.openssh.org/pq.html. KEX defaults, 10.1 warning text, WarnWeakCrypto.
55. OpenSSH release notes: https://www.openssh.org/releasenotes.html. 10.0–10.6p2 PQ changes, ssh-mldsa44-ed25519.
56. draft-ietf-sshm-mlkem-hybrid-kex / RFC 10042: https://datatracker.ietf.org/doc/draft-ietf-sshm-mlkem-hybrid-kex/. SSH ML-KEM hybrids, August 2026.
57. draft-ietf-ipsecme-ikev2-mlkem: https://datatracker.ietf.org/doc/draft-ietf-ipsecme-ikev2-mlkem/. -09, transform IDs 35–37.
58. RFC 9370: https://www.rfc-editor.org/info/rfc9370. IKEv2 multiple key exchanges, May 2023.
59. Mullvad, quantum-resistant tunnels with WireGuard: https://mullvad.net/en/help/quantum-resistant-tunnels-with-wireguard. cme-mlkem default, PSK.
60. Signal PQXDH specification: https://signal.org/docs/specifications/pqxdh/. KDF input order, KEM binding notes.
61. Signal blog, SPQR (2025-10-02): https://signal.org/blog/spqr/. Triple Ratchet, ML-KEM-768, verification.
62. Apple Security Research, iMessage PQ3 (2024-02-21): https://security.apple.com/blog/imessage-pq3/. PQ3 design, levels.
63. draft-ietf-mls-pq-ciphersuites: https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/. -08, ciphersuite table, telechat 2026-12-17.
64. Google Security Blog, "A new path for Kyber on the web" (2024-09-13): https://security.googleblog.com/2024/09/a-new-path-for-kyber-on-web.html. Date only, since the body did not render.
65. draft-ietf-tls-ecdhe-mlkem datatracker: https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/. RFC 10024 lineage, last draft -05.

## Verification log

Adversarial fact-check performed 2026-12-04. Each claim was re-fetched from a primary source independently of the researcher's notes.

| # | Claim | Verdict | Source used |
|---|---|---|---|
| 1 | RFC 10024: title, authors (Kwiatkowski, Kampanakis, Westerbaan, Stebila), Aug 2026, Proposed Standard | Confirmed | https://www.rfc-editor.org/info/rfc10024 |
| 2 | RFC 10024 share sizes (1216/1120, 1249/1153, 1665/1665), shared-secret order (ML-KEM first only for X25519MLKEM768), "reversed ... historical reasons" | Confirmed | https://www.rfc-editor.org/rfc/rfc10024.html |
| 3 | RFC 10024 normative checks: encapsulation-key check / ciphertext length → illegal_parameter; other decap failure → internal_error; all-zero X25519 check | Confirmed | https://www.rfc-editor.org/rfc/rfc10024.html |
| 4 | "Similar text will go into the ECDHE-MLKEM document" (RNG disclosure via `m`) | Confirmed, and RFC 10024 does contain the `m` disclosure text (added to report) | https://www.rfc-editor.org/rfc/rfc10024.html ; https://mailarchive.ietf.org/arch/msg/tls/tPe7m_vpmDco43588yVW3JWrb8U |
| 5 | RFC 9954: Stebila/Fluhrer/Gueron, July 2026, Informational | Confirmed | https://www.rfc-editor.org/info/rfc9954 |
| 6 | IANA Supported Groups table (0x0200–0x0202, 0x11E9–0x11EF, 0x6399=D); X25519MLKEM768 only ML-KEM group with Recommended=Y | Confirmed; reference column for 512–514 reads "RFC-ietf-tls-mlkem-10" (corrected) | https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml |
| 7 | IANA SignatureScheme mldsa44/65/87 = 0x0904–0x0906 (N, draft-ietf-tls-mldsa-06); SLH-DSA 0x0911–0x091C from draft-reddy-tls-slhdsa-01 | Confirmed | https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml |
| 8 | draft-ietf-tls-mlkem -11 (2026-09-16), Informational, RFC Ed Queue, "Awaiting First editor", GENART 08-07 Ready w/nits, SECDIR 08-12 Ready | Confirmed (IESG approval date 2026-09-03 not shown on datatracker; remains secondary) | https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/ |
| 9 | draft-ietf-tls-mldsa -06 (2026-09-11), Informational, RFC Editor "Blocked: Stream Hold" | Confirmed | https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/ |
| 10 | Chairs' 2026-07-19 consensus call quotes, conditions, ISE/Experimental rejected | Confirmed | https://mailarchive.ietf.org/arch/msg/tls/tPe7m_vpmDco43588yVW3JWrb8U |
| 11 | Bernstein IAB appeal 2026-11-11 covering both drafts, "pause processing", ratio "about 2.6:1" | Mostly confirmed; ratio wording corrected (appeal gives 37/14 ≈ 2.64 plus 3.36 and 3.7) | https://datatracker.ietf.org/group/iab/appeals/artifact/322 |
| 12 | Chrome P-256 CA block from 2027-03-15, Chrome 164+, ~330 subCAs, 3 roots, 8 owners, ~25%, leaf keys unaffected | Confirmed (additionally: >99% of affected certs expire before the date) | https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o |
| 13 | Chrome MTC plan (2026-02-27): "no immediate plan", private PKI only, phases Q1/Q3 2027, CQRS | Confirmed; "last resort" quote is NOT in the post (removed); "opt-in downgrade protection" unverified | https://blog.google/security/cultivating-a-robust-and-efficient-quantum-safe-https/ |
| 14 | CQRP testing: Chrome 150 ML-DSA private PKI, Canary 152, flags, cosigner -07 / -05 temp / not -06, issuance logs -09, ≥2 cosignatures, ML-DSA-44, 7/47-day validity, processing from 2026-07-31 | Confirmed | https://googlechrome.github.io/chromerootprogram/cqrp/testing/ |
| 15 | Cloudflare MTC experiment (2026-09-29): 50% Chrome Beta 146, billions served, wound down Aug 2026, 9% faster, free issuance, CQRS early 2027 | Confirmed; "<1 kB" applies to the inclusion proof (clarified) | https://blog.cloudflare.com/pq-ca-with-mtcs/ |
| 16 | Let's Encrypt (2026-06-03): MTC staging late 2026, production 2027; ML-DSA-44 sig 2,420 B vs 256/64 | Confirmed | https://letsencrypt.org/2026/06/03/pq-certs |
| 17 | PKIX RFC set: 9881 (Oct 2025), 9935 (Mar 2026), 9936 (Mar 2026), 9909 (Dec 2025), 9814 (Jul 2025), 10073 (Nov 2026, Ounsworth/Gray/Pala/Klaußner/Fluhrer), 10082 (Nov 2026) | Confirmed | rfc-editor.org info pages for each RFC |
| 18 | RFC 9881 OIDs .3.17–.19, params absent, private-key sizes 32 / 2560/4032/4896, seed RECOMMENDED, consistency SHOULD/MUST reject, keyUsage, HashML-DSA MUST NOT | Confirmed; "erratum" relabelled as an unconfirmed-erratum inconsistency (Appendix A says 2602) | https://www.rfc-editor.org/rfc/rfc9881.html |
| 19 | RFC 9935 OIDs .4.1–.4.3, seed 64 B (d‖z), expanded 1632/2400/3168, keyEncipherment-only | Confirmed | https://www.rfc-editor.org/rfc/rfc9935.html |
| 20 | RFC 9909 OIDs .3.20–.31, HashSLH-DSA .35–.46, 4n-byte private key, choose mode in advance | Confirmed | https://www.rfc-editor.org/rfc/rfc9909.html |
| 21 | Composite ML-KEM -24 in RFC Ed queue, OIDs 1.3.6.1.5.5.7.6.55–.66, MLKEM768-X25519-SHA3-256 = .58 | Confirmed | https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/ |
| 22 | draft-ietf-tls-composite-mldsa-00 in WGLC, TBD1–TBD16 | Confirmed (datatracker intended-status field is blank; header says Standards Track) | https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/ |
| 23 | RFC 9846 (July 2026) obsoletes 8446 and 5246 | Confirmed (also obsoletes 5077, 6961, 7627, 8422) | https://www.rfc-editor.org/info/rfc9846 |
| 24 | PLANTS MTC draft -09 (2026-12-02), authors and affiliations | Confirmed | https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/ |
| 25 | OpenSSL "3.6.0+ adds SecP256r1MLKEM768 and curveSM2MLKEM768" | **Wrong** — SecP256r1MLKEM768/SecP384r1MLKEM1024 are in 3.5; curveSM2MLKEM768 came in 4.0 (corrected) | https://docs.openssl.org/master/man7/EVP_PKEY-MLX-KEM ; https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md |
| 26 | OpenSSL 4.1 (2026-10-23): DTLS 1.3, ML-DSA/ML-KEM perf, supported to 2027-11-23 | Confirmed | https://openssl-library.org/post/2026-10-23-openssl-41-final-release/ |
| 27 | OpenSSL "default will remain hybrid until conservatism stops being the right call" | Confirmed | https://openssl-corporation.org/blog/hybrid-by-default.html |
| 28 | Go 1.26 enables SecP256r1MLKEM768/SecP384r1MLKEM1024 by default, `tlssecpmlkem=0` | Confirmed (`tlsmlkem` is from Go 1.24, not in 1.26 notes) | https://go.dev/doc/go1.26 |
| 29 | Envoy ecdh_curves defaults X25519/P-256 (FIPS P-256); CNSA2_202603 = TLS 1.3 + AES-256-GCM + ML-KEM-1024 only | Confirmed | https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto |
| 30 | Windows SChannel GA 2026-07-14, not enabled by default, `Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0`; groups list, TLS 1.3 only | Confirmed | techcommunity post [S50]; https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later |
| 31 | OpenSSH 10.0–10.6p2 dates and PQ changes; 10.1 warning text; `WarnWeakCrypto no-pq-kex` | Confirmed | https://www.openssh.org/releasenotes.html ; https://www.openssh.org/pq.html |
| 32 | RFC 10042 (Aug 2026, Informational) defines the three SSH ML-KEM hybrids | Confirmed | https://www.rfc-editor.org/info/rfc10042 |
| 33 | IKEv2 ML-KEM -09, RFC Ed Queue "In Progress (First Edit)", Transform Type 4 IDs 35/36/37 | Confirmed | https://datatracker.ietf.org/doc/draft-ietf-ipsecme-ikev2-mlkem/ |
| 34 | MLS PQ ciphersuites -08, 2026-12-17 telechat, IANA Not OK, ML-DSA suites 0x0020–0x0022 | Confirmed; IESG state is "Waiting for AD Go-Ahead" (added) | https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/ |
| 35 | Cloudflare client/library version table (Chrome 131, Firefox 132/135/145, Safari 26, Tor 15, Go 1.24, rustls 0.23.27, JEP 527/Java 27, Node 22.20/24.5, GnuTLS 3.8.9, Botan 3.7, Caddy 2.10, Traefik 3.4.2/2.11.26) | Confirmed against the doc page (secondary for each product, but the cited page says it) | https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/ |
| 36 | Cloudflare 2025 state: >50%, 3.7% origins, 0.05% breakage, ~15 kB ML-DSA, Chrome 10% target, 9 kB chain ≈15% slower | Confirmed | https://blog.cloudflare.com/pq-2025/ |
| 37 | tldr.fail vendor list and fix | Confirmed; Vercel/Zscaler patch dates added | https://tldr.fail/ |
| 38 | nginx: default with OpenSSL 3.5+, 1.30.8, pinned curve line, distros, RHEL 9.8 `DEFAULT:PQ`, s_client check | Confirmed | https://blog.nginx.org/blog/pqc-nginx |
| 39 | rustls 0.23.48, aws-lc-rs default, `prefer-post-quantum` obsolete | Confirmed | https://docs.rs/rustls/latest/rustls/ |
| 40 | Signal PQXDH rev 3 dates, KDF order, EncodeKEM/AD, "not PA as is", auth not quantum-secure | Confirmed | https://signal.org/docs/specifications/pqxdh/ |
| 41 | ~67% PQ share (April 2026, X post) and 70.3%/71.2% / origin 9% / 18.3% figures | Unverified (search snippets / secondary only) | n/a |

Not re-checked in this pass (left as cited): Signal SPQR details [S61], Apple PQ3 details [S62], Apple Platform Security text [S35], Firefox Bugzilla/policy [S36][S37], BoringSSL ssl.h constants [S44], Caddy docs [S47], NGINXaaS `$ssl_curve` [S49], .NET 10 [S52], Mullvad [S59], AuthKEM draft [S29], CA/B BR v2.3.2 [S30].
