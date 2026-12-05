---
title: "Gap G5: PQ identifiers and profile work for the auth protocols the toolkit must emit (FAPI/HAIP, OAuth PoP, SAML/XML-DSig, FIDO/WebAuthn, COSE/JOSE IANA)"
date: 2026-12-04
status: research
access_date: 2026-12-04
scope: "Closes the UNVERIFIED items in reports 02, 03 and 06 on SAML, HAIP/FAPI, PQ DPoP, FIDO certification, WebAuthn #2417, and IANA values for composite and SLH-DSA."
---

# Gap G5: PQ identifiers and profile work for auth protocols (state as of 2026-12-04)

Method note: the general web-search budget ran out early in this session (the tool reported "web search budget is used up"). Almost everything below was therefore read **directly from primary sources**: IETF archive `.txt` files, the Datatracker API and history pages, IANA registry XML, GitHub/GitLab/JIRA APIs, the FIDO MDS3 BLOB, and openid.net / w3.org / fidoalliance.org pages via WebFetch. The FIDO Allowed Cryptography list and the HAIP/FAPI specs were read with WebFetch, a summarizing fetcher, so quotes from them are as the fetcher returned them. All facts were accessed on 2026-12-04.

## Summary

- **The only PQ signature identifiers that are final for tokens are RFC 9964's** `ML-DSA-44/65/87` (JOSE) and COSE −48/−49/−50, with key type `AKP`. IANA's COSE registry (updated 2026-11-13) has −48…−50 assigned, −51/−52 assigned to `ESP384`/`ESP512` and −53 to `Ed448`. **−54 to −58 are still unassigned** [1][2][3].
- **The JOSE composite values −54…−58 are not on the 2026-12-17 telechat, and they cannot "clear IANA" then.** draft-ietf-jose-pq-composite-sigs-07 is still a plain *WG Document* in JOSE, not in WGLC. The **FN-DSA draft (draft-ietf-cose-falcon-05) requests −54/−55 too**, a direct collision [5][6]. Only draft-ietf-cose-sphincs-plus-11 is on the 12-17 agenda. Its IANA review is "Not OK" because −51/−52 are taken, and IANA will assign "TBD-at-registration" [4][7]. If SLH-DSA is approved first and IANA assigns the next free values, it would take −54/−55 and push composite and FN-DSA further out (my inference).
- **FAPI 2.0 (Final, 2025-02-22) allows only `PS256`, `ES256` and `EdDSA`/Ed25519 and never mentions quantum** [8]. The FAPI WG's PQ issue (fapi#736) is still open. A 2026-04-15 call leaned toward putting PQ "only … into FAPI 2.0", and the 2026-08-12 status was "Still waiting for TLS group to finish" [9]. FAPI is also not CNSA 2.0 compatible because PKCE requires SHA-256, and the WG said "no action immediately" [10].
- **HAIP 1.0 (Final, 2025-12-24) mandates ES256 and P-256 ECDH-ES with no PQ text** [11]. PQ HAIP is a 2026-08-25 placeholder issue (#381, milestone **1.2**) with an open pure-vs-hybrid debate. The 1.1 milestone contains no PQ item [12][13]. OpenID4VP has no way to migrate signed requests over redirects (#791, "1.2 or later") [14].
- **OpenID certification tests PQ *readiness*, not ML-DSA.** Since MR !2119 (merged 2026-08-31), every OIDCC/FAPI1/FAPI2/CIBA RP test publishes decoy keys, including a `kty=AKP` key, and the WG agreed on 2026-08-27 to treat RFC 7517's "SHOULD ignore" as a MUST for certification. No test plan signs or validates ML-DSA [16][17][18].
- **OIDC hash claims are settled for ML-DSA.** The OpenID Connect Token Hash Algorithm Implementer's Guide (draft 00, 2026-09-04) specifies **SHAKE256 with 64-byte output** for `at_hash`/`c_hash`/`s_hash` with ML-DSA-44/65/87. SLH-DSA is still "Working Group to decide" [20][21].
- **No OAuth WG document addresses PQ.** RFC 9700, rfc8725bis-10 (in the RFC Editor queue) and security-topics-update-03 contain no "quantum" text, and no PQ or compact DPoP draft exists. RFC 9449 still makes `jwk` mandatory in every proof [25]–[30]. The most promising compact-PoP base is **draft-richer-oauth-httpsig-03** (pre-registered key referenced by `keyid`). The **IANA HTTP Signature Algorithms registry gained `ml-dsa-44/65/87` on 2026-10-23** (C2SP httpsig-pq v1.0.1) [33][34][35].
- **SAML/XML-DSig ML-DSA URIs now exist in draft form.** draft-eastlake-rfc9231bis-xmlsec-uris-11 (individual I-D, 2026-11-19) defines `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44|65|87`, 12 SLH-DSA URIs, ML-KEM, X-Wing, and a new `SignatureContext` element. W3C assigned the namespace [39][40]. Implementations are in flight but not released on these URIs: Santuario PR #651 is approved by one reviewer and was rebased 2026-12-04; xmlsec1 1.3.13 uses an *experimental* namespace while master uses the draft URIs; pyFF 3.2.0 (2026-12-03) ships them [42][44][45].
- **FIDO Allowed Cryptography v1.7 is still a *Review Draft* dated 2026-05-06**, but FIDO lists it as **ACTIVE** for certification, with v1.6 sunsetting **2027-01-13**. It allows ML-DSA-44/65/87 and ML-KEM. It has no COSE IDs and no PQ attestation entries [49][50]. **No FIDO-certified authenticator lists ML-DSA**: MDS3 BLOB #305 has 548 entries and 0 ML-DSA. One *uncertified* key (CanoKey Canary) advertises −49 and the unregistered −54 [52].
- **WebAuthn #2417 is undecided.** Google's `alg-upgrades` explainer (credential "shadowing" plus an `algUpgrade` extension, last updated 2026-12-03) competes with Microsoft's `algPolicy`/`preferredAlgs` (PR #2437, open). Both create upgraded credentials **without attestation** [53]–[55]. WebAuthn L3 became a W3C Recommendation on 2026-08-25 with no PQ text [56].

## 1. OpenID: FAPI 2.0, HAIP / OpenID4VC, Connect, and certification

### 1.1 Allowed-algorithm lists today

| Profile | Status / date | Allowed signature algs (verbatim where quoted) | PQ text | Source |
|---|---|---|---|---|
| FAPI 2.0 Security Profile | **Final, 2025-02-22** | §5.4.1: "use `PS256`, `ES256`, or `EdDSA` (using the `Ed25519` variant) algorithms"; RSA ≥ 2048, EC ≥ 224. The Note "If such algorithm is registered in the future, it is also allowed" refers **only** to a fully specified Ed25519 alg (now `Ed25519`, RFC 9864), **not** to future algorithms in general | "The document does not mention quantum" | [8] |
| OpenID4VC HAIP 1.0 | **Final, 2025-12-24** (DCP WG) | §7: "Issuers, Verifiers, and Wallets MUST, at a minimum, support ECDSA with P-256 and SHA-256" (ES256, COSE −7/−9); ECDH-ES P-256; A128GCM/A256GCM; SHA-256 digests. "Ecosystem-specific profiles … MAY mandate additional cryptographic suites" | None | [11] |
| iGov OAuth | issue #54 resolved (merged via Bitbucket PR #41, 2025-01-09) | Adds TLS text: implementers "MAY adopt ciphersuites not included in BCP195 when post quantum safety is required" | TLS only, no JOSE algs | [24] |

> [!warning] An ML-DSA-signed FAPI 2.0 deployment is non-conformant today
> FAPI 2.0's list is closed, and its "future registered" note does not cover ML-DSA [8]. Keycloak's FAPI executor issue (#52819, opened 2026-09-16) is explicitly "Gated on FAPI 2.0 Security Profile formally including PQC algorithms" [23]. The toolkit must not label a PQ profile "FAPI 2.0".

### 1.2 Where the PQ work actually is (decision stage)

- **FAPI.** openid/fapi#736 "FAPI & Post-quantum cryptography" (Joseph Heenan, originally 2025-07-08, migrated 2026-07-02) is open. It foresees "a FAPI 2.1 in maybe 2 years time" that *allows* PQ alongside existing algorithms, and a FAPI 3.0 if PQ were *required*. The 2026-04-15 note says the call preferred PQ changes "only go into FAPI 2.0" unless an ecosystem pushes. The latest comment (sakimura, 2026-08-12) reads "Still waiting for TLS group to finish" [9]. fapi#844 "FAPI not currently compliant with CNSA 2.0" (2026-03-16) notes that PKCE requires SHA-256. The WG chose "no action immediately" and to "monitor it, especially for FAPI2" [10].
- **HAIP.** OpenID4VC-HAIP#381 was opened 2026-08-25 by jogu: "At some point we'll likely need to publish a post-quantum safe version of HAIP." It says no action is needed yet, and the issue is in milestone **1.2** [12].
  - Thread state: c2bo (2026-10-12) says JOSE "is fully defined for ML-DSA" while composite "remain[s] an unfinished IETF draft".
  - EgorKhaklin (2026-10-14) argues for pure ML-DSA as the baseline, with verifiers taking "the algorithm from the trusted key, not the message header".
  - Counter-position in the same thread: BSI TR-02102-1 and ANSSI favour hybrids [12]. The EU ECCG mechanisms, as reported by Yivi, say ML-DSA/ML-KEM "shouldn't be used in a standalone way" [58].
  - Milestones (no due dates): 1.1 has 9 open, 1.2 has 1 open (#381) [13].
- **OpenID4VP.** #791 (2026-08-31, milestone "1.2 or later"): over redirects, the verifier "has to [choose pre- or post-quantum signing] at a time it doesn't know if the wallet supports post quantum". The DC API can carry multi-signed requests [14].
- **DCHP (mdoc/ISO side).** dchp#23 (2026-07-29): ISO SC17 WG10's direction "seems to be mostly hybrid". A 2026-08-27 note says "SHA needs to be at least 384 to be PQC" [15].
- **Connect.** connect#2153 (opened 2026-08-13, open) lists the transition problems:
  1. whole-JWKS rejection on an unknown `kty`;
  2. downgrade risk if algorithms are chosen per request;
  3. RS256 as the mandatory default;
  4. no way to switch a registered client to PQ.

  Raidiam measured **19 of 46** JWKS-parsing libraries breaking on a single `AKP` key. Google's Breno de Medeiros linked a new draft on 2026-11-18 [16].
- **draft-demedeiros-oidc-crypto-agility-00** (2026-11-16) is an individual IETF draft listing the OAuth WG as its venue, not an OIDF spec.
  - It defines a `jwt_signing_algorithm` request parameter, also usable as a `jwks_uri` query parameter, and the AS metadata field `authorization_server_jwt_signing_algorithms_supported`, whose first entry is the default.
  - Downgrade defence: the client binds the requested alg to `state` and "MUST check that the JWS `alg` header matches". Its examples use `ML-DSA-44`/`ML-DSA-87` [22].
- **OIDF position paper.** "Post-Quantum OpenID Connect" (Schmieder and Heilman, 2026-09-17) says "The IETF standard enabling ML-DSA signatures for OpenID Connect is done." It also says "most JWT libraries used for token validation do not yet support post-quantum signatures", and recommends using `id_token_signed_response_alg` and per-client policy [19].

### 1.3 Certification test suites

| Item | State | Source |
|---|---|---|
| connect#2147 decision | "Consensus decision from Connect WG meeting on August 27th, 2026: This is approved": clients must tolerate unparseable keys in the server JWKS | [17] |
| Conformance MR !2119 | **Merged 2026-08-31.** In every OIDCC RP test, the issuer publishes its real key plus five unusable keys, among them "a post-quantum-shaped key (kty=AKP, non-existent ML-DSA parameter set)" and a made-up `kty`. Covers OIDCC/FAPI1/FAPI2/FAPI-CIBA client tests | [18] |
| Follow-ups | #1925 (open, apply to more test plans); #2088 / MR !2391–!2392 (2026-11-05/06): the **VCI issuer-metadata test "fails the whole JWKS on an AKP (ML-DSA) key"** and is being fixed. Latest suite release v5.3.5, 2026-11-24 | [18] |
| ML-DSA signing/validation tests | **None found.** MR and issue searches for "ML-DSA", "AKP" and "quantum" return only the robustness work above (code search was not possible without GitLab auth, so this rests on MR/issue titles; confidence medium) | [18] |

### 1.4 Token hash claims (settled)

OpenID Connect Token Hash Algorithm Implementer's Guide 1.0, draft 00 (2026-09-04, author Filip Skokan). It is meant to "remain open for maintenance" and not to go Final [20][21].

| JWS alg | Digest for `at_hash` / `c_hash` / `s_hash` |
|---|---|
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | **SHAKE256, 64-byte output**, then the left half as usual |
| Ed25519 / EdDSA with Ed25519 key | SHA-512 |
| Ed448 / EdDSA with Ed448 key | SHAKE256, 114 bytes |
| SLH-DSA-SHA2-128s | "Working Group to decide"; RECOMMENDED SHA-256 |
| SLH-DSA-SHAKE-128s | "Working Group to decide"; RECOMMENDED SHAKE256, 64 bytes |
| Composite (ML-DSA-xx-ESyyy) | **Not covered** |

OpenIddict needed BouncyCastle to polyfill SHAKE256 on .NET Framework because of this choice (issue #2480, closed 2026-07-03) [59].

## 2. OAuth WG: PQ-sized proof-of-possession and BCP guidance

### 2.1 BCPs: no PQ guidance anywhere

Checked: `grep -i quantum` returns nothing in all three documents.

| Document | State (2026-12-04) | PQ text? | Source |
|---|---|---|---|
| RFC 9700 (BCP 240, OAuth Security BCP, 2025-01) | Published | None | [26] |
| draft-ietf-oauth-rfc8725bis-10 (JWT BCP) | RFC Editor queue (BCP) | None. Only alg-confusion and typing guidance, which still matters for AKP | [27][29] |
| draft-ietf-oauth-security-topics-update-03 (2026-07-05) | WG document | None | [28][29] |
| OAuth WG at IETF 127 (Nov 2026) | Agenda and minutes | No PQ item. The only DPoP item was draft-emelia-oauth-as-metadata-dpop-required (`dpop_bound_access_tokens_required`) | [36] |

### 2.2 PQ DPoP: no draft exists

- RFC 9449 §4.2: the DPoP JOSE header "MUST contain at least" `typ`, `alg` and `jwk` [25]. There is no `kid`/`jkt` alternative.
- Datatracker lists 12 documents named "*dpop*". None addresses PQ or proof size. The active ones are AS-metadata-required (-00, 2026-11-02), JWT DPoP grant (-02), Interactive DPoP (-01), condition-bound keys (-00) and DPoP credential presentation (-03) [30].
- draft-skokan-oauth-additional-hashes-04 defines `S512` PKCE, `x5t#S512`, `jkt#S512`, `ath#S512` and `dpop_jkt_method`, for CNSA-2.0-style SHA-256 bans. It **expired 2026-09-01**. It is hash-agility work, not a key-size fix [31].
- Attestation-Based Client Auth (-12, "Consensus: waiting for write-up") already warns that typical web servers limit headers to "8 kB or more" (§10.5) [32]. An ML-DSA-65 attestation plus PoP will exceed that, and the draft has no PQ text.
- Alternatives that avoid sending the public key on every request:
  - **draft-richer-oauth-httpsig-03** (2026-07-28). With a pre-registered key, "`keyid` MUST be included… `alg` and `pub` MUST NOT be included. The algorithm comes from the identified key." §4.3 already defines ML-DSA `pub` encoding, with an editor's note awaiting an algorithm-identifier reference [33]. That reference now exists: **IANA's HTTP Signature Algorithms registry added `ml-dsa-44`, `ml-dsa-65` and `ml-dsa-87` on 2026-10-23**, pointing at C2SP `httpsig-pq@v1.0.1`. That spec requires an empty ctx and pure ML-DSA, says hedged "SHOULD", prohibits HashML-DSA and external-μ, and accepts only 32-byte seed private keys [34][35].
  - **draft-mw-oauth-tls-session-bound-tokens-07** (2026-06-21). The proof is made "once per (token, connection) pair and reused across all requests on that connection", which amortizes the PQ signature [38].
  - **draft-ambekar-oauth-epop-03** uses `cnf.jkt`, and it is SHA-256-only [38].
- IAB workshop "Accelerating the Deployment of Post-Quantum Authentication" (pqws; announced 2026-08-21; tentatively 2026-10-11/12, Prague). Its scope names "post-quantum signatures in JOSE and COSE tokens and the systems built on them, such as OAuth, verifiable credentials, and WebAuthn" [37]. No workshop report was found (UNVERIFIED; not searched, as the search budget was exhausted).

> [!warning] The PQ DPoP gap is real and unclaimed
> As of 2026-12-04 no I-D anywhere, individual or WG, proposes a DPoP proof without an embedded `jwk`, or any PQ-specific OAuth PoP profile [25][29][30]. An ML-DSA-65 `jwk` adds about 2.6 KB of base64url per request on top of a 3.3 KB signature. Report 06 measured the whole proof at 8.2 KB, above nginx's and Apache's default per-header limits.

## 3. SAML / XML-DSig: algorithm URIs and implementations

### 3.1 The URIs (draft stage)

**draft-eastlake-rfc9231bis-xmlsec-uris-11** (D. Eastlake, 2026-11-19, expires 2027-05-23, *individual* I-D in state "I-D Exists", would obsolete RFC 9231) [39]:

| Algorithm | URI | Notes |
|---|---|---|
| ML-DSA | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44`, `#ml-dsa-65`, `#ml-dsa-87` | Pure ML-DSA: "The pure (non-pre-hashed) variant of ML-DSA is used". `SignatureValue` = base64 of the FIPS 204 signature |
| SLH-DSA | `…#slh-dsa-sha2-128s` … `#slh-dsa-shake-256f` (all 12) | |
| HSS/LMS | `…#hss-lms` | |
| ML-KEM | `…#ml-kem-512`, `#ml-kem-768`, `#ml-kem-1024` (`EncryptionMethod`) | Also FrodoKEM and X-Wing (added in -11) |
| Context | `dsig-more26:SignatureContext` child of `SignatureMethod` (≤255 octets, base64) | An absent element means the empty context. A verifier "MUST NOT simply accept the context string carried in the signature in place of the application-specified one" |

- **Namespace.** §6 says "The W3C has assigned <http://www.w3.org/2026/08/xmldsig-more#> … Permission to use these URI prefixes has been given by the W3C" [39].
- **History.** -07 (2026-05-26) used the placeholder `http://www.w3.org/tbd#ml-dsa-65`. -09 (2026-08-21) moved to the 2026/08 namespace. -10 (2026-11-16) added `SignatureContext`. -11 added X-Wing (verified by diffing the archived revisions) [39][40].
- **IANA.** The XML Security URIs registry is Specification Required, and the expert looks for an approved RFC or W3C document [39]. Until this draft becomes an RFC, these URIs are not in IANA's registry.
- **Venue.** W3C strategy#484 (opened 2024-11-17) tracks the XML-DSig/Enc PQ need. It states "SAML's group is no longer available" (OASIS SSTC). plehegar (2026-08-26) said the issue is now "simply tracking the needs". Martin Thomson argued XML should follow IETF JOSE/COSE choices [40]. No OASIS SAML profile work exists.

> [!warning] XML-DSig context strings diverge from JOSE
> RFC 9964 requires the ctx to be the empty string for ML-DSA in JOSE/COSE [1], and so does C2SP httpsig-pq [35]. The XML draft *allows* a non-empty, signature-carried context [39]. A SAML-to-JWT bridge must pin ctx = empty on both sides and reject any `SignatureContext` unless a profile sets it, or a signature valid in one format becomes ambiguous in the other.

### 3.2 Implementations (state today)

| Project | State | Which URIs | Source |
|---|---|---|---|
| Apache Santuario (Java) | SANTUARIO-632 (ML-DSA, 2026-06-17), -633 (ML-KEM), -634 (2026-07-10), all Open. **PR #651 (ML-DSA) is open**: approved by Sean Mullan 2026-10-08; coheigea agreed to review and the author rebased on **2026-12-04** ("Given the recent announcements, it would be good to get this PR … delivered in a release"). Latest tag xmlsec-4.0.4 | 2026/08 URIs from -09. A `DEREncodedKeyValue` fix was needed for ML-DSA `KeyValue` | [41][42] |
| Apache WSS4J / CXF | WSS-730 (2026-09-22, Open): ML-DSA/ML-KEM in WS-Security/WS-SecurityPolicy, waiting on a Santuario release | 2026/08 | [43] |
| xmlsec1 (libxmlsec, C) | 1.3.10 (2026-04-02) added "experimental ML-DSA and SLH-DSA-SHA2" (OpenSSL) and ML-DSA (GnuTLS); 1.3.12 added experimental ML-KEM. **Released 1.3.13 (2026-10-26) uses `XMLSEC_ALEKSEY_EXPERIMENTAL_2025_12` URIs and `MLDSAContextString`**. **master** uses `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-*` and `SignatureContext` | released ≠ draft | [44] |
| pyFF (SAML metadata aggregator) | **3.2.0 (2026-12-03)**: "Added support for PQC via ML-DSA-44/65/87 and SLH-DSA-SHA2-128s/256f keys and W3C URI" | 2026/08 | [45] |
| Shibboleth | MDA-316 "ML-DSA support in MDA" (2026-12-03, Open, "per dire warnings from NSA/etc"); MDA-317 (CloudHSM); JCOMOIDC-190 (OIDC PQC JOSE, Open, depends on Nimbus); JCOMOIDC-194 (unknown-kty JWKS parsing). **No IdP SAML-signing ticket found** | n/a | [46] |
| Test vectors | OR13/rfc9231bis-test-vectors (created 2026-11-24, pushed 2026-12-04), pinned to -11: 203 primitive vectors over 85 URIs, PQ XML signatures, 15 "prehash-negative" cases and 18 context-policy cases, cross-tested against "the pinned native libxmlsec build". Experimental | -11 | [47] |
| Research | Müller and Oupický, "Post-quantum XML and SAML Single Sign-On", PETS 2024 (ePrint 2024/828). PQ XML in OpenSAML/Santuario/BouncyCastle, including a backward-compatible SAML hybrid | pre-draft | [48] |

Negotiation: the OASIS "SAML V2.0 Metadata Profile for Algorithm Support" (`alg:SigningMethod` in metadata) was raised in strategy#484 as the existing way to advertise algorithms [40]. I did not fetch the OASIS text itself (UNVERIFIED).

## 4. FIDO Alliance and W3C WebAuthn

### 4.1 FIDO Allowed Cryptography and certification

- **Certification page** (fidoalliance.org). The Allowed Cryptography List **v1.7 is "ACTIVE"** (file `…-v1.7-rd-20260506`). **v1.6 is "ACTIVE until Sunset Date of 13 January 2027"**, and v1.5.1 has no expiry and "MUST be used when certifying to L3 or L3+" [49].
- **The v1.7 document itself** is headed "FIDO Alliance Review Draft 06 May 2026" and says it "is not intended to be a basis for any implementations" [50]. A list marked "Review Draft" is in active certification use, and there is no "final" v1.7 yet.
  - §3.9 Signature Algorithms: "ML-DSA-44, ML-DSA-65 or ML-DSA-87", "[FIPS204]", "NIST Category 2, Category 3 or Category 5".
  - §3.7 Key Agreement: "ML-KEM-512, ML-KEM-768 or ML-KEM-1024".
  - Not present: COSE IDs, SLH-DSA/LMS/XMSS entries (prose only), composite entries, and anything on hedged signing or side channels.
  - §3.10 attestation lists only ECDAA [50].
- **Certified authenticators.** MDS3 BLOB no. 305 (nextUpdate 2027-01-01, downloaded 2026-12-04) has 548 entries. `authenticationAlgorithms` contains **no ML-DSA entry**; the most common is `secp256r1_ecdsa_sha256_raw` (513).
  - Only one entry advertises a PQ COSE value in `authenticatorGetInfo.algorithms`: **CanoKey Canary**, status `NOT_FIDO_CERTIFIED` (2026-09-21), versions incl. `FIDO_2_3`, algorithms **−7, −8, −49, −54** [52].
  - −54 is **unregistered** at IANA [2], so this authenticator is squatting a value that composite (−54, ML-DSA-44-ES256) and FN-DSA (−54, FN-DSA-512) both request [5][6].
- **CTAP.** 2.3 is a Proposed Standard (2026-02-26) and 2.3.1 a Working Draft (2026-05-29) [51]. I could not confirm PQ text in CTAP. The first 100 KB of 2.3.1 has none; the hybrid-transport section was beyond the fetch window (UNVERIFIED).
  - An individual I-D, draft-vitap-ml-dsa-webauthn-05 (2026-09-15, VIT-AP University, no WG), computes that CTAP-HID's 129-frame limit leaves "only 74 bytes" for an ML-DSA-44 credential with an ML-DSA attestation certificate. It proposes a `"minimal"` attestation format (`alg`, `keyid`, `sig`), with keys looked up in MDS by AAGUID + keyid [57]. It has no standing.

> [!warning] No PQ attestation path exists
> FIDO v1.7 attestation is ECDAA-only for anonymous attestation [50]. Both W3C upgrade proposals create the new credential with **no attestation statement** [54][55]. No certified ML-DSA authenticator exists [52]. An RP that *requires* attested ML-DSA credentials cannot deploy today.

### 4.2 W3C WebAuthn #2417: alg-policy vs alg-upgrades

| Item | State 2026-12-04 | Source |
|---|---|---|
| Issue #2417 "[PQ] Post Quantum Crypto and WebAuthn Transition for RP" | Open, created 2026-04-22, milestone "L4 WD02", label type:technical, last comment 2026-10-07 | [53] |
| **alg-policy** (Akshay Kumar, Microsoft; explainer updated 2026-07-29) | **PR #2437 "Support Algorithm Migration" open** (created 2026-06-30, updated 2026-11-04). Adds `preferredAlgs` on request options and an `algPolicy` extension (`createAlgs`, `createExtensions`, `deleteCredentials`). Credential key becomes `(rpId, user.id, alg)`. Attestation is "fixed at `none`"; provenance comes from the signed `createdCredentialAuthData` | [54] |
| **alg-upgrades** (Nina Satragno, Google) | Explainer merged 2026-08-31, **last updated by PR #2512 on 2026-12-03**. Calls itself "a simpler alternative" and "conceptually a subset" of alg-policy. (1) Credentials map to a *list* ("backing up and restoring overridden credentials", PR #2475 open, updated 2026-12-03) with `restoreCredentials`, `replacedCredentials` and a CTAP `cleanUpAllowed` flag. (2) An `algUpgrade` extension on `get()` mints a new-alg credential whose authData is signed by the old one; "Newly created credentials using this extension don't have a way to carry an attestation". It proposes that restore be "a mandatory capability in the next CTAP version" | [55] |
| Related merged spec change | PR #2487 (2026-11-03): `cmtgKey` renamed to `cmtgKeys` (list) "for algorithm transitions (#2417)" | [55] |
| Decision | **None.** MasterKale (2026-07-07) was "on board" with `acceptedAlgs`/`algPolicy`. Progdrasil (2026-10-07) found alg-upgrades "the most approachable" | [53] |
| WebAuthn Level 3 | **W3C Recommendation, 2026-08-25.** Example `pubKeyCredParams` lists only −8, −7, −257. No PQ text found in the portion read | [56] |

## 5. IANA fate of JOSE composite (−54…−58) and SLH-DSA COSE values

| Draft | State | Requested COSE values | Conflict | Source |
|---|---|---|---|---|
| draft-ietf-cose-sphincs-plus-11 (2026-11-19) | IESG **Waiting for AD Go-Ahead** (after Last Call ended 2026-12-03); **on the 2026-12-17 telechat**; AD ballot Yes; IANA review **"Not OK"** (2026-12-03) | SLH-DSA-SHA2-128s → −51, SLH-DSA-SHAKE-128s → −52 (both "Recommended: Yes"); JOSE names `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` | IANA: "Those values have already been assigned to other COSE Algorithms." Values will be "[ TBD-at-registration ]"; expert review for COSE and JOSE is still to be done | [4][7] |
| draft-ietf-jose-pq-composite-sigs-07 (2026-11-23) | **JOSE WG Document**, not in WGLC; presented at IETF 127 | ML-DSA-44-ES256 → −54; ML-DSA-65-ES256 → −55; ML-DSA-65-ES384 → −56; ML-DSA-87-ES384 → −57; ML-DSA-44-Ed25519 → −58 | **−54/−55 also requested by FN-DSA** | [5] |
| draft-ietf-cose-falcon-05 (2026-11-02) | COSE WG Document | FN-DSA-512 → −54; FN-DSA-1024 → −55 | Same values as composite | [6] |
| IANA COSE Algorithms registry | Updated 2026-11-13. −48/−49/−50 = ML-DSA (RFC 9964); −51/−52 = ESP384/ESP512, −53 = Ed448 (RFC 9864); **−54 … −58 unassigned**. Range −256…255 is "Standards Action With Expert Review" | — | — | [2] |
| IANA JOSE registry | Updated 2026-11-16. Has `ML-DSA-44/65/87`, `AKP`, `Ed25519`, HPKE-0…; **no SLH-DSA, no composite names** | — | — | [3] |

Answer to question 5: **the 2026-12-17 telechat cannot clear −54…−58 for composite**, because the composite draft is not before the IESG [5][7].

- **SLH-DSA.** If the IESG approves on 12-17, IANA will pick new values at registration after expert review [4]. The next free values are −54/−55. Choosing those would collide with both pending drafts, but IANA or the experts may pick others; the actual numbers are **unknown until assignment** (forecast, not fact).
- **Composite.** WGLC, AD review, Last Call and a telechat are all still ahead, realistically 2027. The requested numbers may change.

> [!warning] Do not hard-code −51/−52 or −54…−58
> Implementations that already ship SLH-DSA as −51/−52 would collide with `ESP384`/`ESP512`. Anything shipping −54 (like CanoKey Canary's getInfo [52]) will be ambiguous across three different algorithms [5][6].

## Implications for the project

1. **Ship RFC 9964 as the only stable PQ signature profile for tokens.** Emit `ML-DSA-44/65/87` and COSE −48/−49/−50 with `AKP`, empty ctx and seed-only private keys [1][35].
   - Put SLH-DSA, composite and FN-DSA behind an `experimental-ids` feature flag.
   - Load the name↔integer mapping from a data table updated when IANA publishes, never from constants in code.
   - Reject −51/−52-as-SLH-DSA and any −54…−58 on input unless the flag is on [2][4][5][6].
2. **Implement the OIDC Token Hash Guide now.** Compute SHAKE256 with 64-byte output (left half) for `at_hash`/`c_hash`/`s_hash` under ML-DSA [20]. Make SLH-DSA hash claims a hard error until the WG decides. Don't invent a composite mapping.
3. **Make "ignore unknown JWKs" a tested invariant and a product feature.** OpenID certification now requires it [17][18]. Ship a `doctor jwks` check that serves an `AKP` decoy JWKS, as in conformance MR !2119, and probes the user's RPs/libraries before they publish ML-DSA keys. Raidiam's 19/46 failure rate shows this is the first migration blocker [16].
4. **Profiles: name them honestly.** Ship `fapi2` (PS256/ES256/Ed25519 only, conformant), `fapi2-pq-preview` (adds ML-DSA; documented as **non-conformant until a FAPI 2.x revision**), `haip-1.0` (ES256) and `haip-pq-preview`.
   - Default the PQ preview to **pure ML-DSA, with composite optional**. This matches the RFC-vs-draft maturity argument in HAIP#381 and CNSA 2.0 [12].
   - Ship an `eu-hybrid` overlay for BSI/ANSSI/ECCG users [12][58].
   - Warn that a CNSA overlay conflicts with FAPI's SHA-256 PKCE (fapi#844) [10].
5. **Per-client algorithm selection with downgrade protection** is the core OIDC migration primitive [16][19]. Implement `id_token_signed_response_alg` per client, plus draft-demedeiros `jwt_signing_algorithm` and `jwks_uri?jwt_signing_algorithm=` behind a flag. Always bind the alg to the client's registered key and to `state`, never to the header [22].
6. **Author the compact-PoP draft. Base it on HTTP Message Signatures, not a new DPoP variant.**
   - draft-richer-oauth-httpsig already has `keyid`-referenced pre-registered keys and ML-DSA `pub` encoding [33].
   - IANA already has `ml-dsa-*` HTTP signature algorithms, whose rules match our core (empty ctx, hedged, seed-only) [34][35].
   - Contribute a "PQ considerations / runtime-key caching by thumbprint" section, or a companion "DPoP `jkt`-referenced proof" I-D for DPoP-locked ecosystems such as FAPI 2.0.
   - Bring measured sizes from report 06, and position the work using the IAB pqws scope [37].
7. **SAML bridge.**
   - Implement the `2026/08/xmldsig-more#ml-dsa-*` URIs from -11 behind the experimental flag [39].
   - Default to an empty context and refuse `SignatureContext` unless a profile pins it.
   - Run against the OR13 vectors [47], xmlsec1 **master** (not 1.3.13, which uses an experimental namespace) [44], Santuario PR #651 [42] and pyFF 3.2.0 [45].
   - Keep the gateway pattern "SAML in, PQ-signed OIDC out" as the primary path. SAML IdP signing (Shibboleth IdP, ADFS) has no PQ roadmap ticket [46].
8. **WebAuthn re-registration flow (decision d).**
   - Build it today as an explicit post-login `create()` with `pubKeyCredParams: [-49|-50, -7, -257]`.
   - Store multiple credentials per user and **do not require attestation** for ML-DSA credentials: no certified ML-DSA authenticators exist [52], and both upgrade proposals drop attestation [54][55].
   - Wrap it behind an `upgradeCredential()` interface that can later map to `algUpgrade` or `algPolicy`. Accept only registered COSE IDs; −54 from an authenticator is rejected [2][52].
9. **Sizing.** Add CTAP-HID message limits (per draft-vitap [57], *unverified* against the CTAP text) and the ABCA ">8 kB" header warning [32] to the size-budget checker from report 06.
10. **Engage where decisions are pending.**
    - Comment on HAIP#381 [12], OpenID4VP#791 [14], fapi#736 [9], connect#2153 [16], W3C webauthn#2417 / PR #2437 / #2475 [53]–[55] and w3c/strategy#484 [40].
    - Offer the project's audited core and vectors as an interop target. The founder's side-channel expertise is directly relevant to the hedged-vs-deterministic and context-string choices these groups have not yet made in XML [39].

## Open questions

1. Will the IESG approve draft-ietf-cose-sphincs-plus on 2026-12-17, and which COSE values will IANA assign (−54/−55 or others)? How will the JOSE chairs then renumber composite (−54…−58) and FN-DSA (−54/−55)? [4][5][6]
2. Will FAPI 2.x and HAIP 1.2 choose pure ML-DSA, composite or both, and when? Neither has a dated milestone [9][12][13].
3. Will the OAuth WG take up any PQ PoP work: draft-richer-oauth-httpsig adoption, a `jkt`-referenced DPoP, or PQ text in security-topics-update? None appeared at IETF 127 [33][36].
4. Will draft-eastlake-rfc9231bis be adopted by an IETF WG or AD-sponsored, so the IANA XML Security URIs registry can carry the 2026/08 URIs? Will W3C or OASIS issue a SAML profile? [39][40]
5. When will FIDO publish v1.7 as Final, and will it add COSE IDs, PQ attestation and hedged-signing requirements before v1.6 sunsets on 2027-01-13? Does CTAP 2.3.1 address PQ message sizes? [49][50][51]
6. Which #2417 design will the WebAuthn WG adopt (alg-upgrades vs alg-policy), and will "restore credentials" become mandatory in the next CTAP? [53][54][55]

## Sources

All accessed 2026-12-04.

1. RFC 9964, *ML-DSA for JOSE and COSE* (May 2026) — https://www.rfc-editor.org/rfc/rfc9964.html — ML-DSA-44/65/87, COSE −48/−49/−50, AKP (kty 7), ctx MUST be empty, no HashML-DSA, AKP thumbprints.
2. IANA COSE registry XML (updated 2026-11-13) — https://www.iana.org/assignments/cose/cose.xml — −48…−53 assignments, −54…−58 unassigned, range rules.
3. IANA JOSE registry XML (updated 2026-11-16) — https://www.iana.org/assignments/jose/jose.xml — ML-DSA and AKP registered; no SLH-DSA or composite.
4. draft-ietf-cose-sphincs-plus-11, history and text — https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/history/ ; https://www.ietf.org/archive/id/draft-ietf-cose-sphincs-plus-11.txt — telechat 2026-12-17, IANA "Not OK" text, −51/−52 requests.
5. draft-ietf-jose-pq-composite-sigs-07 and history — https://www.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.txt ; https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/history/ — five composite algorithms, −54…−58 requests, WG Document state, IETF 127 session.
6. draft-ietf-cose-falcon-05 — https://www.ietf.org/archive/id/draft-ietf-cose-falcon-05.txt — FN-DSA-512/1024 request −54/−55.
7. IESG agenda, documents on future telechats — https://datatracker.ietf.org/iesg/agenda/documents/ — only sphincs-plus from COSE/JOSE on 2026-12-17.
8. FAPI 2.0 Security Profile, Final (2025-02-22) — https://openid.net/specs/fapi-security-profile-2_0-final.html — §5.4.1 allowed algorithms, Ed25519 note, no quantum text, DPoP/MTLS requirements.
9. openid/fapi#736 "FAPI & Post-quantum cryptography" — https://github.com/openid/fapi/issues/736 — FAPI 2.1/3.0 thinking, "Still waiting for TLS group to finish".
10. openid/fapi#844 "FAPI not currently compliant with CNSA 2.0" — https://github.com/openid/fapi/issues/844 — PKCE SHA-256 conflict; "no action immediately".
11. OpenID4VC HAIP 1.0 Final (2025-12-24) — https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html — ES256/P-256 mandatory, no PQ.
12. OpenID4VC-HAIP#381 "PQC / post quantum version of HAIP" — https://github.com/openid/OpenID4VC-HAIP/issues/381 — milestone 1.2, pure vs hybrid debate, regional positions.
13. OpenID4VC-HAIP milestones — https://github.com/openid/OpenID4VC-HAIP/milestones — 1.1 / 1.2 counts, no due dates.
14. OpenID4VP#791 — https://github.com/openid/OpenID4VP/issues/791 — redirect-flow PQ migration problem, "1.2 or later".
15. openid/dchp#23 "PQC considerations" — https://github.com/openid/dchp/issues/23 — ISO SC17 WG10 hybrid direction, SHA ≥ 384.
16. openid/connect#2153 — https://github.com/openid/connect/issues/2153 — transition issues, Raidiam 19/46, demedeiros link.
17. openid/connect#2147 — https://github.com/openid/connect/issues/2147 — WG decision 2026-08-27 on unparseable keys.
18. OpenID conformance suite (GitLab API): MR !2119, issues #1925 and #2088, MRs !2391/!2392, releases — https://gitlab.com/openid/conformance-suite/-/merge_requests/2119 ; https://gitlab.com/openid/conformance-suite/-/issues/2088 — decoy AKP keys, merged 2026-08-31, v5.3.5.
19. OpenID Foundation, "Post-Quantum OpenID Connect" (2026-09-17) — https://openid.net/post-quantum-openid-connect/ — "standard … is done", library gaps, per-client agility.
20. OpenID Connect Token Hash Algorithm Implementer's Guide 1.0, draft 00 (2026-09-04) — https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html — SHAKE256/64 for ML-DSA; SLH-DSA pending.
21. M. Jones, "OpenID Connect Token Hash Algorithm Implementer's Guide Published" (2026-09-08) — https://self-issued.info/?p=2889 — publication and scope.
22. draft-demedeiros-oidc-crypto-agility-00 (2026-11-16) — https://datatracker.ietf.org/doc/html/draft-demedeiros-oidc-crypto-agility-00 — `jwt_signing_algorithm`, AS metadata, downgrade rules.
23. Keycloak #52819 "FAPI Client Policy Executor: Add ML-DSA" — https://github.com/keycloak/keycloak/issues/52819 — gated on FAPI including PQC.
24. openid/igov#54 — https://github.com/openid/igov/issues/54 — iGov PQ TLS cipher-suite text.
25. RFC 9449 DPoP — https://www.rfc-editor.org/rfc/rfc9449.txt — §4.2 `typ`/`alg`/`jwk` MUST.
26. RFC 9700 OAuth Security BCP — https://www.rfc-editor.org/rfc/rfc9700.txt — no quantum text.
27. draft-ietf-oauth-rfc8725bis-10 — https://www.ietf.org/archive/id/draft-ietf-oauth-rfc8725bis-10.txt — JWT BCP update, no quantum text.
28. draft-ietf-oauth-security-topics-update-03 — https://www.ietf.org/archive/id/draft-ietf-oauth-security-topics-update-03.txt — no quantum text.
29. OAuth WG documents page — https://datatracker.ietf.org/wg/oauth/documents/ — WG drafts and states; rfc8725bis in the RFC Editor queue.
30. Datatracker name search "dpop" — https://datatracker.ietf.org/doc/search?name=dpop&rfcs=on&activedrafts=on&olddrafts=on — 12 documents, none PQ.
31. draft-skokan-oauth-additional-hashes-04 — https://www.ietf.org/archive/id/draft-skokan-oauth-additional-hashes-04.txt — S512/jkt#S512, CNSA motivation; expired 2026-09-01 per Datatracker API.
32. draft-ietf-oauth-attestation-based-client-auth-12 — https://www.ietf.org/archive/id/draft-ietf-oauth-attestation-based-client-auth-12.txt — §10.5 header sizes.
33. draft-richer-oauth-httpsig-03 — https://www.ietf.org/archive/id/draft-richer-oauth-httpsig-03.txt — keyid-referenced keys, ML-DSA `pub`, editor's note.
34. IANA HTTP Message Signature registry XML — https://www.iana.org/assignments/http-message-signature/http-message-signature.xml — `ml-dsa-44/65/87` added 2026-10-23.
35. C2SP httpsig-pq v1.0.1 — https://c2sp.org/httpsig-pq@v1.0.1 — empty ctx, hedged SHOULD, no HashML-DSA or external-μ, 32-byte seed.
36. IETF 127 OAuth agenda and minutes — https://datatracker.ietf.org/meeting/127/materials/agenda-127-oauth-04 ; https://datatracker.ietf.org/meeting/127/materials/minutes-127-oauth-00 — no PQ item.
37. IAB pqws call for papers (2026-08-21) — https://mailarchive.ietf.org/arch/msg/ietf-announce/pZCz-cJ2tGQYt1dKsDHdZ2y8kqQ/ — scope includes OAuth and WebAuthn tokens.
38. draft-mw-oauth-tls-session-bound-tokens-07 and draft-ambekar-oauth-epop-03 — https://www.ietf.org/archive/id/draft-mw-oauth-tls-session-bound-tokens-07.txt ; https://www.ietf.org/archive/id/draft-ambekar-oauth-epop-03.txt — alternative PoP designs.
39. draft-eastlake-rfc9231bis-xmlsec-uris-11 (and archived -06/-07/-09/-10) — https://www.ietf.org/archive/id/draft-eastlake-rfc9231bis-xmlsec-uris-11.txt ; https://datatracker.ietf.org/doc/draft-eastlake-rfc9231bis-xmlsec-uris/ — ML-DSA/SLH-DSA/ML-KEM URIs, SignatureContext, W3C namespace, IANA rule.
40. W3C strategy#484 — https://github.com/w3c/strategy/issues/484 — XML-DSig PQ tracking, SAML group defunct, revision announcements.
41. Apache JIRA SANTUARIO-632/-633/-634 — https://issues.apache.org/jira/browse/SANTUARIO-634 ; https://issues.apache.org/jira/browse/SANTUARIO-632 — Santuario PQ tickets.
42. Santuario PR #651 — https://github.com/apache/santuario-xml-security-java/pull/651 — open, approved 2026-10-08, rebased 2026-12-04.
43. Apache JIRA WSS-730 — https://issues.apache.org/jira/browse/WSS-730 — WSS4J PQ plan using the 2026/08 URIs.
44. xmlsec1 releases and strings.c (1.3.13 and master) — https://github.com/lsh123/xmlsec/releases ; https://raw.githubusercontent.com/lsh123/xmlsec/1.3.13/src/strings.c ; https://raw.githubusercontent.com/lsh123/xmlsec/master/src/strings.c — experimental ML-DSA since 1.3.10; URI divergence.
45. pyFF 3.2.0 release (2026-12-03) — https://github.com/IdentityPython/pyFF/releases/tag/3.2.0 — ML-DSA/SLH-DSA with W3C URI.
46. Shibboleth JIRA MDA-316/MDA-317/JCOMOIDC-190/JCOMOIDC-194 — https://shibboleth.atlassian.net/browse/MDA-316 ; https://shibboleth.atlassian.net/browse/JCOMOIDC-190 — Shibboleth PQ tickets.
47. OR13/rfc9231bis-test-vectors — https://github.com/OR13/rfc9231bis-test-vectors — PQ XML vectors pinned to -11.
48. Müller and Oupický, "Post-quantum XML and SAML Single Sign-On", PETS 2024 / ePrint 2024/828 — https://eprint.iacr.org/2024/828 — PQ SAML prototype.
49. FIDO Authenticator Certification Levels — https://fidoalliance.org/certification/authenticator-certification-levels/ — v1.7 ACTIVE, v1.6 sunset 2027-01-13.
50. FIDO Authenticator Allowed Cryptography List v1.7 (Review Draft 2026-05-06) — https://fidoalliance.org/specs/fido-security-requirements/fido-authenticator-allowed-cryptography-list-v1.7-rd-20260506.html — ML-DSA/ML-KEM rows, ECDAA-only attestation.
51. FIDO specifications download page — https://fidoalliance.org/specifications/download/ — CTAP 2.3 PS (2026-02-26), 2.3.1 WD (2026-05-29).
52. FIDO MDS3 BLOB no. 305 — https://mds3.fidoalliance.org/ — 548 entries, no ML-DSA `authenticationAlgorithms`; CanoKey Canary −49/−54, NOT_FIDO_CERTIFIED.
53. W3C WebAuthn issue #2417 — https://github.com/w3c/webauthn/issues/2417 — state, milestone, comments.
54. WebAuthn PR #2437 and alg-policy explainer — https://github.com/w3c/webauthn/pull/2437 ; https://github.com/w3c/webauthn/blob/main/explainers/alg-policy.md — `preferredAlgs`/`algPolicy`, attestation none.
55. alg-upgrades explainer and PRs #2512/#2475/#2487 — https://github.com/w3c/webauthn/blob/main/explainers/alg-upgrades.md ; https://github.com/w3c/webauthn/pull/2475 ; https://github.com/w3c/webauthn/pull/2487 — `algUpgrade`, restore credentials, no attestation, cmtgKeys.
56. WebAuthn Level 3, W3C Recommendation (2026-08-25) — https://www.w3.org/TR/webauthn-3/ — status, no PQ text in the portion read.
57. draft-vitap-ml-dsa-webauthn-05 (2026-09-15) — https://www.ietf.org/archive/id/draft-vitap-ml-dsa-webauthn-05.txt — CTAP-HID size analysis, "minimal" attestation proposal.
58. Yivi, "The post-quantum gap in the EUDI wallet ecosystem" (2026-08-31) — https://docs.yivi.app/blog/post-quantum-gap-eudi-wallet/ — HAIP has no PQ, ECCG hybrid stance, secure-element limits (secondary).
59. OpenIddict #2480 — https://github.com/openiddict/openiddict-core/issues/2480 — SHAKE256 hash choice affects .NET Framework.
60. OMB M-26-15 (2026-06-24), as quoted in report 02 — https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf — "API gateways and application workloads must be configured to issue and validate PQC-signed tokens" (not re-fetched in this session).

## Verification log (8 most load-bearing claims, re-checked against primary sources)

| # | Claim | Result | Check |
|---|---|---|---|
| 1 | COSE −54…−58 unassigned; −51/−52 = ESP384/ESP512; −53 = Ed448 | Confirmed | IANA cose.xml parsed (updated 2026-11-13) [2] |
| 2 | sphincs-plus on 2026-12-17 telechat; IANA Not OK; values TBD-at-registration | Confirmed | Datatracker history and IANA review text [4]; IESG agenda [7] |
| 3 | Composite draft not before IESG; FN-DSA requests −54/−55 | Confirmed | Datatracker states (WG Document) and archived draft text [5][6] |
| 4 | FAPI 2.0 Final allows only PS256/ES256/EdDSA(Ed25519); "future" note is Ed25519-only | Confirmed | Two separate fetches of the Final spec [8] |
| 5 | XML-DSig ML-DSA URIs `2026/08/xmldsig-more#ml-dsa-*` in -11; W3C assigned the namespace | Confirmed | Archive .txt grep; revision diff -07/-09/-10 [39] |
| 6 | No ML-DSA in any FIDO MDS3 metadata; CanoKey Canary uncertified with −49/−54 | Confirmed | BLOB downloaded and parsed [52] |
| 7 | FIDO Allowed Crypto v1.7 is a Review Draft yet listed ACTIVE; v1.6 sunset 2027-01-13; ML-DSA rows present | Confirmed (fetcher quotes) | Certification page and v1.7 HTML [49][50] |
| 8 | IANA HTTP Signature Algorithms has ml-dsa-44/65/87 (2026-10-23, C2SP) | Confirmed | Registry XML records [34]; C2SP page [35] |
