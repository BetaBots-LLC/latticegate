---
title: "Migrating application authentication (JOSE/COSE, OIDC/OAuth, SAML, WebAuthn, sessions) to PQC"
date: 2026-12-04
status: research
dimension: 06-auth-token-migration
accessed: 2026-12-04
---

# Migrating application authentication to PQC: state of play on 2026-12-04

All sources accessed 2026-12-04. Numbers in brackets such as [1] point to the Sources list at the end. "Measured locally" means I ran it on this machine (Node v26.13.0, OpenSSL 3.5.9, Apple M2 Ultra, arm64). The script is described in Sources [60].

> [!note] Research limits
> This session's WebSearch budget ran out partway through. After that I used only WebFetch, curl, or `gh` on URLs I already knew or had found. NSA's own pages (nsa.gov, media.defense.gov) returned HTTP 403 to automated fetches, so the NSA advisory content comes from secondary coverage and is marked that way. For vendors I could not reach (Cognito, Firebase, Clerk, Ory, Authentik), the report says so instead of guessing.

## Summary

- **ML-DSA in JOSE and COSE is now an RFC.** RFC 9964 was published in May 2026. Algorithm names are `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`, with COSE values −48, −49 and −50. It adds the new key type `AKP` (COSE kty 7) with `pub` and `priv` parameters, and `priv` is always the 32-byte seed. IANA's registries confirm all of this [1][3][4].
- **Everything else is still a draft.** SLH-DSA for JOSE/COSE goes to the 2026-12-17 IESG telechat with values −51/−52 requested [5], but IANA already assigned −51/−52 to `ESP384`/`ESP512` under RFC 9864 [3], so the final SLH-DSA values will differ (IANA review is "Not OK"). Composite ML-DSA+ECDSA/EdDSA for JOSE is at draft-07, requesting values −54 to −58 [6]. PQ JWE only exists through HPKE: the JOSE HPKE base spec is in the RFC Editor queue [7], and the PQ/hybrid registrations (HPKE-8/9/10/12/13) are in WG Last Call [8]. Direct ML-KEM for JWE was dropped, and that work is now COSE-only [9][10].
- **Size is the main problem, not CPU.** Measured locally, an OIDC-style JWT is about 650 bytes with ES256, 3,795 bytes with ML-DSA-44, 4,980 with ML-DSA-65 and 6,738 with ML-DSA-87. A DPoP proof carries its own public key, which makes it 5.9 KB for ML-DSA-44, 8.2 KB for ML-DSA-65 and 11.1 KB for ML-DSA-87 [60].
- **Default limits that break first:** the 4,096-byte cookie floor (ML-DSA-65 and above fail) [28]; nginx's 8 KB single-header buffer [18] and Apache's 8,190-byte `LimitRequestFieldSize` [19] (DPoP-65 and above fail); API Gateway HTTP APIs' 10,240-byte total for request line plus headers [25]; and 8,000-byte private REST API headers [24]. HTTP/2's default 4,096-octet HPACK table cannot index ML-DSA-65/-87 bearer tokens, so the full token is resent on every request; an ML-DSA-44 `authorization` entry (≈13 + 3,802 + 32 ≈ 3,847 octets) technically fits but evicts nearly everything else from the table [30].
- **NIST now says this explicitly.** NIST IR 8587 (final, September 2026) states that cookies (~4 KB) are "increasingly unsuitable" for PQC-signed JWTs, and that orgs "may need" reference tokens, introspection or session-state designs [14].
- **Symmetric auth is already quantum-safe.** That covers HS256 with a 256-bit key, HMAC-signed session cookies, opaque server-side sessions, TOTP's HMAC and password hashes. NIST IR 8547 (final, 2026-10-27) says approved symmetric primitives with ≥128-bit classical security are believed to meet PQ Category 1 [15]. The real gaps are asymmetric signatures (JWT/OIDC/SAML/WebAuthn/mTLS) and the classical TLS that carries every secret.
- **Signatures are not exposed to harvest-now-decrypt-later, but they are still urgent.** NIST says "signatures are not vulnerable to HNDL attacks" but are urgent "due to the longer duration and greater complexity of the transition" [15]. US high-impact federal systems must be on PQ signatures by 2031-12-31, and NIST deprecates RSA/ECDSA/EdDSA after 2030 and disallows them after 2035 [15].
- **Runtime support arrived in 2026.** `node:crypto` has ML-DSA since v24.6.0 and WebCrypto since v24.7.0 [31]. Chrome shipped WebCrypto ML-DSA/ML-KEM/X-Wing in M154–155 [34]. Cloudflare Workers has it behind a compatibility flag [33]. golang-jwt supports ML-DSA with Go 1.27+ [35]. panva/jose implements RFC 9964 [32].
- **Many libraries and IdPs still lack it.** No ML-DSA in nimbus-jose-jwt 10.11, jjwt, PyJWT, joserfc/Authlib, Rust `jsonwebtoken` 12.0.0 or node-jsonwebtoken [36–41]. Every major IdP discovery document I fetched (Google, Entra, Okta, Auth0, Apple, Salesforce) advertises only RS256/PS256/HS256 for ID tokens [42]. Keycloak has an ML-DSA key provider only in nightly builds [43].
- **Passkeys work end-to-end in some places today, but the ecosystem is thin.** COSE −48/−49/−50 can go in `pubKeyCredParams`, and 1Password 8.12.44 (2026-10-20) creates ML-DSA passkeys [47]. Keycloak closed its ML-DSA WebAuthn feature on 2026-12-04 [43]. Platform authenticators from Apple, Google and Microsoft and shipping YubiKeys do not create ML-DSA passkeys, and W3C is still designing how credentials get upgraded (issue #2417) [46][48].

## 1. JOSE/COSE PQC standards status

### 1.1 Status table (verified against datatracker and IANA on 2026-12-04)

| Spec | What it defines | Status today | Source |
|---|---|---|---|
| **RFC 9964**, *ML-DSA for JOSE and COSE* (was draft-ietf-cose-dilithium-11) | JWS `alg`: `ML-DSA-44`/`-65`/`-87`; COSE alg −48/−49/−50; key type `AKP` (JOSE `"AKP"`, COSE kty **7**); JWK params `pub` and `priv` | **Proposed Standard, May 2026.** IANA COSE lists all three as "Recommended: Yes"; JOSE lists them as "Optional" | [1][2][3][4] |
| **RFC 9864**, *Fully-Specified Algorithms for JOSE and COSE* (Oct 2025) | Deprecates polymorphic `EdDSA` in favor of `Ed25519` (COSE −19) / `Ed448` (−53); adds `ESP256` (−9), `ESP384` (−51), `ESP512` (−52) | RFC. IANA marks JOSE `EdDSA` as **Deprecated** | [3][4][11] |
| draft-ietf-cose-sphincs-plus-11 (2026-11-19) | `SLH-DSA-SHA2-128s` (requested −51), `SLH-DSA-SHAKE-128s` (requested −52), both JOSE and COSE, reusing AKP | Submitted to IESG; "Waiting for AD Go-Ahead"; **on the 2026-12-17 telechat**; IANA review "Not OK" (still open). **Note:** −51/−52 are already registered to `ESP384`/`ESP512` (RFC 9864), so these requested values cannot be assigned as written | [3][5] |
| draft-ietf-jose-pq-composite-sigs-07 (2026-11-23) | `ML-DSA-44-ES256` (−54), `ML-DSA-65-ES256` (−55), `ML-DSA-65-ES384` (−56), `ML-DSA-87-ES384` (−57), `ML-DSA-44-Ed25519` (−58); AKP key type | Active JOSE WG draft; requested values not yet in IANA | [6] |
| draft-ietf-jose-hpke-encrypt-22 (2026-07-06) | HPKE for JWE: `HPKE-0`…`HPKE-7` and `-KE` variants for HPKE-0/1/2/3/5/7 only (no HPKE-4-KE or HPKE-6-KE in IANA) (all classical DHKEM) | **RFC Editor queue**, awaiting editor assignment. IANA already lists the entries under "RFC-ietf-jose-hpke-encrypt-22" | [4][7] |
| draft-ietf-jose-hpke-pq-pqt-02 (2026-10-25) | `HPKE-8` (MLKEM768-P256), `HPKE-9` (MLKEM768-X25519), `HPKE-10` (MLKEM1024-P384), `HPKE-12` (ML-KEM-768), `HPKE-13` (ML-KEM-1024), each with `-KE`; SHAKE256 KDF + AES-256-GCM; **no ML-KEM-512** | **In WG Last Call** | [8] |
| draft-ietf-jose-pqc-kem-06 | Direct ML-KEM for JOSE/COSE | **Replaced** by draft-ietf-cose-pqc-kem; JWE dropped from scope | [9][50] |
| draft-ietf-cose-pqc-kem-01 (2026-11-23) | COSE-only `ML-KEM-512/768/1024` (direct) and `+A128KW/A192KW/A256KW`; values TBD; "Recommended: No" | Active COSE WG draft. Says hybrid KEMs with HPKE are "outside the scope" | [10] |
| RFC 10073, *Composite ML-DSA for X.509 PKI* (Nov 2026) | 18 composite OIDs, e.g. `id-MLDSA44-ECDSA-P256-SHA256`, `id-MLDSA65-Ed25519-SHA512`, `id-MLDSA87-ECDSA-P384-SHA512` | **Published RFC** (from draft-ietf-lamps-pq-composite-sigs-19) | [12] |

### 1.2 Normative details that matter to implementers (RFC 9964)

- **Seed-only private keys.** "`priv` … MUST be the seed and MUST have a length of 32 bytes." The RFC deliberately "does not define a means of utilizing the expanded private key representation" [1]. A JOSE/COSE library therefore has to run `ML-DSA.KeyGen_internal(seed)` (FIPS 204) on import. Libraries that only take expanded 2,560/4,032/4,896-byte keys can't interoperate.
- **Empty context.** "The ctx parameter MUST be the empty string for ML-DSA-44, ML-DSA-65, and ML-DSA-87." HashML-DSA is not registered, and adding it later would need new identifiers because "the verify routines are different" [1].
- **`alg` is required on AKP keys.** Thumbprints cover `alg`, `kty` and `pub` (RFC 7638 for JWK, RFC 9679 for COSE) [1][51]. Binding the algorithm into the key and its thumbprint makes algorithm confusion attacks structurally harder. panva/jose v6.2.18 (18 Nov 2026) added a fix that requires `alg` on direct AKP key inputs [32].
- **Key validation.** "All algorithm-related key parameters MUST be validated"; "the seed length check MUST be performed" [1].
- **Hedged vs deterministic signing.** RFC 9964 defers to RFC 9881 [1]. FIPS 204 itself says the deterministic variant "should not be used on platforms where side-channel attacks are a concern and where they cannot be otherwise mitigated", and "only implementing the hedged variant … is sufficient to guarantee interoperability" [16]. RFC 9964 has **no side-channel section** [1]. That gap fits the founder's expertise.
- **A JWK in practice.** Node's `KeyObject.export({format:'jwk'})` for ML-DSA-44 emits exactly `{kty:"AKP", alg:"ML-DSA-44", pub}` (measured locally [60]).

### 1.3 Composite (hybrid) signatures for JOSE

- **Construction.** Draft-07 defers to RFC 10073's `SerializePublicKey`/`SerializeSignatureValue` and uses AKP keys. The message representative is prefixed with `"CompositeAlgorithmSignatures2025"` plus a per-algorithm label such as `COMPSIG-MLDSA44-ECDSA-P256-SHA256`. It claims only "weak non-separability", so component keys "MUST NOT be reused" on their own [6].
- **ECDSA length.** The ECDSA component is DER-encoded (variable length, up to 72 bytes for P-256) [6].
- **Size.** A composite JWS signature is roughly the ML-DSA signature plus 64–72 bytes. That is ~3,312 base64url characters for ML-DSA-44-ES256 (estimate [60]), so size is effectively the same as pure ML-DSA.
- **NIST position.** NIST IR 8547 says existing NIST guidance accommodates dual or composite signatures "provided that at least one component digital signature algorithm is NIST-approved", and warns their "security properties … are complex and need to be carefully analyzed" [15].

### 1.4 PQ encryption for JWE

- **No registered PQ JWE algorithm exists today.** The only route is HPKE: the base spec is in the RFC Editor queue [7], and the PQ/T registrations are in WGLC [8].
- **X-Wing.** It has no JOSE identifier in draft-ietf-jose-hpke-pq-pqt-02. That draft registers only `MLKEM768-X25519` (HPKE KEM 0x647a) [8]. Chrome's WebCrypto ships "X-Wing" [34], and Chrome's own guide reportedly recommends `MLKEM768-X25519` (secondary, via search snippet; UNVERIFIED on the primary page).
- **Who needs PQ JWE.** JWE is the HNDL-exposed part of tokens: encrypted ID tokens, JARM and encrypted userinfo. Signed-only JWTs are not.

## 2. Size and performance consequences

### 2.1 Raw primitive sizes (FIPS 204 via RFC 9964) and base64url

| Alg | Public key | Signature | Signature b64url chars | `pub` b64url chars |
|---|---|---|---|---|
| ES256 | 64 B (raw x‖y) | 64 B | 86 | ~86 |
| Ed25519 | 32 B | 64 B | 86 | 43 |
| RS256 (2048) | 256 B mod | 256 B | 342 | 342 |
| ML-DSA-44 | 1,312 B | 2,420 B | 3,227 | 1,750 |
| ML-DSA-65 | 1,952 B | 3,309 B | 4,412 | 2,603 |
| ML-DSA-87 | 2,592 B | 4,627 B | 6,170 | 3,456 |
| SLH-DSA-*-128s | 32 B | 7,856 B | 10,475 | 43 |

Sources: ML-DSA sizes from FIPS 204 Table 2 ("Sizes (in bytes) of keys and signatures of ML-DSA") [16], also reproduced in RFC 9964 [1]. SLH-DSA sizes and characters from [50]. Base64url sizes were measured locally [60].

### 2.2 Realistic token and header sizes (measured locally [60])

The payload is a typical OIDC token of about 360 bytes of JSON: iss, sub, aud, exp, iat, nbf, jti, scope, sid, email, name, auth_time, azp. The header is `{alg, typ:"JWT", kid}`.

| Alg | JWT bytes | `Authorization: Bearer …` line | DPoP proof header (embeds `jwk`) | JWKS with 3 keys (current/next/prev) |
|---|---|---|---|---|
| HS256 | 605 | 627 | n/a | n/a |
| ES256 | 648 | 670 | 544 | 502 B |
| Ed25519 | 651 | 673 | 484 | 367 B |
| RS256 | 904 | 926 | — | ~1.3 KB |
| **ML-DSA-44** | **3,795** | 3,817 | **5,909** | 5,452 B |
| **ML-DSA-65** | **4,980** | 5,002 | **8,232** | 8,011 B |
| **ML-DSA-87** | **6,738** | 6,760 | **11,127** | 10,570 B |

For comparison, Google's live JWKS today is 1,033 bytes and Microsoft Entra's common JWKS is 11,321 bytes (measured 2026-12-04 [42]). Many current RSA-plus-x5c JWKS documents are already as large as an all-ML-DSA-87 JWKS, so JWKS size is a non-issue. Token-in-header size is the issue.

### 2.3 Default limits vs. PQ tokens

| Component | Default limit (verbatim source) | ML-DSA-44 bearer | ML-DSA-65 bearer | ML-DSA-87 bearer | ML-DSA-65 DPoP |
|---|---|---|---|---|---|
| Browser cookie (RFC 6265 §6.1 floor) | "At least 4096 bytes per cookie" [28] | fits only with a small payload (3,795 B) | **fails** | **fails** | n/a |
| nginx | `large_client_header_buffers 4 8k`; a header field over one buffer gets **400** [18] | ok | ok | ok | **fails (8,232 > 8,192)** |
| Apache httpd 2.4 | `LimitRequestFieldSize 8190`, `LimitRequestLine 8190` [19] | ok | ok | ok | **fails** |
| Node.js http | `--max-http-header-size` "Defaults to 16 KiB" (since v13.13.0) [20] | ok | ok | ok | ok; bearer + DPoP-87 ≈ 17.9 KB **fails** |
| HAProxy | `tune.bufsize` 16384; header block over `bufsize − maxrewrite` gets **400**; maxrewrite "wise to set … about 1024" [21] | ok | ok | ok | ok; bearer-87 + DPoP-87 **fails** |
| Envoy | `max_request_headers_kb` default **60 KiB**, else 431 [22] | ok | ok | ok | ok |
| AWS ALB | request line 16 K, single header 16 K, entire request header 64 K [23] | ok | ok | ok | ok |
| AWS API Gateway HTTP API | "Total combined size of request line and header values: 10240 bytes" [25] | ok alone; bearer-44 + DPoP-44 = 9.7 KB, **at the edge** | ok alone | ok alone | **fails** with bearer |
| AWS API Gateway REST | 20,480 B of all headers; **8,000 B for private APIs** [24] | ok | ok / private ok | ok / **private: tight** | private **fails** |
| CloudFront | request incl. headers 32,768 B; URL 8,192 B [26] | ok | ok | ok | ok |
| Cloudflare | total request headers 128 KB; URL 16 KB [27] | ok | ok | ok | ok |
| HTTP/2 HPACK | `SETTINGS_HEADER_TABLE_SIZE` "initial value is 4,096 octets"; entry = name + value + 32 [30] | indexable but barely (≈3,847 of 4,096 octets; evicts almost all other entries) | **not indexable**; full token sent on every request | **not indexable** | **not indexable** |

> [!warning] Hazard: DPoP and other proof-of-possession schemes double the PQ overhead
> RFC 9449 DPoP puts the client's public `jwk` in every proof header [51]. With ML-DSA-65, the proof alone (8,232 B) exceeds nginx's and Apache's default per-header limits. A PQ DPoP profile needs either a `kid`/thumbprint-referenced key, which RFC 9449 does not define, or raised limits everywhere on the path. This is a concrete standards gap the project could take to the OAuth WG.

> [!warning] Hazard: cookies
> Measured locally, a JWT stored as a cookie fits under 4 KB only with ML-DSA-44 and a small payload. One Keycloak contributor reported the same: ML-DSA-44 with `kid` fits, and ML-DSA-65 "exceeds it in every profile tested" [43]. NIST IR 8587 §7.7 says cookies are "increasingly unsuitable for storing or conveying PQC-signed JWT access tokens" [14].

**URL limits (OIDC front channel).** RFC 9110 recommends supporting URIs of "at least 8000 octets" [29]. CloudFront allows 8,192 [26], API Gateway edge and private 8,192 / regional 10,240 [24], nginx 8 KB request line (414) [18], Apache 8,190 [19] and Cloudflare 16 KB [27]. Where tokens can travel in the URL:

- **`response_type=id_token` / hybrid flows (fragment), JAR by value (`request=`), and front-channel logout `id_token_hint`.** An ML-DSA-87 ID token is 6.7 KB before URL encoding, which leaves under 1.5 KB for everything else in an 8 KB budget. Use `response_mode=form_post`, the code flow (ID token over the back channel), and PAR (RFC 9126) instead of JAR-by-value. This is an inference from the sizes above.

### 2.4 Performance

Measured locally: single thread, Node v26.13.0 / OpenSSL 3.5.9 `crypto.sign`/`crypto.verify`, Apple M2 Ultra, N = 2,000, JS overhead included [60].

| Alg | sign µs/op | verify µs/op |
|---|---|---|
| HS256 | 2.9 | 2.2 |
| RS256-2048 | 547 | 18 |
| ES256 | 24 | 57 |
| Ed25519 | 30 | 84 |
| ML-DSA-44 | 357 | 72 |
| ML-DSA-65 | 572 | 110 |
| ML-DSA-87 | 656 | 169 |

How to read these numbers:

- **Verification**, the hot path for resource servers, is about 1.3–3× ES256/Ed25519 and comparable to EdDSA. That is cheap.
- **Signing** costs about the same as RS256 in this OpenSSL build. It only matters at the IdP, and RS256-heavy IdPs already pay it.
- This is a microbenchmark. Optimized AVX2/NEON implementations are expected to sign faster than the OpenSSL 3.5 numbers here; I did not verify that this session.
- The axel.dev survey, the most detailed secondary write-up, offers no timing numbers [50].

## 3. What actually needs migrating, and the risk model

### 3.1 Inventory: quantum-vulnerable vs already quantum-safe

| Asset | Quantum status | Why / authority |
|---|---|---|
| HS256/HS384/HS512 JWTs with ≥256-bit random keys; HMAC-signed session cookies; CSRF HMAC tokens | **Safe** (primitive) | NIST IR 8547 §4.1.3: "all NIST-approved symmetric primitives that provide at least 128 bits of classical security are believed to meet the requirements of at least Category 1" [15]. Caveats: NIST IR 8587 does not recommend symmetric token signing for federation because of key distribution and rotation [14]. CNSA 2.0 lists SHA-384/512, so HS256 is not CNSA-2.0 conformant (secondary listing [17b]). |
| Opaque server-side sessions (random ID, state in DB/Redis) | **Safe** | No public-key operation. Only the TLS transport is exposed. |
| Password hashing (Argon2id, scrypt, bcrypt, PBKDF2) | **Safe** at rest | Symmetric/hash-based (IR 8547 §4.1.3 [15]) |
| TOTP/HOTP (HMAC-SHA1/256) | Safe at verification | HMAC primitive [15]. **But** the seed is provisioned over TLS (QR code or JSON) and is long-lived, so it is HNDL-exposed if that TLS session used classical key exchange. |
| Passwords, refresh tokens, client secrets, API keys in transit | **HNDL-exposed** via TLS key exchange | NIST: HNDL "underscores the necessity of acting immediately" for long-lived secrets [15]. Long-lived bearer secrets recorded today can be replayed if they are still valid when decrypted. **Fix: hybrid ML-KEM TLS (out of this dimension) plus short lifetimes and rotation.** |
| JWS-signed access and ID tokens (RS/ES/PS/EdDSA) | **Vulnerable to future forgery** | Not HNDL. A CRQC that recovers the issuer key forges new tokens for as long as that key or its replacement scheme is trusted. Deprecated after 2030 and disallowed after 2035 [15]. |
| JWE-encrypted tokens (RSA-OAEP, ECDH-ES) | **HNDL-exposed** | Confidential claims recorded today decrypt later. PQ JWE is still a draft [7][8]. |
| SAML assertions (XML-DSig RSA/ECDSA) | Vulnerable | IR 8587: "Legacy federation systems, including some SAML deployments, might not be updated to support PQC" [14]. I found no XML-DSig ML-DSA URI specification in the time available (UNVERIFIED; search budget exhausted). |
| WebAuthn/passkeys (ES256/RS256/EdDSA) | Vulnerable | The RP stores public keys. A future CRQC plus a leaked public-key table means assertions can be forged (Corbado's "steal public keys now, forge later" framing [48]). |
| mTLS client certs / private_key_jwt / DPoP keys | Vulnerable | Signatures. RFC 10073 composite certs are now available for X.509 [12]. |
| IdP roots of trust, signing HSM keys, code signing for auth agents | Vulnerable, **longest lead time** | NSA advisory PP-26-4956 (2026-12-01/02) flags roots of trust and firmware signatures as hardest, and introduces "Trust Now, Forge Later" (secondary [17]) |

### 3.2 Risk model for signatures

- **No HNDL, but a lead time.** NIST: "While signatures are not vulnerable to HNDL attacks, transitioning to post-quantum signatures is also urgent due to the longer duration and greater complexity of the transition process and the need for a greater number of parties to coordinate" [15]. In authentication, verifiers must be upgraded before issuers can switch. Every RP, gateway, SDK and mobile app has to accept ML-DSA first.
- **Federal deadlines** (NIST IR 8547 final, 2026-10-27, citing EO 14412 and OMB M-26-15):
  - High-impact federal systems need PQ "key establishment by December 31, 2030, and for digital signatures by December 31, 2031".
  - TLS 1.3 support by 2030-01-02.
  - ECDSA/EdDSA/RSA "Deprecated after 2030, Disallowed after 2035" [15].
- **NSA.** The CNSA 2.0 signature algorithm is ML-DSA-87 (LMS/XMSS for firmware). New NSS acquisitions must be CNSA 2.0 compliant from 2027-01-01. NSA's 2026-12-01 advisory PP-26-4956 sets no new deadline but pushes PQ CAs and roots of trust and certificate reissuance (secondary [17]). PASETO's spec authors cite CNSA 2.0's "Use Level V parameters for all classification levels" [49].
- **Short-lived tokens limit the damage.** An attacker with a CRQC can only forge while the old key is still trusted. Rotation reduces exposure once verifiers stop trusting classical keys, and IR 8587 asks for ≤90-day signing keys on high-impact systems and <1 year on others [14]. So the bottleneck is how fast **verifiers can drop RS256/ES256 acceptance**, not token lifetime. That puts downgrade resistance at the center (see §4).

## 4. Migration patterns

### 4.1 Patterns and evidence

1. **Verifier-first, phased rollout.** Order: accept → prefer → require → remove.
   - Basis: IR 8587 §5.1.1.4 asks for automated rollover "in advance of expiration to provide overlapping acceptance of old and new keys", key versioning metadata (`kid`, nbf/exp), and documented rollover steps (creation, publication, activation, overlap, deactivation, removal, destruction) [14].
   - Phases:
     - **P0**: inventory.
     - **P1**: publish ML-DSA keys in JWKS and teach verifiers to accept them, while issuers keep signing classically.
     - **P2**: issuers sign ML-DSA for clients that advertise support.
     - **P3**: verifiers require ML-DSA per audience.
     - **P4**: remove classical keys from JWKS. IR 8587 §5.1.1.5 says to remove retired keys from published metadata and monitor references to retired `kid`s [14].
2. **Per-audience algorithm selection.** The issuer picks `alg` from the RP's registered metadata (`id_token_signed_response_alg`). Clients declare what they can verify. The phased steps above apply per client, not globally.
3. **Dual signing, three options:**
   - **(a) JWS JSON General Serialization** (RFC 7515 §7.2.1) carries several signatures. Compact form, which Authorization headers and cookies use, cannot [52].
   - **(b) Composite `alg`** (e.g. `ML-DSA-44-ES256`). One compact JWS, but only in draft [6], and an old verifier can't validate it.
   - **(c) Two parallel tokens.** Wasteful.
   - My judgement: dual signing helps internal service meshes. It helps less at the browser/API edge, where size dominates.
4. **Downgrade-attack prevention.**
   - RFC 8725bis (draft-ietf-oauth-rfc8725bis-10, IESG-approved Best Current Practice now in the RFC Editor queue, awaiting editor assignment) requires libraries to provide "a mechanism that enables developers to explicitly restrict the set of algorithms permitted", requires that `alg` and `enc` be verified, and says "Applications MUST therefore be designed to enable cryptographic agility". New deployments "SHOULD prefer fully-specified algorithm identifiers" [13].
   - The PQ-specific rule follows from that: **bind the acceptable algorithm to the key, not the token**. AKP's mandatory `alg` [1] supports this.
   - Once an audience is in P3, a token signed by any classical key must fail even if that key is still in JWKS for other audiences. Pin allowed algorithms per `(iss, aud)` pair.
5. **Gateway token exchange.** An edge gateway verifies a large PQ token, or a session, once and mints a compact internal credential.
   - That credential can be an opaque reference, an HMAC-signed internal token (quantum-safe), or a token bound to a mesh mTLS identity.
   - It forwards that credential upstream. RFC 8693 token exchange is the standards hook [53].
   - This is the most practical way to keep 8 KB-limited legacy upstreams working.
6. **Reference tokens and introspection** (RFC 7662 [53]). IR 8587 §7.7 names "reference tokens, token introspection, session-state mechanisms" as the answer when size constraints bite [14]. Browser-facing SPAs should use a BFF pattern: an opaque HttpOnly cookie, with tokens server-side.
7. **Key rotation and JWKS publication.** Publish the next key before activating it. Cache JWKS with `Cache-Control` and refresh on unknown `kid`. Watch fetch limits: AWS API Gateway HTTP API JWT authorizers cap a JWKS response at 150,000 B with a 1,500 ms timeout [25], which is fine for ML-DSA.
8. **Crypto-agility policy as data.** Combine IR 8547's deprecation table [15] with IR 8587's key-period rules [14] into a machine-readable policy (allowed algorithms per audience, max key age, phase). That policy is the natural "configuration profile" product.

### 4.2 Disagreements and open debates

- **Hybrid or pure?**
  - NIST accommodates dual signatures but calls their properties "complex" [15].
  - CNSA 2.0 (NSA) points to pure ML-DSA-87 (secondary [17]).
  - The IETF JOSE WG is still standardizing composites [6].
  - PASETO went pure PQ: v5 uses ML-DSA-87, and v6 was switched to ML-DSA-44 *today* (commit 2026-12-04 "v6: Since FN-DSA isn't available, NL-DSA-44 for now!") [49].
- **Which parameter set?**
  - ML-DSA-44 is the only one that reliably fits cookies [43][60].
  - CNSA demands ML-DSA-87 [17].
  - Corbado recommends ML-DSA-87 for passkeys where supported [48]. This is a real tension, and the toolkit should expose it as policy, not hard-code it.

## 5. OIDC/OAuth specifics, SAML, PASETO and other formats

- **Discovery metadata.** No new metadata is needed. `id_token_signing_alg_values_supported`, `token_endpoint_auth_signing_alg_values_supported`, `request_object_signing_alg_values_supported` and `dpop_signing_alg_values_supported` just carry `ML-DSA-44` etc. Live state on 2026-12-04 [42]:

  | IdP | ID-token signing algs advertised |
  |---|---|
  | Google | RS256 |
  | Entra | RS256 |
  | Apple | RS256 |
  | Salesforce | RS256 |
  | Okta | RS256 (encryption RSA-OAEP-*) |
  | Auth0 (samples tenant) | HS256, RS256, PS256 |

  DPoP algs advertised are ES256 only (Auth0) and RS/ES only (Okta, Salesforce). **No ML-DSA anywhere.**
- **DPoP (RFC 9449).** The proof embeds `jwk`, so see the §2.3 hazard. A PQ DPoP proof is 5.9–11.1 KB [60].
- **mTLS client auth (RFC 8705) and certificate-bound tokens.** These depend on PQ X.509. Composite ML-DSA certificates are now RFC 10073 [12]. The `x5t#S256` binding is size-neutral.
- **PAR/JAR.** Use PAR so large signed request objects travel over the back channel (§2.3).
- **SD-JWT (RFC 9901, Nov 2025)** [51] and VCs. SD-JWT inherits JWS algorithms, so ML-DSA works by registration. The key-binding JWT and issuer signature both grow. I did not verify whether OpenID4VC's HAIP profile has added ML-DSA (UNVERIFIED).
- **SAML/XML-DSig.** Not found: no W3C or OASIS ML-DSA algorithm URI (UNVERIFIED; search budget exhausted). IR 8587 expects some SAML deployments never to migrate [14]. A gateway that terminates SAML and re-issues PQ-signed OIDC is the pragmatic bridge.
- **PASETO.** The spec repo now has **v5** (v3 successor: `v5.public` = ML-DSA-87) and **v6** (v4 successor: `v6.public` = ML-DSA-44, pure ML-DSA, empty context, 32-byte seed). Pull request #36 "Post-Quantum PASETO (v5, v6)" was merged 2026-12-04, and `.local` modes are unchanged [49]. This is the first token format to ship a pure-PQ public mode.
- **Keycloak.** Tracks "ML-DSA support for OAuth and OpenID Connect" (#43692, open, labelled `status/triage`, no milestone, 3/9 sub-issues done) [43]. A `GeneratedMlDsaKeyProvider` exists in nightly javadocs only [43].

## 6. WebAuthn / FIDO2 / passkeys

- **Spec mechanics.** WebAuthn algorithm negotiation uses COSE identifiers, so ML-DSA −48/−49/−50 [3] can go in `pubKeyCredParams` with no spec change [48].
- **Open spec work.** W3C issue #2417 "[PQ] Post Quantum Crypto and WebAuthn Transition for RP" (opened 2026-04-22, milestone "L4 WD02") covers three problems:
  - discoverable-credential overwrite across algorithms;
  - no algorithm preference in usernameless `get()`;
  - silent upgrade.

  Competing explainers are `alg-policy` (`acceptedAlgs`/`algPolicy`, PR #2437) and `alg-upgrades`. There is no decision yet [46].
- **FIDO certification.** ML-DSA appears only in a FIDO allowed-crypto *review draft* (v1.7-rd, May 2026), per Corbado (secondary) [48].
- **Authenticators and platforms as of today:**
  - 1Password 8.12.44 (2026-10-20) creates ML-DSA passkeys on desktop when an RP requests them. Not on iOS or the native macOS autofill extension. 1Password recommends webauthn.io (which added ML-DSA) for testing; the post does not name the parameter sets [47].
  - Apple, Google Password Manager and Windows Hello have announced no ML-DSA passkeys. Corbado says a Safari 27 ML-DSA-only request returned ES256 [48]. A Keycloak contributor instead reported ML-DSA working with Safari + webauthn.io, which **conflicts** [43].
  - YubiKey: a PQC-ready beta program reportedly began 2026-11-03; shipping keys can't be updated [48] (secondary).
  - Open-source RP2350 "RS-Key" reportedly supports ML-DSA (comment in [43]).
- **RP libraries.** WebAuthn4J 0.32.0 (released 2026-11-02) added ML-DSA. Oracle JDK 21.0.13 backported ML-DSA (JEP 497, per its release notes [57]); the 17.0.21 backport is reported in a comment only (UNVERIFIED). Keycloak's ML-DSA WebAuthn feature (#50084) was closed as completed on 2026-12-04, planned behind a preview flag, while its own text says "No production PQC-capable FIDO2 authenticator or browser support exists yet" [43].
- **Attestation and hybrid transport (caBLE).** No primary source found on PQ attestation statement formats or caBLE's tunnel key agreement (UNVERIFIED).
- **What an RP can do today:**
  1. List `[-48 or -50, -7 (ES256), -257 (RS256)]` in `pubKeyCredParams` with ML-DSA first [48].
  2. Make sure the server verifies ML-DSA and the credential store holds 1.3–2.6 KB keys.
  3. Treat the public-key table as sensitive.
  4. Plan re-registration, because no in-place upgrade exists [46].

## 7. Vendor and library reality check (2026-12-04)

### 7.1 Runtimes

| Runtime | ML-DSA | ML-KEM | Notes |
|---|---|---|---|
| Node.js `node:crypto` | **v24.6.0+** (PR #59259) | v24.7.0+ | Needs OpenSSL 3.5 (`[^openssl35]` footnote). PKCS#8 export of ML-DSA/ML-KEM private keys changed in v26.0.0 [31] |
| Node.js WebCrypto | **v24.7.0+** (PR #59365) | v24.7.0+ (PR #59569) | [31] |
| Chrome / Edge WebCrypto | **Intent to Ship M154** (2026-09-02); listed in Chrome 155 beta (2026-09-16): ML-KEM-768/1024, ML-DSA-44/65/87, ChaCha20-Poly1305, X-Wing | yes | Gecko and WebKit positions are **neutral**. Algorithms live in the WICG "Modern Algorithms" draft, not the W3C WebCrypto Rec [34]. panva/jose documents "Available in Chromium >= 155" [32] |
| Firefox WebCrypto | No ML-DSA in release notes | ML-KEM-512/768/1024 in Firefox 157 (2026-09-29) behind `dom.webcrypto.encapsulation.enabled`, **off by default** outside Nightly | Chrome's intent says "Despite being neutral, Firefox is shipping anyway" [34][56] |
| Safari WebCrypto | No evidence of shipping (UNVERIFIED) | — | [34] |
| Cloudflare Workers | ML-DSA-44/65/87 behind `webcrypto_modern_algorithms` flag (blog date 2026-10-01 UNVERIFIED) | ML-KEM-768/1024 (no 512: "the BoringSSL version used by Workers does not expose it") | Blog example signs JWTs with panva/jose [33] |
| Go | golang-jwt: "ML-DSA … is also supported when building with Go 1.27 or later" | — | [35] |
| Java | Oracle JDK 21.0.13 release notes list the JEP 497 ML-DSA (and JEP 496 ML-KEM) backport; 17.0.21 backport reported (UNVERIFIED) | 21.0.13: yes | [43][57] |

### 7.2 JWT/JOSE libraries

| Library | ML-DSA (RFC 9964) | Evidence |
|---|---|---|
| panva/jose (JS, v6.2.19, 2026-11-30) | **Yes.** Lists RFC 9964 and RFC 9864; AKP; depends on runtime WebCrypto; no PQ JWE | [32][50] |
| golang-jwt/jwt v5 | **Yes** with Go ≥1.27 | [35] |
| libjwt (C) | Experimental ML-DSA plus GnuTLS backend commits (mirror) | [54] |
| nimbus-jose-jwt (Java) 10.11 (2026-11-27), 11.0 in progress | **No** ML-DSA/AKP in CHANGELOG | [36] |
| jjwt (Java) | **No** mention | [37] |
| PyJWT (unreleased after 2.15.1) | **No** | [38] |
| joserfc 1.8.0 (2026-11-03) / Authlib | **No** | [39] |
| Rust `jsonwebtoken` 12.0.0 (2026-11-13) | **No**; algorithms end at ES384/EdDSA | [40] |
| josekit (Rust) | Not checked (README fetch failed) | — |
| node-jsonwebtoken (Auth0) | **No** | [41] |
| @noble/post-quantum (JS) | Pure-JS ML-DSA used for browser demos. Described as "self-audited" with **no side-channel protection** | [50] |

### 7.3 Identity providers

| IdP | PQ token signing | Evidence |
|---|---|---|
| Google, Entra, Okta, Auth0, Apple, Salesforce | **None advertised** | live discovery documents [42] |
| Keycloak | Nightly ML-DSA key provider. OIDC issuance #43692 open (triage, no milestone). WebAuthn ML-DSA #50084 done (preview). PQC epic #43690 open, 2/12 sub-issues | [43] |
| Supabase Auth | ES256 / RS256 / HS256, EdDSA "Coming soon"; no PQ | [44] |
| Authelia | RS256 required; ES256, Ed25519; no PQ | [45] |
| Microsoft / Google corporate PQ targets | 2029 (per Corbado, secondary) | [48] |
| AWS Cognito, Firebase Auth, Clerk, Ory, Authentik | **Not checked** (search budget exhausted). No evidence of PQ found | — |
| AWS KMS | ML-DSA signing via KMS (AWS Security Blog title confirmed; body not retrievable) | [55] |

## 8. Published case studies and guidance on app-layer auth PQC

- **NIST IR 8587** §7.7 (final, Sept 2026) is the most authoritative application-layer guidance so far. It covers inventory, size constraints on cookies (~4 KB) and headers (~8 KB), reference tokens and introspection, and HSM firmware limits [14].
- **Cloudflare**, "Support for modern cryptographic algorithms in Workers" (2026-10-01): ML-DSA JWT signing with panva/jose on Workers, using `SubtleCrypto.supports()` feature detection [33].
- **Keycloak issue threads.** These are practitioner measurements:
  - ML-DSA-44 fits a cookie, ML-DSA-65 does not.
  - ML-DSA-65 exceeds the HPACK default table.
  - Jetty, Tomcat, Undertow and Netty accepted 44/65 bearer tokens and first rejected 87 with large payloads [43].
- **axel.dev**, "Post-quantum JWT signing: ML-DSA is here" (2026): size tables, JWE scope change, browser polyfill caveats [50].
- **1Password**, PQ passkeys launch (2026-10-20) [47]. **Corbado**, "Are passkeys quantum safe?" (published 2026-11-19, updated 2026-12-04), with RP recommendations [48].
- **PASETO v5/v6 rationale** (2026) [49].
- I found no published large-scale production case study of an IdP issuing ML-DSA ID tokens to third-party RPs (absence noted, not proven).

## Implications for the project

1. **Ship RFC 9964 exactly, and lead on what it leaves open.** Implement seed-only `priv`, the mandatory `alg` on AKP, the empty ctx, and hedged signing by default, with deterministic signing as an explicit opt-in that warns on side-channel-exposed platforms (FIPS 204 language) [1][16]. Publish a "side-channel considerations for ML-DSA in JOSE" companion note, since RFC 9964 has none. This is the founder's comparative advantage.
2. **Make size budgets a first-class, testable policy.** A `pqauth doctor` style check should compute the worst-case token, DPoP and cookie size per profile. It should test it against the nginx, Apache, API Gateway, HAProxy and HPACK limits in §2.3, and fail CI before production does.
3. **Default architecture for browsers: BFF + opaque session cookie.** Keep PQ-signed tokens server-side. HMAC-protected cookies are already quantum-safe [15], and NIST IR 8587 endorses reference and session designs [14]. Offer "PQ JWT in cookie" only for ML-DSA-44 with a hard size guard.
4. **Build the gateway token-exchange pattern early.** Verify ML-DSA (or composite) at the edge. Mint compact internal credentials (opaque, HMAC, or mesh-bound) under RFC 8693 semantics [53]. This is the bridge to the later nginx/Caddy-style proxy and unblocks 8 KB-limited upstreams.
5. **Downgrade protection belongs in the verifier API.** Require an explicit algorithm allowlist per `(issuer, audience)`, bind `alg` to the key (AKP), and ship a P0→P4 phase machine (accept → prefer → require → remove) as declarative config. This aligns with RFC 8725bis [13] and IR 8587 rollover rules (≤90-day keys for high impact) [14].
6. **Offer three named profiles rather than raw knobs:**
   - `compat`: classical plus ML-DSA-44 verification.
   - `pq-web`: ML-DSA-44, BFF, PAR, form_post.
   - `cnsa2`: ML-DSA-87 only, SHA-384+ HMAC, no cookies carrying tokens, PQ TLS required.

   Make the ML-DSA-44 vs ML-DSA-87 tension explicit [17][49].
7. **Implement composites behind a feature flag, pinned to draft-07 identifiers.** Mark them experimental until IANA assigns −54…−58 [6]. Do not ship PQ JWE as stable until draft-ietf-jose-hpke-pq-pqt clears IESG. Track HPKE-9 (MLKEM768-X25519) as the likely default [8].
8. **Fill the library gaps the ecosystem lacks.** The JVM (nimbus, jjwt), Python (PyJWT, joserfc) and Rust (`jsonwebtoken`) have no RFC 9964 support [36–40]. High-leverage contributions: upstream PRs, or thin adapters that plug the project's audited core into those libraries' extension points (golang-jwt's model is "hooks are present for adding your own" [35]).
9. **Ship a WebAuthn RP helper.** Use ML-DSA-first `pubKeyCredParams`, a server-side ML-DSA verifier, storage sizing, and a re-registration and upgrade flow that can adopt whichever of `alg-policy` / `alg-upgrades` W3C picks [46][48].
10. **Propose a compact PQ DPoP variant to the OAuth WG.** For example, a `jkt`-referenced key after first use. Today's `jwk`-in-every-proof design makes ML-DSA-65+ DPoP unusable behind default nginx/Apache [18][19][60].

## Open questions

1. Will the IESG approve draft-ietf-cose-sphincs-plus at the 2026-12-17 telechat, and which values will IANA assign instead of −51/−52 (already taken by ESP384/ESP512)? Will the composite JOSE values −54…−58 survive IANA review? [5][6]
2. Will W3C WebAuthn L4 adopt `acceptedAlgs`/`algPolicy` or `alg-upgrades`, and when will Apple, Google and Microsoft platform authenticators create ML-DSA passkeys? Corbado [48] and a Keycloak commenter [43] conflict on Safari.
3. What does the primary NSA PP-26-4956 text actually say? It was HTTP 403 here, and claims such as "RFC 10024" for hybrid TLS and the "Trust Now, Forge Later" wording need confirmation from the PDF [17].
4. Is there any XML-DSig/SAML ML-DSA algorithm URI work (W3C, OASIS, Apache Santuario, Shibboleth)? Nothing found this session.
5. Will the OAuth WG define a compact proof-of-possession for PQ keys (DPoP without an embedded `jwk`), and will OIDF profiles (FAPI 2.0, HAIP) add ML-DSA to their allowed algorithms?
6. How fast are optimized (AVX2/NEON, constant-time) ML-DSA signers compared with OpenSSL 3.5 in production IdPs? The local benchmark shows ML-DSA-87 signing at about 656 µs/op [60].

## Sources

1. RFC 9964, *ML-DSA for JOSE and COSE* (May 2026) — https://www.rfc-editor.org/rfc/rfc9964.html — algorithm IDs, AKP, seed-only `priv`, empty ctx, no HashML-DSA, key validation, sizes table.
2. Datatracker, draft-ietf-cose-dilithium → RFC 9964 — https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/ — publication status, last draft -11, 2026-05-20.
3. IANA COSE registries — https://www.iana.org/assignments/cose/cose.xhtml — −48/−49/−50, AKP = 7, Ed25519 −19, Ed448 −53, ESP256 −9; no SLH-DSA/ML-KEM/composite yet.
4. IANA JOSE registries — https://www.iana.org/assignments/jose/jose.xhtml — ML-DSA `alg`s, AKP `kty`, `pub`/`priv`, HPKE-0…7 and -KE, EdDSA deprecated.
5. Datatracker, draft-ietf-cose-sphincs-plus — https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/ — -11 (2026-11-19), IESG state, 2026-12-17 telechat, −51/−52.
6. Datatracker, draft-ietf-jose-pq-composite-sigs (-07, 2026-11-23) — https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/ and https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs — composite names, requested values −54…−58, construction, non-separability.
7. Datatracker, draft-ietf-jose-hpke-encrypt — https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-encrypt/ — -22, RFC Ed Queue.
8. Datatracker, draft-ietf-jose-hpke-pq-pqt — https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-pq-pqt/ — HPKE-8/9/10/12/13, WGLC.
9. Datatracker, draft-ietf-jose-pqc-kem — https://datatracker.ietf.org/doc/draft-ietf-jose-pqc-kem/ — replaced by draft-ietf-cose-pqc-kem.
10. Datatracker, draft-ietf-cose-pqc-kem — https://datatracker.ietf.org/doc/draft-ietf-cose-pqc-kem/ — COSE-only ML-KEM, -01 (2026-11-23).
11. RFC 9864, *Fully-Specified Algorithms for JOSE and COSE* (Oct 2025) — https://www.rfc-editor.org/rfc/rfc9864.txt — fully specified identifiers.
12. RFC 10073, *Composite ML-DSA for X.509 PKI* (Nov 2026), via datatracker — https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/ — published composite OIDs.
13. Datatracker, draft-ietf-oauth-rfc8725bis-10 — https://datatracker.ietf.org/doc/draft-ietf-oauth-rfc8725bis/ — alg allowlists, crypto agility MUST, prefer fully-specified algs; intended BCP, IESG state "RFC Ed Queue".
14. NIST IR 8587, *Protecting Tokens and Assertions from Forgery, Theft, and Misuse* (final, Sept 2026) — https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8587.pdf — §5.1.1.4 key periods (≤90 days high impact), rollover, §5.1.1.5 revocation, §7.7 PQC migration (cookies ~4 KB, headers ~8 KB, reference tokens), SAML caveat, symmetric signing not recommended.
15. NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* (final, 2026-10-27) — https://csrc.nist.gov/pubs/ir/8547/final and https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf — HNDL vs signatures quote, 2030/2031 federal deadlines, deprecated after 2030 / disallowed after 2035, symmetric ≥128-bit OK, dual signatures accommodated.
16. FIPS 204 — https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf — hedged vs deterministic signing and side-channel guidance.
17. NSA, *Immediate Actions to Push Toward Post-Quantum* PP-26-4956 (PDF returned HTTP 403) — https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF; content via Quantum Computing Report — https://quantumcomputingreport.com/nsa-advises-immediate-acceleration-of-post-quantum-cryptography-transition-ahead-of-2027-cnsa-2-0-procurement-mandate/ — six actions, "Trust Now, Forge Later", CNSA 2.0 algorithm list including SHA-384/512 [17b], 2027/2030/2031 dates. Secondary.
18. nginx `ngx_http_core_module` — https://nginx.org/en/docs/http/ngx_http_core_module.html — `large_client_header_buffers 4 8k`, 400/414 behavior, HPACK/QPACK note.
19. Apache httpd 2.4 core — https://httpd.apache.org/docs/2.4/mod/core.html — `LimitRequestFieldSize 8190`, `LimitRequestLine 8190`, `LimitRequestFields 100`.
20. Node.js CLI docs — https://nodejs.org/api/cli.html — `--max-http-header-size` defaults to 16 KiB (since v13.13.0).
21. HAProxy 3.2 configuration — https://docs.haproxy.org/3.2/configuration.html — `tune.bufsize` 16384, 400 when header block exceeds `bufsize − maxrewrite`.
22. Envoy HttpConnectionManager proto docs — https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/network/http_connection_manager/v3/http_connection_manager.proto — `max_request_headers_kb` default 60 KiB, 431.
23. AWS ALB quotas — https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-limits.html — 16 K line / 16 K single header / 64 K request headers.
24. AWS API Gateway REST quotas — https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-execution-service-limits-table.html — 20,480 B headers, 8,000 B private, URL 8,192/10,240.
25. AWS API Gateway HTTP API quotas — https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-quotas.html — 10,240 B request line + headers, JWKS 150,000 B / 1,500 ms.
26. Amazon CloudFront quotas — https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html — 32,768 B request incl. headers, URL 8,192 B.
27. Cloudflare connection limits — https://developers.cloudflare.com/fundamentals/reference/connection-limits/ — headers 128 KB total, URL 16 KB.
28. RFC 6265 §6.1 — https://www.rfc-editor.org/rfc/rfc6265.txt — "At least 4096 bytes per cookie".
29. RFC 9110 — https://www.rfc-editor.org/rfc/rfc9110.txt — URIs of at least 8000 octets RECOMMENDED.
30. RFC 9113 (and RFC 7541 entry-size rule) — https://www.rfc-editor.org/rfc/rfc9113.txt, https://www.rfc-editor.org/rfc/rfc7541.txt — HPACK table initial 4,096 octets; entry = name + value + 32.
31. Node.js `doc/api/crypto.md` and `webcrypto.md` (main) — https://raw.githubusercontent.com/nodejs/node/main/doc/api/crypto.md, https://raw.githubusercontent.com/nodejs/node/main/doc/api/webcrypto.md — ML-DSA keys v24.6.0 (PR 59259), WebCrypto ML-DSA v24.7.0 (PR 59365), ML-KEM v24.7.0 (PR 59569), OpenSSL 3.5 footnote.
32. panva/jose — https://github.com/panva/jose, https://github.com/panva/jose/issues/262, https://github.com/panva/jose/issues/263, https://github.com/panva/jose/releases — RFC 9964/9864 implemented, Chromium ≥155, v6.2.18 AKP `alg` fix, v6.2.19 (30 Nov).
33. Cloudflare blog, "Support for modern cryptographic algorithms in Workers" (2026-10-01) — https://blog.cloudflare.com/workers-ml-kem-ml-dsa-support/ — flag, algorithms, JWT example.
34. blink-dev "Intent to Ship: Algorithm Updates in WebCrypto" (2026-09-02) — http://www.mail-archive.com/blink-dev@chromium.org/msg17349.html; Chrome 155 beta — https://developer.chrome.com/blog/chrome-155-beta — M154, algorithm list, Gecko/WebKit neutral.
35. golang-jwt README — https://raw.githubusercontent.com/golang-jwt/jwt/main/README.md — ML-DSA with Go 1.27+.
36. nimbus-jose-jwt CHANGELOG — https://bitbucket.org/connect2id/nimbus-jose-jwt/raw/master/CHANGELOG.txt — 10.11 (2026-11-27), no ML-DSA.
37. jjwt CHANGELOG/README — https://raw.githubusercontent.com/jwtk/jjwt/master/CHANGELOG.md — no ML-DSA.
38. PyJWT CHANGELOG — https://raw.githubusercontent.com/jpadilla/pyjwt/master/CHANGELOG.rst — no ML-DSA.
39. joserfc changelog — https://raw.githubusercontent.com/authlib/joserfc/main/docs/changelog.rst — 1.8.0 (2026-11-03), no ML-DSA.
40. Rust jsonwebtoken CHANGELOG/README — https://raw.githubusercontent.com/Keats/jsonwebtoken/master/CHANGELOG.md — 12.0.0 (2026-11-13), algorithm list without ML-DSA.
41. node-jsonwebtoken CHANGELOG — https://raw.githubusercontent.com/auth0/node-jsonwebtoken/master/CHANGELOG.md — no ML-DSA.
42. Live OIDC discovery and JWKS, fetched 2026-12-04 — https://accounts.google.com/.well-known/openid-configuration, https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration, https://samples.auth0.com/.well-known/openid-configuration, https://okta.okta.com/.well-known/openid-configuration, https://appleid.apple.com/.well-known/openid-configuration, https://login.salesforce.com/.well-known/openid-configuration, https://www.googleapis.com/oauth2/v3/certs, https://login.microsoftonline.com/common/discovery/v2.0/keys — advertised algorithms; JWKS sizes.
43. Keycloak — https://github.com/keycloak/keycloak/issues/50084, https://github.com/keycloak/keycloak/issues/43690, https://github.com/keycloak/keycloak/issues/43692, https://www.keycloak.org/docs-api/nightly/javadocs/org/keycloak/keys/GeneratedMlDsaKeyProvider.html — WebAuthn ML-DSA done (preview), OIDC ML-DSA backlog, practitioner size measurements, WebAuthn4J 0.32.0.
44. Supabase, JWT signing keys — https://supabase.com/docs/guides/auth/signing-keys — ES256/RS256/HS256, EdDSA coming soon.
45. Authelia OIDC provider config — https://www.authelia.com/configuration/identity-providers/openid-connect/provider/ — RS256 required, ES256, Ed25519.
46. W3C WebAuthn issue #2417 — https://github.com/w3c/webauthn/issues/2417 — PQ transition problems, alg-policy vs alg-upgrades.
47. 1Password, "Launching post-quantum safe passkeys" (2026-10-20) — https://1password.com/blog/post-quantum-passkeys — ML-DSA passkeys in 8.12.44.
48. Corbado, "Are Passkeys quantum safe?" — https://www.corbado.com/blog/are-passkeys-quantum-safe — FIDO review draft, vendor status, RP recommendations. Secondary.
49. PASETO spec repo — https://github.com/paseto-standard/paseto-spec (docs/Rationale-V5-V6.md, docs/01-Protocol-Versions/Version5.md, Version6.md, PR #36) — v5 = ML-DSA-87, v6 = ML-DSA-44 (commit 2026-12-04).
50. axel.dev, "Post-quantum JWT signing: ML-DSA is here" — https://axel.dev/blog/post-quantum-jwt-signing/ — size table incl. SLH-DSA, jose on Node ≥24.7.0, JWE scope change, @noble caveat. Secondary.
51. RFC 9449 DPoP — https://www.rfc-editor.org/rfc/rfc9449.txt; RFC 9901 SD-JWT (Nov 2025) — https://www.rfc-editor.org/rfc/rfc9901.txt; RFC 9679 COSE Key Thumbprint — https://www.rfc-editor.org/rfc/rfc9679.txt.
52. RFC 7515 JWS §7.2.1 General JSON Serialization — https://www.rfc-editor.org/rfc/rfc7515.txt — multiple signatures.
53. RFC 8693 Token Exchange — https://www.rfc-editor.org/rfc/rfc8693.txt; RFC 7662 Introspection — https://www.rfc-editor.org/rfc/rfc7662.txt.
54. libjwt ML-DSA commits (Google third-party mirror) — https://third-party-mirror.googlesource.com/benmcollins/libjwt/+/cfee8fd9fbd971bc214cfb887289766ceca35306 — experimental ML-DSA (search-result title only).
55. AWS Security Blog, "How to create post-quantum signatures using AWS KMS and ML-DSA" — https://aws.amazon.com/blogs/security/how-to-create-post-quantum-signatures-using-aws-kms-and-ml-dsa/ — title confirmed, body not retrievable.
56. MDN, Firefox 157 release notes for developers — https://developer.mozilla.org/en-US/docs/Mozilla/Firefox/Releases/157 — ML-KEM in WebCrypto behind `dom.webcrypto.encapsulation.enabled`, disabled by default in release; no ML-DSA. (Added by fact-check.)
57. Oracle JDK 21.0.13 release notes — https://www.oracle.com/java/technologies/javase/21-0-13-relnotes.html — JDK-8298387 "Implement JEP 497: Quantum-Resistant Module-Lattice-Based Digital Signature Algorithm" backport. (Added by fact-check.)
60. Local measurement scripts: [`artifacts/token-sizes/bench.mjs`](artifacts/token-sizes/bench.mjs) and [`dpop.mjs`](artifacts/token-sizes/dpop.mjs). Node v26.13.0, OpenSSL 3.5.9, Apple M2 Ultra; JWT/DPoP/JWKS sizes and sign/verify µs/op.

## Verification log

Adversarial fact-check, 2026-12-04. Each claim was checked against a primary source fetched independently. Verdicts: **confirmed**, **corrected** (the text above has been edited), or **unverified**.

| # | Claim | Verdict | Source used |
|---|---|---|---|
| 1 | RFC 9964 (May 2026, Standards Track): ML-DSA-44/65/87 = COSE −48/−49/−50, AKP; `priv` MUST be a 32-byte seed; expanded key not defined; ctx MUST be empty; HashML-DSA excluded because "the verify routines are different"; key-validation MUSTs; defers to RFC 9881 on randomized vs deterministic signing; no side-channel section; `alg` required on AKP; thumbprint covers kty/alg/pub | confirmed | https://www.rfc-editor.org/rfc/rfc9964.html |
| 2 | IANA COSE: −48/−49/−50 Recommended Yes; AKP = kty 7; −9 ESP256, −19 Ed25519, −53 Ed448; −54…−58 unassigned | confirmed | https://www.iana.org/assignments/cose/cose.xhtml |
| 3 | SLH-DSA draft requests −51/−52 | **corrected**: the draft does request these, but IANA already assigns −51 = ESP384 and −52 = ESP512 (RFC 9864), so they cannot be assigned as written | https://www.iana.org/assignments/cose/cose.xhtml, https://datatracker.ietf.org/doc/html/draft-ietf-cose-sphincs-plus |
| 4 | draft-ietf-cose-sphincs-plus-11 (2026-11-19): Waiting for AD Go-Ahead, 2026-12-17 telechat, IANA Not OK | confirmed | https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/ |
| 5 | draft-ietf-jose-pq-composite-sigs-07 (2026-11-23): −54…−58 requested, "CompositeAlgorithmSignatures2025" prefix, COMPSIG label, weak non-separability, MUST NOT reuse keys, DER ECDSA, AKP | confirmed | https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs |
| 6 | draft-ietf-jose-hpke-encrypt-22 in RFC Ed Queue, awaiting editor assignment; IANA JOSE lists HPKE-0…7 under RFC-ietf-jose-hpke-encrypt-22 | confirmed, **refined**: IANA lists -KE variants only for HPKE-0/1/2/3/5/7 | https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-encrypt/, https://www.iana.org/assignments/jose/jose.xhtml |
| 7 | draft-ietf-jose-hpke-pq-pqt-02 (2026-10-25): WGLC; HPKE-8/9/10/12/13 (+KE); SHAKE256 + AES-256-GCM; MLKEM768-X25519 = 0x647a; no ML-KEM-512 | confirmed | https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-pq-pqt/, https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-pq-pqt |
| 8 | draft-ietf-jose-pqc-kem replaced by draft-ietf-cose-pqc-kem; -01 (2026-11-23) COSE-only ML-KEM, TBD values, Recommended No, hybrid/HPKE "outside the scope" | confirmed | https://datatracker.ietf.org/doc/draft-ietf-jose-pqc-kem/, https://datatracker.ietf.org/doc/html/draft-ietf-cose-pqc-kem |
| 9 | RFC 10073 (Nov 2026) Composite ML-DSA for X.509, 18 OIDs incl. the three named | confirmed | https://www.rfc-editor.org/rfc/rfc10073.html |
| 10 | IANA JOSE: ML-DSA "Optional"; EdDSA "Deprecated"; AKP, pub, priv registered | confirmed | https://www.iana.org/assignments/jose/jose.xhtml |
| 11 | RFC 8725bis "in IESG processing" | **corrected**: -10 is IESG-approved (intended BCP), IESG state RFC Ed Queue. Quoted text confirmed in -10 | https://datatracker.ietf.org/doc/draft-ietf-oauth-rfc8725bis/, https://www.ietf.org/archive/id/draft-ietf-oauth-rfc8725bis-10.txt |
| 12 | NIST IR 8547 final 2026-10-27; HNDL/signatures quote; high-impact PQ key establishment by 2030-12-31 and signatures by 2031-12-31; TLS 1.3 by 2030-01-02; ECDSA/EdDSA/RSA deprecated after 2030 / disallowed after 2035; §4.1.3 symmetric ≥128-bit quote; dual-signature quotes | confirmed | https://csrc.nist.gov/pubs/ir/8547/final, https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf |
| 13 | NIST IR 8587 final (2026-09-15); §7.7 cookies "~4 kb … increasingly unsuitable", headers ~8 kb, reference tokens/introspection; SAML caveat; §5.1.1.4 overlap and ≤90-day (SHOULD) high-impact keys, <1 year others; §5.1.1.5 removal from metadata and monitoring retired kids; symmetric signing "not recommended" | confirmed | https://csrc.nist.gov/pubs/ir/8587/final, https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8587.pdf |
| 14 | FIPS 204 deterministic-variant and hedged-only interoperability quotes | confirmed | https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf |
| 15 | Node: ML-DSA keys v24.6.0 (PR 59259); WebCrypto ML-DSA v24.7.0 (PR 59365); ML-KEM v24.7.0 (WebCrypto PR 59569, node:crypto PR 59461); OpenSSL ≥3.5 footnote; PKCS#8 seed-only change in v26.0.0; `--max-http-header-size` default 16 KiB since v13.13.0 | confirmed | https://raw.githubusercontent.com/nodejs/node/main/doc/api/crypto.md, .../webcrypto.md, .../cli.md |
| 16 | nginx `large_client_header_buffers 4 8k`, 400/414; Apache `LimitRequestFieldSize`/`LimitRequestLine` 8190, `LimitRequestFields` 100 | confirmed | https://nginx.org/en/docs/http/ngx_http_core_module.html, https://httpd.apache.org/docs/2.4/mod/core.html |
| 17 | API Gateway HTTP API 10,240 B request line + headers, JWKS 150,000 B / 1,500 ms; REST 20,480 B headers, 8,000 B private; URL 8,192/10,240/8,192; ALB 16 K/16 K/64 K; Cloudflare 128 KB headers / 16 KB URL | confirmed | https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-quotas.html, https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-execution-service-limits-table.html, https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-limits.html, https://developers.cloudflare.com/fundamentals/reference/connection-limits/ |
| 18 | RFC 6265 "At least 4096 bytes per cookie"; RFC 9113 HPACK table initial 4,096 octets; RFC 7541 +32 overhead; RFC 9110 8000-octet URIs | confirmed (sources) | https://www.rfc-editor.org/rfc/rfc6265.txt, https://www.rfc-editor.org/rfc/rfc9113.txt, https://www.rfc-editor.org/rfc/rfc7541.txt, https://www.rfc-editor.org/rfc/rfc9110.txt |
| 19 | "HPACK cannot index any PQ token" | **corrected** by arithmetic from RFC 7541 §4.1: ML-DSA-44 `authorization` entry = 13 + 3,802 + 32 ≈ 3,847 ≤ 4,096, so it can be indexed (while evicting nearly everything else); ML-DSA-65/-87 cannot | https://www.rfc-editor.org/rfc/rfc7541.txt |
| 20 | ML-DSA / SLH-DSA key and signature sizes and base64url lengths | confirmed (FIPS 204 Table 2 values; base64url arithmetic re-done) | https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf |
| 21 | RFC 9864 Oct 2025; RFC 9901 SD-JWT Nov 2025 | confirmed | https://www.rfc-editor.org/rfc/rfc9864.txt, https://www.rfc-editor.org/rfc/rfc9901.txt |
| 22 | Chrome Intent to Ship (2026-09-02), shipping M154; Chrome 155 beta (2026-09-16) lists ML-KEM-768/1024, ML-DSA-44/65/87, ChaCha20-Poly1305, X-Wing; Gecko/WebKit neutral | confirmed | http://www.mail-archive.com/blink-dev@chromium.org/msg17349.html, https://developer.chrome.com/blog/chrome-155-beta |
| 23 | Firefox WebCrypto "No evidence of shipping" | **corrected**: the cited intent itself says "Firefox is shipping anyway"; Firefox 157 has ML-KEM in WebCrypto behind a pref, off by default in release; no ML-DSA found | https://developer.mozilla.org/en-US/docs/Mozilla/Firefox/Releases/157 |
| 24 | panva/jose v6.2.18 (2026-11-18) "require alg on direct AKP key inputs"; v6.2.19 (2026-11-30) latest | confirmed | https://github.com/panva/jose/releases |
| 25 | golang-jwt ML-DSA with Go 1.27+; "hooks are present for adding your own" | confirmed | https://raw.githubusercontent.com/golang-jwt/jwt/main/README.md |
| 26 | No ML-DSA in nimbus 10.11 (2026-11-27; 11.0 "2026-12-xx"), jjwt, PyJWT, joserfc 1.8.0 (2026-11-03), Rust jsonwebtoken 12.0.0 (2026-11-13) | confirmed (changelog grep) | changelog URLs in [36]–[40] |
| 27 | Live IdP discovery: ID-token algs and DPoP algs; Google JWKS 1,033 B, Entra 11,321 B | confirmed (re-fetched) | URLs in [42] |
| 28 | PASETO v5 = ML-DSA-87, v6 = ML-DSA-44, empty ctx; commit 2026-12-04 "v6: Since FN-DSA isn't available, NL-DSA-44 for now!"; "#36 issue closed" | confirmed, **corrected**: #36 is a pull request merged 2026-12-04 | https://github.com/paseto-standard/paseto-spec |
| 29 | Keycloak #50084 closed as completed 2026-12-04, preview flag, quote; #43690 open 2/12; #43692 "backlog" 3/9 | confirmed, **corrected**: #43692 is open with `status/triage`, no milestone ("backlog" unsupported) | https://github.com/keycloak/keycloak/issues/50084, /43690, /43692 |
| 30 | W3C WebAuthn #2417 opened 2026-04-22, milestone L4 WD02, alg-policy (PR #2437) vs alg-upgrades, no decision | confirmed | https://github.com/w3c/webauthn/issues/2417 |
| 31 | 1Password 8.12.44 (2026-10-20); not iOS / macOS autofill; "tested against webauthn.io" | confirmed, **corrected**: post recommends webauthn.io for testing, does not say 1Password tested on it | https://1password.com/blog/post-quantum-passkeys |
| 32 | Corbado: FIDO allowed-crypto v1.7-rd (2026-05-06), Safari 27 returns ES256, YubiKey beta 2026-11-03, MS/Google 2029, ML-DSA-87 recommendation; "Dec 2026" | confirmed (secondary), **corrected** date: published 2026-11-19, updated 2026-12-04 | https://www.corbado.com/blog/are-passkeys-quantum-safe |
| 33 | JDK 21.0.13 / 17.0.21 ML-DSA backport (UNVERIFIED) | 21.0.13 **confirmed** (Oracle release notes list JEP 497 backport); 17.0.21 still unverified | https://www.oracle.com/java/technologies/javase/21-0-13-relnotes.html |
| 34 | Cloudflare Workers flag, algorithms, no ML-KEM-512, panva/jose JWT example, `SubtleCrypto.supports()` | confirmed; blog date not shown on page (unverified) | https://blog.cloudflare.com/workers-ml-kem-ml-dsa-support/ |
| 35 | NSA PP-26-4956 content (six actions, "Trust Now, Forge Later", CNSA 2.0 list, RFC 10024) | unverified at primary (media.defense.gov PDF still HTTP 403); secondary QCR article (2026-12-02) matches the report | https://quantumcomputingreport.com/nsa-advises-immediate-acceleration-of-post-quantum-cryptography-transition-ahead-of-2027-cnsa-2-0-procurement-mandate/ |

URL spot-check: all of the following resolved with HTTP 200 and supported their attached sentences, or were re-fetched above: [1], [3], [4], [5], [6], [7], [8], [9], [10], [12], [13], [14], [15], [16], [18], [19], [20], [23], [24], [25], [27], [28], [31], [32], [34], [35], [36]–[42], [43], [46], [47], [48], [49]. The following resolved (HTTP 200) but their content was not checked: [44] (only the EdDSA "Coming soon" line confirmed), [45], [50], [54], [55]. [17] primary returned HTTP 403. No invented or dead citations were found.
