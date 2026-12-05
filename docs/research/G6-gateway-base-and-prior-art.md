---
title: "G6: Gateway base and prior art (Pingora vs. a rustls core, HTTP/3, ECH, ACME, profile layers, CRA)"
date: 2026-12-04
status: research
---

# G6: Gateway base and prior art

Access date for every source: 2026-12-04. "Tested" means I built the code and ran it locally on 2026-12-04, as described in §1.2. "Code-read" means I read the source at the cited tag or commit.

## Summary

- **Reports 09 and 10 are both partly right.** Pingora's rustls path has no PQ at all. Tested: the listener refuses an X25519MLKEM768-only client, and upstream connections negotiate classical P-384. Its OpenSSL and BoringSSL backends, however, do negotiate X25519MLKEM768 on the listener by default ([§1](#1-pingora-pq-defaults-by-tls-backend-and-the-two-prs)).
- **BoringSSL-backed Pingora is still classical toward upstreams.** Its connector hard-codes `X25519:P-256:P-384:P-521` [9]. The tested workaround is the per-peer `curves` option. OpenSSL-backed Pingora (vendored OpenSSL 3.6.3) is PQ in both directions.
- **No Pingora backend accepts a CNSA 2.0 client out of the box.** Clients offering only MLKEM1024, SecP384r1MLKEM1024 or SecP256r1MLKEM768 failed the handshake on all three backends [22][19].
- **The two Pingora PRs have no date.** PR #1158 (opened 2026-12-04) and issue #955 (open since 2026-08-08) have had no maintainer response [1][2]. Three older provider-selection PRs have waited 6–18 months unreviewed [4][5][6]. Do not plan on either landing.
- **The rustls HTTP/3 stack works but is not PQ by default.** quinn's default feature is `rustls-ring`, so no PQ [29]. `h3` describes itself as "still very experimental" (0.0.8) [31]. quinn's negotiated-group API is merged but unreleased [30]. A CNSA-style AES-256-only provider breaks QUIC, whose Initial packets always use AES-128-GCM [48][25].
- **ECH and ACME.** rustls supports ECH on the client side only; server ECH is open PR #2993 [26][27]. instant-acme and rustls-acme default to aws-lc-rs; tokio-rustls-acme defaults to ring [34][35][36]. Let's Encrypt is aiming for ML-DSA Merkle Tree Certificates around "early February 2027" and asks ACME clients to prepare [37].
- **rustls license.** It is `Apache-2.0 OR ISC OR MIT`. GitHub's "NOASSERTION" only means its licence detector does not recognise a three-file layout [24].
- **Named profiles over aws-lc-rs already exist.** crypto-profile (v0.10.3, 2026-11-30, MIT OR Apache-2.0) ships `cnsa2`, `bsi`, `fips1403` and other profiles as a rustls provider [38]. It is young: created 2026-10-27, one main author, 1 star.
- **Other prior art.** BoringSSL **deprecated** its compliance-policy API on 2026-11-30 [20]. s2n-tls ships dated PQ policies [33]. Fedora has system-wide policies [46]. Envoy exposes only `FIPS_202205`, which has no PQ group [45]. Libraries disagree on what "CNSA 2.0 TLS" means [20][33][47].
- **CRA.** If the founder's LLC charges for a gateway build or edition, it is a CRA *manufacturer* for that product. Article 14 reporting then applies from the moment it is placed on the EU market (in force since 2026-09-11), even before 2027-12-11. A free FOSS edition with optional paid services is not placed on the market; the LLC is a *steward* for it [54][51][52].

---

## 1. Pingora: PQ defaults by TLS backend, and the two PRs

### 1.1 What the code says (Pingora 0.9.1, released 2026-11-03 [7])

| Backend | Downstream listener | Upstream connector | Evidence |
|---|---|---|---|
| **OpenSSL** (`openssl` feature) | `TlsSettings::intermediate()` → `SslAcceptor::mozilla_intermediate_v5`, which sets **no groups** on non-LibreSSL (`setup_curves` is a no-op) [10][17]. Inherits the OpenSSL default. | `Connector::new` sets curves only `#[cfg(feature = "boringssl")]`, so OpenSSL keeps its default [9]. | `pingora-openssl` pins `openssl = { version = "0.10.72", features = ["vendored"] }` [13]. `openssl-sys` 0.9.118 requires `openssl-src ^300.2.0` [23], which resolves to `300.6.1+3.6.3` (OpenSSL 3.6.3). The newer `400.x` (OpenSSL 4.0) line is excluded. |
| **BoringSSL** (`boringssl` feature) | Same acceptor code; inherits BoringSSL's `kDefaultSupportedGroupIds = {X25519_MLKEM768, X25519, SECP256R1, SECP384R1}` [19]. | **Hard-coded** `const BORINGSSL_CURVES_LIST: &str = "X25519:P-256:P-384:P-521";`, with the comment "As of 4/10/2023, the only addition to boringssl's defaults is SECP521R1" [9]. Per-peer `PeerOptions.curves` overrides it [9]. | `boring = "5" # PQ is always enabled in 5` [12]. boring v5.6.1 (2026-11-27) vendors BoringSSL commit `d3bf479` (2026-10-20), and that commit has the PQ-first default list [18][19]. |
| **rustls** (`rustls` feature) | `ServerConfig::builder_with_protocol_versions(&[TLS12, TLS13])` on the process-default provider, which `pingora-rustls` installs as `ring`: `CryptoProvider::install_default(rustls::crypto::ring::default_provider())` [11]. | Same provider; source comment: "TODO: curve setup from peer" [11]. | `pingora-rustls` depends on `rustls` with `features = ["ring"]` [11]. rustls's own manual says ring "does not support post-quantum algorithms" [26]. |
| **s2n-tls** (`s2n` feature) | `security_policy.unwrap_or(DEFAULT_TLS13)` [14] | Same `DEFAULT_TLS13` default [14] | `default_tls13` maps to fixed policy `20240503`, which is not in s2n's PQ policy chart; `default_pq`/`20250721` is [33]. So there is no PQ unless `set_policy` is called (code-read, not tested). |

OpenSSL's built-in default, verified in source on the `openssl-3.6` branch [22]:

```c
#define TLS_DEFAULT_GROUP_LIST \
    "?*X25519MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1 / ?ffdhe2048:?ffdhe3072"
```

OpenSSL 3.5.0 (2025-04-08) NEWS: "The default TLS supported groups list has been changed to include and prefer hybrid PQC KEM groups" [21]. That list contains **no** SecP256r1MLKEM768, SecP384r1MLKEM1024 or MLKEM1024.

### 1.2 What actually happens (tested 2026-12-04)

**Setup:**
- A minimal Pingora 0.9.1 `ProxyHttp` with `add_tls` on 127.0.0.1:8443, proxying to a Go 1.26 TLS upstream that echoes `r.TLS.CurveID`.
- Built three times: `--features openssl`, `rustls` and `boringssl`. The lockfile resolved openssl-src 300.6.1+3.6.3, boring 5.6.1, rustls 0.23.48 and ring 0.17.14. The binary embeds "OpenSSL 3.6.3 9 Jun 2026".
- Clients: Go 1.26 defaults, and OpenSSL 3.6.5 `s_client -groups <one group>`.

| Client offers → | X25519MLKEM768 | X25519 / P-256 | SecP256r1MLKEM768 | SecP384r1MLKEM1024 | MLKEM1024 | **Upstream** (Go 1.26 server) |
|---|---|---|---|---|---|---|
| Pingora **openssl** | ✅ negotiated | ✅ X25519 | ❌ alert 40 | ❌ alert 40 | ❌ alert 40 | **X25519MLKEM768** |
| Pingora **boringssl** | ✅ negotiated | ✅ X25519 | ❌ alert 40 | ❌ alert 40 | ❌ alert 40 | **X25519** (classical). With `peer.options.curves = "X25519MLKEM768:X25519:P-256:P-384"`: **X25519MLKEM768** |
| Pingora **rustls** | ❌ alert 40 | ✅ X25519 | ❌ | ❌ | ❌ | **CurveP384** (classical; rustls 0.23.48 now prefers P-384 among classical groups [25]) |

> [!warning] What this means for the gateway plan
> - **Default Pingora is PQ only for browsers.** Downstream it serves X25519MLKEM768 clients (browsers) on OpenSSL and BoringSSL. It is **not** PQ toward upstreams on BoringSSL. It is **not** PQ anywhere on rustls. **No** backend accepts a CNSA 2.0-style client (pure ML-KEM-1024 or SecP384r1MLKEM1024) without explicit configuration.
> - **Report 10 [§1 row "Pingora"] was right**: the rustls path installs `ring`.
> - **Report 09's "Pingora + rustls" is not viable today without patches.**
> - **Report 10's "OpenSSL/BoringSSL builds inherit library defaults (UNVERIFIED)" is now resolved.** True for the listener on both. True for the connector only on OpenSSL.

### 1.3 How soon will #1158 and #955 land?

| Item | State on 2026-12-04 | Maintainer activity |
|---|---|---|
| PR #1158 "Add opt-in rustls listener TLS version and crypto provider settings" | Open; opened **2026-12-04T02:57Z**. Adds `set_protocol_versions`, `set_crypto_provider`, and an optional `rustls-aws-lc-rs` feature, "off by default" [1]. | None yet. |
| Issue #955 "Expose negotiated key exchange group in SslDigest" | Open since **2026-08-08**; 0 comments [2]. | None. |
| PR #1103 (implements #955 for rustls callbacks) | Open since 2026-11-03 [3]. | Only an automated review bot. |
| PR #630 (ring or aws-lc-rs provider) | Open since **2025-05-28** [5]. | No maintainer comment. |
| PR #726 (custom `ServerConfig`) | Open since 2025-11-06 [4]. | No maintainer comment. |
| PR #887 (make ring optional, `rustls-no-provider`) | Open since 2026-05-22; the author pinged reviewers on 2026-06-04 and 2026-09-16 [6]. | No maintainer reply in 7 comments. |

- **How Pingora takes outside code.** External changes are "synced" from Cloudflare's internal tree and the GitHub PR is then closed, not merged. Example: #966, "We synced this in … and it shipped in Pingora 0.9.0" [16]. Recent "merged" PRs are all maintainer `Sync internal …` / `Release` PRs [16]. There are 134 open PRs.
- **Release cadence in 2026:** 0.7.0 (01-30), 0.8.0 (03-02), 0.8.1 (06-04), 0.9.0 (09-09), 0.9.1 (11-03) [7].
- **Best case:** #1158 would ship in the next 0.9.x or 0.10 release (Q1 2027 at the earliest). That is (UNVERIFIED) and only if a maintainer picks it up. Precedent says months, possibly never.
- **HTTP/3 is also not coming soon.** It has been an open issue since 2024-03 (#95). Community PRs #514 and #524 were closed unmerged on 2026-09-12, after a maintainer said "This work is on our road map" (2025-02-01) [15].

---

## 2. rustls-based HTTP/3, ECH and ACME

### 2.1 HTTP/3 (quinn / h3 / s2n-quic)

| Crate | Latest (crates.io) | PQ status | Notes |
|---|---|---|---|
| `quinn` | 0.11.12 (2026-09-14); `quinn-proto` 0.11.19 (2026-09-30); MIT OR Apache-2.0 | **Not by default.** `default = [..., "rustls-ring", ...]` [29]. PQ needs `rustls-aws-lc-rs` plus a provider that has X25519MLKEM768. | A PQ ClientHello (1,222-byte key share) spans two CRYPTO frames. A bug was exposed and fixed via PR #2020 (merged 2025-08-28) [30]. Negotiated-group exposure, PR #3008, was **merged 2026-11-25 but is unreleased** (latest quinn-proto predates it) [30]. |
| `h3` / `h3-quinn` | 0.0.8 / 0.0.10 (both 2025-05-06); MIT | Inherits its transport | README: "The `h3` crate is still very experimental … the API could change" [31]. Active fixes landed 2026-11-30 to 2026-12-01 [31]. |
| `s2n-quic` | v1.92.0 (2026-11-10); Apache-2.0 | **Not by default.** `DEFAULT_POLICY = DEFAULT_PQ` only under `cfg(s2n_quic_enable_pq_tls)`, otherwise `DEFAULT_TLS13` [32]. | Uses s2n-tls policies [33]. |

> [!warning] A CNSA-style profile breaks QUIC
> RFC 9001 §5: "Initial packets use AEAD_AES_128_GCM with keys derived from the Destination Connection ID" [48]. rustls 0.23.48: "Creating a QUIC client connection now fails if the provider lacks a QUIC-compatible `TLS13_AES_128_GCM_SHA256`" [25]. A profile layer that removes AES-128-GCM from the *provider* (as `cnsa2` would) therefore disables HTTP/3. Profiles must restrict the *negotiated* suites while keeping the QUIC Initial suite available, or must declare HTTP/3 out of scope for that profile.

**Prior art for the exact stack:** rpxy (MIT, 794 stars, v0.14.1, 2026-11-20) is a reverse proxy built on rustls/aws-lc-rs, hyper, quinn or s2n-quic, hyperium/h3 and rustls-acme. It supports "Post-quantum key exchange for TLS/QUIC" by default but still marks HTTP/3 as `experimental.h3` [49]. This is proof that the "own rustls + hyper core" from report 10 is buildable, and a project to learn from (or contribute to).

### 2.2 ECH

- **rustls:** "Client-side Encrypted client hello (ECH) ([RFC 9849])" is a current feature [26].
- **Server-side ECH** is PR #2993: open, 35 comments, last activity 2026-12-02. It implements shared mode only, with split mode deferred [27].
- **Consequence:** a rustls gateway cannot terminate ECH today.
- **BoringSSL:** server-side ECH is believed to exist (UNVERIFIED in this session; I did not read the BoringSSL ECH server API).

### 2.3 ACME

| Crate | Version | Default crypto | Notes |
|---|---|---|---|
| `instant-acme` | 0.8.6 (2026-12-03), Apache-2.0 | `default = ["aws-lc-rs", "hyper-rustls"]`; `fips` feature [34] | 0.8.6 makes P-384 the default certificate key, "to follow Let's Encrypt's cryptography recommendations" [34]. |
| `rustls-acme` | 0.15.4 (2026-08-11), Apache-2.0 OR MIT | `default = ["aws-lc-rs", "tls12", "webpki-roots"]` [35] | TLS-ALPN-01; used by rpxy [49]. |
| `tokio-rustls-acme` (n0) | 0.11.0 (2026-11-26) | `default = [..., "tls-ring"]` [36] | **ring by default**, so no PQ. |

- **Let's Encrypt, 2026-12-03** [37]:
  - Recommends ECDSA clients default to 384-bit keys and RSA clients to 3072-bit.
  - "we are aiming to make MTCs generally available in early February 2027". These "will use the ML-DSA algorithm".
  - ACME clients should add MTC support, "including profiles, ML-DSA support, and landmark relative certificate acquisition".
- **Mozilla, 2026-12-03** [50]:
  - Firefox will "promote the use of the stronger P-384 elliptic curve ahead of X25519 and P-256 where hybrid PQ is unavailable".
  - "there are no publicly trusted post-quantum certificate authorities".
- **What remains PQ in ACME today:** only the client↔CA TLS key exchange. Whether that is PQ depends on the rustls provider: yes for aws-lc-rs, no for ring.

---

## 3. What license does rustls use?

- `LICENSE`: "Rustls is distributed under the following three licenses: Apache License version 2.0. MIT license. ISC license. … You may use this software under the terms of any of these licenses, at your option" [24].
- `rustls/Cargo.toml`: `license = "Apache-2.0 OR ISC OR MIT"`. crates.io reports the same for 0.23.48 [24].
- The GitHub API returns `spdx_id: "NOASSERTION"` ("Other") because the top-level `LICENSE` is a pointer to `LICENSE-APACHE`, `LICENSE-ISC` and `LICENSE-MIT`, which GitHub's detector cannot classify [24]. That is a metadata artefact, not a licensing ambiguity. In `cargo-deny`, allow-list `Apache-2.0`, `ISC` and `MIT`.
- **Related licences:**
  - Pingora: Apache-2.0 [8].
  - quinn: MIT OR Apache-2.0. h3: MIT.
  - instant-acme: Apache-2.0. rustls-acme: Apache-2.0 OR MIT [29][31][34][35].
  - authentik also shows NOASSERTION on GitHub (not investigated).

---

## 4. Prior art: policy-profile layers and PQ gateway features

### 4.1 Profile and policy layers

| Project | What it ships | PQ | Status / risk | Overlap with our plan |
|---|---|---|---|---|
| **crypto-profile** (`crypto-profile/crypto-profile`) [38] | Named profiles `unrestricted`, `preferred`, `cnsa2`, `cnsa1`, `bsi` (TR-02102 2026-01), `fips1403`, `fips1402`, exposed as a **rustls `CryptoProvider` over aws-lc-rs**, plus hashing, AEAD, HMAC, KDF, ECDH and signatures "under a profile". It has a per-module-line capability table that cites CMVP security-policy pages. `assert_module_approves` "fails closed" and "Today it refuses every profile" (no TLS KDF CVL in evidence). The `pq_key_exchange_required` option is on in `Options::default()`. | `cnsa2` = ML-KEM-1024, ML-DSA-87, AES-256 with SHA-384. Its README says "**The TLS 1.3 mapping is the crate's.** No CNSA 2.0 TLS profile is published". Has hybrids in `preferred` and `fips1403`. | v0.10.3 (2026-11-30); org created 2026-10-27; 101 of 126 commits by one author; 1 star; 1,206 downloads; MIT OR Apache-2.0 (GitHub shows Apache-2.0 only). Two backends: AWS-LC FIPS 3.x and 4.x. It cites AWS-LC 4 certs #5596/#5595, and I confirmed #5596: "AWS-LC 4 Cryptographic Module (static)", validated 2026-11-19, with ML-KEM and ML-DSA approved [39]. | **Very high.** This is our "named profiles over aws-lc-rs" idea, already built with citation discipline. |
| **BoringSSL compliance policies** [20] | `fips_202205`, `fips_202609` (adds X25519MLKEM768 and ML-KEM-1024), `wpa3_192_202304`, `cnsa_202407`, `cnsa1_202603`, `cnsa2_202603` | `cnsa2_202603` = TLS 1.3, AES-256-GCM, **only ML-KEM-1024**, and signatures **ECDSA P-384 or RSA-SHA384** | **Deprecated 2026-11-30** (commit 8e79c32): "Everything a compliance policy does can now be done with individual configuration functions … TODO(crbug.com/574464202): Remove these functions once callers have migrated." | Shows a TLS library choosing to push named profiles *up* into the application. |
| **s2n-tls security policies** [33] | Versioned, immutable policies; `default_pq` (= `20250721`), `cnsa_2`, `cnsa_1_2_interop`, `rfc9151` | `cnsa_2`: "pure ML-KEM-1024 … and ML-DSA-87" | Maintained by AWS; "versioned policies will never change" | Model for **dated, immutable** profile IDs. |
| **Envoy** `TlsParameters.compliance_policies` [45] | Only `FIPS_202205` (max 1 item) | **None**: P-256 and P-384 only | Built on the BoringSSL API that is now deprecated | Hazard: an Envoy "FIPS" toggle silently disables PQ. |
| **Fedora/RHEL crypto-policies** [46] | System-wide `DEFAULT`, `FUTURE`, `FIPS`, `BSI`, `CNSA-1.0`, `LEGACY`, `FEDORA42`/`43`, `NEXT`; sub-policies `TEST-PQ` and `NO-PQ` (`group = -*MLKEM*` …) | Through `TEST-PQ` and its revert `NO-PQ`; no CNSA-2.0 policy | Mature, OS-level, OpenSSL/NSS/GnuTLS/OpenSSH | Prior art for profile *naming*, versioning and sub-policies. |

> [!warning] "cnsa2" means three different things today
> | Source | Key exchange | Signatures |
> |---|---|---|
> | draft-becker-cnsa2-tls-profile-06 (ISE, Informational, 2026-11-18) [47] | "Any algorithm other than ML-KEM-1024 offered by the client MUST NOT be accepted" | "ML-DSA-87 is the only allowed signature algorithm" |
> | s2n-tls `cnsa_2` [33] | Same as the draft | ML-DSA-87 (matches the draft) |
> | BoringSSL `cnsa2_202603` [20] | ML-KEM-1024 | ECDSA P-384 or RSA-SHA384 (differs from the draft) |
> | crypto-profile `cnsa2` [38] | Its own mapping of CNSSP 15 Annex B (ML-KEM-1024, ML-DSA-87) | Its own mapping |
>
> A profile name without a dated source, edition and diff table is not a compliance claim.

### 4.2 PQ gateways and proxies

| Project | What it is | PQ features | Open source? |
|---|---|---|---|
| **authentik** 2026.11 (identity provider plus proxy/LDAP/RADIUS outposts) [40][41] | Go outposts with `CurvePreferences: {X25519MLKEM768, X25519, P256, P384}` (PR #26368, merged 2026-09-23) | X25519MLKEM768 on server, outposts and embedded proxy. ML-DSA-44/65/87 certificates (PR #26380, merged 2026-10-16). OAuth2/OIDC providers "can sign tokens with an ML-DSA certificate", and the proxy outpost verifies them. DPoP binds ML-DSA keys. WebAuthn accepts ML-DSA "although no authenticator supports them yet". SAML waits on XMLDSig identifiers. ML-DSA under FIPS: "will start working with FIPS mode enabled in the next patch release" (docs PR #28521, 2026-12-04) | Yes (licence shows NOASSERTION; not investigated) |
| **Cloudflare origin "automatic key exchange"** [44] | Service feature: scans origins "approximately every 24 hours", predicts the key share, rolls out 1%→10%→25%→50%→75%→100%, rolls back on failure or HRR spikes; "available on all plans" | X25519MLKEM768 to origins when supported. A "compliance requirement" fails the handshake (525) on non-supporting origins | **No**; nothing published as code. The building blocks in Pingora are per-peer `curves` and `second_keyshare` [9]. |
| **IBM Quantum Safe Remediator "Adaptive Proxy"** [42] | nginx-based proxy in front of legacy servers; config files `adaptive.proxy.curvemap` etc. Docs show `X25519Kyber768Draft00` (pre-standard) | Hybrid KEX at the edge, classical (TLS 1.2) to upstream in the example | **No**: config header reads "# IBM Confidential", "PID: 5900-B8I" |
| **JerryR7/quantum-safe-proxy** [43] | Rust TCP sidecar, "hybrid X.509 certificates" via OpenSSL with PQ | Hybrid mTLS listener → plaintext loopback | MIT; 0 stars; last push 2026-01-08 |
| **rpxy** [49] | rustls/aws-lc-rs + hyper + quinn/h3 + rustls-acme reverse proxy | X25519MLKEM768 by default, incoming and outgoing, TLS and QUIC | MIT, active |
| **OQS demos** [57] | nginx/HAProxy/Envoy recipes with oqs-provider | Demonstrations | "PARTIALLY SUPPORTED … CONTRIBUTORS WANTED" |

**Gaps that are still open** (consistent with report 10):
- No open-source gateway combines all of these: (a) versioned, cited profiles; (b) **upstream** key-share prediction with staged rollout; (c) per-connection negotiated-group telemetry with CBOM; (d) ML-DSA token verification and translation at the edge.
- authentik covers (d) for its own tokens. rpxy covers default-on hybrid KEX. Cloudflare covers (b) as a closed service.

---

## 5. Would a commercial gateway make the LLC a CRA manufacturer?

**Sources:** Commission guidance C(2026) 6013, published in OJ C on 2026-11-17 and described as "non-binding" [54]; the Commission's CRA pages [51][52][53].

- **Timeline.** "The CRA entered into force on 10 December 2024 … reporting obligations to apply as of 11 September 2026 … main obligations … will apply from 11 December 2027" [53].
- **Reporting applies to products already on the market.** Guidance ¶210: Article 14 "applies from 11 September 2026 to all products with digital elements that fall within the scope of the CRA, **including products with digital elements placed on the market before 11 December 2027**". Reports go through the Single Reporting Platform: early warning within 24 hours, notification within 72 hours, final report within 14 days of a fix (vulnerabilities) or one month (incidents) [51].
- **Charging for the software itself makes you a manufacturer.** ¶51: "Where the natural or legal person that supplies a FOSS charges a price for the software itself (e.g. by charging a price for the pre-compiled binaries), that person is placing a product … on the market … is therefore a manufacturer".
- **Open core.** ¶52–53: the paid edition is "placed on the market, triggering the manufacturer's obligations", and this holds for "an 'enhanced' commercial version … ('open-core' model)". The free community version is not placed on the market, but "If the person supplying the community version is a legal person, that legal person is also subject to the obligations on stewards for the version it supplies for free".
- **Support services.** ¶55–57: "The mere fact that a … person publishing a FOSS also offers paid support services … does not, as such" make it commercial. It does when "access to a specific version … including certain benefits such as technical assistance or performance optimisation, is conditioned on remuneration … irrespective of whether functionally equivalent software is also available free of charge".
- **Monetising other services through the software** (¶54, Example 15: a VPN with paid servers) also counts as placing it on the market. A gateway that is the client for a paid hosted control plane could qualify.
- **Stewards.** They have "a cybersecurity policy" duty and reporting from 2027-12-11, and "are not subject to administrative fines" [52][51].
- **Conformity assessment.** ¶137: important (Annex III) products "qualifying as free and open-source software that are placed on the market" may use the default self-assessment procedure under Article 32(5). Whether a PQ reverse proxy with token translation falls under an Annex III class (e.g. identity/access management, or the network-security categories the guidance mentions such as "Firewalls, intrusion detection and prevention systems", class II) is **(UNVERIFIED)**. I could not fetch the Annex III text or Implementing Regulation (EU) 2025/2392 from EUR-Lex (bot challenge, HTTP 202).

**Answer:** yes.
- **A paid gateway edition, binaries or a subscription that gates access or maintenance, sold into the EU:** the LLC is the *manufacturer* of that product. Article 14 reporting applies **immediately** (since 2026-09-11). Annex I essential requirements, conformity assessment and CE marking apply from 2027-12-11.
- **A free FOSS gateway with only optional consulting:** the LLC is a *steward*, with reporting from 2027-12-11 and no fines. A US LLC is not exempt. The CRA keys on making the product available on the EU market; importers are defined as EU-established parties supplying a non-EU person's product (¶47).

---

## Implications for the project

1. **Settle the 09-vs-10 conflict in favour of report 10's core, with a Pingora adapter.** Build the gateway core on hyper + tokio + rustls with an injected `CryptoProvider` (aws-lc-rs default, the project's own provider as an option). Pingora cannot take a provider today [11], and its HTTP/3 is not shipping [15].
2. **Offer Pingora as a second backend, not the base.** Ship `--backend pingora-openssl` (PQ both directions, tested) and `pingora-boringssl` with a mandatory per-peer `curves` override for upstream PQ (tested). Contribute #955/#1103 telemetry and a minimal "provider injection" PR, and do not block on them.
3. **Write the upstream-PQ test from §1.2 into CI** for every backend: a Go/OpenSSL probe matrix of all five groups, both directions. This is the regression net for silent downgrades.
4. **Make CNSA 2.0 a dated, sourced profile** (e.g. `cnsa2-draft-becker-06`) with ML-DSA-87 and MLKEM1024 only, and publish a diff table against BoringSSL `cnsa2_202603`, s2n `cnsa_2` and crypto-profile `cnsa2`. Never ship an undated "cnsa2" alias.
5. **Copy the s2n-tls model for profile IDs:** immutable dated IDs plus a moving `default`/`default_pq` alias [33]. Do not build on BoringSSL's compliance-policy API, which is deprecated and slated for removal [20], or on Envoy's `FIPS_202205`, which has no PQ [45].
6. **Talk to crypto-profile before writing a profile crate.** Either depend on it, co-maintain it (it has a bus factor of 1), or deliberately differentiate. Its capability-table and fail-closed `assert_module_approves` design is the bar to meet or exceed [38].
7. **Make HTTP/3 a v1 feature on quinn + h3 behind `rustls-aws-lc-rs`, never quinn defaults (ring).** Profiles must keep `TLS13_AES_128_GCM_SHA256` available for QUIC Initial while restricting negotiated suites [25][48]. Pin a quinn-proto release that includes #3008 for group telemetry.
8. **Use instant-acme (aws-lc-rs, P-384 default, `fips` feature) for ACME, not tokio-rustls-acme (ring default).** Plan MTC/ML-DSA ACME support for Let's Encrypt's target of "early February 2027" [34][36][37].
9. **Treat ECH as out of scope for the rustls core until rustls #2993 merges.** If ECH is a launch requirement, use BoringSSL (verify first).
10. **Pick the business model with the CRA in mind.**
    - Keep the gateway free FOSS (Apache-2.0) and sell services separately: the LLC is a steward, with no reporting until 2027-12-11.
    - Any paid edition or binary sold in the EU makes the LLC a manufacturer, with 24-hour reporting **now**. Before the first EU sale, stand up a PSIRT, an SRP account, an SBOM and a support-period policy.

## Open questions

1. Will Pingora maintainers accept any provider-injection design (#630, #726, #887 or #1158)? None has had a maintainer reply. A direct question on the Pingora discussions page is the cheapest way to find out.
2. Does BoringSSL's server-side ECH API work through the `boring` crate v5 so a Pingora-BoringSSL ECH frontend is practical? Not verified this session.
3. Is a PQ reverse proxy with token translation an Annex III "important product", and if so which class? This needs the Annex III text and Implementing Regulation (EU) 2025/2392.
4. Will NSA, or an RFC, publish a CNSA 2.0 TLS profile that settles the signature question (ML-DSA-87 only, or P-384 allowed in transition), given that BoringSSL and s2n-tls disagree today?
5. When will quinn-proto release #3008, and when will rustls 0.24 (0.24.0-dev.3; providers split into `rustls-aws-lc-rs` and `rustls-ring` crates) ship? That will ripple through quinn, hyper-rustls, tokio-rustls and instant-acme.
6. Is crypto-profile's maintainer open to co-maintenance, or to merging profile definitions into a neutral, citable data format both projects consume?

## Sources

1. Pingora PR #1158 — https://github.com/cloudflare/pingora/pull/1158 — opened 2026-12-04, opt-in provider and version setters, related PRs list.
2. Pingora issue #955 — https://github.com/cloudflare/pingora/issues/955 — open since 2026-08-08; kx group not exposed.
3. Pingora PR #1103 — https://github.com/cloudflare/pingora/pull/1103 — open since 2026-11-03; exposes the group to callbacks.
4. Pingora PR #726 — https://github.com/cloudflare/pingora/pull/726 — custom ServerConfig; open since 2025-11-06.
5. Pingora PR #630 — https://github.com/cloudflare/pingora/pull/630 — ring or aws-lc-rs; open since 2025-05-28.
6. Pingora PR #887 — https://github.com/cloudflare/pingora/pull/887 — optional ring; 7 comments, no maintainer reply.
7. Pingora releases — https://github.com/cloudflare/pingora/releases — 0.9.1 on 2026-11-03; 2026 cadence.
8. Pingora README — https://github.com/cloudflare/pingora/blob/main/README.md — "rustls(experimental)", MSRV 1.85, Apache-2.0.
9. Pingora connector (0.9.1) — https://github.com/cloudflare/pingora/blob/0.9.1/pingora-core/src/connectors/tls/boringssl_openssl/mod.rs — `BORINGSSL_CURVES_LIST`, per-peer `curves`, `second_keyshare`.
10. Pingora listener — https://github.com/cloudflare/pingora/blob/main/pingora-core/src/listeners/tls/boringssl_openssl/mod.rs — `mozilla_intermediate_v5`, `DerefMut` to the builder.
11. pingora-rustls — https://github.com/cloudflare/pingora/blob/main/pingora-rustls/src/lib.rs and https://github.com/cloudflare/pingora/blob/main/pingora-core/src/connectors/tls/rustls/mod.rs — ring install_default; "TODO: curve setup from peer".
12. pingora-boringssl Cargo.toml — https://github.com/cloudflare/pingora/blob/0.9.1/pingora-boringssl/Cargo.toml — `boring = "5" # PQ is always enabled in 5`.
13. pingora-openssl Cargo.toml — https://github.com/cloudflare/pingora/blob/main/pingora-openssl/Cargo.toml — vendored OpenSSL.
14. Pingora s2n listener — https://github.com/cloudflare/pingora/blob/main/pingora-core/src/listeners/tls/s2n/mod.rs — `DEFAULT_TLS13` default.
15. Pingora HTTP/3 — https://github.com/cloudflare/pingora/issues/95 and https://github.com/cloudflare/pingora/pull/514 — open issue; PRs closed 2026-09-12; "on our road map".
16. Pingora PR #966 and merged-PR list — https://github.com/cloudflare/pingora/pull/966 — "We synced this … shipped in Pingora 0.9.0"; internal-sync merge model.
17. rust-openssl `connector.rs` — https://github.com/sfackler/rust-openssl/blob/master/openssl/src/ssl/connector.rs — `setup_curves` is a no-op on OpenSSL.
18. cloudflare/boring releases and Cargo.toml — https://github.com/cloudflare/boring/releases — v5.6.1 (2026-11-27); v5.4.0 "Update to boringssl 0.20261020.0 with ML-DSA by default"; `pq-experimental` is a no-op.
19. BoringSSL `ssl_key_share.cc` — https://github.com/google/boringssl/blob/main/ssl/ssl_key_share.cc — `kDefaultSupportedGroupIds` (also at the vendored commit d3bf479).
20. BoringSSL compliance policies — https://github.com/google/boringssl/blob/main/include/openssl/ssl_deprecated.h and commit https://github.com/google/boringssl/commit/8e79c3200a0991b14a77863df23f7631391b2977 — deprecation (2026-11-30), `cnsa2_202603` contents.
21. OpenSSL 3.5 NEWS — https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md — default groups prefer hybrid; 3.5.0 on 2025-04-08.
22. OpenSSL 3.6 `t1_lib.c` — https://github.com/openssl/openssl/blob/openssl-3.6/ssl/t1_lib.c — `TLS_DEFAULT_GROUP_LIST`.
23. crates.io openssl-sys 0.9.118 deps — https://crates.io/api/v1/crates/openssl-sys/0.9.118/dependencies — `openssl-src ^300.2.0`; latest openssl-src `400.0.3+4.0.4`.
24. rustls licence — https://github.com/rustls/rustls/blob/main/LICENSE, https://github.com/rustls/rustls/blob/main/rustls/Cargo.toml, https://crates.io/crates/rustls — triple licence; GitHub API NOASSERTION.
25. rustls 0.23.48 release — https://github.com/rustls/rustls/releases/tag/v/0.23.48 — P-384 classical preference, PQ regardless of features, ring deprecation, QUIC AES-128 check.
26. rustls manual and README — https://github.com/rustls/rustls/blob/main/rustls/src/manual/features.rs and https://github.com/rustls/rustls/blob/main/README.md — client-side ECH (RFC 9849); ring lacks PQ; provider crates split.
27. rustls PR #2993 — https://github.com/rustls/rustls/pull/2993 — server ECH, open.
28. crates.io rustls versions — https://crates.io/crates/rustls/versions — 0.24.0-dev.3 (2026-11-12).
29. quinn Cargo.toml — https://github.com/quinn-rs/quinn/blob/main/quinn/Cargo.toml — default `rustls-ring`.
30. quinn PRs #3008 and #2020 — https://github.com/quinn-rs/quinn/pull/3008 and https://github.com/quinn-rs/quinn/pull/2020 — group exposure merged 2026-11-25; PQ fragmentation test.
31. hyperium/h3 README — https://github.com/hyperium/h3 — "still very experimental"; 0.0.8.
32. s2n-quic TLS defaults — https://github.com/aws/s2n-quic/blob/main/quic/s2n-quic-tls/src/lib.rs — `DEFAULT_PQ` only under a cfg flag.
33. s2n-tls usage guide — https://github.com/aws/s2n-tls/blob/main/docs/usage-guide/topics/ch16-post-quantum.md and https://github.com/aws/s2n-tls/blob/main/docs/usage-guide/topics/ch06-security-policies.md — `default_pq`=`20250721`, `cnsa_2`, `default_tls13`=`20240503`.
34. instant-acme — https://github.com/djc/instant-acme (Cargo.toml; release 0.8.6, 2026-12-03) — aws-lc-rs default, P-384 default key.
35. rustls-acme Cargo.toml — https://github.com/FlorianUekermann/rustls-acme — aws-lc-rs default.
36. tokio-rustls-acme Cargo.toml — https://github.com/n0-computer/tokio-rustls-acme — `tls-ring` default.
37. Let's Encrypt, 2026-12-03 — https://letsencrypt.org/2026/12/03/crypto-algorithms — P-384/RSA-3072 guidance; MTC "early February 2027".
38. crypto-profile — https://github.com/crypto-profile/crypto-profile (README, docs/profiles.md, Cargo.toml, contributors) — profiles, licence, maturity, cnsa2 mapping.
39. CMVP certificate #5596 — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596 — AWS-LC 4 (static), 2026-11-19, ML-KEM and ML-DSA approved.
40. authentik PRs — https://github.com/goauthentik/authentik/pull/26368, https://github.com/goauthentik/authentik/pull/26380, https://github.com/goauthentik/authentik/pull/28521; `internal/utils/tls.go` — outpost hybrid KEX, ML-DSA certs, 2026.11 notes.
41. authentik blog (2026-11-03) — https://goauthentik.io/blog/2026-11-03-how-authentik-is-handling-post-quantum-cryptography/ — OIDC ML-DSA, WebAuthn, FIPS, RFC 9964.
42. IBM Adaptive Proxy config — https://ibm-client-engineering.github.io/solution-journal-quantum-safe/src/qsr/adaptive_proxy/02_configuration.html — nginx-based, "IBM Confidential".
43. JerryR7/quantum-safe-proxy — https://github.com/JerryR7/quantum-safe-proxy — MIT sidecar.
44. Cloudflare automatic key exchange — https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/ — scan, predict, staged rollout.
45. Envoy `common.proto` — https://github.com/envoyproxy/envoy/blob/main/api/envoy/extensions/transport_sockets/tls/v3/common.proto — `CompliancePolicy { FIPS_202205 }`.
46. Fedora crypto-policies — https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/tree/master/policies — policies, `TEST-PQ`/`NO-PQ` modules.
47. draft-becker-cnsa2-tls-profile-06 — https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-tls-profile-06 — ML-KEM-1024 and ML-DSA-87 only; ISE, Informational, updated 2026-11-18.
48. RFC 9001 — https://www.rfc-editor.org/rfc/rfc9001.html — Initial packets use AEAD_AES_128_GCM.
49. rpxy README — https://github.com/junkurihara/rust-rpxy — rustls/aws-lc-rs, quinn/h3, rustls-acme, PQ default, h3 experimental.
50. Mozilla blog (2026-12-03) — https://blog.mozilla.org/en/mozilla/post-quantum-transition/ — P-384 fallback, no public PQ CAs.
51. EC CRA reporting — https://digital-strategy.ec.europa.eu/en/policies/cra-reporting — reporting from 2026-09-11, SRP, steward reporting from 2027-12-11.
52. EC CRA and open source — https://digital-strategy.ec.europa.eu/en/policies/cra-open-source — monetisation, stewards, no fines.
53. EC Cyber Resilience Act page — https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act — key dates; guidance links.
54. Commission guidance C(2026) 6013 (OJ C, 2026-11-17) — https://ec.europa.eu/newsroom/dae/redirection/document/131455 (EUR-Lex: https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=OJ:C_202606013) — ¶¶47, 51–57, 137, 210.
55. GitHub repository API for rustls — https://api.github.com/repos/rustls/rustls — `license.spdx_id: NOASSERTION`.
56. Local test harness (this session; not published) — Pingora 0.9.1 × {openssl, boringssl, rustls}, Go 1.26 and OpenSSL 3.6.5 probes — the §1.2 table.
57. open-quantum-safe/oqs-demos — https://github.com/open-quantum-safe/oqs-demos — "PARTIALLY SUPPORTED".

### Re-verification of the 8 most load-bearing claims

| # | Claim | Result | Primary source |
|---|---|---|---|
| 1 | Pingora rustls installs ring and has no PQ | Confirmed by code and by test (X25519MLKEM768-only client gets alert 40) | [11], [56] |
| 2 | Pingora-BoringSSL connector hard-codes a classical curve list; listener is PQ | Confirmed by code at tag 0.9.1 and by test | [9], [19], [56] |
| 3 | Pingora-OpenSSL vendors OpenSSL 3.6.3, whose default list puts X25519MLKEM768 first and has no SecP384r1MLKEM1024 or MLKEM1024 | Confirmed (Cargo.lock, binary string, t1_lib.c, test) | [13], [22], [23], [56] |
| 4 | #1158, #955, #630, #726, #887 open with no maintainer reply | Confirmed via GitHub API on 2026-12-04 | [1]–[6] |
| 5 | rustls license is Apache-2.0 OR ISC OR MIT | Confirmed (LICENSE, Cargo.toml, crates.io) | [24] |
| 6 | BoringSSL deprecated compliance policies on 2026-11-30; `cnsa2_202603` allows ECDSA/RSA signatures | Confirmed (commit message and header) | [20] |
| 7 | crypto-profile: v0.10.3, MIT OR Apache-2.0, `cnsa2` profile, AWS-LC 4 cert #5596 validated 2026-11-19 | Confirmed (repo and CMVP page). The README's licence badge is dual; the GitHub detector shows Apache-2.0 only | [38], [39] |
| 8 | CRA Article 14 applies from 2026-09-11, including to products placed before 2027-12-11; charging for binaries or a paid edition makes you a manufacturer | Confirmed (guidance ¶51–57, ¶210; EC pages) | [54], [51], [53] |
