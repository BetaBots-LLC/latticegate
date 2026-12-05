---
title: "Reverse proxies, gateways and identity-aware proxies: PQC status and the opening for a PQC-first gateway"
date: 2026-12-04
status: research
dimension: 10-gateway-landscape
access_date: 2026-12-04
---

# Reverse proxies, gateways and identity-aware proxies: PQC status and the opening for a PQC-first gateway

All sources were accessed on 2026-12-04. Release dates come from GitHub release metadata (GitHub REST API) where a page showed no year. The web-search budget for this session ran out partway through. After that, findings came from direct fetches of primary pages and from the GitHub API (release notes, issues and PRs). Gaps are marked **(UNVERIFIED)**.

## Summary

- **Hybrid key exchange is now the default nearly everywhere.** X25519MLKEM768 is standardized in **RFC 10024 (Standards Track, August 2026)** with IANA "Recommended: Y" [4]. It is on by default in nginx and Apache built on OpenSSL 3.5+ [1][2], in Caddy ≥2.10.0 [23], in Traefik 3.4.2+/2.11.26+ [2][9], in Envoy ≥1.40.0 (2026-10-13), FIPS builds included [6][7], in rustls/aws-lc-rs [14] and in Go ≥1.24 [12]. Key exchange is no longer a differentiator for a new gateway.
- **The gap is authentication.** ML-DSA certificates work only in private PKI. Go 1.27 (August 2026) added ML-DSA to `crypto/tls` and `crypto/x509` [11]. rustls 0.23.44 (2026-09-07) turned ML-DSA certificates on by default [13]. Envoy says it supports only RSA and ECDSA server keys [7]. Caddy, Traefik and HAProxy have no shipped ML-DSA certificate support yet [2][3][53]. Chrome will **not** put X.509 PQ certificates into its root store and is backing Merkle Tree Certificates instead [2][39].
- **Identity-aware proxies have barely started on PQ tokens.** authentik 2026.11 (still a release candidate, 2026.11.0-rc1, as of 2026-12-04) is the only one found that signs *and* verifies ML-DSA tokens in its proxy outpost [41]. Keycloak has no released ML-DSA token signing [45]. Envoy `jwt_authn` cannot verify ML-DSA; an issue and PR were opened on 2026-12-04 [47]. oauth2-proxy builds with Go 1.26 against go-oidc v3.21.0, so it cannot verify RFC 9964 tokens [43][44].
- **The policy trigger this week is real and recent.** EO 14412 (2026-06-22) sets PQ key establishment for HVAs by 2030-12-31 and signatures by 2031-12-31 [64]. An ONCD/NSA/CISA joint statement came out on 2026-12-02 [65], with an NSA advisory reported the same day [69]. NIST said on 2026-12-03 it will publish a "more aggressive deprecation timeline" [66]. Mozilla says it will "promote the use of the stronger P-384 elliptic curve ahead of X25519 and P-256 where hybrid PQ is unavailable" (an announced plan, not yet shipped behaviour) [68].
- **The most common real-world failure is silent downgrade from explicit config.** Setting `ssl_ecdh_curve`, `CurvePreferences`, `curves` or `ecdh_curves` replaces the PQ-inclusive default [1][9][12]. In Go, a FIPS-only mode plus default groups can panic [50]. Pingora's rustls path installs `ring`, which has no PQ support at all [17][19].
- **Observability is the clearest open opportunity.** Caddy does not expose the negotiated group; the issue and PR are open [25]. Pingora does not either; that issue is open [18]. Traefik merged a "warn when no PQ curve is set" change on 2026-12-04 [53]. CycloneDX 1.7 (October 2025) added `tlsGroups` and `tlsSignatureSchemes` fields for CBOM [54].
- **Scanners have caught up on key exchange.** sslyze 7.0.0 (2026-11-29) added `--supported_groups` [57]. testssl.sh 3.2.x detects ML-KEM groups [56]. pqcscan scans TLS and SSH [58]. None of these produce CBOM natively (UNVERIFIED for pqcscan's JSON schema).
- **Cost:** hybrid key exchange adds about 1.1–1.2 kB each way and about 4% to Chrome handshake time [31]. ML-DSA-44 everywhere adds about 15 kB, and handshakes slow sharply beyond about 10 kB, because of the TCP initial congestion window and because some middleboxes break on chains over 10 kB [31]. QUIC's 3× anti-amplification limit makes large chains worse [62].
- **Recommended architecture:** build in Rust on rustls with a pluggable `CryptoProvider` (aws-lc-rs by default, the project's own provider as an option) and hyper/tokio. Pingora is a later option once its rustls path matures (it is still "experimental" [16]). In parallel, ship thin adapters (a Caddy module, Envoy ext_authz, nginx via ngx-rust) so existing deployments can take up the token, PKI and telemetry pieces without switching proxies.
- **Order of work:** library, then a `doctor`/scan CLI that emits CBOM, then auth middleware (ML-DSA JWT/JWKS), then the gateway. Gateway v0 = TLS termination with PQ policy profiles, negotiated-algorithm telemetry, ML-DSA token verification and translation at the edge, and an automatic private ML-DSA CA for upstream mTLS.

---

## 1. PQC support in reverse proxies and TLS terminators (as of 2026-12-04)

### 1.1 Status matrix

| Proxy | Latest release (date) | Hybrid KEX | Default? | Config syntax | PQ certificates (ML-DSA) | Notes |
|---|---|---|---|---|---|---|
| **nginx** | 1.31.10 / 1.30.8 (2026-11-23) | X25519MLKEM768 via OpenSSL 3.5+ | **Yes**, if built on OpenSSL ≥3.5 and `ssl_ecdh_curve` is unset: "NGINX uses the OpenSSL default group list, which starts with X25519MLKEM768" [1] | `ssl_ecdh_curve ?X25519MLKEM768/X25519:secp384r1:prime256v1;` (OpenSSL 3.5 tuple syntax) [1] | "Supported when compiled with OpenSSL 3.5+" per Cloudflare [2]. The nginx blog itself never mentions ML-DSA [1] | Variable `$ssl_curve` (since nginx 1.21.5, OpenSSL ≥3.0) reports the negotiated group [70]; the PQC blog [1] does not mention it. Distros **without** OpenSSL 3.5: Debian 12, Ubuntu 22.04/24.04, RHEL 10.0 (3.2.x); RHEL 9.8+ needs `update-crypto-policies --set DEFAULT:PQ` [1] |
| **Apache httpd 2.4** | (UNVERIFIED latest; docs reference 2.4.64) | Through OpenSSL | Inherits OpenSSL 3.5 defaults (per secondary sources only) | `SSLOpenSSLConfCmd` passes `SSL_CONF_cmd` names through; the docs show no Groups example and never mention PQ [10] | Multiple `SSLCertificateFile` entries for different algorithms; docs name only RSA/DSA/ECC [10] | No first-party PQ documentation found |
| **HAProxy** | Community 3.3+ / Enterprise 3.2+ | X25519MLKEM768, SecP256r1MLKEM768; SecP384r1MLKEM1024 needs Enterprise 3.4r1+ or Community 3.2+ performance packages with AWS-LC 4.0+ [3] | No; set explicitly | `ssl-default-bind-curves X25519MLKEM768:SecP256r1MLKEM768:X25519:P-384:P-256`; CNSA profile: `ssl-default-bind-curves SecP384r1MLKEM1024` [3] | "Support in certificate authorities and TLS stacks is coming" [3] | PQ curves are available "only" in HAProxy-built AWS-LC packages; check `haproxy -vv` [3]. The post was updated 2026-12-03 to cite the NSA advisory [3] |
| **Caddy** | v2.11.9 (2026-11-05) | X25519MLKEM768 | **Yes** since v2.10.0 (2025-04-18): "supports the standardized `x25519mlkem768` cryptographic group by default" [23] | `curves` in the `tls` directive. v2.11.8 rejects unknown curve names instead of ignoring them [23]. SecP256r1MLKEM768/SecP384r1MLKEM1024 names were requested 2026-12-03 (#8496, open) [25] | "Blocked on Go crypto/mldsa" [2]. Go 1.27 now ships it [11], but no Caddy release mentions ML-DSA [23] | Release builds use Go 1.27 (v2.11.8) [23]. The negotiated curve is **not** exposed in logs or placeholders (#8065/#8407 open) [25] |
| **Traefik** | v3.8.0 (2026-11-23) | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | **Yes** (Go defaults): "Unless a specific curve is required, do not set `curvePreferences`" [9] | `curvePreferences`. Setting it "replaces these defaults". Traefik "logs a warning" if no PQ group is listed [9]. MLKEM1024 is opt-in [9] | PR #14102 (ML-DSA certificates via Go 1.27.3) is **open** [53] | PR #14453 "warn when none is set" merged 2026-12-04 [53] |
| **Envoy** | v1.40.0 (2026-10-13; year inferred from PR #47225 merge on 2026-09-17 [8]) | X25519MLKEM768 | **Yes**: "added to the default ECDH curves for upstream and downstream TLS", FIPS builds included; revert with `envoy.reloadable_features.pqc_default_ecdh_curves` [6][7] | `ecdh_curves` in `TlsParameters`; non-FIPS default `X25519MLKEM768:X25519:P-256` [8] | **No**: "Currently only two kinds of key type are supported, RSA or ECDSA" [7] | 1.40 also removed AWS-LC as a selectable SSL library and declared HTTP/3 stable [6]. Consul 2.1 observed negotiation on Envoy 1.37.6/1.38.4/1.39.1 [5] |
| **Pingora** (Cloudflare) | 0.9.1 (2026-11-03), Apache-2.0 [16] | Depends on backend: OpenSSL, BoringSSL, s2n-tls, or rustls ("experimental") [16] | **No on rustls**: `pingora-rustls` installs `ring` as the default `CryptoProvider` [19], and `ring` "does not implement post-quantum key exchange" [17]. OpenSSL/BoringSSL builds inherit library defaults (UNVERIFIED) | PR #1158 (opened 2026-12-04, open) adds `set_crypto_provider` and `set_protocol_versions` [17] | None | Negotiated group not in `SslDigest` (#955 open) [18]. Upstream TLS never resumes sessions (#1114 open) [16] |
| **River** (Prossimo, on Pingora) | v0.5.0 (2024-08-30) | (inherits Pingora) | n/a | n/a | n/a | "no expectation of stability"; last commit 2024-09-06, so effectively dormant [20] |
| **rpxy** (Rust) | 0.14.1 (2026-11-20), MIT | X25519MLKEM768 for TLS and QUIC | **Yes** since 0.9.4 (2024-12-12). 0.13.3 moved to rustls's `prefer-post-quantum` [21] | — | "Blocked on Rust PQ signature support" [2] (may be stale now that rustls 0.23.44 has ML-DSA) | |
| **Sōzu** (Rust) | 2.3.7 (2026-11-24), AGPL-3.0 | X25519MLKEM768 "first-preference" since 2.0.0 (2026-05-27) [22] | Yes where supported | per-listener `groups_list` [22] | — | Guards against ChaCha silently breaking FIPS builds [22] |
| **OQS demos** | — | via oqs-provider | n/a | — | via oqs-provider | nginx and httpd demos "Maintained"; **HAProxy "Unmaintained"**; no Envoy or Caddy demos; repo is "PARTIALLY SUPPORTED" [28]. The nginx blog says oqs-provider is "experimental and not recommended for production" [1] |

Managed edges for context. Google Cloud load balancers have enabled X25519MLKEM768 by default since October 2026, with opt-out (`DEFERRED`) possible until October 2027, frontend only [60]. AWS ALB/NLB PQ-TLS policies are opt-in (2025-11-21), and logs show classical vs PQ key exchange [61]. Cloudflare reported more than 65% of human traffic as PQ-encrypted in April 2026, with ML-DSA to origins targeted for mid-2026 [32]. It shipped ML-DSA (all three parameter sets) for Authenticated Origin Pulls and Custom Origin Trust Store on 2026-07-29 [33].

> [!warning] Explicit config silently disables PQ
> Every major stack treats an explicit group list as a full replacement. nginx: `ssl_ecdh_curve X25519:prime256v1:secp384r1;` removes the hybrid [1]. Go: setting `CurvePreferences` drops the defaults, and "The order of the list is ignored" [12]. Traefik says outright that setting `curvePreferences` "replaces these defaults" [9]. Consul says an explicit group string "takes precedence over `defaults`" [5], which has the same effect. Hardening guides written before 2025 are now a PQ-downgrade vector. A config linter that detects this is cheap to build and immediately useful.

> [!warning] FIPS mode and X25519
> Tyk found that in strict FIPS mode (`GODEBUG=fips140=only`), Go's default curve list "triggers a runtime panic because Curve25519 is not an approved curve" [50]. Go documents that FIPS-mode `crypto/tls` "will ignore and not negotiate" non-approved mechanisms, and that `only` mode "is not intended to be used in production" [59]. A gateway's FIPS/CNSA profile should therefore use SecP256r1MLKEM768 or SecP384r1MLKEM1024 with P-384, not X25519MLKEM768.

### 1.2 TLS libraries underneath (what each proxy inherits)

- **OpenSSL.** Hybrid groups are on by default from 3.5.0, and ML-DSA is available from 3.5.0 [2]. Current lines: 4.1.1, 4.0.4 and 3.5.10, all released 2026-12-01 [29]. Third-party providers can add TLS groups and TLS signature algorithms through the `TLS-GROUP` and `TLS-SIGALG` capabilities. A provider must supply the IANA name, code point and security bits, plus a KEM flag for KEM groups [30]. **This is the cleanest hook for plugging our own ML-KEM/ML-DSA into nginx, Apache, HAProxy-on-OpenSSL and Kong/APISIX.**
- **BoringSSL** (Envoy, Pingora-boring). Supports X25519MLKEM768 and ML-DSA-44/65/87 [2]. ML-DSA authentication "landed in BoringSSL" in April 2026 [33].
- **AWS-LC.** Supports both KEX and ML-DSA [2]. Envoy dropped it as a selectable library in 1.40 [6].
- **Go `crypto/tls`** (Caddy, Traefik, Pomerium core, oauth2-proxy, Authelia, Tyk, Oathkeeper). CurveIDs include X25519MLKEM768 (4588), SecP256r1MLKEM768 (4587), SecP384r1MLKEM1024 (4589) and MLKEM1024 (514). Since Go 1.26 the default includes all three hybrids [12]. Go 1.27 added ML-DSA SignatureSchemes MLDSA44/65/87 and ML-DSA keys in `crypto/x509` [11]. **There is no hook for a custom key exchange.** Signing can be delegated through `crypto.Signer`/`crypto.MessageSigner` (so HSMs and KMS work) [12].
- **rustls.** 0.23.48 (2026-12-03): "The aws-lc-rs provider now prefers `X25519MLKEM768` key exchange regardless of crate features", P-384 is now preferred over X25519/P-256 among classical groups, and `ring::default_provider()` is **deprecated** "because *ring* does not support post-quantum algorithms" [14]. ML-DSA certificates are on by default in aws-lc-rs since 0.23.44: they are "not supported in the public web PKI, but … can be used with private certificate hierarchies" [13]. `CryptoProvider` is a struct of `cipher_suites`, `kx_groups`, `signature_verification_algorithms`, `secure_random` and `key_provider`. The `custom-provider` feature "prevents implicit use of a built-in provider" [15].

---

## 2. Identity-aware proxies and auth gateways

| Product | PQ TLS (KEX) | Verifies ML-DSA tokens? | Issues ML-DSA tokens? | Evidence / roadmap |
|---|---|---|---|---|
| **authentik** 2026.11 (RC) | "Add X25519MLKEM768" (internal utils); hybrid KEX for outpost TLS | **Yes**: "outposts/proxy: verify ML-DSA signed tokens"; "sources/oauth: verify ML-DSA signed tokens" | **Yes**: "providers/oauth2: sign tokens with ML-DSA keys". ML-DSA key generation is "unavailable when FIPS mode is enabled" | [41] |
| **Keycloak** 26.8.2 | Waits for the JDK (JEP 527); will ship behind a feature flag (#43691) | No | **No**: "You cannot sign tokens with ML-DSA in any released Keycloak yet". Key provider merged to `main` 2026-11-16, keystore loading 2026-12-02. Token PR #50358 still open | [45][46]. #55815 (opened 2026-12-04) asks for an opt-in path plus a PQC-only pilot [46] |
| **oauth2-proxy** v7.15.6 | Go default (hybrid), if it terminates TLS | **No**: `go.mod` pins `go 1.26.0` and `go-oidc/v3 v3.21.0` [44]. go-oidc added ML-DSA in v3.22.0 (merged 2026-12-03), gated to Go 1.27 [43]. go-jose's ML-DSA "require[s] Go 1.27 or later" [42] | No | Ships as soon as it bumps to Go 1.27 and go-oidc 3.22 |
| **Pomerium** v0.34.2 | Envoy-based. PR to "prefer X25519MLKEM768, then MLKEM1024" plus 0.34 backport were opened and closed unmerged 2026-12-03. #7130 (ECDH curves + P-384 certificates) is open | (UNVERIFIED) | #7120 (open): derived certificates switch to ML-DSA | [48] |
| **Authelia** v4.39.28 | Go default; issue says "Go 1.26 provides passive PQC TLS key exchange" | No ("no ML-DSA path") | No | #12439 closed 2026-07-04 as completed (documentation scope) [49] |
| **Ory Oathkeeper** v26.2.0 (2026-03-20) | Go default (UNVERIFIED toolchain) | No evidence found (no PQ issues in repo) | n/a | GitHub API search, 2026-12-04 |
| **Envoy ext_authz / jwt_authn** | Yes (≥1.40) | **No**: `jwt_authn` "verifies no post-quantum signature", so deployments today must move token checks "into an `ext_authz` service". Issue and PR to add RFC 9964 AKP keys opened 2026-12-04 | n/a | [47] |
| **Kong** 3.9.5 (OSS) | OpenSSL bumped to 3.5.8 (backport merged 2026-09-24) [51]. No `ecdh_curve` override found in conf constants, so nginx/OpenSSL defaults probably apply (medium confidence) | No evidence found | n/a | [51] |
| **Apache APISIX** 3.21.0 | apisix-runtime 1.4.0 (merged 2026-10-26) moves to OpenSSL 3.5.9 and nginx 1.31.1 [52]. Example config sets only protocols and ciphers | No evidence found | n/a | [52] |
| **Tyk** v5.13.5 | PR #8860 (open): scope `CurvePreferences` to FIPS builds and "support NIST post-quantum hybrids" | No evidence found | n/a | [50] |

**Standards these gateways would need:**
- **RFC 9964** (May 2026, Proposed Standard): ML-DSA for JOSE/COSE, which introduces `kty: "AKP"` and `alg` values `ML-DSA-44/65/87` [38][47].
- **RFC 9881** (October 2025, Proposed Standard): "Algorithm Identifiers for the Module-Lattice-Based Digital Signature Algorithm (ML-DSA)" in X.509 [37]. Verified against the RFC Editor page.
- **draft-ietf-tls-mldsa-06**: SignatureSchemes 0x0904/0x0905/0x0906, in the RFC Editor queue with "blocked: Stream Hold" status, intended Informational, last updated 2026-11-24 [36].

> [!warning] Token size
> An ML-DSA-65 signature is 3,309 bytes (public key 1,952 bytes), against 64 for ES256. The sizes match the FIPS 204 parameter table as reproduced in RFC 9881 [37]. A JWT carrying one, as a cookie or `Authorization` header, approaches the common 4 KB cookie and 8 KB header limits. Edge **token translation** (verify an ML-DSA token at the gateway, forward a compact internal credential) is a real product need, not a convenience.

---

## 3. Why Caddy beat nginx on ergonomics, and the PQC equivalent

**What Caddy promised, in its own words [26]:**
- HTTPS by default: certificates are obtained and renewed automatically, and "By default, HTTP requests will be redirected to HTTPS."
- A statically compiled single binary with no external libraries, "not even libc".
- A native JSON config, a "human-friendly" Caddyfile, and adapters for YAML, TOML and nginx config, plus a live admin API.
- A module system in which plugins compile in as native code.
- Memory safety.
- Secure TLS defaults "without any additional configuration".
- Automatic OCSP stapling, on-demand TLS, and an internal CA with trust-store install.

**Caddy's stance on PQ was also distinctive.** For PQ, Caddy dropped support for older Go versions: "The privacy and security benefits added in new Go versions (such as post-quantum cryptography) are worth making available to everyone as soon as possible" [23].

**nginx's response shows the moat is shrinking.** nginx shipped native ACME as a **Rust** dynamic module (`ngx_http_acme_module`, 2025-08-12) built on the NGINX-Rust SDK [27]. Hybrid KEX is likewise a default everywhere now (§1). Caddy-style "automatic HTTPS" alone is no longer enough to win users.

**The PQC "it just works" promise** for a new gateway, mapped to evidence of unmet demand:

| Promise | Why it is open today |
|---|---|
| **Automatic hybrid TLS that cannot be accidentally disabled.** Profiles instead of curve lists; the config linter refuses classical-only lists unless explicitly overridden | Explicit lists silently drop PQ in nginx, Go, Traefik and Consul [1][9][12][5]. Traefik added a warning only today [53] |
| **Named policy profiles.** `compat` (X25519MLKEM768 first, P-384 fallback per Mozilla [68]); `cnsa2` (SecP384r1MLKEM1024 only, TLS 1.3 only, as in HAProxy Option B [3]); `fips` (no X25519 [50]); `pq-only` (refuse classical; the UTA draft allows an `insufficient_security` alert [40]) | Each proxy has different names and syntax today [1][3][9] |
| **Telemetry of negotiated algorithms.** Per-connection group and signature scheme in access logs, Prometheus counters for classical fallback by client/ASN, and a CBOM export | Not exposed by Caddy [25] or Pingora [18]. AWS logs it [61]. The UTA draft says a client "may log this event for diagnostic purposes, security auditing, or reporting" when PQC is unavailable (permissive, not a requirement) [40] |
| **Automatic PQ to upstreams.** Probe origins, predict key share, roll out gradually, as Cloudflare does: scan every ~24 h, roll out 1%→100%, roll back on HRR or failure spikes [34] | No OSS proxy does this. Google and AWS LBs protect the frontend only [60][61]. HAProxy notes that backends "stay classical" [3] |
| **Automatic private ML-DSA PKI for mTLS to upstreams** (Caddy's internal CA, made PQ) | rustls [13], Go 1.27 [11], BoringSSL and OpenSSL 3.5 now support ML-DSA in private PKI. Cloudflare uses ML-DSA to origins [33]. Pomerium is moving derived certificates to ML-DSA [48] |
| **Automatic PQ token verification and translation.** Verify RFC 9964 tokens, publish AKP JWKS, mint compact internal tokens | Most identity-aware proxies cannot verify ML-DSA (§2) |
| **Crypto-agility built in.** Algorithms come from a provider registry; swapping one needs no rebuild | NIST CSWP 39 (2025-12-19) was superseded by CSWP 39upd1 on 2026-06-29 [55]. NIST promises a "more aggressive deprecation timeline" [66] |

---

## 4. Architecture options for a PQC-first gateway

| Option | PQ today | Custom crypto provider? | Maturity | License | Verdict |
|---|---|---|---|---|---|
| **rustls + hyper/tokio (own proxy core)** | aws-lc-rs: hybrid preferred by default, ML-DSA certificates on, ML-KEM-1024 since 0.23.37 [14] | **Yes**, first-class: `CryptoProvider { kx_groups, signature_verification_algorithms, key_provider, … }` [15]. FIPS through aws-lc-rs `fips` feature, which "covers only the cryptographic parts of FIPS approval" [15] | rustls is mature (0.23.48, 2026-12-03). Proxy logic must be written | rustls license is not verified this session (GitHub reports NOASSERTION) | **Recommended for v0.** Full control of telemetry, profiles and providers |
| **Pingora** | Only with OpenSSL/BoringSSL backends. The rustls path defaults to `ring` (no PQ) [19], and per-listener provider selection is an open PR [17] | Via rustls once #1158 lands; via OpenSSL providers otherwise | 0.9.x; rustls "experimental"; negotiated group not exposed [18]; upstream resumption missing (#1114) [16]. River is dormant [20] | Apache-2.0 [16] | **Strong v1 candidate** (load balancing, caching, connection pooling). Contributing #955/#1158-style patches upstream is a good-citizen path |
| **Caddy modules (Go)** | Hybrid by default. ML-DSA possible with Go 1.27 [11] but not exposed in Caddy yet | **No custom KEX**: Go selects only built-in CurveIDs [12]. Signing via `crypto.Signer` (HSM/KMS) [12]. Modules can add issuers (`tls.issuance`), handlers and authenticators (UNVERIFIED in docs; search results only) | Very mature, huge user base (about 80k GitHub stars per API) | Apache-2.0 | **Best distribution adapter.** Ship `caddy-pqauth` (ML-DSA JWT verify/translate, AKP JWKS, telemetry handler, internal ML-DSA issuer). Do not try to replace the TLS stack |
| **nginx modules** | OpenSSL 3.5 defaults [1] | **Yes, through OpenSSL providers** (`TLS-GROUP` / `TLS-SIGALG`) [30]. Modules can be written in Rust via the NGINX-Rust SDK [27] | Very mature | BSD-2-Clause (GitHub API) | Ship an OpenSSL provider (for audited-implementation reach) plus an ngx-rust `auth_pq_jwt` module as adapters |
| **Envoy filter / ext_authz** | Default hybrid [6]. No ML-DSA certificates [7]. jwt_authn has no ML-DSA [47] | BoringSSL only; no provider plug-in | Very mature | Apache-2.0 (UNVERIFIED this session) | Ship an **ext_authz** gRPC service (the path [47] itself names) that verifies and translates PQ tokens |

**Recommendation.** The core gateway should be Rust on rustls with a dual-provider design: **aws-lc-rs as the default** (FIPS-capable) and the **project's own audited ML-KEM/ML-DSA as a selectable `CryptoProvider`**. The latter is positioned as the reference/audited path, *not* the FIPS path, until it has a CMVP certificate.

Go's FIPS module status illustrates how long CMVP takes. v1.0.0 holds CMVP #5247. v1.26.0, which "Implemented ML-DSA", holds CMVP #5581 [59].

Contribute upstream to Pingora (#955 telemetry, #1158 provider) so that a Pingora-based v1 becomes an option without forking.

---

## 5. Crypto-agility and inventory tooling to interoperate with

- **CycloneDX CBOM.**
  - CycloneDX 1.7 (October 2025, ECMA-424 2nd ed.) has `cryptoProperties.assetType` ∈ {`algorithm`, `certificate`, `protocol`, `related-crypto-material`}.
  - `algorithmProperties` includes `primitive` (with `kem`, `key-agree`, `signature`, `combiner`), `parameterSetIdentifier` and `nistQuantumSecurityLevel`.
  - `protocolProperties.type` includes `tls`, `dtls`, `quic` and `ssh`.
  - **New in 1.7:** `cipherSuite.tlsGroups` and `cipherSuite.tlsSignatureSchemes`. In 1.6, `cipherSuite` had only `name`, `algorithms` and `identifiers` [54], so a gateway can now emit a standards-conformant record of negotiated groups and schemes.
  - The CBOM page links its purpose to the National Security Memorandum on PQC [54].
- **NIST.** CSWP 39 *Considerations for Achieving Cryptographic Agility* (final 2025-12-19, withdrawn and superseded by CSWP 39upd1 on 2026-06-29) [55]. The NCCoE SP 1800-38 pages returned 403/404 to automated fetch (**UNVERIFIED** current status of 1800-38B "cryptographic discovery").
- **Scanners:**

| Tool | Version (date) | PQ detection | License |
|---|---|---|---|
| sslyze | 7.0.0 (2026-11-29) | New `--supported_groups` "tests the server's support for Post-Quantum/hybrid key exchange groups such as `X25519MLKEM768`" [57] | AGPL-3.0 |
| testssl.sh | 3.2.5 (2026-11-04); 3.3dev snapshot 2611 | 3.2 line added SecP256r1MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024. The 3.3dev line adds LibreSSL 4.3.0 X25519MLKEM768 and draft MLKEM512 hybrid [56] | GPL-2.0 |
| pqcscan (Anvil) | 0.8.0 (2025-11-08) | Active TLS and SSH scans; JSON results plus HTML/CSV/JSON/XML reports [58] | BSD-2-Clause |
| `openssl s_client -groups X25519MLKEM768` | OpenSSL ≥3.5 | `Negotiated TLS1.3 group: X25519MLKEM768` [1] | Apache-2.0 |
| tldr.fail test script | — | Detects servers that fail on split ClientHello [35] | — |

No ML-DSA *certificate* detection was documented for these scanners (UNVERIFIED). The gateway CLI should (a) ingest sslyze and testssl JSON, (b) emit CycloneDX 1.7 CBOM, and (c) lint proxy configs (nginx/Apache/HAProxy/Caddy/Traefik/Envoy) for PQ-dropping curve lists.

---

## 6. Operational concerns

| Concern | Data |
|---|---|
| **Key share sizes** | Client share for X25519MLKEM768 is 1,216 B and server share 1,120 B. SecP256r1MLKEM768: 1,249/1,153 B. SecP384r1MLKEM1024: 1,665/1,665 B [4] |
| **Handshake overhead (KEX)** | About +1.1 kB server→client and +1.2 kB client→server. Chrome reports about **+4% TLS handshake time**. ML-KEM is often faster than X25519 on CPU [31]. Envoy: "adds approximately 1 KB … may increase the number of packets" [7]. HAProxy: "slight CPU penalty" but no numbers given [3] |
| **ClientHello fragmentation** | Servers and middleboxes that assume a single-packet ClientHello break. tldr.fail lists Envoy (config fix), Vercel, Zscaler, Palo Alto (patched 2025-03-27), Broadcom ProxySG, Apache Traffic Server (patched 2025-06-25), and Ingress-NGINX TLS passthrough (unpatched) [35]. Cloudflare measured that sending PQ key shares up front to origins would break **0.05%** of connections, which is why its default uses HRR or prediction [31][34] |
| **HRR vs. up-front key share** | UTA draft: up-front saves a round trip but can fragment; HRR adds latency; DNS key-share hints are a third option; "clients should avoid duplicating PQC KEM public key shares" (§4.1) [40]. Cloudflare's origin pulls predict the key share per origin by scanning [34] |
| **PQ certificates** | Replacing all signatures with ML-DSA-44 adds about **15 kB**. 9 kB extra slows the handshake about **15%**. Performance falls off a cliff at 10 kB (initial congestion window). Median chain today is 3.2 kB compressed. Some clients and middleboxes fail on chains over 10 kB. For QUIC, ML-DSA-44 "would more than double" lifetime bytes on most connections [31]. A 2026 study found SLH-DSA in the leaf raises latency "by orders of magnitude" and recommends ML-DSA leaves with SLH-DSA higher in the chain [63] |
| **HTTP/3 / QUIC** | Servers must limit data to unvalidated addresses to "three times the amount of data received" [62]. Large ML-DSA chains therefore cost extra round trips unless the client's Initial is large or Retry/address validation is used. Envoy declared HTTP/3 stable in 1.40 [6]. Firefox enables PQ over QUIC from 135 [2]. rpxy does PQ on QUIC [21] |
| **Session resumption** | Resumption skips sending the certificate chain, which amortizes ML-DSA cost. Cloudflare notes connection pooling makes drop-in PQ signatures "more palatable" [33]. Pingora's upstream connector "never resumes sessions" (#1114 open) [16]. HAProxy's sample PQ config sets `no-tls-tickets` [3]. TLS 1.3 `psk_dhe_ke` resumption performs a fresh (hybrid) key exchange; `psk_ke` does not: in `psk_ke` "the server MUST NOT supply a key_share value" (RFC 8446 §4.2.9, verified). Gateways should prefer `psk_dhe_ke` |
| **Pure ML-KEM / PQ-only** | Go 1.27 supports pure `MLKEM1024`, enabled "by adding it to `Config.CurvePreferences`" [11]; Traefik's docs add that it "is not enabled by default, and is only offered when listed" [9]. Traefik's PQ-only sample configs "refuse clients that lack hybrid support" [9] |

> [!warning] Web PKI timing
> Do not promise publicly trusted ML-DSA certificates in v0. Chrome "is not planning to add standard X.509 post-quantum certificates to the public Chrome Root Store" [2]. Mozilla says no publicly trusted PQ CAs exist yet, and its own PQ authentication covers private PKI only [68]. MTC is at draft-09 (2026-12-02) [39]. Cloudflare targets visitor-facing PQ authentication via MTC for mid-2027 [32].

---

## 7. Staged roadmap recommendation

**What already exists, so don't rebuild it:** hybrid KEX defaults (all major proxies), scanners (sslyze, testssl.sh), PQ at managed edges.

**What is missing:**
- ML-DSA token verification at the edge.
- Negotiated-algorithm telemetry plus CBOM.
- Profiles that resist misconfiguration.
- Automatic upstream PQ (key share prediction plus private ML-DSA PKI).
- An auditable, side-channel-reviewed implementation pluggable into rustls and OpenSSL.

| Stage | Deliverable | Credible "done" bar |
|---|---|---|
| **0. Library** | ML-KEM/ML-DSA core plus bindings; a rustls `CryptoProvider` crate; an OpenSSL 3.5+ provider exposing `TLS-GROUP`/`TLS-SIGALG` [30] | KATs/ACVP vectors, constant-time CI, independent audit plan |
| **1. CLI (`doctor`)** | Scan endpoints (wrapping or ingesting sslyze ≥7 / testssl.sh ≥3.2); lint nginx/Apache/HAProxy/Caddy/Traefik/Envoy configs for PQ-dropping group lists and FIPS+X25519 panics; tldr.fail split-ClientHello test; emit **CycloneDX 1.7 CBOM** with `tlsGroups`/`tlsSignatureSchemes` [54]; generate ML-DSA private CA, keys and certificates | Runs in CI. Outputs a pass/fail profile report (compat / cnsa2 / fips / pq-only) |
| **2. Middleware** | ML-DSA JWT/JWKS (RFC 9964 AKP) sign and verify for Node/TS, Go, Rust and Python; adapters as an Envoy **ext_authz** service [47], a **Caddy module**, an nginx `auth_request` target or ngx-rust module [27], and a Kong/APISIX plugin | Interop-tested against authentik 2026.11 [41], go-jose v4.1.9/go-oidc v3.22 [42][43] and Keycloak `main` [45] |
| **3. Gateway v0** | Rust (rustls + hyper/tokio) reverse proxy: hybrid by default, named profiles, per-connection algorithm telemetry (logs, Prometheus, OTel, CBOM), ML-DSA token verification and **translation**, automatic internal ML-DSA CA for upstream mTLS, ACME for classical public certificates, HTTP/2 first | A single binary, a ten-line config, zero-config PQ, `gateway doctor` built in |
| **4. Gateway v1** | Upstream key-share prediction and gradual rollout (Cloudflare model [34]); HTTP/3 with an amplification-aware certificate strategy; hot reload/admin API; optional Pingora backend; MTC when PLANTS stabilizes [39] | Production adopters; published benchmarks against nginx, Caddy and Envoy with the same profiles |

---

## Implications for the project

1. **Don't market "PQ TLS" as the differentiator.** Every incumbent defaults to X25519MLKEM768. Market *assurance*: misconfiguration-proof profiles, telemetry, CBOM, audited implementation and side-channel rigor.
2. **Build the gateway core in Rust on rustls with a pluggable `CryptoProvider`.** aws-lc-rs is the default and FIPS path; the project's own provider is the audited/reference path. Avoid `ring` (deprecated for PQ reasons [14]).
3. **Ship the token layer before the proxy.** RFC 9964 ML-DSA JWT/JWKS verification is missing from Envoy `jwt_authn`, oauth2-proxy, Keycloak releases and others (§2). An ext_authz service plus a Caddy module reaches users this quarter.
4. **Make telemetry first-class.** Log the negotiated group and signature scheme per connection, count classical fallbacks, and export CycloneDX 1.7 CBOM. Upstream the same feature to Caddy (#8065) and Pingora (#955) for goodwill and visibility.
5. **Profiles, not curve lists.** Hard-fail on classical-only lists unless `--allow-classical` is set. The `fips` profile must exclude X25519. The `cnsa2` profile = SecP384r1MLKEM1024 + TLS 1.3 + ML-DSA-87 in private PKI.
6. **Treat the private PKI as the near-term PQ-authentication product.** Automate an internal ML-DSA CA for gateway-to-upstream mTLS, as Caddy's local CA did for HTTPS. Keep the public edge on classical ACME certificates until MTC lands.
7. **Bake in size and latency budgets.** Default to ML-DSA-44 leaves, keep chains short, and enable certificate compression and `psk_dhe_ke` resumption. Warn when a chain exceeds 10 kB or would break QUIC amplification limits.
8. **Publish a reproducible benchmark and compatibility suite** (handshake bytes, RTTs, CPU, split-ClientHello, HRR rate) against nginx, Caddy, Envoy, HAProxy and Traefik under identical profiles. That is the credibility artifact.
9. **License as Apache-2.0** to match Caddy, Pingora and Envoy and allow embedding. Avoid AGPL, which Sōzu and sslyze use, for the core.

## Open questions

1. What exactly does the NSA advisory of 2026-12-01/02 require for TLS and hybrid? Its formal title is **(UNVERIFIED)**: the PDF filename is `CSA_Immediate_Actions_Push_Toward_PQC.PDF`, and the identifier "PP-26-4956" does not appear in the cited CyberScoop article, so that number is **(UNVERIFIED)**. CyberScoop reports the asks as: inventory public-key algorithms, modernize PKI, triage unpatchable equipment, and move TLS services to TLS 1.3 with approved profiles [69]. HAProxy's 2026-12-03 update says the advisory asks for an inventory of non-CNSA curves (including P-256 and X25519) and points to RFC 10024 for hybrid key exchange [3]. nsa.gov and media.defense.gov returned 403, so the primary text is **UNVERIFIED**.
2. When will NIST publish the "revised and more aggressive deprecation timeline" [66]? Will it change the IR 8547 2030/2035 dates or the status of X25519 and P-256?
3. Will the IETF TLS WG ever move X25519MLKEM768 to a "pure" ML-KEM default for CNSA, and when will draft-ietf-tls-mldsa clear its "Stream Hold" [36]?
4. Does Pingora's BoringSSL or OpenSSL backend offer X25519MLKEM768 by default today? Not verified, and the answer decides whether a Pingora v1 needs patches.
5. Will Caddy expose ML-DSA certificates and the negotiated curve (#8065/#8407), and accept SecP*MLKEM names (#8496)? If yes, the Caddy-module strategy gets easier.
6. What CMVP path exists for a new ML-KEM/ML-DSA implementation, and how long would it take? Is the "audited reference provider + aws-lc-rs FIPS provider" split acceptable to federal adopters?

## Sources

1. NGINX blog, "Post-Quantum Cryptography (PQC) support in NGINX" (2025-12-03, updated 2026-12-04): https://blog.nginx.org/blog/pqc-nginx. Supports OpenSSL 3.5 defaults, `ssl_ecdh_curve` syntax, distro gaps, NSA 2026-12-02 update.
2. Cloudflare Docs, "PQC support" matrix: https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/index.md. Supports per-library and per-server KEX/ML-DSA status and Chrome root store stance.
3. HAProxy blog, "How to enable post-quantum cryptography and TLS termination with HAProxy" (updated 2026-12-03): https://cdn.haproxy.com/blog/how-to-enable-post-quantum-cryptography-and-tls-termination-with-haproxy. Supports versions, AWS-LC requirement, curve lines, CNSA option, ML-DSA status.
4. RFC 10024, PQ/T Hybrid Key Agreement for TLS 1.3 (August 2026): https://www.rfc-editor.org/rfc/rfc10024.html. Supports codepoints, Recommended flags, share sizes.
5. HashiCorp Consul, "Configure post-quantum TLS": https://developer.hashicorp.com/consul/docs/secure/encryption/post-quantum. Supports Envoy versions observed, explicit-list caveats.
6. Envoy v1.40.0 release notes: https://github.com/envoyproxy/envoy/releases/tag/v1.40.0. Supports default X25519MLKEM768, AWS-LC removal, HTTP/3 stable.
7. Envoy TLS architecture docs: https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/security/ssl. Supports PQ default, ~1 KB overhead, RSA/ECDSA-only keys, FIPS notes.
8. Envoy PR #47225 (merged 2026-09-17): https://github.com/envoyproxy/envoy/pull/47225. Supports default curve string and release-year inference.
9. Traefik TLS options reference: https://doc.traefik.io/traefik/master/reference/routing-configuration/http/tls/tls-options/. Supports Go defaults including hybrids, replacement semantics, warning.
10. Apache httpd 2.4 mod_ssl docs: https://httpd.apache.org/docs/2.4/mod/mod_ssl.html. Supports `SSLOpenSSLConfCmd` and the absence of PQ docs.
11. Go 1.27 release notes: https://go.dev/doc/go1.27. Supports crypto/mldsa, ML-DSA in TLS/X.509, MLKEM1024, GODEBUG.
12. Go `crypto/tls` package docs (go1.27.4): https://pkg.go.dev/crypto/tls. Supports CurveIDs, CurvePreferences semantics, no custom KEX hook, crypto.Signer.
13. rustls 0.23.44 release (2026-09-07): https://github.com/rustls/rustls/releases/tag/v/0.23.44. Supports ML-DSA certificates on by default (private PKI).
14. rustls 0.23.48 release (2026-12-03): https://github.com/rustls/rustls/releases/tag/v/0.23.48. Supports PQ preferred regardless of features, P-384 reprioritization, ring deprecation, ML-KEM-1024 (0.23.37).
15. rustls `CryptoProvider` docs: https://docs.rs/rustls/latest/rustls/crypto/struct.CryptoProvider.html. Supports provider fields, custom-provider feature, FIPS caveat.
16. cloudflare/pingora repository (and issue #1114): https://github.com/cloudflare/pingora. Supports Apache-2.0, TLS backends, rustls experimental, MSRV; 0.9.1 via GitHub API.
17. Pingora PR #1158 (opened 2026-12-04): https://github.com/cloudflare/pingora/pull/1158. Supports ring default lacking PQ and the opt-in provider setter.
18. Pingora issue #955: https://github.com/cloudflare/pingora/issues/955. Supports the gap that the negotiated kx group is not exposed.
19. pingora-rustls source `lib.rs`: https://github.com/cloudflare/pingora/blob/main/pingora-rustls/src/lib.rs. Supports `install_default(rustls::crypto::ring::default_provider())`.
20. memorysafety/river repository: https://github.com/memorysafety/river. Supports v0.5.0, "no expectation of stability", last commit 2024-09-06.
21. rust-rpxy releases: https://github.com/junkurihara/rust-rpxy/releases. Supports PQ default since 0.9.4 and the switch to rustls prefer-post-quantum.
22. Sōzu releases (2.0.0, 2026-05-27): https://github.com/sozu-proxy/sozu/releases. Supports X25519MLKEM768 first preference and FIPS guard.
23. Caddy releases (v2.10.0 to v2.11.9): https://github.com/caddyserver/caddy/releases. Supports PQ default, Go policy, curve validation, Go 1.27 builds.
24. Caddy issue #8494 (closed 2026-12-03): https://github.com/caddyserver/caddy/issues/8494. Supports maintainer confirmation that the default includes X25519MLKEM768.
25. Caddy issues #8065, #8496 and PR #8407: https://github.com/caddyserver/caddy/issues/8065. Supports missing negotiated-curve telemetry and missing SecP*MLKEM names.
26. Caddy features page: https://caddyserver.com/features. Supports Caddy's self-described ergonomics and defaults.
27. NGINX blog, native ACME (2025-08-12): https://blog.nginx.org/blog/native-support-for-acme-protocol. Supports the Rust `ngx_http_acme_module` and NGINX-Rust SDK.
28. open-quantum-safe/oqs-demos: https://github.com/open-quantum-safe/oqs-demos. Supports demo maintenance status.
29. OpenSSL releases: https://github.com/openssl/openssl/releases. Supports 4.1.1/4.0.4/3.5.10 (2026-12-01).
30. OpenSSL provider-base(7): https://docs.openssl.org/3.5/man7/provider-base/. Supports TLS-GROUP / TLS-SIGALG capability requirements.
31. Cloudflare, "State of the post-quantum Internet in 2025" (2025-10-28): https://blog.cloudflare.com/pq-2025. Supports overhead numbers, the 0.05% breakage figure, ML-DSA size costs, 10 kB cliff, MTC.
32. Cloudflare, post-quantum roadmap (2026-04-07): https://blog.cloudflare.com/post-quantum-roadmap. Supports >65% PQ traffic, 2029 target, MTC timeline.
33. Cloudflare, "Post-quantum authentication to origins is now supported" (2026-07-29): https://blog.cloudflare.com/post-quantum-authentication-to-origins/. Supports ML-DSA AOP/COTS, BoringSSL ML-DSA, pooling.
34. Cloudflare Docs, Automatic key exchange (origins): https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/index.md. Supports origin scanning, key-share prediction, staged rollout.
35. tldr.fail: https://tldr.fail/. Supports split-ClientHello bug and affected or fixed vendors.
36. draft-ietf-tls-mldsa (rev 06): https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/. Supports codepoints, RFC Ed Queue, Stream Hold.
37. RFC 9881, ML-DSA in X.509 (October 2025): https://www.rfc-editor.org/info/rfc9881. Supports the certificate encoding standard and the ML-DSA size table (fetched by the verifier on 2026-12-04).
38. RFC 9964, ML-DSA for JOSE and COSE (May 2026): https://www.rfc-editor.org/info/rfc9964. Supports JOSE algorithm identifiers.
39. draft-ietf-plants-merkle-tree-certs-09 (2026-12-02): https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/. Supports MTC status.
40. draft-ietf-uta-pqc-app-03 (2026-07-04): https://datatracker.ietf.org/doc/draft-ietf-uta-pqc-app/. Supports application guidance on hybrid, HRR vs up-front, logging, and full-PQ chains.
41. authentik 2026.11 release notes: https://main.goauthentik.io/releases/2026.11/. Supports ML-DSA token signing and verification and the X25519MLKEM768 addition.
42. go-jose v4 docs (v4.1.9, 2026-11-05): https://pkg.go.dev/github.com/go-jose/go-jose/v4. Supports RFC 9964 ML-DSA, which requires Go 1.27.
43. coreos/go-oidc PR #507 (merged 2026-12-03, v3.22.0): https://github.com/coreos/go-oidc/pull/507. Supports ML-DSA token verification gated to Go 1.27.
44. oauth2-proxy go.mod: https://github.com/oauth2-proxy/oauth2-proxy/blob/master/go.mod. Supports go 1.26.0 and go-oidc v3.21.0.
45. Phase Two, "Keycloak and the NSA Post-Quantum Advisory" (2026-12-03): https://phasetwo.io/blog/keycloak-post-quantum-nsa-advisory/. Supports Keycloak issue table and ML-DSA status.
46. Keycloak issue #55815 and PR #50358: https://github.com/keycloak/keycloak/issues/55815. Supports the open opt-in PQC request and open token-signing PR.
47. Envoy issue #49838 / PR #49839 (2026-12-04): https://github.com/envoyproxy/envoy/issues/49838. Supports the claim that jwt_authn has no ML-DSA and the ext_authz workaround.
48. Pomerium PRs #7131, #7130, #7120: https://github.com/pomerium/pomerium/pull/7131. Supports Pomerium PQ work in flight.
49. Authelia issue #12439: https://github.com/authelia/authelia/issues/12439. Supports the PQ readiness discussion.
50. Tyk PR #8860: https://github.com/TykTechnologies/tyk/pull/8860. Supports the FIPS-mode X25519 panic and PQ hybrid scoping.
51. Kong PR #15008 (OpenSSL 3.5.8 backport): https://github.com/Kong/kong/pull/15008. Supports the OpenSSL version in Kong 3.9.x.
52. Apache APISIX PR #14041 (runtime 1.4.0): https://github.com/apache/apisix/pull/14041. Supports OpenSSL 3.5.9 in APISIX runtime.
53. Traefik PRs #14102 (open) and #14453 (merged 2026-12-04): https://github.com/traefik/traefik/pull/14102. Supports ML-DSA certificates pending and the PQ warning.
54. CycloneDX CBOM capability page and v1.7 schema: https://cyclonedx.org/capabilities/cbom/ and https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.7.schema.json (also https://cyclonedx.org/docs/1.7/json/). Supports assetType, tlsGroups, tlsSignatureSchemes, v1.7 date.
55. NIST CSWP 39, Considerations for Achieving Cryptographic Agility: https://csrc.nist.gov/pubs/cswp/39/considerations-for-achieving-cryptographic-agility/final. Supports final 2025-12-19 and withdrawal on 2026-06-29 (superseded by upd1).
56. testssl.sh releases: https://github.com/testssl/testssl.sh/releases. Supports 3.2.5 and ML-KEM group detection.
57. sslyze 7.0.0 release: https://github.com/nabla-c0d3/sslyze/releases/tag/7.0.0. Supports `--supported_groups` PQ check.
58. anvilsecure/pqcscan: https://github.com/anvilsecure/pqcscan. Supports TLS/SSH PQ scanning and report formats.
59. Go FIPS 140-3 docs: https://go.dev/doc/security/fips140. Supports CMVP #5247/#5581, ML-DSA in v1.26.0, fips140 modes.
60. Google Cloud Load Balancing, Post-quantum TLS: https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls. Supports the October 2026 default and frontend-only scope.
61. AWS What's New, ALB/NLB PQ key exchange (2025-11-21): https://aws.amazon.com/about-aws/whats-new/2025/11/network-load-balancers-post-quantum-key-exchange-tls. Supports opt-in policies and logging.
62. RFC 9000 (QUIC), §8.1: https://www.rfc-editor.org/rfc/rfc9000.txt. Supports the 3× anti-amplification limit and 1200-byte Initial.
63. arXiv:2604.06100, "Signature Placement in Post-Quantum TLS Certificate Hierarchies" (v3 2026-05-19): https://arxiv.org/abs/2604.06100. Supports the SLH-DSA leaf cost and the placement recommendation.
64. White House, EO 14412 "Securing the Nation Against Advanced Cryptographic Attacks" (2026-06-22): https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/. Supports 2030/2031 deadlines.
65. CISA/NSA/ONCD joint statement (2026-12-02): https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities. Supports "do not present an immediate and widespread threat".
66. NIST statement on recent research (2026-12-03): https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security. Supports confidence in the standards and the forthcoming aggressive deprecation timeline.
67. Industry joint statement (2026-12-02): https://openai.com/index/joint-statement-post-quantum-cryptography/. Supports Amazon/Anthropic/Apple/Cloudflare/Google/Microsoft/OpenAI/Oracle backing.
68. Mozilla, post-quantum transition (2026-12-03): https://blog.mozilla.org/en/mozilla/post-quantum-transition/. Supports Firefox 52% PQ, P-384 preference, PQ auth in private PKI only, MTC preference.
69. CyberScoop, "NSA urges faster move to quantum-resistant encryption" (2026-12-02): https://cyberscoop.com/nsa-post-quantum-cryptography-advisory/. Supports NSA advisory asks (TLS 1.3, inventory, PKI). The primary nsa.gov page and PDF returned 403. It does not contain the identifier "PP-26-4956".
70. nginx `ngx_http_ssl_module` docs, embedded variables: https://nginx.org/en/docs/http/ngx_http_ssl_module.html. Supports `$ssl_curve` (since 1.21.5, OpenSSL ≥3.0). Added by the verifier.

## Verification log

Independent check run on 2026-12-04 against primary sources (RFC Editor, IETF datatracker, vendor release notes via GitHub API, official docs). Verdict key: **confirmed**, **corrected** (text edited above), **unverified** (left marked).

| # | Claim | Verdict | Source used |
|---|---|---|---|
| 1 | RFC 10024 is Standards Track, August 2026; X25519MLKEM768 = 4588 (0x11EC) Recommended Y; SecP256r1MLKEM768 = 4587 and SecP384r1MLKEM1024 = 4589 Recommended N; share sizes 1216/1120, 1249/1153, 1665/1665 | confirmed | https://www.rfc-editor.org/rfc/rfc10024.html |
| 2 | RFC 9964 (May 2026, Proposed Standard) defines `kty: "AKP"` and ML-DSA-44/65/87 (COSE -48/-49/-50) | confirmed | https://www.rfc-editor.org/info/rfc9964 |
| 3 | RFC 9881 (October 2025) is ML-DSA in X.509 | confirmed (was marked "not fetched"; now verified) | https://www.rfc-editor.org/info/rfc9881 |
| 4 | ML-DSA-65 signature = 3,309 bytes | confirmed (parameter table in RFC 9881) | https://www.rfc-editor.org/rfc/rfc9881.txt |
| 5 | draft-ietf-tls-mldsa-06: 0x0904/0x0905/0x0906, Informational, RFC Ed Queue with Stream Hold, last updated 2026-11-24 | confirmed | https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/ |
| 6 | Go CurveIDs 4588/4587/4589/514; "The order of the list is ignored"; docs at go1.27.4 | confirmed | https://pkg.go.dev/crypto/tls |
| 7 | Go 1.26 enables SecP256r1MLKEM768 and SecP384r1MLKEM1024 by default | confirmed (`tlssecpmlkem=0` disables) | https://go.dev/doc/go1.26 |
| 8 | Go 1.27 (August 2026) adds crypto/mldsa, ML-DSA in crypto/tls (MLDSA44/65/87) and crypto/x509; MLKEM1024 "only … when listed" | partly corrected: the "only when listed" wording is Traefik's [9]; Go's notes say "enabled by adding it to Config.CurvePreferences" | https://go.dev/doc/go1.27 |
| 9 | rustls 0.23.48 (2026-12-03) quotes on aws-lc-rs PQ preference, P-384 preference, ring deprecation | confirmed | https://github.com/rustls/rustls/releases/tag/v/0.23.48 |
| 10 | rustls 0.23.44 (2026-09-07) turned on ML-DSA certificates by default in aws-lc-rs, private PKI only | confirmed | GitHub API, rustls/rustls release v/0.23.44 |
| 11 | Envoy v1.40.0 (Oct 13): X25519MLKEM768 in default curves incl. FIPS, `pqc_default_ecdh_curves`, AWS-LC removed, HTTP/3 stable; PR #47225 merged 2026-09-17 | confirmed | https://github.com/envoyproxy/envoy/releases/tag/v1.40.0 ; GitHub API |
| 12 | Envoy docs: "only two kinds of key type are supported, RSA or ECDSA"; ~1 KB overhead | confirmed | https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/security/ssl |
| 13 | Caddy v2.10.0 (18 Apr) quotes on x25519mlkem768 default and Go-version policy; v2.11.8 rejects unknown curves and builds with Go 1.27; v2.11.9 latest (2026-11-05) | confirmed | https://github.com/caddyserver/caddy/releases/tag/v2.10.0 ; GitHub API |
| 14 | nginx blog: default group list starts with X25519MLKEM768, `ssl_ecdh_curve` tuple syntax, distro table, RHEL `DEFAULT:PQ`, oqs-provider "experimental", s_client output | confirmed | https://blog.nginx.org/blog/pqc-nginx |
| 15 | `$ssl_curve` reports the group, cited to the nginx blog [1] | corrected: the blog does not mention it; recited to nginx module docs [70] | https://nginx.org/en/docs/http/ngx_http_ssl_module.html |
| 16 | HAProxy versions, AWS-LC requirement, SecP384r1MLKEM1024 needs Ent 3.4r1+/Community 3.2+ perf packages with AWS-LC 4.0+, Option A/B curve lines, "coming" quote, 2026-12-03 update | confirmed | https://cdn.haproxy.com/blog/how-to-enable-post-quantum-cryptography-and-tls-termination-with-haproxy |
| 17 | Traefik docs quotes (do not set curvePreferences; "replaces these defaults"; warning; MLKEM1024 opt-in); v3.8.0 2026-11-23; PR #14453 merged 2026-12-04; PR #14102 open | confirmed | https://doc.traefik.io/traefik/master/reference/routing-configuration/http/tls/tls-options/ ; GitHub API |
| 18 | Consul/Envoy "behave the same way" on explicit lists | softened: Consul says an explicit string "takes precedence over defaults"; observed Envoy 1.37.6/1.38.4/1.39.1 confirmed | https://developer.hashicorp.com/consul/docs/secure/encryption/post-quantum |
| 19 | Pingora rustls path installs `ring` default provider; PR #1158 opened 2026-12-04 (open); #955 open; 0.9.1 (2026-11-03) | confirmed | GitHub API (cloudflare/pingora, pingora-rustls/src/lib.rs) |
| 20 | oauth2-proxy pins `go 1.26.0` and go-oidc v3.21.0; go-oidc PR #507 merged 2026-12-03 | confirmed | GitHub API (oauth2-proxy go.mod; coreos/go-oidc#507) |
| 21 | Envoy issue #49838 / PR #49839 opened 2026-12-04; Keycloak #55815 opened 2026-12-04, PR #50358 open; Caddy #8065/#8407/#8496 open; Tyk PR #8860 panic quote | confirmed | GitHub API |
| 22 | authentik 2026.11 signs and verifies ML-DSA tokens; FIPS limitation; X25519MLKEM768 | confirmed, but it is a release candidate (2026.11.0-rc1); summary edited to say so | https://main.goauthentik.io/releases/2026.11/ |
| 23 | EO 14412 (2026-06-22): HVA key establishment by 2030-12-31, signatures by 2031-12-31 | confirmed (NSS excluded) | https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/ |
| 24 | ONCD/NSA/CISA joint statement 2026-12-02 ("do not present an immediate and widespread threat") | confirmed | https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities |
| 25 | NIST statement 2026-12-03 promises "revised and more aggressive deprecation timeline" | confirmed | https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security |
| 26 | Mozilla "now ranks P-384 above X25519" | corrected: it is an announced plan ("will promote"); 52% PQ handshakes, no public PQ CAs, private-PKI-only PQ auth, MTC preference confirmed | https://blog.mozilla.org/en/mozilla/post-quantum-transition/ |
| 27 | NSA advisory identifier "PP-26-4956" and title "Immediate Actions to Push Toward Post-Quantum" | unverified: not in CyberScoop; only the PDF filename suggests the title | https://cyberscoop.com/nsa-post-quantum-cryptography-advisory/ |
| 28 | NIST CSWP 39 final 2025-12-19, withdrawn/superseded by CSWP 39upd1 on 2026-06-29 | confirmed | https://csrc.nist.gov/pubs/cswp/39/considerations-for-achieving-cryptographic-agility/final |
| 29 | CycloneDX 1.7 adds `cipherSuite.tlsGroups`/`tlsSignatureSchemes` (1.6 had only name/algorithms/identifiers); assetType enum; `kem`/`key-agree`/`signature`/`combiner` primitives; protocol types include tls/dtls/quic/ssh | confirmed (schema diff of bom-1.6 vs bom-1.7) | https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.7.schema.json |
| 30 | Go FIPS module v1.0.0 = CMVP #5247; v1.26.0 = #5581 "Implemented ML-DSA"; `fips140=only` "not intended to be used in production"; TLS "will ignore and not negotiate" | confirmed | https://go.dev/doc/security/fips140 |
| 31 | Cloudflare pq-2025 numbers (1.1/1.2 kB, 4%, 15 kB, 9 kB→15%, 10 kB cliff, 3.2 kB median, QUIC "more than double", 0.05%) | confirmed | https://blog.cloudflare.com/pq-2025 |
| 32 | Cloudflare roadmap (2026-04-07): >65% human traffic PQ; ML-DSA to origins mid-2026; MTC visitor auth mid-2027 (roadmap graphic); 2029 | confirmed | https://blog.cloudflare.com/post-quantum-roadmap |
| 33 | Cloudflare origin ML-DSA (2026-07-29), all three parameter sets; BoringSSL PQ auth April 2026; pooling "more palatable" | confirmed | https://blog.cloudflare.com/post-quantum-authentication-to-origins/ |
| 34 | Google Cloud LB default since October 2026, `DEFERRED` until October 2027, frontend only | confirmed | https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls |
| 35 | AWS ALB/NLB PQ opt-in (2025-11-21), logs show classical vs PQ | confirmed | https://aws.amazon.com/about-aws/whats-new/2025/11/network-load-balancers-post-quantum-key-exchange-tls |
| 36 | Cloudflare PQC matrix: Chrome root-store quote; nginx/Caddy/rpxy ML-DSA status; Firefox 135 QUIC | confirmed | https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/index.md |
| 37 | sslyze 7.0.0 (29 Nov) `--supported_groups` quote | confirmed | https://github.com/nabla-c0d3/sslyze/releases/tag/7.0.0 |
| 38 | OpenSSL 4.1.1 / 4.0.4 / 3.5.10 released 2026-12-01 | confirmed | GitHub API, openssl/openssl releases |
| 39 | nginx 1.31.10 / 1.30.8 (2026-11-23) | confirmed | GitHub API, nginx/nginx releases |
| 40 | MTC draft-09 (2026-12-02) | confirmed | https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/ |
| 41 | UTA draft-03 quotes "should log or report PQC incompatibilities" and "avoid duplicating large KEM public keys" | corrected: actual text is "may log this event…" and "clients should avoid duplicating PQC KEM public key shares"; `insufficient_security` confirmed | https://www.ietf.org/archive/id/draft-ietf-uta-pqc-app-03.txt |
| 42 | RFC 9000 §8.1 "three times the amount of data received" | confirmed | https://www.rfc-editor.org/rfc/rfc9000.txt |
| 43 | RFC 8446 §4.2.9 `psk_ke` vs `psk_dhe_ke` | confirmed (was marked "not re-fetched") | https://www.rfc-editor.org/rfc/rfc8446.txt |

Not independently checked by the verifier, so they rest on the researcher's citations: Apache httpd status, Kong and APISIX OpenSSL versions, Pomerium PRs, Authelia issue, Oathkeeper, Sōzu, rpxy, River, oqs-demos status, testssl.sh, pqcscan, tldr.fail vendor list, arXiv:2604.06100, the industry joint statement [67], and the OpenSSL provider-base capability details [30].
