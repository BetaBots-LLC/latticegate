---
title: "G2 — FIPS boundary of the candidate backends (aws-lc-rs/rustls, Go v1.26.0, OpenSSL 3.5.9)"
date: 2026-12-04
status: research
---

# G2 — Which exact build sits inside a CMVP certificate that covers ML-KEM and ML-DSA?

Access date for every source: 2026-12-04. Security-policy (SP) PDFs were downloaded from csrc.nist.gov and read in full text; GitHub facts were read through the GitHub API at the tags and commits named. This report settles the disagreement between [03](03-implementations-landscape.md), [05](05-fips203-204-conformance.md) and [09](09-language-choice.md).

## Summary

- **The certificates are real, but no aws-lc-rs release builds the certified source.** #5595 (dynamic) and #5596 (static), both validated 2026-11-19, cover **"AWS-LC FIPS 4.0.0"** built from aws-lc commit `1276fc7d…` (2025-12-08). The SP says "There shall be no additions, deletions, or alterations" [2][4]. aws-lc-rs **1.18.0** bundles AWS-LC **4.1.0**. **1.18.2** and **1.19.0** bundle **4.2.0**. Each is 29–43 commits ahead of the certified commit and changes files under `crypto/fipsmodule/` [12][13][15][16].
- **The rustls documentation is stale in two ways.** The docs.rs manual (rustls 0.23.48) still says "covered by FIPS 140-3 certificate #4816", yet 0.23.48 *requires* `aws-lc-rs >= 1.18`, which is the 4.x module [24][25]. On rustls `main`, `fips()` reports `FipsStatus::certified(".../certificate/5314")`. #5314 is AWS-LC **3** static, which has no ML-DSA [10][26].
- **Minimum aws-lc-rs version:** 1.18.0 is the first release on the 4.x module family (`aws-lc-fips-sys` 0.14.0). The 1.17.x line stays on FIPS 3.x (#5314/#5298: ML-KEM yes, ML-DSA no) [12][14]. Only one route reaches the certified 4.0.0 build exactly. Build `1276fc7d` per SP §11.1 on Amazon Linux 2023 and link it with `AWS_LC_FIPS_SYS_SYSTEM_DIR` (supported since aws-lc-rs 1.18.0). Whether the 1.19.0 bindings work against 4.0.0 is UNVERIFIED [20].
- **The AWS-LC 4 operating environments are narrow.** Both certificates test only **Amazon Linux 2023** on EC2 c6i (Intel x86_64), c7a (AMD x86_64) and r8g (Graviton4 aarch64). They list **no vendor-affirmed OEs**, and the ESV (E280) is tied to those hosts. They include no macOS, no Windows and no other Linux distribution. WASM is unsupported [2][4][18][21].
- **Go #5581 has the broadest OE coverage.** It tests RHEL 9, Alpine, Ubuntu 24.04, Amazon Linux 2023, Oracle Linux, FreeBSD, macOS (M2), Windows Server x86_64 and Windows 11 arm64. It also vendor-affirms Linux 3.10–7.x, macOS 12–26 (Apple M), Windows 10/11/Server 2016–2025 and FreeBSD 12–15. It excludes OpenBSD, Wasm, AIX and 32-bit Windows [6][29].
- **No released Go toolchain contains the certified Go module yet.** The SP pins `v1.26.0-cd900eea.zip`. Go 1.27.4 and 1.26.11, the newest releases as of 2026-12-04, still ship the pre-final `v1.26.0.zip`. The re-sealed snapshot is on both release branches and arrives in **Go 1.26.12 / 1.27.5** [30][31][32][33].
- **OpenSSL 3.5.9 #5586** tests Ubuntu 22.04/24.04, Debian 11/12, FreeBSD 13/14 (all x86_64), Windows 10/Server 2025 (x86_64) and macOS 15.5 (M4). It tests no Linux aarch64 and has no vendor-affirmed OEs. **Entropy comes from outside the module**, which brings the caveat "No assurance of the minimum strength of generated SSPs" [7][8].
- **All three SPs approve external-μ ML-DSA.** aws-lc-rs 1.19.0 does not expose it in its Rust API. Go exposes it through `crypto.MLDSAMu` and OpenSSL through the `mu` parameter [4][6][8][22][35][37].
- **Seed keys and key checks differ by module.** AWS-LC approves keygen from a caller-supplied seed but lists no seed *output*. OpenSSL lists ML-DSA seed input and output. Go's SP lists **no input or output** for ML-KEM/ML-DSA private keys or seeds. Go's CAVP entry lists **no ML-KEM encapsulation/decapsulation key-check functions**, while AWS-LC and OpenSSL list both [4][6][8][39].
- **Only OpenSSL #5586 claims IG D.S Scenario 2 hybrids.** Its SFI table claims KEM-Hybrid for SecP256r1MLKEM768, SecP384r1MLKEM1024 and X25519MLKEM768, with the TLS 1.3 KDF CVL as combiner. AWS-LC 4 claims no hybrid and has **no TLS 1.3 KDF CVL**. Go has the TLS 1.3 KDF CVL but claims no hybrid SFI [4][6][8][39].
- **Neither EO 14412 action due ≈2026-12-19 has been published as of 2026-12-04.** One is the CMVP revision "to accelerate validations", the other the FAR proposed rule (contractors to comply with FIPS by 2030-12-31). The Federal Register API, public inspection, CMVP notices, IG (2026-12-03) and Management Manual v2.8 (2026-11-20) contain neither [43][44][39][40][46][48].

## 1. What each certificate actually covers (build identity)

| | AWS-LC 4 dynamic | AWS-LC 4 static | Go Cryptographic Module | OpenSSL FIPS Provider |
|---|---|---|---|---|
| Cert | **#5595** [1] | **#5596** [3] | **#5581** [5] | **#5586** [7] |
| Validated | 2026-11-19 (Initial) | 2026-11-19 (Initial) | 2026-11-13 Initial; 2026-11-20 Update | 2026-11-13 Initial; 11-20 and 11-25 Updates |
| Sunset | 2031-11-18 | 2031-11-18 | 2031-11-12 | 2031-11-12 |
| Lab | atsec | atsec | Lightship | Lightship |
| Module version in SP | "AWS-LC FIPS 4.0.0" (SP v1.5, 2026-11-02) [2] | "AWS-LC FIPS 4.0.0" (SP v1.6, 2026-11-04) [4] | "v1.26.0", from `v1.26.0-cd900eea.zip` [6] | "3.5.9" (SP v1.3, 2026-11-18) [8] |
| Pinned source | `github.com/aws/aws-lc/tree/1276fc7d9cd0f509000294e9657914c3a23e65d2`, zip SHA-256 `33b5443d…f049` [2][4] | same | `v1.26.0-cd900eea.zip` (fips140.sum `9d85129a…2912`) [6][31] | `openssl-3.5.9.tar.gz`, `./Configure enable-fips` [8] |
| Linkage | `bcm.o` "dynamically linked" (`-DBUILD_SHARED_LIBS=1`) | `bcm.o` "statically linked" (`nm … T awslc_version_string`) | `fips.o` compiled into the Go binary | `fips.so` / `fips.dll` / `fips.dylib` |
| Self-identification | `awslc_version_string` = "AWS-LC FIPS 4.0.0"; `bssl isfips` = 1 [4] | same | `crypto/fips140.Version()` [29] | provider version 3.5.9, `fips-indicator` [8] |

### 1a. aws-lc-rs → certificate mapping (resolves the 05/09/03 disagreement)

| aws-lc-rs | Date | aws-lc-fips-sys | Bundled aws-lc commit | `AWSLC_VERSION_NUMBER_STRING` | Relation to certified `1276fc7d` |
|---|---|---|---|---|---|
| < 1.12.0 | — | — | FIPS 2.0.x | — | #4816 (no ML-KEM) [9][19] |
| 1.12–1.17.x (1.17.4: 2026-09-01) | — | 0.13.x (0.13.17 → "AWS-LC FIPS v3.6.0") | FIPS 3.x | — | #5314 static / #5298 dynamic: ML-KEM yes, **ML-DSA no** [10][11][14] |
| **1.18.0** | 2026-08-07 | 0.14.0 | `3901b4e` "Prepare v4.1.0" | "4.1.0" | 29 commits ahead, 110 files changed [12][15][16] |
| 1.18.2 | 2026-10-12 | 0.14.3 | `fa57b95` | "4.2.0" | 40 ahead, 213 files [15][16] |
| **1.19.0** (latest) | 2026-10-28 | 0.14.4 ("AWS-LC FIPS 4.2.0 snapshot") | `b67630c` | "4.2.0" | 43 ahead, 264 files, incl. `crypto/fipsmodule/cipher/cipher.c` (+26/−8), `dh/dh.c`, `evp/p_hkdf.c`, `evp/p_kem.c` [13][15][16] |
| main | — | 0.14.5 | `feb4ad9` (2026-11-13) | — | 45 ahead [15] |

Evidence and reasoning:

- The aws-lc-rs 1.18.0 release notes say: "This release switches `aws-lc-fips-sys` … from the AWS-LC-FIPS 3.x branch to AWS-LC-FIPS 4.0". They also say "Consumers who need to remain on the FIPS 3.x module should pin `aws-lc-rs` to `<1.18.0`". At that time, 2026-08-07, the 4.x module "has been submitted to NIST" [12]. The secondary claim ("≥1.18 moved to 4.x"), from [DataDog/saluki#2875](https://github.com/DataDog/saluki/issues/2875), is **confirmed** at the branch level [28].
- Even AWS-LC's own `v4.0.0` tag (`9f04eaf`, 2026-06-02) is 23 commits ahead of the certified commit and changes `crypto/fipsmodule/` files. The certified source is a specific commit on the `fips-2025-09-12` branch, not a tag that any crate pins [16][17].
- AWS documents the certificates and no crate mapping. FIPS.md lists "AWS-LC-FIPS v4.0 (dynamic library): certificate #5595" and "(static library): certificate #5596" [18]. The aws-lc-rs README on `main` still says only "Refer to the … Modules In Progress List", and the aws-lc-fips-sys README (even at v1.19.0) still says it "binds to AWS-LC-FIPS 3.0.x" [19][20]. Neither names a certificate for any crate version.
- **Static or dynamic.** "`aws-lc-fips-sys` currently relies on the AWS-LC FIPS static build" on Linux. A shared `libcrypto` is "the required form for FIPS on macOS and Windows" [20]. AWS-LC: "Static FIPS builds are only supported on Linux platforms. Shared library FIPS builds are supported on both Linux and Windows" [18]. A Linux rustls build therefore maps to **#5596**, and a Windows build to **#5595**, but Windows is outside both certificates' tested OEs.
- **The build recipe also differs from SP §11.1.** The SP recipe is `cmake3 -DFIPS=1 -DCMAKE_BUILD_TYPE=RelWithDebInfo` [4]. The aws-lc-fips-sys builder adds `BORINGSSL_PREFIX=<crate-prefix>_`, `BUILD_TESTING=OFF`, `BUILD_TOOL=OFF` and `ENABLE_SOURCE_MODIFICATION=OFF`. For dynamic builds it also sets `no_default_flags(true)` [23]. Whether a CSTL treats symbol prefixing as a "modification" is UNVERIFIED.

> [!warning] Compliance-claim hazard
> The latest crates claim the wrong certificate. rustls 0.23.48 cites #4816 (AWS-LC 2.0, no ML-KEM), and rustls `main` cites #5314 (AWS-LC 3, no ML-DSA). Both actually build AWS-LC FIPS **4.2.0**, which is **not** the 4.0.0 named on #5595/#5596 [24][25][26]. rustls also documents a "liberal interpretation": it reports ML-KEM as FIPS whenever the library is in FIPS mode, "as if they are already approved" (citing FedRAMP SC-13 practice) [27]. Do not use the provider's `fips()` flag as evidence.

### 1b. Go

- The SP names `fips.o` "compiled from the source in the v1.26.0-cd900eea.zip file" for darwin/arm64, freebsd/amd64, linux/{amd64, arm, arm64, mips64, ppc64le, s390x} and windows/{amd64, arm64} [6].
- Go says v1.26.0 "is available from Go 1.26.12, Go 1.27.5, and Go 1.28. Previous versions of Go 1.26 and Go 1.27 include an earlier iteration" [29]. Geomys says the same: "The final version of this module will be included in the upcoming Go 1.26.12 and Go 1.27.5" [30].
- Live state on 2026-12-04:
  - go.dev/dl lists **go1.27.4** and **go1.26.11** as the newest releases [33].
  - Both ship `lib/fips140/v1.26.0.zip`, and their `certified.txt` points to `v1.0.0-c2097c7c` [31].
  - The certified `v1.26.0-cd900eea.zip` landed on `master` on 2026-11-18 ("lib/fips140: re-seal v1.26.0 … The Security Policy will be updated to reflect the new zip hash"). It is on `release-branch.go1.26` and `release-branch.go1.27` but not yet in a tagged release [31][32].
- `GOFIPS140=certified` only switches to v1.26.0 in Go 1.28 [29][30].

> [!warning] Go builds today are not the certified build
> Until Go 1.26.12 or 1.27.5 ships, `GOFIPS140=v1.26.0` builds the pre-final snapshot, not the `cd900eea` zip that #5581 names. Pin `go >= 1.27.5` and `GOFIPS140=v1.26.0`. `crypto/mldsa` needs the v1.26.0 module. Under v1.0.0 it is a stub that returns "unavailable in FIPS 140-3 Go Cryptographic Module v1.0.0" [35].

### 1c. OpenSSL

The OpenSSL downloads page maps 3.5.9 to #5586. It says "Other OpenSSL Releases MAY use the validated FIPS provider, but MUST NOT build and use their own FIPS provider" [36]. The current releases are 4.1.1, 4.0.4 and 3.5.10 (all 2026-12-01) [36]. The SP's §11.1 build is `./Configure enable-fips && make && make install` (or `make install_fips`), then `openssl fipsinstall` [8]. A Rust path exists through `rust-openssl` 0.10.82, or through `rustls-openssl` 0.4.2. The latter delegates X25519MLKEM768 to OpenSSL's native hybrid KEM (`PkeyCtx::new_from_name("X25519MLKEM768")`) [38].

## 2. Tested operating environments

| | AWS-LC 4 (#5595/#5596) | Go v1.26.0 (#5581) | OpenSSL 3.5.9 (#5586) |
|---|---|---|---|
| Linux x86_64 | **Amazon Linux 2023 only**: EC2 c6i.metal (Xeon 8375C), c7a.metal (EPYC Gen4) [2][4] | RHEL 9 (Xeon), Alpine 3.22 (Xeon, EPYC), AL2023 (Xeon), Oracle Linux 9 (Xeon, EPYC), Photon OS 5, Ubuntu 24.04 (ESXi 9.0) and others [6] | Ubuntu 22.04.1/24.04.2, Debian 11.5/12 [8] |
| Linux aarch64 | AL2023 on r8g.metal-24xl (Graviton4) only | RHEL 9 and Alpine (Ampere Altra), AL2023 (Graviton4), Oracle Linux 9 (A1) [6] | **none tested** |
| Other Linux | — | s390x (z16), ppc64le (Power10), arm/mips (OpenWrt) [6] | — |
| macOS | **none** | Apple macOS on MacBook Air M2 (tested); macOS 12, 13, 14, 15, 26 on "Apple M series" (vendor-affirmed); Intel Macs not listed [6] | macOS 15.5 on Mac mini M4 [8] |
| Windows | **none** (shared FIPS builds "supported" per FIPS.md, but untested) [18] | Windows Server (x86_64, Core i3-4130T) and Windows 11 (Snapdragon X) tested; Win 10/11/Server 2016–2025 vendor-affirmed [6] | Windows 10 Pro, Windows Server 2025 (x86_64) [8] |
| FreeBSD | none | FreeBSD 14 tested; 12–15 vendor-affirmed [6] | FreeBSD 13.1, 14.3 [8] |
| Vendor-affirmed OEs | "N/A for this module" [2][4] | long list incl. "Linux 3.10+ … 7.x" on x86-64/ARMv7/8/9 [6] | "N/A for this module" [8] |
| WASM | not a FIPS target [21] | "not supported on OpenBSD, Wasm, AIX, and 32-bit Windows" [29] | not tested |
| Entropy | ESV **E280** CPU Jitter, tested only on the three EC2 hosts [4][18] | ESV **E318** (Geomys); 32 MiB BSS [6][30] | **outside the module**: "calling application is responsible for use of an [SP800-90B]-compliant entropy source" [8] |

**Porting rules** (CMVP Management Manual v2.8, 2026-11-20, §7.9.2):

- A user "may not modify a validated module. Any user modifications invalidate a module validation."
- A Level 1 module "will remain compliant … on any general-purpose platform/processor that supports the specified operating system listed on the validation entry, or another compatible operating system". Footnote: "OSs of the same 'family' could be another example of compatibility."
- "The CMVP makes no statement as to the correct operation of the module or the security strengths of the generated keys when ported."
- Recompiling is allowed only "if the unmodified source code is available and the module's Security Policy provides specific guidance on acceptable recompilation methods" [40].

For AWS-LC 4, the only recompilation guidance is the AL2023 recipe [4]. Running it on Ubuntu or RHEL is an arguable "compatible OS" port. macOS and Windows are not compatible OSes [40]. This is my reading, not a CMVP ruling.

## 3. Approved services that matter for the project

| Service | AWS-LC 4 (#5595/#5596) | Go v1.26.0 (#5581) | OpenSSL 3.5.9 (#5586) |
|---|---|---|---|
| ML-KEM parameter sets | 512, 768, 1024 [4] | **768, 1024 only** [6] | 512, 768, 1024 [8] |
| ML-KEM key checks (CAVP "Functions") | "Decapsulation, Decapsulation Key Check, Encapsulation, Encapsulation Key Check" [4] | **"Decapsulation, Encapsulation"**, no key checks listed [6] | Decapsulation, Decapsulation Key Check, Encapsulation, Encapsulation Key Check [8] |
| ML-KEM encaps with caller randomness | — | — | listed as **Non-Approved, Not Allowed** [8] |
| ML-DSA sets | 44/65/87 | 44/65/87 | 44/65/87 |
| **External μ** | SigGen/SigVer "External Mu - No, Yes"; SFIs "Signature Generation with ML-DSA External Mu" [4] | "External Mu - Yes"; services "ML-DSA Hedged/Deterministic Sign (External Mu)", "Signature Verify (External Mu)" [6] | "External Mu - No, Yes" [8] |
| Deterministic signing | "Deterministic - No" (hedged only) [4] | "No, Yes" [6] | "No, Yes" [8] |
| Context length tested (ACVP units, bits) | "0-1024 Increment 8" [4] | "0-2040 Increment 8" [6] | "0-2040 Increment 8" [8] |
| Key format | SigGen "Key Formats - expanded" [4] | not stated | not stated |
| **Seed import** (keygen from caller seed) | ML-KEM/ML-DSA KeyGen inputs "… Seed (optional)"; SSP "ML-DSA Seed / ML-KEM Seed: API input parameters" [4] | Seed SSPs "Generated By: Deterministic Random Bit Generation"; **Input–Output column empty** for seeds and ML-DSA/ML-KEM private keys [6] | "ML-DSA_Seed": CALL STACK (API) INPUT and OUTPUT parameters [8] |
| **Seed export** | "Module Generated ML-DSA Seed" has no output; only the *expanded* private key is "API output" [4] | not listed [6] | listed (ML-DSA) [8] |
| KAS-ECC-SSC (P-256/P-384) | A7919 (IG D.F Scenario 2 path 1) [4] | A8028 [6] | A9077 [8] |
| **TLS 1.3 KDF CVL** | **none**; "KDF TLS (CVL) … TLS Version - v1.0/1.1, v1.2"; KDA HKDF SP800-56Cr1 present [4] | "TLS v1.3 KDF (CVL) A8028 … DHE, PSK, PSK-DHE" [6] | "TLS v1.3 KDF (CVL) A9077" [8] |
| **KEM-Hybrid SFI (IG D.S Scenario 2)** | **none claimed**; X25519 not mentioned anywhere in the SP [4] | **none claimed**; no X25519 or hybrid text [6] | **KEM-Hybrid-TLS1** SecP384r1MLKEM1024, **TLS2** SecP256r1MLKEM768, **TLS3** X25519MLKEM768. Combiner "offered as a separate SFI/Service"; X25519 is "Non-Approved, Allowed … No Security Claimed" and "Must only be used in the context of an approved hybrid KEM" [8] |
| Caveat on loaded keys | "no assurance of minimum security for SSPs that are externally loaded" [1][3] | same wording [5] | same, **plus** "No assurance of the minimum strength of generated SSPs" [7] |

What the rules say:

- **IG D.S** (last modified 2026-11-20) requires ML-KEM modules to implement "the encapsulation and decapsulation key checks specified in FIPS 203 Sections 7.2 and 7.3 … unless the CSTL demonstrates that there is 'assurance that these checks have been performed […] through other means'" [39]. Go's CAVP functions omit the checks. Whatever the lab accepted is not public (UNVERIFIED).
- To claim a hybrid (Scenario 2), "a module shall implement, at minimum, all five" items. Items 4 and 5: "enforces a pre-defined set(s) of available hybrid schemes" and "controls … the shared secret sequencing logic". "If a module does not implement all five … Scenario 2 of this IG shall not be claimed, and any non-approved non-ML-KEM schemes … shall be restricted to the non-approved mode only" [39].
- IG D.S Additional Comment 8a: "The TLS 1.3 hybrid key exchange (specified in RFC 10024) may meet the requirements of Scenario 2 … using the TLS 1.3 KDF CVL as an approved combiner." HKDF also counts as an approved combiner "due to its compliance to SP 800-56C", and shared secrets "can be ordered arbitrarily (previously, SP 800-56C required that an approved shared secret must come first)" [39].
- RFC 10024 (Proposed Standard, August 2026) gives the codepoints SecP256r1MLKEM768 = 0x11EB, X25519MLKEM768 = 0x11EC and SecP384r1MLKEM1024 = 0x11ED. It says "for SecP256r1MLKEM768 and SecP384r1MLKEM1024, the ECDHE implementation must be certified … for X25519MLKEM768, the ML-KEM implementation must be certified" [42]. That is the older "first secret controls" logic, which IG D.S has since relaxed.

**Disagreement between authorities.** rustls still applies the superseded SP 800-56C ordering rule: "the element appearing first is the one that controls approval" [27]. Go `crypto/tls` in FIPS mode allows X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 and MLKEM1024 [34], and Geomys says ML-KEM "powers the hybrid key exchanges in crypto/tls" [30]. Yet neither the Go SP nor the AWS-LC SP claims a KEM-Hybrid SFI. For those two stacks, **pure ML-KEM-768/1024 groups (Scenario 1) are the only key exchanges whose approval follows directly from the SP**. The SecP* hybrids can probably still be argued as an approved KAS-ECC with an auxiliary secret. X25519MLKEM768 is the weakest claim, because X25519 sits outside both modules and IG D.S says enforcement "cannot be enforced by operator guidance within the Security Policy" [39]. This is my interpretation; confidence medium.

**Language-level exposure** (what an application can actually call):

| Need | aws-lc-rs 1.19.0 | Go `crypto/mldsa` (Go 1.27) | OpenSSL 3.5 |
|---|---|---|---|
| External-μ sign/verify | **No Rust API.** `parsed_verify_digest_sig` "now always returns `Unspecified`" and "a `Digest` cannot represent `mu`" [12][22]. Requires raw FFI to aws-lc-fips-sys | `Sign` with `opts.HashFunc() == crypto.MLDSAMu` [35] | `OSSL_SIGNATURE_PARAM_MU` ("mu" = 1) [37] |
| Context string | no ctx parameter on `PqdsaKeyPair::sign` [22] | `Options.Context` [35] | `context-string` [37] |
| Seed import / export | `PqdsaKeyPair::from_seed`; `to_pkcs8v1` serializes the seed. The doc says "for users requiring FIPS, the seed must be produced from `Self::generate`" [22]. ML-KEM: no seed constructor, `DecapsulationKey::new(bytes)` only [22] | `NewPrivateKey(params, seed)`; `Bytes()` returns the seed [35] | via EVP_PKEY-ML-DSA params (not read here; UNVERIFIED) |

> [!warning] Seed export versus the AWS-LC SP
> aws-lc-rs serializes a module-generated ML-DSA **seed** with `to_pkcs8v1`. The #5596 SSP table lists only the *expanded* private key as "API output", and the "Module Generated ML-DSA Seed" row has no output method [4][22]. A FIPS profile that stores seeds is safe if it creates the seed with the module's approved RBG and loads it through the approved keygen-from-seed path. Exporting a module-generated seed is not documented as approved. Confirm with a lab.

## 4. EO 14412 deliverables due ≈2026-12-19

- EO 14412 was signed 2026-06-22 (91 FR, published 2026-06-25) [43][45].
- §6(b): "Within 180 days … the Secretary of Commerce, through the Director of NIST … revise the processes used by the Cryptographic Module Validation Program to accelerate validations of cryptographic modules" [43].
- §6(c): within 180 days the **FAR Council** shall "publish a proposed rule amending the Federal Acquisition Regulation (FAR) to require covered contractors … to comply by December 31, 2030, with NIST's FIPS". "Covered contractors" is **not defined** in the order [43].
- 2026-06-22 + 180 days = **2026-12-19**. This is my arithmetic, and it matches secondary sources [50].

Status on 2026-12-04:

| Item | Status | Evidence |
|---|---|---|
| FAR proposed rule (contractor FIPS) | **Not published** | Federal Register API: no PRORULE mentioning "Federal Acquisition Regulation" plus cryptography/PQC since 2026-10-01, and nothing on today's public-inspection list [44]. A web search surfaced secondary trackers saying none had been found as of 2026-11-08 and 2026-11-30. Which tracker said which was not pinned down, so this is corroboration only |
| CMVP "accelerate validations" revision | **Not published** | CMVP Notices page has no 2026 notice [48]. IG updated 2026-12-03, with nothing on process acceleration in its change log [39]. Management Manual v2.8 (2026-11-20) has no PQC or acceleration text [40]. NIST IR 8547 final (approved 2026-10-21) says only that NIST "is also revising [CMVP] processes to accelerate the validation of cryptographic modules that implement PQC algorithms" [46] |
| Current queue | ~178 rows on the Modules In Process list; **AWS-LC 5** dynamic/static already "Review" (2026-10-28/29) [47] | An average of 348 days per validation was reported for January 2026 [49] |
| Recent data point | AWS-LC 4 was "submitted to NIST" by 2026-08-07 and certified 2026-11-19 (≥104 days in queue) [12][1] | — |

**Does it shorten the path for a new Rust module?** It cannot be judged until it is published. The structural facts:

1. Any new module still needs CAVP certificates, an ESV for its entropy source (or a "no assurance" caveat as OpenSSL carries), lab testing, and an SP. IR 8547 speaks only of acceleration [46].
2. AWS-LC 5 is already in Review, so the incumbents will land ML-KEM/ML-DSA updates long before a new module could [47].
3. The revision is scoped to "validations", not CAVP or ESV.

A new Rust module is a 2027–2028 item at best. Treat any acceleration as upside, not as the plan.

## Implications for the project

1. **Report 09's switch condition partly fires. Keep the Rust core but redefine "FIPS mode".** aws-lc-rs alone fails three tests: it covers only Amazon Linux 2023 (and arguably Linux-family ports), it exposes no external-μ, and no crate builds the certified source. Make the FIPS backend a trait with three validated providers:
   - **(a) OpenSSL 3.5.9 provider through rust-openssl.** This is the default cross-platform FIPS tier. It tests Windows and macOS, approves external-μ and seed I/O, and is the only module claiming RFC 10024 hybrids.
   - **(b) aws-lc-rs.** Use it only for Linux server deployments, with an exact-build mode (`AWS_LC_FIPS_SYS_SYSTEM_DIR` pointing at a `1276fc7d` build).
   - **(c) The Go module for the Go SDK.**

   Go-first is not forced, because the OpenSSL path closes the OE and service gaps for Rust. The cost is OpenSSL's entropy caveat.
2. **Never derive compliance status from `rustls::*::fips()` or aws-lc-rs's `fips` feature.** Build a `FipsAttestation` that checks the exact module identity at runtime, refuses unknown values in strict mode, and reports the certificate number from our own table:
   - AWS-LC: `awslc_version_string` and `FIPS_mode`
   - Go: `crypto/fips140.Version()`
   - OpenSSL: provider name/version plus `fips-indicator`
3. **Write three-tier claims into every profile.** The tiers are: "Validated module, certified build", "Validated module family, uncertified build (e.g. AWS-LC FIPS 4.2.0)", and "Not validated". aws-lc-rs ≥1.18.0 is tier 2 today.
4. **Pin per backend:**
   - aws-lc-rs: exactly `=1.18.x` or `=1.19.x` with a lockfile, documented as tier 2.
   - Go: `go >= 1.27.5` plus `GOFIPS140=v1.26.0`. Block FIPS releases until Go 1.27.5 ships.
   - OpenSSL: provider 3.5.9, installed with `openssl fipsinstall -pedantic`.
5. **CNSA 2.0 / FIPS profile defaults:**
   - TLS: pure **MLKEM1024** first, then SecP384r1MLKEM1024. Advertise X25519MLKEM768 only in the "commercial" profile, or in FIPS mode only on the OpenSSL backend.
   - Signatures: ML-DSA-87.
   - Do not use ML-KEM-512 (Go lacks it anyway).
6. **JWT, COSE and KMS signing:** design the API around external-μ (`mu = SHAKE256(tr‖M′)` computed in-process, signed by an HSM or KMS). Implement it on the Go and OpenSSL backends now. For aws-lc-rs, upstream a safe external-μ API (the module already approves it) rather than shipping our own FFI.
7. **Key storage:** store ML-DSA and ML-KEM **seeds** (FIPS 204/203 seed format). Create seeds with the module's approved RBG, then call the approved keygen-from-seed path. Never accept externally generated seeds in FIPS mode (the "externally loaded SSP" caveat). On AWS-LC, do not export seeds of module-generated keys until a lab confirms it.
8. **FIPS-mode ML-DSA context strings:** cap at **128 bytes** on the AWS-LC backend (tested 0–1024 bits) and 255 bytes elsewhere. Reject longer ones with a clear error.
9. **Validate inputs ourselves.** Run FIPS 203 §7.2/§7.3 key checks in our wrapper before calling Go's ML-KEM. The checks are cheap and close the CAVP gap shown in this table.
10. **Defer our own module.** Track the CMVP revision (due 2026-12-19) and the FAR rule. Plan a pure-Rust module submission only after both are published. Budget CAVP, ESV and ≈1 year in queue.

## Open questions

1. Will AWS add AWS-LC FIPS 4.1.0 and 4.2.0 to #5595/#5596 (Management Manual NSRL/UPDT scenarios)? When would the crates' bundled source then match a certified version? No public statement was found. AWS-LC 5 is already in Review [18][47].
2. Does a CSTL accept aws-lc-fips-sys's build deviations (`BORINGSSL_PREFIX` symbol prefixing, `BUILD_TESTING=OFF`, `no_default_flags`) as conforming to SP §11.1? Do the aws-lc-rs 1.19.0 bindings work against a system 4.0.0 install? [4][20][23]
3. Is the empty Input–Output column for ML-DSA/ML-KEM private keys and seeds in the Go SP a drafting gap or a real restriction? It bears directly on `mldsa.NewPrivateKey(seed)` and `Bytes()` in FIPS mode. Ask Geomys [6][35].
4. How did Lightship satisfy the IG D.S ML-KEM key-check requirement for Go, given that no key-check functions appear on A8028? [6][39]
5. What will the CMVP revision and FAR proposed rule (due ≈2026-12-19) say? Does "covered contractors" include SaaS vendors shipping our library? [43]
6. Do CMVP or CSTLs treat AL2023-tested AWS-LC modules as portable to Ubuntu, RHEL or Debian under the "compatible operating system" rule? [40]

## Verification of the 8 most load-bearing claims (re-checked against primary sources)

| # | Claim | Result | Source |
|---|---|---|---|
| 1 | #5595/#5596 cover "AWS-LC FIPS 4.0.0" from commit `1276fc7d`; tested OEs are AL2023 only; vendor-affirmed N/A | Confirmed in both SP PDFs (§2.2, §11.1) | [2][4] |
| 2 | aws-lc-rs 1.18.0 / 1.18.2 / 1.19.0 bundle 4.1.0 / 4.2.0 / 4.2.0, all ahead of `1276fc7d` with `crypto/fipsmodule` diffs | Confirmed via GitHub API (submodule SHAs, base.h, compare) | [15][16] |
| 3 | rustls 0.23.48 requires aws-lc-rs ≥1.18 yet its manual cites #4816; rustls main cites #5314 | Confirmed (Cargo.toml, docs.rs, lib.rs) | [24][25][26] |
| 4 | The certified Go zip `v1.26.0-cd900eea` is not in go1.27.4 / go1.26.11; it is on the release branches | Confirmed (lib/fips140 at tags and branches; go.dev/dl) | [31][33] |
| 5 | External μ is approved in all three SPs | Confirmed (Approved Algorithms tables) | [4][6][8] |
| 6 | Only #5586 claims KEM-Hybrid SFIs for the three RFC 10024 groups; AWS-LC 4 has no TLS 1.3 KDF CVL | Confirmed (SFI tables; KDF TLS row) | [4][6][8] |
| 7 | Go's ML-KEM CAVP functions list no key checks; IG D.S requires them unless shown otherwise | Confirmed (SP Table 6; IG p. 229) | [6][39] |
| 8 | Neither the FAR proposed rule nor the CMVP revision has been published | Confirmed absence in FR API, public inspection, CMVP notices, IG and MM change logs as of 2026-12-04; absence can't be proven exhaustively | [44][48][39][40] |

## Sources

1. NIST CMVP Certificate #5595, AWS-LC 4 Cryptographic Module (dynamic) — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595 — validation date, sunset, caveat, ML-KEM/ML-DSA listed
2. Security Policy 140sp5595 (v1.5, 2026-11-02) — https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5595.pdf — "AWS-LC FIPS 4.0.0", AL2023-only OEs, commit `1276fc7d`, `-DBUILD_SHARED_LIBS=1`
3. NIST CMVP Certificate #5596, AWS-LC 4 (static) — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596 — algorithms list, dates
4. Security Policy 140sp5596 (v1.6, 2026-11-04) — https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5596.pdf — OEs, ML-KEM key checks, External Mu, expanded key format, seed SSP I/O, KDF TLS v1.0–1.2 only, §11.1 recipe
5. NIST CMVP Certificate #5581, Go Cryptographic Module — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581 — dates, caveat, A8028, TLS v1.3 KDF
6. Security Policy 140sp5581 — https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf — `v1.26.0-cd900eea.zip`, tested and vendor-affirmed OEs, ML-KEM 768/1024 without key checks, External Mu, SSP tables
7. NIST CMVP Certificate #5586, OpenSSL FIPS Provider — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586 — dates, caveats, A9077
8. Security Policy 140sp5586 (v1.3, 2026-11-18) — https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5586.pdf — OEs, KEM-Hybrid SFIs, X25519 no-security-claimed, external entropy, seed I/O, §11.1
9. Security Policy 140sp4816 (AWS-LC 2.0 static) — https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp4816.pdf — AWS-LC-FIPS-2.0.0, AL2/AL2023 OEs
10. NIST CMVP Certificate #5314, AWS-LC 3 (static) — https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5314 — ML-KEM yes, ML-DSA no, 2026-06-05
11. Security Policy 140sp5298 (AWS-LC 3 dynamic) — https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5298.pdf — AWS-LC-FIPS-3.1.0, AL2023 OEs
12. aws-lc-rs v1.18.0 release notes (2026-08-07) — https://github.com/aws/aws-lc-rs/releases/tag/v1.18.0 — switch to FIPS 4.x, pin `<1.18.0` for 3.x, ML-DSA stable, digest-verify behavior change
13. aws-lc-rs v1.19.0 release notes (2026-10-28) — https://github.com/aws/aws-lc-rs/releases/tag/v1.19.0 — aws-lc-fips-sys 0.14.4 "AWS-LC FIPS 4.2.0 snapshot"
14. aws-lc-rs v1.17.4 release notes (2026-09-01) — https://github.com/aws/aws-lc-rs/releases/tag/v1.17.4 — 1.17 line stays on FIPS v3 (3.6.0)
15. aws-lc-rs tree at v1.18.0 / v1.18.2 / v1.19.0 / main (aws-lc-fips-sys submodule and Cargo.toml) — https://github.com/aws/aws-lc-rs/tree/v1.19.0/aws-lc-fips-sys — submodule SHAs, crate versions
16. aws-lc compare, certified commit to aws-lc-rs 1.19.0 bundle — https://github.com/aws/aws-lc/compare/1276fc7d9cd0f509000294e9657914c3a23e65d2...b67630c7c8d83d418f036233679525f432f5a9fd — commits ahead, fipsmodule file diffs, version strings
17. AWS-LC v4.0.0 release (2026-06-02) — https://github.com/aws/aws-lc/releases/tag/v4.0.0 — LTS 4.0.0, FIPS cherry-picks
18. AWS-LC FIPS.md (main) — https://github.com/aws/aws-lc/blob/main/crypto/fipsmodule/FIPS.md — #5595/#5596 mapping, platform limitations, AWS-LC 5 in process, E280
19. aws-lc-rs README (main) — https://github.com/aws/aws-lc-rs/blob/main/aws-lc-rs/README.md — `fips` binds "AWS-LC-FIPS 4.x", version table, no certificate named
20. aws-lc-fips-sys README (main, v1.19.0) — https://github.com/aws/aws-lc-rs/blob/main/aws-lc-fips-sys/README.md — static on Linux, shared required on macOS/Windows, `AWS_LC_FIPS_SYS_SYSTEM_DIR`, stale "3.0.x" text
21. aws-lc-rs User Guide, platform support — https://aws.github.io/aws-lc-rs/platform_support.html — FIPS targets; WASM not FIPS
22. aws-lc-rs 1.19.0 `pqdsa/key_pair.rs` and `pqdsa/signature.rs` — https://github.com/aws/aws-lc-rs/blob/v1.19.0/aws-lc-rs/src/pqdsa/key_pair.rs — `from_seed`, `to_pkcs8v1`, no external-μ or ctx API
23. aws-lc-rs builder `cmake_builder.rs` (v1.19.0) — https://github.com/aws/aws-lc-rs/blob/v1.19.0/builder/cmake_builder.rs — `BORINGSSL_PREFIX`, `FIPS=1`, shared or static, build flags
24. rustls manual, FIPS (0.23.48) — https://docs.rs/rustls/latest/rustls/manual/_06_fips/index.html — "covered by FIPS 140-3 certificate #4816"
25. rustls v/0.23.48 Cargo.toml and Cargo.lock — https://github.com/rustls/rustls/blob/v/0.23.48/Cargo.toml — `aws-lc-rs = "1.18"`, lock 1.19.0 / fips-sys 0.14.4
26. rustls main `rustls-aws-lc-rs/src/lib.rs` — https://github.com/rustls/rustls/blob/main/rustls-aws-lc-rs/src/lib.rs — `FipsStatus::certified(".../certificate/5314")`
27. rustls hybrid and kx FIPS logic — https://github.com/rustls/rustls/blob/v/0.23.48/rustls/src/crypto/aws_lc_rs/pq/hybrid.rs and https://github.com/rustls/rustls/blob/main/rustls-aws-lc-rs/src/kx.rs — "first element controls approval"; "liberal interpretation" of FIPS-pending
28. DataDog/saluki issue #2875 (2026-10-21) — https://github.com/DataDog/saluki/issues/2875 — secondary: 1.18 moves to 4.x; recent rustls requires ≥1.18
29. Go, FIPS 140-3 Compliance — https://go.dev/doc/security/fips140 — #5247/#5581, "available from Go 1.26.12, Go 1.27.5, and Go 1.28", unsupported platforms, caveats
30. Geomys, "Go and FIPS 140 November update" — https://buttondown.com/geomys-fips140/archive/go-and-fips-140-november-update-2027/ — final module in Go 1.26.12/1.27.5; ML-DSA new; hybrids use ML-KEM; v1.28.0 testing starts in December
31. Go `lib/fips140` at master, go1.27.4, go1.26.11 and release branches — https://github.com/golang/go/tree/master/lib/fips140 , https://github.com/golang/go/tree/go1.27.4/lib/fips140 — zip names, fips140.sum, certified.txt
32. Go commit "lib/fips140: re-seal v1.26.0" (2026-11-18; CL 826344) — https://go-review.googlesource.com/c/go/+/826344 — re-seal from cd900eea; SP will be updated
33. Go downloads JSON — https://go.dev/dl/?mode=json&include=all — newest releases go1.27.4 and go1.26.11
34. Go `crypto/tls/defaults_fips140.go` — https://github.com/golang/go/blob/master/src/crypto/tls/defaults_fips140.go — FIPS-allowed curves incl. X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024; ML-DSA signature schemes
35. Go `crypto/mldsa` (`mldsa_fips140v1.26.go`, `mldsa_fips140v1.0.go`, `mldsa.go`) — https://github.com/golang/go/tree/master/src/crypto/mldsa — `NewPrivateKey(seed)`, `Bytes()`, `crypto.MLDSAMu`, `Options.Context`, v1.0.0 stub
36. OpenSSL Library downloads — https://openssl-library.org/source/ — 3.5.9 → #5586; "MUST NOT build and use their own FIPS provider"; current releases
37. OpenSSL 3.5 EVP_SIGNATURE-ML-DSA(7) — https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/ — `mu`, `context-string`, `deterministic` params
38. rustls-openssl `src/kx_group/kem.rs` — https://github.com/tofay/rustls-openssl/blob/main/src/kx_group/kem.rs — X25519MLKEM768 delegated to OpenSSL by name (crates.io 0.4.2)
39. NIST/CCCS, Implementation Guidance for FIPS 140-3 and the CMVP (last update 2026-12-03) — https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf — IG D.S Scenarios 1/2, key checks, combiners, Add. Comment 8a; change log
40. CMVP FIPS 140-3 Management Manual v2.8 (2026-11-20) — https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS-140-3-CMVP%20Management%20Manual.pdf — §7.9 vendor/user porting, "no statement" language, VAOE
41. CMVP, "KEM Hybrid guidance related to SP800-140Br1" (2026-04-08) — https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/Module%20Processes/Use%20of%20KEM%20Hybrid%20with%20SP800-140Br1.pdf — how KEM-Hybrid SFIs must be documented
42. RFC 10024, PQ/T Hybrid Key Agreement for TLS 1.3 (August 2026) — https://www.rfc-editor.org/rfc/rfc10024 — codepoints, §5 FIPS ordering text
43. Executive Order 14412 (GovInfo DCPD-202600417) — https://www.govinfo.gov/content/pkg/DCPD-202600417/html/DCPD-202600417.htm — §6(b) CMVP revision, §6(c) FAR rule, 180 days, signed 2026-06-22
44. Federal Register API queries (term "post-quantum" since 2026-06-01; FAR proposed rules since 2026-10-01; current public inspection) — https://www.federalregister.gov/api/v1/documents.json — no FAR PQC/FIPS proposed rule found
45. Federal Register, "Securing the Nation Against Advanced Cryptographic Attacks" (2026-06-25) — https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks — EO publication
46. NIST IR 8547 (final, October 2026; ERB-approved 2026-10-21) — https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf — "NIST is also revising CMVP processes to accelerate…"
47. CMVP Modules In Process List — https://csrc.nist.gov/Projects/cryptographic-module-validation-program/modules-in-process/Modules-In-Process-List — AWS-LC 5 in Review; BoringCrypto, Bouncy Castle and wolfCrypt entries
48. CMVP Notices — https://csrc.nist.gov/projects/cryptographic-module-validation-program/notices — no 2026 notice
49. R Street, "The Certification Bottleneck…" (2026-10-19) — https://www.rstreet.org/commentary/the-certification-bottleneck-how-the-u-s-government-is-slowing-its-own-post-quantum-migration/ — 203 modules in process, 348-day average (January 2026)
50. CSA Research Note on NIST IR 8547 / EO 14412 (search-returned, secondary) — https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/ — derived 2026-12-19 due date (180-day clock)
