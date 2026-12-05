---
title: "PQC in the browser, Node.js and mobile: what frontend developers can use today"
date: 2026-12-04
status: research
dimension: 12-frontend-mobile
accessed: 2026-12-04
---

# PQC in the browser, Node.js and mobile: what frontend developers can use today

Access date for every source: **2026-12-04**. Numbers in square brackets point to the [Sources](#sources) list.

> [!note] Research limits
> The session's WebSearch budget ran out partway through. After that I only fetched primary URLs directly. Items I could not confirm are marked **(UNVERIFIED)**, with a note on what I tried. These include the Android-platform Conscrypt version mapping, the exact title and number of the newest NSA advisory, and WebAuthn authenticator support for ML-DSA.

## Summary

- **Server-side JavaScript has native ML-KEM and ML-DSA today.** Node.js 24.7.0+ exposes both through WebCrypto (Stability 1.1, needs OpenSSL ≥ 3.5) [2]. Deno 2.9 (2026-06-25) implements the full WICG "Modern Algorithms" set, including SLH-DSA [8]. Bun 1.4 (2026-08-20) supports ML-KEM-768/1024 and ML-DSA [9]. Cloudflare Workers has ML-KEM-768/1024 and ML-DSA-44/65/87 behind the `webcrypto_modern_algorithms` flag [10][11].
- **Browsers are single-engine for now.** Chromium ships ML-KEM-768/1024, ML-DSA-44/65/87, X-Wing and ChaCha20-Poly1305 in WebCrypto from **M155** (stable 2026-10-06) on desktop, Android and WebView [5][6]. Firefox added **ML-KEM only, behind a pref** (`dom.webcrypto.encapsulation.enabled`) in 157 (2026-09-29). It is still off by default in Release as of today (current Release is 161), and ML-DSA is still an open bug [13][14]. I found **no shipped WebCrypto PQC in Safari**. WebKit's position is "neutral", with "looking at implementing" (2026-04) [12].
- **A proposed update to Google's modern-web guidance (a tracker issue opened 2026-12-03 and still "In review", not published guidance) flags the interop gap.** Chromium PQC keys "throw `NotSupportedError` when imported or verified natively in Firefox/Safari". A downgrade from a classical-only peer can be silent. The guidance proposes "a vetted JS/WASM PQC fallback with WebCrypto as the native fast path" [15].
- **TLS in the browser is already post-quantum for key exchange.** Chrome and Edge 131+, Firefox 132+ (desktop) and 145+ (Android), and Safari/iOS 26+ use X25519MLKEM768 by default. No browser accepts PQ *certificates* in the Web PKI yet [17][18]. Apple says TLS is "sufficient" for most apps. Application-layer PQC is for E2EE, where the server must not see data, and for signing [19].
- **No pure-JS or WASM PQC library has had an independent audit.** noble-post-quantum says "has not been independently audited yet" and "does not claim constant-time execution" [22]. liboqs-js "has not received a formal security audit" and does not zeroize [25]. The noble *curves* package has four audits, the latest by Trail of Bits in Aug 2026 [24]. That shows a JS crypto audit path exists.
- **Keys in WASM or JS memory are always extractable by same-origin script.** Only a native `CryptoKey` created with `extractable:false` keeps key bytes away from JS [32], and it can be stored in IndexedDB because `CryptoKey` is a serializable object [32b]. For PQC this works natively only in Chromium today. Everywhere else the best option is a seed wrapped under a non-extractable AES-256-GCM key, optionally derived through the WebAuthn PRF extension [31].
- **The interop key formats are settled.** RFC 9964 (May 2026) defines the `AKP` JWK/COSE key type with a 32-byte seed `priv` for ML-DSA and COSE algs −48/−49/−50 [29]. The WICG draft reuses AKP for ML-KEM (64-byte `d‖z` seed) and the hybrids (the hybrid KEM `raw-seed` is **32 bytes**, per `draft-irtf-cfrg-hybrid-kems-12` DeriveKeyPair) [1]. Build to these formats, not to expanded secret keys.
- **Packaging.** wasm-bindgen moved to its own org and is active (latest 0.2.130, published to crates.io 2026-10-30) [35][36]. wasm-pack now lives at `wasm-bindgen/wasm-pack` [37], and experienced users recommend driving `wasm-bindgen` CLI and `wasm-opt` directly [38]. Cloudflare Workers only accepts pre-compiled Wasm modules [42]. Strict-CSP sites must add `'wasm-unsafe-eval'` [43]. napi-rs v3 can emit a WASI fallback, but threads need cross-origin isolation [39][40].
- **Mobile has native PQC.** iOS, macOS and the other Apple OSes **26.0** have CryptoKit `MLKEM768/1024`, `MLDSA65/87`, `XWingMLKEM768X25519` and Secure Enclave variants [20][21]. **Android 17** Keystore has hardware-backed ML-DSA-65/87 [44]. Unbundled Conscrypt 2.6+ has ML-KEM, ML-DSA, SLH-DSA and X-Wing, with TLS X25519MLKEM768 on by default from 2.7.0 [45]. react-native-quick-crypto 1.x (Nitro) mirrors Node's ML-KEM, ML-DSA and SLH-DSA APIs [46].
- **DX precedent.** The winning pattern is panva/jose plus age/typage plus noble. That means zero-dependency, tree-shakeable ESM, native WebCrypto when present, small purpose-named functions, seeds as the canonical private key, and explicit algorithm identifiers on the wire [15][22][27][28].

---

## 1. WebCrypto and server JS runtimes: spec and shipping status

### 1.1 The spec: "Modern Algorithms in the Web Cryptography API"

- **Status.** WICG **Draft Community Group Report dated 2026-10-23**. It is "an unofficial proposal" and **not on the W3C Standards Track**. Editors are Daniel Huigens (Proton) and Filip Skokan (Okta, the panva/jose author) [1].
- **Algorithms.** ML-KEM, hybrid KEMs, ML-DSA, SLH-DSA, AES-OCB, ChaCha20-Poly1305, SHA-3, cSHAKE, TurboSHAKE, KangarooTwelve, KMAC and Argon2 [1].
- **New SubtleCrypto surface.** `encapsulateKey`/`encapsulateBits`, `decapsulateKey`/`decapsulateBits`, `getPublicKey` (derives a public key from a private key) and a static `SubtleCrypto.supports()` for feature detection. New key formats are `raw-public`, `raw-private`, `raw-seed` and `raw-secret` [1].
- **ML-KEM.** Names are `ML-KEM-512`, `ML-KEM-768` and `ML-KEM-1024`. The shared key length is fixed: "Return 256". `raw-seed` import: "If the length in bits of data is not 512 then throw a DataError" (the `d‖z` seed). JWK uses `kty:"AKP"` from RFC 9964 [1].
- **ML-DSA.** `ContextParams.context` is optional and has a **255-byte max** (OperationError above that, on both sign and verify). `raw-seed` is the 32-byte ξ ("If the length in bits of data is not 256 then throw a DataError"), and "In order to be able to export the seed ξ, it needs to be stored as part of the generated key material". Formats are `spki`, `pkcs8`, `raw-public`, `raw-seed` and `jwk` (AKP). Sign calls "the ML-DSA.Sign signing algorithm, as specified in Section 5.2 of [FIPS-204]", which is **pure ML-DSA** (FIPS 204 Algorithm 2; hedged by default, with the deterministic variant left to the implementation). No HashML-DSA or external-μ operation is defined [1].
- **Hybrid KEM JWK `alg` names.** `MLKEM768-P256`, `MLKEM768-X25519` and `MLKEM1024-P384`, with seed-only `priv` (32-byte `raw-seed`). Encapsulate/decapsulate and the public key length are defined by `draft-irtf-cfrg-concrete-hybrid-kems-04`, while generate/import cite DeriveKeyPair in `draft-irtf-cfrg-hybrid-kems-12` (both dated July 2026 in the spec's bibliography) [1]. noble documents that its `ml_kem768_x25519` "implements X-Wing" [22]. Chrome markets the same hybrid as "X-Wing" [5].
- **Normative escape hatch.** "None of the algorithms defined here are required to be implemented." A UA that implements an algorithm must implement all of its operations [1]. Interop therefore requires feature detection, not version sniffing.

### 1.2 Browser shipping status (as of 2026-12-04)

| Engine | WebCrypto PQC status | Algorithms | Evidence |
|---|---|---|---|
| **Chromium** (Chrome, Edge, etc.) | **Shipped, M155** (stable 2026-10-06 per chromiumdash) on desktop, Android and WebView. Origin trial M151–154. The Intent to Ship (2026-09-02) said 154; ChromeStatus records `shipped_milestone: 155` and lists the entry in the M155 release notes (its stage field still reads "Proposed", so confirm with `SubtleCrypto.supports()` at runtime) | ML-KEM-768, ML-KEM-1024, ML-DSA-44/65/87, X-Wing (MLKEM768-X25519), ChaCha20-Poly1305. **Not** ML-KEM-512, SLH-DSA, SHA-3 or Argon2 | [4][5][6][7] |
| **Firefox** | **Experimental, off by default** since 157 (released 2026-09-29), pref `dom.webcrypto.encapsulation.enabled`, on by default in Nightly. MDN's experimental-features table still shows Release = off; current Release is 161.0.1. The ML-DSA bug 2084912 is NEW. The meta bug 1981476 has no target milestone | ML-KEM-512/768/1024 with `raw-public`/`raw-seed`. JWK and pkcs8 (import only) for ML-KEM landed in bug 2074087 with target **162**, so it is in Beta/DevEdition only and not yet in Release | [13][14] |
| **Safari/WebKit** | **Not shipped** (none found). Position `neutral` (2026-04-16): "We are looking at implementing ML-KEM, ML-DSA, and SHA-3"; "We have reservations about including Argon2" | none | [12] |

Mozilla's formal position (2025-08-14) is "neutral". It is "not enthusiastic about adding more capabilities to WebCrypto given the idiosyncratic API", and suggests synchronous WASM for bulk crypto [16]. In the Chromium I2S, the signals read: "Firefox is shipping anyway", and "Everyone is neutral because no one likes the Web Crypto API, but everyone agrees we should add PQC to it" [5].

> [!warning] Silent-downgrade hazard
> A tracker issue in Google's modern-web-guidance repo (opened 2026-12-03, status "In review", proposing guidance updates rather than published guidance) says Chromium-generated `MLKEM768-X25519` and `ML-DSA-65` keys "throw `NotSupportedError` when imported or verified natively in Firefox/Safari". It also says a Chromium sender facing a classical-only recipient may "silently fall back to classical-only encryption". It recommends an "explicit algorithm/suite identifier authenticated in" the AAD or signature context, instead of inferring the algorithm from key length [15].

### 1.3 Server and edge JS runtimes

| Runtime | First version | WebCrypto (`crypto.subtle`) | `node:crypto` | Notes | Source |
|---|---|---|---|---|---|
| **Node.js** | WebCrypto: **24.7.0**. `node:crypto` ML-DSA keys **24.6.0**, ML-KEM **24.7.0**, SLH-DSA **24.8.0**. Hybrid KEMs in WebCrypto **26.10.0** (the docs list no backport; the earlier claim of 25.9.0/24.18.0 backports is not supported by the docs — 25.9.0 is when TurboSHAKE/KangarooTwelve landed) | ML-DSA-44/65/87, ML-KEM-512/768/1024, `MLKEM768-P256`, `MLKEM768-X25519`, `MLKEM1024-P384`, plus `encapsulate*`, `getPublicKey`, `supports()`. **No SLH-DSA in WebCrypto** | `generateKeyPair('ml-kem-768')`, `encapsulate()`/`decapsulate()`, sign/verify with ML-DSA and SLH-DSA (12 sets). `raw-*` export formats in 26.0.0. JWK for ML-KEM/SLH-DSA in 26.1.0 | WebCrypto PQC is **"Stability: 1.1 – Active development"**. Every PQC algorithm carries "[^openssl35]: Requires OpenSSL >= 3.5", which matters for distro Node builds linked to the system OpenSSL | [2][3] |
| **Deno** | **2.9** (2026-06-25) adds the full set. (An earlier 2.8.2 ML-KEM/ML-DSA release is UNVERIFIED; the 2.9 post does not mention 2.8.2) | ML-KEM-512/768/1024, ML-DSA-44/65/87 (JWK), **SLH-DSA (all 12)**, ChaCha20-Poly1305, SHA-3, cSHAKE, TurboSHAKE, K12, KMAC, Argon2, synchronous `supports()`. The `crypto.subtle` implementation was ported to Rust | not covered in the post | Broadest WebCrypto coverage of any runtime | [8] |
| **Bun** | **1.4** (2026-08-20) | ML-DSA (3 sets), ML-KEM 768/1024 with the four encapsulation methods. Keys survive `structuredClone` | `generateKeyPair`, sign/verify, AKP JWK | "ML-KEM-512 and SLH-DSA are not yet available, because BoringSSL does not expose them via `EVP_PKEY`". "`crypto.encapsulate()`/`decapsulate()` land in a later release" | [9] |
| **Cloudflare Workers** | changelog entry (URL slug 2026-09-28, page dated 2026-10-01), blog 2026-10-01 | ML-KEM-768/1024, ML-DSA-44/65/87, `encapsulate*`, `getPublicKey`, `supports()`, JWK. Backed by BoringSSL | — | **Opt-in** via the `webcrypto_modern_algorithms` compat flag. "ML-KEM-512 and the draft's other algorithms are not supported". "The API may change as the draft evolves" | [10][11] |

TLS defaults on the server side: Node.js has X25519MLKEM768 on by default from 24.5.0 and 22.20.0, via bundled OpenSSL 3.5 [17].

---

## 2. JavaScript and WASM implementations; constant-time, zeroization and key storage

### 2.1 Main options

| Library | Lang / backend | Algorithms | Audit | Size / perf | CT / zeroization claims | Source |
|---|---|---|---|---|---|---|
| **@noble/post-quantum** (paulmillr) | Pure TS | ML-KEM, ML-DSA, SLH-DSA, Falcon (Round 3, "not FN-DSA"). Hybrids: `ml_kem768_x25519` (X-Wing), `ml_kem768_p256`, `ml_kem1024_p384` | **"The library has not been independently audited yet."** Self-audit at 0.6.1 (Apr 2026). An ACVP reproducibility study is "not an audit" | "7KB (gzipped) ML-KEM". Apple M4: ML-DSA-65 keygen 719, sign 294, verify 610 ops/s | "does not claim constant-time execution". "ML-DSA signing uses rejection loops, early-exit norm checks and conditional arithmetic" | [22][23] |
| **@noble/curves** (for the classical half of hybrids) | Pure TS | ECC | Trail of Bits (Feb 2023, **Aug 2026** "in collaboration with OpenAI"), Kudelski (Sep 2023), Cure53 (Sep 2024) | — | "JIT-compiler and Garbage Collector make 'constant time' extremely hard to achieve". "bigints are immutable and don't have a method to zeroize". `.fill(0)`: "there are no guarantees in JS" | [24] |
| **mlkem / @webpqc/mlkem** (dajiaji) | Pure TS | ML-KEM only | none stated. Passes published test vectors | 3.1.0 published 2026-12-04 | **"Uses the native ML-KEM of the Web Cryptography API when the runtime has it"**. Explicit `destroy()` | [26] |
| **@oqs/liboqs-js** | Emscripten + liboqs 0.15.1, WASM SIMD | 103 algorithms, including ML-KEM, ML-DSA and SLH-DSA | "has not received a formal security audit". liboqs: "WE DO NOT CURRENTLY RECOMMEND RELYING ON THIS LIBRARY IN A PRODUCTION ENVIRONMENT" | ~80–160 KB per algorithm module | "Keys and secrets are not automatically zeroed (limitation of JavaScript/WASM)". Manual `destroy()` because WASM memory isn't GC'd | [25] |
| **subtlepq** (VESvault) | liboqs WASM | WebCrypto **polyfill** for ML-KEM/ML-DSA per the WICG draft | not stated | "75 KB for all six ML-KEM/ML-DSA parameter sets" (per the OQS listing) | — | [27a] |
| **libsodium.js** | Emscripten + pure-JS fallback | libsodium **1.0.22** (2026-04) adds `crypto_kem_mlkem768_*()` and X-Wing via `crypto_kem_*()`: "X-Wing is the recommended KEM for most applications". Whether libsodium.js wraps 1.0.22 yet is UNVERIFIED | libsodium core is widely reviewed. The JS wrapper had no separate audit listed | standard ~290 KB, sumo ~375 KB (min+gz) | `memzero()` helper. Heap-resident state with explicit `free()` | [33][34] |
| **libcrux** (Cryspen, Rust) | Rust, formally verified (hax/HACL*) | ML-KEM, ML-DSA crates | pre-release (<0.1). Firefox uses "formally verified implementations of ML-KEM and ML-DSA" (library not named) | — | "Executables compiled from the code in this repository are _not_ verified to be side-channel resistant". "zeroization ... is on a best-effort basis". wasm32 support UNVERIFIED (a `wasm-demo` directory exists) | [47][18b] |

> [!warning] Timing leaks are real in lattice code
> KyberSlash (TCHES 2025) found secret-dependent division timings in "several implementations (including the official reference code)" of Kyber. Keys were recovered "within minutes" (KyberSlash2) and in "a few hours" (KyberSlash1) on a Raspberry Pi 2 (Arm Cortex-A7) and an Arm Cortex-M4 [48]. JS engines and WASM compilers do their own lowering of `/` and `%`. A Rust core that is constant-time at the source level still has to be **re-checked at the WASM and machine-code level for each target**.

### 2.2 Constant-time and zeroization caveats specific to JS and WASM

- **JIT and GC.** Tier-up, deoptimisation, inline caches and GC pauses make wall-clock timing input-dependent in ways the author cannot control. noble targets only "algorithmic constant time" [24].
- **BigInt.** BigInts are immutable and cannot be wiped. Never put secrets in `bigint` [24]. noble-post-quantum's Falcon uses "bigint paths" and floating point [22].
- **WASM.** Standard Wasm has no constant-time semantics. CT-Wasm (Watt et al., POPL 2019) needed a "type-driven strict extension to WebAssembly" to guarantee timing-channel resistance [49]. The host engine (V8 Liftoff/TurboFan, SpiderMonkey, JSC) chooses the machine instructions. Constant-time properties must be re-validated at runtime, e.g. with dudect-style statistical tests in each engine. *(Inference; no single authority states this rule.)*
- **Memory.** WASM linear memory only grows. A `memory.grow` can leave old secrets in the previous `ArrayBuffer` backing, and any JS holding the `memory.buffer` can read all of it. liboqs-js says secrets "are not automatically zeroed" [25]. libsodium.js requires explicit `free()` [34]. `Uint8Array.fill(0)` carries "no guarantees in JS" [24].
- **Same-origin script access.** Any key in JS or WASM memory is readable by XSS or a malicious dependency. This is a capability difference, not just a side-channel issue (see 2.3).

### 2.3 Key storage options in the browser

| Option | Protects against | Doesn't protect against | PQC today |
|---|---|---|---|
| **Native `CryptoKey`, `extractable:false`, stored in IndexedDB** | Exfiltration of key bytes: "exportKey() or wrapKey() will throw an exception if used to extract it" [32]. `CryptoKey` has serialization steps, so it can be stored in IndexedDB "without ever exposing that key material to the application" [32b] | XSS *using* the key as an oracle while the page is compromised | Chromium M155+ only (ML-KEM/ML-DSA). Firefox ML-KEM behind a pref |
| **Seed wrapped under a non-extractable AES-256-GCM `CryptoKey`** (WASM/noble fallback) | At-rest theft of IndexedDB contents | Runtime XSS; seed visible in memory during use | Works everywhere. AES-256 is unaffected by Shor |
| **WebAuthn PRF-derived wrapping key** | Requires user presence and the authenticator. "symmetric key for end-to-end encryption, seeded with a value from the server and unique for that credential" [31] | Authenticators without PRF ("Fewer authenticators support the generation of outputs when creating credentials") [31] | PRF output feeds HKDF to an AES-256 KEK that wraps the ML-KEM/ML-DSA seed. typage already does passkey-based encryption via PRF [28] |
| **Passkeys as the PQ signature** | — | — | **Not available.** WebAuthn Level 3 became a W3C Recommendation on **2026-08-25**. The algorithms in its text are EdDSA/ES256/ES384/ES512/RS256, and no ML-DSA appeared in the portion I read [30]. RFC 9964 registers COSE ML-DSA alg ids (−48/−49/−50) that authenticators *could* adopt [29]. Shipping authenticator support is **UNVERIFIED** |

---

## 3. Packaging a Rust core for npm

### 3.1 Tooling status

- **wasm-bindgen.** In July 2025 the rustwasm org was sunset. "The wasm-bindgen repository is going to be transferred to a new wasm-bindgen organization", and the rest was archived in September 2025 [35]. It is active at `github.com/wasm-bindgen/wasm-bindgen`. The latest release is **0.2.130** (crates.io, 2026-10-30); 0.2.129 was published 2026-09-25 [36].
- **wasm-pack.** The 2025 post listed it for archiving unless existing maintainers asked for a transfer [35]. Today `rustwasm/wasm-pack` resolves to **`wasm-bindgen/wasm-pack`**, which is not archived (330 open issues) [37]. Practitioners recommend dropping it: "always use `--target web`", pin `wasm-opt`, and "The autogenerated package.json is nearly never what you want" [38].
- **napi-rs v3** (2025-07-07). Can "compile your project into `WebAssembly` with almost no code changes". `wasm32-wasip1-threads` is the default WASI target [39]. The loader falls back to `@scope/pkg-wasm32-wasi` when no native binary matches. Threads need `SharedArrayBuffer`, so browsers need **cross-origin isolation**. "A WASI build isn't automatically equivalent to a native addon" [40].
- **uniffi-bindgen-react-native** (Filament, funded by Mozilla and LiveKit). One Rust crate produces TypeScript bindings for **React Native (JSI + Turbo Module), Web (WASM) and Node (N-API)**. It may be renamed `uniffi-bindgen-javascript` [41].

### 3.2 Bundler and runtime compatibility matrix

| Target | Loading constraint | Implication | Source |
|---|---|---|---|
| **Vite** | Follows the Wasm ESM-integration proposal. `?init` for manual instantiation. For SSR builds "Node.js compatible runtimes are only supported" (relies on `node:fs`) | Ship a JS loader that takes a URL (`new URL('./x.wasm', import.meta.url)`) instead of relying on bundler magic | [50] |
| **Nitro / TanStack Start SSR** | Nitro's config page doesn't document WASM. unwasm (UnJS) provides `.wasm` imports. `esmImport:true` is "Required on Cloudflare Workers". `lazy:true` covers runtimes without TLA | Test TanStack Start on node-server and Cloudflare presets in CI. Whether Nitro uses unwasm internally is UNVERIFIED | [51][52] |
| **Cloudflare Workers** | `WebAssembly.instantiate()` "only supports pre-compiled modules". No threads. SIMD supported. Size affects startup | **Never inline base64 WASM** for Workers. Ship a `.wasm` file imported as a module (`workerd` export condition). Prefer native WebCrypto when the flag is on | [42][10] |
| **Node / Deno / Bun** | Native PQC is available (§1.3) | Default to native. WASM is only a fallback for old Node (<24.7) or OpenSSL < 3.5 | [2][3][8][9] |
| **Browsers with strict CSP** | Without `'wasm-unsafe-eval'` in `script-src`, "WebAssembly is blocked from loading and executing" | The WASM path costs CSP strictness. Pure-JS (noble) and native WebCrypto paths don't | [43] |
| **React Native** | Hermes has no WebAssembly (UNVERIFIED in this session) | Use JSI/Nitro/UniFFI native bindings, not WASM | [41][46] |

### 3.3 Recommended package shape (opinion, grounded in the above)

- **ESM-first.** jose's model is "no dependencies and it exports tree-shakeable ESM", with CJS via `require(esm)` [27]. Use per-algorithm subpath exports (`/ml-kem`, `/ml-dsa`, `/hybrid`), like noble's `@noble/post-quantum/ml-kem.js` [22].
- **Conditional exports.** `workerd` imports `.wasm` as a module. `browser` uses `fetch` + `instantiateStreaming` from `import.meta.url`. `node`/`deno`/`bun` go native-first. `react-native` points to the native module.
- **Hand-written `.d.ts`** with branded types (`MlKem768PublicKey`, etc.) rather than wasm-bindgen's raw `Uint8Array` signatures.
- **napi-rs.** Only worth it if the project adds something native runtimes lack, for example FIPS-validated module binding or policy enforcement. Node ≥ 24.7 already has ML-KEM and ML-DSA via OpenSSL 3.5 [2][3].

---

## 4. Mobile

### 4.1 Apple

- **CryptoKit, OS 26.0.** `MLKEM768`, `MLKEM1024`, `MLDSA65`, `MLDSA87` and `XWingMLKEM768X25519` (abstract cites `draft-connolly-cfrg-xwing-kem-06`). `introducedAt` is **26.0 on iOS, iPadOS, macOS, Mac Catalyst, tvOS, visionOS and watchOS** [20]. The symbol list does not show **ML-KEM-512 or ML-DSA-44** [20]. Generic `KEM`/`KEMOneTimePrivateKey` types exist [20].
- **Secure Enclave.** `SecureEnclave.MLKEM768`, `MLKEM1024`, `MLDSA65` and `MLDSA87`, all 26.0 [21]. WWDC25 says "the ML-DSA implementation has Secure Enclave support" and "you can enforce hardware-isolated execution for ML-KEM operations" [19].
- **High-level API.** HPKE ciphersuite `XWingMLKEM768X25519_SHA256_AES_GCM_256`. Migrating "is just a change of cyphersuite and key type". Swift Crypto gives server-side API compatibility [19].
- **TLS.** "Starting in iOS 26, quantum-secure encryption in TLS is enabled by default ... for URLSession, and Network.framework". Legacy Secure Transport "will not support quantum-secure TLS" [19].

### 4.2 Android

- **Keystore (Android 17).** "Android 17 updates Android Keystore to natively support ML-DSA", exposing **ML-DSA-65 and ML-DSA-87** via `KeyPairGenerator`, hardware-isolated. KeyMint attestation chains move to PQC. **Adding "post-quantum key encapsulation into KeyMint, Key Attestation and Remote Key Provisioning" is a future plan with no date** (the post does not name ML-KEM). Play will generate hybrid ML-DSA app-signing keys (Google, 2026-03-25) [44].
- **Conscrypt (unbundled).** 2.6.0: "X25519, Ed25519, ML-DSA, SLH-DSA, ML-KEM, X-Wing", with TLS "X25519MLKEM768 and MLKEM1024". 2.7.0: "TLS uses X25519MLKEM768 by default". 2.10.0 (released "23 Nov", year not shown): "ML-KEM-768 and ML-KEM-1024 OID aliases for KeyPairGenerator, KeyFactory, and KEM", and `EXTERNAL-MU-ML-DSA` (-44, -65, -87) [45]. Which platform Android version bundles which Conscrypt is **UNVERIFIED** (searches exhausted). Cloudflare lists no Chrome-for-Android or Android platform TLS row, only Firefox 145+ [17].

### 4.3 Cross-platform

- **React Native.** react-native-quick-crypto 1.x is built on Nitro Modules ("pure C++ and JSI"), needs the New Architecture and RN ≥ 0.75, and works with Expo via prebuild. Its coverage doc marks ML-DSA-44/65/87, ML-KEM-512/768/1024 and SLH-DSA (12) generate/sign/verify, `crypto.encapsulate` and `subtle.encapsulateBits/Key` as ✅. JWK export is ❌ [46][46b]. It is backed by OpenSSL (version not stated) [46].
- **Nitro Modules.** "Fast, type-safe native modules for React Native with statically compiled bindings to JSI". C++, Swift or Kotlin [53].
- **UniFFI for React Native.** The best route for an *own Rust core*: one crate gives iOS, Android, Web (WASM) and Node [41].
- **Expo.** `expo-crypto` (SDK 58) has digest, AES-GCM, random bytes and UUID. **No PQC** [54]. PQC requires a dev build or prebuild with RNQC or a custom module.
- **Flutter.** `pqcrypto` 0.4.5 is pure Dart (ML-KEM, ML-DSA, SLH-DSA), runs on web, has no audit, and is "not a constant-time proof", with "best-effort" zeroization [55]. `oqs` 4.4.0 is Dart FFI to liboqs 0.16, from an "unverified uploader" [56]. Neither is production-grade for high-assurance use.

---

## 5. What frontend code needs PQC, and what the platform already handles

| Use case | Needs app-layer PQC? | Reasoning | Source |
|---|---|---|---|
| Ordinary HTTPS from browser or app to your server | **No, configure the server** | All major browsers and iOS 26 do hybrid ML-KEM key exchange by default. "you also need to enable it on the server side". "For most developers, using quantum-secure encryption in TLS is sufficient to protect from harvest now, decrypt later attacks" | [17][19] |
| E2EE (messaging, vaults, client-side encrypted files) where the server must not read data | **Yes, KEM (hybrid)** | "TLS protects communication between the client and the TLS terminating server, and in this example, you don't want to reveal the user data to the server" | [19] |
| Client-side signing (document signing, device-bound request signing, transaction approval) | **Yes, ML-DSA (Apple says hybrid)** | Apple recommends "post-quantum hybrid signatures built with the ML-DSA API at the application level" for user or data authentication | [19] |
| Verifying server-issued JWTs in the browser | **Usually no** | My opinion: browser-side verification is advisory, and the server is the enforcement point. If you do it, jose with RFC 9964 `ML-DSA-*` is the path | [27][29] |
| WebAuthn / passkeys | **Not yet possible** | No PQ algorithms in the WebAuthn L3 Recommendation text I read. The PRF extension is usable today to derive keys that wrap PQ seeds | [30][31] |
| Server certificate authentication (Web PKI) | **No, and not yet possible** | No browser supports PQ signatures in the Web PKI. "Chrome is not planning to add standard X.509 post-quantum certificates to the public Chrome Root Store" (MTC instead). Mozilla favours Merkle Tree Certificates and landed PQ auth for *private* PKI in Nov 2026 | [17][18] |

> [!warning] Size budget for tokens and cookies
> FIPS 204 sizes: ML-DSA-44/65/87 signatures are **2420 / 3309 / 4627 bytes**, public keys 1312 / 1952 / 2592 [57]. An ML-DSA-65 JWS signature base64url-encodes to about 4,412 characters. That alone exceeds the ~4 KB per-cookie budget most browsers honour (RFC 6265 §6.1 minimum of 4096 bytes; not re-fetched today, UNVERIFIED). PQ-signed session JWTs in cookies will break. Use opaque session IDs, or keep signatures server-side. ML-KEM-768 adds 1184 B (ek) and 1088 B (ct) per exchange [58].

**Recent NSA trigger (partly UNVERIFIED).** Mozilla's 2026-12-03 post cites an NSA press release advising an "immediate transition" to PQC (linked at nsa.gov Press-Release-View/Article/4662430, "NSA advises immediate transition to post-quantum cryptography to protect nation"; the page returned HTTP 403 to automated fetch). It also cites a joint ONCD/NSA/CISA statement (nsa.gov Article/4662453) that the cryptanalytic advances "do not present an immediate and widespread threat". In response Firefox will promote P-384 above X25519 and P-256 when hybrid is unavailable [18]. A third-party GitHub issue calls this "NSA Cybersecurity Advisory PP-26-4956" and summarises it as deprioritising 256-bit curves [59]. I could not fetch the NSA document itself, so its title, number and requirements are **UNVERIFIED**.

---

## 6. Developer-experience precedents worth copying

| Precedent | What to copy | What to avoid | Source |
|---|---|---|---|
| **panva/jose** | Zero dependencies, tree-shakeable ESM, "works across various Web-interoperable runtimes", WebCrypto-only universal build, tested against spec vectors. Already lists RFC 9964 ML-DSA for JOSE. Warns "certain algorithms may not be available depending on the runtime" | — | [27] |
| **noble** | Single-purpose subpath imports. Tiny bundles ("7KB (gzipped) ML-KEM"). Honest security sections. PGP-signed commits, "token-less GitHub CI and Trusted Publishing", "Rare releasing ... to minimize the need for re-audits" | Unaudited PQ code used as a production default | [22][24] |
| **age / typage** | Opinionated, few knobs. PQ recipients are just a new recipient type (`age1pq1...`, hybrid ML-KEM-768 HPKE, v1.3.0). `generateHybridIdentity()`. Passkey encryption via PRF. Uses noble plus "Web Crypto API when available" | — | [28][60] |
| **libsodium(.js)** | Purpose-named APIs (`crypto_box_easy`), defaults chosen for you. "X-Wing is the recommended KEM for most applications" | `await sodium.ready` friction. A 290–375 KB bundle. A "sumo" build that exposes "easy-to-misuse functions" | [33][34] |
| **WebCrypto** | Non-extractable keys. Explicit usages. `supports()` feature detection | "idiosyncratic API" (Mozilla). Huge option bags. Async everything | [1][16] |
| **Apple CryptoKit HPKE** | Migration to PQ "is just a change of cyphersuite and key type" | — | [19] |

**What makes a crypto SDK easy and safe (synthesis):**
1. Expose *protocols* (seal/open, sign/verify a token, wrap a key), not primitives, by default. Primitives go in a `hazmat` subpath.
2. Use one canonical key encoding (seed + AKP JWK) across all backends.
3. Put an algorithm id in every ciphertext or signature envelope, and authenticate it [15].
4. Detect features and never downgrade silently. Fail closed unless the policy profile allows classical fallback.
5. Use a native backend when present, a WASM or JS fallback otherwise, and report which one ran (`backend: 'webcrypto' | 'wasm' | 'js'`). Auditors and compliance teams need to know.

---

## Implications for the project

1. **Make the JS SDK native-first with a fallback.** Probe `SubtleCrypto.supports()` [1][11]. Delegate to native WebCrypto on Chromium 155+, Node 24.7+, Deno 2.9+, Bun 1.4+ and Workers (flag). Fall back to the project's Rust core compiled to WASM. Cloudflare recommends this ("Libraries that bundle their own post-quantum code can delegate to the native API") [11], and `@webpqc/mlkem` already does it [26].
2. **Run one conformance suite against every backend.** Use ACVP vectors, Wycheproof-style negative tests and cross-backend interop (Chromium ↔ Node ↔ Deno ↔ WASM ↔ CryptoKit ↔ RNQC). Publish the matrix. Native implementations differ in their gaps: Chrome lacks ML-KEM-512 and SLH-DSA, Bun lacks ML-KEM-512, Node lacks WebCrypto SLH-DSA [3][5][9].
3. **Standardise on seeds plus RFC 9964 AKP JWK** (64-byte ML-KEM `d‖z`, 32-byte ML-DSA ξ) as the only private-key interchange format. Default to hybrids named per the WICG and CFRG hybrid draft (`MLKEM768-X25519` = X-Wing; `MLKEM1024-P384` for CNSA-leaning profiles) [1][29].
4. **Ship a CNSA-2.0 policy profile and a "web-interop" profile.** CNSA-2.0: ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384+, P-384 classical half. Web-interop: X-Wing, ML-DSA-65. The Google guidance thread already flags ChaCha20 and SHA-256 as non-CNSA [15].
5. **Treat side-channel validation as a per-target deliverable.** Run dudect-style timing tests of the WASM build in V8, SpiderMonkey and JSC, and audit WASM codegen for secret-dependent `div`/`rem` and branches (KyberSlash lesson) [48][49]. Document, as noble and libcrux do, exactly what is and isn't claimed [22][47].
6. **Commission a third-party audit of the WASM and JS layer**, not just the Rust core. No PQ JS/WASM library has one [22][25]. noble-curves' Trail of Bits and Cure53 history shows auditors will scope JS [24].
7. **Package without wasm-pack.** Use `cargo build` → `wasm-bindgen --target web` → pinned `wasm-opt` → a hand-written `package.json` with `exports` conditions (`workerd`, `browser`, `node`, `react-native`) [38][42]. Keep the `.wasm` as a separate asset, never base64-inlined (Workers rejects runtime compilation) [42]. Document the CSP requirement `'wasm-unsafe-eval'` [43].
8. **Use UniFFI for mobile and React Native.** One Rust crate gives Swift, Kotlin, RN (JSI) and WASM [41]. On Apple 26+ and Android 17+ the default should delegate to CryptoKit or Secure Enclave and Keystore ML-DSA, which give hardware-isolated keys that no WASM can match [20][21][44].
9. **Build a browser key-custody module.** Use a native non-extractable `CryptoKey` in IndexedDB where available. Otherwise use a seed sealed under a non-extractable AES-256-GCM KEK, optionally derived from the WebAuthn PRF [31][32][32b]. Clearly state that XSS can still *use* keys.
10. **Write "do you even need PQC in the frontend?" docs first.** In most cases the answer is to enable X25519MLKEM768 on the server or gateway, which is the future proxy product's job [17][19]. Warn about ML-DSA sizes breaking cookie-borne JWTs [57].

## Open questions

1. When will Safari/WebKit and Firefox ship ML-DSA, and Firefox ML-KEM by default, in WebCrypto? No dated commitments exist [12][13][14].
2. The WICG ML-DSA sign operation calls FIPS 204 §5.2 `ML-DSA.Sign` (pure, hedged by default) and defines no external-μ or HashML-DSA operation [1]. Will a later draft add external-μ, which Conscrypt already exposes as `EXTERNAL-MU-ML-DSA` [45]?
3. Will FIDO/WebAuthn authenticators adopt COSE ML-DSA (−48/−49/−50), and on what timeline? (UNVERIFIED; no source found) [29][30].
4. What are the exact title, number and requirements of the newest NSA advisory referenced by Mozilla on 2026-12-03? [18][59]
5. Which Android platform release bundles a Conscrypt with ML-KEM APIs and TLS X25519MLKEM768 by default for apps (not just unbundled Conscrypt)? [45]
6. Can a formally verified core (e.g., libcrux) keep its secret-independence guarantees after wasm32 compilation and JIT, and what tooling proves it? [47][49]

## Sources

All accessed 2026-12-04.

1. Modern Algorithms in the Web Cryptography API (WICG Draft CG Report, 2026-10-23) — https://wicg.github.io/webcrypto-modern-algos/ — spec status, algorithms, methods, key formats, ML-KEM/ML-DSA/hybrid details
2. Node.js Web Crypto API docs — https://nodejs.org/api/webcrypto.md — version history (24.7.0 ML-KEM/ML-DSA, 24.8.0 KMAC/Argon2, 25.9.0 TurboSHAKE/K12, 26.10.0 hybrid KEMs), Stability 1.1, OpenSSL ≥ 3.5 footnote, algorithm list
3. Node.js crypto docs — https://nodejs.org/api/crypto.md — `KeyObject` ML-DSA 24.6.0, ML-KEM 24.7.0, SLH-DSA 24.8.0, `encapsulate`/`decapsulate`, raw formats in 26.0.0
4. ChromeStatus release notes 155 — https://chromestatus.com/release-notes/155 — "Algorithm Updates in WebCrypto" entry, tracking bug, spec link
5. blink-dev Intent to Ship: Algorithm Updates in WebCrypto (2026-09-02) — http://www.mail-archive.com/blink-dev@chromium.org/msg17349.html — algorithm list, milestones, browser signals
6. ChromeStatus API feature 5198951632470016 — https://chromestatus.com/api/v0/features/5198951632470016 — shipped milestone 155 on desktop, Android and WebView; OT 151–154
7. Gigazine, Chrome 155 stable (2026-10-07) — https://gigazine.net/gsc_news/en/20261007-google-chrome-155/ — secondary confirmation of 155 stable with PQC WebCrypto
8. Deno 2.9 release blog (2026-06-25) — https://deno.com/blog/v2.9 — ML-KEM, ML-DSA, SLH-DSA and others in WebCrypto
9. Bun 1.4 release blog (2026-08-20) — https://bun.com/blog/bun-v1.4 — ML-DSA/ML-KEM in subtle and node:crypto; ML-KEM-512, SLH-DSA and encapsulate missing
10. Cloudflare changelog (page dated 2026-10-01) — https://developers.cloudflare.com/changelog/post/2026-09-28-webcrypto-modern-algorithms/ — Workers algorithms and compat flag
11. Cloudflare blog: Support for modern cryptographic algorithms in Workers (2026-10-01) — https://blog.cloudflare.com/workers-ml-kem-ml-dsa-support/ — BoringSSL backing, `supports()`, delegate-to-native advice
12. WebKit standards-positions #641 — https://github.com/WebKit/standards-positions/issues/641 — neutral position, "looking at implementing"
13. MDN Firefox 157 release notes — https://developer.mozilla.org/en-US/docs/Mozilla/Firefox/Releases/157 — ML-KEM behind `dom.webcrypto.encapsulation.enabled`
14. Bugzilla 1981476 (meta: Modern Algorithms in WebCrypto) — https://bugzilla.mozilla.org/show_bug.cgi?id=1981476 — ML-DSA bug 2084912 NEW; ML-KEM JWK/pkcs8 import fixed
15. GoogleChrome/modern-web-guidance-src #3773 (2026-12-03; tracker issue proposing updates, "In review") — https://github.com/GoogleChrome/modern-web-guidance-src/issues/3773 — cross-browser NotSupportedError, silent downgrade, fallback and agility advice
16. Mozilla standards-positions #1282 — https://github.com/mozilla/standards-positions/issues/1282 — Mozilla neutral; "idiosyncratic API"
17. Cloudflare PQC support table (updated 2026-06-24) — https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/ — browser and runtime TLS PQ defaults; no PQ signatures
18. Mozilla blog, Accelerating our post-quantum transition (2026-12-03) — https://blog.mozilla.org/en/mozilla/post-quantum-transition/ — NSA trigger, P-384 promotion, PQ private-PKI auth, MTC, formally verified ML-KEM/ML-DSA (18b)
19. Apple WWDC25 session 314, Get ahead with quantum-secure cryptography — https://developer.apple.com/videos/play/wwdc2025/314/ — iOS 26 TLS default, CryptoKit HPKE X-Wing, Secure Enclave, when app-layer PQC is needed
20. Apple CryptoKit documentation JSON (and MLKEM768 symbol) — https://developer.apple.com/tutorials/data/documentation/cryptokit.json and https://developer.apple.com/tutorials/data/documentation/cryptokit/mlkem768.json — symbol list, 26.0 availability
21. Apple CryptoKit SecureEnclave and SecureEnclave.MLDSA65 docs JSON — https://developer.apple.com/tutorials/data/documentation/cryptokit/secureenclave.json and https://developer.apple.com/tutorials/data/documentation/cryptokit/secureenclave/mldsa65.json — SE ML-KEM/ML-DSA types, 26.0
22. noble-post-quantum README — https://github.com/paulmillr/noble-post-quantum — audit status, CT disclaimer, sizes, perf, hybrids, API
23. noble-post-quantum README v0.4.0 (unpkg) — https://unpkg.com/@noble/post-quantum@0.4.0/README.md — earlier "not independently audited" statement (via search snippet)
24. noble-curves README and paulmillr.com/noble — https://github.com/paulmillr/noble-curves and https://paulmillr.com/noble/ — JS constant-time and zeroization limits, audit history, supply-chain practices
25. open-quantum-safe/liboqs-js — https://github.com/open-quantum-safe/liboqs-js — WASM build, sizes, no audit, no zeroization, production warning
26. @webpqc/mlkem on JSR — https://jsr.io/@webpqc/mlkem — native-WebCrypto delegation, runtimes, version 3.1.0
27. panva/jose — https://github.com/panva/jose — zero-dep tree-shakeable ESM, runtimes, RFC 9964 listed. 27a: OQS external users — https://openquantumsafe.org/applications/external.html — subtlepq polyfill, libVES
28. FiloSottile/typage — https://github.com/FiloSottile/typage — hybrid identities, noble plus WebCrypto backend, passkey PRF support, API shape
29. RFC 9964, ML-DSA for JOSE and COSE (May 2026) — https://www.rfc-editor.org/rfc/rfc9964 — AKP key type, 32-byte seed, COSE alg values
30. WebAuthn Level 3 (W3C Recommendation 2026-08-25) — https://w3c.github.io/webauthn/ — status; algorithms in examples; PRF extension section exists
31. MDN WebAuthn extensions (prf) — https://developer.mozilla.org/en-US/docs/Web/API/Web_Authentication_API/WebAuthn_extensions — PRF semantics and E2EE use
32. MDN CryptoKey.extractable — https://developer.mozilla.org/en-US/docs/Web/API/CryptoKey/extractable — non-extractable semantics (the page does not discuss IndexedDB)
32b. W3C Web Cryptography API, "Key Storage" and CryptoKey serialization steps — https://w3c.github.io/webcrypto/ — CryptoKey is serializable and storable in IndexedDB without exposing key material
33. libsodium releases (1.0.22) — https://github.com/jedisct1/libsodium/releases — ML-KEM768 and X-Wing `crypto_kem_*`
34. libsodium.js README — https://github.com/jedisct1/libsodium.js — `.ready`, sizes, memzero/free, API naming
35. Rust blog, Sunsetting the rustwasm GitHub org (2025-07-21) — https://blog.rust-lang.org/inside-rust/2025/07/21/sunsetting-the-rustwasm-github-org — wasm-bindgen transfer, archive plan
36. wasm-bindgen repo — https://github.com/wasm-bindgen/wasm-bindgen — new org; versions per https://crates.io/crates/wasm-bindgen (0.2.130, 2026-10-30)
37. wasm-pack repo — https://github.com/rustwasm/wasm-pack (serves wasm-bindgen/wasm-pack) — not archived
38. Life after wasm-pack (2025-09-18) — https://nickb-dev.pages.dev/blog/life-after-wasm-pack-an-opinionated-deconstruction — direct wasm-bindgen + wasm-opt workflow
39. Announcing NAPI-RS v3 (2025-07-07) — https://napi.rs/blog/announce-v3 — WASM target support
40. NAPI-RS WebAssembly docs — https://napi.rs/docs/concepts/webassembly — wasip1-threads, fallback package naming, cross-origin isolation, limitations
41. uniffi-bindgen-react-native — https://github.com/jhugman/uniffi-bindgen-react-native — Rust to RN (JSI), WASM, Node bindings
42. Cloudflare Workers WebAssembly docs — https://developers.cloudflare.com/workers/runtime-apis/webassembly/ — pre-compiled modules only, no threads, SIMD
43. MDN CSP script-src — https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src — `'wasm-unsafe-eval'` semantics
44. Google Security Blog, Implementing PQC in Android (2026-03-25) — https://blog.google/security/security-for-the-quantum-era-implementing-post-quantum-cryptography-in-android/ — Android 17 Keystore ML-DSA-65/87, KeyMint, Play signing
45. Conscrypt releases — https://github.com/google/conscrypt/releases — ML-KEM/ML-DSA/SLH-DSA/X-Wing, TLS X25519MLKEM768 default, EXTERNAL-MU-ML-DSA
46. react-native-quick-crypto README — https://github.com/margelo/react-native-quick-crypto — Nitro architecture, Expo, RN ≥ 0.75. 46b: implementation coverage — https://raw.githubusercontent.com/margelo/react-native-quick-crypto/main/.docs/implementation-coverage.md — PQC rows
47. cryspen/libcrux — https://github.com/cryspen/libcrux — verification scope, pre-release, side-channel and zeroization disclaimers
48. KyberSlash (eprint 2024/1049, TCHES 2025) — https://eprint.iacr.org/2024/1049 — secret-dependent division timing in Kyber implementations
49. CT-Wasm (arXiv 1808.01348) — https://arxiv.org/abs/1808.01348 — Wasm needs an extension for constant-time guarantees
50. Vite features guide — https://vite.dev/guide/features — WASM `?init`, SSR Node-only caveat
51. Nitro config — https://nitro.build/config — no WASM documentation on that page
52. unjs/unwasm — https://github.com/unjs/unwasm — `.wasm` import bindings, `esmImport` for Workers, `lazy`
53. Nitro Modules (margelo) — https://github.com/mrousavy/nitro — JSI-based native modules
54. Expo Crypto docs (SDK 58) — https://docs.expo.dev/versions/latest/sdk/crypto/ — no PQC
55. pub.dev pqcrypto — https://pub.dev/packages/pqcrypto — pure-Dart ML-KEM/ML-DSA/SLH-DSA, caveats
56. pub.dev oqs — https://pub.dev/packages/oqs — Dart FFI to liboqs 0.16, caveats
57. NIST FIPS 204 (Table 2) — https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf — ML-DSA key and signature sizes; 32-byte seed ξ
58. NIST FIPS 203 (Table 3) — https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf — ML-KEM key and ciphertext sizes
59. chobbledotcom/tickets #3234 — https://github.com/chobbledotcom/tickets/issues/3234 — third-party summary of "NSA PP-26-4956" (UNVERIFIED primary)
60. FiloSottile/age releases (v1.3.0) — https://github.com/FiloSottile/age/releases — native PQ hybrid ML-KEM-768 recipients
61. PQCA wg-readiness-tracking, web browsers — https://github.com/PQCA/wg-readiness-tracking/blob/main/web-browsers.md — browser TLS PQ readiness cross-check

## Verification log

Adversarial fact-check run on 2026-12-04. Each claim was checked against a primary source fetched independently. Verdicts are **confirmed**, **corrected** (the text above was fixed) or **unverified**.

| # | Claim | Verdict | Source used |
|---|---|---|---|
| 1 | RFC 9964 (May 2026, Proposed Standard): `kty` AKP, 32-byte seed `priv`, COSE alg ML-DSA-44/65/87 = −48/−49/−50 | confirmed | https://www.rfc-editor.org/rfc/rfc9964 |
| 2 | WICG Modern Algos: Draft CG Report 2026-10-23, not Standards Track, editors Huigens (Proton) and Skokan (Okta), algorithm list, "None of the algorithms ... required" | confirmed | https://wicg.github.io/webcrypto-modern-algos/ |
| 3 | WICG ML-KEM `raw-seed` 512 bits; shared key length "Return 256" | confirmed | https://wicg.github.io/webcrypto-modern-algos/ |
| 4 | WICG ML-DSA: context max 255 bytes; quoted "ξ must be stored at generation time"; hedged/deterministic and external-μ UNVERIFIED | corrected (quote was a paraphrase; spec calls FIPS 204 §5.2 ML-DSA.Sign and defines no HashML-DSA or external-μ) | https://wicg.github.io/webcrypto-modern-algos/ |
| 5 | Hybrid KEM names and seed; draft reference | corrected (added that hybrid `raw-seed` is 32 bytes and that the spec also cites draft-irtf-cfrg-hybrid-kems-12) | https://wicg.github.io/webcrypto-modern-algos/ |
| 6 | Node WebCrypto ML-KEM/ML-DSA 24.7.0, Stability 1.1, `[^openssl35]` footnote, no SLH-DSA in WebCrypto | confirmed | https://nodejs.org/api/webcrypto.md |
| 7 | Node hybrid KEMs 26.10.0 "backported to 25.9.0 and 24.18.0" | corrected (the docs show only v26.10.0; 25.9.0 is TurboSHAKE/K12) | https://nodejs.org/api/webcrypto.md |
| 8 | Node `node:crypto` ML-DSA 24.6.0, ML-KEM 24.7.0, SLH-DSA 24.8.0, raw formats 26.0.0, JWK for ML-KEM/SLH-DSA 26.1.0, `encapsulate` 24.7.0 | confirmed | https://nodejs.org/api/crypto.md |
| 9 | Chromium WebCrypto PQC shipped M155 (desktop/Android/WebView), OT 151–154, I2S 2026-09-02 said 154, algorithm list | confirmed (added the stable date 2026-10-06; the ChromeStatus stage field still says "Proposed") | https://chromestatus.com/api/v0/features/5198951632470016 ; https://chromiumdash.appspot.com/fetch_milestone_schedule?mstone=155 ; http://www.mail-archive.com/blink-dev@chromium.org/msg17349.html |
| 10 | Firefox 157 (2026-09-29) ML-KEM behind `dom.webcrypto.encapsulation.enabled`, Nightly on | confirmed; corrected for staleness (current Release is 161.0.1 and still off by default; ML-KEM JWK/pkcs8 import bug 2074087 targets 162, i.e. Beta only) | https://developer.mozilla.org/en-US/docs/Mozilla/Firefox/Releases/157 ; https://developer.mozilla.org/en-US/docs/Mozilla/Firefox/Experimental_features ; https://bugzilla.mozilla.org/rest/bug?id=1981476,2084912,2074087,1943614 ; https://product-details.mozilla.org/1.0/firefox_versions.json |
| 11 | WebKit position neutral (2026-04-16), "looking at implementing ML-KEM, ML-DSA, and SHA-3", Argon2 reservations | confirmed | https://github.com/WebKit/standards-positions/issues/641 |
| 12 | Deno 2.9 (2026-06-25) full set including 12 SLH-DSA, crypto.subtle ported to Rust | confirmed; the "2.8.2" first-version claim is unverified | https://deno.com/blog/v2.9 |
| 13 | Bun 1.4 (2026-08-20) ML-DSA 44/65/87, ML-KEM 768/1024, ML-KEM-512/SLH-DSA missing due to BoringSSL EVP_PKEY, encapsulate later | confirmed | https://bun.com/blog/bun-v1.4 |
| 14 | Cloudflare Workers `webcrypto_modern_algorithms` flag, algorithms, "ML-KEM-512 ... not supported" | confirmed; changelog date corrected (page dated 2026-10-01, URL slug 09-28) | https://developers.cloudflare.com/changelog/post/2026-09-28-webcrypto-modern-algorithms/ |
| 15 | TLS defaults: Chrome/Edge 131+, Firefox 132+/Android 145+, Safari 26+, Node 24.5.0+/22.20.0+; no browser PQ certs | confirmed | https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/ |
| 16 | "Google's own guidance confirms" the interop gap (issue #3773) | corrected (a tracker issue proposing updates, status "In review"; quotes are accurate) | https://github.com/GoogleChrome/modern-web-guidance-src/issues/3773 |
| 17 | Mozilla 2026-12-03 post: NSA "immediate transition", joint statement quote, P-384 promotion, private-PKI PQ auth landed "last month", MTC, formally verified ML-KEM/ML-DSA | confirmed (added the linked nsa.gov URLs; the NSA pages returned 403) | https://blog.mozilla.org/en/mozilla/post-quantum-transition/ |
| 18 | NSA advisory "PP-26-4956" title, number and requirements | unverified (only a third-party GitHub issue gives the number; nsa.gov returned 403) | https://github.com/chobbledotcom/tickets/issues/3234 |
| 19 | WebAuthn L3 W3C Recommendation 2026-08-25; no ML-DSA in the portion read | confirmed (status/date); ML-DSA absence confirmed only for the first 100k characters | https://www.w3.org/TR/webauthn-3/ |
| 20 | Android 17 Keystore ML-DSA-65/87, KeyMint attestation, "on the roadmap" KEM quote, Play hybrid signing (2026-03-25) | confirmed; the "on the roadmap" quote was corrected to the post's actual wording | https://blog.google/security/security-for-the-quantum-era-implementing-post-quantum-cryptography-in-android/ |
| 21 | Conscrypt 2.6.0 / 2.7.0 / 2.10.0 release notes | confirmed ("aliases" clarified as OID aliases, including KeyFactory) | https://github.com/google/conscrypt/releases |
| 22 | CryptoKit MLKEM768/1024, MLDSA65/87, XWingMLKEM768X25519 (draft-connolly-cfrg-xwing-kem-06) at 26.0 on all Apple OSes; SecureEnclave ML-KEM/ML-DSA types; no ML-KEM-512/ML-DSA-44 | confirmed | https://developer.apple.com/tutorials/data/documentation/cryptokit.json ; .../cryptokit/xwingmlkem768x25519.json ; .../cryptokit/secureenclave.json |
| 23 | noble-post-quantum audit status, CT disclaimer, 7KB, X-Wing, Falcon Round 3, signing-leak quote | confirmed except that the signing-leak quote was corrected to the README's exact text | https://github.com/paulmillr/noble-post-quantum |
| 24 | noble-curves audits (ToB Feb 2023, Kudelski Sep 2023, Cure53 Sep 2024, ToB Aug 2026 "in collaboration with OpenAI") | confirmed | https://github.com/paulmillr/noble-curves |
| 25 | liboqs-js: liboqs 0.15.1, 103 algorithms, no audit, no zeroization, ~80–160 KB | confirmed (the README's own figures are internally inconsistent) | https://github.com/open-quantum-safe/liboqs-js |
| 26 | libsodium 1.0.22 (2026-04) ML-KEM768 + X-Wing, "X-Wing is the recommended KEM for most applications" | confirmed (released 2026-04-09) | https://github.com/jedisct1/libsodium/releases |
| 27 | KyberSlash quotes and platforms | corrected (quote wording; platforms are Raspberry Pi 2 Cortex-A7 and Cortex-M4); TCHES 2025 confirmed | https://eprint.iacr.org/2024/1049 |
| 28 | `extractable:false` keys survive IndexedDB per MDN [32] | corrected (MDN does not say this; re-cited to the W3C WebCrypto Key Storage section) | https://w3c.github.io/webcrypto/ |
| 29 | wasm-bindgen latest 0.2.129 (2026-09-23) | corrected (latest is 0.2.130, 2026-10-30; 0.2.129 published 2026-09-25) | https://crates.io/api/v1/crates/wasm-bindgen/versions |
| 30 | FIPS 204 sizes (sig 2420/3309/4627, pk 1312/1952/2592); FIPS 203 ML-KEM-768 ek 1184 / ct 1088; base64url(3309 B) = 4412 chars | confirmed (standard values; arithmetic re-checked) | https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf ; https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf |
| 31 | react-native-quick-crypto coverage (ML-DSA, ML-KEM 512/768/1024, 12 SLH-DSA, `crypto.encapsulate`) | confirmed for the rows checked; the JWK ❌ row was not checked | https://raw.githubusercontent.com/margelo/react-native-quick-crypto/main/.docs/implementation-coverage.md |
| 32 | pub.dev pqcrypto 0.4.5, oqs 4.4.0 | confirmed (versions only) | https://pub.dev/api/packages/pqcrypto ; https://pub.dev/api/packages/oqs |

URL resolution spot-check (HTTP 200): sources 5, 7, 10, 11, 12, 15, 16, 22, 24, 25, 26, 36, 37 (redirects to wasm-bindgen/wasm-pack), 38, 39, 41, 55, 56, 59, 61. Bugzilla HTML (14) returns 400 to scripted clients, but the REST API confirms the bug data. No invented URLs were found. The typo in source 21 (`securEenclave`) was normalized.
