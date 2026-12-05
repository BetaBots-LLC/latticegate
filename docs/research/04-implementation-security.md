---
title: "Implementation security for ML-KEM and ML-DSA: side channels, faults, bug classes, constant-time Rust, verification and testing"
date: 2026-12-04
status: research
dimension: "04 - Side-channel, fault and implementation-security requirements"
accessed: 2026-12-04
---

# Implementation security for ML-KEM and ML-DSA

All sources were accessed on 2026-12-04. The numbers in square brackets point to the [Sources](#sources) list. "(UNVERIFIED)" marks a claim I could not confirm from a primary source in this pass. Partway through, the shared web-search budget for the session ran out. After that I could still fetch URLs I already knew from earlier results, but I could not run new searches. Every gap that caused is listed under Open questions.

## Summary

- **Most ML-KEM/ML-DSA failures in 2024–2026 were ordinary implementation bugs, not cryptanalysis.** Examples: secret-dependent division (KyberSlash; RustCrypto `ml-dsa` Decompose), a branch that Clang introduced into `poly_frommsg` (clangover, CVE-2024-37880), SIMD ciphertext comparisons that checked only part of the input (wolfSSL CVE-2026-10097 and CVE-2026-6330, with demonstrated key recovery), lax hint decoding (CVE-2026-24850), missing FIPS 203 input checks (RUSTSEC-2026-0585), and LLVM turning masked selects back into jumps (RUSTSEC-2026-0003, RUSTSEC-2026-0426) [6][12][15][17][18][20][21][22].
- **A FIPS 204 sentence invites the KyberSlash pattern.** FIPS 204 §3.6.4 says "ordinary integer division 𝑥/𝑦 computes ⌊𝑥/𝑦⌋" [2], and that exact pattern produced RUSTSEC-2025-0144 in Rust. Any `/` or `%` on secret-derived data in ML-KEM or ML-DSA must be a release blocker in review.
- **Rust has no language-level constant-time guarantee.** The `core::hint::black_box` documentation says "there is no mechanism in the entire Rust language that can provide the guarantees required for constant-time cryptography", and LLVM has none either [50]. LLVM's `llvm.ct.select` work (RFC August 2025, PR #166702) was still open when last checked, and Rust exposure is only in early discussion [53][54][55]. The `cmov` crate's inline-asm paths on x86/x86-64/aarch64 are currently the strongest stable-Rust option [52].
- **Software constant-time is necessary but not sufficient on today's hardware.** Arm DIT, Intel DOITM, data-memory-dependent prefetchers (GoFetch broke Kyber and Dilithium on Apple M1) and frequency scaling (Hertzbleed) all matter [58][59][60]. Go, BoringSSL and AWS-LC set DIT only on arm64, and in different ways [57][61][62].
- **CI-grade constant-time checking today means two things.** (a) Valgrind/TIMECOP-style taint testing with explicit declassification, which mlkem-native, mldsa-native, BoringSSL and SUPERCOP use. (b) binsec-based binary analysis through `cargo-checkct` for `no_std` Rust. Statistical tools such as dudect add evidence but never proof [42][44][63][64][65][66].
- **Formal verification precedents are real but bounded.** libcrux uses hax+F*, mlkem-native uses CBMC plus HOL Light, formosa-libjade uses Jasmin+EasyCrypt, and SymCrypt uses Aeneas+Lean. Even so, 2026 brought "verification theatre" findings in libcrux: bugs in unverified glue code and wrong specifications [13][12]. Treat proofs as one layer among several, and publish exactly what is and is not covered.
- **For ML-DSA, which values may leak depends on the threat model.** For timing, mldsa-native declassifies the challenge (including rejected ones) and the z-norm result, citing Dilithium Round 3 §5.5. It reveals the remaining checks (r0, hint) only after z has been accepted, and its code notes that the argument "does not cover revealing them for attempts whose z is rejected" [41]. Under power/EM leakage, rejected-iteration intermediates enable key recovery: 2025/214 reports a 100% success rate, and 2025/582 reports key recovery from fewer than 30 traces of rejected signatures alone [36][37].
- **Fault resistance is out of reach for a pure software library on hostile hardware.** Hedged signing is the FIPS 204 default and should be the only default [2]. Verify-after-sign and loop-abort guards help against some faults, but not against faults that weaken the nonce (my analysis, from [34][35]).
- **Test vectors that catch real bugs:** ACVP (required for CAVP; FIPS 140-3 IG 10.3.A says ML-KEM decaps self-tests "shall" cover the implicit-rejection path and ML-DSA sigGen self-tests "should" cover all applicable rejection-loop paths, a recommendation rather than a requirement) [4][71], Wycheproof (this is what exposed pqcrypto-mlkem's missing checks), and C2SP CCTV (modulus, "unlucky" SampleNTT, `strcmp`, accumulated 10k/1M/60M runs) [69][70][22]. Bernstein shows that some ML-DSA bugs pass KATs and interop tests, and argues for derandomized checksum testing [12].
- **RNG and lifetime are core security properties.** FIPS 203/204 require destroying intermediates, an approved RBG of at least the parameter set's strength, and an error return when the RBG fails [1][2]. `rand::ThreadRng` is not reseeded on fork or snapshot, so use the OS RNG for every secret draw [74].

## 1. Catalogue of implementation attacks and bug classes

### 1.1 Timing: secret-dependent division (KyberSlash 1/2, ML-DSA Decompose)

| Item | Detail | Source |
|---|---|---|
| KyberSlash paper | Bernstein, Bhargavan, Bhasin, Chattopadhyay, Chia, Kannwischer, Kiefer, Paiva, Ravi, Tamvada; ePrint 2024/1049; TCHES 2025 (issue and page range 2025(2):209–234 UNVERIFIED; the TCHES page blocked automated access and ePrint lists only "TCHES 2025"). Key recovery in "minutes for KyberSlash2 and a few hours for KyberSlash1" on Raspberry Pi 2 (Cortex-A7) and Cortex-M4. The authors also patched Valgrind to flag variable-time instructions on secret data and ran it across SUPERCOP. | [6] |
| KyberSlash1 | The reference line `t = (((t << 1) + KYBER_Q/2)/KYBER_Q) & 1;` in `poly_tomsg`, reached from `indcpa_dec`. "KYBER_Q is a public integer 3329, but t is secret." | [7] |
| KyberSlash2 | Divisions in `poly_compress` and `polyvec_compress`, reached from `indcpa_enc`. Decapsulation re-encrypts, so these operate on secrets too. | [7] |
| Compiler and ABI dependence | "gcc -Os … will produce division instructions, but gcc -O3 … will produce multiplication instructions. On RISC-V CPUs, gcc -Os and gcc -O3 will both produce division instructions." On the Raspberry Pi 2, `-Os` calls a soft-division `divsi3` "that uses branches depending on the inputs." | [7] |
| Patch status | pq-crystals ref was patched 2023-12-01 (KS1) and 2023-12-30 (KS2). As of 2025-08-22, `Argyle-Software/kyber` was still "not patched yet" and `crystals-kyber-javascript` was patched only for KS1. BoringSSL, `filippo.io/mlkem768` and libjade "reportedly never had divisions with secret inputs." | [8] |
| ML-DSA equivalent | RUSTSEC-2025-0144 / CVE-2026-22705 (reported 2025-12-12, issued 2026-01-27, CVSS 3.1 6.4). RustCrypto `ml-dsa` computed `r1.0 / TwoGamma2::U32` with UDIV/SDIV in `decompose`, reached through `high_bits()`/`low_bits()` on values derived from s2 and t0. "The dividend (`r1.0`) is derived from secret key material." Fixed in 0.1.0-rc.3 with Barrett reduction (PR #1144). | [17] |
| Other CVE | CVE-2024-14041 (published 2026-07-28): Bouncy Castle Java 1.73 to before 1.78 divided secret-derived coefficients by q in `Poly.toMsg` (KyberSlash1) and in `Poly.compressPoly`/`PolyVec.compressPolyVec` (KyberSlash2). The CNA scores it CVSS 4.0 8.2. | [11a] |

> [!warning] FIPS 204 §3.6.4 points developers toward this bug
> The standard says "ordinary integer division 𝑥/𝑦 computes ⌊𝑥/𝑦⌋" and that power-of-two shifts "may be more efficient" [2]. That guidance is about avoiding floating-point arithmetic, not about timing. Following it literally on secret data reproduces KyberSlash. Ban `/` and `%` on secret-typed values outright (by lint, type system, and binary scan).

### 1.2 Compiler-introduced leaks ("clangover" and others)

- **clangover (CVE-2024-37880).** Antoon Purnal (PQShield) reported on the pqc-forum on 2024-06-03 that Clang 15–18 on x86 turns the masked `poly_frommsg` into a secret-dependent branch under `-Os`, `-O1`, `-O2 -fno-vectorize` and `-O3 -fno-vectorize`. In his words, "the latest generations of Clang recognize that the code essentially performs a bit test" [9]. The PoC is an end-to-end plaintext-checking-oracle attack that recovers an ML-KEM-512 key in about 5–10 minutes on an i7-13700H [10]. Mitigations discussed: an upstream pq-crystals patch, Bernstein's `volatile` "optblocker" XOR (with his caveat that "figuring out whether a global variable is touched isn't easy even with LTO"), and a similar Libgcrypt approach [9]. PQShield considers the practical leak small, since `poly_frommsg` runs once per decapsulation (search-result summary of PQShield's post [76]).
- **Systematic studies.** "Breaking Bad: How Compilers Break Constant-Time Implementations" (Schneider, Lain, Puddu, Dutly, Čapkun, ETH Zürich; arXiv 2410.13489, 2024-10-17; later a 2025 conference paper) found compiler-induced leaks in production libraries across x86-64, i386, ARM, AArch64, RISC-V and MIPS (from search-result summary [56]). "Fun with flags" (Geimer, Maurice; arXiv 2507.06112, 2025-07-08) reports that "a small set of passes are at the root of most leaks" in GCC and LLVM, and proposes disabling them with compiler flags [57a].
- **Rust-specific instances, 2026:**
  - **RUSTSEC-2026-0003 / CVE-2026-23519** (`cmov` ≤0.4.3, issued 2026-01-15, CVSS 8.9). On 32-bit ARM, LLVM inserted a `bne` into the portable `cmovnz` fallback despite `black_box` [20].
  - **RUSTSEC-2026-0426** (`orion`, issued 2026-10-30). LLVM compiled `conditional_sub_u32()`, used throughout ML-KEM/ML-DSA field arithmetic, into a secret-dependent jump on i586 and s390x, and for ML-DSA-44/87 even on `x86_64-unknown-linux-gnu`. Fixed in 0.17.16 / 0.18.1 [21].
- **WebAssembly.** Trail of Bits (2022) showed that when `subtle`'s `black_box`-style barrier is compiled to Wasm, LLVM stores the secret input to linear memory: "the secret value that we wanted to protect using an optimization barrier is leaked to Wasm memory by LLVM" [53a].

### 1.3 Plaintext-checking, decryption-failure and FO-comparison oracles (ML-KEM)

- **Timing of the FO re-encryption comparison.** Guo, Johansson and Nilsson (CRYPTO 2020; ePrint 2020/743) showed that a timing leak in the ciphertext comparison step of FO-based KEMs enables key recovery. Their demo on FrodoKEM used about 2^30 decapsulations [27].
- **Generic side-channel PC oracles.** Ravi, Sinha Roy, Chattopadhyay and Bhasin (TCHES 2020; ePrint 2019/948) used EM leakage around error correction and the FO transform to recover keys from about six round-2 lattice KEMs. Their conclusion: CCA-secure schemes are no safer than CPA-secure ones against such attacks "unless they are masked or otherwise protected" [28]. Both clangover and the KyberSlash demos are built on this oracle style [10][6].
- **Incomplete comparison bugs (2026), the most important recent case.** wolfSSL's hand-written SIMD comparison checked 1,536 of 1,568 bytes for ML-KEM-1024 on AVX2 (CVE-2026-10097) and about half the bytes on ARM64 NEON (CVE-2026-6330). Affected versions were 5.7.0/5.7.4 through 5.9.1, fixed in 5.9.2 (released 2026-06-23). Das (ePrint 2026/1682, 2026-08-15) turns this into key recovery: the unchecked bytes carry decryption noise that is linear in the secret, so ordinary least squares recovers it with no lattice reduction. His abstract reports 98.0% of the 2048 secret coefficients at 400 ciphertexts on AVX2 and 98.5% at 600 on NEON. The CVE-2026-10097 record says a PoC recovered the key "with approximately 98% success using roughly 350 chosen ciphertexts" [15][26]. This needs a **static** key. Ephemeral hybrid TLS keys suffer only a distinguishing attack [16]. Carlini (Anthropic) independently reported the NEON bug [16].
- **C2SP CCTV `strcmp/` vectors** target a related bug: comparing ciphertexts with `strcmp()`, where "a zero byte terminates the comparison early" [69].
- **Key-mismatch attacks.** Qin et al. (ASIACRYPT 2021; ePrint 2021/123) analyse the minimum query counts for key-mismatch attacks on lattice KEMs [29]. These matter when a KEM key is reused without CCA protection, for example if someone exposes K-PKE directly. FIPS 203 says K-PKE "is not IND-CCA2-secure and shall not be used as a stand-alone scheme" [1].

### 1.4 Power/EM attacks on NTT and message encoding

- **Single-trace NTT attacks.** Primas, Pessl and Mangard (CHES 2017; ePrint 2017/594) showed single-trace key recovery from NTT leakage, even against masked lattice encryption, on a Cortex-M4F [30].
- **Message encoding and decoding.** The FO re-encryption encodes the decrypted message (`poly_frommsg`/`poly_tomsg`). This is where clangover and KyberSlash1 live, and where the PC-oracle attacks above get their bit [9][7][28].
- **ML-DSA hardware CPA.** ePrint 2025/009 reports a CPA attack on an open-source hardware ML-DSA in a silicon root of trust, exploiting the reduction step and zeroization (search-result summary [77]).

### 1.5 ML-DSA leakage: y/nonce, rejection loop, decompose/hint, partially known randomness

- **Rejected iterations leak, with physical side channels.**
  - Zhou, Wang, Sun and Yu (TCHES 2025; ePrint 2025/214) turn leakage of rejected-signature challenges into an integer linear program. They report a 100% success rate in "seconds or minutes" for Dilithium-2/3/5, from single-trace leakage of NTT and response generation on a Cortex-M4 [36].
  - Liu et al. (ePrint 2025/582) combine valid and rejected signatures in one factor graph. They report needing at least 50% fewer traces, and recovering the key from fewer than 30 traces of rejected signatures alone. They "strongly recommend implementing countermeasures for rejected signatures" [37].
- **Leaking single coefficients of y.** ePrint 2025/606 (SAC 2025, "An attack on ML-DSA using an implicit hint") models an attacker who learns one coefficient of y per signature. It estimates "about 4 × 160 signatures and a few hours" for key recovery (search-result summary [78]).
- **Bugs that repeat or structure the nonce.**
  - Dilithium 1.0 shipped an "AABBCC" bug that reused randomness across coefficient pairs, reported by Pessl in 2018. Bernstein (2026-06-01) shows that an ML-DSA version of this bug "interoperates with authentic ML-DSA, passes typical tests, and is exploitable in 1 second on 1 laptop core." It forges signatures on attacker-chosen messages after seeing a public key and two signatures [12].
  - He shows the same for a truncated-hash bug, `ρ″ = H(K)` instead of `H(K‖rnd‖μ)`, which repeats y the way the PlayStation 3 ECDSA bug repeated its nonce [12].
  - Implication: these bugs are invisible to verification-only tests and to randomized-signing tests without derandomized KATs.
- **Decompose/hint timing.** See RUSTSEC-2025-0144 in §1.1 [17].
- **Timing of the iteration count.** A 2026 arXiv benchmark on Cortex-M0+ (2603.19340) observes that the rejection-iteration count is a timing signal but claims no key recovery (search-result summary [79]). This matches the designers' position that rejection counts and challenges are safe to leak in the timing model (§2).

### 1.6 Fault attacks

| Attack | Fault model | Defeats | Source |
|---|---|---|---|
| Differential fault on deterministic lattice signatures (Bruinderink, Pessl, TCHES 2018) | One fault, then sign the same message twice | Deterministic signing | cited by FIPS 204 as [22] [2] |
| Poddebniak et al., EuroS&P 2018 | Faults on deterministic schemes | Deterministic signing | FIPS 204 ref [23] [2] |
| Loop-abort faults (Espitau, Fouque, Gérard, Tibouchi; ePrint 2016/449) | Abort the sampling loop early so y has few non-zero coefficients | Sometimes a single faulty signature recovers the key | [32] |
| Signature correction / Rowhammer (Islam, Mus, Singh, Schaumont, Sunar; arXiv 2203.00637) | Rowhammer bit flips in the key | Deterministic **and** randomized Dilithium, including constant-time AVX2 | [33] |
| Single-trace fault on hedged Dilithium (Jendral; FDTC 2024; ePrint 2024/238) | Voltage glitch skips a seed computation in signing on a Cortex-M4 | Hedged mode; success probability 0.582 per trace | [34] |
| "Finding a polytope" (Azevedo-Oliveira et al.; PKC 2025; ePrint 2025/195) | Skip one rejection test, then collect rejected signatures | Key in "less than half an hour on a desktop computer" | [35] |
| Fault-enabled CCA on KEMs (Pessl, Prokop; TCHES 2021; ePrint 2021/064) | One instruction skip in the decaps decoding step | The FO transform; key recovery from whether each fault changed the output | [31] |
| wolfSSL CVE-2026-3503 (2026-03-19; CNA score CVSS 4.0 4.3; affects 5.8.2 to before 5.9.0) | Transient faults corrupt or redirect seed/pointer values during Keccak expansion on Cortex-M | ML-KEM and ML-DSA | [25] |
| liboqs CVE-2024-31510 | Bernstein classes it as a fault-injection attack on `ml-dsa-44-ipd avx2/sign.c`. The CVE record itself only says it "allows a remote attacker to escalate privileges" | ML-DSA (draft) | [12][25] |

### 1.7 Encoding, malleability and input-validation bugs

- **ML-DSA hint decoding.**
  - **CVE-2026-24850 / GHSA-5x2r-hc65-25f9** (RustCrypto `ml-dsa` ≥0.0.4 and <0.1.0-rc.4, published 2026-01-28, CVSS 5.3). Verification "incorrectly accepts signatures with repeated (duplicate) hint indices", a regression from `<` to `<=` [18].
  - **GHSA-h37v-hp6w-2pp8** (≤0.1.0-rc.4, published 2026-01-31). `use_hint` adds 1 when r0 = 0, where FIPS 204 Algorithm 40 subtracts. For ML-DSA-44, `use_hint(true,0)` returns 1 where the spec requires 43, so valid signatures fail [19].
  - **libcrux (Kobeissi, ePrint 2026/192, last revised 2026-06-25).** "Two FIPS 204 specification violations in the ML-DSA verifier" sit in unverified code. Bernstein describes them as "an incorrect 2<<EXPONENT instead of 1<<EXPONENT and an incorrect current instead of previous", and says one was a buffer overread [13][12].
- **ML-DSA length checks.** FIPS 204 §3.6.2: if an implementation can accept σ or pk of another length, "it shall return false whenever the lengths … differ", because otherwise it risks properties "like strong unforgeability" [2].
- **ML-KEM modulus and hash checks.** FIPS 203 §7.2 says Encaps "shall not be run with an encapsulation key that has not been checked". The modulus check is `ByteEncode12(ByteDecode12(ek)) == ek`. §7.3 requires a hash check on dk [1].
  - RUSTSEC-2026-0585 (2026-11-20): `pqcrypto-mlkem` (wrapping PQClean) performs neither check. Wycheproof shows 108/112/116 invalid ek and 2 invalid dk per parameter set accepted [22].
  - PQClean was "archived by the owner on Aug 4, 2026" and points users to mlkem-native/mldsa-native [24][23].
- **Arithmetic and reduction-placement bugs.** Lee, Lim and Yoon (ePrint 2026/1032, 2026-05-22) found a missing reduction after matrix multiplication in wolfSSL's `WOLFSSL-DILITHIUM-SMALL` path. It caused overflow and non-conformant signatures, and it "survived" the existing KATs [14].
- **Specification and proof bugs in "verified" code.** Kobeissi reports, for libcrux ML-KEM, "a wrong decompression constant, a missing inverse NTT, and a false serialization proof". For ML-DSA he reports "a wrong multiplication specification that renders axiomatized AVX2 proofs unsound" [13].
- **Tooling-level bugs.** CVE-2025-15469 (`openssl dgst` silently truncated inputs over 16 MB in its one-shot path) is severe, but Bernstein attributes it to the CLI rather than to ML-DSA [12].

### 1.8 RNG failures and misuse

- FIPS 203 requires an error return when the RBG fails (Algorithm 20: "return ⊥ … if random bit generation failed"). It also requires RBG strength of at least 128/192/256 bits for ML-KEM-512/768/1024 [1].
- FIPS 204 requires an approved RBG with at least 192 bits (ML-DSA-65) or 256 bits (ML-DSA-87) for ξ. For ML-DSA-44 it is "should" 192 and "shall" 128, and a 128-bit RBG drops the claimed category to 1 [2].
- For the signing value rnd, FIPS 204 says "even a weak RBG may be preferable to the fully deterministic variants" [2].
- Nonce structure and repetition bugs (§1.5) are effectively RNG failures inside the scheme. Bernstein stresses they are "not just a mistake that was made; it is an easy mistake to make" [12].
- Key reuse: SP 800-227 says an ephemeral KEM key pair "shall be used for only one execution of key-establishment … and shall be destroyed as soon as possible" [3].

### 1.9 Microarchitectural and hardware effects that defeat "constant-time" code

- **GoFetch** (disclosed to Apple 2023-12-05, public around March 2024). The data-memory-dependent prefetcher on Apple M1/M2/M3 leaks secrets from constant-time code. Broken targets include CRYSTALS-Kyber and CRYSTALS-Dilithium. Setting DIT disables the DMP on M3 but not on M1/M2, and Intel's DOIT bit disables the DMP on Raptor Lake [58].
- **Hertzbleed.** Data-dependent frequency scaling turns power side channels into remote timing on Intel, AMD, Arm and Ampere parts. "Constant-time" guidelines alone are therefore not enough [59].
- **Variable-latency multiplication** on some CPUs: ARM Cortex-M3 `umull`, ARM7T/9T, PowerPC 603/7xx/74xx, i386/i486, VIA Nano [75]. mlkem-native and mldsa-native explicitly assume constant-time 32×32 multiplication [42][44].

## 2. Countermeasures, reviewer checks, and what is secret vs public

### 2.1 Countermeasure and review matrix

| Bug class | Countermeasure | What a reviewer checks |
|---|---|---|
| Secret division (KyberSlash, Decompose) | Barrett/multiply-shift with constant public divisors; no `/` or `%` on secret types | `grep`/lint for `/`, `%`, `div_euclid` on secret-tainted values; disassemble release builds per target and look for `div`/`idiv`/`udiv`/`sdiv`/`__divsi3`/`__aeabi_*div*` in secret paths [7][17] |
| Compiler-introduced branches | Value barriers on masks (`asm!`-based on supported targets); `cmov` crate asm paths; consider pass-disabling flags per "Fun with flags" | Binary-level CT tooling (valgrind/TIMECOP, binsec/`cargo-checkct`) across every opt-level × target × rustc version in CI. Source review alone is insufficient [9][20][21][57a] |
| FO comparison | Full-length constant-time compare whose length comes from the parameter set; constant-time select of K̄ vs K′; never expose the reject flag | A test that mutates **each byte** of c (especially around SIMD block boundaries) and asserts implicit rejection; FIPS 203 says the flag is "secret … returning the value of the flag as an output in any form is not permitted" [1][15] |
| PC-oracle / SCA on decaps | CT message encode/decode; for hostile physical environments, masking | Assembly of `poly_frommsg`/`poly_tomsg`-equivalents; CCTV `strcmp` and intermediate-value vectors [69] |
| ML-DSA rejection leakage | Compute all norm checks before releasing anything; never output rejected z; release only the final signature | FIPS 204: a rejected iteration is "an invalid signature whose release would leak information about the private key" [2] |
| Nonce bugs (AABBCC, truncated ρ″) | Derandomizable signing for tests; length-safe hashing APIs (`H(&[K, rnd, mu])`) | Derandomized KAT/checksum tests over thousands of seeds; CCTV accumulated vectors; Wycheproof with `rnd` [12][70] |
| Fault attacks | Hedged signing by default; optional verify-after-sign; loop-abort guards (iteration counters checked twice, y non-zero-weight sanity); redundant computation for the FO check | Default config is hedged; a deterministic variant needs an explicit opt-in flag; document that fault resistance is not claimed [2][32] |
| Encoding/malleability | Exact-length parsing; strictly increasing hint indices with zero padding; ML-KEM modulus and hash checks | Wycheproof ML-KEM/ML-DSA, CCTV `modulus/`, property tests that re-encode after decode [18][22][69] |
| Reduction/overflow | Bound-tracking proofs (Kani/CBMC-style) on every arithmetic kernel | The bounds annotation on each function matches the proof; [14] shows KATs miss these |
| Zeroization | `zeroize` on owned secret buffers, heap-pinned key structs, no `Clone`/`Copy`/`Debug` on secret types | See §8 |

### 2.2 What is secret and what is public

**ML-KEM (FIPS 203)**

| Value | Status | Source / rationale |
|---|---|---|
| ek (t̂ ‖ ρ), ρ, matrix Â | Public. Â "is data that is easily computed from the public encapsulation key and thus does not require any special protections" | [1] |
| SampleNTT rejection count / XOF bytes consumed | Public (depends only on ρ). Loop bound ≥280 iterations if bounded at all; FIPS 203 says implementations "should not bound this loop" | [1]; CCTV "unlucky" vectors need >575 XOF bytes [69] |
| Result of the ek modulus check | Public (a property of a public input) | [1] |
| c (input ciphertext) | Public | — |
| Seed (d, z) | Secret; "shall be treated with the same safeguards as a decapsulation key" | [1] |
| dk (ŝ, h, z), m, m′, r′, K, K′, the re-encryption c′ and its internals (e1, e2, u′, v′ before compare) | Secret. Decaps re-encrypts with a secret m′, which is why KyberSlash2 and clangover are exploitable in decaps | [1][7][9] |
| Implicit-reject flag | Secret; "shall be destroyed … returning the value of the flag as an output in any form is not permitted" | [1] |

**ML-DSA (FIPS 204, plus implementer statements)**

| Value | Status | Source / rationale |
|---|---|---|
| ρ, Â, pk (t1), tr | Public; "the matrix Â is data that is easily computed from the public key and does not require any special protections" | [2]; mldsa-native declassifies ρ and pk [41] |
| μ, M | Public in general, but FIPS 204 warns that verification intermediates can be sensitive for bearer tokens or confidential messages, and that deterministic signing leaks message information through timing | [2] |
| ξ, K, s1, s2, ρ″ (rhoprime), y, w before acceptance, cs1, cs2, rnd | Secret | [2] |
| t0 | In sk; mldsa-native argues it "can be reconstructed from a small number of signatures and need not be regarded as secret (see FIPS204, Section 6.1)" | [41] (implementer statement, not normative) |
| c̃ / c for **all** iterations, including rejected ones | Declassified for timing by mldsa-native: "Leaking challenge_bytes does not reveal any information about the secret key as H() is modelled as random oracle. This also applies to challenges for rejected signatures. See Section 5.5 of Round3_Spec" | [41] |
| Result of the z norm check, and which polynomial/coefficient of z caused rejection | Declassified for timing by mldsa-native ("It would even be okay to leak which coefficient led to rejection as the candidate signature will be discarded anyway") | [41] |
| Results of the r0 and hint checks | mldsa-native declassifies these only after z is accepted, citing KLS17 Lemma 4.3; its code says the argument "does not cover revealing them for attempts whose z is rejected". Keep the z check first | [41] |
| Number of iterations | Leaks through timing in every non-masked implementation; FIPS 204 allows a loop bound ≥814 with an error and destruction of intermediates on overflow | [2][79] |
| Rejection-sampler accept/reject pattern for s1/s2 (`rej_uniform_eta`) | mldsa-native: safe to leak "because it is statistically independent" of the accepted values | [44] |
| w0, w1, h after acceptance; final σ | Public once all checks pass | [41] |

> [!warning] Timing-safe does not mean power-safe
> The declassifications above are justified in a **timing** model where the attacker sees only c and control flow. In a **power/EM** model, attackers combine rejected c with leakage of c·s1 / NTT computations to recover keys (2025/214, 2025/582) [36][37]. A library may legitimately declassify rejected challenges for constant-time testing, but its threat model must say that rejected iterations are not protected against physical leakage.

## 3. Constant-time engineering in Rust (state as of 2026-12-04)

### 3.1 Crates and primitives

| Tool | Current state | Guarantee | Known failures / caveats |
|---|---|---|---|
| `subtle` 2.6.1 (2024-06-24) | `Choice` wraps a `u8`. The barrier is a volatile read, or `core::hint::black_box` behind the `core_hint_black_box` feature (added in 2.5) | README: "best-effort"; holds only "provided that" the compiler does not rebuild a branch; `debug_assert`s contain secret branches, so it is meant for release builds | Barrier spills to linear memory on Wasm [53a]. Branchless on Cortex-M0+ with the barrier, branchy without it [53a] [51][49] |
| `cmov` 0.5.4 | `asm!` CMOVZ/CMOVNZ on x86/x86-64 and CSEL on aarch64 are "guaranteed constant-time"; `asm!` mask generation only on arm, riscv32, riscv64; elsewhere a best-effort `black_box` fallback | "Never been independently audited" | RUSTSEC-2026-0003 (ARM32 `bne`, CVSS 8.9); GHSA-3rjw-m598-pq24 (wrong results on ARM64 with high register bits set) [52][20] |
| `zeroize` 1.9.2 (2026-11-17) | Volatile writes plus asm barriers where supported | Prevents the compiler from eliding writes | Explicitly no guarantee about copies from reallocation, stack spills, registers, or Spectre-class leaks; `mlock` "out-of-scope" [52a] |
| `core::hint::black_box` | Stable | "Best-effort … does not offer any guarantees for cryptographic or security purposes … there is no mechanism in the entire Rust language that can provide the guarantees required for constant-time cryptography. (There is also no such mechanism in LLVM…)" | — [50] |
| `core::hint::select_unpredictable` | Stable since 1.88.0 (const form unstable, #145938) | "This lowering is not guaranteed (on any platform) and should not be relied upon when trying to write cryptographic constant-time code" | — [50a] |
| LLVM `llvm.ct.select` / `__builtin_ct_select` | RFC on LLVM Discourse, August 2025; PR #166702 (plus Clang #166703) **open** at last visible activity; lowers to `cmov` on x86-64, CSEL on AArch64, masked arithmetic on i386/ARMv7 | Would give a real compiler-level CT select | Trail of Bits (2025-12-02): "under review and will be included in a future LLVM release." I could not confirm a merge or a release version (UNVERIFIED) [53][54] |
| Rust exposure of ct-select | Rust Internals thread (2025-09-25): early discussion. Cranelift has `select_spectre_guard`; GCC backend support unclear; disagreement over silent fallback | None today | [55] |
| Secret types | rust-lang/rfcs PR #2859 "secret types" (opened 2020-01-23) **closed, not merged** | None | [55a] |
| libcrux `check-secret-independence` feature | Opt-in compile-time secret-integer types; falls back to plain integers by default | Type-level only; libcrux says "compiled executables are not verified to be side-channel resistant" | [46][46a] |

### 3.2 Per-target pitfalls

| Target | Pitfalls | Evidence |
|---|---|---|
| x86-64 | Division is variable-time (KyberSlash; Zen 2 observation in the FAQ). LLVM can still emit jumps for "constant-time" helpers (orion on x86_64 for ML-DSA-44/87). DOIT is off by default on Ice Lake and later and is set through `IA32_UARCH_MISC_CTL` (MSR 1B01H); Intel warns it may cost performance. Hertzbleed applies | [7][21][61a][59] |
| aarch64 | Timing is architecturally guaranteed only with PSTATE.DIT set (FEAT_DIT, mandatory from Armv8.4). GoFetch: on M3, DIT also disables the DMP; on M1/M2 it does not | [57][58] |
| ARM32 / Cortex-M | No CSEL. `cmov` fallback produced `bne` before 0.4.4; Cortex-M3 `umull` is variable-time; soft-division `__divsi3` branches | [20][75][7] |
| RISC-V | GCC emits `div` even at `-O3` ("gcc -Os and gcc -O3 will both produce division instructions"). Multiplication latency is implementation-dependent: mldsa-native's RV32IM backend needs "data-independent multiplication latency". The data-independent-latency extension (Zkt) was not checked (UNVERIFIED) | [7][44a] |
| wasm32 | No CT guarantee from engines. `black_box` barriers spill secrets to exported linear memory. Research pipelines exist (Constant-Time Wasmtime / ct-wasm) but are not mainstream. `getrandom` needs the `wasm_js` feature on `wasm32-unknown-unknown`, and its docs strongly discourage enabling that in libraries | [53a][60][73] |
| i586 / s390x | No conditional move, so LLVM emitted secret jumps in orion's ML-KEM/ML-DSA | [21] |

### 3.3 Data-independent-timing CPU modes: how others handle them

- **Go.** `crypto/subtle.WithDataIndependentTiming(f)` (added in Go 1.24; the docs page shows Go 1.27.4) enables PSTATE.DIT on arm64 with FEAT_DIT. "Currently, on all other architectures WithDataIndependentTiming executes f immediately with no other side-effects." Spawned goroutines inherit the mode, it persists across cgo calls, and "WithDataIndependentTiming does not make variable-time code constant-time" [57].
- **BoringSSL** (main branch). A `ConstTimeGuard` RAII type sets DIT (and uses the speculation barrier `SB`) on aarch64, excluding Windows, which lacks DIT feature detection. It is a no-op elsewhere. Callers mark inputs with `WillReadSecret` so the compiler cannot hoist secret computation out of the guarded region [62].
- **AWS-LC.** CMake option `ENABLE_DATA_INDEPENDENT_TIMING`: "Enable automatic setting/resetting Data-Independent Timing (DIT) flag in cryptographic functions. Currently only applicable to Arm64 (except on Windows)". Default **OFF** [62a].
- **Rust.** `aarch64-dit` 0.1.0 and `constant_time_eq`'s `dit` module detect FEAT_DIT at runtime and set it (from search results only; crate version confirmed via crates.io [48]).
- **Intel DOITM** is a privileged MSR, so user-space libraries cannot set it. A Linux patch to enable it globally (Biggers, January 2023) was discussed, with Intel's own maintainers involved. I could not confirm the current mainline default (UNVERIFIED) [61b].

## 4. Constant-time verification tooling usable in CI

| Tool | Approach | Fit for a Rust crate | Notes |
|---|---|---|---|
| Valgrind memcheck taint (ctgrind / TIMECOP 2 / BoringSSL `CONSTANT_TIME_VALIDATION`) | Mark secrets undefined (`VALGRIND_MAKE_MEM_UNDEFINED`), declassify public results; memcheck flags branches and addresses that depend on them | Good. Call the client requests from a `ct-testing` feature; test the release binary | BoringSSL defines `CONSTTIME_SECRET`/`CONSTTIME_DECLASSIFY` this way [62]. TIMECOP 2 auto-marks RNG output secret and supports declassification. Caveats: "one test catches most deviations, but not all", and rejection sampling gives false positives unless declassified [63]. KyberSlash authors patched Valgrind to also flag variable-time instructions [6] |
| `cargo-checkct` (Ledger-Donjon) on binsec | Symbolic binary analysis of release builds with `#[checkct]` harnesses and `PrivateRng`/`PublicRng` | Designed for Rust `no_std`; GitHub Action available | Targets thumb, riscv32, and x86_64 (baseline features only, since `cpuid` reports none). Assumes all instructions are data-independent unless the experimental mul/div checks are enabled. Requires binsec ≥0.11 [64] |
| dudect | Welch-style t-test on fixed vs random input classes | Any target; good as a smoke alarm | "Absolutely not" a proof; environment-specific; needs millions of measurements [65] |
| haybale-pitchfork | Symbolic execution over LLVM bitcode | Rust supported in principle | Supports only LLVM 9–12 (v0.4.1), so effectively stale for current rustc [66] |
| Miri | UB interpreter | Use for unsafe/aliasing, **not** timing | Fake clocks; minimal SIMD intrinsic support [67] |
| Kani | Bounded model checking: UB, panics, overflow | Good for arithmetic-bound proofs (the class behind [14]) | No timing model [67a] |
| ct-verif, Creusot, SAW/Cryptol | — | — | Not consulted in this pass (UNVERIFIED) |

**What reference projects actually run:**

- **mlkem-native / mldsa-native** (v2.1.0, released 26 Nov; the release page omits the year, consistent with 2026):
  - CBMC for memory and type safety of the C code, with at least two solvers per harness.
  - HOL Light for functional correctness, memory safety and "secret-independent execution" of the AArch64/x86-64 assembly, modelled as a trace of microarchitectural events.
  - Valgrind constant-time tests across compilers and options for the C code.
  - ACVP and Wycheproof vectors.
  - SOUNDNESS.md says constant-time properties of the C code "are tested empirically using valgrind across many compilers and optimization levels", and that these tests "run on x86_64 and AArch64 in the default configuration only". Its statement that compilers, speculation, power and faults are out of scope was not re-checked (UNVERIFIED) [42][43][44][44a].
- **Discrepancy.** s2n-bignum's own README says constant-time discipline "is not actually rigorously machine-checked at present" [45]. mlkem-native's SOUNDNESS.md claims HOL Light proves secret-independent execution for its assembly [43]. Either the s2n-bignum README is stale or the two scopes differ. Ask before relying on it.
- **libcrux:** hax+F* for the portable and AVX2 ML-KEM code; secret independence by "inspection of the generated assembly instructions" plus the optional type-level feature; NEON not listed as verified [46a].
- **BoringSSL:** valgrind-based `CONSTANT_TIME_VALIDATION` build option, plus `value_barrier_*` inline-asm barriers ("until we can express our requirements directly in the language") [62].
- **AWS-LC:** ships mlkem-native since v1.50.0 (according to mlkem-native) [42].
- **RustCrypto `ml-kem`/`ml-dsa`:** the README makes no constant-time claim and says the crate "has never been independently audited". I found no documented CT CI. Its 2025–2026 advisories came from external reports [47][17][18][19].
- **SymCrypt:** extending Microsoft's Revizor microarchitectural-leakage fuzzer to analyse compiled binaries [68].

## 5. Formal-verification options and precedents

| Stack | Precedent | What is proved | Lessons |
|---|---|---|---|
| hax → F* (also Lean via Aeneas, Rocq) | libcrux ML-KEM/ML-DSA (`libcrux-ml-kem` 0.0.12, 2026-11-19) | Panic freedom and functional correctness "where indicated"; secret independence is **not** formally proved | Kobeissi (2026/192) found 9 bugs in unverified code plus wrong specs ("missing inverse NTT", "false serialization proof", unsound axiomatized AVX2 proofs) [13][46][46a][47a] |
| CBMC (C) + HOL Light (asm) | mlkem-native, mldsa-native; used by AWS-LC, liboqs, rustls (via AWS-LC) | Memory/type safety of C; asm correctness and safety plus trace-level CT | HOLTrace replay (v2.1) removes trust in proof scripts; C functional correctness rests on tests [42][43] |
| Jasmin + EasyCrypt | formosa-libjade (the original libjade was archived 2026-11-10) | AVX2 `sct` profile for ML-KEM-512/768/1024 and ML-DSA-44/65/87; EasyCrypt correctness lemmas; CT and SCT checked with `jasmin-ct`; IND-CCA (ML-KEM-768/1024) and EUF-CMA with hedged signing and leakage (ML-DSA) in EasyCrypt | Strongest end-to-end story, but in Jasmin, not Rust [72][72a] |
| Aeneas + Lean | SymCrypt Rust rewrite; "a preliminary version of ML-KEM in Rust is now available" (2025-06-10) | In progress | Aeneas limits: no `return` in nested loops, no `&mut` as generic arguments, unsafe deferred [68][68a] |
| Kani | — | Bounded UB, panic and overflow checks | Practical for coefficient-bound invariants [67a] |
| Verus | — | SMT-based full functional verification of a Rust subset; "under active development" | [67b] |

**What is realistic for a small team:**

1. **Kani harnesses for every arithmetic kernel.** Prove coefficient bounds, absence of overflow, and freedom from panics. This is the mlkem-native CBMC model ported to Rust, and it would have caught [14].
2. **hax-compatible coding style.** Keep the door open to F*/Lean later:
   - No `&mut` in return types or aliasing.
   - Simple `for` loops over fixed ranges.
   - No early `return`/`break` out of nested loops (also an Aeneas limit).
   - No trait-object dispatch in kernels.
   - Pure functions over fixed-size arrays.
   - Separate portable and SIMD backends behind a narrow trait.
3. **Differential testing against verified implementations.** Run randomized and derandomized differential tests against mlkem-native/mldsa-native (C via FFI) and libcrux, and treat every disagreement as a bug.
4. **Do not claim "formally verified" for the whole crate.** Publish a SOUNDNESS-style document listing what each proof covers, as mlkem-native does. Kobeissi's "verification theatre" critique is precisely about claims that outrun coverage [13].

## 6. Masking and hostile physical environments

- **Cost (ML-KEM).** Bos et al. (TCHES 2021; ePrint 2021/483) report first-order masked Kyber decaps at "3.1 million cycles on the Cortex-M4F", a 3.5× overhead over pqm4. Their first- to third-order implementations were mechanically verified with scVerif [39].
- **ML-DSA.** Azouaoui et al. (NXP and UCLouvain; ePrint 2022/1406) refine which intermediates need protection, improve masking gadgets, and find that "the randomized version of Dilithium can be significantly more efficient" than deterministic when side channels are a concern [40]. Masked ML-DSA is still being broken: a CRYPTO 2025 paper ("Finding and Protecting the Weakest Link") attacks masked implementations through y leakage (search-result summary [80]).
- **Hardware is broken too.** Example: CPA on an open-source ML-DSA root of trust [77].
- **What NIST says.** SP 800-227 (final, 2025-09-18): "Universal guidelines are unlikely to be helpful as exposure to side-channel attacks varies significantly with the desired application, and countermeasures are often costly". An implementation "might be secure enough for use on a web server in a physically secure location but have insufficient side-channel protections for use on an embedded device" [3]. FIPS 204 says the deterministic variant "should not be used on platforms where side-channel attacks are a concern and where they cannot be otherwise mitigated" [2].
- **Recommended threat-model statement** (opinionated):
  - **Promise:** no secret-dependent branches, memory addresses, or known variable-latency instructions in release builds on an enumerated target list (x86-64, aarch64; others best-effort). DIT is enabled on aarch64 where available. Implicit rejection with no observable flag. FIPS 203/204 input validation. Zeroization of library-owned secret buffers. Hedged signing by default.
  - **Explicitly do not promise:** resistance to power/EM/acoustic analysis, fault injection (glitching, Rowhammer, laser), speculative execution, frequency side channels (Hertzbleed), DMP leakage on M1/M2, or co-resident attackers in Wasm engines. Do not promise to scrub compiler-made copies, registers, or swap. Point users who need these to masked hardware or HSMs.

## 7. Test-vector and negative-test sources

| Source | What it catches | Evidence |
|---|---|---|
| NIST ACVP (draft-celi-acvp-ml-kem: keyGen, encapDecap; draft-celi-acvp-ml-dsa: keyGen, sigGen, sigVer) | Conformance; required for CAVP certificates | [71] |
| FIPS 140-3 IG 10.3.A (last update 2026-12-03) | ML-KEM decaps CASTs "shall cover both the implicit rejection and (unnamed) non-rejection paths". ML-DSA sigGen CASTs "should cover all applicable rejection sampling loop paths" (z, r0, number of 1s in h; plus ct0 for ML-DSA-44) | [4] |
| C2SP Wycheproof (ML-KEM, ML-DSA; `mldsa_{44,65,87}_{sign_seed,sign_noseed,verify}_test.json`) | Invalid keys, malformed signatures, μ/context handling. It found the pqcrypto-mlkem checks were missing. The docs advise "You should also verify all signatures after computing them" | [70][70a][22] |
| C2SP CCTV ML-KEM | `modulus/` (every value q..2¹²−1 at each position), "unlucky" SampleNTT (>575 XOF bytes; ≥704 needed for negligible failure), `strcmp/`, intermediate values, accumulated 10,000 and 1,000,000 hashed runs | [69] |
| CCTV ML-DSA accumulated | 100 / 10,000 / 60,000,000 randomized iterations, plus *exhaustive* testing of field operations | [70a] |
| SUPERCOP checksums with derandomized `randombytes` | Catches nonce/expansion bugs (AABBCC, truncated ρ″) that pass KATs and interop tests | [12] |
| pq-crystals / NIST KATs | Baseline only. Check which FIPS 203 draft or final revision a vector set targets: CCTV notes that NIST's October 2023 intermediate values, like its own, swap the XOF i/j order relative to the initial public draft | [69] |

**Bugs that reached shipped code despite tests:**

- wolfSSL partial FO comparisons (3 major releases) [15][16].
- wolfSSL `DILITHIUM_SMALL` missing reductions, which survived KATs [14].
- The RustCrypto hint bugs [18][19].
- libcrux verifier bugs [13].
- `pqcrypto-mlkem` missing input checks (found by Wycheproof) [22].
- Dilithium 1.0 AABBCC, which passed KATs because the same bug was in both reference and AVX2 code [12].

**Differential fuzzers, last two years.** Kobeissi's auditing methodology [13] and Das's mutation approach [15] are the closest published examples. I could not run a dedicated search for cross-library PQC differential fuzzers (search budget exhausted, so UNVERIFIED).

## 8. Zeroization, secret lifetime, RNG, hedged signing, verify-after-sign, PCT

- **Destruction is normative.**
  - FIPS 203 §3.3: "only the designated output can be retained in memory after the algorithm terminates. All other data shall be destroyed". Exceptions: the seed (d, z), which must be protected like dk, and Â [1].
  - FIPS 204 §3.6.3 is equivalent: ξ may be stored but is sensitive, and Â may be cached [2].
  - SP 800-227 adds destroying RBG output after encapsulation and shared secrets after use [3].
- **Practical limits.**
  - `zeroize` cannot reach copies, registers or spills [52a].
  - libcrux warns that "various compiler optimizations or usage of Rust moves" can leave copies of sensitive values on the stack, and says "The C code extracted from this crate does not zeroize yet" [46][46a].
  - Mitigations: keep secret state in `Box`/`Pin`ned structs; take `&mut [u8; N]` output parameters rather than returning arrays by value; implement `ZeroizeOnDrop`; no `Clone`/`Copy`/`Debug` on secret types.
- **Seed-only private keys.** Prefer storing (d, z) and ξ as the canonical private key. Wycheproof notes that importing semi-expanded ML-DSA keys "is not recommended and exposes the implementation to a lot more edge cases" [70a].
- **RNG.**
  - Use the OS RNG directly (`getrandom` 0.4.3) for ξ, (d, z), m and rnd. Its docs say "We always prioritize failure over returning known insecure "random" bytes" [73].
  - Avoid `rand::ThreadRng` (rand 0.10.4) for secrets: it "is not automatically reseeded on fork", and snapshot/restore (CRIU, VM snapshots) does not reseed it; its docs recommend `SysRng` where snapshots may occur [74].
  - FIPS strength floors: SP 800-90C (final September 2025) defines approved RBG constructions [5].
  - Propagate RBG failure as an error, as FIPS 203 Algorithm 20 requires [1].
- **Hedged signing.**
  - Hedged is the FIPS 204 default. Implementing only hedged "is sufficient to guarantee interoperability" [2].
  - Expose deterministic signing only under a `hazmat` or test API. RustCrypto `ml-kem` does the same for deterministic encapsulation [47].
  - Tension: Bernstein argues that randomized signing weakens real-world KAT coverage. The fix is an internal derandomized entry point used by tests, not a deterministic public API [12].
- **Verify-after-sign.**
  - Costs roughly one verification per signature. It catches faults that produce *invalid* signatures (some differential and Rowhammer correction attacks).
  - It does **not** catch faults that produce *valid* but weakened signatures: skipped seed computation [34], loop-abort [32], or skipped rejection tests [35] (my inference from those attack models).
  - Offer it as a policy option, on by default for long-lived keys if the performance budget allows.
- **Pairwise consistency.**
  - FIPS 140-3 IG 10.3.A requires a PCT for every generated key pair. For ML-KEM it is encapsulate with ek, decapsulate with dk, compare K. For keys generated from stored seeds, a PCT is required only "prior to the first exportation of the seed or key pair or prior to the first operational use" [4].
  - FIPS 203 §7.1 also defines an optional key-pair check: seed consistency, ek check, dk check, PCT [1].
  - Build `keygen_with_pct()` as the default; it is cheap compared with keygen.

## Reviewer checklist for a Rust ML-KEM / ML-DSA implementation

1. **No secret division.** Release binaries for every target contain no `div`/`idiv`/`udiv`/`sdiv` and no `__divsi3`/`__aeabi_*div*` calls in a secret path. Source has no `/`, `%` or `div_euclid` on secret types, including in Decompose, compress and `tomsg` [7][17].
2. **No secret branches or addresses in the binary.** Valgrind-taint (TIMECOP/BoringSSL-style) and `cargo-checkct` pass on x86-64, aarch64, thumbv7em and riscv32 at opt-levels 1, 2, 3, s and z, on stable, beta and MSRV. Every declassification is listed and justified with a citation [62][63][64].
3. **Conditional selects are hardened.** They use `asm!` barriers or CSEL/CMOV on supported targets, and portable fallbacks are disassembly-checked on ARM32, i586 and s390x [20][21][52].
4. **DIT is enabled on aarch64** around every secret operation through a nesting-safe guard, and DOITM status is documented for x86 [57][62].
5. **FO comparison is complete.** It covers the full ciphertext length derived from the parameter set, compares in constant time, and selects K̄/K′ in constant time. The reject flag is never returned, logged or turned into an error. A test mutates every byte, including SIMD boundary bytes [1][15].
6. **ML-KEM input checks are enforced by type.** The ek modulus check and dk hash check run, and Encaps/Decaps cannot be called on unchecked keys. Exact-length checks apply to ek, dk and c [1][22].
7. **ML-DSA parsing is strict.** σ and pk lengths are exact. Hints have strictly increasing indices, per-polynomial counts at most ω, and zero padding. UseHint handles r0 = 0 per Algorithm 40. Wycheproof verify vectors all pass [2][18][19].
8. **Rejected ML-DSA iterations never escape.** No rejected z, h or partial signature is released. The loop bound, if any, is at least 814 and returns one constant error while destroying intermediates [2].
9. **Signing is hedged by default.** Deterministic signing lives only in `hazmat`, and the ρ″ input is built from a fixed-size array `[K ‖ rnd ‖ μ]` with no length arithmetic [2][12].
10. **Randomness comes from the OS RNG.** Every ξ, (d, z), m and rnd draw uses `getrandom`, with no user-space CSPRNG caching, and RBG failure becomes an error [1][73][74].
11. **Secrets are zeroized.** All library-owned secret buffers implement `ZeroizeOnDrop`. Secret types do not implement `Clone`, `Copy` or `Debug`. Large secret state is boxed. The private-key format is seed-only by default [52a][70a].
12. **Key generation runs a PCT.** It encapsulates and decapsulates, or signs and verifies, before the first use or export, per FIPS 140-3 IG 10.3.A [4].
13. **Verify-after-sign is available as a policy option**, with documentation that it does not stop nonce-weakening faults [32][34][35].
14. **Arithmetic bounds are proved.** Kani or CBMC-style harnesses prove coefficient bounds and absence of overflow and panics for NTT, invNTT, reduce, decompose, power2round, pack and unpack [14][67a].
15. **Test vectors are release-blocking.** ACVP, Wycheproof, CCTV (modulus, unlucky, strcmp, accumulated 10k in CI and 1M/60M nightly), derandomized checksums, and CASTs covering implicit rejection and every ML-DSA rejection branch all pass [4][12][69][70][71].
16. **Backends agree.** SIMD backends match the portable backend and an external reference (mlkem-native/mldsa-native or libcrux) bit-for-bit on random and adversarial inputs [15][42].
17. **Unsafe code is contained.** Every `unsafe` block, including SIMD intrinsics, is justified and tested under Miri where supported, and `asm!` blocks are reviewed for clobbers [67].
18. **The threat model is published.** THREAT_MODEL.md and SOUNDNESS.md state which targets have which guarantees, and say explicitly that there is no promise against power/EM, faults, speculation, frequency effects or Wasm engines [3][43].

## Implications for the project

1. **Language: Rust is viable but not self-sufficient for constant-time.** Make an explicit `ct` module with three layers:
   - (a) `asm!` value barriers and conditional moves on x86-64 and aarch64, modelled on BoringSSL `value_barrier_*` and `cmov`.
   - (b) A secret-integer newtype with no `Div`/`Rem`/`PartialOrd`/`Into<usize>`.
   - (c) A CI gate on **binaries**, not source.
   Track the LLVM `ct.select` PR and the Rust Internals discussion, and switch when it lands.
2. **Ship two backends from day one.**
   - A portable backend that is Kani-proved for bounds and panic freedom.
   - Optimized AVX2/NEON backends that are differentially tested byte-for-byte against the portable one and against mlkem-native/mldsa-native.
   - Consider an FFI backend that *wraps* mlkem-native/mldsa-native (CBMC + HOL Light + valgrind-tested) as the "assurance" option while the pure-Rust code matures.
3. **CI matrix.** Run valgrind-taint CT tests and `cargo-checkct` on {x86-64, aarch64, thumbv7em, riscv32} × {opt-level 1/2/3/s/z} × {stable, beta, MSRV}. Add a disassembly grep for division instructions and soft-division calls in secret paths, and nightly dudect runs on bare metal.
4. **Enable DIT** on aarch64 via a guard type (Go/BoringSSL semantics, nesting-safe) by default. Document that x86 DOITM requires OS support.
5. **Tests.** Adopt ACVP, Wycheproof, CCTV (modulus, unlucky, strcmp, accumulated 10k in CI and 1M/60M nightly), derandomized SUPERCOP-style checksums, and a per-byte ciphertext-mutation implicit-rejection test as **release-blocking**. Cover every ML-DSA rejection path (z, r0, h-weight, and ct0 for ML-DSA-44), as IG 10.3.A Note 23 recommends ("should").
6. **Safe-by-default API.**
   - Hedged signing only.
   - Seed-format private keys.
   - Mandatory input checks: encaps refuses an unchecked ek; parsing returns a `CheckedEncapsulationKey` type.
   - `keygen` runs a PCT.
   - Implicit rejection with no error path.
   - Exact-length parsing.
   - Deterministic variants only under a `hazmat` module.
7. **Publish a THREAT_MODEL.md and a SOUNDNESS.md** listing exactly which properties hold on which targets, and what is explicitly out of scope: power/EM, faults, speculation, frequency, DMP on M1/M2, Wasm engines. Per Kobeissi, never let the marketing outrun the proof scope.
8. **Commission an external audit plus a CT-focused binary review** before 1.0. Budget for re-audit after any backend addition, because 2026's worst bugs were backend-specific (wolfSSL AVX2/NEON, orion on s390x/i586, cmov on ARM32).
9. **For the auth toolkit and the proxy:** use ephemeral ML-KEM keys per SP 800-227, which also neutralizes static-key oracle attacks like Das's. Where static KEM keys are unavoidable (HPKE-style), treat FO-comparison completeness as a key-recovery-class invariant with dedicated tests.
10. **Wasm/front-end:** document that browser builds are **not** constant-time in any guaranteed sense. Prefer WebCrypto when browsers expose ML-KEM/ML-DSA, and keep long-term private keys server-side or in platform authenticators.

## Open questions

1. Has LLVM PR #166702 (`llvm.ct.select`) merged, and in which LLVM release? Is there a Rust tracking issue or pre-RFC newer than September 2025? The search budget ran out before I could check.
2. What is Cryspen's response to Kobeissi's 2026/192 findings, and which libcrux versions fixed the ML-DSA verifier and ML-KEM spec bugs? I could not fetch the PDF (HTTP 403) or search.
3. Do mlkem-native's HOL Light proofs cover constant-time while s2n-bignum's README says CT is "not actually rigorously machine-checked"? Is the README stale?
4. Has Linux mainline enabled Intel DOITM by default, and is there an equivalent AMD control? What is the status of the RISC-V Zkt extension on shipping cores?
5. Are there published cross-library differential fuzzers for ML-KEM/ML-DSA (2025–2026), and what did they find? Not searched because the budget was exhausted.
6. What specific masking overheads and maturity does masked ML-DSA show in 2025–2026 (e.g., the CRYPTO 2025 "weakest link" paper), and are there certified masked software products? Only search-level summaries were available.

## Sources

1. FIPS 203, Module-Lattice-Based KEM (2024-08-13) — https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf — input checks (§7.2–7.3), destruction (§3.3), implicit-reject flag secrecy, RBG strengths, SampleNTT bound, key-pair check.
2. FIPS 204, Module-Lattice-Based DSA (2024-08-13) — https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf — hedged vs deterministic (§3.4), RBG (§3.6.1), length checks (§3.6.2), intermediate values (§3.6.3), integer division (§3.6.4), loop bounds (App. C), fault-attack refs [22–24].
3. NIST SP 800-227, Recommendations for KEMs (final 2025-09-18) — https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf (landing: https://csrc.nist.gov/pubs/sp/800/227/final) — side-channel statement, ephemeral key single use, failure handling.
4. FIPS 140-3 Implementation Guidance (last update 2026-12-03) — https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf — IG 10.3.A CASTs and PCT for ML-KEM/ML-DSA.
5. NIST SP 800-90C (final 2025-09-25) — https://csrc.nist.gov/pubs/sp/800/90/c/final — RBG constructions.
6. Bernstein et al., KyberSlash, ePrint 2024/1049 / TCHES 2025(2) — https://eprint.iacr.org/2024/1049 ; https://tches.iacr.org/index.php/TCHES/article/view/12046 — attack, timings, Valgrind variable-time-instruction patch.
7. KyberSlash FAQ — https://kyberslash.cr.yp.to/faq.html — exact vulnerable lines, compiler/ISA behaviour, soft division.
8. KyberSlash library status (as of 2025-08-22) — https://kyberslash.cr.yp.to/libraries.html — patch dates, unpatched libraries.
9. pqc-forum thread "Compiler-introduced timing leak in Kyber reference implementation" (2024-06-03) — https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/hqbtIGFKIpU — clangover report, flags, optblocker discussion.
10. clangover PoC — https://github.com/antoonpurnal/clangover — Clang 15–18 flags, 5–10 min ML-KEM-512 key recovery.
11. CVE-2024-37880 (CVE.org record, published 2024-06-10) — https://www.cve.org/CVERecord?id=CVE-2024-37880 — clangover CVE. 11a. CVE-2024-14041 (CVE.org record) — https://www.cve.org/CVERecord?id=CVE-2024-14041 — Bouncy Castle Java KyberSlash.
12. D. J. Bernstein, "Exploiting ML-DSA bugs" (2026-06-01) — http://cr.yp.to/papers/mldsa-20260601.pdf — AABBCC and nonce-repeat exploits, checksum testing, CVE appendix, libcrux bug descriptions.
13. N. Kobeissi, "Verification Theatre", ePrint 2026/192 (rev. 2026-06-25) — https://eprint.iacr.org/2026/192 — libcrux unverified-code and spec bugs.
14. Lee, Lim, Yoon, ePrint 2026/1032 (2026-05-22) — https://eprint.iacr.org/2026/1032 — reduction-placement bug in wolfSSL DILITHIUM_SMALL that survived KATs.
15. B. S. Das, ePrint 2026/1682 (2026-08-15) — https://eprint.iacr.org/2026/1682 — incomplete FO comparison leads to key recovery.
16. PostQuantum.com, "wolfSSL ML-KEM Key Recovery Bug" (secondary) — https://postquantum.com/security-pqc/wolfssl-mlkem-key-recovery-fo-check/ — CVE-2026-10097/6330 details, versions, 5.9.2 date, reporters.
17. RUSTSEC-2025-0144 / CVE-2026-22705 — https://rustsec.org/advisories/RUSTSEC-2025-0144.html — ML-DSA Decompose division leak.
18. CVE-2026-24850 (OpenCVE) — https://app.opencve.io/cve/CVE-2026-24850 — duplicate hint indices accepted.
19. GHSA-h37v-hp6w-2pp8 — https://github.com/RustCrypto/signatures/security/advisories/GHSA-h37v-hp6w-2pp8 — UseHint off-by-two.
20. RUSTSEC-2026-0003 / CVE-2026-23519 — https://rustsec.org/advisories/RUSTSEC-2026-0003.html — cmov ARM32 branch.
21. RUSTSEC-2026-0426 — https://rustsec.org/advisories/RUSTSEC-2026-0426.html — orion LLVM jumps in ML-KEM/ML-DSA.
22. RUSTSEC-2026-0585 — https://rustsec.org/advisories/RUSTSEC-2026-0585.html — pqcrypto-mlkem missing FIPS 203 checks (Wycheproof counts).
23. RUSTSEC-2026-0161 — https://rustsec.org/advisories/RUSTSEC-2026-0161.html — pqcrypto-mlkem unmaintained.
24. PQClean repository (archived 2026-08-04) — https://github.com/PQClean/PQClean — retirement, successors.
25. CVE-2026-3503 (CVE.org record) — https://www.cve.org/CVERecord?id=CVE-2026-3503 — wolfSSL Cortex-M fault weakness. Also CVE-2024-31510 — https://www.cve.org/CVERecord?id=CVE-2024-31510.
26. CVE-2026-6330 and CVE-2026-10097 (CVE.org records; wolfSSL 5.9.2 ChangeLog, "Jun 23, 2026") — https://www.cve.org/CVERecord?id=CVE-2026-6330 ; https://www.cve.org/CVERecord?id=CVE-2026-10097 ; https://github.com/wolfSSL/wolfssl/blob/v5.9.2-stable/ChangeLog.md — NEON half comparison, AVX2 1536/1568 comparison, reporters, versions.
27. Guo, Johansson, Nilsson, CRYPTO 2020, ePrint 2020/743 — https://eprint.iacr.org/2020/743 — FO comparison timing attack.
28. Ravi et al., TCHES 2020, ePrint 2019/948 — https://eprint.iacr.org/2019/948 — generic SCA PC-oracle on lattice KEMs.
29. Qin et al., ASIACRYPT 2021, ePrint 2021/123 — https://eprint.iacr.org/2021/123 — key-mismatch attacks.
30. Primas, Pessl, Mangard, CHES 2017, ePrint 2017/594 — https://eprint.iacr.org/2017/594 — single-trace NTT attack.
31. Pessl, Prokop, TCHES 2021, ePrint 2021/064 — https://eprint.iacr.org/2021/064 — fault attacks on CCA lattice KEMs.
32. Espitau et al., ePrint 2016/449 — https://eprint.iacr.org/2016/449 — loop-abort faults.
33. Islam et al., arXiv 2203.00637 — https://arxiv.org/abs/2203.00637 — Rowhammer signature-correction attack on Dilithium.
34. Jendral, FDTC 2024, ePrint 2024/238 — https://eprint.iacr.org/2024/238 — single-trace fault on hedged Dilithium.
35. Azevedo-Oliveira et al., PKC 2025, ePrint 2025/195 — https://eprint.iacr.org/2025/195 — skipped-rejection fault attack.
36. Zhou, Wang, Sun, Yu, TCHES 2025, ePrint 2025/214 — https://eprint.iacr.org/2025/214 — rejected-challenge SCA key recovery.
37. Liu et al., ePrint 2025/582 — https://eprint.iacr.org/2025/582 — rejected-signature factor-graph SCA.
38. (reserved)
39. Bos et al., Masking Kyber, TCHES 2021, ePrint 2021/483 — https://eprint.iacr.org/2021/483 — masking cost (3.1M cycles, 3.5×).
40. Azouaoui et al., ePrint 2022/1406 — https://eprint.iacr.org/2022/1406 — Dilithium sensitivity analysis and masking.
41. mldsa-native `sign.c` (main) — https://github.com/pq-code-package/mldsa-native/blob/main/mldsa/src/sign.c — declassification points and rationale.
42. mlkem-native README — https://github.com/pq-code-package/mlkem-native — CBMC/HOL Light/valgrind, adopters (AWS-LC ≥1.50.0, liboqs ≥0.13.0, rustls ≥0.23.28).
43. mlkem-native SOUNDNESS.md — https://github.com/pq-code-package/mlkem-native/blob/main/SOUNDNESS.md — verification scope and exclusions.
44. mldsa-native README — https://github.com/pq-code-package/mldsa-native — CT approach, rejection-sampler leakage argument, hedged default. 44a. Releases v2.1.0 — https://github.com/pq-code-package/mlkem-native/releases/tag/v2.1.0 ; https://github.com/pq-code-package/mldsa-native/releases/tag/v2.1.0 — HOLTrace, RV32IM multiplication caveat.
45. s2n-bignum README — https://github.com/awslabs/s2n-bignum — HOL Light correctness; CT "not actually rigorously machine-checked".
46. libcrux README — https://github.com/cryspen/libcrux — verification scope, zeroization caveats. 46a. libcrux-ml-kem README — https://github.com/cryspen/libcrux/tree/main/libcrux-ml-kem — hax/F* scope, `check-secret-independence`.
47. RustCrypto ml-kem README — https://github.com/RustCrypto/KEMs/tree/master/ml-kem — unaudited, hazmat deterministic encaps. 47a. hax — https://github.com/cryspen/hax — backends and Rust subset.
48. crates.io API (queried 2026-12-04) — https://crates.io/api/v1/crates/ml-kem (and ml-dsa, libcrux-ml-kem, libcrux-ml-dsa, subtle, zeroize, aarch64-dit) — current versions.
49. Trail of Bits, "Part 1: The life of an optimization barrier" (2022-01-26) — https://blog.trailofbits.com/2022/01/26/part-1-the-life-of-an-optimization-barrier/ — barrier fragility; Wasm spill. (Also cited as 53a.)
50. Rust `core::hint::black_box` docs — https://doc.rust-lang.org/std/hint/fn.black_box.html — no CT guarantees in Rust or LLVM. 50a. `select_unpredictable` docs — https://doc.rust-lang.org/std/hint/fn.select_unpredictable.html — stable 1.88, not for CT.
51. subtle README — https://github.com/dalek-cryptography/subtle — best-effort barrier.
52. cmov docs — https://docs.rs/cmov/latest/cmov/ — per-target guarantees, advisories. 52a. zeroize docs — https://docs.rs/zeroize/latest/zeroize/ — guarantees and non-guarantees.
53. Trail of Bits, "Introducing constant-time support for LLVM" (2025-12-02) — https://blog.trailofbits.com/2025/12/02/introducing-constant-time-support-for-llvm-to-protect-cryptographic-code/ — `__builtin_ct_select`, status. 53a = [49].
54. LLVM PR #166702 — https://github.com/llvm/llvm-project/pull/166702 — open status.
55. Rust Internals, "Constant-time selection intrinsics" (2025-09-25) — https://internals.rust-lang.org/t/constant-time-selection-intrinsics/23565 — Rust exposure debate. 55a. rust-lang/rfcs #2859 — https://github.com/rust-lang/rfcs/pull/2859 — secret types RFC, closed.
56. Schneider et al., "Breaking Bad", arXiv 2410.13489 (search result) — https://arxiv.org/abs/2410.13489 — compiler-induced CT breaks.
57. Go `crypto/subtle` docs — https://pkg.go.dev/crypto/subtle — `WithDataIndependentTiming`. 57a. Geimer, Maurice, "Fun with flags", arXiv 2507.06112 — https://arxiv.org/abs/2507.06112 — compiler passes and flags.
58. GoFetch — https://gofetch.fail/ — DMP attack on Kyber/Dilithium; DIT/DOIT mitigations.
59. Hertzbleed — https://www.hertzbleed.com/ — frequency side channel.
60. Gu, Shacham, "Constant-Time Wasmtime, for Real This Time", arXiv 2311.14246 — https://arxiv.org/abs/2311.14246 — Wasm CT pipeline.
61. (see 57). 61a. Intel, DOIT ISA guidance / instruction list (search results) — https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/best-practices/data-operand-independent-timing-isa-guidance.html ; https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/resources/data-operand-independent-timing-instructions.html — DOITM MSR, caveats. 61b. LKML "[PATCH] x86: enable Data Operand Independent Timing Mode" (2023, search result) — https://lkml.iu.edu/hypermail/linux/kernel/2301.3/01400.html.
62. BoringSSL `crypto/internal.h` (main) — https://github.com/google/boringssl/blob/main/crypto/internal.h — value barriers, CONSTTIME_SECRET/DECLASSIFY, ConstTimeGuard (DIT+SB). 62a. AWS-LC CMakeLists.txt — https://github.com/aws/aws-lc/blob/main/CMakeLists.txt — `ENABLE_DATA_INDEPENDENT_TIMING` default OFF.
63. SUPERCOP tips (TIMECOP 2) — https://bench.cr.yp.to/tips.html — valgrind-based CT checking.
64. cargo-checkct — https://github.com/Ledger-Donjon/cargo-checkct — binsec-based Rust CT verification.
65. dudect — https://github.com/oreparaz/dudect — statistical leakage detection.
66. haybale-pitchfork — https://github.com/PLSysSec/haybale-pitchfork — LLVM 9–12 symbolic CT checker.
67. Miri — https://github.com/rust-lang/miri — UB detection scope. 67a. Kani — https://github.com/model-checking/kani — bounded model checker. 67b. Verus — https://github.com/verus-lang/verus.
68. Microsoft Research, "Rewriting SymCrypt in Rust…" (2025-06-10) — https://www.microsoft.com/en-us/research/blog/rewriting-symcrypt-in-rust-to-modernize-microsofts-cryptographic-library/ — Aeneas/Lean, Revizor. 68a. Aeneas — https://github.com/AeneasVerif/aeneas — Rust subset limits.
69. C2SP CCTV ML-KEM — https://github.com/C2SP/CCTV/tree/main/ML-KEM — modulus, unlucky, strcmp, accumulated vectors.
70. C2SP Wycheproof — https://github.com/C2SP/wycheproof — ML-KEM/ML-DSA coverage. 70a. Wycheproof `doc/mldsa.md` — https://github.com/C2SP/wycheproof/blob/main/doc/mldsa.md — vector files, testing advice, CCTV ML-DSA accumulated.
71. NIST ACVP — https://pages.nist.gov/ACVP/ — ML-KEM/ML-DSA test specs.
72. libjade (archived 2026-11-10) — https://github.com/formosa-crypto/libjade. 72a. formosa-libjade — https://github.com/formosa-crypto/formosa-libjade — Jasmin/EasyCrypt ML-KEM and ML-DSA.
73. getrandom docs (0.4.3) — https://docs.rs/getrandom/latest/getrandom/ — backends, Wasm, error policy.
74. rand `ThreadRng` docs (0.10.4) — https://docs.rs/rand/latest/rand/rngs/struct.ThreadRng.html — no fork/snapshot reseed.
75. BearSSL, "Constant-Time Mul" — https://www.bearssl.org/ctmul.html — variable-time multipliers.
76. PQShield blog on clangover (search result) — https://pqshield.com/?p=3736 — practical impact view.
77. ePrint 2025/009, CPA on hardware ML-DSA (search result) — https://eprint.iacr.org/2025/009 — hardware root-of-trust leakage.
78. ePrint 2025/606, "An attack on ML-DSA using an implicit hint" (search result) — https://eprint.iacr.org/2025/606.pdf — y-coefficient leakage cost.
79. arXiv 2603.19340, ML-KEM/ML-DSA on Cortex-M0+ (search result) — https://arxiv.org/pdf/2603.19340 — rejection-iteration timing observation.
80. "Finding and Protecting the Weakest Link" (CRYPTO 2025; search result) — https://link.springer.com/chapter/10.1007/978-3-032-01901-1_1 — masked ML-DSA y leakage.

## Verification log

An adversarial fact-check ran on 2026-12-04. Each claim was checked against a primary source: the standard's PDF text, the advisory, the CVE.org record, a GitHub repository or API, the crates.io API, or an ePrint abstract.

| # | Claim | Verdict | Source used |
|---|---|---|---|
| 1 | FIPS 204 §3.6.4: "ordinary integer division 𝑥/𝑦 computes ⌊𝑥/𝑦⌋", and shifts "may be more efficient" | Confirmed | https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf |
| 2 | FIPS 204 RBG strengths (192/256; ML-DSA-44 "should" 192, "shall" 128, drops to category 1) | Confirmed | FIPS 204 PDF §3.6.1 |
| 3 | FIPS 204 sign-loop bound ≥814; the "release would leak information" sentence; §3.6.2 "shall return false" | Confirmed | FIPS 204 PDF App. C Table 3, §3.4, §3.6.2 |
| 4 | FIPS 204 deterministic-variant warning | Corrected: the sentence goes on "and where they cannot be otherwise mitigated" | FIPS 204 PDF §3.4 |
| 5 | FIPS 203 SampleNTT bound ≥280 and "should not bound"; RBG 128/192/256; K-PKE "shall not be used as a stand-alone scheme"; the reject flag "in any form is not permitted"; Encaps on an unchecked ek; ⊥ on RBG failure | Confirmed | https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf |
| 6 | FIPS 140-3 IG last update 2026-12-03; IG 10.3.A CAST and PCT text | Confirmed, but the summary overstated the ML-DSA requirement: it is "should", not "requires" | https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf |
| 7 | SP 800-227 final 2025-09-18; SP 800-90C final 2025-09-25 | Confirmed | https://csrc.nist.gov/pubs/sp/800/227/final ; https://csrc.nist.gov/pubs/sp/800/90/c/final |
| 8 | RUSTSEC-2025-0144 / CVE-2026-22705 dates, PR #1144, rc.3 fix | Confirmed. Call path corrected to high_bits/low_bits on s2/t0-derived values; CVSS 6.4 added | https://rustsec.org/advisories/RUSTSEC-2025-0144.html |
| 9 | RUSTSEC-2026-0003 / CVE-2026-23519, cmov ≤0.4.3, CVSS 8.9, ARM32 `bne` | Confirmed | https://rustsec.org/advisories/RUSTSEC-2026-0003.html |
| 10 | RUSTSEC-2026-0426 orion (2026-10-30; i586/s390x; ML-DSA-44/87 on x86_64; 0.17.16/0.18.1) | Confirmed. No CVE; alias GHSA-r7wm-4vf2-h44w | https://rustsec.org/advisories/RUSTSEC-2026-0426.html |
| 11 | RUSTSEC-2026-0585 (2026-11-20; 108/112/116 ek and 2 dk accepted) | Confirmed | https://rustsec.org/advisories/RUSTSEC-2026-0585.html |
| 12 | CVE-2026-24850 (ml-dsa ≥0.0.4 <0.1.0-rc.4, 2026-01-28, CVSS 5.3) and GHSA-h37v-hp6w-2pp8 (UseHint, 1 vs 43) | Confirmed | https://www.cve.org/CVERecord?id=CVE-2026-24850 ; https://github.com/RustCrypto/signatures/security/advisories/GHSA-h37v-hp6w-2pp8 |
| 13 | wolfSSL CVE-2026-10097/6330: versions 5.7.0/5.7.4–5.9.1, fix in 5.9.2 dated 2026-06-23, Carlini credit | Confirmed. The ChangeLog says "Jun 23, 2026"; the GitHub release object is dated 2026-06-25 | https://www.cve.org/CVERecord?id=CVE-2026-10097 ; wolfSSL ChangeLog.md at v5.9.2-stable |
| 14 | Das ePrint 2026/1682: 98% at ~400 ciphertexts | Confirmed (98.0% at 400 on AVX2). Added NEON 98.5% at 600 and the CVE's "~350" figure. The static-key-only framing is not in the abstract and comes from secondary [16] | https://eprint.iacr.org/2026/1682 |
| 15 | CVE-2026-3503 CVSS 5.2 | Corrected: the CNA score is CVSS 4.0 4.3, affecting 5.8.2 to before 5.9.0. The NVD score was not visible | https://www.cve.org/CVERecord?id=CVE-2026-3503 |
| 16 | CVE-2024-14041 (bc-java), CVSS 5.9 | Corrected: published 2026-07-28, BC-Java 1.73 to before 1.78, CNA CVSS 4.0 8.2 | https://www.cve.org/CVERecord?id=CVE-2024-14041 |
| 17 | Bernstein "Exploiting ML-DSA bugs": "1 second on 1 laptop core", "easy mistake to make", 2<<EXPONENT, overread, CVE-2025-15469 attributed to the CLI | Confirmed | http://cr.yp.to/papers/mldsa-20260601.pdf |
| 18 | Kobeissi ePrint 2026/192 (rev. 2026-06-25; 9 bugs in unverified code; 4 in spec/proof code; quoted phrases) | Confirmed | https://eprint.iacr.org/2026/192 |
| 19 | Lee/Lim/Yoon ePrint 2026/1032 (2026-05-22; WOLFSSL-DILITHIUM-SMALL; passed KATs) | Confirmed | https://eprint.iacr.org/2026/1032 |
| 20 | PQClean archived 2026-08-04, successors mlkem-native/mldsa-native; libjade archived (last push 2026-11-10) | Confirmed | https://github.com/PQClean/PQClean ; GitHub API for formosa-crypto/libjade |
| 21 | LLVM PR #166702 open; ToB post 2025-12-02 "under review…"; RFC August 2025 | Confirmed open (opened 2025-11-06; only the first 100k characters of the page were read) | https://github.com/llvm/llvm-project/pull/166702 ; ToB blog |
| 22 | Rust `black_box` and `select_unpredictable` (stable 1.88.0, const unstable #145938) quotes; RFC #2859 closed unmerged | Confirmed | doc.rust-lang.org pages; GitHub API rust-lang/rfcs#2859 |
| 23 | Crate versions: subtle 2.6.1 (2024-06-24), cmov 0.5.4, zeroize 1.9.2 (2026-11-17), getrandom 0.4.3, rand 0.10.4, aarch64-dit 0.1.0, libcrux-ml-kem 0.0.12 (2026-11-19) | Confirmed | https://crates.io/api/v1/crates/<name> |
| 24 | getrandom quote "prefers returning an error…" | Corrected to the actual wording | https://docs.rs/getrandom/latest/getrandom/ |
| 25 | rand ThreadRng fork/snapshot text and SysRng recommendation | Confirmed | https://docs.rs/rand/latest/rand/rngs/struct.ThreadRng.html |
| 26 | Go WithDataIndependentTiming (added 1.24; page at go1.27.4; quotes) | Confirmed | https://pkg.go.dev/crypto/subtle |
| 27 | AWS-LC `ENABLE_DATA_INDEPENDENT_TIMING` default OFF; BoringSSL ConstTimeGuard and value barriers | Confirmed | GitHub aws/aws-lc CMakeLists.txt; google/boringssl crypto/internal.h |
| 28 | GoFetch: M1 end-to-end, M2/M3 similar; Kyber/Dilithium; DIT disables DMP on M3 only; DOIT on Raptor Lake; disclosed 2023-12-05 | Confirmed | https://gofetch.fail/ |
| 29 | clangover: 2024-06-03 thread by Purnal; Clang 15–18; flags; 5–10 min; i7-13700H; CVE-2024-37880 | Confirmed | pqc-forum thread; https://github.com/antoonpurnal/clangover ; CVE.org |
| 30 | KyberSlash: "minutes … few hours", RPi2/Cortex-M4 | Confirmed. TCHES issue/pages UNVERIFIED | https://eprint.iacr.org/2024/1049 |
| 31 | Jendral 0.582 single trace; Bos et al. 3.1M cycles, 3.5×, scVerif | Confirmed | https://eprint.iacr.org/2024/238 ; https://eprint.iacr.org/2021/483 |
| 32 | mldsa-native declassification of challenges, z-norm and t0 quotes | Confirmed. "Which norm check failed" narrowed: r0/hint results are declassified only after z is accepted | https://github.com/pq-code-package/mldsa-native/blob/main/mldsa/src/sign.c |
| 33 | mlkem-native adopters (AWS-LC ≥1.50.0, liboqs ≥0.13.0, rustls ≥0.23.28); v2.1.0 released 2026-11-26; SOUNDNESS valgrind statement | Confirmed. The SOUNDNESS quote was a paraphrase and is replaced with the actual wording | https://github.com/pq-code-package/mlkem-native ; GitHub releases API |
| 34 | s2n-bignum CT "not actually rigorously machine-checked" | Confirmed (the README still says it) | https://github.com/awslabs/s2n-bignum |
| 35 | CCTV: >575 / 704 bytes; strcmp; 10,000 / 1,000,000 accumulated; ML-DSA 100 / 10,000 / 60,000,000 | Confirmed | https://github.com/C2SP/CCTV/tree/main/ML-KEM ; CCTV ML-DSA/accumulated/README.md |
| 36 | CCTV says NIST intermediate values "set random inputs equal" (non-compliant) | Unsupported: the phrase is not in any CCTV README. Replaced | https://github.com/C2SP/CCTV |
| 37 | Wycheproof mldsa.md: semi-expanded keys "not recommended"; "verify all signatures after computing them" | Confirmed | https://github.com/C2SP/wycheproof/blob/main/doc/mldsa.md |
| 38 | libcrux README: executables not verified side-channel resistant; zeroization caveats | Confirmed. The quote was reworded to the actual text | https://github.com/cryspen/libcrux |
| 39 | cargo-checkct targets, binsec ≥0.11, experimental mul/div checks; haybale-pitchfork LLVM 9–12 | Confirmed | https://github.com/Ledger-Donjon/cargo-checkct ; https://github.com/PLSysSec/haybale-pitchfork |
| 40 | Microsoft SymCrypt Rust blog 2025-06-10, preliminary ML-KEM, Revizor | Confirmed | https://www.microsoft.com/en-us/research/blog/rewriting-symcrypt-in-rust-to-modernize-microsofts-cryptographic-library/ |

**Citations replaced:** [11] (an NVD page that did not render) and [25]/[26] (cvefeed aggregators) now point to CVE.org records. NVD pages did not render for automated fetching, so NVD-assigned CVSS scores were not checked.

**Not re-checked; earlier UNVERIFIED marks and search-summary citations stand:** [56] Breaking Bad, [57a] Fun with flags, [76] PQShield, [77] 2025/009, [78] 2025/606, [79] arXiv 2603.19340, [80] CRYPTO 2025 weakest link, [61a]/[61b] Intel DOIT and LKML, [33] Rowhammer, [35] polytope, [36]/[37] rejected-signature SCA, [16] PostQuantum.com secondary, and [3]'s quoted side-channel sentences.
