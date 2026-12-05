//! Accumulated known-answer runs for the final FIPS 203.
//!
//! The procedure and the ML-KEM-768 digests are those of the Go standard
//! library's `TestAccumulated` (Go 1.26.0,
//! `src/crypto/mlkem/mlkem_test.go`):
//!
//! * `s` is SHAKE128 of the empty string, read as a byte stream;
//! * `o` is a SHAKE128 accumulator;
//! * each iteration reads a 64-byte seed `d‖z` from `s`, derives the key
//!   (Algorithm 16) and writes `ek` to `o`; reads 32 bytes `m` from `s`,
//!   encapsulates deterministically (Algorithm 17) and writes the ciphertext
//!   and then the shared secret to `o`; checks that decapsulation returns the
//!   same secret; reads one ciphertext's worth of bytes from `s` as a random
//!   ciphertext, decapsulates it (implicit rejection) and writes that secret
//!   to `o`;
//! * the result is the first 32 bytes of `o`.
//!
//! Thousands of random keys and ciphertexts reach edge cases (coefficients
//! at the boundaries of every compression and reduction step) that fixed
//! vectors miss. The CCTV accumulated hashes are not used because they
//! derive keys with the draft's `G(d)` (see `tests/cctv.rs`).
//!
//! The million-iteration runs are `#[ignore]`d; run them with
//! `cargo test -p latticegate-mlkem --release -- --ignored`.
//!
//! # Provenance of the expected values
//!
//! * ML-KEM-768: published in Go's `TestAccumulated` (100, 10 000 and
//!   1 000 000 iterations).
//! * ML-KEM-512 and ML-KEM-1024: no published values exist. The digests
//!   below were first produced by this crate and then reproduced
//!   independently with the same procedure by two other implementations,
//!   using the harnesses in `crates/mlkem/cross-check/`:
//!   `accumulated_go.go` (Go 1.26.0 `crypto/mlkem` with
//!   `crypto/mlkem/mlkemtest`; ML-KEM-1024 only, as Go has no ML-KEM-512)
//!   and `accumulated_openssl.c` (OpenSSL 3.6.5 `EVP_PKEY` ML-KEM with the
//!   `seed` and `ikme` parameters; all three sets). Both harnesses reproduce
//!   Go's published ML-KEM-768 digests, which validates them. Treat these as
//!   cross-checked regression values, not as values published by NIST or by
//!   the other projects.

#![allow(missing_docs)]

use latticegate_keccak::Shake128;
use latticegate_mlkem::{mlkem512, mlkem768, mlkem1024};

macro_rules! accumulate_fn {
    ($fn_name:ident, $module:ident) => {
        fn $fn_name(iterations: usize) -> String {
            let mut s = Shake128::new().finalize();
            let mut o = Shake128::new();
            let mut seed = [0u8; 64];
            let mut m = [0u8; 32];
            let mut random_ciphertext = [0u8; $module::CIPHERTEXT_LEN];
            for _ in 0..iterations {
                s.squeeze(&mut seed);
                let dk = $module::DecapsulationKey::from_seed(&seed);
                let ek = dk.encapsulation_key();
                o.absorb(&ek.to_bytes());

                s.squeeze(&mut m);
                let (c, k) = ek.encapsulate_deterministic(&m);
                o.absorb(&c);
                o.absorb(k.as_bytes());
                assert_eq!(dk.decapsulate(&c).as_bytes(), k.as_bytes());

                s.squeeze(&mut random_ciphertext);
                o.absorb(dk.decapsulate(&random_ciphertext).as_bytes());
            }
            let mut digest = [0u8; 32];
            o.finalize().squeeze(&mut digest);
            hex::encode(digest)
        }
    };
}

accumulate_fn!(accumulate_512, mlkem512);
accumulate_fn!(accumulate_768, mlkem768);
accumulate_fn!(accumulate_1024, mlkem1024);

// ---------------------------------------------------------------- ML-KEM-768
// Expected values: Go 1.26.0, crypto/mlkem TestAccumulated (independent
// implementation).

#[test]
fn accumulated_768_100() {
    assert_eq!(
        accumulate_768(100),
        "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415"
    );
}

#[test]
fn accumulated_768_10_000() {
    assert_eq!(
        accumulate_768(10_000),
        "8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc"
    );
}

#[test]
#[ignore = "one million iterations; run with --release -- --ignored"]
fn accumulated_768_1_000_000() {
    assert_eq!(
        accumulate_768(1_000_000),
        "424bf8f0e8ae99b78d788a6e2e8e9cdaf9773fc0c08a6f433507cb559edfd0f0"
    );
}

// --------------------------------------------------------------- ML-KEM-1024
// Reproduced by Go 1.26.0 and OpenSSL 3.6.5 (see the module documentation).

#[test]
fn accumulated_1024_100() {
    assert_eq!(
        accumulate_1024(100),
        "800018fec3e2723f73f1d657fe239b4d5d8782efaade297e8cd448e54cc2ac00"
    );
}

#[test]
fn accumulated_1024_10_000() {
    assert_eq!(
        accumulate_1024(10_000),
        "f1a3925c9cf8538bb104c56efb2f5ecb74cc3df25087460b73f6c873e96bcb6a"
    );
}

#[test]
#[ignore = "one million iterations; run with --release -- --ignored"]
fn accumulated_1024_1_000_000() {
    assert_eq!(
        accumulate_1024(1_000_000),
        "2254e1f80327f405dd4c8c35ab3234c66c4b7b66360324b06caea551235ceab2"
    );
}

// ---------------------------------------------------------------- ML-KEM-512
// Reproduced by OpenSSL 3.6.5 (see the module documentation).

#[test]
fn accumulated_512_100() {
    assert_eq!(
        accumulate_512(100),
        "86b1b4703b8ffef6f7f3290c6dbce4ad954498a0673ded401a94828e8c519a59"
    );
}

#[test]
fn accumulated_512_10_000() {
    assert_eq!(
        accumulate_512(10_000),
        "e0112db334d4240ca6feed5b0beab1318925edd4ff7d840c2ebe6d61971fc14c"
    );
}

#[test]
#[ignore = "one million iterations; run with --release -- --ignored"]
fn accumulated_512_1_000_000() {
    assert_eq!(
        accumulate_512(1_000_000),
        "a3e16deb5dc7fb037a72f0642975a220270bc2adc80718fb97f7de91c3caa6f1"
    );
}
