//! The public API: one module per parameter set, generated from one
//! implementation by the [`parameter_set!`] macro.

/// Generates the public module of one ML-DSA parameter set.
macro_rules! parameter_set {
    (
        $(#[$doc:meta])*
        module: $module:ident,
        params: $params:ty,
        k: $k:literal,
        l: $l:literal,
        lambda: $lambda:literal,
        name: $name:literal $(,)?
    ) => {
        $(#[$doc])*
        pub mod $module {
            use core::fmt;

            use zeroize::{Zeroize, Zeroizing};

            use crate::scheme::{PublicKeyState, SecretKeyState};
            use crate::{Error, MuHasher, PreHash, SEED_LEN, SecureRandom};

            type P = $params;
            const K: usize = $k;
            const L: usize = $l;

            #[doc = concat!("Length in bytes of an encoded ", $name, " verifying (public) key, `pk` (FIPS 204, Table 2).")]
            pub const VERIFYING_KEY_LEN: usize = <$params as crate::params::Params>::PK_LEN;

            #[doc = concat!("Length in bytes of an expanded ", $name, " signing key, `sk` as encoded by skEncode (FIPS 204, Table 2 and Algorithm 24).")]
            pub const SIGNING_KEY_LEN: usize = <$params as crate::params::Params>::SK_LEN;

            #[doc = concat!("Length in bytes of an ", $name, " signature (FIPS 204, Table 2).")]
            pub const SIGNATURE_LEN: usize = <$params as crate::params::Params>::SIG_LEN;

            #[doc = concat!("λ, the collision strength of c̃ for ", $name, " in bits (FIPS 204, Table 1): the strength a HashML-DSA pre-hash needs (Section 5.4; see [`PreHash::is_adequate_for`]).")]
            pub const LAMBDA: u16 = <$params as crate::params::Params>::LAMBDA;
            const _: () = assert!(LAMBDA == $lambda);

            /// Fixed message signed by the pairwise consistency test of
            /// [`SigningKey::generate`].
            const PCT_MESSAGE: &[u8] = b"latticegate-mldsa pairwise consistency test";

            /// Stack overwritten when a key constructor returns, in 8-byte
            /// words (see [`crate::scrub::OnDrop`]): the builder's local
            /// copy of the key object, plus the working set of key
            /// generation and import (s1, s2, t0, t1 and t, that is ℓ + 4k
            /// polynomials of 1 KiB), which is live in the builder's frames
            /// at the same time. The scrub is therefore never larger than
            /// the stack the builder itself used.
            ///
            /// The builder's frame holds one copy of the key in every build
            /// profile: the zeroed key comes from a constant
            /// ([`SigningKey::ZEROED_OK`]), not from a constructor whose
            /// result unoptimised code would keep as a second copy above
            /// the filled one. `tools/stack-residue` checks at opt-levels
            /// 0, 1, 2, 3, s and z that nothing survives below this size.
            const KEY_SCRUB_WORDS: usize =
                (core::mem::size_of::<SigningKey>() >> 3) + (L + 4 * K) * 128;

            /// Stack overwritten when `generate` returns, in 8-byte words:
            /// as [`KEY_SCRUB_WORDS`], plus the signature of the pairwise
            /// consistency test and 1 KiB for its two hashers, which can
            /// sit in the builder's frame above its copy of the key when
            /// the test is inlined. (The public key the test decodes is in
            /// a frame of its own, below: see
            /// `verify_against_encoded_public_key`.)
            const GENERATE_SCRUB_WORDS: usize = KEY_SCRUB_WORDS + (SIGNATURE_LEN >> 3) + 128;

            /// Stack overwritten when `to_expanded_bytes` returns: one copy
            /// of the encoded key plus 512 bytes, in 8-byte words.
            const EXPANDED_SCRUB_WORDS: usize = (SIGNING_KEY_LEN >> 3) + 64;

            #[doc = concat!("An ", $name, " signing (private) key.")]
            ///
            /// Holds the private key in expanded form (and the 32-byte seed
            /// ξ when the key was generated or imported from it). All of it
            /// is zeroized when the value is dropped. The type implements
            /// neither `Clone`, `Copy` nor `PartialEq`, and its `Debug`
            /// output contains no key material.
            pub struct SigningKey {
                public: PublicKeyState<K, L>,
                secret: SecretKeyState<K, L>,
                public_bytes: [u8; VERIFYING_KEY_LEN],
                expanded: [u8; SIGNING_KEY_LEN],
                seed: Option<[u8; SEED_LEN]>,
            }

            impl Drop for SigningKey {
                fn drop(&mut self) {
                    self.expanded.zeroize();
                    if let Some(seed) = self.seed.as_mut() {
                        seed.zeroize();
                    }
                }
            }

            impl fmt::Debug for SigningKey {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(concat!(stringify!($module), "::SigningKey { .. }"))
                }
            }

            impl SigningKey {
                /// A key object with every field zero, to be filled in
                /// place. Constructors fill one key object through `&mut`
                /// instead of assembling it from parts returned by value:
                /// each such part is a copy that doubles the stack use and,
                /// when secret, stays unwiped in a dead stack frame (review
                /// findings SC-2 and ROB-1). Rust still copies the finished
                /// object once when the builder returns it (rustc 1.96 does
                /// not construct it in the caller's slot); the
                /// [`crate::scrub::OnDrop`] guard of each constructor clears
                /// that copy.
                ///
                /// A constant, for the reason given at `Poly::ZERO`: a
                /// constructor function hands the object over through
                /// temporaries of its own size in unoptimised builds.
                const ZEROED: Self = Self {
                    public: PublicKeyState::ZERO,
                    secret: SecretKeyState::ZERO,
                    public_bytes: [0u8; VERIFYING_KEY_LEN],
                    expanded: [0u8; SIGNING_KEY_LEN],
                    seed: None,
                };

                /// [`ZEROED`](Self::ZEROED) already inside the `Result` the
                /// fallible constructors return, so that it is written to
                /// its place in one step.
                const ZEROED_OK: Result<Self, Error> = Ok(Self::ZEROED);

                /// Fills a [`ZEROED`](Self::ZEROED) key from the seed ξ
                /// (FIPS 204, Algorithm 6).
                fn fill_from_seed(&mut self, seed: &[u8; SEED_LEN]) {
                    crate::scheme::keygen_internal::<P, K, L>(
                        seed,
                        &mut self.public,
                        &mut self.secret,
                        &mut self.public_bytes,
                        &mut self.expanded,
                    );
                    // Copied in place, without a temporary.
                    self.seed.insert([0u8; SEED_LEN]).copy_from_slice(seed);
                }

                /// Generates a key pair: FIPS 204, Algorithm 1
                /// (ML-DSA.KeyGen).
                ///
                /// Draws the seed ξ from `rng`, expands it with
                /// [`from_seed`](Self::from_seed), then runs a pairwise
                /// consistency test before returning, as FIPS 140-3 IG 10.3.A
                /// requires for every generated key pair: it signs a fixed
                /// message with fresh randomness from `rng` and verifies the
                /// signature against the encoded public key.
                ///
                /// FIPS 204, Section 3.6.1 requires ξ to come from an
                /// approved RBG with a security strength of at least 128 bits
                /// for ML-DSA-44 (192 recommended), 192 for ML-DSA-65 and 256
                /// for ML-DSA-87 (DSA-R07); choosing such an `rng` is the
                /// caller's responsibility. This function cannot tell a good
                /// source from a bad one: a [`SecureRandom`] that returns
                /// constant or predictable bytes yields a predictable key.
                ///
                /// The consistency test signs once and decodes the public key
                /// afresh to verify, which makes this about 3.5 to 4 times as
                /// costly as [`from_seed`](Self::from_seed) alone (README,
                /// "Performance").
                ///
                /// # Errors
                ///
                /// [`Error::Random`] if `rng` fails (Algorithm 1, line 3:
                /// there is no fallback); [`Error::PairwiseConsistency`] if
                /// the consistency test fails, which indicates a fault.
                pub fn generate<R: SecureRandom + ?Sized>(rng: &mut R) -> Result<Self, Error> {
                    let _dit = crate::dit::Guard::enable();
                    let _scrub = crate::scrub::OnDrop::<GENERATE_SCRUB_WORDS>;
                    Self::generate_in_own_frame(rng)
                }

                /// The work of [`generate`](Self::generate), never inlined so
                /// that its frame (with its copy of the key) is dead stack
                /// when the scrub runs.
                #[inline(never)]
                fn generate_in_own_frame<R: SecureRandom + ?Sized>(
                    rng: &mut R,
                ) -> Result<Self, Error> {
                    // Line 1: ξ ← 𝔹^32.
                    let mut xi = Zeroizing::new([0u8; SEED_LEN]);
                    rng.fill(&mut xi[..])?;
                    // Line 5, built inside the value returned (see `ZEROED`).
                    let mut result = Self::ZEROED_OK;
                    let outcome = result.as_mut().map_or(Ok(()), |key| {
                        key.fill_from_seed(&xi);
                        key.pairwise_consistency_test(rng)
                    });
                    if let Err(error) = outcome {
                        // Replacing the key drops it, which zeroizes it.
                        result = Err(error);
                    }
                    result
                }

                /// Derives the key pair from its 32-byte seed ξ: FIPS 204,
                /// Algorithm 6 (ML-DSA.KeyGen_internal).
                ///
                /// The seed is an accepted private-key format (NIST PQC FAQ,
                /// revised 2026-06-16: "a KeyGen seed is considered an
                /// acceptable alternative format for a key-pair"). It must
                /// come from [`generate`](Self::generate) (via
                /// [`to_seed`](Self::to_seed)) or from an approved RBG, and
                /// "shall be treated with the same safeguards as a private
                /// key" (FIPS 204, Section 3.6.3; DSA-R11).
                ///
                /// This is the internal key-generation algorithm of FIPS 204
                /// with a caller-chosen ξ, exposed for loading stored keys.
                /// It is not a key-derivation function: a seed derived from
                /// a password, a counter or a constant gives a key anyone
                /// can recompute. To make a new key, use
                /// [`generate`](Self::generate).
                ///
                /// No pairwise consistency test runs here (it runs in
                /// [`generate`](Self::generate), when the key is created);
                /// the key derived is the deterministic function of the seed
                /// that ACVP key generation checks.
                #[must_use]
                pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
                    let _dit = crate::dit::Guard::enable();
                    let _scrub = crate::scrub::OnDrop::<KEY_SCRUB_WORDS>;
                    Self::from_seed_in_own_frame(seed)
                }

                /// The work of [`from_seed`](Self::from_seed), never inlined
                /// (see [`generate_in_own_frame`](Self::generate_in_own_frame)).
                #[inline(never)]
                fn from_seed_in_own_frame(seed: &[u8; SEED_LEN]) -> Self {
                    let mut key = Self::ZEROED;
                    key.fill_from_seed(seed);
                    key
                }

                /// Returns the seed ξ, or `None` when the key was imported
                /// in expanded form (the seed cannot be recovered from it).
                #[must_use]
                pub fn to_seed(&self) -> Option<Zeroizing<[u8; SEED_LEN]>> {
                    let _dit = crate::dit::Guard::enable();
                    let _scrub = crate::scrub::OnDrop::<64>;
                    self.seed_copy()
                }

                /// The copy of [`to_seed`](Self::to_seed), never inlined.
                #[inline(never)]
                fn seed_copy(&self) -> Option<Zeroizing<[u8; SEED_LEN]>> {
                    self.seed.as_ref().map(|seed| Zeroizing::new(*seed))
                }

                /// Imports a private key in the expanded encoding of FIPS 204,
                /// Algorithm 24 (skEncode), decoding it with Algorithm 25
                /// (skDecode).
                ///
                /// Validates everything in the encoding that can be validated:
                #[doc = concat!("the length must be exactly [`SIGNING_KEY_LEN`] (", stringify!($module), "), every coefficient of s1 and s2 must lie in [−η, η],")]
                /// t0 must equal the low bits of t = A·s1 + s2, and tr must
                /// equal H(pk) for the public key derived from ρ, s1 and s2.
                /// FIPS 204, Section 7.2 warns that skDecode "should only be
                /// run on inputs that come from trusted sources" because
                /// malformed keys decode out of range; this function rejects
                /// them instead.
                ///
                /// The private seed K (bytes 32 to 63) cannot be validated:
                /// nothing else in the key depends on it. A corrupted K is
                /// accepted, keeps the same verifying key and still produces
                /// valid signatures, but changes the signing PRF key; a key
                /// whose K is not the one KeyGen derived is therefore not
                /// detected. The 32-byte seed format
                /// ([`from_seed`](Self::from_seed)) has no such gap: prefer
                /// it where possible. No pairwise consistency test runs here:
                /// it would detect nothing the checks above miss (a key with
                /// a corrupted K still signs and verifies consistently).
                ///
                /// # Errors
                ///
                /// [`Error::InvalidLength`] for a wrong length,
                /// [`Error::InvalidKey`] for a key that fails validation
                /// (DSA-R26).
                pub fn from_expanded_bytes(bytes: &[u8]) -> Result<Self, Error> {
                    let _dit = crate::dit::Guard::enable();
                    if bytes.len() != SIGNING_KEY_LEN {
                        return Err(Error::InvalidLength);
                    }
                    let _scrub = crate::scrub::OnDrop::<KEY_SCRUB_WORDS>;
                    Self::from_expanded_bytes_in_own_frame(bytes)
                }

                /// The work of
                /// [`from_expanded_bytes`](Self::from_expanded_bytes), never
                /// inlined (see
                /// [`generate_in_own_frame`](Self::generate_in_own_frame)).
                #[inline(never)]
                fn from_expanded_bytes_in_own_frame(bytes: &[u8]) -> Result<Self, Error> {
                    // Built inside the value returned (see `ZEROED`).
                    let mut result = Self::ZEROED_OK;
                    let outcome = result.as_mut().map_or(Ok(()), |key| {
                        crate::scheme::expanded_key_pair::<P, K, L>(
                            bytes,
                            &mut key.public,
                            &mut key.secret,
                            &mut key.public_bytes,
                        )?;
                        key.expanded.copy_from_slice(bytes);
                        Ok(())
                    });
                    if let Err(error) = outcome {
                        // Replacing the partly filled key drops it, which
                        // zeroizes it.
                        result = Err(error);
                    }
                    result
                }

                /// Returns the private key in the expanded encoding of FIPS
                /// 204, Algorithm 24 (skEncode).
                #[must_use]
                pub fn to_expanded_bytes(&self) -> Zeroizing<[u8; SIGNING_KEY_LEN]> {
                    let _dit = crate::dit::Guard::enable();
                    let _scrub = crate::scrub::OnDrop::<EXPANDED_SCRUB_WORDS>;
                    self.expanded_copy()
                }

                /// The copy of [`to_expanded_bytes`](Self::to_expanded_bytes),
                /// never inlined.
                #[inline(never)]
                fn expanded_copy(&self) -> Zeroizing<[u8; SIGNING_KEY_LEN]> {
                    Zeroizing::new(self.expanded)
                }

                /// Returns the matching verifying key.
                #[must_use]
                pub fn verifying_key(&self) -> VerifyingKey {
                    // Copied into place, without a second copy on the way.
                    let mut key = VerifyingKey::ZEROED;
                    key.bytes = self.public_bytes;
                    key.inner.copy_from(&self.public);
                    key
                }

                /// Signs `message` with context string `context`: FIPS 204,
                /// Algorithm 2 (ML-DSA.Sign), hedged variant.
                ///
                /// `rnd` is drawn from `rng` for every signature (line 5), so
                /// signing the same message twice gives different signatures.
                /// FIPS 204, Section 3.6.1: rnd "should ideally be generated
                /// by an approved RBG" (DSA-R08). The context is empty by
                /// default in most protocols; it is at most 255 bytes
                /// (DSA-R15).
                ///
                /// The hedging is only as good as `rng`. [`SecureRandom`] is
                /// an ordinary trait that callers can implement, so a source
                /// that returns constant bytes turns this into the
                /// deterministic variant (all-zero bytes give exactly the
                /// signatures of the hazmat `sign_deterministic`), and a
                /// source the caller controls turns it into Sign_internal
                /// with a chosen rnd. The `hazmat` feature gates the
                /// derandomised entry points, not the quality of the random
                /// source; use `SystemRandom` (feature `getrandom`) or
                /// another approved generator.
                ///
                /// # Errors
                ///
                /// [`Error::ContextTooLong`] if `context` exceeds 255 bytes
                /// (line 1), [`Error::Random`] if `rng` fails (line 6).
                pub fn sign<R: SecureRandom + ?Sized>(
                    &self,
                    rng: &mut R,
                    message: &[u8],
                    context: &[u8],
                ) -> Result<[u8; SIGNATURE_LEN], Error> {
                    let _dit = crate::dit::Guard::enable();
                    let mut hasher = MuHasher::pure(&self.public.tr, context)?;
                    hasher.update(message);
                    let mu = Zeroizing::new(hasher.finalize());
                    self.sign_mu(rng, &mu)
                }

                /// Signs a pre-hashed message: FIPS 204, Algorithm 4
                /// (HashML-DSA.Sign), hedged variant.
                ///
                /// `digest` is `PH(M)`, already computed by the caller with
                /// the function `prehash` (FIPS 204, Section 5.4: it "must be
                /// computed within a FIPS 140-validated cryptographic
                /// module" for validated use). FIPS 204, Section 5.4: "the
                /// digest that is signed needs to be generated using an
                /// approved hash function or XOF ... that provides at least
                /// λ bits of classical security strength against both
                /// collision and second preimage attacks". This function
                /// refuses a `prehash` weaker than that for this parameter
                #[doc = concat!("set (λ = [`LAMBDA`] = ", stringify!($lambda), " bits; see [`PreHash::is_adequate_for`]).")]
                /// SHA2-512, SHA3-512 and SHAKE256 are adequate for every
                /// parameter set. Pure ML-DSA ([`sign`](Self::sign)) is
                /// preferred by the standard; use each key for one of the
                /// two only (Section 5.4; DSA-R17, DSA-R19).
                ///
                /// # Errors
                ///
                /// [`Error::ContextTooLong`] if `context` exceeds 255 bytes,
                /// [`Error::PreHashTooWeak`] if `prehash` is weaker than
                /// this parameter set (checked before any randomness is
                /// drawn), [`Error::InvalidLength`] if `digest` is not
                /// `prehash.digest_len()` bytes long, [`Error::Random`] if
                /// `rng` fails.
                pub fn sign_prehashed<R: SecureRandom + ?Sized>(
                    &self,
                    rng: &mut R,
                    prehash: PreHash,
                    digest: &[u8],
                    context: &[u8],
                ) -> Result<[u8; SIGNATURE_LEN], Error> {
                    // Algorithm 4, line 1 first, as the unchecked variant
                    // does.
                    crate::hash::context_length(context)?;
                    // FIPS 204, Section 5.4 (see above). The pre-hash
                    // function and the parameter set are public: this
                    // branch depends on no secret.
                    if !prehash.is_adequate_for(LAMBDA) {
                        return Err(Error::PreHashTooWeak);
                    }
                    self.sign_prehashed_any(rng, prehash, digest, context)
                }

                /// **Hazmat, test-only.** [`sign_prehashed`](Self::sign_prehashed)
                /// without the strength check: signs a digest of any of the
                /// twelve functions with any parameter set. It exists for
                /// the NIST ACVP vectors, which pair every function with
                /// every parameter set, and for interoperability tests with
                /// implementations that accept such pairings. A signature
                /// over a digest weaker than λ is only as strong as that
                /// digest, and [`VerifyingKey::verify_prehashed`] refuses
                /// it. Available only with the `hazmat` feature.
                ///
                /// # Errors
                ///
                /// As [`sign_prehashed`](Self::sign_prehashed), except
                /// [`Error::PreHashTooWeak`].
                #[cfg(feature = "hazmat")]
                pub fn sign_prehashed_unchecked<R: SecureRandom + ?Sized>(
                    &self,
                    rng: &mut R,
                    prehash: PreHash,
                    digest: &[u8],
                    context: &[u8],
                ) -> Result<[u8; SIGNATURE_LEN], Error> {
                    self.sign_prehashed_any(rng, prehash, digest, context)
                }

                /// Algorithm 4 for any pre-hash function.
                fn sign_prehashed_any<R: SecureRandom + ?Sized>(
                    &self,
                    rng: &mut R,
                    prehash: PreHash,
                    digest: &[u8],
                    context: &[u8],
                ) -> Result<[u8; SIGNATURE_LEN], Error> {
                    let _dit = crate::dit::Guard::enable();
                    let mu = Zeroizing::new(crate::hash::mu_prehashed(
                        &self.public.tr,
                        context,
                        prehash,
                        digest,
                    )?);
                    self.sign_mu(rng, &mu)
                }

                /// Signs an externally computed message representative μ
                /// (FIPS 204, Algorithm 7 from line 7, with μ supplied as
                /// the NIST FAQ of 2025-03-19 on FIPS 204, Section 6
                /// permits; DSA-R22). `rnd` is still drawn from `rng` here
                /// (FIPS 204, Section 5.4; DSA-R18).
                ///
                /// Compute μ with [`VerifyingKey::mu_hasher`] of this key
                /// (pure ML-DSA). μ is 64 opaque bytes: this function cannot
                /// check that it was computed with this key's tr, for pure
                /// rather than pre-hash ML-DSA, or from a message the caller
                /// meant to sign, and it signs whatever it is given. A μ
                /// computed for another key yields a signature that
                /// verifies for no message under this key. If μ comes from
                /// another process or party, that party is trusted to have
                /// formed it as μ = H(tr ‖ M′, 64) for this key and for the
                /// intended variant; a service that signs μ values on
                /// request also signs HashML-DSA μ values, so "one key, one
                /// variant" (FIPS 204, Section 5.4) must be enforced where μ
                /// is formed.
                ///
                /// # Errors
                ///
                /// [`Error::Random`] if `rng` fails.
                pub fn sign_mu<R: SecureRandom + ?Sized>(
                    &self,
                    rng: &mut R,
                    mu: &[u8; 64],
                ) -> Result<[u8; SIGNATURE_LEN], Error> {
                    let _dit = crate::dit::Guard::enable();
                    let mut rnd = Zeroizing::new([0u8; 32]);
                    rng.fill(&mut rnd[..])?;
                    Ok(self.sign_with_rnd(mu, &rnd))
                }

                /// Algorithm 7 with μ and rnd given.
                fn sign_with_rnd(&self, mu: &[u8; 64], rnd: &[u8; 32]) -> [u8; SIGNATURE_LEN] {
                    let mut sigma = [0u8; SIGNATURE_LEN];
                    crate::scheme::sign::<P, K, L>(&self.public, &self.secret, mu, rnd, &mut sigma);
                    sigma
                }

                /// Pairwise consistency test (FIPS 140-3 IG 10.3.A): sign a
                /// fixed message as [`sign`](Self::sign) would, then verify
                /// it as an independent verifier would, from the encoded
                /// public key alone.
                ///
                /// The verifying side decodes `pk` afresh (pkDecode, tr =
                /// H(pk), ExpandA, NTT(t1·2^d)) instead of reusing the
                /// cached expansion, so that a fault in the cached Â, t̂1 or
                /// tr, or in pkEncode, makes the test fail rather than
                /// signing and verifying consistently with the same wrong
                /// values. With the signature itself, that recomputation
                /// makes `generate` about 3.5 to 4 times as costly as key
                /// derivation alone (see the README). The decoded state is built in place in
                /// this frame, not as a `VerifyingKey` returned by value,
                /// which would be copied (review finding ROB-1).
                fn pairwise_consistency_test<R: SecureRandom + ?Sized>(
                    &self,
                    rng: &mut R,
                ) -> Result<(), Error> {
                    let mut hasher = MuHasher::pure(&self.public.tr, &[])?;
                    hasher.update(PCT_MESSAGE);
                    let mu = Zeroizing::new(hasher.finalize());
                    let signature = Zeroizing::new(self.sign_mu(rng, &mu)?);
                    self.verify_against_encoded_public_key(&signature)
                }

                /// The second half of the pairwise consistency test:
                /// decodes the encoded public key afresh and verifies
                /// `signature` over [`PCT_MESSAGE`] with it.
                ///
                /// Never inlined: the decoded key is 22–68 KB, and in a
                /// frame of its own it is on the stack only while the
                /// signature is verified, after signing has returned,
                /// instead of lying under the signing for the whole test.
                #[inline(never)]
                fn verify_against_encoded_public_key(
                    &self,
                    signature: &[u8; SIGNATURE_LEN],
                ) -> Result<(), Error> {
                    let mut decoded = PublicKeyState::<K, L>::ZERO;
                    crate::scheme::public_key_from_bytes::<P, K, L>(&self.public_bytes, &mut decoded);
                    let mut hasher = MuHasher::pure(&decoded.tr, &[])?;
                    hasher.update(PCT_MESSAGE);
                    let mu_verifier = Zeroizing::new(hasher.finalize());
                    if crate::scheme::verify::<P, K, L>(&decoded, &mu_verifier, &signature[..]) {
                        Ok(())
                    } else {
                        Err(Error::PairwiseConsistency)
                    }
                }

                /// **Hazmat, test-only.** Deterministic signing: FIPS 204,
                /// Algorithm 2 with rnd = {0}^32 (line 5).
                ///
                /// FIPS 204, Section 3.4: the deterministic variant makes
                /// side-channel attacks, "particularly fault attacks", more
                /// difficult to mitigate and "should not be used on platforms
                /// where side-channel attacks are a concern and where they
                /// cannot be otherwise mitigated"; it also leaks information
                /// about the message through timing (footnote 3). DSA-R05,
                /// DSA-R12. Available only with the `hazmat` feature, for
                /// known-answer tests.
                ///
                /// # Errors
                ///
                /// [`Error::ContextTooLong`] if `context` exceeds 255 bytes.
                #[cfg(feature = "hazmat")]
                pub fn sign_deterministic(
                    &self,
                    message: &[u8],
                    context: &[u8],
                ) -> Result<[u8; SIGNATURE_LEN], Error> {
                    let _dit = crate::dit::Guard::enable();
                    let mut hasher = MuHasher::pure(&self.public.tr, context)?;
                    hasher.update(message);
                    let mu = Zeroizing::new(hasher.finalize());
                    Ok(self.sign_with_rnd(&mu, &[0u8; 32]))
                }

                /// **Hazmat, test-only.** FIPS 204, Algorithm 7
                /// (ML-DSA.Sign_internal) on a caller-formatted message `M′`
                /// with caller-supplied randomness `rnd`.
                ///
                /// FIPS 204, Section 6: the internal interfaces "should not
                /// be made available to applications, as any random values
                /// required for key generation and signature generation
                /// shall be generated by the cryptographic module" (DSA-R20).
                /// Available only with the `hazmat` feature, for ACVP
                /// testing.
                #[cfg(feature = "hazmat")]
                #[must_use]
                pub fn sign_internal(&self, m_prime: &[u8], rnd: &[u8; 32]) -> [u8; SIGNATURE_LEN] {
                    let _dit = crate::dit::Guard::enable();
                    let mut hasher = MuHasher::internal(&self.public.tr);
                    hasher.update(m_prime);
                    let mu = Zeroizing::new(hasher.finalize());
                    self.sign_with_rnd(&mu, rnd)
                }

                /// **Hazmat, test-only.** FIPS 204, Algorithm 7 from line 7
                /// with external μ and caller-supplied randomness `rnd`
                /// (ACVP "externalMu"). See
                /// [`sign_internal`](Self::sign_internal) for why this is
                /// test-only.
                #[cfg(feature = "hazmat")]
                #[must_use]
                pub fn sign_mu_internal(&self, mu: &[u8; 64], rnd: &[u8; 32]) -> [u8; SIGNATURE_LEN] {
                    let _dit = crate::dit::Guard::enable();
                    self.sign_with_rnd(mu, rnd)
                }
            }

            #[doc = concat!("An ", $name, " verifying (public) key.")]
            ///
            /// Holds the encoded key together with its expansion (tr, Â and
            /// NTT(t1·2^d)), so that verification does not repeat it.
            /// Verification handles only public data and is not written to
            /// run in constant time.
            pub struct VerifyingKey {
                bytes: [u8; VERIFYING_KEY_LEN],
                inner: PublicKeyState<K, L>,
            }

            impl Clone for VerifyingKey {
                /// Copies the key into a new object in place. The derived
                /// implementation would build the 22–68 KB expansion as a
                /// temporary first and then copy it again.
                fn clone(&self) -> Self {
                    let mut key = Self::ZEROED;
                    key.clone_from(self);
                    key
                }

                fn clone_from(&mut self, source: &Self) {
                    self.bytes = source.bytes;
                    self.inner.copy_from(&source.inner);
                }
            }

            impl PartialEq for VerifyingKey {
                fn eq(&self, other: &Self) -> bool {
                    // Public data: an ordinary comparison is fine.
                    self.bytes == other.bytes
                }
            }

            impl Eq for VerifyingKey {}

            impl fmt::Debug for VerifyingKey {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(concat!(stringify!($module), "::VerifyingKey { parameter_set: "))?;
                    f.write_str(<P as crate::params::Params>::NAME)?;
                    f.write_str(", rho: ")?;
                    for byte in &self.bytes[..32] {
                        write!(f, "{byte:02x}")?;
                    }
                    f.write_str(", .. }")
                }
            }

            impl VerifyingKey {
                /// A key object with every field zero, to be filled in
                /// place (see `SigningKey::ZEROED`).
                const ZEROED: Self = Self {
                    bytes: [0u8; VERIFYING_KEY_LEN],
                    inner: PublicKeyState::ZERO,
                };

                /// [`ZEROED`](Self::ZEROED) already inside the `Result`
                /// that [`from_bytes`](Self::from_bytes) returns.
                const ZEROED_OK: Result<Self, Error> = Ok(Self::ZEROED);

                /// Decodes a public key: FIPS 204, Algorithm 23 (pkDecode).
                ///
                /// Every byte string of the right length decodes to a valid
                /// public key; FIPS 204 defines no further check (DSA-R09:
                /// any other length is rejected).
                ///
                /// # Errors
                ///
                #[doc = concat!("[`Error::InvalidLength`] unless `bytes` is exactly [`VERIFYING_KEY_LEN`] bytes long (FIPS 204, Section 3.6.2).")]
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                    if bytes.len() != VERIFYING_KEY_LEN {
                        return Err(Error::InvalidLength);
                    }
                    // Expanded inside the value returned, so that the
                    // 22–68 KB state is not built and then copied.
                    let mut result = Self::ZEROED_OK;
                    if let Ok(key) = result.as_mut() {
                        key.bytes.copy_from_slice(bytes);
                        crate::scheme::public_key_from_bytes::<P, K, L>(&key.bytes, &mut key.inner);
                    }
                    result
                }

                /// Returns the encoded public key (FIPS 204, Algorithm 22).
                #[must_use]
                pub fn to_bytes(&self) -> [u8; VERIFYING_KEY_LEN] {
                    self.bytes
                }

                /// Verifies a signature on `message` with context string
                /// `context`: FIPS 204, Algorithm 3 (ML-DSA.Verify).
                ///
                /// # Errors
                ///
                /// [`Error::Verification`] if the signature is invalid,
                #[doc = concat!("including when it is not exactly [`SIGNATURE_LEN`] bytes long (FIPS 204,")]
                /// Section 3.6.2) or when `context` exceeds 255 bytes (FIPS
                /// 204, Algorithm 3 as corrected by the errata of 2026-02-23:
                /// return false; DSA-R16). DSA-R09, DSA-R25.
                pub fn verify(&self, message: &[u8], context: &[u8], signature: &[u8]) -> Result<(), Error> {
                    let mut hasher =
                        MuHasher::pure(&self.inner.tr, context).map_err(|_| Error::Verification)?;
                    hasher.update(message);
                    let mu = Zeroizing::new(hasher.finalize());
                    self.verify_mu(&mu, signature)
                }

                /// Verifies a HashML-DSA signature on a pre-hashed message:
                /// FIPS 204, Algorithm 5 (HashML-DSA.Verify). `digest` is
                /// `PH(M)` computed by the caller with `prehash`.
                ///
                /// Refuses, as [`SigningKey::sign_prehashed`] does, a
                /// `prehash` weaker than this parameter set (FIPS 204,
                /// Section 5.4: the digest "needs to be generated using" a
                /// function with at least λ bits of collision and
                /// second-preimage strength). A signature over a weaker
                /// digest is only as strong as that digest, so accepting it
                /// would let a collision in the pre-hash stand in for a
                /// forgery: verification fails closed.
                ///
                /// The checks come in the order of signing: the context
                /// length, then the strength, then the digest length.
                ///
                /// # Errors
                ///
                /// [`Error::Verification`] if `context` exceeds 255 bytes
                /// (checked first); then [`Error::PreHashTooWeak`] if
                /// `prehash` is weaker than this parameter set; then
                /// [`Error::Verification`] if `digest` is not
                /// `prehash.digest_len()` bytes long or if the signature is
                /// invalid or has the wrong length.
                pub fn verify_prehashed(
                    &self,
                    prehash: PreHash,
                    digest: &[u8],
                    context: &[u8],
                    signature: &[u8],
                ) -> Result<(), Error> {
                    // Algorithm 5, line 1 first (return false), as signing
                    // checks the context first.
                    if crate::hash::context_length(context).is_err() {
                        return Err(Error::Verification);
                    }
                    // FIPS 204, Section 5.4 (see above). The pre-hash
                    // function and the parameter set are public.
                    if !prehash.is_adequate_for(LAMBDA) {
                        return Err(Error::PreHashTooWeak);
                    }
                    self.verify_prehashed_any(prehash, digest, context, signature)
                }

                /// **Hazmat, test-only.** [`verify_prehashed`](Self::verify_prehashed)
                /// without the strength check. It exists for the NIST ACVP
                /// vectors, which pair every function with every parameter
                /// set, and for interoperability tests with implementations
                /// that accept such pairings. Available only with the
                /// `hazmat` feature.
                ///
                /// # Errors
                ///
                /// As [`verify_prehashed`](Self::verify_prehashed), except
                /// [`Error::PreHashTooWeak`].
                #[cfg(feature = "hazmat")]
                pub fn verify_prehashed_unchecked(
                    &self,
                    prehash: PreHash,
                    digest: &[u8],
                    context: &[u8],
                    signature: &[u8],
                ) -> Result<(), Error> {
                    self.verify_prehashed_any(prehash, digest, context, signature)
                }

                /// Algorithm 5 for any pre-hash function.
                fn verify_prehashed_any(
                    &self,
                    prehash: PreHash,
                    digest: &[u8],
                    context: &[u8],
                    signature: &[u8],
                ) -> Result<(), Error> {
                    let mu = Zeroizing::new(
                        crate::hash::mu_prehashed(&self.inner.tr, context, prehash, digest)
                            .map_err(|_| Error::Verification)?,
                    );
                    self.verify_mu(&mu, signature)
                }

                /// Verifies a signature against an externally computed
                /// message representative μ (FIPS 204, Algorithm 8 from line
                /// 8; external μ per the NIST FAQ of 2025-03-19).
                ///
                /// # Errors
                ///
                /// [`Error::Verification`] if the signature is invalid or has
                /// the wrong length.
                pub fn verify_mu(&self, mu: &[u8; 64], signature: &[u8]) -> Result<(), Error> {
                    if signature.len() == SIGNATURE_LEN
                        && crate::scheme::verify::<P, K, L>(&self.inner, mu, signature)
                    {
                        Ok(())
                    } else {
                        Err(Error::Verification)
                    }
                }

                /// Starts a streaming computation of the message
                /// representative μ = H(tr ‖ 0 ‖ |ctx| ‖ ctx ‖ M, 64) of pure
                /// ML-DSA for this key, for use with
                /// [`SigningKey::sign_mu`] and [`verify_mu`](Self::verify_mu).
                ///
                /// # Errors
                ///
                /// [`Error::ContextTooLong`] if `context` exceeds 255 bytes.
                pub fn mu_hasher(&self, context: &[u8]) -> Result<MuHasher, Error> {
                    MuHasher::pure(&self.inner.tr, context)
                }

                /// **Hazmat, test-only.** FIPS 204, Algorithm 8
                /// (ML-DSA.Verify_internal) on a caller-formatted message
                /// `M′`. Available only with the `hazmat` feature, for ACVP
                /// testing.
                ///
                /// # Errors
                ///
                /// [`Error::Verification`] if the signature is invalid or has
                /// the wrong length.
                #[cfg(feature = "hazmat")]
                pub fn verify_internal(&self, m_prime: &[u8], signature: &[u8]) -> Result<(), Error> {
                    let mut hasher = MuHasher::internal(&self.inner.tr);
                    hasher.update(m_prime);
                    let mu = Zeroizing::new(hasher.finalize());
                    self.verify_mu(&mu, signature)
                }
            }
        }
    };
}
