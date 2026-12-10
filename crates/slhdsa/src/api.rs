//! The public API: one module per parameter set, generated from one
//! implementation by the [`parameter_set!`] macro.

use crate::Error;

/// The one-byte encoding of `|ctx|`, or [`Error::ContextTooLong`] when the
/// context exceeds 255 bytes (FIPS 205, Algorithms 22–25, line 1).
pub(crate) fn context_length(context: &[u8]) -> Result<u8, Error> {
    u8::try_from(context.len()).map_err(|_| Error::ContextTooLong)
}

/// Generates the public module of one SLH-DSA parameter set.
macro_rules! parameter_set {
    (
        $(#[$doc:meta])*
        module: $module:ident,
        params: $params:ty,
        n: $n:literal,
        name: $name:literal $(,)?
    ) => {
        $(#[$doc])*
        pub mod $module {
            use core::fmt;

            use zeroize::Zeroizing;

            use crate::api::context_length;
            use crate::params::Params;
            use crate::scheme::KeyPair;
            use crate::scrub::{OnDrop, OPERATION_WORDS};
            use crate::{Error, PreHash, SecureRandom};

            type P = $params;
            const N: usize = $n;
            const _: () = assert!(N == <P as Params>::N);

            #[doc = concat!("Length in bytes of an encoded ", $name, " verifying (public) key, PK.seed ‖ PK.root (FIPS 205, Table 2 and Figure 16).")]
            pub const VERIFYING_KEY_LEN: usize = <P as Params>::PK_LEN;

            #[doc = concat!("Length in bytes of an ", $name, " private key as FIPS 205 encodes it, SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root (Figure 15): the seed followed by PK.root.")]
            pub const SIGNING_KEY_LEN: usize = <P as Params>::SK_LEN;

            #[doc = concat!("Length in bytes of the ", $name, " key-generation seed SK.seed ‖ SK.prf ‖ PK.seed, the inputs of slh_keygen_internal (FIPS 205, Algorithm 18).")]
            pub const SEED_LEN: usize = <P as Params>::SEED_LEN;

            #[doc = concat!("Length in bytes of an ", $name, " signature (FIPS 205, Table 2).")]
            pub const SIGNATURE_LEN: usize = <P as Params>::SIG_LEN;

            #[doc = concat!("8n, in bits: the collision and second-preimage strength that a HashSLH-DSA pre-hash needs for ", $name, " (FIPS 205, Section 10.2; see [`PreHash::is_adequate_for`]).")]
            pub const PREHASH_STRENGTH: u16 = 8 * $n;

            #[doc = concat!("The security category that ", $name, " is claimed to be in (FIPS 205, Table 2 and Section 11).")]
            pub const SECURITY_CATEGORY: u8 = <P as Params>::CATEGORY;

            #[doc = concat!("An ", $name, " signing (private) key.")]
            ///
            /// Holds SK.seed, SK.prf, PK.seed and PK.root (FIPS 205, Figure
            /// 15). All of it is zeroized when the value is dropped. The type
            /// implements neither `Clone`, `Copy` nor `PartialEq`, and its
            /// `Debug` output contains no key material.
            pub struct SigningKey {
                key: KeyPair<N>,
            }

            impl fmt::Debug for SigningKey {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(concat!(stringify!($module), "::SigningKey { .. }"))
                }
            }

            impl SigningKey {
                /// Generates a key pair: FIPS 205, Algorithm 21 (slh_keygen).
                ///
                /// Draws SK.seed, SK.prf and PK.seed from `rng` (lines 1–3)
                /// and computes PK.root as [`from_seed`](Self::from_seed)
                /// does (line 7). It then makes the minimal pairwise
                /// consistency check that FIPS 140-3 IG 10.3.A, Additional
                /// Comment 1 permits for FIPS 205 keys: the encoded public
                /// key carries the private key's PK.seed (and PK.root). Both
                /// are read from the same fields of the key, so the check
                /// detects only a memory fault between the two reads. It does
                /// not detect a fault in the computation of PK.root (which
                /// gives a key whose signatures no verifier accepts) and says
                /// nothing about signing. No signature is made: a sign-and-
                /// verify test would cost one signature, 25 ms to a second.
                ///
                /// The work runs in a frame of its own, and the stack it
                /// used is overwritten when it returns, as for
                /// [`from_seed`](Self::from_seed) (README, "Memory
                /// footprint", for the stack this needs).
                ///
                #[doc = concat!("FIPS 205, Section 3.1 requires the three values to be fresh output of an approved RBG with a security strength of at least 8n = ", stringify!($n), " · 8 bits; choosing such an `rng` is the caller's responsibility.")]
                /// This function cannot tell a good source from a bad one: a
                /// [`SecureRandom`] that returns constant or predictable
                /// bytes yields a predictable key.
                ///
                /// # Errors
                ///
                /// [`Error::Random`] if `rng` fails (Algorithm 21, line 5:
                /// there is no fallback); [`Error::PairwiseConsistency`] if
                /// the consistency test fails, which indicates a fault.
                pub fn generate<R: SecureRandom + ?Sized>(rng: &mut R) -> Result<Self, Error> {
                    let _dit = crate::dit::Guard::enable();
                    let _scrub = OnDrop::<OPERATION_WORDS>;
                    Self::generate_in_own_frame(rng)
                }

                /// The work of [`generate`](Self::generate), never inlined
                /// (even though it is generic) so that the seed, the key it
                /// builds and the copy Rust makes when returning it are in
                /// frames that are dead stack when the scrub runs.
                #[inline(never)]
                fn generate_in_own_frame<R: SecureRandom + ?Sized>(
                    rng: &mut R,
                ) -> Result<Self, Error> {
                    // Lines 1–3, in order.
                    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
                    let (sk_seed, rest) = seed.split_at_mut(N);
                    let (sk_prf, pk_seed) = rest.split_at_mut(N);
                    rng.fill(sk_seed)?;
                    rng.fill(sk_prf)?;
                    rng.fill(pk_seed)?;
                    // Line 7, built inside the value returned.
                    let mut result: Result<Self, Error> = Ok(Self { key: KeyPair::ZERO });
                    let outcome = result.as_mut().map_or(Ok(()), |key| {
                        crate::scheme::keygen_internal::<P, N>(&seed[..], &mut key.key);
                        key.pairwise_consistency_test()
                    });
                    if let Err(error) = outcome {
                        // Replacing the key drops it, which zeroizes it.
                        result = Err(error);
                    }
                    result
                }

                /// Derives the key pair from its seed SK.seed ‖ SK.prf ‖
                /// PK.seed: FIPS 205, Algorithm 18 (slh_keygen_internal).
                ///
                /// The seed is this crate's canonical private-key format
                /// (decision record 0004): the private key of FIPS 205 is the
                /// seed followed by PK.root, which this function computes. It
                /// must come from [`generate`](Self::generate) (via
                /// [`to_seed`](Self::to_seed)) or from an approved RBG
                /// (Section 3.1), and must be guarded like the private key
                /// it is.
                ///
                /// This is the internal key-generation algorithm of FIPS 205
                /// with caller-chosen inputs, exposed for loading stored
                /// keys. It is not a key-derivation function: a seed derived
                /// from a password, a counter or a constant gives a key
                /// anyone can recompute. To make a new key, use
                /// [`generate`](Self::generate). No pairwise consistency
                /// test runs here.
                #[must_use]
                pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
                    let _dit = crate::dit::Guard::enable();
                    let _scrub = OnDrop::<OPERATION_WORDS>;
                    Self::from_seed_in_own_frame(seed)
                }

                /// The work of [`from_seed`](Self::from_seed), never inlined
                /// so that its frames are dead stack when the scrub runs.
                #[inline(never)]
                fn from_seed_in_own_frame(seed: &[u8; SEED_LEN]) -> Self {
                    let mut key = Self { key: KeyPair::ZERO };
                    crate::scheme::keygen_internal::<P, N>(seed, &mut key.key);
                    key
                }

                /// Returns the seed SK.seed ‖ SK.prf ‖ PK.seed.
                ///
                /// Unlike an ML-DSA key, an SLH-DSA key always has its seed:
                /// the FIPS 205 private-key encoding begins with it.
                #[must_use]
                pub fn to_seed(&self) -> Zeroizing<[u8; SEED_LEN]> {
                    let _dit = crate::dit::Guard::enable();
                    let _scrub = OnDrop::<64>;
                    self.seed_copy()
                }

                /// The copy of [`to_seed`](Self::to_seed), never inlined.
                #[inline(never)]
                fn seed_copy(&self) -> Zeroizing<[u8; SEED_LEN]> {
                    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
                    seed[..N].copy_from_slice(&self.key.sk_seed);
                    seed[N..2 * N].copy_from_slice(&self.key.sk_prf);
                    seed[2 * N..].copy_from_slice(&self.key.pk_seed);
                    seed
                }

                /// Imports a private key in the encoding of FIPS 205, Figure
                /// 15: SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root.
                ///
                /// Performs the key check of FIPS 205, Section 3.1: "the
                /// owner of the private key shall check that the private key
                /// is 4n bytes in length and shall use SK.seed and PK.seed to
                /// recompute PK.root and compare the newly generated value
                /// with the value in the private key" (4n bytes is
                /// [`SIGNING_KEY_LEN`]). That costs one key derivation.
                ///
                /// SK.prf cannot be checked: nothing else in the key
                /// depends on it. A corrupted SK.prf is accepted, keeps the
                /// same verifying key and still produces valid signatures,
                /// with a different message randomizer. The seed itself is
                /// the first 3n bytes and is kept, so
                /// [`to_seed`](Self::to_seed) works for imported keys too.
                ///
                /// # Errors
                ///
                /// [`Error::InvalidLength`] for a wrong length,
                /// [`Error::InvalidKey`] if PK.root does not match.
                pub fn from_expanded_bytes(bytes: &[u8]) -> Result<Self, Error> {
                    let _dit = crate::dit::Guard::enable();
                    if bytes.len() != SIGNING_KEY_LEN {
                        return Err(Error::InvalidLength);
                    }
                    let _scrub = OnDrop::<OPERATION_WORDS>;
                    Self::from_expanded_bytes_in_own_frame(bytes)
                }

                /// The work of
                /// [`from_expanded_bytes`](Self::from_expanded_bytes), never
                /// inlined.
                #[inline(never)]
                fn from_expanded_bytes_in_own_frame(bytes: &[u8]) -> Result<Self, Error> {
                    let mut key = Self { key: KeyPair::ZERO };
                    if crate::scheme::import_private_key::<P, N>(bytes, &mut key.key) {
                        Ok(key)
                    } else {
                        // Dropping the key zeroizes it.
                        Err(Error::InvalidKey)
                    }
                }

                /// Returns the private key in the encoding of FIPS 205,
                /// Figure 15: SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root.
                #[must_use]
                pub fn to_expanded_bytes(&self) -> Zeroizing<[u8; SIGNING_KEY_LEN]> {
                    let _dit = crate::dit::Guard::enable();
                    let _scrub = OnDrop::<64>;
                    self.expanded_copy()
                }

                /// The copy of [`to_expanded_bytes`](Self::to_expanded_bytes),
                /// never inlined.
                #[inline(never)]
                fn expanded_copy(&self) -> Zeroizing<[u8; SIGNING_KEY_LEN]> {
                    let mut bytes = Zeroizing::new([0u8; SIGNING_KEY_LEN]);
                    bytes[..N].copy_from_slice(&self.key.sk_seed);
                    bytes[N..2 * N].copy_from_slice(&self.key.sk_prf);
                    bytes[2 * N..3 * N].copy_from_slice(&self.key.pk_seed);
                    bytes[3 * N..].copy_from_slice(&self.key.pk_root);
                    bytes
                }

                /// Returns the matching verifying key.
                #[must_use]
                pub fn verifying_key(&self) -> VerifyingKey {
                    let mut bytes = [0u8; VERIFYING_KEY_LEN];
                    bytes[..N].copy_from_slice(&self.key.pk_seed);
                    bytes[N..].copy_from_slice(&self.key.pk_root);
                    VerifyingKey { bytes }
                }

                /// Signs `message` with context string `context`: FIPS 205,
                /// Algorithm 22 (slh_sign), hedged variant.
                ///
                /// An n-byte addrnd is drawn from `rng` for every signature
                /// (line 4), so signing the same message twice gives
                /// different signatures. FIPS 205, Section 9.2: the hedged
                /// variant "is the default and should be used on platforms
                /// where side-channel attacks are a concern"; addrnd "should
                /// ideally be generated by an approved random bit
                /// generator". The context is empty by default in most
                /// protocols; it is at most 255 bytes (Section 10.2).
                ///
                /// The hedging is only as good as `rng`. [`SecureRandom`] is
                /// an ordinary trait that callers can implement, so a source
                /// that returns the bytes of PK.seed turns this into the
                /// deterministic variant, and a source the caller controls
                /// turns it into slh_sign_internal with a chosen addrnd. The
                /// `hazmat` feature gates the derandomised entry points, not
                /// the quality of the random source; use `SystemRandom`
                /// (feature `getrandom`) or another approved generator.
                ///
                /// # Errors
                ///
                /// [`Error::ContextTooLong`] if `context` exceeds 255 bytes
                /// (lines 1–3), [`Error::Random`] if `rng` fails (lines 5–7).
                pub fn sign<R: SecureRandom + ?Sized>(
                    &self,
                    rng: &mut R,
                    message: &[u8],
                    context: &[u8],
                ) -> Result<[u8; SIGNATURE_LEN], Error> {
                    let _dit = crate::dit::Guard::enable();
                    // Lines 1–3.
                    let length = context_length(context)?;
                    // Lines 4–7.
                    let mut addrnd = Zeroizing::new([0u8; N]);
                    rng.fill(&mut addrnd[..])?;
                    // Lines 8–9: M′ = toByte(0, 1) ‖ toByte(|ctx|, 1) ‖ ctx ‖ M.
                    Ok(self.sign_message(&[&[0, length], context, message], &addrnd))
                }

                /// Signs a pre-hashed message: FIPS 205, Algorithm 23
                /// (hash_slh_sign), hedged variant.
                ///
                /// `digest` is `PH(M)`, already computed by the caller with
                /// the function `prehash`. FIPS 205, Section 10.2: "the
                /// digest that is signed needs to be generated using an
                /// approved hash function or XOF ... that provides at least
                /// 8n bits of classical security strength against both
                /// collision and second preimage attacks". This function
                /// refuses a `prehash` weaker than that for this parameter
                #[doc = concat!("set (8n = ", stringify!($n), " · 8 bits, [`PREHASH_STRENGTH`]; see [`PreHash::is_adequate_for`]).")]
                /// SHA2-512, SHA3-512 and SHAKE256 are adequate for every
                /// parameter set. Pure SLH-DSA ([`sign`](Self::sign)) is
                /// preferred by the standard; use each key for one of the
                /// two only.
                ///
                /// # Errors
                ///
                /// [`Error::ContextTooLong`] if `context` exceeds 255 bytes,
                /// [`Error::PreHashTooWeak`] if `prehash` is weaker than
                /// this parameter set, [`Error::InvalidLength`] if `digest`
                /// is not `prehash.digest_len()` bytes long,
                /// [`Error::Random`] if `rng` fails.
                pub fn sign_prehashed<R: SecureRandom + ?Sized>(
                    &self,
                    rng: &mut R,
                    prehash: PreHash,
                    digest: &[u8],
                    context: &[u8],
                ) -> Result<[u8; SIGNATURE_LEN], Error> {
                    context_length(context)?;
                    // FIPS 205, Section 10.2 (see above).
                    if !prehash.is_adequate_for(PREHASH_STRENGTH) {
                        return Err(Error::PreHashTooWeak);
                    }
                    self.sign_prehashed_any(rng, prehash, digest, context)
                }

                /// **Hazmat, test-only.** [`sign_prehashed`](Self::sign_prehashed)
                /// without the strength check: signs a digest of any of the
                /// twelve functions with any parameter set, as the NIST ACVP
                /// vectors require. Available only with the `hazmat`
                /// feature.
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

                /// Algorithm 23 for any pre-hash function.
                fn sign_prehashed_any<R: SecureRandom + ?Sized>(
                    &self,
                    rng: &mut R,
                    prehash: PreHash,
                    digest: &[u8],
                    context: &[u8],
                ) -> Result<[u8; SIGNATURE_LEN], Error> {
                    let _dit = crate::dit::Guard::enable();
                    // Lines 1–3.
                    let length = context_length(context)?;
                    if digest.len() != prehash.digest_len() {
                        return Err(Error::InvalidLength);
                    }
                    // Lines 4–7.
                    let mut addrnd = Zeroizing::new([0u8; N]);
                    rng.fill(&mut addrnd[..])?;
                    // Lines 8–25: M′ = toByte(1, 1) ‖ toByte(|ctx|, 1) ‖ ctx ‖
                    // OID ‖ PH_M.
                    let oid = prehash.oid_der();
                    Ok(self.sign_message(&[&[1, length], context, &oid, digest], &addrnd))
                }

                /// slh_sign_internal (FIPS 205, Algorithm 19) on M′ given in
                /// parts, with opt_rand chosen (line 2), into a signature
                /// that this function returns. The scrub overwrites the dead
                /// frames of the computation after it, and before the
                /// signature is returned.
                fn sign_message(&self, message: &[&[u8]], opt_rand: &[u8; N]) -> [u8; SIGNATURE_LEN] {
                    let mut signature = [0u8; SIGNATURE_LEN];
                    {
                        let _scrub = OnDrop::<OPERATION_WORDS>;
                        self.sign_in_own_frame(message, opt_rand, &mut signature);
                    }
                    signature
                }

                /// The work of [`sign_message`](Self::sign_message), never
                /// inlined so that its frames are dead stack when the scrub
                /// runs.
                #[inline(never)]
                fn sign_in_own_frame(
                    &self,
                    message: &[&[u8]],
                    opt_rand: &[u8; N],
                    signature: &mut [u8; SIGNATURE_LEN],
                ) {
                    crate::scheme::sign_internal::<P, N>(message, &self.key, opt_rand, signature);
                }

                /// The minimal pairwise consistency check that FIPS 140-3 IG
                /// 10.3.A, Additional Comment 1 permits for FIPS 205 keys:
                /// "the PCT ... may be limited to confirming the same key
                /// identifier (... PK.SEED for SLH-DSA) is shared by the
                /// resulting public and private key following generation".
                /// The encoded public key must carry the private key's
                /// PK.seed, and also its PK.root.
                ///
                /// What it detects is narrow: both encodings are read from
                /// the same fields, so only a memory fault between the two
                /// reads makes it fail. A fault while PK.root was computed
                /// passes it (the key's signatures then fail to verify for
                /// every verifier), and it says nothing about signing. A
                /// sign-and-verify test would cost one signature, 25 to
                /// 83 ms for the "f" sets and half a second to a second for
                /// the "s" sets; the IG's footnote gives that cost as the
                /// reason for the allowance.
                fn pairwise_consistency_test(&self) -> Result<(), Error> {
                    let public = self.verifying_key().to_bytes();
                    let private = self.to_expanded_bytes();
                    // DECLASSIFY: whether the encoded public key matches the
                    // public part of the private key; a mismatch is a fault
                    // and the key is discarded.
                    if latticegate_ct::eq_bytes(&public, &private[2 * N..]).declassify() {
                        Ok(())
                    } else {
                        Err(Error::PairwiseConsistency)
                    }
                }

                /// **Hazmat, test-only.** Deterministic signing: FIPS 205,
                /// Algorithm 22 with lines 4–7 skipped and opt_rand = PK.seed
                /// (Algorithm 19, line 2).
                ///
                /// FIPS 205, Section 9.2: the hedged variant "is the default
                /// and should be used on platforms where side-channel attacks
                /// are a concern"; the deterministic variant "is available
                /// for platforms where a random bit generator is not
                /// available". Section 9.1: keys "should only be used for the
                /// generation and verification of hedged and deterministic
                /// SLH-DSA digital signatures, respectively". Available only
                /// with the `hazmat` feature, for known-answer tests.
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
                    let length = context_length(context)?;
                    // opt_rand = PK.seed (public), passed by reference.
                    Ok(self.sign_message(&[&[0, length], context, message], &self.key.pk_seed))
                }

                /// **Hazmat, test-only.** FIPS 205, Algorithm 19
                /// (slh_sign_internal) on a caller-formatted message `M′`,
                /// with `addrnd` (hedged) or without it (deterministic:
                /// opt_rand = PK.seed, line 2).
                ///
                /// FIPS 205, Section 9: "Other than for testing purposes, the
                /// interfaces for key generation and signature generation
                /// specified in this section should not be made available to
                /// applications, as any random values required for key
                /// generation and signature generation shall be generated by
                /// the cryptographic module." Available only with the
                /// `hazmat` feature, for ACVP testing.
                #[cfg(feature = "hazmat")]
                #[must_use]
                pub fn sign_internal(&self, m_prime: &[u8], addrnd: Option<&[u8; N]>) -> [u8; SIGNATURE_LEN] {
                    let _dit = crate::dit::Guard::enable();
                    // A reference, not a copy: the caller's addrnd stays in
                    // the caller's memory.
                    let opt_rand: &[u8; N] = addrnd.unwrap_or(&self.key.pk_seed);
                    self.sign_message(&[m_prime], opt_rand)
                }
            }

            #[doc = concat!("An ", $name, " verifying (public) key: PK.seed ‖ PK.root (FIPS 205, Figure 16).")]
            ///
            /// Verification handles only public data (the key, the
            /// signature) and the message, and is not written to run in
            /// constant time. It zeroizes the message digest and the FORS
            /// public key it computes; the other values it derives (indices,
            /// chain values, the roots of each layer) and the copies of the
            /// SHAKE256 state that hold up to 135 bytes of M′ (the context
            /// and the start of the message) stay in dead stack. All of them
            /// are functions of the message, the signature and the key, which
            /// the caller holds.
            #[derive(Clone, PartialEq, Eq)]
            pub struct VerifyingKey {
                bytes: [u8; VERIFYING_KEY_LEN],
            }

            impl fmt::Debug for VerifyingKey {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str(concat!(stringify!($module), "::VerifyingKey { parameter_set: "))?;
                    f.write_str(<P as Params>::NAME)?;
                    f.write_str(", pk_seed: ")?;
                    for byte in &self.bytes[..N] {
                        write!(f, "{byte:02x}")?;
                    }
                    f.write_str(", .. }")
                }
            }

            impl VerifyingKey {
                /// Decodes a public key PK.seed ‖ PK.root.
                ///
                /// Every byte string of the right length is a public key;
                /// FIPS 205, Section 3.1 requires only the length check
                /// ("implementations shall verify that the public key is 2n
                /// bytes in length").
                ///
                /// # Errors
                ///
                #[doc = concat!("[`Error::InvalidLength`] unless `bytes` is exactly [`VERIFYING_KEY_LEN`] bytes long.")]
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                    let bytes = <[u8; VERIFYING_KEY_LEN]>::try_from(bytes)
                        .map_err(|_| Error::InvalidLength)?;
                    Ok(Self { bytes })
                }

                /// Returns the encoded public key PK.seed ‖ PK.root.
                #[must_use]
                pub fn to_bytes(&self) -> [u8; VERIFYING_KEY_LEN] {
                    self.bytes
                }

                fn parts(&self) -> (&[u8; N], &[u8; N]) {
                    let (seed, root) = self.bytes.split_at(N);
                    (
                        seed.try_into().expect("n bytes"),
                        root.try_into().expect("n bytes"),
                    )
                }

                /// slh_verify_internal (FIPS 205, Algorithm 20) on M′ given
                /// in parts.
                fn verify_message(&self, message: &[&[u8]], signature: &[u8]) -> Result<(), Error> {
                    let (pk_seed, pk_root) = self.parts();
                    if crate::scheme::verify_internal::<P, N>(message, signature, pk_seed, pk_root) {
                        Ok(())
                    } else {
                        Err(Error::Verification)
                    }
                }

                /// Verifies a signature on `message` with context string
                /// `context`: FIPS 205, Algorithm 24 (slh_verify).
                ///
                /// # Errors
                ///
                /// [`Error::Verification`] if the signature is invalid,
                #[doc = concat!("including when it is not exactly [`SIGNATURE_LEN`] bytes long (FIPS 205,")]
                /// Algorithm 20, line 1) or when `context` exceeds 255 bytes
                /// (Algorithm 24, lines 1–3: return false).
                pub fn verify(&self, message: &[u8], context: &[u8], signature: &[u8]) -> Result<(), Error> {
                    // Lines 1–3.
                    let length = context_length(context).map_err(|_| Error::Verification)?;
                    // Lines 4–5.
                    self.verify_message(&[&[0, length], context, message], signature)
                }

                /// Verifies a HashSLH-DSA signature on a pre-hashed message:
                /// FIPS 205, Algorithm 25 (hash_slh_verify). `digest` is
                /// `PH(M)` computed by the caller with `prehash`.
                ///
                /// Refuses, as [`SigningKey::sign_prehashed`] does, a
                /// `prehash` weaker than this parameter set (FIPS 205,
                /// Section 10.2: the digest "needs to be generated using" a
                /// function with at least 8n bits of collision and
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
                    // Algorithm 25, lines 1–3 first (return false), as
                    // signing checks the context first.
                    context_length(context).map_err(|_| Error::Verification)?;
                    // FIPS 205, Section 10.2 (see above). The pre-hash
                    // function and the parameter set are public.
                    if !prehash.is_adequate_for(PREHASH_STRENGTH) {
                        return Err(Error::PreHashTooWeak);
                    }
                    self.verify_prehashed_any(prehash, digest, context, signature)
                }

                /// **Hazmat, test-only.** [`verify_prehashed`](Self::verify_prehashed)
                /// without the strength check, as the NIST ACVP vectors
                /// require. Available only with the `hazmat` feature.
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

                /// Algorithm 25 for any pre-hash function.
                fn verify_prehashed_any(
                    &self,
                    prehash: PreHash,
                    digest: &[u8],
                    context: &[u8],
                    signature: &[u8],
                ) -> Result<(), Error> {
                    // Lines 1–3.
                    let length = context_length(context).map_err(|_| Error::Verification)?;
                    if digest.len() != prehash.digest_len() {
                        return Err(Error::Verification);
                    }
                    // Lines 4–21.
                    let oid = prehash.oid_der();
                    self.verify_message(&[&[1, length], context, &oid, digest], signature)
                }

                /// **Hazmat, test-only.** FIPS 205, Algorithm 20
                /// (slh_verify_internal) on a caller-formatted message `M′`.
                /// Available only with the `hazmat` feature, for ACVP
                /// testing.
                ///
                /// # Errors
                ///
                /// [`Error::Verification`] if the signature is invalid or has
                /// the wrong length.
                #[cfg(feature = "hazmat")]
                pub fn verify_internal(&self, m_prime: &[u8], signature: &[u8]) -> Result<(), Error> {
                    self.verify_message(&[m_prime], signature)
                }
            }
        }
    };
}
