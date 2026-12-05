//! Hybrid key establishment: ML-KEM-768 combined with X25519.
//!
//! Each hybrid is a [`HybridSpec`] entry in a small registry that records,
//! as data, everything in which hybrid standards differ: the order of the
//! components in the encapsulation key and in the ciphertext, how the
//! shared secrets are combined (and in which order, with which label), the
//! private-key format, and whether an all-zero X25519 output is rejected.
//! One generic implementation ([`HybridDecapsulationKey`],
//! [`HybridEncapsulationKey`]) reads the entry; there is no per-hybrid
//! concatenation code. The orders really do differ between standards
//! (RFC 10024 puts ML-KEM first for X25519MLKEM768 and ECDH first for its
//! NIST-curve groups), and that is where interoperability bugs come from.
//!
//! The registry is closed: there is no API to combine arbitrary KEMs. The
//! X-Wing draft warns that its combiner "cannot be assumed to be secure,
//! when used with different KEMs", and RFC 10024's concatenation relies on
//! the TLS 1.3 transcript.

use core::fmt;

use latticegate_keccak::{Sha3_256, Shake256};
use latticegate_mlkem::mlkem768;
use latticegate_rng::SecureRandom;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::Error;
use crate::secret::{SecretBytes, boxed, key_scrub_words};

/// A component algorithm of a hybrid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Component {
    /// ML-KEM-768 (FIPS 203).
    MlKem768,
    /// X25519 (RFC 7748, Section 5) used as a KEM: the "encapsulation key"
    /// is a public value, the "ciphertext" an ephemeral public value.
    X25519,
}

impl Component {
    /// Length of this component's part of the encapsulation key.
    pub(crate) const fn encapsulation_key_len(self) -> usize {
        match self {
            Self::MlKem768 => mlkem768::ENCAPSULATION_KEY_LEN,
            Self::X25519 => 32,
        }
    }

    /// Length of this component's part of the ciphertext.
    pub(crate) const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem768 => mlkem768::CIPHERTEXT_LEN,
            Self::X25519 => 32,
        }
    }

    /// Length of this component's shared secret.
    const fn shared_secret_len(self) -> usize {
        match self {
            Self::MlKem768 => latticegate_mlkem::SHARED_SECRET_LEN,
            Self::X25519 => 32,
        }
    }
}

/// One input of a hash combiner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CombinerInput {
    /// The shared secret of a component.
    SharedSecret(Component),
    /// The ciphertext of a component.
    Ciphertext(Component),
    /// The encapsulation key of a component.
    EncapsulationKey(Component),
    /// The hybrid's fixed label.
    Label,
}

/// How the component shared secrets become the hybrid's shared secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Combiner {
    /// Concatenation of the component secrets in the given order (RFC 9954,
    /// Section 3.3). The result is an input to the TLS 1.3 key schedule
    /// (HKDF-Extract), not a key.
    Concatenate([Component; 2]),
    /// SHA3-256 over the listed inputs, in order.
    Sha3_256 {
        /// The inputs, in the order they are hashed.
        inputs: &'static [CombinerInput],
        /// The label that [`CombinerInput::Label`] stands for.
        label: &'static [u8],
    },
}

/// How a hybrid private key is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrivateKeyFormat {
    /// None: the key is an ephemeral TLS 1.3 key share, generated for one
    /// handshake and never stored or exported.
    Ephemeral,
    /// A seed expanded with SHAKE256 into `expanded_len` bytes, of which
    /// `mlkem` is the ML-KEM seed `d‖z` and `x25519` the X25519 private key
    /// (byte ranges as `(start, end)`).
    Shake256Seed {
        /// Length of the stored seed.
        seed_len: usize,
        /// Number of SHAKE256 output bytes.
        expanded_len: usize,
        /// The ML-KEM-768 seed `d‖z` within the expansion.
        mlkem: (usize, usize),
        /// The X25519 private key within the expansion.
        x25519: (usize, usize),
    },
}

/// Everything that defines one hybrid, as data.
#[derive(Debug)]
pub(crate) struct HybridSpec {
    /// Canonical name.
    pub(crate) name: &'static str,
    /// The defining document, with section.
    pub(crate) specification: &'static str,
    /// The exact Internet-Draft revision, for a draft-pinned hybrid.
    pub(crate) draft: Option<&'static str>,
    /// Component order of the encapsulation key (for TLS: the client share).
    pub(crate) encapsulation_key: [Component; 2],
    /// Component order of the ciphertext (for TLS: the server share).
    pub(crate) ciphertext: [Component; 2],
    /// The combiner.
    pub(crate) combiner: Combiner,
    /// The private-key format.
    pub(crate) private_key: PrivateKeyFormat,
    /// Whether an all-zero X25519 output aborts the exchange.
    pub(crate) reject_all_zero_x25519: bool,
    /// DER contents of the PKIX object identifier, if the hybrid has one.
    pub(crate) pkix_oid: Option<&'static [u8]>,
}

/// X25519MLKEM768, RFC 10024 (Proposed Standard, August 2026), TLS 1.3
/// supported group 0x11EC.
///
/// - Section 4.1: client share = ML-KEM-768 encapsulation key (1184) ‖
///   X25519 share (32), 1216 bytes. "the order of shares in the
///   concatenation has been reversed" relative to RFC 9954's naming
///   convention, "due to historical reasons".
/// - Section 4.2: server share = ML-KEM ciphertext (1088) ‖ X25519 share
///   (32), 1120 bytes; the server MUST perform the FIPS 203 Section 7.2
///   check; the client MUST check the ciphertext length.
/// - Section 4.3: shared secret = ML-KEM secret ‖ X25519 secret, 64 bytes,
///   with "the all-zero shared secret check for X25519".
pub(crate) static X25519_MLKEM768: HybridSpec = HybridSpec {
    name: "X25519MLKEM768",
    specification: "RFC 10024, Section 4 (TLS 1.3 supported group 0x11EC)",
    draft: None,
    encapsulation_key: [Component::MlKem768, Component::X25519],
    ciphertext: [Component::MlKem768, Component::X25519],
    combiner: Combiner::Concatenate([Component::MlKem768, Component::X25519]),
    private_key: PrivateKeyFormat::Ephemeral,
    reject_all_zero_x25519: true,
    pkix_oid: None,
};

/// The X-Wing label "\./" ‖ "/^\" (draft Section 5.3), hex 5c2e2f2f5e5c.
const XWING_LABEL: &[u8] = b"\\.//^\\";

/// X-Wing, draft-connolly-cfrg-xwing-kem-11 (2026-09-23). DRAFT-PINNED.
///
/// - Section 5.1: decapsulation key 32, encapsulation key 1216, ciphertext
///   1120, shared secret 32 bytes.
/// - Section 5.2: `expanded = SHAKE256(sk, 96*8)`;
///   `ML-KEM-768.KeyGen_internal(expanded[0:32], expanded[32:64])`;
///   `sk_X = expanded[64:96]`; `pk = pk_M ‖ pk_X`.
/// - Section 5.3: `ss = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ XWingLabel)`.
/// - Section 5.4: `ct = ct_M ‖ ct_X`; ML-KEM randomness is `eseed[0:32]`
///   and the X25519 ephemeral key `eseed[32:64]` (5.4.1).
/// - No all-zero check: the draft does not specify one (ct_X and pk_X are
///   hashed into the secret).
/// - Section 5.8: OID 1.3.6.1.4.1.62253.25722; PKCS#8 holds the raw 32-byte
///   key and the publicKey field MUST be absent.
pub(crate) static XWING: HybridSpec = HybridSpec {
    name: "X-Wing",
    specification: "draft-connolly-cfrg-xwing-kem-11, Section 5",
    draft: Some("draft-connolly-cfrg-xwing-kem-11"),
    encapsulation_key: [Component::MlKem768, Component::X25519],
    ciphertext: [Component::MlKem768, Component::X25519],
    combiner: Combiner::Sha3_256 {
        inputs: &[
            CombinerInput::SharedSecret(Component::MlKem768),
            CombinerInput::SharedSecret(Component::X25519),
            CombinerInput::Ciphertext(Component::X25519),
            CombinerInput::EncapsulationKey(Component::X25519),
            CombinerInput::Label,
        ],
        label: XWING_LABEL,
    },
    private_key: PrivateKeyFormat::Shake256Seed {
        seed_len: 32,
        expanded_len: 96,
        mlkem: (0, 64),
        x25519: (64, 96),
    },
    reject_all_zero_x25519: false,
    // 1.3.6.1.4.1.62253.25722 (one definition, shared with the PKIX layer).
    pkix_oid: Some(crate::pkix::XWING_OID),
};

impl HybridSpec {
    /// Total encapsulation-key length.
    pub(crate) const fn encapsulation_key_len(&self) -> usize {
        self.encapsulation_key[0].encapsulation_key_len()
            + self.encapsulation_key[1].encapsulation_key_len()
    }

    /// Total ciphertext length.
    pub(crate) const fn ciphertext_len(&self) -> usize {
        self.ciphertext[0].ciphertext_len() + self.ciphertext[1].ciphertext_len()
    }

    /// Shared-secret length.
    pub(crate) const fn shared_secret_len(&self) -> usize {
        match self.combiner {
            Combiner::Concatenate([a, b]) => a.shared_secret_len() + b.shared_secret_len(),
            Combiner::Sha3_256 { .. } => 32,
        }
    }

    /// Seed length, if the hybrid defines a seed.
    pub(crate) const fn seed_len(&self) -> Option<usize> {
        match self.private_key {
            PrivateKeyFormat::Ephemeral => None,
            PrivateKeyFormat::Shake256Seed { seed_len, .. } => Some(seed_len),
        }
    }
}

/// The ML-KEM-768 and X25519 parts of a hybrid encoding.
struct Parts<'a> {
    mlkem: &'a [u8],
    x25519: &'a [u8],
}

/// Splits `bytes` into its two components in `order`, each of the length
/// `len` gives. The caller has checked the total length.
fn split(order: [Component; 2], len: fn(Component) -> usize, bytes: &[u8]) -> Parts<'_> {
    let (first, second) = bytes.split_at(len(order[0]));
    match order[0] {
        Component::MlKem768 => Parts {
            mlkem: first,
            x25519: second,
        },
        Component::X25519 => Parts {
            mlkem: second,
            x25519: first,
        },
    }
}

/// Concatenates the two components in `order`.
fn join(order: [Component; 2], mlkem: &[u8], x25519: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(mlkem.len() + x25519.len());
    for component in order {
        out.extend_from_slice(match component {
            Component::MlKem768 => mlkem,
            Component::X25519 => x25519,
        });
    }
    out
}

/// The values a combiner may read.
struct CombinerValues<'a> {
    mlkem_secret: &'a [u8],
    x25519_secret: &'a [u8],
    mlkem_ciphertext: &'a [u8],
    x25519_ciphertext: &'a [u8],
    mlkem_key: &'a [u8],
    x25519_key: &'a [u8],
}

impl CombinerValues<'_> {
    fn get(&self, input: CombinerInput, label: &'static [u8]) -> &[u8] {
        match input {
            CombinerInput::SharedSecret(Component::MlKem768) => self.mlkem_secret,
            CombinerInput::SharedSecret(Component::X25519) => self.x25519_secret,
            CombinerInput::Ciphertext(Component::MlKem768) => self.mlkem_ciphertext,
            CombinerInput::Ciphertext(Component::X25519) => self.x25519_ciphertext,
            CombinerInput::EncapsulationKey(Component::MlKem768) => self.mlkem_key,
            CombinerInput::EncapsulationKey(Component::X25519) => self.x25519_key,
            CombinerInput::Label => label,
        }
    }
}

/// Applies the combiner of `spec`. The output is secret.
fn combine(spec: &HybridSpec, values: &CombinerValues<'_>) -> SecretBytes {
    match spec.combiner {
        Combiner::Concatenate(order) => {
            SecretBytes::from_vec(join(order, values.mlkem_secret, values.x25519_secret))
        }
        Combiner::Sha3_256 { inputs, label } => {
            let mut hasher = Sha3_256::new();
            for &input in inputs {
                hasher.update(values.get(input, label));
            }
            let digest = Zeroizing::new(hasher.finalize());
            SecretBytes::copy_from(&digest[..])
        }
    }
}

/// X25519 of `secret` and the peer's public value, with the all-zero check
/// when `spec` requires it. RFC 7748, Section 6.1: "check whether the
/// shared secret is the all-zero value and abort if so". The check is
/// x25519-dalek's constant-time `was_contributory`.
fn x25519(
    spec: &HybridSpec,
    secret: &StaticSecret,
    peer: &[u8],
) -> Result<x25519_dalek::SharedSecret, Error> {
    let peer: [u8; 32] = peer.try_into().map_err(|_| Error::InvalidLength {
        what: "X25519 public value",
        expected: 32,
        actual: peer.len(),
    })?;
    let shared = secret.diffie_hellman(&PublicKey::from(peer));
    // DECLASSIFY: whether the output is all-zero is a property of the
    // peer's (public) value for a well-formed secret, and the exchange is
    // aborted on it, as RFC 10024 requires.
    if spec.reject_all_zero_x25519 && !shared.was_contributory() {
        return Err(Error::NonContributoryX25519);
    }
    Ok(shared)
}

/// Draws a fresh X25519 private key from `rng`.
fn random_x25519<R: SecureRandom + ?Sized>(rng: &mut R) -> Result<StaticSecret, Error> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    rng.fill(&mut bytes[..])?;
    Ok(StaticSecret::from(*bytes))
}

/// A hybrid decapsulation (private) key.
pub(crate) struct HybridDecapsulationKey {
    spec: &'static HybridSpec,
    /// The stored seed, for hybrids that define one.
    seed: Option<SecretBytes>,
    mlkem: Box<mlkem768::DecapsulationKey>,
    x25519: StaticSecret,
    x25519_public: [u8; 32],
}

impl HybridDecapsulationKey {
    /// Generates a key: for a seed format, a fresh seed expanded as the
    /// specification says, followed by a pairwise-consistency test of the
    /// ML-KEM half; for an ephemeral key share, ML-KEM-768 key generation
    /// (with its self-test) and a fresh X25519 key, drawn in that order.
    pub(crate) fn generate<R: SecureRandom + ?Sized>(
        spec: &'static HybridSpec,
        rng: &mut R,
    ) -> Result<Self, Error> {
        match spec.private_key {
            PrivateKeyFormat::Ephemeral => {
                let mlkem =
                    boxed::<_, { key_scrub_words::<mlkem768::DecapsulationKey>() }>(|| {
                        Ok(mlkem768::DecapsulationKey::generate(rng)?)
                    })?;
                let x25519 = random_x25519(rng)?;
                let x25519_public = PublicKey::from(&x25519).to_bytes();
                Ok(Self {
                    spec,
                    seed: None,
                    mlkem,
                    x25519,
                    x25519_public,
                })
            }
            PrivateKeyFormat::Shake256Seed { seed_len, .. } => {
                let mut seed = SecretBytes::from_vec(vec![0u8; seed_len]);
                rng.fill(seed.as_mut_bytes())?;
                let key = Self::from_seed(spec, seed.as_bytes())?;
                // The seed path runs no self-test of its own; X-Wing does
                // not require one, but this crate tests every new key once
                // (FIPS 140-3 IG 10.3.A applies to the ML-KEM half).
                key.mlkem.check_key_pair(rng)?;
                Ok(key)
            }
        }
    }

    /// Expands a stored seed.
    pub(crate) fn from_seed(spec: &'static HybridSpec, seed: &[u8]) -> Result<Self, Error> {
        let PrivateKeyFormat::Shake256Seed {
            seed_len,
            expanded_len,
            mlkem,
            x25519,
        } = spec.private_key
        else {
            return Err(Error::SeedNotDefined {
                algorithm: spec.name,
            });
        };
        if seed.len() != seed_len {
            return Err(Error::InvalidLength {
                what: "hybrid KEM seed",
                expected: seed_len,
                actual: seed.len(),
            });
        }
        let mut expanded = Zeroizing::new(vec![0u8; expanded_len]);
        let mut xof = Shake256::new();
        xof.absorb(seed);
        xof.finalize().squeeze(&mut expanded);
        let mlkem_seed: &[u8] = &expanded[mlkem.0..mlkem.1];
        let mlkem_key = boxed::<_, { key_scrub_words::<mlkem768::DecapsulationKey>() }>(|| {
            mlkem768::DecapsulationKey::from_seed_slice(mlkem_seed).map_err(|_| {
                Error::InvalidLength {
                    what: "ML-KEM seed",
                    expected: latticegate_mlkem::SEED_LEN,
                    actual: mlkem_seed.len(),
                }
            })
        })?;
        let mut scalar = Zeroizing::new([0u8; 32]);
        scalar.copy_from_slice(&expanded[x25519.0..x25519.1]);
        let x25519_secret = StaticSecret::from(*scalar);
        let x25519_public = PublicKey::from(&x25519_secret).to_bytes();
        Ok(Self {
            spec,
            seed: Some(SecretBytes::copy_from(seed)),
            mlkem: mlkem_key,
            x25519: x25519_secret,
            x25519_public,
        })
    }

    /// The specification entry.
    pub(crate) fn spec(&self) -> &'static HybridSpec {
        self.spec
    }

    /// A copy of the seed.
    pub(crate) fn to_seed(&self) -> Result<SecretBytes, Error> {
        match &self.seed {
            Some(seed) => Ok(SecretBytes::copy_from(seed.as_bytes())),
            None => Err(Error::SeedNotDefined {
                algorithm: self.spec.name,
            }),
        }
    }

    /// The matching encapsulation key.
    pub(crate) fn encapsulation_key(&self) -> HybridEncapsulationKey {
        HybridEncapsulationKey {
            spec: self.spec,
            mlkem: Box::new(self.mlkem.encapsulation_key()),
            x25519_public: self.x25519_public,
        }
    }

    /// Decapsulates `ciphertext` (for TLS: processes the server share).
    pub(crate) fn decapsulate(&self, ciphertext: &[u8]) -> Result<SecretBytes, Error> {
        let spec = self.spec;
        if ciphertext.len() != spec.ciphertext_len() {
            return Err(Error::InvalidLength {
                what: "hybrid KEM ciphertext",
                expected: spec.ciphertext_len(),
                actual: ciphertext.len(),
            });
        }
        let parts = split(spec.ciphertext, Component::ciphertext_len, ciphertext);
        let mlkem_secret =
            self.mlkem
                .decapsulate_slice(parts.mlkem)
                .map_err(|_| Error::InvalidLength {
                    what: "ML-KEM-768 ciphertext",
                    expected: mlkem768::CIPHERTEXT_LEN,
                    actual: parts.mlkem.len(),
                })?;
        let x25519_secret = x25519(spec, &self.x25519, parts.x25519)?;
        let mlkem_key = self.mlkem.encapsulation_key().to_bytes();
        Ok(combine(
            spec,
            &CombinerValues {
                mlkem_secret: mlkem_secret.as_bytes(),
                x25519_secret: x25519_secret.as_bytes(),
                mlkem_ciphertext: parts.mlkem,
                x25519_ciphertext: parts.x25519,
                mlkem_key: &mlkem_key,
                x25519_key: &self.x25519_public,
            },
        ))
    }
}

/// A hybrid encapsulation (public) key; for TLS, the client's key share.
#[derive(Clone)]
pub(crate) struct HybridEncapsulationKey {
    spec: &'static HybridSpec,
    mlkem: Box<mlkem768::EncapsulationKey>,
    x25519_public: [u8; 32],
}

impl HybridEncapsulationKey {
    /// Parses and validates an encapsulation key: exact length, and the
    /// FIPS 203 Section 7.2 check on the ML-KEM part (RFC 10024 Section
    /// 4.2; X-Wing draft Section 4). Any 32 bytes are a valid X25519 public
    /// value (RFC 7748, Section 5).
    pub(crate) fn from_bytes(spec: &'static HybridSpec, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != spec.encapsulation_key_len() {
            return Err(Error::InvalidLength {
                what: "hybrid KEM encapsulation key",
                expected: spec.encapsulation_key_len(),
                actual: bytes.len(),
            });
        }
        let parts = split(
            spec.encapsulation_key,
            Component::encapsulation_key_len,
            bytes,
        );
        let mlkem = Box::new(
            mlkem768::EncapsulationKey::from_bytes(parts.mlkem)
                .map_err(|_| Error::InvalidEncapsulationKey)?,
        );
        let mut x25519_public = [0u8; 32];
        x25519_public.copy_from_slice(parts.x25519);
        Ok(Self {
            spec,
            mlkem,
            x25519_public,
        })
    }

    /// The specification entry.
    pub(crate) fn spec(&self) -> &'static HybridSpec {
        self.spec
    }

    /// The encoded key, components in the specified order.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        join(
            self.spec.encapsulation_key,
            &self.mlkem.to_bytes(),
            &self.x25519_public,
        )
    }

    /// Encapsulates (for TLS: computes the server share and the shared
    /// secret). Randomness is drawn in this order: the ML-KEM message `m`
    /// (32 bytes), then the X25519 ephemeral private key (32 bytes), which
    /// is X-Wing's `eseed[0:32] ‖ eseed[32:64]` (draft Section 5.4.1).
    pub(crate) fn encapsulate<R: SecureRandom + ?Sized>(
        &self,
        rng: &mut R,
    ) -> Result<(Vec<u8>, SecretBytes), Error> {
        let spec = self.spec;
        let (mlkem_ciphertext, mlkem_secret) = self.mlkem.encapsulate(rng)?;
        let ephemeral = random_x25519(rng)?;
        let x25519_ciphertext = PublicKey::from(&ephemeral).to_bytes();
        let x25519_secret = x25519(spec, &ephemeral, &self.x25519_public)?;
        let mlkem_key = self.mlkem.to_bytes();
        let secret = combine(
            spec,
            &CombinerValues {
                mlkem_secret: mlkem_secret.as_bytes(),
                x25519_secret: x25519_secret.as_bytes(),
                mlkem_ciphertext: &mlkem_ciphertext,
                x25519_ciphertext: &x25519_ciphertext,
                mlkem_key: &mlkem_key,
                x25519_key: &self.x25519_public,
            },
        );
        Ok((
            join(spec.ciphertext, &mlkem_ciphertext, &x25519_ciphertext),
            secret,
        ))
    }
}

impl fmt::Debug for HybridDecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} DecapsulationKey {{ .. }}", self.spec.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The registry entries say what the documents say.
    #[test]
    fn registry_matches_the_specifications() {
        // RFC 10024 Section 4.1: 1216-byte client share, ML-KEM first.
        assert_eq!(X25519_MLKEM768.encapsulation_key_len(), 1216);
        assert_eq!(X25519_MLKEM768.encapsulation_key[0], Component::MlKem768);
        // Section 4.2: 1120-byte server share, ML-KEM first.
        assert_eq!(X25519_MLKEM768.ciphertext_len(), 1120);
        assert_eq!(X25519_MLKEM768.ciphertext[0], Component::MlKem768);
        // Section 4.3: 64-byte secret, ML-KEM first, all-zero check.
        assert_eq!(X25519_MLKEM768.shared_secret_len(), 64);
        assert_eq!(
            X25519_MLKEM768.combiner,
            Combiner::Concatenate([Component::MlKem768, Component::X25519])
        );
        assert!(X25519_MLKEM768.reject_all_zero_x25519);
        assert_eq!(X25519_MLKEM768.seed_len(), None);

        // X-Wing -11 Section 5.1 sizes.
        assert_eq!(XWING.encapsulation_key_len(), 1216);
        assert_eq!(XWING.ciphertext_len(), 1120);
        assert_eq!(XWING.shared_secret_len(), 32);
        assert_eq!(XWING.seed_len(), Some(32));
        // Section 5.3: label hex 5c2e2f2f5e5c.
        assert_eq!(XWING_LABEL, [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]);
        assert!(!XWING.reject_all_zero_x25519);
    }

    #[test]
    fn split_and_join_follow_the_order() {
        let order = [Component::X25519, Component::MlKem768];
        let mut bytes = vec![1u8; 32];
        bytes.extend(vec![2u8; mlkem768::ENCAPSULATION_KEY_LEN]);
        let parts = split(order, Component::encapsulation_key_len, &bytes);
        assert!(parts.x25519.iter().all(|&b| b == 1));
        assert!(parts.mlkem.iter().all(|&b| b == 2));
        assert_eq!(join(order, parts.mlkem, parts.x25519), bytes);
    }
}
