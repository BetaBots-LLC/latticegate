//! The rustls `CryptoProvider` of `scan tls` (decision record 0020, "The TLS
//! client"): pure Rust, so that the released binaries need no C compiler.
//!
//! - Key exchange: X25519 (x25519-dalek), secp256r1 and secp384r1 (p256,
//!   p384), ML-KEM-512/768/1024 (the first-party latticegate-mlkem), and the
//!   three hybrids of RFC 10024 built from them: X25519MLKEM768 (0x11EC),
//!   SecP256r1MLKEM768 (0x11EB) and SecP384r1MLKEM1024 (0x11ED).
//! - Record protection: AES-128-GCM, AES-256-GCM (aes-gcm) and
//!   ChaCha20-Poly1305 (chacha20poly1305); SHA-256 and SHA-384 (sha2); HMAC
//!   (hmac), with rustls's HKDF and TLS 1.2 PRF on top.
//! - Signature verification, for the certificate check the report shows:
//!   ECDSA P-256 and P-384, Ed25519, RSA PKCS#1 v1.5 and PSS (rsa), ML-DSA
//!   (latticegate).
//!
//! The scanner sends no application data: these primitives protect nothing
//! but the handshake transcript of a connection that is closed as soon as it
//! is established. Randomness comes from the operating system
//! (`latticegate::SystemRandom`).

use std::sync::Arc;

use aes_gcm::aead::{AeadInOut, KeyInit};
use hmac::Mac as _;
use latticegate::{SecureRandom as _, SystemRandom};
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, NONCE_LEN, Nonce, OutboundOpaqueMessage, OutboundPlainMessage,
    PrefixedPayload, Tls12AeadAlgorithm, Tls13AeadAlgorithm, UnsupportedOperationError,
    make_tls12_aad, make_tls13_aad,
};
use rustls::crypto::tls12::PrfUsingHmac;
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::crypto::{
    ActiveKeyExchange, CipherSuiteCommon, CryptoProvider, GetRandomFailed, KeyExchangeAlgorithm,
    KeyProvider, SharedSecret, SupportedKxGroup, WebPkiSupportedAlgorithms, hash, hmac as rhmac,
};
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
};
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, ContentType, Error, NamedGroup, ProtocolVersion,
    SignatureScheme, SupportedCipherSuite, Tls12CipherSuite, Tls13CipherSuite,
};
use sha2::Digest as _;

use super::der;

fn random(bytes: &mut [u8]) -> Result<(), Error> {
    SystemRandom
        .fill(bytes)
        .map_err(|_| Error::FailedToGetRandomBytes)
}

// ----------------------------------------------------------------- random

#[derive(Debug)]
struct Random;

impl rustls::crypto::SecureRandom for Random {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        SystemRandom.fill(buf).map_err(|_| GetRandomFailed)
    }
}

/// No client certificates: the scanner never authenticates itself.
#[derive(Debug)]
struct NoKeys;

impl KeyProvider for NoKeys {
    fn load_private_key(
        &self,
        _key_der: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, Error> {
        Err(Error::General(
            "the scanner loads no private keys".to_owned(),
        ))
    }
}

// ------------------------------------------------------------ key exchange

/// The classical half of a key exchange.
enum Classical {
    X25519(x25519_dalek::StaticSecret),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
}

impl Classical {
    fn generate(group: ClassicalGroup) -> Result<(Self, Vec<u8>), Error> {
        use p256::elliptic_curve::sec1::ToSec1Point as _;
        match group {
            ClassicalGroup::X25519 => {
                let mut seed = [0u8; 32];
                random(&mut seed)?;
                let secret = x25519_dalek::StaticSecret::from(seed);
                let public = x25519_dalek::PublicKey::from(&secret).to_bytes().to_vec();
                Ok((Self::X25519(secret), public))
            }
            ClassicalGroup::P256 => loop {
                // A uniformly random scalar: retry the (2^-32 likely) values
                // outside [1, n).
                let mut bytes = [0u8; 32];
                random(&mut bytes)?;
                if let Ok(secret) = p256::SecretKey::from_slice(&bytes) {
                    let public = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
                    return Ok((Self::P256(secret), public));
                }
            },
            ClassicalGroup::P384 => loop {
                let mut bytes = [0u8; 48];
                random(&mut bytes)?;
                if let Ok(secret) = p384::SecretKey::from_slice(&bytes) {
                    let public = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
                    return Ok((Self::P384(secret), public));
                }
            },
        }
    }

    /// The shared secret with the peer's share, refusing an invalid share
    /// (RFC 9846, Section 4.2.8.2; RFC 7748, Section 6.1).
    fn complete(&self, peer: &[u8]) -> Result<Vec<u8>, Error> {
        let invalid = || Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare);
        match self {
            Self::X25519(secret) => {
                let peer: [u8; 32] = peer.try_into().map_err(|_| invalid())?;
                let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
                if !shared.was_contributory() {
                    return Err(invalid());
                }
                Ok(shared.as_bytes().to_vec())
            }
            Self::P256(secret) => {
                if peer.first() != Some(&4) {
                    return Err(invalid());
                }
                let public = p256::PublicKey::from_sec1_bytes(peer).map_err(|_| invalid())?;
                let shared =
                    p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
                Ok(shared.raw_secret_bytes().to_vec())
            }
            Self::P384(secret) => {
                if peer.first() != Some(&4) {
                    return Err(invalid());
                }
                let public = p384::PublicKey::from_sec1_bytes(peer).map_err(|_| invalid())?;
                let shared =
                    p384::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
                Ok(shared.raw_secret_bytes().to_vec())
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClassicalGroup {
    X25519,
    P256,
    P384,
}

impl ClassicalGroup {
    const fn named(self) -> NamedGroup {
        match self {
            Self::X25519 => NamedGroup::X25519,
            Self::P256 => NamedGroup::secp256r1,
            Self::P384 => NamedGroup::secp384r1,
        }
    }

    const fn share_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::P256 => 65,
            Self::P384 => 97,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MlKem {
    K512,
    K768,
    K1024,
}

/// An ML-KEM decapsulation key of one of the three parameter sets.
enum Decaps {
    K512(Box<latticegate_mlkem::mlkem512::DecapsulationKey>),
    K768(Box<latticegate_mlkem::mlkem768::DecapsulationKey>),
    K1024(Box<latticegate_mlkem::mlkem1024::DecapsulationKey>),
}

impl MlKem {
    const fn ciphertext_len(self) -> usize {
        match self {
            Self::K512 => 768,
            Self::K768 => 1088,
            Self::K1024 => 1568,
        }
    }

    fn generate(self) -> Result<(Decaps, Vec<u8>), Error> {
        let failed = |_| Error::FailedToGetRandomBytes;
        let mut rng = SystemRandom;
        Ok(match self {
            Self::K512 => {
                let dk = latticegate_mlkem::mlkem512::DecapsulationKey::generate(&mut rng)
                    .map_err(failed)?;
                let ek = dk.encapsulation_key().to_bytes().to_vec();
                (Decaps::K512(Box::new(dk)), ek)
            }
            Self::K768 => {
                let dk = latticegate_mlkem::mlkem768::DecapsulationKey::generate(&mut rng)
                    .map_err(failed)?;
                let ek = dk.encapsulation_key().to_bytes().to_vec();
                (Decaps::K768(Box::new(dk)), ek)
            }
            Self::K1024 => {
                let dk = latticegate_mlkem::mlkem1024::DecapsulationKey::generate(&mut rng)
                    .map_err(failed)?;
                let ek = dk.encapsulation_key().to_bytes().to_vec();
                (Decaps::K1024(Box::new(dk)), ek)
            }
        })
    }
}

impl Decaps {
    fn decapsulate(&self, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let invalid = |_| Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare);
        Ok(match self {
            Self::K512(dk) => dk
                .decapsulate_slice(ciphertext)
                .map_err(invalid)?
                .as_bytes()
                .to_vec(),
            Self::K768(dk) => dk
                .decapsulate_slice(ciphertext)
                .map_err(invalid)?
                .as_bytes()
                .to_vec(),
            Self::K1024(dk) => dk
                .decapsulate_slice(ciphertext)
                .map_err(invalid)?
                .as_bytes()
                .to_vec(),
        })
    }
}

/// A key-exchange group: classical, ML-KEM, or a hybrid of both (RFC 10024:
/// for X25519MLKEM768 the ML-KEM part comes first in the shares and the
/// secret; for the NIST-curve hybrids the ECDH part does).
#[derive(Debug)]
pub(crate) struct Group {
    code: u16,
    label: &'static str,
    classical: Option<ClassicalGroup>,
    mlkem: Option<MlKem>,
    mlkem_first: bool,
}

/// The names `scan` reports, IANA's (RFC 10024; draft-ietf-tls-mlkem;
/// RFC 8422).
impl Group {
    pub(crate) const fn label(&self) -> &'static str {
        self.label
    }

    pub(crate) const fn code(&self) -> u16 {
        self.code
    }
}

struct Active {
    name: NamedGroup,
    classical: Option<(Classical, ClassicalGroup)>,
    mlkem: Option<(Decaps, MlKem)>,
    mlkem_first: bool,
    share: Vec<u8>,
    /// Where the classical share starts in `share`.
    classical_at: usize,
}

impl SupportedKxGroup for Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = self.classical.map(Classical::generate).transpose()?;
        let mlkem = self.mlkem.map(MlKem::generate).transpose()?;
        let (classical_share, classical) = match classical {
            Some((secret, share)) => (share, self.classical.map(|g| (secret, g))),
            None => (Vec::new(), None),
        };
        let (mlkem_share, mlkem) = match mlkem {
            Some((dk, ek)) => (ek, self.mlkem.map(|k| (dk, k))),
            None => (Vec::new(), None),
        };
        let (share, classical_at) = if self.mlkem_first {
            let at = mlkem_share.len();
            ([mlkem_share, classical_share].concat(), at)
        } else {
            ([classical_share, mlkem_share].concat(), 0)
        };
        Ok(Box::new(Active {
            name: NamedGroup::from(self.code),
            classical,
            mlkem,
            mlkem_first: self.mlkem_first,
            share,
            classical_at,
        }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::from(self.code)
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        // The hybrid and ML-KEM groups are defined for TLS 1.3 only.
        self.mlkem.is_none() || version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let invalid = || Error::PeerMisbehaved(rustls::PeerMisbehaved::InvalidKeyShare);
        let classical_len = self.classical.as_ref().map_or(0, |(_, g)| g.share_len());
        let mlkem_len = self.mlkem.as_ref().map_or(0, |(_, k)| k.ciphertext_len());
        if peer.len() != classical_len + mlkem_len {
            return Err(invalid());
        }
        let (mlkem_part, classical_part) = if self.mlkem_first {
            let (m, c) = peer.split_at(mlkem_len);
            (m, c)
        } else {
            let (c, m) = peer.split_at(classical_len);
            (m, c)
        };
        let classical_secret = match &self.classical {
            Some((secret, _)) => secret.complete(classical_part)?,
            None => Vec::new(),
        };
        let mlkem_secret = match &self.mlkem {
            Some((dk, _)) => dk.decapsulate(mlkem_part)?,
            None => Vec::new(),
        };
        let secret = if self.mlkem_first {
            [mlkem_secret, classical_secret].concat()
        } else {
            [classical_secret, mlkem_secret].concat()
        };
        Ok(SharedSecret::from(secret))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        let (_, group) = self.classical.as_ref()?;
        self.mlkem.as_ref()?;
        let share = &self.share[self.classical_at..self.classical_at + group.share_len()];
        Some((group.named(), share))
    }

    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let (secret, _) = self
            .classical
            .as_ref()
            .ok_or_else(|| Error::General("not a hybrid key exchange".to_owned()))?;
        Ok(SharedSecret::from(secret.complete(peer)?))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        self.name
    }
}

const fn group(
    code: u16,
    label: &'static str,
    classical: Option<ClassicalGroup>,
    mlkem: Option<MlKem>,
    mlkem_first: bool,
) -> Group {
    Group {
        code,
        label,
        classical,
        mlkem,
        mlkem_first,
    }
}

// Groups are kept by code point: `NamedGroup::from` gives rustls's
// constant where it has one (it compares groups by variant) and
// `NamedGroup::Unknown` for a code point it has none for.
pub(crate) static X25519MLKEM768: Group = group(
    0x11EC,
    "X25519MLKEM768",
    Some(ClassicalGroup::X25519),
    Some(MlKem::K768),
    true,
);
pub(crate) static SECP256R1MLKEM768: Group = group(
    0x11EB,
    "SecP256r1MLKEM768",
    Some(ClassicalGroup::P256),
    Some(MlKem::K768),
    false,
);
pub(crate) static SECP384R1MLKEM1024: Group = group(
    0x11ED,
    "SecP384r1MLKEM1024",
    Some(ClassicalGroup::P384),
    Some(MlKem::K1024),
    false,
);
pub(crate) static MLKEM512: Group = group(0x0200, "MLKEM512", None, Some(MlKem::K512), true);
pub(crate) static MLKEM768: Group = group(0x0201, "MLKEM768", None, Some(MlKem::K768), true);
pub(crate) static MLKEM1024: Group = group(0x0202, "MLKEM1024", None, Some(MlKem::K1024), true);
pub(crate) static X25519: Group =
    group(0x001D, "x25519", Some(ClassicalGroup::X25519), None, false);
pub(crate) static SECP256R1: Group =
    group(0x0017, "secp256r1", Some(ClassicalGroup::P256), None, false);
pub(crate) static SECP384R1: Group =
    group(0x0018, "secp384r1", Some(ClassicalGroup::P384), None, false);

/// Every group, in the order of the first handshake: hybrids, then ML-KEM,
/// then classical.
pub(crate) static ALL_GROUPS: [&Group; 9] = [
    &X25519MLKEM768,
    &SECP256R1MLKEM768,
    &SECP384R1MLKEM1024,
    &MLKEM768,
    &MLKEM1024,
    &MLKEM512,
    &X25519,
    &SECP256R1,
    &SECP384R1,
];

/// The groups of the second handshake: post-quantum ones only.
pub(crate) static POST_QUANTUM_GROUPS: [&Group; 6] = [
    &X25519MLKEM768,
    &SECP256R1MLKEM768,
    &SECP384R1MLKEM1024,
    &MLKEM768,
    &MLKEM1024,
    &MLKEM512,
];

/// The classical part of the hybrid group `name`; `None` for every other
/// group and for a name that is not in the table.
pub(crate) fn classical_half(name: NamedGroup) -> Option<NamedGroup> {
    let group = ALL_GROUPS
        .iter()
        .find(|g| NamedGroup::from(g.code) == name)?;
    group.mlkem?;
    group.classical.map(ClassicalGroup::named)
}

/// The name of a group code point, for the report (IANA TLS Supported
/// Groups registry, 2026-11-05).
pub(crate) fn group_name(code: u16) -> String {
    if let Some(group) = ALL_GROUPS.iter().find(|g| g.code() == code) {
        return group.label.to_owned();
    }
    match code {
        0x0019 => "secp521r1".to_owned(),
        0x001E => "x448".to_owned(),
        0x6399 => "X25519Kyber768Draft00 (obsolete)".to_owned(),
        0x639A => "SecP256r1Kyber768Draft00 (obsolete)".to_owned(),
        0x0100..=0x0104 => format!("ffdhe (0x{code:04x})"),
        other => format!("0x{other:04x}"),
    }
}

// ------------------------------------------------------------------- hash

struct Sha256Context(sha2::Sha256);
struct Sha384Context(sha2::Sha384);

macro_rules! hash_impl {
    ($hash:ident, $context:ident, $inner:ty, $alg:expr, $len:expr) => {
        struct $hash;

        impl hash::Hash for $hash {
            fn start(&self) -> Box<dyn hash::Context> {
                Box::new($context(<$inner>::new()))
            }

            fn hash(&self, data: &[u8]) -> hash::Output {
                hash::Output::new(&<$inner>::digest(data))
            }

            fn output_len(&self) -> usize {
                $len
            }

            fn algorithm(&self) -> hash::HashAlgorithm {
                $alg
            }
        }

        impl hash::Context for $context {
            fn fork_finish(&self) -> hash::Output {
                hash::Output::new(&self.0.clone().finalize())
            }

            fn fork(&self) -> Box<dyn hash::Context> {
                Box::new($context(self.0.clone()))
            }

            fn finish(self: Box<Self>) -> hash::Output {
                hash::Output::new(&self.0.finalize())
            }

            fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }
        }
    };
}

hash_impl!(
    Sha256,
    Sha256Context,
    sha2::Sha256,
    hash::HashAlgorithm::SHA256,
    32
);
hash_impl!(
    Sha384,
    Sha384Context,
    sha2::Sha384,
    hash::HashAlgorithm::SHA384,
    48
);

// ------------------------------------------------------------------- HMAC

macro_rules! hmac_impl {
    ($name:ident, $key:ident, $digest:ty, $len:expr) => {
        struct $name;
        struct $key(hmac::Hmac<$digest>);

        impl rhmac::Hmac for $name {
            fn with_key(&self, key: &[u8]) -> Box<dyn rhmac::Key> {
                // HMAC takes a key of any length (RFC 2104, Section 2).
                Box::new($key(
                    <hmac::Hmac<$digest> as KeyInit>::new_from_slice(key)
                        .unwrap_or_else(|_| unreachable!("HMAC accepts keys of every length")),
                ))
            }

            fn hash_output_len(&self) -> usize {
                $len
            }
        }

        impl rhmac::Key for $key {
            fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> rhmac::Tag {
                let mut mac = self.0.clone();
                mac.update(first);
                for part in middle {
                    mac.update(part);
                }
                mac.update(last);
                rhmac::Tag::new(&mac.finalize().into_bytes())
            }

            fn tag_len(&self) -> usize {
                $len
            }
        }
    };
}

hmac_impl!(HmacSha256, HmacSha256Key, sha2::Sha256, 32);
hmac_impl!(HmacSha384, HmacSha384Key, sha2::Sha384, 48);

// ------------------------------------------------------------------- AEAD

#[derive(Clone, Copy)]
enum AeadKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

enum Cipher {
    Aes128Gcm(Box<aes_gcm::Aes128Gcm>),
    Aes256Gcm(Box<aes_gcm::Aes256Gcm>),
    ChaCha20Poly1305(Box<chacha20poly1305::ChaCha20Poly1305>),
}

const TAG_LEN: usize = 16;

impl AeadKind {
    const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    fn cipher(self, key: &AeadKey) -> Cipher {
        // rustls hands over keys of exactly `key_len` bytes.
        fn init<C: KeyInit>(key: &AeadKey) -> Box<C> {
            Box::new(
                C::new_from_slice(key.as_ref())
                    .unwrap_or_else(|_| unreachable!("rustls passes a key of key_len() bytes")),
            )
        }
        match self {
            Self::Aes128Gcm => Cipher::Aes128Gcm(init(key)),
            Self::Aes256Gcm => Cipher::Aes256Gcm(init(key)),
            Self::ChaCha20Poly1305 => Cipher::ChaCha20Poly1305(init(key)),
        }
    }

    fn secrets(self, key: AeadKey, iv: Iv) -> ConnectionTrafficSecrets {
        match self {
            Self::Aes128Gcm => ConnectionTrafficSecrets::Aes128Gcm { key, iv },
            Self::Aes256Gcm => ConnectionTrafficSecrets::Aes256Gcm { key, iv },
            Self::ChaCha20Poly1305 => ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv },
        }
    }
}

impl Cipher {
    /// Encrypts `buffer` in place; returns the tag.
    fn seal(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; TAG_LEN], Error> {
        let tag = match self {
            Self::Aes128Gcm(c) => c
                .encrypt_inout_detached(nonce.into(), aad, buffer.into())
                .map(|t| t.into()),
            Self::Aes256Gcm(c) => c
                .encrypt_inout_detached(nonce.into(), aad, buffer.into())
                .map(|t| t.into()),
            Self::ChaCha20Poly1305(c) => c
                .encrypt_inout_detached(nonce.into(), aad, buffer.into())
                .map(|t| t.into()),
        };
        tag.map_err(|_| Error::EncryptError)
    }

    /// Decrypts `buffer` (ciphertext without the tag) in place.
    fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        let tag: [u8; TAG_LEN] = tag.try_into().map_err(|_| Error::DecryptError)?;
        let result = match self {
            Self::Aes128Gcm(c) => {
                c.decrypt_inout_detached(nonce.into(), aad, buffer.into(), &tag.into())
            }
            Self::Aes256Gcm(c) => {
                c.decrypt_inout_detached(nonce.into(), aad, buffer.into(), &tag.into())
            }
            Self::ChaCha20Poly1305(c) => {
                c.decrypt_inout_detached(nonce.into(), aad, buffer.into(), &tag.into())
            }
        };
        result.map_err(|_| Error::DecryptError)
    }
}

/// TLS 1.3 record protection (RFC 9846, Section 5.2).
struct Tls13 {
    cipher: Cipher,
    iv: Iv,
}

impl MessageEncrypter for Tls13 {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());
        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(total);
        let tag = self.cipher.seal(&nonce, &aad, payload.as_mut())?;
        payload.extend_from_slice(&tag);
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl MessageDecrypter for Tls13 {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        let len = payload.len();
        if len < TAG_LEN {
            return Err(Error::DecryptError);
        }
        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(len);
        let (body, tag) = payload.split_at_mut(len - TAG_LEN);
        let tag = tag.to_vec();
        self.cipher.open(&nonce, &aad, body, &tag)?;
        payload.truncate(len - TAG_LEN);
        msg.into_tls13_unpadded_message()
    }
}

struct Aead(AeadKind);

impl Tls13AeadAlgorithm for Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(Tls13 {
            cipher: self.0.cipher(&key),
            iv,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(Tls13 {
            cipher: self.0.cipher(&key),
            iv,
        })
    }

    fn key_len(&self) -> usize {
        self.0.key_len()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(self.0.secrets(key, iv))
    }
}

/// TLS 1.2 record protection: AES-GCM with an 8-byte explicit nonce (RFC
/// 5288, Section 3), ChaCha20-Poly1305 without (RFC 7905, Section 2).
struct Tls12 {
    cipher: Cipher,
    iv: [u8; NONCE_LEN],
    explicit: bool,
}

const EXPLICIT_LEN: usize = 8;

impl MessageEncrypter for Tls12 {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total);
        let nonce = Nonce::new(&Iv::new(self.iv), seq).0;
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());
        let start = if self.explicit {
            payload.extend_from_slice(&nonce[4..]);
            EXPLICIT_LEN
        } else {
            0
        };
        payload.extend_from_chunks(&msg.payload);
        let tag = self
            .cipher
            .seal(&nonce, &aad, &mut payload.as_mut()[start..])?;
        payload.extend_from_slice(&tag);
        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + TAG_LEN + if self.explicit { EXPLICIT_LEN } else { 0 }
    }
}

impl MessageDecrypter for Tls12 {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let overhead = TAG_LEN + if self.explicit { EXPLICIT_LEN } else { 0 };
        let len = msg.payload.len();
        if len < overhead {
            return Err(Error::DecryptError);
        }
        let nonce = if self.explicit {
            let mut nonce = self.iv;
            nonce[4..].copy_from_slice(&msg.payload[..EXPLICIT_LEN]);
            nonce
        } else {
            Nonce::new(&Iv::new(self.iv), seq).0
        };
        let aad = make_tls12_aad(seq, msg.typ, msg.version, len - overhead);
        let start = if self.explicit { EXPLICIT_LEN } else { 0 };
        let payload = &mut msg.payload;
        let (body, tag) = payload.split_at_mut(len - TAG_LEN);
        let tag = tag.to_vec();
        self.cipher.open(&nonce, &aad, &mut body[start..], &tag)?;
        if self.explicit {
            payload.copy_within(EXPLICIT_LEN..len - TAG_LEN, 0);
        }
        payload.truncate(len - overhead);
        Ok(msg.into_plain_message())
    }
}

impl Tls12AeadAlgorithm for Aead {
    fn encrypter(&self, key: AeadKey, iv: &[u8], extra: &[u8]) -> Box<dyn MessageEncrypter> {
        let explicit = !matches!(self.0, AeadKind::ChaCha20Poly1305);
        let mut nonce = [0u8; NONCE_LEN];
        if explicit {
            // The fixed 4-byte salt, then a starting point for the explicit
            // part from the key block, xored with the sequence number.
            nonce[..4].copy_from_slice(&iv[..4]);
            nonce[4..].copy_from_slice(&extra[..EXPLICIT_LEN]);
        } else {
            nonce.copy_from_slice(&iv[..NONCE_LEN]);
        }
        Box::new(Tls12 {
            cipher: self.0.cipher(&key),
            iv: nonce,
            explicit,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        let explicit = !matches!(self.0, AeadKind::ChaCha20Poly1305);
        let mut nonce = [0u8; NONCE_LEN];
        if explicit {
            nonce[..4].copy_from_slice(&iv[..4]);
        } else {
            nonce.copy_from_slice(&iv[..NONCE_LEN]);
        }
        Box::new(Tls12 {
            cipher: self.0.cipher(&key),
            iv: nonce,
            explicit,
        })
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        match self.0 {
            AeadKind::ChaCha20Poly1305 => KeyBlockShape {
                enc_key_len: 32,
                fixed_iv_len: 12,
                explicit_nonce_len: 0,
            },
            kind => KeyBlockShape {
                enc_key_len: kind.key_len(),
                fixed_iv_len: 4,
                explicit_nonce_len: EXPLICIT_LEN,
            },
        }
    }

    fn extract_keys(
        &self,
        _key: AeadKey,
        _iv: &[u8],
        _explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

static AES_128_GCM: Aead = Aead(AeadKind::Aes128Gcm);
static AES_256_GCM: Aead = Aead(AeadKind::Aes256Gcm);
static CHACHA20_POLY1305: Aead = Aead(AeadKind::ChaCha20Poly1305);

// ----------------------------------------------------------- cipher suites

static TLS13_AES_128_GCM_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &Sha256,
        confidentiality_limit: 1 << 24,
    },
    hkdf_provider: &HkdfUsingHmac(&HmacSha256),
    aead_alg: &AES_128_GCM,
    quic: None,
};

static TLS13_AES_256_GCM_SHA384: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
        hash_provider: &Sha384,
        confidentiality_limit: 1 << 24,
    },
    hkdf_provider: &HkdfUsingHmac(&HmacSha384),
    aead_alg: &AES_256_GCM,
    quic: None,
};

static TLS13_CHACHA20_POLY1305_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &Sha256,
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &HkdfUsingHmac(&HmacSha256),
    aead_alg: &CHACHA20_POLY1305,
    quic: None,
};

static TLS12_ECDSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ED25519,
    SignatureScheme::ED448,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

static TLS12_RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

macro_rules! tls12_suite {
    ($name:ident, $suite:ident, $hash:expr, $hmac:expr, $schemes:expr, $aead:expr) => {
        static $name: Tls12CipherSuite = Tls12CipherSuite {
            common: CipherSuiteCommon {
                suite: CipherSuite::$suite,
                hash_provider: $hash,
                confidentiality_limit: 1 << 24,
            },
            prf_provider: &PrfUsingHmac($hmac),
            kx: KeyExchangeAlgorithm::ECDHE,
            sign: $schemes,
            aead_alg: $aead,
        };
    };
}

tls12_suite!(
    ECDHE_ECDSA_AES_128_GCM,
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    &Sha256,
    &HmacSha256,
    TLS12_ECDSA_SCHEMES,
    &AES_128_GCM
);
tls12_suite!(
    ECDHE_ECDSA_AES_256_GCM,
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    &Sha384,
    &HmacSha384,
    TLS12_ECDSA_SCHEMES,
    &AES_256_GCM
);
tls12_suite!(
    ECDHE_ECDSA_CHACHA20,
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    &Sha256,
    &HmacSha256,
    TLS12_ECDSA_SCHEMES,
    &CHACHA20_POLY1305
);
tls12_suite!(
    ECDHE_RSA_AES_128_GCM,
    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    &Sha256,
    &HmacSha256,
    TLS12_RSA_SCHEMES,
    &AES_128_GCM
);
tls12_suite!(
    ECDHE_RSA_AES_256_GCM,
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    &Sha384,
    &HmacSha384,
    TLS12_RSA_SCHEMES,
    &AES_256_GCM
);
tls12_suite!(
    ECDHE_RSA_CHACHA20,
    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    &Sha256,
    &HmacSha256,
    TLS12_RSA_SCHEMES,
    &CHACHA20_POLY1305
);

fn cipher_suites() -> Vec<SupportedCipherSuite> {
    vec![
        SupportedCipherSuite::Tls13(&TLS13_AES_128_GCM_SHA256),
        SupportedCipherSuite::Tls13(&TLS13_AES_256_GCM_SHA384),
        SupportedCipherSuite::Tls13(&TLS13_CHACHA20_POLY1305_SHA256),
        SupportedCipherSuite::Tls12(&ECDHE_ECDSA_AES_128_GCM),
        SupportedCipherSuite::Tls12(&ECDHE_ECDSA_AES_256_GCM),
        SupportedCipherSuite::Tls12(&ECDHE_ECDSA_CHACHA20),
        SupportedCipherSuite::Tls12(&ECDHE_RSA_AES_128_GCM),
        SupportedCipherSuite::Tls12(&ECDHE_RSA_AES_256_GCM),
        SupportedCipherSuite::Tls12(&ECDHE_RSA_CHACHA20),
    ]
}

// ------------------------------------------------- signature verification

#[derive(Clone, Copy, Debug)]
enum Verify {
    EcdsaP256(HashKind),
    EcdsaP384(HashKind),
    Ed25519,
    RsaPkcs1(HashKind),
    RsaPss(HashKind),
    MlDsa(latticegate::SignatureAlgorithm),
}

#[derive(Clone, Copy, Debug)]
enum HashKind {
    Sha256,
    Sha384,
    Sha512,
}

impl HashKind {
    fn digest(self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => sha2::Sha256::digest(message).to_vec(),
            Self::Sha384 => sha2::Sha384::digest(message).to_vec(),
            Self::Sha512 => sha2::Sha512::digest(message).to_vec(),
        }
    }
}

#[derive(Debug)]
struct Algorithm {
    verify: Verify,
    public_key: AlgorithmIdentifier,
    signature: AlgorithmIdentifier,
}

/// RSA moduli this verifier accepts, as webpki's built-in providers do.
const RSA_BITS: core::ops::RangeInclusive<usize> = 2048..=8192;

fn rsa_key(public_key: &[u8]) -> Result<rsa::PublicKey, InvalidSignature> {
    let (n, e) = der::rsa_public_key(public_key).ok_or(InvalidSignature)?;
    rsa::PublicKey::new_with_size_limits(
        rsa::BoxedUint::from_be_slice_vartime(n),
        rsa::BoxedUint::from_be_slice_vartime(e),
        RSA_BITS,
    )
    .map_err(|_| InvalidSignature)
}

fn rsa_verify(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    hash: HashKind,
    pss: bool,
) -> Result<(), InvalidSignature> {
    use rsa::signature::Verifier as _;
    let key = rsa_key(public_key)?;
    macro_rules! check {
        ($digest:ty) => {
            if pss {
                let s = rsa::pss::Signature::try_from(signature).map_err(|_| InvalidSignature)?;
                rsa::pss::VerifyingKey::<$digest>::new(key)
                    .verify(message, &s)
                    .map_err(|_| InvalidSignature)
            } else {
                let s =
                    rsa::pkcs1v15::Signature::try_from(signature).map_err(|_| InvalidSignature)?;
                rsa::pkcs1v15::VerifyingKey::<$digest>::new(key)
                    .verify(message, &s)
                    .map_err(|_| InvalidSignature)
            }
        };
    }
    match hash {
        HashKind::Sha256 => check!(sha2::Sha256),
        HashKind::Sha384 => check!(sha2::Sha384),
        HashKind::Sha512 => check!(sha2::Sha512),
    }
}

impl SignatureVerificationAlgorithm for Algorithm {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
        match self.verify {
            Verify::EcdsaP256(hash) => {
                let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                    .map_err(|_| InvalidSignature)?;
                let raw = der::ecdsa_signature(signature, 32).ok_or(InvalidSignature)?;
                let sig = p256::ecdsa::Signature::from_slice(&raw).map_err(|_| InvalidSignature)?;
                key.verify_prehash(&hash.digest(message), &sig)
                    .map_err(|_| InvalidSignature)
            }
            Verify::EcdsaP384(hash) => {
                let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                    .map_err(|_| InvalidSignature)?;
                let raw = der::ecdsa_signature(signature, 48).ok_or(InvalidSignature)?;
                let sig = p384::ecdsa::Signature::from_slice(&raw).map_err(|_| InvalidSignature)?;
                key.verify_prehash(&hash.digest(message), &sig)
                    .map_err(|_| InvalidSignature)
            }
            Verify::Ed25519 => {
                // `verify_strict`: refuses small-order keys and non-canonical
                // encodings (RFC 8032, Section 5.1.7), which `verify` accepts.
                let key: [u8; 32] = public_key.try_into().map_err(|_| InvalidSignature)?;
                let key =
                    ed25519_dalek::VerifyingKey::from_bytes(&key).map_err(|_| InvalidSignature)?;
                let sig = ed25519_dalek::Signature::from_slice(signature)
                    .map_err(|_| InvalidSignature)?;
                key.verify_strict(message, &sig)
                    .map_err(|_| InvalidSignature)
            }
            Verify::RsaPkcs1(hash) => rsa_verify(public_key, message, signature, hash, false),
            Verify::RsaPss(hash) => rsa_verify(public_key, message, signature, hash, true),
            Verify::MlDsa(algorithm) => {
                let key = latticegate::VerifyingKey::from_bytes(algorithm, public_key)
                    .map_err(|_| InvalidSignature)?;
                key.verify(message, b"", signature)
                    .map_err(|_| InvalidSignature)
            }
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature
    }
}

macro_rules! verifier {
    ($name:ident, $verify:expr, $public:expr, $signature:expr) => {
        static $name: Algorithm = Algorithm {
            verify: $verify,
            public_key: $public,
            signature: $signature,
        };
    };
}

verifier!(
    ECDSA_P256_SHA256,
    Verify::EcdsaP256(HashKind::Sha256),
    alg_id::ECDSA_P256,
    alg_id::ECDSA_SHA256
);
verifier!(
    ECDSA_P256_SHA384,
    Verify::EcdsaP256(HashKind::Sha384),
    alg_id::ECDSA_P256,
    alg_id::ECDSA_SHA384
);
verifier!(
    ECDSA_P384_SHA256,
    Verify::EcdsaP384(HashKind::Sha256),
    alg_id::ECDSA_P384,
    alg_id::ECDSA_SHA256
);
verifier!(
    ECDSA_P384_SHA384,
    Verify::EcdsaP384(HashKind::Sha384),
    alg_id::ECDSA_P384,
    alg_id::ECDSA_SHA384
);
verifier!(ED25519, Verify::Ed25519, alg_id::ED25519, alg_id::ED25519);
verifier!(
    RSA_PKCS1_SHA256,
    Verify::RsaPkcs1(HashKind::Sha256),
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PKCS1_SHA256
);
verifier!(
    RSA_PKCS1_SHA384,
    Verify::RsaPkcs1(HashKind::Sha384),
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PKCS1_SHA384
);
verifier!(
    RSA_PKCS1_SHA512,
    Verify::RsaPkcs1(HashKind::Sha512),
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PKCS1_SHA512
);
verifier!(
    RSA_PSS_SHA256,
    Verify::RsaPss(HashKind::Sha256),
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PSS_SHA256
);
verifier!(
    RSA_PSS_SHA384,
    Verify::RsaPss(HashKind::Sha384),
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PSS_SHA384
);
verifier!(
    RSA_PSS_SHA512,
    Verify::RsaPss(HashKind::Sha512),
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PSS_SHA512
);
verifier!(
    ML_DSA_44,
    Verify::MlDsa(latticegate::SignatureAlgorithm::MlDsa44),
    alg_id::ML_DSA_44,
    alg_id::ML_DSA_44
);
verifier!(
    ML_DSA_65,
    Verify::MlDsa(latticegate::SignatureAlgorithm::MlDsa65),
    alg_id::ML_DSA_65,
    alg_id::ML_DSA_65
);
verifier!(
    ML_DSA_87,
    Verify::MlDsa(latticegate::SignatureAlgorithm::MlDsa87),
    alg_id::ML_DSA_87,
    alg_id::ML_DSA_87
);

/// The verification algorithms, for webpki and for the handshake signature.
pub(crate) static VERIFICATION: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        &ECDSA_P256_SHA256,
        &ECDSA_P256_SHA384,
        &ECDSA_P384_SHA256,
        &ECDSA_P384_SHA384,
        &ED25519,
        &RSA_PKCS1_SHA256,
        &RSA_PKCS1_SHA384,
        &RSA_PKCS1_SHA512,
        &RSA_PSS_SHA256,
        &RSA_PSS_SHA384,
        &RSA_PSS_SHA512,
        &ML_DSA_44,
        &ML_DSA_65,
        &ML_DSA_87,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[&ECDSA_P384_SHA384, &ECDSA_P256_SHA384],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[&ECDSA_P256_SHA256, &ECDSA_P384_SHA256],
        ),
        (SignatureScheme::ED25519, &[&ED25519]),
        (SignatureScheme::RSA_PSS_SHA512, &[&RSA_PSS_SHA512]),
        (SignatureScheme::RSA_PSS_SHA384, &[&RSA_PSS_SHA384]),
        (SignatureScheme::RSA_PSS_SHA256, &[&RSA_PSS_SHA256]),
        (SignatureScheme::RSA_PKCS1_SHA512, &[&RSA_PKCS1_SHA512]),
        (SignatureScheme::RSA_PKCS1_SHA384, &[&RSA_PKCS1_SHA384]),
        (SignatureScheme::RSA_PKCS1_SHA256, &[&RSA_PKCS1_SHA256]),
        (SignatureScheme::ML_DSA_87, &[&ML_DSA_87]),
        (SignatureScheme::ML_DSA_65, &[&ML_DSA_65]),
        (SignatureScheme::ML_DSA_44, &[&ML_DSA_44]),
    ],
};

/// Every signature scheme the scanner offers: those it can verify, and
/// those it can only name (so that an endpoint that uses one still
/// completes the handshake and is reported).
pub(crate) fn offered_schemes() -> Vec<SignatureScheme> {
    let mut schemes: Vec<SignatureScheme> = VERIFICATION.mapping.iter().map(|(s, _)| *s).collect();
    schemes.extend([
        SignatureScheme::ECDSA_NISTP521_SHA512,
        SignatureScheme::ED448,
    ]);
    schemes
}

/// The provider for one handshake, offering `groups` in that order.
pub(crate) fn provider(groups: &[&'static Group]) -> CryptoProvider {
    CryptoProvider {
        cipher_suites: cipher_suites(),
        kx_groups: groups
            .iter()
            .map(|g| *g as &'static dyn SupportedKxGroup)
            .collect(),
        signature_verification_algorithms: VERIFICATION,
        secure_random: &Random,
        key_provider: &NoKeys,
    }
}
