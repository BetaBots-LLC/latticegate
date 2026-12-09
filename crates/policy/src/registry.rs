//! The algorithm registry: every algorithm identifier the toolkit may meet.
//!
//! Each entry is keyed by the identifier used on the wire in one protocol:
//! JOSE `alg` names (RFC 7515/7518, RFC 9864, RFC 9964), TLS 1.3
//! `NamedGroup` names (RFC 8446, RFC 10024, draft-ietf-tls-mlkem), FIPS
//! parameter-set names for application-layer KEM use and for SLH-DSA (FIPS
//! 205, with the RFC 9909 object identifier names as aliases), and NIST object
//! identifier names for HashML-DSA. Sizes come from the defining standards and
//! are cross-checked by tests against the FIPS 203/204/205 size formulas.
//!
//! SLH-DSA is a signature algorithm for detached signatures only (files,
//! releases, firmware, documents): no JOSE or COSE identifier is registered
//! for it, so it is never a token algorithm ([`Algorithm::is_detached_only`]).
//!
//! Unknown names are an error everywhere ([`lookup`] returns
//! [`UnknownAlgorithm`]); nothing is allowed by default.

use core::fmt;

/// What an algorithm is used for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// Key establishment: a KEM, a key-agreement group, or a hybrid of both.
    KeyEstablishment,
    /// A digital signature algorithm.
    Signature,
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::KeyEstablishment => "key establishment",
            Self::Signature => "signature",
        })
    }
}

/// The mathematical family of an algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    /// Module lattices: ML-KEM (FIPS 203) and ML-DSA (FIPS 204).
    ModuleLattice,
    /// Elliptic curves: ECDH, ECDSA, EdDSA.
    EllipticCurve,
    /// RSA.
    Rsa,
    /// A combination of a module-lattice algorithm with an elliptic-curve one.
    Hybrid,
    /// Stateless hash-based signatures: SLH-DSA (FIPS 205), whose security
    /// rests on properties of the hash function, not on lattices.
    HashBased,
}

/// Whether a cryptographically relevant quantum computer breaks the algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QuantumStatus {
    /// Broken by Shor's algorithm (RSA, finite-field and elliptic-curve
    /// cryptography).
    Vulnerable,
    /// A post-quantum algorithm standardized by NIST.
    Resistant,
    /// A combination of a quantum-resistant and a quantum-vulnerable
    /// component; it is as strong as the stronger one if the combination is
    /// sound.
    Hybrid,
}

/// The protocol whose namespace the canonical name belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// JOSE: JWS/JWT `alg` values.
    Jose,
    /// TLS 1.3 `NamedGroup` values (key exchange).
    Tls,
    /// Application-layer use outside JOSE and TLS, named by the defining
    /// standard: KEMs (FIPS 203) and SLH-DSA detached signatures (FIPS 205).
    Application,
    /// An X.509 / CMS algorithm named by its NIST object identifier name.
    ObjectIdentifier,
}

/// The document that defines an identifier, and how settled it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Standard {
    /// A final NIST Federal Information Processing Standard, e.g. "FIPS 203".
    Fips(&'static str),
    /// A published RFC.
    Rfc(u16),
    /// An Internet-Draft, named with its exact revision. Drafts can change.
    Draft(&'static str),
}

impl Standard {
    /// Whether the defining document is a final standard or RFC (not a draft).
    #[must_use]
    pub const fn is_final(self) -> bool {
        !matches!(self, Self::Draft(_))
    }
}

impl fmt::Display for Standard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fips(name) => f.write_str(name),
            Self::Rfc(number) => write!(f, "RFC {number}"),
            Self::Draft(name) => write!(f, "{name} (Internet-Draft)"),
        }
    }
}

/// A length in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ByteSize {
    /// Always exactly this many bytes.
    Exact(usize),
    /// Variable, at most this many bytes (DER-encoded ECDSA inside a composite
    /// signature).
    AtMost(usize),
    /// Equal to the RSA modulus length, which the identifier does not fix.
    RsaModulus,
}

impl ByteSize {
    /// The largest possible value, given an RSA modulus size in bits for
    /// [`ByteSize::RsaModulus`].
    #[must_use]
    pub const fn max_bytes(self, rsa_modulus_bits: u32) -> usize {
        match self {
            Self::Exact(n) | Self::AtMost(n) => n,
            Self::RsaModulus => (rsa_modulus_bits as usize).div_ceil(8),
        }
    }
}

/// A classical curve used by an algorithm, alone or as a hybrid component.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Curve {
    /// Curve25519 for key agreement (X25519).
    X25519,
    /// NIST P-256 (secp256r1).
    P256,
    /// NIST P-384 (secp384r1).
    P384,
    /// NIST P-521 (secp521r1).
    P521,
    /// Edwards25519 (Ed25519).
    Ed25519,
    /// Edwards448 (Ed448).
    Ed448,
}

/// How a public key of this algorithm is written as a JWK (RFC 7517), which
/// the size estimates for DPoP proofs and JWK Sets need.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JwkShape {
    /// `{"kty":"AKP","alg":…,"pub":…}` (RFC 9964). `alg` is mandatory.
    Akp,
    /// `{"kty":"EC","crv":…,"x":…,"y":…}` (RFC 7518 §6.2).
    Ec {
        /// The `crv` value.
        crv: &'static str,
        /// Length in bytes of each of `x` and `y` before base64url.
        coordinate_bytes: usize,
    },
    /// `{"kty":"OKP","crv":…,"x":…}` (RFC 8037).
    Okp {
        /// The `crv` value.
        crv: &'static str,
        /// Length in bytes of `x` before base64url.
        x_bytes: usize,
    },
    /// `{"kty":"RSA","n":…,"e":"AQAB"}` (RFC 7518 §6.3).
    Rsa,
}

/// One registry entry.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Algorithm {
    /// The identifier as used on the wire in [`Algorithm::protocol`].
    pub name: &'static str,
    /// Other spellings accepted on input. They resolve to this entry.
    pub aliases: &'static [&'static str],
    /// The protocol namespace of [`Algorithm::name`].
    pub protocol: Protocol,
    /// Key establishment or signature.
    pub kind: Kind,
    /// Mathematical family.
    pub family: Family,
    /// Quantum status.
    pub quantum: QuantumStatus,
    /// NIST security category (FIPS 203 Table 2, FIPS 204 Table 1, FIPS 205
    /// Table 2), where NIST defines one. `None` for classical algorithms and
    /// for hybrids.
    pub nist_category: Option<u8>,
    /// Public key size as carried in [`Algorithm::protocol`]: the raw public
    /// key for JOSE (for EC, the `x‖y` coordinates), the client key share for
    /// TLS groups, the encapsulation key for KEMs.
    pub public_key: ByteSize,
    /// Signature size for signatures; ciphertext (or server key share, for
    /// TLS groups) for key establishment.
    pub output: ByteSize,
    /// Defining document.
    pub standard: Standard,
    /// HashML-DSA (FIPS 204 §5.4), the pre-hash variant.
    pub prehash: bool,
    /// A composite signature (one identifier, two component signatures).
    pub composite: bool,
    /// The classical curve involved, alone or as a hybrid component.
    pub curve: Option<Curve>,
    /// TLS `NamedGroup` codepoint, for TLS groups.
    pub tls_codepoint: Option<u16>,
    /// JWK form of the public key, for JOSE signature algorithms.
    pub jwk: Option<JwkShape>,
    /// One sentence on where the sizes and identifiers come from.
    pub note: &'static str,
}

impl Algorithm {
    /// Whether this is a TLS group that TLS 1.2 can negotiate: the classical
    /// elliptic-curve groups (RFC 8422 §5.1.1 defines secp256r1, secp384r1,
    /// secp521r1 and x25519 for TLS 1.2). The hybrid groups (RFC 10024) and
    /// the pure ML-KEM groups (draft-ietf-tls-mlkem) are defined for TLS 1.3
    /// only.
    #[must_use]
    pub fn defined_for_tls12(&self) -> bool {
        self.protocol == Protocol::Tls && self.family == EllipticCurve
    }

    /// Whether this is a signature algorithm for detached signatures only
    /// (files, releases, firmware, documents), never for tokens: SLH-DSA
    /// (FIPS 205). No JOSE or COSE identifier is registered for SLH-DSA (only
    /// an Internet-Draft exists), so it has neither a JWS `alg` value nor a
    /// JWK form. Profiles state their rules for these algorithms in
    /// `[[signatures.detached]]` groups, never in `signatures.allowed`, and
    /// the token size budgets never include them.
    #[must_use]
    pub fn is_detached_only(&self) -> bool {
        self.kind == Kind::Signature
            && self.family == Family::HashBased
            && self.protocol != Protocol::Jose
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

// Constructors that keep the table below readable.

#[allow(clippy::too_many_arguments)]
const fn sig(
    name: &'static str,
    family: Family,
    quantum: QuantumStatus,
    nist_category: Option<u8>,
    public_key: ByteSize,
    signature: ByteSize,
    standard: Standard,
    curve: Option<Curve>,
    jwk: Option<JwkShape>,
    note: &'static str,
) -> Algorithm {
    Algorithm {
        name,
        aliases: &[],
        protocol: Protocol::Jose,
        kind: Kind::Signature,
        family,
        quantum,
        nist_category,
        public_key,
        output: signature,
        standard,
        prehash: false,
        composite: false,
        curve,
        tls_codepoint: None,
        jwk,
        note,
    }
}

#[allow(clippy::too_many_arguments)]
const fn group(
    name: &'static str,
    aliases: &'static [&'static str],
    family: Family,
    quantum: QuantumStatus,
    nist_category: Option<u8>,
    client_share: usize,
    server_share: usize,
    standard: Standard,
    curve: Option<Curve>,
    codepoint: u16,
    note: &'static str,
) -> Algorithm {
    Algorithm {
        name,
        aliases,
        protocol: Protocol::Tls,
        kind: Kind::KeyEstablishment,
        family,
        quantum,
        nist_category,
        public_key: Exact(client_share),
        output: Exact(server_share),
        standard,
        prehash: false,
        composite: false,
        curve,
        tls_codepoint: Some(codepoint),
        jwk: None,
        note,
    }
}

#[allow(clippy::too_many_arguments)]
const fn kem(
    name: &'static str,
    aliases: &'static [&'static str],
    quantum: QuantumStatus,
    nist_category: Option<u8>,
    encapsulation_key: usize,
    ciphertext: usize,
    standard: Standard,
    curve: Option<Curve>,
    note: &'static str,
) -> Algorithm {
    Algorithm {
        name,
        aliases,
        protocol: Protocol::Application,
        kind: Kind::KeyEstablishment,
        family: if curve.is_some() {
            Family::Hybrid
        } else {
            ModuleLattice
        },
        quantum,
        nist_category,
        public_key: Exact(encapsulation_key),
        output: Exact(ciphertext),
        standard,
        prehash: false,
        composite: false,
        curve,
        tls_codepoint: None,
        jwk: None,
        note,
    }
}

macro_rules! hash_ml_dsa_note {
    ($extra:literal) => {
        concat!(
            "HashML-DSA with SHA-512 (FIPS 204 §5.4); OID name from the NIST Computer Security \
             Objects Register. No JOSE identifier exists (RFC 9964 does not specify HashML-DSA) \
             and RFC 9881 forbids it in X.509.",
            $extra
        )
    };
}

const fn hash_ml_dsa(
    name: &'static str,
    aliases: &'static [&'static str],
    nist_category: u8,
    public_key: usize,
    signature: usize,
    note: &'static str,
) -> Algorithm {
    Algorithm {
        name,
        aliases,
        protocol: Protocol::ObjectIdentifier,
        kind: Kind::Signature,
        family: ModuleLattice,
        quantum: Resistant,
        nist_category: Some(nist_category),
        public_key: Exact(public_key),
        output: Exact(signature),
        standard: Standard::Fips("FIPS 204"),
        prehash: true,
        composite: false,
        curve: None,
        tls_codepoint: None,
        jwk: None,
        note,
    }
}

macro_rules! slh_dsa_note {
    ($sizes:literal, $oid:literal) => {
        concat!(
            "FIPS 205 Table 2: ",
            $sizes,
            ". RFC 9909 object identifier ",
            $oid,
            ". Detached signatures only: no JOSE or COSE identifier is registered for SLH-DSA \
             (draft-ietf-cose-sphincs-plus is an Internet-Draft), so it signs no token."
        )
    };
}

/// An SLH-DSA parameter set (FIPS 205, Section 11.1: the SHAKE instances),
/// for detached signatures. The canonical name is the FIPS 205 name; the
/// alias is the RFC 9909 object identifier name.
const fn slh_dsa(
    name: &'static str,
    aliases: &'static [&'static str],
    nist_category: u8,
    public_key: usize,
    signature: usize,
    note: &'static str,
) -> Algorithm {
    Algorithm {
        name,
        aliases,
        protocol: Protocol::Application,
        kind: Kind::Signature,
        family: Family::HashBased,
        quantum: Resistant,
        nist_category: Some(nist_category),
        public_key: Exact(public_key),
        output: Exact(signature),
        standard: Standard::Fips("FIPS 205"),
        prehash: false,
        composite: false,
        curve: None,
        tls_codepoint: None,
        jwk: None,
        note,
    }
}

const fn composite(
    name: &'static str,
    nist_ml_dsa_public_key: usize,
    classical_public_key: usize,
    signature: ByteSize,
    curve: Curve,
) -> Algorithm {
    Algorithm {
        name,
        aliases: &[],
        protocol: Protocol::Jose,
        kind: Kind::Signature,
        family: Family::Hybrid,
        quantum: Hybrid,
        nist_category: None,
        public_key: Exact(nist_ml_dsa_public_key + classical_public_key),
        output: signature,
        standard: Standard::Draft("draft-ietf-jose-pq-composite-sigs-07"),
        prehash: false,
        composite: true,
        curve: Some(curve),
        tls_codepoint: None,
        jwk: Some(JwkShape::Akp),
        note: "Composite ML-DSA for JOSE, requested values not yet registered by IANA. Sizes follow \
               RFC 10073 serialization: ML-DSA part followed by the classical part (uncompressed EC \
               point or raw Ed25519 key; DER ECDSA signature, so the maximum is given).",
    }
}

use ByteSize::{AtMost, Exact, RsaModulus};
use Family::{EllipticCurve, ModuleLattice, Rsa};
use QuantumStatus::{Hybrid, Resistant, Vulnerable};

const FIPS203: Standard = Standard::Fips("FIPS 203");
const TLS_MLKEM: Standard = Standard::Draft("draft-ietf-tls-mlkem-11");
const XWING: Standard = Standard::Draft("draft-connolly-cfrg-xwing-kem-11");

const RSA_NOTE: &str = "RFC 7518 §3.3/§3.5: key size is not fixed by the identifier and \
                        \"2048 bits or larger MUST be used\"; signature length equals the modulus \
                        length.";

/// The registry, in a stable order: JOSE signatures, other signature
/// identifiers, TLS groups, application-layer KEMs.
pub static ALGORITHMS: &[Algorithm] = &[
    // ---- JOSE: ML-DSA (RFC 9964 Table 1; FIPS 204 Table 2) ----
    sig(
        "ML-DSA-44",
        ModuleLattice,
        Resistant,
        Some(2),
        Exact(1312),
        Exact(2420),
        Standard::Rfc(9964),
        None,
        Some(JwkShape::Akp),
        "RFC 9964 Table 1 and FIPS 204 Table 2: public key 1312, signature 2420 bytes. Category 2 \
         per FIPS 204 Table 1; NIST IR 8547 Table 3 footnote 2 lowers it to category 1 if an \
         approved RBG with less than 192 bits of security is used.",
    ),
    sig(
        "ML-DSA-65",
        ModuleLattice,
        Resistant,
        Some(3),
        Exact(1952),
        Exact(3309),
        Standard::Rfc(9964),
        None,
        Some(JwkShape::Akp),
        "RFC 9964 Table 1 and FIPS 204 Table 2: public key 1952, signature 3309 bytes.",
    ),
    sig(
        "ML-DSA-87",
        ModuleLattice,
        Resistant,
        Some(5),
        Exact(2592),
        Exact(4627),
        Standard::Rfc(9964),
        None,
        Some(JwkShape::Akp),
        "RFC 9964 Table 1 and FIPS 204 Table 2: public key 2592, signature 4627 bytes.",
    ),
    // ---- JOSE: composite ML-DSA (draft) ----
    composite("ML-DSA-44-ES256", 1312, 65, AtMost(2420 + 72), Curve::P256),
    composite("ML-DSA-65-ES256", 1952, 65, AtMost(3309 + 72), Curve::P256),
    composite("ML-DSA-65-ES384", 1952, 97, AtMost(3309 + 104), Curve::P384),
    composite("ML-DSA-87-ES384", 2592, 97, AtMost(4627 + 104), Curve::P384),
    composite(
        "ML-DSA-44-Ed25519",
        1312,
        32,
        Exact(2420 + 64),
        Curve::Ed25519,
    ),
    // ---- JOSE: classical ECDSA (RFC 7518 §3.4: R‖S, fixed length) ----
    sig(
        "ES256",
        EllipticCurve,
        Vulnerable,
        None,
        Exact(64),
        Exact(64),
        Standard::Rfc(7518),
        Some(Curve::P256),
        Some(JwkShape::Ec {
            crv: "P-256",
            coordinate_bytes: 32,
        }),
        "RFC 7518 §3.4: ECDSA P-256 with SHA-256, 64-byte R‖S signature; public key is x‖y.",
    ),
    sig(
        "ES384",
        EllipticCurve,
        Vulnerable,
        None,
        Exact(96),
        Exact(96),
        Standard::Rfc(7518),
        Some(Curve::P384),
        Some(JwkShape::Ec {
            crv: "P-384",
            coordinate_bytes: 48,
        }),
        "RFC 7518 §3.4: ECDSA P-384 with SHA-384, 96-byte R‖S signature; public key is x‖y.",
    ),
    sig(
        "ES512",
        EllipticCurve,
        Vulnerable,
        None,
        Exact(132),
        Exact(132),
        Standard::Rfc(7518),
        Some(Curve::P521),
        Some(JwkShape::Ec {
            crv: "P-521",
            coordinate_bytes: 66,
        }),
        "RFC 7518 §3.4: ECDSA P-521 with SHA-512, 132-byte R‖S signature; public key is x‖y.",
    ),
    // ---- JOSE: EdDSA, fully specified (RFC 9864) ----
    sig(
        "Ed25519",
        EllipticCurve,
        Vulnerable,
        None,
        Exact(32),
        Exact(64),
        Standard::Rfc(9864),
        Some(Curve::Ed25519),
        Some(JwkShape::Okp {
            crv: "Ed25519",
            x_bytes: 32,
        }),
        "RFC 9864 fully-specified Ed25519 (RFC 8032 sizes: 32-byte key, 64-byte signature).",
    ),
    sig(
        "Ed448",
        EllipticCurve,
        Vulnerable,
        None,
        Exact(57),
        Exact(114),
        Standard::Rfc(9864),
        Some(Curve::Ed448),
        Some(JwkShape::Okp {
            crv: "Ed448",
            x_bytes: 57,
        }),
        "RFC 9864 fully-specified Ed448 (RFC 8032 sizes: 57-byte key, 114-byte signature).",
    ),
    // ---- JOSE: RSA (RFC 7518 §3.3 PKCS#1 v1.5, §3.5 PSS) ----
    sig(
        "RS256",
        Rsa,
        Vulnerable,
        None,
        RsaModulus,
        RsaModulus,
        Standard::Rfc(7518),
        None,
        Some(JwkShape::Rsa),
        RSA_NOTE,
    ),
    sig(
        "RS384",
        Rsa,
        Vulnerable,
        None,
        RsaModulus,
        RsaModulus,
        Standard::Rfc(7518),
        None,
        Some(JwkShape::Rsa),
        RSA_NOTE,
    ),
    sig(
        "RS512",
        Rsa,
        Vulnerable,
        None,
        RsaModulus,
        RsaModulus,
        Standard::Rfc(7518),
        None,
        Some(JwkShape::Rsa),
        RSA_NOTE,
    ),
    sig(
        "PS256",
        Rsa,
        Vulnerable,
        None,
        RsaModulus,
        RsaModulus,
        Standard::Rfc(7518),
        None,
        Some(JwkShape::Rsa),
        RSA_NOTE,
    ),
    sig(
        "PS384",
        Rsa,
        Vulnerable,
        None,
        RsaModulus,
        RsaModulus,
        Standard::Rfc(7518),
        None,
        Some(JwkShape::Rsa),
        RSA_NOTE,
    ),
    sig(
        "PS512",
        Rsa,
        Vulnerable,
        None,
        RsaModulus,
        RsaModulus,
        Standard::Rfc(7518),
        None,
        Some(JwkShape::Rsa),
        RSA_NOTE,
    ),
    // ---- HashML-DSA (pre-hash), NIST CSOR object identifier names ----
    hash_ml_dsa(
        "id-hash-ml-dsa-44-with-sha512",
        &["HashML-DSA-44"],
        2,
        1312,
        2420,
        hash_ml_dsa_note!(
            " Category 2 per FIPS 204; NIST IR 8547 Table 3 footnote 2 lowers it to category 1 if an approved RBG with less than 192 bits of security is used."
        ),
    ),
    hash_ml_dsa(
        "id-hash-ml-dsa-65-with-sha512",
        &["HashML-DSA-65"],
        3,
        1952,
        3309,
        hash_ml_dsa_note!(""),
    ),
    hash_ml_dsa(
        "id-hash-ml-dsa-87-with-sha512",
        &["HashML-DSA-87"],
        5,
        2592,
        4627,
        hash_ml_dsa_note!(""),
    ),
    // ---- SLH-DSA, SHAKE parameter sets (FIPS 205 §11.1, Table 2): detached
    // signatures only ----
    slh_dsa(
        "SLH-DSA-SHAKE-128s",
        &["id-slh-dsa-shake-128s"],
        1,
        32,
        7856,
        slh_dsa_note!(
            "public key 32, signature 7856 bytes, category 1",
            "2.16.840.1.101.3.4.3.26"
        ),
    ),
    slh_dsa(
        "SLH-DSA-SHAKE-128f",
        &["id-slh-dsa-shake-128f"],
        1,
        32,
        17_088,
        slh_dsa_note!(
            "public key 32, signature 17088 bytes, category 1",
            "2.16.840.1.101.3.4.3.27"
        ),
    ),
    slh_dsa(
        "SLH-DSA-SHAKE-192s",
        &["id-slh-dsa-shake-192s"],
        3,
        48,
        16_224,
        slh_dsa_note!(
            "public key 48, signature 16224 bytes, category 3",
            "2.16.840.1.101.3.4.3.28"
        ),
    ),
    slh_dsa(
        "SLH-DSA-SHAKE-192f",
        &["id-slh-dsa-shake-192f"],
        3,
        48,
        35_664,
        slh_dsa_note!(
            "public key 48, signature 35664 bytes, category 3",
            "2.16.840.1.101.3.4.3.29"
        ),
    ),
    slh_dsa(
        "SLH-DSA-SHAKE-256s",
        &["id-slh-dsa-shake-256s"],
        5,
        64,
        29_792,
        slh_dsa_note!(
            "public key 64, signature 29792 bytes, category 5",
            "2.16.840.1.101.3.4.3.30"
        ),
    ),
    slh_dsa(
        "SLH-DSA-SHAKE-256f",
        &["id-slh-dsa-shake-256f"],
        5,
        64,
        49_856,
        slh_dsa_note!(
            "public key 64, signature 49856 bytes, category 5",
            "2.16.840.1.101.3.4.3.31"
        ),
    ),
    // ---- TLS 1.3 groups: classical (RFC 8446 §4.2.7; uncompressed points) ----
    group(
        "x25519",
        &["X25519"],
        EllipticCurve,
        Vulnerable,
        None,
        32,
        32,
        Standard::Rfc(8446),
        Some(Curve::X25519),
        0x001D,
        "RFC 8446 §4.2.8.2: 32-byte X25519 key shares.",
    ),
    group(
        "secp256r1",
        &["P-256"],
        EllipticCurve,
        Vulnerable,
        None,
        65,
        65,
        Standard::Rfc(8446),
        Some(Curve::P256),
        0x0017,
        "RFC 8446 §4.2.8.2: uncompressed P-256 point, 65 bytes.",
    ),
    group(
        "secp384r1",
        &["P-384"],
        EllipticCurve,
        Vulnerable,
        None,
        97,
        97,
        Standard::Rfc(8446),
        Some(Curve::P384),
        0x0018,
        "RFC 8446 §4.2.8.2: uncompressed P-384 point, 97 bytes.",
    ),
    group(
        "secp521r1",
        &["P-521"],
        EllipticCurve,
        Vulnerable,
        None,
        133,
        133,
        Standard::Rfc(8446),
        Some(Curve::P521),
        0x0019,
        "RFC 8446 §4.2.8.2: uncompressed P-521 point, 133 bytes.",
    ),
    // ---- TLS 1.3 groups: hybrid (RFC 10024) ----
    group(
        "X25519MLKEM768",
        &[],
        Family::Hybrid,
        Hybrid,
        None,
        1216,
        1120,
        Standard::Rfc(10024),
        Some(Curve::X25519),
        0x11EC,
        "RFC 10024: client share ML-KEM-768 ek (1184) then X25519 (32); server share ct (1088) then X25519 (32).",
    ),
    group(
        "SecP256r1MLKEM768",
        &[],
        Family::Hybrid,
        Hybrid,
        None,
        1249,
        1153,
        Standard::Rfc(10024),
        Some(Curve::P256),
        0x11EB,
        "RFC 10024: P-256 point (65) then ML-KEM-768 ek (1184); server point (65) then ct (1088).",
    ),
    group(
        "SecP384r1MLKEM1024",
        &[],
        Family::Hybrid,
        Hybrid,
        None,
        1665,
        1665,
        Standard::Rfc(10024),
        Some(Curve::P384),
        0x11ED,
        "RFC 10024: P-384 point (97) then ML-KEM-1024 ek (1568); server point (97) then ct (1568).",
    ),
    // ---- TLS 1.3 groups: pure ML-KEM (draft-ietf-tls-mlkem, RFC Editor queue) ----
    group(
        "MLKEM512",
        &[],
        ModuleLattice,
        Resistant,
        Some(1),
        800,
        768,
        TLS_MLKEM,
        None,
        0x0200,
        "draft-ietf-tls-mlkem-11: ML-KEM-512 encapsulation key (800) and ciphertext (768), FIPS 203 Table 3.",
    ),
    group(
        "MLKEM768",
        &[],
        ModuleLattice,
        Resistant,
        Some(3),
        1184,
        1088,
        TLS_MLKEM,
        None,
        0x0201,
        "draft-ietf-tls-mlkem-11: ML-KEM-768 encapsulation key (1184) and ciphertext (1088), FIPS 203 Table 3.",
    ),
    group(
        "MLKEM1024",
        &[],
        ModuleLattice,
        Resistant,
        Some(5),
        1568,
        1568,
        TLS_MLKEM,
        None,
        0x0202,
        "draft-ietf-tls-mlkem-11: ML-KEM-1024 encapsulation key (1568) and ciphertext (1568), FIPS 203 Table 3.",
    ),
    // ---- Application-layer KEMs ----
    kem(
        "ML-KEM-512",
        &[],
        Resistant,
        Some(1),
        800,
        768,
        FIPS203,
        None,
        "FIPS 203 Table 3: encapsulation key 800, ciphertext 768 bytes.",
    ),
    kem(
        "ML-KEM-768",
        &[],
        Resistant,
        Some(3),
        1184,
        1088,
        FIPS203,
        None,
        "FIPS 203 Table 3: encapsulation key 1184, ciphertext 1088 bytes.",
    ),
    kem(
        "ML-KEM-1024",
        &[],
        Resistant,
        Some(5),
        1568,
        1568,
        FIPS203,
        None,
        "FIPS 203 Table 3: encapsulation key 1568, ciphertext 1568 bytes.",
    ),
    kem(
        "X-Wing",
        &["XWing", "MLKEM768-X25519"],
        Hybrid,
        None,
        1216,
        1120,
        XWING,
        Some(Curve::X25519),
        "draft-connolly-cfrg-xwing-kem-11: public key 1216, ciphertext 1120 bytes; byte-identical to \
         the CFRG MLKEM768-X25519 instance.",
    ),
];

/// The error for a name that is not in the registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownAlgorithm {
    /// The name that was looked up.
    pub name: String,
    /// The registry name it is closest to, if one is close ([`suggest`]).
    pub suggestion: Option<&'static str>,
}

/// Characters of an unknown name quoted in an error message.
const QUOTED_NAME_CHARS: usize = 64;

impl fmt::Display for UnknownAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Only visible ASCII is quoted as is: control, bidirectional and
        // other characters are written as \u{..} escapes, so that a name
        // cannot rewrite a terminal line or a log entry.
        let mut shown = String::new();
        for c in self.name.chars().take(QUOTED_NAME_CHARS) {
            if (c.is_ascii_graphic() && c != '"' && c != '\\') || c == ' ' {
                shown.push(c);
            } else {
                shown.extend(c.escape_unicode());
            }
        }
        if self.name.chars().nth(QUOTED_NAME_CHARS).is_some() {
            shown.push_str("...");
        }
        write!(f, "unknown algorithm \"{shown}\"")?;
        if self.suggestion.is_none()
            && self.name.len() <= MAX_SUGGESTED_LEN
            && unimplemented_slh_dsa(&normalise(&self.name))
        {
            return f.write_str(
                "; only the six SLH-DSA SHAKE parameter sets of FIPS 205 are known \
                 (SLH-DSA-SHAKE-128s, -128f, -192s, -192f, -256s, -256f), not the SHA2 sets or \
                 the SP 800-230 draft sets, and a signature made with one parameter set is not \
                 interchangeable with another; use an implementation that has the set you need",
            );
        }
        match self.suggestion {
            Some(suggestion) => write!(
                f,
                "; did you mean {suggestion:?}? Names are exact, as JOSE alg values are: \
                 letter case, hyphens and digits all count"
            ),
            None => f.write_str(
                "; use the name its standard defines, exactly as written, such as ML-DSA-65, \
                 ES256, X25519MLKEM768 or ML-KEM-768 (pre-standard names such as Dilithium or \
                 Kyber are not accepted)",
            ),
        }
    }
}

impl std::error::Error for UnknownAlgorithm {}

/// Finds an algorithm by canonical name or alias. Matching is exact and
/// case-sensitive, as JOSE `alg` values are (RFC 7515 §4.1.1).
///
/// # Errors
///
/// [`UnknownAlgorithm`] if no entry has this name or alias, with the
/// closest registered name as its [`suggestion`](UnknownAlgorithm::suggestion)
/// when one is close (see [`suggest`]).
pub fn lookup(name: &str) -> Result<&'static Algorithm, UnknownAlgorithm> {
    if let Some(found) = ALGORITHMS
        .iter()
        .find(|a| a.name == name || a.aliases.contains(&name))
    {
        return Ok(found);
    }
    Err(UnknownAlgorithm {
        name: name.to_owned(),
        suggestion: suggest(name),
    })
}

/// Real identifiers of algorithms the registry deliberately leaves out
/// that are within a typo of a registered name (`ES256K` and `secp256k1`
/// are on another curve than `ES256` and `secp256r1`; the `HS*` names are
/// HMAC). They are not typos, so they get no suggestion.
const NOT_TYPOS: [&str; 5] = ["hs256", "hs384", "hs512", "es256k", "secp256k1"];

/// Whether a normalised name is an SLH-DSA parameter set the registry leaves
/// out on purpose: the SHA2 sets of FIPS 205 §11.2 (`SLH-DSA-SHA2-128s`,
/// `id-slh-dsa-sha2-128s`, ...) and the `-24` sets of the draft SP 800-230
/// (`SLH-DSA-SHAKE-128-24`, ...). They are a typo or two away from a SHAKE
/// set, but they are other parameter sets, so they get no suggestion.
fn unimplemented_slh_dsa(normalised: &str) -> bool {
    let name = normalised
        .strip_prefix("idhash")
        .or_else(|| normalised.strip_prefix("id"))
        .unwrap_or(normalised);
    name.starts_with("slhdsasha2") || (name.starts_with("slhdsashake") && name.ends_with("24"))
}

/// The canonical registry name `name` most likely stands for, or `None`
/// when no registered name is close or two different ones are equally
/// close. A name that is in the registry suggests itself (canonical form).
///
/// One rule for the Rust API and the command-line tool (and, through the
/// WebAssembly binding, for the npm package), so that they suggest the same
/// name for the same typo:
///
/// 1. Letter case, `-`, `_` and whitespace are ignored: `mldsa65`,
///    `ml_dsa_65` and `ML DSA 65` all suggest `ML-DSA-65`.
/// 2. Otherwise, the registered name (or alias) at the smallest edit
///    distance (insertions, deletions, substitutions and swaps of two
///    neighbours, counted on the names without case and separators), if
///    that distance is at most 2, or at most 1 for names of 4 characters or
///    fewer: `RS257` suggests `RS256`, `ML-KEM-786` suggests `ML-KEM-768`.
/// 3. When two different algorithms are equally close (the TLS group
///    `MLKEM768` and the KEM `ML-KEM-768` differ only in hyphens), the one
///    whose spelling, separators included, is closer wins; if they are
///    still tied, there is no suggestion.
/// 4. No suggestion for names of real algorithms the registry leaves out
///    on purpose (`HS256`, `ES256K`, `secp256k1`, the SLH-DSA SHA2 and
///    SP 800-230 parameter sets …), for an empty name, or for a name longer
///    than 128 bytes.
///
/// ```
/// use latticegate_policy::registry::suggest;
///
/// assert_eq!(suggest("mldsa65"), Some("ML-DSA-65"));
/// assert_eq!(suggest("RS257"), Some("RS256"));
/// assert_eq!(suggest("mlkem768"), Some("MLKEM768")); // the TLS group
/// assert_eq!(suggest("ml_kem_768"), Some("ML-KEM-768")); // the KEM
/// assert_eq!(suggest("HS256"), None); // HMAC: not a typo of ES256
/// assert_eq!(suggest("Dilithium3"), None);
/// ```
#[must_use]
pub fn suggest(name: &str) -> Option<&'static str> {
    if name.len() > MAX_SUGGESTED_LEN {
        return None;
    }
    let wanted = normalise(name);
    if wanted.is_empty() || NOT_TYPOS.contains(&wanted.as_str()) || unimplemented_slh_dsa(&wanted) {
        return None;
    }
    let limit = if wanted.chars().count() <= 4 { 1 } else { 2 };
    let close: Vec<(usize, &'static str, &'static str)> = ALGORITHMS
        .iter()
        .flat_map(|a| {
            core::iter::once(a.name)
                .chain(a.aliases.iter().copied())
                .map(move |spelling| (spelling, a.name))
        })
        .filter_map(|(spelling, canonical)| {
            edit_distance(&wanted, &normalise(spelling), limit)
                .map(|distance| (distance, spelling, canonical))
        })
        .collect();
    let nearest = closest(close.into_iter())?;
    if let Some(found) = only_one(&nearest) {
        return Some(found);
    }
    // Different algorithms, equally close: compare the spellings with
    // their separators.
    let written = unify_separators(name);
    let ranked = nearest.into_iter().filter_map(|(spelling, canonical)| {
        edit_distance(&written, &unify_separators(spelling), MAX_SUGGESTED_LEN)
            .map(|distance| (distance, spelling, canonical))
    });
    only_one(&closest(ranked)?)
}

/// Longest name [`suggest`] considers: no registered name is near it.
const MAX_SUGGESTED_LEN: usize = 128;

/// The `(spelling, canonical)` pairs at the smallest distance.
fn closest(
    candidates: impl Iterator<Item = (usize, &'static str, &'static str)>,
) -> Option<Vec<(&'static str, &'static str)>> {
    let candidates: Vec<_> = candidates.collect();
    let best = candidates.iter().map(|(distance, ..)| *distance).min()?;
    Some(
        candidates
            .into_iter()
            .filter(|(distance, ..)| *distance == best)
            .map(|(_, spelling, canonical)| (spelling, canonical))
            .collect(),
    )
}

/// The canonical name when every entry of `found` is the same algorithm.
fn only_one(found: &[(&'static str, &'static str)]) -> Option<&'static str> {
    let (_, first) = found.first()?;
    found
        .iter()
        .all(|(_, canonical)| canonical == first)
        .then_some(*first)
}

/// Lower-case ASCII, without `-`, `_` and whitespace.
fn normalise(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '-' | '_') && !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Lower-case ASCII, with `_` and whitespace written as `-`.
fn unify_separators(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c == '_' || c.is_whitespace() {
                '-'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

/// The optimal-string-alignment distance between `a` and `b` (insertions,
/// deletions, substitutions and swaps of two neighbours), if it is at most
/// `limit`. Names that differ in length by more than `limit` are not
/// compared, so a long input costs nothing beyond its normalisation.
fn edit_distance(a: &str, b: &str, limit: usize) -> Option<usize> {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.len().abs_diff(b.len()) > limit {
        return None;
    }
    // Rows i-2, i-1 and i of the dynamic-programming table.
    let mut before: Vec<usize> = vec![0; b.len() + 1];
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current: Vec<usize> = vec![0; b.len() + 1];
    for i in 1..=a.len() {
        current[0] = i;
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut value = (previous[j] + 1)
                .min(current[j - 1] + 1)
                .min(previous[j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                value = value.min(before[j - 2] + 1);
            }
            current[j] = value;
        }
        core::mem::swap(&mut before, &mut previous);
        core::mem::swap(&mut previous, &mut current);
    }
    let distance = previous[b.len()];
    (distance <= limit).then_some(distance)
}

/// All registry entries.
#[must_use]
pub fn all() -> &'static [Algorithm] {
    ALGORITHMS
}
