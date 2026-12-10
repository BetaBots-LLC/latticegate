//! Key encodings: SubjectPublicKeyInfo (RFC 5280) and PKCS#8
//! OneAsymmetricKey (RFC 5958), in DER and PEM, for ML-DSA (RFC 9881),
//! ML-KEM (RFC 9935), with the `slh-dsa` feature SLH-DSA (RFC 9909, the six
//! SHAKE sets) and, with the `hybrid` feature, X-Wing
//! (draft-connolly-cfrg-xwing-kem-11, Section 5.8; draft-pinned).
//!
//! SLH-DSA has no seed form: RFC 9909, Section 7, puts the 4n-byte FIPS 205
//! private key (SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root) directly in the
//! privateKey OCTET STRING. Export writes that encoding, derived from the
//! seed; import must have exactly 4n bytes and goes through the checked
//! import of `latticegate-slhdsa`, which recomputes PK.root from SK.seed and
//! PK.seed and refuses a key whose PK.root differs (FIPS 205, Section 3.1).
//! SK.prf cannot be checked. The public key is PK.seed ‖ PK.root in the
//! BIT STRING (RFC 9909, Section 5).
//!
//! Export always writes the seed form that both RFCs recommend (RFC 9881,
//! Section 6; RFC 9935, Section 6), as a version 1 OneAsymmetricKey with no
//! attributes and no public key. Import accepts the three private-key forms
//! of the RFCs and fails closed:
//!
//! - `seed` (`[0] IMPLICIT OCTET STRING`, tag 0x80): expanded with the
//!   key-generation algorithm.
//! - `expandedKey` (OCTET STRING, tag 0x04): imported through the
//!   primitives' validating `from_expanded_bytes`; for ML-KEM, followed by
//!   a pairwise-consistency test (RFC 9935, Section 8 and Appendix C.4).
//! - `both` (SEQUENCE, tag 0x30): the seed is expanded and the result must
//!   equal the expanded key byte for byte, or the key is rejected (RFC
//!   9881, Section 8.2: "MUST reject"; RFC 9935, Section 8).
//!
//! The form is chosen by the tag, never by the length (RFC 9881 and RFC
//! 9935, Section 6). A `publicKey` field, when present (version 2), must
//! equal the public key derived from the private key. The AlgorithmIdentifier
//! parameters must be absent. Applied errata: RFC 9881 Erratum 8699
//! (ML-DSA-87 public key `SIZE (2592)`, not 2602; this module takes every
//! size from the primitives) and Erratum 8700 (editorial).
//!
//! Not supported, with a clear error: encrypted PKCS#8, PKCS#8 attributes,
//! PEM headers, BER (indefinite or non-minimal lengths).

pub(crate) mod der;
pub(crate) mod pem;

use crate::secret::{SecretBytes, SecretString, ct_eq};
use crate::{
    DecapsulationKey, EncapsulationKey, Error, KemAlgorithm, SignatureAlgorithm, SigningKey,
    VerifyingKey,
};
use der::Reader;

/// What an object identifier in a key names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyAlgorithm {
    Signature(SignatureAlgorithm),
    Kem(KemAlgorithm),
}

/// DER contents of the NIST object identifiers: id-ml-dsa-* =
/// 2.16.840.1.101.3.4.3.{17,18,19} (RFC 9881, Section 2) and
/// id-alg-ml-kem-* = 2.16.840.1.101.3.4.4.{1,2,3} (RFC 9935, Section 3).
const OIDS: &[(&[u8], KeyAlgorithm)] = &[
    (
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11],
        KeyAlgorithm::Signature(SignatureAlgorithm::MlDsa44),
    ),
    (
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12],
        KeyAlgorithm::Signature(SignatureAlgorithm::MlDsa65),
    ),
    (
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13],
        KeyAlgorithm::Signature(SignatureAlgorithm::MlDsa87),
    ),
    (
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01],
        KeyAlgorithm::Kem(KemAlgorithm::MlKem512),
    ),
    (
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02],
        KeyAlgorithm::Kem(KemAlgorithm::MlKem768),
    ),
    (
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03],
        KeyAlgorithm::Kem(KemAlgorithm::MlKem1024),
    ),
];

/// DER contents of id-slh-dsa-shake-128s … id-slh-dsa-shake-256f =
/// 2.16.840.1.101.3.4.3.{26,27,28,29,30,31} (RFC 9909, Section 3), in the
/// order of [`crate::sig::SLH_DSA_NAMES`]. Known in every build, so that a
/// build without the `slh-dsa` feature can say which feature a key needs.
const SLH_DSA_OIDS: [[u8; 9]; 6] = [
    [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1a],
    [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1b],
    [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1c],
    [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1d],
    [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1e],
    [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1f],
];

/// The SLH-DSA parameter sets in the order of [`SLH_DSA_OIDS`].
#[cfg(feature = "slh-dsa")]
const SLH_DSA_ALGORITHMS: [SignatureAlgorithm; 6] = [
    SignatureAlgorithm::SlhDsaShake128s,
    SignatureAlgorithm::SlhDsaShake128f,
    SignatureAlgorithm::SlhDsaShake192s,
    SignatureAlgorithm::SlhDsaShake192f,
    SignatureAlgorithm::SlhDsaShake256s,
    SignatureAlgorithm::SlhDsaShake256f,
];

/// The first eight octets of the NIST signature arc 2.16.840.1.101.3.4.3,
/// under which RFC 9909 also assigns the SLH-DSA-SHA2 sets (20 to 25) and
/// the HashSLH-DSA identifiers (35 to 46), none of which this crate
/// implements.
const NIST_SIG_ARC: [u8; 8] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];

/// The object identifier (DER contents) of `algorithm`.
fn oid_of(algorithm: KeyAlgorithm) -> Result<&'static [u8], Error> {
    #[cfg(feature = "hybrid")]
    if algorithm == KeyAlgorithm::Kem(KemAlgorithm::XWing) {
        if let Some(oid) = crate::hybrid::XWING.pkix_oid {
            return Ok(oid);
        }
    }
    #[cfg(feature = "slh-dsa")]
    if let KeyAlgorithm::Signature(signature) = algorithm {
        if let Some(index) = SLH_DSA_ALGORITHMS.iter().position(|a| *a == signature) {
            return Ok(&SLH_DSA_OIDS[index]);
        }
    }
    OIDS.iter()
        .find(|(_, a)| *a == algorithm)
        .map(|(oid, _)| *oid)
        .ok_or(Error::NoEncoding {
            algorithm: match algorithm {
                KeyAlgorithm::Signature(a) => a.name(),
                KeyAlgorithm::Kem(a) => a.name(),
            },
            encoding: "PKIX (PKCS#8 or SubjectPublicKeyInfo)",
        })
}

/// DER contents of the X-Wing object identifier 1.3.6.1.4.1.62253.25722
/// (draft-connolly-cfrg-xwing-kem-11, Section 5.8): `2b 06 01 04 01`,
/// 62253 = `83 e6 2d`, 25722 = `81 c8 7a`. Known in every build, so that a
/// build without the `hybrid` feature can say which feature the key needs.
pub(crate) const XWING_OID: &[u8] = &[
    0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xe6, 0x2d, 0x81, 0xc8, 0x7a,
];

/// What an X-Wing object identifier means in this build.
#[cfg(feature = "hybrid")]
#[allow(clippy::unnecessary_wraps)]
fn xwing_key() -> Result<KeyAlgorithm, Error> {
    Ok(KeyAlgorithm::Kem(KemAlgorithm::XWing))
}

/// What an X-Wing object identifier means in this build.
#[cfg(not(feature = "hybrid"))]
fn xwing_key() -> Result<KeyAlgorithm, Error> {
    Err(Error::AlgorithmNotEnabled {
        algorithm: "X-Wing",
        feature: "hybrid",
    })
}

/// What an SLH-DSA object identifier means in this build.
#[cfg(feature = "slh-dsa")]
#[allow(clippy::unnecessary_wraps)]
fn slh_dsa_key(index: usize) -> Result<KeyAlgorithm, Error> {
    Ok(KeyAlgorithm::Signature(SLH_DSA_ALGORITHMS[index]))
}

/// What an SLH-DSA object identifier means in this build.
#[cfg(not(feature = "slh-dsa"))]
fn slh_dsa_key(index: usize) -> Result<KeyAlgorithm, Error> {
    Err(Error::AlgorithmNotEnabled {
        algorithm: crate::sig::SLH_DSA_NAMES[index],
        feature: "slh-dsa",
    })
}

/// The algorithm an object identifier names.
fn algorithm_of(oid: &[u8]) -> Result<KeyAlgorithm, Error> {
    if oid == XWING_OID {
        return xwing_key();
    }
    if let Some(index) = SLH_DSA_OIDS.iter().position(|known| known[..] == *oid) {
        return slh_dsa_key(index);
    }
    if let [arc @ .., last] = oid {
        if *arc == NIST_SIG_ARC && (0x14..=0x19).contains(last) {
            return Err(Error::UnsupportedEncoding {
                reason: "the key is SLH-DSA with a SHA-2 parameter set (RFC 9909), which this \
                         crate does not implement; only the six SLH-DSA-SHAKE sets are \
                         supported",
            });
        }
        if *arc == NIST_SIG_ARC && (0x23..=0x2e).contains(last) {
            return Err(Error::UnsupportedEncoding {
                reason: "the key is a HashSLH-DSA key (RFC 9909, Section 3), which this crate \
                         does not import; use a pure SLH-DSA key (id-slh-dsa-shake-*)",
            });
        }
    }
    OIDS.iter()
        .find(|(known, _)| *known == oid)
        .map(|(_, algorithm)| *algorithm)
        .ok_or(Error::UnsupportedEncoding {
            reason: "the key's algorithm identifier is not ML-DSA, SLH-DSA, ML-KEM or X-Wing \
                     (classical keys are not handled by this crate)",
        })
}

/// Parses an AlgorithmIdentifier whose parameters must be absent.
fn read_algorithm_identifier(reader: &mut Reader<'_>) -> Result<KeyAlgorithm, Error> {
    let contents = reader.read(
        der::SEQUENCE,
        "PKIX: expected an AlgorithmIdentifier SEQUENCE",
    )?;
    let mut inner = Reader::new(contents);
    let oid = inner.read(
        der::OBJECT_IDENTIFIER,
        "PKIX: expected an OBJECT IDENTIFIER",
    )?;
    inner.finish(
        "PKIX: AlgorithmIdentifier parameters must be absent for ML-DSA, SLH-DSA, ML-KEM and \
         X-Wing (RFC 9881 Section 2, RFC 9909 Section 3, RFC 9935 Section 3)",
    )?;
    algorithm_of(oid)
}

/// Appends an AlgorithmIdentifier with absent parameters.
fn write_algorithm_identifier(out: &mut Vec<u8>, oid: &[u8]) {
    der::write_header(out, der::SEQUENCE, der::encoded_len(oid.len()));
    der::write(out, der::OBJECT_IDENTIFIER, oid);
}

/// Length of an AlgorithmIdentifier element.
const fn algorithm_identifier_len(oid: &[u8]) -> usize {
    der::encoded_len(der::encoded_len(oid.len()))
}

/// Encodes a SubjectPublicKeyInfo.
fn encode_spki(algorithm: KeyAlgorithm, public_key: &[u8]) -> Result<Vec<u8>, Error> {
    let oid = oid_of(algorithm)?;
    let bit_string_len = der::encoded_len(1 + public_key.len());
    let body_len = algorithm_identifier_len(oid) + bit_string_len;
    let mut out = Vec::with_capacity(der::encoded_len(body_len));
    der::write_header(&mut out, der::SEQUENCE, body_len);
    write_algorithm_identifier(&mut out, oid);
    der::write_header(&mut out, der::BIT_STRING, 1 + public_key.len());
    out.push(0); // no unused bits
    out.extend_from_slice(public_key);
    Ok(out)
}

/// The contents of a BIT STRING holding whole bytes (unused-bits octet 0).
fn whole_bytes(bits: &[u8]) -> Result<&[u8], Error> {
    match bits.split_first() {
        Some((0, bytes)) => Ok(bytes),
        _ => Err(Error::InvalidEncoding {
            reason: "PKIX: the public key BIT STRING must have 0 unused bits",
        }),
    }
}

/// Decodes a SubjectPublicKeyInfo into its algorithm and raw public key.
fn decode_spki(input: &[u8]) -> Result<(KeyAlgorithm, &[u8]), Error> {
    let body = der::single(
        input,
        der::SEQUENCE,
        "PKIX: expected a SubjectPublicKeyInfo SEQUENCE",
    )?;
    let mut reader = Reader::new(body);
    let algorithm = read_algorithm_identifier(&mut reader)?;
    let bits = reader.read(
        der::BIT_STRING,
        "PKIX: expected the subjectPublicKey BIT STRING",
    )?;
    reader.finish("PKIX: trailing data in SubjectPublicKeyInfo")?;
    Ok((algorithm, whole_bytes(bits)?))
}

/// Encodes a version 1 OneAsymmetricKey whose privateKey OCTET STRING holds
/// `private_key` (already in the algorithm's CHOICE encoding, or raw for
/// X-Wing).
fn encode_pkcs8(algorithm: KeyAlgorithm, private_key: &[u8]) -> Result<SecretBytes, Error> {
    let oid = oid_of(algorithm)?;
    let body_len = 3 + algorithm_identifier_len(oid) + der::encoded_len(private_key.len());
    // Allocated once at its final size, so that the secret is never left in
    // a reallocated buffer.
    let mut out = Vec::with_capacity(der::encoded_len(body_len));
    der::write_header(&mut out, der::SEQUENCE, body_len);
    der::write(&mut out, der::INTEGER, &[0]);
    write_algorithm_identifier(&mut out, oid);
    der::write(&mut out, der::OCTET_STRING, private_key);
    Ok(SecretBytes::from_vec(out))
}

/// The seed form `[0] IMPLICIT OCTET STRING` of RFC 9881 and RFC 9935.
fn seed_choice(seed: &[u8]) -> SecretBytes {
    let mut out = Vec::with_capacity(der::encoded_len(seed.len()));
    der::write(&mut out, der::CONTEXT_0_PRIMITIVE, seed);
    SecretBytes::from_vec(out)
}

/// A parsed OneAsymmetricKey (borrowing from the input).
struct OneAsymmetricKey<'a> {
    algorithm: KeyAlgorithm,
    private_key: &'a [u8],
    public_key: Option<&'a [u8]>,
}

/// Parses a OneAsymmetricKey (RFC 5958): version 1 without, or version 2
/// with, the `publicKey` field; no attributes.
fn decode_pkcs8(input: &[u8]) -> Result<OneAsymmetricKey<'_>, Error> {
    let body = der::single(
        input,
        der::SEQUENCE,
        "PKCS#8: expected a OneAsymmetricKey SEQUENCE",
    )?;
    let mut reader = Reader::new(body);
    let version = reader.read(der::INTEGER, "PKCS#8: expected the version INTEGER")?;
    let version_2 = match version {
        [0] => false,
        [1] => true,
        _ => {
            return Err(Error::InvalidEncoding {
                reason: "PKCS#8: version must be 0 (v1) or 1 (v2)",
            });
        }
    };
    let algorithm = read_algorithm_identifier(&mut reader)?;
    let private_key = reader.read(
        der::OCTET_STRING,
        "PKCS#8: expected the privateKey OCTET STRING",
    )?;
    if reader.peek_tag() == Some(der::CONTEXT_0_CONSTRUCTED) {
        return Err(Error::UnsupportedEncoding {
            reason: "PKCS#8 attributes are not supported; re-export the key without attributes",
        });
    }
    let public_key = if reader.peek_tag() == Some(der::CONTEXT_1_PRIMITIVE) {
        let bits = reader.read(der::CONTEXT_1_PRIMITIVE, "PKCS#8: malformed publicKey")?;
        Some(whole_bytes(bits)?)
    } else {
        None
    };
    reader.finish("PKCS#8: unexpected data after the private key")?;
    // RFC 5958, Section 2: "If publicKey is present, then version is set to
    // v2 else version is set to v1."
    if version_2 != public_key.is_some() {
        return Err(Error::InvalidEncoding {
            reason: "PKCS#8: version must be 1 (v2) exactly when publicKey is present (RFC 5958)",
        });
    }
    Ok(OneAsymmetricKey {
        algorithm,
        private_key,
        public_key,
    })
}

/// The private-key CHOICE of RFC 9881 and RFC 9935, Section 6.
enum PrivateKeyChoice<'a> {
    Seed(&'a [u8]),
    Expanded(&'a [u8]),
    Both { seed: &'a [u8], expanded: &'a [u8] },
}

/// Parses the CHOICE by its tag, checking the sizes the RFCs fix.
fn decode_choice(
    input: &[u8],
    seed_len: usize,
    expanded_len: usize,
) -> Result<PrivateKeyChoice<'_>, Error> {
    let size = |found: usize, expected: usize, what: &'static str| {
        if found == expected {
            Ok(())
        } else {
            Err(Error::InvalidLength {
                what,
                expected,
                actual: found,
            })
        }
    };
    let mut reader = Reader::new(input);
    let (tag, contents) = reader.read_any()?;
    reader.finish("PKCS#8: trailing data after the private-key CHOICE")?;
    match tag {
        der::CONTEXT_0_PRIMITIVE => {
            size(contents.len(), seed_len, "PKCS#8 private-key seed")?;
            Ok(PrivateKeyChoice::Seed(contents))
        }
        der::OCTET_STRING => {
            size(contents.len(), expanded_len, "PKCS#8 expanded private key")?;
            Ok(PrivateKeyChoice::Expanded(contents))
        }
        der::SEQUENCE => {
            let mut both = Reader::new(contents);
            let seed = both.read(
                der::OCTET_STRING,
                "PKCS#8: expected the seed OCTET STRING in 'both'",
            )?;
            let expanded = both.read(
                der::OCTET_STRING,
                "PKCS#8: expected the expandedKey OCTET STRING in 'both'",
            )?;
            both.finish("PKCS#8: trailing data in 'both'")?;
            size(seed.len(), seed_len, "PKCS#8 private-key seed")?;
            size(expanded.len(), expanded_len, "PKCS#8 expanded private key")?;
            Ok(PrivateKeyChoice::Both { seed, expanded })
        }
        _ => Err(Error::InvalidEncoding {
            reason: "PKCS#8: the private key is not one of the seed [0], expandedKey or both forms",
        }),
    }
}

/// The seed of an ML-DSA PKCS#8 document in the seed or `both` form: how
/// the AWS-LC backend reads back the seed of a key that AWS-LC generated,
/// since aws-lc-rs 1.19 exports the seed only inside the PKCS#8 that
/// `PqdsaKeyPair::to_pkcs8v1` writes (decision record 0016).
#[cfg(feature = "aws-lc")]
pub(crate) fn ml_dsa_seed_from_pkcs8(
    algorithm: SignatureAlgorithm,
    der: &[u8],
) -> Result<SecretBytes, Error> {
    let key = decode_pkcs8(der)?;
    if key.algorithm != KeyAlgorithm::Signature(algorithm) {
        return Err(Error::SeedUnavailable);
    }
    match decode_choice(
        key.private_key,
        algorithm.seed_len(),
        algorithm.expanded_signing_key_len(),
    )? {
        PrivateKeyChoice::Seed(seed) | PrivateKeyChoice::Both { seed, .. } => {
            Ok(SecretBytes::copy_from(seed))
        }
        PrivateKeyChoice::Expanded(_) => Err(Error::SeedUnavailable),
    }
}

/// Fails with [`Error::UnexpectedAlgorithm`] when the caller named an
/// algorithm and the key carries a different one. Runs before any key
/// material is expanded or validated.
fn check_expected<A: Copy + PartialEq>(
    expected: Option<A>,
    found: A,
    name: fn(A) -> &'static str,
) -> Result<(), Error> {
    match expected {
        Some(expected) if expected != found => Err(Error::UnexpectedAlgorithm {
            expected: name(expected),
            found: name(found),
        }),
        _ => Ok(()),
    }
}

/// Fails with [`Error::InconsistentPrivateKey`] unless `found` is absent or
/// equals `derived`.
fn check_public_key(found: Option<&[u8]>, derived: &[u8]) -> Result<(), Error> {
    match found {
        Some(found) if found != derived => Err(Error::InconsistentPrivateKey),
        _ => Ok(()),
    }
}

impl SigningKey {
    /// Exports the private key as PKCS#8 DER: for ML-DSA in the seed form
    /// RFC 9881 recommends (54 bytes for every parameter set); for SLH-DSA
    /// the 4n-byte FIPS 205 private key that RFC 9909, Section 7 specifies
    /// (84, 116 or 150 bytes), which contains the seed.
    ///
    /// # Errors
    ///
    /// [`Error::SeedUnavailable`] for an ML-DSA key imported in expanded
    /// form.
    pub fn to_pkcs8_der(&self) -> Result<SecretBytes, Error> {
        if self.algorithm().is_slh_dsa() {
            // RFC 9909, Section 7: "the privateKey OCTET STRING contains the
            // raw octet string encoding of the private key".
            return encode_pkcs8(
                KeyAlgorithm::Signature(self.algorithm()),
                self.to_expanded_bytes()?.as_bytes(),
            );
        }
        let seed = self.to_seed()?;
        encode_pkcs8(
            KeyAlgorithm::Signature(self.algorithm()),
            seed_choice(seed.as_bytes()).as_bytes(),
        )
    }

    /// Exports the private key as PEM (`-----BEGIN PRIVATE KEY-----`): the
    /// seed form for ML-DSA, the RFC 9909 form for SLH-DSA. Store the result
    /// as you would any private key.
    ///
    /// # Errors
    ///
    /// As [`SigningKey::to_pkcs8_der`].
    pub fn to_pkcs8_pem(&self) -> Result<SecretString, Error> {
        Ok(pem::encode(
            pem::PRIVATE_KEY,
            self.to_pkcs8_der()?.as_bytes(),
        ))
    }

    /// Imports a PKCS#8 private key (DER) that must be an `expected` key:
    /// ML-DSA in any of the three forms of RFC 9881, Section 6, or SLH-DSA
    /// in the form of RFC 9909, Section 7, with the checks described in the
    /// module documentation (for SLH-DSA, PK.root is recomputed). A key of
    /// another parameter set is refused before it is expanded.
    ///
    /// To accept whichever signature parameter set the file carries, use
    /// [`SigningKey::from_pkcs8_der_any_algorithm`].
    ///
    /// # Errors
    ///
    /// [`Error::UnexpectedAlgorithm`] for a key of another parameter set,
    /// [`Error::WrongAlgorithmKind`] for an ML-KEM key,
    /// [`Error::InvalidEncoding`], [`Error::UnsupportedEncoding`],
    /// [`Error::AlgorithmNotEnabled`] (for example an SLH-DSA key in a build
    /// without the `slh-dsa` feature), [`Error::InvalidLength`],
    /// [`Error::InvalidPrivateKey`], [`Error::InconsistentPrivateKey`].
    pub fn from_pkcs8_der(expected: SignatureAlgorithm, der: &[u8]) -> Result<Self, Error> {
        Self::import_pkcs8(Some(expected), der)
    }

    /// Imports a PKCS#8 private key (DER) of any signature parameter set in
    /// this build; the parameter set comes from the key. Check [`SigningKey::algorithm`]
    /// against your allow-list, or use [`SigningKey::from_pkcs8_der`].
    ///
    /// # Errors
    ///
    /// As [`SigningKey::from_pkcs8_der`], except
    /// [`Error::UnexpectedAlgorithm`].
    pub fn from_pkcs8_der_any_algorithm(der: &[u8]) -> Result<Self, Error> {
        Self::import_pkcs8(None, der)
    }

    fn import_pkcs8(expected: Option<SignatureAlgorithm>, der: &[u8]) -> Result<Self, Error> {
        let key = decode_pkcs8(der)?;
        let algorithm = match key.algorithm {
            KeyAlgorithm::Signature(algorithm) => algorithm,
            KeyAlgorithm::Kem(other) => {
                return Err(Error::WrongAlgorithmKind {
                    algorithm: other.name(),
                    expected: "signature",
                });
            }
        };
        check_expected(expected, algorithm, SignatureAlgorithm::name)?;
        if algorithm.is_slh_dsa() {
            // RFC 9909, Section 7: the raw 4n-byte key, checked on import.
            let signing_key = Self::from_expanded_bytes(algorithm, key.private_key)?;
            check_public_key(key.public_key, &signing_key.verifying_key().to_bytes())?;
            return Ok(signing_key);
        }
        let choice = decode_choice(
            key.private_key,
            algorithm.seed_len(),
            algorithm.expanded_signing_key_len(),
        )?;
        let signing_key = match choice {
            PrivateKeyChoice::Seed(seed) => Self::from_seed(algorithm, seed)?,
            PrivateKeyChoice::Expanded(expanded) => Self::from_expanded_bytes(algorithm, expanded)?,
            PrivateKeyChoice::Both { seed, expanded } => {
                let signing_key = Self::from_seed(algorithm, seed)?;
                if !ct_eq(signing_key.to_expanded_bytes()?.as_bytes(), expanded) {
                    return Err(Error::InconsistentPrivateKey);
                }
                signing_key
            }
        };
        check_public_key(key.public_key, &signing_key.verifying_key().to_bytes())?;
        Ok(signing_key)
    }

    /// Imports a PEM-encoded PKCS#8 private key (`PRIVATE KEY`) that must
    /// be an `expected` key; see [`SigningKey::from_pkcs8_der`].
    ///
    /// # Errors
    ///
    /// As [`SigningKey::from_pkcs8_der`], and [`Error::InvalidEncoding`] or
    /// [`Error::UnsupportedEncoding`] for malformed or encrypted PEM.
    pub fn from_pkcs8_pem(expected: SignatureAlgorithm, pem: &str) -> Result<Self, Error> {
        Self::import_pkcs8(
            Some(expected),
            pem::decode(pem, pem::PRIVATE_KEY)?.as_bytes(),
        )
    }

    /// Imports a PEM-encoded PKCS#8 private key of any signature parameter
    /// set; see [`SigningKey::from_pkcs8_der_any_algorithm`].
    ///
    /// # Errors
    ///
    /// As [`SigningKey::from_pkcs8_pem`], except
    /// [`Error::UnexpectedAlgorithm`].
    pub fn from_pkcs8_pem_any_algorithm(pem: &str) -> Result<Self, Error> {
        Self::import_pkcs8(None, pem::decode(pem, pem::PRIVATE_KEY)?.as_bytes())
    }
}

impl VerifyingKey {
    /// Exports the public key as a SubjectPublicKeyInfo in DER (RFC 9881,
    /// Section 4; RFC 9909, Section 5).
    #[must_use]
    pub fn to_public_key_der(&self) -> Vec<u8> {
        // Every signature algorithm has an object identifier.
        encode_spki(KeyAlgorithm::Signature(self.algorithm()), &self.to_bytes()).unwrap_or_default()
    }

    /// Exports the public key as PEM (`-----BEGIN PUBLIC KEY-----`).
    #[must_use]
    pub fn to_public_key_pem(&self) -> String {
        let pem = pem::encode(pem::PUBLIC_KEY, &self.to_public_key_der());
        pem.as_str().to_owned()
    }

    /// Imports a SubjectPublicKeyInfo (DER) that must be an `expected`
    /// key. A key of another parameter set (for example ML-DSA-44 where
    /// ML-DSA-87 is configured) is refused.
    ///
    /// To accept whichever signature parameter set the file carries, use
    /// [`VerifyingKey::from_public_key_der_any_algorithm`].
    ///
    /// # Errors
    ///
    /// [`Error::UnexpectedAlgorithm`] for a key of another parameter set,
    /// [`Error::WrongAlgorithmKind`] for an ML-KEM key,
    /// [`Error::InvalidEncoding`], [`Error::UnsupportedEncoding`],
    /// [`Error::AlgorithmNotEnabled`], [`Error::InvalidLength`].
    pub fn from_public_key_der(expected: SignatureAlgorithm, der: &[u8]) -> Result<Self, Error> {
        Self::import_spki(Some(expected), der)
    }

    /// Imports a SubjectPublicKeyInfo (DER) of any signature parameter set
    /// in this build; the parameter set comes from the key. Check
    /// [`VerifyingKey::algorithm`] against your allow-list, or use
    /// [`VerifyingKey::from_public_key_der`].
    ///
    /// # Errors
    ///
    /// As [`VerifyingKey::from_public_key_der`], except
    /// [`Error::UnexpectedAlgorithm`].
    pub fn from_public_key_der_any_algorithm(der: &[u8]) -> Result<Self, Error> {
        Self::import_spki(None, der)
    }

    fn import_spki(expected: Option<SignatureAlgorithm>, der: &[u8]) -> Result<Self, Error> {
        match decode_spki(der)? {
            (KeyAlgorithm::Signature(algorithm), bytes) => {
                check_expected(expected, algorithm, SignatureAlgorithm::name)?;
                Self::from_bytes(algorithm, bytes)
            }
            (KeyAlgorithm::Kem(other), _) => Err(Error::WrongAlgorithmKind {
                algorithm: other.name(),
                expected: "signature",
            }),
        }
    }

    /// Imports a PEM-encoded SubjectPublicKeyInfo (`PUBLIC KEY`) that must
    /// be an `expected` key; see [`VerifyingKey::from_public_key_der`].
    ///
    /// # Errors
    ///
    /// As [`VerifyingKey::from_public_key_der`], and
    /// [`Error::InvalidEncoding`] for malformed PEM.
    pub fn from_public_key_pem(expected: SignatureAlgorithm, pem: &str) -> Result<Self, Error> {
        Self::import_spki(
            Some(expected),
            pem::decode(pem, pem::PUBLIC_KEY)?.as_bytes(),
        )
    }

    /// Imports a PEM-encoded SubjectPublicKeyInfo of any signature parameter
    /// set; see [`VerifyingKey::from_public_key_der_any_algorithm`].
    ///
    /// # Errors
    ///
    /// As [`VerifyingKey::from_public_key_pem`], except
    /// [`Error::UnexpectedAlgorithm`].
    pub fn from_public_key_pem_any_algorithm(pem: &str) -> Result<Self, Error> {
        Self::import_spki(None, pem::decode(pem, pem::PUBLIC_KEY)?.as_bytes())
    }
}

impl DecapsulationKey {
    /// Exports the private key as PKCS#8 DER: for ML-KEM the seed form
    /// RFC 9935 recommends (86 bytes); for X-Wing the raw 32-byte key the
    /// draft specifies (54 bytes).
    ///
    /// # Errors
    ///
    /// [`Error::SeedUnavailable`] for a key imported in expanded form,
    /// [`Error::NoEncoding`] for X25519MLKEM768.
    pub fn to_pkcs8_der(&self) -> Result<SecretBytes, Error> {
        let algorithm = self.algorithm();
        oid_of(KeyAlgorithm::Kem(algorithm))?;
        let seed = self.to_seed()?;
        let private_key = if algorithm.expanded_decapsulation_key_len().is_some() {
            seed_choice(seed.as_bytes())
        } else {
            // X-Wing, Section 5.8.2: "the privateKey OCTET STRING contains
            // the raw octet string encoding the X-Wing decapsulation key".
            seed
        };
        encode_pkcs8(KeyAlgorithm::Kem(algorithm), private_key.as_bytes())
    }

    /// Exports the private key as PEM (`-----BEGIN PRIVATE KEY-----`).
    ///
    /// # Errors
    ///
    /// As [`DecapsulationKey::to_pkcs8_der`].
    pub fn to_pkcs8_pem(&self) -> Result<SecretString, Error> {
        Ok(pem::encode(
            pem::PRIVATE_KEY,
            self.to_pkcs8_der()?.as_bytes(),
        ))
    }

    /// Imports a PKCS#8 private key (DER) that must be an `expected` key:
    /// ML-KEM in any of the three forms of RFC 9935, Section 6, or X-Wing.
    /// An expanded ML-KEM key is tested for pairwise consistency with
    /// randomness from the operating system. A key of another algorithm is
    /// refused before it is expanded.
    ///
    /// To accept whichever key-encapsulation algorithm the file carries,
    /// use [`DecapsulationKey::from_pkcs8_der_any_algorithm`].
    ///
    /// # Errors
    ///
    /// [`Error::UnexpectedAlgorithm`] for a key of another algorithm,
    /// [`Error::WrongAlgorithmKind`] for an ML-DSA key,
    /// [`Error::AlgorithmNotEnabled`] for an X-Wing key in a build without
    /// the `hybrid` feature, [`Error::InvalidEncoding`],
    /// [`Error::UnsupportedEncoding`], [`Error::InvalidLength`],
    /// [`Error::InvalidPrivateKey`], [`Error::InconsistentPrivateKey`],
    /// [`Error::RandomSource`].
    pub fn from_pkcs8_der(expected: KemAlgorithm, der: &[u8]) -> Result<Self, Error> {
        Self::import_pkcs8(Some(expected), der)
    }

    /// Imports a PKCS#8 private key (DER) of any key-encapsulation
    /// algorithm; the algorithm comes from the key. Check
    /// [`DecapsulationKey::algorithm`] against your allow-list, or use
    /// [`DecapsulationKey::from_pkcs8_der`].
    ///
    /// # Errors
    ///
    /// As [`DecapsulationKey::from_pkcs8_der`], except
    /// [`Error::UnexpectedAlgorithm`].
    pub fn from_pkcs8_der_any_algorithm(der: &[u8]) -> Result<Self, Error> {
        Self::import_pkcs8(None, der)
    }

    fn import_pkcs8(expected: Option<KemAlgorithm>, der: &[u8]) -> Result<Self, Error> {
        let key = decode_pkcs8(der)?;
        let algorithm = match key.algorithm {
            KeyAlgorithm::Kem(algorithm) => algorithm,
            KeyAlgorithm::Signature(other) => {
                return Err(Error::WrongAlgorithmKind {
                    algorithm: other.name(),
                    expected: "key-encapsulation",
                });
            }
        };
        check_expected(expected, algorithm, KemAlgorithm::name)?;
        let decapsulation_key = match algorithm.expanded_decapsulation_key_len() {
            Some(expanded_len) => {
                match decode_choice(key.private_key, latticegate_mlkem::SEED_LEN, expanded_len)? {
                    PrivateKeyChoice::Seed(seed) => Self::from_seed(algorithm, seed)?,
                    PrivateKeyChoice::Expanded(expanded) => {
                        Self::from_expanded_bytes(algorithm, expanded)?
                    }
                    PrivateKeyChoice::Both { seed, expanded } => {
                        let decapsulation_key = Self::from_seed(algorithm, seed)?;
                        let derived = decapsulation_key
                            .to_expanded_bytes()
                            .ok_or(Error::InvalidPrivateKey)?;
                        if !ct_eq(derived.as_bytes(), expanded) {
                            return Err(Error::InconsistentPrivateKey);
                        }
                        decapsulation_key
                    }
                }
            }
            None => {
                // X-Wing, Section 5.8.2: raw key; "The publicKey component
                // MUST be absent."
                if key.public_key.is_some() {
                    return Err(Error::InvalidEncoding {
                        reason: "PKCS#8: an X-Wing private key must not carry a publicKey field",
                    });
                }
                Self::from_seed(algorithm, key.private_key)?
            }
        };
        check_public_key(
            key.public_key,
            &decapsulation_key.encapsulation_key().to_bytes(),
        )?;
        Ok(decapsulation_key)
    }

    /// Imports a PEM-encoded PKCS#8 private key (`PRIVATE KEY`) that must
    /// be an `expected` key; see [`DecapsulationKey::from_pkcs8_der`].
    ///
    /// # Errors
    ///
    /// As [`DecapsulationKey::from_pkcs8_der`], and
    /// [`Error::InvalidEncoding`] or [`Error::UnsupportedEncoding`] for
    /// malformed or encrypted PEM.
    pub fn from_pkcs8_pem(expected: KemAlgorithm, pem: &str) -> Result<Self, Error> {
        Self::import_pkcs8(
            Some(expected),
            pem::decode(pem, pem::PRIVATE_KEY)?.as_bytes(),
        )
    }

    /// Imports a PEM-encoded PKCS#8 private key of any key-encapsulation
    /// algorithm; see [`DecapsulationKey::from_pkcs8_der_any_algorithm`].
    ///
    /// # Errors
    ///
    /// As [`DecapsulationKey::from_pkcs8_pem`], except
    /// [`Error::UnexpectedAlgorithm`].
    pub fn from_pkcs8_pem_any_algorithm(pem: &str) -> Result<Self, Error> {
        Self::import_pkcs8(None, pem::decode(pem, pem::PRIVATE_KEY)?.as_bytes())
    }
}

impl EncapsulationKey {
    /// Exports the public key as a SubjectPublicKeyInfo in DER (RFC 9935,
    /// Section 4; X-Wing draft Section 5.8.1).
    ///
    /// # Errors
    ///
    /// [`Error::NoEncoding`] for X25519MLKEM768, which has no PKIX form.
    pub fn to_public_key_der(&self) -> Result<Vec<u8>, Error> {
        encode_spki(KeyAlgorithm::Kem(self.algorithm()), &self.to_bytes())
    }

    /// Exports the public key as PEM (`-----BEGIN PUBLIC KEY-----`).
    ///
    /// # Errors
    ///
    /// As [`EncapsulationKey::to_public_key_der`].
    pub fn to_public_key_pem(&self) -> Result<String, Error> {
        let der = self.to_public_key_der()?;
        Ok(pem::encode(pem::PUBLIC_KEY, &der).as_str().to_owned())
    }

    /// Imports a SubjectPublicKeyInfo (DER) that must be an `expected` key,
    /// validating it as [`EncapsulationKey::from_bytes`] does. A key of
    /// another algorithm is refused.
    ///
    /// To accept whichever key-encapsulation algorithm the file carries,
    /// use [`EncapsulationKey::from_public_key_der_any_algorithm`].
    ///
    /// # Errors
    ///
    /// [`Error::UnexpectedAlgorithm`] for a key of another algorithm,
    /// [`Error::WrongAlgorithmKind`] for an ML-DSA key,
    /// [`Error::AlgorithmNotEnabled`] for an X-Wing key in a build without
    /// the `hybrid` feature, [`Error::InvalidEncoding`],
    /// [`Error::UnsupportedEncoding`], [`Error::InvalidLength`],
    /// [`Error::InvalidEncapsulationKey`].
    pub fn from_public_key_der(expected: KemAlgorithm, der: &[u8]) -> Result<Self, Error> {
        Self::import_spki(Some(expected), der)
    }

    /// Imports a SubjectPublicKeyInfo (DER) of any key-encapsulation
    /// algorithm; the algorithm comes from the key. Check
    /// [`EncapsulationKey::algorithm`] against your allow-list, or use
    /// [`EncapsulationKey::from_public_key_der`].
    ///
    /// # Errors
    ///
    /// As [`EncapsulationKey::from_public_key_der`], except
    /// [`Error::UnexpectedAlgorithm`].
    pub fn from_public_key_der_any_algorithm(der: &[u8]) -> Result<Self, Error> {
        Self::import_spki(None, der)
    }

    fn import_spki(expected: Option<KemAlgorithm>, der: &[u8]) -> Result<Self, Error> {
        match decode_spki(der)? {
            (KeyAlgorithm::Kem(algorithm), bytes) => {
                check_expected(expected, algorithm, KemAlgorithm::name)?;
                Self::from_bytes(algorithm, bytes)
            }
            (KeyAlgorithm::Signature(other), _) => Err(Error::WrongAlgorithmKind {
                algorithm: other.name(),
                expected: "key-encapsulation",
            }),
        }
    }

    /// Imports a PEM-encoded SubjectPublicKeyInfo (`PUBLIC KEY`) that must
    /// be an `expected` key; see [`EncapsulationKey::from_public_key_der`].
    ///
    /// # Errors
    ///
    /// As [`EncapsulationKey::from_public_key_der`], and
    /// [`Error::InvalidEncoding`] for malformed PEM.
    pub fn from_public_key_pem(expected: KemAlgorithm, pem: &str) -> Result<Self, Error> {
        Self::import_spki(
            Some(expected),
            pem::decode(pem, pem::PUBLIC_KEY)?.as_bytes(),
        )
    }

    /// Imports a PEM-encoded SubjectPublicKeyInfo of any key-encapsulation
    /// algorithm; see [`EncapsulationKey::from_public_key_der_any_algorithm`].
    ///
    /// # Errors
    ///
    /// As [`EncapsulationKey::from_public_key_pem`], except
    /// [`Error::UnexpectedAlgorithm`].
    pub fn from_public_key_pem_any_algorithm(pem: &str) -> Result<Self, Error> {
        Self::import_spki(None, pem::decode(pem, pem::PUBLIC_KEY)?.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The DER prefixes of the RFC appendix examples (report 08, Section
    /// 4.2, decoded from RFC 9935 and RFC 9881 Appendix C).
    #[test]
    fn seed_form_prefixes_match_the_rfcs() {
        let seed = [0u8; 32];
        let der = encode_pkcs8(
            KeyAlgorithm::Signature(SignatureAlgorithm::MlDsa65),
            seed_choice(&seed).as_bytes(),
        )
        .unwrap();
        assert_eq!(der.len(), 54);
        assert_eq!(
            &der.as_bytes()[..22],
            &[
                0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
                0x03, 0x04, 0x03, 0x12, 0x04, 0x22, 0x80, 0x20
            ]
        );
        let seed = [0u8; 64];
        let der = encode_pkcs8(
            KeyAlgorithm::Kem(KemAlgorithm::MlKem768),
            seed_choice(&seed).as_bytes(),
        )
        .unwrap();
        assert_eq!(der.len(), 86);
        assert_eq!(
            &der.as_bytes()[..22],
            &[
                0x30, 0x54, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
                0x03, 0x04, 0x04, 0x02, 0x04, 0x42, 0x80, 0x40
            ]
        );
    }

    /// RFC 9909, Section 3: the six SHAKE identifiers are
    /// 2.16.840.1.101.3.4.3.26 to .31, in the order 128s, 128f, 192s, 192f,
    /// 256s, 256f.
    #[test]
    fn slh_dsa_object_identifiers_follow_rfc_9909() {
        for (index, oid) in SLH_DSA_OIDS.iter().enumerate() {
            assert_eq!(oid[..8], NIST_SIG_ARC);
            assert_eq!(usize::from(oid[8]), 26 + index);
        }
        #[cfg(feature = "slh-dsa")]
        for (index, algorithm) in SLH_DSA_ALGORITHMS.iter().enumerate() {
            assert_eq!(algorithm.name(), crate::sig::SLH_DSA_NAMES[index]);
            assert_eq!(
                oid_of(KeyAlgorithm::Signature(*algorithm)).unwrap(),
                SLH_DSA_OIDS[index]
            );
        }
    }

    /// RFC 9881 Erratum 8699: the ML-DSA-87 public key is 2592 bytes, not
    /// the 2602 of the published ASN.1 module.
    #[test]
    fn erratum_8699_ml_dsa_87_public_key_is_2592_bytes() {
        assert_eq!(SignatureAlgorithm::MlDsa87.verifying_key_len(), 2592);
        let spki = encode_spki(
            KeyAlgorithm::Signature(SignatureAlgorithm::MlDsa87),
            &[0u8; 2602],
        )
        .unwrap();
        assert!(matches!(
            VerifyingKey::from_public_key_der(SignatureAlgorithm::MlDsa87, &spki),
            Err(Error::InvalidLength {
                expected: 2592,
                actual: 2602,
                ..
            })
        ));
    }
}
