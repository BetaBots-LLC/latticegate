//! The algorithm names `scan` reports, and the ones it recognises and
//! deliberately leaves out (decision record 0020, "What a finding is").
//!
//! A name is reported only if it is written exactly as its standard writes
//! it (JOSE `alg` values are case-sensitive, RFC 7515, Section 4.1.1) and it
//! names a quantum-vulnerable public-key algorithm: an RSA or
//! elliptic-curve signature (JWS) or key management algorithm (JWE).
//! Post-quantum and hybrid names (ML-DSA-65, the composite ML-DSA names),
//! symmetric ones (HS256, A128KW, dir) and `none` are not findings.

/// What an algorithm does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// A digital signature (JWS `alg`, a TLS signature scheme).
    Signature,
    /// Key establishment (JWE key management, a TLS group).
    KeyEstablishment,
}

impl Purpose {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Signature => "signature",
            Self::KeyEstablishment => "key-establishment",
        }
    }
}

/// A classical algorithm name the code scan reports.
#[derive(Debug)]
pub(crate) struct Classical {
    /// The name as JOSE writes it.
    pub(crate) name: &'static str,
    pub(crate) purpose: Purpose,
    /// The name of the latticegate-policy registry entry it is judged as,
    /// if there is one (`EdDSA` is judged as `Ed25519`: RFC 9864 deprecates
    /// it in favour of the fully specified names, and every built-in profile
    /// treats Ed25519 and Ed448 alike).
    pub(crate) judged_as: Option<&'static str>,
    /// The CycloneDX 1.7 `algorithmFamily` (cryptography-defs.schema.json).
    pub(crate) family: &'static str,
    /// The CycloneDX 1.7 `ellipticCurve`, for elliptic-curve algorithms.
    pub(crate) curve: Option<&'static str>,
    /// The hash, as a CycloneDX `parameterSetIdentifier`, where the name fixes one.
    pub(crate) parameter_set: Option<&'static str>,
    /// The X.509 signature algorithm OID, where one exists.
    pub(crate) oid: Option<&'static str>,
}

const fn sig(
    name: &'static str,
    family: &'static str,
    curve: Option<&'static str>,
    parameter_set: Option<&'static str>,
    oid: Option<&'static str>,
) -> Classical {
    Classical {
        name,
        purpose: Purpose::Signature,
        judged_as: Some(name),
        family,
        curve,
        parameter_set,
        oid,
    }
}

const fn jwe(name: &'static str, family: &'static str) -> Classical {
    Classical {
        name,
        purpose: Purpose::KeyEstablishment,
        judged_as: None,
        family,
        curve: None,
        parameter_set: None,
        oid: None,
    }
}

/// Every classical JOSE `alg` value the code scan reports: RFC 7518
/// Sections 3 and 4, RFC 8037, RFC 8812 (ES256K) and RFC 9864.
pub(crate) static CLASSICAL: &[Classical] = &[
    sig(
        "RS256",
        "RSASSA-PKCS1",
        None,
        Some("SHA-256"),
        Some("1.2.840.113549.1.1.11"),
    ),
    sig(
        "RS384",
        "RSASSA-PKCS1",
        None,
        Some("SHA-384"),
        Some("1.2.840.113549.1.1.12"),
    ),
    sig(
        "RS512",
        "RSASSA-PKCS1",
        None,
        Some("SHA-512"),
        Some("1.2.840.113549.1.1.13"),
    ),
    sig(
        "PS256",
        "RSASSA-PSS",
        None,
        Some("SHA-256"),
        Some("1.2.840.113549.1.1.10"),
    ),
    sig(
        "PS384",
        "RSASSA-PSS",
        None,
        Some("SHA-384"),
        Some("1.2.840.113549.1.1.10"),
    ),
    sig(
        "PS512",
        "RSASSA-PSS",
        None,
        Some("SHA-512"),
        Some("1.2.840.113549.1.1.10"),
    ),
    sig(
        "ES256",
        "ECDSA",
        Some("nist/P-256"),
        Some("SHA-256"),
        Some("1.2.840.10045.4.3.2"),
    ),
    sig(
        "ES384",
        "ECDSA",
        Some("nist/P-384"),
        Some("SHA-384"),
        Some("1.2.840.10045.4.3.3"),
    ),
    sig(
        "ES512",
        "ECDSA",
        Some("nist/P-521"),
        Some("SHA-512"),
        Some("1.2.840.10045.4.3.4"),
    ),
    Classical {
        name: "ES256K",
        purpose: Purpose::Signature,
        judged_as: None,
        family: "ECDSA",
        curve: Some("secg/secp256k1"),
        parameter_set: Some("SHA-256"),
        oid: Some("1.2.840.10045.4.3.2"),
    },
    Classical {
        name: "EdDSA",
        purpose: Purpose::Signature,
        judged_as: Some("Ed25519"),
        family: "EdDSA",
        curve: None,
        parameter_set: None,
        oid: None,
    },
    sig(
        "Ed25519",
        "EdDSA",
        Some("other/Ed25519"),
        None,
        Some("1.3.101.112"),
    ),
    sig(
        "Ed448",
        "EdDSA",
        Some("other/Ed448"),
        None,
        Some("1.3.101.113"),
    ),
    jwe("RSA1_5", "RSAES-PKCS1"),
    jwe("RSA-OAEP", "RSAES-OAEP"),
    jwe("RSA-OAEP-256", "RSAES-OAEP"),
    jwe("RSA-OAEP-384", "RSAES-OAEP"),
    jwe("RSA-OAEP-512", "RSAES-OAEP"),
    jwe("ECDH-ES", "ECDH"),
    jwe("ECDH-ES+A128KW", "ECDH"),
    jwe("ECDH-ES+A192KW", "ECDH"),
    jwe("ECDH-ES+A256KW", "ECDH"),
];

/// The classical algorithm `name` is, exactly as written; `None` for every
/// other string (post-quantum, hybrid and symmetric names included).
pub(crate) fn classical(name: &str) -> Option<&'static Classical> {
    CLASSICAL.iter().find(|a| a.name == name)
}

/// A key type that a JWK without an `alg` member states: `kty` (and `crv`).
/// Returns the label the report shows, the CycloneDX family and curve.
pub(crate) fn jwk_key_type(
    kty: &str,
    crv: Option<&str>,
) -> Option<(&'static str, &'static str, Option<&'static str>)> {
    Some(match (kty, crv) {
        ("RSA", _) => ("RSA key", "RSASSA-PKCS1", None),
        ("EC", Some("P-256")) => ("EC P-256 key", "ECDSA", Some("nist/P-256")),
        ("EC", Some("P-384")) => ("EC P-384 key", "ECDSA", Some("nist/P-384")),
        ("EC", Some("P-521")) => ("EC P-521 key", "ECDSA", Some("nist/P-521")),
        ("EC", Some("secp256k1")) => ("EC secp256k1 key", "ECDSA", Some("secg/secp256k1")),
        ("EC", _) => ("EC key", "ECDSA", None),
        ("OKP", Some("Ed25519")) => ("OKP Ed25519 key", "EdDSA", Some("other/Ed25519")),
        ("OKP", Some("Ed448")) => ("OKP Ed448 key", "EdDSA", Some("other/Ed448")),
        ("OKP", Some("X25519")) => ("OKP X25519 key", "ECDH", Some("other/Curve25519")),
        ("OKP", Some("X448")) => ("OKP X448 key", "ECDH", Some("other/Curve448")),
        ("OKP", _) => ("OKP key", "EdDSA", None),
        // AKP (ML-DSA, RFC 9964), oct (symmetric) and anything else: not
        // classical public-key material.
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_exact_and_judged_names_are_in_the_registry() {
        assert!(classical("RS256").is_some());
        assert!(classical("rs256").is_none());
        assert!(classical("ML-DSA-65").is_none());
        assert!(classical("ML-DSA-65-ES256").is_none());
        assert!(classical("HS256").is_none());
        assert!(classical("none").is_none());
        for a in CLASSICAL {
            if let Some(name) = a.judged_as {
                let entry = latticegate_policy::lookup(name).expect(name);
                assert_eq!(entry.quantum, latticegate_policy::QuantumStatus::Vulnerable);
            }
        }
    }
}
