//! SLH-DSA (FIPS 205) through the run-time API: the six SHAKE parameter
//! sets with the `slh-dsa` feature, their RFC 9909 key encodings (checked
//! against the example keys of RFC 9909, Appendix C, which use a SHA-2 set),
//! agreement with the typed primitive, confusion with ML-DSA refused in both
//! directions, and what a build without the feature says.

#![allow(missing_docs)]

mod common;

#[cfg(not(all(feature = "slh-dsa", feature = "aws-lc")))]
use latticegate::Error;
use latticegate::{SignatureAlgorithm, SigningKey, VerifyingKey};

// ---- Hand-built DER ---------------------------------------------------------

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = contents.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap());
    } else if len < 0x100 {
        out.extend([0x81, u8::try_from(len).unwrap()]);
    } else {
        out.extend([
            0x82,
            u8::try_from(len >> 8).unwrap(),
            u8::try_from(len & 0xff).unwrap(),
        ]);
    }
    out.extend_from_slice(contents);
    out
}

/// id-slh-dsa-shake-128s … -256f: 2.16.840.1.101.3.4.3.26 to .31.
fn slh_oid(last: u8) -> Vec<u8> {
    vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last]
}

fn pkcs8(version: u8, oid: &[u8], private_key: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut contents = tlv(0x02, &[version]);
    contents.extend(tlv(0x30, &tlv(0x06, oid)));
    contents.extend(tlv(0x04, private_key));
    contents.extend_from_slice(extra);
    tlv(0x30, &contents)
}

fn spki(oid: &[u8], public_key: &[u8]) -> Vec<u8> {
    let mut bits = vec![0];
    bits.extend_from_slice(public_key);
    let mut contents = tlv(0x30, &tlv(0x06, oid));
    contents.extend(tlv(0x03, &bits));
    tlv(0x30, &contents)
}

/// A build without the feature knows the names and object identifiers and
/// says which feature they need.
#[cfg(not(feature = "slh-dsa"))]
#[test]
fn without_the_feature_slh_dsa_names_and_keys_name_the_feature() {
    let not_enabled = |error: Error| {
        assert!(
            matches!(
                error,
                Error::AlgorithmNotEnabled {
                    feature: "slh-dsa",
                    ..
                }
            ),
            "{error:?}"
        );
        assert!(error.to_string().contains("\"slh-dsa\""), "{error}");
    };
    for name in [
        "SLH-DSA-SHAKE-128s",
        "SLH-DSA-SHAKE-128f",
        "SLH-DSA-SHAKE-192s",
        "SLH-DSA-SHAKE-192f",
        "SLH-DSA-SHAKE-256s",
        "SLH-DSA-SHAKE-256f",
    ] {
        not_enabled(SignatureAlgorithm::from_name(name).unwrap_err());
        assert!(matches!(
            latticegate::KemAlgorithm::from_name(name),
            Err(Error::WrongAlgorithmKind { .. })
        ));
    }
    assert_eq!(SignatureAlgorithm::ALL.len(), 3);
    for last in 26..=31 {
        let oid = slh_oid(last);
        not_enabled(
            VerifyingKey::from_public_key_der_any_algorithm(&spki(&oid, &[0; 32])).unwrap_err(),
        );
        not_enabled(
            SigningKey::from_pkcs8_der_any_algorithm(&pkcs8(0, &oid, &[0; 64], &[])).unwrap_err(),
        );
    }
}

/// With the `aws-lc` backend, which has no SLH-DSA, the names parse but
/// every key is refused (decision record 0016): nothing falls back to the
/// first-party implementation.
#[cfg(all(feature = "slh-dsa", feature = "aws-lc"))]
#[test]
fn with_the_aws_lc_backend_slh_dsa_is_refused() {
    let backend = latticegate::backend::active();
    assert!(!backend.slh_dsa_built_in());
    assert!(
        backend
            .signature_algorithms()
            .iter()
            .all(|a| !a.is_slh_dsa())
    );
    for (index, last) in (26..=31).enumerate() {
        let algorithm = SignatureAlgorithm::ALL[3 + index];
        assert!(algorithm.is_slh_dsa());
        assert_eq!(
            SignatureAlgorithm::from_name(algorithm.name()),
            Ok(algorithm)
        );
        common::assert_refused(SigningKey::generate(algorithm));
        common::assert_refused(SigningKey::generate_with_rng(
            algorithm,
            &mut common::Failing,
        ));
        common::assert_refused(SigningKey::from_seed(
            algorithm,
            &vec![0; algorithm.seed_len()],
        ));
        common::assert_refused(SigningKey::from_expanded_bytes(
            algorithm,
            &vec![0; algorithm.expanded_signing_key_len()],
        ));
        common::assert_refused(VerifyingKey::from_bytes(
            algorithm,
            &vec![0; algorithm.verifying_key_len()],
        ));
        let oid = slh_oid(last);
        let public = vec![0; algorithm.verifying_key_len()];
        common::assert_refused(VerifyingKey::from_public_key_der_any_algorithm(&spki(
            &oid, &public,
        )));
        let private = vec![0; algorithm.expanded_signing_key_len()];
        common::assert_refused(SigningKey::from_pkcs8_der_any_algorithm(&pkcs8(
            0,
            &oid,
            &private,
            &[],
        )));
    }
    // The example keys of OpenSSL (tests/data/openssl) are refused too.
    let pem = common::data("openssl/slh-dsa-shake-128f-private-key.pem");
    common::assert_refused(SigningKey::from_pkcs8_pem_any_algorithm(&pem));
}

#[cfg(all(feature = "slh-dsa", not(feature = "aws-lc")))]
mod with_the_feature {
    use super::*;
    use common::{Scripted, data, pem_to_der};
    use latticegate::PreHash;
    use latticegate_slhdsa::{shake128f, shake128s, shake192f, shake192s, shake256f, shake256s};

    const SLH: [SignatureAlgorithm; 6] = [
        SignatureAlgorithm::SlhDsaShake128s,
        SignatureAlgorithm::SlhDsaShake128f,
        SignatureAlgorithm::SlhDsaShake192s,
        SignatureAlgorithm::SlhDsaShake192f,
        SignatureAlgorithm::SlhDsaShake256s,
        SignatureAlgorithm::SlhDsaShake256f,
    ];

    fn seed(algorithm: SignatureAlgorithm, byte: u8) -> Vec<u8> {
        (0..algorithm.seed_len())
            .map(|i| u8::try_from(i).unwrap().wrapping_mul(29) ^ byte)
            .collect()
    }

    #[test]
    fn parameters_match_fips_205_table_2() {
        // (name, n, category, public key, signature, PKCS#8 DER length)
        let expected = [
            ("SLH-DSA-SHAKE-128s", 16, 1, 32, 7_856, 84),
            ("SLH-DSA-SHAKE-128f", 16, 1, 32, 17_088, 84),
            ("SLH-DSA-SHAKE-192s", 24, 3, 48, 16_224, 116),
            ("SLH-DSA-SHAKE-192f", 24, 3, 48, 35_664, 116),
            ("SLH-DSA-SHAKE-256s", 32, 5, 64, 29_792, 150),
            ("SLH-DSA-SHAKE-256f", 32, 5, 64, 49_856, 150),
        ];
        assert_eq!(&SignatureAlgorithm::ALL[3..], SLH);
        for (algorithm, (name, n, category, public, signature, pkcs8_len)) in
            SLH.iter().zip(expected)
        {
            assert_eq!(algorithm.name(), name);
            assert_eq!(algorithm.to_string(), name);
            assert_eq!(SignatureAlgorithm::from_name(name).unwrap(), *algorithm);
            assert_eq!(name.parse::<SignatureAlgorithm>().unwrap(), *algorithm);
            assert_eq!(algorithm.seed_len(), 3 * n);
            assert_eq!(algorithm.expanded_signing_key_len(), 4 * n);
            assert_eq!(algorithm.security_category(), category);
            assert_eq!(algorithm.verifying_key_len(), public);
            assert_eq!(algorithm.signature_len(), signature);
            assert_eq!(usize::from(algorithm.lambda()), 8 * n);
            assert_eq!(algorithm.specification(), "FIPS 205");
            assert!(algorithm.is_slh_dsa());
            assert_eq!(algorithm.is_slow_signer(), name.ends_with('s'));
            let key = SigningKey::from_seed(*algorithm, &seed(*algorithm, 1)).unwrap();
            assert_eq!(key.to_pkcs8_der().unwrap().len(), pkcs8_len);
        }
        for algorithm in &SignatureAlgorithm::ALL[..3] {
            assert!(!algorithm.is_slh_dsa());
            assert!(!algorithm.is_slow_signer());
        }
        assert_eq!(SignatureAlgorithm::default(), SignatureAlgorithm::MlDsa65);
        // Names are exact; a near miss gets a suggestion, the SHA-2 sets are
        // unknown.
        match SignatureAlgorithm::from_name("slh-dsa-shake-128s") {
            Err(Error::UnknownAlgorithm { did_you_mean, .. }) => {
                assert_eq!(did_you_mean, Some("SLH-DSA-SHAKE-128s"));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            SignatureAlgorithm::from_name("SLH-DSA-SHA2-128s"),
            Err(Error::UnknownAlgorithm { .. })
        ));
    }

    #[test]
    fn every_set_round_trips_through_every_encoding() {
        for algorithm in SLH {
            let key = SigningKey::generate(algorithm).unwrap();
            assert_eq!(key.algorithm(), algorithm);
            let signature = key.sign(b"release.tar.gz", b"ctx").unwrap();
            assert_eq!(signature.len(), algorithm.signature_len());
            let public = key.verifying_key();
            public
                .verify(b"release.tar.gz", b"ctx", &signature)
                .unwrap();
            assert_eq!(
                public.verify(b"release.tar.gz", b"", &signature),
                Err(Error::InvalidSignature)
            );
            assert_eq!(
                public.verify(b"release.tar.gx", b"ctx", &signature),
                Err(Error::InvalidSignature)
            );

            // Seed: 3n bytes, and the key it gives is the same key.
            let seed = key.to_seed().unwrap();
            assert_eq!(seed.len(), algorithm.seed_len());
            let restored = SigningKey::from_seed(algorithm, seed.as_bytes()).unwrap();
            assert_eq!(restored.verifying_key(), public);

            // PKCS#8 (RFC 9909): DER and PEM, with and without the expected
            // algorithm; the 4n-byte key begins with the seed.
            let der = key.to_pkcs8_der().unwrap();
            let raw = &der.as_bytes()[der.len() - algorithm.expanded_signing_key_len()..];
            assert_eq!(&raw[..algorithm.seed_len()], seed.as_bytes());
            assert_eq!(&raw[algorithm.seed_len() / 3 * 2..], &public.to_bytes()[..]);
            let from_der = SigningKey::from_pkcs8_der(algorithm, der.as_bytes()).unwrap();
            assert_eq!(from_der.verifying_key(), public);
            let pem = key.to_pkcs8_pem().unwrap();
            assert!(pem.as_str().starts_with("-----BEGIN PRIVATE KEY-----\n"));
            let from_pem = SigningKey::from_pkcs8_pem_any_algorithm(pem.as_str()).unwrap();
            assert_eq!(from_pem.algorithm(), algorithm);
            assert_eq!(from_pem.to_seed().unwrap().as_bytes(), seed.as_bytes());
            assert_eq!(
                from_pem.to_pkcs8_der().unwrap().as_bytes(),
                der.as_bytes(),
                "export is deterministic"
            );

            // The expanded (4n-byte) form, imported directly.
            let expanded = SigningKey::from_expanded_bytes(algorithm, raw).unwrap();
            assert_eq!(expanded.verifying_key(), public);

            // SubjectPublicKeyInfo (RFC 9909, Section 5).
            let spki_der = public.to_public_key_der();
            assert_eq!(spki_der, spki(&oid_of(algorithm), &public.to_bytes()));
            assert_eq!(
                VerifyingKey::from_public_key_der(algorithm, &spki_der).unwrap(),
                public
            );
            let spki_pem = public.to_public_key_pem();
            let parsed = VerifyingKey::from_public_key_pem_any_algorithm(&spki_pem).unwrap();
            assert_eq!(parsed.algorithm(), algorithm);
            parsed
                .verify(b"release.tar.gz", b"ctx", &signature)
                .unwrap();
            assert_eq!(
                VerifyingKey::from_bytes(algorithm, &public.to_bytes()).unwrap(),
                public
            );
        }
    }

    fn oid_of(algorithm: SignatureAlgorithm) -> Vec<u8> {
        let index = SLH.iter().position(|a| *a == algorithm).unwrap();
        slh_oid(26 + u8::try_from(index).unwrap())
    }

    #[test]
    fn agrees_with_the_typed_primitive() {
        let addrnd = [0x5au8; 32];
        macro_rules! check {
            ($algorithm:expr, $module:ident) => {{
                let seed = seed($algorithm, 7);
                let typed = $module::SigningKey::from_seed(&seed[..].try_into().unwrap());
                let runtime = SigningKey::from_seed($algorithm, &seed).unwrap();
                assert_eq!(
                    runtime.verifying_key().to_bytes(),
                    typed.verifying_key().to_bytes().to_vec()
                );
                assert_eq!(
                    runtime.to_pkcs8_der().unwrap().as_bytes()
                        [runtime.to_pkcs8_der().unwrap().len() - $module::SIGNING_KEY_LEN..],
                    typed.to_expanded_bytes()[..]
                );
                let n = $module::SEED_LEN / 3;
                let typed_signature = typed
                    .sign(
                        &mut Scripted::new(&addrnd[..n]),
                        b"agreement",
                        b"latticegate",
                    )
                    .unwrap();
                let runtime_signature = runtime
                    .sign_with_rng(
                        &mut Scripted::new(&addrnd[..n]),
                        b"agreement",
                        b"latticegate",
                    )
                    .unwrap();
                assert_eq!(runtime_signature, typed_signature.to_vec());
                typed
                    .verifying_key()
                    .verify(b"agreement", b"latticegate", &runtime_signature)
                    .unwrap();

                // HashSLH-DSA with SHAKE256 (adequate for every set).
                let digest = [0x11u8; 64];
                let typed_prehashed = typed
                    .sign_prehashed(
                        &mut Scripted::new(&addrnd[..n]),
                        latticegate_slhdsa::PreHash::Shake256,
                        &digest,
                        b"",
                    )
                    .unwrap();
                let runtime_prehashed = runtime
                    .sign_prehashed_with_rng(
                        &mut Scripted::new(&addrnd[..n]),
                        PreHash::Shake256,
                        &digest,
                        b"",
                    )
                    .unwrap();
                assert_eq!(runtime_prehashed, typed_prehashed.to_vec());
                runtime
                    .verifying_key()
                    .verify_prehashed(PreHash::Shake256, &digest, b"", &runtime_prehashed)
                    .unwrap();
            }};
        }
        // The fast sets only: the "s" sets run through the same code, and
        // `every_set_round_trips_through_every_encoding` signs with them.
        check!(SignatureAlgorithm::SlhDsaShake128f, shake128f);
        check!(SignatureAlgorithm::SlhDsaShake192f, shake192f);
        check!(SignatureAlgorithm::SlhDsaShake256f, shake256f);
        // Key derivation for the "s" sets.
        for (algorithm, public) in [
            (
                SignatureAlgorithm::SlhDsaShake128s,
                shake128s::SigningKey::from_seed(
                    &seed(SignatureAlgorithm::SlhDsaShake128s, 7)[..]
                        .try_into()
                        .unwrap(),
                )
                .verifying_key()
                .to_bytes()
                .to_vec(),
            ),
            (
                SignatureAlgorithm::SlhDsaShake192s,
                shake192s::SigningKey::from_seed(
                    &seed(SignatureAlgorithm::SlhDsaShake192s, 7)[..]
                        .try_into()
                        .unwrap(),
                )
                .verifying_key()
                .to_bytes()
                .to_vec(),
            ),
            (
                SignatureAlgorithm::SlhDsaShake256s,
                shake256s::SigningKey::from_seed(
                    &seed(SignatureAlgorithm::SlhDsaShake256s, 7)[..]
                        .try_into()
                        .unwrap(),
                )
                .verifying_key()
                .to_bytes()
                .to_vec(),
            ),
        ] {
            let runtime = SigningKey::from_seed(algorithm, &seed(algorithm, 7)).unwrap();
            assert_eq!(runtime.verifying_key().to_bytes(), public);
        }
    }

    /// RFC 9909, Appendix C: both example keys are id-slh-dsa-sha2-128s,
    /// a SHA-2 set this crate does not implement. They are refused with a
    /// message that says so. With the object identifier changed to
    /// id-slh-dsa-shake-128s, the public key decodes to the same 32 bytes
    /// and re-encodes byte for byte, the private key parses as RFC 9909,
    /// Section 7 lays it out (64 raw bytes in the privateKey OCTET STRING),
    /// and the key check refuses it, since its PK.root was computed with
    /// SHA-2; and a SHAKE-128s key exported here has exactly the example's
    /// DER layout.
    #[test]
    fn rfc_9909_appendix_c_examples() {
        let public_der = pem_to_der(&data("rfc9909/rfc9909-C_1-1-public-key.pem"));
        let private_der = pem_to_der(&data("rfc9909/rfc9909-C_2-1-private-key.pem"));
        assert_eq!(public_der.len(), 50);
        assert_eq!(private_der.len(), 84);
        for result in [
            VerifyingKey::from_public_key_der_any_algorithm(&public_der).map(|_| ()),
            SigningKey::from_pkcs8_der_any_algorithm(&private_der).map(|_| ()),
        ] {
            let error = result.unwrap_err();
            assert!(
                matches!(error, Error::UnsupportedEncoding { reason } if reason.contains("SHA-2")),
                "{error:?}"
            );
        }

        // The object identifier is the last octet before the key material.
        let swap = |der: &[u8], at: usize| {
            let mut der = der.to_vec();
            assert_eq!(der[at], 20, "id-slh-dsa-sha2-128s");
            der[at] = 26;
            der
        };
        let shake_public = swap(&public_der, 14);
        let key =
            VerifyingKey::from_public_key_der(SignatureAlgorithm::SlhDsaShake128s, &shake_public)
                .unwrap();
        assert_eq!(key.to_bytes(), public_der[18..].to_vec());
        assert_eq!(key.to_public_key_der(), shake_public);

        let shake_private = swap(&private_der, 17);
        assert_eq!(
            SigningKey::from_pkcs8_der(SignatureAlgorithm::SlhDsaShake128s, &shake_private)
                .unwrap_err(),
            Error::InvalidPrivateKey
        );

        let ours = SigningKey::from_seed(
            SignatureAlgorithm::SlhDsaShake128s,
            &seed(SignatureAlgorithm::SlhDsaShake128s, 3),
        )
        .unwrap()
        .to_pkcs8_der()
        .unwrap();
        assert_eq!(ours.len(), shake_private.len());
        assert_eq!(ours.as_bytes()[..20], shake_private[..20]);
        let ours_public = SigningKey::from_seed(
            SignatureAlgorithm::SlhDsaShake128s,
            &seed(SignatureAlgorithm::SlhDsaShake128s, 3),
        )
        .unwrap()
        .verifying_key()
        .to_public_key_der();
        assert_eq!(ours_public[..18], shake_public[..18]);
    }

    /// Keys and signatures made by OpenSSL 3.5.9 (through Node.js 26.13.0;
    /// tests/data/README.md): latticegate imports them, its export is the
    /// same PEM byte for byte, and OpenSSL's signatures verify.
    #[test]
    fn openssl_keys_and_signatures() {
        for (algorithm, set) in SLH
            .iter()
            .zip(["128s", "128f", "192s", "192f", "256s", "256f"])
        {
            let private_pem = data(&format!("openssl/slh-dsa-shake-{set}-private-key.pem"));
            let public_pem = data(&format!("openssl/slh-dsa-shake-{set}-public-key.pem"));
            let key = SigningKey::from_pkcs8_pem(*algorithm, &private_pem).unwrap();
            assert_eq!(key.to_pkcs8_pem().unwrap().as_str(), private_pem, "{set}");
            let public = VerifyingKey::from_public_key_pem(*algorithm, &public_pem).unwrap();
            assert_eq!(public.to_public_key_pem(), public_pem, "{set}");
            assert_eq!(key.verifying_key(), public, "{set}");
            let path: std::path::PathBuf = [
                env!("CARGO_MANIFEST_DIR"),
                "tests",
                "data",
                "openssl",
                &format!("slh-dsa-shake-{set}-signature.bin"),
            ]
            .iter()
            .collect();
            let signature = std::fs::read(path).unwrap();
            public
                .verify(b"OpenSSL 3.5 test message", b"latticegate", &signature)
                .unwrap();
            assert_eq!(
                public.verify(b"OpenSSL 3.5 test message", b"", &signature),
                Err(Error::InvalidSignature)
            );
        }
    }

    #[test]
    fn private_key_checks() {
        let algorithm = SignatureAlgorithm::SlhDsaShake128f;
        let key = SigningKey::from_seed(algorithm, &seed(algorithm, 9)).unwrap();
        let public = key.verifying_key();
        let der = key.to_pkcs8_der().unwrap();
        let raw = der.as_bytes()[der.len() - 64..].to_vec();
        let oid = oid_of(algorithm);
        let import = |private_key: &[u8], extra: &[u8], version: u8| {
            SigningKey::from_pkcs8_der(algorithm, &pkcs8(version, &oid, private_key, extra))
        };
        assert!(import(&raw, &[], 0).is_ok());

        // Exactly 4n bytes: not the seed, not one byte more or less, and not
        // wrapped in a second OCTET STRING or in the ML-DSA seed CHOICE.
        for wrong in [
            raw[..48].to_vec(),
            raw[..63].to_vec(),
            [&raw[..], &[0]].concat(),
            tlv(0x04, &raw),
            tlv(0x80, &raw[..48]),
        ] {
            assert!(
                matches!(
                    import(&wrong, &[], 0),
                    Err(Error::InvalidLength { expected: 64, .. })
                ),
                "{} bytes",
                wrong.len()
            );
        }

        // The key check of FIPS 205, Section 3.1: SK.seed, PK.seed and
        // PK.root must agree. SK.prf cannot be checked: a key with another
        // SK.prf is accepted and signs validly (with another randomizer).
        for (byte, accepted) in [
            (0, false),
            (16, true),
            (32, false),
            (48, false),
            (63, false),
        ] {
            let mut tampered = raw.clone();
            tampered[byte] ^= 0x01;
            match import(&tampered, &[], 0) {
                Ok(imported) => {
                    assert!(accepted, "byte {byte} accepted");
                    let signature = imported.sign(b"m", b"").unwrap();
                    public.verify(b"m", b"", &signature).unwrap();
                }
                Err(error) => {
                    assert!(!accepted, "byte {byte}: {error:?}");
                    assert_eq!(error, Error::InvalidPrivateKey);
                }
            }
        }

        // A version 2 key with the public key: must match.
        let mut bits = vec![0];
        bits.extend(public.to_bytes());
        assert!(import(&raw, &tlv(0x81, &bits), 1).is_ok());
        bits[5] ^= 1;
        assert_eq!(
            import(&raw, &tlv(0x81, &bits), 1).unwrap_err(),
            Error::InconsistentPrivateKey
        );
        // Truncated DER, every length.
        for len in 0..der.len() {
            assert!(SigningKey::from_pkcs8_der_any_algorithm(&der.as_bytes()[..len]).is_err());
        }
        // Parameters present: refused.
        let mut contents = tlv(0x02, &[0]);
        contents.extend(tlv(0x30, &[tlv(0x06, &oid), vec![0x05, 0x00]].concat()));
        contents.extend(tlv(0x04, &raw));
        assert!(matches!(
            SigningKey::from_pkcs8_der(algorithm, &tlv(0x30, &contents)),
            Err(Error::InvalidEncoding { .. })
        ));
        // HashSLH-DSA identifiers (RFC 9909, Section 3) are not imported.
        let hash_oid = slh_oid(0x23);
        assert!(matches!(
            SigningKey::from_pkcs8_der_any_algorithm(&pkcs8(0, &hash_oid, &raw, &[])),
            Err(Error::UnsupportedEncoding { reason }) if reason.contains("HashSLH-DSA")
        ));
    }

    /// ML-DSA and SLH-DSA keys and signatures are never taken for one
    /// another, nor two SLH-DSA sets for each other.
    #[test]
    fn confusion_is_refused_in_both_directions() {
        let ml = SigningKey::from_seed(SignatureAlgorithm::MlDsa65, &[4u8; 32]).unwrap();
        let slh_algorithm = SignatureAlgorithm::SlhDsaShake128f;
        let slh = SigningKey::from_seed(slh_algorithm, &seed(slh_algorithm, 4)).unwrap();
        let ml_signature = ml.sign(b"m", b"").unwrap();
        let slh_signature = slh.sign(b"m", b"").unwrap();
        assert_eq!(
            ml.verifying_key().verify(b"m", b"", &slh_signature),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            slh.verifying_key().verify(b"m", b"", &ml_signature),
            Err(Error::InvalidSignature)
        );

        let unexpected = |result: Result<(), Error>| {
            assert!(
                matches!(result, Err(Error::UnexpectedAlgorithm { .. })),
                "{result:?}"
            );
        };
        let ml_pem = ml.to_pkcs8_pem().unwrap();
        let slh_pem = slh.to_pkcs8_pem().unwrap();
        unexpected(SigningKey::from_pkcs8_pem(slh_algorithm, ml_pem.as_str()).map(|_| ()));
        unexpected(
            SigningKey::from_pkcs8_pem(SignatureAlgorithm::MlDsa65, slh_pem.as_str()).map(|_| ()),
        );
        unexpected(
            SigningKey::from_pkcs8_pem(SignatureAlgorithm::SlhDsaShake128s, slh_pem.as_str())
                .map(|_| ()),
        );
        let ml_public = ml.verifying_key().to_public_key_pem();
        let slh_public = slh.verifying_key().to_public_key_pem();
        unexpected(VerifyingKey::from_public_key_pem(slh_algorithm, &ml_public).map(|_| ()));
        unexpected(
            VerifyingKey::from_public_key_pem(SignatureAlgorithm::MlDsa87, &slh_public).map(|_| ()),
        );
        // The raw bytes of one algorithm are the wrong length for the other.
        assert!(matches!(
            VerifyingKey::from_bytes(slh_algorithm, &ml.verifying_key().to_bytes()),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            SigningKey::from_seed(
                SignatureAlgorithm::MlDsa65,
                slh.to_seed().unwrap().as_bytes()
            ),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            SigningKey::from_seed(slh_algorithm, &[4u8; 32]),
            Err(Error::InvalidLength { .. })
        ));
        // A key relabelled as the other set of the same size (128f as 128s):
        // the private key fails the key check, the public key is a 128s key
        // and verifies nothing the 128f key signed.
        let relabel = |der: &[u8], from: u8, to: u8| {
            let mut der = der.to_vec();
            let at = der.iter().position(|&b| b == from).unwrap();
            der[at] = to;
            der
        };
        let private = slh.to_pkcs8_der().unwrap();
        assert_eq!(
            SigningKey::from_pkcs8_der_any_algorithm(&relabel(private.as_bytes(), 27, 26))
                .unwrap_err(),
            Error::InvalidPrivateKey
        );
        let public = VerifyingKey::from_public_key_der_any_algorithm(&relabel(
            &slh.verifying_key().to_public_key_der(),
            27,
            26,
        ))
        .unwrap();
        assert_eq!(public.algorithm(), SignatureAlgorithm::SlhDsaShake128s);
        assert!(public.verify(b"m", b"", &slh_signature).is_err());
    }

    #[test]
    fn ml_dsa_only_operations_and_prehash_strength() {
        let algorithm = SignatureAlgorithm::SlhDsaShake192f;
        let key = SigningKey::from_seed(algorithm, &seed(algorithm, 5)).unwrap();
        let public = key.verifying_key();
        let unsupported = |error: Error| {
            assert!(
                matches!(
                    error,
                    Error::OperationNotSupported {
                        algorithm: "SLH-DSA-SHAKE-192f",
                        ..
                    }
                ),
                "{error:?}"
            );
            assert!(
                error
                    .to_string()
                    .contains("sign and verify the message itself")
            );
        };
        unsupported(key.sign_mu(&[0u8; 64]).unwrap_err());
        unsupported(public.verify_mu(&[0u8; 64], &[0u8; 35_664]).unwrap_err());
        unsupported(public.mu_hasher(b"").map(|_| ()).unwrap_err());

        // FIPS 205, Section 10.2: 8n = 192 bits; SHA-256 is too weak.
        let error = key
            .sign_prehashed(PreHash::Sha2_256, &[0u8; 32], b"")
            .unwrap_err();
        assert_eq!(
            error,
            Error::WeakPreHash {
                algorithm: "SLH-DSA-SHAKE-192f",
                required_bits: 192
            }
        );
        assert!(
            error.to_string().contains("FIPS 205 Section 10.2"),
            "{error}"
        );
        assert!(
            public
                .verify_prehashed(PreHash::Sha2_256, &[0u8; 32], b"", &[0u8; 35_664])
                .is_err()
        );
        let digest = [0x22u8; 48];
        let signature = key
            .sign_prehashed(PreHash::Sha2_384, &digest, b"c")
            .unwrap();
        public
            .verify_prehashed(PreHash::Sha2_384, &digest, b"c", &signature)
            .unwrap();
        // A pre-hash signature is not a pure signature.
        assert!(public.verify(&digest, b"c", &signature).is_err());
        assert!(matches!(
            key.sign_prehashed(PreHash::Sha2_384, &digest[..47], b"c"),
            Err(Error::InvalidLength { .. })
        ));
        assert_eq!(
            key.sign(b"m", &[0u8; 256]).unwrap_err(),
            Error::ContextTooLong
        );
        assert_eq!(
            public.verify(b"m", &[0u8; 256], &signature),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn secret_types_do_not_print_key_material() {
        let algorithm = SignatureAlgorithm::SlhDsaShake128f;
        // SK.seed and SK.prf are 0xab; PK.seed, which is public, is 0x01.
        let seed = [[0xabu8; 32].as_slice(), &[0x01u8; 16]].concat();
        let key = SigningKey::from_seed(algorithm, &seed).unwrap();
        let shown = format!("{key:?}");
        assert_eq!(shown, "SigningKey { algorithm: SLH-DSA-SHAKE-128f, .. }");
        let public = format!("{:?}", key.verifying_key());
        assert!(public.starts_with("VerifyingKey { algorithm: SLH-DSA-SHAKE-128f, pk_seed: "));
        assert!(public.contains("pk_seed: 0101010101010101"), "{public}");
        assert!(!public.contains("abab"));
    }
}
