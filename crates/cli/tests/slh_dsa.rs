//! SLH-DSA (FIPS 205) in the command-line tool: with the `slh-dsa` feature,
//! keygen (PEM and hex), detached sign and verify, the refusal of every JOSE
//! path (JWK, JWT), `info`, `doctor` and `policy check`; without it, the
//! refusal that names the feature.

mod common;

use common::Dir;

#[cfg(not(feature = "slh-dsa"))]
#[test]
fn without_the_feature_slh_dsa_names_the_feature() {
    let dir = Dir::new();
    let run = dir.run(&[
        "--json",
        "keygen",
        "--alg",
        "SLH-DSA-SHAKE-128s",
        "--out",
        "k.pem",
    ]);
    run.expect(2);
    let json = run.json();
    assert_eq!(json["error"]["code"], "algorithm-not-enabled");
    assert!(
        json["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("--features slh-dsa"),
        "{json}"
    );
    let run = dir.run(&["info"]);
    run.expect(0);
    assert!(
        run.out()
            .contains("SLH-DSA:    not built in (the `slh-dsa` feature)")
    );
    assert!(!run.out().contains("SLH-DSA-SHAKE"));
    let json = dir.run(&["--json", "info"]).json();
    assert!(
        !json["features"]
            .as_array()
            .unwrap()
            .contains(&"slh-dsa".into())
    );
}

/// With the `aws-lc` backend, which has no SLH-DSA (decision record 0016),
/// the names are known and every SLH-DSA key is refused with
/// `not-supported-by-backend`; `info` says so.
#[cfg(all(feature = "slh-dsa", feature = "aws-lc"))]
#[test]
fn with_the_aws_lc_backend_slh_dsa_is_refused() {
    let dir = Dir::new();
    for alg in ["SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-256s"] {
        let run = dir.run(&["--json", "keygen", "--alg", alg, "--out", "k.pem"]);
        run.expect(2);
        assert_eq!(run.json()["error"]["code"], "not-supported-by-backend");
        assert!(!dir.path("k.pem").exists());
    }
    let info = dir.run(&["info"]);
    info.expect(0);
    assert!(
        info.out()
            .contains("SLH-DSA:    refused by the aws-lc backend")
    );
}

#[cfg(all(feature = "slh-dsa", not(feature = "aws-lc")))]
mod with_the_feature {
    use super::*;
    use latticegate::SignatureAlgorithm;

    const ALL: [&str; 6] = [
        "SLH-DSA-SHAKE-128s",
        "SLH-DSA-SHAKE-128f",
        "SLH-DSA-SHAKE-192s",
        "SLH-DSA-SHAKE-192f",
        "SLH-DSA-SHAKE-256s",
        "SLH-DSA-SHAKE-256f",
    ];

    fn signature_len(alg: &str) -> usize {
        SignatureAlgorithm::from_name(alg).unwrap().signature_len()
    }

    /// Every set: keygen (PEM by default, and hex), one signature with
    /// context, verification, and the refusals of a changed message or
    /// context. Each "s" set signs once.
    #[test]
    fn keygen_sign_verify_for_every_set() {
        let dir = Dir::new();
        dir.write("release.tar.gz", b"release 1.0\n");
        dir.write("other.tar.gz", b"release 1.1\n");
        for alg in ALL {
            let algorithm = SignatureAlgorithm::from_name(alg).unwrap();
            let key = format!("{alg}.pem");
            let public = format!("{alg}.pub.pem");
            let sig = format!("{alg}.sig");
            let run = dir.run(&["keygen", "--alg", alg, "--out", &key]);
            run.expect(0);
            assert!(
                run.out()
                    .contains(&format!("Generated an {alg} key pair (pem format)"))
            );
            assert!(run.out().contains("Next: latticegate sign --key"));
            assert!(
                dir.read_string(&key)
                    .starts_with("-----BEGIN PRIVATE KEY-----\n")
            );
            assert!(
                dir.read_string(&public)
                    .starts_with("-----BEGIN PUBLIC KEY-----\n")
            );

            let run = dir.run(&[
                "sign",
                "--key",
                &key,
                "--context",
                "acme-release-v1",
                "--out",
                &sig,
                "release.tar.gz",
            ]);
            run.expect(0);
            assert_eq!(dir.read(&sig).len(), signature_len(alg));
            assert_eq!(
                run.stderr.contains("signs slowly"),
                algorithm.is_slow_signer(),
                "{alg}: {}",
                run.stderr
            );

            let verify = |message: &str, context: &str| {
                dir.run(&[
                    "verify",
                    "--key",
                    &public,
                    "--signature",
                    &sig,
                    "--context",
                    context,
                    message,
                ])
            };
            assert!(
                verify("release.tar.gz", "acme-release-v1")
                    .expect(0)
                    .out()
                    .contains(&format!("Valid {alg} signature"))
            );
            verify("other.tar.gz", "acme-release-v1").expect(1);
            verify("release.tar.gz", "acme-release-v2").expect(1);
            // A private key is refused where a public key belongs.
            dir.run(&[
                "verify",
                "--key",
                &key,
                "--signature",
                &sig,
                "--context",
                "acme-release-v1",
                "release.tar.gz",
            ])
            .expect(3);
        }
    }

    #[test]
    fn hex_keys_and_base64_signatures() {
        let dir = Dir::new();
        dir.write("m", b"firmware image");
        let alg = "SLH-DSA-SHAKE-192f";
        let run = dir.run(&["keygen", "--alg", alg, "--format", "hex", "--out", "k.hex"]);
        run.expect(0);
        // The seed: 3n = 72 bytes, 144 hex digits.
        assert_eq!(dir.read_string("k.hex").trim().len(), 144);
        assert_eq!(dir.read_string("k.pub.hex").trim().len(), 96);
        // Hex needs --alg.
        dir.run(&["sign", "--key", "k.hex", "m"]).expect(2);
        let run = dir.run(&["sign", "--key", "k.hex", "--alg", alg, "m"]);
        run.expect(0);
        assert!(
            run.stderr
                .contains(&format!("note: this {alg} signature is 35664 bytes"))
        );
        dir.write("m.sig", run.out().trim());
        dir.run(&[
            "verify",
            "--key",
            "k.pub.hex",
            "--alg",
            alg,
            "--signature",
            "m.sig",
            "m",
        ])
        .expect(0);
        // A signature of the wrong length for the key.
        dir.write("short.sig", &dir.read("m.sig")[..100]);
        dir.run(&[
            "verify",
            "--key",
            "k.pub.hex",
            "--alg",
            alg,
            "--signature",
            "short.sig",
            "m",
        ])
        .expect(3);
    }

    /// An ML-DSA key with an SLH-DSA signature, and the reverse: refused
    /// (the lengths differ, so neither is even parsed as a signature).
    #[test]
    fn ml_dsa_and_slh_dsa_are_not_confused() {
        let dir = Dir::new();
        dir.write("m", b"message");
        dir.run(&[
            "keygen",
            "--alg",
            "ML-DSA-65",
            "--format",
            "pem",
            "--out",
            "ml.pem",
        ])
        .expect(0);
        dir.run(&["keygen", "--alg", "SLH-DSA-SHAKE-128f", "--out", "slh.pem"])
            .expect(0);
        dir.run(&["sign", "--key", "ml.pem", "--out", "ml.sig", "m"])
            .expect(0);
        dir.run(&["sign", "--key", "slh.pem", "--out", "slh.sig", "m"])
            .expect(0);
        for (key, sig) in [("slh.pub.pem", "ml.sig"), ("ml.pub.pem", "slh.sig")] {
            let run = dir.run(&["--json", "verify", "--key", key, "--signature", sig, "m"]);
            run.expect(3);
            assert_eq!(run.json()["error"]["code"], "invalid-signature-encoding");
        }
        // --alg is checked against the key.
        dir.run(&["sign", "--key", "slh.pem", "--alg", "ML-DSA-65", "m"])
            .expect(3);
    }

    /// No JOSE form for SLH-DSA: keygen --format jwk (usage, 2), and `jwk`
    /// and `jwt` given an SLH-DSA key (wrong-key-kind, 3), each with the
    /// reason and what to use instead.
    #[test]
    fn jose_paths_refuse_slh_dsa_keys() {
        let dir = Dir::new();
        dir.write("claims.json", br#"{"sub":"alice"}"#);
        dir.run(&["keygen", "--alg", "SLH-DSA-SHAKE-128f", "--out", "slh.pem"])
            .expect(0);
        let run = dir.run(&[
            "--json",
            "keygen",
            "--alg",
            "SLH-DSA-SHAKE-128f",
            "--format",
            "jwk",
            "--out",
            "x.jwk",
        ]);
        run.expect(2);
        let json = run.json();
        assert_eq!(json["error"]["code"], "usage");
        assert!(
            json["error"]["message"]
                .as_str()
                .unwrap()
                .contains("no JWK form")
        );
        assert!(
            json["error"]["message"]
                .as_str()
                .unwrap()
                .contains("draft-ietf-cose-sphincs-plus")
        );
        assert!(!dir.path("x.jwk").exists());

        for args in [
            vec!["jwk", "public", "slh.pem"],
            vec!["jwk", "public", "slh.pub.pem"],
            vec!["jwk", "thumbprint", "slh.pem"],
            vec!["jwt", "sign", "--key", "slh.pem", "--claims", "claims.json"],
        ] {
            let mut full = vec!["--json"];
            full.extend(&args);
            let run = dir.run(&full);
            run.expect(3);
            let json = run.json();
            assert_eq!(json["error"]["code"], "wrong-key-kind", "{args:?}");
            assert!(
                json["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("no JWK or JWT form"),
                "{args:?}"
            );
            assert!(
                json["error"]["hint"]
                    .as_str()
                    .unwrap()
                    .contains("latticegate sign"),
                "{args:?}"
            );
        }
        dir.write("t.jwt", b"a.b.c");
        let run = dir.run(&[
            "--json",
            "jwt",
            "verify",
            "--key",
            "slh.pub.pem",
            "--issuer",
            "https://i",
            "--audience",
            "a",
            "--alg",
            "SLH-DSA-SHAKE-128f",
            "t.jwt",
        ]);
        run.expect(2);
        assert!(
            run.json()["error"]["hint"]
                .as_str()
                .unwrap()
                .contains("no JOSE")
        );
    }

    #[test]
    fn json_output_and_the_slow_signing_warning() {
        let dir = Dir::new();
        dir.write("m", b"message");
        let json = dir
            .run(&[
                "--json",
                "keygen",
                "--alg",
                "SLH-DSA-SHAKE-128s",
                "--out",
                "k.pem",
            ])
            .expect(0)
            .json();
        assert_eq!(json["algorithm"], "SLH-DSA-SHAKE-128s");
        assert_eq!(json["format"], "pem");
        assert!(json["kid"].is_null(), "no RFC 7638 thumbprint for SLH-DSA");
        let run = dir.run(&["--json", "sign", "--key", "k.pem", "--context", "c", "m"]);
        run.expect(0);
        let json = run.json();
        assert_eq!(json["signature_bytes"], 7856);
        assert_eq!(json["context_bytes"], 1);
        let warnings = json["warnings"].as_array().unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].as_str().unwrap().contains("signs slowly"));
        dir.write("m.sig", json["signature_base64"].as_str().unwrap());
        let json = dir
            .run(&[
                "--json",
                "verify",
                "--key",
                "k.pub.pem",
                "--context",
                "c",
                "--signature",
                "m.sig",
                "m",
            ])
            .expect(0)
            .json();
        assert_eq!(json["valid"], true);
        assert_eq!(json["algorithm"], "SLH-DSA-SHAKE-128s");
    }

    #[test]
    fn info_lists_the_sets() {
        let dir = Dir::new();
        let run = dir.run(&["info"]);
        run.expect(0);
        let out = run.out();
        assert!(out.contains("FIPS 205"));
        assert!(out.contains("slh-dsa"));
        for alg in ALL {
            assert!(out.contains(alg), "{alg}");
        }
        assert!(out.contains("JWT:        ML-DSA-44, ML-DSA-65, ML-DSA-87 (RFC 9964)"));
        let json = dir.run(&["--json", "info"]).json();
        assert_eq!(json["algorithms"]["signature"].as_array().unwrap().len(), 9);
        assert!(
            json["features"]
                .as_array()
                .unwrap()
                .contains(&"slh-dsa".into())
        );
    }

    /// `doctor` and `policy check` explain that SLH-DSA is for detached
    /// signatures, with its signature against the token limits.
    #[test]
    fn doctor_and_policy_check_explain_detached_only() {
        let dir = Dir::new();
        let run = dir.run(&["doctor", "--alg", "SLH-DSA-SHAKE-128s"]);
        run.expect(1);
        assert!(run.out().contains("for detached signatures only"));
        assert!(run.out().contains("Its signature is 7856 bytes"));
        assert!(run.out().contains("is not a token algorithm"));
        let json = dir
            .run(&["--json", "doctor", "--alg", "SLH-DSA-SHAKE-256f"])
            .expect(1)
            .json();
        assert_eq!(json["fits"], false);
        assert_eq!(json["algorithm"], "SLH-DSA-SHAKE-256f");
        assert!(json["exceeded_errors"].as_u64().unwrap() > 0);
        assert!(json["sizes"][0]["token_bytes"].as_u64().unwrap() > 49_856);
        // There is no DPoP proof without a JWK.
        dir.run(&[
            "doctor",
            "--alg",
            "SLH-DSA-SHAKE-128s",
            "--transport",
            "dpop",
        ])
        .expect(2);

        let run = dir.run(&[
            "policy",
            "check",
            "SLH-DSA-SHAKE-128f",
            "--profile",
            "nist-default",
        ]);
        run.expect(0);
        assert!(run.out().contains("detached only:"));
        assert!(run.out().contains("17088 bytes"));
        let json = dir
            .run(&[
                "--json",
                "policy",
                "check",
                "SLH-DSA-SHAKE-128f",
                "--profile",
                "cnsa2-strict",
            ])
            .expect(1)
            .json();
        assert_eq!(json["permitted"], false);
        assert_eq!(json["algorithm"], "SLH-DSA-SHAKE-128f");
        // eu-hybrid: categories 3 and 5 only (BSI TR-02102-1, Table 5.6).
        dir.run(&[
            "policy",
            "check",
            "SLH-DSA-SHAKE-128s",
            "--profile",
            "eu-hybrid",
        ])
        .expect(1);
        dir.run(&[
            "policy",
            "check",
            "SLH-DSA-SHAKE-192s",
            "--profile",
            "eu-hybrid",
        ])
        .expect(0);
        // keygen under a profile that denies it.
        let run = dir.run(&[
            "keygen",
            "--alg",
            "SLH-DSA-SHAKE-128f",
            "--profile",
            "cnsa2-strict",
            "--out",
            "k.pem",
        ]);
        run.expect(1);
        assert!(!dir.path("k.pem").exists());
    }

    /// Malformed SLH-DSA key files: refused with a readable error, never a
    /// panic.
    #[test]
    fn malformed_key_files_are_refused() {
        let dir = Dir::new();
        dir.write("m", b"message");
        dir.run(&["keygen", "--alg", "SLH-DSA-SHAKE-128f", "--out", "k.pem"])
            .expect(0);
        let pem = dir.read_string("k.pem");
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        use base64ct::{Base64, Encoding};
        let der = Base64::decode_vec(&body).unwrap();
        let wrap = |der: &[u8]| {
            format!(
                "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                Base64::encode_string(der)
            )
        };
        let mut cases = Vec::new();
        for cut in [1, 10, 20, der.len() - 1] {
            cases.push(wrap(&der[..cut]));
        }
        // id-slh-dsa-shake-128f (27) relabelled as -128s (26): the key check
        // refuses it; as a SHA-2 set (21): not implemented.
        for oid in [26u8, 21] {
            let mut relabelled = der.clone();
            relabelled[17] = oid;
            cases.push(wrap(&relabelled));
        }
        // PK.root changed.
        let mut tampered = der.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        cases.push(wrap(&tampered));
        cases.push("-----BEGIN PRIVATE KEY-----\nnot base64\n-----END PRIVATE KEY-----\n".into());
        for (i, case) in cases.iter().enumerate() {
            let name = format!("bad{i}.pem");
            dir.write(&name, case);
            let run = dir.run(&["sign", "--key", &name, "m"]);
            assert_eq!(run.code, 3, "case {i}: {}", run.stderr);
            assert!(!run.stderr.contains("panicked"));
            assert!(run.stdout.is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn private_key_files_are_owner_only_and_never_printed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Dir::new();
        let run = dir.run(&[
            "keygen",
            "--alg",
            "SLH-DSA-SHAKE-128f",
            "--format",
            "hex",
            "--out",
            "k.hex",
        ]);
        run.expect(0);
        let mode = std::fs::metadata(dir.path("k.hex"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let seed = dir.read_string("k.hex");
        let seed = seed.trim();
        assert!(!run.out().contains(seed));
        assert!(!run.stderr.contains(seed));
        // SK.seed alone (the first 16 bytes) appears in no output either.
        assert!(!run.out().contains(&seed[..32]));
    }
}
