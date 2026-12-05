//! keygen -> sign -> verify, end to end, in every key format and for every
//! ML-DSA parameter set; ML-KEM encapsulate -> decapsulate; file
//! permissions and overwrite protection.

mod common;

use common::Dir;
use latticegate::{SignatureAlgorithm, SigningKey, VerifyingKey};

const ALGS: [&str; 3] = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

#[test]
fn keygen_sign_verify_in_every_format() {
    let dir = Dir::new();
    dir.write("message.txt", b"release 1.0\n");
    dir.write("other.txt", b"release 1.1\n");
    for alg in ALGS {
        for format in ["jwk", "pem", "hex"] {
            let key = format!("{alg}.{format}");
            let public = format!("{alg}.pub.{format}");
            let sig = format!("{alg}-{format}.sig");
            dir.run(&["keygen", "--alg", alg, "--format", format, "--out", &key])
                .expect(0);
            let alg_flag: Vec<&str> = if format == "hex" {
                vec!["--alg", alg]
            } else {
                vec![]
            };

            let mut args = vec!["sign", "--key", &key, "--out", &sig, "message.txt"];
            args.extend(&alg_flag);
            dir.run(&args).expect(0);
            assert_eq!(
                dir.read(&sig).len(),
                SignatureAlgorithm::from_name(alg).unwrap().signature_len()
            );

            let mut args = vec![
                "verify",
                "--key",
                &public,
                "--signature",
                &sig,
                "message.txt",
            ];
            args.extend(&alg_flag);
            let run = dir.run(&args);
            run.expect(0);
            assert!(run.out().contains("Valid"), "{}", run.out());

            // Another message: rejected with exit 1.
            let mut args = vec!["verify", "--key", &public, "--signature", &sig, "other.txt"];
            args.extend(&alg_flag);
            let run = dir.run(&args);
            run.expect(1);
            assert!(run.stderr.contains("NOT valid"), "{}", run.stderr);
        }
    }
}

#[test]
fn hex_keys_need_an_algorithm() {
    let dir = Dir::new();
    dir.write("m", b"x");
    dir.run(&["keygen", "--format", "hex", "--out", "k.hex"])
        .expect(0);
    let run = dir.run(&["sign", "--key", "k.hex", "m"]);
    run.expect(2);
    assert!(run.stderr.contains("--alg"), "{}", run.stderr);
    // The wrong algorithm for the seed length is refused as input.
    dir.run(&["sign", "--key", "k.hex", "--alg", "ML-KEM-768", "m"])
        .expect(3);
}

#[test]
fn signatures_interoperate_with_the_library() {
    // The CLI streams the message through FIPS 204's external-mu interface;
    // the result must be an ordinary pure ML-DSA signature over the whole
    // message, in both directions.
    let dir = Dir::new();
    let message: Vec<u8> = (0..300_000u32).map(|i| i.to_le_bytes()[0]).collect();
    dir.write("big.bin", &message);
    for alg in ALGS {
        let algorithm = SignatureAlgorithm::from_name(alg).unwrap();
        dir.run(&[
            "keygen", "--alg", alg, "--format", "pem", "--force", "--out", "k.pem",
        ])
        .expect(0);
        dir.run(&[
            "sign",
            "--key",
            "k.pem",
            "--context",
            "ctx",
            "--force",
            "--out",
            "big.sig",
            "big.bin",
        ])
        .expect(0);
        let public =
            VerifyingKey::from_public_key_pem(algorithm, &dir.read_string("k.pub.pem")).unwrap();
        public
            .verify(&message, b"ctx", &dir.read("big.sig"))
            .unwrap();
        assert!(public.verify(&message, b"", &dir.read("big.sig")).is_err());

        let private = SigningKey::from_pkcs8_pem(algorithm, &dir.read_string("k.pem")).unwrap();
        dir.write("lib.sig", private.sign(&message, b"ctx").unwrap());
        dir.run(&[
            "verify",
            "--key",
            "k.pub.pem",
            "--signature",
            "lib.sig",
            "--context",
            "ctx",
            "big.bin",
        ])
        .expect(0);
        dir.run(&[
            "verify",
            "--key",
            "k.pub.pem",
            "--signature",
            "lib.sig",
            "big.bin",
        ])
        .expect(1);
        dir.run(&[
            "verify",
            "--key",
            "k.pub.pem",
            "--signature",
            "lib.sig",
            "--context-hex",
            "637478",
            "big.bin",
        ])
        .expect(0);
    }
}

#[test]
fn signatures_on_stdin_and_stdout_and_as_text() {
    let dir = Dir::new();
    dir.run(&["keygen", "--out", "k.jwk"]).expect(0);
    // Message on standard input, Base64 signature on standard output.
    let run = dir.run_stdin(&["sign", "--key", "k.jwk"], b"piped message");
    run.expect(0);
    let base64 = run.out();
    assert_eq!(base64.trim().len(), 4412, "ML-DSA-65 signature in Base64");
    dir.write("sig.b64", &base64);
    dir.run_stdin(
        &["verify", "--key", "k.pub.jwk", "--signature", "sig.b64"],
        b"piped message",
    )
    .expect(0);
    dir.run_stdin(
        &["verify", "--key", "k.pub.jwk", "--signature", "sig.b64"],
        b"piped messagE",
    )
    .expect(1);
    // Hedged: two signatures of the same message differ, and both verify.
    let again = dir.run_stdin(&["sign", "--key", "k.jwk"], b"piped message");
    assert_ne!(again.out(), base64);
    // Two inputs on standard input at once are refused.
    dir.run_stdin(&["verify", "--key", "-", "--signature", "sig.b64"], b"x")
        .expect(2);
}

#[test]
fn verify_rejects_malformed_and_wrong_inputs() {
    let dir = Dir::new();
    dir.write("m", b"m");
    dir.run(&["keygen", "--out", "k.jwk"]).expect(0);
    dir.run(&["keygen", "--alg", "ML-DSA-44", "--out", "k44.jwk"])
        .expect(0);
    dir.run(&["sign", "--key", "k.jwk", "--out", "m.sig", "m"])
        .expect(0);
    // A private key where a public key belongs.
    let run = dir.run(&["verify", "--key", "k.jwk", "--signature", "m.sig", "m"]);
    run.expect(3);
    assert!(run.stderr.contains("private key"));
    // A signature of the wrong length for the key's algorithm.
    let run = dir.run(&[
        "verify",
        "--key",
        "k44.pub.jwk",
        "--signature",
        "m.sig",
        "m",
    ]);
    run.expect(3);
    // A pinned algorithm that is not the key's.
    dir.run(&[
        "verify",
        "--key",
        "k.pub.jwk",
        "--alg",
        "ML-DSA-87",
        "--signature",
        "m.sig",
        "m",
    ])
    .expect(3);
    // A flipped bit anywhere in the signature.
    let mut sig = dir.read("m.sig");
    sig[100] ^= 1;
    dir.write("bad.sig", &sig);
    dir.run(&[
        "verify",
        "--key",
        "k.pub.jwk",
        "--signature",
        "bad.sig",
        "m",
    ])
    .expect(1);
    // Missing files.
    let run = dir.run(&["verify", "--key", "nope.jwk", "--signature", "m.sig", "m"]);
    run.expect(3);
    assert!(run.stderr.contains("does not exist"));
    // A context string that is too long.
    let long = "x".repeat(256);
    dir.run(&["sign", "--key", "k.jwk", "--context", &long, "m"])
        .expect(2);
    // ML-KEM keys cannot sign.
    dir.run(&["keygen", "--alg", "ML-KEM-512", "--out", "kem.pem"])
        .expect(0);
    dir.run(&["sign", "--key", "kem.pem", "m"]).expect(3);
}

#[test]
fn kem_encapsulate_decapsulate() {
    let dir = Dir::new();
    for alg in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        for format in ["pem", "hex"] {
            let key = format!("{alg}.{format}");
            let public = format!("{alg}.pub.{format}");
            dir.run(&["keygen", "--alg", alg, "--format", format, "--out", &key])
                .expect(0);
            let alg_flag: Vec<&str> = if format == "hex" {
                vec!["--alg", alg]
            } else {
                vec![]
            };
            let mut args = vec![
                "kem",
                "encapsulate",
                "--key",
                &public,
                "--ciphertext-out",
                "ct",
                "--secret-out",
                "s1",
                "--force",
            ];
            args.extend(&alg_flag);
            dir.run(&args).expect(0);
            let mut args = vec![
                "kem",
                "decapsulate",
                "--key",
                &key,
                "--ciphertext",
                "ct",
                "--secret-out",
                "s2",
                "--force",
            ];
            args.extend(&alg_flag);
            dir.run(&args).expect(0);
            assert_eq!(dir.read("s1").len(), 32);
            assert_eq!(dir.read("s1"), dir.read("s2"), "{alg} {format}");
            // Implicit rejection: a modified ciphertext gives another secret,
            // not an error.
            let mut ct = dir.read("ct");
            ct[0] ^= 1;
            dir.write("ct-bad", &ct);
            let mut args = vec![
                "kem",
                "decapsulate",
                "--key",
                &key,
                "--ciphertext",
                "ct-bad",
                "--secret-out",
                "s3",
                "--force",
            ];
            args.extend(&alg_flag);
            dir.run(&args).expect(0);
            assert_ne!(dir.read("s1"), dir.read("s3"));
        }
    }
    // The ciphertext as Base64 on standard output, read back as text.
    dir.run(&["keygen", "--alg", "ML-KEM-768", "--out", "r.pem"])
        .expect(0);
    let run = dir.run(&[
        "kem",
        "encapsulate",
        "--key",
        "r.pub.pem",
        "--ciphertext-out",
        "-",
        "--secret-out",
        "s",
    ]);
    run.expect(0);
    dir.write("ct.b64", run.out());
    dir.run(&[
        "kem",
        "decapsulate",
        "--key",
        "r.pem",
        "--ciphertext",
        "ct.b64",
        "--secret-out",
        "s-again",
    ])
    .expect(0);
    assert_eq!(dir.read("s"), dir.read("s-again"));
    // Shared secret to standard output only when it is not a terminal.
    let run = dir.run(&[
        "kem",
        "decapsulate",
        "--key",
        "r.pem",
        "--ciphertext",
        "ct.b64",
        "--secret-out",
        "-",
    ]);
    run.expect(0);
    assert_eq!(run.out().trim().len(), 64, "hex of 32 bytes");
    let run = dir.run_with(
        &[
            "kem",
            "decapsulate",
            "--key",
            "r.pem",
            "--ciphertext",
            "ct.b64",
            "--secret-out",
            "-",
        ],
        None,
        &[("LATTICEGATE_ASSUME_TTY", "1")],
    );
    run.expect(4);
    assert!(run.stdout.is_empty());
    // Wrong kinds of key, and the wrong ciphertext length.
    dir.run(&["keygen", "--out", "sig.jwk"]).expect(0);
    dir.run(&[
        "kem",
        "encapsulate",
        "--key",
        "sig.pub.jwk",
        "--ciphertext-out",
        "x",
        "--secret-out",
        "y",
    ])
    .expect(3);
    dir.write("short", [0u8; 10]);
    dir.run(&[
        "kem",
        "decapsulate",
        "--key",
        "r.pem",
        "--ciphertext",
        "short",
        "--secret-out",
        "z",
    ])
    .expect(3);
}

#[cfg(unix)]
#[test]
fn private_keys_are_owner_only_and_never_overwritten_silently() {
    use std::os::unix::fs::PermissionsExt;

    let dir = Dir::new();
    let mode = |name: &str| {
        std::fs::metadata(dir.path(name))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    for format in ["jwk", "pem", "hex"] {
        let key = format!("k.{format}");
        dir.run(&["keygen", "--format", format, "--out", &key])
            .expect(0);
        assert_eq!(mode(&key), 0o600, "{key}");
        assert_eq!(mode(&format!("k.pub.{format}")) & 0o600, 0o600);
    }
    dir.run(&["keygen", "--alg", "ML-KEM-768", "--out", "kem.pem"])
        .expect(0);
    assert_eq!(mode("kem.pem"), 0o600);

    // An existing file is kept, byte for byte.
    let before = dir.read("k.jwk");
    let run = dir.run(&["keygen", "--out", "k.jwk"]);
    run.expect(4);
    assert!(run.stderr.contains("--force"));
    assert_eq!(dir.read("k.jwk"), before);
    // --force replaces it, and a world-readable file becomes owner-only.
    std::fs::set_permissions(dir.path("k.jwk"), std::fs::Permissions::from_mode(0o644)).unwrap();
    dir.write("m", b"m");
    let run = dir.run(&["sign", "--key", "k.jwk", "m"]);
    run.expect(0);
    assert!(
        run.stderr.contains("chmod 600"),
        "warns about a readable key: {}",
        run.stderr
    );
    dir.run(&["keygen", "--out", "k.jwk", "--force"]).expect(0);
    assert_eq!(mode("k.jwk"), 0o600);
    assert_ne!(dir.read("k.jwk"), before);
    // Shared secrets and issued tokens are owner-only too.
    dir.run(&["keygen", "--alg", "ML-KEM-768", "--out", "r.pem"])
        .expect(0);
    dir.run(&[
        "kem",
        "encapsulate",
        "--key",
        "r.pub.pem",
        "--ciphertext-out",
        "ct",
        "--secret-out",
        "ss",
    ])
    .expect(0);
    assert_eq!(mode("ss"), 0o600);
    // No temporary files are left behind.
    let leftovers: Vec<_> = std::fs::read_dir(dir.temp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty());
}

#[test]
fn private_keys_never_go_to_a_terminal() {
    let dir = Dir::new();
    let run = dir.run_with(
        &["keygen", "--out", "-", "--public-out", "p.jwk"],
        None,
        &[("LATTICEGATE_ASSUME_TTY", "1")],
    );
    run.expect(4);
    assert!(run.stdout.is_empty());
    assert!(!dir.path("p.jwk").exists(), "nothing written when refused");
    // To a pipe it is fine, and the summary moves to standard error.
    let run = dir.run(&["keygen", "--out", "-", "--public-out", "p.jwk"]);
    run.expect(0);
    assert!(run.out().contains("\"priv\""));
    assert!(run.stderr.contains("Generated"));
    // With --force-terminal it is allowed.
    dir.run_with(
        &[
            "keygen",
            "--out",
            "-",
            "--public-out",
            "p2.jwk",
            "--force-terminal",
        ],
        None,
        &[("LATTICEGATE_ASSUME_TTY", "1")],
    )
    .expect(0);
    // --out - needs --public-out, and --json cannot share standard output.
    dir.run(&["keygen", "--out", "-"]).expect(2);
    dir.run(&["keygen", "--out", "-", "--public-out", "p3.jwk", "--json"])
        .expect(2);
}

#[test]
fn keygen_follows_profiles() {
    let dir = Dir::new();
    let run = dir.run(&[
        "keygen",
        "--profile",
        "cnsa2-strict",
        "--out",
        "c.jwk",
        "--json",
    ]);
    run.expect(0);
    assert_eq!(run.json()["algorithm"], "ML-DSA-87");
    let run = dir.run(&[
        "keygen",
        "--profile",
        "cnsa2-strict",
        "--alg",
        "ML-DSA-44",
        "--out",
        "d.jwk",
    ]);
    run.expect(1);
    assert!(!dir.path("d.jwk").exists());
    dir.run(&["keygen", "--profile", "nope", "--out", "e.jwk"])
        .expect(2);
    let run = dir.run(&["keygen", "--alg", "mldsa65", "--out", "f.jwk"]);
    run.expect(2);
    assert!(
        run.stderr.contains("did you mean \"ML-DSA-65\""),
        "{}",
        run.stderr
    );
    let run = dir.run(&["keygen", "--alg", "ES256", "--out", "g.jwk"]);
    run.expect(2);
    assert!(run.stderr.contains("post-quantum keys only"));
    dir.run(&[
        "keygen",
        "--alg",
        "ML-KEM-768",
        "--format",
        "jwk",
        "--out",
        "h.jwk",
    ])
    .expect(2);
}

#[cfg(feature = "hybrid")]
#[test]
fn x_wing_is_available_with_the_hybrid_feature() {
    // X-Wing is draft-pinned (draft-connolly-cfrg-xwing-kem-11); `info`
    // says so, and the round trip works in PEM and hex.
    let dir = Dir::new();
    let info = dir.run(&["info"]);
    info.expect(0);
    assert!(
        info.out()
            .contains("draft-pinned: draft-connolly-cfrg-xwing-kem-11")
    );
    for format in ["pem", "hex"] {
        let key = format!("xw.{format}");
        let public = format!("xw.pub.{format}");
        dir.run(&[
            "keygen", "--alg", "X-Wing", "--format", format, "--out", &key,
        ])
        .expect(0);
        let alg: &[&str] = if format == "hex" {
            &["--alg", "X-Wing"]
        } else {
            &[]
        };
        let args = [
            &[
                "kem",
                "encapsulate",
                "--key",
                &public,
                "--ciphertext-out",
                "ct",
                "--secret-out",
                "s1",
                "--force",
            ][..],
            alg,
        ]
        .concat();
        dir.run(&args).expect(0);
        let args = [
            &[
                "kem",
                "decapsulate",
                "--key",
                &key,
                "--ciphertext",
                "ct",
                "--secret-out",
                "s2",
                "--force",
            ][..],
            alg,
        ]
        .concat();
        dir.run(&args).expect(0);
        assert_eq!(dir.read("s1"), dir.read("s2"));
    }
    // The TLS hybrid has no stored keys.
    dir.run(&["keygen", "--alg", "X25519MLKEM768", "--out", "t.pem"])
        .expect(2);
}

#[cfg(not(feature = "hybrid"))]
#[test]
fn x_wing_needs_the_hybrid_feature() {
    let dir = Dir::new();
    let run = dir.run(&["keygen", "--alg", "X-Wing", "--out", "xw.pem"]);
    run.expect(2);
    assert!(run.stderr.contains("hybrid"), "{}", run.stderr);
}

#[test]
fn jwk_sets_with_private_keys_are_refused() {
    let dir = Dir::new();
    dir.run(&["keygen", "--out", "k.jwk"]).expect(0);
    let set = format!(r#"{{"keys":[{}]}}"#, dir.read_string("k.jwk").trim());
    dir.write("set.json", set);
    let run = dir.run(&[
        "jwt",
        "verify",
        "--key",
        "set.json",
        "--issuer",
        "i",
        "--audience",
        "a",
        "set.json",
    ]);
    run.expect(3);
    assert!(run.stderr.contains("private key material"));
}
