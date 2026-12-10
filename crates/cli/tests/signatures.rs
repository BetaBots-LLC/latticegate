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

/// The tool writes text files with LF line endings on every platform, and
/// reads key, token and claims files saved with CRLF (Windows editors, or
/// Git with `core.autocrlf`) like the files it writes.
#[test]
fn text_inputs_with_crlf_line_endings_are_accepted() {
    let dir = Dir::new();
    let to_crlf = |name: &str| {
        let text = dir.read_string(name);
        assert!(text.ends_with('\n') && !text.contains('\r'), "{name}");
        dir.write(name, text.replace('\n', "\r\n"));
    };
    dir.write("m", b"release 1.0\r\n");
    for format in ["jwk", "pem", "hex"] {
        let key = format!("k.{format}");
        let public = format!("k.pub.{format}");
        let sig = format!("{format}.sig");
        dir.run(&["keygen", "--format", format, "--out", &key])
            .expect(0);
        to_crlf(&key);
        to_crlf(&public);
        let alg_flag: &[&str] = if format == "hex" {
            &["--alg", "ML-DSA-65"]
        } else {
            &[]
        };
        dir.run(&[&["sign", "--key", &key, "--out", &sig, "m"][..], alg_flag].concat())
            .expect(0);
        dir.run(
            &[
                &["verify", "--key", &public, "--signature", &sig, "m"][..],
                alg_flag,
            ]
            .concat(),
        )
        .expect(0);
    }
    common::kem_keygen(&dir, "ML-KEM-768", "r.pem");
    to_crlf("r.pem");
    to_crlf("r.pub.pem");
    dir.run(&[
        "kem",
        "encapsulate",
        "--key",
        "r.pub.pem",
        "--ciphertext-out",
        "ct",
        "--secret-out",
        "sent",
    ])
    .expect(0);
    dir.run(&[
        "kem",
        "decapsulate",
        "--key",
        "r.pem",
        "--ciphertext",
        "ct",
        "--secret-out",
        "received",
    ])
    .expect(0);
    assert_eq!(dir.read("sent"), dir.read("received"));
    dir.write(
        "claims.json",
        "{\r\n  \"iss\": \"https://id.example.com\",\r\n  \"sub\": \"u\",\r\n  \"aud\": \"api\"\r\n}\r\n",
    );
    dir.run(&[
        "jwt",
        "sign",
        "--key",
        "k.jwk",
        "--claims",
        "claims.json",
        "--out",
        "t.jwt",
    ])
    .expect(0);
    to_crlf("t.jwt");
    dir.run(&[
        "jwt",
        "verify",
        "--key",
        "k.pub.jwk",
        "--issuer",
        "https://id.example.com",
        "--audience",
        "api",
        "t.jwt",
    ])
    .expect(0);
}

#[test]
fn signatures_interoperate_with_the_library() {
    // The CLI streams the message through FIPS 204's external-mu interface;
    // the result must be an ordinary pure ML-DSA signature over the whole
    // message, in both directions. (With the `aws-lc` feature the CLI reads
    // the message into memory and AWS-LC signs it, with the empty context
    // only: `aws_lc_refuses_a_context_and_streams_nothing` below.)
    if common::AWS_LC {
        return aws_lc_refuses_a_context_and_streams_nothing();
    }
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

/// Under the `aws-lc` backend: signatures over the whole message cross with
/// the library in both directions (the empty context), and a context is
/// refused with `not-supported-by-backend` (exit status 2), for signing and
/// for verifying, before any key is loaded or message read.
fn aws_lc_refuses_a_context_and_streams_nothing() {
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
            "sign", "--key", "k.pem", "--force", "--out", "big.sig", "big.bin",
        ])
        .expect(0);
        let public =
            VerifyingKey::from_public_key_pem(algorithm, &dir.read_string("k.pub.pem")).unwrap();
        public.verify(&message, b"", &dir.read("big.sig")).unwrap();
        let private = SigningKey::from_pkcs8_pem(algorithm, &dir.read_string("k.pem")).unwrap();
        dir.write("lib.sig", private.sign(&message, b"").unwrap());
        dir.run(&[
            "verify",
            "--key",
            "k.pub.pem",
            "--signature",
            "lib.sig",
            "big.bin",
        ])
        .expect(0);
        for args in [
            &[
                "--json",
                "sign",
                "--key",
                "k.pem",
                "--context",
                "ctx",
                "--force",
                "--out",
                "c.sig",
                "big.bin",
            ][..],
            &[
                "--json",
                "verify",
                "--key",
                "k.pub.pem",
                "--signature",
                "lib.sig",
                "--context",
                "ctx",
                "big.bin",
            ][..],
            &[
                "--json",
                "verify",
                "--key",
                "k.pub.pem",
                "--signature",
                "lib.sig",
                "--context-hex",
                "637478",
                "big.bin",
            ][..],
        ] {
            let run = dir.run(args);
            run.expect(2);
            let json = run.json();
            assert_eq!(
                json["error"]["code"], "not-supported-by-backend",
                "{args:?}"
            );
            assert!(
                json["error"]["hint"]
                    .as_str()
                    .unwrap()
                    .contains("without the `aws-lc` Cargo feature")
            );
        }
        assert!(!dir.path("c.sig").exists());
    }
    // The refusal comes first: no key is loaded and no message is read (a
    // message of up to 1 GiB would be), so missing files do not matter.
    for args in [
        &[
            "--json",
            "sign",
            "--key",
            "absent.pem",
            "--context",
            "ctx",
            "absent.bin",
        ][..],
        &[
            "--json",
            "verify",
            "--key",
            "absent.pub.pem",
            "--signature",
            "absent.sig",
            "--context",
            "ctx",
            "absent.bin",
        ][..],
    ] {
        let run = dir.run(args);
        run.expect(2);
        assert_eq!(
            run.json()["error"]["code"],
            "not-supported-by-backend",
            "{args:?}"
        );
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
    common::kem_keygen(&dir, "ML-KEM-512", "kem.pem");
    dir.run(&["sign", "--key", "kem.pem", "m"]).expect(3);
}

#[test]
fn kem_encapsulate_decapsulate() {
    let dir = Dir::new();
    for alg in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        for format in ["pem", "hex"] {
            let key = format!("{alg}.{format}");
            let public = format!("{alg}.pub.{format}");
            if common::AWS_LC {
                // ML-KEM keys under `aws-lc`: the expanded PEM only (a hex
                // key is the seed, refused).
                if format == "hex" {
                    continue;
                }
                common::kem_keygen(&dir, alg, &key);
            } else {
                dir.run(&["keygen", "--alg", alg, "--format", format, "--out", &key])
                    .expect(0);
            }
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
    common::kem_keygen(&dir, "ML-KEM-768", "r.pem");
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

/// Every platform: an existing file is kept byte for byte without --force,
/// --force replaces it, and no temporary file is left behind.
#[test]
fn private_keys_are_never_overwritten_silently() {
    let dir = Dir::new();
    dir.run(&["keygen", "--out", "k.jwk"]).expect(0);
    let before = dir.read("k.jwk");
    let run = dir.run(&["keygen", "--out", "k.jwk"]);
    run.expect(4);
    assert!(run.stderr.contains("--force"));
    assert_eq!(dir.read("k.jwk"), before);
    dir.run(&["keygen", "--out", "k.jwk", "--force"]).expect(0);
    assert_ne!(dir.read("k.jwk"), before);
    assert!(dir.read_string("k.jwk").contains("\"priv\""));
    // The same for a shared secret.
    common::kem_keygen(&dir, "ML-KEM-768", "r.pem");
    let encapsulate = |force: bool| {
        let mut args = vec![
            "kem",
            "encapsulate",
            "--key",
            "r.pub.pem",
            "--ciphertext-out",
            "ct",
            "--secret-out",
            "ss",
        ];
        if force {
            args.push("--force");
        }
        dir.run(&args)
    };
    encapsulate(false).expect(0);
    let secret = dir.read("ss");
    encapsulate(false).expect(4);
    assert_eq!(dir.read("ss"), secret);
    encapsulate(true).expect(0);
    assert_ne!(dir.read("ss"), secret);
    // No temporary files are left behind.
    let leftovers: Vec<_> = std::fs::read_dir(dir.temp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

/// Unix only: file modes are Unix permissions. On Windows a new file
/// inherits the access control list of its folder and the tool sets none,
/// so there is no mode to check; `windows_files_are_not_called_owner_only`
/// checks that the tool says so instead.
#[cfg(unix)]
#[test]
fn private_keys_shared_secrets_and_tokens_are_created_owner_only() {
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
        let run = dir.run(&["keygen", "--format", format, "--out", &key]);
        run.expect(0);
        assert!(
            run.out().contains("(owner-only, mode 0600)"),
            "{}",
            run.out()
        );
        assert_eq!(mode(&key), 0o600, "{key}");
        assert_eq!(mode(&format!("k.pub.{format}")) & 0o600, 0o600);
    }
    common::kem_keygen(&dir, "ML-KEM-768", "kem.pem");
    assert_eq!(mode("kem.pem"), 0o600);

    // A key file others can read is reported, and --force replaces it with
    // an owner-only file.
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
    // Shared secrets and issued tokens are owner-only too.
    dir.run(&[
        "kem",
        "encapsulate",
        "--key",
        "kem.pub.pem",
        "--ciphertext-out",
        "ct",
        "--secret-out",
        "ss",
    ])
    .expect(0);
    assert_eq!(mode("ss"), 0o600);
    dir.write(
        "claims.json",
        r#"{"iss":"https://id.example.com","sub":"u","aud":"api"}"#,
    );
    let run = dir.run(&[
        "jwt",
        "sign",
        "--key",
        "k.jwk",
        "--claims",
        "claims.json",
        "--out",
        "t.jwt",
    ]);
    run.expect(0);
    assert!(
        run.out().contains("(owner-only, mode 0600)"),
        "{}",
        run.out()
    );
    assert_eq!(mode("t.jwt"), 0o600);
}

/// Windows only: the tool cannot make a file owner-only there (see
/// `private_keys_shared_secrets_and_tokens_are_created_owner_only`), so its
/// summaries must not claim it, and it gives no `chmod` advice.
#[cfg(windows)]
#[test]
fn windows_files_are_not_called_owner_only() {
    let dir = Dir::new();
    let run = dir.run(&["keygen", "--out", "k.jwk"]);
    run.expect(0);
    assert!(!run.out().contains("0600"), "{}", run.out());
    assert!(
        run.out().contains("inherits its folder's permissions"),
        "{}",
        run.out()
    );
    dir.write("m", b"m");
    let run = dir.run(&["sign", "--key", "k.jwk", "m"]);
    run.expect(0);
    assert!(!run.stderr.contains("chmod"), "{}", run.stderr);
    dir.write(
        "claims.json",
        r#"{"iss":"https://id.example.com","sub":"u","aud":"api"}"#,
    );
    let run = dir.run(&[
        "jwt",
        "sign",
        "--key",
        "k.jwk",
        "--claims",
        "claims.json",
        "--out",
        "t.jwt",
    ]);
    run.expect(0);
    assert!(!run.out().contains("0600"), "{}", run.out());
    assert!(
        run.out().contains("inherits its folder's permissions"),
        "{}",
        run.out()
    );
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

/// With the `aws-lc` backend the hybrids are refused (decision record
/// 0016), and `info` does not list them.
#[cfg(all(feature = "hybrid", feature = "aws-lc"))]
#[test]
fn hybrids_are_refused_by_the_aws_lc_backend() {
    let dir = Dir::new();
    let run = dir.run(&["--json", "keygen", "--alg", "X-Wing", "--out", "xw.pem"]);
    run.expect(2);
    assert_eq!(run.json()["error"]["code"], "not-supported-by-backend");
    let info = dir.run(&["info"]);
    info.expect(0);
    assert!(!info.out().contains("draft-pinned"));
    assert!(info.out().contains("X-Wing (its private key is a seed"));
}

#[cfg(all(feature = "hybrid", not(feature = "aws-lc")))]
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
