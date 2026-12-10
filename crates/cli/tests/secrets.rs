//! Private keys and shared secrets never appear on standard output or
//! standard error unless the user asked for exactly that (`--out -`,
//! `--secret-out -`), in any encoding, on success or on error.

mod common;

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use common::{Dir, Run};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every encoding of `secret` the tool could conceivably print.
fn encodings(secret: &[u8]) -> Vec<String> {
    let mut all = vec![
        hex(secret),
        hex(secret).to_uppercase(),
        Base64::encode_string(secret),
        Base64UrlUnpadded::encode_string(secret),
    ];
    // Partial leaks: any 16-byte window, hex-encoded.
    for window in secret.windows(16).step_by(8) {
        all.push(hex(window));
    }
    all
}

fn seed_from_jwk(text: &str) -> Vec<u8> {
    let value: serde_json::Value = serde_json::from_str(text).unwrap();
    Base64UrlUnpadded::decode_vec(value["priv"].as_str().unwrap()).unwrap()
}

fn pem_body_lines(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| !l.starts_with("-----") && l.len() >= 16)
        .map(str::to_owned)
        .collect()
}

#[track_caller]
fn assert_clean(run: &Run, secrets: &[String], what: &str) {
    let out = run.out();
    for secret in secrets {
        assert!(
            !out.contains(secret.as_str()),
            "{what}: a secret appeared on stdout"
        );
        assert!(
            !run.stderr.contains(secret.as_str()),
            "{what}: a secret appeared on stderr"
        );
    }
}

#[test]
fn secrets_stay_out_of_output_by_default() {
    let dir = Dir::new();
    dir.write("m", b"message");
    dir.write(
        "claims.json",
        r#"{"iss":"https://i.example","aud":"api","sub":"u"}"#,
    );
    // Key generation prints nothing secret, as text or as JSON.
    for args in [
        &["keygen", "--out", "k.jwk"][..],
        &[
            "keygen",
            "--alg",
            "ML-DSA-87",
            "--format",
            "pem",
            "--out",
            "k.pem",
        ],
        &[
            "keygen",
            "--alg",
            "ML-DSA-44",
            "--format",
            "hex",
            "--out",
            "k.hex",
        ],
        &["keygen", "--alg", "ML-KEM-768", "--out", "r.pem"],
        &[
            "keygen",
            "--alg",
            "ML-KEM-1024",
            "--format",
            "hex",
            "--out",
            "r.hex",
        ],
    ] {
        if common::AWS_LC && args.contains(&"--alg") && args.iter().any(|a| a.starts_with("ML-KEM"))
        {
            // No ML-KEM key generation with the AWS-LC backend: the RFC
            // 9935 example key, imported in expanded form, for the PEM key;
            // the hex key is a seed, which the backend refuses.
            if args.contains(&"r.pem") {
                common::kem_keygen(&dir, "ML-KEM-768", "r.pem");
            }
            continue;
        }
        let run = dir.run(args);
        run.expect(0);
        assert_clean(&run, &key_secrets(&dir), &args.join(" "));
        let run = dir.run(&[args, &["--json", "--force"]].concat());
        run.expect(0);
        assert_clean(&run, &key_secrets(&dir), &args.join(" "));
    }
    let secrets = key_secrets(&dir);

    let commands: Vec<Vec<&str>> = vec![
        vec!["sign", "--key", "k.jwk", "m"],
        vec!["sign", "--key", "k.pem", "--out", "m.sig", "m"],
        vec![
            "sign",
            "--key",
            "k.hex",
            "--alg",
            "ML-DSA-44",
            "m",
            "--json",
        ],
        vec!["verify", "--key", "k.pub.pem", "--signature", "m.sig", "m"],
        vec![
            "jwt",
            "sign",
            "--key",
            "k.jwk",
            "--claims",
            "claims.json",
            "--json",
        ],
        vec!["jwt", "sign", "--key", "k.pem", "--claims", "claims.json"],
        vec!["jwk", "thumbprint", "k.jwk"],
        vec!["jwk", "thumbprint", "k.pem", "--json"],
        vec!["jwk", "public", "k.jwk"],
        vec![
            "jwk",
            "public",
            "--set",
            "k.hex",
            "--alg",
            "ML-DSA-44",
            "--json",
        ],
        vec![
            "kem",
            "encapsulate",
            "--key",
            "r.pub.pem",
            "--ciphertext-out",
            "ct",
            "--secret-out",
            "ss",
        ],
        vec![
            "kem",
            "encapsulate",
            "--key",
            "r.pub.pem",
            "--ciphertext-out",
            "-",
            "--secret-out",
            "ss2",
        ],
        vec![
            "kem",
            "decapsulate",
            "--key",
            "r.pem",
            "--ciphertext",
            "ct",
            "--secret-out",
            "ss3",
            "--json",
        ],
        vec!["info"],
        // Error paths that touch private keys.
        vec!["verify", "--key", "k.jwk", "--signature", "m.sig", "m"],
        vec![
            "verify",
            "--key",
            "k.pem",
            "--signature",
            "m.sig",
            "m",
            "--json",
        ],
        vec![
            "jwt",
            "verify",
            "--key",
            "k.jwk",
            "--issuer",
            "x",
            "--audience",
            "y",
            "m",
        ],
        vec![
            "kem",
            "encapsulate",
            "--key",
            "r.pem",
            "--ciphertext-out",
            "c2",
            "--secret-out",
            "s9",
        ],
        vec!["sign", "--key", "k.hex", "m"],
        vec!["sign", "--key", "k.hex", "--alg", "ML-DSA-65", "m"],
        vec!["keygen", "--out", "k.jwk"],
        vec!["jwt", "sign", "--key", "r.pem", "--claims", "claims.json"],
    ];
    for args in &commands {
        let run = dir.run(args);
        assert_clean(&run, &secrets, &args.join(" "));
    }
    // The shared secrets of the KEM runs.
    let mut shared = Vec::new();
    for file in ["ss", "ss2", "ss3"] {
        shared.extend(encodings(&dir.read(file)));
    }
    for args in &commands {
        let run = dir.run(args);
        if args.contains(&"--secret-out") {
            continue; // these make new secrets; checked by their own run above
        }
        assert_clean(&run, &shared, &args.join(" "));
    }
    let run = dir.run(&[
        "kem",
        "decapsulate",
        "--key",
        "r.pem",
        "--ciphertext",
        "ct",
        "--secret-out",
        "ss4",
    ]);
    assert_clean(&run, &encodings(&dir.read("ss4")), "decapsulate");
}

#[test]
fn corrupt_private_keys_are_not_echoed() {
    let dir = Dir::new();
    dir.write("m", b"m");
    dir.run(&["keygen", "--out", "k.jwk"]).expect(0);
    dir.run(&["keygen", "--format", "pem", "--out", "k.pem"])
        .expect(0);
    let jwk = dir.read_string("k.jwk");
    let seed = seed_from_jwk(&jwk);
    let mut secrets = encodings(&seed);
    secrets.extend(pem_body_lines(&dir.read_string("k.pem")));
    let value: serde_json::Value = serde_json::from_str(&jwk).unwrap();
    secrets.push(value["priv"].as_str().unwrap().to_owned());

    // priv that does not match pub; priv too short; a PEM with one
    // character changed; a JWK with a duplicate member.
    let mut mismatched = value.clone();
    mismatched["pub"] = serde_json::Value::String(Base64UrlUnpadded::encode_string(&[7u8; 1952]));
    dir.write("mismatch.jwk", mismatched.to_string());
    let mut short = value.clone();
    short["priv"] = serde_json::Value::String(value["priv"].as_str().unwrap()[..20].to_owned());
    dir.write("short.jwk", short.to_string());
    let pem = dir.read_string("k.pem");
    // The first Base64 character holds the outer SEQUENCE tag.
    let corrupted = pem.replacen("\nM", "\nN", 1);
    assert_ne!(corrupted, pem);
    dir.write("corrupt.pem", corrupted);
    dir.write("dup.jwk", jwk.replacen('{', r#"{"kty":"AKP","#, 1));
    for file in ["mismatch.jwk", "short.jwk", "corrupt.pem", "dup.jwk"] {
        for args in [
            vec!["sign", "--key", file, "m"],
            vec!["sign", "--key", file, "m", "--json"],
            vec!["jwk", "public", file],
            vec!["jwt", "sign", "--key", file, "--claims", "m"],
        ] {
            let run = dir.run(&args);
            assert_eq!(run.code, 3, "{args:?}: {}", run.stderr);
            assert_clean(&run, &secrets, &args.join(" "));
        }
    }
}

/// Every private key in the directory, in every encoding.
fn key_secrets(dir: &Dir) -> Vec<String> {
    let mut secrets = Vec::new();
    let read = |name: &str| std::fs::read_to_string(dir.path(name)).ok();
    if let Some(jwk) = read("k.jwk") {
        secrets.extend(encodings(&seed_from_jwk(&jwk)));
    }
    for pem in ["k.pem", "r.pem"] {
        if let Some(text) = read(pem) {
            secrets.extend(pem_body_lines(&text));
        }
    }
    for hex_file in ["k.hex", "r.hex"] {
        if let Some(text) = read(hex_file) {
            secrets.extend(encodings(&hex_decode(text.trim())));
        }
    }
    secrets
}

fn hex_decode(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
