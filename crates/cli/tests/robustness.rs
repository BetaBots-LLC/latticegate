//! Arbitrary and mutated bytes into every input the tool parses, through
//! the real binary: key files (every format), signatures, ciphertexts,
//! tokens and claims. Nothing may panic; every run ends with a documented
//! exit status. (The parsers are also run in-process, many more times, by
//! the unit tests in `src/fuzz.rs`.)

mod common;

use common::{Dir, Rng};

const ROUNDS: usize = 40;

#[track_caller]
fn assert_handled(run: &common::Run, what: &str) {
    assert!(
        matches!(run.code, 0..=3),
        "{what}: exit {} (a panic exits 101)\n{}",
        run.code,
        run.stderr
    );
    assert!(!run.stderr.contains("panicked"), "{what}: {}", run.stderr);
}

fn mutate(rng: &mut Rng, original: &[u8]) -> Vec<u8> {
    let mut bytes = original.to_vec();
    match rng.below(4) {
        0 => {
            // Flip a few bytes.
            for _ in 0..=rng.below(4) {
                if !bytes.is_empty() {
                    let i = rng.below(bytes.len());
                    bytes[i] ^= 1 << rng.below(8);
                }
            }
        }
        1 => {
            let keep = rng.below(bytes.len() + 1);
            bytes.truncate(keep);
        }
        2 => {
            let n = rng.below(64);
            let extra = rng.bytes(n);
            let at = rng.below(bytes.len() + 1);
            bytes.splice(at..at, extra);
        }
        _ => {
            // Replace a printable character with another printable one.
            if !bytes.is_empty() {
                let i = rng.below(bytes.len());
                let alphabet = b" {}[]\",:.-_=+/0aZ\n";
                bytes[i] = alphabet[rng.below(alphabet.len())];
            }
        }
    }
    bytes
}

#[test]
fn random_and_mutated_inputs_never_panic() {
    let dir = Dir::new();
    let mut rng = Rng::new(0x1a77_1ce6_a7e0_0001);
    dir.write("m", b"message");
    dir.write("claims.json", r#"{"iss":"https://i.example","aud":"api"}"#);
    dir.run(&["keygen", "--out", "k.jwk"]).expect(0);
    dir.run(&["keygen", "--format", "pem", "--out", "k.pem"])
        .expect(0);
    dir.run(&["keygen", "--alg", "ML-KEM-768", "--out", "r.pem"])
        .expect(0);
    dir.run(&["sign", "--key", "k.jwk", "--out", "m.sig", "m"])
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
    let token = dir
        .run(&["jwt", "sign", "--key", "k.jwk", "--claims", "claims.json"])
        .out();
    dir.write("token.jwt", token.trim());

    let seeds: Vec<(&str, Vec<u8>)> = [
        "k.jwk",
        "k.pub.jwk",
        "k.pem",
        "k.pub.pem",
        "r.pem",
        "r.pub.pem",
        "m.sig",
        "ct",
        "token.jwt",
        "claims.json",
    ]
    .iter()
    .map(|name| (*name, dir.read(name)))
    .collect();

    for round in 0..ROUNDS {
        // Half random bytes, half mutations of a valid file of each kind.
        let fuzz = |rng: &mut Rng, name: &str| -> Vec<u8> {
            if round % 2 == 0 {
                let len = rng.below(5000);
                rng.bytes(len)
            } else {
                let original = &seeds.iter().find(|(n, _)| *n == name).unwrap().1;
                mutate(rng, original)
            }
        };
        let cases: Vec<(&str, &str, Vec<&str>)> = vec![
            ("k.jwk", "fk", vec!["sign", "--key", "fk", "m"]),
            ("k.pem", "fk", vec!["sign", "--key", "fk", "m", "--json"]),
            (
                "k.pub.jwk",
                "fk",
                vec!["verify", "--key", "fk", "--signature", "m.sig", "m"],
            ),
            ("k.pub.pem", "fk", vec!["jwk", "thumbprint", "fk"]),
            ("k.jwk", "fk", vec!["jwk", "public", "--set", "fk"]),
            (
                "r.pem",
                "fk",
                vec![
                    "kem",
                    "decapsulate",
                    "--key",
                    "fk",
                    "--ciphertext",
                    "ct",
                    "--secret-out",
                    "s-out",
                    "--force",
                ],
            ),
            (
                "r.pub.pem",
                "fk",
                vec![
                    "kem",
                    "encapsulate",
                    "--key",
                    "fk",
                    "--ciphertext-out",
                    "c-out",
                    "--secret-out",
                    "s-out",
                    "--force",
                ],
            ),
            (
                "m.sig",
                "fs",
                vec!["verify", "--key", "k.pub.jwk", "--signature", "fs", "m"],
            ),
            (
                "ct",
                "fs",
                vec![
                    "kem",
                    "decapsulate",
                    "--key",
                    "r.pem",
                    "--ciphertext",
                    "fs",
                    "--secret-out",
                    "s-out",
                    "--force",
                ],
            ),
            ("token.jwt", "ft", vec!["jwt", "inspect", "ft"]),
            ("token.jwt", "ft", vec!["jwt", "inspect", "ft", "--json"]),
            (
                "token.jwt",
                "ft",
                vec![
                    "jwt",
                    "verify",
                    "--key",
                    "k.pub.jwk",
                    "--issuer",
                    "https://i.example",
                    "--audience",
                    "api",
                    "ft",
                ],
            ),
            (
                "k.pub.jwk",
                "fk",
                vec![
                    "jwt",
                    "verify",
                    "--key",
                    "fk",
                    "--issuer",
                    "https://i.example",
                    "--audience",
                    "api",
                    "token.jwt",
                ],
            ),
            (
                "claims.json",
                "fc",
                vec!["jwt", "sign", "--key", "k.jwk", "--claims", "fc"],
            ),
            ("claims.json", "fc", vec!["doctor", "--claims", "fc"]),
        ];
        for (seed, file, args) in cases {
            let data = fuzz(&mut rng, seed);
            dir.write(file, &data);
            let run = dir.run(&args);
            assert_handled(&run, &format!("round {round}: {}", args.join(" ")));
            // Random data on standard input too.
            if args.first() == Some(&"jwt") && args.get(1) == Some(&"inspect") {
                let run = dir.run_stdin(&["jwt", "inspect"], &data);
                assert_handled(&run, "jwt inspect from stdin");
            }
        }
    }
}

#[test]
fn random_command_lines_never_panic() {
    let dir = Dir::new();
    let mut rng = Rng::new(7);
    let words = [
        "keygen",
        "sign",
        "verify",
        "kem",
        "encapsulate",
        "decapsulate",
        "jwt",
        "inspect",
        "jwk",
        "public",
        "thumbprint",
        "policy",
        "check",
        "show",
        "list",
        "doctor",
        "info",
        "--alg",
        "--key",
        "--out",
        "--json",
        "--format",
        "--profile",
        "--date",
        "--role",
        "--transport",
        "ML-DSA-65",
        "ES256",
        "-",
        "x",
        "2031-01-01",
        "--claims-bytes",
        "99999999999999999999",
        "0",
        "--rsa-bits",
        "1",
        "--kid-len",
        "18446744073709551615",
        "--other-headers-bytes",
        "--leeway",
        "--now",
        "-9223372036854775808",
        "cookie",
        "dpop",
        "\u{fffd}",
    ];
    for _ in 0..200 {
        let len = rng.below(7);
        let args: Vec<&str> = (0..len).map(|_| words[rng.below(words.len())]).collect();
        // Never run commands that would wait on a terminal or write keys
        // into the working tree; the scratch directory is fine.
        let run = dir.run(&args);
        assert!(
            matches!(run.code, 0..=5),
            "{args:?}: exit {}\n{}",
            run.code,
            run.stderr
        );
        assert!(!run.stderr.contains("panicked"), "{args:?}: {}", run.stderr);
    }
}
