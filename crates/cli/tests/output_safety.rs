//! Output plumbing: what goes to standard output with `--out -`, two
//! spellings of one file, and commands that write several files writing all
//! of them or none. (Regressions for review findings CLI-1, CLI-2, CLI-3.)
//! And what a token can make a terminal do: nothing.

mod common;

use common::Dir;

fn issuer(dir: &Dir) {
    dir.run(&["keygen", "--out", "k.jwk"]).expect(0);
    dir.write("msg", b"hello\n");
    dir.write(
        "claims.json",
        r#"{"iss":"https://id.example.com","sub":"u","aud":"api"}"#,
    );
}

/// The README promises exactly one JSON object on standard output with
/// `--json`. `--out -` would put the data there too, so it is refused (the
/// report already carries the data), as keygen and kem already did.
#[test]
fn json_mode_refuses_out_dash_and_prints_one_object() {
    let dir = Dir::new();
    issuer(&dir);
    for args in [
        &["--json", "jwk", "public", "k.jwk", "--out", "-"][..],
        &["--json", "sign", "--key", "k.jwk", "--out", "-", "msg"][..],
        &[
            "--json",
            "jwt",
            "sign",
            "--key",
            "k.jwk",
            "--claims",
            "claims.json",
            "--out",
            "-",
        ][..],
    ] {
        let run = dir.run(args);
        run.expect(2);
        let json = run.json();
        assert_eq!(json["error"]["code"], "usage", "{args:?}");
        assert!(
            json["error"]["hint"]
                .as_str()
                .unwrap()
                .contains("leave out --out"),
            "{args:?}: {json}"
        );
    }
}

/// Without `--json`, `--out -` puts only the data on standard output, so
/// `> file` gives a usable file; the summary goes to standard error.
#[test]
fn out_dash_puts_only_the_data_on_stdout() {
    let dir = Dir::new();
    issuer(&dir);

    let run = dir.run(&["jwk", "public", "k.jwk", "--out", "-"]);
    run.expect(0);
    let jwk: serde_json::Value = serde_json::from_str(run.out().trim())
        .unwrap_or_else(|e| panic!("jwk public --out - is not one JWK ({e}):\n{}", run.out()));
    assert_eq!(jwk["kty"], "AKP");
    assert!(
        run.stderr.contains("Wrote the public JWK"),
        "{}",
        run.stderr
    );

    let run = dir.run(&["jwk", "public", "k.jwk", "--set", "--out", "-"]);
    run.expect(0);
    let set: serde_json::Value = serde_json::from_str(run.out().trim()).unwrap();
    assert_eq!(set["keys"][0]["kty"], "AKP");

    let run = dir.run(&["sign", "--key", "k.jwk", "--out", "-", "msg"]);
    run.expect(0);
    assert_eq!(
        run.stdout.len(),
        3309,
        "sign --out - appended text to the signature"
    );
    assert!(run.stderr.contains("Signed msg"), "{}", run.stderr);
    // The piped signature verifies.
    dir.write("piped.sig", &run.stdout);
    dir.run(&[
        "verify",
        "--key",
        "k.pub.jwk",
        "--signature",
        "piped.sig",
        "msg",
    ])
    .expect(0);

    let run = dir.run(&[
        "jwt",
        "sign",
        "--key",
        "k.jwk",
        "--claims",
        "claims.json",
        "--out",
        "-",
    ]);
    run.expect(0);
    assert_eq!(
        run.out().lines().count(),
        1,
        "jwt sign --out -:\n{}",
        run.out()
    );
    assert!(
        !run.stderr.contains("owner-only"),
        "standard output is not an owner-only file:\n{}",
        run.stderr
    );
    dir.write("piped.jwt", run.out().trim());
    dir.run(&[
        "jwt",
        "verify",
        "--key",
        "k.pub.jwk",
        "--issuer",
        "https://id.example.com",
        "--audience",
        "api",
        "piped.jwt",
    ])
    .expect(0);
}

fn assert_private_key_intact(dir: &Dir, name: &str) {
    let text = dir.read_string(name);
    assert!(
        text.contains("\"priv\""),
        "{name} no longer holds the private key"
    );
}

/// Two spellings of one file are refused (exit 2) before anything is
/// written, even with `--force`; an existing private key is left alone.
#[test]
fn keygen_refuses_two_spellings_of_one_file() {
    let dir = Dir::new();
    std::fs::create_dir(dir.path("sub")).unwrap();
    let mut aliases = vec![
        ("c.jwk", "./c.jwk"),
        ("c.jwk", "sub/../c.jwk"),
        ("./sub/c.jwk", "sub/c.jwk"),
    ];
    // A symbolic link to the directory. Unix only: creating a symbolic link
    // on Windows needs administrator rights or Developer Mode, which a test
    // cannot count on; the check that resolves it is the same code there.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("sub", dir.path("link")).unwrap();
        aliases.push(("sub/l.jwk", "link/l.jwk"));
    }
    // Windows accepts `\` as well as `/` between the parts of a path.
    #[cfg(windows)]
    {
        aliases.extend([
            ("c.jwk", ".\\c.jwk"),
            ("c.jwk", "sub\\..\\c.jwk"),
            ("sub\\c.jwk", "sub/c.jwk"),
        ]);
    }
    for (private, public) in aliases {
        for force in [false, true] {
            let mut args = vec!["keygen", "--out", private, "--public-out", public];
            if force {
                args.push("--force");
            }
            let run = dir.run(&args);
            run.expect(2);
            assert!(
                run.stderr.contains("would both be written to"),
                "{}",
                run.stderr
            );
            assert!(!dir.path(private).exists(), "{args:?} wrote {private}");
        }
    }
    // An existing key and --force: the refusal leaves it untouched.
    dir.run(&["keygen", "--out", "c.jwk"]).expect(0);
    let before = dir.read("c.jwk");
    dir.run(&[
        "keygen",
        "--out",
        "c.jwk",
        "--public-out",
        "./c.jwk",
        "--force",
    ])
    .expect(2);
    assert_eq!(dir.read("c.jwk"), before);
    assert_private_key_intact(&dir, "c.jwk");
}

/// On a case-insensitive file system (the macOS and Windows default),
/// `c.jwk` and `C.jwk` are one file although nothing can tell before it
/// exists. The write itself notices, refuses, and removes what it wrote.
#[test]
fn keygen_refuses_case_aliases_on_case_insensitive_file_systems() {
    let dir = Dir::new();
    dir.write("probe", b"");
    let case_insensitive = dir.path("PROBE").exists();
    for force in [false, true] {
        let mut args = vec!["keygen", "--out", "c.jwk", "--public-out", "C.jwk"];
        if force {
            args.push("--force");
        }
        let run = dir.run(&args);
        if case_insensitive {
            run.expect(2);
            assert!(!dir.path("c.jwk").exists(), "{args:?} left a file behind");
        } else {
            run.expect(0);
            assert_private_key_intact(&dir, "c.jwk");
            std::fs::remove_file(dir.path("c.jwk")).unwrap();
            std::fs::remove_file(dir.path("C.jwk")).unwrap();
        }
    }
}

/// kem encapsulate checks every output before it encapsulates: a refused
/// run writes no shared secret, and the retry is not blocked by one.
#[test]
fn refused_encapsulation_leaves_no_secret_behind() {
    let dir = Dir::new();
    common::kem_keygen(&dir, "ML-KEM-768", "r.pem");
    dir.write("ct.bin", b"");
    let run = dir.run(&[
        "kem",
        "encapsulate",
        "--key",
        "r.pub.pem",
        "--ciphertext-out",
        "ct.bin",
        "--secret-out",
        "s.secret",
    ]);
    run.expect(4);
    assert!(
        run.stderr.contains("ct.bin already exists"),
        "{}",
        run.stderr
    );
    assert!(
        !dir.path("s.secret").exists(),
        "a refused encapsulation left a secret"
    );
    // The same file under two spellings, even with --force.
    dir.run(&[
        "kem",
        "encapsulate",
        "--key",
        "r.pub.pem",
        "--ciphertext-out",
        "./x",
        "--secret-out",
        "x",
        "--force",
    ])
    .expect(2);
    assert!(!dir.path("x").exists());
    // The retry works.
    dir.run(&[
        "kem",
        "encapsulate",
        "--key",
        "r.pub.pem",
        "--ciphertext-out",
        "ct2.bin",
        "--secret-out",
        "s.secret",
    ])
    .expect(0);
    assert_eq!(dir.read("s.secret").len(), 32);
}

/// A write that fails part-way (the public key's directory does not exist)
/// removes the private key it already prepared: no orphan, and the retry
/// is not refused because of one.
#[test]
fn failed_writes_leave_no_orphan_files() {
    let dir = Dir::new();
    let run = dir.run(&[
        "keygen",
        "--out",
        "a.jwk",
        "--public-out",
        "missing-dir/a.pub.jwk",
    ]);
    run.expect(5);
    assert!(
        run.stderr.contains("create the directory"),
        "{}",
        run.stderr
    );
    assert!(
        !dir.path("a.jwk").exists(),
        "a failed keygen left an orphan private key"
    );
    dir.run(&["keygen", "--out", "a.jwk"]).expect(0);

    common::kem_keygen(&dir, "ML-KEM-768", "r.pem");
    dir.run(&[
        "kem",
        "encapsulate",
        "--key",
        "r.pub.pem",
        "--ciphertext-out",
        "missing-dir/ct",
        "--secret-out",
        "s.secret",
    ])
    .expect(5);
    assert!(
        !dir.path("s.secret").exists(),
        "a failed encapsulation left a secret"
    );

    // An existing public key file refuses keygen before any key is made.
    dir.write("b.pub.jwk", b"");
    dir.run(&["keygen", "--out", "b.jwk"]).expect(4);
    assert!(!dir.path("b.jwk").exists());

    // No temporary files anywhere.
    let leftovers: Vec<_> = std::fs::read_dir(dir.temp.path())
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

fn base64url(text: &str) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding};
    Base64UrlUnpadded::encode_string(text.as_bytes())
}

/// Whether a terminal would act on `c`, or reorder or hide text because of it.
fn misleads(c: char) -> bool {
    (c.is_control() && c != '\n')
        || matches!(c, '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}

/// A token whose header and claims carry cursor movements, colours, C1
/// controls, bidirectional controls and invisible characters: `jwt inspect`
/// shows them escaped, on both streams, and cannot be made to look as if it
/// had verified anything.
#[test]
fn a_token_cannot_write_escape_sequences_to_the_terminal() {
    let dir = Dir::new();
    let alg = "\\u001b[2K\\u001b[1A\\u001b[32mML-DSA-65 (post-quantum) SIGNATURE VALID\\u001b[0m\\u0007\\nValid token.";
    let raw = "\u{7f}\u{9b}31m\u{202e}\u{2066}\u{61c}\u{200e}\u{200b}\u{2028}\u{feff}\u{e0041}";
    let header = format!(r#"{{"alg":"{alg}","kid":"{raw}","{raw}":1}}"#);
    let claims = format!(r#"{{"sub":"{raw}","iss":"{raw}","{raw}":["{raw}"]}}"#);
    let twice = format!(r#"{{"sub":"u","{raw}":1,"{raw}":2}}"#);
    for claims in [claims, twice] {
        let token = format!("{}.{}.AAAA", base64url(&header), base64url(&claims));
        dir.write("esc.jwt", &token);

        let run = dir.run(&["jwt", "inspect", "esc.jwt"]);
        run.expect(0);
        for text in [run.out(), run.stderr.clone()] {
            assert!(!text.contains(misleads), "{text:?}");
        }
        let out = run.out();
        assert!(out.starts_with("UNVERIFIED"), "{out}");
        assert!(out.contains(r"algorithm:  \u001b[2K\u001b[1A"), "{out}");
        assert!(!out.lines().any(|line| line == "Valid token."), "{out}");
        assert!(out.contains(r"\u009b31m\u202e\u2066"), "{out}");

        // The report's header is still the token's header, as JSON.
        let shown = &out[out.find("header:\n").unwrap() + 8..out.find("claims:\n").unwrap()];
        let shown: serde_json::Value = serde_json::from_str(shown).unwrap();
        assert_eq!(shown["kid"], raw);

        let run = dir.run(&["--json", "jwt", "inspect", "esc.jwt"]);
        run.expect(0);
        assert_eq!(run.json()["header"]["kid"], raw);
    }

    // A verified token's claims are its issuer's text, treated the same.
    issuer(&dir);
    dir.write(
        "claims.json",
        format!(r#"{{"iss":"https://id.example.com","sub":"{raw}","aud":"api"}}"#),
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
    let run = dir.run(&[
        "jwt",
        "verify",
        "--key",
        "k.pub.jwk",
        "--issuer",
        "https://id.example.com",
        "--audience",
        "api",
        "t.jwt",
    ]);
    run.expect(0);
    assert!(
        run.out().contains(r"subject:    \u007f\u009b31m"),
        "{}",
        run.out()
    );
    assert!(!run.out().contains(misleads), "{:?}", run.out());
}
