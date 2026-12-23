//! Messages that say what to do next, and inputs classified by structure
//! rather than by text. (Regressions for review findings CLI-4 to CLI-9.)

mod common;

use common::Dir;

fn issuer(dir: &Dir) {
    dir.run(&["keygen", "--out", "k.jwk"]).expect(0);
    dir.write(
        "claims.json",
        r#"{"iss":"https://id.example.com","sub":"u","aud":"api"}"#,
    );
}

/// `--json` usage errors keep clap's whole message (the names of the
/// missing arguments) and name the subcommand, not just `null`.
#[test]
fn json_usage_errors_name_the_missing_argument_and_the_command() {
    let dir = Dir::new();
    let json = dir.run(&["--json", "keygen"]).expect(2).json();
    let message = json["error"]["message"].as_str().unwrap();
    assert!(message.contains("--out"), "message: {message:?}");
    assert_eq!(json["command"], "keygen");
    assert_eq!(json["error"]["hint"], "run `latticegate keygen --help`");

    let json = dir.run(&["--json", "jwt", "verify"]).expect(2).json();
    let message = json["error"]["message"].as_str().unwrap();
    for name in ["--key", "--issuer"] {
        assert!(message.contains(name), "message: {message:?}");
    }
    assert_eq!(json["command"], "jwt verify");

    // A group without its subcommand: say which subcommands exist.
    let json = dir.run(&["--json", "jwt"]).expect(2).json();
    let message = json["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("needs a subcommand"),
        "message: {message:?}"
    );
    assert!(message.contains("verify"), "message: {message:?}");
    assert_eq!(json["command"], "jwt");

    let json = dir
        .run(&["--json", "keygen", "--format", "nope", "--out", "x"])
        .expect(2)
        .json();
    assert!(
        json["error"]["message"]
            .as_str()
            .unwrap()
            .contains("possible values")
    );

    // Nothing recognisable: null.
    let json = dir.run(&["--json", "no-such-command"]).expect(2).json();
    assert!(json["command"].is_null());
}

/// Under a single-algorithm profile, a key of another algorithm is reported
/// against the allow-list and its source, with exit 2, the same as with
/// several --alg values; no flag the user never passed is named.
#[test]
fn key_outside_a_profile_allow_list_is_reported_as_such() {
    let dir = Dir::new();
    issuer(&dir);
    dir.write("t", b"x.y.z");
    let run = dir.run(&[
        "jwt",
        "verify",
        "--key",
        "k.pub.jwk",
        "--profile",
        "cnsa2-strict",
        "--issuer",
        "i",
        "--audience",
        "a",
        "t",
    ]);
    run.expect(2);
    assert!(!run.stderr.contains("was given"), "{}", run.stderr);
    assert!(run.stderr.contains("does not include"), "{}", run.stderr);
    assert!(run.stderr.contains("cnsa2-strict"), "{}", run.stderr);
    let run = dir.run(&[
        "jwt",
        "verify",
        "--key",
        "k.pub.jwk",
        "--alg",
        "ML-DSA-44",
        "--alg",
        "ML-DSA-87",
        "--issuer",
        "i",
        "--audience",
        "a",
        "t",
    ]);
    run.expect(2);

    // A hex public key still takes the profile's only algorithm.
    dir.run(&[
        "keygen",
        "--profile",
        "cnsa2-strict",
        "--format",
        "hex",
        "--out",
        "c.hex",
    ])
    .expect(0);
    dir.write(
        "c-claims.json",
        r#"{"iss":"https://id.example.com","aud":"api"}"#,
    );
    dir.run(&["keygen", "--profile", "cnsa2-strict", "--out", "c.jwk"])
        .expect(0);
    let token = dir.run(&["jwt", "sign", "--key", "c.jwk", "--claims", "c-claims.json"]);
    token.expect(0);
    dir.write("c.jwt", token.out().trim());
    // The hex key is another key, so the signature fails: but the key loads
    // (exit 1, a rejected token, not a usage or input error).
    dir.run(&[
        "jwt",
        "verify",
        "--key",
        "c.pub.hex",
        "--profile",
        "cnsa2-strict",
        "--issuer",
        "https://id.example.com",
        "--audience",
        "api",
        "c.jwt",
    ])
    .expect(1);
}

/// JWKs are classified by their member names, not by searching the text.
#[test]
fn jwks_are_classified_by_member_names() {
    let dir = Dir::new();
    issuer(&dir);
    // A public JWK whose kid is "priv" is a public JWK.
    let mut jwk: serde_json::Value = serde_json::from_str(&dir.read_string("k.pub.jwk")).unwrap();
    jwk["kid"] = "priv".into();
    dir.write("p.jwk", jwk.to_string());
    let run = dir.run(&["jwk", "thumbprint", "p.jwk"]);
    run.expect(0);
    // ... and a JWK Set holding it is usable.
    dir.write("p-set.json", format!(r#"{{"keys":[{jwk}]}}"#));
    let token = dir.run(&[
        "jwt",
        "sign",
        "--key",
        "k.jwk",
        "--claims",
        "claims.json",
        "--kid",
        "priv",
    ]);
    token.expect(0);
    dir.write("t.jwt", token.out().trim());
    dir.run(&[
        "jwt",
        "verify",
        "--key",
        "p-set.json",
        "--issuer",
        "https://id.example.com",
        "--audience",
        "api",
        "t.jwt",
    ])
    .expect(0);

    // A private member spelled with a JSON escape is still a private member.
    let escaped = dir
        .read_string("k.jwk")
        .replace("\"priv\"", "\"\\u0070riv\"");
    dir.write("esc.jwk", &escaped);
    let run = dir.run(&[
        "verify",
        "--key",
        "esc.jwk",
        "--signature",
        "t.jwt",
        "claims.json",
    ]);
    run.expect(3);
    assert!(run.stderr.contains("is a private key"), "{}", run.stderr);
    assert!(
        !run.stderr.contains("from_jwk"),
        "Rust API advice: {}",
        run.stderr
    );
    dir.write(
        "esc-set.json",
        format!(r#"{{"keys":[{}]}}"#, escaped.trim()),
    );
    let run = dir.run(&[
        "jwt",
        "verify",
        "--key",
        "esc-set.json",
        "--issuer",
        "i",
        "--audience",
        "a",
        "t.jwt",
    ]);
    run.expect(3);
    assert!(
        run.stderr.contains("private key material"),
        "{}",
        run.stderr
    );
    // Symmetric key material (`k`) in a set is refused the same way.
    dir.write("oct-set.json", r#"{"keys":[{"kty":"oct","k":"AAAA"}]}"#);
    let run = dir.run(&[
        "jwt",
        "verify",
        "--key",
        "oct-set.json",
        "--issuer",
        "i",
        "--audience",
        "a",
        "t.jwt",
    ]);
    run.expect(3);
    assert!(
        run.stderr.contains("private key material"),
        "{}",
        run.stderr
    );
}

/// A JWK Set with no usable key says why each key was skipped.
#[test]
fn unusable_jwk_set_says_why() {
    let dir = Dir::new();
    dir.write(
        "set.json",
        r#"{"keys":[{"kty":"AKP","alg":"ML-DSA-65","pub":"AA"}]}"#,
    );
    dir.write("t", b"x.y.z");
    let args = [
        "jwt",
        "verify",
        "--key",
        "set.json",
        "--issuer",
        "i",
        "--audience",
        "a",
        "t",
    ];
    let run = dir.run(&args);
    run.expect(3);
    assert!(run.stderr.contains("key #0 skipped"), "{}", run.stderr);
    assert!(run.stderr.contains("wrong length"), "{}", run.stderr);
    let mut json_args = vec!["--json"];
    json_args.extend(args);
    let json = dir.run(&json_args).expect(3).json();
    assert_eq!(json["error"]["code"], "no-usable-keys");
    assert_eq!(json["error"]["skipped"].as_array().unwrap().len(), 1);
}

/// The verified `sub` is shown without control characters, so a token
/// cannot drive the operator's terminal.
#[test]
fn verified_subject_is_shown_without_control_characters() {
    let dir = Dir::new();
    dir.run(&["keygen", "--out", "k.jwk"]).expect(0);
    dir.write(
        "claims.json",
        "{\"iss\":\"https://id.example.com\",\"aud\":\"api\",\
         \"sub\":\"u\\u001b[2J\\u001b]0;x\\u0007\"}",
    );
    let token = dir.run(&["jwt", "sign", "--key", "k.jwk", "--claims", "claims.json"]);
    token.expect(0);
    dir.write("t.jwt", token.out().trim());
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
    let out = run.out();
    let subject = out.lines().find(|l| l.contains("subject:")).unwrap();
    assert!(!subject.chars().any(char::is_control), "{subject:?}");
    assert!(
        subject.contains(r"u\u001b[2J\u001b]0;x\u0007"),
        "{subject:?}"
    );
    // Escaped as JSON in the claims block and in --json output.
    assert!(!out.contains('\u{1b}'), "raw ESC on stdout");
}

/// `doctor --alg` refuses sizes that overflow, as the profile path does.
#[test]
fn doctor_single_algorithm_refuses_overflowing_sizes() {
    let dir = Dir::new();
    let max = usize::MAX.to_string();
    for args in [
        vec!["doctor", "--alg", "ML-DSA-87", "--kid-len", max.as_str()],
        vec![
            "doctor",
            "--alg",
            "ML-DSA-87",
            "--other-headers-bytes",
            max.as_str(),
        ],
        vec![
            "doctor",
            "--alg",
            "ML-DSA-87",
            "--request-line-bytes",
            max.as_str(),
        ],
        vec!["doctor", "--kid-len", max.as_str()],
    ] {
        let run = dir.run(&args);
        run.expect(2);
        assert!(run.stderr.contains("overflows"), "{args:?}: {}", run.stderr);
        assert!(!run.out().contains(max.as_str()), "{args:?}: {}", run.out());
    }
}

/// Signing an empty standard input (a script that forgot FILE) works, as
/// the empty message is a message, but says so.
#[test]
fn signing_empty_stdin_warns() {
    let dir = Dir::new();
    dir.run(&["keygen", "--out", "k.jwk"]).expect(0);
    let run = dir.run(&["sign", "--key", "k.jwk", "--out", "e.sig"]);
    run.expect(0);
    assert!(
        run.stderr
            .contains("warning: the message read from standard input is empty")
    );
    let run = dir.run_stdin(&["sign", "--key", "k.jwk", "--out", "f.sig"], b"data");
    run.expect(0);
    assert!(!run.stderr.contains("warning"), "{}", run.stderr);
}
