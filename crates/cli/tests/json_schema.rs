//! `--json` output parses, and every command's object has exactly the
//! members the README documents ("JSON output"). Adding or removing a
//! member must change this test and the README together.

mod common;

use std::collections::BTreeSet;

use common::Dir;
use serde_json::Value;

/// Members every successful object has.
const ENVELOPE: [&str; 5] = ["schema", "command", "ok", "exit_code", "warnings"];

/// The documented members of each command (besides the envelope).
const SCHEMA: &[(&str, &[&str])] = &[
    (
        "info",
        &[
            "version",
            "backend",
            "features",
            "algorithms",
            "profiles",
            "statement",
        ],
    ),
    (
        "keygen",
        &[
            "algorithm",
            "kind",
            "format",
            "private_key",
            "public_key",
            "public_key_text",
            "kid",
            "profile",
        ],
    ),
    (
        "sign",
        &[
            "algorithm",
            "message",
            "message_bytes",
            "context_bytes",
            "signature_bytes",
            "signature_base64",
            "signature_file",
            "hedged",
        ],
    ),
    (
        "verify",
        &[
            "valid",
            "algorithm",
            "message",
            "message_bytes",
            "context_bytes",
        ],
    ),
    (
        "kem encapsulate",
        &[
            "algorithm",
            "ciphertext_bytes",
            "ciphertext_file",
            "ciphertext_base64",
            "shared_secret_bytes",
            "shared_secret_file",
        ],
    ),
    (
        "kem decapsulate",
        &[
            "algorithm",
            "ciphertext_bytes",
            "shared_secret_bytes",
            "shared_secret_file",
        ],
    ),
    (
        "jwt sign",
        &[
            "token",
            "algorithm",
            "kid",
            "token_bytes",
            "header",
            "claims",
            "added_claims",
            "token_file",
        ],
    ),
    (
        "jwt verify",
        &[
            "valid",
            "algorithm",
            "post_quantum",
            "issuer",
            "kid",
            "allow_list",
            "allow_list_source",
            "header",
            "claims",
            "times",
        ],
    ),
    (
        "jwt inspect",
        &[
            "verified",
            "warning",
            "algorithm",
            "post_quantum",
            "token_bytes",
            "signature_bytes",
            "header",
            "claims",
            "times",
        ],
    ),
    (
        "jwk thumbprint",
        &["algorithm", "thumbprint", "thumbprint_uri", "kid"],
    ),
    (
        "jwk public",
        &["algorithm", "kid", "jwk", "jwk_set", "file"],
    ),
    ("policy list", &["profiles", "note"]),
    (
        "policy show",
        &[
            "name",
            "title",
            "status",
            "revised",
            "audience",
            "description",
            "key_establishment",
            "signatures",
            "tokens",
            "tls",
            "basis",
            "note",
        ],
    ),
    (
        "policy check",
        &[
            "profile",
            "algorithm",
            "quantum",
            "date",
            "decisions",
            "permitted",
            "allowed_by",
        ],
    ),
    (
        "doctor",
        &[
            "profile",
            "algorithm",
            "date",
            "transport",
            "claims_bytes",
            "claims_source",
            "header_extra_bytes",
            "sizes",
            "worst_case",
            "checks",
            "exceeded_errors",
            "exceeded_info",
            "fits",
        ],
    ),
    (
        "scan code",
        &[
            "root",
            "profile",
            "date",
            "findings",
            "suppressed",
            "stale_suppressions",
            "suppression_file",
            "excluded",
            "files",
            "notes",
            "complete",
            "strict",
            "strict_failures",
            "cbom",
            "note",
        ],
    ),
];

fn keys(value: &Value) -> BTreeSet<String> {
    value
        .as_object()
        .expect("a JSON object")
        .keys()
        .cloned()
        .collect()
}

#[track_caller]
fn assert_schema(run: &common::Run, command: &str) {
    let json = run.json();
    let expected: BTreeSet<String> = SCHEMA
        .iter()
        .find(|(name, _)| *name == command)
        .unwrap_or_else(|| panic!("no schema for {command}"))
        .1
        .iter()
        .chain(ENVELOPE.iter())
        .map(|s| (*s).to_owned())
        .collect();
    assert_eq!(keys(&json), expected, "members of {command}");
    assert_eq!(json["schema"], 1);
    assert_eq!(json["command"], command);
    assert_eq!(json["exit_code"], run.code);
    assert_eq!(json["ok"], run.code == 0);
    assert!(json["warnings"].is_array());
}

#[test]
fn every_command_matches_its_documented_schema() {
    let dir = Dir::new();
    dir.write("m", b"message");
    dir.write(
        "claims.json",
        r#"{"iss":"https://i.example","aud":"api","sub":"u"}"#,
    );
    let run = |args: &[&str]| {
        let mut all = args.to_vec();
        all.push("--json");
        dir.run(&all)
    };

    assert_schema(run(&["info"]).expect(0), "info");
    assert_schema(run(&["keygen", "--out", "k.jwk"]).expect(0), "keygen");
    if common::AWS_LC {
        // No ML-KEM key generation with the AWS-LC backend: an imported
        // expanded key instead (and the refusal has the error shape).
        common::kem_keygen(&dir, "ML-KEM-768", "r.pem");
    } else {
        assert_schema(
            run(&["keygen", "--alg", "ML-KEM-768", "--out", "r.pem"]).expect(0),
            "keygen",
        );
    }
    assert_schema(
        run(&["sign", "--key", "k.jwk", "--out", "m.sig", "m"]).expect(0),
        "sign",
    );
    assert_schema(run(&["sign", "--key", "k.jwk", "m"]).expect(0), "sign");
    assert_schema(
        run(&["verify", "--key", "k.pub.jwk", "--signature", "m.sig", "m"]).expect(0),
        "verify",
    );
    assert_schema(
        run(&[
            "kem",
            "encapsulate",
            "--key",
            "r.pub.pem",
            "--ciphertext-out",
            "ct",
            "--secret-out",
            "s",
        ])
        .expect(0),
        "kem encapsulate",
    );
    assert_schema(
        run(&[
            "kem",
            "decapsulate",
            "--key",
            "r.pem",
            "--ciphertext",
            "ct",
            "--secret-out",
            "s2",
        ])
        .expect(0),
        "kem decapsulate",
    );
    let signed = run(&["jwt", "sign", "--key", "k.jwk", "--claims", "claims.json"]);
    assert_schema(signed.expect(0), "jwt sign");
    dir.write("t.jwt", signed.json()["token"].as_str().unwrap());
    assert_schema(
        run(&[
            "jwt",
            "verify",
            "--key",
            "k.pub.jwk",
            "--issuer",
            "https://i.example",
            "--audience",
            "api",
            "t.jwt",
        ])
        .expect(0),
        "jwt verify",
    );
    assert_schema(run(&["jwt", "inspect", "t.jwt"]).expect(0), "jwt inspect");
    assert_schema(
        run(&["jwk", "thumbprint", "k.jwk"]).expect(0),
        "jwk thumbprint",
    );
    assert_schema(run(&["jwk", "public", "k.jwk"]).expect(0), "jwk public");
    assert_schema(
        run(&["jwk", "public", "--set", "k.jwk"]).expect(0),
        "jwk public",
    );
    assert_schema(run(&["policy", "list"]).expect(0), "policy list");
    assert_schema(run(&["policy", "show", "pq-web"]).expect(0), "policy show");
    assert_schema(
        run(&["policy", "check", "ML-DSA-65"]).expect(0),
        "policy check",
    );
    // Negative answers are full reports with ok: false.
    assert_schema(run(&["policy", "check", "ES256"]).expect(1), "policy check");
    assert_schema(run(&["doctor"]).expect(0), "doctor");
    assert_schema(
        run(&["doctor", "--transport", "cookie"]).expect(1),
        "doctor",
    );
    // A scan that finds nothing, and one that finds something (`scan tls`
    // is checked in tests/scan_tls.rs, against servers it starts).
    assert_schema(run(&["scan", "code", "m"]).expect(0), "scan code");
    dir.write("jwks.json", r#"{"keys": [{"kty": "RSA", "alg": "RS256"}]}"#);
    assert_schema(run(&["scan", "code", "jwks.json"]).expect(1), "scan code");
}

#[test]
fn errors_have_the_documented_shape() {
    let dir = Dir::new();
    let cases: &[(&[&str], i32, &str)] = &[
        (
            &[
                "verify",
                "--key",
                "missing.jwk",
                "--signature",
                "s",
                "m",
                "--json",
            ],
            3,
            "file-not-found",
        ),
        (
            &["keygen", "--alg", "nope", "--out", "k", "--json"],
            2,
            "usage",
        ),
        (&["policy", "show", "nope", "--json"], 2, "usage"),
        // Errors from the command-line parser itself.
        (&["keygen", "--json"], 2, "usage"),
        (&["frobnicate", "--json"], 2, "usage"),
    ];
    for (args, code, error_code) in cases {
        let run = dir.run(args);
        run.expect(*code);
        let json = run.json();
        assert_eq!(
            keys(&json),
            ["schema", "command", "ok", "exit_code", "error"]
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            "{args:?}"
        );
        assert_eq!(json["ok"], false);
        assert_eq!(json["exit_code"], *code);
        let error = &json["error"];
        for member in ["code", "message", "hint"] {
            assert!(error.get(member).is_some(), "{member} in {args:?}");
        }
        assert_eq!(error["code"], *error_code, "{args:?}");
        assert!(!error["message"].as_str().unwrap().is_empty());
    }
    // A rejected token or signature adds "valid": false (and the token's
    // rejection kind).
    dir.run(&["keygen", "--out", "k.jwk"]).expect(0);
    dir.write("m", b"m");
    dir.write("other", b"o");
    dir.run(&["sign", "--key", "k.jwk", "--out", "s", "m"])
        .expect(0);
    let run = dir.run(&[
        "verify",
        "--key",
        "k.pub.jwk",
        "--signature",
        "s",
        "other",
        "--json",
    ]);
    run.expect(1);
    assert_eq!(run.json()["error"]["valid"], false);
    assert_eq!(run.json()["error"]["code"], "invalid-signature");
}

#[test]
fn help_and_version_are_not_errors() {
    let dir = Dir::new();
    let run = dir.run(&["--version"]);
    run.expect(0);
    assert!(run.out().starts_with("latticegate "));
    // No arguments: help on standard error, usage exit status.
    let run = dir.run(&[]);
    assert_eq!(run.code, 2);
}
