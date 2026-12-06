//! `policy` at the boundary dates of the profiles, and `doctor` failing on
//! an oversized cookie token, predicting real token sizes exactly, and
//! agreeing with the policy crate.

mod common;

use common::Dir;

fn check(dir: &Dir, args: &[&str]) -> (i32, serde_json::Value) {
    let mut all = vec!["policy", "check", "--json"];
    all.extend(args);
    let run = dir.run(&all);
    assert!(run.code == 0 || run.code == 1, "{run:?}");
    (run.code, run.json())
}

fn labels(json: &serde_json::Value) -> Vec<String> {
    json["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["decision"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn policy_check_at_boundary_dates() {
    let dir = Dir::new();
    // nist-default: classical signatures "deprecated after 2030-12-31,
    // disallowed after 2035-12-31" (NIST IR 8547). "After" is literal.
    let cases = [
        ("2030-12-31", 0, "allowed"),
        ("2031-01-01", 0, "deprecated"),
        ("2035-12-31", 0, "deprecated"),
        ("2036-01-01", 1, "denied"),
    ];
    for (date, code, label) in cases {
        let (got, json) = check(
            &dir,
            &[
                "ES256",
                "--profile",
                "nist-default",
                "--role",
                "verify",
                "--date",
                date,
            ],
        );
        assert_eq!(
            (got, labels(&json)),
            (code, vec![label.to_owned()]),
            "{date}"
        );
        assert_eq!(json["date"], date);
    }
    // Deprecated fails only with --fail-on-deprecated.
    let (code, _) = check(
        &dir,
        &[
            "ES256",
            "--profile",
            "nist-default",
            "--date",
            "2031-01-01",
            "--fail-on-deprecated",
        ],
    );
    assert_eq!(code, 1);
    let (code, json) = check(
        &dir,
        &["ES256", "--profile", "nist-default", "--date", "2031-01-01"],
    );
    assert_eq!(code, 0);
    assert_eq!(json["decisions"][0]["until"], "2035-12-31");
    // cnsa2-transitional: classical deprecated after 2026-12-31; classical
    // signatures disallowed after 2031-12-31, key establishment after
    // 2030-12-31.
    for (date, label) in [("2026-12-31", "allowed"), ("2027-01-01", "deprecated")] {
        let (_, json) = check(
            &dir,
            &[
                "ES384",
                "--profile",
                "cnsa2-transitional",
                "--role",
                "verify",
                "--date",
                date,
            ],
        );
        assert_eq!(labels(&json), vec![label.to_owned()], "{date}");
    }
    let (code, _) = check(
        &dir,
        &[
            "secp384r1",
            "--profile",
            "cnsa2-transitional",
            "--date",
            "2030-12-31",
        ],
    );
    assert_eq!(code, 0);
    let (code, _) = check(
        &dir,
        &[
            "secp384r1",
            "--profile",
            "cnsa2-transitional",
            "--date",
            "2031-01-01",
        ],
    );
    assert_eq!(code, 1);
    // Without --role, both signature roles are decided.
    let (code, json) = check(&dir, &["ML-DSA-87"]);
    assert_eq!(code, 1, "pq-web does not list ML-DSA-87");
    assert_eq!(labels(&json), vec!["denied", "denied"]);
    assert!(
        json["allowed_by"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == "cnsa2-strict")
    );
    let (code, json) = check(&dir, &["ML-KEM-768", "--profile", "pq-web"]);
    assert_eq!((code, labels(&json)), (0, vec!["allowed".to_owned()]));
    // Every decision cites its sources.
    let (_, json) = check(&dir, &["ML-DSA-65", "--profile", "nist-default"]);
    let basis = json["decisions"][0]["basis"].as_array().unwrap();
    assert!(!basis.is_empty());
    assert!(
        basis
            .iter()
            .all(|b| b["url"].as_str().unwrap().starts_with("https://"))
    );
}

#[test]
fn policy_errors_and_listings() {
    let dir = Dir::new();
    let run = dir.run(&["policy", "check", "mldsa65"]);
    run.expect(2);
    assert!(
        run.stderr.contains("did you mean \"ML-DSA-65\"?"),
        "suggests the right name: {}",
        run.stderr
    );
    dir.run(&["policy", "check", "ML-DSA-65", "--profile", "nope"])
        .expect(2);
    dir.run(&["policy", "check", "ML-DSA-65", "--date", "2031-13-01"])
        .expect(2);
    dir.run(&["policy", "show", "nope"]).expect(2);
    let run = dir.run(&["policy", "list", "--json"]);
    run.expect(0);
    let names: Vec<String> = run.json()["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, latticegate_policy::BUILTIN_NAMES);
    for name in latticegate_policy::BUILTIN_NAMES {
        let run = dir.run(&["policy", "show", name]);
        run.expect(0);
        assert!(run.out().contains("Sources:"));
        assert!(run.out().contains("https://"));
        let run = dir.run(&["policy", "show", name, "--json"]);
        run.expect(0);
        assert_eq!(run.json()["name"], *name);
    }
}

#[test]
fn doctor_fails_an_oversized_cookie_token() {
    let dir = Dir::new();
    let run = dir.run(&["doctor", "--transport", "cookie", "--json"]);
    run.expect(1);
    let json = run.json();
    assert_eq!(json["fits"], false);
    let cookie = json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "cookie-rfc6265")
        .unwrap();
    assert_eq!(cookie["exceeded"], true);
    assert_eq!(cookie["limit_bytes"], 4096);
    assert_eq!(cookie["algorithm"], "ML-DSA-65");
    assert!(cookie["url"].as_str().unwrap().contains("rfc6265"));
    let human = dir.run(&["doctor", "--transport", "cookie"]);
    human.expect(1);
    assert!(human.out().contains("EXCEEDED"));
    assert!(human.out().contains("DOES NOT FIT"));
    // Bearer tokens under pq-web fit (the HTTP/2 table note is informational).
    let run = dir.run(&["doctor", "--json"]);
    run.expect(0);
    assert_eq!(run.json()["fits"], true);
    // DPoP proofs embed the public key: ML-DSA-65 breaks nginx's 8 KiB.
    let run = dir.run(&["doctor", "--transport", "dpop", "--json"]);
    run.expect(1);
    let nginx = run.json()["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "nginx-header-buffer")
        .cloned()
        .unwrap();
    assert_eq!(nginx["exceeded"], true);
    // Other request headers count toward whole-request limits.
    let run = dir.run(&[
        "doctor",
        "--alg",
        "ML-DSA-44",
        "--other-headers-bytes",
        "6000",
        "--json",
    ]);
    run.expect(1);
    let failed: Vec<String> = run.json()["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["exceeded"] == true && c["severity"] == "error")
        .map(|c| c["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(failed, ["aws-apigw-rest-private"]);
    // Bad arguments.
    dir.run(&["doctor", "--alg", "ML-KEM-768"]).expect(2);
    dir.run(&["doctor", "--alg", "nope"]).expect(2);
    dir.run(&["doctor", "--profile", "pq-web", "--alg", "ML-DSA-65"])
        .expect(2);
    dir.write("bad.json", "[]");
    dir.run(&["doctor", "--claims", "bad.json"]).expect(3);
}

#[test]
fn doctor_predicts_real_token_sizes_exactly() {
    let dir = Dir::new();
    dir.write(
        "claims.json",
        r#"{"iss":"https://id.example.com","sub":"user-123","aud":["orders-api","billing"],"roles":["admin"]}"#,
    );
    for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
        dir.run(&["keygen", "--alg", alg, "--out", &format!("{alg}.jwk")])
            .expect(0);
        let token = dir.run(&[
            "jwt",
            "sign",
            "--key",
            &format!("{alg}.jwk"),
            "--claims",
            "claims.json",
        ]);
        token.expect(0);
        let run = dir.run(&["doctor", "--alg", alg, "--claims", "claims.json", "--json"]);
        let predicted = run.json()["sizes"][0]["token_bytes"].as_u64().unwrap();
        assert_eq!(
            usize::try_from(predicted).unwrap(),
            token.out().trim().len(),
            "{alg}"
        );
    }
}

#[test]
fn doctor_single_algorithm_agrees_with_the_policy_crate() {
    // cnsa2-strict accepts exactly one JOSE algorithm, ML-DSA-87, so the
    // profile path (latticegate_policy::size::check_token) and this tool's
    // single-algorithm path must measure every documented limit alike.
    let dir = Dir::new();
    for transport in ["bearer", "cookie", "dpop"] {
        let common = [
            "--transport",
            transport,
            "--other-headers-bytes",
            "700",
            "--request-line-bytes",
            "40",
            "--json",
        ];
        let mut a = vec!["doctor", "--profile", "cnsa2-strict"];
        a.extend(common);
        let mut b = vec!["doctor", "--alg", "ML-DSA-87"];
        b.extend(common);
        let profile = dir.run(&a).json();
        let single = dir.run(&b).json();
        let limits = |json: &serde_json::Value| -> Vec<serde_json::Value> {
            json["checks"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|c| !c["id"].as_str().unwrap().starts_with("profile:"))
                .cloned()
                .collect()
        };
        assert_eq!(limits(&profile), limits(&single), "{transport}");
        assert_eq!(profile["sizes"], single["sizes"], "{transport}");
    }
}

/// Issue #10: `policy check` and `doctor --alg` suggest the registry's
/// closest name, the same one the Rust API (`registry::suggest`) gives, as
/// text and as `did_you_mean` in `--json` output.
#[test]
fn unknown_names_get_the_registrys_suggestion() {
    let dir = Dir::new();
    for (typo, expected) in [
        ("mldsa65", "ML-DSA-65"),
        ("ml_dsa_44", "ML-DSA-44"),
        ("RS257", "RS256"),
        ("es-256", "ES256"),
        ("ML-DSA-44-ed25519", "ML-DSA-44-Ed25519"),
    ] {
        assert_eq!(
            latticegate_policy::registry::suggest(typo),
            Some(expected),
            "{typo}"
        );
        for command in [vec!["policy", "check", typo], vec!["doctor", "--alg", typo]] {
            let run = dir.run(&command);
            run.expect(2);
            assert!(
                run.stderr
                    .contains(&format!("did you mean \"{expected}\"?")),
                "{command:?}: {}",
                run.stderr
            );
            let mut json_command = command.clone();
            json_command.push("--json");
            let run = dir.run(&json_command);
            run.expect(2);
            let error = &run.json()["error"];
            assert_eq!(error["did_you_mean"], expected, "{command:?}");
            assert_eq!(error["code"], "usage");
            assert!(
                error["hint"].as_str().unwrap().contains(expected),
                "{error}"
            );
        }
    }
    // The KEM names only the registry knows.
    let run = dir.run(&["policy", "check", "mlkem512", "--json"]);
    assert_eq!(run.json()["error"]["did_you_mean"], "MLKEM512");
    let run = dir.run(&["policy", "check", "ml_kem_512", "--json"]);
    assert_eq!(run.json()["error"]["did_you_mean"], "ML-KEM-512");
}

#[test]
fn names_that_are_not_typos_get_no_suggestion() {
    let dir = Dir::new();
    for name in [
        "HS256",
        "ES256K",
        "secp256k1",
        "Dilithium3",
        "ML-DSA-45",
        "none",
    ] {
        assert_eq!(latticegate_policy::registry::suggest(name), None, "{name}");
        for command in [vec!["policy", "check", name], vec!["doctor", "--alg", name]] {
            let run = dir.run(&command);
            run.expect(2);
            assert!(!run.stderr.contains("did you mean"), "{}", run.stderr);
            assert!(run.stderr.contains("hint: "), "{}", run.stderr);
            let mut json_command = command.clone();
            json_command.push("--json");
            let run = dir.run(&json_command);
            run.expect(2);
            assert!(run.json()["error"].get("did_you_mean").is_none());
        }
    }
}
