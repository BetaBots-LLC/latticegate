//! jwt sign -> verify -> tamper -> reject, end to end, and the verifier's
//! rejection paths as the command line exposes them.

mod common;

use common::Dir;
use latticegate_jose::{Claims, Issuer, Verifier, profile};

const ISS: &str = "https://id.example.com";
const CLAIMS: &str =
    r#"{"iss":"https://id.example.com","sub":"user-123","aud":"orders-api","scope":"orders:read"}"#;

fn setup(alg: &str) -> Dir {
    let dir = Dir::new();
    dir.run(&["keygen", "--alg", alg, "--out", "issuer.jwk"])
        .expect(0);
    dir.write("claims.json", CLAIMS);
    dir
}

fn sign(dir: &Dir, extra: &[&str]) -> String {
    let mut args = vec![
        "jwt",
        "sign",
        "--key",
        "issuer.jwk",
        "--claims",
        "claims.json",
    ];
    args.extend(extra);
    let run = dir.run(&args);
    run.expect(0);
    let token = run.out().trim().to_owned();
    dir.write("token.jwt", &token);
    token
}

fn verify(dir: &Dir, token_file: &str, extra: &[&str]) -> common::Run {
    let mut args = vec![
        "jwt",
        "verify",
        "--key",
        "issuer.pub.jwk",
        "--issuer",
        ISS,
        "--audience",
        "orders-api",
        token_file,
    ];
    args.extend(extra);
    dir.run(&args)
}

/// Replaces the payload of a token with other claims, keeping the
/// original header and signature.
fn swap_payload(token: &str, claims: &str) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let parts: Vec<&str> = token.split('.').collect();
    format!(
        "{}.{}.{}",
        parts[0],
        Base64UrlUnpadded::encode_string(claims.as_bytes()),
        parts[2]
    )
}

#[test]
fn sign_verify_tamper_reject() {
    for alg in ["ML-DSA-44", "ML-DSA-65"] {
        let dir = setup(alg);
        let token = sign(&dir, &[]);
        assert_eq!(token.split('.').count(), 3);
        let run = verify(&dir, "token.jwt", &["--json"]);
        run.expect(0);
        let json = run.json();
        assert_eq!(json["valid"], true);
        assert_eq!(json["algorithm"], alg);
        assert_eq!(json["post_quantum"], true);
        assert_eq!(json["claims"]["sub"], "user-123");
        assert_eq!(json["claims"]["scope"], "orders:read");
        // jwt sign added iat and exp: five minutes.
        let iat = json["claims"]["iat"].as_i64().unwrap();
        assert_eq!(json["claims"]["exp"].as_i64().unwrap(), iat + 300);

        // Tampered claims: the signature no longer verifies.
        let forged = swap_payload(&token, &CLAIMS.replace("user-123", "admin"));
        dir.write("forged.jwt", &forged);
        let run = verify(&dir, "forged.jwt", &["--json"]);
        run.expect(1);
        let json = run.json();
        assert_eq!(json["ok"], false);
        assert_eq!(json["error"]["code"], "token-rejected");
        assert_eq!(json["error"]["kind"], "signature");

        // A flipped character in the signature.
        let mut bytes = token.clone().into_bytes();
        let i = bytes.len() - 100;
        bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
        dir.write("flipped.jwt", &bytes);
        verify(&dir, "flipped.jwt", &[]).expect(1);

        // Truncated.
        dir.write("short.jwt", &token[..token.len() / 2]);
        verify(&dir, "short.jwt", &[]).expect(1);
    }
}

#[test]
fn verifier_policy_rejections() {
    let dir = setup("ML-DSA-65");
    sign(&dir, &[]);
    let kind = |run: &common::Run| run.json()["error"]["kind"].as_str().unwrap().to_owned();
    // Wrong audience, wrong issuer.
    let run = dir.run(&[
        "jwt",
        "verify",
        "--json",
        "--key",
        "issuer.pub.jwk",
        "--issuer",
        ISS,
        "--audience",
        "billing",
        "token.jwt",
    ]);
    run.expect(1);
    assert_eq!(kind(&run), "policy");
    let run = dir.run(&[
        "jwt",
        "verify",
        "--json",
        "--key",
        "issuer.pub.jwk",
        "--issuer",
        "https://evil.example",
        "--audience",
        "orders-api",
        "token.jwt",
    ]);
    run.expect(1);
    assert_eq!(kind(&run), "policy");
    // Expired: verify as of an hour from now; not yet valid: an hour ago.
    let now = latticegate_jose::Clock::now(&latticegate_jose::SystemClock);
    let later = (now + 3600).to_string();
    let run = verify(&dir, "token.jwt", &["--now", &later]);
    run.expect(1);
    assert!(run.stderr.contains("expired"), "{}", run.stderr);
    let earlier = (now - 3600).to_string();
    verify(&dir, "token.jwt", &["--now", &earlier]).expect(1);
    // Within the leeway: 60 seconds after exp is still accepted by default
    // only if exp + leeway > now.
    let just_after = (now + 300 + 30).to_string();
    verify(&dir, "token.jwt", &["--now", &just_after]).expect(0);
    verify(&dir, "token.jwt", &["--now", &just_after, "--leeway", "0"]).expect(1);
    // --require-type.
    verify(&dir, "token.jwt", &["--require-type", "at+jwt"]).expect(1);
    sign(&dir, &["--type", "at+jwt"]);
    verify(&dir, "token.jwt", &["--require-type", "at+jwt"]).expect(0);
    // Audience is required unless explicitly waived.
    dir.run(&[
        "jwt",
        "verify",
        "--key",
        "issuer.pub.jwk",
        "--issuer",
        ISS,
        "token.jwt",
    ])
    .expect(2);
    let run = dir.run(&[
        "jwt",
        "verify",
        "--key",
        "issuer.pub.jwk",
        "--issuer",
        ISS,
        "--any-audience",
        "token.jwt",
    ]);
    run.expect(0);
    assert!(run.stderr.contains("--any-audience"));
}

#[test]
fn allow_lists_come_from_profiles() {
    // An ML-DSA-87 token is outside pq-web (the default) ...
    let dir = setup("ML-DSA-87");
    sign(&dir, &[]);
    // The key itself is outside the allow-list: a configuration mistake,
    // reported before the token is read.
    let run = verify(&dir, "token.jwt", &["--json"]);
    run.expect(2);
    let json = run.json();
    assert!(
        json["error"]["message"]
            .as_str()
            .unwrap()
            .contains("allow-list")
    );
    assert!(
        json["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("--profile")
    );
    // With a JWK Set that also holds an allowed key, the token itself is
    // rejected by policy.
    let other = setup("ML-DSA-65");
    let set = format!(
        r#"{{"keys":[{},{}]}}"#,
        dir.read_string("issuer.pub.jwk").trim(),
        other.read_string("issuer.pub.jwk").trim()
    );
    dir.write("both.json", set);
    let run = dir.run(&[
        "jwt",
        "verify",
        "--json",
        "--key",
        "both.json",
        "--issuer",
        ISS,
        "--audience",
        "orders-api",
        "token.jwt",
    ]);
    run.expect(1);
    assert_eq!(run.json()["error"]["kind"], "policy");
    assert!(
        run.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("allow-list")
    );
    // ... inside cnsa2-strict, and accepted when named explicitly.
    let run = verify(&dir, "token.jwt", &["--profile", "cnsa2-strict", "--json"]);
    run.expect(0);
    assert_eq!(run.json()["allow_list"], serde_json::json!(["ML-DSA-87"]));
    verify(&dir, "token.jwt", &["--alg", "ML-DSA-87"]).expect(0);
    // An --alg the profile does not accept is a usage error.
    verify(
        &dir,
        "token.jwt",
        &["--alg", "ML-DSA-87", "--profile", "pq-web"],
    )
    .expect(2);
    // none, HMAC and unknown names are refused as arguments.
    for bad in ["none", "HS256", "ml-dsa-65"] {
        verify(&dir, "token.jwt", &["--alg", bad]).expect(2);
    }
    // Classical algorithms need --accept-classical.
    let run = verify(&dir, "token.jwt", &["--alg", "ES256"]);
    run.expect(2);
    assert!(run.stderr.contains("--accept-classical"));
    // A profile's maximum token size applies: pq-web allows 8000 bytes.
    let big = format!(
        r#"{{"iss":"{ISS}","aud":"orders-api","pad":"{}"}}"#,
        "x".repeat(6000)
    );
    let small = setup("ML-DSA-44");
    small.write("claims.json", big);
    sign(&small, &[]);
    let run = verify(&small, "token.jwt", &["--json"]);
    run.expect(1);
    assert_eq!(run.json()["error"]["kind"], "malformed");
    verify(&small, "token.jwt", &["--alg", "ML-DSA-44"]).expect(0);
}

#[test]
fn keys_in_every_form() {
    let dir = setup("ML-DSA-65");
    sign(&dir, &[]);
    // A JWK Set made by `jwk public --set`.
    dir.run(&["jwk", "public", "--set", "issuer.jwk", "--out", "jwks.json"])
        .expect(0);
    let run = dir.run(&[
        "jwt",
        "verify",
        "--key",
        "jwks.json",
        "--issuer",
        ISS,
        "--audience",
        "orders-api",
        "token.jwt",
    ]);
    run.expect(0);
    // A PEM public key of the same key pair finds the key by thumbprint.
    dir.run(&["keygen", "--format", "pem", "--out", "pem-issuer.pem"])
        .expect(0);
    let run = dir.run(&[
        "jwt",
        "sign",
        "--key",
        "pem-issuer.pem",
        "--claims",
        "claims.json",
    ]);
    run.expect(0);
    dir.write("pem.jwt", run.out().trim());
    dir.run(&[
        "jwt",
        "verify",
        "--key",
        "pem-issuer.pub.pem",
        "--issuer",
        ISS,
        "--audience",
        "orders-api",
        "pem.jwt",
    ])
    .expect(0);
    // The wrong key.
    dir.run(&[
        "jwt",
        "verify",
        "--key",
        "pem-issuer.pub.pem",
        "--issuer",
        ISS,
        "--audience",
        "orders-api",
        "token.jwt",
    ])
    .expect(1);
    // A private key is refused for verification; an ML-KEM key is refused.
    dir.run(&[
        "jwt",
        "verify",
        "--key",
        "issuer.jwk",
        "--issuer",
        ISS,
        "--audience",
        "orders-api",
        "token.jwt",
    ])
    .expect(3);
    dir.run(&["keygen", "--alg", "ML-KEM-768", "--out", "kem.pem"])
        .expect(0);
    dir.run(&["jwt", "sign", "--key", "kem.pem", "--claims", "claims.json"])
        .expect(3);
    // A custom kid is carried into the token and must match.
    let token = sign(&dir, &["--kid", "key-2026"]);
    assert!(token.starts_with("ey"));
    let run = dir.run(&["jwt", "inspect", "token.jwt", "--json"]);
    assert_eq!(run.json()["header"]["kid"], "key-2026");
    verify(&dir, "token.jwt", &[]).expect(1);
}

#[test]
fn tokens_interoperate_with_the_library() {
    let dir = setup("ML-DSA-65");
    let token = sign(&dir, &[]);
    // The library verifies the CLI's token with the CLI's public JWK ...
    let public =
        latticegate_jose::VerifyingKey::from_jwk(&dir.read_string("issuer.pub.jwk")).unwrap();
    let verifier = Verifier::builder()
        .allow(profile::PQ_WEB)
        .issuer(Issuer::new(ISS).key(public))
        .audience("orders-api")
        .build()
        .unwrap();
    let verified = verifier.verify(&token).unwrap();
    assert_eq!(verified.claims.sub.as_deref(), Some("user-123"));
    // ... and loads the CLI's private JWK; the CLI verifies its tokens.
    let private = latticegate_jose::SigningKey::from_jwk(&dir.read_string("issuer.jwk")).unwrap();
    let library_token = private
        .sign_jwt(&Claims::new(ISS, "user-9", "orders-api"))
        .unwrap();
    dir.write("lib.jwt", library_token);
    verify(&dir, "lib.jwt", &[]).expect(0);
}

#[test]
fn sign_reports_what_it_added_and_refuses_bad_claims() {
    let dir = setup("ML-DSA-44");
    let run = dir.run(&[
        "jwt",
        "sign",
        "--key",
        "issuer.jwk",
        "--claims",
        "claims.json",
        "--expires-in",
        "60",
        "--json",
    ]);
    run.expect(0);
    let json = run.json();
    assert_eq!(json["added_claims"], serde_json::json!(["iat", "exp"]));
    assert_eq!(
        json["claims"]["exp"].as_i64().unwrap() - json["claims"]["iat"].as_i64().unwrap(),
        60
    );
    assert_eq!(
        usize::try_from(json["token_bytes"].as_u64().unwrap()).unwrap(),
        json["token"].as_str().unwrap().len()
    );
    for bad in [
        r#"[1,2]"#,
        r#"{"exp":"tomorrow"}"#,
        r#"{"a":1,"a":2}"#,
        "not json",
        r#"{"exp":1.5}"#,
    ] {
        dir.write("bad.json", bad);
        let run = dir.run(&["jwt", "sign", "--key", "issuer.jwk", "--claims", "bad.json"]);
        run.expect(3);
        assert!(run.stdout.is_empty());
    }
    // Missing iss and aud are warned about.
    dir.write("bare.json", r#"{"sub":"x"}"#);
    let run = dir.run(&[
        "jwt",
        "sign",
        "--key",
        "issuer.jwk",
        "--claims",
        "bare.json",
    ]);
    run.expect(0);
    assert!(run.stderr.contains("\"iss\"") && run.stderr.contains("\"aud\""));
    // An ML-DSA-65 token is too big for a cookie, and sign says so.
    let big = setup("ML-DSA-65");
    let run = big.run(&[
        "jwt",
        "sign",
        "--key",
        "issuer.jwk",
        "--claims",
        "claims.json",
    ]);
    assert!(run.stderr.contains("cookie"), "{}", run.stderr);
    // --profile refuses keys the profile does not allow for signing.
    big.run(&[
        "jwt",
        "sign",
        "--key",
        "issuer.jwk",
        "--claims",
        "claims.json",
        "--profile",
        "cnsa2-strict",
    ])
    .expect(1);
    big.run(&[
        "jwt",
        "sign",
        "--key",
        "issuer.jwk",
        "--claims",
        "claims.json",
        "--profile",
        "pq-web",
    ])
    .expect(0);
    // Written to a file: owner-only, and not overwritten without --force.
    big.run(&[
        "jwt",
        "sign",
        "--key",
        "issuer.jwk",
        "--claims",
        "claims.json",
        "--out",
        "t.jwt",
    ])
    .expect(0);
    big.run(&[
        "jwt",
        "sign",
        "--key",
        "issuer.jwk",
        "--claims",
        "claims.json",
        "--out",
        "t.jwt",
    ])
    .expect(4);
}

#[test]
fn inspect_never_claims_to_verify() {
    let dir = setup("ML-DSA-65");
    let token = sign(&dir, &[]);
    let forged = swap_payload(&token, r#"{"sub":"admin","exp":1}"#);
    dir.write("forged.jwt", &forged);
    let run = dir.run(&["jwt", "inspect", "forged.jwt"]);
    run.expect(0);
    assert!(run.out().starts_with("UNVERIFIED"));
    assert!(run.stderr.contains("NOT VERIFIED"));
    assert!(run.out().contains("\"admin\""));
    let run = dir.run(&["jwt", "inspect", "forged.jwt", "--json"]);
    run.expect(0);
    let json = run.json();
    assert_eq!(json["verified"], false);
    assert_eq!(json["claims"]["sub"], "admin");
    assert!(
        json["times"]["exp"]["relative"]
            .as_str()
            .unwrap()
            .ends_with("ago")
    );
    // From standard input, with a "Bearer " prefix.
    let run = dir.run_stdin(&["jwt", "inspect"], format!("Bearer {token}\n").as_bytes());
    run.expect(0);
    // An unsigned token is shown, and flagged.
    dir.write("none.jwt", "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.");
    let run = dir.run(&["jwt", "inspect", "none.jwt"]);
    run.expect(0);
    assert!(run.stderr.contains("unsigned"));
    // Not a token.
    for bad in ["", "abc", "a.b.c.d.e", "!!!.e30.AA", "e30"] {
        dir.write("bad.jwt", bad);
        dir.run(&["jwt", "inspect", "bad.jwt"]).expect(3);
    }
}

#[cfg(not(feature = "classical"))]
#[test]
fn classical_acceptance_needs_the_feature() {
    let dir = setup("ML-DSA-65");
    sign(&dir, &[]);
    let run = verify(
        &dir,
        "token.jwt",
        &["--alg", "ML-DSA-65", "--alg", "ES256", "--accept-classical"],
    );
    run.expect(2);
    assert!(run.stderr.contains("classical"));
}

#[cfg(feature = "classical")]
#[test]
fn classical_tokens_during_a_migration() {
    // RFC 7515, Appendix A.3: an ES256 JWS whose payload is a JWT claims set
    // ({"iss":"joe","exp":1300819380,...}); the key is the appendix's P-256
    // JWK. Vendored by latticegate-jose in
    // tests/vectors/classical/rfc7515-rfc8037-examples.json.
    let vectors: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            common::crates_dir().join("jose/tests/vectors/classical/rfc7515-rfc8037-examples.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let example = &vectors["es256_rfc7515_a3"];
    let mut jwk = example["jwk"].clone();
    jwk["alg"] = "ES256".into();
    let dir = Dir::new();
    dir.write("jwks.json", serde_json::json!({"keys": [jwk]}).to_string());
    dir.write("es256.jwt", example["jws"].as_str().unwrap());
    let args = |extra: &[&'static str]| {
        let mut v = vec![
            "jwt",
            "verify",
            "--json",
            "--key",
            "jwks.json",
            "--issuer",
            "joe",
            "--any-audience",
            "--now",
            "1300819000",
            "es256.jwt",
        ];
        v.extend(extra);
        v
    };
    // Refused by default, accepted with an explicit allow-list and
    // --accept-classical, and reported as quantum-vulnerable.
    dir.run(&args(&[])).expect(2);
    dir.run(&args(&["--alg", "ES256"])).expect(2);
    // A migration accepts both: a classical-only allow-list is refused.
    dir.run(&args(&["--alg", "ES256", "--accept-classical"]))
        .expect(2);
    let run = dir.run(&args(&[
        "--alg",
        "ML-DSA-65",
        "--alg",
        "ES256",
        "--accept-classical",
    ]));
    run.expect(0);
    assert_eq!(run.json()["post_quantum"], false);
    assert!(run.stderr.contains("quantum-vulnerable"));
    // Under compat, the profile's classical algorithms join with the flag.
    let run = dir.run(&args(&["--profile", "compat", "--accept-classical"]));
    run.expect(0);
    // A modified classical token is still rejected.
    let mut tampered = example["jws"].as_str().unwrap().to_owned();
    tampered.push('A');
    dir.write("es256-bad.jwt", tampered);
    let mut bad = args(&["--alg", "ML-DSA-65", "--alg", "ES256", "--accept-classical"]);
    *bad.iter_mut().find(|a| **a == "es256.jwt").unwrap() = "es256-bad.jwt";
    dir.run(&bad).expect(1);
}
