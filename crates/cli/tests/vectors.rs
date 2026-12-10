//! Official test vectors, run through the command line.
//!
//! - RFC 9964 (ML-DSA for JOSE and COSE), Appendix A.1: for each parameter
//!   set, the all-zero seed, its public JWK and thumbprint `kid`, and an
//!   ML-DSA signature (empty context) over the JWS signing input. Vendored
//!   by latticegate-jose in `tests/vectors/rfc9964/appendix-a1-jose.json`,
//!   extracted from the RFC text by its `extract.py`.
//! - RFC 9881 (ML-DSA in X.509), Appendix C.1 (private keys in the seed,
//!   expanded and both forms), C.2 (the matching public keys) and C.4
//!   (inconsistent private keys, which must be rejected). Vendored by the
//!   latticegate crate in `tests/data/rfc9881/`.

mod common;

use common::{Dir, crates_dir};
use serde_json::Value;

fn rfc9964() -> Value {
    let path = crates_dir().join("jose/tests/vectors/rfc9964/appendix-a1-jose.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[test]
fn rfc9964_appendix_a1_keys_thumbprints_and_signatures() {
    let vectors = rfc9964();
    let dir = Dir::new();
    for (name, alg) in [
        ("ML_DSA_44", "ML-DSA-44"),
        ("ML_DSA_65", "ML-DSA-65"),
        ("ML_DSA_87", "ML-DSA-87"),
    ] {
        let v = &vectors[name];
        let jwk = &v["jwk"];
        // The seed as a hex key file: `jwk public` derives the RFC's key.
        dir.write("seed.hex", v["priv"].as_str().unwrap());
        let run = dir.run(&["jwk", "public", "seed.hex", "--alg", alg, "--json"]);
        run.expect(0);
        let derived = run.json();
        assert_eq!(derived["jwk"]["pub"], jwk["pub"], "{alg} public key");
        assert_eq!(
            derived["kid"], jwk["kid"],
            "{alg} kid = RFC 7638 thumbprint"
        );
        // The public JWK's thumbprint.
        // The appendix's JWK is the private one (with priv, the zero seed):
        // it loads, and its public half is the RFC's public key.
        dir.write("private.jwk", jwk.to_string());
        let run = dir.run(&["jwk", "public", "private.jwk", "--json"]);
        run.expect(0);
        assert_eq!(run.json()["jwk"]["pub"], jwk["pub"]);
        let mut public = jwk.clone();
        public.as_object_mut().unwrap().remove("priv");
        dir.write("pub.jwk", public.to_string());
        let run = dir.run(&["jwk", "thumbprint", "pub.jwk"]);
        run.expect(0);
        assert_eq!(run.out().trim(), jwk["kid"].as_str().unwrap());
        // The RFC's signature verifies over the JWS signing input, with the
        // empty context; one changed byte of the message does not.
        let message = hex::decode(v["raw_to_be_signed"].as_str().unwrap()).unwrap();
        dir.write("input", &message);
        dir.write(
            "sig",
            hex::decode(v["raw_signature"].as_str().unwrap()).unwrap(),
        );
        dir.run(&["verify", "--key", "pub.jwk", "--signature", "sig", "input"])
            .expect(0);
        // With the AWS-LC backend a context is refused (exit status 2),
        // not judged.
        dir.run(&[
            "verify",
            "--key",
            "pub.jwk",
            "--signature",
            "sig",
            "--context",
            "x",
            "input",
        ])
        .expect(if common::AWS_LC { 2 } else { 1 });
        let mut altered = message.clone();
        altered[0] ^= 1;
        dir.write("altered", &altered);
        dir.run(&[
            "verify",
            "--key",
            "pub.jwk",
            "--signature",
            "sig",
            "altered",
        ])
        .expect(1);
        // The compact JWS of the appendix decodes with `jwt inspect`.
        dir.write("example.jws", v["jws"].as_str().unwrap());
        let run = dir.run(&["jwt", "inspect", "example.jws", "--json"]);
        run.expect(0);
        assert_eq!(run.json()["header"]["alg"], alg);
        assert_eq!(run.json()["verified"], false);
    }
}

#[test]
fn rfc9881_appendix_c_private_key_forms() {
    let data = crates_dir().join("latticegate/tests/data/rfc9881");
    let dir = Dir::new();
    // C.1.x.1 seed, C.1.x.2 expanded, C.1.x.3 both, for x = 1 (ML-DSA-44),
    // 2 (ML-DSA-65), 3 (ML-DSA-87); C.2-x is the public key.
    for (x, alg) in [(1, "ML-DSA-44"), (2, "ML-DSA-65"), (3, "ML-DSA-87")] {
        let public = std::fs::read(data.join(format!("rfc9881-C_2-{x}-public-key.pem"))).unwrap();
        dir.write("public.pem", &public);
        let expected = dir.run(&["jwk", "public", "public.pem", "--json"]);
        expected.expect(0);
        assert_eq!(expected.json()["algorithm"], alg);
        for form in 1..=3 {
            let file = format!("rfc9881-C_1_{x}_{form}-1-private-key.pem");
            dir.write("private.pem", std::fs::read(data.join(&file)).unwrap());
            let run = dir.run(&["jwk", "public", "private.pem", "--json"]);
            run.expect(0);
            assert_eq!(
                run.json()["jwk"]["pub"],
                expected.json()["jwk"]["pub"],
                "{file}"
            );
        }
    }
    // C.4: inconsistent private keys are rejected, never used.
    for n in 1..=3 {
        let file = format!("rfc9881-C_4-{n}-private-key.pem");
        dir.write("bad.pem", std::fs::read(data.join(&file)).unwrap());
        let run = dir.run(&["jwk", "public", "bad.pem"]);
        run.expect(3);
        dir.write("m", b"m");
        dir.run(&["sign", "--key", "bad.pem", "m"]).expect(3);
    }
}
