//! Randomized tests of every parser of untrusted input, in process: key
//! files in every format, tokens, claims, signatures and ciphertexts,
//! hex and Base64. Each must return an error or a value for any input,
//! never panic. Inputs are random bytes, random strings over the
//! characters these formats use, and mutations of valid inputs.

use latticegate::{KemAlgorithm, SignatureAlgorithm};

use crate::cmd::jwt;
use crate::encoding;
use crate::files::Location;
use crate::keys::{self, Alg};

/// xorshift64*: deterministic, so a failure is reproducible.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap_or(1).max(1)).unwrap_or(0)
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }

    /// A string over the characters JSON, PEM, JWS, hex and Base64 use.
    fn text(&mut self, len: usize) -> Vec<u8> {
        const ALPHABET: &[u8] =
            b"{}[]\":,.-_=+/ \n0123456789abcdefABCDEFxyzXYZ\\-----BEGIN PRIVATE KEY-----ey";
        (0..len)
            .map(|_| ALPHABET[self.below(ALPHABET.len())])
            .collect()
    }

    fn mutate(&mut self, original: &[u8]) -> Vec<u8> {
        let mut bytes = original.to_vec();
        for _ in 0..=self.below(3) {
            match self.below(3) {
                0 if !bytes.is_empty() => {
                    let i = self.below(bytes.len());
                    bytes[i] ^= 1 << self.below(8);
                }
                1 => {
                    let keep = self.below(bytes.len() + 1);
                    bytes.truncate(keep);
                }
                _ => {
                    let at = self.below(bytes.len() + 1);
                    let n = self.below(8);
                    let extra = self.text(n);
                    bytes.splice(at..at, extra);
                }
            }
        }
        bytes
    }
}

fn algs() -> Vec<Option<Alg>> {
    let mut all = vec![None];
    all.extend(SignatureAlgorithm::ALL.iter().map(|a| Some(Alg::Sig(*a))));
    all.extend(KemAlgorithm::ALL.iter().map(|a| Some(Alg::Kem(*a))));
    all
}

/// Valid inputs to mutate: keys in every format, a token, claims.
fn valid_inputs() -> Vec<Vec<u8>> {
    let sig = keys::PrivateKey::Sig(keys::SigPrivate {
        key: latticegate::SigningKey::generate(SignatureAlgorithm::MlDsa44).unwrap(),
        kid: None,
    });
    // The AWS-LC backend cannot generate ML-KEM keys (decision record
    // 0016): there, the RFC 9935 example key in expanded form.
    let kem = keys::PrivateKey::Kem(
        if latticegate::backend::active().id() == latticegate::backend::BackendId::AwsLc {
            latticegate::DecapsulationKey::from_pkcs8_pem(
                KemAlgorithm::MlKem512,
                include_str!(
                    "../../latticegate/tests/data/rfc9935/rfc9935-C_1_1_2-1-private-key.pem"
                ),
            )
            .unwrap()
        } else {
            latticegate::DecapsulationKey::generate(KemAlgorithm::MlKem512).unwrap()
        },
    );
    let mut inputs = Vec::new();
    for format in [
        keys::KeyFormat::Jwk,
        keys::KeyFormat::Pem,
        keys::KeyFormat::Hex,
    ] {
        for key in [&sig, &kem] {
            if let Ok(private) = keys::encode_private(key, format) {
                inputs.push(private.as_bytes().to_vec());
            }
            if let Ok(public) = keys::encode_public(&key.public().unwrap(), format) {
                inputs.push(public.into_bytes());
            }
        }
    }
    if let keys::PrivateKey::Sig(k) = &sig {
        let jose = keys::to_jose_signing(k).unwrap();
        let set = latticegate_jose::JwkSet::new().with_key(jose.verifying_key());
        inputs.push(set.to_json().into_bytes());
        let claims = latticegate_jose::Claims::new("https://i.example", "u", "api");
        inputs.push(jose.sign_jwt(&claims).unwrap().into_bytes());
        inputs.push(serde_json::to_vec(&claims).unwrap());
        inputs.push(k.key.to_pkcs8_der().unwrap().as_bytes().to_vec());
    }
    inputs
}

fn exercise(input: &[u8]) {
    let location = Location::from("fuzz");
    for alg in algs() {
        let _ = keys::parse_key(&location, input, alg);
    }
    if let Ok(text) = core::str::from_utf8(input) {
        let _ = jwt::decode_parts(text.trim());
        let _ = encoding::base64_decode(text);
        let _ = encoding::base64url_decode(text);
    }
    if let Ok(map) = crate::json::parse_object(input) {
        let _ = jwt::prepare_claims(map, Some(60), 0);
    }
    let _ = crate::json::parse(input);
    let _ = encoding::hex_decode(input);
    for len in [32, 768, 1088, 2420, 3309, 4627] {
        let _ = encoding::decode_blob(input, len);
    }
}

#[test]
fn parsers_never_panic_on_random_input() {
    let mut rng = Rng(0x5eed_1a77_1ce6_a7e5);
    for round in 0..3000 {
        let len = rng.below(if round % 10 == 0 { 8000 } else { 400 });
        let input = if round % 2 == 0 {
            rng.bytes(len)
        } else {
            rng.text(len)
        };
        exercise(&input);
    }
}

#[test]
fn parsers_never_panic_on_mutated_input() {
    let mut rng = Rng(0x0dd5_eed5_0ff0_0d17);
    let inputs = valid_inputs();
    assert!(inputs.len() >= 12, "every valid form is represented");
    // Every unmodified input parses as something.
    for input in &inputs {
        exercise(input);
    }
    for _ in 0..2000 {
        let original = &inputs[rng.below(inputs.len())];
        let mutated = rng.mutate(original);
        exercise(&mutated);
    }
}
