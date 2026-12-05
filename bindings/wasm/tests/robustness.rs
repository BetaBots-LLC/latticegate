//! Randomized robustness test: arbitrary bytes, arbitrary text and mutated
//! valid inputs through every parsing entry point of the bindings. None may
//! panic (a panic in WebAssembly traps the module), and no random or
//! mutated token may verify.

use latticegate_wasm::{policy, prims, tokens};
use serde_json::json;

/// xorshift64*: deterministic, so that a failure reproduces. Test input
/// only, never keys.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).expect("u64")).expect("usize")
    }

    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let len = self.below(max + 1);
        (0..len).map(|_| self.next().to_le_bytes()[0]).collect()
    }

    fn text(&mut self, max: usize) -> String {
        const ALPHABET: &[u8] =
            b"{}[]\":,.-_ 0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ=+/\\\n";
        if self.below(4) == 0 {
            return String::from_utf8_lossy(&self.bytes(max)).into_owned();
        }
        let len = self.below(max + 1);
        (0..len)
            .map(|_| char::from(ALPHABET[self.below(ALPHABET.len())]))
            .collect()
    }

    fn mutate(&mut self, input: &str) -> String {
        let mut bytes = input.as_bytes().to_vec();
        for _ in 0..=self.below(4) {
            if bytes.is_empty() {
                break;
            }
            let at = self.below(bytes.len());
            match self.below(4) {
                0 => bytes[at] ^= 1 << self.below(8),
                1 => {
                    bytes.remove(at);
                }
                2 => bytes.insert(at, self.next().to_le_bytes()[0]),
                _ => bytes.truncate(at),
            }
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

const ROUNDS: usize = 10_000;
const NOW: i64 = 1_800_000_000;

#[test]
fn arbitrary_input_never_panics_and_never_verifies() {
    let mut rng = Rng(0x1a77_1ce6_a7e0_0001);
    let private = tokens::jwk_generate("ML-DSA-44").expect("jwk");
    let public = tokens::jwk_to_public(&private).expect("public");
    let claims = json!({"iss": "https://id.example.com", "aud": "api"}).to_string();
    let token = tokens::jwt_sign(&private, &claims, NOW, None, None).expect("sign");
    let options = json!({
        "algorithms": ["ML-DSA-44"],
        "issuer": "https://id.example.com",
        "audience": ["api"],
        "now": NOW,
    })
    .to_string();
    let set = tokens::jwk_set(&format!("[{public}]")).expect("set");
    let names = [
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "ML-KEM-512",
        "ML-KEM-768",
        "ML-KEM-1024",
        "X-Wing",
        "",
    ];
    let kem = prims::mlkem_generate("ML-KEM-512").expect("kem");
    let dsa = prims::mldsa_generate("ML-DSA-44").expect("dsa");
    let profile_source = latticegate_policy::builtin_source("pq-web").expect("source");

    for round in 0..ROUNDS {
        // Tokens: random text, and mutations of a valid token. A mutated
        // token may coincide with the original only if the mutation was a
        // no-op; anything else must be rejected.
        let random_token = rng.text(600);
        assert!(tokens::jwt_verify(&random_token, &public, &options).is_err());
        let mutated = rng.mutate(&token);
        if mutated != token {
            assert!(
                tokens::jwt_verify(&mutated, &public, &options).is_err(),
                "round {round}: a mutated token verified"
            );
        }
        // Keys and options.
        let _ = tokens::jwt_verify(&token, &rng.mutate(&public), &options);
        let _ = tokens::jwt_verify(&token, &rng.mutate(&set), &options);
        let _ = tokens::jwt_verify(&token, &rng.text(300), &rng.mutate(&options));
        let _ = tokens::jwt_verify(&rng.text(64), &rng.text(64), &rng.text(64));
        // JWK parsers.
        for input in [rng.mutate(&private), rng.mutate(&public), rng.text(300)] {
            let _ = tokens::jwk_to_public(&input);
            let _ = tokens::jwk_to_key_pair(&input);
            let _ = tokens::jwk_to_public_key(&input);
            let _ = tokens::jwk_thumbprint(&input);
            let _ = tokens::jwk_set(&format!("[{input}]"));
            let _ = tokens::jwk_set(&input);
            let _ = tokens::jwt_sign(&input, &claims, NOW, None, None);
        }
        let _ = tokens::jwt_sign(&private, &rng.text(200), NOW, None, None);
        let _ = tokens::jwt_sign(&private, &rng.mutate(&claims), NOW, None, None);
        let _ =
            tokens::jwk_from_key_pair(names[rng.below(names.len())], &rng.bytes(40), None, None);
        let _ = tokens::jwk_from_public_key(names[rng.below(names.len())], &rng.bytes(64), None);
        let _ = tokens::jwk_generate(&rng.text(12));
        // Primitives: random algorithm names, keys, signatures, ciphertexts.
        let name = names[rng.below(names.len())];
        let _ = prims::mldsa_verify(name, &rng.bytes(64), b"m", &rng.bytes(64), &rng.bytes(300));
        let _ = prims::mldsa_verify("ML-DSA-44", &dsa.public_key, b"m", &rng.bytes(2500), b"");
        let _ = prims::mldsa_public_key(name, &rng.bytes(70));
        let _ = prims::mldsa_sign(name, &rng.bytes(40), b"m", &rng.bytes(300));
        let _ = prims::mlkem_public_key(name, &rng.bytes(70));
        let _ = prims::mlkem_encapsulate(name, &rng.bytes(900));
        let mut ek = kem.public_key.clone();
        let at = rng.below(ek.len());
        ek[at] = rng.next().to_le_bytes()[0];
        let _ = prims::mlkem_encapsulate("ML-KEM-512", &ek);
        let _ = prims::mlkem_decapsulate("ML-KEM-512", &kem.seed, &rng.bytes(800));
        let _ = prims::mldsa_generate(&rng.text(12));
        let _ = prims::mlkem_generate(&rng.text(12));
        // Policy: random and mutated profiles, names, dates and budgets.
        if round % 4 == 0 {
            let toml = json!({ "toml": rng.mutate(profile_source) }).to_string();
            let _ = policy::policy_profile(&toml);
            let _ = policy::policy_check(&toml, "ML-DSA-65", "sign", "2026-12-04");
        }
        let spec = rng.text(80);
        let _ = policy::policy_profile(&spec);
        let _ = policy::policy_check(
            r#"{"name":"compat"}"#,
            &rng.text(20),
            "verify",
            &rng.text(12),
        );
        let _ = policy::policy_check(&spec, "ES256", &rng.text(10), "2026-12-04");
        let transport = ["bearer", "dpop", "cookie", "x"][rng.below(4)];
        let budget = json!({
            "payloadBytes": rng.next() >> rng.below(64),
            "transport": transport,
            "cookieNameBytes": rng.next() >> rng.below(64),
            "headerExtraBytes": rng.next() >> rng.below(64),
            "rsaModulusBits": rng.next() >> 32,
        })
        .to_string();
        let _ = policy::policy_token_budget(r#"{"name":"nist-default"}"#, &budget, "2026-12-04");
        let _ = policy::policy_token_budget(r#"{"name":"compat"}"#, &rng.text(120), &rng.text(10));
    }
}
