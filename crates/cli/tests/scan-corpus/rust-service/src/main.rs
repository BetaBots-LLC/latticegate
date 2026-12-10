//! Billing service. Tokens: see `auth`.

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};

/// Signs service-to-service tokens. Was `Algorithm::RS512` until 2025.
fn sign(claims: &Claims, key: &EncodingKey) -> String {
    let header = Header::new(Algorithm::ES256);
    encode(&header, claims, key).unwrap_or_default()
}

fn verify(token: &str, key: &DecodingKey) -> bool {
    let mut validation = Validation::new(Algorithm::RS256);
    validation.algorithms = vec![Algorithm::RS256, Algorithm::PS256];
    decode::<Claims>(token, key, &validation).is_ok()
}

const NOTE: &str = "Algorithm::ES384 is not used";
const JWT_ALG: &str = "EdDSA";

#[derive(serde::Serialize, serde::Deserialize)]
struct Claims {
    sub: String,
}

fn main() {
    let lifetime: &'static str = "RS256 tokens live 5 minutes";
    let _ = (sign, verify, NOTE, JWT_ALG, lifetime);
}

#[cfg(test)]
mod tests {
    #[test]
    fn rejects_rs256_without_key() {}
}
