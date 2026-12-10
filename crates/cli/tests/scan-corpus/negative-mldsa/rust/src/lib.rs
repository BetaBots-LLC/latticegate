use latticegate::SignatureAlgorithm;

/// The only algorithm this service signs with (it replaced Algorithm::RS256).
pub const ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::MlDsa65;
pub const JWT_ALG: &str = "ML-DSA-65";
