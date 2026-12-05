//! What is running, from the crates themselves.

use serde_json::json;

/// Crates compiled into the WebAssembly module on top of the core's own
/// list: (name, what it provides here, first party).
const BINDING_COMPONENTS: &[(&str, &str, bool)] = &[
    ("latticegate-jose", "RFC 9964 JWK, JWS and JWT", true),
    (
        "latticegate-policy",
        "policy profiles and token size budgets",
        true,
    ),
    ("latticegate-wasm", "the JavaScript bindings", true),
    (
        "serde, serde_json",
        "JSON for claims, JWKs and results",
        false,
    ),
    ("toml", "parsing of the policy profile files", false),
    ("sha2", "SHA-256 for JWK thumbprints (RFC 7638)", false),
    ("wasm-bindgen, js-sys", "the JavaScript boundary", false),
];

/// What a core component does in this build, where it differs from the
/// native description.
fn component_role(name: &'static str, provides: &'static str) -> &'static str {
    match name {
        "getrandom" => {
            "the random source behind SystemRandom: crypto.getRandomValues, through getrandom's \
             wasm_js backend"
        }
        "base64ct" => "constant-time Base64 for PEM and JWK private keys",
        _ => provides,
    }
}

/// The name `info().implementation` reports for a core backend. The core
/// calls latticegate's own Rust code `"native"` (as opposed to a future
/// backend that delegates to another library); in a JavaScript package
/// that word reads as "native WebCrypto", the very backend this build does
/// not use, so it is renamed here.
#[must_use]
pub fn implementation_name(core_name: &str) -> &str {
    match core_name {
        "native" => "latticegate-rust",
        other => other,
    }
}

/// The backend description as JSON: the implementation underneath the
/// WebAssembly module (`latticegate::backend::active`), its maturity, the
/// algorithms this build offers and the crate versions.
#[must_use]
pub fn backend_info() -> String {
    let backend = latticegate::backend::active();
    let maturity = backend.maturity();
    json!({
        "implementation": implementation_name(backend.name()),
        "maturity": maturity.label(),
        "audited": maturity.is_audited(),
        "validated": maturity.is_validated(),
        "coreVersion": backend.crate_version(),
        "bindingVersion": env!("CARGO_PKG_VERSION"),
        "signatureAlgorithms": backend.signature_algorithms().iter().map(|a| a.name()).collect::<Vec<_>>(),
        "kemAlgorithms": backend.kem_algorithms().iter().map(|a| a.name()).collect::<Vec<_>>(),
        "jwsAlgorithms": latticegate_jose::Algorithm::POST_QUANTUM.iter().map(|a| a.name()).collect::<Vec<_>>(),
        "components": backend
            .components()
            .iter()
            .map(|c| (c.name, component_role(c.name, c.provides), c.first_party))
            .chain(BINDING_COMPONENTS.iter().copied())
            .map(|(name, provides, first_party)| json!({
                "name": name,
                "provides": provides,
                "firstParty": first_party,
            }))
            .collect::<Vec<_>>(),
    })
    .to_string()
}
