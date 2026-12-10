//! `latticegate._core`: the compiled core of the `latticegate` Python
//! package (decision record 0017). Private: the public API is the typed
//! Python package around it.
//!
//! Every security decision is made here, by the Rust crates the other kits
//! share: JWS and JWK parsing, signature verification and claims validation
//! (`latticegate-jose`), the reading of the `Authorization` header and the
//! answer to each refusal (`latticegate-tower`'s framework-neutral
//! `AuthLayer::authenticate_values`), the access-token issuer's rules, and
//! the check of a fetched JWK Set. The Python package does configuration,
//! framework glue and the JWK Set cache.
//!
//! The GIL is released while keys are generated and while signatures are
//! made or checked. Private keys stay in Rust memory and are zeroized when
//! collected; they never print, pickle or copy.

mod auth;
mod error;
mod issuer;
mod jwks;
mod keys;
mod tokens;

use pyo3::prelude::*;

/// The compiled core of the latticegate Python package.
#[pymodule]
fn _core(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    module.add("TEST_TOKEN_CLAIM", latticegate_jose::TEST_TOKEN_CLAIM)?;
    module.add(
        "DEFAULT_MAX_TOKEN_LENGTH",
        latticegate_jose::jws::DEFAULT_MAX_TOKEN_LEN,
    )?;
    module.add_class::<keys::PrivateJwk>()?;
    module.add_class::<issuer::CoreIssuer>()?;
    module.add_class::<auth::AuthCore>()?;
    module.add_class::<auth::Refusal>()?;
    module.add_class::<auth::Accepted>()?;
    module.add_function(wrap_pyfunction!(keys::public_jwk, module)?)?;
    module.add_function(wrap_pyfunction!(keys::thumbprint, module)?)?;
    module.add_function(wrap_pyfunction!(keys::key_set, module)?)?;
    module.add_function(wrap_pyfunction!(tokens::jwt_sign, module)?)?;
    module.add_function(wrap_pyfunction!(tokens::jwt_verify, module)?)?;
    module.add_function(wrap_pyfunction!(tokens::sign_signing_input, module)?)?;
    module.add_function(wrap_pyfunction!(jwks::parse_jwk_set, module)?)?;
    Ok(())
}
