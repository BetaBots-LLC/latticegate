//! WebAssembly bindings for the `latticegate` npm package.
//!
//! > **Status: experimental — unaudited.** Everything here runs on the
//! > first-party `latticegate-mldsa` and `latticegate-mlkem` crates, which
//! > implement FIPS 204 and FIPS 203 and are tested against NIST ACVP,
//! > Wycheproof and C2SP CCTV vectors. They have not been independently
//! > audited and are not FIPS 140-3 validated. In WebAssembly a JIT
//! > recompiles the code, so **no timing guarantee** carries over, and any
//! > script in the same origin can read the module's memory.
//!
//! This crate is the flat, raw surface that the npm package's hand-written
//! TypeScript wraps. It is not meant to be used directly. It is organised
//! in two layers:
//!
//! - pure-Rust modules ([`prims`], [`tokens`], [`policy`], [`info`]) that
//!   hold all the logic and return [`BindingError`] with a stable code;
//!   they compile and are tested natively;
//! - the `#[wasm_bindgen]` functions in [`js`], which only convert values:
//!   byte arrays become `Uint8Array`, structured results become JSON text
//!   or plain objects, and errors become JavaScript `Error` objects with
//!   `name = "LatticegateError"`, `code` and `kind`.
//!
//! # Secrets at the boundary
//!
//! Seeds, shared secrets and all JWK text enter as `Uint8Array` handles
//! and are copied into buffers this crate owns and zeroizes; secrets leave
//! as fresh JavaScript arrays created from a slice, after which the Rust
//! copy is zeroized. Every export that touches a secret also overwrites
//! the dead stack below it once the work is done, where the compiler
//! leaves copies of values moved between functions (see [`js`]). This
//! keeps secrets out of freed-but-unwiped WebAssembly memory as far as
//! this crate can measure; it cannot reach copies made by the JavaScript
//! engine or kept in live frames, Rust does not specify stack layout, and
//! JavaScript strings cannot be wiped at all.

mod error;
pub mod info;
pub mod js;
pub mod policy;
pub mod prims;
pub mod tokens;

pub use error::BindingError;
