//! Cross-implementation (differential) tests of `latticegate-mlkem`,
//! `latticegate-mldsa` and `latticegate-slhdsa`.
//!
//! See `README.md` for what is compared with what, why the other
//! implementations count as independent, and how to run everything.

pub mod accumulated;
pub mod backend;
pub mod exchange;
pub mod mldsa;
pub mod mlkem;
pub mod report;
pub mod slhdsa;
pub mod stream;
pub mod tokens;
pub mod wycheproof;
