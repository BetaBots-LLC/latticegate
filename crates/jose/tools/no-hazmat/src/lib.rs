//! Compile tests of latticegate-jose built without the
//! `hazmat-external-signature` feature: the entry points that believe a
//! caller's verdict on an ML-DSA signature, or sign without checking the
//! key's seed, must not exist (decision record 0014), and the ordinary API
//! must.
//!
//! The ordinary API compiles:
//!
//! ```
//! use latticegate_jose::{Algorithm, Claims, Issuer, SigningKey, Verifier};
//! let key = SigningKey::from_seed(Algorithm::MlDsa65, &[1; 32]).unwrap();
//! let token = key.sign_jwt(&Claims::new("https://id.example", "u", "api")).unwrap();
//! let verifier = Verifier::builder()
//!     .allow(&[Algorithm::MlDsa65])
//!     .issuer(Issuer::new("https://id.example").key(key.verifying_key()))
//!     .audience("api")
//!     .build()
//!     .unwrap();
//! assert!(verifier.verify(&token).is_ok());
//! ```
//!
//! Verification with an outside verdict does not:
//!
//! ```compile_fail,E0599
//! use latticegate_jose::{Algorithm, Issuer, SigningKey, Verifier};
//! let key = SigningKey::from_seed(Algorithm::MlDsa65, &[1; 32]).unwrap();
//! let verifier = Verifier::builder()
//!     .allow(&[Algorithm::MlDsa65])
//!     .issuer(Issuer::new("https://id.example").key(key.verifying_key()))
//!     .audience("api")
//!     .build()
//!     .unwrap();
//! let _ = verifier.verify_external::<latticegate_jose::Claims>("a.b.c");
//! ```
//!
//! Its result types do not:
//!
//! ```compile_fail,E0432
//! use latticegate_jose::{ExternalVerification, SignatureCheck};
//! ```
//!
//! A signing key without its seed does not:
//!
//! ```compile_fail,E0432
//! use latticegate_jose::DetachedSigningKey;
//! ```
//!
//! An unsigned JWS to finish does not:
//!
//! ```compile_fail,E0412
//! fn f(_: latticegate_jose::jws::UnsignedJws) {}
//! ```
