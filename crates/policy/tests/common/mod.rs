//! Helpers shared by the integration tests.

#![allow(dead_code, missing_docs)]

use latticegate_policy::CivilDate;

pub(crate) fn date(text: &str) -> CivilDate {
    CivilDate::parse(text).unwrap_or_else(|e| panic!("bad test date {text}: {e}"))
}

/// A complete, valid custom profile. Negative tests change one thing in it.
pub(crate) const VALID: &str = r#"
schema = 1
name = "custom"
title = "A custom profile used by tests"
status = "experimental"
revised = "2026-12-04"
audience = "tests"
description = "What this profile is NOT: anything but a test fixture."

[[basis]]
id = "src"
source = "A source"
url = "https://example.org/source"
note = "What it says."

[key_establishment]
allowed = [
  { algorithm = "X25519MLKEM768", basis = ["src"] },
  { algorithm = "ML-KEM-768", basis = ["src"] },
]

[[key_establishment.transitional]]
algorithms = ["x25519"]
deprecated_after = "2030-12-31"
disallowed_after = "2035-12-31"
note = "Classical."
basis = ["src"]

[signatures]
allowed = [{ algorithm = "ML-DSA-65", basis = ["src"] }]
default = { value = "ML-DSA-65", basis = ["src"] }
prehash = { value = false, basis = ["src"] }
composite = { value = false, basis = ["src"] }

[[signatures.transitional]]
algorithms = ["ES256"]
use = "verify-only"
deprecated_after = "2030-12-31"
disallowed_after = "2035-12-31"
note = "Classical, verify only."
basis = ["src"]

[tokens]
max_token_bytes = { value = 8000, basis = ["src"] }
cookie = { value = "opaque-only", basis = ["src"] }

[tls]
min_version = { value = "1.3", basis = ["src"] }
"#;

/// `VALID` with exactly one occurrence of `from` replaced by `to`.
pub(crate) fn variant(from: &str, to: &str) -> String {
    assert_eq!(
        VALID.matches(from).count(),
        1,
        "fixture text {from:?} must occur exactly once"
    );
    VALID.replacen(from, to, 1)
}
