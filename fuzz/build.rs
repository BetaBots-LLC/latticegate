//! Build script of the fuzz targets: makes the fixed valid SLH-DSA
//! signatures that the `slhdsa` target changes (mode 2), once, at build
//! time, for the three fast parameter sets, so that no target ever signs in
//! its loop (an "f"-set signature takes 25 to 83 ms before instrumentation,
//! an "s"-set one up to a second).
//!
//! Writes `slhdsa-<set>.pk` and `slhdsa-<set>.sig` to `OUT_DIR`. The keys
//! come from fixed seeds and the signatures are deterministic (FIPS 205,
//! Algorithm 19 with opt_rand = PK.seed), so every build writes the same
//! bytes.

use std::path::PathBuf;

use latticegate_slhdsa::{shake128f, shake192f, shake256f};

/// The message every fixed signature signs (the target's `MESSAGE`).
const MESSAGE: &[u8] = b"latticegate fuzz fixture";

macro_rules! fixture {
    ($out:expr, $module:ident, $name:literal, $fill:literal) => {{
        let key = $module::SigningKey::from_seed(&[$fill; $module::SEED_LEN]);
        let signature = key
            .sign_deterministic(MESSAGE, b"")
            .expect("an empty context");
        std::fs::write(
            $out.join(concat!("slhdsa-", $name, ".pk")),
            key.verifying_key().to_bytes(),
        )
        .expect("write the public key");
        std::fs::write($out.join(concat!("slhdsa-", $name, ".sig")), signature)
            .expect("write the signature");
    }};
}

fn main() {
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    fixture!(out, shake128f, "128f", 0x31);
    fixture!(out, shake192f, "192f", 0x32);
    fixture!(out, shake256f, "256f", 0x33);
    println!("cargo::rerun-if-changed=build.rs");
}
