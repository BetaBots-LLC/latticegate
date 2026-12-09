# latticegate-wasm

The WebAssembly bindings behind the [`latticegate` npm package](../../packages/latticegate):
a flat [wasm-bindgen](https://github.com/wasm-bindgen/wasm-bindgen) surface
over [`latticegate`](../../crates/latticegate) (ML-DSA, ML-KEM),
[`latticegate-jose`](../../crates/jose) (RFC 9964 JWK and JWT) and
[`latticegate-policy`](../../crates/policy) (profiles, size budgets). Not
published; not meant to be used directly. Use the npm package, whose
hand-written TypeScript is the supported API.

> [!warning] Status: experimental, unaudited
> The cryptography underneath implements FIPS 203 and FIPS 204 and is tested
> against NIST ACVP, Wycheproof and C2SP CCTV vectors. It has not been
> independently audited and is not FIPS 140-3 validated. In WebAssembly a JIT
> recompiles the code: **no timing guarantee** carries over from the native
> build, and any script in the same origin can read the module's memory.

## Layout

| Module | What it holds |
| --- | --- |
| `prims` | ML-DSA and ML-KEM by parameter-set name; seeds only (ADR 0004) |
| `tokens` | JWK import/export and thumbprints, JWT sign and verify, with option checks phrased for JavaScript callers; and the same split around the ML-DSA operation for the runtime path of ADR 0014 (`jwt_verify_prepare`, `jwt_sign_prepare`, `jws_finish`, `jwk_private_prepare`, `key_pair_mismatch_error`): every check stays here, only the primitive runs in the JavaScript runtime, and the seed of a private JWK never crosses |
| `policy` | Policy decisions, token size budgets, profile summaries |
| `info` | The backend description reported by `info()` |
| `js` | The `#[wasm_bindgen]` exports: conversions only |

All logic is in the first four modules, which compile natively and are
tested natively (`tests/`). The `js` module converts values: bytes become
`Uint8Array`, structured results JSON text or plain objects, and errors
JavaScript `Error`s with `name = "LatticegateError"`, a stable `code` and a
`kind` (see `src/error.rs` and the npm README for the list).

Seeds, shared secrets and every JWK text (private or, by mistake, passed
where a public one belongs) enter as `Uint8Array` handles copied into
zeroizing buffers, never as JavaScript strings, which the wasm-bindgen glue
would copy into heap blocks it frees without wiping (and `realloc` for
non-ASCII text). Secrets leave as fresh JavaScript arrays, after which the
Rust copy is wiped. Every export that touches a secret then overwrites
32 KiB of dead stack below itself (`scrubbed` in `src/js.rs`), where the
compiler leaves copies of values moved between functions, such as an ML-KEM
shared secret returned by value. The npm package's
`test/memory-residue.test.ts` scans all of linear memory after each such
call and finds no copy; without the stack scrub it finds ML-KEM shared
secrets and seeds. This is a measured mitigation, not a guarantee: Rust does
not specify stack layout, and copies made by the JavaScript engine or kept
in live frames and registers are out of reach.

## Why its own workspace

`Cargo.toml` has an empty `[workspace]` table and this directory has its own
`Cargo.lock`, so that `wasm-bindgen`, `js-sys` and getrandom's `wasm_js`
backend never enter the main workspace's dependency graph. getrandom's
documentation says to enable `wasm_js` only in the final binary crate; this
is that crate, and the dependency is restricted to
`wasm32-unknown-unknown`.

The wasm-bindgen crate is pinned exactly (`=0.2.130`) because the CLI that
post-processes the module must be the same version; the npm package's
`scripts/build.mjs` reads the version from `Cargo.lock` and installs the
matching CLI under `target/tools`.

## Commands

```sh
cd bindings/wasm
export CARGO_TARGET_DIR=../../target/wasm
cargo fmt -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --all-features
cargo build --release --target wasm32-unknown-unknown   # or: node ../../packages/latticegate/scripts/build.mjs
```

| Test | What it checks |
| --- | --- |
| `tests/bindings.rs` | Round trips; argument errors and their codes; NIST ACVP ML-DSA and ML-KEM key generation (75 + 75 cases, `vectors/acvp`); RFC 9964 Appendix A.1 keys, thumbprints and signatures; every option check of `jwt_verify`; `jwt_sign` argument checks; JWK helpers; policy decisions; budgets equal to real token lengths |
| `tests/robustness.rs` | 10,000 rounds of random bytes, random text and mutated tokens, keys, options, profiles and budgets through every entry point: no panic (a panic would trap the WebAssembly module), and no random or mutated token verifies |

## Licence

Apache-2.0 OR MIT.
